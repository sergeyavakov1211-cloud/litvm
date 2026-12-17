"""
Клиент Astrum Solver API.
https://solver.astrum.foundation/api/redoc

Поддерживаемые задачи (type):
  vercel        — обход Vercel Attack Mode (challenge)
  turnstile     — Cloudflare Turnstile
  cf_clearance  — Cloudflare cf_clearance cookie
  nn            — обычные капчи на нейросетях
  geetest       — GeeTest

Все задачи асинхронные:
  1. POST /createTask        → taskId
  2. POST /getTaskResult     → polling до status = "closed"
  3. solution                → готов для использования

Использование:
    async with AstrumSolver(client_key, http_client=cli) as solver:
        token = await solver.solve_vercel(
            website_url="https://example.vercel.app/",
            proxy_url="http://user:pass@host:port",
        )

http_client — это либо наш HttpClient, либо None (в этом случае сделаем свой).
Прокси для Astrum API НЕ нужен — это публичный сервис (но можно передать,
если хотите чтобы IP запроса в Astrum совпадал).
"""

from __future__ import annotations

import asyncio
from typing import Any

from loguru import logger

from http_client import HttpClient


class AstrumError(Exception):
    """Любая ошибка от Astrum API."""

    def __init__(self, code: str, description: str):
        super().__init__(f"{code}: {description}")
        self.code = code
        self.description = description


class AstrumSolver:
    """
    Клиент Astrum Solver. Один экземпляр — на одну попытку решения.
    """

    def __init__(
        self,
        client_key: str,
        base_url: str = "https://solver.astrum.foundation/api",
        ref_code: str | None = None,
        timeout: float = 30.0,
        poll_interval: float = 3.0,
        max_wait: float = 180.0,
        http_client: HttpClient | None = None,
    ):
        if not client_key:
            raise ValueError("ASTRUM_API_KEY пуст — без него solver не работает")
        self._key = client_key
        self._base = base_url.rstrip("/")
        self._ref = ref_code
        self._timeout = timeout
        self._poll = poll_interval
        self._max_wait = max_wait
        self._http: HttpClient | None = http_client
        self._owned = http_client is None

    async def __aenter__(self) -> "AstrumSolver":
        if self._http is None:
            self._http = HttpClient(impersonate="chrome120", timeout=self._timeout)
            await self._http.__aenter__()
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        if self._owned and self._http is not None:
            await self._http.__aexit__(exc_type, exc, tb)
            self._http = None

    @property
    def http(self) -> HttpClient:
        assert self._http is not None, "AstrumSolver используется вне `async with`"
        return self._http

    # -------------------------------------------------------- low-level

    async def _post(self, path: str, body: dict[str, Any]) -> dict[str, Any]:
        # ВАЖНО: тело запроса с clientKey НЕ должно попадать в трейсбеки.
        # Оборачиваем вызов так, чтобы любая нижестоящая ошибка не «прицепила»
        # body как локальную переменную с секретом.
        url = f"{self._base}{path}"
        # del-нем _key и body из локалов после использования — их не должно быть
        # в frame на момент исключения
        try:
            async with self.http.post(
                url, json=body, headers={"Content-Type": "application/json"}
            ) as r:
                status = r.status
                try:
                    data = await r.json()
                except Exception:
                    text = (await r.text())[:300]
                    raise AstrumError("BAD_JSON", f"HTTP {status}: {text}") from None

                if isinstance(data, dict) and data.get("errorId"):
                    raise AstrumError(
                        code=str(data.get("errorCode") or f"HTTP_{status}"),
                        description=str(data.get("errorDescription") or "unknown"),
                    )
                if status >= 400:
                    raise AstrumError(f"HTTP_{status}", str(data)[:200])
                return data
        finally:
            # На случай, если фрейм будет залогирован с переменными
            body = None  # type: ignore[assignment]  # noqa: F841

    async def ping(self) -> bool:
        """Лёгкая проверка ключа — попытка создать заведомо невалидную задачу
        и проверить, что Astrum не отвечает INVALID_KEY/BAD_KEY."""
        try:
            await self.create_task({
                "type": "vercel",
                "websiteURL": "https://example.com/",
                "proxyURL": "http://x:y@127.0.0.1:1",
            })
            return True
        except AstrumError as exc:
            if exc.code in ("INVALID_KEY", "BAD_KEY", "WRONG_CLIENT_KEY", "AUTH_ERROR"):
                return False
            # Любая другая ошибка (например, NO_FUNDS, BAD_PROXY) — ключ валиден
            return True

    async def create_task(self, task: dict[str, Any]) -> str:
        body: dict[str, Any] = {"clientKey": self._key, "task": task}
        if self._ref:
            body["refCode"] = self._ref
        resp = await self._post("/createTask", body)
        task_id = resp.get("taskId")
        if not task_id:
            raise AstrumError("NO_TASK_ID", str(resp)[:200])
        return task_id

    async def get_result(self, task_id: str, task_type: str) -> dict[str, Any]:
        return await self._post(
            "/getTaskResult",
            {"clientKey": self._key, "task": {"taskId": task_id, "type": task_type}},
        )

    async def wait_for(self, task_id: str, task_type: str) -> dict[str, Any]:
        """Polling до status='closed'. Возвращает поле solution."""
        loop = asyncio.get_event_loop()
        deadline = loop.time() + self._max_wait
        last: dict[str, Any] = {}
        while loop.time() < deadline:
            await asyncio.sleep(self._poll)
            res = await self.get_result(task_id, task_type)
            last = res
            status = res.get("status")
            if status == "closed":
                if res.get("errorId"):
                    raise AstrumError(
                        res.get("errorCode") or "TASK_FAILED",
                        res.get("errorDescription") or "task closed with error",
                    )
                solution = res.get("solution")
                if not solution:
                    raise AstrumError("EMPTY_SOLUTION", str(res)[:200])
                return solution
            # opened | in_progress — продолжаем ждать
        raise AstrumError("TIMEOUT", f"waited {self._max_wait}s, last={last}")

    # -------------------------------------------------------- high-level

    async def solve_vercel(self, website_url: str, proxy_url: str) -> dict[str, Any]:
        """
        Решает Vercel Attack Mode challenge.

        Возвращает solution dict — обычно содержит cookie `_vcrcs` или подобную,
        которую нужно положить в jar браузера/клиента.
        """
        logger.info(f"[astrum] solving Vercel challenge for {website_url}")
        task_id = await self.create_task({
            "type": "vercel",
            "websiteURL": website_url,
            "proxyURL": proxy_url,
        })
        logger.info(f"[astrum] taskId={task_id}, polling…")
        sol = await self.wait_for(task_id, "vercel")
        logger.success(f"[astrum] Vercel solved: keys={list(sol.keys())}")
        return sol

    async def solve_turnstile(
        self,
        website_url: str,
        site_key: str,
        cdata: str | None = None,
        action: str | None = None,
        proxy_url: str | None = None,
    ) -> str:
        """
        Решает Cloudflare Turnstile. Возвращает строку токена.

        proxy_url — тот же резидентский прокси, что у аккаунта: иначе токен
        привязан к IP солвера и сервер отклонит запрос крана.
        """
        logger.info(f"[astrum] solving Turnstile for {website_url}")
        task: dict[str, Any] = {
            "type": "turnstile",
            "websiteURL": website_url,
            "siteKey": site_key,
        }
        if cdata:
            task["cData"] = cdata
        if action:
            task["action"] = action
        if proxy_url:
            task["proxyURL"] = proxy_url

        task_id = await self.create_task(task)
        logger.info(f"[astrum] taskId={task_id}, polling…")
        sol = await self.wait_for(task_id, "turnstile")
        token = sol.get("token") or sol.get("turnstileToken") or sol.get("response")
        if not token:
            raise AstrumError("NO_TOKEN", str(sol)[:300])
        logger.success(f"[astrum] Turnstile solved")
        return token

    async def solve_cf_clearance(
        self, website_url: str, proxy_url: str, user_agent: str
    ) -> dict[str, Any]:
        logger.info(f"[astrum] solving cf_clearance for {website_url}")
        task_id = await self.create_task({
            "type": "cf_clearance",
            "websiteURL": website_url,
            "proxyURL": proxy_url,
            "userAgent": user_agent,
        })
        sol = await self.wait_for(task_id, "cf_clearance")
        logger.success("[astrum] cf_clearance solved")
        return sol
