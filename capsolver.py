"""
Клиент CapSolver API.
https://docs.capsolver.com/

Поддерживаем:
  - AntiCloudflareTask  (Cloudflare challenge → cookies)
  - AntiTurnstileTaskProxyLess  (Turnstile token)
  - VercelTask / AntiVercelTask  (Vercel challenge — пробуем разные типы)

CapSolver — async-only через polling:
  POST /createTask     → { taskId }
  POST /getTaskResult  → polling до status="ready"
  solution             → готов к использованию

Использование:
    async with CapSolver(client_key, http_client=cli) as solver:
        sol = await solver.solve_anti_cloudflare(
            website_url="https://example.com/",
            user_agent="...",
            html="<!doctype...>",
            proxy_url="http://user:pass@host:port",
        )
        # sol = {"cookies": {...}, "token": "...", "userAgent": "..."}
"""

from __future__ import annotations

import asyncio
import random
import re
from typing import Any

from loguru import logger

from http_client import HttpClient


class CapSolverError(Exception):
    def __init__(self, code: str, description: str):
        super().__init__(f"{code}: {description}")
        self.code = code
        self.description = description


# Шлюз CapSolver/CDN иногда отдаёт 502 HTML вместо JSON — это не «CapSolver мёртв», а повторить запрос.
_TRANSIENT_HTTP_STATUSES = frozenset({408, 429, 500, 502, 503, 504, 520, 522, 524})


def _http_status_from_capsolver_error(exc: CapSolverError) -> int | None:
    if exc.code.startswith("HTTP_"):
        try:
            return int(exc.code.partition("_")[2])
        except ValueError:
            return None
    if exc.code == "BAD_JSON":
        m = re.search(r"HTTP\s+(\d{3})", exc.description, re.I)
        if m:
            return int(m.group(1))
    return None


def _capsolver_post_error_is_transient(exc: CapSolverError) -> bool:
    st = _http_status_from_capsolver_error(exc)
    return st is not None and st in _TRANSIENT_HTTP_STATUSES


class CapSolver:
    def __init__(
        self,
        client_key: str,
        base_url: str = "https://api.capsolver.com",
        timeout: float = 30.0,
        poll_interval: float = 2.0,
        max_wait: float = 180.0,
        http_client: HttpClient | None = None,
        http_post_retries: int = 5,
    ):
        if not client_key:
            raise ValueError("CAPSOLVER_API_KEY пуст — без него solver не работает")
        self._key = client_key
        self._base = base_url.rstrip("/")
        self._timeout = timeout
        self._poll = poll_interval
        self._max_wait = max_wait
        self._http: HttpClient | None = http_client
        self._owned = http_client is None
        self._http_post_max_attempts = max(1, int(http_post_retries))

    async def __aenter__(self) -> "CapSolver":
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
        assert self._http is not None, "CapSolver используется вне `async with`"
        return self._http

    # -------------------------------------------------------- low-level

    async def _post_once(self, path: str, body: dict[str, Any]) -> dict[str, Any]:
        url = f"{self._base}{path}"
        try:
            async with self.http.post(
                url, json=body, headers={"Content-Type": "application/json"}
            ) as r:
                status = r.status
                try:
                    data = await r.json()
                except Exception:
                    text = (await r.text())[:300]
                    raise CapSolverError("BAD_JSON", f"HTTP {status}: {text}") from None

                if isinstance(data, dict) and data.get("errorId"):
                    raise CapSolverError(
                        code=str(data.get("errorCode") or f"HTTP_{status}"),
                        description=str(data.get("errorDescription") or "unknown"),
                    )
                if status >= 400:
                    raise CapSolverError(f"HTTP_{status}", str(data)[:200])
                return data
        finally:
            body = None  # type: ignore[assignment]  # noqa: F841

    async def _post(self, path: str, body: dict[str, Any]) -> dict[str, Any]:
        last: CapSolverError | None = None
        for attempt in range(1, self._http_post_max_attempts + 1):
            try:
                return await self._post_once(path, body)
            except CapSolverError as e:
                last = e
                if (
                    attempt >= self._http_post_max_attempts
                    or not _capsolver_post_error_is_transient(e)
                ):
                    raise
                delay = min(1.25 * (2 ** (attempt - 1)), 15.0) + random.uniform(0, 0.6)
                logger.warning(
                    f"[capsolver] transient API error ({e.code}), "
                    f"retry {attempt}/{self._http_post_max_attempts}, sleep {delay:.1f}s"
                )
                await asyncio.sleep(delay)
        assert last is not None
        raise last

    async def get_balance(self) -> float:
        resp = await self._post("/getBalance", {"clientKey": self._key})
        return float(resp.get("balance", 0.0))

    async def create_task(self, task: dict[str, Any]) -> str:
        body: dict[str, Any] = {"clientKey": self._key, "task": task}
        resp = await self._post("/createTask", body)
        # CapSolver может вернуть solution синхронно, но для token-task'ов
        # обычно вернёт только taskId
        if resp.get("status") == "ready" and resp.get("solution"):
            # Синхронно решено — пробрасываем «фиктивный» taskId, а handler
            # отдельно умеет это распознать. Проще — вернуть особый маркер.
            # Для простоты: складываем готовое решение в кэш по taskId.
            self._sync_solutions[resp["taskId"]] = resp["solution"]
            return str(resp["taskId"])

        task_id = resp.get("taskId")
        if not task_id:
            raise CapSolverError("NO_TASK_ID", str(resp)[:200])
        return str(task_id)

    _sync_solutions: dict[str, dict] = {}

    async def get_result(self, task_id: str) -> dict[str, Any]:
        return await self._post(
            "/getTaskResult", {"clientKey": self._key, "taskId": task_id}
        )

    async def wait_for(self, task_id: str) -> dict[str, Any]:
        """Polling до status='ready'. Возвращает поле solution."""
        # Сначала проверим кэш «синхронных» решений
        cached = self._sync_solutions.pop(task_id, None)
        if cached is not None:
            return cached

        loop = asyncio.get_event_loop()
        deadline = loop.time() + self._max_wait
        last: dict[str, Any] = {}
        while loop.time() < deadline:
            await asyncio.sleep(self._poll)
            res = await self.get_result(task_id)
            last = res
            status = res.get("status")
            if status == "ready":
                solution = res.get("solution")
                if not solution:
                    raise CapSolverError("EMPTY_SOLUTION", str(res)[:200])
                return solution
            if status == "failed" or res.get("errorId"):
                raise CapSolverError(
                    str(res.get("errorCode") or "TASK_FAILED"),
                    str(res.get("errorDescription") or "task failed"),
                )
            # processing | idle — ждём
        raise CapSolverError("TIMEOUT", f"waited {self._max_wait}s, last={last}")

    # -------------------------------------------------------- high-level

    async def solve_anti_cloudflare(
        self,
        website_url: str,
        user_agent: str,
        html: str | None = None,
        proxy_url: str | None = None,
    ) -> dict[str, Any]:
        """
        Решает Cloudflare-style challenge (включая попытку для Vercel BotID,
        т.к. CapSolver-бэкенд под капотом запускает реальный браузер).

        Возвращает solution: {
            "cookies": { "<name>": "<value>", ... },
            "token":   "<value of main cookie>",
            "userAgent": "<chrome ua>"
        }
        """
        logger.info(f"[capsolver] AntiCloudflareTask → {website_url}")
        task: dict[str, Any] = {
            "type": "AntiCloudflareTask",
            "websiteURL": website_url,
            "userAgent": user_agent,
        }
        if html:
            task["html"] = html[:200_000]
        if proxy_url:
            task["proxy"] = _proxy_to_capsolver(proxy_url)

        task_id = await self.create_task(task)
        logger.info(f"[capsolver] taskId={task_id}, polling…")
        sol = await self.wait_for(task_id)
        logger.success(f"[capsolver] solved: keys={list(sol.keys())}")
        return sol

    async def solve_turnstile(
        self,
        website_url: str,
        site_key: str,
        action: str | None = None,
        cdata: str | None = None,
        chlpagedata: str | None = None,
        proxy_url: str | None = None,
    ) -> str:
        task_type = "AntiTurnstileTask" if proxy_url else "AntiTurnstileTaskProxyLess"
        logger.info(f"[capsolver] {task_type} → {website_url}")
        task: dict[str, Any] = {
            "type": task_type,
            "websiteURL": website_url,
            "websiteKey": site_key,
        }
        if proxy_url:
            task["proxy"] = _proxy_to_capsolver(proxy_url)
        meta: dict[str, str] = {}
        if action:
            meta["action"] = action
        if cdata:
            meta["cdata"] = cdata
        if chlpagedata:
            meta["chlPageData"] = chlpagedata
        if meta:
            task["metadata"] = meta

        task_id = await self.create_task(task)
        logger.info(f"[capsolver] taskId={task_id}, polling…")
        sol = await self.wait_for(task_id)
        token = sol.get("token") or sol.get("response")
        if not token:
            raise CapSolverError("NO_TOKEN", str(sol)[:300])
        logger.success("[capsolver] Turnstile solved")
        return str(token)

    async def solve_hcaptcha(
        self,
        website_url: str,
        site_key: str,
        *,
        is_invisible: bool = False,
        proxy_url: str | None = None,
        user_agent: str | None = None,
    ) -> str:
        """
        Решает hCaptcha и возвращает h-captcha-response токен.

        Прокси прокидывается ОТДЕЛЬНЫМИ полями — как и в reCAPTCHA-варианте,
        чтобы спецсимволы в username не ломались URL-кодированием.
        """
        task_type = "HCaptchaTask" if proxy_url else "HCaptchaTaskProxyLess"
        task: dict[str, Any] = {
            "type": task_type,
            "websiteURL": website_url,
            "websiteKey": site_key,
        }
        if is_invisible:
            task["isInvisible"] = True
        if user_agent:
            task["userAgent"] = user_agent
        if proxy_url:
            task.update(_proxy_to_capsolver_fields(proxy_url))

        logger.info(f"[capsolver] {task_type} → {website_url[:80]}…")
        task_id = await self.create_task(task)
        logger.info(f"[capsolver] taskId={task_id}, polling…")
        sol = await self.wait_for(task_id)
        token = sol.get("gRecaptchaResponse") or sol.get("token") or sol.get("captchaResponse")
        if not token:
            raise CapSolverError("NO_TOKEN", str(sol)[:300])
        logger.success("[capsolver] hCaptcha solved")
        return str(token)

    async def solve_recaptcha_v2(
        self,
        website_url: str,
        site_key: str,
        *,
        is_invisible: bool = False,
        enterprise: bool = False,
        proxy_url: str | None = None,
        user_agent: str | None = None,
    ) -> str:
        """
        Решает reCAPTCHA v2 (классическую, invisible или Enterprise) и возвращает
        `g-recaptcha-response` токен (для вставки в form-data / Google siteverify).

        Прокси прокидывается ОТДЕЛЬНЫМИ полями (proxyType/proxyAddress/...), чтобы
        специальные символы в username (запятая у proxywing) не ломались.
        Без proxy_url используется ProxyLess-вариант — CapSolver-воркер берёт собственный IP.
        """
        if enterprise:
            task_type = "ReCaptchaV2EnterpriseTask" if proxy_url else "ReCaptchaV2EnterpriseTaskProxyLess"
        else:
            task_type = "ReCaptchaV2Task" if proxy_url else "ReCaptchaV2TaskProxyLess"

        task: dict[str, Any] = {
            "type": task_type,
            "websiteURL": website_url,
            "websiteKey": site_key,
        }
        if is_invisible:
            task["isInvisible"] = True
        if user_agent:
            task["userAgent"] = user_agent
        if proxy_url:
            task.update(_proxy_to_capsolver_fields(proxy_url))

        logger.info(f"[capsolver] {task_type} → {website_url[:80]}…")
        task_id = await self.create_task(task)
        logger.info(f"[capsolver] taskId={task_id}, polling…")
        sol = await self.wait_for(task_id)
        token = sol.get("gRecaptchaResponse") or sol.get("token")
        if not token:
            raise CapSolverError("NO_TOKEN", str(sol)[:300])
        logger.success("[capsolver] reCAPTCHA v2 solved")
        return str(token)


def _proxy_to_capsolver(proxy_url: str) -> str:
    """
    CapSolver принимает прокси в формате `host:port:user:pass` ИЛИ
    «scheme://user:pass@host:port» — мы поддерживаем оба, но возвращаем тот,
    что точно работает (URL).

    Для AntiCloudflareTask CapSolver сам разбирает; передадим как есть.
    """
    return proxy_url


def _proxy_to_capsolver_fields(proxy_url: str) -> dict[str, Any]:
    """
    Разворачивает строку прокси в отдельные поля API CapSolver
    (proxyType / proxyAddress / proxyPort / proxyLogin / proxyPassword).

    Этот формат жёстче и НЕ требует URL-encoding — значит спецсимволы в username
    (например, запятая у proxywing: `pkg-private2-country-Random,rs-session-XXX`)
    долетают до воркера без искажения, и Google `siteverify` видит правильный IP.
    """
    from urllib.parse import urlparse

    p = urlparse(proxy_url)
    scheme = (p.scheme or "http").lower()
    if scheme not in ("http", "https", "socks4", "socks5"):
        scheme = "http"
    out: dict[str, Any] = {
        "proxyType": scheme,
        "proxyAddress": p.hostname or "",
        "proxyPort": p.port or (443 if scheme == "https" else 80),
    }
    if p.username:
        out["proxyLogin"] = p.username
    if p.password:
        out["proxyPassword"] = p.password
    return out
