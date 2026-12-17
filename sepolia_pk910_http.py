"""pk910 Sepolia faucet: REST + WebSocket PoW without Playwright."""

from __future__ import annotations

import asyncio
import json
import os
import random
import shutil
import ssl
import string
import time
from typing import Any
from urllib.parse import quote, urlencode, urlparse, urlunparse

import aiohttp
from aiohttp import ClientTimeout, TCPConnector
from eth_utils import to_checksum_address
from loguru import logger

import config
from http_client import HttpClient, pick_impersonate
from sepolia_pk910_pow import check_nonce_meets_difficulty, get_pow_params_str, verify_meets_difficulty
from capsolver import CapSolver, CapSolverError
from twocaptcha_api import TwoCaptchaError, solve_hcaptcha, solve_recaptcha_v2


async def _sepolia_native_balance_wei(ctx: Any) -> int:
    from har_player import _rpc_call_at

    addr = to_checksum_address(ctx.account.address)
    last_exc: BaseException | None = None
    for rpc in config.caldera_sepolia_rpc_cycle_urls():
        try:
            h = await _rpc_call_at(ctx, rpc, "eth_getBalance", [addr, "latest"])
            return int(h, 16)
        except Exception as exc:  # noqa: BLE001
            last_exc = exc
            continue
    if last_exc:
        logger.warning(f"[{ctx.account.address}] pk910: eth_getBalance не удался: {last_exc}")
    return -1


def _origin_ws_pow_url(origin: str) -> str:
    p = urlparse(origin.rstrip("/"))
    host = p.netloc or p.path.split("/")[0]
    scheme = "wss" if (p.scheme or "https") == "https" else "ws"
    return f"{scheme}://{host}/ws/pow"


def _aiohttp_connector(proxy: str | None, ssl_ctx: ssl.SSLContext | bool):
    if not (proxy or "").strip():
        return TCPConnector(ssl=ssl_ctx)
    try:
        from aiohttp_socks import ProxyConnector
    except ImportError as exc:  # pragma: no cover
        raise RuntimeError("pk910 HTTP: для WebSocket через proxy нужен пакет aiohttp-socks") from exc
    return ProxyConnector.from_url(proxy.strip(), ssl=ssl_ctx)


_PK910_WS_DROP_MARKERS: tuple[str, ...] = (
    "closing transport",
    "connection reset",
    "going away",
    "disconnected",
    "broken pipe",
    "transport is closing",
    "ws_closed",
    "websocket closed",
    "abnormal",
    "1006",
)


def _is_transport_drop(exc: BaseException) -> bool:
    """True для ошибок, после которых WS бессмысленно использовать — нужен reconnect."""
    if isinstance(exc, (ConnectionResetError, ConnectionAbortedError, BrokenPipeError, asyncio.TimeoutError)):
        return True
    if isinstance(exc, aiohttp.ClientError):
        return True
    msg = str(exc).lower()
    return any(k in msg for k in _PK910_WS_DROP_MARKERS)


class _Pk910PowWs:
    """Minimal PoWClient (PoWClient.ts) over aiohttp WebSocket с reconnect-ом по session-id."""

    def __init__(
        self,
        ws_url: str,
        *,
        proxy: str | None,
        ssl_ctx: ssl.SSLContext | bool,
        pow_params: dict[str, Any],
        difficulty: int,
        preimage_b64: str,
        pstr: str,
        session_start_ts: int,
        hashrate_limit: int,
        log_addr: str | None = None,
        max_reconnects: int = 5,
        send_timeout: float = 30.0,
        reconnect_backoff: float = 2.0,
    ) -> None:
        self._ws_url = ws_url
        self._proxy = proxy
        self._ssl = ssl_ctx
        self._pow_params = pow_params
        self._difficulty = difficulty
        self._preimage_b64 = preimage_b64
        self._pstr = pstr
        self._session_start_ts = session_start_ts
        self._hashrate_limit = max(0, int(hashrate_limit))
        self._log_addr = log_addr or "?"
        self._max_reconnects = max(0, int(max_reconnects))
        self._send_timeout = max(2.0, float(send_timeout))
        self._reconnect_backoff = max(0.5, float(reconnect_backoff))
        self._req_id = 1
        self._pending: dict[int, asyncio.Future[Any]] = {}
        self._session: aiohttp.ClientSession | None = None
        self._ws: aiohttp.ClientWebSocketResponse | None = None
        self._reader_task: asyncio.Task[None] | None = None
        self._reconnects_used = 0
        self._reconnect_lock: asyncio.Lock | None = None
        # `_drop_logged_since_reconnect`: чтобы при N одновременно висящих foundShare/verifyResult
        # на момент падения WS лог не залить N одинаковыми «transport drop» — печатаем строку
        # ровно ОДИН раз на цикл реконнекта, остальные тихо ждут общего lock'а.
        self._drop_logged_since_reconnect = False
        self._verify_fail_warned = False  # первый verifyResult-fail = WARNING, последующие = DEBUG
        self._last_reconnect_error: BaseException | None = None
        self.balance_wei: int = 0
        self._share_count = 0
        self._mine_t0 = 0.0

    async def __aenter__(self) -> "_Pk910PowWs":
        conn = _aiohttp_connector(self._proxy, self._ssl)
        self._session = aiohttp.ClientSession(connector=conn, timeout=ClientTimeout(total=None))
        self._reconnect_lock = asyncio.Lock()
        await self._open_ws()
        self._mine_t0 = time.monotonic()
        return self

    async def __aexit__(self, *args: Any) -> None:
        await self._close_ws_only()
        if self._session:
            try:
                await self._session.close()
            except Exception:  # noqa: BLE001
                pass
            self._session = None

    async def _close_ws_only(self) -> None:
        """Закрывает текущий WS и читающий таск, не трогая ClientSession."""
        if self._reader_task and not self._reader_task.done():
            self._reader_task.cancel()
            try:
                await self._reader_task
            except (asyncio.CancelledError, Exception):  # noqa: BLE001
                pass
        self._reader_task = None
        if self._ws is not None and not self._ws.closed:
            try:
                await self._ws.close()
            except Exception:  # noqa: BLE001
                pass
        self._ws = None
        # Освобождаем висящие запросы — пусть `_send_request` повторит после reconnect.
        for fut in list(self._pending.values()):
            if not fut.done():
                fut.set_exception(ConnectionResetError("pk910 ws closed mid-flight"))
        self._pending.clear()

    async def _open_ws(self) -> None:
        # NB: НЕ задаём aiohttp `heartbeat=…`. pk910 (Node `ws` сервер) не отвечает
        # на WSPing → aiohttp-клиент через `heartbeat` САМ закрывает соединение как
        # «мёртвое» ровно через N секунд idle. Это даёт стабильные drop'ы каждые
        # heartbeat-секунд, хотя реальный канал жив. Здоровье соединения
        # отслеживаем TCP-keepalive'ом нижнего уровня + явным reconnect-ом.
        assert self._session is not None
        self._ws = await self._session.ws_connect(
            self._ws_url,
            headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"},
        )
        self._reader_task = asyncio.create_task(self._read_loop())

    async def _reconnect(self) -> bool:
        """Возвращает True, если WS снова жив; False, если бюджет исчерпан."""
        assert self._reconnect_lock is not None
        async with self._reconnect_lock:
            if self._ws is not None and not self._ws.closed:
                return True
            if self._reconnects_used >= self._max_reconnects:
                return False
            self._reconnects_used += 1
            backoff = min(20.0, self._reconnect_backoff * (2 ** (self._reconnects_used - 1)))
            await self._close_ws_only()
            await asyncio.sleep(backoff)
            try:
                await self._open_ws()
            except Exception as exc:  # noqa: BLE001
                self._last_reconnect_error = exc
                logger.warning(
                    f"[{self._log_addr}] pk910 ws reconnect #{self._reconnects_used}/"
                    f"{self._max_reconnects} failed: {exc!s:.180}"
                )
                return False
            logger.info(
                f"[{self._log_addr}] pk910 ws reconnected "
                f"(#{self._reconnects_used}/{self._max_reconnects}) к session-id того же запуска"
            )
            self._drop_logged_since_reconnect = False
            self._last_reconnect_error = None
            return True

    async def _read_loop(self) -> None:
        assert self._ws is not None
        end_reason = "normal"
        try:
            async for msg in self._ws:
                if msg.type == aiohttp.WSMsgType.TEXT:
                    await self._handle_text(msg.data)
                elif msg.type == aiohttp.WSMsgType.BINARY:
                    await self._handle_text(msg.data.decode("utf-8", errors="replace"))
                elif msg.type in (aiohttp.WSMsgType.CLOSE, aiohttp.WSMsgType.CLOSING, aiohttp.WSMsgType.ERROR):
                    end_reason = f"server-{msg.type.name.lower()}"
                    break
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001
            end_reason = f"exc:{exc!s:.80}"
        logger.debug(f"[{self._log_addr}] pk910 ws read loop end: {end_reason}")
        # ВАЖНО: после смерти read-loop никто больше не будет резолвить futures из _pending
        # (нет того, кто прочитает `rsp` от сервера). Без этого `foundShare` будет тупо ждать
        # 30 с до wait_for-timeout'а вместо мгновенной реакции на CLOSE от сервера.
        for fut in list(self._pending.values()):
            if not fut.done():
                fut.set_exception(ConnectionResetError(f"pk910 ws read loop ended: {end_reason}"))
        self._pending.clear()

    async def _handle_text(self, raw: str) -> None:
        try:
            message = json.loads(raw)
        except json.JSONDecodeError:
            return
        if "rsp" in message:
            rid = int(message["rsp"])
            fut = self._pending.pop(rid, None)
            if fut and not fut.done():
                if message.get("action") == "error":
                    fut.set_exception(
                        RuntimeError(
                            json.dumps(message.get("data") or message, ensure_ascii=False)[:800]
                        )
                    )
                else:
                    fut.set_result(message.get("data"))
            return
        act = message.get("action")
        data = message.get("data")
        if act == "verify" and isinstance(data, dict):
            asyncio.create_task(self._handle_verify(data))
        elif act == "updateBalance" and isinstance(data, dict):
            try:
                self.balance_wei = int(str(data.get("balance") or "0"))
            except ValueError:
                pass
        elif act == "error":
            logger.warning(f"pk910 ws push error: {data}")

    async def _handle_verify(self, data: dict[str, Any]) -> None:
        share_id = str(data.get("shareId") or "")
        pre = str(data.get("preimage") or "")
        nonce = int(data.get("nonce"))
        is_ok = verify_meets_difficulty(nonce, pre, self._pow_params, self._difficulty)
        try:
            # `verifyResult` — fire-and-forget: PoWFaucet (PoWClient.ts) шлёт его через
            # sendMessage, сервер ответа не возвращает. Раньше мы ошибочно делали
            # await fut с 30-с таймаутом → asyncio.TimeoutError → ложный «transport drop»
            # → реконнект, бюджет, обрыв сессии. Просто send_str и забыли.
            await self._send_request(
                "verifyResult",
                {"shareId": share_id, "params": self._pstr, "isValid": is_ok},
                expect_response=False,
            )
        except Exception as exc:  # noqa: BLE001
            if not self._verify_fail_warned:
                self._verify_fail_warned = True
                logger.warning(f"[{self._log_addr}] pk910 verifyResult failed: {exc!s:.200}")
            else:
                logger.debug(f"[{self._log_addr}] pk910 verifyResult failed: {exc!s:.200}")

    async def _send_request(
        self, action: str, data: Any | None = None, *, expect_response: bool = True
    ) -> Any:
        # До (max_reconnects + 1) попыток на один логический request — при transport-drop
        # переподключаемся к той же session-id (URL включает ?session=...) и повторяем send.
        #
        # expect_response=False — для fire-and-forget message'ей PoWFaucet (`verifyResult`,
        # серверный push без обратного `rsp`). В таком случае только подтверждаем, что
        # send_str() прошёл, и сразу возвращаем None — без 30-с wait_for, который раньше
        # лопался TimeoutError'ом и трактовался как ложный «transport drop».
        last_exc: BaseException | None = None
        for _attempt in range(self._max_reconnects + 1):
            if self._ws is None or self._ws.closed:
                if not await self._reconnect():
                    last_exc = self._last_reconnect_error or last_exc or ConnectionResetError(
                        "pk910 ws reconnect failed"
                    )
                    break
            rid = self._req_id
            self._req_id += 1
            loop = asyncio.get_running_loop()
            fut: asyncio.Future[Any] = loop.create_future()
            self._pending[rid] = fut
            msg: dict[str, Any] = {"id": rid, "action": action}
            if data is not None:
                msg["data"] = data
            try:
                assert self._ws is not None
                await self._ws.send_str(json.dumps(msg))
                if not expect_response:
                    self._pending.pop(rid, None)
                    return None
                return await asyncio.wait_for(fut, timeout=self._send_timeout)
            except BaseException as exc:  # noqa: BLE001
                self._pending.pop(rid, None)
                if _is_transport_drop(exc):
                    last_exc = exc
                    # Печатаем строку ОДИН раз на reconnect-цикл: десятки висящих
                    # verifyResult упадут одновременно и сольют лог N одинаковыми сообщениями.
                    if not self._drop_logged_since_reconnect:
                        self._drop_logged_since_reconnect = True
                        logger.warning(
                            f"[{self._log_addr}] pk910 ws transport drop on `{action}`: "
                            f"{exc!s:.160} — reconnect"
                        )
                    if self._ws is not None and not self._ws.closed:
                        try:
                            await self._ws.close()
                        except Exception:  # noqa: BLE001
                            pass
                    if not await self._reconnect():
                        last_exc = self._last_reconnect_error or last_exc or ConnectionResetError(
                            "pk910 ws reconnect failed"
                        )
                        break
                    continue
                raise
        raise RuntimeError(
            f"pk910 ws: бюджет реконнектов ({self._max_reconnects}) исчерпан на `{action}`: {last_exc}"
        )

    def _nonce_cap(self) -> int:
        if self._hashrate_limit <= 0:
            return 2**62
        now = int(time.time())
        session_age = max(0, now - self._session_start_ts + 4)
        return session_age * self._hashrate_limit

    def _reported_hashrate(self) -> int:
        dt = max(0.001, time.monotonic() - self._mine_t0)
        return max(1, int(self._share_count / dt))

    async def mine_until_balance(self, min_wei: int, start_nonce: int, wall_deadline: float, log_addr: str) -> None:
        nonce = start_nonce
        last_progress_log = 0.0
        while self.balance_wei < min_wei:
            now_mono = time.monotonic()
            if now_mono - last_progress_log >= 30.0:
                last_progress_log = now_mono
                try:
                    cap = self._nonce_cap()
                except Exception:  # noqa: BLE001
                    cap = -1
                ws_state = "none"
                if self._ws is not None:
                    ws_state = "closed" if self._ws.closed else "open"
                left = max(0, int(wall_deadline - now_mono))
                logger.info(
                    f"[{log_addr}] pk910 PoW progress: balance={self.balance_wei}/{min_wei} "
                    f"nonce={nonce} cap={cap} shares={self._share_count} "
                    f"reconnects={self._reconnects_used}/{self._max_reconnects} "
                    f"ws={ws_state} ttl={left}s"
                )
            if time.monotonic() > wall_deadline:
                raise TimeoutError(
                    f"pk910 PoW: за {config.SEPOLIA_PK910_MINING_MAX_SEC}s баланс "
                    f"{self.balance_wei} < min {min_wei}"
                )
            while nonce > self._nonce_cap():
                if time.monotonic() > wall_deadline:
                    raise TimeoutError(
                        f"pk910 PoW: Р·Р° {config.SEPOLIA_PK910_MINING_MAX_SEC}s Р±Р°Р»Р°РЅСЃ "
                        f"{self.balance_wei} < min {min_wei}"
                    )
                await asyncio.sleep(0.12)
            for _ in range(8):
                nonce += 1
                hx = check_nonce_meets_difficulty(
                    nonce, self._preimage_b64, self._pow_params, self._difficulty
                )
                if hx:
                    try:
                        await self._send_request(
                            "foundShare",
                            {
                                "nonce": nonce,
                                "data": hx,
                                "params": self._pstr,
                                "hashrate": self._reported_hashrate(),
                            },
                        )
                        self._share_count += 1
                    except Exception as exc:  # noqa: BLE001
                        err_s = str(exc).lower()
                        if "invalid_share" in err_s or "wrong_share" in err_s:
                            logger.debug(f"[{log_addr}] pk910 share skip: {exc}")
                        else:
                            raise
                    break
            await asyncio.sleep(0)

    async def close_pow_session(self) -> Any:
        return await self._send_request("closeSession")


async def _api_json_get(
    http: HttpClient, origin: str, path: str, params: dict[str, Any] | None = None
) -> Any:
    flat = {k: str(v) for k, v in (params or {}).items() if v is not None and v != ""}
    q = ("?" + urlencode(flat)) if flat else ""
    url = f"{origin.rstrip('/')}/api/{path.lstrip('/')}{q}"
    async with http.get(url) as r:
        r.raise_for_status()
        return await r.json()


async def _api_json_post(
    http: HttpClient,
    origin: str,
    path: str,
    body: dict[str, Any],
    params: dict[str, str] | None = None,
    *,
    extra_headers: dict[str, str] | None = None,
) -> Any:
    flat = {k: str(v) for k, v in (params or {}).items() if v}
    q = ("?" + urlencode(flat)) if flat else ""
    url = f"{origin.rstrip('/')}/api/{path.lstrip('/')}{q}"
    oh = origin.rstrip("/")
    h = {"Origin": oh, "Referer": oh + "/"}
    if extra_headers:
        h.update(extra_headers)
    async with http.post(url, json=body, headers=h) as r:
        r.raise_for_status()
        return await r.json()


def _normalize_proxy_pool_fragment(proxy: str | None) -> str | None:
    """http(s)://host:port#pool — фрагмент часто id сессии пула; иначе in.php не передаёт его в 2Captcha,
    а curl может — разный exit IP → INVALID_CAPTCHA. Переносим fragment в HTTP Basic user (пустой пароль).
    """
    if not (proxy or "").strip():
        return proxy
    p = urlparse(proxy.strip())
    if not p.hostname or p.scheme not in ("http", "https"):
        return proxy
    if not p.fragment or p.username or p.password:
        return proxy
    port = p.port or (443 if p.scheme == "https" else 80)
    user = quote(p.fragment, safe="")
    new_netloc = f"{user}:@{p.hostname}:{port}"
    return urlunparse((p.scheme, new_netloc, "", "", "", ""))


def _pk910_recaptcha_pageurl_candidates(origin: str) -> list[str]:
    o = origin.rstrip("/")
    fixed = (getattr(config, "SEPOLIA_PK910_RECAPTCHA_PAGEURL", "") or "").strip()
    out: list[str] = []
    if fixed:
        out.append(fixed)
    for u in (f"{o}/#/", f"{o}/"):
        if u not in out:
            out.append(u)
    return out or [f"{o}/"]


_PK910_CAPTCHA_JS = os.path.join(os.path.dirname(__file__), "sepolia_pk910_captcha.js")

# Endpoints that just echo the caller's egress IP. Tried in order; first to answer wins.
_PK910_IP_PROBE_URLS: tuple[str, ...] = (
    "https://api.ipify.org",
    "https://ifconfig.me/ip",
    "https://icanhazip.com",
)


def _mask_proxy_for_log(proxy_url: str | None) -> str:
    if not (proxy_url or "").strip():
        return "<none>"
    p = urlparse(proxy_url.strip())
    if not p.hostname:
        return "<malformed>"
    sid = ""
    if p.username:
        for tok in p.username.split(","):
            low = tok.lower()
            if low.startswith("rs-session-") or low.startswith("session-"):
                sid = tok
                break
    host = f"{p.hostname}:{p.port or ''}".rstrip(":")
    return f"{p.scheme}://{sid + '@' if sid else ''}{host}"


async def _pk910_egress_ip(http: HttpClient) -> str:
    for url in _PK910_IP_PROBE_URLS:
        try:
            async with http.get(url) as r:
                if r.status >= 400:
                    continue
                body = (await r.text()).strip().splitlines()[0].strip()
                if body and len(body) <= 64:
                    return body
        except Exception:  # noqa: BLE001
            continue
    return "?"


async def _pk910_assert_sticky_proxy(http: HttpClient, addr: str) -> str:
    """
    Возвращает egress-IP, если он стабилен между запросами; иначе бросает RuntimeError.

    Без sticky-IP 2Captcha-воркер решает капчу с одного exit-IP, а startSession
    уходит с другого → Google siteverify валит токен как INVALID_CAPTCHA.
    Лучше упасть сразу, чем сжечь 3 платных solve'а и закопать причину.
    """
    ip1 = await _pk910_egress_ip(http)
    ip2 = await _pk910_egress_ip(http)
    if ip1 == "?" or ip2 == "?":
        logger.warning(
            f"[{addr}] pk910: egress-IP probe не отвечает (oба раза `?`); "
            "продолжаем, но если посыпется INVALID_CAPTCHA — проверьте сеть"
        )
        return ip1 if ip1 != "?" else ip2
    if ip1 != ip2:
        raise RuntimeError(
            f"pk910: прокси НЕ sticky — два подряд запроса вышли с разных IP "
            f"({ip1} → {ip2}). В таком режиме pk910 всегда отдаёт INVALID_CAPTCHA "
            f"(2Captcha решает с одного IP, мы submit'им с другого). "
            f"Поставьте этому аккаунту sticky-прокси (для proxywing — username "
            f"`pkg-private2-country-Random,rs-session-XXXX:password`, "
            f"с запятой между `country-...` и `rs-session-...`)."
        )
    return ip1


def _pk910_node_executable() -> str:
    """Path to Node.js. SEPOLIA_PK910_NODE_BIN overrides PATH lookup."""
    env_bin = (os.environ.get("SEPOLIA_PK910_NODE_BIN") or "").strip()
    if env_bin:
        return env_bin
    found = shutil.which("node") or shutil.which("node.exe")
    return found or "node"


async def _pk910_solve_captcha_any(
    http: HttpClient,
    *,
    provider: str,
    page_url: str,
    site_key: str,
    is_invisible: bool,
    proxy: str | None,
    user_agent: str,
) -> str:
    """
    Решает капчу нужного типа (`provider` ∈ {"recaptcha","hcaptcha","turnstile"})
    через выбранный коммерческий сервис (`PK910_CAPTCHA_PROVIDER`).

    pk910 ротирует тип капчи РАНДОМНО в каждом запросе к captchaChallenge.php,
    поэтому solver выбирается динамически по тому, что реально активировал challenge.
    """
    solver_name = (getattr(config, "PK910_CAPTCHA_PROVIDER", "2captcha") or "2captcha").lower()
    enterprise = bool(config.SEPOLIA_PK910_RECAPTCHA_ENTERPRISE) and provider == "recaptcha"

    if solver_name in ("capsolver", "cap"):
        if not (config.CAPSOLVER_API_KEY or "").strip():
            raise RuntimeError(
                "pk910: PK910_CAPTCHA_PROVIDER=capsolver, но CAPSOLVER_API_KEY пуст — "
                "задайте ключ в data/.env или верните PK910_CAPTCHA_PROVIDER=2captcha"
            )
        try:
            async with CapSolver(
                client_key=config.CAPSOLVER_API_KEY,
                base_url=config.CAPSOLVER_BASE_URL,
                poll_interval=config.CAPSOLVER_POLL_INTERVAL,
                max_wait=config.CAPSOLVER_TIMEOUT,
                http_post_retries=config.CAPSOLVER_HTTP_RETRIES,
            ) as solver:
                if provider == "hcaptcha":
                    return await solver.solve_hcaptcha(
                        website_url=page_url,
                        site_key=site_key,
                        is_invisible=is_invisible,
                        proxy_url=proxy,
                        user_agent=user_agent,
                    )
                if provider == "turnstile":
                    return await solver.solve_turnstile(
                        website_url=page_url,
                        site_key=site_key,
                        proxy_url=proxy,
                    )
                return await solver.solve_recaptcha_v2(
                    website_url=page_url,
                    site_key=site_key,
                    is_invisible=is_invisible,
                    enterprise=enterprise,
                    proxy_url=proxy,
                    user_agent=user_agent,
                )
        except CapSolverError as exc:
            # Известные коды, где надо упасть на 2Captcha — CapSolver не умеет данный sitekey.
            # `ERROR_INVALID_TASK_DATA: We don't support this service.` встречается у hCaptcha
            # pk910 (sitekey 89693841-…) — у CapSolver нет signature для этой инсталляции.
            if exc.code == "ERROR_INVALID_TASK_DATA" and (config.TWOCAPTCHA_API_KEY or config.CAPTCHA_API_KEY):
                logger.warning(
                    f"[capsolver] {provider}: {exc.code} — fallback на 2Captcha для этого sitekey"
                )
            else:
                raise RuntimeError(f"pk910 CapSolver {provider}: {exc}") from exc

    # default или fallback: 2captcha
    try:
        if provider == "hcaptcha":
            return await solve_hcaptcha(
                http,
                page_url=page_url,
                site_key=site_key,
                proxy_url=proxy,
            )
        if provider == "turnstile":
            raise RuntimeError(
                "pk910: получили Turnstile-челлендж, но 2Captcha turnstile в этом коде не интегрирован — "
                "переключите PK910_CAPTCHA_PROVIDER=capsolver"
            )
        return await solve_recaptcha_v2(
            http,
            page_url=page_url,
            site_key=site_key,
            invisible=is_invisible,
            enterprise=enterprise,
            proxy_url=proxy,
        )
    except TwoCaptchaError as exc:
        raise RuntimeError(f"pk910 2Captcha {provider}: {exc}") from exc


async def _pk910_probe_verify_info(http: HttpClient, token: str, remoteip: str) -> str:
    """
    Прямой POST в captchaVerify.php — возвращает «info=0xNN» из ответа.

    pk910-сервер на стороне startSession скрывает причину за общим `INVALID_CAPTCHA`,
    но та же captchaVerify.php сама возвращает структурированный код. Используем
    тот же proxy-сеанс что и для submit'а, чтобы проверить ровно один аспект —
    «Google siteverify принял токен или нет?». Токен уже использован стартом сессии,
    поэтому Google вернёт «timeout-or-duplicate», если сам токен был валидным —
    это и есть способ отличить «токен ОК, ушёл в дубликат» от «токен с самого начала плох».
    """
    url = "https://faucets.pk910.de/captcha/captchaVerify.php"
    body = urlencode({"response": token, "remoteip": remoteip, "variant": "session"})
    try:
        r = await http.session.post(
            url, data=body, headers={"Content-Type": "application/x-www-form-urlencoded"}
        )
        raw = r.text
    except Exception as exc:  # noqa: BLE001
        return f"<probe-net-err:{exc!s:.80}>"
    try:
        data = json.loads(raw)
    except Exception:  # noqa: BLE001
        return f"<probe-not-json:{raw[:80]!r}>"
    info = data.get("info") or data.get("error-codes") or "?"
    success = data.get("success")
    return f"success={success!r} info={info!r}"


async def _pk910_fetch_captcha_challenge(
    http: HttpClient, origin: str, *, faucet: str = "sepolia"
) -> dict[str, Any]:
    """Скачивает captchaChallenge.php и через Node-sandbox определяет:
       - `t` (server-issued префикс, заканчивается на `@`);
       - `provider` ∈ {"recaptcha","hcaptcha","turnstile"} — какая капча реально активна;
       - `sitekey` (берётся из render-вызова в obfuscated JS);
       - `is_invisible`.

    pk910 ротирует тип капчи в каждом запросе РАНДОМНО, поэтому одного
    «угадай recaptcha и реши» недостаточно — без совпадения типа+sitekey
    Google/HCaptcha валит siteverify (info='0x05' в captchaVerify.php).
    """
    if not os.path.isfile(_PK910_CAPTCHA_JS):
        raise RuntimeError(f"pk910 captcha helper not found: {_PK910_CAPTCHA_JS}")

    cb = "pkfcb_" + "".join(random.choice(string.ascii_letters + string.digits) for _ in range(12))
    base = "https://faucets.pk910.de/captcha"
    ts = int(time.time() * 1000)
    loader_url = f"{base}/captchaScript.php?faucet={faucet}&cb={cb}"
    challenge_url = f"{base}/captchaChallenge.php?t={ts}&faucet={faucet}"

    async with http.get(loader_url) as r:
        if r.status >= 400:
            raise RuntimeError(f"pk910 captchaScript.php HTTP {r.status}")
        loader_src = await r.text()
    async with http.get(challenge_url) as r:
        if r.status >= 400:
            raise RuntimeError(f"pk910 captchaChallenge.php HTTP {r.status}")
        challenge_src = await r.text()

    payload = json.dumps({"script": loader_src, "challenge": challenge_src, "callbackName": cb})
    node_bin = _pk910_node_executable()
    try:
        proc = await asyncio.create_subprocess_exec(
            node_bin,
            _PK910_CAPTCHA_JS,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
    except FileNotFoundError as exc:
        raise RuntimeError(
            "pk910: Node.js не найден (требуется для извлечения prefix из captchaChallenge.php). "
            "Установите Node.js или задайте SEPOLIA_PK910_NODE_BIN=<путь>."
        ) from exc

    try:
        stdout_b, stderr_b = await asyncio.wait_for(
            proc.communicate(payload.encode("utf-8")), timeout=30.0
        )
    except asyncio.TimeoutError:
        try:
            proc.kill()
        except Exception:  # noqa: BLE001
            pass
        raise RuntimeError("pk910 captcha prefix: Node helper timeout (30s)") from None

    if proc.returncode != 0:
        raise RuntimeError(
            f"pk910 captcha prefix: node exit {proc.returncode}; "
            f"stderr={stderr_b.decode('utf-8', errors='replace')[:300]}"
        )
    out_text = stdout_b.decode("utf-8", errors="replace").strip()
    try:
        res = json.loads(out_text or "{}")
    except json.JSONDecodeError as exc:
        raise RuntimeError(
            f"pk910 captcha prefix: node helper non-JSON stdout: {out_text[:200]!r}"
        ) from exc
    if not res.get("ok"):
        raise RuntimeError(f"pk910 captcha prefix: {str(res.get('error') or '?')[:300]}")
    prefix = str(res.get("prefix") or "")
    provider = str(res.get("provider") or "recaptcha").lower()
    sitekey = str(res.get("sitekey") or "")
    is_invisible = bool(res.get("isInvisible"))
    if not prefix or not prefix.endswith("@"):
        raise RuntimeError(f"pk910 captcha prefix: unexpected shape (len={len(prefix)})")
    if provider not in ("recaptcha", "hcaptcha", "turnstile"):
        raise RuntimeError(f"pk910 captcha: неизвестный провайдер из challenge: {provider!r}")
    if not sitekey:
        # Fallback на статичные значения — у нас они известны для recaptcha/hcaptcha.
        if provider == "recaptcha":
            sitekey = config.SEPOLIA_PK910_RECAPTCHA_SITEKEY.strip()
        elif provider == "hcaptcha":
            sitekey = getattr(config, "SEPOLIA_PK910_HCAPTCHA_SITEKEY", "").strip() or (
                "89693841-2505-4039-8c39-479c9188991f"  # pk910 захардкоженный
            )
        if not sitekey:
            raise RuntimeError(f"pk910 captcha: пустой sitekey для provider={provider}")
    return {
        "prefix": prefix,
        "provider": provider,
        "sitekey": sitekey,
        "is_invisible": is_invisible,
    }


# обратная совместимость — старое имя возвращает только prefix
async def _pk910_fetch_captcha_prefix(http: HttpClient, origin: str, *, faucet: str = "sepolia") -> str:
    info = await _pk910_fetch_captcha_challenge(http, origin, faucet=faucet)
    return str(info["prefix"])


async def sepolia_pk910_prefund_http(ctx: Any) -> None:
    """PoW через /api + wss://…/ws/pow (без браузера)."""
    if not (config.TWOCAPTCHA_API_KEY or "").strip() and not (config.CAPTCHA_API_KEY or "").strip():
        raise RuntimeError("pk910: задайте TWOCAPTCHA_API_KEY или CAPTCHA_API_KEY для 2Captcha")

    skip_wei = int(config.SEPOLIA_PK910_SKIP_NATIVE_WEI)
    if skip_wei > 0:
        bal = await _sepolia_native_balance_wei(ctx)
        if bal >= skip_wei:
            logger.info(
                f"[{ctx.account.address}] pk910: Sepolia баланс {bal} wei ≥ "
                f"SEPOLIA_PK910_SKIP_NATIVE_WEI={skip_wei}, пропуск"
            )
            return

    origin = config.SEPOLIA_PK910_ORIGIN.rstrip("/")
    addr = to_checksum_address(ctx.account.address)
    ua = str(ctx.account.fingerprint.get("user_agent") or "").strip() or (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/122.0.0.0 Safari/537.36"
    )
    proxy_raw = ctx.proxy if (ctx.proxy or "").strip() else None
    proxy = _normalize_proxy_pool_fragment(proxy_raw)
    if proxy_raw and proxy and proxy != proxy_raw:
        logger.info(
            f"[{addr}] pk910: прокси `…#pool` → user `@host` — один и тот же пул для curl и 2Captcha (иначе INVALID_CAPTCHA)"
        )

    imp = pick_impersonate(ua)
    try:
        import certifi
    except ImportError:
        certifi = None  # type: ignore[assignment]

    use_tls_verify = bool(getattr(config, "VERIFY_SSL", True))
    if use_tls_verify:
        ssl_ctx = ssl.create_default_context(cafile=certifi.where() if certifi else None)
    else:
        ssl_ctx = False  # type: ignore[assignment]

    async with HttpClient(impersonate=imp, proxy=proxy, timeout=120.0) as http:
        egress_ip = await _pk910_assert_sticky_proxy(http, addr)
        logger.info(
            f"[{addr}] pk910 egress IP={egress_ip} via {_mask_proxy_for_log(proxy)} "
            "(тот же IP должен использовать 2Captcha-воркер — иначе Google siteverify откажет)"
        )

        cfg = await _api_json_get(
            http, origin, "getFaucetConfig", {"cliver": config.SEPOLIA_PK910_CLIVER}
        )
        mods = (cfg or {}).get("modules") or {}
        pow_mod = mods.get("pow") or {}
        cap_mod = mods.get("captcha") or {}
        pow_params = pow_mod.get("powParams")
        difficulty = int(pow_mod.get("powDifficulty") or 0)
        hr_limit = int(pow_mod.get("powHashrateLimit") or 0)
        if not isinstance(pow_params, dict) or str(pow_params.get("a")) != "argon2":
            raise RuntimeError("pk910: ожидался Argon2 в getFaucetConfig.modules.pow")
        min_claim = int((cfg or {}).get("minClaim") or 0)
        pstr = get_pow_params_str(pow_params, difficulty)
        claim_needs_captcha = bool(cap_mod.get("requiredForClaim"))

        n_cap = int(getattr(config, "SEPOLIA_PK910_START_CAPTCHA_RETRIES", 3))
        page_urls = _pk910_recaptcha_pageurl_candidates(origin)
        sess: Any = None
        for attempt in range(max(1, n_cap)):
            page_url = page_urls[attempt % len(page_urls)]

            # pk910 РОТИРУЕТ тип капчи в каждом запросе к captchaChallenge.php:
            # один и тот же эндпоинт случайно отдаёт reCAPTCHA / hCaptcha
            # (формально и Turnstile в коде есть). Поэтому:
            #   1. Сначала тянем challenge → определяем реальный провайдер + sitekey.
            #   2. Решаем именно ЕГО.
            #   3. Склеиваем с тем же `t`-префиксом и шлём в startSession.
            try:
                ch = await _pk910_fetch_captcha_challenge(http, origin)
            except RuntimeError as exc:
                raise RuntimeError(f"pk910 captcha prefix: {exc}") from exc
            t_prefix = str(ch["prefix"])
            ch_provider = str(ch["provider"])
            ch_sitekey = str(ch["sitekey"])
            ch_invisible = bool(ch.get("is_invisible"))

            logger.info(
                f"[{addr}] pk910 challenge: provider={ch_provider} "
                f"sitekey={ch_sitekey[:12]}…{ch_sitekey[-6:]} "
                f"invisible={ch_invisible} prefix={len(t_prefix)}B"
            )

            cap_response = await _pk910_solve_captcha_any(
                http,
                provider=ch_provider,
                page_url=page_url,
                site_key=ch_sitekey,
                is_invisible=ch_invisible,
                proxy=proxy,
                user_agent=ua,
            )
            captcha_token = t_prefix + cap_response
            logger.info(
                f"[{addr}] pk910 captchaToken built: prefix={len(t_prefix)}B + {ch_provider}_response={len(cap_response)}B"
            )

            sess = await _api_json_post(
                http,
                origin,
                "startSession",
                {"addr": addr, "captchaToken": captcha_token},
                {"cliver": config.SEPOLIA_PK910_CLIVER},
            )
            if str((sess or {}).get("session") or "").strip():
                if attempt > 0 or page_url != page_urls[0]:
                    logger.info(f"[{addr}] pk910 startSession OK (pageurl={page_url[:72]}…)")
                break
            fc = str((sess or {}).get("failedCode") or "")
            if fc == "INVALID_CAPTCHA":
                # Прямо тычем тот же токен в captchaVerify.php, чтобы прочитать `info`-код:
                #   info='0x01'  — пустой response (наш баг сборки токена)
                #   info='0x02'  — response не похож на капчу (не тот solver / повреждение)
                #   info='0x03'  — токен уже использован (startSession первым съел siteverify)
                #   info='0x05'  — siteverify внутри captchaVerify.php сказал «false». На сегодня
                #                  pk910 отдаёт `0x05` практически на любой токен — добавил
                #                  серверный анти-бот (TLS/прокси-классификация поверх Google/HCaptcha
                #                  siteverify). По нашим диагностикам:
                #                    * токены из CapSolver/2Captcha валидны для Google (Google демо
                #                      sitekey → success:true), значит сами решения корректные;
                #                    * `remoteip` в теле captchaVerify ничего не меняет;
                #                    * `t`-префикс не привязан к IP, с которого его выдали.
                #                  Иными словами, дальнейший «retry» бесполезен — pk910 завернул
                #                  весь автоматический трафик.
                probe = await _pk910_probe_verify_info(http, captcha_token, egress_ip)
                logger.warning(
                    f"[{addr}] pk910 startSession INVALID_CAPTCHA "
                    f"(попытка {attempt + 1}/{n_cap}, provider={ch_provider}, "
                    f"pageurl={page_url[:48]}…) — captchaVerify probe: {probe}"
                )
                if "info='0x05'" in probe and attempt + 1 >= max(1, n_cap):
                    logger.error(
                        f"[{addr}] pk910 captchaVerify повторно вернул 0x05 — серверный анти-бот "
                        "pk910 на стороне faucets.pk910.de отвергает решённые токены "
                        "(см. комментарии в sepolia_pk910_http.py около этой строки). "
                        "Реалистичные опции: (1) пропустить шаг, (2) перейти на Playwright-флоу."
                    )
                if attempt + 1 < max(1, n_cap):
                    await asyncio.sleep(1.5)
                    continue
            raise RuntimeError(f"pk910 startSession: {sess}")
        if not str((sess or {}).get("session") or "").strip():
            raise RuntimeError(f"pk910 startSession: нет session после {n_cap} попыток: {sess}")

        session_id = str((sess or {}).get("session") or "").strip()
        start_ts = int((sess or {}).get("start") or int(time.time()))
        sm = (sess or {}).get("modules") or {}
        pow_state = sm.get("pow") or {}
        pre_b64 = pow_state.get("preImage") or pow_state.get("preimage")
        if not pre_b64:
            raise RuntimeError(f"pk910: нет preImage в сессии: {sess}")
        last_nonce = int(pow_state.get("lastNonce", -1))
        try:
            bal_s = str((sess or {}).get("balance") or "0")
            initial_bal = int(bal_s)
        except ValueError:
            initial_bal = 0

    ws_url = f"{_origin_ws_pow_url(origin)}?session={session_id}&cliver={config.SEPOLIA_PK910_CLIVER}"
    max_mine = float(config.SEPOLIA_PK910_MINING_MAX_SEC)
    deadline = time.monotonic() + max_mine
    log_addr = ctx.account.address

    async with _Pk910PowWs(
        ws_url,
        proxy=proxy,
        ssl_ctx=ssl_ctx,
        pow_params=pow_params,
        difficulty=difficulty,
        preimage_b64=str(pre_b64),
        pstr=pstr,
        session_start_ts=start_ts,
        hashrate_limit=hr_limit,
        log_addr=ctx.account.address,
        max_reconnects=int(getattr(config, "SEPOLIA_PK910_WS_MAX_RECONNECTS", 5)),
        send_timeout=float(getattr(config, "SEPOLIA_PK910_WS_SEND_TIMEOUT", 30.0)),
        reconnect_backoff=float(getattr(config, "SEPOLIA_PK910_WS_RECONNECT_BACKOFF", 2.0)),
    ) as ws_inner:
        ws_inner.balance_wei = max(ws_inner.balance_wei, initial_bal)
        await ws_inner.mine_until_balance(min_claim, last_nonce + 1, deadline, log_addr)
        async with HttpClient(impersonate=imp, proxy=proxy, timeout=60.0) as hp:
            for _ in range(25):
                if ws_inner.balance_wei >= min_claim:
                    break
                try:
                    st = await _api_json_get(hp, origin, "getSession", {"session": session_id})
                    b = int(str((st or {}).get("balance") or "0"))
                    ws_inner.balance_wei = max(ws_inner.balance_wei, b)
                except Exception:  # noqa: BLE001
                    pass
                if ws_inner.balance_wei >= min_claim:
                    break
                await asyncio.sleep(1.0)
        if ws_inner.balance_wei < min_claim:
            raise RuntimeError(
                f"pk910: после майнинга баланс {ws_inner.balance_wei} < minClaim {min_claim}"
            )
        # closeSession — best-effort: серверная сторона и так пометит сессию `claimable`,
        # а WS мог отвалиться (proxywing/cf RST) после последнего нужного `foundShare`.
        try:
            await ws_inner.close_pow_session()
        except Exception as exc:  # noqa: BLE001
            logger.debug(
                f"[{ctx.account.address}] pk910 closeSession транспорт упал: {exc!s:.160} "
                "(не критично, переходим к claim — сессия уже на нужном балансе)"
            )

    async with HttpClient(impersonate=imp, proxy=proxy, timeout=120.0) as http2:
        t_claim = time.monotonic() + 120.0
        while time.monotonic() < t_claim:
            st = await _api_json_get(http2, origin, "getSessionStatus", {"session": session_id})
            if (st or {}).get("status") == "claimable":
                break
            if (st or {}).get("status") == "failed":
                raise RuntimeError(f"pk910 сессия failed: {st}")
            await asyncio.sleep(2.0)
        else:
            raise TimeoutError("pk910: статус claimable не достигнут за 120s")

        claim_body: dict[str, Any] = {"session": session_id}
        if claim_needs_captcha:
            hsk = (config.SEPOLIA_PK910_HCAPTCHA_SITEKEY or "").strip()
            if not hsk:
                raise RuntimeError(
                    "pk910: кран требует hCaptcha на claim — задайте SEPOLIA_PK910_HCAPTCHA_SITEKEY"
                )
            try:
                ht = await solve_hcaptcha(
                    http2,
                    page_url=origin + "/claim/",
                    site_key=hsk,
                    proxy_url=proxy,
                )
            except TwoCaptchaError as exc:
                raise RuntimeError(f"pk910 2Captcha hCaptcha: {exc}") from exc
            claim_body["captchaToken"] = ht

        cr = await _api_json_post(http2, origin, "claimReward", claim_body)
        if (cr or {}).get("failedCode"):
            raise RuntimeError(f"pk910 claimReward: {cr}")

        t_done = time.monotonic() + 600.0
        while time.monotonic() < t_done:
            st2 = await _api_json_get(
                http2, origin, "getSessionStatus", {"session": session_id}
            )
            cs = (st2 or {}).get("claimStatus") or ""
            if str(cs).lower() in ("confirmed", "failed"):
                logger.info(f"[{log_addr}] pk910 claim: {cs} tx={(st2 or {}).get('claimHash')}")
                return
            await asyncio.sleep(3.0)
        logger.info(f"[{log_addr}] pk910: claim отправлен — статус см. getSessionStatus")
