"""
Клиент 2Captcha (classic API: in.php / res.php).

Поддержка:
  - reCAPTCHA v2 (method=userrecaptcha)
  - reCAPTCHA v2 invisible (invisible=1)
  - reCAPTCHA v2 Enterprise (enterprise=1)
  - hCaptcha (method=hcaptcha)

Ключ: TWOCAPTCHA_API_KEY или CAPTCHA_API_KEY (см. config).
База: CAPTCHA_PROVIDER_URL (по умолчанию https://2captcha.com).
Запросы in.php/res.php по умолчанию идут без HTTP-прокси аккаунта (отдельный HttpClient), т.к. через
тот же curl-прокси крана 2Captcha часто отвечает ERROR_KEY_DOES_NOT_EXIST; IP воркера передаётся
в параметрах proxy/proxytype задания.

Документация: https://2captcha.com/2captcha-api
"""

from __future__ import annotations

import asyncio
import json
import random
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator
from urllib.parse import quote, urlparse

from loguru import logger

import config
from http_client import HttpClient


def _normalize_api_key(raw: str | None) -> str:
    """Убирает BOM/обрамляющие кавычки из .env."""
    s = (raw or "").strip().lstrip("\ufeff")
    if len(s) >= 2 and s[0] == s[-1] and s[0] in "\"'":
        s = s[1:-1].strip()
    return s


@asynccontextmanager
async def _api_client_for_solver(
    user_http: HttpClient, *, direct: bool = True
) -> AsyncIterator[HttpClient]:
    """
    in.php / res.php без HTTP-прокси аккаунта: через тот же curl-прокси запрос часто ломается
    (2Captcha отвечает ERROR_KEY_DOES_NOT_EXIST). IP для решения капчи передаётся отдельно
    полями proxy / proxytype в параметрах in.php.
    """
    proxy = getattr(user_http, "_proxy", None)
    if direct and proxy:
        logger.debug("[2captcha] API in.php/res.php — без прокси аккаунта (worker IP в параметрах задания)")
        inner = HttpClient(
            impersonate=getattr(user_http, "_impersonate", "chrome120"),
            proxy=None,
            timeout=float(getattr(user_http, "_timeout", 60.0)),
            verify=bool(getattr(user_http, "_verify", True)),
        )
        async with inner as h:
            yield h
    else:
        yield user_http


class TwoCaptchaError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


# RFC 3986 sub-delims, allowed unencoded in userinfo. Residential providers
# (proxywing, Bright Data, Oxylabs, IPRoyal…) put config tokens — country code,
# session id — into the *username* separated by these characters, so quoting
# them as %XX makes the proxy reject the auth and the 2Captcha worker silently
# falls back to its own IP. Only `:` and `@` (and `%` to keep idempotency) must
# stay percent-encoded so 2Captcha can parse "login:password@host:port".
_TWO_CAPTCHA_USERINFO_SAFE = "!$&'()*+,;=-._~"


def _two_captcha_proxy_params(proxy_url: str | None) -> dict[str, Any]:
    """Параметры proxy / proxytype для in.php (опционально)."""
    if not (proxy_url or "").strip():
        return {}
    p = urlparse(proxy_url.strip())
    if not p.hostname:
        return {}
    auth = ""
    if p.username or p.password:
        user = quote(p.username or "", safe=_TWO_CAPTCHA_USERINFO_SAFE)
        pw = quote(p.password or "", safe=_TWO_CAPTCHA_USERINFO_SAFE)
        auth = f"{user}:{pw}@"
    port = p.port or (443 if (p.scheme or "http").lower() == "https" else 80)
    host = p.hostname
    proxy_line = f"{auth}{host}:{port}"
    low = (p.scheme or "http").lower()
    if low == "socks5":
        ptype = "SOCKS5"
    elif low == "socks4":
        ptype = "SOCKS4"
    elif low == "https":
        ptype = "HTTPS"
    else:
        ptype = "HTTP"
    return {"proxy": proxy_line, "proxytype": ptype}


async def _in_create(http: HttpClient, params: dict[str, Any], base: str) -> str:
    url = f"{base.rstrip('/')}/in.php"
    n = max(1, int(getattr(config, "CAPTCHA_HTTP_RETRIES", 5)))
    b = float(getattr(config, "CAPTCHA_HTTP_BACKOFF_SEC", 2.0))
    text = ""
    status = 0
    for attempt in range(n):
        try:
            async with http.get(url, params=params) as r:
                text = await r.text()
                status = r.status
        except Exception as exc:  # noqa: BLE001
            logger.warning(f"[2captcha] in.php сеть ({attempt + 1}/{n}): {exc!s:.200}")
            if attempt + 1 >= n:
                raise TwoCaptchaError("NET", str(exc)[:400]) from exc
            await asyncio.sleep(min(25.0, b * (2**attempt) + random.uniform(0, 0.5)))
            continue
        if status in (408, 429) or status >= 500:
            logger.warning(
                f"[2captcha] in.php HTTP {status} ({attempt + 1}/{n}), тело: {text[:120]!r}…"
            )
            if attempt + 1 >= n:
                raise TwoCaptchaError("HTTP", f"{status}: {text[:400]}")
            await asyncio.sleep(min(25.0, b * (2**attempt) + random.uniform(0, 0.5)))
            continue
        if status >= 400:
            raise TwoCaptchaError("HTTP", f"{status}: {text[:400]}")
        break
    try:
        data = json.loads(text)
    except Exception:
        raise TwoCaptchaError("BAD_JSON", text[:400]) from None
    if int(data.get("status", 0)) != 1:
        code = str(data.get("request") or "ERROR")
        msg = str(data.get("error_text") or data.get("request") or text)[:400]
        if code == "ERROR_KEY_DOES_NOT_EXIST":
            msg += (
                " | Проверьте TWOCAPTCHA_API_KEY (или CAPTCHA_API_KEY) в data/.env "
                "и CAPTCHA_PROVIDER_URL (2captcha.com / rucaptcha.com и т.д.). "
                "Запросы к API 2Captcha идут без HTTP-прокси аккаунта; IP воркера — в proxy/proxytype."
            )
        raise TwoCaptchaError(code, msg)
    tid = str(data.get("request") or "").strip()
    if not tid:
        raise TwoCaptchaError("NO_ID", str(data)[:400])
    return tid


async def _res_poll(
    http: HttpClient,
    *,
    api_key: str,
    task_id: str,
    base: str,
    poll_interval: float,
    max_wait: float,
) -> str:
    url = f"{base.rstrip('/')}/res.php"
    deadline = asyncio.get_event_loop().time() + max_wait
    last = ""
    while asyncio.get_event_loop().time() < deadline:
        await asyncio.sleep(poll_interval + random.uniform(0, 0.35))
        params = {"key": api_key, "action": "get", "id": task_id, "json": 1}
        text = ""
        status = 0
        nr = max(1, min(8, int(getattr(config, "CAPTCHA_HTTP_RETRIES", 5))))
        br = float(getattr(config, "CAPTCHA_HTTP_BACKOFF_SEC", 2.0))
        for rtry in range(nr):
            try:
                async with http.get(url, params=params) as r:
                    text = await r.text()
                    status = r.status
            except Exception as exc:  # noqa: BLE001
                if rtry + 1 >= nr:
                    last = str(exc)[:200]
                    break
                await asyncio.sleep(min(15.0, br * (2**rtry)))
                continue
            if status in (408, 429) or status >= 500:
                if rtry + 1 >= nr:
                    last = f"HTTP {status}"
                    break
                await asyncio.sleep(min(15.0, br * (2**rtry)))
                continue
            if status >= 400:
                raise TwoCaptchaError("HTTP", f"res.php {status}: {text[:400]}")
            break
        try:
            data = json.loads(text)
        except Exception:
            last = text[:200]
            continue
        if int(data.get("status", 0)) == 1:
            sol = str(data.get("request") or "").strip()
            if sol:
                return sol
        req = str(data.get("request") or "")
        last = req
        if req and req != "CAPCHA_NOT_READY":
            raise TwoCaptchaError(req, str(data.get("error_text") or req)[:400])
    raise TwoCaptchaError("TIMEOUT", f"waited {max_wait}s, last={last}")


async def solve_recaptcha_v2(
    http: HttpClient,
    *,
    page_url: str,
    site_key: str,
    invisible: bool = False,
    enterprise: bool = False,
    proxy_url: str | None = None,
    api_key: str | None = None,
    base_url: str | None = None,
    poll_interval: float | None = None,
    max_wait: float | None = None,
    direct_api: bool = True,
) -> str:
    """Возвращает g-recaptcha-response (токен для вставки в форму).

    direct_api: in.php/res.php без curl-прокси аккаунта (иначе через резидентный прокси
    часто ERROR_KEY_DOES_NOT_EXIST). IP воркера — в proxy/proxytype внутри задания.
    """
    key = _normalize_api_key(api_key or config.TWOCAPTCHA_API_KEY)
    if not key:
        raise TwoCaptchaError("NO_KEY", "TWOCAPTCHA_API_KEY / CAPTCHA_API_KEY пуст")
    base = (base_url or config.CAPTCHA_PROVIDER_URL).rstrip("/")
    poll = float(poll_interval if poll_interval is not None else config.CAPTCHA_POLL_INTERVAL)
    wait = float(max_wait if max_wait is not None else config.CAPTCHA_TIMEOUT)

    params: dict[str, Any] = {
        "key": key,
        "method": "userrecaptcha",
        "googlekey": site_key,
        "pageurl": page_url,
        "json": 1,
    }
    if invisible:
        params["invisible"] = 1
    if enterprise:
        params["enterprise"] = 1
    params.update(_two_captcha_proxy_params(proxy_url))

    logger.info(f"[2captcha] userrecaptcha → {page_url[:80]}…")
    async with _api_client_for_solver(http, direct=direct_api) as api:
        tid = await _in_create(api, params, base)
        logger.info(f"[2captcha] recaptcha taskId={tid}, polling…")
        token = await _res_poll(
            api, api_key=key, task_id=tid, base=base, poll_interval=poll, max_wait=wait
        )
    logger.success("[2captcha] reCAPTCHA v2 solved")
    return token


async def solve_hcaptcha(
    http: HttpClient,
    *,
    page_url: str,
    site_key: str,
    proxy_url: str | None = None,
    api_key: str | None = None,
    base_url: str | None = None,
    poll_interval: float | None = None,
    max_wait: float | None = None,
    direct_api: bool = True,
) -> str:
    """Возвращает токен hCaptcha (для textarea / callback). См. direct_api в solve_recaptcha_v2."""
    key = _normalize_api_key(api_key or config.TWOCAPTCHA_API_KEY)
    if not key:
        raise TwoCaptchaError("NO_KEY", "TWOCAPTCHA_API_KEY / CAPTCHA_API_KEY пуст")
    base = (base_url or config.CAPTCHA_PROVIDER_URL).rstrip("/")
    poll = float(poll_interval if poll_interval is not None else config.CAPTCHA_POLL_INTERVAL)
    wait = float(max_wait if max_wait is not None else config.CAPTCHA_TIMEOUT)

    params: dict[str, Any] = {
        "key": key,
        "method": "hcaptcha",
        "sitekey": site_key,
        "pageurl": page_url,
        "json": 1,
    }
    params.update(_two_captcha_proxy_params(proxy_url))

    logger.info(f"[2captcha] hcaptcha → {page_url[:80]}…")
    async with _api_client_for_solver(http, direct=direct_api) as api:
        tid = await _in_create(api, params, base)
        logger.info(f"[2captcha] hcaptcha taskId={tid}, polling…")
        token = await _res_poll(
            api, api_key=key, task_id=tid, base=base, poll_interval=poll, max_wait=wait
        )
    logger.success("[2captcha] hCaptcha solved")
    return token
