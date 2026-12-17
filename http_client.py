"""
HTTP-клиент на curl_cffi.

curl_cffi имитирует TLS-fingerprint реального Chrome/Firefox/Safari, что
позволяет проходить Cloudflare/Vercel/DataDome challenge'и, на которых
обычный python-aiohttp заваливается даже с правильным User-Agent.

API сделан минимально-совместимым с aiohttp.ClientSession:
    async with HttpClient(proxy=..., impersonate="chrome") as cli:
        async with cli.get(url, headers={...}) as r:
            r.raise_for_status()
            data = await r.json()
            text = await r.text()

Поддержка прокси:
    http://user:pass@host:port
    https://user:pass@host:port
    socks5://user:pass@host:port

curl_cffi сам прекрасно работает с http/https/socks5, дополнительные
коннекторы не нужны.
"""

from __future__ import annotations

import json as _json
import random
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator

from curl_cffi import CurlHttpVersion
from curl_cffi.requests import AsyncSession, Response


def _is_curl_http2_framing_error(exc: BaseException) -> bool:
    msg = str(exc).lower()
    return "curl: (16)" in msg or ("http2" in msg and "framing" in msg)


def _resolve_verify(verify: bool | str) -> bool | str:
    """При verify=True подставляем certifi — иначе на Windows часто curl: (60)."""
    if verify is True:
        try:
            import certifi

            return certifi.where()
        except Exception:
            return True
    return verify


# Возможные impersonate-профили curl_cffi (актуальные для 0.7.x).
# Имя выбираем под реальный UA, чтобы TLS и UA были консистентны.
_CHROME_PROFILES = ("chrome120", "chrome119", "chrome116", "chrome110")
_FIREFOX_PROFILES = ("firefox133", "firefox120")
_SAFARI_PROFILES = ("safari17_0", "safari15_5")


def pick_impersonate(user_agent: str) -> str:
    """Выбирает curl_cffi-профиль, согласующийся с UA."""
    ua = user_agent.lower()
    if "firefox" in ua:
        return random.choice(_FIREFOX_PROFILES)
    if "safari" in ua and "chrome" not in ua:
        return random.choice(_SAFARI_PROFILES)
    return random.choice(_CHROME_PROFILES)


# ---------------------------------------------------------------------------
# Обёртка ответа: даёт async-методы text/json/read и raise_for_status
# ---------------------------------------------------------------------------


class _ResponseProxy:
    def __init__(self, resp: Response):
        self._r = resp

    @property
    def status(self) -> int:
        return self._r.status_code

    @property
    def headers(self):
        return self._r.headers

    @property
    def url(self) -> str:
        return str(self._r.url)

    def raise_for_status(self) -> None:
        if 400 <= self._r.status_code < 600:
            raise HttpStatusError(self._r.status_code, self._r.reason or "", str(self._r.url))

    async def text(self) -> str:
        # curl_cffi response уже синхронный; возвращаем content как есть
        return self._r.text

    async def json(self) -> Any:
        try:
            return self._r.json()
        except Exception:
            return _json.loads(self._r.text)

    async def read(self) -> bytes:
        return self._r.content


class HttpStatusError(Exception):
    def __init__(self, status: int, message: str, url: str):
        super().__init__(f"HTTP {status} {message} on {url}")
        self.status = status
        self.message = message
        self.url = url


# ---------------------------------------------------------------------------
# Клиент
# ---------------------------------------------------------------------------


class HttpClient:
    """
    Тонкая обёртка над curl_cffi.requests.AsyncSession.

    impersonate — TLS-профиль (см. pick_impersonate).
    proxy — единая строка для http/https/socks5.
    timeout — секунды.
    """

    def __init__(
        self,
        impersonate: str = "chrome120",
        proxy: str | None = None,
        timeout: float = 60.0,
        verify: bool = True,
    ):
        self._impersonate = impersonate
        self._proxy = proxy
        self._timeout = timeout
        self._verify = verify
        self._session: AsyncSession | None = None

    async def __aenter__(self) -> "HttpClient":
        # curl_cffi принимает proxy как dict или строку.
        proxies = {"http": self._proxy, "https": self._proxy} if self._proxy else None
        self._session = AsyncSession(
            impersonate=self._impersonate,
            proxies=proxies,
            timeout=self._timeout,
            verify=_resolve_verify(self._verify),
        )
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        if self._session is not None:
            try:
                await self._session.close()
            except Exception:
                pass
            self._session = None

    @property
    def session(self) -> AsyncSession:
        assert self._session is not None, "HttpClient использован вне `async with`"
        return self._session

    # -------------------------------------------------------- запросы

    @asynccontextmanager
    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        params: dict | None = None,
        data: Any = None,
        json: Any = None,
    ) -> AsyncIterator[_ResponseProxy]:
        # Уберём Accept-Encoding — curl_cffi сам выставляет нужный набор
        # вместе с TLS-профилем. Иначе fingerprint ломается.
        h = dict(headers or {})
        h.pop("Accept-Encoding", None)
        h.pop("accept-encoding", None)

        try:
            resp: Response = await self.session.request(
                method=method,
                url=url,
                headers=h,
                params=params,
                data=data,
                json=json,
            )
        except Exception as exc:
            if not _is_curl_http2_framing_error(exc):
                raise
            resp = await self.session.request(
                method=method,
                url=url,
                headers=h,
                params=params,
                data=data,
                json=json,
                http_version=CurlHttpVersion.V1_1,
            )
        try:
            yield _ResponseProxy(resp)
        finally:
            # curl_cffi.Response не требует close, но на всякий случай:
            try:
                resp.close()
            except Exception:
                pass

    def get(self, url: str, **kw):
        return self.request("GET", url, **kw)

    def head(self, url: str, **kw):
        return self.request("HEAD", url, **kw)

    def post(self, url: str, **kw):
        return self.request("POST", url, **kw)

    def put(self, url: str, **kw):
        return self.request("PUT", url, **kw)

    def delete(self, url: str, **kw):
        return self.request("DELETE", url, **kw)
