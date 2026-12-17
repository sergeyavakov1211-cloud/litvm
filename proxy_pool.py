"""
Пул прокси с поддержкой ротации.

Различает два типа:

  ROTATING — у провайдера один URL вида "gate.provider.com:8000",
             при каждом новом TCP-коннекте пользователь получает новый IP.
             Сюда же относятся URL с параметром session-* (sticky-сессии,
             которые мы целенаправленно меняем).

  STATIC   — конкретный фиксированный IP. Ротация = переключение на
             следующий прокси в списке.

Распознаются провайдеры:
  Bright Data       — brd.superproxy.io / zproxy.lum-superproxy.io
  Smartproxy        — gate.smartproxy.com / *.smartproxy.com
  Oxylabs           — pr.oxylabs.io / dc.oxylabs.io
  IPRoyal           — geo.iproyal.com / *.iproyal.com
  ProxyEmpire       — *.proxyempire.io
  Soax              — proxy.soax.com
  RayoByte          — *.rayobyte.com
  NetNut            — *.netnut.io
  и любые URL с маркерами: rotating, rotate, gate, changeproxy
  (НЕ считаем rotating по «session-/sticky» в user — так часто выглядят
   резидентские выделенные линии; настоящий sticky-пул помечайте [ROTATING].)

Можно классифицировать вручную в data/proxies.txt:
    [ROTATING] http://user:pass@host:port
    [STATIC]   http://user:pass@host:port

Поддержка региона:
  В URL некоторых провайдеров регион зашит в username:
    user-country-rs-...   (Smartproxy, IPRoyal, Soax)
    -country-RS-          (Bright Data)
    customer-XXX_country-rs (Oxylabs)
  Парсер вытаскивает ISO-код страны и кладёт в Proxy.region.
"""

from __future__ import annotations

import asyncio
import hashlib
import random
import re
from dataclasses import dataclass, field
from typing import Iterable
from urllib.parse import urlparse, urlunparse


# ---------------------------------------------------------------------------
# Распознавание
# ---------------------------------------------------------------------------

ROTATING_HOST_MARKERS = (
    "brd.superproxy.io",
    "zproxy.lum-superproxy.io",
    "gate.smartproxy.com",
    "smartproxy.com",
    "pr.oxylabs.io",
    "dc.oxylabs.io",
    "geo.iproyal.com",
    "iproyal.com",
    "proxyempire.io",
    "proxy.soax.com",
    "soax.com",
    "rayobyte.com",
    "netnut.io",
    "rotating-residential",
    "changeproxy",
    "change-ip",
    "changeip",
)

# Без sticky/session_*: иначе резидент «одна строка — один IP» помечается как rotating.
ROTATING_KEYWORDS = ("rotating", "rotate", "gate", "changeproxy")

# регион в username — в разных форматах.
# Используем (?![a-z]) вместо \b, потому что _ относится к \w.
_REGION_PATTERNS = (
    re.compile(r"-country-([a-z]{2})(?![a-z])", re.I),     # bright-data, smartproxy
    re.compile(r"_country-([a-z]{2})(?![a-z])", re.I),     # iproyal
    re.compile(r"-cc-([a-z]{2})(?![a-z])", re.I),          # oxylabs
    re.compile(r"country[=:_-]([a-z]{2})(?![a-z])", re.I), # generic fallback
)

EXPLICIT_TAG_RE = re.compile(r"^\s*\[(ROTATING|STATIC)\]\s*", re.I)


# ---------------------------------------------------------------------------
# Модель
# ---------------------------------------------------------------------------


ROTATING = "rotating"
STATIC = "static"


@dataclass
class Proxy:
    url: str                         # http(s)://user:pass@host:port или socks5://...
    type: str = STATIC               # ROTATING | STATIC
    region: str | None = None        # ISO-2: "RS", "US", ...
    rotation_url: str | None = None  # необяз.: HTTP-эндпоинт ротации провайдера
    label: str | None = None         # для логов

    # внутренний стейт
    _bad_until: float = field(default=0.0, repr=False)

    @property
    def is_rotating(self) -> bool:
        return self.type == ROTATING


# ---------------------------------------------------------------------------
# Классификация
# ---------------------------------------------------------------------------


def detect_region(url: str) -> str | None:
    """Пытаемся вытащить ISO-2 код региона из user:pass."""
    parsed = urlparse(url)
    user = parsed.username or ""
    for pat in _REGION_PATTERNS:
        m = pat.search(user)
        if m:
            return m.group(1).upper()
    return None


def detect_type(url: str) -> str:
    """Эвристически определяет ROTATING vs STATIC."""
    low = url.lower()
    if any(k in low for k in ROTATING_KEYWORDS):
        return ROTATING
    parsed = urlparse(low)
    host = parsed.hostname or ""
    user = parsed.username or ""
    if any(m in host for m in ROTATING_HOST_MARKERS):
        return ROTATING
    if any(m in user for m in ROTATING_KEYWORDS):
        return ROTATING
    return STATIC


def _normalize_no_scheme(s: str) -> str:
    """
    Превращает строки без схемы в http://...
        host:port                    -> http://host:port
        user:pass@host:port          -> http://user:pass@host:port
        host:port:user:pass          -> http://user:pass@host:port
    """
    if "://" in s:
        return s
    if "@" in s:
        return "http://" + s
    parts = s.split(":")
    if len(parts) == 4:
        host, port, user, pwd = parts
        return f"http://{user}:{pwd}@{host}:{port}"
    if len(parts) == 2:
        return "http://" + s
    # неизвестный формат — пусть urlparse потом ругнётся
    return "http://" + s


_ROTATION_SPLIT = re.compile(r"\s*\|\|\s*")


def parse_proxy_line(line: str) -> Proxy | None:
    """
    Принимает строку вида:
        [ROTATING] http://user-country-rs-session-abc:pass@gate.smartproxy.com:7000
        http://user:pass@1.2.3.4:8080 || https://api.provider.com/rotate   # URL смены IP (GET)
        host:port:user:pass
    """
    s = line.strip()
    if not s or s.startswith("#"):
        return None

    rotation_url: str | None = None
    mrot = _ROTATION_SPLIT.search(s)
    if mrot:
        left = s[: mrot.start()].strip()
        right = s[mrot.end() :].strip()
        if left and right:
            s = left
            rotation_url = right

    explicit = None
    m = EXPLICIT_TAG_RE.match(s)
    if m:
        explicit = m.group(1).upper()
        s = EXPLICIT_TAG_RE.sub("", s)

    s = _normalize_no_scheme(s)

    ptype = explicit.lower() if explicit else detect_type(s)
    region = detect_region(s)

    return Proxy(
        url=s,
        type=ptype,
        region=region,
        rotation_url=rotation_url,
        label=_short_label(s),
    )


def _short_label(url: str) -> str:
    """
    host:port + короткий тег по username — в логе видно смену строки пула,
    даже если hostname один (например два разных логина на quality.proxywing.com:8888).
    """
    p = urlparse(url)
    hp = f"{p.scheme}://{p.hostname}:{p.port or '-'}"
    user = (p.username or "").strip()
    if not user:
        return hp
    tag = hashlib.sha1(user.encode()).hexdigest()[:6]
    return f"{hp}#{tag}"


# ---------------------------------------------------------------------------
# Ротация для одного rotating-прокси
# ---------------------------------------------------------------------------
#
# Стратегия ротации:
#   1. Если задан rotation_url — дёргаем его (кое-где есть специальные эндпоинты).
#   2. Иначе для провайдеров со sticky-сессиями типа Smartproxy/IPRoyal —
#      перегенерируем session-XXX в username, чтобы шлюз выдал новый IP.
#   3. Иначе просто разрываем соединения (gate провайдера сам выдаст новый IP
#      при следующем коннекте). Это покрывается тем, что worker.py создаёт
#      новую сессию после ротации.


_SESSION_RE = re.compile(r"(session[-_])([A-Za-z0-9]+)")


def rotate_session_in_url(url: str) -> str:
    """Меняет session-XXX на session-YYYY (для sticky-сессий)."""
    new = "%08x" % random.getrandbits(32)
    if _SESSION_RE.search(url):
        # \g<1> — явная ссылка на группу, чтобы цифры в `new` не съели номер
        return _SESSION_RE.sub(rf"\g<1>{new}", url, count=1)
    return url


async def trigger_rotation(proxy: Proxy, session=None) -> None:
    """
    Запускает ротацию IP у rotating-прокси.

    Если задан rotation_url — делает GET (changeproxy / API провайдера).
    Иначе перегенерируем session-* в URL (если был).
    """
    if proxy.type != ROTATING:
        return

    if proxy.rotation_url:
        try:
            import aiohttp

            timeout = aiohttp.ClientTimeout(total=15)
            if session is not None:
                async with session.get(proxy.rotation_url, timeout=timeout) as r:
                    await r.read()
            else:
                async with aiohttp.ClientSession(timeout=timeout) as s:
                    async with s.get(proxy.rotation_url) as r:
                        await r.read()
        except Exception:
            pass

    if proxy.rotation_url:
        return

    # перегенерируем sticky-session, если есть
    new_url = rotate_session_in_url(proxy.url)
    if new_url != proxy.url:
        proxy.url = new_url


# ---------------------------------------------------------------------------
# Пул
# ---------------------------------------------------------------------------


class ProxyPool:
    """
    Список прокси + выбор следующего по политике.

    Используется для ситуации, когда у аккаунта прокси умер или забанен,
    и нужно выдать ему другой. У rotating-прокси при ошибке мы дёрнем
    rotate(), у static — переключим на следующий static в пуле.
    """

    def __init__(self, proxies: Iterable[Proxy]):
        self._all: list[Proxy] = list(proxies)
        self._lock = asyncio.Lock()
        self._idx = 0

    @property
    def total(self) -> int:
        return len(self._all)

    @property
    def rotating(self) -> list[Proxy]:
        return [p for p in self._all if p.is_rotating]

    @property
    def static(self) -> list[Proxy]:
        return [p for p in self._all if not p.is_rotating]

    async def next_static(self) -> Proxy | None:
        """Возвращает следующий рабочий static-прокси по кругу."""
        async with self._lock:
            statics = [p for p in self._all if not p.is_rotating]
            if not statics:
                return None
            self._idx = (self._idx + 1) % len(statics)
            return statics[self._idx]

    async def random_for_region(self, region: str | None) -> Proxy | None:
        """Случайный прокси, желательно того же региона."""
        if not self._all:
            return None
        if region:
            same = [p for p in self._all if p.region == region]
            if same:
                return random.choice(same)
        return random.choice(self._all)

    async def pick_static_alternate(self, current: Proxy) -> Proxy | None:
        """
        Для STATIC при сбое: предпочесть прокси с другим hostname (другой шлюз),
        иначе — другую строку пула (другие креды на том же host).
        Если в пуле только одна строка — None.
        """
        async with self._lock:
            statics = [p for p in self._all if not p.is_rotating]
            if len(statics) <= 1:
                return None

            cur_host = (urlparse(current.url).hostname or "").lower()
            want_reg = (current.region or "").upper() or None

            def prefer_region(cands: list[Proxy]) -> list[Proxy]:
                if not want_reg or not cands:
                    return cands
                reg_m = [p for p in cands if (p.region or "").upper() == want_reg]
                return reg_m if reg_m else cands

            if cur_host:
                diff_host = [
                    p
                    for p in statics
                    if (urlparse(p.url).hostname or "").lower() != cur_host
                ]
                pick_from = prefer_region(diff_host)
                if pick_from:
                    return random.choice(pick_from)

            diff_url = [p for p in statics if p.url != current.url]
            pick_from = prefer_region(diff_url)
            if pick_from:
                return random.choice(pick_from)
            return None

    def by_url(self, url: str) -> Proxy | None:
        for p in self._all:
            if p.url == url:
                return p
        return None


# ---------------------------------------------------------------------------
# Загрузка из файла
# ---------------------------------------------------------------------------


def load_pool_from_lines(lines: Iterable[str]) -> ProxyPool:
    proxies: list[Proxy] = []
    for raw in lines:
        p = parse_proxy_line(raw)
        if p is not None:
            proxies.append(p)
    return ProxyPool(proxies)
