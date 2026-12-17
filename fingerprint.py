"""
Генерация уникального «отпечатка» для каждого аккаунта.

Поскольку трафик идёт через aiohttp (а не реальный браузер), нам нужны прежде всего
правдоподобные HTTP-заголовки: User-Agent, Accept-Language, sec-ch-ua и т.п.
Поля viewport/platform/webgl всё равно сохраняем — пригодится, если в будущем
переключитесь на playwright (там есть `page.add_init_script` для подмены WebGL/Canvas).

Поддерживаются регион-зависимые отпечатки:
    generate("RS")   — Сербия (Accept-Language sr-RS, таймзона Europe/Belgrade)
    generate("US")   — США
    generate("RU")   — Россия
    generate(None)   — глобальный mix (как было)
"""

from __future__ import annotations

import random
from typing import Any

try:
    from fake_useragent import UserAgent
    _UA = UserAgent(browsers=["Chrome", "Edge", "Firefox"], os=["Windows", "Mac OS X"])
except Exception:
    _UA = None


# Основные «реалистичные» комбинации платформа + sec-ch-ua-platform
_PLATFORMS = [
    ("Win32", '"Windows"'),
    ("MacIntel", '"macOS"'),
    ("Linux x86_64", '"Linux"'),
]

_VIEWPORTS = [
    (1920, 1080), (1536, 864), (1440, 900), (1366, 768),
    (1680, 1050), (2560, 1440), (1600, 900),
]

# WebGL vendors/renderers — пригодятся при переезде на playwright
_WEBGL = [
    ("Google Inc. (NVIDIA)", "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)"),
    ("Google Inc. (Intel)", "ANGLE (Intel, Intel(R) UHD Graphics 630 Direct3D11 vs_5_0 ps_5_0, D3D11)"),
    ("Google Inc. (AMD)", "ANGLE (AMD, AMD Radeon RX 6600 Direct3D11 vs_5_0 ps_5_0, D3D11)"),
    ("Apple Inc.", "Apple GPU"),
]


# ---------------------------------------------------------------------------
# Регион-зависимые наборы
# ---------------------------------------------------------------------------
# Каждый профиль:
#   languages — варианты Accept-Language
#   timezone  — варианты IANA timezone
#   locales   — для navigator.language (на будущее, для playwright)


_REGION_PROFILES: dict[str, dict[str, list[str]]] = {
    "RS": {
        # сербский (латиница) первым, кириллица альтернативой, английский запасным
        "languages": [
            "sr-RS,sr;q=0.9,en-US;q=0.8,en;q=0.7",
            "sr-Latn-RS,sr-Latn;q=0.9,sr;q=0.8,en;q=0.6",
            "sr-RS,sr;q=0.9,bs;q=0.7,hr;q=0.6,en;q=0.5",
            "sr,en-US;q=0.9,en;q=0.8",
        ],
        "timezone": ["Europe/Belgrade"],
        "locales": ["sr-RS", "sr-Latn-RS"],
    },
    "RU": {
        "languages": [
            "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7",
            "ru,en;q=0.9",
        ],
        "timezone": ["Europe/Moscow"],
        "locales": ["ru-RU"],
    },
    "US": {
        "languages": [
            "en-US,en;q=0.9",
            "en-US,en;q=0.9,es;q=0.8",
        ],
        "timezone": ["America/New_York", "America/Chicago", "America/Los_Angeles"],
        "locales": ["en-US"],
    },
    "DE": {
        "languages": [
            "de-DE,de;q=0.9,en-US;q=0.8,en;q=0.7",
            "de,en;q=0.9",
        ],
        "timezone": ["Europe/Berlin"],
        "locales": ["de-DE"],
    },
    "GB": {
        "languages": ["en-GB,en;q=0.9", "en-GB,en-US;q=0.9,en;q=0.8"],
        "timezone": ["Europe/London"],
        "locales": ["en-GB"],
    },
    # глобальный mix
    "ANY": {
        "languages": [
            "en-US,en;q=0.9",
            "ru,en;q=0.9",
            "en-GB,en;q=0.9",
            "de-DE,de;q=0.9,en;q=0.8",
            "fr-FR,fr;q=0.9,en;q=0.8",
        ],
        "timezone": [
            "Europe/Moscow", "Europe/Berlin", "Europe/London",
            "America/New_York", "America/Los_Angeles", "Asia/Singapore",
        ],
        "locales": ["en-US", "ru-RU", "de-DE", "fr-FR", "en-GB"],
    },
}


def _ua_random() -> str:
    if _UA is not None:
        try:
            return _UA.random
        except Exception:
            pass
    return random.choice([
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
        "(KHTML, like Gecko) Version/17.0 Safari/605.1.15",
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/129.0.0.0 Safari/537.36",
    ])


def _sec_ch_ua_from_ua(ua: str) -> str:
    if "Chrome/" in ua and "Edg/" not in ua:
        ver = ua.split("Chrome/")[1].split(".")[0]
        return f'"Chromium";v="{ver}", "Not(A:Brand";v="24", "Google Chrome";v="{ver}"'
    if "Edg/" in ua:
        ver = ua.split("Edg/")[1].split(".")[0]
        return f'"Microsoft Edge";v="{ver}", "Chromium";v="{ver}", "Not(A:Brand";v="24"'
    return ""


def generate(region: str | None = None) -> dict[str, Any]:
    """
    Генерирует fingerprint. Если region указан (например, "RS") —
    язык, timezone и локаль будут типичными для этого региона.
    Если region=None или неизвестен — будет ANY-mix.
    """
    profile = _REGION_PROFILES.get((region or "ANY").upper(), _REGION_PROFILES["ANY"])

    ua = _ua_random()
    platform_js, platform_ch = random.choice(_PLATFORMS)
    vw, vh = random.choice(_VIEWPORTS)
    webgl_vendor, webgl_renderer = random.choice(_WEBGL)
    lang = random.choice(profile["languages"])
    tz = random.choice(profile["timezone"])
    locale = random.choice(profile["locales"])

    return {
        "region": (region or "ANY").upper(),
        "user_agent": ua,
        "accept_language": lang,
        "locale": locale,
        "platform": platform_js,
        "sec_ch_ua": _sec_ch_ua_from_ua(ua),
        "sec_ch_ua_platform": platform_ch,
        "sec_ch_ua_mobile": "?0",
        "viewport": {"width": vw, "height": vh},
        "webgl": {"vendor": webgl_vendor, "renderer": webgl_renderer},
        "color_depth": random.choice([24, 30]),
        "timezone": tz,
        "profile_uid": "%016x" % random.getrandbits(64),
    }


def headers_from_fingerprint(fp: dict[str, Any]) -> dict[str, str]:
    """Собирает HTTP-заголовки. Accept-Encoding НЕ ставим — curl_cffi сам
    подставит его консистентно с TLS-fingerprint'ом."""
    h = {
        "User-Agent": fp["user_agent"],
        "Accept": "*/*",
        "Accept-Language": fp["accept_language"],
        "sec-fetch-dest": "empty",
        "sec-fetch-mode": "cors",
        "sec-fetch-site": "same-origin",
    }
    if fp.get("sec_ch_ua"):
        h["sec-ch-ua"] = fp["sec_ch_ua"]
        h["sec-ch-ua-mobile"] = fp.get("sec_ch_ua_mobile", "?0")
        h["sec-ch-ua-platform"] = fp.get("sec_ch_ua_platform", '"Windows"')
    return h
