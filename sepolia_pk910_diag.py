"""
Диагностика pk910-flow «одной кнопкой».

Запуск:
    py -3 sepolia_pk910_diag.py
    py -3 sepolia_pk910_diag.py --proxy 0           # индекс строки в data/proxies.txt
    py -3 sepolia_pk910_diag.py --proxy http://...  # явная строка прокси

Скрипт:
  1. поднимает curl_cffi-сессию на выбранном прокси,
  2. печатает реальный egress-IP, который Cloudflare видит у нас,
  3. тянет captchaScript.php + captchaChallenge.php и достаёт `t`-префикс
     (тот же путь, что в проде, через Node-sandbox),
  4. решает reCAPTCHA v2 через 2Captcha с пробросом прокси в in.php,
  5. POSTит готовый `<t>@<g_response>` НАПРЯМУЮ в captchaVerify.php
     и печатает success / info — `startSession` это скрывает.
  6. дополнительно пробует вариант с хвостом `@<ident>` (fingerprint).

Один запуск = ровно один платный captcha-solve. После него однозначно ясно,
в чём именно проваливается верификация:
  * info=success            → токен валиден, проблема в startSession (cookie/cliver/…),
  * info=0x03              → префикс не принят (NL-баг, expire, neg-fetch),
  * info=0x05              → префикс ок, Google siteverify failed → IP mismatch или
                              сменилась настройка sitekey на стороне крана.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import pathlib
import sys
import time
from typing import Any
from urllib.parse import urlencode

try:
    from dotenv import load_dotenv
except ImportError:  # pragma: no cover
    load_dotenv = None  # type: ignore[assignment]

ROOT = pathlib.Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

if load_dotenv:
    load_dotenv(ROOT / "data" / ".env")

import config  # noqa: E402

from http_client import HttpClient, pick_impersonate  # noqa: E402
from sepolia_pk910_http import (  # noqa: E402
    _mask_proxy_for_log,
    _normalize_proxy_pool_fragment,
    _pk910_egress_ip,
    _pk910_fetch_captcha_prefix,
    _pk910_recaptcha_pageurl_candidates,
)
from twocaptcha_api import solve_recaptcha_v2  # noqa: E402


VERIFY_URL = "https://faucets.pk910.de/captcha/captchaVerify.php"


def _read_first_proxy(index: int) -> str | None:
    p = ROOT / "data" / "proxies.txt"
    if not p.is_file():
        return None
    lines = [
        ln.strip()
        for ln in p.read_text(encoding="utf-8", errors="replace").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]
    if not lines:
        return None
    if index < 0 or index >= len(lines):
        index = 0
    return lines[index]


async def _curl_post(http: HttpClient, url: str, form: dict[str, str]) -> dict[str, Any]:
    """curl_cffi AsyncSession.post — обычный await, без async-context-manager."""
    body = urlencode(form)
    r = await http.session.post(
        url, data=body, headers={"Content-Type": "application/x-www-form-urlencoded"}
    )
    raw = r.text
    try:
        data = json.loads(raw)
    except Exception:
        data = {"raw": raw[:500]}
    data["_http_status"] = r.status_code
    return data


async def run(proxy_arg: str | int) -> int:
    if isinstance(proxy_arg, int):
        proxy_raw = _read_first_proxy(proxy_arg)
        if not proxy_raw:
            print(f"[diag] data/proxies.txt: индекс {proxy_arg} не найден")
            return 2
    else:
        proxy_raw = proxy_arg.strip() or None

    proxy = _normalize_proxy_pool_fragment(proxy_raw) if proxy_raw else None
    if proxy_raw and proxy != proxy_raw:
        print(f"[diag] proxy: …#pool → user@host (один пул для curl и 2Captcha)")
    print(f"[diag] proxy: {_mask_proxy_for_log(proxy)}")

    key = (config.TWOCAPTCHA_API_KEY or config.CAPTCHA_API_KEY or "").strip()
    if not key:
        print("[diag] TWOCAPTCHA_API_KEY/CAPTCHA_API_KEY пустые — задайте в .env")
        return 2

    origin = config.SEPOLIA_PK910_ORIGIN.rstrip("/")
    sk = config.SEPOLIA_PK910_RECAPTCHA_SITEKEY.strip()
    if not sk:
        print("[diag] SEPOLIA_PK910_RECAPTCHA_SITEKEY пуст")
        return 2

    page_urls = _pk910_recaptcha_pageurl_candidates(origin)
    page_url = page_urls[0]
    print(f"[diag] pageurl   : {page_url}")
    print(f"[diag] sitekey   : {sk}")
    print(f"[diag] origin    : {origin}")

    ua = (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36"
    )
    imp = pick_impersonate(ua)
    async with HttpClient(impersonate=imp, proxy=proxy, timeout=120.0) as http:
        egress = await _pk910_egress_ip(http)
        print(f"[diag] egress IP : {egress}")

        t0 = time.monotonic()
        try:
            t_prefix = await _pk910_fetch_captcha_prefix(http, origin)
        except Exception as exc:  # noqa: BLE001
            print(f"[diag] prefix FETCH failed: {exc}")
            return 3
        print(f"[diag] prefix    : len={len(t_prefix)} tail={t_prefix[-32:]!r} ({time.monotonic() - t0:.1f}s)")

        t1 = time.monotonic()
        try:
            g_resp = await solve_recaptcha_v2(
                http,
                page_url=page_url,
                site_key=sk,
                invisible=config.SEPOLIA_PK910_RECAPTCHA_INVISIBLE,
                enterprise=config.SEPOLIA_PK910_RECAPTCHA_ENTERPRISE,
                proxy_url=proxy,
            )
        except Exception as exc:  # noqa: BLE001
            print(f"[diag] 2Captcha solve failed: {exc}")
            return 4
        print(f"[diag] g_response: len={len(g_resp)} ({time.monotonic() - t1:.1f}s)")

        token_no_ident = t_prefix + g_resp
        token_with_ident = token_no_ident + "@" + "deadbeefdeadbeefdeadbeefdeadbeef"

        for label, token, remoteip in [
            ("verify(remoteip=egress, no ident)",      token_no_ident, egress),
            ("verify(remoteip=egress, +fake-ident)",   token_with_ident, egress),
            ("verify(remoteip=8.8.8.8, no ident)",     token_no_ident, "8.8.8.8"),
        ]:
            data = await _curl_post(
                http, VERIFY_URL,
                {"response": token, "remoteip": remoteip, "variant": "session"},
            )
            success = data.get("success")
            info = data.get("info")
            status = data.pop("_http_status", None)
            print(f"[diag] {label:42s} HTTP {status} success={success!r} info={info!r}")
            if success is True:
                print("[diag]   ↳ siteverify прошёл — токен валиден, startSession пройдёт")
                # token одноразовый, на этом и закончим
                return 0

        print("[diag] DONE. Ни один из вариантов не прошёл siteverify.")
        print("      → если info=0x05 на всех — 2Captcha-воркер решал НЕ с нашего IP.")
        print("      → отчёт 2Captcha по taskId выше можно посмотреть в кабинете,")
        print("        в нём виден исходящий IP воркера; если он отличается от egress —")
        print("        прокси не пробрасывается, поднимите тариф или смените провайдера.")
        return 1


def _cli() -> int:
    ap = argparse.ArgumentParser(description="Диагностика pk910 captcha pipeline")
    ap.add_argument(
        "--proxy",
        default="0",
        help="индекс прокси в data/proxies.txt (0 = первый) ИЛИ полная строка прокси",
    )
    args = ap.parse_args()
    raw = str(args.proxy).strip()
    if raw.isdigit():
        return asyncio.run(run(int(raw)))
    return asyncio.run(run(raw))


if __name__ == "__main__":
    sys.exit(_cli())
