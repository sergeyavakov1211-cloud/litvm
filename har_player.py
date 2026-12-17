"""
HAR-РїР»РµРµСЂ.

РњРѕРґРµР»СЊ С€Р°РіР° вЂ” Р°СЃРёРЅС…СЂРѕРЅРЅР°СЏ С„СѓРЅРєС†РёСЏ РІРёРґР°:
    async def step(ctx: StepContext) -> None: ...

ctx СЃРѕРґРµСЂР¶РёС‚ curl_cffi-РєР»РёРµРЅС‚ (С‡РµСЂРµР· http_client.HttpClient), Р°РєРєР°СѓРЅС‚,
fingerprint Рё РѕР±С‰РёР№ dict РґР»СЏ С€Р°СЂРёРЅРіР° РґР°РЅРЅС‹С… РјРµР¶РґСѓ С€Р°РіР°РјРё (РЅР°РїСЂРёРјРµСЂ,
СЃСЋРґР° РїРёС€РµС‚СЃСЏ turnstileToken).

РЎС†РµРЅР°СЂРёРё:
  * `demo`           вЂ” 4 Р·Р°РїСЂРѕСЃР° Рє httpbin.org
  * `caldera_faucet` вЂ” СЂРµР°Р»СЊРЅС‹Р№ РєСЂР°РЅ Caldera (РІР·СЏС‚Рѕ РёР· HAR)
  * `caldera_bridge` — Metarouter Nitro bridge (Liteforge -> Sepolia), отдельный модуль пайплайна
  * `sepolia_pk910_faucet` — Sepolia PoW pk910.de (2Captcha; /api + WebSocket + argon2-cffi, без браузера)
  * `litvm_claim`    вЂ” Р·Р°РіР»СѓС€РєР° РїРѕРґ testnet.litvm.com
  * `from_file`      вЂ” Р·Р°РіСЂСѓР·РёС‚СЊ HAR-С„Р°Р№Р» (load_har)
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import random
import re
import string
import time
from datetime import datetime, timezone
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Awaitable, Callable
from urllib.parse import quote, urlparse

from eth_account import Account as EthAccount
from eth_account.messages import encode_defunct
from eth_utils import keccak, to_checksum_address
from loguru import logger

import config
from astrum import AstrumError, AstrumSolver
from browser_solver import (
    caldera_hub_page_session,
    check_auth_session_via_browser,
    post_faucet_json_on_loaded_page,
    post_json_via_browser,
    solve_vercel_full_jar,
    zns_bio_wallet_credentials_login,
)
from capsolver import CapSolver, CapSolverError
import database
import proxy_pool
from database import Account
from fingerprint import headers_from_fingerprint
from http_client import HttpClient, pick_impersonate
from proxy_pool import Proxy
from zns_bio import attach_cookie_header, zns_curl_wallet_login
from zns_litforge_register import build_zns_register_calldata, random_zns_label


# ---------------------------------------------------------------------------
# РљРѕРЅС‚РµРєСЃС‚ РѕРґРЅРѕРіРѕ С€Р°РіР°
# ---------------------------------------------------------------------------


@dataclass
class StepContext:
    client: HttpClient
    account: Account
    headers: dict[str, str]
    state: dict[str, Any] = field(default_factory=dict)
    proxy: str | None = None    # РґР»СЏ Р»РѕРіРѕРІ


Step = tuple[str, Callable[[StepContext], Awaitable[None]]]


_CALDERA_BRIDGE_CLAIM_PACER_LOCK: asyncio.Lock | None = None
_CALDERA_BRIDGE_CLAIM_PACER_LOOP: asyncio.AbstractEventLoop | None = None
_CALDERA_BRIDGE_LAST_CLAIM_FINISHED_AT: float = 0.0


# ---------------------------------------------------------------------------
# РЈС‚РёР»РёС‚С‹
# ---------------------------------------------------------------------------


async def _sleep_jitter() -> None:
    lo, hi = config.TASK_DELAY_RANGE
    await asyncio.sleep(random.uniform(lo, hi))


def _tx_explorer_url(tx_hash: str) -> str:
    return f"https://liteforge.explorer.caldera.xyz/tx/{tx_hash}"


def _tx_with_explorer(tx_hash: str) -> str:
    return f"{tx_hash} ({_tx_explorer_url(tx_hash)})"


# ---------------------------------------------------------------------------
# Р”РµРјРѕ: httpbin.org
# ---------------------------------------------------------------------------


async def _demo_get(ctx: StepContext) -> None:
    async with ctx.client.get("https://httpbin.org/get", headers=ctx.headers) as r:
        r.raise_for_status()
        data = await r.json()
        ctx.state["demo_origin"] = data.get("origin")
        logger.info(f"[{ctx.account.address}] demo_get origin={ctx.state['demo_origin']}")


async def _demo_post(ctx: StepContext) -> None:
    payload = {"address": ctx.account.address, "ts": random.random()}
    async with ctx.client.post(
        "https://httpbin.org/post", json=payload, headers=ctx.headers
    ) as r:
        r.raise_for_status()
        await r.json()


async def _demo_get_with_param(ctx: StepContext) -> None:
    async with ctx.client.get(
        "https://httpbin.org/anything",
        params={"addr": ctx.account.address},
        headers=ctx.headers,
    ) as r:
        r.raise_for_status()


async def _demo_wait(ctx: StepContext) -> None:
    await _sleep_jitter()


def demo_steps() -> list[Step]:
    # Manual workflow: no HAR is required.
    # Replace these functions with real project steps when moving from httpbin
    # to the target site. Keep each action as one small async step.
    return [
        ("httpbin_get", _demo_get),
        ("httpbin_post", _demo_post),
        ("httpbin_get_param", _demo_get_with_param),
        ("wait", _demo_wait),
    ]


# ---------------------------------------------------------------------------
# Caldera faucet
# ---------------------------------------------------------------------------


async def _fetch_caldera_vercel_challenge(
    ctx: StepContext,
    base: str,
) -> tuple[str, str | None]:
    headers_nav = _navigation_headers(ctx)
    try:
        async with ctx.client.get(base + "/", headers=headers_nav) as r:
            token = r.headers.get("x-vercel-challenge-token") or r.headers.get(
                "X-Vercel-Challenge-Token"
            )
            mitigated = (r.headers.get("x-vercel-mitigated") or "").lower() == "challenge"
            if r.status == 429 or token or mitigated:
                text = await r.text()
                if not token and text:
                    m = re.search(r'window\._vcrct\s*=\s*"([^"]+)"', text)
                    if m:
                        token = m.group(1)
                return text, token
            await r.read()
    except Exception as exc:
        logger.warning(
            f"[{ctx.account.address}] challenge fetch для CapSolver: {exc}"
        )
    return "", None


async def _caldera_solve_vercel(ctx: StepContext) -> None:
    """
    РћР±С…РѕРґ Vercel BotID Deep Analysis РЅР° caldera.

    Р“Р»Р°РІРЅС‹Р№ РїСѓС‚СЊ вЂ” patchright headless Chromium СЃ С‚РµРј Р¶Рµ РїСЂРѕРєСЃРё, С‡С‚Рѕ Сѓ
    Р°РєРєР°СѓРЅС‚Р°. Vercel BotID СЂРµС€Р°РµС‚СЃСЏ РєР»РёРµРЅС‚СЃРєРёРј JS, Рё СЂРµР°Р»СЊРЅС‹Р№ Р±СЂР°СѓР·РµСЂ
    РµРіРѕ РїСЂРѕС…РѕРґРёС‚ Р±РµР· РєР°РїС‡Рё. РџРѕСЃР»Рµ РїСЂРѕС…РѕР¶РґРµРЅРёСЏ РјС‹ СЃРЅРёРјР°РµРј cookies (РІРєР»СЋС‡Р°СЏ
    `_vcrcs`) Рё РєР»Р°РґС‘Рј РёС… РІ curl_cffi вЂ” РґР°Р»СЊС€Рµ РІСЃС‘ СЂР°Р±РѕС‚Р°РµС‚ Р±С‹СЃС‚СЂРѕ С‡РµСЂРµР· REST.

    Fallback'Рё (CapSolver / Astrum) РѕСЃС‚Р°РІР»РµРЅС‹ РґР»СЏ СЃРѕРІРјРµСЃС‚РёРјРѕСЃС‚Рё Рё СЃС‚Р°СЂРѕРіРѕ
    Attack Mode, РЅРѕ РґР»СЏ current Deep Analysis РЅРµ СЂР°Р±РѕС‚Р°СЋС‚.
    """
    if ctx.state.get("vercel_solved"):
        _restore_vercel_cookies(ctx)
        return

    base = config.CALDERA_FAUCET["origin"]
    proxy_url = ctx.proxy
    headers_nav = _navigation_headers(ctx)

    # 1) Р’С‹Р±РёСЂР°РµРј РїСЂРѕРІР°Р№РґРµСЂ
    provider = (config.VERCEL_PROVIDER or "auto").lower()
    if provider == "auto":
        provider = "browser"  # Patchright РѕР±СЏР·Р°С‚РµР»РµРЅ РІ requirements.txt

    # 2) Р”Р»СЏ capsolver/astrum РЅСѓР¶РЅРѕ СЃРЅР°С‡Р°Р»Р° РїРѕР»СѓС‡РёС‚СЊ challenge-html.
    # Р”Р»СЏ browser pre-check РЅРµ РЅСѓР¶РµРЅ вЂ” РѕРЅ СЃР°Рј СЃС…РѕРґРёС‚ РЅР° СЃС‚СЂР°РЅРёС†Сѓ.
    challenge_html = ""
    challenge_token: str | None = None
    if provider in ("capsolver", "astrum"):
        try:
            async with ctx.client.get(base + "/", headers=headers_nav) as r:
                challenge_token = r.headers.get("x-vercel-challenge-token") or r.headers.get(
                    "X-Vercel-Challenge-Token"
                )
                mitigated = (r.headers.get("x-vercel-mitigated") or "").lower() == "challenge"
                if r.status == 429 or challenge_token or mitigated:
                    challenge_html = await r.text()
                else:
                    await r.read()
                    logger.info(
                        f"[{ctx.account.address}] no Vercel challenge (status={r.status})"
                    )
                    ctx.state["vercel_solved"] = True
                    return
        except Exception as exc:
            logger.warning(
                f"[{ctx.account.address}] pre-check СѓРїР°Р» ({exc}); РїСЂРѕРґРѕР»Р¶Р°РµРј"
            )

        if not challenge_token and challenge_html:
            m = re.search(r'window\._vcrct\s*=\s*"([^"]+)"', challenge_html)
            if m:
                challenge_token = m.group(1)

    # 3) Р РµС€Р°РµРј
    cookies: dict[str, str] = {}
    if provider == "browser":
        try_direct_first = (
            config.CALDERA_DIRECT_FALLBACK
            and proxy_url
            and getattr(config, "CALDERA_TRY_DIRECT_BROWSER_FIRST", True)
        )
        if try_direct_first:
            logger.info(
                f"[{ctx.account.address}] Caldera hub: direct browser первым "
                "(commit + poll _vcrcs, без auth/session на 429)"
            )
            try:
                cookies = await _solve_vercel_via_browser(ctx, base=base, proxy_url=None)
            except RuntimeError as exc:
                logger.warning(
                    f"[{ctx.account.address}] direct browser Vercel: {exc}"
                )
                cookies = {}
            if cookies:
                ctx.state["caldera_direct_network"] = True
                ctx.state["warmup_soft_429"] = True
                ctx.state["faucet_force_browser_loop"] = True

        used_proxy_then_direct_fallback = False
        if not cookies:
            try:
                cookies = await _solve_vercel_via_browser(ctx, base=base, proxy_url=proxy_url)
            except RuntimeError as exc:
                if not (config.CALDERA_DIRECT_FALLBACK and proxy_url):
                    raise
                logger.warning(
                    f"[{ctx.account.address}] Vercel browser with proxy failed: {exc}; "
                    "CALDERA_DIRECT_FALLBACK (no proxy)"
                )
                cookies = await _solve_vercel_via_browser(ctx, base=base, proxy_url=None)
                used_proxy_then_direct_fallback = True
                if cookies:
                    ctx.state["caldera_direct_network"] = True
        if (
            not cookies
            and config.CALDERA_DIRECT_FALLBACK
            and proxy_url
            and not used_proxy_then_direct_fallback
            and not try_direct_first
        ):
            direct_cookies = await _solve_vercel_via_browser(ctx, base=base, proxy_url=None)
            if direct_cookies:
                ctx.state["caldera_direct_network"] = True
                cookies = direct_cookies
    elif provider == "capsolver" and config.CAPSOLVER_API_KEY:
        ctx.state.pop("vercel_cookie_jar", None)
        cookies = await _solve_vercel_via_capsolver(
            ctx,
            website_url=base + "/",
            user_agent=ctx.account.fingerprint.get("user_agent", ""),
            html=challenge_html,
            proxy_url=proxy_url,
        )
    elif provider == "astrum" and config.ASTRUM_API_KEY:
        ctx.state.pop("vercel_cookie_jar", None)
        cookies = await _solve_vercel_via_astrum(
            ctx,
            base=base,
            challenge_token=challenge_token,
            headers_nav=headers_nav,
            proxy_url=proxy_url,
        )
    else:
        logger.warning(
            f"[{ctx.account.address}] VERCEL_PROVIDER={provider} РЅРѕ РїСЂРѕРІР°Р№РґРµСЂ РЅРµ РЅР°СЃС‚СЂРѕРµРЅ"
        )
        return

    if (
        not cookies
        and provider == "browser"
        and config.CAPSOLVER_API_KEY
        and getattr(config, "CALDERA_CAPSOLVER_FALLBACK", True)
    ):
        if not challenge_html:
            challenge_html, _ = await _fetch_caldera_vercel_challenge(ctx, base)
        logger.info(
            f"[{ctx.account.address}] browser без _vcrcs — CapSolver AntiCloudflare"
        )
        ctx.state.pop("vercel_cookie_jar", None)
        cookies = await _solve_vercel_via_capsolver(
            ctx,
            website_url=base + "/",
            user_agent=ctx.account.fingerprint.get("user_agent", ""),
            html=challenge_html,
            proxy_url=proxy_url,
        )

    if not cookies:
        raise RuntimeError(
            f"Vercel browser solve failed for {base}: no cookies "
            "(hub unreachable: timeout/DNS/proxy — check proxies or CALDERA_DIRECT_FALLBACK)."
        )

    # 3) РљР»Р°РґС‘Рј cookies РІ jar СЃ С‚РµРјРё Р¶Рµ domain/path, С‡С‚Рѕ РІС‹РґР°Р» Р±СЂР°СѓР·РµСЂ
    # (__Host- / __Secure- РёРЅР°С‡Рµ Р»РѕРјР°СЋС‚СЃСЏ РїСЂРё jar.set(domain=host)).
    ctx.state["vercel_solved"] = True
    ctx.state["vercel_cookies"] = cookies
    if ctx.state.get("vercel_cookie_jar"):
        specs = ctx.state["vercel_cookie_jar"]
    else:
        specs = _cookie_dict_to_specs(cookies, base)
    placed = _apply_vercel_cookie_specs(ctx, specs, base)
    logger.success(
        f"[{ctx.account.address}] vercel cookies: {list(cookies.keys())} "
        f"({placed} placed in jar)"
    )


async def _solve_vercel_via_browser(
    ctx: StepContext,
    *,
    base: str,
    proxy_url: str | None,
) -> dict[str, str]:
    """Patchright headless Chromium РґР»СЏ РїСЂРѕС…РѕР¶РґРµРЅРёСЏ Vercel BotID.
    РџРѕР»РЅС‹Р№ cookie-jar РєР»Р°РґС‘С‚СЃСЏ РІ ctx.state['vercel_cookie_jar']."""
    fp = ctx.account.fingerprint
    ua = fp.get("user_agent", "")

    # Р›РѕРєР°Р»СЊ/С‚Р°Р№РјР·РѕРЅР° РёР· fingerprint СЂРµРіРёРѕРЅР°. Р”Р»СЏ RS вЂ” sr-RS / Europe/Belgrade.
    region = (fp.get("region") or "ANY").upper()
    locale_map = {
        "RS": ("sr-RS", "Europe/Belgrade"),
        "RU": ("ru-RU", "Europe/Moscow"),
        "DE": ("de-DE", "Europe/Berlin"),
        "GB": ("en-GB", "Europe/London"),
        "US": ("en-US", "America/New_York"),
    }
    locale, tz = locale_map.get(region, ("en-US", "Europe/Belgrade"))

    viewport = fp.get("viewport") or {"width": 1366, "height": 768}
    direct_fallback = proxy_url is None and bool(ctx.proxy)
    max_attempts = int(config.BROWSER_MAX_ATTEMPTS)
    navigation_timeout_ms = None
    goto_sub_retries = None
    auth_status0_fast_fails = None
    if not direct_fallback and config.CALDERA_DIRECT_FALLBACK:
        max_attempts = min(
            max_attempts,
            int(getattr(config, "CALDERA_PROXY_BROWSER_MAX_ATTEMPTS", 2)),
        )
    if direct_fallback:
        max_attempts = int(getattr(config, "CALDERA_DIRECT_BROWSER_MAX_ATTEMPTS", 3))
        navigation_timeout_ms = int(
            getattr(config, "CALDERA_DIRECT_NAVIGATION_TIMEOUT_MS", 90_000)
        )
        goto_sub_retries = int(getattr(config, "CALDERA_DIRECT_GOTO_SUB_RETRIES", 2))
        auth_status0_fast_fails = int(
            getattr(config, "CALDERA_DIRECT_AUTH_STATUS0_FAST_FAILS", 0)
        )
        logger.info(
            f"[{ctx.account.address}] Caldera direct fallback browser budget: "
            f"attempts={max_attempts}, nav_timeout={navigation_timeout_ms}ms, "
            f"goto_retries={goto_sub_retries}, status0_fast_fails={auth_status0_fast_fails}"
        )

    try:
        jar = await solve_vercel_full_jar(
            target_url=base + "/",
            user_agent=ua,
            accept_language=fp.get("accept_language", "en-US,en;q=0.9"),
            locale=locale,
            timezone_id=tz,
            viewport=viewport,
            proxy_url=proxy_url,
            headless=config.BROWSER_HEADLESS,
            wait_seconds=config.BROWSER_WAIT_SECONDS,
            max_attempts=max_attempts,
            navigation_timeout_ms=navigation_timeout_ms,
            goto_sub_retries=goto_sub_retries,
            auth_status0_fast_fails=auth_status0_fast_fails,
        )
    except NotImplementedError as exc:
        logger.error(
            f"[{ctx.account.address}] patchright/Chromium: {exc} "
            "(на Windows нельзя WindowsSelectorEventLoopPolicy — нужен Proactor; "
            "перезапустите python main.py)"
        )
        ctx.state.pop("vercel_cookie_jar", None)
        return {}
    except Exception as exc:
        logger.error(f"[{ctx.account.address}] browser solver failed: {exc}")
        ctx.state.pop("vercel_cookie_jar", None)
        return {}

    ctx.state["vercel_cookie_jar"] = jar
    return {c["name"]: c["value"] for c in jar}


async def _solve_vercel_via_capsolver(
    ctx: StepContext,
    *,
    website_url: str,
    user_agent: str,
    html: str,
    proxy_url: str | None,
) -> dict[str, str]:
    """Р—Р°РїСѓСЃРєР°РµС‚ CapSolver AntiCloudflareTask. Р’РѕР·РІСЂР°С‰Р°РµС‚ cookies."""
    if not proxy_url:
        logger.warning(
            f"[{ctx.account.address}] РґР»СЏ CapSolver С‚СЂРµР±СѓРµС‚СЃСЏ РїСЂРѕРєСЃРё Сѓ Р°РєРєР°СѓРЅС‚Р°"
        )
        return {}

    try:
        async with CapSolver(
            client_key=config.CAPSOLVER_API_KEY,
            base_url=config.CAPSOLVER_BASE_URL,
            poll_interval=config.CAPSOLVER_POLL_INTERVAL,
            max_wait=config.CAPSOLVER_TIMEOUT,
            http_post_retries=config.CAPSOLVER_HTTP_RETRIES,
        ) as solver:
            sol = await solver.solve_anti_cloudflare(
                website_url=website_url,
                user_agent=user_agent,
                html=html or None,
                proxy_url=proxy_url,
            )
    except CapSolverError as exc:
        raise RuntimeError(f"CapSolver vercel error: {exc}") from exc

    cookies_field = sol.get("cookies") or {}
    if isinstance(cookies_field, list):
        # РќР° СЃР»СѓС‡Р°Р№ РµСЃР»Рё РєРѕРіРґР°-С‚Рѕ РІРµСЂРЅС‘С‚СЃСЏ list-С„РѕСЂРјР°С‚
        out: dict[str, str] = {}
        for item in cookies_field:
            if isinstance(item, dict) and "name" in item and "value" in item:
                out[item["name"]] = item["value"]
        return out
    if isinstance(cookies_field, dict):
        return {str(k): str(v) for k, v in cookies_field.items()}
    return {}


async def _solve_vercel_via_astrum(
    ctx: StepContext,
    *,
    base: str,
    challenge_token: str | None,
    headers_nav: dict[str, str],
    proxy_url: str | None,
) -> dict[str, str]:
    """РЎС‚Р°СЂС‹Р№ РїСѓС‚СЊ: Astrum в†’ POST /well-known/.../request-challenge.
    РћСЃС‚Р°РІР»РµРЅ РєР°Рє fallback РЅР° СЃР»СѓС‡Р°Р№ РІРѕР·РІСЂР°С‚Р° Рє РєР»Р°СЃСЃРёС‡РµСЃРєРѕРјСѓ Attack Mode."""
    if not challenge_token:
        logger.warning(f"[{ctx.account.address}] РЅРµС‚ challenge_token вЂ” Astrum РЅРµ СЃРјРѕР¶РµС‚")
        return {}
    if not proxy_url:
        logger.warning(f"[{ctx.account.address}] РґР»СЏ Astrum vercel РЅСѓР¶РµРЅ proxyURL")
        return {}
    try:
        async with AstrumSolver(
            client_key=config.ASTRUM_API_KEY,
            base_url=config.ASTRUM_BASE_URL,
            ref_code=config.ASTRUM_REF_CODE or None,
            poll_interval=config.ASTRUM_POLL_INTERVAL,
            max_wait=config.ASTRUM_TIMEOUT,
        ) as solver:
            solution = await solver.solve_vercel(
                website_url=base + "/",
                proxy_url=proxy_url,
            )
    except AstrumError as exc:
        raise RuntimeError(f"Astrum vercel error: {exc}") from exc

    challenge_solution = _extract_vercel_solution_string(solution)
    if not challenge_solution:
        return {}

    submit_url = base + "/.well-known/vercel/security/request-challenge"
    submit_headers = {
        **headers_nav,
        "x-vercel-challenge-token": challenge_token,
        "x-vercel-challenge-solution": challenge_solution,
        "Origin": base,
        "Referer": base + "/",
        "Content-Type": "application/x-www-form-urlencoded",
        "sec-fetch-mode": "cors",
        "sec-fetch-site": "same-origin",
        "sec-fetch-dest": "empty",
    }
    try:
        async with ctx.client.post(submit_url, headers=submit_headers, data="") as r:
            await r.read()
    except Exception as exc:
        logger.warning(f"[{ctx.account.address}] astrum-submit СѓРїР°Р»: {exc}")
    return _harvest_session_cookies(ctx, base)


def _navigation_headers(ctx: StepContext) -> dict[str, str]:
    """Р—Р°РіРѕР»РѕРІРєРё РґР»СЏ NAVIGATION-Р·Р°РїСЂРѕСЃР° (РєР°Рє Сѓ Р±СЂР°СѓР·РµСЂР° РЅР° РїРµСЂРІРѕРј Р·Р°С…РѕРґРµ)."""
    fp = ctx.account.fingerprint
    h = {
        "User-Agent": fp.get("user_agent", ""),
        "Accept": (
            "text/html,application/xhtml+xml,application/xml;q=0.9,"
            "image/avif,image/webp,image/apng,*/*;q=0.8,"
            "application/signed-exchange;v=b3;q=0.7"
        ),
        "Accept-Language": fp.get("accept_language", "en-US,en;q=0.9"),
        "Cache-Control": "max-age=0",
        "Upgrade-Insecure-Requests": "1",
        "sec-fetch-dest": "document",
        "sec-fetch-mode": "navigate",
        "sec-fetch-site": "none",
        "sec-fetch-user": "?1",
    }
    if fp.get("sec_ch_ua"):
        h["sec-ch-ua"] = fp["sec_ch_ua"]
        h["sec-ch-ua-mobile"] = fp.get("sec_ch_ua_mobile", "?0")
        h["sec-ch-ua-platform"] = fp.get("sec_ch_ua_platform", '"Windows"')
    return h


def _extract_vercel_solution_string(solution: dict) -> str | None:
    """Astrum РґР»СЏ type=vercel РІРѕР·РІСЂР°С‰Р°РµС‚ {token: '1.<ts>.<dur>.<b64>=.<hex>'}.
    РџРѕРґРґРµСЂР¶РёРІР°РµРј Р°Р»СЊС‚РµСЂРЅР°С‚РёРІРЅС‹Рµ РёРјРµРЅР° РїРѕР»СЏ."""
    for key in ("token", "solution", "challengeSolution", "challenge_solution"):
        v = solution.get(key)
        if isinstance(v, str) and v:
            return v
    return None


def _harvest_session_cookies(ctx: StepContext, base: str) -> dict[str, str]:
    """РЎС‡РёС‚С‹РІР°РµС‚ РІСЃРµ cookies РёР· curl_cffi.session.cookies РґР»СЏ РЅР°С€РµРіРѕ РґРѕРјРµРЅР°."""
    domain = urlparse(base).hostname or ""
    out: dict[str, str] = {}
    try:
        for cookie in ctx.client.session.cookies.jar:  # http.cookiejar.Cookie
            if cookie.domain and (cookie.domain == domain or domain.endswith(cookie.domain.lstrip("."))):
                if cookie.name and cookie.value is not None:
                    out[cookie.name] = cookie.value
    except Exception:
        # РЈ curl_cffi.cookies РґСЂСѓРіРѕР№ РєРѕРЅС‚РµР№РЅРµСЂ вЂ” РїРѕРїСЂРѕР±СѓРµРј РєР°Рє dict
        try:
            jar = ctx.client.session.cookies
            if hasattr(jar, "items"):
                for k, v in jar.items():
                    out[str(k)] = str(v)
        except Exception:
            pass
    return out


def _cookie_dict_to_specs(cookies: dict[str, str], base: str) -> list[dict[str, Any]]:
    host = urlparse(base).hostname or "liteforge.hub.caldera.xyz"
    return [
        {"name": k, "value": v, "domain": host, "path": "/", "secure": True}
        for k, v in cookies.items()
    ]


def _apply_vercel_cookie_specs(
    ctx: StepContext, specs: list[dict[str, Any]], base: str
) -> int:
    """РљР»Р°РґС‘С‚ cookies РІ curl_cffi СЃ domain/path РєР°Рє Сѓ Playwright (__Host- Рё С‚.Рґ.)."""
    host = urlparse(base).hostname or "liteforge.hub.caldera.xyz"
    jar = ctx.client.session.cookies
    placed = 0
    for c in specs:
        name = c.get("name") or ""
        value = c.get("value")
        if value is None or not name:
            continue
        path = c.get("path") or "/"
        dom_raw = (c.get("domain") or "").lstrip(".") or host
        try:
            if name.startswith("__Host-"):
                # __Host- cookies должны быть host-only c path="/" (без domain).
                jar.set(name, value, path="/", secure=True)
            elif name.startswith("__Secure-"):
                jar.set(name, value, domain=dom_raw, path=path, secure=True)
            else:
                jar.set(name, value, domain=dom_raw, path=path)
            placed += 1
        except Exception:
            try:
                jar.set(name, value, path=path)
                placed += 1
            except Exception:
                pass
    return placed


def _followup_document_headers(ctx: StepContext, base: str) -> dict[str, str]:
    """GET Рє СѓР¶Рµ РїРѕСЃРµС‰С‘РЅРЅРѕРјСѓ СЃР°Р№С‚Сѓ вЂ” РєР°Рє В«РІС‚РѕСЂРѕР№В» РїРµСЂРµС…РѕРґ (same-origin). РРЅР°С‡Рµ
    Vercel СЃРЅРѕРІР° РґР°С‘С‚ 429 РёР·-Р·Р° sec-fetch-site: none."""
    fp = ctx.account.fingerprint
    nav = _navigation_headers(ctx)
    h = {
        **nav,
        "Referer": base + "/",
        "sec-fetch-dest": "document",
        "sec-fetch-mode": "navigate",
        "sec-fetch-site": "same-origin",
        "sec-fetch-user": "?1",
    }
    return h


def _restore_vercel_cookies(ctx: StepContext) -> None:
    """Р’РѕСЃСЃС‚Р°РЅР°РІР»РёРІР°РµС‚ vercel-cookies РІ РЅРѕРІСѓСЋ HttpClient-СЃРµСЃСЃРёСЋ (worker
    РїРµСЂРµСЃРѕР·РґР°С‘С‚ РєР»РёРµРЅС‚ РЅР° РєР°Р¶РґРѕР№ РїРѕРїС‹С‚РєРµ)."""
    base = config.CALDERA_FAUCET["origin"]
    jar = ctx.state.get("vercel_cookie_jar")
    cookies = ctx.state.get("vercel_cookies")
    if jar:
        _apply_vercel_cookie_specs(ctx, jar, base)
    elif cookies:
        _apply_vercel_cookie_specs(ctx, _cookie_dict_to_specs(cookies, base), base)


def _has_vcrcs_cookie(ctx: StepContext) -> bool:
    d = ctx.state.get("vercel_cookies") or {}
    if d.get("_vcrcs"):
        return True
    for c in ctx.state.get("vercel_cookie_jar") or []:
        if c.get("name") == "_vcrcs":
            return True
    return False


def _has_vercel_session(ctx: StepContext) -> bool:
    return bool(ctx.state.get("vercel_cookies")) or bool(
        ctx.state.get("vercel_cookie_jar")
    )


def _remember_browser_cookie_jar(ctx: StepContext, jar: list[dict[str, Any]]) -> None:
    """РЎРѕС…СЂР°РЅСЏРµС‚ cookie-jar РёР· browser fallback РІ state."""
    if not jar:
        return
    ctx.state["vercel_cookie_jar"] = jar
    ctx.state["vercel_cookies"] = {
        str(c.get("name")): str(c.get("value"))
        for c in jar
        if c.get("name") and c.get("value") is not None
    }
    ctx.state["vercel_solved"] = True


def _browser_profile(ctx: StepContext) -> tuple[str, str, dict[str, int]]:
    fp = ctx.account.fingerprint
    region = (fp.get("region") or "ANY").upper()
    locale_map = {
        "RS": ("sr-RS", "Europe/Belgrade"),
        "RU": ("ru-RU", "Europe/Moscow"),
        "DE": ("de-DE", "Europe/Berlin"),
        "GB": ("en-GB", "Europe/London"),
        "US": ("en-US", "America/New_York"),
    }
    locale, tz = locale_map.get(region, ("en-US", "Europe/Belgrade"))
    viewport = fp.get("viewport") or {"width": 1366, "height": 768}
    return locale, tz, viewport


def _caldera_proxy_for_browser(ctx: StepContext) -> str | None:
    if ctx.state.get("caldera_direct_network"):
        return None
    return ctx.proxy


async def _caldera_try_direct_vercel(ctx: StepContext, base: str) -> bool:
    if not config.CALDERA_DIRECT_FALLBACK or not ctx.proxy:
        return False

    logger.info(
        f"[{ctx.account.address}] Vercel через proxy не проходит — пробую direct browser"
    )
    ctx.state.pop("vercel_solved", None)
    ctx.state.pop("vercel_cookies", None)
    ctx.state.pop("vercel_cookie_jar", None)

    cookies = await _solve_vercel_via_browser(ctx, base=base, proxy_url=None)
    if not cookies:
        return False

    ctx.state["caldera_direct_network"] = True
    ctx.state["vercel_solved"] = True
    ctx.state["vercel_cookies"] = cookies
    placed = _apply_vercel_cookie_specs(
        ctx,
        ctx.state.get("vercel_cookie_jar")
        or _cookie_dict_to_specs(cookies, base),
        base,
    )
    logger.success(
        f"[{ctx.account.address}] direct Vercel cookies: {list(cookies.keys())} "
        f"({placed} placed in jar)"
    )
    return True


async def _caldera_warmup(ctx: StepContext) -> None:
    """РџСЂРѕРіСЂРµРІ: РїРѕ СѓРјРѕР»С‡Р°РЅРёСЋ С‚РѕР»СЊРєРѕ /api/auth/session.

    GET / С‡РµСЂРµР· curl_cffi РїРѕС‡С‚Рё РІСЃРµРіРґР° РґР°С‘С‚ 429 (TLSв‰ Chrome). РџРѕСЃР»Рµ patchright
    РѕСЂРёРµРЅС‚РёСЂСѓРµРјСЃСЏ РЅР° session endpoint; РѕРїС†РёРѕРЅР°Р»СЊРЅРѕ РјРѕР¶РЅРѕ РІРєР»СЋС‡РёС‚СЊ GET /
    РїРµСЂРµРјРµРЅРЅРѕР№ CALDERA_WARMUP_DOCUMENT_ATTEMPTS.
    """
    base = config.CALDERA_FAUCET["origin"]
    if not _has_vercel_session(ctx):
        raise RuntimeError("warmup: РЅРµС‚ vercel cookies вЂ” СЃРЅР°С‡Р°Р»Р° solve_vercel")

    has_vc = _has_vcrcs_cookie(ctx)
    h_doc = _followup_document_headers(ctx, base)
    n_doc = max(0, config.CALDERA_WARMUP_DOCUMENT_ATTEMPTS)

    if n_doc > 0:
        last_doc_status = 503
        for attempt in range(n_doc):
            _restore_vercel_cookies(ctx)
            async with ctx.client.get(base + "/", headers=h_doc) as r:
                last_doc_status = r.status
                await r.read()
            if last_doc_status < 400:
                break
            logger.warning(
                f"[{ctx.account.address}] warmup GET / в†’ HTTP {last_doc_status}, "
                f"РїРѕРїС‹С‚РєР° {attempt + 1}/{n_doc}"
            )
            await asyncio.sleep(1.2 + attempt * 0.6)

        if last_doc_status >= 400 and not has_vc:
            raise RuntimeError(f"warmup GET / HTTP {last_doc_status} Рё РЅРµС‚ _vcrcs")
        if last_doc_status >= 400 and has_vc:
            logger.info(
                f"[{ctx.account.address}] warmup: РґРѕРєСѓРјРµРЅС‚ HTTP {last_doc_status} вЂ” "
                "РґР»СЏ curl РѕР¶РёРґР°РµРјРѕ; РїСЂРѕРІРµСЂСЏСЋ /api/auth/session"
            )
    else:
        logger.info(
            f"[{ctx.account.address}] warmup: Р±РµР· GET /, С‚РѕР»СЊРєРѕ /api/auth/session "
            "(CALDERA_WARMUP_DOCUMENT_ATTEMPTS=0)"
        )

    await asyncio.sleep(random.uniform(0.3, 0.8))
    _restore_vercel_cookies(ctx)
    h = dict(ctx.headers)
    h["Accept"] = "application/json"
    h["Referer"] = base + "/"
    async with ctx.client.get(base + "/api/auth/session", headers=h) as r:
        await r.read()
        if r.status >= 400:
            if r.status == 429:
                # Частый кейс на Caldera: cookies уже есть, но curl auth/session остаётся 429.
                # Не запускаем тяжёлый повторный solve_vercel — сразу мягкий режим и
                # request_faucet через одну browser-вкладку.
                if _has_vcrcs_cookie(ctx):
                    logger.info(
                        f"[{ctx.account.address}] warmup: auth/session 429 с _vcrcs — "
                        "soft-mode без re-solve; дальше browser loop"
                    )
                    ctx.state["warmup_soft_429"] = True
                    ctx.state["faucet_force_browser_loop"] = True
                    return

                ctx.state.pop("vercel_solved", None)
                ctx.state.pop("vercel_cookies", None)
                ctx.state.pop("vercel_cookie_jar", None)
                logger.info(
                    f"[{ctx.account.address}] warmup: auth/session 429 вЂ” "
                    "РµС‰С‘ СЂР°Р· patchright"
                )
                await _caldera_solve_vercel(ctx)
                if not _has_vercel_session(ctx):
                    raise RuntimeError("warmup: РїРѕСЃР»Рµ patchright cookies РїСѓСЃС‚С‹")
                _restore_vercel_cookies(ctx)
                async with ctx.client.get(
                    base + "/api/auth/session", headers=h
                ) as r2:
                    await r2.read()
                    if r2.status >= 400:
                        if r2.status == 429:
                            fp = ctx.account.fingerprint
                            region = (fp.get("region") or "ANY").upper()
                            locale_map = {
                                "RS": ("sr-RS", "Europe/Belgrade"),
                                "RU": ("ru-RU", "Europe/Moscow"),
                                "DE": ("de-DE", "Europe/Berlin"),
                                "GB": ("en-GB", "Europe/London"),
                                "US": ("en-US", "America/New_York"),
                            }
                            locale, tz = locale_map.get(region, ("en-US", "Europe/Belgrade"))
                            status_b, _, jar_b = await check_auth_session_via_browser(
                                base_url=base,
                                user_agent=fp.get("user_agent", ""),
                                accept_language=fp.get("accept_language", "en-US,en;q=0.9"),
                                locale=locale,
                                timezone_id=tz,
                                viewport=fp.get("viewport") or {"width": 1366, "height": 768},
                                proxy_url=_caldera_proxy_for_browser(ctx),
                                cookie_jar=ctx.state.get("vercel_cookie_jar") or [],
                                headless=config.BROWSER_HEADLESS,
                            )
                            if status_b and status_b < 400:
                                _remember_browser_cookie_jar(ctx, jar_b)
                                logger.info(
                                    f"[{ctx.account.address}] warmup: curl=429, "
                                    "РЅРѕ browser auth/session РѕРє вЂ” РїСЂРѕРґРѕР»Р¶Р°СЋ"
                                )
                                return
                            logger.warning(
                                f"[{ctx.account.address}] warmup: auth/session 429 Рё РІ curl, "
                                "Рё РІ browser; РїСЂРѕРґРѕР»Р¶Р°СЋ Р±РµР· hard-fail"
                            )
                            if await _caldera_try_direct_vercel(ctx, base):
                                ctx.state["warmup_soft_429"] = True
                                return
                            ctx.state["warmup_soft_429"] = True
                            return
                        raise RuntimeError(
                            f"auth/session РїРѕСЃР»Рµ re-solve HTTP {r2.status}"
                        )
                return
            raise RuntimeError(f"auth/session HTTP {r.status}")


async def _caldera_get_subdomain(ctx: StepContext) -> None:
    """tRPC GET hub.getRollupBySubdomain вЂ” РѕР±С‹С‡РЅС‹Р№ РїРёРЅРі, РєР°Рє РґРµР»Р°РµС‚ С„СЂРѕРЅС‚."""
    _restore_vercel_cookies(ctx)
    base = config.CALDERA_FAUCET["origin"]
    sub = config.CALDERA_FAUCET["rollup_subdomain"]
    inp = {"0": {"json": {"subdomain": sub}}}
    url = (
        f"{base}/api/trpc/hub.getRollupBySubdomain?batch=1"
        f"&input={quote(json.dumps(inp, separators=(',', ':')))}"
    )
    h = dict(ctx.headers)
    h["Accept"] = "application/json"
    h["Referer"] = base + "/"
    async with ctx.client.get(url, headers=h) as r:
        if r.status >= 400:
            text = await r.text()
            # Р­С‚Рѕ РІСЃРїРѕРјРѕРіР°С‚РµР»СЊРЅС‹Р№ ping-СЌРЅРґРїРѕРёРЅС‚: РЅР° 429 РЅРµ РѕСЃС‚Р°РЅР°РІР»РёРІР°РµРј РІРµСЃСЊ СЂР°РЅ.
            if r.status == 429:
                logger.warning(
                    f"[{ctx.account.address}] get_subdomain: HTTP 429 вЂ” РїСЂРѕРїСѓСЃРєР°СЋ С€Р°Рі"
                )
                return
            raise RuntimeError(f"get_subdomain HTTP {r.status}: {text[:300]}")
        await r.json()


def _capsolver_turnstile_error_is_transient(exc: CapSolverError) -> bool:
    code = (getattr(exc, "code", "") or "").upper()
    desc = (getattr(exc, "description", "") or "").lower()

    if code in {
        "ERROR_TASK_NOT_FOUND",
        "ERROR_TASKID_INVALID",
        "TIMEOUT",
        "HTTP_408",
        "HTTP_429",
        "HTTP_500",
        "HTTP_502",
        "HTTP_503",
        "HTTP_504",
        "BAD_JSON",
    }:
        return True

    return any(
        marker in desc
        for marker in (
            "task data has expired",
            "task not found",
            "temporarily unavailable",
            "timeout",
            "bad gateway",
            "service unavailable",
        )
    )


async def _solve_turnstile(ctx: StepContext) -> None:
    """Turnstile для Caldera faucet — только CapSolver (CAPSOLVER_API_KEY)."""
    if ctx.state.get("turnstile_token"):
        return

    if not config.CAPSOLVER_API_KEY:
        raise RuntimeError(
            f"[{ctx.account.address}] Caldera Turnstile: задайте CAPSOLVER_API_KEY."
        )

    sitekey = config.CALDERA_FAUCET["turnstile_sitekey"]
    pageurl = config.CALDERA_FAUCET["turnstile_pageurl"]

    prov = (config.TURNSTILE_PROVIDER or "auto").lower()
    if prov not in ("auto", "capsolver"):
        logger.warning(
            f"[{ctx.account.address}] TURNSTILE_PROVIDER={prov!r} — для Caldera используется только CapSolver."
        )

    max_retries = int(getattr(config, "CALDERA_TURNSTILE_SOLVE_RETRIES", 2))
    last_exc: CapSolverError | None = None
    for solve_try in range(1, max_retries + 1):
        try:
            async with CapSolver(
                client_key=config.CAPSOLVER_API_KEY,
                base_url=config.CAPSOLVER_BASE_URL,
                poll_interval=config.CAPSOLVER_POLL_INTERVAL,
                max_wait=config.CAPSOLVER_TIMEOUT,
                http_post_retries=config.CAPSOLVER_HTTP_RETRIES,
            ) as solver:
                token = await solver.solve_turnstile(
                    website_url=pageurl,
                    site_key=sitekey,
                )
            ctx.state["turnstile_token"] = token
            return
        except CapSolverError as exc:
            last_exc = exc
            if solve_try < max_retries and _capsolver_turnstile_error_is_transient(exc):
                pause = 2.0 * solve_try + random.uniform(0.5, 1.8)
                logger.warning(
                    f"[{ctx.account.address}] CapSolver transient ({exc.code}) "
                    f"solve retry {solve_try}/{max_retries} in {pause:.1f}s"
                )
                await asyncio.sleep(pause)
                continue
            raise RuntimeError(
                f"[{ctx.account.address}] CapSolver Turnstile failed: {exc}"
            ) from exc

    assert last_exc is not None
    raise RuntimeError(
        f"[{ctx.account.address}] CapSolver Turnstile failed: {last_exc}"
    )


async def _caldera_faucet_handle_inner_response(
    ctx: StepContext,
    inner: dict[str, Any],
    *,
    attempt: int,
    max_attempts: int,
) -> str:
    """
    Обработка JSON крана после POST.
    Возвращает: 'done' (успех или cooldown), 'continue', 'raise'.
    """
    tag = f"внутр.{attempt}/{max_attempts}"
    if inner.get("success"):
        tx = inner.get("transactionHash")
        ctx.state["tx_hash"] = tx
        ctx.state["faucet_done"] = True
        logger.success(
            f"[{ctx.account.address}] {tag} FAUCET OK tx={_tx_with_explorer(tx)}"
        )
        ctx.state.pop("turnstile_token", None)
        return "done"

    msg = str(inner.get("message", "")).lower()
    if any(k in msg for k in ("already", "claimed", "cooldown", "once per", "wait")):
        logger.warning(
            f"[{ctx.account.address}] {tag} faucet already claimed/cooldown: "
            f"{inner.get('message')}"
        )
        ctx.state["faucet_done"] = True
        ctx.state["faucet_cooldown"] = True
        ctx.state.pop("turnstile_token", None)
        return "done"

    retry_with_new_token = any(
        k in msg for k in ("validating your request", "turnstile", "captcha")
    )
    if retry_with_new_token:
        logger.warning(
            f"[{ctx.account.address}] {tag} faucet validation failed, "
            "new Turnstile (same page / same cookies)"
        )
        ctx.state.pop("turnstile_token", None)
        await _solve_turnstile(ctx)
        _restore_vercel_cookies(ctx)
        return "continue"

    blob = (msg + " " + str(inner).lower()).strip()
    retry_chain = any(
        k in blob
        for k in (
            "failed to send transaction",
            "failed to broadcast",
            "transaction failed",
            "rpc error",
            "replacement transaction underpriced",
            "nonce too low",
            "temporarily unavailable",
        )
    )
    if retry_chain and attempt < max_attempts:
        await asyncio.sleep(random.uniform(8.0, 18.0))
        if attempt >= 2:
            logger.warning(
                f"[{ctx.account.address}] {tag} faucet chain/backend: "
                f"{inner.get('message')!r} — backoff + новый Turnstile"
            )
            ctx.state.pop("turnstile_token", None)
            await _solve_turnstile(ctx)
        else:
            logger.warning(
                f"[{ctx.account.address}] {tag} faucet chain/backend: "
                f"{inner.get('message')!r} — backoff + тот же Turnstile"
            )
        _restore_vercel_cookies(ctx)
        return "continue"

    raise RuntimeError(f"{tag} faucet returned not success: {inner}")


async def _caldera_request_faucet_via_browser(
    ctx: StepContext,
    body: dict[str, Any],
    request_headers: dict[str, str] | None = None,
) -> str:
    base_o = config.CALDERA_FAUCET["origin"]
    fp = ctx.account.fingerprint
    locale, tz, viewport = _browser_profile(ctx)
    status, text, jar = await post_json_via_browser(
        base_url=base_o,
        endpoint_url=config.CALDERA_FAUCET["endpoint"],
        payload=body,
        user_agent=fp.get("user_agent", ""),
        accept_language=fp.get("accept_language", "en-US,en;q=0.9"),
        locale=locale,
        timezone_id=tz,
        viewport=viewport,
        proxy_url=_caldera_proxy_for_browser(ctx),
        cookie_jar=ctx.state.get("vercel_cookie_jar") or [],
        headless=config.BROWSER_HEADLESS,
        wait_seconds=config.BROWSER_WAIT_SECONDS,
        max_attempts=max(2, config.BROWSER_MAX_ATTEMPTS),
        request_headers=request_headers,
        auth_max_attempts=config.CALDERA_BROWSER_AUTH_SESSION_ATTEMPTS,
    )
    _remember_browser_cookie_jar(ctx, jar)
    if status >= 400 or status == 0:
        raise RuntimeError(f"faucet browser HTTP {status}: {text[:300]}")
    return text


async def _caldera_request_faucet_browser_loop(
    ctx: StepContext,
    *,
    base_o: str,
    fp: dict[str, Any],
    body: dict[str, Any],
    token: str,
    request_headers: dict[str, str],
    max_attempts: int,
    attempt_start: int = 1,
) -> None:
    locale, tz, viewport = _browser_profile(ctx)
    start = max(1, min(max_attempts, int(attempt_start)))
    logger.info(
        f"[{ctx.account.address}] faucet: одна вкладка hub, попытки {start}-{max_attempts} "
        "с новым Turnstile без reload"
    )

    soft_429 = bool(ctx.state.get("warmup_soft_429"))
    auth_checked = soft_429
    last_inner_browser: dict[str, Any] | None = None
    async with caldera_hub_page_session(
        base_url=base_o,
        user_agent=fp.get("user_agent", ""),
        accept_language=fp.get("accept_language", "en-US,en;q=0.9"),
        locale=locale,
        timezone_id=tz,
        viewport=viewport,
        proxy_url=_caldera_proxy_for_browser(ctx),
        cookie_jar=ctx.state.get("vercel_cookie_jar") or [],
        headless=config.BROWSER_HEADLESS,
        wait_seconds=config.BROWSER_WAIT_SECONDS,
    ) as (page, context, _browser):
        for attempt in range(start, max_attempts + 1):
            if not ctx.state.get("turnstile_token"):
                await _solve_turnstile(ctx)
            body["0"]["json"]["turnstileToken"] = ctx.state.get("turnstile_token") or token

            status, text, jar = await post_faucet_json_on_loaded_page(
                page,
                context,
                base_url=base_o,
                endpoint_url=config.CALDERA_FAUCET["endpoint"],
                payload=body,
                wait_seconds=config.BROWSER_WAIT_SECONDS,
                request_headers=request_headers,
                check_auth=not auth_checked,
                auth_max_attempts=config.CALDERA_BROWSER_AUTH_SESSION_ATTEMPTS,
                require_auth_session=not soft_429,
            )
            auth_checked = True
            _remember_browser_cookie_jar(ctx, jar)
            if status >= 400 or status == 0:
                auth_blocked = (
                    status in (0, 429)
                    and "auth/session blocked" in (text or "").lower()
                )
                if auth_blocked and not soft_429:
                    auth_checked = False
                if attempt < max_attempts and status in (0, 429, 502, 503, 504):
                    if auth_blocked:
                        logger.warning(
                            f"[{ctx.account.address}] внутр.{attempt}/{max_attempts} "
                            f"auth/session HTTP {status} — повтор POST"
                        )
                    else:
                        logger.warning(
                            f"[{ctx.account.address}] внутр.{attempt}/{max_attempts} "
                            f"faucet POST HTTP {status} — пауза, тот же Turnstile"
                        )
                    await asyncio.sleep(random.uniform(2.5, 6.0))
                    continue
                raise RuntimeError(f"faucet browser HTTP {status}: {text[:300]}")

            try:
                data = json.loads(text)
                inner = data[0]["result"]["data"]["json"]
            except (json.JSONDecodeError, KeyError, IndexError, TypeError):
                raise RuntimeError(f"faucet unexpected response: {text[:300]}")

            last_inner_browser = inner
            act = await _caldera_faucet_handle_inner_response(
                ctx, inner, attempt=attempt, max_attempts=max_attempts
            )
            if act == "done":
                return

    _last_msg = (
        (last_inner_browser or {}).get("message") if last_inner_browser else None
    )
    raise RuntimeError(
        f"[{ctx.account.address}] faucet: исчерпаны {max_attempts} POST на одной вкладке "
        f"(без reload); последнее сообщение крана: {_last_msg!r}"
    )


async def _caldera_request_faucet(ctx: StepContext) -> None:
    _restore_vercel_cookies(ctx)
    if not ctx.state.get("turnstile_token"):
        await _solve_turnstile(ctx)
    token = ctx.state.get("turnstile_token")
    if not token:
        raise RuntimeError("turnstile_token РѕС‚СЃСѓС‚СЃС‚РІСѓРµС‚ вЂ” С€Р°Рі capcha РЅРµ РІС‹РїРѕР»РЅРµРЅ")

    try:
        recipient = to_checksum_address(ctx.account.address)
    except Exception:
        recipient = ctx.account.address

    body = {
        "0": {
            "json": {
                "rollupSubdomain": config.CALDERA_FAUCET["rollup_subdomain"],
                "recipientAddress": recipient,
                "turnstileToken": token,
            }
        }
    }
    base_o = config.CALDERA_FAUCET["origin"]
    fp = ctx.account.fingerprint
    h = dict(ctx.headers)
    h["Content-Type"] = "application/json"
    h["Accept"] = "*/*"
    h["Origin"] = base_o
    h["Referer"] = base_o + "/"
    h["sec-fetch-dest"] = "empty"
    h["sec-fetch-mode"] = "cors"
    h["sec-fetch-site"] = "same-origin"
    h["x-trpc-source"] = "nextjs-react"
    h["x-requested-with"] = "XMLHttpRequest"
    if fp.get("sec_ch_ua"):
        h["sec-ch-ua"] = fp["sec_ch_ua"]
        h["sec-ch-ua-mobile"] = fp.get("sec_ch_ua_mobile", "?0")
        h["sec-ch-ua-platform"] = fp.get("sec_ch_ua_platform", '"Windows"')

    max_attempts = int(getattr(config, "CALDERA_FAUCET_MAX_ATTEMPTS", 8))

    use_browser_loop = bool(
        ctx.state.get("warmup_soft_429")
        or ctx.state.get("caldera_direct_network")
        or ctx.state.get("faucet_force_browser_loop")
    )

    if use_browser_loop:
        _restore_vercel_cookies(ctx)
        try:
            async with ctx.client.post(
                config.CALDERA_FAUCET["endpoint"], json=body, headers=h
            ) as r:
                text = await r.text()
                if r.status < 400:
                    data = json.loads(text)
                    inner = data[0]["result"]["data"]["json"]
                    act = await _caldera_faucet_handle_inner_response(
                        ctx, inner, attempt=1, max_attempts=max_attempts
                    )
                    if act == "done":
                        return
                elif r.status == 429:
                    logger.info(
                        f"[{ctx.account.address}] faucet: curl POST 429 — browser loop "
                        "(Turnstile уже есть)"
                    )
        except Exception as exc:
            logger.info(
                f"[{ctx.account.address}] faucet: curl POST перед browser: "
                f"{type(exc).__name__}"
            )
        return await _caldera_request_faucet_browser_loop(
            ctx,
            base_o=base_o,
            fp=fp,
            body=body,
            token=token,
            request_headers=h,
            max_attempts=max_attempts,
            attempt_start=1,
        )

    last_inner: dict[str, Any] | None = None
    for attempt in range(1, max_attempts + 1):
        body["0"]["json"]["turnstileToken"] = ctx.state.get("turnstile_token") or token
        try:
            async with ctx.client.post(
                config.CALDERA_FAUCET["endpoint"], json=body, headers=h
            ) as r:
                text = await r.text()
                if r.status >= 400:
                    if r.status == 429 and "Vercel Security Checkpoint" in text:
                        if config.CALDERA_FORCE_BROWSER_LOOP_ON_CHECKPOINT:
                            logger.info(
                                f"[{ctx.account.address}] faucet: curl got Vercel checkpoint, "
                                "перехожу в browser loop (одна вкладка)"
                            )
                            ctx.state["faucet_force_browser_loop"] = True
                            return await _caldera_request_faucet_browser_loop(
                                ctx,
                                base_o=base_o,
                                fp=fp,
                                body=body,
                                token=token,
                                request_headers=h,
                                max_attempts=max_attempts,
                                attempt_start=attempt,
                            )
                        logger.info(
                            f"[{ctx.account.address}] faucet: curl got Vercel checkpoint, "
                            "browser POST (отдельная сессия)"
                        )
                        text = await _caldera_request_faucet_via_browser(
                            ctx, body, request_headers=h
                        )
                    else:
                        raise RuntimeError(f"faucet HTTP {r.status}: {text[:300]}")
        except Exception as exc:
            if attempt < max_attempts and _caldera_faucet_transient_curl_error(exc):
                logger.warning(
                    f"[{ctx.account.address}] внутр.{attempt}/{max_attempts} faucet: сбой curl при POST "
                    f"({type(exc).__name__}) — пауза и повтор (тот же turnstile, новый POST)"
                )
                await asyncio.sleep(random.uniform(2.5, 6.0))
                continue
            raise

        try:
            data = json.loads(text)
            inner = data[0]["result"]["data"]["json"]
        except (json.JSONDecodeError, KeyError, IndexError, TypeError):
            raise RuntimeError(f"faucet unexpected response: {text[:300]}")

        last_inner = inner
        act = await _caldera_faucet_handle_inner_response(
            ctx, inner, attempt=attempt, max_attempts=max_attempts
        )
        if act == "done":
            return

    _tail = (last_inner or {}).get("message")
    raise RuntimeError(
        f"[{ctx.account.address}] faucet: исчерпаны {max_attempts} попыток (curl); "
        f"последнее сообщение крана: {_tail!r}"
    )


def _caldera_faucet_transient_curl_error(exc: BaseException) -> bool:
    """Обрыв HTTP/2, сеть — не повод съедать всю квоту капчи одним исключением."""
    s = str(exc).lower()
    return any(
        m in s
        for m in (
            "curl: (16)",
            "curl: (92)",
            "curl: (56)",
            "curl: (52)",
            "curl: (28)",
            "connection reset",
            "recv failure",
            "connection was reset",
            "timeout",
            "http error 502",
            "http error 503",
            "http error 504",
            "bad gateway",
            "gateway timeout",
        )
        )


def _caldera_metarouter_headers(ctx: StepContext) -> dict[str, str]:
    origin = str(
        config.CALDERA_FAUCET.get("origin") or "https://liteforge.hub.caldera.xyz"
    ).rstrip("/")
    sdk = str(config.CALDERA_BRIDGE.get("sdk_version", "1.0.8"))
    return {
        **ctx.headers,
        "accept": "application/json",
        "content-type": "application/json",
        "connect-protocol-version": "1",
        "origin": origin,
        "referer": origin + "/",
        "x-api-key": config.CALDERA_METAROUTER_API_KEY,
        "x-metalayer-sdk-version": sdk,
    }


async def _caldera_metarouter_post_with_client(
    client: HttpClient,
    ctx: StepContext,
    method: str,
    payload: dict[str, Any],
) -> dict[str, Any]:
    base = str(config.CALDERA_METAROUTER_BASE).rstrip("/")
    url = f"{base}/caldera.metarouter.v1.MetarouterService/{method}"
    async with client.post(
        url, json=payload, headers=_caldera_metarouter_headers(ctx)
    ) as r:
        text = await r.text()
        if r.status >= 400:
            raise RuntimeError(f"metarouter {method} HTTP {r.status}: {text[:500]}")
    return json.loads(text)


async def _caldera_metarouter_post(
    ctx: StepContext, method: str, payload: dict[str, Any]
) -> dict[str, Any]:
    return await _caldera_metarouter_post_with_client(ctx.client, ctx, method, payload)


def _caldera_bridge_parse_wei_field(raw: Any) -> int:
    if isinstance(raw, int):
        return raw
    if isinstance(raw, str):
        s = raw.strip()
        if s.startswith("0x") or s.startswith("0X"):
            return int(s, 16)
        return int(s)
    raise RuntimeError(f"unexpected wei field: {raw!r}")


async def _caldera_bridge_load_state(ctx: StepContext) -> None:
    if not ctx.account.persist_to_db:
        return
    st = database.get_caldera_bridge_state(ctx.account.id)
    if not st:
        return
    if st.get("source_tx_hash"):
        ctx.state["caldera_bridge_source_tx_hash"] = st["source_tx_hash"]
    if st.get("quote_id"):
        ctx.state["caldera_bridge_quote_id"] = st["quote_id"]
    if st.get("claim_done"):
        ctx.state["caldera_bridge_claim_done"] = True


async def _caldera_bridge_order_send(ctx: StepContext) -> None:
    if ctx.state.get("caldera_bridge_claim_done"):
        return
    if ctx.state.get("caldera_bridge_source_tx_hash"):
        logger.info(
            f"[{ctx.account.address}] caldera bridge: order уже в работе (из БД/сессии), "
            "пропускаем новый GetQuotes/send"
        )
        return

    addr = to_checksum_address(ctx.account.address)
    br = config.CALDERA_BRIDGE
    bal_hex = await _rpc_call(ctx, "eth_getBalance", [addr, "latest"])
    balance = int(bal_hex, 16)
    reserve = int(config.CALDERA_BRIDGE_RESERVE_WEI)
    amount_wei = balance - reserve
    if amount_wei <= 0:
        logger.warning(
            f"[{ctx.account.address}] caldera bridge: insufficient balance after reserve "
            f"({balance} wei, reserve {reserve}), skip"
        )
        return

    payload = {
        "sourceChainId": br["liteforge_chain_id"],
        "destinationChainId": br["destination_chain_id"],
        "sourceTokenAddress": br["source_token"],
        "destinationTokenAddress": br["destination_token"],
        "amount": str(amount_wei),
        "senderAddress": addr,
    }
    try:
        qresp = await _caldera_metarouter_post(ctx, "GetQuotes", payload)
    except Exception as exc:  # noqa: BLE001
        logger.warning(f"[{ctx.account.address}] caldera bridge GetQuotes: {exc}")
        return

    quotes = qresp.get("quotes") or []
    picked: dict[str, Any] | None = None
    for q in quotes:
        if q.get("provider") == "QUOTE_PROVIDER_NITRO_BRIDGE":
            picked = q
            break
    if not picked:
        picked = quotes[0] if quotes else None
    if not picked:
        logger.warning(f"[{ctx.account.address}] caldera bridge: no quotes from Metarouter")
        return

    quote_id = picked.get("quoteId")
    steps_l = picked.get("steps") or []
    tr: dict[str, Any] | None = None
    for st in steps_l:
        treq = (st or {}).get("transactionRequest") or {}
        if treq.get("type") == "TRANSACTION_TYPE_ORDER":
            tr = treq
            break
    if not tr:
        logger.warning(f"[{ctx.account.address}] caldera bridge: no ORDER step in quote")
        return

    if int(tr.get("chainId") or 0) != int(br["liteforge_chain_id"]):
        logger.warning(
            f"[{ctx.account.address}] caldera bridge: unexpected chainId {tr.get('chainId')}"
        )
        return

    to_a = to_checksum_address(tr["to"])
    data_hex = tr["data"]
    if not isinstance(data_hex, str) or not data_hex.startswith("0x"):
        raise RuntimeError("bridge ORDER calldata invalid")

    value_wei = _caldera_bridge_parse_wei_field(tr.get("value", "0"))
    if value_wei > amount_wei:
        value_wei = amount_wei

    fr = tr.get("from")
    if fr and to_checksum_address(str(fr)).lower() != addr.lower():
        logger.warning(
            f"[{ctx.account.address}] caldera bridge: quote `from` mismatch, abort"
        )
        return

    ok = await _eth_send_legacy_signed(
        ctx,
        rpc_url=config.LITEFORGE_RPC_URL,
        to_addr=to_a,
        data_hex=data_hex,
        value_wei=value_wei,
        gas_hint=int(config.CALDERA_BRIDGE_ORDER_GAS_HINT),
        log_label="caldera_bridge_order",
        record_tx_hash_under="caldera_bridge_source_tx_hash",
    )
    if not ok:
        return

    txh = ctx.state.get("caldera_bridge_source_tx_hash")
    if not quote_id or not txh:
        logger.warning(
            f"[{ctx.account.address}] caldera bridge: missing quoteId or tx hash after send"
        )
        return

    ctx.state["caldera_bridge_quote_id"] = quote_id
    try:
        await _caldera_metarouter_post(
            ctx,
            "RegisterOrderEvent",
            {
                "orderId": quote_id,
                "transactionType": "TRANSACTION_TYPE_ORDER",
                "chain": {
                    "id": int(br["liteforge_chain_id"]),
                    "architecture": "CHAIN_ARCHITECTURE_ETHEREUM",
                },
                "transactionHash": txh,
            },
        )
    except Exception as exc:  # noqa: BLE001
        logger.warning(
            f"[{ctx.account.address}] caldera bridge RegisterOrderEvent ORDER: {exc}"
        )

    if ctx.account.persist_to_db:
        database.merge_caldera_bridge_state(
            ctx.account.id,
            {
                "source_tx_hash": txh,
                "quote_id": quote_id,
                "claim_done": False,
            },
        )


def _caldera_bridge_transient_metarouter_error(exc: BaseException) -> bool:
    s = str(exc).lower()
    return any(
        m in s
        for m in (
            "curl: (16)",
            "curl: (60)",
            "curl: (92)",
            "curl: (56)",
            "curl: (52)",
            "curl: (28)",
            "connection reset",
            "recv failure",
            "timeout",
            "ssl certificate",
            "certificate problem",
            "unable to get local issuer",
            "http error 502",
            "http error 503",
            "http error 504",
        )
    )


def _caldera_bridge_build_rotate_ctx(
    account: Account,
    *,
    proxy_url: str | None,
    pool: Any,
) -> dict[str, Any] | None:
    """Контекст для worker._maybe_rotate при GetOrder (и в вотчере)."""
    if not proxy_url or getattr(config, "FARM_DIRECT_IP", False):
        return None
    cur = Proxy(
        url=proxy_url,
        type=getattr(account, "proxy_type", None) or "static",
        region=account.region,
        rotation_url=getattr(account, "proxy_rotation_url", None),
        label=proxy_pool._short_label(proxy_url),
    )
    return {"account": account, "current": cur, "pool": pool}


async def _caldera_bridge_maybe_rotate_proxy(ctx: StepContext, exc: BaseException) -> bool:
    box = ctx.state.get("_proxy_rotate_ctx")
    if not box:
        return False
    current = box.get("current")
    if current is None:
        return False
    import worker as worker_mod

    ok = await worker_mod._maybe_rotate(
        box["account"], current, box.get("pool"), exc
    )
    if ok:
        ctx.proxy = current.url
    return bool(ok)


async def _caldera_bridge_poll_order(ctx: StepContext) -> dict[str, Any] | None:
    br = config.CALDERA_BRIDGE
    txh = ctx.state.get("caldera_bridge_source_tx_hash")
    if not txh:
        return None
    payload = {
        "sourceTransaction": {
            "transactionHash": txh,
            "chainId": int(br["liteforge_chain_id"]),
        },
        "includeNextSteps": True,
    }
    imp = pick_impersonate(ctx.account.fingerprint.get("user_agent", ""))
    for attempt in range(1, 4):
        try:
            if attempt == 1:
                return await _caldera_metarouter_post_with_client(
                    ctx.client, ctx, "GetOrder", payload
                )
            box = ctx.state.get("_proxy_rotate_ctx") or {}
            cur = box.get("current")
            proxy_for_req = cur.url if cur is not None else ctx.proxy
            async with HttpClient(
                impersonate=imp,
                proxy=proxy_for_req,
                timeout=config.REQUEST_TIMEOUT,
                verify=config.VERIFY_SSL,
            ) as c2:
                return await _caldera_metarouter_post_with_client(
                    c2, ctx, "GetOrder", payload
                )
        except Exception as exc:  # noqa: BLE001
            if attempt < 3 and _caldera_bridge_transient_metarouter_error(exc):
                if await _caldera_bridge_maybe_rotate_proxy(ctx, exc):
                    logger.info(
                        f"[{ctx.account.address}] caldera bridge GetOrder: "
                        f"смена прокси, повтор {attempt + 1}/3"
                    )
                await asyncio.sleep(1.0 + random.uniform(0, 1.5) * attempt)
                continue
            logger.warning(f"[{ctx.account.address}] caldera bridge GetOrder: {exc}")
            return None
    return None


def _caldera_bridge_claim_transaction_request(
    order: dict[str, Any],
) -> dict[str, Any] | None:
    for step in order.get("nextSteps") or []:
        treq = (step or {}).get("transactionRequest") or {}
        if treq.get("type") == "TRANSACTION_TYPE_CLAIM":
            return treq
    return None


def _caldera_bridge_claim_pacer_lock() -> asyncio.Lock:
    global _CALDERA_BRIDGE_CLAIM_PACER_LOCK, _CALDERA_BRIDGE_CLAIM_PACER_LOOP
    loop = asyncio.get_running_loop()
    if (
        _CALDERA_BRIDGE_CLAIM_PACER_LOCK is None
        or _CALDERA_BRIDGE_CLAIM_PACER_LOOP is not loop
    ):
        _CALDERA_BRIDGE_CLAIM_PACER_LOCK = asyncio.Lock()
        _CALDERA_BRIDGE_CLAIM_PACER_LOOP = loop
    return _CALDERA_BRIDGE_CLAIM_PACER_LOCK


async def _caldera_bridge_sleep_or_shutdown(
    delay: float,
    shutdown_event: asyncio.Event | None,
) -> bool:
    if delay <= 0:
        return False
    if shutdown_event is None:
        await asyncio.sleep(delay)
        return False
    try:
        await asyncio.wait_for(shutdown_event.wait(), timeout=delay)
        return True
    except asyncio.TimeoutError:
        return False


async def _caldera_bridge_execute_claim(
    ctx: StepContext,
    order: dict[str, Any],
    claim_tr: dict[str, Any],
) -> bool:
    """Отправка claim tx + RegisterOrderEvent + БД. True при успешном майне."""
    if int(claim_tr.get("chainId") or 0) != int(config.CALDERA_BRIDGE["destination_chain_id"]):
        logger.warning(
            f"[{ctx.account.address}] caldera bridge claim: unexpected chain "
            f"{claim_tr.get('chainId')}"
        )
        return False

    to_a = to_checksum_address(claim_tr["to"])
    data_hex = claim_tr["data"]
    value_wei = _caldera_bridge_parse_wei_field(claim_tr.get("value", 0))

    rpc_sep = config.CALDERA_SEPOLIA_RPC_URL
    if not rpc_sep:
        raise RuntimeError("CALDERA_SEPOLIA_RPC_URL empty — нужен RPC для claim на Sepolia")

    ok = await _eth_send_legacy_signed(
        ctx,
        rpc_url=rpc_sep,
        to_addr=to_a,
        data_hex=data_hex,
        value_wei=value_wei,
        gas_hint=int(config.CALDERA_BRIDGE_CLAIM_GAS_HINT),
        log_label="caldera_bridge_claim",
        record_tx_hash_under="caldera_bridge_claim_tx_hash",
    )
    if not ok:
        return False

    claim_tx = ctx.state.get("caldera_bridge_claim_tx_hash")
    quote_id = (
        ctx.state.get("caldera_bridge_quote_id") or order.get("quoteId") or order.get("id")
    )
    if not claim_tx or not quote_id:
        logger.warning(
            f"[{ctx.account.address}] caldera bridge claim: missing hash or orderId "
            "for RegisterOrderEvent"
        )
        ctx.state["caldera_bridge_claim_done"] = True
        return False

    try:
        await _caldera_metarouter_post(
            ctx,
            "RegisterOrderEvent",
            {
                "orderId": quote_id,
                "transactionType": "TRANSACTION_TYPE_CLAIM",
                "chain": {
                    "id": int(config.CALDERA_BRIDGE["destination_chain_id"]),
                    "architecture": "CHAIN_ARCHITECTURE_ETHEREUM",
                },
                "transactionHash": claim_tx,
            },
        )
    except Exception as exc:  # noqa: BLE001
        logger.warning(
            f"[{ctx.account.address}] caldera bridge RegisterOrderEvent CLAIM: {exc}"
        )

    ctx.state["caldera_bridge_claim_done"] = True
    if ctx.account.persist_to_db:
        database.merge_caldera_bridge_state(ctx.account.id, {"claim_done": True})
    return True


async def _caldera_bridge_execute_claim_paced(
    ctx: StepContext,
    order: dict[str, Any],
    claim_tr: dict[str, Any],
    *,
    shutdown_event: asyncio.Event | None = None,
) -> bool:
    global _CALDERA_BRIDGE_LAST_CLAIM_FINISHED_AT
    lock = _caldera_bridge_claim_pacer_lock()
    async with lock:
        lo, hi = config.CALDERA_BRIDGE_CLAIM_DELAY_RANGE
        gap = random.uniform(float(lo), float(hi)) if hi > 0 else 0.0
        if _CALDERA_BRIDGE_LAST_CLAIM_FINISHED_AT > 0 and gap > 0:
            wait = max(0.0, _CALDERA_BRIDGE_LAST_CLAIM_FINISHED_AT + gap - time.monotonic())
            if wait > 0:
                logger.info(
                    f"[{ctx.account.address}] caldera bridge claim: pause {wait:.1f}s "
                    "before next claim"
                )
                if await _caldera_bridge_sleep_or_shutdown(wait, shutdown_event):
                    return False
        try:
            return await _caldera_bridge_execute_claim(ctx, order, claim_tr)
        finally:
            _CALDERA_BRIDGE_LAST_CLAIM_FINISHED_AT = time.monotonic()


async def _caldera_bridge_single_tick(
    ctx: StepContext,
    *,
    shutdown_event: asyncio.Event | None = None,
) -> bool:
    """
    Один GetOrder и при готовности — claim.
    True — дальше тикать не нужно (terminal / нет работы).
    """
    if ctx.state.get("caldera_bridge_claim_done"):
        return True
    if not ctx.state.get("caldera_bridge_source_tx_hash"):
        return True

    resp = await _caldera_bridge_poll_order(ctx)
    if resp is None:
        return False

    order = resp.get("order") or {}
    status = order.get("status")
    if status == "ORDER_STATUS_FULFILLED":
        ctx.state["caldera_bridge_claim_done"] = True
        logger.info(f"[{ctx.account.address}] caldera bridge watcher: order fulfilled")
        if ctx.account.persist_to_db:
            database.merge_caldera_bridge_state(ctx.account.id, {"claim_done": True})
        return True
    if status == "ORDER_STATUS_READY_TO_CLAIM":
        claim_tr = _caldera_bridge_claim_transaction_request(order)
        if claim_tr:
            ctx.state["caldera_bridge_ready"] = True
            return await _caldera_bridge_execute_claim_paced(
                ctx,
                order,
                claim_tr,
                shutdown_event=shutdown_event,
            )
        return False
    return False


async def _caldera_bridge_wait_ready(ctx: StepContext) -> None:
    if ctx.state.get("caldera_bridge_claim_done"):
        return
    if not ctx.state.get("caldera_bridge_source_tx_hash"):
        return

    deadline = time.monotonic() + float(config.CALDERA_BRIDGE_WAIT_SECS)
    poll = float(config.CALDERA_BRIDGE_POLL_SECS)

    while time.monotonic() < deadline:
        resp = await _caldera_bridge_poll_order(ctx)
        order = (resp or {}).get("order") or {}
        status = order.get("status")
        if status == "ORDER_STATUS_READY_TO_CLAIM":
            ctx.state["caldera_bridge_ready"] = True
            logger.info(
                f"[{ctx.account.address}] caldera bridge: ready to claim (GetOrder)"
            )
            return
        if status == "ORDER_STATUS_FULFILLED":
            ctx.state["caldera_bridge_claim_done"] = True
            logger.info(
                f"[{ctx.account.address}] caldera bridge: already fulfilled, skip wait/claim"
            )
            if ctx.account.persist_to_db:
                database.merge_caldera_bridge_state(ctx.account.id, {"claim_done": True})
            return
        await asyncio.sleep(poll + random.uniform(-5.0, 15.0))

    logger.warning(
        f"[{ctx.account.address}] caldera bridge: waited {config.CALDERA_BRIDGE_WAIT_SECS}s "
        "— still not READY_TO_CLAIM; claim step may retry within grace"
    )


async def _caldera_bridge_claim_execute(
    ctx: StepContext,
    shutdown_event: asyncio.Event | None = None,
) -> None:
    """Инлайн-режим: опрос GetOrder + клейм в одном шаге (до CALDERA_BRIDGE_CLAIM_GRACE_SECS)."""
    if ctx.state.get("caldera_bridge_claim_done"):
        return
    if not ctx.state.get("caldera_bridge_source_tx_hash"):
        return

    grace_deadline = time.monotonic() + float(config.CALDERA_BRIDGE_CLAIM_GRACE_SECS)
    while time.monotonic() < grace_deadline:
        if await _caldera_bridge_single_tick(ctx, shutdown_event=shutdown_event):
            return
        if await _caldera_bridge_sleep_or_shutdown(
            float(config.CALDERA_BRIDGE_POLL_SECS),
            shutdown_event,
        ):
            return

    logger.warning(
        f"[{ctx.account.address}] caldera bridge claim: order not ready after grace, skip"
    )


def caldera_bridge_steps() -> list[Step]:
    steps: list[Step] = [
        ("bridge_load_state", _caldera_bridge_load_state),
        ("bridge_order_send", _caldera_bridge_order_send),
    ]
    if config.CALDERA_BRIDGE_INLINE_WAIT_CLAIM:
        steps.extend(
            [
                ("bridge_wait_ready", _caldera_bridge_wait_ready),
                ("bridge_claim_execute", _caldera_bridge_claim_execute),
            ]
        )
    return steps


async def run_caldera_bridge_tail_after_pipeline(
    account: Account,
    *,
    headers: dict[str, str],
    impersonate: str,
    current: Any,
    shutdown_event: asyncio.Event,
) -> None:
    """
    После успешного пайплайна: при выключенном async-watcher — ждём и клеймим на месте.
    При CALDERA_BRIDGE_ASYNC_WATCHER клеймит фоновый цикл (не блокируем семафор на часы).
    """
    if not getattr(config, "CALDERA_BRIDGE_TAIL_AFTER_PIPELINE", False):
        return
    if getattr(config, "CALDERA_BRIDGE_ASYNC_WATCHER", True):
        return
    if shutdown_event.is_set():
        return
    if not account.persist_to_db:
        return
    st = database.get_caldera_bridge_state(account.id)
    if not (st.get("source_tx_hash") and not st.get("claim_done")):
        return

    proxy_url = current.url if current else None
    account_state: dict[str, Any] = {
        "caldera_bridge_source_tx_hash": st["source_tx_hash"],
    }
    if st.get("quote_id"):
        account_state["caldera_bridge_quote_id"] = st["quote_id"]

    logger.info(
        f"[{account.address}] caldera bridge tail: pending claim по БД — wait+claim "
        "(после пайплайна)"
    )
    async with HttpClient(
        impersonate=impersonate,
        proxy=proxy_url,
        timeout=config.REQUEST_TIMEOUT,
        verify=config.VERIFY_SSL,
    ) as client:
        ctx = StepContext(
            client=client,
            account=account,
            headers=headers,
            state=account_state,
            proxy=proxy_url,
        )
        await _caldera_bridge_wait_ready(ctx)
        await _caldera_bridge_claim_execute(ctx, shutdown_event=shutdown_event)


async def caldera_bridge_watcher_process_one(
    account: Account,
    *,
    impersonate: str,
    headers: dict[str, str],
    proxy_url: str | None,
    shutdown_event: asyncio.Event,
    pool: Any = None,
) -> None:
    if shutdown_event.is_set():
        return
    st = database.get_caldera_bridge_state(account.id)
    if not (st.get("source_tx_hash") and not st.get("claim_done")):
        return
    account_state: dict[str, Any] = {
        "caldera_bridge_source_tx_hash": st["source_tx_hash"],
    }
    if st.get("quote_id"):
        account_state["caldera_bridge_quote_id"] = st["quote_id"]
    rcx = _caldera_bridge_build_rotate_ctx(account, proxy_url=proxy_url, pool=pool)
    if rcx:
        account_state["_proxy_rotate_ctx"] = rcx
    async with HttpClient(
        impersonate=impersonate,
        proxy=proxy_url,
        timeout=config.REQUEST_TIMEOUT,
        verify=config.VERIFY_SSL,
    ) as client:
        ctx = StepContext(
            client=client,
            account=account,
            headers=headers,
            state=account_state,
            proxy=proxy_url,
        )
        await _caldera_bridge_single_tick(ctx, shutdown_event=shutdown_event)


async def run_caldera_bridge_async_watcher_loop(
    shutdown_event: asyncio.Event,
    workers_done: asyncio.Event,
    *,
    pool: Any = None,
) -> None:
    """
    Фоновый опрос Metarouter + клейм по всем аккаунтам с pending в БД.
    Работает параллельно воркерам пайплайна; после завершения воркеров ещё до DRAIN_SEC.
    """
    _ = pool
    if not getattr(config, "CALDERA_BRIDGE_ASYNC_WATCHER", True):
        return

    sem = asyncio.Semaphore(int(config.CALDERA_BRIDGE_WATCH_MAX_CONCURRENT))
    poll = float(config.CALDERA_BRIDGE_WATCH_POLL_SECS)
    drain_extra = float(config.CALDERA_BRIDGE_POST_WORKERS_DRAIN_SEC)
    drain_deadline: float | None = None
    claim_delay_lo, claim_delay_hi = config.CALDERA_BRIDGE_CLAIM_DELAY_RANGE

    logger.info(
        "caldera bridge watcher: старт (GetOrder + claim по БД, "
        f"poll={poll}s, max_concurrent={config.CALDERA_BRIDGE_WATCH_MAX_CONCURRENT}, "
        f"claim_delay={claim_delay_lo:g}-{claim_delay_hi:g}s)"
    )

    while not shutdown_event.is_set():
        if workers_done.is_set():
            if drain_deadline is None:
                drain_deadline = time.monotonic() + drain_extra
            if time.monotonic() >= drain_deadline:
                break

        accounts = database.get_accounts_with_pending_bridge_claim()
        if accounts:

            async def _one(acc: Account) -> None:
                async with sem:
                    if shutdown_event.is_set():
                        return
                    hdrs = headers_from_fingerprint(acc.fingerprint)
                    imp = pick_impersonate(acc.fingerprint.get("user_agent", ""))
                    purl = acc.proxy if acc.proxy and not getattr(config, "FARM_DIRECT_IP", False) else None
                    await caldera_bridge_watcher_process_one(
                        acc,
                        impersonate=imp,
                        headers=hdrs,
                        proxy_url=purl,
                        shutdown_event=shutdown_event,
                        pool=pool,
                    )

            await asyncio.gather(*(_one(a) for a in accounts), return_exceptions=True)

        try:
            await asyncio.wait_for(shutdown_event.wait(), timeout=poll)
        except asyncio.TimeoutError:
            pass

    logger.info("caldera bridge watcher: стоп")


def caldera_faucet_steps() -> list[Step]:
    return [
        ("solve_vercel", _caldera_solve_vercel),
        ("warmup", _caldera_warmup),
        ("get_subdomain", _caldera_get_subdomain),
        ("solve_turnstile", _solve_turnstile),
        ("request_faucet", _caldera_request_faucet),
    ]


# ---------------------------------------------------------------------------
# litvm.com вЂ” Р·Р°РіР»СѓС€РєР°
# ---------------------------------------------------------------------------


async def _litvm_warmup(ctx: StepContext) -> None:
    async with ctx.client.get("https://testnet.litvm.com/", headers=ctx.headers) as r:
        await r.read()


async def _litvm_claim_stub(ctx: StepContext) -> None:
    raise NotImplementedError(
        "litvm_claim: РїСЂРёС€Р»РёС‚Рµ HAR СЃ СЂРµР°Р»СЊРЅС‹РјРё Р·Р°РїСЂРѕСЃР°РјРё вЂ” "
        "РїСЂРёСЃР»Р°РЅРЅС‹Р№ testnet.litvm.com.har РЅРµ СЃРѕРґРµСЂР¶РёС‚ entries."
    )


def litvm_claim_steps() -> list[Step]:
    return [
        ("warmup", _litvm_warmup),
        ("claim", _litvm_claim_stub),
    ]


# ---------------------------------------------------------------------------
# Р—Р°РіСЂСѓР·РєР° РїРѕР»СЊР·РѕРІР°С‚РµР»СЊСЃРєРѕРіРѕ HAR
# ---------------------------------------------------------------------------


def load_har(
    path: str | Path,
    url_filter: Callable[[str], bool] | None = None,
    methods: tuple[str, ...] = ("GET", "POST", "PUT", "PATCH", "DELETE"),
) -> list[Step]:
    """
    Р—Р°РіСЂСѓР¶Р°РµС‚ HAR Рё РїСЂРµРІСЂР°С‰Р°РµС‚ РµРіРѕ entries РІ Р»РёРЅРµР№РЅС‹Рµ С€Р°РіРё.
    """
    har = json.loads(Path(path).read_text(encoding="utf-8"))
    entries = har["log"]["entries"]
    steps: list[Step] = []

    for i, entry in enumerate(entries):
        req = entry["request"]
        method = req["method"].upper()
        url = req["url"]
        if method not in methods:
            continue
        if url_filter and not url_filter(url):
            continue

        body_text = None
        if "postData" in req:
            body_text = req["postData"].get("text")

        skip = {
            ":authority", ":method", ":path", ":scheme",
            "host", "content-length", "cookie",
            "accept-encoding",
        }
        custom_headers = {
            h["name"]: h["value"]
            for h in req.get("headers", [])
            if not h["name"].startswith(":") and h["name"].lower() not in skip
        }

        async def _replay(ctx: StepContext, _m=method, _u=url, _b=body_text, _h=custom_headers) -> None:
            merged = {**ctx.headers, **_h}
            data = _b.encode("utf-8") if _b is not None else None
            async with ctx.client.request(_m, _u, headers=merged, data=data) as r:
                await r.read()
                if r.status >= 400:
                    raise RuntimeError(f"HAR step HTTP {r.status} on {_u}")

        steps.append((f"har_{i}_{method}", _replay))

    return steps


def _extract_har_requests(
    path: str | Path,
    url_filter: Callable[[str], bool] | None = None,
    methods: tuple[str, ...] = ("GET", "POST", "PUT", "PATCH", "DELETE"),
) -> list[dict[str, Any]]:
    har = json.loads(Path(path).read_text(encoding="utf-8"))
    entries = har["log"]["entries"]
    out: list[dict[str, Any]] = []
    skip = {
        ":authority", ":method", ":path", ":scheme",
        "host", "content-length", "cookie",
        "accept-encoding",
    }
    for entry in entries:
        req = entry.get("request", {})
        method = str(req.get("method", "")).upper()
        url = str(req.get("url", ""))
        if not method or not url:
            continue
        if method not in methods:
            continue
        if url_filter and not url_filter(url):
            continue

        post_data = req.get("postData", {}) or {}
        body_text = post_data.get("text")
        custom_headers = {
            h["name"]: h["value"]
            for h in req.get("headers", [])
            if not h["name"].startswith(":") and h["name"].lower() not in skip
        }
        out.append(
            {
                "method": method,
                "url": url,
                "body_text": body_text,
                "headers": custom_headers,
            }
        )
    return out


def _make_replay_step(
    name: str,
    method: str,
    url: str,
    body_text: str | None,
    custom_headers: dict[str, str],
    delay_range: tuple[float, float] | None = None,
) -> Step:
    async def _replay(ctx: StepContext, _m=method, _u=url, _b=body_text, _h=custom_headers) -> None:
        if delay_range:
            lo, hi = delay_range
            await asyncio.sleep(random.uniform(lo, hi))
        merged = {**ctx.headers, **_h}
        data = _b.encode("utf-8") if _b is not None else None
        async with ctx.client.request(_m, _u, headers=merged, data=data) as r:
            await r.read()
            if r.status >= 400:
                raise RuntimeError(f"HAR step HTTP {r.status} on {_u}")

    return (name, _replay)


def lester_randomized_steps() -> list[Step]:
    requests = _extract_har_requests(
        config.HAR_FILE,
        url_filter=lambda u: (
            "lester-labs.com" in u
            or "liteforge.rpc.caldera.xyz/infra-partner-http" in u
            or "api.coingecko.com" in u
            or "api.blockcypher.com" in u
        ),
    )
    if not requests:
        raise RuntimeError(f"Lester HAR has no replayable entries: {config.HAR_FILE}")

    warmup: list[dict[str, Any]] = []
    deploy_candidates: list[dict[str, Any]] = []
    supply_candidates: list[dict[str, Any]] = []

    for req in requests:
        body_l = (req.get("body_text") or "").lower()
        method = req["method"]
        url = req["url"]
        is_rpc = "liteforge.rpc.caldera.xyz/infra-partner-http" in url and method == "POST"
        is_supply = "supply" in body_l
        is_deploy = "deploy" in body_l or "eth_sendrawtransaction" in body_l or "eth_sendtransaction" in body_l

        if is_supply:
            supply_candidates.append(req)
            continue
        if is_deploy or is_rpc:
            deploy_candidates.append(req)
            continue
        warmup.append(req)

    if not deploy_candidates:
        deploy_candidates = [r for r in requests if r["method"] in ("GET", "POST")]

    # Если в HAR не нашлись явные supply-запросы, крутим random по deploy/RPC.
    if not supply_candidates:
        supply_candidates = list(deploy_candidates)

    steps: list[Step] = []
    for i, req in enumerate(warmup[:12]):
        steps.append(
            _make_replay_step(
                f"lester_warmup_{i}_{req['method']}",
                req["method"],
                req["url"],
                req["body_text"],
                req["headers"],
                None,
            )
        )

    for i, req in enumerate(deploy_candidates):
        steps.append(
            _make_replay_step(
                f"lester_deploy_{i}_{req['method']}",
                req["method"],
                req["url"],
                req["body_text"],
                req["headers"],
                config.LESTER_DEPLOY_DELAY_RANGE,
            )
        )

    min_s, max_s = config.LESTER_SUPPLY_COUNT_RANGE
    supply_count = random.randint(min_s, max_s)
    for i in range(supply_count):
        req = random.choice(supply_candidates)
        steps.append(
            _make_replay_step(
                f"lester_supply_{i}_{req['method']}",
                req["method"],
                req["url"],
                req["body_text"],
                req["headers"],
                config.LESTER_SUPPLY_DELAY_RANGE,
            )
        )

    return steps


async def _rpc_call(ctx: StepContext, method: str, params: list[Any]) -> Any:
    body = {"jsonrpc": "2.0", "id": random.randint(1, 10_000_000), "method": method, "params": params}
    async with ctx.client.post(config.LITEFORGE_RPC_URL, json=body, headers=ctx.headers) as r:
        text = await r.text()
        if r.status >= 400:
            raise RuntimeError(f"RPC HTTP {r.status}: {text[:300]}")
    data = json.loads(text)
    if data.get("error"):
        raise RuntimeError(f"RPC {method} error: {data['error']}")
    return data.get("result")


def _estimate_gas_error_is_fatal(exc: BaseException) -> bool:
    msg = str(exc).lower()
    return any(
        marker in msg
        for marker in (
            "execution reverted",
            "insufficient funds",
            "insufficient balance",
            "gas required exceeds allowance",
            "always failing transaction",
        )
    )


def _gas_with_safety_buffer(
    est_gas: int | None,
    gas_hint: int,
    gas_jitter_range: tuple[int, int] | None = None,
) -> int:
    if gas_jitter_range is not None:
        lo, hi = int(gas_jitter_range[0]), int(gas_jitter_range[1])
        if hi < lo:
            lo, hi = hi, lo
        hinted = random.randint(lo, hi)
    else:
        hinted = int(gas_hint)
    if est_gas is None:
        return max(21_000, hinted)
    buffered = int(est_gas * 1.08) + random.randint(0, max(1, min(10_000, est_gas // 40)))
    return max(buffered, hinted)


async def _native_balance_wei(ctx: StepContext, address: str | None = None) -> int:
    addr = to_checksum_address(address or ctx.account.address)
    bal_hex = await _rpc_call(ctx, "eth_getBalance", [addr, "latest"])
    return int(str(bal_hex), 16)


async def _erc20_balance_of(ctx: StepContext, token_addr: str, owner_addr: str) -> int:
    owner_word = to_checksum_address(owner_addr)[2:].lower().rjust(64, "0")
    bal_hex = await _rpc_call(
        ctx,
        "eth_call",
        [{"to": to_checksum_address(token_addr), "data": "0x70a08231" + owner_word}, "latest"],
    )
    return int(str(bal_hex), 16)


async def _rpc_call_at(
    ctx: StepContext,
    rpc_url: str,
    method: str,
    params: list[Any],
    *,
    http_client: HttpClient | None = None,
) -> Any:
    """Произвольный JSON-RPC endpoint (вне LiteForge)."""
    rpc_url = config.normalize_rpc_sepolia_org_url(rpc_url)
    body = {"jsonrpc": "2.0", "id": random.randint(1, 10_000_000), "method": method, "params": params}
    cli = http_client or ctx.client
    async with cli.post(rpc_url.rstrip("/"), json=body, headers=ctx.headers) as r:
        text = await r.text()
        if r.status >= 400:
            raise RuntimeError(f"RPC HTTP {r.status}: {text[:300]}")
    data = json.loads(text)
    if data.get("error"):
        raise RuntimeError(f"RPC {method} error: {data['error']}")
    return data.get("result")


def _onchaingm_referral_bytes32() -> bytes:
    raw = (getattr(config, "ONCHAINGM_REFERRAL_BYTES32", "") or "").strip().lower().replace(
        "0x", ""
    )
    if raw:
        if len(raw) % 2:
            raise RuntimeError("ONCHAINGM_REFERRAL_BYTES32: нечётная длина hex")
        if len(raw) > 64:
            raise RuntimeError(
                "ONCHAINGM_REFERRAL_BYTES32 не длиннее 64 hex символов (32 байта)"
            )
        if any(c not in "0123456789abcdef" for c in raw):
            raise RuntimeError("ONCHAINGM_REFERRAL_BYTES32: только hex")
        padded = raw.zfill(64)
        return bytes.fromhex(padded)
    default = getattr(config, "ONCHAINGM_DEFAULT_REFERRAL_BYTES32", "").strip().lower().replace(
        "0x", ""
    )
    if len(default) % 2:
        raise RuntimeError("ONCHAINGM_DEFAULT_REFERRAL_BYTES32: нечётная длина hex")
    if len(default) > 64:
        raise RuntimeError("default referral hex длиннее 32 байт")
    return bytes.fromhex(default.zfill(64))


def _onchaingm_liteforge_gm_calldata(referral_32: bytes) -> str:
    """onChainGM(uint256,bytes32) — первый слот 0, второй referral blob (как в explorer)."""
    if len(referral_32) != 32:
        raise ValueError("referral must be 32 bytes")
    head = (0).to_bytes(32, "big").hex()
    return "0x84a3bb6b" + head + referral_32.hex()


def _onchaingm_liteforge_deploy_calldata(referral_32: bytes) -> str:
    """deploy() + bytes32 referral tail."""
    if len(referral_32) != 32:
        raise ValueError("referral must be 32 bytes")
    return "0x775c300c" + referral_32.hex()


def _rpc_error_is_sepolia_claim_insufficient_native(exc: BaseException) -> bool:
    """Клейм на Sepolia: нет ETH под gas (ротация прокси/RPC не поможет)."""
    s = str(exc).lower()
    if "insufficient funds" not in s and "insufficient balance" not in s:
        return False
    return (
        "balance 0" in s
        or "overshot" in s
        or "gas * price + value" in s
        or "eth_sendrawtransaction" in s
    )


async def _eth_send_legacy_signed(
    ctx: StepContext,
    *,
    rpc_url: str,
    to_addr: str,
    data_hex: str,
    value_wei: int,
    gas_hint: int,
    log_label: str,
    ctx_state_reverted: str | None = None,
    ctx_state_skipped: str | None = None,
    record_tx_hash_under: str | None = None,
) -> bool:
    """Подпись legacy tx и eth_sendRawTransaction. True если receipt status ok."""
    from_addr = to_checksum_address(ctx.account.address)
    to_cs = to_checksum_address(to_addr)
    rpc_url = config.normalize_rpc_sepolia_org_url(rpc_url)
    sep_cfg = config.normalize_rpc_sepolia_org_url(
        config.CALDERA_SEPOLIA_RPC_URL
    ).rstrip("/")
    is_sepolia = rpc_url.rstrip("/") == sep_cfg
    try:
        max_attempts = max(1, int(getattr(config, "CALDERA_SEPOLIA_RPC_PROXY_RETRIES", 4)))
    except (TypeError, ValueError):
        max_attempts = 4
    if not is_sepolia:
        max_attempts = 1

    rpc_urls = (
        config.caldera_sepolia_rpc_cycle_urls() if is_sepolia else [rpc_url]
    )

    imp = pick_impersonate(ctx.account.fingerprint.get("user_agent", ""))
    farm_direct = getattr(config, "FARM_DIRECT_IP", False)

    async def _run_with_client(
        effective_rpc: str, http_rpc: HttpClient | None
    ) -> bool:
        er = config.normalize_rpc_sepolia_org_url(effective_rpc)
        cid_hex = await _rpc_call_at(ctx, er, "eth_chainId", [], http_client=http_rpc)
        chain_id = int(cid_hex, 16)
        gp_hex = await _rpc_call_at(ctx, er, "eth_gasPrice", [], http_client=http_rpc)
        gas_price = int(gp_hex, 16)
        nonce_hex = await _rpc_call_at(
            ctx,
            er,
            "eth_getTransactionCount",
            [from_addr, "pending"],
            http_client=http_rpc,
        )
        nonce = int(nonce_hex, 16)
        est_hex = await _rpc_call_at(
            ctx,
            er,
            "eth_estimateGas",
            [{"from": from_addr, "to": to_cs, "data": data_hex, "value": hex(value_wei)}],
            http_client=http_rpc,
        )
        gas = max(int(est_hex, 16), int(gas_hint))
        tx = {
            "chainId": chain_id,
            "nonce": nonce,
            "to": to_cs,
            "data": data_hex,
            "gas": gas,
            "gasPrice": gas_price,
            "value": value_wei,
            "from": from_addr,
        }
        signed = EthAccount.sign_transaction(tx, private_key=ctx.account.private_key)
        raw_hex = signed.raw_transaction.hex()
        if not raw_hex.startswith("0x"):
            raw_hex = f"0x{raw_hex}"
        tx_hash = await _rpc_call_at(
            ctx, er, "eth_sendRawTransaction", [raw_hex], http_client=http_rpc
        )
        logger.info(
            f"[{ctx.account.address}] {log_label} tx={tx_hash} (chainId={chain_id})"
        )
        if record_tx_hash_under:
            ctx.state[record_tx_hash_under] = tx_hash

        for _ in range(35):
            rcpt = await _rpc_call_at(
                ctx,
                er,
                "eth_getTransactionReceipt",
                [tx_hash],
                http_client=http_rpc,
            )
            if rcpt:
                st = rcpt.get("status")
                if st in ("0x1", 1):
                    logger.success(f"[{ctx.account.address}] {log_label} OK {tx_hash}")
                    ctx.state.setdefault("onchaingm_tx_hashes", []).append(tx_hash)
                    return True
                logger.warning(f"[{ctx.account.address}] {log_label} reverted {tx_hash}")
                if ctx_state_reverted:
                    ctx.state[ctx_state_reverted] = True
                return False
            await asyncio.sleep(random.uniform(1.5, 3.5))
        logger.warning(f"[{ctx.account.address}] {log_label} receipt timeout")
        return False

    prev_rpc: str | None = None
    for attempt in range(1, max_attempts + 1):
        rpc_try = config.normalize_rpc_sepolia_org_url(
            rpc_urls[(attempt - 1) % len(rpc_urls)]
        )
        if is_sepolia and prev_rpc is not None and rpc_try.rstrip("/") != prev_rpc.rstrip(
            "/"
        ):
            host = urlparse(rpc_try).hostname or rpc_try[:48]
            logger.info(
                f"[{ctx.account.address}] {log_label}: другой Sepolia RPC → {host}"
            )
        prev_rpc = rpc_try
        rcx = ctx.state.get("_proxy_rotate_ctx")
        cur = rcx.get("current") if isinstance(rcx, dict) else None
        purl = None if farm_direct else (cur.url if cur is not None else ctx.proxy)
        try:
            if is_sepolia and max_attempts > 1:
                async with HttpClient(
                    impersonate=imp,
                    proxy=purl,
                    timeout=float(config.REQUEST_TIMEOUT),
                    verify=config.VERIFY_SSL,
                ) as rpc_cli:
                    ok = await _run_with_client(rpc_try, rpc_cli)
            else:
                ok = await _run_with_client(rpc_try, None)
            return bool(ok)
        except Exception as exc:  # noqa: BLE001
            if log_label == "caldera_bridge_claim" and _rpc_error_is_sepolia_claim_insufficient_native(
                exc
            ):
                logger.warning(
                    f"[{ctx.account.address}] caldera_bridge_claim skipped (нет Sepolia ETH под gas): "
                    f"{exc}. "
                    "Мост зачисляет на Sepolia токен zkLTC, но gas за исполнение любой транзакции там "
                    "(в т.ч. claim) взимает сеть только в нативном ETH Sepolia — пополните этот адрес "
                    "Sepolia ETH (faucet), затем watcher / RESUME caldera_bridge."
                )
                if ctx_state_skipped:
                    ctx.state[ctx_state_skipped] = True
                return False
            if attempt >= max_attempts or not is_sepolia:
                logger.warning(
                    f"[{ctx.account.address}] {log_label} skipped: "
                    f"{type(exc).__name__}: {exc}"
                )
                if ctx_state_skipped:
                    ctx.state[ctx_state_skipped] = True
                return False
            if not await _caldera_bridge_maybe_rotate_proxy(ctx, exc):
                logger.warning(
                    f"[{ctx.account.address}] {log_label} skipped: "
                    f"{type(exc).__name__}: {exc}"
                )
                if ctx_state_skipped:
                    ctx.state[ctx_state_skipped] = True
                return False
            logger.info(
                f"[{ctx.account.address}] {log_label}: смена прокси после сбоя RPC "
                f"(попытка {attempt + 1}/{max_attempts})"
            )
            await asyncio.sleep(0.5 + random.uniform(0, 0.8))
    return False


def _randomized_value_wei(base_value: int) -> int:
    pct = max(0.0, float(config.LESTER_VALUE_RANDOM_PCT))
    if pct <= 0:
        return int(base_value)
    lo = max(1, int(base_value * (1.0 - pct)))
    hi = max(lo, int(base_value * (1.0 + pct)))
    return random.randint(lo, hi)


def _random_human_token_name(length: int = 8) -> str:
    # Pronounceable-ish uppercase name with fixed length for stable calldata layout.
    vowels = "AEIOU"
    consonants = "".join(c for c in string.ascii_uppercase if c not in vowels)
    out: list[str] = []
    for i in range(length):
        pool = consonants if i % 2 == 0 else vowels
        out.append(random.choice(pool))
    return "".join(out)


def _random_symbol_from_name(name: str, length: int = 4) -> str:
    base = "".join(ch for ch in name if ch.isalpha()).upper()
    if len(base) >= length:
        return base[:length]
    extra = "".join(random.choice(string.ascii_uppercase) for _ in range(length - len(base)))
    return (base + extra)[:length]


def _random_brand_token_name(max_len: int = 8) -> str:
    brands = tuple(getattr(config, "LESTER_TOKEN_BRANDS", ()) or ())
    if not brands:
        return _random_human_token_name(max_len)

    raw = random.choice(brands)
    compact = "".join(ch for ch in raw.upper() if ch.isalpha())
    if not compact:
        return _random_human_token_name(max_len)

    if len(compact) < max_len:
        suffix = random.choice(("X", "IO", "LAB", "NET"))
        compact = (compact + suffix)
    return compact[:max_len]


def _u256_hex(value: int) -> str:
    return f"{value:064x}"


def _encode_short_string_word(s: str, byte_len: int) -> tuple[str, str]:
    b = s.encode("ascii", errors="ignore")[:byte_len]
    if len(b) < byte_len:
        b = b + b"A" * (byte_len - len(b))
    return _u256_hex(byte_len), b.hex().ljust(64, "0")


def _randomized_lester_data(template_hex: str) -> tuple[str, str, int]:
    h = template_hex[2:] if template_hex.startswith("0x") else template_hex
    selector = h[:8]
    words = [h[i:i + 64] for i in range(8, len(h), 64) if h[i:i + 64]]
    if len(words) < 11:
        raise RuntimeError("Unexpected Lester calldata template shape")

    name = _random_brand_token_name(8)
    symbol = _random_symbol_from_name(name, 4)
    min_supply, max_supply = config.LESTER_TOKEN_SUPPLY_RANGE
    supply_whole = random.randint(min_supply, max_supply)
    supply_wei = supply_whole * 10**18

    words[2] = _u256_hex(supply_wei)     # token supply/amount (u256)
    words[7], words[8] = _encode_short_string_word(name, 8)     # name
    words[9], words[10] = _encode_short_string_word(symbol, 4)  # symbol
    return "0x" + selector + "".join(words), f"{name}/{symbol}", supply_whole


async def _lester_send_tx(ctx: StepContext, *, phase: str) -> None:
    tpl = dict(config.LESTER_TX_TEMPLATE)
    from_addr = to_checksum_address(ctx.account.address)
    nonce_hex = await _rpc_call(ctx, "eth_getTransactionCount", [from_addr, "pending"])
    nonce = int(nonce_hex, 16)

    token_data, token_label, supply_whole = _randomized_lester_data(str(tpl["data"]))
    value_wei = _randomized_value_wei(int(tpl["value"]))
    to_c = to_checksum_address(str(tpl["to"]))
    gas_lo, gas_hi = config.LESTER_GAS_RANGE
    gp_lo, gp_hi = config.LESTER_GAS_PRICE_WEI_RANGE
    gas_price = random.randint(gp_lo, gp_hi)

    try:
        est_hex = await _rpc_call(
            ctx,
            "eth_estimateGas",
            [
                {
                    "from": from_addr,
                    "to": to_c,
                    "data": token_data,
                    "value": hex(int(value_wei)),
                }
            ],
        )
        est_gas = int(est_hex, 16)
    except Exception as exc:
        if _estimate_gas_error_is_fatal(exc):
            raise RuntimeError(f"lester {phase}: eth_estimateGas failed: {exc}") from exc
        logger.info(
            f"[{ctx.account.address}] lester {phase}: eth_estimateGas не удалась — gas_hint из шаблона "
            f"({type(exc).__name__}: {str(exc)[:100]})"
        )
        est_gas = None

    gas = _gas_with_safety_buffer(
        est_gas,
        max(int(tpl.get("gas", 1_400_000)), gas_lo),
        (int(gas_lo), int(gas_hi)),
    )
    # небольшой запас против OOG на тяжёлом деплое
    gas = min(int(gas * 1.08) + random.randint(0, 50_000), 3_500_000)
    gas_price_eff = min(gas_price, int(config.MIDAS_MAX_GAS_PRICE_WEI))
    fee_wei = gas * gas_price_eff
    balance_wei = await _native_balance_wei(ctx, from_addr)
    if balance_wei < value_wei + fee_wei:
        raise RuntimeError(
            f"lester {phase}: insufficient funds before send: balance {balance_wei} want {value_wei + fee_wei}"
        )

    chain_id = int(
        tpl.get("chainId")
        or getattr(config, "LITESWAP_CHAIN_ID", None)
        or getattr(config, "OMNI_CHAIN_ID", 4441)
    )
    tx = {
        "chainId": chain_id,
        "nonce": nonce,
        "to": to_c,
        "data": token_data,
        "gas": gas,
        "gasPrice": gas_price_eff,
        "value": value_wei,
        "from": from_addr,
    }
    signed = EthAccount.sign_transaction(tx, private_key=ctx.account.private_key)
    raw_hex = signed.raw_transaction.hex()
    if not raw_hex.startswith("0x"):
        raw_hex = f"0x{raw_hex}"
    tx_hash = await _rpc_call(ctx, "eth_sendRawTransaction", [raw_hex])
    tx_items = ctx.state.setdefault("lester_tx_hashes", [])
    tx_items.append({"phase": phase, "hash": tx_hash})
    logger.info(
        f"[{ctx.account.address}] {phase} tx sent: {tx_hash} "
        f"token={token_label} supply={supply_whole}"
    )

    # human-like wait + polling
    await asyncio.sleep(random.uniform(*config.LESTER_SUPPLY_DELAY_RANGE))
    for _ in range(25):
        rcpt = await _rpc_call(ctx, "eth_getTransactionReceipt", [tx_hash])
        if rcpt:
            status = rcpt.get("status")
            if status in ("0x1", 1):
                logger.success(
                    f"[{ctx.account.address}] {phase} tx success: {_tx_with_explorer(tx_hash)}"
                )
                return
            raise RuntimeError(f"{phase} tx reverted: {tx_hash}")
        await asyncio.sleep(random.uniform(2.0, 5.0))
    raise RuntimeError(f"{phase} tx receipt timeout: {tx_hash}")


async def _lester_deploy_tx(ctx: StepContext) -> None:
    await _lester_send_tx(ctx, phase="deploy")


def lester_onchain_steps() -> list[Step]:
    steps: list[Step] = [("lester_deploy_tx", _lester_deploy_tx)]
    min_s, max_s = config.LESTER_SUPPLY_COUNT_RANGE
    supply_count = random.randint(min_s, max_s)

    for i in range(supply_count):
        async def _supply(ctx: StepContext, _i=i) -> None:
            await asyncio.sleep(random.uniform(*config.LESTER_DEPLOY_DELAY_RANGE))
            await _lester_send_tx(ctx, phase=f"supply#{_i + 1}")
        steps.append((f"lester_supply_tx_{i+1}", _supply))
    return steps


def _rand_suffix(n: int = 3) -> str:
    alpha = string.ascii_lowercase + string.digits
    return "".join(random.choice(alpha) for _ in range(n))


_SERBIAN_GIVEN = (
    "Novak",
    "Luka",
    "Jovan",
    "Nikola",
    "Stefan",
    "Milos",
    "Dusan",
    "Marko",
    "Petar",
    "Aleksa",
    "Nemanja",
    "Bogdan",
    "Uros",
    "Strahinja",
    "Vuk",
    "Filip",
    "Andrija",
    "Mihajlo",
    "Ana",
    "Jelena",
    "Milica",
    "Marija",
    "Ivana",
    "Sara",
    "Teodora",
    "Mila",
    "Nina",
    "Dunja",
    "Sofija",
    "Katarina",
    "Tamara",
    "Vesna",
    "Zorica",
)
_SERBIAN_FAMILY = (
    "Petrovic",
    "Jovanovic",
    "Nikolic",
    "Milic",
    "Popovic",
    "Markovic",
    "Stojanovic",
    "Savic",
    "Radovic",
    "Pavlovic",
    "Lazarevic",
    "Djordjevic",
    "Ilic",
    "Kostic",
    "Tomic",
    "Simic",
    "Zivkovic",
    "Jankovic",
    "Vukovic",
)


def _midas_serbian_display_name() -> str:
    """Случайное имя в стиле SR (латиница); суффикс снижает шанс «Username is already taken»."""
    g = random.choice(_SERBIAN_GIVEN)
    f = random.choice(_SERBIAN_FAMILY)
    n = random.randint(100, 9999)
    return f"{g}{f}{n}"


def _midas_extract_turnstile_params(html: str) -> dict[str, str]:
    params: dict[str, str] = {}
    patterns = {
        "action": r'["\']action["\']\s*:\s*["\']([^"\']+)["\']',
        "cData": r'["\']cData["\']\s*:\s*["\']([^"\']+)["\']',
        "chlPageData": r'["\']chlPageData["\']\s*:\s*["\']([^"\']+)["\']',
        "sitekey": r'["\']sitekey["\']\s*:\s*["\']([^"\']+)["\']',
    }
    for key, pattern in patterns.items():
        m = re.search(pattern, html)
        if m:
            params[key] = m.group(1)
    return params


async def _midas_prepare_turnstile_params(ctx: StepContext) -> None:
    headers = dict(ctx.headers)
    headers["Origin"] = config.MIDAS["origin"]
    headers["Referer"] = config.MIDAS["origin"] + "/"
    async with ctx.client.get(config.MIDAS["origin"] + "/", headers=headers) as r:
        if r.status >= 400:
            return
        html = await r.text()
    params = _midas_extract_turnstile_params(html)
    if params:
        ctx.state["midas_turnstile_params"] = params


async def _midas_get_nonce(ctx: StepContext) -> None:
    addr = to_checksum_address(ctx.account.address)
    ep = config.MIDAS["nonce_endpoint"]
    headers = dict(ctx.headers)
    headers["Origin"] = config.MIDAS["origin"]
    headers["Referer"] = config.MIDAS["origin"] + "/"
    async with ctx.client.get(ep, params={"walletAddress": addr}, headers=headers) as r:
        text = await r.text()
        if r.status >= 400:
            raise RuntimeError(f"midas nonce HTTP {r.status}: {text[:300]}")
    data = json.loads(text)
    payload = data.get("data") or {}
    msg = payload.get("message")
    if not msg:
        raise RuntimeError(f"midas nonce bad response: {text[:300]}")
    ctx.state["midas_message"] = str(msg)
    ctx.state["midas_wallet"] = addr


async def _midas_solve_turnstile_capsolver(ctx: StepContext) -> None:
    if not config.CAPSOLVER_API_KEY:
        raise RuntimeError("CAPSOLVER_API_KEY is empty for midashand module")
    await _midas_prepare_turnstile_params(ctx)
    params = dict(ctx.state.get("midas_turnstile_params") or {})
    sitekey = str(params.get("sitekey") or config.MIDAS["turnstile_sitekey"])
    pageurl = config.MIDAS["origin"] + "/"
    action = params.get("action")
    cdata = params.get("cData")
    chlpagedata = params.get("chlPageData")
    proxy_url = ctx.proxy if (config.MIDAS_TURNSTILE_USE_PROXY and ctx.proxy) else None
    async with CapSolver(
        client_key=config.CAPSOLVER_API_KEY,
        base_url=config.CAPSOLVER_BASE_URL,
        poll_interval=config.CAPSOLVER_POLL_INTERVAL,
        max_wait=config.CAPSOLVER_TIMEOUT,
        http_client=ctx.client,
        http_post_retries=config.CAPSOLVER_HTTP_RETRIES,
    ) as solver:
        token = await solver.solve_turnstile(
            website_url=pageurl,
            site_key=sitekey,
            action=action,
            cdata=cdata,
            chlpagedata=chlpagedata,
            proxy_url=proxy_url,
        )
    ctx.state["midas_captcha_token"] = token
    ctx.state["midas_captcha_solved_at"] = time.time()


async def _midas_register_wallet(ctx: StepContext) -> None:
    def _fail_or_soft(msg: str) -> None:
        if config.MIDAS_REGISTER_SOFT_FAIL:
            ctx.state["midas_register_skipped"] = True
            logger.warning(f"[{ctx.account.address}] midas register soft-fail: {msg}")
            return
        raise RuntimeError(msg)

    msg = str(ctx.state.get("midas_message") or "")
    wallet = str(ctx.state.get("midas_wallet") or ctx.account.address)
    captcha = str(ctx.state.get("midas_captcha_token") or "")
    if not (msg and captcha):
        _fail_or_soft("midas preconditions missing: message/captcha")
        return

    headers = dict(ctx.headers)
    headers["Origin"] = config.MIDAS["origin"]
    headers["Referer"] = config.MIDAS["origin"] + "/"
    headers["Content-Type"] = "application/json"
    headers["Accept"] = "*/*"

    base_name = str(config.MIDAS_DISPLAYNAME_BASE or "user").strip() or "user"
    max_attempts = max(1, int(config.MIDAS_REGISTER_MAX_ATTEMPTS))
    max_captcha_reinit = max(0, int(config.MIDAS_CAPTCHA_REINIT_RETRIES))
    captcha_reinit_attempt = 0
    ep = config.MIDAS["register_endpoint"]
    last_error = ""

    for attempt in range(1, max_attempts + 1):
        msg = str(ctx.state.get("midas_message") or "")
        captcha = str(ctx.state.get("midas_captcha_token") or "")
        solved_at = float(ctx.state.get("midas_captcha_solved_at") or 0.0)
        if solved_at:
            age = max(0.0, time.time() - solved_at)
            if age > max(1, int(config.MIDAS_CAPTCHA_MAX_AGE_SEC)):
                logger.info(
                    f"[{ctx.account.address}] midas captcha age={age:.1f}s "
                    f"> {config.MIDAS_CAPTCHA_MAX_AGE_SEC}s, re-solve"
                )
                ctx.state.pop("midas_captcha_token", None)
                await _midas_solve_turnstile_capsolver(ctx)
                captcha = str(ctx.state.get("midas_captcha_token") or "")
        if not (msg and captcha):
            _fail_or_soft("midas preconditions missing: message/captcha")
            return

        signed = EthAccount.sign_message(
            encode_defunct(text=msg), private_key=ctx.account.private_key
        )
        signature = signed.signature.hex()
        if not signature.startswith("0x"):
            signature = f"0x{signature}"

        if getattr(config, "MIDAS_DISPLAYNAME_SERBIAN_RANDOM", True):
            display = _midas_serbian_display_name()
        else:
            display = base_name if attempt == 1 else f"{base_name}{_rand_suffix(3)}"
        body = {
            "walletAddress": wallet,
            "signature": signature,
            "message": msg,
            "displayName": display,
            "referralCode": "",
            "captchaToken": captcha,
        }
        status = 0
        text = ""
        async with ctx.client.post(ep, json=body, headers=headers) as r:
            status = r.status
            text = await r.text()

        data: dict = {}
        try:
            data = json.loads(text)
        except Exception:
            data = {}

        err = str(((data.get("error") or {}).get("message")) or "")
        low_text = text.lower()
        is_captcha_failed = (
            "captcha verification failed" in err.lower()
            or "captcha verification failed" in low_text
        )
        if status >= 400:
            if "already registered" in err.lower():
                logger.info(f"[{ctx.account.address}] midas wallet already registered; trying override/login")
                body_override = dict(body)
                body_override["override"] = True
                async with ctx.client.post(ep, json=body_override, headers=headers) as r2:
                    text2 = await r2.text()
                    if r2.status < 400:
                        data2 = json.loads(text2)
                        token2 = (data2.get("data") or {}).get("accessToken")
                        if data2.get("success") and token2:
                            ctx.state["midas_access_token"] = token2
                            logger.success(f"[{ctx.account.address}] midas register override/login OK")
                            return
                await _midas_login_wallet(ctx)
                return
            if is_captcha_failed and captcha_reinit_attempt < max_captcha_reinit:
                captcha_reinit_attempt += 1
                logger.warning(
                    f"[{ctx.account.address}] midas captcha invalid; "
                    f"refresh nonce+captcha ({captcha_reinit_attempt}/{max_captcha_reinit})"
                )
                ctx.state.pop("midas_message", None)
                ctx.state.pop("midas_captcha_token", None)
                await _midas_get_nonce(ctx)
                await _midas_solve_turnstile_capsolver(ctx)
                continue
            if is_captcha_failed:
                # Captcha-specific failure is treated as non-fatal for pipeline stability.
                ctx.state["midas_register_skipped"] = True
                logger.warning(
                    f"[{ctx.account.address}] midas captcha verification failed; "
                    "skip register and continue pipeline"
                )
                return
            _fail_or_soft(f"midas register HTTP {status}: {text[:300]}")
            return

        if data.get("success") and (data.get("data") or {}).get("registered"):
            ctx.state["midas_access_token"] = (data.get("data") or {}).get("accessToken")
            ctx.state["midas_display_name"] = display
            logger.success(f"[{ctx.account.address}] midas register OK displayName={display}")
            return

        last_error = err or text[:200]
        if "already taken" in err.lower():
            continue
        if is_captcha_failed and captcha_reinit_attempt < max_captcha_reinit:
            captcha_reinit_attempt += 1
            logger.warning(
                f"[{ctx.account.address}] midas captcha failed in response; "
                f"refresh nonce+captcha ({captcha_reinit_attempt}/{max_captcha_reinit})"
            )
            ctx.state.pop("midas_message", None)
            ctx.state.pop("midas_captcha_token", None)
            await _midas_get_nonce(ctx)
            await _midas_solve_turnstile_capsolver(ctx)
            continue
        if is_captcha_failed:
            ctx.state["midas_register_skipped"] = True
            logger.warning(
                f"[{ctx.account.address}] midas captcha verification failed; "
                "skip register and continue pipeline"
            )
            return
        _fail_or_soft(f"midas register failed: {last_error}")
        return

    _fail_or_soft(f"midas register failed after retries: {last_error}")


async def _midas_check_me(ctx: StepContext) -> None:
    await _midas_ensure_access_token(ctx)
    token = ctx.state.get("midas_access_token")
    if not token:
        if config.MIDAS_REGISTER_SOFT_FAIL:
            logger.warning(f"[{ctx.account.address}] midas me skipped: access token missing")
            return
        raise RuntimeError("midas me: access token missing")
    headers = dict(ctx.headers)
    headers["Origin"] = config.MIDAS["origin"]
    headers["Referer"] = config.MIDAS["origin"] + "/"
    headers["Authorization"] = f"Bearer {token}"
    async with ctx.client.get(config.MIDAS["me_endpoint"], headers=headers) as r:
        text = await r.text()
        if r.status >= 400:
            raise RuntimeError(f"midas me HTTP {r.status}: {text[:300]}")
    data = json.loads(text)
    if not data.get("success"):
        raise RuntimeError(f"midas me not success: {text[:300]}")


async def _midas_login_wallet(ctx: StepContext) -> None:
    token = ctx.state.get("midas_access_token")
    if token:
        return
    if ctx.state.get("midas_login_failed"):
        return

    wallet = to_checksum_address(str(ctx.state.get("midas_wallet") or ctx.account.address))
    headers = dict(ctx.headers)
    headers["Origin"] = config.MIDAS["origin"]
    headers["Referer"] = config.MIDAS["origin"] + "/"
    headers["Content-Type"] = "application/json"
    headers["Accept"] = "*/*"

    # Primary auth flow from HAR:
    # POST /api/auth/wallet { walletAddress } -> { data: { accessToken, registered } }
    primary_body = {"walletAddress": wallet}
    try:
        async with ctx.client.post(config.MIDAS["wallet_auth_endpoint"], json=primary_body, headers=headers) as r:
            text = await r.text()
            if r.status < 400:
                data = json.loads(text)
                payload = data.get("data") or {}
                token = payload.get("accessToken") or payload.get("token")
                if data.get("success", True) and token:
                    ctx.state["midas_access_token"] = token
                    logger.success(f"[{ctx.account.address}] midas login OK (/api/auth/wallet)")
                    return
    except Exception:
        pass

    # Legacy fallback flow (kept for compatibility if API changes again).
    if not ctx.state.get("midas_message"):
        await _midas_get_nonce(ctx)
    if not ctx.state.get("midas_captcha_token"):
        await _midas_solve_turnstile_capsolver(ctx)
    msg = str(ctx.state.get("midas_message") or "")
    captcha = str(ctx.state.get("midas_captcha_token") or "")
    if not (msg and captcha):
        ctx.state["midas_register_skipped"] = True
        ctx.state["midas_login_failed"] = True
        logger.warning(f"[{ctx.account.address}] midas login skipped: preconditions missing")
        return
    signed = EthAccount.sign_message(
        encode_defunct(text=msg), private_key=ctx.account.private_key
    )
    signature = signed.signature.hex()
    if not signature.startswith("0x"):
        signature = f"0x{signature}"
    body = {
        "walletAddress": wallet,
        "signature": signature,
        "message": msg,
        "captchaToken": captcha,
    }

    # NextAuth credentials flow on the web origin (HTTP-only, no browser automation).
    try:
        headers_web = dict(ctx.headers)
        headers_web["Origin"] = config.MIDAS["origin"]
        headers_web["Referer"] = config.MIDAS["origin"] + "/"
        headers_web["Accept"] = "*/*"
        async with ctx.client.get(config.MIDAS["csrf_endpoint"], headers=headers_web) as r:
            csrf_text = await r.text()
            if r.status < 400:
                csrf = (json.loads(csrf_text) or {}).get("csrfToken")
            else:
                csrf = None
        if csrf:
            async with ctx.client.get(config.MIDAS["providers_endpoint"], headers=headers_web) as r:
                _ = await r.text()
            form = {
                "message": msg,
                "signature": signature,
                "address": wallet,
                "walletAddress": wallet,
                "captchaToken": captcha,
                "redirect": "false",
                "csrfToken": csrf,
                "callbackUrl": config.MIDAS["origin"] + "/",
                "json": "true",
            }
            post_headers = dict(headers_web)
            post_headers["Content-Type"] = "application/x-www-form-urlencoded"
            async with ctx.client.post(
                config.MIDAS["callback_credentials_endpoint"], data=form, headers=post_headers
            ) as r:
                _ = await r.text()
            async with ctx.client.get(config.MIDAS["session_endpoint"], headers=headers_web) as r:
                sess_text = await r.text()
                if r.status < 400:
                    sess = json.loads(sess_text) if sess_text.strip() else {}
                    token = (
                        sess.get("accessToken")
                        or (sess.get("user") or {}).get("accessToken")
                        or (sess.get("data") or {}).get("accessToken")
                    )
                    if token:
                        ctx.state["midas_access_token"] = token
                        logger.success(f"[{ctx.account.address}] midas login OK (nextauth session)")
                        return
    except Exception:
        pass

    endpoints = [
        str(config.MIDAS.get("login_endpoint") or "").strip(),
        config.MIDAS["api"] + "/api/auth/wallet/verify",
        config.MIDAS["api"] + "/api/auth/wallet/signin",
        config.MIDAS["api"] + "/api/auth/wallet/connect",
        config.MIDAS["origin"] + "/api/auth/wallet/verify",
        config.MIDAS["origin"] + "/api/auth/wallet/signin",
        config.MIDAS["origin"] + "/api/auth/wallet/connect",
    ]
    endpoints = [e for e in dict.fromkeys(endpoints) if e]
    last_err = ""
    for ep in endpoints:
        async with ctx.client.post(ep, json=body, headers=headers) as r:
            text = await r.text()
            if r.status == 404:
                last_err = "midas login endpoint unavailable"
                continue
            if r.status >= 400:
                last_err = "midas login temporarily unavailable"
                continue
        data = json.loads(text)
        payload = data.get("data") or {}
        token = payload.get("accessToken") or payload.get("token")
        if data.get("success") and token:
            ctx.state["midas_access_token"] = token
            logger.success(f"[{ctx.account.address}] midas login OK")
            return
        last_err = "midas login token not returned"
    ctx.state["midas_register_skipped"] = True
    ctx.state["midas_login_failed"] = True
    logger.warning(f"[{ctx.account.address}] midas login skipped: {last_err or 'token not received'}")
    return


async def _midas_ensure_access_token(ctx: StepContext) -> None:
    if ctx.state.get("midas_access_token"):
        return
    if ctx.state.get("midas_login_failed"):
        return
    await _midas_login_wallet(ctx)


async def _midas_apply_referral(ctx: StepContext) -> None:
    await _midas_ensure_access_token(ctx)
    token = ctx.state.get("midas_access_token")
    if not token:
        if config.MIDAS_REGISTER_SOFT_FAIL:
            logger.warning(f"[{ctx.account.address}] midas referral skipped: access token missing")
            return
        raise RuntimeError("midas referral: access token missing")
    headers = dict(ctx.headers)
    headers["Origin"] = config.MIDAS["origin"]
    headers["Referer"] = config.MIDAS["origin"] + "/"
    headers["Authorization"] = f"Bearer {token}"
    headers["Content-Type"] = "application/json"
    headers["Accept"] = "*/*"

    body: dict[str, Any] = {}
    if config.MIDAS_REFERRAL_CODE:
        body["referralCode"] = config.MIDAS_REFERRAL_CODE

    async with ctx.client.post(config.MIDAS["referral_apply_endpoint"], json=body, headers=headers) as r:
        text = await r.text()
        if r.status >= 400:
            low = text.lower()
            if "insufficient balance" in low and "deposit at least $10.00 more" in low:
                logger.warning(f"[{ctx.account.address}] midas referral skipped: insufficient balance for referral")
                return
            raise RuntimeError(f"midas referral apply HTTP {r.status}: {text[:300]}")
    data = json.loads(text)
    if not data.get("success"):
        raise RuntimeError(f"midas referral apply failed: {text[:300]}")

    payload = data.get("data") or {}
    code = payload.get("referralCode")
    activated = payload.get("isActivated")
    if code:
        ctx.state["midas_referral_code"] = code
        logger.success(
            f"[{ctx.account.address}] midas referral OK code={code} activated={activated}"
        )


async def _midas_rewards_start(ctx: StepContext) -> None:
    await _midas_ensure_access_token(ctx)
    token = ctx.state.get("midas_access_token")
    if not token:
        if config.MIDAS_REGISTER_SOFT_FAIL:
            logger.warning(f"[{ctx.account.address}] midas rewards skipped: access token missing")
            return
        raise RuntimeError("midas rewards: access token missing (wallet login failed)")

    headers = dict(ctx.headers)
    headers["Origin"] = config.MIDAS["origin"]
    headers["Referer"] = config.MIDAS["origin"] + "/"
    headers["Authorization"] = f"Bearer {token}"
    headers["Content-Type"] = "application/json"
    headers["Accept"] = "*/*"

    async with ctx.client.get(config.MIDAS["quests_status_endpoint"], headers=headers) as r:
        text = await r.text()
        if r.status >= 400:
            raise RuntimeError(f"midas quests status HTTP {r.status}: {text[:300]}")
    payload = json.loads(text).get("data") or {}

    quest_ids: set[int] = set()
    for key in ("dailyQuests", "weeklyQuests", "milestoneQuests"):
        for q in payload.get(key) or []:
            qid = q.get("id")
            if isinstance(qid, int):
                quest_ids.add(qid)
    if not quest_ids:
        logger.warning(f"[{ctx.account.address}] midas rewards: no quests found in status")
        return

    lo, hi = config.MIDAS_QUEST_START_DELAY_RANGE
    started = 0
    already_started = 0
    for qid in sorted(quest_ids):
        body = {"questId": qid}
        async with ctx.client.post(config.MIDAS["quests_start_endpoint"], json=body, headers=headers) as r:
            resp = await r.text()
            if r.status >= 400:
                low = resp.lower()
                if r.status == 400 and "already started" in low:
                    already_started += 1
                else:
                    logger.warning(f"[{ctx.account.address}] quest {qid} start HTTP {r.status}: {resp[:160]}")
                continue
        data = json.loads(resp)
        if data.get("success"):
            started += 1
        await asyncio.sleep(random.uniform(lo, hi))

    logger.success(
        f"[{ctx.account.address}] midas rewards started quests: {started}/{len(quest_ids)} "
        f"(already_started={already_started})"
    )


async def _midas_auth_headers(ctx: StepContext) -> dict[str, str]:
    await _midas_ensure_access_token(ctx)
    token = ctx.state.get("midas_access_token")
    if not token:
        raise RuntimeError("midas: access token missing (wallet login required)")
    headers = dict(ctx.headers)
    headers["Origin"] = config.MIDAS["origin"]
    headers["Referer"] = config.MIDAS["origin"] + "/"
    headers["Authorization"] = f"Bearer {token}"
    headers["Content-Type"] = "application/json"
    headers["Accept"] = "*/*"
    return headers


async def _midas_points_balance(ctx: StepContext, label: str) -> dict[str, Any]:
    headers = await _midas_auth_headers(ctx)
    async with ctx.client.get(config.MIDAS["points_balance_endpoint"], headers=headers) as r:
        text = await r.text()
        if r.status >= 400:
            raise RuntimeError(f"midas points balance HTTP {r.status}: {text[:300]}")
    data = json.loads(text)
    payload = data.get("data") or {}
    logger.info(
        f"[{ctx.account.address}] midas points {label}: "
        f"balance={payload.get('balance')} rank={payload.get('rank')}"
    )
    return payload


async def _midas_claim_points(ctx: StepContext) -> None:
    headers = await _midas_auth_headers(ctx)
    async with ctx.client.get(config.MIDAS["quests_status_endpoint"], headers=headers) as r:
        text = await r.text()
        if r.status >= 400:
            raise RuntimeError(f"midas quests status HTTP {r.status}: {text[:300]}")
    payload = json.loads(text).get("data") or {}

    claim_ids: list[int] = []
    for key in ("dailyQuests", "weeklyQuests", "milestoneQuests"):
        for q in payload.get(key) or []:
            if str(q.get("status", "")).upper() == "COMPLETED" and not q.get("claimedAt"):
                qid = q.get("id")
                if isinstance(qid, int):
                    claim_ids.append(qid)
    claim_ids = sorted(set(claim_ids))
    if not claim_ids:
        logger.info(f"[{ctx.account.address}] midas claim: no completed quests to claim")
        return

    lo, hi = config.MIDAS_CLAIM_DELAY_RANGE
    claimed = 0
    for qid in claim_ids:
        body = {"questId": qid}
        async with ctx.client.post(config.MIDAS["quests_claim_endpoint"], json=body, headers=headers) as r:
            resp = await r.text()
            if r.status >= 400:
                logger.warning(f"[{ctx.account.address}] quest claim {qid} HTTP {r.status}: {resp[:180]}")
                continue
        data = json.loads(resp)
        if data.get("success"):
            claimed += 1
        await asyncio.sleep(random.uniform(lo, hi))

    logger.success(f"[{ctx.account.address}] midas claimed quests: {claimed}/{len(claim_ids)}")


async def _midas_trade_rounds_before_claim(ctx: StepContext) -> None:
    rounds = random.randint(
        int(config.MIDAS_TRADE_ROUNDS_BEFORE_CLAIM_RANGE[0]),
        int(config.MIDAS_TRADE_ROUNDS_BEFORE_CLAIM_RANGE[1]),
    )
    # ensure at least one buy and one sell
    actions = ["buy", "sell"]
    for _ in range(max(0, rounds - 2)):
        actions.append(random.choice(["buy", "sell"]))
    random.shuffle(actions)

    logger.info(f"[{ctx.account.address}] midas pre-claim trades: {len(actions)} rounds")
    failed = 0
    for i, action in enumerate(actions, 1):
        try:
            await _midas_fetch_market_context(ctx)
            if action == "buy":
                await _midas_buy(ctx)
            else:
                await _midas_sell(ctx)
            logger.info(f"[{ctx.account.address}] midas trade round {i}/{len(actions)} done ({action})")
        except RuntimeError as exc:
            failed += 1
            logger.warning(
                f"[{ctx.account.address}] midas trade round {i}/{len(actions)} skipped ({action}): {str(exc)[:180]}"
            )
        await asyncio.sleep(random.uniform(*config.MODULE_PAUSE_RANGE))
    if failed:
        logger.warning(f"[{ctx.account.address}] midas pre-claim trades failures: {failed}/{len(actions)}")


async def _midas_points_claim_cycle(ctx: StepContext) -> None:
    await _midas_ensure_access_token(ctx)
    if not ctx.state.get("midas_access_token"):
        if config.MIDAS_REGISTER_SOFT_FAIL:
            logger.warning(f"[{ctx.account.address}] midas points cycle skipped: access token missing")
            return
        raise RuntimeError("midas points cycle: access token missing")
    await _midas_points_balance(ctx, "before")
    await _midas_rewards_start(ctx)
    await _midas_trade_rounds_before_claim(ctx)
    await _midas_claim_points(ctx)
    await _midas_points_balance(ctx, "after")


def _onchaingm_issued_at_ms() -> str:
    """Как в браузере (HAR): Issued At с миллисекундами и суффиксом Z."""
    dt = datetime.now(timezone.utc)
    ms = dt.microsecond // 1000
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{ms:03d}Z"


def _onchaingm_siwe_message(address: str, chain_id: int, nonce: str) -> str:
    issued_at = _onchaingm_issued_at_ms()
    return (
        "onchaingm.com wants you to sign in with your Ethereum account:\n"
        f"{address}\n\n"
        "Sign in to OnChainGM with Ethereum.\n\n"
        f"URI: {config.ONCHAINGM_URI}\n"
        "Version: 1\n"
        f"Chain ID: {chain_id}\n"
        f"Nonce: {nonce}\n"
        f"Issued At: {issued_at}"
    )


def _onchaingm_jwt_payload(jwt: str) -> dict[str, Any] | None:
    try:
        parts = jwt.split(".")
        if len(parts) != 3:
            return None
        pad = "=" * ((4 - len(parts[1]) % 4) % 4)
        raw = base64.urlsafe_b64decode(parts[1] + pad)
        return json.loads(raw.decode("utf-8"))
    except Exception:
        return None


def _onchaingm_supabase_url_from_anon_jwt(anon: str) -> str | None:
    payload = _onchaingm_jwt_payload(anon)
    if not payload:
        return None
    ref = payload.get("ref")
    if isinstance(ref, str) and ref.strip():
        return f"https://{ref.strip()}.supabase.co"
    return None


def _onchaingm_parse_runtime_text(text: str) -> tuple[str | None, str | None]:
    """Ищет VITE_SUPABASE_URL и VITE_SUPABASE_ANON_KEY в HTML/JS (runtime-config)."""
    url: str | None = None
    key: str | None = None
    um = re.search(
        r'VITE_SUPABASE_URL["\']?\s*:\s*["\'](https://[a-z0-9-]+\.supabase\.co)["\']',
        text,
        re.I,
    )
    if um:
        url = um.group(1)
    km = re.search(
        r'VITE_SUPABASE_ANON_KEY["\']?\s*:\s*["\'](eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)["\']',
        text,
    )
    if km:
        key = km.group(1)
    return url, key


async def _onchaingm_fetch_text(ctx: StepContext, url: str) -> str | None:
    h = dict(ctx.headers)
    h.setdefault("Accept", "*/*")
    h["Origin"] = config.ONCHAINGM_URI
    h["Referer"] = config.ONCHAINGM_URI + "/"
    try:
        async with ctx.client.get(url, headers=h) as r:
            if r.status >= 400:
                return None
            return await r.text()
    except Exception:
        return None


async def _onchaingm_load_runtime_config(ctx: StepContext) -> None:
    """Берёт Supabase URL и anon key с onchaingm.com (без HAR и без ключей в репозитории)."""
    origin = config.ONCHAINGM_URI.rstrip("/")
    headers = dict(ctx.headers)
    headers.setdefault(
        "Accept",
        "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    )
    headers["Origin"] = origin
    headers["Referer"] = origin + "/"

    html = ""
    try:
        async with ctx.client.get(origin + "/", headers=headers) as r:
            if r.status < 400:
                html = await r.text()
    except Exception as exc:  # noqa: BLE001
        logger.warning(
            f"[{ctx.account.address}] onchaingm GET / failed: "
            f"{type(exc).__name__}: {exc}"
        )

    url_k: str | None = None
    anon_k: str | None = None
    if html:
        url_k, anon_k = _onchaingm_parse_runtime_text(html)

    if html and (not url_k or not anon_k):
        for path in dict.fromkeys(
            re.findall(r"/assets/runtime-config-[^\"']+\.js", html, flags=re.I)
        ):
            asset_url = origin + path
            js = await _onchaingm_fetch_text(ctx, asset_url)
            if not js:
                continue
            u2, k2 = _onchaingm_parse_runtime_text(js)
            url_k = url_k or u2
            anon_k = anon_k or k2
            if url_k and anon_k:
                break

    env_anon = config.ONCHAINGM_APIKEY.strip()
    anon_k = anon_k or (env_anon or None)
    url_k = url_k or (anon_k and _onchaingm_supabase_url_from_anon_jwt(anon_k))

    if not anon_k or not url_k:
        raise RuntimeError(
            "onchaingm: не удалось получить Supabase URL/anon с сайта и из .env "
            "(проверьте доступность onchaingm.com или задайте ONCHAINGM_APIKEY)"
        )

    ep = url_k.rstrip("/") + "/functions/v1/ethereum-auth"
    ctx.state["onchaingm_supabase_url"] = url_k
    ctx.state["onchaingm_anon_key"] = anon_k
    ctx.state["onchaingm_auth_endpoint"] = ep
    logger.info(
        f"[{ctx.account.address}] onchaingm runtime: supabase={urlparse(url_k).netloc}, "
        f"edge=ethereum-auth"
    )


def _onchaingm_auth_endpoint(ctx: StepContext) -> str:
    ep = ctx.state.get("onchaingm_auth_endpoint")
    if isinstance(ep, str) and ep.startswith("http"):
        return ep
    raise RuntimeError("onchaingm: нет auth endpoint — сначала шаг onchaingm_runtime")


def _onchaingm_auth_headers(ctx: StepContext) -> dict[str, str]:
    """Origin/Referer + apikey + Bearer (anon из runtime или .env)."""
    headers = dict(ctx.headers)
    headers["Content-Type"] = "application/json"
    headers["Accept"] = "*/*"
    headers["Origin"] = config.ONCHAINGM_URI
    headers["Referer"] = config.ONCHAINGM_URI + "/"
    key = str(ctx.state.get("onchaingm_anon_key") or config.ONCHAINGM_APIKEY or "")
    bearer = config.ONCHAINGM_AUTH_BEARER or key
    if key:
        headers["apikey"] = key
    if bearer:
        headers["Authorization"] = f"Bearer {bearer}"
    return headers


async def _onchaingm_auth(ctx: StepContext) -> None:
    lo, hi = config.ONCHAINGM_AUTH_DELAY_RANGE
    await asyncio.sleep(random.uniform(lo, hi))

    addr = to_checksum_address(ctx.account.address)
    headers = _onchaingm_auth_headers(ctx)

    if config.ONCHAINGM_CHAIN_ID.strip():
        chain_id = int(config.ONCHAINGM_CHAIN_ID.strip())
    else:
        chain_id = int(random.choice(tuple(config.ONCHAINGM_CHAIN_IDS)))

    async with ctx.client.post(
        _onchaingm_auth_endpoint(ctx),
        json={"action": "nonce", "address": addr},
        headers=headers,
    ) as r:
        nonce_text = await r.text()
        if r.status >= 400:
            if r.status == 401:
                logger.warning(f"[{ctx.account.address}] onchaingm auth skipped: nonce HTTP 401")
                ctx.state["onchaingm_auth_skipped"] = True
                return
            raise RuntimeError(f"onchaingm nonce HTTP {r.status}: {nonce_text[:300]}")
    nonce_data = json.loads(nonce_text)
    nonce = str(nonce_data.get("nonce") or "")
    if not nonce:
        raise RuntimeError(f"onchaingm nonce missing: {nonce_text[:300]}")

    msg = _onchaingm_siwe_message(addr, chain_id, nonce)
    sig = EthAccount.sign_message(
        encode_defunct(text=msg), private_key=ctx.account.private_key
    ).signature.hex()
    if not sig.startswith("0x"):
        sig = f"0x{sig}"

    async with ctx.client.post(
        _onchaingm_auth_endpoint(ctx),
        json={"action": "verify", "message": msg, "signature": sig},
        headers=headers,
    ) as r:
        ver_text = await r.text()
        if r.status >= 400:
            if r.status == 401:
                logger.warning(f"[{ctx.account.address}] onchaingm auth skipped: HTTP 401")
                ctx.state["onchaingm_auth_skipped"] = True
                return
            raise RuntimeError(f"onchaingm verify HTTP {r.status}: {ver_text[:300]}")
    ver_data = json.loads(ver_text)
    token = ver_data.get("token")
    if not token:
        logger.warning(f"[{ctx.account.address}] onchaingm auth skipped: token missing")
        ctx.state["onchaingm_auth_skipped"] = True
        return
    ctx.state["onchaingm_token"] = token
    logger.success(f"[{ctx.account.address}] onchaingm auth OK")


async def _onchaingm_rpc_sweep(ctx: StepContext) -> None:
    if ctx.state.get("onchaingm_auth_skipped"):
        logger.warning(f"[{ctx.account.address}] onchaingm rpc sweep skipped: auth unavailable")
        return
    addr = to_checksum_address(ctx.account.address)
    total, ok = 0, 0
    for item in config.ONCHAINGM_RPC_CALLS:
        total += 1
        data = f"{item['selector']}000000000000000000000000{addr[2:].lower()}"
        body = {
            "jsonrpc": "2.0",
            "id": random.randint(1, 10_000_000),
            "method": "eth_call",
            "params": [{"to": item["to"], "data": data}, "latest"],
        }
        try:
            async with ctx.client.post(item["rpc"], json=body, headers=ctx.headers) as r:
                await r.read()
                if r.status < 400:
                    ok += 1
        except Exception:
            continue

    for rpc in config.ONCHAINGM_BALANCE_RPCS:
        total += 1
        body = {
            "jsonrpc": "2.0",
            "id": random.randint(1, 10_000_000),
            "method": "eth_getBalance",
            "params": [addr, "latest"],
        }
        try:
            async with ctx.client.post(rpc, json=body, headers=ctx.headers) as r:
                await r.read()
                if r.status < 400:
                    ok += 1
        except Exception:
            continue

    logger.success(f"[{ctx.account.address}] onchaingm rpc sweep: {ok}/{total} ok")


async def _onchaingm_liteforge_gm(ctx: StepContext) -> None:
    """Минт GMCards на Liteforge — proxy + onChainGM calldata (как explorer tx)."""
    if not getattr(config, "ONCHAINGM_LITE_GM_ENABLED", True):
        return
    logger.info(f"[{ctx.account.address}] onchaingm Liteforge GM: подпись и отправка tx…")
    try:
        ref = _onchaingm_referral_bytes32()
    except RuntimeError as exc:
        logger.warning(f"[{ctx.account.address}] onchaingm Liteforge GM: {exc}")
        return
    data = _onchaingm_liteforge_gm_calldata(ref)
    await _eth_send_legacy_signed(
        ctx,
        rpc_url=config.ONCHAINGM_LITEFORGE_RPC,
        to_addr=config.ONCHAINGM_LITEFORGE_GM_PROXY,
        data_hex=data,
        value_wei=int(config.ONCHAINGM_LITEFORGE_VALUE_WEI),
        gas_hint=int(config.ONCHAINGM_LITEFORGE_GM_GAS_HINT),
        log_label="onchaingm Liteforge GM",
    )


async def _onchaingm_liteforge_deploy(ctx: StepContext) -> None:
    """deploy() на фабрике Liteforge — та же referral bytes32 и value."""
    if not getattr(config, "ONCHAINGM_LITE_DEPLOY_ENABLED", True):
        return
    logger.info(f"[{ctx.account.address}] onchaingm Liteforge deploy(): подпись и отправка tx…")
    try:
        ref = _onchaingm_referral_bytes32()
    except RuntimeError as exc:
        logger.warning(f"[{ctx.account.address}] onchaingm Liteforge deploy: {exc}")
        return
    data = _onchaingm_liteforge_deploy_calldata(ref)
    await _eth_send_legacy_signed(
        ctx,
        rpc_url=config.ONCHAINGM_LITEFORGE_RPC,
        to_addr=config.ONCHAINGM_LITEFORGE_DEPLOY_FACTORY,
        data_hex=data,
        value_wei=int(config.ONCHAINGM_LITEFORGE_VALUE_WEI),
        gas_hint=int(config.ONCHAINGM_LITEFORGE_DEPLOY_GAS_HINT),
        log_label="onchaingm Liteforge deploy",
    )


def _zns_auth_referer_callback_url() -> str:
    """Referer и callbackUrl как в zns.bio5.har: https://zns.bio/"""
    return config.ZNS["origin"].rstrip("/") + "/"


_ZNS_STATE_JAR_KEY = "zns_emulated_vercel_jar"


async def _zns_browser_seed_emulated_cookies(ctx: StepContext, auth_ref_url: str) -> None:
    """
    Реальные cookie под «браузер» аккаунта: patchright с тем же UA, Accept-Language,
    viewport, timezone и proxy — затем полный jar в curl (нельзя сгенерировать без Chromium).
    Между попытками worker (новый HttpClient) переиспользуем сохранённый jar без второго Chromium.
    """
    if not config.ZNS_AUTH_BROWSER_COOKIE_SEED:
        return
    cached = ctx.state.get(_ZNS_STATE_JAR_KEY)
    if cached:
        placed = _apply_vercel_cookie_specs(ctx, cached, config.ZNS["origin"])
        logger.info(
            f"[{ctx.account.address}] zns: повторно применён сохранённый браузерный jar ({placed} cookie)"
        )
        return
    fp = ctx.account.fingerprint
    locale, tz_id, viewport = _browser_profile(ctx)
    ua = fp.get("user_agent") or ctx.headers.get("User-Agent") or ""
    accept_language = fp.get("accept_language") or "en-US,en;q=0.9"
    logger.info(
        f"[{ctx.account.address}] zns: засев cookie через Chromium (как у аккаунта: proxy="
        f"{'yes' if ctx.proxy else 'no'})…"
    )
    jar = await solve_vercel_full_jar(
        target_url=auth_ref_url,
        user_agent=ua,
        accept_language=accept_language,
        locale=locale,
        timezone_id=tz_id,
        viewport=viewport,
        proxy_url=ctx.proxy,
        headless=config.BROWSER_HEADLESS,
        wait_seconds=min(float(config.BROWSER_WAIT_SECONDS), 20.0),
        max_attempts=min(int(config.BROWSER_MAX_ATTEMPTS), 3),
    )
    if jar:
        ctx.state[_ZNS_STATE_JAR_KEY] = jar
        placed = _apply_vercel_cookie_specs(ctx, jar, config.ZNS["origin"])
        logger.info(f"[{ctx.account.address}] zns: в curl перенесено cookie из браузера: {placed}")
    else:
        logger.warning(
            f"[{ctx.account.address}] zns: браузер не вернул jar — только curl (возможен 401)"
        )


async def _zns_wallet_credentials_exchange(ctx: StepContext, auth_ref_url: str) -> None:
    """
    Вход zns.bio: по умолчанию ``zns_bio.zns_curl_wallet_login`` (curl_cffi + SIWE).
    Опционально: Playwright (``ZNS_AUTH_PLAYWRIGHT``), засев jar из Chromium (``ZNS_AUTH_BROWSER_COOKIE_SEED``).
    """
    fp = ctx.account.fingerprint
    locale, tz_id, viewport = _browser_profile(ctx)
    ua = fp.get("user_agent") or ctx.headers.get("User-Agent") or ""
    accept_language = fp.get("accept_language") or "en-US,en;q=0.9"

    addr = to_checksum_address(ctx.account.address)
    pk_addr = to_checksum_address(EthAccount.from_key(ctx.account.private_key).address)
    if pk_addr.lower() != addr.lower():
        raise RuntimeError(
            f"zns: private_key даёт адрес {pk_addr}, в аккаунте {addr} — подпись будет отвергнута"
        )

    if config.ZNS_AUTH_PLAYWRIGHT:
        ok, out = await zns_bio_wallet_credentials_login(
            origin=config.ZNS["origin"].rstrip("/"),
            private_key=ctx.account.private_key,
            chain_id=int(config.ZNS_CHAIN_ID),
            user_agent=ua,
            accept_language=accept_language,
            locale=locale,
            timezone_id=tz_id,
            viewport=viewport,
            proxy_url=ctx.proxy,
            headless=config.BROWSER_HEADLESS,
            wait_seconds=min(float(config.BROWSER_WAIT_SECONDS), 25.0),
            har_signout=config.ZNS_AUTH_HAR_SIGNOUT,
        )
        if ok:
            ctx.state["zns_session"] = out
            ctx.state.pop(_ZNS_STATE_JAR_KEY, None)
            return
        msg = out[:500] if out else ""
        logger.warning(
            f"[{ctx.account.address}] zns Playwright credentials не прошли ({msg})"
        )
        if not getattr(config, "ZNS_AUTH_PLAYWRIGHT_FALLBACK_CURL", True):
            raise RuntimeError(f"zns playwright auth: {msg}")

    await _zns_browser_seed_emulated_cookies(ctx, auth_ref_url)
    if getattr(config, "ZNS_AUTH_PRIME_DOCUMENT", True):
        prime = dict(ctx.headers)
        prime["Origin"] = config.ZNS["origin"]
        prime["Referer"] = auth_ref_url
        prime["Accept"] = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
        prime["sec-fetch-dest"] = "document"
        prime["sec-fetch-mode"] = "navigate"
        prime["sec-fetch-site"] = "none"
        attach_cookie_header(ctx.client, prime)
        async with ctx.client.get(auth_ref_url, headers=prime) as r:
            _ = await r.text()

    headers = dict(ctx.headers)
    headers["Origin"] = config.ZNS["origin"]
    headers["Referer"] = auth_ref_url
    headers["Accept"] = "*/*"
    headers["sec-fetch-dest"] = "empty"
    headers["sec-fetch-mode"] = "cors"
    headers["sec-fetch-site"] = "same-origin"
    attach_cookie_header(ctx.client, headers)

    log_tag = f"[{ctx.account.address}]"
    logger.info(
        f"{log_tag} zns: вход через zns_bio (NONCE_MODE={config.ZNS_AUTH_NONCE_MODE})…"
    )
    sess_text = await zns_curl_wallet_login(
        ctx.client,
        address=addr,
        private_key=ctx.account.private_key,
        auth_ref_url=auth_ref_url,
        headers=headers,
        log_tag=log_tag,
    )
    ctx.state["zns_session"] = sess_text
    ctx.state.pop(_ZNS_STATE_JAR_KEY, None)


async def _zns_auth(ctx: StepContext) -> None:
    auth_url = _zns_auth_referer_callback_url()
    after_browser = False
    if getattr(config, "FARM_DIRECT_IP", False):
        logger.info(
            f"[{ctx.account.address}] zns: FARM_DIRECT_IP — curl/Chromium без прокси из БД"
        )

    async def _exchange() -> None:
        await _zns_wallet_credentials_exchange(ctx, auth_url)

    try:
        if not getattr(config, "ZNS_AUTH_BROWSER_ON_401", False):
            await _exchange()
        else:
            try:
                await _exchange()
            except RuntimeError as exc:
                err = str(exc)
                if "401" not in err:
                    raise
                logger.warning(
                    f"[{ctx.account.address}] zns auth HTTP 401 — ZNS_AUTH_BROWSER_ON_401: Chromium + повтор…"
                )
                fp = ctx.account.fingerprint
                locale, tz_id, viewport = _browser_profile(ctx)
                ua = fp.get("user_agent") or ctx.headers.get("User-Agent") or ""
                accept_language = fp.get("accept_language") or "en-US,en;q=0.9"
                jar = await solve_vercel_full_jar(
                    target_url=auth_url,
                    user_agent=ua,
                    accept_language=accept_language,
                    locale=locale,
                    timezone_id=tz_id,
                    viewport=viewport,
                    proxy_url=ctx.proxy,
                    headless=config.BROWSER_HEADLESS,
                    wait_seconds=min(float(config.BROWSER_WAIT_SECONDS), 22.0),
                    max_attempts=min(int(config.BROWSER_MAX_ATTEMPTS), 3),
                )
                if jar:
                    placed = _apply_vercel_cookie_specs(ctx, jar, config.ZNS["origin"])
                    logger.info(f"[{ctx.account.address}] zns: в curl засеяно cookie из браузера: {placed}")
                after_browser = True
                await _exchange()
    except RuntimeError as exc:
        err = str(exc)
        if getattr(config, "ZNS_AUTH_SOFT_SKIP_ON_FAIL", True) and (
            "401" in err or "CredentialsSignin" in err
        ):
            if getattr(config, "FARM_DIRECT_IP", False):
                hint = (
                    "причина не прокси — проверьте вход на zns.bio вручную с этим кошельком "
                    "(ключ в БД = тот же EOA)"
                )
            elif ctx.proxy:
                hint = (
                    "часто ломает ротация IP между csrf и POST — липкий прокси или FARM_DIRECT_IP=true"
                )
            else:
                hint = "аккаунт уже без прокси в этом запуске — см. ручной вход на сайте"
            logger.warning(
                f"[{ctx.account.address}] zns auth отклонён (401 / CredentialsSignin) — шаг без падения "
                f"(ZNS_AUTH_SOFT_SKIP_ON_FAIL); {hint}"
            )
            ctx.state["zns_auth_skipped"] = True
            ctx.state.pop("zns_session", None)
            return
        raise

    ctx.state.pop("zns_auth_skipped", None)
    ok_msg = f"[{ctx.account.address}] zns auth OK"
    if after_browser:
        ok_msg += " (после браузера)"
    logger.success(ok_msg)


async def _zns_cart_and_gm(ctx: StepContext) -> None:
    if ctx.state.get("zns_auth_skipped"):
        logger.warning(
            f"[{ctx.account.address}] zns cart/gm пропущены: нет сессии (см. zns auth soft-skip)"
        )
        return
    addr = to_checksum_address(ctx.account.address)
    # Шаблон calldata из HAR — ровно 10 ASCII-символов в поле имени
    domain_label = random_zns_label(10)

    headers = dict(ctx.headers)
    headers["Origin"] = config.ZNS["origin"]
    headers["Referer"] = config.ZNS["origin"] + "/search"
    headers["Accept"] = "*/*"

    if getattr(config, "ZNS_CART_SERVER_PRIME", True):
        prime_headers = dict(headers)
        prime_headers["Content-Type"] = "text/plain;charset=UTF-8"
        tok = config.ZNS.get("cart_prime_payment_token") or "0x05Bb279648e4e4cbCdeCF2D4d6ec310999d444e7"
        cid = int(config.ZNS.get("cart_prime_chain_id") or 4441)
        prime_body = json.dumps([to_checksum_address(tok), cid], separators=(",", ":"))
        async with ctx.client.post(
            config.ZNS["cart_endpoint"], data=prime_body.encode("utf-8"), headers=prime_headers
        ) as r:
            await r.read()

    headers["Content-Type"] = "application/json"
    cart_payload = [[{
        "id": "0",
        "domainName": domain_label,
        "chainId": 4441,
        "price": config.ZNS_DOMAIN_PRICE,
        "reNewPrice": config.ZNS_DOMAIN_RENEW_PRICE,
        "symbol": "zkLTC",
        "year": int(config.ZNS_DOMAIN_YEAR),
        "isCategory": "$undefined",
        "categoryKey": "$undefined",
        "owner": "0x0000000000000000000000000000000000000000",
    }]]
    async with ctx.client.post(config.ZNS["cart_endpoint"], json=cart_payload, headers=headers) as r:
        await r.read()

    gm_payload = {"wallet": addr, "chainTld": config.ZNS_CHAIN_TLD}
    async with ctx.client.post(config.ZNS["gm_all_in_one_endpoint"], json=gm_payload, headers=headers) as r:
        text = await r.text()
        if r.status >= 400:
            raise RuntimeError(f"zns gm all-in-one HTTP {r.status}: {text[:300]}")
    logger.success(f"[{ctx.account.address}] zns gm/all-in-one OK ({domain_label}{config.ZNS_CHAIN_TLD})")
    ctx.state["zns_last_domain_label"] = domain_label

    if getattr(config, "ZNS_REGISTER_ONCHAIN", True):
        data_hex = build_zns_register_calldata(owner_address=addr, domain_label=domain_label)
        rpc = "https://liteforge.rpc.caldera.xyz/http"
        gas_hint = int(getattr(config, "ZNS_REGISTER_GAS_HINT", 900000))
        await _eth_send_legacy_signed(
            ctx,
            rpc_url=rpc,
            to_addr=config.ZNS_RPC_CONTRACT,
            data_hex=data_hex,
            value_wei=0,
            gas_hint=gas_hint,
            log_label=f"zns register .lit {domain_label}",
        )


def _zns_abi_address_word(address: str) -> str:
    """32-byte word: адрес контракта/EOA без 0x, дополненный слева нулями."""
    h = address.lower().replace("0x", "").strip()
    return "000000000000000000000000" + h


async def _zns_liteforge_checks(ctx: StepContext) -> None:
    addr = to_checksum_address(ctx.account.address)
    rpc = "https://liteforge.rpc.caldera.xyz/http"

    # gasPrice + balance
    for method, params in (
        ("eth_gasPrice", []),
        ("eth_getBalance", [addr, "latest"]),
    ):
        body = {"jsonrpc": "2.0", "id": random.randint(1, 10_000_000), "method": method, "params": params}
        async with ctx.client.post(rpc, json=body, headers=ctx.headers) as r:
            await r.read()

    # eth_call как в zns.bio3.har: два вызова к реестру с wallet + фиксированные пробы контрактов
    word = _zns_abi_address_word(addr)
    reg = config.ZNS_LITEFORGE_PROBE_REGISTRY
    probe_calls: list[tuple[str, str]] = []
    for sel in config.ZNS_LITEFORGE_PROBE_SELECTORS_ADDR:
        s = sel[2:] if sel.startswith("0x") else sel
        probe_calls.append((reg, "0x" + s + word))
    probe_calls.extend(list(config.ZNS_LITEFORGE_PROBE_STATIC))

    for to_addr, data in probe_calls:
        body = {
            "jsonrpc": "2.0",
            "id": random.randint(1, 10_000_000),
            "method": "eth_call",
            "params": [{"data": data, "to": to_addr}, "latest"],
        }
        async with ctx.client.post(rpc, json=body, headers=ctx.headers) as r:
            await r.read()

    # receipt checks observed in HAR
    for h in config.ZNS_RECEIPT_HASHES:
        body = {
            "jsonrpc": "2.0",
            "id": random.randint(1, 10_000_000),
            "method": "eth_getTransactionReceipt",
            "params": [h],
        }
        async with ctx.client.post(rpc, json=body, headers=ctx.headers) as r:
            await r.read()
    logger.success(f"[{ctx.account.address}] zns liteforge checks OK")


def _set_calldata_word_u256(data_hex: str, word_index_1based: int, value: int) -> str:
    h = data_hex[2:] if data_hex.startswith("0x") else data_hex
    selector = h[:8]
    words = [h[i:i + 64] for i in range(8, len(h), 64) if h[i:i + 64]]
    idx = word_index_1based - 1
    if idx < 0 or idx >= len(words):
        raise RuntimeError(f"calldata word index out of range: {word_index_1based}")
    words[idx] = f"{int(value):064x}"
    return "0x" + selector + "".join(words)


def _random_around(base: int, pct: float, min_v: int, max_v: int) -> int:
    lo = max(min_v, int(base * (1.0 - pct)))
    hi = min(max_v, int(base * (1.0 + pct)))
    if hi < lo:
        hi = lo
    return random.randint(lo, hi)


async def _midas_fetch_market_context(ctx: StepContext) -> None:
    market = random.choice(tuple(config.MIDAS_MARKET_IDS))
    ctx.state["midas_market_id"] = market
    wallet = to_checksum_address(ctx.account.address)
    headers = dict(ctx.headers)
    headers["Origin"] = config.MIDAS["origin"]
    headers["Referer"] = config.MIDAS["origin"] + "/"
    headers["Accept"] = "*/*"

    urls = [
        f"{config.MIDAS['api']}/api/markets/{market}?walletAddress={wallet}",
        f"{config.MIDAS['api']}/api/market/price-history?market={market}&range=ALL",
        f"{config.MIDAS['api']}/api/users/positions?wallet={wallet}&market={market}",
    ]
    for u in urls:
        async with ctx.client.get(u, headers=headers) as r:
            await r.read()


async def _midas_send_contract_tx(
    ctx: StepContext,
    *,
    to: str,
    data: str,
    gas_hint: int,
    gas_price_hint: int,
    value: int = 0,
    tag: str = "midas_tx",
    max_fee_wei: int | None = None,
    gas_jitter_range: tuple[int, int] | None = None,
) -> str:
    from_addr = to_checksum_address(ctx.account.address)
    nonce = int(await _rpc_call(ctx, "eth_getTransactionCount", [from_addr, "pending"]), 16)

    try:
        est_hex = await _rpc_call(
            ctx,
            "eth_estimateGas",
            [{"from": from_addr, "to": to_checksum_address(to), "data": data, "value": hex(int(value))}],
        )
        est_gas = int(est_hex, 16)
    except Exception as exc:
        if _estimate_gas_error_is_fatal(exc):
            raise RuntimeError(f"{tag}: eth_estimateGas failed: {exc}") from exc
        logger.info(
            f"[{from_addr}] {tag}: eth_estimateGas не удалась — gas_hint "
            f"({type(exc).__name__}: {str(exc)[:120]})"
        )
        est_gas = None

    gas = _gas_with_safety_buffer(est_gas, int(gas_hint), gas_jitter_range)
    gas_price = min(int(gas_price_hint), int(config.MIDAS_MAX_GAS_PRICE_WEI))
    fee_wei = gas * gas_price
    if gas_price > int(config.MIDAS_MAX_GAS_PRICE_WEI):
        raise RuntimeError(f"{tag}: gasPrice too high ({gas_price})")
    fee_cap = int(max_fee_wei) if max_fee_wei is not None else int(config.MIDAS_MAX_FEE_WEI)
    if fee_wei > fee_cap:
        raise RuntimeError(f"{tag}: fee too high ({fee_wei})")
    balance_wei = await _native_balance_wei(ctx, from_addr)
    need_wei = int(value) + fee_wei
    if balance_wei < need_wei:
        raise RuntimeError(f"{tag}: insufficient funds before send: balance {balance_wei} want {need_wei}")

    chain_id = int(getattr(config, "LITESWAP_CHAIN_ID", None) or getattr(config, "OMNI_CHAIN_ID", 4441))
    tx = {
        "chainId": chain_id,
        "nonce": nonce,
        "to": to_checksum_address(to),
        "data": data,
        "gas": gas,
        "gasPrice": gas_price,
        "value": int(value),
        "from": from_addr,
    }
    signed = EthAccount.sign_transaction(tx, private_key=ctx.account.private_key)
    raw_hex = signed.raw_transaction.hex()
    if not raw_hex.startswith("0x"):
        raw_hex = f"0x{raw_hex}"
    tx_hash = await _rpc_call(ctx, "eth_sendRawTransaction", [raw_hex])
    logger.info(
        f"[{ctx.account.address}] {tag} sent tx={_tx_with_explorer(tx_hash)} "
        f"gas={gas} gasPrice={gas_price} fee={fee_wei}"
    )

    for poll in range(30):
        rcpt = await _rpc_call(ctx, "eth_getTransactionReceipt", [tx_hash])
        if rcpt:
            if rcpt.get("status") in ("0x1", 1):
                return tx_hash
            raise RuntimeError(f"{tag}: tx reverted {tx_hash}")
        if poll > 0 and poll % 8 == 0:
            logger.info(
                f"[{ctx.account.address}] {tag}: ожидание receipt {tx_hash[:18]}… "
                f"(poll {poll}/30)"
            )
        await asyncio.sleep(random.uniform(1.5, 4.0))
    raise RuntimeError(f"{tag}: receipt timeout {tx_hash}")


async def _midas_buy(ctx: StepContext) -> None:
    market = str(ctx.state.get("midas_market_id") or random.choice(tuple(config.MIDAS_MARKET_IDS)))
    approve_tpl = dict(config.MIDAS_BUY_APPROVE_TEMPLATE)
    buy_tpl = dict(config.MIDAS_BUY_TX_TEMPLATE)

    # keep USDC flow: approve USDC -> market
    approve_data = _set_calldata_word_u256(approve_tpl["data"], 2, int(config.MIDAS_BUY_AMOUNT_RANGE[1]))
    # random stake in USDC smallest units
    amount = random.randint(int(config.MIDAS_BUY_AMOUNT_RANGE[0]), int(config.MIDAS_BUY_AMOUNT_RANGE[1]))
    # word3 = amount, word7 = minOut/limit (proxy-slippage control in captured calldata)
    buy_data = _set_calldata_word_u256(buy_tpl["data"], 3, amount)
    base_limit = int("0x0bb4b457", 16)
    slip = _random_around(
        base_limit,
        float(config.MIDAS_SLIPPAGE_RANDOM_PCT),
        int(base_limit * 0.7),
        int(base_limit * 1.3),
    )
    buy_data = _set_calldata_word_u256(buy_data, 7, slip)
    # ensure market address in tx target
    buy_to = market

    h1 = await _midas_send_contract_tx(
        ctx,
        to=str(approve_tpl["to"]),
        data=approve_data,
        gas_hint=int(approve_tpl["gas"]),
        gas_price_hint=int(approve_tpl["gasPrice"]),
        value=int(approve_tpl["value"]),
        tag="midas_buy_approve_usdc",
    )
    await asyncio.sleep(random.uniform(*config.MODULE_PAUSE_RANGE))
    h2 = await _midas_send_contract_tx(
        ctx,
        to=buy_to,
        data=buy_data,
        gas_hint=int(buy_tpl["gas"]),
        gas_price_hint=int(buy_tpl["gasPrice"]),
        value=int(buy_tpl["value"]),
        tag="midas_buy_trade",
    )
    ctx.state.setdefault("midas_tx_hashes", []).extend([h1, h2])


async def _midas_sell(ctx: StepContext) -> None:
    market = str(ctx.state.get("midas_market_id") or random.choice(tuple(config.MIDAS_MARKET_IDS)))
    approve_tpl = dict(config.MIDAS_SELL_APPROVE_TEMPLATE)
    sell_tpl = dict(config.MIDAS_SELL_TX_TEMPLATE)

    # setApprovalForAll(operator=market, approved=true)
    # word1 in a22cb465 is operator address, keep as captured market by default.
    approve_to = str(config.MIDAS_POSITION_TOKEN)
    approve_data = approve_tpl["data"]
    # patch operator to selected market (replace 20-byte slot in word1)
    m = market.lower().replace("0x", "").rjust(64, "0")
    approve_data = approve_data[:10] + m + approve_data[74:]

    amount = random.randint(int(config.MIDAS_SELL_AMOUNT_RANGE[0]), int(config.MIDAS_SELL_AMOUNT_RANGE[1]))
    sell_data = _set_calldata_word_u256(sell_tpl["data"], 3, amount)
    base_limit = int("0x0585c779", 16)
    slip = _random_around(
        base_limit,
        float(config.MIDAS_SLIPPAGE_RANDOM_PCT),
        int(base_limit * 0.7),
        int(base_limit * 1.3),
    )
    sell_data = _set_calldata_word_u256(sell_data, 7, slip)

    h1 = await _midas_send_contract_tx(
        ctx,
        to=approve_to,
        data=approve_data,
        gas_hint=int(approve_tpl["gas"]),
        gas_price_hint=int(approve_tpl["gasPrice"]),
        value=int(approve_tpl["value"]),
        tag="midas_sell_approve_position",
    )
    await asyncio.sleep(random.uniform(*config.MODULE_PAUSE_RANGE))
    h2 = await _midas_send_contract_tx(
        ctx,
        to=market,
        data=sell_data,
        gas_hint=int(sell_tpl["gas"]),
        gas_price_hint=int(sell_tpl["gasPrice"]),
        value=int(sell_tpl["value"]),
        tag="midas_sell_trade",
    )
    ctx.state.setdefault("midas_tx_hashes", []).extend([h1, h2])


def midashand_register_steps() -> list[Step]:
    return [
        ("midas_nonce", _midas_get_nonce),
        ("midas_turnstile_capsolver", _midas_solve_turnstile_capsolver),
        ("midas_register", _midas_register_wallet),
        ("midas_login", _midas_login_wallet),
        ("midas_me", _midas_check_me),
        ("midas_referral_apply", _midas_apply_referral),
    ]


def midas_buy_steps() -> list[Step]:
    return [
        ("midas_rewards_start", _midas_rewards_start),
        ("midas_fetch_market", _midas_fetch_market_context),
        ("midas_buy", _midas_buy),
    ]


def midas_sell_steps() -> list[Step]:
    return [
        ("midas_rewards_start", _midas_rewards_start),
        ("midas_fetch_market", _midas_fetch_market_context),
        ("midas_sell", _midas_sell),
    ]


def midas_rewards_steps() -> list[Step]:
    return [
        ("midas_rewards_start", _midas_rewards_start),
    ]


def midas_points_claim_cycle_steps() -> list[Step]:
    return [
        ("midas_points_claim_cycle", _midas_points_claim_cycle),
    ]


def onchaingm_steps() -> list[Step]:
    steps: list[Step] = [
        ("onchaingm_runtime", _onchaingm_load_runtime_config),
        ("onchaingm_auth", _onchaingm_auth),
        ("onchaingm_rpc_sweep", _onchaingm_rpc_sweep),
    ]
    if getattr(config, "ONCHAINGM_LITE_GM_ENABLED", True):
        steps.append(("onchaingm_liteforge_gm", _onchaingm_liteforge_gm))
    if getattr(config, "ONCHAINGM_LITE_DEPLOY_ENABLED", True):
        steps.append(("onchaingm_liteforge_deploy", _onchaingm_liteforge_deploy))
    return steps


def zns_bio_steps() -> list[Step]:
    return [
        ("zns_auth", _zns_auth),
        ("zns_cart_and_gm", _zns_cart_and_gm),
        ("zns_liteforge_checks", _zns_liteforge_checks),
    ]


async def _omni_public_fetch(ctx: StepContext) -> None:
    addr = to_checksum_address(ctx.account.address)
    chain_id = int(config.OMNI_CHAIN_ID)
    headers = dict(ctx.headers)
    headers["Origin"] = config.OMNI["origin"]
    headers["Referer"] = config.OMNI["origin"] + "/"

    urls = [
        f"{config.OMNI['marketcap_prices_endpoint']}",
        f"{config.OMNI['summary_volume_endpoint']}?chainId={chain_id}",
        f"{config.OMNI['latest_trades_endpoint']}?chainId={chain_id}",
        f"{config.OMNI['tokens_endpoint']}?chainId={chain_id}&status=live&limit=24&page=1",
        f"{config.OMNI['tokens_endpoint']}?chainId={chain_id}&status=marketCap&limit=12&page=1",
        f"{config.OMNI['tokens_endpoint']}?chainId={chain_id}&status=movers&limit=10&page=1",
        f"{config.OMNI['user_profile_endpoint']}?address={addr}",
    ]
    ok = 0
    for u in urls:
        try:
            async with ctx.client.get(u, headers=headers) as r:
                await r.read()
                if r.status < 400:
                    ok += 1
        except Exception:
            continue
    logger.info(f"[{ctx.account.address}] omni public fetch: {ok}/{len(urls)} ok")


async def _omni_tasks_progress(ctx: StepContext) -> None:
    addr = to_checksum_address(ctx.account.address)
    chain_id = int(config.OMNI_CHAIN_ID)
    headers = dict(ctx.headers)
    headers["Origin"] = config.OMNI["origin"]
    headers["Referer"] = config.OMNI["origin"] + "/"
    headers["Content-Type"] = "application/json"
    headers["Accept"] = "*/*"

    task_ids: list[int] = []
    try:
        async with ctx.client.get(
            config.OMNI["tasks_endpoint"],
            params={"chainId": chain_id},
            headers=headers,
        ) as r:
            txt = await r.text()
            if r.status < 400:
                data = json.loads(txt)
                for item in data if isinstance(data, list) else (data.get("data") or []):
                    tid = item.get("id") if isinstance(item, dict) else None
                    if isinstance(tid, int):
                        task_ids.append(tid)
    except Exception:
        pass

    try:
        async with ctx.client.get(
            config.OMNI["wallet_progress_endpoint"],
            params={"address": addr.lower(), "chainId": chain_id},
            headers=headers,
        ) as r:
            await r.read()
    except Exception:
        pass

    if not task_ids:
        task_ids = list(config.OMNI_TASK_IDS_DEFAULT)

    lo, hi = config.OMNI_PROGRESS_ATTEMPTS_RANGE
    attempts = random.randint(int(lo), int(hi))
    success = 0
    unregistered = 0
    for _ in range(attempts):
        task_id = random.choice(task_ids)
        body = {"address": addr, "taskId": int(task_id), "chainId": chain_id}
        async with ctx.client.post(config.OMNI["task_progress_endpoint"], json=body, headers=headers) as r:
            txt = await r.text()
            if r.status < 400:
                success += 1
            elif "wallet is not registered" in txt.lower():
                unregistered += 1
            else:
                logger.warning(f"[{ctx.account.address}] omni task progress HTTP {r.status}: {txt[:160]}")
        await asyncio.sleep(random.uniform(*config.OMNI_PROGRESS_DELAY_RANGE))

    if success:
        ctx.state["omni_wallet_registered"] = True
        logger.success(f"[{ctx.account.address}] omni progress posted: {success}")
    elif unregistered:
        ctx.state["omni_wallet_registered"] = False
        logger.warning(f"[{ctx.account.address}] omni wallet not registered ({unregistered} attempts)")
    else:
        ctx.state.pop("omni_wallet_registered", None)
        raise RuntimeError("omni progress failed (no successful posts)")


def omni_fun_steps() -> list[Step]:
    steps: list[Step] = [
        ("omni_public_fetch", _omni_public_fetch),
        ("omni_tasks_progress", _omni_tasks_progress),
    ]
    if bool(getattr(config, "OMNI_ENABLE_SWAP", True)):
        steps.append(("omni_swap_cycle", _omni_swap_cycle))
    if bool(getattr(config, "OMNI_ENABLE_LIQUIDITY", False)):
        steps.append(("omni_liquidity_cycle", _omni_liquidity_cycle))
    return steps


async def _omni_swap_buy(ctx: StepContext) -> None:
    tpl = dict(config.OMNI_SWAP_BUY_TEMPLATE)
    token_symbol = str(ctx.state.get("omni_token_symbol") or "LTS").upper()
    token_addr = str(
        ctx.state.get("omni_token_addr")
        or config.OMNI_TOKEN_MAP.get(token_symbol)
        or config.OMNI_TOKEN_MAP.get("LTS")
    )
    wzkltc = str(config.OMNI_TOKEN_MAP.get("WZKLTC"))
    value = random.randint(int(config.OMNI_BUY_VALUE_WEI_RANGE[0]), int(config.OMNI_BUY_VALUE_WEI_RANGE[1]))
    min_out_word = int(tpl["data"][10:74], 16)
    gas = random.randint(int(config.OMNI_SWAP_GAS_RANGE[0]), int(config.OMNI_SWAP_GAS_RANGE[1]))
    gp = random.randint(int(config.OMNI_SWAP_GAS_PRICE_WEI_RANGE[0]), int(config.OMNI_SWAP_GAS_PRICE_WEI_RANGE[1]))
    retries = max(1, int(getattr(config, "OMNI_SWAP_TX_RETRIES", 3)))
    extra_slip = float(getattr(config, "OMNI_SWAP_RETRY_MINOUT_EXTRA_PCT", 0.12))
    base_slip = float(config.OMNI_MINOUT_RANDOM_PCT)

    tx_hash: str | None = None
    last_exc: RuntimeError | None = None
    for tx_try in range(1, retries + 1):
        slip_cap = min(0.88, base_slip + (tx_try - 1) * extra_slip)
        min_out = max(1, int(min_out_word * random.uniform(1.0 - slip_cap, 1.0)))
        data = _set_calldata_word_u256(str(tpl["data"]), 1, min_out)
        data = _set_calldata_word_u256(data, 4, int(time.time()) + random.randint(900, 2400))
        data = _set_calldata_word_u256(data, 6, int(wzkltc, 16))
        data = _set_calldata_word_u256(data, 7, int(token_addr, 16))
        try:
            tx_hash = await _midas_send_contract_tx(
                ctx,
                to=str(tpl["to"]),
                data=data,
                gas_hint=gas,
                gas_price_hint=gp,
                value=value,
                tag="omni_swap_buy",
            )
            break
        except RuntimeError as exc:
            msg = str(exc)
            last_exc = exc
            transient = "tx reverted" in msg or "receipt timeout" in msg
            if not transient or tx_try >= retries:
                raise
            logger.warning(
                f"[{ctx.account.address}] omni_swap_buy on-chain попытка {tx_try}/{retries}: "
                f"{msg[:180]} — слабее minOut (slip≤{slip_cap:.2f}) и повтор"
            )
            await asyncio.sleep(random.uniform(2.0, 5.5))

    if not tx_hash:
        raise last_exc or RuntimeError("omni_swap_buy: no tx")

    ctx.state.setdefault("omni_tx_hashes", []).append(tx_hash)
    ctx.state["omni_last_buy_value"] = value
    logger.success(f"[{ctx.account.address}] omni buy {token_symbol} OK tx={tx_hash} value={value}")
    await asyncio.sleep(random.uniform(*config.OMNI_PROGRESS_DELAY_RANGE))


async def _omni_swap_approve_lts(ctx: StepContext) -> None:
    tpl = dict(config.OMNI_SWAP_APPROVE_TEMPLATE)
    token_symbol = str(ctx.state.get("omni_token_symbol") or "LTS").upper()
    token_addr = str(
        ctx.state.get("omni_token_addr")
        or config.OMNI_TOKEN_MAP.get(token_symbol)
        or config.OMNI_TOKEN_MAP.get("LTS")
    )
    gas = random.randint(70000, 110000)
    gp = random.randint(int(config.OMNI_SWAP_GAS_PRICE_WEI_RANGE[0]), int(config.OMNI_SWAP_GAS_PRICE_WEI_RANGE[1]))
    tx_hash = await _midas_send_contract_tx(
        ctx,
        to=token_addr,
        data=str(tpl["data"]),
        gas_hint=gas,
        gas_price_hint=gp,
        value=0,
        tag=f"omni_swap_approve_{token_symbol.lower()}",
    )
    ctx.state.setdefault("omni_tx_hashes", []).append(tx_hash)
    logger.success(f"[{ctx.account.address}] omni approve {token_symbol} OK tx={tx_hash}")
    await asyncio.sleep(random.uniform(*config.OMNI_PROGRESS_DELAY_RANGE))


async def _omni_swap_sell(ctx: StepContext) -> None:
    tpl = dict(config.OMNI_SWAP_SELL_TEMPLATE)
    token_symbol = str(ctx.state.get("omni_token_symbol") or "LTS").upper()
    token_addr = str(
        ctx.state.get("omni_token_addr")
        or config.OMNI_TOKEN_MAP.get(token_symbol)
        or config.OMNI_TOKEN_MAP.get("LTS")
    )
    wzkltc = str(config.OMNI_TOKEN_MAP.get("WZKLTC"))
    base_amount_in = int(tpl["data"][10:74], 16)
    pct_lo, pct_hi = config.OMNI_SELL_AMOUNT_PCT_RANGE
    amount_in = max(1, int(base_amount_in * random.uniform(float(pct_lo), float(pct_hi))))
    data = _set_calldata_word_u256(str(tpl["data"]), 1, amount_in)
    base_min_out = int(data[74:138], 16)
    min_out = max(1, int(base_min_out * random.uniform(1.0 - float(config.OMNI_MINOUT_RANDOM_PCT), 1.0)))
    data = _set_calldata_word_u256(data, 2, min_out)
    data = _set_calldata_word_u256(data, 5, int(time.time()) + random.randint(900, 2400))
    data = _set_calldata_word_u256(data, 7, int(token_addr, 16))
    data = _set_calldata_word_u256(data, 8, int(wzkltc, 16))
    gas = random.randint(int(config.OMNI_SWAP_GAS_RANGE[0]), int(config.OMNI_SWAP_GAS_RANGE[1]))
    gp = random.randint(int(config.OMNI_SWAP_GAS_PRICE_WEI_RANGE[0]), int(config.OMNI_SWAP_GAS_PRICE_WEI_RANGE[1]))
    tx_hash = await _midas_send_contract_tx(
        ctx,
        to=str(tpl["to"]),
        data=data,
        gas_hint=gas,
        gas_price_hint=gp,
        value=0,
        tag="omni_swap_sell",
    )
    ctx.state.setdefault("omni_tx_hashes", []).append(tx_hash)
    logger.success(f"[{ctx.account.address}] omni sell {token_symbol} OK tx={tx_hash} amountIn={amount_in}")


async def _omni_swap_cycle(ctx: StepContext) -> None:
    if ctx.state.get("omni_wallet_registered") is False and not bool(
        getattr(config, "OMNI_SWAP_WHEN_UNREGISTERED", False)
    ):
        logger.warning(
            f"[{ctx.account.address}] omni swap: пропуск — Omni API не принял прогресс "
            f"(wallet not registered). Откройте app.onmi.fun и привяжите кошелёк, либо "
            f"OMNI_SWAP_WHEN_UNREGISTERED=1 чтобы всё равно слать свап."
        )
        return
    pool = [
        s for s in tuple(config.OMNI_SWAP_TOKEN_POOL)
        if s in config.OMNI_TOKEN_MAP and s != "WZKLTC"
    ]
    if not pool:
        logger.warning(f"[{ctx.account.address}] omni swap pool empty: configure OMNI_SWAP_TOKEN_POOL/OMNI_TOKEN_MAP")
        return
    rounds = random.randint(int(config.OMNI_SWAP_ROUNDS_RANGE[0]), int(config.OMNI_SWAP_ROUNDS_RANGE[1]))
    for i in range(rounds):
        sym = random.choice(pool)
        ctx.state["omni_token_symbol"] = sym
        ctx.state["omni_token_addr"] = config.OMNI_TOKEN_MAP[sym]
        logger.info(f"[{ctx.account.address}] omni round {i+1}/{rounds}: WZKLTC <-> {sym}")
        await _omni_swap_buy(ctx)
        await _omni_swap_approve_lts(ctx)
        await _omni_swap_sell(ctx)


async def _omni_add_liquidity(ctx: StepContext) -> None:
    tpl = dict(config.OMNI_ADD_LIQUIDITY_TEMPLATE)
    sym = str(ctx.state.get("omni_token_symbol") or getattr(config, "OMNI_LIQUIDITY_TOKEN_SYMBOL", "LTS")).upper()
    token_addr = str(
        ctx.state.get("omni_token_addr")
        or config.OMNI_TOKEN_MAP.get(sym)
        or config.OMNI_TOKEN_MAP.get("LTS")
    )
    value = random.randint(
        int(config.OMNI_LIQUIDITY_VALUE_WEI_RANGE[0]),
        int(config.OMNI_LIQUIDITY_VALUE_WEI_RANGE[1]),
    )
    data = str(tpl["data"])
    base_amount_token_desired = int(data[74:138], 16)
    pct_lo, pct_hi = config.OMNI_LIQUIDITY_TOKEN_PCT_RANGE
    token_balance = await _erc20_balance_of(ctx, token_addr, ctx.account.address)
    if token_balance <= 0:
        raise RuntimeError(f"omni liquidity {sym}: token balance is zero")
    template_amount = max(1, int(base_amount_token_desired * random.uniform(float(pct_lo), float(pct_hi))))
    balance_amount = max(1, int(token_balance * random.uniform(0.35, 0.85)))
    amount_token_desired = min(template_amount, balance_amount)
    amount_token_min = max(1, int(amount_token_desired * random.uniform(0.70, 0.92)))
    amount_eth_min = max(1, int(value * random.uniform(0.70, 0.92)))
    data = _set_calldata_word_u256(data, 1, int(token_addr, 16))
    data = _set_calldata_word_u256(data, 2, amount_token_desired)
    data = _set_calldata_word_u256(data, 3, amount_token_min)
    data = _set_calldata_word_u256(data, 4, amount_eth_min)
    data = _set_calldata_word_u256(data, 5, int(to_checksum_address(ctx.account.address), 16))
    data = _set_calldata_word_u256(data, 6, int(time.time()) + random.randint(900, 2400))
    gas = random.randint(int(config.OMNI_SWAP_GAS_RANGE[0]), int(config.OMNI_SWAP_GAS_RANGE[1]))
    gp = random.randint(int(config.OMNI_SWAP_GAS_PRICE_WEI_RANGE[0]), int(config.OMNI_SWAP_GAS_PRICE_WEI_RANGE[1]))
    tx_hash = await _midas_send_contract_tx(
        ctx,
        to=str(tpl["to"]),
        data=data,
        gas_hint=gas,
        gas_price_hint=gp,
        value=value,
        tag=f"omni_add_liquidity_{sym.lower()}",
    )
    ctx.state.setdefault("omni_tx_hashes", []).append(tx_hash)
    logger.success(f"[{ctx.account.address}] omni liquidity {sym} OK tx={tx_hash}")


async def _omni_approve_for_liquidity(ctx: StepContext, token_symbol: str, token_addr: str) -> None:
    approve_tpl = dict(config.OMNI_SWAP_APPROVE_TEMPLATE)
    gas = random.randint(70000, 110000)
    gp = random.randint(int(config.OMNI_SWAP_GAS_PRICE_WEI_RANGE[0]), int(config.OMNI_SWAP_GAS_PRICE_WEI_RANGE[1]))
    tx_hash = await _midas_send_contract_tx(
        ctx,
        to=token_addr,
        data=str(approve_tpl["data"]),
        gas_hint=gas,
        gas_price_hint=gp,
        value=0,
        tag=f"omni_liq_approve_{token_symbol.lower()}",
    )
    ctx.state.setdefault("omni_tx_hashes", []).append(tx_hash)
    logger.success(f"[{ctx.account.address}] omni liquidity approve {token_symbol} OK tx={tx_hash}")
    await asyncio.sleep(random.uniform(*config.OMNI_PROGRESS_DELAY_RANGE))


async def _omni_liquidity_cycle(ctx: StepContext) -> None:
    pool = [
        s for s in tuple(config.OMNI_LIQUIDITY_TOKEN_POOL)
        if s in config.OMNI_TOKEN_MAP and s != "WZKLTC"
    ]
    if not pool:
        logger.warning(f"[{ctx.account.address}] omni liquidity pool empty: configure OMNI_LIQUIDITY_TOKEN_POOL/OMNI_TOKEN_MAP")
        return
    rounds = random.randint(int(config.OMNI_LIQUIDITY_ROUNDS_RANGE[0]), int(config.OMNI_LIQUIDITY_ROUNDS_RANGE[1]))
    for i in range(rounds):
        sym = random.choice(pool)
        token_addr = str(config.OMNI_TOKEN_MAP[sym])
        logger.info(f"[{ctx.account.address}] omni liquidity round {i+1}/{rounds}: {sym}")
        ctx.state["omni_token_symbol"] = sym
        ctx.state["omni_token_addr"] = token_addr
        token_balance = await _erc20_balance_of(ctx, token_addr, ctx.account.address)
        if token_balance <= 0:
            logger.info(f"[{ctx.account.address}] omni liquidity {sym}: balance=0, buying token first")
            await _omni_swap_buy(ctx)
        await _omni_approve_for_liquidity(ctx, sym, token_addr)
        await _omni_add_liquidity(ctx)


async def _liteswap_public_fetch(ctx: StepContext) -> None:
    headers = dict(ctx.headers)
    headers["Origin"] = config.LITESWAP["origin"]
    headers["Referer"] = config.LITESWAP["origin"] + "/"
    params = {
        "ids": "litecoin",
        "per_page": 1,
        "page": 1,
        "order": "market_cap_desc",
    }
    max_try = max(1, int(config.LITESWAP_PUBLIC_FETCH_RETRIES))
    last_status = 0
    for attempt in range(1, max_try + 1):
        async with ctx.client.get(
            config.LITESWAP["market_board_endpoint"], params=params, headers=headers
        ) as r:
            await r.read()
            last_status = r.status
            if r.status < 400:
                return
            if r.status == 429 and attempt < max_try:
                wait = random.uniform(3.0, 12.0) * attempt
                logger.warning(
                    f"[{ctx.account.address}] liteswap market-board 429, "
                    f"пауза {wait:.1f}s ({attempt}/{max_try})"
                )
                await asyncio.sleep(wait)
                continue
            raise RuntimeError(f"liteswap market-board HTTP {r.status}")
    raise RuntimeError(f"liteswap market-board HTTP {last_status}")


async def _liteswap_rpc_probe(ctx: StepContext) -> None:
    # Two core read probes seen repeatedly in HAR.
    calls = [
        ("eth_call", [{"to": "0x14bfbe5219129d94db07ea4886ade9f5940de241", "data": "0x0dfe1681"}, "latest"]),
        ("eth_call", [{"to": "0x14bfbe5219129d94db07ea4886ade9f5940de241", "data": "0x0902f1ac"}, "latest"]),
        ("eth_call", [{"to": "0x1869af5b6fd5352e6d84bbc755d77085749e5e81", "data": "0x817b1cd2"}, "latest"]),
        ("eth_blockNumber", []),
    ]
    ok = 0
    for method, params in calls:
        try:
            await _rpc_call(ctx, method, params)
            ok += 1
        except Exception:
            continue
    logger.info(f"[{ctx.account.address}] liteswap rpc probe: {ok}/{len(calls)} ok")


async def _liteswap_mint_cycle(ctx: StepContext) -> None:
    if not bool(getattr(config, "LITESWAP_ENABLE_MINT", True)):
        logger.info(f"[{ctx.account.address}] liteswap mint disabled by config")
        return
    pct = max(0.0, float(config.LITESWAP_MINT_AMOUNT_RANDOM_PCT))
    for i, tpl in enumerate(tuple(config.LITESWAP_MINT_TX_TEMPLATES), start=1):
        data = str(tpl["data"])
        data = _set_calldata_word_u256(data, 1, int(to_checksum_address(ctx.account.address), 16))
        base_amount = int(data[74:138], 16)
        lo = max(1, int(base_amount * (1.0 - pct)))
        hi = max(lo, int(base_amount * (1.0 + pct)))
        amount = random.randint(lo, hi)
        data = _set_calldata_word_u256(data, 2, amount)
        gas = random.randint(int(config.LITESWAP_MINT_GAS_RANGE[0]), int(config.LITESWAP_MINT_GAS_RANGE[1]))
        gp = random.randint(
            int(config.LITESWAP_MINT_GAS_PRICE_WEI_RANGE[0]),
            int(config.LITESWAP_MINT_GAS_PRICE_WEI_RANGE[1]),
        )
        tx_hash = await _midas_send_contract_tx(
            ctx,
            to=str(tpl["to"]),
            data=data,
            gas_hint=gas,
            gas_price_hint=gp,
            value=int(tpl.get("value", 0)),
            tag=f"liteswap_mint_{i}",
        )
        ctx.state.setdefault("liteswap_tx_hashes", []).append(tx_hash)
        logger.success(f"[{ctx.account.address}] liteswap mint#{i} OK tx={tx_hash} amount={amount}")
        await asyncio.sleep(random.uniform(*config.LITESWAP_STEP_DELAY_RANGE))


def liteswap_task_steps() -> list[Step]:
    return [
        ("liteswap_public_fetch", _liteswap_public_fetch),
        ("liteswap_rpc_probe", _liteswap_rpc_probe),
        ("liteswap_mint_cycle", _liteswap_mint_cycle),
    ]


def _rand_alnum(n: int) -> str:
    chars = string.ascii_lowercase + string.digits
    return "".join(random.choice(chars) for _ in range(max(1, n)))


def _set_dynamic_string_word(data_hex: str, word_index_1based: int, text: str) -> str:
    h = data_hex[2:] if data_hex.startswith("0x") else data_hex
    words = [h[i:i + 64] for i in range(0, len(h), 64)]
    idx = word_index_1based - 1
    if idx < 0 or idx >= len(words):
        raise RuntimeError("calldata word index out of range")
    b = text.encode("ascii", errors="ignore")
    # Keep 32-byte word layout from captured template.
    b = b[:32]
    words[idx] = b.hex().ljust(64, "0")
    return "0x" + "".join(words)


async def _infinityname_head(ctx: StepContext) -> None:
    headers = dict(ctx.headers)
    headers["Origin"] = config.INFINITYNAME["origin"]
    headers["Referer"] = config.INFINITYNAME["origin"] + config.INFINITYNAME["page_path"]
    async with ctx.client.head(config.INFINITYNAME["origin"] + config.INFINITYNAME["page_path"], headers=headers) as r:
        await r.read()


async def _infinityname_siwe_nonce(ctx: StepContext) -> None:
    headers = dict(ctx.headers)
    headers["Origin"] = config.INFINITYNAME["origin"]
    headers["Referer"] = config.INFINITYNAME["origin"] + config.INFINITYNAME["page_path"]
    async with ctx.client.get(config.INFINITYNAME["siwe_nonce_endpoint"], headers=headers) as r:
        txt = await r.text()
        if r.status >= 400:
            raise RuntimeError(f"infinityname nonce HTTP {r.status}: {txt[:200]}")
    data = json.loads(txt)
    nonce = (
        data.get("nonce")
        or (data.get("data") or {}).get("nonce")
        or (data.get("result") or {}).get("nonce")
    )
    if not nonce:
        raise RuntimeError(f"infinityname nonce not found: {txt[:200]}")
    ctx.state["infinity_nonce"] = str(nonce)


async def _infinityname_siwe_verify(ctx: StepContext) -> None:
    nonce = str(ctx.state.get("infinity_nonce") or "")
    if not nonce:
        raise RuntimeError("infinityname nonce missing")
    addr = to_checksum_address(ctx.account.address)
    now = datetime.now(timezone.utc)
    exp = now.timestamp() + int(config.INFINITYNAME_EXPIRES_MINUTES) * 60
    issued = datetime.utcfromtimestamp(now.timestamp()).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    expires = datetime.utcfromtimestamp(exp).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    msg = (
        f"infinityname.com wants you to sign in with your Ethereum account:\n"
        f"{addr}\n\n"
        f"Sign in to InfinityName with your wallet. This signature does not trigger a blockchain transaction or cost any gas.\n\n"
        f"URI: {config.INFINITYNAME['origin']}\n"
        f"Version: 1\n"
        f"Chain ID: {int(config.INFINITYNAME_CHAIN_ID)}\n"
        f"Nonce: {nonce}\n"
        f"Issued At: {issued}\n"
        f"Expiration Time: {expires}"
    )
    sig = EthAccount.sign_message(encode_defunct(text=msg), private_key=ctx.account.private_key).signature.hex()
    if not sig.startswith("0x"):
        sig = f"0x{sig}"
    body = {"message": msg, "signature": sig}
    headers = dict(ctx.headers)
    headers["Origin"] = config.INFINITYNAME["origin"]
    headers["Referer"] = config.INFINITYNAME["origin"] + config.INFINITYNAME["page_path"]
    headers["Content-Type"] = "application/json"
    async with ctx.client.post(config.INFINITYNAME["siwe_verify_endpoint"], json=body, headers=headers) as r:
        txt = await r.text()
        if r.status >= 400:
            raise RuntimeError(f"infinityname verify HTTP {r.status}: {txt[:200]}")


async def _infinityname_mint(ctx: StepContext) -> None:
    tpl = dict(config.INFINITYNAME_MINT_TX_TEMPLATE)
    # Bind label to the active wallet so each account mints its own deterministic domain.
    wallet_tail = ctx.account.address.lower().replace("0x", "")[-max(1, int(config.INFINITYNAME_DOMAIN_SUFFIX_LEN)):]
    domain_label = f"{config.INFINITYNAME_DOMAIN_BASE}{wallet_tail}"
    domain_label = domain_label[:32]
    data = _set_calldata_word_u256(str(tpl["data"]), 3, len(domain_label.encode("ascii", errors="ignore")))
    data = _set_dynamic_string_word(data, 4, domain_label)
    value = random.randint(int(config.INFINITYNAME_MINT_VALUE_WEI_RANGE[0]), int(config.INFINITYNAME_MINT_VALUE_WEI_RANGE[1]))
    gas = random.randint(int(config.INFINITYNAME_MINT_GAS_RANGE[0]), int(config.INFINITYNAME_MINT_GAS_RANGE[1]))
    gp = random.randint(
        int(config.INFINITYNAME_MINT_GAS_PRICE_WEI_RANGE[0]),
        int(config.INFINITYNAME_MINT_GAS_PRICE_WEI_RANGE[1]),
    )
    tx_hash = await _midas_send_contract_tx(
        ctx,
        to=str(tpl["to"]),
        data=data,
        gas_hint=gas,
        gas_price_hint=gp,
        value=value,
        tag="infinityname_mint",
    )
    ctx.state["infinity_domain"] = domain_label
    ctx.state["infinity_tx_hash"] = tx_hash
    logger.success(f"[{ctx.account.address}] infinityname mint OK tx={tx_hash} domain={domain_label}")


async def _infinityname_log_mint(ctx: StepContext) -> None:
    domain = str(ctx.state.get("infinity_domain") or "")
    tx_hash = str(ctx.state.get("infinity_tx_hash") or "")
    if not (domain and tx_hash):
        raise RuntimeError("infinityname mint state missing")
    body = {
        "domain_name": f"{domain}{config.INFINITYNAME['tld']}",
        "wallet_address": ctx.account.address.lower(),
        "chain_id": int(config.INFINITYNAME_CHAIN_ID),
        "chain_name": "LitVM Testnet",
        "tx_hash": tx_hash,
        "price": "0",
    }
    headers = dict(ctx.headers)
    headers["Origin"] = config.INFINITYNAME["origin"]
    headers["Referer"] = config.INFINITYNAME["origin"] + config.INFINITYNAME["page_path"]
    headers["Content-Type"] = "application/json"
    if config.INFINITYNAME_SUPABASE_APIKEY:
        headers["apikey"] = config.INFINITYNAME_SUPABASE_APIKEY
    if config.INFINITYNAME_SUPABASE_BEARER:
        headers["authorization"] = f"Bearer {config.INFINITYNAME_SUPABASE_BEARER}"
    async with ctx.client.post(config.INFINITYNAME["domain_mints_endpoint"], json=body, headers=headers) as r:
        txt = await r.text()
        if r.status >= 400:
            raise RuntimeError(f"infinityname domain_mints HTTP {r.status}: {txt[:200]}")


def infinityname_task_steps() -> list[Step]:
    return [
        ("infinityname_head", _infinityname_head),
        ("infinityname_siwe_nonce", _infinityname_siwe_nonce),
        ("infinityname_siwe_verify", _infinityname_siwe_verify),
        ("infinityname_mint", _infinityname_mint),
        ("infinityname_domain_mints", _infinityname_log_mint),
    ]


async def _omnihub_nft_nonce(ctx: StepContext) -> None:
    addr = to_checksum_address(ctx.account.address)
    headers = dict(ctx.headers)
    headers["Origin"] = config.OMNIHUB_NFT["origin"]
    headers["Referer"] = f"{config.OMNIHUB_NFT['origin']}/collection/{config.OMNIHUB_NFT['collection_slug']}/litvm-omnihub"
    headers["Content-Type"] = "application/json"
    body = {"address": addr}
    async with ctx.client.post(config.OMNIHUB_NFT["request_nonce_endpoint"], json=body, headers=headers) as r:
        txt = await r.text()
        if r.status >= 400:
            raise RuntimeError(f"omnihub nonce HTTP {r.status}: {txt[:200]}")
    data = json.loads(txt)
    msg = data.get("nonce") or ""
    if not msg:
        raise RuntimeError(f"omnihub nonce bad response: {txt[:200]}")
    ctx.state["omnihub_nonce_message"] = str(msg)


async def _omnihub_nft_login(ctx: StepContext) -> None:
    msg = str(ctx.state.get("omnihub_nonce_message") or "")
    if not msg:
        raise RuntimeError("omnihub login: nonce message missing")
    addr = to_checksum_address(ctx.account.address)
    sig = EthAccount.sign_message(encode_defunct(text=msg), private_key=ctx.account.private_key).signature.hex()
    if not sig.startswith("0x"):
        sig = f"0x{sig}"
    headers = dict(ctx.headers)
    headers["Origin"] = config.OMNIHUB_NFT["origin"]
    headers["Referer"] = f"{config.OMNIHUB_NFT['origin']}/collection/{config.OMNIHUB_NFT['collection_slug']}/litvm-omnihub"
    headers["Content-Type"] = "application/json"
    body = {"address": addr, "signature": sig}
    async with ctx.client.post(config.OMNIHUB_NFT["login_endpoint"], json=body, headers=headers) as r:
        txt = await r.text()
        if r.status >= 400:
            raise RuntimeError(f"omnihub login HTTP {r.status}: {txt[:200]}")
    data = json.loads(txt)
    token = ((data.get("token") or {}).get("token")) or ""
    if token:
        ctx.state["omnihub_bearer"] = token


async def _omnihub_nft_prepare(ctx: StepContext) -> None:
    headers = dict(ctx.headers)
    headers["Origin"] = config.OMNIHUB_NFT["origin"]
    headers["Referer"] = f"{config.OMNIHUB_NFT['origin']}/collection/{config.OMNIHUB_NFT['collection_slug']}/litvm-omnihub"
    if ctx.state.get("omnihub_bearer"):
        headers["Authorization"] = f"Bearer {ctx.state['omnihub_bearer']}"

    for u in (config.OMNIHUB_NFT["phases_verify_endpoint"], config.OMNIHUB_NFT["mint_time_endpoint"]):
        async with ctx.client.get(u, headers=headers) as r:
            await r.read()

    suffix = _rand_alnum(5)
    title = f"{config.OMNIHUB_NFT_TITLE_BASE} {suffix.upper()}"
    desc = f"{config.OMNIHUB_NFT_DESC_BASE} #{suffix}"
    imgs = tuple(config.OMNIHUB_NFT_IMAGE_URLS) or ("https://picsum.photos/seed/litvm/256/256",)
    image = random.choice(imgs)
    ctx.state["omnihub_nft_meta"] = {"title": title, "description": desc, "image": image}
    logger.info(f"[{ctx.account.address}] omnihub nft meta prepared: title={title} image={image}")


async def _omnihub_nft_mint(ctx: StepContext) -> None:
    tpl = dict(config.OMNIHUB_NFT_MINT_TX_TEMPLATE)
    value = random.randint(
        int(config.OMNIHUB_NFT_MINT_VALUE_WEI_RANGE[0]),
        int(config.OMNIHUB_NFT_MINT_VALUE_WEI_RANGE[1]),
    )
    gas = random.randint(int(config.OMNIHUB_NFT_MINT_GAS_RANGE[0]), int(config.OMNIHUB_NFT_MINT_GAS_RANGE[1]))
    gp = random.randint(
        int(config.OMNIHUB_NFT_MINT_GAS_PRICE_WEI_RANGE[0]),
        int(config.OMNIHUB_NFT_MINT_GAS_PRICE_WEI_RANGE[1]),
    )
    tx_hash = await _midas_send_contract_tx(
        ctx,
        to=str(tpl["to"]),
        data=str(tpl["data"]),
        gas_hint=gas,
        gas_price_hint=gp,
        value=value,
        tag="omnihub_nft_mint",
    )
    ctx.state["omnihub_nft_tx_hash"] = tx_hash
    meta = ctx.state.get("omnihub_nft_meta") or {}
    logger.success(
        f"[{ctx.account.address}] omnihub nft mint OK tx={tx_hash} "
        f"title={meta.get('title','-')}"
    )


def omnihub_nft_task_steps() -> list[Step]:
    return [
        ("omnihub_nft_nonce", _omnihub_nft_nonce),
        ("omnihub_nft_login", _omnihub_nft_login),
        ("omnihub_nft_prepare", _omnihub_nft_prepare),
        ("omnihub_nft_mint", _omnihub_nft_mint),
    ]


def _build_multipart_with_empty_file(
    *,
    fields: list[tuple[str, str]],
    file_field: str,
    filename: str,
    content_type: str,
    boundary: str,
) -> str:
    parts: list[str] = []
    for k, v in fields:
        parts.append(
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'
        )
    parts.append(
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="{file_field}"; filename="{filename}"\r\n'
        f"Content-Type: {content_type}\r\n\r\n\r\n"
    )
    parts.append(f"--{boundary}--\r\n")
    return "".join(parts)


def _pick_tx_hash(obj: Any) -> str | None:
    """Ищет tx-hash в JSON-ответе (включая вложенные объекты/массивы)."""
    if isinstance(obj, dict):
        for key in (
            "txHash",
            "transactionHash",
            "hash",
            "tx_hash",
            "transaction_hash",
            "deployTxHash",
            "deploymentTxHash",
            "mintTxHash",
        ):
            val = obj.get(key)
            if isinstance(val, str) and val.startswith("0x") and len(val) >= 66:
                return val
        for v in obj.values():
            got = _pick_tx_hash(v)
            if got:
                return got
    elif isinstance(obj, list):
        for item in obj:
            got = _pick_tx_hash(item)
            if got:
                return got
    return None


async def _omnihub_collection_auth_me(ctx: StepContext) -> None:
    if not ctx.state.get("omnihub_bearer"):
        await _omnihub_nft_nonce(ctx)
        await _omnihub_nft_login(ctx)
    token = str(ctx.state.get("omnihub_bearer") or "")
    if not token:
        raise RuntimeError("omnihub auth/me: bearer token missing after login")

    headers = dict(ctx.headers)
    headers["Origin"] = config.OMNIHUB_COLLECTION["origin"]
    headers["Referer"] = config.OMNIHUB_COLLECTION["origin"] + "/"
    headers["Authorization"] = f"Bearer {token}"
    async with ctx.client.get(config.OMNIHUB_COLLECTION["auth_me_endpoint"], headers=headers) as r:
        txt = await r.text()
        if r.status >= 400:
            raise RuntimeError(f"omnihub auth/me HTTP {r.status}: {txt[:200]}")
    try:
        data = json.loads(txt)
    except Exception:
        data = {}
    user = data.get("user") or {}
    ctx.state["omnihub_user"] = user
    logger.info(
        f"[{ctx.account.address}] omnihub auth/me ok "
        f"user_id={user.get('id', '-')} addr={user.get('address', '-')}"
    )


async def _omnihub_collection_store(ctx: StepContext) -> None:
    suffix = _rand_alnum(5).lower()
    name = f"{config.OMNIHUB_COLLECTION_NAME_BASE}-{suffix}"
    symbol = (config.OMNIHUB_COLLECTION_SYMBOL_BASE + suffix[:2]).upper()[:10]
    desc = f"{config.OMNIHUB_COLLECTION_DESC_BASE} #{suffix}"
    boundary = "----WebKitFormBoundary" + _rand_alnum(16)

    body = _build_multipart_with_empty_file(
        fields=[
            ("chain", str(config.OMNIHUB_COLLECTION["chain"])),
            ("name", name),
            ("symbol", symbol),
            ("description", desc),
            ("supply", str(int(config.OMNIHUB_COLLECTION_SUPPLY))),
            ("price", str(int(config.OMNIHUB_COLLECTION_PRICE))),
            ("type", str(int(config.OMNIHUB_COLLECTION_TYPE))),
        ],
        file_field="file",
        filename="auto.jpg",
        content_type="image/jpeg",
        boundary=boundary,
    )

    headers = dict(ctx.headers)
    headers["Origin"] = config.OMNIHUB_COLLECTION["origin"]
    headers["Referer"] = config.OMNIHUB_COLLECTION["origin"] + "/"
    headers["Content-Type"] = f"multipart/form-data; boundary={boundary}"

    async with ctx.client.post(
        config.OMNIHUB_COLLECTION["collections_store_endpoint"],
        headers=headers,
        data=body,
    ) as r:
        txt = await r.text()
        if r.status >= 400:
            raise RuntimeError(f"omnihub collections/store HTTP {r.status}: {txt[:300]}")
    data = json.loads(txt)
    coll_id = int(data.get("id") or 0)
    ctx.state["omnihub_collection_id"] = coll_id
    ctx.state["omnihub_collection_name"] = name
    tx_hash = _pick_tx_hash(data)
    if tx_hash:
        ctx.state["omnihub_collection_tx_hash"] = tx_hash
        logger.success(
            f"[{ctx.account.address}] omnihub tx hash: {_tx_with_explorer(tx_hash)}"
        )
    else:
        logger.warning(
            f"[{ctx.account.address}] omnihub collections/store: tx hash not found in response"
        )
    logger.success(
        f"[{ctx.account.address}] omnihub collection created id={coll_id} "
        f"name={name} symbol={symbol}"
    )


async def _omnihub_collection_check(ctx: StepContext) -> None:
    coll_id = int(ctx.state.get("omnihub_collection_id") or 0)
    if coll_id <= 0:
        raise RuntimeError("omnihub collection check: missing collection_id")
    headers = dict(ctx.headers)
    headers["Origin"] = config.OMNIHUB_COLLECTION["origin"]
    headers["Referer"] = config.OMNIHUB_COLLECTION["origin"] + "/"
    for suffix in ("details", "mint-stats"):
        url = f"https://api-v2.omnihub.xyz/collections/{coll_id}/{suffix}"
        async with ctx.client.get(url, headers=headers) as r:
            txt = await r.text()
            if r.status >= 400:
                logger.warning(
                    f"[{ctx.account.address}] omnihub {suffix} HTTP {r.status}: {txt[:120]}"
                )
            else:
                logger.info(f"[{ctx.account.address}] omnihub {suffix} ok")


def omnihub_collection_task_steps() -> list[Step]:
    return [
        ("omnihub_collection_auth_me", _omnihub_collection_auth_me),
        ("omnihub_collection_store", _omnihub_collection_store),
        ("omnihub_collection_check", _omnihub_collection_check),
    ]


async def _oku_xyznft_head(ctx: StepContext) -> None:
    headers = dict(ctx.headers)
    headers["Origin"] = config.OKU_XYZNFT["origin"]
    headers["Referer"] = config.OKU_XYZNFT["page_url"]
    async with ctx.client.request("HEAD", config.OKU_XYZNFT["head_url"], headers=headers) as r:
        await r.read()
        if r.status >= 400:
            raise RuntimeError(f"oku head HTTP {r.status}")
    logger.info(f"[{ctx.account.address}] oku head ok")


async def _oku_xyznft_fetch_config(ctx: StepContext) -> None:
    ts = int(time.time() * 1000)
    endpoint = f"{config.OKU_XYZNFT['nft_config_endpoint']}?t={ts}"
    headers = dict(ctx.headers)
    headers["Origin"] = config.OKU_XYZNFT["origin"]
    headers["Referer"] = config.OKU_XYZNFT["page_url"]
    async with ctx.client.get(endpoint, headers=headers) as r:
        txt = await r.text()
        if r.status >= 400:
            raise RuntimeError(f"oku nft-config HTTP {r.status}: {txt[:200]}")
    try:
        data = json.loads(txt)
    except Exception as exc:
        raise RuntimeError(f"oku nft-config invalid json: {exc}") from exc
    if not isinstance(data, dict):
        raise RuntimeError("oku nft-config unexpected payload type")
    ctx.state["oku_xyznft_config"] = data
    ctx.state.pop("oku_xyznft_tx_hash_error", None)

    tx_hash = _pick_tx_hash(data)
    if tx_hash:
        ctx.state["oku_xyznft_tx_hash"] = tx_hash
        ctx.state["last_tx_hash"] = tx_hash
        keys = list(data.keys())[:8]
        logger.success(
            f"[{ctx.account.address}] oku nft-config ok tx={_tx_with_explorer(tx_hash)} "
            f"keys={keys}"
        )
        return

    ctx.state.pop("oku_xyznft_tx_hash", None)
    nfts = data.get("nfts")
    n_slugs = len(nfts) if isinstance(nfts, dict) else 0
    # CDN сейчас отдаёт только tweetId по слагам — tx в JSON нет (раньше мог быть).
    logger.success(
        f"[{ctx.account.address}] oku nft-config ok (CDN: nfts={n_slugs}, tx hash в ответе нет)"
    )


def oku_xyznft_task_steps() -> list[Step]:
    return [
        ("oku_xyznft_head", _oku_xyznft_head),
        ("oku_xyznft_fetch_config", _oku_xyznft_fetch_config),
    ]


async def _arkada_wallet_page_head(ctx: StepContext) -> None:
    headers = _arkada_headers(ctx)
    async with ctx.client.request("HEAD", config.ARKADA["wallet_page"], headers=headers) as r:
        await r.read()
        if r.status >= 400:
            raise RuntimeError(f"arkada wallet page HTTP {r.status}")


async def _arkada_address_exists(ctx: StepContext) -> None:
    addr = to_checksum_address(ctx.account.address)
    url = config.ARKADA["address_exists_endpoint"].format(address=addr)
    headers = _arkada_headers(ctx)
    async with ctx.client.get(url, headers=headers) as r:
        txt = await r.text()
        if r.status >= 400:
            raise RuntimeError(f"arkada address-exists HTTP {r.status}: {txt[:200]}")
    data = json.loads(txt)
    exists = bool(data.get("exists"))
    ctx.state["arkada_user_exists"] = exists
    logger.info(f"[{ctx.account.address}] arkada address exists={exists}")


def _arkada_personal_sign(ctx: StepContext, plaintext: str) -> str:
    sig = EthAccount.sign_message(
        encode_defunct(text=plaintext), private_key=ctx.account.private_key
    ).signature.hex()
    return sig if sig.startswith("0x") else f"0x{sig}"


def _arkada_headers(
    ctx: StepContext,
    *,
    json_body: bool = False,
    auth: bool = False,
) -> dict[str, str]:
    headers = dict(ctx.headers)
    headers["Origin"] = config.ARKADA["origin"]
    headers["Referer"] = config.ARKADA["wallet_page"]
    headers["x-arkada-id"] = str(config.ARKADA_APP_ID)
    headers.setdefault("Accept", "application/json")
    if json_body:
        headers["Content-Type"] = "application/json"
    if auth:
        token = str(ctx.state.get("arkada_access_token") or "").strip()
        if not token:
            raise RuntimeError("arkada auth token missing after signup")
        headers["Authorization"] = f"Bearer {token}"
    return headers


def _arkada_extract_user_payload(data: dict[str, Any]) -> dict[str, Any]:
    user = data.get("user")
    if isinstance(user, dict):
        return user
    nested = data.get("data")
    if isinstance(nested, dict):
        user = nested.get("user")
        if isinstance(user, dict):
            return user
        return nested
    return data


def _arkada_update_status_v2_calldata(data: dict[str, Any], signature: str) -> str:
    from eth_abi import encode

    raw_sig = signature[2:] if signature.startswith("0x") else signature
    referrals_raw = data.get("referrals") or []
    referrals: list[tuple[str, int]] = []
    if isinstance(referrals_raw, list):
        for item in referrals_raw:
            if not isinstance(item, dict):
                continue
            ref = item.get("referral")
            if not ref:
                continue
            referrals.append((to_checksum_address(str(ref)), int(item.get("bps") or 0)))

    params = (
        to_checksum_address(str(data["user"])),
        int(data["nonce"]),
        int(data["price"]),
        int(data["newStatus"]),
        referrals,
    )
    selector = keccak(
        text="updateStatusV2((address,uint256,uint256,uint8,(address,uint256)[]),bytes)"
    )[:4]
    body = encode(
        ("(address,uint256,uint256,uint8,(address,uint256)[])", "bytes"),
        (params, bytes.fromhex(raw_sig)),
    )
    return "0x" + selector.hex() + body.hex()


def _arkada_signup_soft_success(status: int, txt: str) -> bool:
    """Уже есть аккаунт / дубликат — не считаем ошибкой."""
    if status == 409:
        return True
    low = txt.lower()
    return bool(
        status >= 400
        and any(
            k in low
            for k in (
                "already registered",
                "already exists",
                "user already",
                "duplicate",
                "wallet already",
            )
        )
    )


async def _arkada_signup_if_needed(ctx: StepContext) -> None:
    if ctx.state.get("arkada_access_token"):
        return
    addr = to_checksum_address(ctx.account.address)
    referral = (getattr(config, "ARKADA_SIGNUP_REFERRAL", None) or "").strip()

    headers = _arkada_headers(ctx, json_body=True)

    sig = _arkada_personal_sign(ctx, str(config.ARKADA_SIGNATURE_MESSAGE))

    bodies: list[dict[str, Any]] = [
        {"address": addr, "signature": sig},
    ]
    if referral:
        for b in bodies:
            b.setdefault("refCode", referral)

    last_txt = ""
    last_status = 0
    for i, body in enumerate(bodies, start=1):
        async with ctx.client.post(
            config.ARKADA["signup_endpoint"], headers=headers, json=body
        ) as r:
            txt = await r.text()
            last_status = r.status
            last_txt = txt
            if r.status < 400:
                data = json.loads(txt)
                user = _arkada_extract_user_payload(data)
                token = str(user.get("accessToken") or data.get("accessToken") or "").strip()
                if not token:
                    raise RuntimeError(f"arkada signup: accessToken missing: {txt[:300]}")
                ctx.state["arkada_access_token"] = token
                ctx.state["arkada_user_id"] = user.get("id") or data.get("id")
                ctx.state["arkada_referral_code"] = (
                    user.get("referral_code")
                    or user.get("referralCode")
                    or data.get("referral_code")
                    or data.get("referralCode")
                )
                logger.success(f"[{ctx.account.address}] arkada signup/login ok")
                return
            if _arkada_signup_soft_success(r.status, txt):
                raise RuntimeError(
                    f"arkada signup says account exists but did not return access token "
                    f"(HTTP {r.status}): {txt[:300]}"
                )
                logger.info(
                    f"[{ctx.account.address}] arkada signup: аккаунт уже есть — ок "
                    f"(HTTP {r.status}, variant {i})"
                )
                return
            logger.warning(
                f"[{ctx.account.address}] arkada signup variant {i}/{len(bodies)} "
                f"HTTP {r.status}: {txt[:200]}"
            )

    raise RuntimeError(f"arkada signup HTTP {last_status}: {last_txt[:400]}")


async def _arkada_user_profile(ctx: StepContext) -> None:
    headers = _arkada_headers(ctx, auth=True)
    async with ctx.client.get(config.ARKADA["user_endpoint"], headers=headers) as r:
        txt = await r.text()
        if r.status >= 400:
            raise RuntimeError(f"arkada user HTTP {r.status}: {txt[:200]}")
    data = json.loads(txt)
    user = _arkada_extract_user_payload(data)
    ctx.state["arkada_user_id"] = user.get("id") or data.get("id")
    ctx.state["arkada_referral_code"] = (
        user.get("referral_code")
        or user.get("referralCode")
        or data.get("referral_code")
        or data.get("referralCode")
    )


async def _arkada_wallet_verify(ctx: StepContext) -> None:
    addr = to_checksum_address(ctx.account.address)
    headers = _arkada_headers(ctx, json_body=True, auth=True)
    body = {"address": addr, "chainId": int(config.ARKADA_CHAIN_ID)}
    async with ctx.client.post(config.ARKADA["wallet_verify_endpoint"], headers=headers, json=body) as r:
        txt = await r.text()
        if r.status == 429:
            logger.error(f"[{ctx.account.address}] arkada wallet/verify rate-limit: {txt[:160]}")
            ctx.state["arkada_wallet_verify_error"] = txt[:300]
            return
        if r.status >= 400:
            raise RuntimeError(f"arkada wallet/verify HTTP {r.status}: {txt[:250]}")
    data = json.loads(txt)
    sig = str(data.get("signature") or "")
    if sig:
        ctx.state["arkada_wallet_verify_signature"] = sig
        ctx.state["last_signature"] = sig
        logger.info(f"[{ctx.account.address}] arkada wallet/verify signature={sig[:18]}...")
    else:
        logger.error(f"[{ctx.account.address}] arkada wallet/verify: signature missing")
        ctx.state["arkada_wallet_verify_error"] = "signature missing"
        return

    verify_data = data.get("data") if isinstance(data.get("data"), dict) else {}
    if verify_data:
        data_hex = _arkada_update_status_v2_calldata(verify_data, sig)
        value_wei = int(verify_data.get("price") or 0)
        ok = await _eth_send_legacy_signed(
            ctx,
            rpc_url=config.LITEFORGE_RPC_URL,
            to_addr=config.ARKADA_NETWORK_STATUS_CONTRACT,
            data_hex=data_hex,
            value_wei=value_wei,
            gas_hint=int(config.ARKADA_VERIFY_GAS_HINT),
            log_label="arkada wallet updateStatusV2",
            record_tx_hash_under="arkada_wallet_verify_tx_hash",
        )
        if not ok:
            raise RuntimeError("arkada wallet verify: updateStatusV2 tx failed")
        ctx.state["last_tx_hash"] = ctx.state.get("arkada_wallet_verify_tx_hash")
        return

    status_url = f"{config.ARKADA['api']}/wallet/status/{ctx.account.address.lower()}"
    attempts = max(1, int(config.ARKADA_STATUS_POLL_ATTEMPTS))
    delay = max(0.2, float(config.ARKADA_STATUS_POLL_DELAY))
    for i in range(1, attempts + 1):
        async with ctx.client.get(status_url, headers=headers) as rs:
            stxt = await rs.text()
            if rs.status >= 400:
                logger.warning(
                    f"[{ctx.account.address}] arkada wallet/status HTTP {rs.status} "
                    f"(poll {i}/{attempts})"
                )
            else:
                try:
                    sdata = json.loads(stxt)
                except Exception:
                    sdata = {}
                tx_hash = _pick_tx_hash(sdata)
                if tx_hash:
                    ctx.state["arkada_wallet_verify_tx_hash"] = tx_hash
                    ctx.state["last_tx_hash"] = tx_hash
                    logger.success(
                        f"[{ctx.account.address}] arkada tx hash: {_tx_with_explorer(tx_hash)}"
                    )
                    return
        if i < attempts:
            await asyncio.sleep(delay)

    raise RuntimeError("arkada wallet verify: tx hash not found in wallet/status")


def arkada_wallet_task_steps() -> list[Step]:
    return [
        ("arkada_wallet_page_head", _arkada_wallet_page_head),
        ("arkada_address_exists", _arkada_address_exists),
        ("arkada_signup_if_needed", _arkada_signup_if_needed),
        ("arkada_user_profile", _arkada_user_profile),
        ("arkada_wallet_verify", _arkada_wallet_verify),
    ]


def _enc_u256(v: int) -> str:
    return f"{int(v):064x}"


def _enc_addr(a: str) -> str:
    h = a.lower().replace("0x", "")
    return "0" * 24 + h


def _decode_uint_array_ret(data_hex: str) -> list[int]:
    h = data_hex[2:] if data_hex.startswith("0x") else data_hex
    if len(h) < 128:
        return []
    off = int(h[0:64], 16) * 2
    if off + 64 > len(h):
        return []
    n = int(h[off:off + 64], 16)
    out: list[int] = []
    base = off + 64
    for i in range(n):
        s = base + i * 64
        e = s + 64
        if e > len(h):
            break
        out.append(int(h[s:e], 16))
    return out


async def _litdex_get_amounts_out(
    ctx: StepContext,
    amount_in: int,
    path: list[str],
) -> int:
    if len(path) != 2:
        raise RuntimeError("litdex: only 2-hop path supported")
    data = (
        "0xd06ca61f"
        + _enc_u256(amount_in)
        + _enc_u256(64)
        + _enc_u256(2)
        + _enc_addr(path[0])
        + _enc_addr(path[1])
    )
    ret = await _rpc_call(
        ctx,
        "eth_call",
        [{"to": config.LITDEX["router"], "data": data}, "latest"],
        rpc_url=config.LITDEX["rpc"],
    )
    arr = _decode_uint_array_ret(str(ret))
    if len(arr) < 2:
        raise RuntimeError("litdex getAmountsOut: bad return")
    return int(arr[-1])


def _litdex_build_buy_data(amount_out_min: int, to_addr: str, deadline: int) -> str:
    # selector from successful tx 0x8a06... : 0x513e59b8
    return (
        "0x513e59b8"
        + _enc_u256(amount_out_min)
        + _enc_u256(128)
        + _enc_addr(to_addr)
        + _enc_u256(deadline)
        + _enc_u256(2)
        + _enc_addr(config.LITDEX["wzkltc"])
        + _enc_addr(config.LITDEX["usdc"])
    )


def _litdex_build_approve_data(amount: int) -> str:
    return (
        "0x095ea7b3"
        + _enc_addr(config.LITDEX["router"])
        + _enc_u256(amount)
    )


def _litdex_build_sell_data(amount_in: int, amount_out_min: int, to_addr: str, deadline: int) -> str:
    # swapExactTokensForETH(uint256,uint256,address[],address,uint256) selector 0x18cbafe5
    return (
        "0x18cbafe5"
        + _enc_u256(amount_in)
        + _enc_u256(amount_out_min)
        + _enc_u256(160)
        + _enc_addr(to_addr)
        + _enc_u256(deadline)
        + _enc_u256(2)
        + _enc_addr(config.LITDEX["usdc"])
        + _enc_addr(config.LITDEX["wzkltc"])
    )


def _randomized_litdex_deploy_data(template_hex: str) -> tuple[str, str, int]:
    h = template_hex[2:] if template_hex.startswith("0x") else template_hex
    selector = h[:8]
    words = [h[i:i + 64] for i in range(8, len(h), 64) if h[i:i + 64]]
    if len(words) < 11:
        raise RuntimeError("Unexpected LitDeX deploy calldata template shape")

    name = _random_brand_token_name(8)
    symbol = _random_symbol_from_name(name, 4)
    supply_whole = random.randint(
        int(config.LESTER_TOKEN_SUPPLY_RANGE[0]),
        int(config.LESTER_TOKEN_SUPPLY_RANGE[1]),
    )
    supply_wei = supply_whole * 10**18
    words[2] = _u256_hex(supply_wei)
    words[7], words[8] = _encode_short_string_word(name, 8)
    words[9], words[10] = _encode_short_string_word(symbol, 4)
    return "0x" + selector + "".join(words), f"{name}/{symbol}", supply_whole


async def _litdex_deploy_token(ctx: StepContext) -> None:
    tpl = dict(config.LITDEX_DEPLOY_TX_TEMPLATE)
    deploy_data, token_label, supply_whole = _randomized_litdex_deploy_data(str(tpl["data"]))
    gas = random.randint(
        int(config.LITDEX_DEPLOY_GAS_RANGE[0]),
        int(config.LITDEX_DEPLOY_GAS_RANGE[1]),
    )
    gp = random.randint(
        int(config.LITDEX_DEPLOY_GAS_PRICE_WEI_RANGE[0]),
        int(config.LITDEX_DEPLOY_GAS_PRICE_WEI_RANGE[1]),
    )
    tx_hash = await _midas_send_contract_tx(
        ctx,
        to=str(tpl["to"]),
        data=deploy_data,
        gas_hint=gas,
        gas_price_hint=gp,
        value=_randomized_value_wei(int(tpl["value"])),
        tag="litdex_deploy_token",
        max_fee_wei=int(config.LITDEX_DEPLOY_MAX_FEE_WEI),
        gas_jitter_range=(
            int(config.LITDEX_DEPLOY_GAS_RANGE[0]),
            int(config.LITDEX_DEPLOY_GAS_RANGE[1]),
        ),
    )
    ctx.state["litdex_deploy_tx_hash"] = tx_hash
    ctx.state["last_tx_hash"] = tx_hash
    logger.success(
        f"[{ctx.account.address}] litdex deploy token OK tx={_tx_with_explorer(tx_hash)} "
        f"token={token_label} supply={supply_whole}"
    )


async def _litdex_deploy_token_v2(ctx: StepContext) -> None:
    tpl = dict(config.LITDEX_DEPLOY_TX_TEMPLATE_V2)
    deploy_data, token_label, supply_whole = _randomized_litdex_deploy_data(str(tpl["data"]))
    gas = random.randint(
        int(config.LITDEX_DEPLOY_GAS_RANGE[0]),
        int(config.LITDEX_DEPLOY_GAS_RANGE[1]),
    )
    gp = random.randint(
        int(config.LITDEX_DEPLOY_GAS_PRICE_WEI_RANGE[0]),
        int(config.LITDEX_DEPLOY_GAS_PRICE_WEI_RANGE[1]),
    )
    tx_hash = await _midas_send_contract_tx(
        ctx,
        to=str(tpl["to"]),
        data=deploy_data,
        gas_hint=gas,
        gas_price_hint=gp,
        value=_randomized_value_wei(int(tpl["value"])),
        tag="litdex_deploy_token_v2",
        max_fee_wei=int(config.LITDEX_DEPLOY_MAX_FEE_WEI),
        gas_jitter_range=(
            int(config.LITDEX_DEPLOY_GAS_RANGE[0]),
            int(config.LITDEX_DEPLOY_GAS_RANGE[1]),
        ),
    )
    ctx.state["litdex_deploy_v2_tx_hash"] = tx_hash
    ctx.state["last_tx_hash"] = tx_hash
    logger.success(
        f"[{ctx.account.address}] litdex deploy v2 OK tx={_tx_with_explorer(tx_hash)} "
        f"token={token_label} supply={supply_whole}"
    )


async def _litdex_swap_forward(ctx: StepContext) -> None:
    amount_in = random.randint(
        int(config.LITDEX_BUY_VALUE_WEI_RANGE[0]),
        int(config.LITDEX_BUY_VALUE_WEI_RANGE[1]),
    )
    quote_out = await _litdex_get_amounts_out(
        ctx, amount_in, [config.LITDEX["wzkltc"], config.LITDEX["usdc"]]
    )
    slip = random.uniform(0.01, max(0.01, float(config.LITDEX_SLIPPAGE_RANDOM_PCT)))
    out_min = int(quote_out * (1.0 - slip))
    deadline = int(time.time()) + 900
    data = _litdex_build_buy_data(out_min, ctx.account.address, deadline)
    gas = random.randint(int(config.LITDEX_GAS_RANGE[0]), int(config.LITDEX_GAS_RANGE[1]))
    gp = random.randint(
        int(config.LITDEX_GAS_PRICE_WEI_RANGE[0]),
        int(config.LITDEX_GAS_PRICE_WEI_RANGE[1]),
    )
    tx_hash = await _midas_send_contract_tx(
        ctx,
        to=config.LITDEX["router"],
        data=data,
        gas_hint=gas,
        gas_price_hint=gp,
        value=amount_in,
        tag="litdex_swap_forward",
    )
    ctx.state["litdex_forward_tx_hash"] = tx_hash
    ctx.state["last_tx_hash"] = tx_hash
    logger.success(
        f"[{ctx.account.address}] litdex forward swap OK tx={_tx_with_explorer(tx_hash)}"
    )


async def _litdex_approve_usdc(ctx: StepContext) -> None:
    bal_hex = await _rpc_call(
        ctx,
        "eth_call",
        [{
            "to": config.LITDEX["usdc"],
            "data": "0x70a08231" + _enc_addr(ctx.account.address),
        }, "latest"],
        rpc_url=config.LITDEX["rpc"],
    )
    bal = int(str(bal_hex), 16)
    if bal <= 0:
        raise RuntimeError("litdex approve: USDC balance is zero after forward swap")
    sell_pct = random.uniform(
        float(config.LITDEX_SELL_PCT_RANGE[0]),
        float(config.LITDEX_SELL_PCT_RANGE[1]),
    )
    amount = max(1, int(bal * sell_pct))
    data = _litdex_build_approve_data(amount)
    gas = random.randint(int(config.LITDEX_GAS_RANGE[0]), int(config.LITDEX_GAS_RANGE[1]))
    gp = random.randint(
        int(config.LITDEX_GAS_PRICE_WEI_RANGE[0]),
        int(config.LITDEX_GAS_PRICE_WEI_RANGE[1]),
    )
    tx_hash = await _midas_send_contract_tx(
        ctx,
        to=config.LITDEX["usdc"],
        data=data,
        gas_hint=gas,
        gas_price_hint=gp,
        value=0,
        tag="litdex_approve_usdc",
    )
    ctx.state["litdex_sell_amount_in"] = amount
    ctx.state["litdex_approve_tx_hash"] = tx_hash
    ctx.state["last_tx_hash"] = tx_hash
    logger.success(
        f"[{ctx.account.address}] litdex approve OK tx={_tx_with_explorer(tx_hash)} amount={amount}"
    )


async def _litdex_swap_back(ctx: StepContext) -> None:
    amount_in = int(ctx.state.get("litdex_sell_amount_in") or 0)
    if amount_in <= 0:
        raise RuntimeError("litdex swap back: missing approved USDC amount")
    quote_out = await _litdex_get_amounts_out(
        ctx, amount_in, [config.LITDEX["usdc"], config.LITDEX["wzkltc"]]
    )
    slip = random.uniform(0.01, max(0.01, float(config.LITDEX_SLIPPAGE_RANDOM_PCT)))
    out_min = int(quote_out * (1.0 - slip))
    deadline = int(time.time()) + 900
    data = _litdex_build_sell_data(amount_in, out_min, ctx.account.address, deadline)
    gas = random.randint(int(config.LITDEX_GAS_RANGE[0]), int(config.LITDEX_GAS_RANGE[1]))
    gp = random.randint(
        int(config.LITDEX_GAS_PRICE_WEI_RANGE[0]),
        int(config.LITDEX_GAS_PRICE_WEI_RANGE[1]),
    )
    tx_hash = await _midas_send_contract_tx(
        ctx,
        to=config.LITDEX["router"],
        data=data,
        gas_hint=gas,
        gas_price_hint=gp,
        value=0,
        tag="litdex_swap_back",
    )
    ctx.state["litdex_back_tx_hash"] = tx_hash
    ctx.state["last_tx_hash"] = tx_hash
    logger.success(
        f"[{ctx.account.address}] litdex back swap OK tx={_tx_with_explorer(tx_hash)}"
    )


def litdex_swap_task_steps() -> list[Step]:
    steps: list[Step] = [
        ("litdex_deploy_token", _litdex_deploy_token),
        ("litdex_swap_forward", _litdex_swap_forward),
        ("litdex_approve_usdc", _litdex_approve_usdc),
        ("litdex_swap_back", _litdex_swap_back),
    ]
    if config.LITDEX_DEPLOY_V2_ENABLED:
        steps.insert(1, ("litdex_deploy_token_v2", _litdex_deploy_token_v2))
    return steps


def _sweep_haus_currency_is_native(addr: str) -> bool:
    a = addr.lower()
    return a in (
        "0x0000000000000000000000000000000000000000",
        "0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
    )


def _sweep_haus_parse_claim_condition(raw_hex: str) -> tuple[int, str, int, int] | None:
    """(price_per_token, currency, quantity_limit_per_wallet, merkle_root)"""
    try:
        from eth_abi import decode

        b = bytes.fromhex(raw_hex[2:] if raw_hex.startswith("0x") else raw_hex)
        types = ("uint256", "uint256", "uint256", "uint256", "uint256", "uint256", "address", "string")
        d = decode(types, b)
        return (int(d[5]), to_checksum_address(d[6]), int(d[3]), int(d[4]))
    except Exception:
        return None


async def _sweep_haus_warmup(ctx: StepContext) -> None:
    spec = config.SWEEP_HAUS
    url = spec["origin"].rstrip("/") + str(spec["mint_path"])
    h = dict(ctx.headers)
    h.setdefault("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
    h.setdefault("Referer", spec["origin"].rstrip("/") + "/")
    async with ctx.client.get(url, headers=h) as r:
        await r.read()
        if r.status >= 400:
            raise RuntimeError(f"sweep.haus warmup HTTP {r.status}")


async def _sweep_haus_verify_creator(ctx: StepContext) -> None:
    spec = config.SWEEP_HAUS
    addr = to_checksum_address(ctx.account.address)
    q = f"creatorWallet={quote(addr)}&chainId={int(spec['chain_id'])}"
    url = f"{spec['origin'].rstrip('/')}/api/verify-creator?{q}"
    logger.info(
        f"[{ctx.account.address}] sweep.haus: блок «Mint Tasks» (6 пунктов: соцсети / telegram и т.д.) "
        "в браузере только вручную; здесь verify-creator + on-chain claim (как в HAR после кошелька)."
    )
    async with ctx.client.get(url, headers=ctx.headers) as r:
        text = await r.text()
        if r.status >= 400:
            raise RuntimeError(f"sweep verify-creator HTTP {r.status}: {text[:200]}")
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"sweep verify-creator: не JSON {text[:200]}") from exc
    is_cr = bool(data.get("isCreator"))
    ctx.state["sweep_is_creator"] = is_cr
    if getattr(config, "SWEEP_HAUS_REQUIRE_CREATOR_VERIFY", True) and not is_cr:
        raise RuntimeError(
            "sweep.haus: isCreator=false — нужна коллекция на Liteforge (chain "
            f"{spec['chain_id']}) или SWEEP_HAUS_REQUIRE_CREATOR_VERIFY=false"
        )
    logger.info(f"[{ctx.account.address}] sweep verify-creator OK isCreator={is_cr}")


async def _sweep_haus_streak(ctx: StepContext) -> None:
    spec = config.SWEEP_HAUS
    addr = to_checksum_address(ctx.account.address)
    url = f"{spec['origin'].rstrip('/')}/api/streak?address={quote(addr)}"
    async with ctx.client.get(url, headers=ctx.headers) as r:
        await r.read()


async def _sweep_haus_claim_mint(ctx: StepContext) -> None:
    from eth_abi import encode

    spec = config.SWEEP_HAUS
    rpc = str(spec["rpc_url"])
    contract = to_checksum_address(str(spec["contract"]))
    receiver = to_checksum_address(ctx.account.address)
    lo, hi = config.SWEEP_HAUS_MINT_COUNT_RANGE
    quantity = random.randint(int(lo), int(hi))

    active_hex = await _rpc_call_at(
        ctx, rpc, "eth_call", [{"to": contract, "data": "0xc68907de"}, "latest"]
    )
    if not active_hex or active_hex in ("0x", "0x0"):
        raise RuntimeError("sweep: getActiveClaimConditionId пустой ответ RPC")
    cond_id = int(active_hex, 16)
    read_data = "0x6f8934f4" + f"{cond_id:064x}"
    raw_cond = await _rpc_call_at(
        ctx, rpc, "eth_call", [{"to": contract, "data": read_data}, "latest"]
    )
    parsed = _sweep_haus_parse_claim_condition(raw_cond) if raw_cond and raw_cond != "0x" else None
    if parsed:
        price_per_token, currency, q_limit, merkle_root = parsed
        if merkle_root != 0:
            raise RuntimeError("sweep: merkle / allowlist активен — авто-клейм не поддержан")
        if not _sweep_haus_currency_is_native(currency):
            raise RuntimeError(
                f"sweep: валюта {currency} не native — нужен ERC20 approve, не реализовано"
            )
    else:
        logger.warning(
            f"[{ctx.account.address}] sweep: getClaimConditionById не декодировался — "
            "fallback price из HAR (проверьте контракт при смене условий)"
        )
        price_per_token = int(spec.get("fallback_price_wei") or 0)
        currency = to_checksum_address("0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE")
        q_limit = 0

    if q_limit > 0:
        quantity = min(quantity, int(q_limit))
    if quantity < 1:
        raise RuntimeError("sweep: итоговое quantity < 1")

    allowlist_tuple = (
        [],
        2**256 - 1,
        0,
        to_checksum_address("0x0000000000000000000000000000000000000000"),
    )
    body = encode(
        [
            "address",
            "uint256",
            "uint256",
            "address",
            "uint256",
            "(bytes32[],uint256,uint256,address)",
            "bytes",
        ],
        [receiver, 0, quantity, currency, price_per_token, allowlist_tuple, b""],
    )
    data_hex = "0x57bc3d78" + body.hex()
    value_wei = int(price_per_token) * int(quantity)

    ok = await _eth_send_legacy_signed(
        ctx,
        rpc_url=rpc,
        to_addr=contract,
        data_hex=data_hex,
        value_wei=value_wei,
        gas_hint=int(getattr(config, "SWEEP_HAUS_GAS_HINT", 650_000)),
        log_label=f"sweep.haus claim ×{quantity}",
    )
    if not ok:
        raise RuntimeError(f"sweep.haus mint не прошёл (qty={quantity})")
    ctx.state["sweep_mint_quantity"] = quantity
    logger.success(
        f"[{ctx.account.address}] sweep.haus mint OK qty={quantity} value_wei={value_wei}"
    )


def sweep_haus_task_steps() -> list[Step]:
    return [
        ("warmup", _sweep_haus_warmup),
        ("verify_creator", _sweep_haus_verify_creator),
        ("streak_ping", _sweep_haus_streak),
        ("claim_mint", _sweep_haus_claim_mint),
    ]


def _set_last_u256_word(data_hex: str, value: int) -> str:
    h = data_hex[2:] if data_hex.startswith("0x") else data_hex
    if len(h) < 64:
        raise RuntimeError("bad calldata for last-word patch")
    return "0x" + h[:-64] + f"{int(value):064x}"


async def _ayni_prechecks(ctx: StepContext) -> None:
    addr = to_checksum_address(ctx.account.address)
    rpc = config.AYNI["rpc"]
    calls = [
        ("eth_getBalance", [addr, "latest"]),
        ("eth_call", [{"data": "0x313ce567", "to": config.AYNI["wzkltc_token"]}, "latest"]),
        ("eth_call", [{"data": "0x313ce567", "to": config.AYNI["supply_token"]}, "latest"]),
        ("eth_call", [{"data": "0x5c27b63600000000000000000000000060a84ebc3483fefb251b76aea5b8458026ef4bea0000000000000000000000005adf1045c4a7c3e2176dbcbd09a7e6d1b0f75cfb", "to": config.AYNI["router"]}, "latest"]),
    ]
    ok = 0
    for method, params in calls:
        body = {"jsonrpc": "2.0", "id": random.randint(1, 10_000_000), "method": method, "params": params}
        async with ctx.client.post(rpc, json=body, headers=ctx.headers) as r:
            await r.read()
            if r.status < 400:
                ok += 1
    logger.info(f"[{ctx.account.address}] ayni prechecks: {ok}/{len(calls)} ok")


async def _ayni_deposit(ctx: StepContext) -> None:
    gp = random.randint(int(config.AYNI_GAS_PRICE_WEI_RANGE[0]), int(config.AYNI_GAS_PRICE_WEI_RANGE[1]))
    lo = int(config.AYNI_DEPOSIT_WEI_RANGE[0])
    hi = int(config.AYNI_DEPOSIT_WEI_RANGE[1])
    balance = await _native_balance_wei(ctx)
    reserve = int(getattr(config, "AYNI_DEPOSIT_RESERVE_WEI", 0))
    max_amount = balance - int(config.AYNI_GAS_LIMITS["deposit"]) * gp - reserve
    if max_amount < lo:
        raise RuntimeError(
            f"ayni deposit: insufficient funds before deposit: balance {balance} want at least {lo + reserve}"
        )
    amount = random.randint(lo, min(hi, max_amount))
    tx_hash = await _midas_send_contract_tx(
        ctx,
        to=str(config.AYNI["wzkltc_token"]),
        data=str(config.AYNI["wzkltc_deposit_data"]),
        gas_hint=int(config.AYNI_GAS_LIMITS["deposit"]),
        gas_price_hint=gp,
        value=amount,
        tag="ayni_get_wzkltc_deposit",
    )
    ctx.state["ayni_amount_wei"] = amount
    ctx.state.setdefault("ayni_tx_hashes", []).append(tx_hash)


async def _ayni_approve(ctx: StepContext) -> None:
    gp = random.randint(int(config.AYNI_GAS_PRICE_WEI_RANGE[0]), int(config.AYNI_GAS_PRICE_WEI_RANGE[1]))
    tx_hash = await _midas_send_contract_tx(
        ctx,
        to=str(config.AYNI["wzkltc_token"]),
        data=str(config.AYNI["approve_data_template"]),
        gas_hint=int(config.AYNI_GAS_LIMITS["approve"]),
        gas_price_hint=gp,
        value=0,
        tag="ayni_approve_wzkltc",
    )
    ctx.state.setdefault("ayni_tx_hashes", []).append(tx_hash)


async def _ayni_supply(ctx: StepContext) -> None:
    amount = int(ctx.state.get("ayni_amount_wei") or random.randint(
        int(config.AYNI_DEPOSIT_WEI_RANGE[0]), int(config.AYNI_DEPOSIT_WEI_RANGE[1])
    ))
    data = _set_last_u256_word(str(config.AYNI["supply_data_template"]), amount)
    gp = random.randint(int(config.AYNI_GAS_PRICE_WEI_RANGE[0]), int(config.AYNI_GAS_PRICE_WEI_RANGE[1]))
    tx_hash = await _midas_send_contract_tx(
        ctx,
        to=str(config.AYNI["router"]),
        data=data,
        gas_hint=int(config.AYNI_GAS_LIMITS["supply"]),
        gas_price_hint=gp,
        value=0,
        tag="ayni_supply",
    )
    ctx.state.setdefault("ayni_tx_hashes", []).append(tx_hash)
    logger.success(f"[{ctx.account.address}] ayni flow OK amount={amount}")


async def _ayni_borrow(ctx: StepContext) -> None:
    amount = random.randint(int(config.AYNI_BORROW_AMOUNT_RANGE[0]), int(config.AYNI_BORROW_AMOUNT_RANGE[1]))
    data = _set_last_u256_word(str(config.AYNI["borrow_data_template"]), amount)
    gp = random.randint(int(config.AYNI_GAS_PRICE_WEI_RANGE[0]), int(config.AYNI_GAS_PRICE_WEI_RANGE[1]))
    tx_hash = await _midas_send_contract_tx(
        ctx,
        to=str(config.AYNI["router"]),
        data=data,
        gas_hint=int(config.AYNI_GAS_LIMITS["borrow"]),
        gas_price_hint=gp,
        value=0,
        tag="ayni_borrow",
    )
    ctx.state["ayni_borrow_amount"] = amount
    ctx.state.setdefault("ayni_tx_hashes", []).append(tx_hash)
    logger.success(f"[{ctx.account.address}] ayni borrow OK amount={amount}")


async def _ayni_repay_approve(ctx: StepContext) -> None:
    gp = random.randint(int(config.AYNI_GAS_PRICE_WEI_RANGE[0]), int(config.AYNI_GAS_PRICE_WEI_RANGE[1]))
    tx_hash = await _midas_send_contract_tx(
        ctx,
        to=str(config.AYNI["supply_token"]),
        data=str(config.AYNI["repay_approve_data_template"]),
        gas_hint=int(config.AYNI_GAS_LIMITS["repay_approve"]),
        gas_price_hint=gp,
        value=0,
        tag="ayni_repay_approve",
    )
    ctx.state.setdefault("ayni_tx_hashes", []).append(tx_hash)


async def _ayni_repay(ctx: StepContext) -> None:
    borrowed = int(ctx.state.get("ayni_borrow_amount") or 0)
    if borrowed > 0:
        repay_lo = max(1, int(borrowed * 0.90))
        repay_hi = max(repay_lo, int(borrowed * 1.05))
    else:
        repay_lo, repay_hi = int(config.AYNI_REPAY_AMOUNT_RANGE[0]), int(config.AYNI_REPAY_AMOUNT_RANGE[1])
    amount = random.randint(repay_lo, repay_hi)
    data = _set_last_u256_word(str(config.AYNI["repay_data_template"]), amount)
    gp = random.randint(int(config.AYNI_GAS_PRICE_WEI_RANGE[0]), int(config.AYNI_GAS_PRICE_WEI_RANGE[1]))
    tx_hash = await _midas_send_contract_tx(
        ctx,
        to=str(config.AYNI["router"]),
        data=data,
        gas_hint=int(config.AYNI_GAS_LIMITS["repay"]),
        gas_price_hint=gp,
        value=0,
        tag="ayni_repay",
    )
    ctx.state.setdefault("ayni_tx_hashes", []).append(tx_hash)
    logger.success(f"[{ctx.account.address}] ayni repay OK amount={amount}")


def aynilabs_steps() -> list[Step]:
    action_map: dict[str, Step] = {
        "prechecks": ("ayni_prechecks", _ayni_prechecks),
        "deposit": ("ayni_get_wzkltc_deposit", _ayni_deposit),
        "approve": ("ayni_approve", _ayni_approve),
        "supply": ("ayni_supply", _ayni_supply),
        "borrow": ("ayni_borrow", _ayni_borrow),
        "repay_approve": ("ayni_repay_approve", _ayni_repay_approve),
        "repay": ("ayni_repay", _ayni_repay),
    }
    actions = tuple(getattr(config, "AYNI_ACTIONS", ()) or ())
    if not actions:
        actions = ("prechecks", "deposit", "approve", "supply")

    steps: list[Step] = []
    for action in actions:
        key = str(action).strip().lower()
        step = action_map.get(key)
        if step is None:
            logger.warning(f"Unknown AYNI action in config: {action!r} (skipped)")
            continue
        steps.append(step)

    if not steps:
        raise ValueError("AYNI_ACTIONS is empty or contains only unknown actions")
    return steps


async def _module_pause_step(ctx: StepContext) -> None:
    lo, hi = config.MODULE_PAUSE_RANGE
    delay = random.uniform(lo, hi)
    logger.info(f"[{ctx.account.address}] module pause {delay:.1f}s")
    await asyncio.sleep(delay)


def _single_scenario_steps(scenario: str) -> list[Step]:
    if scenario in ("manual_httpbin", "demo", "httpbin"):
        return demo_steps()
    if scenario in ("caldera_faucet", "faucet"):
        return caldera_faucet_steps()
    if scenario in ("sepolia_pk910_faucet", "sepolia_pk910", "pk910_sepolia"):
        from sepolia_pk910_faucet import sepolia_pk910_steps

        return sepolia_pk910_steps()
    if scenario in ("caldera_bridge", "caldera_bridge_task", "metalayer_bridge"):
        return caldera_bridge_steps()
    if scenario == "litvm_claim":
        return litvm_claim_steps()
    if scenario == "from_file":
        return load_har(
            config.HAR_FILE,
            url_filter=lambda u: "/api/" in u and "/static/" not in u,
        )
    if scenario in ("lester_randomized", "lester"):
        return lester_randomized_steps()
    if scenario in ("lester_onchain", "lester_tx", "lester-labs", "lester_labs"):
        return lester_onchain_steps()
    if scenario in ("midashand_register", "midas_register", "midashand"):
        return midashand_register_steps()
    if scenario in ("midas_buy", "midashand_buy"):
        return midas_buy_steps()
    if scenario in ("midas_sell", "midashand_sell"):
        return midas_sell_steps()
    if scenario in ("midas_rewards_start", "midas_rewards"):
        return midas_rewards_steps()
    if scenario in ("midas_points_claim_cycle", "midas_points"):
        return midas_points_claim_cycle_steps()
    if scenario in ("onchaingm", "onchaingm_task"):
        return onchaingm_steps()
    if scenario in ("zns_bio", "zns", "znsbio"):
        return zns_bio_steps()
    if scenario in ("aynilabs", "ayni"):
        return aynilabs_steps()
    if scenario in ("omni_fun", "onmi_fun", "omni", "omnifun"):
        return omni_fun_steps()
    if scenario in ("liteswap_task", "liteswap", "lite_swap"):
        return liteswap_task_steps()
    if scenario in ("infinityname_task", "infinityname", "infname"):
        return infinityname_task_steps()
    if scenario in ("omnihub_nft_task", "omnihub_nft", "omnihub", "omnihubnft"):
        return omnihub_nft_task_steps()
    if scenario in ("omnihub_collection_task", "omnihub_collection", "omnihub_create"):
        return omnihub_collection_task_steps()
    if scenario in ("oku_xyznft_task", "oku_xyznft", "oku"):
        return oku_xyznft_task_steps()
    if scenario in ("arkada_wallet_task", "arkada_wallet", "arkada"):
        return arkada_wallet_task_steps()
    if scenario in ("litdex_swap_task", "litdex_swap", "litdex", "litdex.test-hub", "litdex_test_hub"):
        return litdex_swap_task_steps()
    if scenario in ("sweep_haus_task", "sweep_haus", "sweephaus", "sweep"):
        return sweep_haus_task_steps()
    raise ValueError(f"РќРµРёР·РІРµСЃС‚РЅС‹Р№ СЃС†РµРЅР°СЂРёР№: {scenario}")


def module_pipeline_steps(modules: tuple[str, ...] | list[str]) -> list[Step]:
    items = [m.strip() for m in modules if m and m.strip()]
    if not items:
        raise ValueError("MODULE_PIPELINE is empty")
    steps: list[Step] = []
    for i, mod in enumerate(items):
        mod_steps = _single_scenario_steps(mod)
        for name, fn in mod_steps:
            steps.append((f"{mod}:{name}", fn))
        if i < len(items) - 1:
            steps.append((f"pause_after_{mod}", _module_pause_step))
    return steps


def get_steps(
    scenario: str,
    *,
    modules: list[str] | tuple[str, ...] | None = None,
) -> list[Step]:
    if scenario in ("module_pipeline", "pipeline", "modules"):
        mods = list(modules) if modules is not None else list(config.MODULE_PIPELINE)
        return module_pipeline_steps(mods)
    return _single_scenario_steps(scenario)
