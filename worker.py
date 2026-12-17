"""
Воркер одного аккаунта.

Использует curl_cffi (через http_client.HttpClient), чтобы проходить TLS-
fingerprint защиту Cloudflare/Vercel, на которой обычный aiohttp заваливается.

При падении шага:
  - повторяем до MAX_RETRIES,
  - на 429/403/451 или сетевых ошибках — ротация прокси:
      ROTATING — меняем session-id (новый коннект → новый IP),
      STATIC   — берём другой STATIC того же региона из ProxyPool.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import random
import re
from typing import Any
from urllib.parse import urlparse

from eth_utils import to_checksum_address
from loguru import logger

import config
import database
import proxy_pool
from database import Account
from fingerprint import headers_from_fingerprint
from har_player import (
    Step,
    StepContext,
    get_steps,
    run_caldera_bridge_tail_after_pipeline,
)
from http_client import HttpClient, HttpStatusError, pick_impersonate
from proxy_pool import Proxy, ProxyPool
from telegram_notify import notify_wallet_finished


async def _liteforge_native_balance_wei(
    *,
    address: str,
    headers: dict[str, str],
    impersonate: str,
    proxy_url: str | None,
) -> int:
    """Баланс native на Liteforge через тот же RPC, что и on-chain шаги."""
    addr = to_checksum_address(address)
    body = {
        "jsonrpc": "2.0",
        "id": random.randint(1, 10_000_000),
        "method": "eth_getBalance",
        "params": [addr, "latest"],
    }
    h = dict(headers)
    h.setdefault("Content-Type", "application/json")
    h.setdefault("Accept", "application/json")
    async with HttpClient(
        impersonate=impersonate,
        proxy=proxy_url,
        timeout=config.REQUEST_TIMEOUT,
        verify=config.VERIFY_SSL,
    ) as client:
        async with client.post(config.LITEFORGE_RPC_URL, json=body, headers=h) as r:
            text = await r.text()
            if r.status >= 400:
                raise RuntimeError(f"RPC HTTP {r.status}: {text[:300]}")
    data = json.loads(text)
    if data.get("error"):
        raise RuntimeError(f"RPC eth_getBalance error: {data['error']}")
    result = data.get("result")
    if not isinstance(result, str):
        raise RuntimeError(f"RPC eth_getBalance unexpected result: {result!r}")
    return int(result, 16)


async def _skip_wallet_if_no_native_after_failed_faucet(
    account: Account,
    *,
    headers: dict[str, str],
    impersonate: str,
    current: Proxy | None,
    step_name: str,
) -> bool:
    """
    True — остановить пайплайн для кошелька (кран не дал faucet_done и на цепочке нет native).
    """
    if not getattr(config, "SKIP_WALLET_IF_NO_NATIVE_AFTER_FAILED_FAUCET", True):
        return False
    min_w = int(getattr(config, "MIN_NATIVE_BALANCE_WEI_AFTER_FAILED_FAUCET", 1))
    proxy_url = current.url if current else None
    try:
        bal = await _liteforge_native_balance_wei(
            address=account.address,
            headers=headers,
            impersonate=impersonate,
            proxy_url=proxy_url,
        )
    except Exception as exc:  # noqa: BLE001
        logger.warning(
            f"[{account.address}] после неудачного крана eth_getBalance не удался "
            f"({type(exc).__name__}: {exc}) — продолжаем сценарий как раньше"
        )
        return False
    if bal < min_w:
        logger.warning(
            f"[{account.address}] шаг «{step_name}»: кран без успеха, "
            f"balance={bal} wei < {min_w} — остальной сценарий для кошелька пропускаем"
        )
        return True
    logger.info(
        f"[{account.address}] шаг «{step_name}»: кран без успеха, "
        f"но balance={bal} wei ≥ {min_w} — продолжаем пайплайн"
    )
    return False


def _dbw(account: Account) -> bool:
    """Писать ли прогресс/статус этого аккаунта в SQLite."""
    return bool(getattr(account, "persist_to_db", True))


async def _maybe_zns_7in1_after_pipeline(account: Account) -> None:
    """После успешных HTTP-шагов сценария — on-chain Liteforge 7in1 (см. ``zns_litforge_import_chain``)."""
    if not getattr(config, "ZNS_7IN1_AFTER_PIPELINE", True):
        return
    logger.info(f"[{account.address}] zns 7in1 после сценария: запуск on-chain цепочки…")
    try:
        from zns_litforge_import_chain import run_zns_litforge_import_chain

        hx = await asyncio.to_thread(
            run_zns_litforge_import_chain,
            account.private_key,
            address=account.address,
        )
        if hx:
            logger.info(f"[{account.address}] zns 7in1 после сценария: {len(hx)} tx")
    except Exception as exc:  # noqa: BLE001
        logger.warning(f"[{account.address}] zns 7in1 после сценария: {type(exc).__name__}: {exc}")


def _reconcile_onchaingm_liteforge_resume(account: Account, steps: list[Step]) -> None:
    """
    После добавления шагов Liteforge индексы пайплайна сдвинулись: аккаунт с RESUME
    мог сохранить last_task_id на pause_after_onchaingm, хотя перед паузой в старом
    коде последним был только rpc_sweep — новые подписанные tx тогда никогда не
    выполняются. Откатываем на первый шаг Liteforge GM.
    """
    pause_idx = next((i for i, (n, _) in enumerate(steps) if n == "pause_after_onchaingm"), None)
    if pause_idx is None or pause_idx == 0:
        return
    gm_idx = next(
        (i for i, (n, _) in enumerate(steps) if n.endswith(":onchaingm_liteforge_gm")), None
    )
    if gm_idx is None:
        return
    if account.last_task_id != pause_idx:
        return
    prev_name = steps[pause_idx - 1][0]
    if prev_name.endswith(":onchaingm_rpc_sweep"):
        logger.warning(
            f"[{account.address}] RESUME: откат шага {pause_idx}→{gm_idx} "
            f"(после обновления добавлены Liteforge GM/deploy до паузы; был только rpc_sweep)"
        )
        if _dbw(account):
            database.update_progress(account.id, gm_idx)
        account.last_task_id = gm_idx


# ---------------------------------------------------------------------------
# Классификация ошибок
# ---------------------------------------------------------------------------


def _http_status(exc: BaseException) -> int | None:
    if isinstance(exc, HttpStatusError):
        return exc.status
    resp = getattr(exc, "response", None)
    if resp is not None:
        sc = getattr(resp, "status_code", None)
        if isinstance(sc, int) and sc > 0:
            return sc
    s = str(exc)
    m = re.search(r"\bHTTP\s+(\d{3})\b", s)
    if m:
        return int(m.group(1))
    # curl_cffi raise_for_status: "HTTP Error 429: Too Many Requests"
    m = re.search(r"HTTP\s+[Ee]rror\s+(\d{3})\b", s)
    if m:
        return int(m.group(1))
    for code in (403, 417, 429, 451, 502, 503):
        if f"HTTP {code}" in s or f"status={code}" in s:
            return code
    return None


def _is_block_status(exc: BaseException) -> bool:
    code = _http_status(exc)
    return code in (403, 417, 429, 451, 502, 503)


def _is_eth_rpc_bad_tunnel_response(exc: BaseException) -> bool:
    """
    JSON-RPC endpoint вернул HTML/Apache вместо JSON (часто сломан CONNECT через прокси).
    """
    s = str(exc).lower()
    if "rpc http" not in s:
        return False
    if "<!doctype" in s or "<html" in s:
        return True
    if "apache/" in s and "not found" in s:
        return True
    return False


def _is_proxy_error(exc: BaseException) -> bool:
    s = str(exc).lower()
    markers = (
        "proxy",
        "connection reset",
        "connection aborted",
        "tunnel",
        "name resolution",
        "timed out",
        "timeout",
        "could not connect",
        "resolve proxy",
        "curl: (5)",
        "curl: (6)",
        "curl: (16)",
        "curl: (60)",
        "curl: (92)",
        "ssl certificate",
        "certificate problem",
        "unable to get local issuer",
        "net::err",
        "hub unreachable",
    )
    return any(m in s for m in markers)


def _short_proxy(proxy: Proxy | None) -> str:
    if proxy is None:
        return "-"
    return proxy.label or proxy.url


def _skip_to_next_module_after_fail(steps: list[Step], failed_idx: int, failed_name: str) -> int | None:
    """
    Для шагов module_pipeline имя «module:step». После жёсткой ошибки в модуле
    пропускаем оставшиеся шаги этого модуля и pause_after_<module>, возвращаем
    индекс первого шага следующего модуля (или len(steps)).
    """
    if ":" not in (failed_name or ""):
        return None
    mod = failed_name.split(":", 1)[0].strip()
    if not mod:
        return None
    pause_name = f"pause_after_{mod}"
    mod_prefix = mod + ":"
    skip_to = failed_idx + 1
    while skip_to < len(steps):
        step_name = steps[skip_to][0]
        if step_name.startswith(mod_prefix) or step_name == pause_name:
            skip_to += 1
            continue
        return skip_to
    return len(steps)


def _is_soft_fail_step(step_name: str) -> bool:
    name = (step_name or "").strip()
    if not name:
        return False
    if name in config.SOFT_FAIL_STEPS:
        return True
    head = name.split(":", 1)[0].strip()
    if head and head in config.SOFT_FAIL_STEPS:
        return True
    tail = name.rsplit(":", 1)[-1].strip()
    return bool(tail) and tail in config.SOFT_FAIL_STEPS


async def _sleep_or_shutdown(
    shutdown_event: asyncio.Event, seconds: float
) -> bool:
    """True — за время ожидания запрошен graceful shutdown (Ctrl+C)."""
    sleep_task = asyncio.create_task(asyncio.sleep(seconds))
    shutdown_task = asyncio.create_task(shutdown_event.wait())
    done, pending = await asyncio.wait(
        {sleep_task, shutdown_task},
        return_when=asyncio.FIRST_COMPLETED,
    )
    for t in pending:
        t.cancel()
        try:
            await t
        except asyncio.CancelledError:
            pass
    return shutdown_event.is_set()


# ---------------------------------------------------------------------------
# Playwright: один goto → до 10 ожиданий Turnstile без reload → один POST
# Включается: LITVM_WORKER_PLAYWRIGHT_FAUCET=1 (остальной пайплайн шагов не гоняется).
# ---------------------------------------------------------------------------

PLAYWRIGHT_FAUCET_MAX_CAPTCHA_RETRIES = 10
PLAYWRIGHT_FAUCET_TOKEN_WAIT_SEC = 15.0
PLAYWRIGHT_FAUCET_CAP_PAUSE_LO = 3.0
PLAYWRIGHT_FAUCET_CAP_PAUSE_HI = 5.0
PLAYWRIGHT_FAUCET_BROWSER_OUTER_MAX = 2


def _playwright_faucet_mode() -> bool:
    return os.getenv("LITVM_WORKER_PLAYWRIGHT_FAUCET", "").strip().lower() in (
        "1",
        "true",
        "yes",
        "on",
    )


def _parse_playwright_proxy(proxy_url: str | None) -> dict[str, str] | None:
    if not proxy_url:
        return None
    p = urlparse(proxy_url)
    if not p.hostname:
        return None
    if p.port:
        server = f"{p.scheme}://{p.hostname}:{p.port}"
    else:
        server = f"{p.scheme}://{p.hostname}"
    out: dict[str, str] = {"server": server}
    if p.username:
        out["username"] = p.username
    if p.password:
        out["password"] = p.password
    return out


async def _wait_for_turnstile_token(
    page: Any,
    timeout: float,
    *,
    shutdown_event: asyncio.Event,
) -> str | None:
    """
    Одна попытка: до timeout секунд слушаем response + опрашиваем DOM cf-turnstile-response.
    Без page.goto() и без reload().
    """
    box: dict[str, str | None] = {"t": None}
    sniff_tasks: set[asyncio.Task[Any]] = set()

    async def _sniff_one(resp: Any) -> None:
        try:
            url = (getattr(resp, "url", None) or "").lower()
            if "cloudflare" not in url and "turnstile" not in url:
                return
            txt = await resp.text()
            m = re.search(r'"token"\s*:\s*"([^"]{30,})"', txt)
            if m:
                box["t"] = m.group(1)
        except Exception:
            return

    def on_response(resp: Any) -> None:
        t = asyncio.create_task(_sniff_one(resp))
        sniff_tasks.add(t)
        t.add_done_callback(lambda _f: sniff_tasks.discard(t))

    page.on("response", on_response)
    try:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        while loop.time() < deadline:
            if shutdown_event.is_set():
                return None
            if box["t"]:
                return box["t"]
            try:
                val = await page.eval_on_selector(
                    '[name="cf-turnstile-response"]',
                    "e => (e && e.value) ? e.value : ''",
                )
            except Exception:
                val = ""
            if isinstance(val, str) and len(val) > 30:
                return val
            await asyncio.sleep(0.35)
        return box["t"]
    finally:
        page.remove_listener("response", on_response)
        for t in list(sniff_tasks):
            t.cancel()
            try:
                await t
            except asyncio.CancelledError:
                pass


async def _execute_faucet_post_once(
    page: Any,
    *,
    endpoint: str,
    origin: str,
    recipient: str,
    rollup_subdomain: str,
    turnstile_token: str,
) -> tuple[int, str]:
    """Ровно один POST (fetch из контекста страницы). Повторов при 429/ошибке нет."""
    body_obj = {
        "0": {
            "json": {
                "rollupSubdomain": rollup_subdomain,
                "recipientAddress": recipient,
                "turnstileToken": turnstile_token,
            }
        }
    }
    body = json.dumps(body_obj, separators=(",", ":"))
    result = await page.evaluate(
        """async ({ url, body, origin }) => {
            const r = await fetch(url, {
                method: "POST",
                credentials: "include",
                headers: {
                    "Content-Type": "application/json",
                    "Accept": "*/*",
                    "Origin": origin,
                    "Referer": origin + "/",
                    "x-trpc-source": "nextjs-react",
                    "x-requested-with": "XMLHttpRequest",
                },
                body,
            });
            const text = await r.text();
            return { status: r.status, text };
        }""",
        {"url": endpoint, "body": body, "origin": origin},
    )
    return int(result["status"]), str(result.get("text") or "")


def _faucet_batch_success(text: str) -> tuple[bool, str]:
    try:
        data = json.loads(text)
        inner = data[0]["result"]["data"]["json"]
        if inner.get("success"):
            return True, str(inner.get("transactionHash") or "")
        return False, str(inner.get("message", ""))
    except Exception as exc:
        return False, f"parse: {exc}"


async def _process_with_playwright(
    account: Account,
    *,
    proxy_url: str | None,
    shutdown_event: asyncio.Event,
) -> None:
    """
    Внешний цикл только по перезапуску браузера (1–2 раза).
    Внутри сессии: один goto → до 10 попыток токена без reload → один POST без повторов.
    """
    try:
        from patchright.async_api import async_playwright  # type: ignore
    except ImportError:
        from playwright.async_api import async_playwright  # type: ignore

    cf = getattr(config, "CALDERA_FAUCET", None)
    if not isinstance(cf, dict):
        raise RuntimeError("CALDERA_FAUCET не задан в конфиге")

    origin = str(cf["origin"]).rstrip("/")
    faucet_url = origin + "/"
    endpoint = str(cf["endpoint"])
    rollup = str(cf["rollup_subdomain"])

    try:
        recipient = to_checksum_address(account.address)
    except Exception:
        recipient = account.address

    proxy = _parse_playwright_proxy(proxy_url)
    last_err: BaseException | None = None

    for browser_attempt in range(1, PLAYWRIGHT_FAUCET_BROWSER_OUTER_MAX + 1):
        if shutdown_event.is_set():
            raise asyncio.CancelledError()
        logger.info(
            f"[{account.address}] playwright faucet: браузер {browser_attempt}/"
            f"{PLAYWRIGHT_FAUCET_BROWSER_OUTER_MAX} (один goto на сессию)"
        )
        async with async_playwright() as pw:
            browser = await pw.chromium.launch(
                headless=bool(getattr(config, "BROWSER_HEADLESS", True)),
                proxy=proxy,
            )
            try:
                fp = account.fingerprint or {}
                context_kwargs: dict[str, Any] = {
                    "locale": str(fp.get("locale") or "en-US"),
                    "timezone_id": str(fp.get("timezone") or "Europe/Belgrade"),
                    "viewport": fp.get("viewport") or {"width": 1366, "height": 768},
                    "extra_http_headers": {
                        "Accept-Language": str(
                            fp.get("accept_language") or "en-US,en;q=0.9"
                        )
                    },
                }
                ua = str(fp.get("user_agent") or "").strip()
                if ua:
                    context_kwargs["user_agent"] = ua

                context = await browser.new_context(**context_kwargs)
                page = await context.new_page()

                # Один goto за всю обработку в этой сессии браузера
                await page.goto(
                    faucet_url,
                    wait_until="networkidle",
                    timeout=int(getattr(config, "BROWSER_NAVIGATION_TIMEOUT_MS", 90_000)),
                )

                token: str | None = None
                for cap_attempt in range(PLAYWRIGHT_FAUCET_MAX_CAPTCHA_RETRIES):
                    if shutdown_event.is_set():
                        raise asyncio.CancelledError()
                    token = await _wait_for_turnstile_token(
                        page,
                        PLAYWRIGHT_FAUCET_TOKEN_WAIT_SEC,
                        shutdown_event=shutdown_event,
                    )
                    if token:
                        break
                    logger.info(
                        f"[{account.address}] Turnstile: токен не получен, "
                        f"попытка {cap_attempt + 1}/{PLAYWRIGHT_FAUCET_MAX_CAPTCHA_RETRIES} "
                        f"(без reload)"
                    )
                    await asyncio.sleep(
                        random.uniform(
                            PLAYWRIGHT_FAUCET_CAP_PAUSE_LO,
                            PLAYWRIGHT_FAUCET_CAP_PAUSE_HI,
                        )
                    )

                if not token:
                    last_err = RuntimeError(
                        f"Turnstile: нет токена за {PLAYWRIGHT_FAUCET_MAX_CAPTCHA_RETRIES} попыток"
                    )
                    logger.warning(f"[{account.address}] {last_err}")
                    await browser.close()
                    continue

                # Один POST без повторов
                status, text = await _execute_faucet_post_once(
                    page,
                    endpoint=endpoint,
                    origin=origin,
                    recipient=recipient,
                    rollup_subdomain=rollup,
                    turnstile_token=token,
                )
                if status == 429:
                    raise RuntimeError(f"faucet POST HTTP 429 (без повторов): {text[:400]}")
                if status != 200:
                    raise RuntimeError(f"faucet POST HTTP {status} (без повторов): {text[:400]}")

                ok, info = _faucet_batch_success(text)
                if not ok:
                    raise RuntimeError(f"faucet ответ без success (без повторов): {info[:400]}")

                logger.success(
                    f"[{account.address}] playwright faucet OK tx={info}"
                )
                await browser.close()
                return
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                last_err = exc
                logger.warning(f"[{account.address}] playwright faucet сессия: {exc}")
                try:
                    await browser.close()
                except Exception:
                    pass

    msg = (
        f"playwright faucet: исчерпаны {PLAYWRIGHT_FAUCET_BROWSER_OUTER_MAX} "
        f"перезапуска браузера"
    )
    if last_err is not None:
        raise RuntimeError(msg) from last_err
    raise RuntimeError(msg)


# ---------------------------------------------------------------------------
# Главный воркер
# ---------------------------------------------------------------------------


async def run_account(
    account: Account,
    steps: list[Step],
    shutdown_event: asyncio.Event,
    pool: ProxyPool | None = None,
    semaphore: asyncio.Semaphore | None = None,
    telegram_progress: dict[str, int] | None = None,
    telegram_lock: asyncio.Lock | None = None,
) -> None:
    if semaphore is not None:
        async with semaphore:
            await _run_account_inner(
                account,
                steps,
                shutdown_event,
                pool=pool,
                telegram_progress=telegram_progress,
                telegram_lock=telegram_lock,
            )
        return

    await _run_account_inner(
        account,
        steps,
        shutdown_event,
        pool=pool,
        telegram_progress=telegram_progress,
        telegram_lock=telegram_lock,
    )


async def _run_account_inner(
    account: Account,
    steps: list[Step],
    shutdown_event: asyncio.Event,
    pool: ProxyPool | None = None,
    telegram_progress: dict[str, int] | None = None,
    telegram_lock: asyncio.Lock | None = None,
) -> None:
    if shutdown_event.is_set():
        return

    lo, hi = config.ACCOUNT_DELAY_RANGE
    await asyncio.sleep(random.uniform(lo, hi))
    if getattr(config, "ANTI_CLUSTER_STAGGER_SEC", 0) > 0:
        h = hashlib.sha256(account.address.lower().encode()).digest()
        frac = (int.from_bytes(h[:4], "big") % 10_000) / 10_000.0
        stagger = float(config.ANTI_CLUSTER_STAGGER_SEC) * frac
        if stagger > 0.05:
            await asyncio.sleep(stagger)

    use_direct = getattr(config, "FARM_DIRECT_IP", False)
    current: Proxy | None = None
    if account.proxy and not use_direct:
        current = Proxy(
            url=account.proxy,
            type=account.proxy_type or "static",
            region=account.region,
            rotation_url=getattr(account, "proxy_rotation_url", None) or None,
            label=proxy_pool._short_label(account.proxy),
        )

    proxy_log = (
        "direct-ip (FARM_DIRECT_IP — прокси из БД не используется)"
        if use_direct
        else f"{account.proxy_type}:{_short_proxy(current)}"
    )
    logger.info(
        f"[{account.address}] start id={account.id} region={account.region or '-'} "
        f"proxy={proxy_log} "
        f"from_step={account.last_task_id}"
    )

    if config.is_random_task_enabled():
        mods = config.resolve_random_module_pipeline(account.address)
        steps = get_steps("module_pipeline", modules=mods)
        mandatory = [m for m in mods if m in config.PIPELINE_MANDATORY_MODULES]
        optional = [m for m in mods if m not in config.PIPELINE_MANDATORY_MODULES]
        logger.info(
            f"[{account.address}] RANDOM_TASK pipeline ({len(mods)} mods): "
            f"always=[{', '.join(mandatory)}] + random=[{', '.join(optional)}]"
        )
    if _dbw(account):
        database.mark_status(account.id, "pending")

    _reconcile_onchaingm_liteforge_resume(account, steps)

    skip_telegram_finish = False
    try:
        if _playwright_faucet_mode():
            proxy_url_pw = current.url if current else None
            try:
                await _process_with_playwright(
                    account,
                    proxy_url=proxy_url_pw,
                    shutdown_event=shutdown_event,
                )
                await _maybe_zns_7in1_after_pipeline(account)
                if _dbw(account):
                    database.mark_status(account.id, "done")
                logger.success(f"[{account.address}] DONE")
                account._tg_step_lists = (
                    ["playwright faucet (LITVM_WORKER_PLAYWRIGHT_FAUCET=1)"],
                    [],
                )
                return
            except asyncio.CancelledError:
                skip_telegram_finish = True
                raise
            except Exception as exc:  # noqa: BLE001
                logger.error(f"[{account.address}] FAILED: {type(exc).__name__}: {exc}")
                if _dbw(account):
                    database.mark_status(account.id, "error", error=str(exc)[:500])
                account._tg_step_lists = (
                    [],
                    [f"playwright: {type(exc).__name__}: {str(exc)[:200]}"],
                )
                return

        if account.last_task_id > 0:
            if account.last_task_id >= len(steps):
                logger.warning(
                    f"[{account.address}] last_task_id={account.last_task_id} за пределами "
                    f"сценария ({len(steps)} шагов) — продолжение с 0"
                )
                if _dbw(account):
                    database.update_progress(account.id, 0)
                account.last_task_id = 0
            else:
                logger.info(
                    f"[{account.address}] продолжение со шага {account.last_task_id}/"
                    f"{len(steps)}: {steps[account.last_task_id][0]}"
                )

        headers = headers_from_fingerprint(account.fingerprint)
        impersonate = pick_impersonate(account.fingerprint.get("user_agent", ""))
        account._skip_pipeline_rest = False

        try:
            await _run_account_loop(
                account=account,
                steps=steps,
                headers=headers,
                impersonate=impersonate,
                current=current,
                pool=pool,
                shutdown_event=shutdown_event,
            )
            if getattr(account, "_skip_pipeline_rest", False):
                if _dbw(account):
                    database.mark_status(
                        account.id,
                        "done",
                        error="skipped_no_native_after_failed_faucet",
                    )
                logger.warning(
                    f"[{account.address}] пайплайн остановлен: нет native на Liteforge после "
                    "неудачного крана (остальные шаги и zns 7in1 не запускались)"
                )
            else:
                await run_caldera_bridge_tail_after_pipeline(
                    account,
                    headers=headers,
                    impersonate=impersonate,
                    current=current,
                    shutdown_event=shutdown_event,
                )
                await _maybe_zns_7in1_after_pipeline(account)
                if _dbw(account):
                    database.mark_status(account.id, "done")
                logger.success(f"[{account.address}] DONE")

        except asyncio.CancelledError:
            skip_telegram_finish = True
            raise
        except Exception as exc:  # noqa: BLE001
            # logger.exception() с loguru.diagnose=True печатает значения
            # локальных переменных, включая clientKey/private_key. Поэтому
            # пишем короткое сообщение без трейсбека.
            logger.error(f"[{account.address}] FAILED: {type(exc).__name__}: {exc}")
            if _dbw(account):
                database.mark_status(account.id, "error", error=str(exc)[:500])
            if not getattr(account, "_tg_step_lists", None):
                account._tg_step_lists = (
                    [],
                    [f"pipeline: {type(exc).__name__}: {str(exc)[:200]}"],
                )

    except asyncio.CancelledError:
        skip_telegram_finish = True
        raise
    finally:
        if skip_telegram_finish or shutdown_event.is_set():
            return
        if not getattr(config, "TG_NOTIFICATIONS", False):
            return
        if not (getattr(config, "TG_BOT_TOKEN", None) or "").strip():
            return
        if not (getattr(config, "TG_CHAT_ID", None) or "").strip():
            return
        tg_proxy = (getattr(config, "TG_PROXY_URL", None) or "").strip() or (
            None if use_direct else (account.proxy or None)
        )
        comp, fail = getattr(account, "_tg_step_lists", ([], []))
        proc, tot = 0, 0
        if telegram_progress is not None and telegram_lock is not None:
            async with telegram_lock:
                telegram_progress["processed"] = int(telegram_progress.get("processed", 0)) + 1
                proc = int(telegram_progress["processed"])
                tot = int(telegram_progress.get("total", 0))
        await notify_wallet_finished(
            wallet_address=account.address,
            completed_steps=list(comp or []),
            failed_steps=list(fail or []),
            processed_count=proc,
            total_count=tot,
            proxy_url=tg_proxy,
        )


async def _run_account_loop(
    account: Account,
    steps: list[Step],
    headers: dict[str, str],
    impersonate: str,
    current: Proxy | None,
    pool: ProxyPool | None,
    shutdown_event: asyncio.Event,
) -> None:
    start_idx = account.last_task_id
    # Один state на весь жизненный цикл аккаунта — туда складываются
    # vercel_cookies, turnstile_token и т.п., чтобы переживать пересоздание
    # HttpClient'а между попытками шагов.
    account_state: dict = {}
    account_state["_proxy_rotate_ctx"] = {
        "account": account,
        "current": current,
        "pool": pool,
    }
    tg_completed: list[str] = []
    tg_failed: list[str] = []

    idx = max(start_idx, 0)
    while idx < len(steps):
        name, fn = steps[idx]
        if shutdown_event.is_set():
            logger.info(f"[{account.address}] shutdown — стоп на шаге {idx} ({name})")
            account._tg_step_lists = (tg_completed, tg_failed)
            return

        last_exc: Exception | None = None

        _tail = name.rsplit(":", 1)[-1] if ":" in (name or "") else (name or "")
        # request_faucet: внутри har_player уже до CALDERA_FAUCET_MAX_ATTEMPTS POST/captcha;
        # снаружи — мало повторов шага (иначе 10×10 CapSolver). Больше — env
        # REQUEST_FAUCET_STEP_OUTER_RETRIES (1..10), по умолчанию 2.
        if _tail == "request_faucet":
            try:
                _outer = int(os.getenv("REQUEST_FAUCET_STEP_OUTER_RETRIES", "2"))
            except ValueError:
                _outer = 2
            step_max_retries = max(1, min(10, _outer))
        else:
            step_max_retries = config.MAX_RETRIES

        for attempt in range(1, step_max_retries + 1):
            if shutdown_event.is_set():
                logger.info(f"[{account.address}] shutdown — прервал шаг '{name}'")
                account._tg_step_lists = (tg_completed, tg_failed)
                return

            proxy_url = current.url if current else None

            try:
                if attempt == 1:
                    logger.info(f"[{account.address}] шаг {idx + 1}/{len(steps)} «{name}»")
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
                    await fn(ctx)

                if _dbw(account):
                    database.update_progress(account.id, idx + 1)
                if _tail == "request_faucet" and account_state.get("faucet_done"):
                    rest = max(0, len(steps) - idx - 1)
                    logger.info(
                        f"[{account.address}] faucet done — продолжаем пайплайн "
                        f"(осталось шагов после крана: {rest})"
                    )
                last_exc = None
                break

            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001
                last_exc = exc
                if "insufficient funds" in str(exc).lower():
                    logger.warning(
                        f"[{account.address}] step '{name}': insufficient funds — повторы не помогут, сразу дальше"
                    )
                    break

                # 429 — увеличенная пауза, плюс ротация
                code = _http_status(exc)
                if code == 429:
                    wait = config.RETRY_BACKOFF * attempt * 4 + random.uniform(2, 6)
                else:
                    wait = config.RETRY_BACKOFF * attempt + random.uniform(0, 2)

                rotated = await _maybe_rotate(account, current, pool, exc)
                tag = "rotated" if rotated else "no-rotate"
                logger.warning(
                    f"[{account.address}] step '{name}' "
                    f"attempt {attempt}/{step_max_retries} failed: "
                    f"{type(exc).__name__}({code or '-'}) [{tag}] → retry in {wait:.1f}s"
                )
                if await _sleep_or_shutdown(shutdown_event, wait):
                    logger.info(f"[{account.address}] shutdown — выход без retry")
                    account._tg_step_lists = (tg_completed, tg_failed)
                    return

        if (
            _tail == "request_faucet"
            and not account_state.get("faucet_done")
            and await _skip_wallet_if_no_native_after_failed_faucet(
                account,
                headers=headers,
                impersonate=impersonate,
                current=current,
                step_name=name,
            )
        ):
            tg_failed.append(f"{name}: skip_pipeline_no_native")
            account._skip_pipeline_rest = True
            account._tg_step_lists = (tg_completed, tg_failed)
            return

        if last_exc is not None:
            proxy_soft_fail = bool(config.SOFT_FAIL_PROXY_ERRORS and _is_proxy_error(last_exc))
            if _is_soft_fail_step(name) or proxy_soft_fail:
                logger.warning(
                    f"[{account.address}] step '{name}' skipped after {step_max_retries} failed attempts: "
                    f"{type(last_exc).__name__}: {last_exc}"
                )
                tg_failed.append(f"{name} (soft skip): {type(last_exc).__name__}")
                if _dbw(account):
                    database.update_progress(account.id, idx + 1)
                idx += 1
                continue

            skip_to = _skip_to_next_module_after_fail(steps, idx, name)
            if skip_to is not None and config.PIPELINE_CONTINUE_ON_MODULE_FAIL:
                nxt = steps[skip_to][0] if skip_to < len(steps) else "(конец сценария)"
                logger.error(
                    f"[{account.address}] step '{name}' не выполнен (попытка {attempt}/{step_max_retries}, "
                    f"{type(last_exc).__name__}: {last_exc}) — пропуск модуля, продолжение с шага "
                    f"{skip_to}: {nxt}"
                )
                tg_failed.append(f"{name} (пропуск модуля): {type(last_exc).__name__}")
                if _dbw(account):
                    database.update_progress(account.id, skip_to)
                idx = skip_to
                continue

            tg_failed.append(f"{name}: {type(last_exc).__name__}: {str(last_exc)[:120]}")
            account._tg_step_lists = (tg_completed, tg_failed)
            raise last_exc

        tg_completed.append(name)
        idx += 1

    account._tg_step_lists = (tg_completed, tg_failed)

    tx_items = account_state.get("lester_tx_hashes") or []
    if tx_items:
        formatted = ", ".join(f"{x.get('phase')}={x.get('hash')}" for x in tx_items)
        logger.success(f"[{account.address}] Lester tx list: {formatted}")


async def _maybe_rotate(
    account: Account,
    current: Proxy | None,
    pool: ProxyPool | None,
    exc: BaseException,
) -> bool:
    if current is None:
        return False

    if not (
        _is_proxy_error(exc)
        or _is_block_status(exc)
        or _is_eth_rpc_bad_tunnel_response(exc)
    ):
        return False

    if current.is_rotating:
        old = current.url
        await proxy_pool.trigger_rotation(current)
        if current.url != old:
            current.label = proxy_pool._short_label(current.url)
            if _dbw(account):
                database.update_account_proxy(
                    account.id,
                    current.url,
                    current.type,
                    current.region,
                    proxy_rotation_url=current.rotation_url,
                )
            logger.info(f"[{account.address}] ROTATING → новый session-id")
            return True
        # Для rotating без session-* URL может не меняться; попробуем
        # переключиться на другой credential из пула (если есть).
        if pool is not None:
            candidates = [
                p
                for p in pool.rotating
                if p.url != old and (not current.region or p.region == current.region)
            ]
            if not candidates:
                candidates = [p for p in pool.rotating if p.url != old]
            if candidates:
                new_p = random.choice(candidates)
                current.url = new_p.url
                current.type = new_p.type
                current.region = new_p.region
                current.label = proxy_pool._short_label(new_p.url)
                current.rotation_url = new_p.rotation_url
                if _dbw(account):
                    database.update_account_proxy(
                        account.id,
                        current.url,
                        current.type,
                        current.region,
                        proxy_rotation_url=current.rotation_url,
                    )
                logger.info(f"[{account.address}] ROTATING -> switched to {new_p.label}")
                return True

        # Даже при том же URL следующая попытка создаёт новый HttpClient/TCP-коннект.
        logger.info(f"[{account.address}] ROTATING -> new connection (same credential)")
        return True

    if pool is None:
        return False

    new_p = await pool.pick_static_alternate(current)
    if new_p is None:
        if pool is not None:
            static_list = pool.static
            n = len(static_list)
            hosts = {urlparse(p.url).hostname for p in static_list}
            if n > 0:
                logger.warning(
                    f"[{account.address}] STATIC: нет другой строки пула "
                    f"({n} записей, {len(hosts)} hostname) — при DNS/сбое шлюза "
                    f"добавьте в proxies.txt другой host или проверьте резолв "
                    f"{(urlparse(current.url).hostname or '?')!r}"
                )
        return False

    old_host = (urlparse(current.url).hostname or "").lower()
    new_host = (urlparse(new_p.url).hostname or "").lower()
    host_note = "другой host" if old_host != new_host else "тот же host, другая строка пула"

    current.url = new_p.url
    current.type = new_p.type
    current.region = new_p.region
    current.label = proxy_pool._short_label(new_p.url)
    current.rotation_url = new_p.rotation_url
    if _dbw(account):
        database.update_account_proxy(
            account.id,
            current.url,
            current.type,
            current.region,
            proxy_rotation_url=current.rotation_url,
        )
    logger.info(
        f"[{account.address}] STATIC → {current.label} ({host_note})"
    )
    return True
