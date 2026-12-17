"""
Браузерный решатель Vercel BotID Deep Analysis на основе patchright.

patchright — это форк playwright с anti-detect патчами (CDP-stealth, Runtime.enable
без утечки, удаление navigator.webdriver, корректные client-rects, и т.д.).
Сам факт того что в браузере НЕТ JS BotID-сигналов «бот» — позволяет пройти
Vercel BotID Deep Analysis без extension'ов и капчи.

Стратегия:
  1. Запускаем headless Chromium с тем же прокси, что и у аккаунта,
     с фингерпринтом из аккаунта (UA, Accept-Language, viewport).
  2. Открываем страницу, ждём пока challenge сам решится (Vercel ставит
     cookie `_vcrcs` либо аналогичный после успешного выполнения JS).
  3. Снимаем все cookies → возвращаем словарь {name: value}.

Cookies потом передаются в curl_cffi-сессию, которая продолжает работу
быстро (без браузера) до конца сценария.

Ключевые требования:
  * patchright >= 1.49 (или playwright + ручные патчи).
  * Chromium должен быть установлен: `patchright install chromium`.

Трафик (см. config): `BROWSER_BLOCK_REQUEST_ROUTES` — image/font/ws + телеметрия; на hub всегда режем dashboard.caldera.xyz, webm/mp4, media, font+image только для liteforge.hub.
`BROWSER_CHROMIUM_LEAN_ARGS` — доп. флаги Chromium; JS не отключаем (Turnstile/Vercel).
"""

from __future__ import annotations

import asyncio
import json
import random
import time
from contextlib import asynccontextmanager
from typing import Any
from urllib.parse import urlparse

from loguru import logger

import config

_VERCEL_COOKIE_HINTS = ("_vcrcs", "vercel", "challenge", "vc_")
_BROWSER_HEAVY_TYPES = frozenset({"image", "media", "font", "websocket", "eventsource", "manifest"})
# Телеметрия / аналитика (по HAR liteforge — не нужны для крана и Vercel cookie).
_TRACKING_URL_MARKERS: tuple[str, ...] = (
    "google-analytics.com",
    "googletagmanager.com",
    "analytics.google.com",
    "facebook.net",
    "doubleclick.net",
    "hotjar.com",
    "clarity.ms",
    "sentry.io",
    "ingest.sentry",
    "browser-intake-datadog",
    "datadoghq.com",
    "fullstory.com",
    "mixpanel.com",
    "segment.io",
    "segment.com",
    "intercom.io",
    "statsigapi.net",
    "statsig.com",
    "/cdn-cgi/rum",
    "vercel-insights.com",
    "vitals.vercel-insights.com",
    "scarf.sh",
)

# Тяжёлое с dashboard + видео по *.caldera.xyz (HAR deletemedia: ascii-liquid.webm ~11MB).
_MEDIA_WASTE_URL_MARKERS: tuple[str, ...] = (
    "dashboard.caldera.xyz",  # целиком: промо, embed, видео — не нужны для hub/faucet
    "dashboard.caldera.xyz/videos/",
    "ascii-liquid.webm",
    "/videos/ascii-liquid",
)


def _traffic_routes_enabled() -> bool:
    return bool(
        getattr(config, "BROWSER_BLOCK_REQUEST_ROUTES", True)
        or getattr(config, "BROWSER_LIGHTWEIGHT", False)
    )


def _should_abort_tracking_url(url: str) -> bool:
    low = url.lower()
    if "challenges.cloudflare.com" in low:
        return False
    if "liteforge.hub.caldera.xyz" in low or "liteforge." in low and "caldera" in low:
        return False
    if "caldera.xyz" in low and "hub" in low:
        return False
    return any(m in low for m in _TRACKING_URL_MARKERS)


def _should_abort_media_waste_url(url: str) -> bool:
    """Промо/видео Caldera — не нужны для faucet/Vercel; весь dashboard.caldera.xyz режем."""
    low = url.lower()
    if any(m in low for m in _MEDIA_WASTE_URL_MARKERS):
        return True
    if "caldera.xyz" in low and (".webm" in low or ".mp4" in low):
        return True
    return False


def _is_liteforge_hub_url(url: str) -> bool:
    return "liteforge.hub.caldera.xyz" in url.lower()


def _chromium_launch_args(
    *,
    include_isolation: bool = True,
    use_system_proxy: bool = True,
    enable_images: bool = False,
) -> list[str]:
    """Базовый stealth + опционально «lean» флаги (меньше фонового трафика)."""
    disable_feats: list[str] = []
    if include_isolation:
        disable_feats.extend(["IsolateOrigins", "site-per-process"])
    lean = getattr(config, "BROWSER_CHROMIUM_LEAN_ARGS", True)
    if lean:
        disable_feats.extend(["InterestFeedContentSuggestions", "AutofillServerCommunication"])
    args: list[str] = ["--disable-blink-features=AutomationControlled"]
    if not use_system_proxy:
        args.append("--no-proxy-server")
    if disable_feats:
        args.append("--disable-features=" + ",".join(disable_feats))
    if lean:
        args.extend(
            [
                "--disable-background-networking",
                "--disable-sync",
                "--disable-translate",
                "--disable-component-extensions-with-background-pages",
                "--disable-client-side-phishing-detection",
                "--disable-breakpad",
                "--metrics-recording-only",
                "--no-first-run",
                "--disable-dev-shm-usage",
            ]
        )
        if not enable_images:
            args.append("--blink-settings=imagesEnabled=false")
    return args


async def _install_browser_traffic_routes(
    page: Any,
    *,
    liteforge_vercel_solve: bool = False,
) -> None:
    """
    При BROWSER_BLOCK_REQUEST_ROUTES — режем шрифты/картинки/телеметрию на всех сайтах.
    Всегда: весь dashboard.caldera.xyz, webm/mp4 на *.caldera.xyz, resource_type=media,
    а на liteforge.hub — ещё font/image (десятки MB woff2 + декор; куки маленькие, трафик — JS+медиа).
    """
    full = _traffic_routes_enabled()
    block_css = full and getattr(config, "BROWSER_BLOCK_STYLESHEET", False)

    async def _handler(route: Any) -> None:
        try:
            req = route.request
            rt = req.resource_type
            url = req.url
            if _should_abort_media_waste_url(url):
                await route.abort()
                return
            if rt == "media":
                await route.abort()
                return
            if (
                not liteforge_vercel_solve
                and rt == "font"
                and _is_liteforge_hub_url(url)
            ):
                await route.abort()
                return
            if (
                not liteforge_vercel_solve
                and rt == "image"
                and _is_liteforge_hub_url(url)
            ):
                await route.abort()
                return
            if not full:
                await route.continue_()
                return
            if rt in _BROWSER_HEAVY_TYPES:
                await route.abort()
                return
            if block_css and rt == "stylesheet":
                await route.abort()
                return
            if _should_abort_tracking_url(req.url):
                await route.abort()
                return
        except Exception:
            pass
        try:
            await route.continue_()
        except Exception:
            pass

    await page.route("**/*", _handler)


async def _await_hub_dom_ready(page: Any, *, timeout_ms: int) -> None:
    for state in ("domcontentloaded", "load"):
        try:
            await page.wait_for_load_state(state, timeout=timeout_ms)
            return
        except Exception:
            continue


async def _wait_after_navigation_for_botid(
    page: Any,
    wait_seconds: float,
    *,
    vercel_challenge: bool = False,
) -> None:
    """После goto: на 429 challenge ждём DOM + паузу для BotID JS."""
    if vercel_challenge:
        dom_ms = min(45_000, max(18_000, int(wait_seconds * 1000) + 12_000))
        await _await_hub_dom_ready(page, timeout_ms=dom_ms)
        await asyncio.sleep(min(10.0, max(4.0, float(wait_seconds) * 0.55)))
        return
    if getattr(config, "BROWSER_LIGHTWEIGHT", False):
        pause = min(12.0, max(3.5, float(wait_seconds) * 0.45))
        await asyncio.sleep(pause)
        return
    try:
        await page.wait_for_load_state("networkidle", timeout=int(wait_seconds * 1000))
    except Exception:
        pass


async def _safe_context_cookies(context: Any) -> list[dict[str, Any]]:
    """При SIGINT/краше Chromium cookies() бросает — не роняем весь solve."""
    try:
        return await context.cookies()
    except Exception as exc:
        msg = str(exc).lower()
        if any(x in msg for x in ("closed", "connection", "target")):
            logger.warning(f"[browser] context.cookies() skipped: {exc}")
            return []
        raise


def _parse_proxy(proxy_url: str) -> dict[str, str] | None:
    """Парсит http://user:pass@host:port в формат playwright proxy."""
    if not proxy_url:
        return None

    from urllib.parse import urlparse

    p = urlparse(proxy_url)
    if not p.hostname:
        return None

    server = f"{p.scheme}://{p.hostname}:{p.port}" if p.port else f"{p.scheme}://{p.hostname}"
    out: dict[str, str] = {"server": server}
    if p.username:
        out["username"] = p.username
    if p.password:
        out["password"] = p.password
    return out


def _hub_page_ready(page: Any, target_url: str) -> bool:
    """Документ на hub после commit/goto (не about:blank)."""
    try:
        url = (page.url or "").lower()
        host = (urlparse(target_url).hostname or "").lower()
        if not host or not url or url.startswith("about:"):
            return False
        return host in url
    except Exception:
        return False


async def _fetch_auth_session(
    page: Any,
    context: Any | None,
    auth_url: str,
) -> tuple[int, str]:
    """context.request надёжнее page.evaluate(fetch) при commit-only навигации."""
    if context is not None:
        try:
            r = await context.request.get(
                auth_url,
                headers={"accept": "application/json"},
                fail_on_status_code=False,
            )
            return int(r.status), (await r.text())[:4000]
        except Exception as exc:
            return 0, str(exc)[:4000]
    return await _page_fetch_text(
        page,
        auth_url,
        headers={"accept": "application/json"},
    )


async def _page_fetch_text(
    page: Any,
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: str | None = None,
    timeout_seconds: float | None = None,
) -> tuple[int, str]:
    if timeout_seconds is None:
        timeout_seconds = float(getattr(config, "REQUEST_TIMEOUT", 60))
    timeout_ms = max(5_000, int(float(timeout_seconds) * 1000))

    try:
        result = await asyncio.wait_for(
            page.evaluate(
                """async ({ url, method, headers, body, timeoutMs }) => {
            try {
                const controller = new AbortController();
                const timer = setTimeout(() => controller.abort(), timeoutMs);
                const init = {
                    method,
                    credentials: "include",
                    headers: headers || {},
                    signal: controller.signal
                };
                if (body !== null && body !== undefined) {
                    init.body = body;
                }
                try {
                    const r = await fetch(url, init);
                    const text = await r.text();
                    return { status: r.status, text };
                } finally {
                    clearTimeout(timer);
                }
            } catch (e) {
                return { status: 0, text: String(e) };
            }
        }""",
                {
                    "url": url,
                    "method": method,
                    "headers": headers or {},
                    "body": body,
                    "timeoutMs": timeout_ms,
                },
            ),
            timeout=float(timeout_seconds) + 5.0,
        )
    except asyncio.TimeoutError:
        return 0, f"browser fetch timeout after {float(timeout_seconds):.1f}s"
    return int(result.get("status", 0)), str(result.get("text", ""))[:4000]


async def _wait_for_auth_session(
    page: Any,
    *,
    base_url: str,
    wait_seconds: float,
    max_attempts: int,
    reload_between_attempts: bool = True,
    status0_fast_fails: int = 0,
    context: Any | None = None,
) -> tuple[bool, int, str]:
    auth_url = base_url.rstrip("/") + "/api/auth/session"
    last_status = 0
    last_text = ""
    attempts = max(1, max_attempts)
    status0_limit = max(0, int(status0_fast_fails))
    status0_seen = 0

    for attempt in range(1, attempts + 1):
        status, text = await _fetch_auth_session(page, context, auth_url)
        last_status, last_text = status, text
        if 0 < status < 400:
            return True, status, text

        logger.info(
            f"[browser] auth/session not ready: status={status}, "
            f"attempt {attempt}/{attempts}"
        )
        if status == 0 and status0_limit > 0:
            status0_seen += 1
            if status0_seen >= status0_limit:
                logger.warning(
                    f"[browser] auth/session status=0 {status0_seen}x - fast fail"
                )
                break
        else:
            status0_seen = 0
        await asyncio.sleep(max(2.0, min(wait_seconds, 8.0)))
        if reload_between_attempts:
            # Для post_json_via_browser / warmup: иначе fetch(/api/auth/session) иногда даёт status=0.
            try:
                await page.reload(wait_until="domcontentloaded", timeout=60_000)
            except Exception:
                pass
        else:
            # Без reload — только пауза, первый goto остаётся единственной навигацией на hub.
            await asyncio.sleep(max(4.0, min(wait_seconds * 0.75, 14.0)))

    return False, last_status, last_text


def _transient_navigation_error(exc: BaseException) -> bool:
    msg = str(exc).lower()
    return any(
        k in msg
        for k in (
            "err_timed_out",
            "err_name_not_resolved",
            "err_connection_reset",
            "err_connection_closed",
            "err_aborted",
            "err_empty_response",
            "err_tunnel",
            "err_proxy_connection",
            "err_address_unreachable",
            "target closed",
            "timeout",
            "net::err",
        )
    )


async def _goto_hub_reliable(
    page: Any,
    target_url: str,
    *,
    nav_timeout_ms: int,
    sub_retries: int,
    vercel_challenge_nav: bool = False,
) -> tuple[Any | None, int | None, str | None]:
    """
    Caldera hub: commit-only для Vercel challenge (429), иначе domcontentloaded.
    """
    last_exc: BaseException | None = None
    sr = max(1, int(sub_retries))
    caldera = _is_liteforge_hub_url(target_url)
    commit_first = caldera and getattr(config, "BROWSER_CALDERA_COMMIT_FIRST", True)

    def _status_from_nav(resp: Any | None) -> int | None:
        if resp is not None and resp.status:
            return int(resp.status)
        if _hub_page_ready(page, target_url):
            return 200
        return None

    if vercel_challenge_nav:
        commit_timeout = max(20_000, min(55_000, nav_timeout_ms))
        try:
            resp = await page.goto(
                target_url,
                wait_until="commit",
                timeout=commit_timeout,
            )
            st = _status_from_nav(resp)
            if st is not None:
                if st in (403, 429):
                    logger.info(
                        f"[browser] hub goto HTTP {st} (commit) — Vercel challenge, poll _vcrcs"
                    )
                else:
                    logger.info(f"[browser] hub goto HTTP {st} (commit) — poll cookies")
                return resp, st, None
        except Exception as exc:
            last_exc = exc
            if _hub_page_ready(page, target_url):
                logger.info(
                    "[browser] hub goto commit timeout, URL на месте — poll BotID"
                )
                return None, 429, None
            logger.warning(f"[browser] goto commit (vercel hub): {exc}")
        detail = str(last_exc) if last_exc is not None else "hub commit failed"
        return None, None, detail

    if commit_first:
        commit_timeout = max(15_000, min(50_000, nav_timeout_ms))
        try:
            resp = await page.goto(
                target_url,
                wait_until="commit",
                timeout=commit_timeout,
            )
            st = _status_from_nav(resp)
            if st is not None:
                return resp, st, None
        except Exception as exc:
            last_exc = exc
            logger.warning(f"[browser] goto commit ({caldera and 'caldera' or 'hub'}): {exc}")

    for sub in range(1, sr + 1):
        try:
            resp = await page.goto(
                target_url,
                wait_until="domcontentloaded",
                timeout=nav_timeout_ms,
            )
            st = _status_from_nav(resp)
            if st is not None:
                return resp, st, None
            last_exc = RuntimeError("domcontentloaded without hub document")
        except Exception as exc:
            last_exc = exc
            logger.warning(f"[browser] goto failed ({sub}/{sr}): {exc}")
            if sub < sr and _transient_navigation_error(exc):
                await asyncio.sleep(2.0 * sub + random.uniform(0, 1.2))
                continue
            break

    if not commit_first:
        commit_timeout = max(15_000, min(55_000, nav_timeout_ms // 2))
        try:
            resp = await page.goto(
                target_url,
                wait_until="commit",
                timeout=commit_timeout,
            )
            st = _status_from_nav(resp)
            if st is not None:
                return resp, st, None
        except Exception as exc:
            if last_exc is not None:
                logger.warning(f"[browser] goto commit fallback failed: {exc}")
            last_exc = last_exc or exc

    detail = str(last_exc) if last_exc is not None else "no document"
    return None, None, detail


async def solve_vercel_with_browser(
    *,
    target_url: str,
    user_agent: str,
    accept_language: str = "en-US,en;q=0.9",
    locale: str = "en-US",
    timezone_id: str = "Europe/Belgrade",
    viewport: dict[str, int] | None = None,
    proxy_url: str | None = None,
    headless: bool = True,
    wait_seconds: float = 12.0,
    max_attempts: int = 2,
) -> dict[str, str]:
    """
    Открывает Chromium через patchright, проходит Vercel BotID, возвращает
    cookies для дальнейшей работы в curl_cffi.

    Возвращает dict {cookie_name: value}. Если не удалось — пустой dict.
    """
    # Импорт делаем внутри функции, чтобы при отсутствии patchright модуль
    # всё равно импортировался (а ошибку увидим только при вызове).
    try:
        from patchright.async_api import async_playwright  # type: ignore
    except ImportError:
        logger.error(
            "patchright не установлен. "
            "Поставьте: pip install patchright && patchright install chromium"
        )
        return {}

    if viewport is None:
        viewport = {"width": 1366, "height": 768}

    proxy = _parse_proxy(proxy_url) if proxy_url else None
    if proxy_url and proxy is None:
        logger.warning(f"[browser] не разобрал proxy: {proxy_url}")

    logger.info(f"[browser] launching Chromium (headless={headless}, proxy={'yes' if proxy else 'no'})")

    cookies: dict[str, str] = {}
    last_status: int | None = None

    async with async_playwright() as pw:
        browser = await pw.chromium.launch(
            headless=headless,
            proxy=proxy,
            args=_chromium_launch_args(),
        )
        try:
            context = await browser.new_context(
                user_agent=user_agent,
                locale=locale,
                timezone_id=timezone_id,
                viewport=viewport,
                extra_http_headers={"Accept-Language": accept_language},
            )

            page = await context.new_page()
            await _install_browser_traffic_routes(page)

            nav_timeout = int(getattr(config, "BROWSER_NAVIGATION_TIMEOUT_MS", 90_000))
            sub_retry = int(getattr(config, "BROWSER_GOTO_SUB_RETRIES", 3))

            for attempt in range(1, max_attempts + 1):
                _resp, last_status, _nav_err = await _goto_hub_reliable(
                    page,
                    target_url,
                    nav_timeout_ms=nav_timeout,
                    sub_retries=sub_retry,
                )
                if last_status is None:
                    logger.warning(
                        f"[browser] attempt {attempt}/{max_attempts}: "
                        "navigation failed (timeout/DNS/proxy) — backoff and retry"
                    )
                    await asyncio.sleep(4.0 + float(attempt) * 2.0)
                    continue

                logger.info(
                    f"[browser] attempt {attempt}/{max_attempts}: navigated → status={last_status}"
                )

                # Vercel BotID решается клиентским JS асинхронно.
                # Он либо ставит cookie и редиректит, либо отдаёт страницу как обычно.
                # Дадим ему время поработать (без networkidle — на SPA тянет лишний трафик).
                await _wait_after_navigation_for_botid(page, wait_seconds)

                # Проверим, прошёл ли challenge:
                #   - URL не содержит /verify, /challenge
                #   - в куках есть подозрительное на _vcrcs
                #   - status последнего запроса = 200
                jar = await _safe_context_cookies(context)
                cookies = {c["name"]: c["value"] for c in jar}

                auth_ok, auth_status, _ = await _wait_for_auth_session(
                    page,
                    base_url=target_url,
                    wait_seconds=wait_seconds,
                    max_attempts=6,
                    reload_between_attempts=False,
                    context=context,
                )
                if auth_ok and _looks_solved(cookies, last_status):
                    logger.success(
                        f"[browser] Vercel solved on attempt {attempt}: "
                        f"{[k for k in cookies.keys() if any(h in k.lower() for h in _VERCEL_COOKIE_HINTS)]}"
                    )
                    return cookies
                logger.info(f"[browser] Vercel not solved yet: auth/session={auth_status}")

                # Без reload: даём BotID/сессии догнать тем же документом после первого goto.
                extra = max(10.0, float(wait_seconds) * 0.9)
                logger.info(
                    f"[browser] не решено, ждём ещё ~{extra:.0f}s без reload и перепроверяем cookies"
                )
                await asyncio.sleep(extra)
                await _wait_after_navigation_for_botid(page, min(18.0, wait_seconds + 6.0))
                jar = await _safe_context_cookies(context)
                cookies = {c["name"]: c["value"] for c in jar}
                auth_ok, auth_status, _ = await _wait_for_auth_session(
                    page,
                    base_url=target_url,
                    wait_seconds=wait_seconds,
                    max_attempts=4,
                    reload_between_attempts=False,
                    context=context,
                )
                if auth_ok and _looks_solved(cookies, last_status):
                    logger.success(
                        f"[browser] Vercel solved on attempt {attempt} (after extra wait): "
                        f"{[k for k in cookies.keys() if any(h in k.lower() for h in _VERCEL_COOKIE_HINTS)]}"
                    )
                    return cookies

            # Всё, попыток не осталось — отдадим что есть
            return {}
        finally:
            try:
                await browser.close()
            except Exception:
                pass


async def _poll_vercel_cookies(
    context: Any,
    *,
    wait_seconds: float,
    poll_interval: float = 3.0,
) -> dict[str, str]:
    """Ждём _vcrcs от BotID (на 429 auth/session бесполезен)."""
    deadline = time.monotonic() + max(15.0, float(wait_seconds) * 1.2)
    last: dict[str, str] = {}
    while time.monotonic() < deadline:
        jar = await _safe_context_cookies(context)
        last = {c["name"]: c["value"] for c in jar}
        if _has_vercel_cookie(last):
            return last
        await asyncio.sleep(poll_interval)
    return last


def _has_vercel_cookie(cookies: dict[str, str]) -> bool:
    return any(any(h in name.lower() for h in _VERCEL_COOKIE_HINTS) for name in cookies)


async def _context_cookie_map(context: Any) -> dict[str, str]:
    jar = await _safe_context_cookies(context)
    return {
        str(c.get("name") or ""): str(c.get("value") or "")
        for c in jar
        if c.get("name")
    }


def _auth_gate_blocks_faucet(
    auth_ok: bool, auth_status: int, cookies: dict[str, str]
) -> bool:
    """True = нельзя POST (нет _vcrcs и auth/session не готов)."""
    if auth_ok:
        return False
    if int(auth_status or 0) == 429 and _has_vercel_cookie(cookies):
        return False
    return True


def _jar_ready_for_hub(
    cookies: dict[str, str],
    status: int | None,
    *,
    auth_ok: bool,
) -> bool:
    if _has_vercel_cookie(cookies):
        return True
    return auth_ok and _looks_solved(cookies, status)


async def _reload_hub_for_botid(
    page: Any,
    target_url: str,
    *,
    nav_timeout_ms: int,
    wait_seconds: float,
    vercel_challenge: bool = False,
) -> None:
    if vercel_challenge:
        dom_timeout = max(20_000, min(50_000, nav_timeout_ms))
        try:
            await page.reload(wait_until="domcontentloaded", timeout=dom_timeout)
            await _wait_after_navigation_for_botid(
                page, wait_seconds, vercel_challenge=True
            )
            logger.info("[browser] hub reload (domcontentloaded) для BotID")
            return
        except Exception as exc:
            logger.warning(f"[browser] hub reload domcontentloaded: {exc}")
    commit_timeout = max(20_000, min(45_000, nav_timeout_ms))
    try:
        await page.reload(wait_until="commit", timeout=commit_timeout)
        await _wait_after_navigation_for_botid(page, wait_seconds)
        logger.info("[browser] hub reload (commit) для BotID")
    except Exception as exc:
        logger.warning(f"[browser] hub reload: {exc}")


def _looks_solved(cookies: dict[str, str], status: int | None) -> bool:
    """Эвристика: считаем что BotID пройден, если есть подходящая cookie
    или последний переход был 200."""
    if _has_vercel_cookie(cookies):
        return True
    if status == 200:
        return bool(cookies)
    return False


# ---------------------------------------------------------------------------
# Совместимость: возвращает cookies в формате list[dict] если нужно
# ---------------------------------------------------------------------------


async def solve_vercel_full_jar(
    *,
    target_url: str,
    user_agent: str,
    accept_language: str = "en-US,en;q=0.9",
    locale: str = "en-US",
    timezone_id: str = "Europe/Belgrade",
    viewport: dict[str, int] | None = None,
    proxy_url: str | None = None,
    headless: bool = True,
    wait_seconds: float = 12.0,
    max_attempts: int = 2,
    navigation_timeout_ms: int | None = None,
    goto_sub_retries: int | None = None,
    auth_status0_fast_fails: int | None = None,
) -> list[dict[str, Any]]:
    """То же что solve_vercel_with_browser, но возвращает полный jar
    (с domain/path/expires) — нужно если потом захотим положить cookies
    с правильным domain."""
    try:
        from patchright.async_api import async_playwright  # type: ignore
    except ImportError:
        return []

    if viewport is None:
        viewport = {"width": 1366, "height": 768}

    proxy = _parse_proxy(proxy_url) if proxy_url else None
    hub_solve = _is_liteforge_hub_url(target_url)
    async with async_playwright() as pw:
        browser = await pw.chromium.launch(
            headless=headless,
            proxy=proxy,
            args=_chromium_launch_args(
                use_system_proxy=proxy is not None,
                enable_images=hub_solve,
            ),
        )
        try:
            context = await browser.new_context(
                user_agent=user_agent,
                locale=locale,
                timezone_id=timezone_id,
                viewport=viewport,
                extra_http_headers={"Accept-Language": accept_language},
            )

            nav_timeout = int(
                navigation_timeout_ms
                if navigation_timeout_ms is not None
                else getattr(config, "BROWSER_NAVIGATION_TIMEOUT_MS", 90_000)
            )
            sub_retry = int(
                goto_sub_retries
                if goto_sub_retries is not None
                else getattr(config, "BROWSER_GOTO_SUB_RETRIES", 3)
            )
            auth_status0_limit = int(
                auth_status0_fast_fails
                if auth_status0_fast_fails is not None
                else getattr(config, "BROWSER_AUTH_STATUS0_FAST_FAILS", 0)
            )

            if hub_solve:
                logger.info(
                    "[browser] liteforge Vercel: commit + poll _vcrcs "
                    "(без опроса auth/session на 429)"
                )

            ever_navigated = False
            last_nav_error: str | None = None
            last_status: int | None = None
            for attempt in range(max_attempts):
                page = await context.new_page()
                await _install_browser_traffic_routes(
                    page, liteforge_vercel_solve=hub_solve
                )
                _resp, last_status, nav_err = await _goto_hub_reliable(
                    page,
                    target_url,
                    nav_timeout_ms=nav_timeout,
                    sub_retries=sub_retry,
                    vercel_challenge_nav=hub_solve,
                )
                if last_status is None:
                    if nav_err:
                        last_nav_error = nav_err
                    logger.warning(
                        f"[browser] outer {attempt + 1}/{max_attempts}: "
                        "goto failed — skip (no document)"
                    )
                    try:
                        await page.close()
                    except Exception:
                        pass
                    await asyncio.sleep(4.0 + float(attempt) * 2.5)
                    continue

                ever_navigated = True
                challenge = last_status in (403, 429)
                await _wait_after_navigation_for_botid(
                    page, wait_seconds, vercel_challenge=challenge
                )

                poll_extra = 25.0 if challenge else 10.0
                cookies = await _poll_vercel_cookies(
                    context, wait_seconds=wait_seconds + poll_extra
                )
                if _jar_ready_for_hub(cookies, last_status, auth_ok=False):
                    jar = await _safe_context_cookies(context)
                    logger.success(
                        f"[browser] Vercel cookie после BotID poll: {list(cookies.keys())}"
                    )
                    try:
                        await page.close()
                    except Exception:
                        pass
                    return jar

                if hub_solve and not _has_vercel_cookie(cookies):
                    await _reload_hub_for_botid(
                        page,
                        target_url,
                        nav_timeout_ms=nav_timeout,
                        wait_seconds=wait_seconds,
                        vercel_challenge=challenge,
                    )
                    cookies = await _poll_vercel_cookies(
                        context, wait_seconds=wait_seconds + poll_extra + 10.0
                    )
                    if _jar_ready_for_hub(cookies, last_status, auth_ok=False):
                        jar = await _safe_context_cookies(context)
                        logger.success(
                            f"[browser] cookie jar после reload: {list(cookies.keys())}"
                        )
                        try:
                            await page.close()
                        except Exception:
                            pass
                        return jar
                    logger.info(
                        f"[browser] outer {attempt + 1}/{max_attempts}: "
                        f"нет _vcrcs (HTTP {last_status}), следующая вкладка"
                    )
                    try:
                        await page.close()
                    except Exception:
                        pass
                    await asyncio.sleep(2.0 + float(attempt))
                    continue

                jar = await _safe_context_cookies(context)
                cookies = {c["name"]: c["value"] for c in jar}
                auth_ok, auth_status, _ = await _wait_for_auth_session(
                    page,
                    base_url=target_url,
                    wait_seconds=wait_seconds,
                    max_attempts=6,
                    reload_between_attempts=False,
                    status0_fast_fails=auth_status0_limit,
                    context=context,
                )
                if _jar_ready_for_hub(cookies, last_status, auth_ok=auth_ok):
                    try:
                        await page.close()
                    except Exception:
                        pass
                    return jar
                logger.info(
                    f"[browser] полный cookie jar еще не готов: auth/session={auth_status}"
                )
                try:
                    await page.close()
                except Exception:
                    pass

            if not ever_navigated:
                raise RuntimeError(
                    "Vercel browser hub unreachable (all navigation attempts failed): "
                    f"{last_nav_error or 'no document / timeout'}"
                )
            jar = await _safe_context_cookies(context)
            cookies = {c["name"]: c["value"] for c in jar}
            if _jar_ready_for_hub(cookies, last_status, auth_ok=False):
                return jar
            return []
        finally:
            try:
                await browser.close()
            except Exception:
                pass


def _normalize_cookie_jar_for_context(
    cookies: list[dict[str, Any]],
    *,
    host: str,
) -> list[dict[str, Any]]:
    """
    Приводит cookies из context.cookies() к формату context.add_cookies().
    Отбрасывает неполные записи, которые Playwright не примет.
    """
    out: list[dict[str, Any]] = []
    for c in cookies:
        name = c.get("name")
        value = c.get("value")
        if not isinstance(name, str) or not name:
            continue
        if not isinstance(value, str):
            continue

        dom = (c.get("domain") or "").strip()
        path = (c.get("path") or "/").strip() or "/"
        # Playwright требует domain+path или url. Для host-cookies домен может быть пустым.
        if not dom:
            dom = host

        item: dict[str, Any] = {
            "name": name,
            "value": value,
            "domain": dom,
            "path": path,
        }

        for key in ("httpOnly", "secure"):
            v = c.get(key)
            if isinstance(v, bool):
                item[key] = v

        same_site = c.get("sameSite")
        if isinstance(same_site, str):
            s = same_site.capitalize()
            if s in ("Lax", "Strict", "None"):
                item["sameSite"] = s

        expires = c.get("expires")
        if isinstance(expires, (int, float)) and expires > 0:
            item["expires"] = expires

        out.append(item)
    return out


async def check_auth_session_via_browser(
    *,
    base_url: str,
    user_agent: str,
    accept_language: str = "en-US,en;q=0.9",
    locale: str = "en-US",
    timezone_id: str = "Europe/Belgrade",
    viewport: dict[str, int] | None = None,
    proxy_url: str | None = None,
    cookie_jar: list[dict[str, Any]] | None = None,
    headless: bool = True,
) -> tuple[int, str, list[dict[str, Any]]]:
    """
    Проверяет /api/auth/session в реальном браузере.
    Возвращает (status, text, updated_cookie_jar).
    """
    try:
        from patchright.async_api import async_playwright  # type: ignore
    except ImportError:
        return 0, "patchright not installed", []

    if viewport is None:
        viewport = {"width": 1366, "height": 768}

    from urllib.parse import urlparse

    base = base_url.rstrip("/")
    host = urlparse(base).hostname or "liteforge.hub.caldera.xyz"
    target = base + "/api/auth/session"
    proxy = _parse_proxy(proxy_url) if proxy_url else None

    async with async_playwright() as pw:
        browser = await pw.chromium.launch(
            headless=headless,
            proxy=proxy,
            args=_chromium_launch_args(),
        )
        try:
            context = await browser.new_context(
                user_agent=user_agent,
                locale=locale,
                timezone_id=timezone_id,
                viewport=viewport,
                extra_http_headers={"Accept-Language": accept_language},
            )

            if cookie_jar:
                prepared = _normalize_cookie_jar_for_context(cookie_jar, host=host)
                if prepared:
                    try:
                        await context.add_cookies(prepared)
                    except Exception as exc:
                        logger.warning(f"[browser] add_cookies skipped: {exc}")

            page = await context.new_page()
            await _install_browser_traffic_routes(page)
            try:
                await page.goto(base + "/", wait_until="domcontentloaded", timeout=60_000)
            except Exception:
                # Даже если навигация не идеальна, fetch может всё равно пройти.
                pass

            result = await page.evaluate(
                """async (url) => {
                    try {
                        const r = await fetch(url, {
                            method: "GET",
                            credentials: "include",
                            headers: { "accept": "application/json" }
                        });
                        const text = await r.text();
                        return { status: r.status, text };
                    } catch (e) {
                        return { status: 0, text: String(e) };
                    }
                }""",
                target,
            )
            status = int(result.get("status", 0))
            text = str(result.get("text", ""))[:1000]
            jar = await _safe_context_cookies(context)
            return status, text, jar
        finally:
            try:
                await browser.close()
            except Exception:
                pass


async def post_json_via_browser(
    *,
    base_url: str,
    endpoint_url: str,
    payload: Any,
    user_agent: str,
    accept_language: str = "en-US,en;q=0.9",
    locale: str = "en-US",
    timezone_id: str = "Europe/Belgrade",
    viewport: dict[str, int] | None = None,
    proxy_url: str | None = None,
    cookie_jar: list[dict[str, Any]] | None = None,
    headless: bool = True,
    wait_seconds: float = 12.0,
    max_attempts: int = 2,
    request_headers: dict[str, str] | None = None,
    auth_max_attempts: int | None = None,
) -> tuple[int, str, list[dict[str, Any]]]:
    """POST JSON from a real browser context after Vercel auth/session is usable."""
    try:
        from patchright.async_api import async_playwright  # type: ignore
    except ImportError:
        return 0, "patchright not installed", []

    if viewport is None:
        viewport = {"width": 1366, "height": 768}

    from urllib.parse import urlparse

    base = base_url.rstrip("/")
    host = urlparse(base).hostname or "liteforge.hub.caldera.xyz"
    proxy = _parse_proxy(proxy_url) if proxy_url else None

    async with async_playwright() as pw:
        browser = await pw.chromium.launch(
            headless=headless,
            proxy=proxy,
            args=_chromium_launch_args(),
        )
        try:
            context = await browser.new_context(
                user_agent=user_agent,
                locale=locale,
                timezone_id=timezone_id,
                viewport=viewport,
                extra_http_headers={"Accept-Language": accept_language},
            )
            if cookie_jar:
                prepared = _normalize_cookie_jar_for_context(cookie_jar, host=host)
                if prepared:
                    try:
                        await context.add_cookies(prepared)
                    except Exception as exc:
                        logger.warning(f"[browser] add_cookies skipped: {exc}")

            page = await context.new_page()
            await _install_browser_traffic_routes(page)
            try:
                # commit экономит трафик, но ломает in-page fetch к /api/* (status=0) на Caldera.
                await page.goto(base + "/", wait_until="domcontentloaded", timeout=60_000)
                if getattr(config, "BROWSER_LIGHTWEIGHT", False):
                    await asyncio.sleep(min(5.0, max(2.5, wait_seconds * 0.35)))
                else:
                    await page.wait_for_load_state("networkidle", timeout=int(wait_seconds * 1000))
            except Exception:
                pass

            if auth_max_attempts is None:
                auth_tries = max(1, min(6, int(max_attempts)))
            else:
                auth_tries = max(1, min(6, int(auth_max_attempts)))

            auth_ok, auth_status, auth_text = await _wait_for_auth_session(
                page,
                base_url=base,
                wait_seconds=wait_seconds,
                max_attempts=auth_tries,
                context=context,
            )
            cookie_map = await _context_cookie_map(context)
            if _auth_gate_blocks_faucet(auth_ok, int(auth_status or 0), cookie_map):
                jar = await _safe_context_cookies(context)
                return auth_status or 429, auth_text or "browser auth/session blocked", jar
            if not auth_ok:
                logger.info(
                    "[browser] auth/session 429 с _vcrcs — POST без ожидания session"
                )

            logger.info(f"[browser] POST JSON via page fetch -> {endpoint_url}")
            status, text = await _page_fetch_text(
                page,
                endpoint_url,
                method="POST",
                headers={
                    "accept": "*/*",
                    "content-type": "application/json",
                    "origin": base,
                    "referer": base + "/",
                    **(request_headers or {}),
                },
                body=json.dumps(payload, separators=(",", ":")),
            )
            jar = await _safe_context_cookies(context)
            return status, text, jar
        finally:
            try:
                await browser.close()
            except Exception:
                pass


@asynccontextmanager
async def caldera_hub_page_session(
    *,
    base_url: str,
    user_agent: str,
    accept_language: str = "en-US,en;q=0.9",
    locale: str = "en-US",
    timezone_id: str = "Europe/Belgrade",
    viewport: dict[str, int] | None = None,
    proxy_url: str | None = None,
    cookie_jar: list[dict[str, Any]] | None = None,
    headless: bool = True,
    wait_seconds: float = 12.0,
):
    """
    Один Chromium: один goto на hub, дальше только fetch POST / session — без reload.
    Для ручного сценария крана (2–10 попыток с новым Turnstile, та же вкладка).
    """
    try:
        from patchright.async_api import async_playwright  # type: ignore
    except ImportError:
        from playwright.async_api import async_playwright  # type: ignore

    if viewport is None:
        viewport = {"width": 1366, "height": 768}

    from urllib.parse import urlparse

    base = base_url.rstrip("/")
    host = urlparse(base).hostname or "liteforge.hub.caldera.xyz"
    proxy = _parse_proxy(proxy_url) if proxy_url else None

    async with async_playwright() as pw:
        browser = await pw.chromium.launch(
            headless=headless,
            proxy=proxy,
            args=_chromium_launch_args(),
        )
        try:
            context = await browser.new_context(
                user_agent=user_agent,
                locale=locale,
                timezone_id=timezone_id,
                viewport=viewport,
                extra_http_headers={"Accept-Language": accept_language},
            )
            if cookie_jar:
                prepared = _normalize_cookie_jar_for_context(cookie_jar, host=host)
                if prepared:
                    try:
                        await context.add_cookies(prepared)
                    except Exception as exc:
                        logger.warning(f"[browser] add_cookies skipped: {exc}")

            page = await context.new_page()
            await _install_browser_traffic_routes(page)
            nav_ms = int(getattr(config, "BROWSER_NAVIGATION_TIMEOUT_MS", 90_000))
            sub_retry = int(getattr(config, "BROWSER_GOTO_SUB_RETRIES", 3))
            _resp, _st, _err = await _goto_hub_reliable(
                page,
                base + "/",
                nav_timeout_ms=nav_ms,
                sub_retries=sub_retry,
            )
            if _st is not None:
                await _wait_after_navigation_for_botid(page, wait_seconds)

            yield page, context, browser
        finally:
            try:
                await browser.close()
            except Exception:
                pass


async def post_faucet_json_on_loaded_page(
    page: Any,
    context: Any,
    *,
    base_url: str,
    endpoint_url: str,
    payload: Any,
    wait_seconds: float,
    request_headers: dict[str, str] | None = None,
    check_auth: bool = True,
    auth_max_attempts: int | None = None,
    require_auth_session: bool = True,
) -> tuple[int, str, list[dict[str, Any]]]:
    """POST faucet с уже загруженной страницы hub — без goto и без reload."""
    base = base_url.rstrip("/")
    if check_auth and require_auth_session:
        if auth_max_attempts is None:
            tries = max(
                1,
                min(4, int(getattr(config, "CALDERA_BROWSER_AUTH_SESSION_ATTEMPTS", 1))),
            )
        else:
            tries = max(1, min(4, int(auth_max_attempts)))

        auth_ok, auth_status, auth_text = await _wait_for_auth_session(
            page,
            base_url=base_url,
            wait_seconds=wait_seconds,
            max_attempts=tries,
            reload_between_attempts=False,
            context=context,
        )
        cookie_map = await _context_cookie_map(context)
        if _auth_gate_blocks_faucet(auth_ok, int(auth_status or 0), cookie_map):
            jar = await _safe_context_cookies(context)
            return int(auth_status or 0), auth_text or "browser auth/session blocked", jar
        if not auth_ok:
            logger.info(
                "[browser] auth/session 429 с _vcrcs — POST faucet (Turnstile уже в body)"
            )
    elif check_auth and not require_auth_session:
        logger.info(
            "[browser] faucet POST: пропуск auth/session (soft 429 / _vcrcs в jar)"
        )

    logger.info(f"[browser] faucet POST via loaded page -> {endpoint_url}")
    status, text = await _page_fetch_text(
        page,
        endpoint_url,
        method="POST",
        headers={
            "accept": "*/*",
            "content-type": "application/json",
            "origin": base,
            "referer": base + "/",
            **(request_headers or {}),
        },
        body=json.dumps(payload, separators=(",", ":")),
    )
    jar = await _safe_context_cookies(context)
    return status, text, jar


def _zns_playwright_csrf_nonce_from_cookies(cookies: list[dict[str, Any]]) -> tuple[str, str] | None:
    """Читает token|nonce из __Secure-next-auth.csrf-token."""
    from urllib.parse import unquote

    for c in cookies:
        name = (c.get("name") or "").lower()
        if "csrf-token" not in name or "next-auth" not in name:
            continue
        raw = c.get("value") or ""
        dec = unquote(raw)
        parts = dec.split("|", 1)
        if len(parts) == 2 and parts[0].strip() and parts[1].strip():
            return parts[0].strip(), parts[1].strip()
    return None


def _zns_signin_plaintext(address: str, nonce: str, chain_id: int) -> str:
    return (
        "Sign in to zns.bio\n\n"
        f"Wallet: {address}\n"
        f"Chain ID: {chain_id}\n"
        f"Nonce: {nonce}\n\n"
        "This signature will be used to authenticate you on our platform."
    )


async def zns_bio_wallet_credentials_login(
    *,
    origin: str,
    private_key: str,
    chain_id: int = 1,
    user_agent: str,
    accept_language: str = "en-US,en;q=0.9",
    locale: str = "en-US",
    timezone_id: str = "Europe/Belgrade",
    viewport: dict[str, int] | None = None,
    proxy_url: str | None = None,
    headless: bool = True,
    wait_seconds: float = 22.0,
    har_signout: bool = True,
) -> tuple[bool, str]:
    """
    Полный вход NextAuth credentials через Playwright APIRequest + cookie страницы.
    Подпись — eth_account в Python; POST — context.request (как браузер, без curl 401).
    har_signout: как zns.bio6.har — сначала GET csrf, затем POST /api/auth/signout ×2, потом providers→csrf.
    """
    try:
        from eth_account import Account as EthAccount
        from eth_account.messages import encode_defunct
        from eth_utils import to_checksum_address
    except ImportError as exc:
        return False, f"eth_account missing: {exc}"

    try:
        from patchright.async_api import async_playwright  # type: ignore
    except ImportError:
        return False, "patchright not installed"

    base = origin.rstrip("/")
    referer = base + "/"
    addr = to_checksum_address(EthAccount.from_key(private_key).address)

    if viewport is None:
        viewport = {"width": 1366, "height": 768}

    proxy = _parse_proxy(proxy_url) if proxy_url else None

    async with async_playwright() as pw:
        browser = await pw.chromium.launch(
            headless=headless,
            proxy=proxy,
            args=_chromium_launch_args(),
        )
        try:
            context = await browser.new_context(
                user_agent=user_agent,
                locale=locale,
                timezone_id=timezone_id,
                viewport=viewport,
                extra_http_headers={"Accept-Language": accept_language},
            )
            page = await context.new_page()
            await _install_browser_traffic_routes(page)
            try:
                await page.goto(referer, wait_until="domcontentloaded", timeout=60_000)
            except Exception as exc:
                logger.warning(f"[zns browser auth] goto: {exc}")
            await _wait_after_navigation_for_botid(page, wait_seconds)

            req = context.request
            h_api = {"Referer": referer, "Accept": "*/*"}
            h_post = {"Origin": base, "Referer": referer, "Accept": "*/*"}

            if har_signout:
                r_pre = await req.get(
                    f"{base}/api/auth/csrf", headers=h_api, fail_on_status_code=False
                )
                t_pre = await r_pre.text()
                if r_pre.status >= 400:
                    return False, f"csrf (pre-signout) HTTP {r_pre.status}: {t_pre[:400]}"
                try:
                    csrf_pre = (json.loads(t_pre) or {}).get("csrfToken")
                except json.JSONDecodeError:
                    return False, f"csrf pre-signout not json: {t_pre[:300]}"
                if not csrf_pre:
                    return False, "csrfToken missing before signout"
                sign_form = {
                    "csrfToken": csrf_pre,
                    "callbackUrl": referer,
                    "json": "true",
                }
                for _ in range(2):
                    await req.post(
                        f"{base}/api/auth/signout",
                        form=sign_form,
                        headers=h_post,
                        fail_on_status_code=False,
                    )

            r0 = await req.get(f"{base}/api/auth/providers", headers=h_api, fail_on_status_code=False)
            if r0.status >= 400:
                return False, f"providers HTTP {r0.status}: {(await r0.text())[:400]}"

            r1 = await req.get(f"{base}/api/auth/csrf", headers=h_api, fail_on_status_code=False)
            t1 = await r1.text()
            if r1.status >= 400:
                return False, f"csrf HTTP {r1.status}: {t1[:400]}"
            try:
                csrf_json = (json.loads(t1) or {}).get("csrfToken")
            except json.JSONDecodeError:
                return False, f"csrf not json: {t1[:300]}"
            if not csrf_json:
                return False, "csrfToken missing in /api/auth/csrf"

            jar = await context.cookies()
            parsed = _zns_playwright_csrf_nonce_from_cookies(jar)
            if not parsed:
                return False, "next-auth csrf cookie not found after GET csrf"
            cookie_csrf, nonce = parsed
            if cookie_csrf != csrf_json:
                logger.warning(
                    "[zns browser auth] csrf JSON vs cookie mismatch — форма использует JSON token"
                )

            msg_body = _zns_signin_plaintext(addr, nonce, chain_id)
            eth_msg = encode_defunct(text=msg_body)
            signed = EthAccount.sign_message(eth_msg, private_key=private_key)
            recovered = EthAccount.recover_message(eth_msg, signature=signed.signature)
            if to_checksum_address(recovered).lower() != addr.lower():
                return False, f"recover_message {recovered} != {addr}"

            sig = signed.signature.hex()
            if not sig.startswith("0x"):
                sig = "0x" + sig

            form = {
                "message": msg_body,
                "signature": sig,
                "address": addr,
                "redirect": "false",
                "csrfToken": csrf_json,
                "callbackUrl": referer,
                "json": "true",
            }
            r2 = await req.post(
                f"{base}/api/auth/callback/credentials",
                form=form,
                headers={
                    "Origin": base,
                    "Referer": referer,
                    "Accept": "*/*",
                },
                fail_on_status_code=False,
            )
            t2 = await r2.text()
            if r2.status >= 400:
                return False, f"credentials HTTP {r2.status}: {t2[:500]}"

            r3 = await req.get(
                f"{base}/api/auth/session",
                headers=h_api,
                fail_on_status_code=False,
            )
            t3 = await r3.text()
            if r3.status >= 400:
                return False, f"session HTTP {r3.status}: {t3[:400]}"
            return True, t3
        finally:
            try:
                await browser.close()
            except Exception:
                pass
