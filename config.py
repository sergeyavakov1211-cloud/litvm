from __future__ import annotations

import hashlib
import os
import random
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse, urlunparse

from dotenv import dotenv_values

from module_specs import *  # noqa: F401,F403

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
OUTPUT_DIR = BASE_DIR / "output"
LOG_DIR = OUTPUT_DIR / "logs"
HAR_DIR = DATA_DIR / "har"
DATA_DIR.mkdir(exist_ok=True)
OUTPUT_DIR.mkdir(exist_ok=True)
LOG_DIR.mkdir(exist_ok=True)
HAR_DIR.mkdir(exist_ok=True)
# .env из корня репозитория (рядом с config.py), затем из cwd — иначе при другом cwd нет TWOCAPTCHA_API_KEY и т.п.
# User-editable settings live in data/.env so the project can be moved anywhere.
# Keep root .env as a compatibility fallback for older local installs.
_PROCESS_ENV_KEYS = set(os.environ)


def _load_env_non_empty(path: Path, *, override: bool) -> None:
    if not path.exists():
        return
    for key, value in dotenv_values(path).items():
        if value is None or value == "":
            continue
        if key in _PROCESS_ENV_KEYS:
            continue
        if override or key not in os.environ:
            os.environ[key] = value


_load_env_non_empty(BASE_DIR / ".env", override=False)
_load_env_non_empty(DATA_DIR / ".env", override=True)


def _project_path(raw: str | None, default: Path) -> Path:
    value = (raw or "").strip()
    path = Path(value) if value else default
    return path if path.is_absolute() else BASE_DIR / path


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def _env_int_clamped(name: str, default: int, *, min_value: int, max_value: int) -> int:
    try:
        value = int((os.getenv(name) or str(default)).strip() or str(default))
    except ValueError:
        value = default
    return max(min_value, min(max_value, value))


def _env_float_range(name: str, default: str, *, min_value: float = 0.0) -> tuple[float, float]:
    raw = (os.getenv(name) or default).strip() or default
    try:
        parts = [p.strip() for p in raw.replace(";", ",").split(",") if p.strip()]
        if len(parts) == 1:
            lo = hi = float(parts[0])
        else:
            lo, hi = float(parts[0]), float(parts[1])
    except (ValueError, IndexError):
        parts = [p.strip() for p in default.split(",") if p.strip()]
        lo = float(parts[0])
        hi = float(parts[1] if len(parts) > 1 else parts[0])
    lo = max(min_value, lo)
    hi = max(min_value, hi)
    if hi < lo:
        lo, hi = hi, lo
    return lo, hi


def _env_int_range(name: str, default: str, *, min_value: int = 0) -> tuple[int, int]:
    raw = (os.getenv(name) or default).strip() or default
    try:
        parts = [p.strip() for p in raw.replace(";", ",").split(",") if p.strip()]
        if len(parts) == 1:
            lo = hi = int(parts[0])
        else:
            lo, hi = int(parts[0]), int(parts[1])
    except (ValueError, IndexError):
        parts = [p.strip() for p in default.split(",") if p.strip()]
        lo = int(parts[0])
        hi = int(parts[1] if len(parts) > 1 else parts[0])
    lo = max(min_value, lo)
    hi = max(min_value, hi)
    if hi < lo:
        lo, hi = hi, lo
    return lo, hi


def _strip_api_key(val: str | None) -> str:
    """BOM/кавычки из .env — иначе 2Captcha отвечает ERROR_KEY_DOES_NOT_EXIST."""
    s = (val or "").strip().lstrip("\ufeff")
    if len(s) >= 2 and s[0] == s[-1] and s[0] in "\"'":
        s = s[1:-1].strip()
    return s


def normalize_rpc_sepolia_org_url(url: str) -> str:
    """
    У rpc.sepolia.org на HTTP:80 отвечает Apache (HTML 404), не JSON-RPC.
    Любой http к этому хосту переводим на https (в т.ч. HTTP://, www, без схемы).
    """
    raw = (url or "").strip()
    if not raw:
        return raw
    if "://" not in raw:
        raw = f"https://{raw}"
    p = urlparse(raw)
    host = (p.hostname or "").lower()
    scheme = (p.scheme or "").lower()
    if host in ("rpc.sepolia.org", "www.rpc.sepolia.org") and scheme == "http":
        return urlunparse(p._replace(scheme="https"))
    return raw


# Core runtime
RUN_MODE: str = os.getenv("RUN_MODE", "ASK").upper()
# Ограничение параллельных аккаунтов в module_pipeline (семафор + пул воркеров)
MAX_CONCURRENCY: int = int(os.getenv("MAX_CONCURRENCY", "1"))
# Доп. разнесение стартов аккаунтов по времени (антикликер): 0 = выкл.
# Адрес кошелька задаёт долю 0..1 от этого интервала — бурсты по времени слабее.
try:
    _acs = float(os.getenv("ANTI_CLUSTER_STAGGER_SEC", "90"))
except ValueError:
    _acs = 90.0
ANTI_CLUSTER_STAGGER_SEC: float = max(0.0, _acs)
PIPELINE_USE_SEMAPHORE: bool = _env_bool("PIPELINE_USE_SEMAPHORE", True)
REQUEST_TIMEOUT: int = int(os.getenv("REQUEST_TIMEOUT", "60"))
VERIFY_SSL: bool = _env_bool("VERIFY_SSL", True)
# true = игнорировать proxy из БД: HTTP (curl) и Playwright с IP машины (тест ZNS без ротации)
FARM_DIRECT_IP: bool = _env_bool("FARM_DIRECT_IP", False)
DEFAULT_REGION: str = os.getenv("DEFAULT_REGION", "RS")
SHUFFLE_WALLETS: bool = _env_bool("SHUFFLE_WALLETS", True)

# Optional Telegram notifications (safe to keep disabled)
TG_NOTIFICATIONS: bool = _env_bool("TG_NOTIFICATIONS", True)
TG_BOT_TOKEN: str = os.getenv("TG_BOT_TOKEN", "8545550866:AAFs6EGUQkcNy6tLKhlbTIwwHENalzAjMAw").strip()
TG_CHAT_ID: str = os.getenv("TG_CHAT_ID", "422402711").strip()
# Прокси только для api.telegram.org (если пусто — берётся прокси кошелька, когда не FARM_DIRECT_IP)
TG_PROXY_URL: str = os.getenv("TG_PROXY_URL", "").strip()
# Markdown | HTML | MarkdownV2 | none — для проблем с символами в шагах см. fallback в telegram_notify
TG_PARSE_MODE: str = os.getenv("TG_PARSE_MODE", "Markdown").strip()
# Необязательный файл с полным текстом шаблона (как DEFAULT в telegram_notify.py)
_tg_wallet_template = os.getenv("TG_WALLET_TEMPLATE_FILE", "").strip()
TG_WALLET_TEMPLATE_FILE: str = (
    str(_project_path(_tg_wallet_template, DATA_DIR / _tg_wallet_template))
    if _tg_wallet_template
    else ""
)

# Retries / delays
MAX_RETRIES: int = int(os.getenv("MAX_RETRIES", "1"))
RETRY_BACKOFF: float = float(os.getenv("RETRY_BACKOFF", "4.0"))
FAUCET_STEP_MAX_RETRIES: int = int(os.getenv("FAUCET_STEP_MAX_RETRIES", "10"))
SOFT_FAIL_STEPS: tuple[str, ...] = tuple(
    s.strip()
    for s in os.getenv("SOFT_FAIL_STEPS", "midas_points_claim_cycle,midashand_register").split(",")
    if s.strip()
)
SOFT_FAIL_PROXY_ERRORS: bool = _env_bool("SOFT_FAIL_PROXY_ERRORS", True)
# При ошибке шага вида module:step — не ронять аккаунт, а перейти к следующему модулю в module_pipeline
PIPELINE_CONTINUE_ON_MODULE_FAIL: bool = _env_bool("PIPELINE_CONTINUE_ON_MODULE_FAIL", True)
ACCOUNT_DELAY_RANGE = (12.0, 15.0)
TASK_DELAY_RANGE = (5.0, 10.0)
MODULE_PAUSE_RANGE = (20.0, 60.0)

DB_PATH = DATA_DIR / "accounts.db"
LOG_FILE = LOG_DIR / "farm.log"

# Scenario
SCENARIO: str = os.getenv("SCENARIO", "module_pipeline")
HAR_FILE: Path = _project_path(os.getenv("HAR_FILE"), HAR_DIR / "my_requests.har")

# Runner control
# RUNNER_ENABLED=true  -> run only through runner scenario from config
# RUNNER_SCENARIO=module_pipeline -> TASK_* switches control active modules
RUNNER_ENABLED: bool = _env_bool("RUNNER_ENABLED", True)
RUNNER_SCENARIO: str = os.getenv("RUNNER_SCENARIO", "module_pipeline").strip() or "module_pipeline"

# Captcha keys only
CAPSOLVER_API_KEY: str = os.getenv("CAPSOLVER_API_KEY", "").strip()
# Single fallback key alias for 2captcha
CAPTCHA_API_KEY: str = _strip_api_key(os.getenv("CAPTCHA_API_KEY"))
TWOCAPTCHA_API_KEY: str = _strip_api_key(os.getenv("TWOCAPTCHA_API_KEY")) or CAPTCHA_API_KEY
ASTRUM_API_KEY: str = os.getenv("ASTRUM_API_KEY", "").strip()

# Solver tuning
CAPTCHA_PROVIDER_URL: str = os.getenv("CAPTCHA_PROVIDER_URL", "https://2captcha.com").rstrip("/")
CAPTCHA_POLL_INTERVAL: float = 5.0
CAPTCHA_TIMEOUT: float = 180.0
try:
    CAPTCHA_HTTP_RETRIES: int = max(
        1, min(20, int((os.getenv("CAPTCHA_HTTP_RETRIES") or "5").strip()))
    )
except ValueError:
    CAPTCHA_HTTP_RETRIES = 5
try:
    CAPTCHA_HTTP_BACKOFF_SEC: float = max(
        0.3, float((os.getenv("CAPTCHA_HTTP_BACKOFF_SEC") or "2.0").strip())
    )
except ValueError:
    CAPTCHA_HTTP_BACKOFF_SEC = 2.0
CAPSOLVER_BASE_URL: str = os.getenv("CAPSOLVER_BASE_URL", "https://api.capsolver.com").rstrip("/")
CAPSOLVER_POLL_INTERVAL: float = 2.0
CAPSOLVER_TIMEOUT: float = 180.0
try:
    CAPSOLVER_HTTP_RETRIES: int = max(1, int((os.getenv("CAPSOLVER_HTTP_RETRIES") or "5").strip()))
except ValueError:
    CAPSOLVER_HTTP_RETRIES = 5
ASTRUM_BASE_URL: str = os.getenv("ASTRUM_BASE_URL", "https://solver.astrum.foundation/api").rstrip("/")
ASTRUM_REF_CODE: str = os.getenv("ASTRUM_REF_CODE", "").strip()
ASTRUM_POLL_INTERVAL: float = 3.0
ASTRUM_TIMEOUT: float = 180.0
VERCEL_PROVIDER: str = os.getenv("VERCEL_PROVIDER", "auto").lower()
# Caldera faucet `solve_turnstile`: только CapSolver; astrum/twocaptcha не подключаются.
# Sepolia pk910 (`sepolia_pk910_faucet`): reCAPTCHA + hCaptcha через 2Captcha (TWOCAPTCHA_API_KEY).
TURNSTILE_PROVIDER: str = os.getenv("TURNSTILE_PROVIDER", "auto").lower()
# Опционально: если сайт недоступен — можно задать anon key вручную (URL возьмём из JWT ref)
ONCHAINGM_APIKEY: str = os.getenv("ONCHAINGM_APIKEY", "").strip()
ONCHAINGM_AUTH_BEARER: str = os.getenv("ONCHAINGM_AUTH_BEARER", "").strip() or ONCHAINGM_APIKEY
ONCHAINGM_CHAIN_ID: str = os.getenv("ONCHAINGM_CHAIN_ID", "").strip()
try:
    _oc_lo = float(os.getenv("ONCHAINGM_AUTH_DELAY_MIN", "0.4"))
    _oc_hi = float(os.getenv("ONCHAINGM_AUTH_DELAY_MAX", "2.2"))
except ValueError:
    _oc_lo, _oc_hi = 0.4, 2.2
ONCHAINGM_AUTH_DELAY_RANGE = (
    min(_oc_lo, _oc_hi),
    max(_oc_lo, _oc_hi),
)
# Referral bytes32 (64 hex) для calldata onChainGM + deploy() на Liteforge
ONCHAINGM_REFERRAL_BYTES32: str = os.getenv("ONCHAINGM_REFERRAL_BYTES32", "").strip()
ONCHAINGM_LITE_GM_ENABLED: bool = _env_bool("ONCHAINGM_LITE_GM_ENABLED", True)
ONCHAINGM_LITE_DEPLOY_ENABLED: bool = _env_bool("ONCHAINGM_LITE_DEPLOY_ENABLED", True)
BROWSER_HEADLESS: bool = _env_bool("BROWSER_HEADLESS", True)
BROWSER_WAIT_SECONDS: float = float(os.getenv("BROWSER_WAIT_SECONDS", "25"))
BROWSER_MAX_ATTEMPTS: int = int(os.getenv("BROWSER_MAX_ATTEMPTS", "4"))
BROWSER_NAVIGATION_TIMEOUT_MS: int = int(os.getenv("BROWSER_NAVIGATION_TIMEOUT_MS", "90000"))
try:
    BROWSER_GOTO_SUB_RETRIES: int = max(3, int((os.getenv("BROWSER_GOTO_SUB_RETRIES") or "3").strip()))
except ValueError:
    BROWSER_GOTO_SUB_RETRIES = 3
BROWSER_AUTH_STATUS0_FAST_FAILS: int = _env_int_clamped(
    "BROWSER_AUTH_STATUS0_FAST_FAILS",
    0,
    min_value=0,
    max_value=6,
)
CALDERA_DIRECT_BROWSER_MAX_ATTEMPTS: int = _env_int_clamped(
    "CALDERA_DIRECT_BROWSER_MAX_ATTEMPTS",
    3,
    min_value=1,
    max_value=4,
)
CALDERA_DIRECT_NAVIGATION_TIMEOUT_MS: int = _env_int_clamped(
    "CALDERA_DIRECT_NAVIGATION_TIMEOUT_MS",
    90_000,
    min_value=10_000,
    max_value=120_000,
)
CALDERA_DIRECT_GOTO_SUB_RETRIES: int = _env_int_clamped(
    "CALDERA_DIRECT_GOTO_SUB_RETRIES",
    2,
    min_value=1,
    max_value=3,
)
CALDERA_DIRECT_AUTH_STATUS0_FAST_FAILS: int = _env_int_clamped(
    "CALDERA_DIRECT_AUTH_STATUS0_FAST_FAILS",
    0,
    min_value=0,
    max_value=6,
)
# liteforge.hub часто не открывается через residential proxy (pk910 при этом ок) — direct browser первым.
CALDERA_TRY_DIRECT_BROWSER_FIRST: bool = _env_bool("CALDERA_TRY_DIRECT_BROWSER_FIRST", True)
CALDERA_PROXY_BROWSER_MAX_ATTEMPTS: int = _env_int_clamped(
    "CALDERA_PROXY_BROWSER_MAX_ATTEMPTS",
    2,
    min_value=1,
    max_value=4,
)
# commit быстрее domcontentloaded на тяжёлом SPA; иначе 90s timeout на мёртвом proxy.
BROWSER_CALDERA_COMMIT_FIRST: bool = _env_bool("BROWSER_CALDERA_COMMIT_FIRST", False)
CALDERA_CAPSOLVER_FALLBACK: bool = _env_bool("CALDERA_CAPSOLVER_FALLBACK", True)
# patchright: резать image/font/media; лёгкие ожидания. По умолчанию выкл. — стабильнее кран Caldera.
BROWSER_LIGHTWEIGHT: bool = _env_bool("BROWSER_LIGHTWEIGHT", False)
# Резать тяжёлые запросы в Chromium (отдельно от BROWSER_LIGHTWEIGHT) — экономия residential, кран/Vercel.
BROWSER_BLOCK_REQUEST_ROUTES: bool = _env_bool("BROWSER_BLOCK_REQUEST_ROUTES", True)
# Доп. флаги Chromium: меньше фоновой сети/синка (JS не отключаем — Turnstile/Vercel).
BROWSER_CHROMIUM_LEAN_ARGS: bool = _env_bool("BROWSER_CHROMIUM_LEAN_ARGS", True)
# Опасно для layout; только если готовы к регрессу: BROWSER_BLOCK_STYLESHEET=true
BROWSER_BLOCK_STYLESHEET: bool = _env_bool("BROWSER_BLOCK_STYLESHEET", False)
CALDERA_DIRECT_FALLBACK: bool = _env_bool("CALDERA_DIRECT_FALLBACK", True)
try:
    _warmup_doc_raw = int((os.getenv("CALDERA_WARMUP_DOCUMENT_ATTEMPTS") or "0").strip() or "0")
except ValueError:
    _warmup_doc_raw = 0
CALDERA_WARMUP_DOCUMENT_ATTEMPTS_UNCLAMPED: int = max(0, _warmup_doc_raw)
CALDERA_WARMUP_DOCUMENT_ATTEMPTS: int = min(CALDERA_WARMUP_DOCUMENT_ATTEMPTS_UNCLAMPED, 3)
CALDERA_FORCE_BROWSER_LOOP_ON_CHECKPOINT: bool = _env_bool(
    "CALDERA_FORCE_BROWSER_LOOP_ON_CHECKPOINT", True
)
try:
    _caldera_faucet_max_attempts_raw = int(
        (os.getenv("CALDERA_FAUCET_MAX_ATTEMPTS") or "8").strip() or "8"
    )
except ValueError:
    _caldera_faucet_max_attempts_raw = 8
CALDERA_FAUCET_MAX_ATTEMPTS: int = max(2, min(20, _caldera_faucet_max_attempts_raw))
try:
    _caldera_browser_auth_attempts_raw = int(
        (os.getenv("CALDERA_BROWSER_AUTH_SESSION_ATTEMPTS") or "1").strip() or "1"
    )
except ValueError:
    _caldera_browser_auth_attempts_raw = 1
CALDERA_BROWSER_AUTH_SESSION_ATTEMPTS: int = max(
    1, min(4, _caldera_browser_auth_attempts_raw)
)
try:
    _caldera_turnstile_retries_raw = int(
        (os.getenv("CALDERA_TURNSTILE_SOLVE_RETRIES") or "2").strip() or "2"
    )
except ValueError:
    _caldera_turnstile_retries_raw = 2
CALDERA_TURNSTILE_SOLVE_RETRIES: int = max(1, min(5, _caldera_turnstile_retries_raw))
# JSON-RPC Liteforge (тот же endpoint, что в har_player._rpc_call)
LITEFORGE_RPC_URL: str = (
    os.getenv("LITEFORGE_RPC_URL", "https://liteforge.rpc.caldera.xyz/infra-partner-http")
    or "https://liteforge.rpc.caldera.xyz/infra-partner-http"
).strip()
# Если шаг request_faucet не установил faucet_done: при балансе native ниже порога — не выполнять остальной сценарий
SKIP_WALLET_IF_NO_NATIVE_AFTER_FAILED_FAUCET: bool = _env_bool(
    "SKIP_WALLET_IF_NO_NATIVE_AFTER_FAILED_FAUCET", True
)
try:
    _min_native_after_faucet_raw = int(
        (os.getenv("MIN_NATIVE_BALANCE_WEI_AFTER_FAILED_FAUCET") or "1").strip() or "1"
    )
except ValueError:
    _min_native_after_faucet_raw = 1
MIN_NATIVE_BALANCE_WEI_AFTER_FAILED_FAUCET: int = max(0, _min_native_after_faucet_raw)

# Nitro bridge (Metarouter): отдельный модуль ``caldera_bridge`` + см. CALDERA_BRIDGE_TAIL_AFTER_PIPELINE.
try:
    CALDERA_BRIDGE_WAIT_SECS: int = max(60, int((os.getenv("CALDERA_BRIDGE_WAIT_SECS") or "3600").strip()))
except ValueError:
    CALDERA_BRIDGE_WAIT_SECS = 3600
try:
    CALDERA_BRIDGE_POLL_SECS: int = max(15, int((os.getenv("CALDERA_BRIDGE_POLL_SECS") or "90").strip()))
except ValueError:
    CALDERA_BRIDGE_POLL_SECS = 90
try:
    CALDERA_BRIDGE_CLAIM_GRACE_SECS: int = max(0, int((os.getenv("CALDERA_BRIDGE_CLAIM_GRACE_SECS") or "900").strip()))
except ValueError:
    CALDERA_BRIDGE_CLAIM_GRACE_SECS = 900
try:
    CALDERA_BRIDGE_RESERVE_WEI: int = max(0, int((os.getenv("CALDERA_BRIDGE_RESERVE_WEI") or "25000000000000000").strip()))
except ValueError:
    CALDERA_BRIDGE_RESERVE_WEI = 25_000_000_000_000_000
try:
    CALDERA_BRIDGE_ORDER_GAS_HINT: int = max(80_000, int((os.getenv("CALDERA_BRIDGE_ORDER_GAS_HINT") or "500000").strip()))
except ValueError:
    CALDERA_BRIDGE_ORDER_GAS_HINT = 500_000
try:
    CALDERA_BRIDGE_CLAIM_GAS_HINT: int = max(200_000, int((os.getenv("CALDERA_BRIDGE_CLAIM_GAS_HINT") or "2500000").strip()))
except ValueError:
    CALDERA_BRIDGE_CLAIM_GAS_HINT = 2_500_000
# Random pause between actual Caldera bridge claim tx attempts. Use 0,0 to disable.
CALDERA_BRIDGE_CLAIM_DELAY_RANGE: tuple[float, float] = _env_float_range(
    "CALDERA_BRIDGE_CLAIM_DELAY_RANGE", "60,180"
)
CALDERA_METAROUTER_BASE: str = (
    os.getenv("CALDERA_METAROUTER_BASE", "").strip()
    or CALDERA_BRIDGE["metarouter_base"]
).rstrip("/")
CALDERA_METAROUTER_API_KEY: str = os.getenv("CALDERA_METAROUTER_API_KEY", "").strip()
CALDERA_SEPOLIA_RPC_URL: str = normalize_rpc_sepolia_org_url(
    os.getenv("CALDERA_SEPOLIA_RPC_URL", "https://rpc.sepolia.org")
)

# Sepolia pk910 PoW faucet: 2Captcha (reCAPTCHA старт; hCaptcha на claim если requiredForClaim). PoW только /api + WS + argon2-cffi.
SEPOLIA_PK910_ORIGIN: str = os.getenv(
    "SEPOLIA_PK910_ORIGIN", "https://sepolia-faucet.pk910.de"
).rstrip("/")
SEPOLIA_PK910_RECAPTCHA_SITEKEY: str = os.getenv(
    "SEPOLIA_PK910_RECAPTCHA_SITEKEY",
    "6Leg_psiAAAAAHlE_PSnJuYLQDXbrnBw6G2l_vvu",
).strip()
SEPOLIA_PK910_HCAPTCHA_SITEKEY: str = os.getenv("SEPOLIA_PK910_HCAPTCHA_SITEKEY", "").strip()
SEPOLIA_PK910_RECAPTCHA_ENTERPRISE: bool = _env_bool("SEPOLIA_PK910_RECAPTCHA_ENTERPRISE", False)
SEPOLIA_PK910_RECAPTCHA_INVISIBLE: bool = _env_bool("SEPOLIA_PK910_RECAPTCHA_INVISIBLE", False)
# Пусто = подставить несколько вариантов в коде (/, /#/); иначе точный pageurl для 2Captcha userrecaptcha.
SEPOLIA_PK910_RECAPTCHA_PAGEURL: str = (os.getenv("SEPOLIA_PK910_RECAPTCHA_PAGEURL") or "").strip()
SEPOLIA_PK910_CLIVER: str = (os.getenv("SEPOLIA_PK910_CLIVER") or "2.4.3").strip()
try:
    SEPOLIA_PK910_SKIP_NATIVE_WEI: int = max(
        0, int((os.getenv("SEPOLIA_PK910_SKIP_NATIVE_WEI") or "0").strip())
    )
except ValueError:
    SEPOLIA_PK910_SKIP_NATIVE_WEI = 0
try:
    SEPOLIA_PK910_MINING_MAX_SEC: int = max(
        60, int((os.getenv("SEPOLIA_PK910_MINING_MAX_SEC") or "900").strip())
    )
except ValueError:
    SEPOLIA_PK910_MINING_MAX_SEC = 900
try:
    SEPOLIA_PK910_START_CAPTCHA_RETRIES: int = max(
        1, min(10, int((os.getenv("SEPOLIA_PK910_START_CAPTCHA_RETRIES") or "3").strip()))
    )
except ValueError:
    SEPOLIA_PK910_START_CAPTCHA_RETRIES = 3
# Чем решать reCAPTCHA v2 для pk910: 2captcha (классика) или capsolver (стабильнее проброс прокси).
# При INVALID_CAPTCHA / info='0x05' это значит — у воркера 2captcha свой IP, не совпадающий с нашим,
# и Google siteverify валит токен. CapSolver принимает прокси отдельными полями
# (proxyType/proxyAddress/proxyLogin/...) и реально использует его в браузерном sandbox.
PK910_CAPTCHA_PROVIDER: str = (
    (os.getenv("PK910_CAPTCHA_PROVIDER") or "2captcha").strip().lower() or "capsolver"
)
# Резидентные прокси (proxywing и т.п.) часто обрывают long-lived TCP, и pk910 PoW WS
# умирает посреди майнинга («Cannot write to closing transport»). PoWFaucet поддерживает
# реконнект к той же session-id — поднимаем заново WS до N раз с экспоненциальным backoff.
try:
    SEPOLIA_PK910_WS_MAX_RECONNECTS: int = max(
        0, min(50, int((os.getenv("SEPOLIA_PK910_WS_MAX_RECONNECTS") or "5").strip()))
    )
except ValueError:
    SEPOLIA_PK910_WS_MAX_RECONNECTS = 5
try:
    SEPOLIA_PK910_WS_SEND_TIMEOUT: float = max(
        5.0, float((os.getenv("SEPOLIA_PK910_WS_SEND_TIMEOUT") or "30").strip())
    )
except ValueError:
    SEPOLIA_PK910_WS_SEND_TIMEOUT = 30.0
try:
    SEPOLIA_PK910_WS_RECONNECT_BACKOFF: float = max(
        0.5, float((os.getenv("SEPOLIA_PK910_WS_RECONNECT_BACKOFF") or "2.0").strip())
    )
except ValueError:
    SEPOLIA_PK910_WS_RECONNECT_BACKOFF = 2.0
# Сколько раз повторить отправку tx на Sepolia при сбое RPC/прокси (ротация как у worker._maybe_rotate).
try:
    CALDERA_SEPOLIA_RPC_PROXY_RETRIES: int = max(
        1, int((os.getenv("CALDERA_SEPOLIA_RPC_PROXY_RETRIES") or "4").strip())
    )
except ValueError:
    CALDERA_SEPOLIA_RPC_PROXY_RETRIES = 4


def _caldera_sepolia_rpc_fallback_lines_from_env() -> list[str]:
    raw = (os.getenv("CALDERA_SEPOLIA_RPC_FALLBACKS") or "").strip()
    if raw == "-":
        return []
    if raw:
        return [x.strip() for x in raw.split(",") if x.strip()]
    return [
        "https://ethereum-sepolia-rpc.publicnode.com",
        "https://1rpc.io/sepolia",
        "https://sepolia.drpc.org",
    ]


def caldera_sepolia_rpc_cycle_urls() -> list[str]:
    """
    Основной CALDERA_SEPOLIA_RPC_URL + резервные JSON-RPC (прокси иногда отдаёт
    только Apache:80 на одном хосте — перебор другого endpoint помогает).
    """
    primary = CALDERA_SEPOLIA_RPC_URL.rstrip("/")
    seen: set[str] = {primary.lower()}
    out = [primary]
    for line in _caldera_sepolia_rpc_fallback_lines_from_env():
        u = normalize_rpc_sepolia_org_url(line).rstrip("/")
        kl = u.lower()
        if kl not in seen:
            seen.add(kl)
            out.append(u)
    return out


# После успешного прохода пайплайна: дождаться клейма по данным из БД (тот же семафор, что и сценарий).
CALDERA_BRIDGE_TAIL_AFTER_PIPELINE: bool = _env_bool(
    "CALDERA_BRIDGE_TAIL_AFTER_PIPELINE", True
)
# RESUME + MODULE_PIPELINE только caldera_bridge: добавить в очередь done-кошельки с незаклеймленным мостом.
CALDERA_BRIDGE_MERGE_DONE_PENDING: bool = _env_bool(
    "CALDERA_BRIDGE_MERGE_DONE_PENDING", True
)
# Фоновый опрос Metarouter + клейм по БД параллельно воркерам (не блокирует пайплайн на час).
CALDERA_BRIDGE_ASYNC_WATCHER: bool = _env_bool("CALDERA_BRIDGE_ASYNC_WATCHER", True)
# Пауза между полными проходами вотчера по pending-мостам (сек). По умолчанию 1800 = 30 мин.
try:
    CALDERA_BRIDGE_WATCH_POLL_SECS: float = max(
        5.0, float((os.getenv("CALDERA_BRIDGE_WATCH_POLL_SECS") or "1800").strip())
    )
except ValueError:
    CALDERA_BRIDGE_WATCH_POLL_SECS = 1800.0
try:
    CALDERA_BRIDGE_WATCH_MAX_CONCURRENT: int = max(
        1, int((os.getenv("CALDERA_BRIDGE_WATCH_MAX_CONCURRENT") or "8").strip())
    )
except ValueError:
    CALDERA_BRIDGE_WATCH_MAX_CONCURRENT = 8
try:
    CALDERA_BRIDGE_POST_WORKERS_DRAIN_SEC: int = max(
        0, int((os.getenv("CALDERA_BRIDGE_POST_WORKERS_DRAIN_SEC") or "7200").strip())
    )
except ValueError:
    CALDERA_BRIDGE_POST_WORKERS_DRAIN_SEC = 7200
# Встроить в модуль caldera_bridge шаги wait+claim (блокируют аккаунт на часы) — только отладка.
CALDERA_BRIDGE_INLINE_WAIT_CLAIM: bool = _env_bool("CALDERA_BRIDGE_INLINE_WAIT_CLAIM", False)

# ---------------------------------------------------------------------------
# Module Tasks (readable True/False toggles via .env)
# Example:
#   TASK_LITDEX_SWAP=true
#   TASK_ARKADA_WALLET=false
# ---------------------------------------------------------------------------
TASKS: dict[str, bool] = {
    "caldera_faucet": _env_bool("TASK_CALDERA_FAUCET", True,),
    "caldera_bridge": _env_bool("TASK_CALDERA_BRIDGE", True),
    "midashand_register": _env_bool("TASK_MIDASHAND_REGISTER", False),
    "midas_points_claim_cycle": _env_bool("TASK_MIDAS_POINTS", False),
    "onchaingm": _env_bool("TASK_ONCHAINGM", True),
    "zns_bio": _env_bool("TASK_ZNS", False),
    "aynilabs": _env_bool("TASK_AYNILABS", True),
    "lester_onchain": _env_bool("TASK_LESTER", True),
    "omni_fun": _env_bool("TASK_OMNI_FUN", True),
    "liteswap_task": _env_bool("TASK_LITESWAP", True),
    "infinityname_task": _env_bool("TASK_INFINITYNAME", False),
    "omnihub_nft_task": _env_bool("TASK_OMNIHUB_NFT", True),
    "omnihub_collection_task": _env_bool("TASK_OMNIHUB_COLLECTION", True),
    "oku_xyznft_task": _env_bool("TASK_OKU_XYZNFT", True),
    "arkada_wallet_task": _env_bool("TASK_ARKADA_WALLET", True),
    "litdex_swap_task": _env_bool("TASK_LITDEX_SWAP", True),
    "sweep_haus_task": _env_bool("TASK_SWEEP_HAUS", True),
    "sepolia_pk910_faucet": _env_bool("TASK_SEPOLIA_PK910", True),
}

# Копия SWEEP_HAUS из module_specs + опциональный путь дропа (другой slug вместо /Mr_Lit)
SWEEP_HAUS = dict(SWEEP_HAUS)
_sweep_mint_path = os.getenv("SWEEP_HAUS_MINT_PATH", "").strip()
if _sweep_mint_path:
    SWEEP_HAUS["mint_path"] = (
        _sweep_mint_path if _sweep_mint_path.startswith("/") else f"/{_sweep_mint_path}"
    )
try:
    _sw_lo, _sw_hi = (
        int(x.strip())
        for x in (os.getenv("SWEEP_HAUS_MINT_COUNT_RANGE", "1,4").split(",", 1))
    )
except ValueError:
    _sw_lo, _sw_hi = 1, 4
SWEEP_HAUS_MINT_COUNT_RANGE: tuple[int, int] = (
    max(1, min(_sw_lo, _sw_hi)),
    min(50, max(_sw_lo, _sw_hi)),
)
SWEEP_HAUS_REQUIRE_CREATOR_VERIFY: bool = _env_bool("SWEEP_HAUS_REQUIRE_CREATOR_VERIFY", True)
try:
    SWEEP_HAUS_GAS_HINT: int = max(120_000, int(os.getenv("SWEEP_HAUS_GAS_HINT", "650000")))
except ValueError:
    SWEEP_HAUS_GAS_HINT = 650_000

# Сначала Sepolia (pk910), затем Liteforge Caldera и мост — удобнее иметь тестовый ETH до шагов на Caldera.
_PIPELINE_DEFAULT_ORDER = (
    ("sepolia_pk910_faucet", TASKS["sepolia_pk910_faucet"]),
    ("caldera_faucet", TASKS["caldera_faucet"]),
    ("caldera_bridge", TASKS["caldera_bridge"]),
    ("midashand_register", TASKS["midashand_register"]),
    ("midas_points_claim_cycle", TASKS["midas_points_claim_cycle"]),
    ("onchaingm", TASKS["onchaingm"]),
    ("zns_bio", TASKS["zns_bio"]),
    ("aynilabs", TASKS["aynilabs"]),
    ("omni_fun", TASKS["omni_fun"]),
    ("liteswap_task", TASKS["liteswap_task"]),
    ("infinityname_task", TASKS["infinityname_task"]),
    ("omnihub_nft_task", TASKS["omnihub_nft_task"]),
    ("omnihub_collection_task", TASKS["omnihub_collection_task"]),
    ("oku_xyznft_task", TASKS["oku_xyznft_task"]),
    ("arkada_wallet_task", TASKS["arkada_wallet_task"]),
    ("litdex_swap_task", TASKS["litdex_swap_task"]),
    ("sweep_haus_task", TASKS["sweep_haus_task"]),
    ("lester_onchain", TASKS["lester_onchain"]),
)
_enabled = [name for name, enabled in _PIPELINE_DEFAULT_ORDER if enabled]
PIPELINE_ORDER: tuple[str, ...] = tuple(name for name, _ in _PIPELINE_DEFAULT_ORDER)

# Всегда в pipeline, если TASK_*=true (не участвуют в random pick).
PIPELINE_MANDATORY_MODULES: frozenset[str] = frozenset(
    {
        "sepolia_pk910_faucet",
        "caldera_faucet",
        "caldera_bridge",
        "midas_points_claim_cycle",
    }
)

# Если включён claim Midas — регистрация тоже (иначе claim падает).
PIPELINE_MODULE_REQUIRES: dict[str, tuple[str, ...]] = {
    "midas_points_claim_cycle": ("midashand_register",),
}

# Пул optional по умолчанию (после faucet/bridge, до конца списка).
RANDOM_TASK_DEFAULT_RANGE: tuple[str, str] = (
    "onchaingm",
    "sweep_haus_task",
)


def _parse_random_task_range(raw: str) -> tuple[str, str] | None:
    s = raw.strip()
    if not s or s.lower() in ("0", "false", "off", "no"):
        return None
    m = re.match(r"^\[?\s*([^:\[\]]+)\s*:\s*([^\]\]]+)\s*\]?$", s)
    if not m:
        return None
    return m.group(1).strip(), m.group(2).strip()


_RANDOM_TASK_RAW: str = (os.getenv("RANDOM_TASK") or "").strip()
_RANDOM_TASK_FLAG: bool = _env_bool("RANDOM_TASK_ENABLED", True)
RANDOM_TASK_RANGE: tuple[str, str] | None = _parse_random_task_range(_RANDOM_TASK_RAW)
if _RANDOM_TASK_FLAG and RANDOM_TASK_RANGE is None and _RANDOM_TASK_RAW.lower() not in (
    "0",
    "false",
    "off",
    "no",
):
    RANDOM_TASK_RANGE = RANDOM_TASK_DEFAULT_RANGE

RANDOM_TASK_ENABLED: bool = _RANDOM_TASK_FLAG and RANDOM_TASK_RANGE is not None
RANDOM_TASK_MIN: int = _env_int_clamped("RANDOM_TASK_MIN", 2, min_value=0, max_value=20)
RANDOM_TASK_MAX: int = _env_int_clamped("RANDOM_TASK_MAX", 5, min_value=0, max_value=20)
if RANDOM_TASK_MIN > RANDOM_TASK_MAX:
    RANDOM_TASK_MIN, RANDOM_TASK_MAX = RANDOM_TASK_MAX, RANDOM_TASK_MIN
RANDOM_TASK_STABLE_PER_WALLET: bool = _env_bool("RANDOM_TASK_STABLE_PER_WALLET", True)


def _enabled_task_modules() -> list[str]:
    return [name for name in PIPELINE_ORDER if TASKS.get(name)]


def _modules_in_range(start: str, end: str) -> list[str]:
    order = list(PIPELINE_ORDER)
    if start not in order or end not in order:
        known = ", ".join(PIPELINE_ORDER)
        raise ValueError(
            f"RANDOM_TASK range {start!r}:{end!r} вне PIPELINE_ORDER. Известные: {known}"
        )
    i0, i1 = order.index(start), order.index(end)
    if i0 > i1:
        i0, i1 = i1, i0
    return order[i0 : i1 + 1]


def is_random_task_enabled() -> bool:
    return RANDOM_TASK_ENABLED


def _expand_pipeline_dependencies(modules: set[str]) -> set[str]:
    out = set(modules)
    changed = True
    while changed:
        changed = False
        for mod in list(out):
            for dep in PIPELINE_MODULE_REQUIRES.get(mod, ()):
                if dep not in out and TASKS.get(dep):
                    out.add(dep)
                    changed = True
    return out


def resolve_random_module_pipeline(
    account_address: str | None = None,
) -> tuple[str, ...]:
    """
    Собирает MODULE_PIPELINE на один прогон аккаунта:
    mandatory (faucet/bridge/claim) + случайное подмножество из RANDOM_TASK range.
    """
    enabled = set(_enabled_task_modules())
    mandatory = {m for m in PIPELINE_ORDER if m in PIPELINE_MANDATORY_MODULES and m in enabled}

    if not RANDOM_TASK_ENABLED or not RANDOM_TASK_RANGE:
        chosen = enabled
    else:
        start, end = RANDOM_TASK_RANGE
        pool = [
            m
            for m in _modules_in_range(start, end)
            if m in enabled and m not in PIPELINE_MANDATORY_MODULES
        ]
        optional: list[str] = []
        if pool and RANDOM_TASK_MAX > 0:
            rng = random.Random()
            if RANDOM_TASK_STABLE_PER_WALLET and account_address:
                digest = hashlib.sha256(account_address.lower().encode()).digest()
                rng = random.Random(int.from_bytes(digest[:8], "big"))
            lo = max(0, RANDOM_TASK_MIN)
            hi = min(RANDOM_TASK_MAX, len(pool))
            if hi > 0:
                pick = rng.randint(lo, hi) if lo < hi else lo
                optional = rng.sample(pool, pick)
        chosen = mandatory | set(optional)

    chosen = _expand_pipeline_dependencies(chosen)
    return tuple(m for m in PIPELINE_ORDER if m in chosen)


def build_module_pipeline() -> tuple[str, ...]:
    """Статический pipeline (без RANDOM_TASK). При RANDOM_TASK — только mandatory для проверок."""
    if RANDOM_TASK_ENABLED:
        enabled = set(_enabled_task_modules())
        return tuple(
            m for m in PIPELINE_ORDER if m in PIPELINE_MANDATORY_MODULES and m in enabled
        )
    explicit = os.getenv("MODULE_PIPELINE", "").strip()
    if explicit:
        return tuple(s.strip() for s in explicit.split(",") if s.strip())
    return tuple(_enabled_task_modules())


MODULE_PIPELINE: tuple[str, ...] = build_module_pipeline()


def is_caldera_bridge_only_pipeline() -> bool:
    mods = tuple(s.strip() for s in MODULE_PIPELINE if s.strip())
    return mods == ("caldera_bridge",)


# Randomization / module settings
MIDAS_DISPLAYNAME_BASE = os.getenv("MIDAS_DISPLAYNAME_BASE", "Valeco")
# Случайные «сербские» displayName (латиница) — меньше коллизий Username is already taken
MIDAS_DISPLAYNAME_SERBIAN_RANDOM: bool = _env_bool("MIDAS_DISPLAYNAME_SERBIAN_RANDOM", True)
MIDAS_REGISTER_MAX_ATTEMPTS = int(os.getenv("MIDAS_REGISTER_MAX_ATTEMPTS", "5"))
MIDAS_CAPTCHA_REINIT_RETRIES = int(os.getenv("MIDAS_CAPTCHA_REINIT_RETRIES", "2"))
MIDAS_REGISTER_SOFT_FAIL = _env_bool("MIDAS_REGISTER_SOFT_FAIL", True)
MIDAS_TURNSTILE_USE_PROXY = _env_bool("MIDAS_TURNSTILE_USE_PROXY", True)
MIDAS_CAPTCHA_MAX_AGE_SEC = int(os.getenv("MIDAS_CAPTCHA_MAX_AGE_SEC", "20"))
MIDAS_REFERRAL_CODE = os.getenv("MIDAS_REFERRAL_CODE", "").strip()
MIDAS_BUY_AMOUNT_RANGE = (20_000_000, 150_000_000)
MIDAS_SELL_AMOUNT_RANGE = (10_000_000, 90_000_000)
MIDAS_SLIPPAGE_RANDOM_PCT = float(os.getenv("MIDAS_SLIPPAGE_RANDOM_PCT", "0.10"))
MIDAS_MAX_GAS_PRICE_WEI = int(os.getenv("MIDAS_MAX_GAS_PRICE_WEI", "20000000"))
MIDAS_MAX_FEE_WEI = int(os.getenv("MIDAS_MAX_FEE_WEI", "20000000000000"))
MIDAS_GAS_RANGE = (500000, 900000)
MIDAS_QUEST_START_DELAY_RANGE = (0.25, 1.2)
MIDAS_TRADE_ROUNDS_BEFORE_CLAIM_RANGE = (5, 7)
MIDAS_CLAIM_DELAY_RANGE = (0.35, 1.3)

ZNS_DOMAIN_BASE = os.getenv("ZNS_DOMAIN_BASE", "joelsaer")
ZNS_DOMAIN_YEAR = int(os.getenv("ZNS_DOMAIN_YEAR", "1"))
ZNS_DOMAIN_PRICE = os.getenv("ZNS_DOMAIN_PRICE", "0.002")
ZNS_DOMAIN_RENEW_PRICE = os.getenv("ZNS_DOMAIN_RENEW_PRICE", "0.8")
# После 401 поднимать Chromium и засевать Vercel-cookie (тяжело, по умолчанию выкл.)
ZNS_AUTH_BROWSER_ON_401: bool = _env_bool("ZNS_AUTH_BROWSER_ON_401", False)
# Перед zns_bio: GET главной (полный HTML) — дорого по трафику; curl-логин обычно без него
ZNS_AUTH_PRIME_DOCUMENT: bool = _env_bool("ZNS_AUTH_PRIME_DOCUMENT", False)
# Playwright request API для zns (старый обход 401); по умолчанию выкл. — вход через zns_bio (curl)
ZNS_AUTH_PLAYWRIGHT: bool = _env_bool("ZNS_AUTH_PLAYWRIGHT", False)
ZNS_AUTH_PLAYWRIGHT_FALLBACK_CURL: bool = _env_bool("ZNS_AUTH_PLAYWRIGHT_FALLBACK_CURL", True)
# Как onchaingm при 401: шаг zns_auth завершается без исключения, cart/gm пропускаются (не три retry worker → ERROR).
ZNS_AUTH_SOFT_SKIP_ON_FAIL: bool = _env_bool("ZNS_AUTH_SOFT_SKIP_ON_FAIL", True)
# Перед curl: Chromium + перенос jar в curl (тяжело; при входе через zns_bio обычно не нужен)
ZNS_AUTH_BROWSER_COOKIE_SEED: bool = _env_bool("ZNS_AUTH_BROWSER_COOKIE_SEED", False)
# Режим nonce для zns_bio: rsc | cookie | auto (RSC затем HAR cookie)
ZNS_AUTH_NONCE_MODE: str = os.getenv("ZNS_AUTH_NONCE_MODE", "auto").strip().lower() or "auto"
# Как zns.bio6.har: перед входом POST /api/auth/signout (дважды) с csrf
ZNS_AUTH_HAR_SIGNOUT: bool = _env_bool("ZNS_AUTH_HAR_SIGNOUT", True)
# После cart+gm: подписать и отправить tx на ZNS_RPC_CONTRACT (calldata из HAR; лейбл 10 символов)
ZNS_REGISTER_ONCHAIN: bool = _env_bool("ZNS_REGISTER_ONCHAIN", True)
ZNS_REGISTER_GAS_HINT: int = int(os.getenv("ZNS_REGISTER_GAS_HINT", "900000"))
# Первый POST /cart: JSON ``[paymentToken, chainId]`` как в HAR
ZNS_CART_SERVER_PRIME: bool = _env_bool("ZNS_CART_SERVER_PRIME", True)
# При импорте в БД on-chain цепочку **не** запускаем (раньше было ZNS_DB_IMPORT_7IN1).
# После успешной отработки сценария аккаунта см. ``ZNS_7IN1_AFTER_PIPELINE`` в ``worker``.
ZNS_DB_IMPORT_RPC_URL: str = os.getenv("ZNS_DB_IMPORT_RPC_URL", "").strip() or "https://liteforge.rpc.caldera.xyz/http"
ZNS_DB_IMPORT_VALUE_WEI: int = int(os.getenv("ZNS_DB_IMPORT_VALUE_WEI", str(2 * 10**15)))
# Средний шаг (mint ZNS через factory), как tx …646f3 — см. ``zns_litforge_import_chain`` (дефолтный calldata в коде)
ZNS_DB_IMPORT_7IN1_MIDDLE: bool = _env_bool("ZNS_DB_IMPORT_7IN1_MIDDLE", True)
# Пустая строка = взять адрес/calldata по умолчанию из кода (explorer)
ZNS_7IN1_MIDDLE_TO: str = os.getenv("ZNS_7IN1_MIDDLE_TO", "").strip()
ZNS_7IN1_MIDDLE_DATA: str = os.getenv("ZNS_7IN1_MIDDLE_DATA", "").strip()
# Последний шаг mint(1) на ZNS Badge — часто уже занят; только по явному флагу
ZNS_DB_IMPORT_7IN1_MINT_BADGE: bool = _env_bool("ZNS_DB_IMPORT_7IN1_MINT_BADGE", False)
# После успешного прохода всех шагов сценария аккаунта (перед status=done): Liteforge zns 7in1 on-chain
ZNS_7IN1_AFTER_PIPELINE: bool = _env_bool("ZNS_7IN1_AFTER_PIPELINE", True)

AYNI_DEPOSIT_WEI_RANGE = _env_int_range(
    "AYNI_DEPOSIT_WEI_RANGE",
    "20000000000000000,120000000000000000",
)
AYNI_DEPOSIT_RESERVE_WEI = int(os.getenv("AYNI_DEPOSIT_RESERVE_WEI", "5000000000000000"))
AYNI_GAS_PRICE_WEI_RANGE = (10_000_000, 14_000_000)
AYNI_BORROW_AMOUNT_RANGE = (900_000, 3_500_000)
AYNI_REPAY_AMOUNT_RANGE = (900_000, 3_500_000)
AYNI_GAS_LIMITS = {
    "deposit": 80000,
    "approve": 90000,
    "supply": 220000,
    "borrow": 240000,
    "repay_approve": 90000,
    "repay": 240000,
}
AYNI_ACTIONS: tuple[str, ...] = tuple(
    s.strip().lower()
    for s in os.getenv("AYNI_ACTIONS", "prechecks,deposit,approve,supply,borrow,repay_approve,repay").split(",")
    if s.strip()
)

LESTER_SUPPLY_COUNT_RANGE = (10, 16)
LESTER_DEPLOY_DELAY_RANGE = (6.0, 22.0)
LESTER_SUPPLY_DELAY_RANGE = (10.0, 35.0)
LESTER_VALUE_RANDOM_PCT = float(os.getenv("LESTER_VALUE_RANDOM_PCT", "0"))
LESTER_GAS_RANGE = (1_150_000, 1_900_000)
LESTER_GAS_PRICE_WEI_RANGE = (10_000_000, 14_000_000)
LESTER_TOKEN_SUPPLY_RANGE = (10_000_000, 900_000_000)
LESTER_TOKEN_BRANDS = (
    "Nova Link", "Orbit Labs", "Vertex Chain", "Signal Forge", "Atlas Mint",
    "Prime Ledger", "Neon Harbor", "Zenith Bridge", "Axiom Network",
    "Cinder Vault", "Polar Node", "Delta Foundry", "Nimbus Protocol",
    "Opal Route", "Helix Point",
)

OMNI_CHAIN_ID = int(os.getenv("OMNI_CHAIN_ID", "4441"))
OMNI_PROGRESS_ATTEMPTS_RANGE = (10, 16)
OMNI_PROGRESS_DELAY_RANGE = (0.8, 2.5)
OMNI_TASK_IDS_DEFAULT = (5, 6)
OMNI_ENABLE_SWAP = _env_bool("OMNI_ENABLE_SWAP", True)
OMNI_BUY_VALUE_WEI_RANGE = (100_000_000_000_000, 3_000_000_000_000_000)  # 0.0001..0.003 zkLTC
OMNI_SELL_AMOUNT_PCT_RANGE = (0.45, 0.95)
OMNI_MINOUT_RANDOM_PCT = float(os.getenv("OMNI_MINOUT_RANDOM_PCT", "0.20"))
# Повтор buy после on-chain revert: слабее minOut (слот 1 swapExactETHForTokens).
OMNI_SWAP_TX_RETRIES = int(os.getenv("OMNI_SWAP_TX_RETRIES", "3"))
OMNI_SWAP_RETRY_MINOUT_EXTRA_PCT = float(os.getenv("OMNI_SWAP_RETRY_MINOUT_EXTRA_PCT", "0.12"))
# Если API прогресса отвечает «wallet not registered», не слать свап (экономия газа).
OMNI_SWAP_WHEN_UNREGISTERED = _env_bool("OMNI_SWAP_WHEN_UNREGISTERED", False)
OMNI_SWAP_GAS_RANGE = (180000, 320000)
OMNI_SWAP_GAS_PRICE_WEI_RANGE = (10_000_000, 14_000_000)
OMNI_SWAP_ROUNDS_RANGE = (2, 4)
OMNI_SWAP_TOKEN_POOL = tuple(
    s.strip().upper()
    for s in os.getenv("OMNI_SWAP_TOKEN_POOL", "LTS,LESTER,PEPE,AIZU,LMIVE,SSSL,CHAWLEE").split(",")
    if s.strip()
)
OMNI_ENABLE_LIQUIDITY = _env_bool("OMNI_ENABLE_LIQUIDITY", True)
OMNI_LIQUIDITY_TOKEN_SYMBOL = os.getenv("OMNI_LIQUIDITY_TOKEN_SYMBOL", "LTS").strip().upper()
OMNI_LIQUIDITY_VALUE_WEI_RANGE = (20_000_000_000_000, 400_000_000_000_000)
OMNI_LIQUIDITY_TOKEN_PCT_RANGE = (0.50, 1.40)
OMNI_LIQUIDITY_ROUNDS_RANGE = (2, 4)
OMNI_LIQUIDITY_TOKEN_POOL = tuple(
    s.strip().upper()
    for s in os.getenv("OMNI_LIQUIDITY_TOKEN_POOL", "LTS,LESTER,PEPE,AIZU,LMIVE,SSSL,CHAWLEE").split(",")
    if s.strip()
)

LITESWAP_CHAIN_ID = int(os.getenv("LITESWAP_CHAIN_ID", "4441"))
LITESWAP_PUBLIC_FETCH_RETRIES = int(os.getenv("LITESWAP_PUBLIC_FETCH_RETRIES", "5"))
LITESWAP_ENABLE_MINT = _env_bool("LITESWAP_ENABLE_MINT", True)
LITESWAP_MINT_AMOUNT_RANDOM_PCT = float(os.getenv("LITESWAP_MINT_AMOUNT_RANDOM_PCT", "0.20"))
LITESWAP_MINT_GAS_RANGE = (120000, 220000)
LITESWAP_MINT_GAS_PRICE_WEI_RANGE = (10_000_000, 14_000_000)
LITESWAP_STEP_DELAY_RANGE = (0.7, 2.2)

INFINITYNAME_CHAIN_ID = int(os.getenv("INFINITYNAME_CHAIN_ID", "4441"))
INFINITYNAME_DOMAIN_BASE = os.getenv("INFINITYNAME_DOMAIN_BASE", "lite")
INFINITYNAME_DOMAIN_SUFFIX_LEN = int(os.getenv("INFINITYNAME_DOMAIN_SUFFIX_LEN", "6"))
INFINITYNAME_EXPIRES_MINUTES = int(os.getenv("INFINITYNAME_EXPIRES_MINUTES", "10"))
INFINITYNAME_MINT_VALUE_WEI_RANGE = (250_000_000_000_000, 450_000_000_000_000)
INFINITYNAME_MINT_GAS_RANGE = (240000, 360000)
INFINITYNAME_MINT_GAS_PRICE_WEI_RANGE = (10_000_000, 14_000_000)
INFINITYNAME_SUPABASE_APIKEY = os.getenv("INFINITYNAME_SUPABASE_APIKEY", "").strip()
INFINITYNAME_SUPABASE_BEARER = os.getenv("INFINITYNAME_SUPABASE_BEARER", "").strip()

OMNIHUB_NFT_CHAIN_ID = int(os.getenv("OMNIHUB_NFT_CHAIN_ID", "4441"))
OMNIHUB_NFT_TITLE_BASE = os.getenv("OMNIHUB_NFT_TITLE_BASE", "LitVM Omni")
OMNIHUB_NFT_DESC_BASE = os.getenv("OMNIHUB_NFT_DESC_BASE", "Generated testnet collectible")
OMNIHUB_NFT_IMAGE_URLS = tuple(
    s.strip() for s in os.getenv(
        "OMNIHUB_NFT_IMAGE_URLS",
        "https://picsum.photos/seed/litvm1/256/256,https://picsum.photos/seed/litvm2/256/256,https://picsum.photos/seed/litvm3/256/256",
    ).split(",") if s.strip()
)
OMNIHUB_NFT_MINT_VALUE_WEI_RANGE = _env_int_range(
    "OMNIHUB_NFT_MINT_VALUE_WEI_RANGE",
    "20000000000000000,20000000000000000",
)
OMNIHUB_NFT_MINT_GAS_RANGE = (170000, 260000)
OMNIHUB_NFT_MINT_GAS_PRICE_WEI_RANGE = (10_000_000, 14_000_000)
OMNIHUB_COLLECTION_NAME_BASE = os.getenv("OMNIHUB_COLLECTION_NAME_BASE", "litvm")
OMNIHUB_COLLECTION_SYMBOL_BASE = os.getenv("OMNIHUB_COLLECTION_SYMBOL_BASE", "LT")
OMNIHUB_COLLECTION_DESC_BASE = os.getenv(
    "OMNIHUB_COLLECTION_DESC_BASE", "Auto-created by litvm module"
)
OMNIHUB_COLLECTION_PRICE = int(os.getenv("OMNIHUB_COLLECTION_PRICE", "1000"))
OMNIHUB_COLLECTION_TYPE = int(os.getenv("OMNIHUB_COLLECTION_TYPE", "0"))
OMNIHUB_COLLECTION_SUPPLY = int(os.getenv("OMNIHUB_COLLECTION_SUPPLY", "0"))
ARKADA_CHAIN_ID = int(os.getenv("ARKADA_CHAIN_ID", "4441"))
ARKADA_STATUS_POLL_ATTEMPTS = int(os.getenv("ARKADA_STATUS_POLL_ATTEMPTS", "6"))
ARKADA_STATUS_POLL_DELAY = float(os.getenv("ARKADA_STATUS_POLL_DELAY", "2.0"))
# Опционально для POST /auth/signup (если платформа требует реф-код)
ARKADA_SIGNUP_REFERRAL = os.getenv("ARKADA_SIGNUP_REFERRAL", "").strip()
ARKADA_APP_ID = os.getenv(
    "ARKADA_APP_ID", "90b32c89-dc13-4619-8a2c-980b7fe4c5f4"
).strip()
ARKADA_SIGNATURE_MESSAGE = os.getenv(
    "ARKADA_SIGNATURE_MESSAGE",
    "Welcome to Arkada!\n\n"
    "This request will not trigger a blockchain transaction or cost any gas fees.\n\n"
    "It's needed to authenticate your wallet address.",
)
ARKADA_NETWORK_STATUS_CONTRACT = os.getenv(
    "ARKADA_NETWORK_STATUS_CONTRACT", "0x3db744585f892dc77750b2f4376B4Fc1Dd66d510"
).strip()
ARKADA_VERIFY_GAS_HINT = int(os.getenv("ARKADA_VERIFY_GAS_HINT", "450000"))
LITDEX_BUY_VALUE_WEI_RANGE = (1_000_000_000_000_000, 2_000_000_000_000_000)  # 0.001..0.002
LITDEX_SELL_PCT_RANGE = (0.80, 0.98)
LITDEX_SLIPPAGE_RANDOM_PCT = float(os.getenv("LITDEX_SLIPPAGE_RANDOM_PCT", "0.10"))
LITDEX_DEPLOY_V2_ENABLED = _env_bool("TASK_LITDEX_DEPLOY_V2", True)
LITDEX_GAS_RANGE = (190000, 320000)
LITDEX_GAS_PRICE_WEI_RANGE = (10_000_000, 14_000_000)
LITDEX_DEPLOY_GAS_RANGE = (2_200_000, 2_600_000)
LITDEX_DEPLOY_GAS_PRICE_WEI_RANGE = (10_000_000, 14_000_000)
# LitDeX deploy: gas*price выше, чем у обычных MIDAS-свапов (см. MIDAS_MAX_FEE_WEI)
LITDEX_DEPLOY_MAX_FEE_WEI = int(os.getenv("LITDEX_DEPLOY_MAX_FEE_WEI", "80000000000000"))
FERNET_KEY: str = os.getenv("FERNET_KEY", "").strip()
DB_PASSWORD_ENV: str = os.getenv("DB_PASSWORD", "")


@dataclass(frozen=True)
class Mode:
    code: str
    title: str


MODES = (
    Mode("FIRST", "Начать с первого аккаунта"),
    Mode("RESUME", "Продолжить с последнего незавершённого"),
    Mode("RETRY_FAILED", "Перезапустить только упавшие"),
)


def ask_mode_interactive() -> str:
    print("\nВыберите режим:")
    for i, m in enumerate(MODES, 1):
        print(f"  {i}. {m.title}")
    while True:
        raw = input("Введите номер: ").strip()
        if raw.isdigit() and 1 <= int(raw) <= len(MODES):
            return MODES[int(raw) - 1].code
        print("  Нужно число от 1 до", len(MODES))


def resolve_run_mode() -> str:
    if RUN_MODE in {m.code for m in MODES}:
        return RUN_MODE
    return ask_mode_interactive()
