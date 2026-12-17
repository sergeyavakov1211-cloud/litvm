"""
Загрузка кошельков и прокси в БД.

Функции этого модуля используются и из main.py / app.py (через меню),
и при прямом запуске:
    python add_accounts.py

Файлы:
    data/accounts.txt        — приватные ключи, по строке
    data/proxies.txt         — прокси, по строке (опционально)
    data/proxiesreserve.txt  — доп. прокси построчно (опционально, подмешиваются к основному файлу)
    data/wallets.txt         — только для пункта меню «прогон по wallets» (не пишет в БД)
    data/wallets_proxies.txt — прокси для этого режима (не смешивается с proxies.txt)

При записи в БД on-chain Liteforge 7in1 **не** вызывается (цепочка — после отработки сценария,
    см. ``ZNS_7IN1_AFTER_PIPELINE`` в ``worker``). Параметры RPC/value/middle/mint — ``ZNS_DB_IMPORT_*`` / ``zns_litforge_import_chain``.

Форматы строки в accounts.txt:
    <private_key>
    <private_key>;<proxy>

Прокси (см. proxy_pool.parse_proxy_line):
    [ROTATING] http://user-country-rs-session-abc:pass@gate.smartproxy.com:7000
    [STATIC]   http://user:pass@1.2.3.4:8080
    socks5://user:pass@5.6.7.8:1080
    9.10.11.12:3128:user:pass
    http://user:pass@host:port||https://change-proxy.example.com/api/switch   # GET смены IP
"""

from __future__ import annotations

import sys
from dataclasses import dataclass
from pathlib import Path

from eth_account import Account as EthAccount
from loguru import logger

import config
import database
import fingerprint
import proxy_pool
from proxy_pool import Proxy

ACCOUNTS_TXT = config.DATA_DIR / "accounts.txt"
PROXIES_TXT = config.DATA_DIR / "proxies.txt"
PROXIES_RESERVE_TXT = config.DATA_DIR / "proxiesreserve.txt"
# Запуск фарма без очереди из БД: только эти файлы (см. main.py пункт 4)
WALLETS_TXT = config.DATA_DIR / "wallets.txt"
WALLETS_PROXIES_TXT = config.DATA_DIR / "wallets_proxies.txt"


def load_wallets_proxy_lines() -> list[Proxy]:
    """Прокси только для режима ``wallets.txt`` (не смешиваются с ``proxies.txt``)."""
    return load_proxies_from_file(WALLETS_PROXIES_TXT)


def build_ephemeral_run_accounts_from_wallets_file() -> list[database.Account]:
    """
    Кошельки из ``data/wallets.txt`` (формат как accounts.txt: ключ или ``ключ;прокси``).
    Строки без прокси получают его из ``data/wallets_proxies.txt`` (round-robin).
    В БД ничего не пишется (``persist_to_db=False``); id отрицательные — для логов.
    """
    inputs = load_pks_from_file(WALLETS_TXT)
    if not inputs:
        return []
    proxies = load_wallets_proxy_lines()
    items = pair_pks_with_proxies(inputs, proxies, strategy="round_robin")
    out: list[database.Account] = []
    for i, item in enumerate(items):
        pk = normalize_pk(item.pk)
        addr = derive_address(pk)
        region = item.proxy.region if item.proxy else config.DEFAULT_REGION
        fp = fingerprint.generate(region)
        out.append(
            database.Account(
                id=-(i + 1),
                address=addr,
                private_key=pk,
                proxy=item.proxy.url if item.proxy else None,
                proxy_type=item.proxy.type if item.proxy else "static",
                region=region,
                fingerprint=fp,
                last_task_id=0,
                status="pending",
                proxy_rotation_url=item.proxy.rotation_url if item.proxy else None,
                persist_to_db=False,
            )
        )
    return out


# ---------------------------------------------------------------------------
# Парсинг
# ---------------------------------------------------------------------------


def normalize_pk(pk: str) -> str:
    pk = pk.strip()
    if not pk:
        raise ValueError("пустой приватный ключ")
    if not pk.startswith("0x"):
        pk = "0x" + pk
    if len(pk) != 66:
        raise ValueError(f"длина ключа {len(pk)} != 66")
    int(pk, 16)
    return pk


def derive_address(pk: str) -> str:
    return EthAccount.from_key(normalize_pk(pk)).address


# ---------------------------------------------------------------------------
# Чтение файлов
# ---------------------------------------------------------------------------


@dataclass
class AccountInput:
    pk: str
    proxy: Proxy | None = None     # уже распарсенный объект


def load_pks_from_file(path: Path) -> list[AccountInput]:
    """Читает accounts.txt. Если в строке через ';' указан прокси — парсим."""
    out: list[AccountInput] = []
    if not path.exists():
        return out
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = [p.strip() for p in line.split(";", maxsplit=1)]
        pk = parts[0]
        proxy_obj: Proxy | None = None
        if len(parts) > 1 and parts[1]:
            proxy_obj = proxy_pool.parse_proxy_line(parts[1])
            if proxy_obj is None:
                logger.warning(f"строка '{line[:30]}…': не удалось распарсить прокси")
                continue
        try:
            normalize_pk(pk)
        except ValueError as exc:
            logger.warning(f"строка '{line[:20]}…': {exc}")
            continue
        out.append(AccountInput(pk=pk, proxy=proxy_obj))
    return out


def load_proxies_from_file(path: Path) -> list[Proxy]:
    if not path.exists():
        return []
    out: list[Proxy] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        p = proxy_pool.parse_proxy_line(raw)
        if p is not None:
            out.append(p)
    return out


def load_proxies_for_import(primary: Path | None = None) -> list[Proxy]:
    """
    Читает основной файл прокси (по умолчанию proxies.txt) и при наличии —
    data/proxiesreserve.txt построчно; списки склеиваются (сначала основной, потом резерв).
    Один и тот же путь не читается дважды.
    """
    main_p = primary if primary is not None else PROXIES_TXT
    seen_resolved: set[str] = set()
    paths: list[Path] = []
    for p in (main_p, PROXIES_RESERVE_TXT):
        key = str(p.resolve())
        if key in seen_resolved:
            continue
        seen_resolved.add(key)
        paths.append(p)

    merged: list[Proxy] = []
    for p in paths:
        chunk = load_proxies_from_file(p)
        if not chunk:
            continue
        merged.extend(chunk)
        logger.info(f"прокси из {p.name}: {len(chunk)} шт.")
    return merged


def pair_pks_with_proxies(
    inputs: list[AccountInput],
    proxies: list[Proxy],
    strategy: str = "round_robin",
) -> list[AccountInput]:
    """
    Привязывает прокси к аккаунтам, у которых их ещё нет.

    Особенность для ROTATING: один и тот же rotating-прокси можно (и нужно)
    давать многим аккаунтам — у каждого будет свой sticky-session, ротация
    внутренняя. Поэтому round-robin для них работает «по кругу» нормально.

    Для STATIC — по кругу тоже, но если static-прокси меньше чем аккаунтов,
    выводится предупреждение.
    """
    if not proxies:
        return inputs

    statics_only = [p for p in proxies if not p.is_rotating]
    rotating_only = [p for p in proxies if p.is_rotating]

    no_proxy_count = sum(1 for x in inputs if x.proxy is None)
    if rotating_only:
        logger.info(f"ротейшн-пул: {len(rotating_only)} прокси")
    if statics_only and no_proxy_count > len(statics_only) and not rotating_only:
        logger.warning(
            f"static-прокси {len(statics_only)} < аккаунтов без прокси {no_proxy_count}: "
            "несколько аккаунтов будут делить один IP"
        )

    out: list[AccountInput] = []
    for i, item in enumerate(inputs):
        if item.proxy is not None:
            # Если в проке явно задан фиксированный session-id — это «pinned
            # sticky»: считаем его статическим, чтобы worker не ротировал IP.
            out.append(AccountInput(pk=item.pk, proxy=_pin_explicit_session(item.proxy)))
            continue
        if strategy == "one_to_one":
            proxy = proxies[i] if i < len(proxies) else proxies[i % len(proxies)]
        else:
            proxy = proxies[i % len(proxies)]
        # Сначала: если в URL уже есть session-XXX (пользователь зафиксировал
        # sticky) — помечаем static и НЕ трогаем id. Иначе для чистого rotating
        # шлюза без session — генерим уникальный session на аккаунт.
        proxy = _pin_explicit_session(proxy)
        if proxy.is_rotating:
            new_url = proxy_pool.rotate_session_in_url(proxy.url)
            proxy = Proxy(
                url=new_url,
                type=proxy.type,
                region=proxy.region,
                rotation_url=proxy.rotation_url,
                label=proxy.label,
            )
        out.append(AccountInput(pk=item.pk, proxy=proxy))
    return out


def _pin_explicit_session(proxy: Proxy) -> Proxy:
    """
    Если в URL уже есть явный session-XXX (пользователь сам зафиксировал),
    помечаем прокси как `static`, чтобы worker НЕ менял session-id и не
    выдавал каждый раз новый IP.

    Это нужно для challenge-flow (Vercel BotID): cookie выпускается на
    конкретный IP и теряет смысл при ротации.
    """
    if not proxy.is_rotating:
        return proxy
    if proxy_pool._SESSION_RE.search(proxy.url):
        return Proxy(
            url=proxy.url,
            type=proxy_pool.STATIC,
            region=proxy.region,
            rotation_url=proxy.rotation_url,
            label=proxy.label,
        )
    return proxy


# ---------------------------------------------------------------------------
# Запись в БД
# ---------------------------------------------------------------------------


def save_to_db(items: list[AccountInput]) -> tuple[int, int]:
    ok = 0
    err = 0
    for item in items:
        try:
            pk = normalize_pk(item.pk)
            addr = derive_address(pk)
            region = item.proxy.region if item.proxy else config.DEFAULT_REGION
            fp = fingerprint.generate(region)
            proxy_url = item.proxy.url if item.proxy else None
            proxy_type = item.proxy.type if item.proxy else "static"
            aid = database.add_account(
                private_key=pk,
                address=addr,
                proxy=proxy_url,
                fingerprint=fp,
                proxy_type=proxy_type,
                region=region,
                proxy_rotation_url=item.proxy.rotation_url if item.proxy else None,
            )
            label = item.proxy.label if item.proxy else "-"
            logger.success(
                f"+ id={aid}  {addr}  region={region or '-'}  "
                f"proxy={proxy_type}:{label}"
            )
            ok += 1
        except Exception as exc:  # noqa: BLE001
            logger.error(f"не удалось добавить '{item.pk[:10]}…': {exc}")
            err += 1
    return ok, err


# ---------------------------------------------------------------------------
# Высокоуровневые операции (используются из меню)
# ---------------------------------------------------------------------------


def import_from_files(
    accounts_path: Path = ACCOUNTS_TXT,
    proxies_path: Path = PROXIES_TXT,
    strategy: str = "round_robin",
) -> tuple[int, int]:
    database.init_db()
    inputs = load_pks_from_file(accounts_path)
    proxies = load_proxies_for_import(proxies_path)

    logger.info(f"accounts.txt: {len(inputs)} ключей")
    if proxies:
        rot = sum(1 for p in proxies if p.is_rotating)
        stt = len(proxies) - rot
        logger.info(f"прокси всего: {len(proxies)} (rotating={rot}, static={stt})")
        regions = sorted({p.region for p in proxies if p.region})
        if regions:
            logger.info(f"регионы прокси: {', '.join(regions)}")

    if not inputs:
        logger.warning(f"в {accounts_path} нет валидных ключей")
        return 0, 0

    items = pair_pks_with_proxies(inputs, proxies, strategy=strategy)
    return save_to_db(items)


def import_interactive() -> tuple[int, int]:
    database.init_db()
    print("Введите аккаунты. Пустая строка = конец.")
    print("Формат: <private_key>[;<proxy>]")
    items: list[AccountInput] = []
    while True:
        line = input("> ").strip()
        if not line:
            break
        parts = [p.strip() for p in line.split(";", maxsplit=1)]
        pk = parts[0]
        proxy_obj: Proxy | None = None
        if len(parts) > 1 and parts[1]:
            proxy_obj = proxy_pool.parse_proxy_line(parts[1])
            if proxy_obj is None:
                logger.error("неверный формат прокси")
                continue
        try:
            normalize_pk(pk)
        except ValueError as exc:
            logger.error(str(exc))
            continue
        items.append(AccountInput(pk=pk, proxy=proxy_obj))
    return save_to_db(items)


def show_all() -> None:
    rows = list(database.all_accounts_raw())
    if not rows:
        logger.info("(БД пуста)")
        return
    for r in rows:
        proxy_disp = (r["proxy"] or "-")
        if len(proxy_disp) > 60:
            proxy_disp = proxy_disp[:57] + "..."
        logger.info(
            f"id={r['id']:>3} {r['address']} "
            f"region={(r['region'] or '-'):<3} "
            f"type={r['proxy_type']:<8} "
            f"status={r['status']:<7} step={r['last_task_id']} "
            f"proxy={proxy_disp}"
        )
    logger.info(f"всего: {len(rows)}")


def _main() -> None:
    logger.remove()
    logger.add(sys.stdout, level="INFO", format="{message}")

    if ACCOUNTS_TXT.exists():
        ok, err = import_from_files()
    else:
        logger.warning(f"{ACCOUNTS_TXT} не найден — интерактивный режим")
        ok, err = import_interactive()

    print()
    logger.success(f"добавлено/обновлено: {ok}, ошибок: {err}")
    print()
    logger.info("Текущее состояние БД:")
    show_all()


if __name__ == "__main__":
    _main()
