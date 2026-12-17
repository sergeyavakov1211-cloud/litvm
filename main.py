"""
Точка входа. Простое меню из 3 действий.

  python main.py     # или python app.py

Главное меню:
  1. Создать базу данных (импорт прокси + кошельков из файлов)
  2. Запустить отработку (с самого начала)
  3. Запустить с последнего таска (RESUME)
  4. Прогон по data/wallets.txt + wallets_proxies.txt (без очереди из БД)
  0. Выход
"""

from __future__ import annotations

import asyncio
import random
import shutil
import signal
import sys
import warnings
from pathlib import Path

from loguru import logger

import add_accounts
import config
import crypto
import database
import proxy_pool
from astrum import AstrumSolver
from har_player import get_steps, run_caldera_bridge_async_watcher_loop
from worker import run_account


# ---------------------------------------------------------------------------
# Логирование
# ---------------------------------------------------------------------------


def setup_logger() -> None:
    logger.remove()
    # diagnose=False / backtrace=False — ВАЖНО для безопасности:
    # иначе loguru печатает значения локальных переменных в трейсбеке,
    # включая clientKey/private_key/пароли. Это leakage в logs/farm.log.
    logger.add(
        sys.stdout,
        level="INFO",
        format="<green>{time:HH:mm:ss}</green> | <level>{level: <8}</level> | {message}",
        colorize=True,
        backtrace=False,
        diagnose=False,
    )
    logger.add(
        config.LOG_FILE,
        level="DEBUG",
        rotation="20 MB",
        retention=10,
        encoding="utf-8",
        backtrace=False,
        diagnose=False,
    )


def print_stats(prefix: str = "") -> None:
    s = database.stats()
    logger.info(
        f"{prefix}total={s['total']} pending={s['pending']} "
        f"done={s['done']} error={s['error']}"
    )


# ---------------------------------------------------------------------------
# Меню
# ---------------------------------------------------------------------------

MENU = """
=======================================
  Testnet Farm
=======================================
  1. Создать базу данных (загрузить кошельки + прокси)
  2. Запустить отработку  (с самого начала)
  3. Запустить с последнего таска  (продолжить)
  4. Прогон по data/wallets.txt (не из БД; прогресс не пишется в SQLite)
  0. Выход
"""


def ask_menu() -> str:
    print(MENU)
    scenario = _effective_scenario()
    print(f"  Active scenario: {scenario}")
    if config.RUNNER_ENABLED and scenario != config.SCENARIO:
        print(f"  Runner override: SCENARIO={config.SCENARIO} -> {scenario}")
    if scenario == "from_file":
        print(f"  HAR file: {config.HAR_FILE}")
    else:
        print("  HAR: not used")
    try:
        return input("> ").strip()
    except (EOFError, KeyboardInterrupt):
        return "0"


# ---------------------------------------------------------------------------
# Пункт 1 — создание БД
# ---------------------------------------------------------------------------
#
# Что делаем:
#   а) если data/accounts.txt нет — копируем из .example и просим заполнить
#   б) если data/proxies.txt нет — копируем из .example
#   в) дополнительно подхватываем data/Untitled и data/proxies (если есть)
#   г) импортируем всё в БД
# Если accounts.txt пустой/нет — предложим интерактивный ввод.


def _ensure_template(target: Path, example: Path) -> bool:
    """Если target нет, но есть .example — копирует. Возвращает True если файл
    был создан (значит юзеру надо его заполнить и нажать 1 ещё раз)."""
    if target.exists():
        return False
    if example.exists():
        shutil.copyfile(example, target)
        logger.warning(f"Создан пустой шаблон {target}. Заполните его и запустите пункт 1 ещё раз.")
        return True
    target.touch()
    logger.warning(f"Создан пустой файл {target}. Заполните его.")
    return True


def _gather_extra_proxies() -> list:
    """Подхватывает прокси из дополнительных файлов в data/."""
    extras: list = []
    for name in ("Untitled", "proxies", "proxy.txt", "Untitled.txt"):
        p = config.DATA_DIR / name
        if p.exists() and p.is_file():
            try:
                lines = p.read_text(encoding="utf-8").splitlines()
            except UnicodeDecodeError:
                continue
            for raw in lines:
                pp = proxy_pool.parse_proxy_line(raw)
                if pp is not None:
                    extras.append(pp)
            if extras:
                logger.info(f"подхвачено из {p.name}: {len(extras)} прокси")
    return extras


def action_create_db() -> None:
    accounts_txt = add_accounts.ACCOUNTS_TXT
    proxies_txt = add_accounts.PROXIES_TXT
    accounts_example = Path(str(accounts_txt) + ".example")
    proxies_example = Path(str(proxies_txt) + ".example")

    created_accounts = _ensure_template(accounts_txt, accounts_example)
    _ensure_template(proxies_txt, proxies_example)

    if created_accounts:
        # Только что создали шаблон — пускай юзер заполнит и нажмёт 1 заново.
        # Чтобы не тратить шаги, предложим интерактивный ввод как альтернативу.
        ans = input(
            f"Открыть {accounts_txt} в редакторе и потом нажать 1 ещё раз?\n"
            f"  y — выйти и открыть файл руками\n"
            f"  n — ввести аккаунты прямо сейчас в консоль\n"
            f"[y/N]: "
        ).strip().lower()
        if ans != "n":
            logger.info(f"откройте {accounts_txt}, заполните и снова выберите пункт 1")
            return
        ok, err = add_accounts.import_interactive()
        logger.success(f"добавлено/обновлено: {ok}, ошибок: {err}")
        print_stats("DB: ")
        return

    # Файл аккаунтов есть — нормальный импорт из файлов.
    inputs = add_accounts.load_pks_from_file(accounts_txt)
    if not inputs:
        logger.error(f"в {accounts_txt} не найдено валидных приватных ключей")
        ans = input("ввести аккаунты в консоль сейчас? [y/N]: ").strip().lower()
        if ans == "y":
            ok, err = add_accounts.import_interactive()
            logger.success(f"добавлено/обновлено: {ok}, ошибок: {err}")
            print_stats("DB: ")
        return

    proxies_main = add_accounts.load_proxies_for_import(proxies_txt)
    proxies_extra = _gather_extra_proxies()
    proxies = proxies_main + proxies_extra

    logger.info(f"accounts.txt: {len(inputs)} ключей")
    if proxies:
        rot = sum(1 for p in proxies if p.is_rotating)
        stt = len(proxies) - rot
        logger.info(f"прокси: {len(proxies)} (rotating={rot}, static={stt})")
        regions = sorted({p.region for p in proxies if p.region})
        if regions:
            logger.info(f"регионы прокси: {', '.join(regions)}")
    else:
        logger.warning("прокси не найдены — аккаунты пойдут с прямого IP")

    items = add_accounts.pair_pks_with_proxies(inputs, proxies, strategy="round_robin")
    ok, err = add_accounts.save_to_db(items)

    print()
    logger.success(f"добавлено/обновлено: {ok}, ошибок: {err}")
    print_stats("DB: ")
    print()
    add_accounts.show_all()


# ---------------------------------------------------------------------------
# Запуск фарма
# ---------------------------------------------------------------------------


async def _preflight_astrum() -> bool:
    """Проверяет валидность ASTRUM_API_KEY одним лёгким запросом.
    Возвращает True если ключ ок, иначе предупреждает и возвращает False."""
    if not config.ASTRUM_API_KEY:
        logger.warning("ASTRUM_API_KEY пуст — Vercel challenge решаться не будет")
        return False
    try:
        async with AstrumSolver(
            client_key=config.ASTRUM_API_KEY,
            base_url=config.ASTRUM_BASE_URL,
            ref_code=config.ASTRUM_REF_CODE or None,
            timeout=15,
        ) as solver:
            ok = await solver.ping()
            if ok:
                logger.success("Astrum ключ валиден")
                return True
            logger.error(
                "Astrum: clientKey не найден. Получите ключ в @astrumsolverloginbot "
                "и пополните баланс. Vercel challenge решён НЕ БУДЕТ."
            )
            return False
    except Exception as exc:  # noqa: BLE001
        logger.warning(f"Astrum preflight не прошёл: {type(exc).__name__}: {exc}")
        return False


def _effective_scenario() -> str:
    if config.RUNNER_ENABLED:
        return config.RUNNER_SCENARIO
    return config.SCENARIO


def _needs_caldera_preflight(scenario: str) -> bool:
    if scenario == "caldera_faucet":
        return True
    if scenario in ("module_pipeline", "pipeline", "modules"):
        return "caldera_faucet" in set(config.MODULE_PIPELINE)
    return False


async def run_farm_for_account_list(
    accounts: list[database.Account],
    *,
    use_wallets_proxy_pool: bool,
    log_prefix: str,
) -> bool:
    """Общая реализация: очередь ``accounts`` уже собрана (из БД или из wallets.txt)."""
    if not accounts:
        logger.warning("Нет аккаунтов в очереди (список пуст).")
        return False
    if config.SHUFFLE_WALLETS and len(accounts) > 1:
        random.shuffle(accounts)
        logger.info("Порядок аккаунтов перемешан (SHUFFLE_WALLETS=true)")

    scenario = _effective_scenario()
    logger.info(f"{log_prefix}Сценарий: {scenario}, аккаунтов в очереди: {len(accounts)}")
    if config.RUNNER_ENABLED and scenario != config.SCENARIO:
        logger.info(
            f"runner override включен: SCENARIO={config.SCENARIO} -> {scenario}"
        )
    if config.is_random_task_enabled():
        start, end = config.RANDOM_TASK_RANGE or config.RANDOM_TASK_DEFAULT_RANGE
        mandatory_on = [
            m
            for m in config.PIPELINE_ORDER
            if m in config.PIPELINE_MANDATORY_MODULES and config.TASKS.get(m)
        ]
        logger.info(
            f"RANDOM_TASK=[{start}:{end}] — у каждого аккаунта свой набор: "
            f"optional {config.RANDOM_TASK_MIN}-{config.RANDOM_TASK_MAX} модулей, "
            f"всегда: {', '.join(mandatory_on)}"
        )
        sample_mods = config.resolve_random_module_pipeline("0xsample")
        steps = get_steps(scenario, modules=sample_mods)
        logger.info(
            f"Шагов в сценарии (пример одного random-прогона): {len(steps)}"
        )
    else:
        steps = get_steps(scenario)
        logger.info(f"Шагов в сценарии: {len(steps)}")

    if _needs_caldera_preflight(scenario):
        provider = (config.VERCEL_PROVIDER or "auto").lower()
        if provider in ("astrum", "auto") and config.ASTRUM_API_KEY:
            await _preflight_astrum()
        elif provider == "browser":
            logger.info("Vercel: будет использоваться patchright (headless Chromium)")
        if config.CALDERA_WARMUP_DOCUMENT_ATTEMPTS_UNCLAMPED > 3:
            logger.warning(
                f"CALDERA_WARMUP_DOCUMENT_ATTEMPTS в .env был "
                f"{config.CALDERA_WARMUP_DOCUMENT_ATTEMPTS_UNCLAMPED} — "
                f"обрезан до {config.CALDERA_WARMUP_DOCUMENT_ATTEMPTS} (GET / через curl даёт 429)"
            )
        logger.info(
            f"Caldera warmup: GET / = {config.CALDERA_WARMUP_DOCUMENT_ATTEMPTS} попыток "
            f"(0 = только /api/auth/session; см. .env CALDERA_WARMUP_DOCUMENT_ATTEMPTS)"
        )
        if not config.CAPSOLVER_API_KEY:
            logger.warning(
                "CAPSOLVER_API_KEY не задан — Turnstile на Caldera не решить (только CapSolver)."
            )

    if scenario in ("module_pipeline", "pipeline", "modules"):
        if "sepolia_pk910_faucet" in set(config.MODULE_PIPELINE):
            if not (config.TWOCAPTCHA_API_KEY or "").strip() and not (config.CAPTCHA_API_KEY or "").strip():
                logger.warning(
                    "В MODULE_PIPELINE есть sepolia_pk910_faucet — для капч нужен "
                    "TWOCAPTCHA_API_KEY или CAPTCHA_API_KEY (2Captcha)."
                )
            logger.info(
                "pk910: PoW только через софт (/api + WebSocket + argon2-cffi), без браузера."
            )

    pool: proxy_pool.ProxyPool | None = None
    if use_wallets_proxy_pool:
        wpx = add_accounts.load_wallets_proxy_lines()
        if wpx:
            pool = proxy_pool.ProxyPool(wpx)
            rot = sum(1 for p in wpx if p.is_rotating)
            stt = len(wpx) - rot
            logger.info(f"wallets_proxies.txt: пул {len(wpx)} (rotating={rot}, static={stt})")
        else:
            logger.info(
                "wallets_proxies.txt пуст — ротация static при бане только если в пуле есть "
                "несколько прокси из этого файла; иначе только inline-прокси из wallets.txt"
            )
    elif add_accounts.PROXIES_TXT.exists() or add_accounts.PROXIES_RESERVE_TXT.exists():
        proxies_main = add_accounts.load_proxies_for_import(add_accounts.PROXIES_TXT)
        proxies_extra = _gather_extra_proxies()
        all_proxies = proxies_main + proxies_extra
        if all_proxies:
            pool = proxy_pool.ProxyPool(all_proxies)
            rot = sum(1 for p in all_proxies if p.is_rotating)
            stt = len(all_proxies) - rot
            logger.info(f"proxy pool: {len(all_proxies)} (rotating={rot}, static={stt})")

    shutdown_event = asyncio.Event()
    worker_tasks: list[asyncio.Task[None]] = []
    account_queue: asyncio.Queue = asyncio.Queue()
    for acc in accounts:
        account_queue.put_nowait(acc)

    telegram_lock = asyncio.Lock()
    telegram_progress: dict[str, int] = {"processed": 0, "total": len(accounts)}

    pipeline_sem: asyncio.Semaphore | None = None
    if getattr(config, "PIPELINE_USE_SEMAPHORE", True):
        pipeline_sem = asyncio.Semaphore(max(1, config.MAX_CONCURRENCY))
        logger.info(
            f"pipeline semaphore: max {config.MAX_CONCURRENCY} concurrent account pipelines "
            f"(MAX_CONCURRENCY)"
        )

    worker_count = max(1, min(config.MAX_CONCURRENCY, len(accounts)))

    workers_done = asyncio.Event()
    workers_remaining = {"n": worker_count}

    watcher_task: asyncio.Task[None] | None = None
    if getattr(config, "CALDERA_BRIDGE_ASYNC_WATCHER", True):
        watcher_task = asyncio.create_task(
            run_caldera_bridge_async_watcher_loop(
                shutdown_event,
                workers_done,
                pool=pool,
            ),
            name="caldera-bridge-watcher",
        )

    async def _account_worker(idx: int) -> None:
        try:
            while not shutdown_event.is_set():
                try:
                    acc = account_queue.get_nowait()
                except asyncio.QueueEmpty:
                    return
                try:
                    await run_account(
                        acc,
                        steps,
                        shutdown_event,
                        pool=pool,
                        semaphore=pipeline_sem,
                        telegram_progress=telegram_progress,
                        telegram_lock=telegram_lock,
                    )
                finally:
                    account_queue.task_done()
        finally:
            workers_remaining["n"] -= 1
            if workers_remaining["n"] <= 0:
                workers_done.set()

    def _on_signal(*_: object) -> None:
        if not shutdown_event.is_set():
            logger.warning(
                "Получен сигнал остановки, отмена аккаунт-задач (без ожидания retry)…"
            )
        shutdown_event.set()
        for t in worker_tasks:
            if not t.done():
                t.cancel()
        if watcher_task is not None and not watcher_task.done():
            watcher_task.cancel()

    worker_tasks.extend(
        [
            asyncio.create_task(_account_worker(i), name=f"worker-{i+1}")
            for i in range(worker_count)
        ]
    )
    logger.info(f"workers: {worker_count}, queued_accounts: {len(accounts)}")

    loop = asyncio.get_running_loop()
    if sys.platform == "win32":
        try:
            signal.signal(signal.SIGINT, lambda *_: _on_signal())
        except (ValueError, OSError):
            pass
    else:
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, _on_signal)
            except NotImplementedError:
                pass

    try:
        run_tasks: list[asyncio.Task[None]] = list(worker_tasks)
        if watcher_task is not None:
            run_tasks.append(watcher_task)
        await asyncio.gather(*run_tasks)
    except asyncio.CancelledError:
        pass
    except KeyboardInterrupt:
        _on_signal()
        run_tasks = list(worker_tasks)
        if watcher_task is not None:
            run_tasks.append(watcher_task)
        await asyncio.gather(*run_tasks, return_exceptions=True)

    return shutdown_event.is_set()


async def run_farm(mode: str) -> bool:
    logger.info(f"RUN_MODE = {mode}")

    if mode == "FIRST":
        logger.warning("FIRST: сбрасываю прогресс у ВСЕХ аккаунтов")
        database.reset_progress_all()

    accounts = database.get_pending_accounts(mode)
    if (
        mode == "RESUME"
        and config.CALDERA_BRIDGE_MERGE_DONE_PENDING
        and config.is_caldera_bridge_only_pipeline()
    ):
        extra = database.get_accounts_with_pending_bridge_claim()
        before = len(accounts)
        by_id = {a.id: a for a in accounts}
        for a in extra:
            by_id[a.id] = a
        accounts = list(by_id.values())
        added = len(accounts) - before
        if added > 0:
            logger.info(
                f"caldera bridge: в очередь RESUME добавлено {added} аккаунт(ов) "
                f"(status done, pending claim по БД)"
            )
    if not accounts:
        logger.warning("Нет аккаунтов для выбранного режима. Сначала создайте БД (пункт 1).")
        return False

    return await run_farm_for_account_list(
        accounts,
        use_wallets_proxy_pool=False,
        log_prefix="",
    )


def action_run_first() -> None:
    print_stats("DB at start: ")
    stop_requested = False
    try:
        stop_requested = asyncio.run(run_farm("FIRST"))
    except KeyboardInterrupt:
        logger.warning("Жёсткий выход по Ctrl+C")
        stop_requested = True
    print_stats("DB at finish: ")
    if stop_requested:
        logger.info("Остановка по сигналу — выход из программы (без меню).")
        sys.exit(0)


def action_run_resume() -> None:
    print_stats("DB at start: ")
    stop_requested = False
    try:
        stop_requested = asyncio.run(run_farm("RESUME"))
    except KeyboardInterrupt:
        logger.warning("Жёсткий выход по Ctrl+C")
        stop_requested = True
    print_stats("DB at finish: ")
    if stop_requested:
        logger.info("Остановка по сигналу — выход из программы (без меню).")
        sys.exit(0)


def action_run_wallets_txt() -> None:
    """Сценарий из MODULE_PIPELINE только для ключей из wallets.txt; БД не трогаем (кроме статистики в логе)."""
    wallets_example = Path(str(add_accounts.WALLETS_TXT) + ".example")
    if not add_accounts.WALLETS_TXT.exists():
        if wallets_example.exists():
            shutil.copyfile(wallets_example, add_accounts.WALLETS_TXT)
            logger.warning(
                f"Создан {add_accounts.WALLETS_TXT} из шаблона — заполните ключи и снова выберите пункт 4"
            )
        else:
            add_accounts.WALLETS_TXT.touch()
            logger.warning(f"Создан пустой {add_accounts.WALLETS_TXT} — добавьте ключи и снова пункт 4")
        return

    accounts = add_accounts.build_ephemeral_run_accounts_from_wallets_file()
    if not accounts:
        logger.error(
            f"В {add_accounts.WALLETS_TXT} нет валидных ключей (формат как accounts.txt: ключ или ключ;прокси)"
        )
        return

    logger.info(
        f"Режим wallets.txt: {len(accounts)} кошельк(а/ов), "
        f"прогресс шагов в SQLite не сохраняется (id в логах отрицательные)"
    )
    print_stats("DB (без изменений): ")
    stop_requested = False
    try:
        stop_requested = asyncio.run(
            run_farm_for_account_list(
                accounts,
                use_wallets_proxy_pool=True,
                log_prefix="[wallets.txt] ",
            )
        )
    except KeyboardInterrupt:
        logger.warning("Жёсткий выход по Ctrl+C")
        stop_requested = True
    print_stats("DB at finish: ")
    if stop_requested:
        logger.info("Остановка по сигналу — выход из программы (без меню).")
        sys.exit(0)


# ---------------------------------------------------------------------------
# Главный цикл
# ---------------------------------------------------------------------------


def unlock_db() -> None:
    """Запрашивает пароль и кеширует Fernet. Нужно сделать ДО любого
    encrypt/decrypt, чтобы getpass не вылез посреди работы."""
    try:
        crypto.get_fernet()
    except KeyboardInterrupt:
        print()
        logger.warning("ввод пароля отменён, выход")
        sys.exit(0)
    except RuntimeError as exc:
        logger.error(str(exc))
        sys.exit(1)


def main() -> None:
    # На Windows патчрайт-Playwright требует ProactorEventLoop (для subprocess),
    # а curl_cffi предпочитает SelectorEventLoop. Оставляем дефолтный Proactor:
    # curl_cffi выдаст один RuntimeWarning при старте ("Proactor event loop
    # does not implement add_reader… registering selector thread") и продолжит
    # работать корректно. Patchright без Proactor вообще не запустится.
    warnings.filterwarnings(
        "ignore",
        message=r".*Proactor event loop does not implement add_reader family of methods required.*",
        category=RuntimeWarning,
    )
    warnings.filterwarnings(
        "ignore",
        message=r".*Curlm alread closed! quitting from process_data.*",
        category=UserWarning,
    )

    setup_logger()
    database.init_db()
    unlock_db()
    print_stats("DB: ")

    while True:
        choice = ask_menu()
        if choice == "1":
            action_create_db()
        elif choice == "2":
            action_run_first()
        elif choice == "3":
            action_run_resume()
        elif choice == "4":
            action_run_wallets_txt()
        elif choice == "0":
            logger.info("bye")
            return
        else:
            logger.warning("Нет такого пункта. Введите 1, 2, 3, 4 или 0.")


if __name__ == "__main__":
    main()
