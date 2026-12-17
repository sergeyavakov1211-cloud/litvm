"""
Однократный прогон фермы с IP этой машины (без прокси из БД).

Важно: переменные окружения выставляются ДО импорта `config` / `main`.

Примеры (PowerShell, из каталога litvm):

  py -3 direct_ip_run.py
  py -3 direct_ip_run.py --first --pipeline zns_bio
  $env:MODULE_PIPELINE="zns_bio"; py -3 direct_ip_run.py

См. также FARM_DIRECT_IP в config / .env — то же самое для запуска через main.py.
"""

from __future__ import annotations

import argparse
import asyncio
import os
import sys


def main() -> None:
    ap = argparse.ArgumentParser(
        description="Farm с прямым IP (FARM_DIRECT_IP), curl и Chromium без прокси аккаунта."
    )
    ap.add_argument(
        "--first",
        action="store_true",
        help="Режим FIRST: сбросить прогресс у всех аккаунтов (как пункт меню 2).",
    )
    ap.add_argument(
        "--pipeline",
        default=os.getenv("MODULE_PIPELINE", "zns_bio"),
        help="MODULE_PIPELINE (по умолчанию zns_bio или значение из окружения).",
    )
    ap.add_argument(
        "-j",
        "--concurrency",
        type=int,
        default=int(os.getenv("MAX_CONCURRENCY", "1")),
        help="MAX_CONCURRENCY (по умолчанию 1).",
    )
    args = ap.parse_args()

    os.environ["FARM_DIRECT_IP"] = "true"
    os.environ["MODULE_PIPELINE"] = args.pipeline.strip()
    os.environ["MAX_CONCURRENCY"] = str(max(1, args.concurrency))

    # импорт только после env — чтобы MODULE_PIPELINE и флаг подхватились
    import main as farm_main

    farm_main.setup_logger()
    import crypto
    import database

    database.init_db()
    try:
        crypto.get_fernet()
    except KeyboardInterrupt:
        print()
        sys.exit(130)
    except RuntimeError as exc:
        print(exc, file=sys.stderr)
        sys.exit(1)

    mode = "FIRST" if args.first else "RESUME"
    asyncio.run(farm_main.run_farm(mode))


if __name__ == "__main__":
    main()
