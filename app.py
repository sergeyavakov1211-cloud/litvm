"""
app.py — единая точка входа в приложение.

Запуск:
    python app.py

Это тонкая обёртка над main.py: показывает то же интерактивное меню
(загрузка кошельков, загрузка прокси, просмотр БД, запуск фарма,
сброс прогресса). Сделано отдельным файлом, чтобы было привычное имя
для тех, кто ожидает увидеть `app.py` в корне проекта.

Если нужно запустить только фарм без меню — в config.py поставьте
RUN_MODE = "RESUME" (или другой), и в меню main.py выберите пункт 2 или 3.
Прогон только по data/wallets.txt без БД — пункт 4 в main.py.
"""

from __future__ import annotations

import sys

from main import main as main_menu


def banner() -> None:
    print(r"""
   _            _              _      __
  | |_ ___  ___| |_ _ __   ___| |_   / _| __ _ _ __ _ __ ___
  | __/ _ \/ __| __| '_ \ / _ \ __| | |_ / _` | '__| '_ ` _ \
  | ||  __/\__ \ |_| | | |  __/ |_  |  _| (_| | |  | | | | | |
   \__\___||___/\__|_| |_|\___|\__| |_|  \__,_|_|  |_| |_| |_|

      asyncio + SQLite + Fernet  |  HAR-replay farm bot
""")


if __name__ == "__main__":
    banner()
    try:
        main_menu()
    except KeyboardInterrupt:
        print("\nbye")
        sys.exit(0)
