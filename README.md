# LitVM project

Готовая переносимая версия проекта для Python 3.12+.

## 1. Установить Python

Если Python не установлен, скачайте Python 3.12 или новее:

https://www.python.org/downloads/

На Windows при установке включите галку **Add python.exe to PATH**.

## 2. Заполнить данные

Все данные, которые нужно менять, лежат в папке `data/`.

Откройте `data/.env` в любом текстовом редакторе и заполните нужные значения:

- `CAPTCHA_API_KEY`, `TWOCAPTCHA_API_KEY`, `CAPSOLVER_API_KEY`, `ASTRUM_API_KEY` - ключи сервисов капчи.
- `TG_BOT_TOKEN`, `TG_CHAT_ID` - Telegram, если нужны уведомления.
- `MAX_CONCURRENCY`, `RUN_MODE`, `DEFAULT_REGION` - основные настройки запуска.
- `HAR_FILE` - путь к HAR-файлу, если используется свой HAR. Кладите HAR в `data/har/`.

Кошельки и прокси тоже лежат в `data/`:

- `data/accounts.txt` - приватные ключи для режима с базой.
- `data/proxies.txt` - прокси для `accounts.txt`, опционально.
- `data/wallets.txt` - приватные ключи для пункта меню 4 без записи прогресса в SQLite.
- `data/wallets_proxies.txt` - прокси для `wallets.txt`, опционально.

Формат строк:

```text
0xYOUR_PRIVATE_KEY_HERE
0xYOUR_PRIVATE_KEY_HERE;socks5://user:pass@127.0.0.1:1080
```

## 3. Запуск

Windows:

```bat
run.bat
```

Можно запустить двойным кликом по `run.bat`.

Linux/macOS:

```sh
chmod +x run.sh
./run.sh
```

Скрипт сам:

- проверит Python 3.12+;
- создаст виртуальное окружение `venv`;
- установит зависимости из `requirements.txt`;
- скачает Chromium для Patchright/Playwright;
- создаст недостающие шаблоны в `data/`;
- запустит `app.py`.

## 4. Где хранятся файлы

- `data/` - пользовательские настройки, аккаунты, прокси, HAR, SQLite-база.
- `output/logs/` - логи запуска.
- `venv/` - локальное виртуальное окружение, создается автоматически.

Не переносите в архив чужие реальные `accounts.txt`, `wallets.txt`, `proxies.txt`, `accounts.db`, `.salt`, `.canary` и `.env` с секретами.
