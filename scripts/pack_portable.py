"""
Собирает переносимый ZIP проекта litvm для другого ПК.

Режимы:
  py scripts/pack_portable.py
      Исходники + шаблоны, без секретов (~1 MB).

  py scripts/pack_portable.py --full
      Код + все ваши data/ (аккаунты, .env, SQLite) (~1–2 MB).
      venv и Chromium ставятся через run.bat при первом запуске.

  py scripts/pack_portable.py --full --with-browsers
      То же + Chromium offline (~280 MB).

  py scripts/pack_portable.py --full --with-venv --with-browsers
      Максимальный offline-бандл (~370 MB).
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import zipfile
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

SKIP_DIRS_LITE = frozenset(
    {
        ".venv",
        "venv",
        "ENV",
        "__pycache__",
        ".git",
        ".idea",
        ".vscode",
        "_friend_env_extract",
        "_faucet_sepolia_build",
        "tmp_midas_bundle",
        "node_modules",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "htmlcov",
        "playwright-browsers",
    }
)

SKIP_DIRS_FULL = frozenset(
    {
        ".venv",
        "venv",
        "ENV",
        "__pycache__",
        ".git",
        ".idea",
        ".vscode",
        "_friend_env_extract",
        "tmp_midas_bundle",
        "node_modules",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "htmlcov",
        "playwright-browsers",
    }
)

SKIP_REL_FILES_LITE = frozenset(
    {
        "data/accounts.txt",
        "data/proxies.txt",
        "data/proxiesreserve.txt",
        "data/wallets.txt",
        "data/wallets_proxies.txt",
        "data/accounts.db",
        "data/.salt",
        "data/.canary",
        "data/.env",
        ".env",
    }
)

SKIP_SUFFIXES = (".pyc", ".pyo", ".zip")
SKIP_NAME_PARTS = ("litvm_portable", "litvm_friend_env", "litvm_full")


def _should_skip_dir(name: str) -> bool:
    return name.startswith("tmp_midas")


def _should_skip_file(rel: Path, *, full: bool) -> bool:
    rel_posix = rel.as_posix()
    if not full and rel_posix in SKIP_REL_FILES_LITE:
        return True
    if rel.name.startswith("tmp_midas") or rel.name.startswith("tmp_midashand"):
        return True
    if rel.name in ("docs1.txt",):
        return True
    low = rel_posix.lower()
    if low.endswith(SKIP_SUFFIXES):
        return True
    if not full and low.endswith(".har"):
        return True
    if "/logs/" in f"/{low}/" or low.startswith("logs/") or low.startswith("output/logs/"):
        return True
    if any(part in low for part in SKIP_NAME_PARTS) and low.endswith(".zip"):
        return True
    if not full:
        name = rel.name
        if name == ".env" or (name.startswith(".env.") and not name.endswith(".example")):
            return True
    return False


def iter_files(*, full: bool) -> list[Path]:
    skip_dirs = SKIP_DIRS_FULL if full else SKIP_DIRS_LITE
    out: list[Path] = []
    for path in sorted(ROOT.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(ROOT)
        if any(p in skip_dirs or _should_skip_dir(p) for p in rel.parts[:-1]):
            continue
        if _should_skip_file(rel, full=full):
            continue
        out.append(rel)
    return out


def _patchright_browser_revisions() -> list[str]:
    for rel in (
        Path("patchright/driver/package/browsers.json"),
        Path("playwright/driver/package/browsers.json"),
    ):
        cfg = ROOT / ".venv" / "Lib" / "site-packages" / rel
        if not cfg.is_file():
            continue
        data = json.loads(cfg.read_text(encoding="utf-8"))
        revs: list[str] = []
        for browser in data.get("browsers", []):
            if not browser.get("installByDefault"):
                continue
            name = browser.get("name", "")
            revision = str(browser.get("revision", ""))
            if not revision:
                continue
            if name == "chromium":
                revs.extend([f"chromium-{revision}", f"chromium_headless_shell-{revision}"])
            elif "chromium" in name:
                revs.append(f"{name.replace('-', '_')}-{revision}")
        if revs:
            return revs
    return ["chromium-1208", "chromium_headless_shell-1208"]


def _playwright_cache_dir() -> Path | None:
    local = os.environ.get("LOCALAPPDATA")
    if local:
        candidate = Path(local) / "ms-playwright"
        if candidate.is_dir():
            return candidate
    return None


def _venv_source_dir() -> Path | None:
    for name in ("venv", ".venv"):
        candidate = ROOT / name
        if (candidate / "Scripts" / "python.exe").is_file() or (candidate / "bin" / "python").is_file():
            return candidate
    return None


PORTABLE_README = """# LitVM — перенос на другой компьютер

Архив содержит **исходный код и шаблоны**, без `venv` и без секретов.
Логика Caldera/Vercel/pk910 — актуальная версия из `browser_solver.py` и `har_player.py`.

## 1. Требования

- **Python 3.12+** (https://www.python.org/downloads/)
- Windows: галка **Add python.exe to PATH**
- Интернет для `pip` и скачивания Chromium (Patchright)

## 2. Распаковка

Распакуйте ZIP в любую папку, например `C:\\litvm`.

## 3. Первый запуск

**Windows** — двойной клик или в консоли:

```bat
run.bat
```

**Linux/macOS:**

```sh
chmod +x run.sh
./run.sh
```

Скрипт `run.py` сам:

1. создаст `venv/`;
2. установит пакеты из `requirements.txt`;
3. выполнит `patchright install chromium`;
4. скопирует `data/.env.example` → `data/.env` (если нет);
5. создаст пустые `data/accounts.txt` и т.д. из `.example`;
6. запустит `app.py`.

## 4. Что перенести вручную со старого ПК

Скопируйте в `data/` **только если нужны те же аккаунты**:

| Файл | Описание |
|------|----------|
| `data/.env` | API-ключи, Caldera/browser настройки |
| `data/accounts.txt` | приватные ключи |
| `data/proxies.txt` | прокси (формат `[STATIC] http://user:pass@host:port`) |
| `data/accounts.db` | SQLite с прогрессом |
| `data/.salt` | соль шифрования БД (обязательна вместе с `accounts.db`) |
| `data/har/*.har` | свои HAR, если `SCENARIO=from_file` |

**Не делитесь** архивом, если положили внутрь реальные ключи.

## 5. Рекомендуемые настройки Caldera (`data/.env`)

```env
VERCEL_PROVIDER=browser
CALDERA_DIRECT_FALLBACK=true
CALDERA_TRY_DIRECT_BROWSER_FIRST=true
CALDERA_SKIP_PROXY_BROWSER_AFTER_DIRECT=true
BROWSER_CALDERA_COMMIT_FIRST=false
SOLVE_VERCEL_STEP_OUTER_RETRIES=3
CAPSOLVER_API_KEY=ваш_ключ
```

## 6. Проверка прокси

```bat
py sepolia_pk910_diag.py --proxy 0
```

## 7. Структура

- `main.py` / `app.py` — меню и запуск фарма
- `har_player.py` — сценарии (Caldera, Midas, …)
- `browser_solver.py` — Vercel BotID + faucet POST в браузере
- `worker.py` — очередь аккаунтов
- `data/` — только ваши данные и `.env`

Логи: `output/logs/farm.log`
"""

FULL_README = """# LitVM — перенос на другой ПК (с вашими данными)

Архив содержит **весь код и все файлы из `data/`** — настройки, аккаунты,
прокси, кошельки, SQLite и ключи шифрования. Без урезаний по функционалу.

`venv` и Chromium **не включены** (экономия ~370 MB). При первом запуске
`run.bat` сам установит зависимости и скачает браузер — нужен интернет один раз.

## Требования

- **Windows 10/11** (или Linux/macOS через `run.sh`)
- **Python 3.12+** в PATH — https://www.python.org/downloads/
- Интернет на первый запуск (~5 мин)

## Запуск

1. Распакуйте архив, например в `C:\\litvm`.
2. Запустите `run.bat`.

Скрипт создаст `venv/`, поставит пакеты, скачает Chromium и откроет меню.

## Что уже внутри `data/`

| Файл | Назначение |
|------|------------|
| `.env` | API-ключи и настройки |
| `accounts.txt` / `proxies.txt` | аккаунты и прокси |
| `wallets.txt` | кошельки для меню без SQLite |
| `accounts.db`, `.salt`, `.canary` | прогресс и шифрование БД |

**Внимание:** архив содержит приватные ключи. Не выкладывайте публично.

Логи: `output/logs/farm.log`
"""


def _add_tree(zf: zipfile.ZipFile, src: Path, arc_prefix: str) -> int:
    count = 0
    for path in sorted(src.rglob("*")):
        if not path.is_file():
            continue
        if path.suffix in (".pyc", ".pyo"):
            continue
        rel = path.relative_to(src).as_posix()
        zf.write(path, f"{arc_prefix}/{rel}")
        count += 1
    return count


def build_zip(
    out_path: Path,
    *,
    full: bool,
    with_venv: bool,
    with_browsers: bool,
) -> tuple[int, int]:
    files = iter_files(full=full)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    if out_path.exists():
        out_path.unlink()

    readme = FULL_README if full else PORTABLE_README
    readme_name = "FULL_SETUP.md" if full else "PORTABLE_SETUP.md"

    extra = 0
    with zipfile.ZipFile(
        out_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9
    ) as zf:
        zf.writestr(readme_name, readme)
        for rel in files:
            zf.write(ROOT / rel, rel.as_posix())

        if with_venv:
            venv_src = _venv_source_dir()
            if venv_src:
                extra += _add_tree(zf, venv_src, "venv")

        if with_browsers:
            cache = _playwright_cache_dir()
            if cache:
                wanted = set(_patchright_browser_revisions())
                wanted.update({"ffmpeg-1011", "winldd-1007"})
                for name in sorted(wanted):
                    folder = cache / name
                    if folder.is_dir():
                        extra += _add_tree(zf, folder, f"playwright-browsers/{name}")

    total = len(files) + extra
    return total, out_path.stat().st_size


def main() -> None:
    parser = argparse.ArgumentParser(description="Pack litvm portable ZIP")
    parser.add_argument(
        "--full",
        action="store_true",
        help="Include data/.env, accounts, proxies, SQLite (recommended for transfer)",
    )
    parser.add_argument(
        "--with-venv",
        action="store_true",
        help="Bundle venv/ (~90 MB compressed, often breaks after move)",
    )
    parser.add_argument(
        "--with-browsers",
        action="store_true",
        help="Bundle Chromium for offline start (~280 MB compressed)",
    )
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=None,
        help="Output .zip path",
    )
    args = parser.parse_args()
    stamp = date.today().isoformat()
    if args.output:
        out = args.output.resolve()
    elif args.full:
        out = (ROOT / f"litvm_full_{stamp}.zip").resolve()
    else:
        out = (ROOT / f"litvm_portable_{stamp}.zip").resolve()

    n_files, size_b = build_zip(
        out,
        full=args.full,
        with_venv=args.with_venv,
        with_browsers=args.with_browsers,
    )
    size_mb = size_b / (1024 * 1024)
    parts = ["portable"]
    if args.full:
        parts.append("data")
    if args.with_venv:
        parts.append("venv")
    if args.with_browsers:
        parts.append("browsers")
    print(f"Mode:  {' + '.join(parts)}")
    print(f"Created: {out}")
    print(f"Files: {n_files}")
    print(f"Size:  {size_mb:.2f} MB")
    if args.full:
        print()
        print("Archive contains private keys and API tokens — keep it secure.")


if __name__ == "__main__":
    main()
