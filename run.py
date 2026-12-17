from __future__ import annotations

import os
import shutil
import subprocess
import sys
import venv
from pathlib import Path


ROOT = Path(__file__).resolve().parent
VENV_DIR = ROOT / "venv"
DATA_DIR = ROOT / "data"
OUTPUT_DIR = ROOT / "output"
BROWSERS_DIR = ROOT / "playwright-browsers"
REQUIREMENTS = ROOT / "requirements.txt"
APP = ROOT / "app.py"


def configure_bundled_browsers() -> None:
    if BROWSERS_DIR.is_dir():
        os.environ.setdefault("PLAYWRIGHT_BROWSERS_PATH", str(BROWSERS_DIR))


def fail(message: str) -> None:
    print(f"[run] {message}", file=sys.stderr)
    sys.exit(1)


def ensure_python_version() -> None:
    if sys.version_info < (3, 12):
        fail(
            "Python 3.12+ is required. Install it from https://www.python.org/downloads/ "
            "and run this script again."
        )


def venv_python() -> Path:
    if os.name == "nt":
        return VENV_DIR / "Scripts" / "python.exe"
    return VENV_DIR / "bin" / "python"


def ensure_directories() -> None:
    DATA_DIR.mkdir(exist_ok=True)
    (DATA_DIR / "har").mkdir(exist_ok=True)
    OUTPUT_DIR.mkdir(exist_ok=True)
    (OUTPUT_DIR / "logs").mkdir(exist_ok=True)


def copy_template(name: str) -> None:
    target = DATA_DIR / name
    template = DATA_DIR / f"{name}.example"
    if not target.exists() and template.exists():
        shutil.copyfile(template, target)


def ensure_user_files() -> None:
    if not (DATA_DIR / ".env").exists() and (DATA_DIR / ".env.example").exists():
        shutil.copyfile(DATA_DIR / ".env.example", DATA_DIR / ".env")
    for name in (
        "accounts.txt",
        "proxies.txt",
        "proxiesreserve.txt",
        "wallets.txt",
        "wallets_proxies.txt",
    ):
        copy_template(name)


def _venv_is_usable(python: Path) -> bool:
    if not python.exists():
        return False
    try:
        subprocess.check_call(
            [str(python), "-c", "import sys"],
            cwd=ROOT,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        return True
    except (OSError, subprocess.CalledProcessError):
        return False


def ensure_venv() -> Path:
    python = venv_python()
    if python.exists() and not _venv_is_usable(python):
        print("[run] Removing broken virtual environment: venv")
        shutil.rmtree(VENV_DIR, ignore_errors=True)
        python = venv_python()
    if not python.exists():
        print("[run] Creating virtual environment: venv")
        venv.EnvBuilder(with_pip=True).create(VENV_DIR)
    if not python.exists():
        fail("Virtual environment was not created correctly.")
    return python


def install_requirements(python: Path) -> None:
    if not REQUIREMENTS.exists():
        fail("requirements.txt not found.")
    print("[run] Installing dependencies from requirements.txt")
    subprocess.check_call([str(python), "-m", "pip", "install", "--upgrade", "pip"], cwd=ROOT)
    subprocess.check_call([str(python), "-m", "pip", "install", "-r", str(REQUIREMENTS)], cwd=ROOT)


def install_browser_runtime(python: Path) -> None:
    if BROWSERS_DIR.is_dir() and any(BROWSERS_DIR.iterdir()):
        print(f"[run] Using bundled browsers: {BROWSERS_DIR}")
        return
    print("[run] Installing Patchright Chromium browser")
    try:
        subprocess.check_call([str(python), "-m", "patchright", "install", "chromium"], cwd=ROOT)
    except subprocess.CalledProcessError as exc:
        fail(
            "Patchright browser installation failed. Check internet access and run again. "
            f"Underlying command exited with code {exc.returncode}."
        )


def run_app(python: Path) -> int:
    if not APP.exists():
        fail("app.py not found.")
    print("[run] Starting application")
    return subprocess.call([str(python), str(APP)], cwd=ROOT)


def main() -> int:
    configure_bundled_browsers()
    ensure_python_version()
    ensure_directories()
    ensure_user_files()
    python = ensure_venv()
    install_requirements(python)
    install_browser_runtime(python)
    return run_app(python)


if __name__ == "__main__":
    raise SystemExit(main())
