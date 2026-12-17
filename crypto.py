"""
Шифрование БД на основе пароля.

Схема:
  ключ Fernet  =  PBKDF2-HMAC-SHA256( пароль, соль, 480_000 итераций )

Соль:
  - случайные 16 байт
  - сохраняется один раз в data/.salt (не секрет)
  - НЕ КОПИРУЙТЕ файл .salt без БД и наоборот — без него вы не сможете
    расшифровать существующие записи

Источники пароля (в порядке приоритета):
  1. FERNET_KEY из .env / окружения  — готовый base64 Fernet-ключ.
     Используется в CI/headless-сценариях, где нельзя ввести пароль.
  2. DB_PASSWORD из окружения        — пароль строкой.
  3. getpass()                       — интерактивный ввод.
                                       При первом запуске пароль запрашивается
                                       дважды (для подтверждения), пишется
                                       canary-файл; при следующих — один раз
                                       и проверяется через canary.

Canary:
  data/.canary — Fernet-зашифрованная фиксированная строка. По нему мы
  понимаем, правильный ли пароль ввёл юзер, не пытаясь декриптовать БД.
"""

from __future__ import annotations

import base64
import getpass
import os
import secrets
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

import config

SALT_FILE = config.DATA_DIR / ".salt"
CANARY_FILE = config.DATA_DIR / ".canary"
CANARY_PLAIN = b"litvm-farm-canary-v1"

PBKDF2_ITERATIONS = 480_000

# Глобальный кеш Fernet — чтобы getpass запрашивался один раз за процесс.
_fernet_cache: Fernet | None = None


# ---------------------------------------------------------------------------
# Соль
# ---------------------------------------------------------------------------


def _ensure_salt() -> bytes:
    if SALT_FILE.exists():
        salt = SALT_FILE.read_bytes()
        if len(salt) >= 16:
            return salt
    salt = secrets.token_bytes(16)
    SALT_FILE.parent.mkdir(parents=True, exist_ok=True)
    SALT_FILE.write_bytes(salt)
    return salt


# ---------------------------------------------------------------------------
# Деривация ключа
# ---------------------------------------------------------------------------


def _derive_fernet_from_password(password: str, salt: bytes) -> Fernet:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    raw = kdf.derive(password.encode("utf-8"))
    key_b64 = base64.urlsafe_b64encode(raw)
    return Fernet(key_b64)


# ---------------------------------------------------------------------------
# Canary-проверка
# ---------------------------------------------------------------------------


def _is_first_run() -> bool:
    return not CANARY_FILE.exists()


def _write_canary(f: Fernet) -> None:
    CANARY_FILE.write_bytes(f.encrypt(CANARY_PLAIN))


def _verify_canary(f: Fernet) -> bool:
    if not CANARY_FILE.exists():
        return False
    try:
        return f.decrypt(CANARY_FILE.read_bytes()) == CANARY_PLAIN
    except InvalidToken:
        return False


# ---------------------------------------------------------------------------
# Получение Fernet
# ---------------------------------------------------------------------------


def _from_env_fernet_key() -> Fernet | None:
    """Если в окружении задан FERNET_KEY (готовый base64) — используем его."""
    key = os.getenv("FERNET_KEY", "").strip()
    if not key:
        return None
    try:
        return Fernet(key.encode())
    except (ValueError, InvalidToken) as exc:
        raise RuntimeError(f"FERNET_KEY невалиден: {exc}") from exc


def _from_env_password() -> Fernet | None:
    """Если в окружении задан DB_PASSWORD — используем его без getpass."""
    pwd = os.getenv("DB_PASSWORD", "")
    if not pwd:
        return None
    salt = _ensure_salt()
    f = _derive_fernet_from_password(pwd, salt)
    if _is_first_run():
        _write_canary(f)
        return f
    if not _verify_canary(f):
        raise RuntimeError(
            "DB_PASSWORD не подходит к существующей БД (canary mismatch). "
            "Проверьте пароль или удалите data/.canary и data/.salt — "
            "это удалит возможность расшифровать старые записи!"
        )
    return f


def _from_getpass() -> Fernet:
    salt = _ensure_salt()
    if _is_first_run():
        print("\n[crypto] Первый запуск. Придумайте пароль для шифрования БД.")
        print("         Запомните его — без пароля приватные ключи не восстановить.\n")
        while True:
            p1 = getpass.getpass("  Новый пароль: ")
            if len(p1) < 4:
                print("  пароль слишком короткий (минимум 4 символа)")
                continue
            p2 = getpass.getpass("  Повторите пароль: ")
            if p1 != p2:
                print("  пароли не совпадают, попробуйте ещё раз")
                continue
            f = _derive_fernet_from_password(p1, salt)
            _write_canary(f)
            print("  пароль установлен.\n")
            return f

    # обычный запуск
    print("\n[crypto] Введите пароль БД (Ctrl+C для выхода).")
    for attempt in range(3):
        p = getpass.getpass("  Пароль: ")
        f = _derive_fernet_from_password(p, salt)
        if _verify_canary(f):
            print("  ✓ пароль принят\n")
            return f
        remaining = 2 - attempt
        if remaining > 0:
            print(f"  ✗ неверный пароль, осталось попыток: {remaining}")
    raise RuntimeError("неверный пароль")


def get_fernet() -> Fernet:
    """Главная функция — возвращает Fernet, кешируя его на время процесса."""
    global _fernet_cache
    if _fernet_cache is not None:
        return _fernet_cache

    f = _from_env_fernet_key()
    if f is None:
        f = _from_env_password()
    if f is None:
        f = _from_getpass()

    _fernet_cache = f
    return f


def reset_cache() -> None:
    """Для тестов — сбросить кеш Fernet."""
    global _fernet_cache
    _fernet_cache = None


def encrypt(data: str) -> bytes:
    return get_fernet().encrypt(data.encode("utf-8"))


def decrypt(blob: bytes) -> str:
    return get_fernet().decrypt(blob).decode("utf-8")
