"""
SQLite + шифрование Fernet.

Таблица accounts:
    id            INTEGER PK
    encrypted_pk  BLOB         — приватный ключ, зашифрованный Fernet'ом
    address       TEXT UNIQUE  — публичный адрес EVM
    proxy         TEXT         — http(s)://user:pass@host:port  или socks5://...
    fingerprint   TEXT         — JSON с UA/viewport/etc
    last_task_id  INTEGER      — индекс последнего успешно выполненного шага HAR
    status        TEXT         — pending | done | error
    last_error    TEXT         — текст последней ошибки
    updated_at    TEXT         — ISO timestamp

Все операции — синхронные через sqlite3 (sqlite быстрый и блокировок мало),
и оборачиваются в asyncio.to_thread() из вызывающего кода при необходимости.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable, Iterator, Optional

import config
import crypto

# ---------------------------------------------------------------------------
# Шифрование (тонкая обёртка над crypto.py)
# ---------------------------------------------------------------------------


def encrypt_pk(private_key: str) -> bytes:
    return crypto.encrypt(private_key)


def decrypt_pk(blob: bytes) -> str:
    return crypto.decrypt(blob)


# ---------------------------------------------------------------------------
# Подключение / схема
# ---------------------------------------------------------------------------

_lock = threading.Lock()


@contextmanager
def _conn() -> Iterator[sqlite3.Connection]:
    """Потокобезопасное подключение."""
    with _lock:
        c = sqlite3.connect(config.DB_PATH, isolation_level=None, timeout=30)
        c.row_factory = sqlite3.Row
        try:
            c.execute("PRAGMA journal_mode=WAL;")
            c.execute("PRAGMA foreign_keys=ON;")
            yield c
        finally:
            c.close()


SCHEMA = """
CREATE TABLE IF NOT EXISTS accounts (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    encrypted_pk  BLOB    NOT NULL,
    address       TEXT    NOT NULL UNIQUE,
    proxy         TEXT,
    proxy_type    TEXT    NOT NULL DEFAULT 'static',  -- rotating | static
    region        TEXT,                                -- ISO-2: RS / US / ...
    fingerprint   TEXT    NOT NULL,
    last_task_id  INTEGER NOT NULL DEFAULT 0,
    status        TEXT    NOT NULL DEFAULT 'pending',
    last_error    TEXT,
    updated_at    TEXT    NOT NULL DEFAULT (datetime('now')),
    proxy_rotation_url TEXT  -- GET для смены IP (changeproxy / API провайдера)
);
CREATE INDEX IF NOT EXISTS idx_accounts_status ON accounts(status);
CREATE INDEX IF NOT EXISTS idx_accounts_region ON accounts(region);
"""


def _migrate(c: sqlite3.Connection) -> None:
    """Лёгкие миграции — добавляем колонки если БД создана старой версией."""
    cols = {row["name"] for row in c.execute("PRAGMA table_info(accounts)").fetchall()}
    if "proxy_type" not in cols:
        c.execute("ALTER TABLE accounts ADD COLUMN proxy_type TEXT NOT NULL DEFAULT 'static'")
    if "region" not in cols:
        c.execute("ALTER TABLE accounts ADD COLUMN region TEXT")
    if "proxy_rotation_url" not in cols:
        c.execute("ALTER TABLE accounts ADD COLUMN proxy_rotation_url TEXT")
    if "caldera_bridge_state" not in cols:
        c.execute("ALTER TABLE accounts ADD COLUMN caldera_bridge_state TEXT")


def init_db() -> None:
    Path(config.DB_PATH).parent.mkdir(parents=True, exist_ok=True)
    with _conn() as c:
        c.executescript(SCHEMA)
        _migrate(c)


# ---------------------------------------------------------------------------
# Модель строки
# ---------------------------------------------------------------------------


@dataclass
class Account:
    id: int
    address: str
    private_key: str
    proxy: Optional[str]
    proxy_type: str            # rotating | static
    region: Optional[str]      # ISO-2
    fingerprint: dict
    last_task_id: int
    status: str
    proxy_rotation_url: Optional[str] = None
    # False — аккаунт только из wallets.txt: не писать last_task_id/status/proxy в SQLite
    persist_to_db: bool = True

    @classmethod
    def from_row(cls, row: sqlite3.Row) -> "Account":
        pru = None
        if "proxy_rotation_url" in row.keys():
            pru = row["proxy_rotation_url"]
        return cls(
            id=row["id"],
            address=row["address"],
            private_key=decrypt_pk(row["encrypted_pk"]),
            proxy=row["proxy"],
            proxy_type=row["proxy_type"] if "proxy_type" in row.keys() else "static",
            region=row["region"] if "region" in row.keys() else None,
            fingerprint=json.loads(row["fingerprint"]),
            last_task_id=row["last_task_id"],
            status=row["status"],
            proxy_rotation_url=pru,
            persist_to_db=True,
        )


# ---------------------------------------------------------------------------
# CRUD
# ---------------------------------------------------------------------------


def add_account(
    private_key: str,
    address: str,
    proxy: Optional[str],
    fingerprint: dict,
    proxy_type: str = "static",
    region: Optional[str] = None,
    proxy_rotation_url: Optional[str] = None,
) -> int:
    """Добавить аккаунт. Возвращает id. Если address уже есть — обновит прокси/fp."""
    enc = encrypt_pk(private_key)
    fp = json.dumps(fingerprint, ensure_ascii=False)
    with _conn() as c:
        cur = c.execute(
            """
            INSERT INTO accounts (
                encrypted_pk, address, proxy, proxy_type, region, fingerprint, proxy_rotation_url
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(address) DO UPDATE SET
                proxy = excluded.proxy,
                proxy_type = excluded.proxy_type,
                region = excluded.region,
                fingerprint = excluded.fingerprint,
                proxy_rotation_url = COALESCE(excluded.proxy_rotation_url, accounts.proxy_rotation_url),
                updated_at = datetime('now')
            RETURNING id;
            """,
            (enc, address.lower(), proxy, proxy_type, region, fp, proxy_rotation_url),
        )
        row = cur.fetchone()
        return int(row["id"])


def update_account_proxy(
    account_id: int,
    proxy: Optional[str],
    proxy_type: str = "static",
    region: Optional[str] = None,
    proxy_rotation_url: Optional[str] = None,
) -> None:
    """Обновляет прокси; proxy_rotation_url — GET для смены IP (опционально)."""
    with _conn() as c:
        c.execute(
            "UPDATE accounts SET proxy = ?, proxy_type = ?, region = ?, "
            "proxy_rotation_url = ?, updated_at = datetime('now') WHERE id = ?",
            (proxy, proxy_type, region, proxy_rotation_url, account_id),
        )


def get_pending_accounts(mode: str) -> list[Account]:
    """
    Возвращает список аккаунтов, которых надо обработать в данном режиме.

    FIRST        — все
    RESUME       — pending или error
    RETRY_FAILED — только error
    """
    if mode == "FIRST":
        sql = "SELECT * FROM accounts ORDER BY id ASC"
        params: tuple = ()
    elif mode == "RESUME":
        sql = (
            "SELECT * FROM accounts WHERE status IN ('pending','error') "
            "ORDER BY id ASC"
        )
        params = ()
    elif mode == "RETRY_FAILED":
        sql = "SELECT * FROM accounts WHERE status = 'error' ORDER BY id ASC"
        params = ()
    else:
        raise ValueError(f"Неизвестный режим: {mode}")

    with _conn() as c:
        rows = c.execute(sql, params).fetchall()
    return [Account.from_row(r) for r in rows]


def reset_progress_all() -> None:
    """Используется в режиме FIRST — сбросить прогресс у всех аккаунтов."""
    with _conn() as c:
        c.execute(
            "UPDATE accounts SET last_task_id = 0, status = 'pending', "
            "last_error = NULL, updated_at = datetime('now')"
        )


def update_progress(account_id: int, last_task_id: int) -> None:
    with _conn() as c:
        c.execute(
            "UPDATE accounts SET last_task_id = ?, updated_at = datetime('now') "
            "WHERE id = ?",
            (last_task_id, account_id),
        )


def _parse_caldera_bridge_state(raw: str | None) -> dict[str, Any]:
    if raw is None or not str(raw).strip():
        return {}
    try:
        out = json.loads(raw)
        return out if isinstance(out, dict) else {}
    except json.JSONDecodeError:
        return {}


def get_caldera_bridge_state(account_id: int) -> dict[str, Any]:
    with _conn() as c:
        row = c.execute(
            "SELECT caldera_bridge_state FROM accounts WHERE id = ?",
            (account_id,),
        ).fetchone()
    if not row:
        return {}
    return _parse_caldera_bridge_state(row["caldera_bridge_state"])


def merge_caldera_bridge_state(account_id: int, patch: dict[str, Any]) -> None:
    cur = get_caldera_bridge_state(account_id)
    cur.update(patch)
    with _conn() as c:
        c.execute(
            "UPDATE accounts SET caldera_bridge_state = ?, updated_at = datetime('now') "
            "WHERE id = ?",
            (json.dumps(cur, ensure_ascii=False), account_id),
        )


def get_accounts_with_pending_bridge_claim() -> list[Account]:
    """Аккаунты со статусом любым, у кых в JSON есть source_tx и claim ещё не отмечен."""
    with _conn() as c:
        rows = c.execute(
            "SELECT * FROM accounts WHERE caldera_bridge_state IS NOT NULL "
            "AND TRIM(caldera_bridge_state) != '' "
            "AND TRIM(caldera_bridge_state) != '{}'"
        ).fetchall()
    out: list[Account] = []
    for r in rows:
        st = _parse_caldera_bridge_state(r["caldera_bridge_state"])
        if st.get("source_tx_hash") and not st.get("claim_done"):
            out.append(Account.from_row(r))
    return out


def mark_status(account_id: int, status: str, error: str | None = None) -> None:
    assert status in ("pending", "done", "error")
    with _conn() as c:
        c.execute(
            "UPDATE accounts SET status = ?, last_error = ?, "
            "updated_at = datetime('now') WHERE id = ?",
            (status, error, account_id),
        )


def stats() -> dict[str, int]:
    with _conn() as c:
        rows = c.execute(
            "SELECT status, COUNT(*) as n FROM accounts GROUP BY status"
        ).fetchall()
    out = {"pending": 0, "done": 0, "error": 0, "total": 0}
    for r in rows:
        out[r["status"]] = r["n"]
        out["total"] += r["n"]
    return out


def all_accounts_raw() -> Iterable[sqlite3.Row]:
    with _conn() as c:
        return c.execute(
            "SELECT id, address, proxy, proxy_type, region, status, last_task_id "
            "FROM accounts ORDER BY id"
        ).fetchall()
