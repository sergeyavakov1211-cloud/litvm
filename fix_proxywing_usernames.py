"""
Один раз чинит сломанные proxywing-username'ы в data/accounts.db.

Шаблон сломанной строки (отсутствует `Random,` между `country-` и `rs-session-`):
    http://pkg-private2-country-rs-session-XXXX:password@quality.proxywing.com:8888

proxywing парсит такое как `country=rs-session-XXXX` (невалидная страна) и
ИГНОРИРУЕТ rs-session — пользователь падает в общий ротейшн-пул, exit-IP
меняется каждое TCP-подключение, pk910 валит токен 2Captcha как INVALID_CAPTCHA
(из-за расхождения IP воркера и сабмиттера).

Что делает скрипт:
  1. снимает .bak-копию БД,
  2. правит username → `pkg-private2-country-Random,rs-session-XXXX`,
  3. одновременно ставит `proxy_type='static'` — sticky-session это static, а не rotating.

Запуск:
    py -3 fix_proxywing_usernames.py             # dry-run, ничего не пишет
    py -3 fix_proxywing_usernames.py --apply     # реально правит БД
"""

from __future__ import annotations

import argparse
import pathlib
import re
import shutil
import sqlite3
import sys
import time
from urllib.parse import urlparse, urlunparse

ROOT = pathlib.Path(__file__).resolve().parent
DB_PATH = ROOT / "data" / "accounts.db"

# pkg-private2-country-<X>,rs-session-… где <X> != "Random", "<COUNTRY>" итд.
# Бьём именно вариант, когда после `country-` сразу идёт `rs-session-` без запятой.
BAD_USER_RE = re.compile(
    r"^(pkg-private[0-9]*-country)-(rs-session-[A-Za-z0-9]+)$",
    re.IGNORECASE,
)


def _fix_proxy_url(url: str) -> str | None:
    """Возвращает исправленный URL или None, если ничего чинить не нужно."""
    if not url:
        return None
    p = urlparse(url)
    user = p.username or ""
    pw = p.password or ""
    if not user:
        return None
    m = BAD_USER_RE.match(user)
    if not m:
        return None
    new_user = f"{m.group(1)}-Random,{m.group(2)}"
    auth = f"{new_user}:{pw}" if pw else new_user
    netloc = f"{auth}@{p.hostname}"
    if p.port:
        netloc += f":{p.port}"
    return urlunparse((p.scheme, netloc, p.path, p.params, p.query, p.fragment))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--apply", action="store_true", help="реально записать изменения в БД")
    args = ap.parse_args()

    if not DB_PATH.is_file():
        print(f"[fix] нет БД: {DB_PATH}")
        return 2

    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    rows = conn.execute(
        "SELECT id, address, proxy_type, proxy FROM accounts ORDER BY id"
    ).fetchall()
    fixes: list[tuple[int, str, str, str, str]] = []
    for r in rows:
        new_url = _fix_proxy_url(r["proxy"] or "")
        if new_url is None:
            continue
        fixes.append((r["id"], r["address"], r["proxy_type"] or "", r["proxy"], new_url))

    if not fixes:
        print("[fix] сломанных строк не найдено — БД чистая")
        return 0

    print(f"[fix] найдено {len(fixes)} аккаунтов с битым username:")
    for aid, addr, old_type, old_url, new_url in fixes:
        print(f"  id={aid} addr={addr}")
        print(f"    type: {old_type or '<none>'} -> static")
        print(f"    OLD : {old_url}")
        print(f"    NEW : {new_url}")

    if not args.apply:
        print("\n[fix] dry-run. Перезапустите с --apply, чтобы записать изменения.")
        return 0

    bak = DB_PATH.with_suffix(DB_PATH.suffix + f".bak-{int(time.time())}")
    shutil.copy2(DB_PATH, bak)
    print(f"[fix] backup → {bak}")

    cur = conn.cursor()
    for aid, _, _, _, new_url in fixes:
        cur.execute(
            "UPDATE accounts SET proxy=?, proxy_type='static' WHERE id=?",
            (new_url, aid),
        )
    conn.commit()
    conn.close()
    print(f"[fix] OK: обновлено {len(fixes)} строк")
    return 0


if __name__ == "__main__":
    sys.exit(main())
