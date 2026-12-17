"""Normalize data/proxies.txt: [STATIC] + http:// scheme."""
from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PROXIES = ROOT / "data" / "proxies.txt"


def normalize_line(raw: str) -> str | None:
    s = raw.strip()
    if not s or s.startswith("#"):
        return None
    if s.upper().startswith("[STATIC]"):
        s = s[8:].strip()
    if s.upper().startswith("[ROTATING]"):
        s = s[10:].strip()
        prefix = "[ROTATING] "
    else:
        prefix = "[STATIC] "
    low = s.lower()
    if not (low.startswith("http://") or low.startswith("https://") or low.startswith("socks")):
        s = "http://" + s
    return prefix + s


def main() -> None:
    lines = PROXIES.read_text(encoding="utf-8").splitlines()
    body = [normalize_line(x) for x in lines]
    body = [x for x in body if x]
    out = [
        "# ProxyShard sticky (plan-limited-country-any-sid-*) — one line per account",
        "# Format: [STATIC] http://user:pass@host:port",
        "",
        *body,
    ]
    PROXIES.write_text("\n".join(out) + "\n", encoding="utf-8")
    print(f"wrote {len(body)} proxies to {PROXIES}")


if __name__ == "__main__":
    main()
