#!/usr/bin/env python3
"""
Удаляет из HAR тяжёлые media/font и промо-видео (ascii-liquid.webm и т.п.).

Пример:
  py tools/strip_har_media.py in.har out.har
"""
from __future__ import annotations

import json
import sys
from pathlib import Path


def _drop_entry(entry: dict) -> bool:
    """True = выкинуть запись."""
    url = ((entry.get("request") or {}).get("url") or "").lower()
    rt = (entry.get("_resourceType") or "").lower()

    if rt == "media":
        return True
    if rt == "font":
        return True
    if "ascii-liquid" in url:
        return True
    if url.endswith(".webm") or ".webm?" in url:
        return True
    if "/videos/" in url and "caldera" in url:
        return True
    if "/_next/static/media/" in url:
        return True
    return False


def main() -> int:
    if len(sys.argv) != 3:
        print("Usage: strip_har_media.py <input.har> <output.har>", file=sys.stderr)
        return 2
    inp, outp = Path(sys.argv[1]), Path(sys.argv[2])
    data = json.loads(inp.read_text(encoding="utf-8"))
    entries = (data.get("log") or {}).get("entries") or []
    kept = [e for e in entries if not _drop_entry(e)]
    removed = len(entries) - len(kept)
    data["log"]["entries"] = kept
    outp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"entries: {len(entries)} -> {len(kept)} (removed {removed})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
