#!/usr/bin/env sh
set -eu

cd "$(dirname "$0")"

if command -v python3.12 >/dev/null 2>&1; then
    exec python3.12 run.py
fi

if command -v python3 >/dev/null 2>&1; then
    exec python3 run.py
fi

if command -v python >/dev/null 2>&1; then
    exec python run.py
fi

echo "Python 3.12+ is required. Install it from https://www.python.org/downloads/ and run again." >&2
exit 1
