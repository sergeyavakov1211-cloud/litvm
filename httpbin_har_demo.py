"""
Minimal HAR replay demo.

Run without a real HAR:
    py -3 httpbin_har_demo.py

Run with a real exported HAR:
    py -3 httpbin_har_demo.py har/my_requests.har

How to replace the demo with a real HAR:
    1. Open DevTools -> Network.
    2. Enable "Preserve log".
    3. Do the target action in the site.
    4. Save all as HAR into har/my_requests.har.
    5. Run: py -3 httpbin_har_demo.py har/my_requests.har

Keep only meaningful API requests in should_replay_url(). Static assets, images,
fonts, analytics, and websocket/SSE endpoints are usually not useful for a farm.
"""

from __future__ import annotations

import asyncio
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from http_client import HttpClient


DEMO_HAR: dict[str, Any] = {
    "log": {
        "version": "1.2",
        "creator": {"name": "httpbin_har_demo", "version": "1.0"},
        "entries": [
            {
                "request": {
                    "method": "GET",
                    "url": "https://httpbin.org/get?source=inline-demo",
                    "headers": [
                        {"name": "Accept", "value": "application/json"},
                        {"name": "User-Agent", "value": "litvm-har-demo/1.0"},
                    ],
                }
            },
            {
                "request": {
                    "method": "POST",
                    "url": "https://httpbin.org/post",
                    "headers": [
                        {"name": "Accept", "value": "application/json"},
                        {"name": "Content-Type", "value": "application/json"},
                        {"name": "User-Agent", "value": "litvm-har-demo/1.0"},
                    ],
                    "postData": {
                        "mimeType": "application/json",
                        "text": json.dumps(
                            {
                                "wallet": "0x0000000000000000000000000000000000000000",
                                "action": "demo",
                            },
                            separators=(",", ":"),
                        ),
                    },
                }
            },
            {
                "request": {
                    "method": "GET",
                    "url": "https://httpbin.org/anything/final-check",
                    "headers": [
                        {"name": "Accept", "value": "application/json"},
                        {"name": "User-Agent", "value": "litvm-har-demo/1.0"},
                    ],
                }
            },
        ],
    }
}


@dataclass(frozen=True)
class HarRequest:
    index: int
    method: str
    url: str
    headers: dict[str, str]
    body: bytes | None


SKIP_HEADERS = {
    ":authority",
    ":method",
    ":path",
    ":scheme",
    "accept-encoding",
    "connection",
    "content-length",
    "cookie",
    "host",
}


def should_replay_url(url: str) -> bool:
    """Edit this filter for a real HAR."""
    blocked_suffixes = (
        ".css",
        ".js",
        ".map",
        ".png",
        ".jpg",
        ".jpeg",
        ".svg",
        ".webp",
        ".ico",
        ".woff",
        ".woff2",
    )
    low = url.lower()
    if low.endswith(blocked_suffixes):
        return False

    # Demo allows all httpbin requests. For a real HAR, narrow this:
    # return "target.site" in low and "/api/" in low
    return low.startswith("https://httpbin.org/") or "/api/" in low


def load_har_source(path: Path | None) -> dict[str, Any]:
    if path is None:
        return DEMO_HAR
    return json.loads(path.read_text(encoding="utf-8"))


def parse_har_requests(har: dict[str, Any]) -> list[HarRequest]:
    entries = har.get("log", {}).get("entries", [])
    out: list[HarRequest] = []

    for index, entry in enumerate(entries):
        req = entry.get("request", {})
        method = str(req.get("method", "GET")).upper()
        url = str(req.get("url", ""))
        if not url or not should_replay_url(url):
            continue

        headers: dict[str, str] = {}
        for item in req.get("headers", []):
            name = str(item.get("name", ""))
            value = str(item.get("value", ""))
            if not name:
                continue
            if name.lower() in SKIP_HEADERS or name.startswith(":"):
                continue
            headers[name] = value

        body: bytes | None = None
        post_data = req.get("postData")
        if isinstance(post_data, dict) and "text" in post_data:
            body = str(post_data["text"]).encode("utf-8")

        out.append(
            HarRequest(
                index=index,
                method=method,
                url=url,
                headers=headers,
                body=body,
            )
        )

    return out


async def replay_requests(requests: list[HarRequest]) -> None:
    async with HttpClient(impersonate="chrome120", timeout=60, verify=True) as client:
        for step, req in enumerate(requests, start=1):
            async with client.request(
                req.method,
                req.url,
                headers=req.headers,
                data=req.body,
            ) as resp:
                text = await resp.text()
                if resp.status >= 400:
                    raise RuntimeError(
                        f"step={step} har_index={req.index} HTTP {resp.status}: "
                        f"{text[:300]}"
                    )

                print(
                    f"[{step}/{len(requests)}] {req.method} {req.url} -> "
                    f"HTTP {resp.status}"
                )


async def main() -> None:
    har_path = Path(sys.argv[1]) if len(sys.argv) > 1 else None
    har = load_har_source(har_path)
    requests = parse_har_requests(har)
    if not requests:
        raise RuntimeError("No replayable requests found in HAR")

    source = str(har_path) if har_path else "built-in httpbin demo"
    print(f"Source: {source}")
    print(f"Replayable requests: {len(requests)}")
    await replay_requests(requests)
    print("Done")


if __name__ == "__main__":
    asyncio.run(main())
