"""
Telegram-уведомления о завершении пайплайна кошелька.

Отправка: POST https://api.telegram.org/bot<token>/sendMessage
При необходимости — через прокси (TG_PROXY_URL или прокси кошелька).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from loguru import logger

import config
from http_client import HttpClient

# Шаблон по умолчанию (Markdown). Переопределение: TG_WALLET_TEMPLATE_FILE → путь к .txt
DEFAULT_WALLET_SUMMARY_TEMPLATE = """💼 *Wallet completed its work:*
`{wallet_address}`

📋 *Task Summary:*
✅ Completed Tasks: {completed_count}
❌ Uncompleted Tasks: {failed_count}

🔍 *Details:*

Completed Tasks:
{completed_tasks_list}

Uncompleted Tasks:
{failed_tasks_list}

📊 *Overall Progress:*
Completed Wallets: {processed_count}/{total_count}
Processed Wallets: {processed_count}/{total_count} с отправкой через прокси
"""


def _load_template() -> str:
    path = (getattr(config, "TG_WALLET_TEMPLATE_FILE", None) or "").strip()
    if path:
        p = Path(path)
        if p.is_file():
            return p.read_text(encoding="utf-8")
        logger.warning(f"TG_WALLET_TEMPLATE_FILE не найден: {path}, шаблон по умолчанию")
    return DEFAULT_WALLET_SUMMARY_TEMPLATE


def format_wallet_summary_message(
    *,
    wallet_address: str,
    completed_steps: list[str],
    failed_steps: list[str],
    processed_count: int,
    total_count: int,
    template: str | None = None,
) -> str:
    tpl = template if template is not None else _load_template()
    completed_tasks_list = "\n".join(f"• {s}" for s in completed_steps) if completed_steps else "—"
    failed_tasks_list = "\n".join(f"• {s}" for s in failed_steps) if failed_steps else "—"
    return tpl.format(
        wallet_address=wallet_address,
        completed_count=len(completed_steps),
        failed_count=len(failed_steps),
        completed_tasks_list=completed_tasks_list,
        failed_tasks_list=failed_tasks_list,
        processed_count=processed_count,
        total_count=total_count,
    )


async def send_telegram_text(
    text: str,
    *,
    bot_token: str,
    chat_id: str,
    parse_mode: str | None,
    proxy_url: str | None,
    verify_ssl: bool,
) -> None:
    url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
    payload: dict[str, Any] = {"chat_id": chat_id, "text": text}
    if parse_mode:
        payload["parse_mode"] = parse_mode

    async with HttpClient(
        impersonate="chrome120",
        proxy=proxy_url or None,
        timeout=45.0,
        verify=verify_ssl,
    ) as client:
        async with client.post(url, json=payload) as r:
            body = await r.text()
            if r.status >= 400:
                # Fallback: без разметки (часто 400 из-за символов в именах шагов)
                if parse_mode:
                    payload.pop("parse_mode", None)
                    async with client.post(url, json=payload) as r2:
                        body2 = await r2.text()
                        if r2.status >= 400:
                            raise RuntimeError(
                                f"Telegram HTTP {r2.status}: {body2[:300]}"
                            )
                    return
                raise RuntimeError(f"Telegram HTTP {r.status}: {body[:300]}")


async def notify_wallet_finished(
    *,
    wallet_address: str,
    completed_steps: list[str],
    failed_steps: list[str],
    processed_count: int,
    total_count: int,
    proxy_url: str | None,
) -> None:
    if not getattr(config, "TG_NOTIFICATIONS", False):
        return
    token = (getattr(config, "TG_BOT_TOKEN", None) or "").strip()
    chat_id = (getattr(config, "TG_CHAT_ID", None) or "").strip()
    if not token or not chat_id:
        return

    raw_mode = (getattr(config, "TG_PARSE_MODE", None) or "Markdown").strip()
    parse_mode: str | None = raw_mode if raw_mode.lower() not in ("", "none", "off") else None

    text = format_wallet_summary_message(
        wallet_address=wallet_address,
        completed_steps=completed_steps,
        failed_steps=failed_steps,
        processed_count=processed_count,
        total_count=total_count,
    )

    verify_ssl = bool(getattr(config, "VERIFY_SSL", True))
    try:
        await send_telegram_text(
            text,
            bot_token=token,
            chat_id=chat_id,
            parse_mode=parse_mode,
            proxy_url=proxy_url,
            verify_ssl=verify_ssl,
        )
        logger.info(f"[{wallet_address}] Telegram: сводка отправлена")
    except Exception as exc:  # noqa: BLE001
        logger.warning(f"[{wallet_address}] Telegram: не отправлено — {type(exc).__name__}: {exc}")
