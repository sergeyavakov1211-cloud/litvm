"""
Sepolia PoW faucet https://sepolia-faucet.pk910.de/

Только «софт»: REST `/api/*`, WebSocket `/ws/pow`, Argon2 через `argon2-cffi`, капчи через 2Captcha
(`TWOCAPTCHA_API_KEY` / `CAPTCHA_API_KEY`): reCAPTCHA на старте сессии; hCaptcha на claim, если
в конфиге крана `modules.captcha.requiredForClaim` (тогда задайте `SEPOLIA_PK910_HCAPTCHA_SITEKEY`).

Браузер (Playwright/patchright) не используется.
"""

from __future__ import annotations

from typing import Any, Awaitable, Callable

from sepolia_pk910_http import sepolia_pk910_prefund_http


async def sepolia_pk910_prefund(ctx: Any) -> None:
    await sepolia_pk910_prefund_http(ctx)


def sepolia_pk910_steps() -> list[tuple[str, Callable[[Any], Awaitable[None]]]]:
    return [("sepolia_pk910_prefund", sepolia_pk910_prefund)]
