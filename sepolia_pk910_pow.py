"""Argon2 PoW helpers compatible with pk910 PoWFaucet (PoWWorker.ts + hash_a2.c)."""

from __future__ import annotations

import base64
from typing import Any

from argon2.low_level import Type, hash_secret_raw


def base64_to_hex(b64: str) -> str:
    return base64.b64decode(b64).hex()


def get_pow_params_str(pow_params: dict[str, Any], difficulty: int) -> str:
    a = str(pow_params.get("a") or "")
    if a == "argon2":
        return (
            f"{a}|{int(pow_params['t'])}|{int(pow_params['v'])}|{int(pow_params['i'])}|"
            f"{int(pow_params['m'])}|{int(pow_params['p'])}|{int(pow_params['l'])}|{int(difficulty)}"
        )
    raise NotImplementedError(f"unsupported pow algo: {a!r}")


def get_difficulty_mask(difficulty: int) -> str:
    byte_count = difficulty // 8 + 1
    bit_count = difficulty - (byte_count - 1) * 8
    max_value = 2 ** (8 - bit_count)
    mask = format(max_value, "x")
    return mask.zfill(byte_count * 2)


def _argon2_type(t: int) -> Type:
    if t == 0:
        return Type.D
    if t == 1:
        return Type.I
    if t == 2:
        return Type.ID
    raise ValueError(f"unknown argon2 type t={t}")


def pk910_argon2_hash_hex(nonce: int, preimage_b64: str, pow_params: dict[str, Any]) -> str:
    nh = f"{nonce:x}"
    if len(nh) < 16:
        nh = ("0000000000000000"[: 16 - len(nh)] + nh)
    secret = bytes.fromhex(nh)
    salt = bytes.fromhex(base64_to_hex(preimage_b64))
    return hash_secret_raw(
        secret=secret,
        salt=salt,
        time_cost=int(pow_params["i"]),
        memory_cost=int(pow_params["m"]),
        parallelism=int(pow_params["p"]),
        hash_len=int(pow_params["l"]),
        type=_argon2_type(int(pow_params["t"])),
        version=int(pow_params["v"]),
    ).hex()


def check_nonce_meets_difficulty(
    nonce: int, preimage_b64: str, pow_params: dict[str, Any], difficulty: int
) -> str | None:
    dmask = get_difficulty_mask(difficulty)
    try:
        hx = pk910_argon2_hash_hex(nonce, preimage_b64, pow_params)
    except Exception:
        return None
    start = hx[: len(dmask)]
    if len(start) != len(dmask):
        return None
    if start <= dmask:
        return hx
    return None


def verify_meets_difficulty(
    nonce: int, preimage_b64: str, pow_params: dict[str, Any], difficulty: int
) -> bool:
    return check_nonce_meets_difficulty(nonce, preimage_b64, pow_params, difficulty) is not None
