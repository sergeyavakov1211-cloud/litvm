"""
On-chain .lit registration on Liteforge (calldata from HAR zns.biodomenrandomregistration).

Patches owner (20 bytes) and 10-byte ASCII domain label inside fixed ``eth_estimateGas`` data
from that HAR (840 hex chars + ``0x`` prefix on use).
"""

from __future__ import annotations

import random
import string

from eth_utils import to_checksum_address

_ZNS_REGISTER_BODY_TEMPLATE_HEX = (
    "3a99d4eb00000000000000000000000000000000000000000000000000000000000000a0"
    "00000000000000000000000000000000000000000000000000000000000000e0"
    "0000000000000000000000000000000000000000000000000000000000000160"
    "00000000000000000000000005bb279648e4e4cbcdecf2d4d6ec310999d444e7"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000001"
    "0000000000000000000000002fa61740ab41b879f82cbba7735857d07e569cb5"
    "0000000000000000000000000000000000000000000000000000000000000001"
    "0000000000000000000000000000000000000000000000000000000000000020"
    "000000000000000000000000000000000000000000000000000000000000000a"
    "6267686266646866666800000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000001"
    "0000000000000000000000000000000000000000000000000000000000000001"
)

assert len(_ZNS_REGISTER_BODY_TEMPLATE_HEX) == 840

_OWNER_HEX_START = 416
_OWNER_HEX_LEN = 40
_DOMAIN_HEX_START = 648
_DOMAIN_HEX_LEN = 20


def random_zns_label(length: int) -> str:
    """Lowercase a-z; ``length`` must match template (10 for this HAR)."""
    if length < 3 or length > 32:
        raise ValueError("length must be 3..32")
    return "".join(random.choice(string.ascii_lowercase) for _ in range(length))


def build_zns_register_calldata(*, owner_address: str, domain_label: str) -> str:
    """
    Build ``data`` for a legacy tx to ``config.ZNS_RPC_CONTRACT``.

    ``domain_label`` is the bare label (no ``.lit``). Must be exactly 10 ASCII characters
    for this HAR-derived template.
    """
    ow = to_checksum_address(owner_address).lower().replace("0x", "")
    if len(ow) != _OWNER_HEX_LEN:
        raise ValueError("owner must be 20-byte EVM address")

    dom = domain_label.encode("ascii").hex()
    if len(dom) != _DOMAIN_HEX_LEN:
        raise ValueError(
            f"domain_label must be {_DOMAIN_HEX_LEN // 2} ASCII chars for this template; "
            f"got {len(domain_label)!r}"
        )

    h = _ZNS_REGISTER_BODY_TEMPLATE_HEX
    patched = (
        h[:_OWNER_HEX_START]
        + ow
        + h[_OWNER_HEX_START + _OWNER_HEX_LEN : _DOMAIN_HEX_START]
        + dom
        + h[_DOMAIN_HEX_START + _DOMAIN_HEX_LEN :]
    )
    assert len(patched) == len(h)

    return "0x" + patched
