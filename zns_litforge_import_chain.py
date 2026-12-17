"""
Liteforge: цепочка on-chain из zns.bio 7in1 (explorer + zns.bio.1x7har.har).

По умолчанию отправляются **общие** шаги как в ваших tx:
  sayGM → второй вызов на реестр → mint ZNS (factory ``0xf518…``) → deploy(address(0)).

Шаги NFT (``0x3bb39bdb`` коллекция + ``mint`` бейджа) **уникальны на кошелёк** — в импорт не включены;
можно включить только ``mint`` бейджа (фиксированный ``mint(1)``), см. ``ZNS_DB_IMPORT_7IN1_MINT_BADGE``.
Средний вызов (mint ZNS токена) по умолчанию включён (``ZNS_DB_IMPORT_7IN1_MIDDLE``); адрес/calldata —
``ZNS_7IN1_MIDDLE_TO`` / ``ZNS_7IN1_MIDDLE_DATA`` в ``config`` (пусто = дефолт из explorer tx …646f3).

Синхронный JSON-RPC (``urllib``) — вызывается из ``worker`` после успешной отработки сценария
(``ZNS_7IN1_AFTER_PIPELINE``), ранее — из импорта БД.
"""

from __future__ import annotations

import json
import random
import time
import urllib.error
import urllib.request
from typing import Any, List, Optional

from eth_account import Account as EthAccount
from eth_utils import to_checksum_address
from loguru import logger

import config

# Контракты — liteforge.explorer.caldera.xyz (tx из запроса пользователя)
ZNS_GM_REGISTRY = "0x780Ae565a4104b3099dAb72d9610656b94F1389F"
ZNS_DEPLOY_FACTORY = "0x673e15dc75D7a6e2409f310dEE5c6b27E95906D2"
ZNS_BADGE_NFT = "0x370f31A85Bc0B7981cAD15C1EB58eef1ee05657e"
# Средний шаг: liteforge.explorer …/tx/0xd4b2513d01c8f61322d211a9451c3de3c0c036c855972cdc0545f64e2e4646f3
ZNS_7IN1_MIDDLE_FACTORY_DEFAULT = "0xf518778A68c0646B8D52cCfE6440eC3B0fADdB1b"

# calldata из explorer
_DATA_SAY_GM = "0xd371cd500000000000000000000000000000000000000000000000000000000000000000"
_DATA_GM_SECOND = "0x86770afc0000000000000000000000000000000000000000000000000000000000000000"
_DATA_DEPLOY = "0x4c96a3890000000000000000000000000000000000000000000000000000000000000000"
_DATA_MINT_BADGE = "0xa0712d680000000000000000000000000000000000000000000000000000000000000001"
_DATA_MIDDLE_ZNS_TOKEN = (
    "0x0f4e24560000000000000000000000000000000000000000000000000000000000000080"
    "00000000000000000000000000000000000000000000000000000000000000c0"
    "000000000000000000000000000000000000000000000d3c21bcecceda1000000"
    "0000000000000000000000000000000000000000000000000000000000000012"
    "0000000000000000000000000000000000000000000000000000000000000009"
    "5a4e5320546f6b656e0000000000000000000000000000000000000000000000"
    "0000000000000000000000000000000000000000000000000000000000000003"
    "5a4e530000000000000000000000000000000000000000000000000000000000"
)


def _rpc(rpc_url: str, method: str, params: list[Any]) -> Any:
    payload = json.dumps(
        {"jsonrpc": "2.0", "id": random.randint(1, 10_000_000), "method": method, "params": params}
    ).encode("utf-8")
    req = urllib.request.Request(
        rpc_url,
        data=payload,
        headers={
            "Content-Type": "application/json",
            "User-Agent": "litvm-zns-import/1",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=90) as resp:
        j = json.loads(resp.read().decode("utf-8"))
    if j.get("error"):
        raise RuntimeError(str(j["error"]))
    return j.get("result")


def _wait_receipt(rpc_url: str, tx_hash: str, *, log_tag: str) -> bool:
    for _ in range(30):
        rcpt = _rpc(rpc_url, "eth_getTransactionReceipt", [tx_hash])
        if rcpt and rcpt.get("status") in ("0x1", 1):
            return True
        if rcpt and rcpt.get("status") in ("0x0", 0):
            logger.warning(f"{log_tag} tx reverted {tx_hash}")
            return False
        time.sleep(random.uniform(1.0, 2.2))
    logger.warning(f"{log_tag} receipt timeout {tx_hash}")
    return False


def _send_one(
    *,
    rpc_url: str,
    private_key: str,
    to_addr: str,
    data_hex: str,
    value_wei: int,
    gas_hint: int,
    log_tag: str,
) -> Optional[str]:
    from_addr = to_checksum_address(EthAccount.from_key(private_key).address)
    to_cs = to_checksum_address(to_addr)
    cid_hex = _rpc(rpc_url, "eth_chainId", [])
    chain_id = int(cid_hex, 16)
    gp_hex = _rpc(rpc_url, "eth_gasPrice", [])
    gas_price = int(gp_hex, 16)
    nonce_hex = _rpc(rpc_url, "eth_getTransactionCount", [from_addr, "pending"])
    nonce = int(nonce_hex, 16)
    try:
        est_hex = _rpc(
            rpc_url,
            "eth_estimateGas",
            [{"from": from_addr, "to": to_cs, "data": data_hex, "value": hex(int(value_wei))}],
        )
        gas = max(int(est_hex, 16), int(gas_hint))
    except Exception:
        gas = int(gas_hint)
    tx = {
        "chainId": chain_id,
        "nonce": nonce,
        "to": to_cs,
        "data": data_hex,
        "gas": gas,
        "gasPrice": gas_price,
        "value": int(value_wei),
        "from": from_addr,
    }
    signed = EthAccount.sign_transaction(tx, private_key=private_key)
    raw = signed.raw_transaction.hex()
    if not raw.startswith("0x"):
        raw = "0x" + raw
    tx_hash = _rpc(rpc_url, "eth_sendRawTransaction", [raw])
    logger.info(f"{log_tag} zns 7in1 tx {tx_hash} → {to_cs[:10]}…")
    return tx_hash


def run_zns_litforge_import_chain(
    private_key: str,
    *,
    address: str,
    rpc_url: Optional[str] = None,
) -> List[str]:
    """
    Отправить цепочку при импорте кошелька в БД.

    Возвращает список хэшей отправленных tx (пустой — всё пропущено или ошибка до send).
    """
    rpc = (rpc_url or getattr(config, "ZNS_DB_IMPORT_RPC_URL", None) or "").strip() or config.AYNI[
        "rpc"
    ]

    value_wei = int(getattr(config, "ZNS_DB_IMPORT_VALUE_WEI", 2 * 10**15))
    log_tag = f"[{to_checksum_address(address)}]"

    steps: list[tuple[str, str, int, int]] = [
        (ZNS_GM_REGISTRY, _DATA_SAY_GM, value_wei, 80_000),
        (ZNS_GM_REGISTRY, _DATA_GM_SECOND, value_wei, 80_000),
    ]

    if getattr(config, "ZNS_DB_IMPORT_7IN1_MIDDLE", True):
        mid_to = (getattr(config, "ZNS_7IN1_MIDDLE_TO", "") or "").strip() or ZNS_7IN1_MIDDLE_FACTORY_DEFAULT
        mid_data = (getattr(config, "ZNS_7IN1_MIDDLE_DATA", "") or "").strip() or _DATA_MIDDLE_ZNS_TOKEN
        if not mid_data.startswith("0x"):
            mid_data = "0x" + mid_data
        steps.append((to_checksum_address(mid_to), mid_data, value_wei, 750_000))

    steps.append((ZNS_DEPLOY_FACTORY, _DATA_DEPLOY, value_wei, 280_000))

    if getattr(config, "ZNS_DB_IMPORT_7IN1_MINT_BADGE", False):
        steps.append((ZNS_BADGE_NFT, _DATA_MINT_BADGE, value_wei, 200_000))

    hashes: list[str] = []
    for to_a, data, val, g_hint in steps:
        try:
            h = _send_one(
                rpc_url=rpc,
                private_key=private_key,
                to_addr=to_a,
                data_hex=data,
                value_wei=val,
                gas_hint=g_hint,
                log_tag=log_tag,
            )
            if h:
                hashes.append(h)
                _wait_receipt(rpc, h, log_tag=log_tag)
        except urllib.error.HTTPError as exc:
            logger.warning(f"{log_tag} zns 7in1 RPC HTTP {exc.code}: {exc.reason} — пропуск оставшихся шагов")
            break
        except Exception as exc:  # noqa: BLE001
            logger.warning(f"{log_tag} zns 7in1 шаг пропущен: {type(exc).__name__}: {exc}")
            break
    return hashes

