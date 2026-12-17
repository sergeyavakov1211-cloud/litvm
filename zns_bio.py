"""
ZNS (zns.bio): NextAuth + SIWE — логика из отдельного клиента (Server Action nonce + HAR cookie-nonce).

HTTP через ``http_client.HttpClient`` (async curl_cffi). Логи — ``loguru`` в стиле фермы (префикс ``log_tag``).
"""

from __future__ import annotations

import json
import os
import re
import urllib.parse
from typing import Any, Mapping
from urllib.parse import unquote

from eth_account import Account as EthAccount
from eth_account.messages import encode_defunct
from eth_utils import to_checksum_address
from loguru import logger

import config
from http_client import HttpClient

# --- из HAR / test1: Server Action для nonce (обновлять после деплоя Next.js) ---
DEFAULT_NEXT_LOGIN_ACTION = "716f707e2b4b3fee6016f78a2310de46e966b892"
DEFAULT_NEXT_ROUTER_STATE_TREE = (
    "%5B%22%22%2C%7B%22children%22%3A%5B%22__PAGE__%22%2C%7B%7D%2C%22%2F%22%2C%22refresh%22%5D%7D%2Cnull%2Cnull%2Ctrue%5D"
)


def next_login_action_id(override: str | None = None) -> str:
    return (override or os.environ.get("ZNS_NEXT_LOGIN_ACTION") or DEFAULT_NEXT_LOGIN_ACTION).strip()


def next_router_state_tree(override: str | None = None) -> str:
    return (
        override or os.environ.get("ZNS_NEXT_ROUTER_STATE_TREE") or DEFAULT_NEXT_ROUTER_STATE_TREE
    ).strip()


def build_zns_signin_message(address: str, chain_id: int, nonce: str) -> str:
    """Текст «Sign in to zns.bio» для EIP-191 (как в HAR / MetaMask)."""
    addr = to_checksum_address(address)
    return (
        "Sign in to zns.bio\n\n"
        f"Wallet: {addr}\n"
        f"Chain ID: {chain_id}\n"
        f"Nonce: {nonce}\n\n"
        "This signature will be used to authenticate you on our platform."
    )


def parse_nonce_from_rsc_flight(text: str) -> str | None:
    """В ``text/x-component`` nonce как ``\\n1:\"<64 hex>\"`` (как в test1)."""
    m = re.search(r"\n\d+:\"([a-f0-9]{64})\"", text, re.IGNORECASE)
    return m.group(1).lower() if m else None


def nextauth_api(origin: str, subpath: str) -> str:
    base = origin.rstrip("/")
    p = subpath if subpath.startswith("/") else f"/{subpath}"
    return f"{base}/api/auth{p}"


def encode_form(body: Mapping[str, Any]) -> tuple[bytes, dict[str, str]]:
    flat = {k: str(v) for k, v in body.items()}
    data = urllib.parse.urlencode(flat).encode("utf-8")
    headers = {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"}
    return data, headers


def nextauth_credentials_success(status: int, data: Any) -> bool:
    if status != 200:
        return False
    if not isinstance(data, dict):
        return False
    if data.get("error"):
        return False
    url = str(data.get("url") or "")
    if "/api/auth/signin" in url:
        return False
    return True


def wallet_login_field_variants(message: str, signature: str, address: str) -> list[dict[str, str]]:
    """Запасные имена полей credentials (как в test1)."""
    addr = address
    sig = signature if signature.startswith("0x") else "0x" + signature
    out: list[dict[str, str]] = []
    seen: set[frozenset[tuple[str, str]]] = set()

    def add(d: dict[str, str]) -> None:
        key = frozenset(d.items())
        if key in seen:
            return
        seen.add(key)
        out.append(dict(d))

    add({"message": message, "signature": sig})
    add({"siweMessage": message, "siweSignature": sig})
    add({"msg": message, "sig": sig})
    add({"walletAddress": addr, "message": message, "signature": sig})
    add({"address": addr, "message": message, "signature": sig})
    add({"wallet": addr, "message": message, "signature": sig})
    add({"ethereumAddress": addr, "message": message, "signature": sig})
    return out


def attach_cookie_header(client: HttpClient, headers: dict[str, str]) -> None:
    if not getattr(config, "ZNS_AUTH_EXPLICIT_COOKIE_HEADER", True):
        return
    jar = client.session.cookies.get_dict()
    if not jar:
        return
    headers["Cookie"] = "; ".join(f"{name}={value}" for name, value in jar.items())


def csrf_cookie_csrf_and_nonce(client: HttpClient) -> tuple[str, str]:
    """
    Cookie ``__Secure-next-auth.csrf-token`` = ``csrfToken|nonce`` (nonce для строки подписи).
    """
    raw = None
    for name in (
        "__Secure-next-auth.csrf-token",
        "__Host-next-auth.csrf-token",
        "next-auth.csrf-token",
    ):
        v = client.session.cookies.get(name)
        if v:
            raw = v
            break
    if not raw:
        raise RuntimeError(
            "zns: нет cookie next-auth.csrf-token после GET /api/auth/csrf "
            "(нужна одна сессия curl на providers→csrf→callback)"
        )
    decoded = unquote(raw)
    parts = decoded.split("|", 1)
    if len(parts) != 2 or not parts[0].strip() or not parts[1].strip():
        raise RuntimeError(f"zns: неожиданный формат csrf-cookie: {decoded[:120]}")
    return parts[0].strip(), parts[1].strip()


async def zns_har_signout_twice(
    client: HttpClient,
    *,
    auth_ref_url: str,
    headers: dict[str, str],
    log_tag: str,
) -> None:
    if not getattr(config, "ZNS_AUTH_HAR_SIGNOUT", True):
        return
    attach_cookie_header(client, headers)
    async with client.get(config.ZNS["csrf_endpoint"], headers=headers) as r:
        text = await r.text()
        if r.status >= 400:
            raise RuntimeError(f"zns csrf (pre-signout) HTTP {r.status}: {text[:300]}")
    csrf_pre = (json.loads(text) or {}).get("csrfToken")
    if not csrf_pre:
        raise RuntimeError(f"zns csrfToken missing before signout: {text[:300]}")
    form = {"csrfToken": csrf_pre, "callbackUrl": auth_ref_url, "json": "true"}
    post_headers = dict(headers)
    post_headers["Content-Type"] = "application/x-www-form-urlencoded"
    attach_cookie_header(client, post_headers)
    signout_url = config.ZNS.get("signout_endpoint") or (
        config.ZNS["origin"].rstrip("/") + "/api/auth/signout"
    )
    for _ in range(2):
        async with client.post(signout_url, data=form, headers=post_headers) as r:
            await r.read()
    logger.info(f"{log_tag} zns: signout×2 (HAR) перед credentials")


async def fetch_wallet_login_nonce_rsc(
    client: HttpClient,
    *,
    origin: str,
    headers: dict[str, str],
    log_tag: str,
    next_action_id: str | None = None,
    next_router_state_tree_val: str | None = None,
) -> str:
    """Nonce через Server Action ``POST /`` (как test1)."""
    action = next_login_action_id(next_action_id)
    tree = next_router_state_tree(next_router_state_tree_val)
    url = origin.rstrip("/") + "/"
    h = {
        **headers,
        "Accept": "text/x-component",
        "Content-Type": "text/plain;charset=UTF-8",
        "Next-Action": action,
        "Next-Router-State-Tree": tree,
    }
    logger.debug(f"{log_tag} zns: POST / (Next-Action nonce), action={action[:16]}…")
    async with client.post(url, headers=h, data=b"[]") as r:
        text = await r.text()
        if r.status >= 400:
            raise RuntimeError(f"zns RSC nonce HTTP {r.status}: {text[:400]}")
    nonce = parse_nonce_from_rsc_flight(text)
    if not nonce:
        logger.warning(
            f"{log_tag} zns: nonce не найден в RSC; задайте ZNS_NEXT_LOGIN_ACTION из DevTools → POST / → Next-Action"
        )
        raise RuntimeError(f"zns RSC: nonce не распарсен, превью: {text[:400]}")
    logger.debug(f"{log_tag} zns: RSC nonce ok ({len(nonce)} hex)")
    return nonce


def _sign_siwe_message(msg_body: str, private_key: str, addr: str) -> str:
    eth_msg = encode_defunct(text=msg_body)
    signed = EthAccount.sign_message(eth_msg, private_key=private_key)
    recovered = EthAccount.recover_message(eth_msg, signature=signed.signature)
    if to_checksum_address(recovered).lower() != addr.lower():
        raise RuntimeError(
            f"zns: recover_message → {recovered}, ожидался {addr} (ошибка подписи EIP-191)"
        )
    sig = signed.signature.hex()
    return sig if sig.startswith("0x") else "0x" + sig


async def _post_credentials_and_session(
    client: HttpClient,
    *,
    addr: str,
    msg_body: str,
    sig: str,
    csrf_json: str,
    auth_ref_url: str,
    headers: dict[str, str],
    log_tag: str,
) -> str:
    post_headers = dict(headers)
    post_headers["Content-Type"] = "application/x-www-form-urlencoded; charset=UTF-8"
    form = {
        "message": msg_body,
        "signature": sig,
        "address": addr,
        "redirect": "false",
        "csrfToken": csrf_json,
        "callbackUrl": auth_ref_url,
        "json": "true",
    }
    attach_cookie_header(client, post_headers)
    async with client.post(
        config.ZNS["callback_credentials_endpoint"], data=form, headers=post_headers
    ) as r:
        text = await r.text()
        st = r.status
    if st >= 400:
        raise RuntimeError(f"zns auth callback HTTP {st}: {text[:300]}")
    try:
        data: Any = json.loads(text)
    except Exception:
        data = {}
    cred_ok = nextauth_credentials_success(st, data)
    if not cred_ok:
        for extra in wallet_login_field_variants(msg_body, sig, addr):
            body = {"csrfToken": csrf_json, "callbackUrl": auth_ref_url, "json": "true", **extra}
            enc, hdr = encode_form(body)
            merged = {**post_headers, **hdr}
            attach_cookie_header(client, merged)
            async with client.post(
                config.ZNS["callback_credentials_endpoint"], data=enc, headers=merged
            ) as r2:
                t2 = await r2.text()
                st2 = r2.status
            if st2 >= 400:
                continue
            try:
                d2: Any = json.loads(t2)
            except Exception:
                continue
            if nextauth_credentials_success(st2, d2):
                logger.debug(f"{log_tag} zns: credentials приняты (вариант полей)")
                cred_ok = True
                break
        if not cred_ok:
            raise RuntimeError(f"zns auth callback отклонён: {text[:300]}")

    attach_cookie_header(client, headers)
    async with client.get(config.ZNS["session_endpoint"], headers=headers) as r:
        sess_text = await r.text()
        if r.status >= 400:
            raise RuntimeError(f"zns session HTTP {r.status}: {sess_text[:300]}")
    logger.debug(f"{log_tag} zns: session получена ({len(sess_text)} байт)")
    return sess_text


async def zns_curl_credentials_rsc(
    client: HttpClient,
    *,
    address: str,
    private_key: str,
    auth_ref_url: str,
    headers: dict[str, str],
    log_tag: str,
    sign_in_chain_id: int | None = None,
) -> str:
    """
    Вход кошельком: nonce из Server Action → SIWE → GET csrf → POST credentials → GET session.
    """
    chain = int(sign_in_chain_id if sign_in_chain_id is not None else config.ZNS_CHAIN_ID)
    addr = to_checksum_address(address)
    origin = config.ZNS["origin"].rstrip("/")

    attach_cookie_header(client, headers)
    await zns_har_signout_twice(client, auth_ref_url=auth_ref_url, headers=headers, log_tag=log_tag)

    nonce = await fetch_wallet_login_nonce_rsc(client, origin=origin, headers=dict(headers), log_tag=log_tag)
    msg_body = build_zns_signin_message(addr, chain, nonce)
    sig = _sign_siwe_message(msg_body, private_key, addr)
    logger.debug(f"{log_tag} zns: SIWE подпись (RSC nonce), chain_id={chain}")

    attach_cookie_header(client, headers)
    async with client.get(config.ZNS["csrf_endpoint"], headers=headers) as r:
        text = await r.text()
        if r.status >= 400:
            raise RuntimeError(f"zns csrf HTTP {r.status}: {text[:300]}")
    csrf_json = (json.loads(text) or {}).get("csrfToken")
    if not csrf_json:
        raise RuntimeError(f"zns csrf token missing: {text[:300]}")

    return await _post_credentials_and_session(
        client,
        addr=addr,
        msg_body=msg_body,
        sig=sig,
        csrf_json=csrf_json,
        auth_ref_url=auth_ref_url,
        headers=headers,
        log_tag=log_tag,
    )


async def zns_curl_credentials_har_cookie(
    client: HttpClient,
    *,
    address: str,
    private_key: str,
    auth_ref_url: str,
    headers: dict[str, str],
    log_tag: str,
) -> str:
    """
    Вход как в HAR: signout×2 → providers → csrf → nonce из cookie → SIWE → credentials → session.
    """
    addr = to_checksum_address(address)

    attach_cookie_header(client, headers)
    await zns_har_signout_twice(client, auth_ref_url=auth_ref_url, headers=headers, log_tag=log_tag)

    async with client.get(config.ZNS["providers_endpoint"], headers=headers) as r:
        _ = await r.text()
        if r.status >= 400:
            raise RuntimeError(f"zns providers HTTP {r.status}")

    attach_cookie_header(client, headers)
    async with client.get(config.ZNS["csrf_endpoint"], headers=headers) as r:
        text = await r.text()
        if r.status >= 400:
            raise RuntimeError(f"zns csrf HTTP {r.status}: {text[:300]}")
    csrf_json = (json.loads(text) or {}).get("csrfToken")
    if not csrf_json:
        raise RuntimeError(f"zns csrf token missing: {text[:300]}")

    cookie_csrf, nonce = csrf_cookie_csrf_and_nonce(client)
    if cookie_csrf != csrf_json:
        raise RuntimeError(
            "zns: csrf в cookie не совпадает с ответом /api/auth/csrf "
            "(прокси/другая сессия обнулили cookie jar — без этого будет 401)"
        )

    msg_body = build_zns_signin_message(addr, int(config.ZNS_CHAIN_ID), nonce)
    sig = _sign_siwe_message(msg_body, private_key, addr)
    logger.debug(f"{log_tag} zns: SIWE подпись (cookie nonce), chain_id={config.ZNS_CHAIN_ID}")

    return await _post_credentials_and_session(
        client,
        addr=addr,
        msg_body=msg_body,
        sig=sig,
        csrf_json=csrf_json,
        auth_ref_url=auth_ref_url,
        headers=headers,
        log_tag=log_tag,
    )


async def zns_curl_wallet_login(
    client: HttpClient,
    *,
    address: str,
    private_key: str,
    auth_ref_url: str,
    headers: dict[str, str],
    log_tag: str,
) -> str:
    """
    Режим ``config.ZNS_AUTH_NONCE_MODE``:
    ``rsc`` — Server Action (test1); ``cookie`` — HAR / cookie-nonce;
    ``auto`` — сначала RSC, при ``RuntimeError`` — cookie.
    """
    mode = getattr(config, "ZNS_AUTH_NONCE_MODE", "auto").strip().lower()
    if mode == "rsc":
        return await zns_curl_credentials_rsc(
            client,
            address=address,
            private_key=private_key,
            auth_ref_url=auth_ref_url,
            headers=headers,
            log_tag=log_tag,
        )
    if mode == "cookie":
        return await zns_curl_credentials_har_cookie(
            client,
            address=address,
            private_key=private_key,
            auth_ref_url=auth_ref_url,
            headers=headers,
            log_tag=log_tag,
        )
    if mode == "auto":
        try:
            return await zns_curl_credentials_rsc(
                client,
                address=address,
                private_key=private_key,
                auth_ref_url=auth_ref_url,
                headers=headers,
                log_tag=log_tag,
            )
        except RuntimeError as exc:
            logger.warning(f"{log_tag} zns (auto): RSC не прошёл ({exc}), fallback HAR cookie…")
            return await zns_curl_credentials_har_cookie(
                client,
                address=address,
                private_key=private_key,
                auth_ref_url=auth_ref_url,
                headers=headers,
                log_tag=log_tag,
            )
    logger.warning(f"{log_tag} zns: неизвестный ZNS_AUTH_NONCE_MODE={mode!r}, использую cookie")
    return await zns_curl_credentials_har_cookie(
        client,
        address=address,
        private_key=private_key,
        auth_ref_url=auth_ref_url,
        headers=headers,
        log_tag=log_tag,
    )
