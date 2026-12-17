from __future__ import annotations

# Midashand registration / rewards / market endpoints
MIDAS = {
    "origin": "https://www.midashand.xyz",
    "api": "https://predict-testnet-api.midashand.xyz",
    "nonce_endpoint": "https://predict-testnet-api.midashand.xyz/api/auth/nonce",
    "wallet_auth_endpoint": "https://predict-testnet-api.midashand.xyz/api/auth/wallet",
    "login_endpoint": "https://predict-testnet-api.midashand.xyz/api/auth/wallet/login",
    "register_endpoint": "https://predict-testnet-api.midashand.xyz/api/auth/wallet/register",
    "csrf_endpoint": "https://www.midashand.xyz/api/auth/csrf",
    "providers_endpoint": "https://www.midashand.xyz/api/auth/providers",
    "callback_credentials_endpoint": "https://www.midashand.xyz/api/auth/callback/credentials",
    "session_endpoint": "https://www.midashand.xyz/api/auth/session",
    "me_endpoint": "https://predict-testnet-api.midashand.xyz/api/users/me",
    "referral_apply_endpoint": "https://predict-testnet-api.midashand.xyz/api/referral/apply",
    "referral_status_endpoint": "https://predict-testnet-api.midashand.xyz/api/referral/status",
    "quests_status_endpoint": "https://predict-testnet-api.midashand.xyz/api/quests/status",
    "quests_start_endpoint": "https://predict-testnet-api.midashand.xyz/api/quests/start",
    "quests_claim_endpoint": "https://predict-testnet-api.midashand.xyz/api/quests/claim",
    "points_balance_endpoint": "https://predict-testnet-api.midashand.xyz/api/points/balance",
    "turnstile_sitekey": "0x4AAAAAADBuL4jfcuLoSewv",
}
MIDAS_MARKET_IDS = ("0x6469facb8faba48b62c96c1a2f409ae87b2fe226",)
MIDAS_USDC_TOKEN = "0xd5118dee968d1533b2a57ab66c266010ad8957fa"
MIDAS_POSITION_TOKEN = "0x57b4b98e9e2bacc4acd53ca0d3b3e4a3e1ce81a9"

MIDAS_BUY_APPROVE_TEMPLATE = {
    "chainId": 4441,
    "to": "0xd5118dee968d1533b2a57ab66c266010ad8957fa",
    "data": "0x095ea7b30000000000000000000000006469facb8faba48b62c96c1a2f409ae87b2fe22600000000000000000000000000000000000000000000000000000000058d8077",
    "value": 0,
    "gas": 45000,
    "gasPrice": 12000000,
}
MIDAS_BUY_TX_TEMPLATE = {
    "chainId": 4441,
    "to": "0x6469facb8faba48b62c96c1a2f409ae87b2fe226",
    "data": "0x0a1c55e6000000000000000000000000000000000000000000000000000000000000006000000000000000000000000000000000000000000000000000000000000000a000000000000000000000000000000000000000000000000000000000058d8077000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000bb4b457",
    "value": 0,
    "gas": 740000,
    "gasPrice": 12000000,
}
MIDAS_SELL_APPROVE_TEMPLATE = {
    "chainId": 4441,
    "to": "0x57b4b98e9e2bacc4acd53ca0d3b3e4a3e1ce81a9",
    "data": "0xa22cb4650000000000000000000000006469facb8faba48b62c96c1a2f409ae87b2fe2260000000000000000000000000000000000000000000000000000000000000001",
    "value": 0,
    "gas": 82000,
    "gasPrice": 12000000,
}
MIDAS_SELL_TX_TEMPLATE = {
    "chainId": 4441,
    "to": "0x6469facb8faba48b62c96c1a2f409ae87b2fe226",
    "data": "0xdffdd5d3000000000000000000000000000000000000000000000000000000000000006000000000000000000000000000000000000000000000000000000000000000a00000000000000000000000000000000000000000000000000000000000fbcbc90000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000002ed2d16",
    "value": 0,
    "gas": 700000,
    "gasPrice": 12000000,
}

# OnChainGM (Supabase URL + anon key подтягиваются из сайта в runtime, см. har_player)
ONCHAINGM_URI = "https://onchaingm.com"
ONCHAINGM_CHAIN_IDS = (4217, 8453)
ONCHAINGM_RPC_CALLS = (
    {"rpc": "https://liteforge.rpc.caldera.xyz/http", "to": "0xA0692f67ffcEd633f9c5CfAefd83FC4F21973D01", "selector": "0x6bb6979f"},
    {"rpc": "https://base-rpc.publicnode.com/", "to": "0x8b8693CE3fb893426C70bF52858Ae58FdfbDC085", "selector": "0x6bb6979f"},
    {"rpc": "https://rpc.soneium.org/", "to": "0x8ADA1808cc5ed8493836e6A79080ea0ea2f008eC", "selector": "0x6bb6979f"},
    {"rpc": "https://rpc-gel.inkonchain.com/", "to": "0xA052A8Fb70Cf657a4712f8FF1D2F32d2c9B36A9a", "selector": "0x6bb6979f"},
    {"rpc": "https://mainnet.megaeth.com/rpc", "to": "0x016ef0F56D7344d0E55f6BC2A20618E02DAE8BE0", "selector": "0x6bb6979f"},
    {"rpc": "https://rpc.plume.org/", "to": "0x8Afd2C9E65bcb9fFDa4988eaF95976742a5213E5", "selector": "0x6bb6979f"},
    {"rpc": "https://rpc.plasma.to/", "to": "0xC9F0ea5DD7D83Fb1A7fcD96F21FB0BdCe59d25D6", "selector": "0x6bb6979f"},
    {"rpc": "https://rpc.superposition.so/", "to": "0x1e1fBE259FfBBdE253BA24ebF1BFbD7780DD1892", "selector": "0x6bb6979f"},
    {"rpc": "https://rpc.linea.build/", "to": "0x153477989A631b2b28232891D08BC89840ABeA21", "selector": "0x6bb6979f"},
    {"rpc": "https://rpc.hyperliquid.xyz/evm", "to": "0x011DF91136609a4Dc0b1a329124D7DDB11816612", "selector": "0x6bb6979f"},
    {"rpc": "https://rpc.katana.network/", "to": "0x3A266Daf9BC318cAdc2a5cDE1c4D700d710634e5", "selector": "0x6bb6979f"},
    {"rpc": "https://rpc.lens.xyz/", "to": "0xb31F8Ee512C59F216aF0e723f0594d1683d1f760", "selector": "0x6bb6979f"},
    {"rpc": "https://rpc.berachain.com/", "to": "0x82f4909cDAd5888b946e05881d975073C53ee778", "selector": "0x6bb6979f"},
    {"rpc": "https://api.mainnet.abs.xyz/", "to": "0xd7D9964e433019e626cd7BB8803a89Ab50Fb08EF", "selector": "0x6bb6979f"},
    {"rpc": "https://base-rpc.publicnode.com/", "to": "0x86f6d95E688A5953074C0aBCb0d9d930837E528E", "selector": "0xc604b84a"},
)
ONCHAINGM_BALANCE_RPCS = (
    "https://liteforge.rpc.caldera.xyz/http",
    "https://rpc.tempo.xyz/",
    "https://base-rpc.publicnode.com/",
)

# Liteforge (Caldera) — две подписанные tx как на explorer: GMCards proxy + deploy factory
ONCHAINGM_LITEFORGE_RPC = "https://liteforge.rpc.caldera.xyz/http"
ONCHAINGM_LITEFORGE_GM_PROXY = "0xA0692f67ffcEd633f9c5CfAefd83FC4F21973D01"
ONCHAINGM_LITEFORGE_DEPLOY_FACTORY = "0x59c27c39A126a9B5eCADdd460C230C857e1Deb35"
ONCHAINGM_LITEFORGE_VALUE_WEI = 10**16  # 0.01 нативной монеты
ONCHAINGM_LITEFORGE_GM_GAS_HINT = 950_000
ONCHAINGM_LITEFORGE_DEPLOY_GAS_HINT = 300_000
# bytes32-слот из реальных tx (58 hex — дополняется до 32 байт нулями слева); см. ONCHAINGM_REFERRAL_BYTES32
ONCHAINGM_DEFAULT_REFERRAL_BYTES32 = (
    "62635f6238337a73676e300b0080218021802180218021802180218021"
)

# ZNS
ZNS = {
    "origin": "https://zns.bio",
    "csrf_endpoint": "https://zns.bio/api/auth/csrf",
    "providers_endpoint": "https://zns.bio/api/auth/providers",
    "signout_endpoint": "https://zns.bio/api/auth/signout",
    "callback_credentials_endpoint": "https://zns.bio/api/auth/callback/credentials",
    "session_endpoint": "https://zns.bio/api/auth/session",
    "gm_all_in_one_endpoint": "https://zns.bio/api/gm/all-in-one",
    "cart_endpoint": "https://zns.bio/cart",
    # Первый POST /cart как в zns.biodomenrandomregistration.har (text/plain JSON)
    "cart_prime_payment_token": "0x05Bb279648e4e4cbCdeCF2D4d6ec310999d444e7",
    "cart_prime_chain_id": 4441,
}
ZNS_CHAIN_ID = 1
ZNS_CHAIN_TLD = ".lit"
ZNS_RPC_CONTRACT = "0x1c6C28403400c44D8D351dEaBcF7B1365F96EbF1"
# Опрос receipt после деплоев (zns.bio3.har — серия gm/deploy на Liteforge)
ZNS_RECEIPT_HASHES = (
    "0x640f824a913f561dc8f5e7ef8cb0270c656c5a837adf948374f79efe1a037dee",
    "0xc62cc6690af098b8941345f380731cd8a8926cdc04a2ca84f06cca3933da2374",
    "0xd39cdf79dd443faf2869ac075cd63c8f21eecfe29ff7e7227df035963286ce73",
    "0xdbe0b71743177d5f0f4c3eff63bcd462121c3f6307fafd9fefaee1407c2724f6",
    "0x686d213e135ad931b10750f308d3d4d94ba2223d061556581f30be0e4c9209c8",
    "0x163f42590044271639bec682f1719cfe6e4c0e0186f27cac0f5ce030a3e36d43",
)
# Реестр + селекторы с аргументом wallet (первые два eth_call в zns.bio3.har)
ZNS_LITEFORGE_PROBE_REGISTRY = "0x780Ae565a4104b3099dAb72d9610656b94F1389F"
ZNS_LITEFORGE_PROBE_SELECTORS_ADDR = ("0xcf5be0e0", "0xb5f9078e")
# Фиксированные eth_call из того же HAR (контракты минта / фабрики)
ZNS_LITEFORGE_PROBE_STATIC: tuple[tuple[str, str], ...] = (
    ("0x780Ae565a4104b3099dAb72d9610656b94F1389F", "0xddca3f43"),
    ("0x673e15dc75D7a6e2409f310dEE5c6b27E95906D2", "0xddca3f43"),
    ("0xf518778A68c0646B8D52cCfE6440eC3B0fADdB1b", "0xddca3f43"),
    ("0x8f95ed212F37cDc19f5C0716c24966D9019939Ee", "0xb2db919b"),
    ("0x8f95ed212F37cDc19f5C0716c24966D9019939Ee", "0x542afda3"),
    ("0x4852E6E19D78e4047A59156CB10F921F1c7F3bba", "0x0070cb320000000000000000000000000000000000000000000000000000000000000001"),
)

# Ayni
AYNI = {
    "rpc": "https://liteforge.rpc.caldera.xyz/http",
    "wzkltc_token": "0x60A84eBC3483fEFB251B76Aea5B8458026Ef4bea",
    "wzkltc_deposit_data": "0xd0e30db0",
    "supply_token": "0x5adf1045C4a7C3e2176DbCbD09a7E6D1b0f75cfB",
    "vault": "0x1F50DC80Ddd085A85aab11B431C7CF689cab3Ef4",
    "router": "0xA1AB30Dd0B3a6f6d28D0FD0765136D571E19DA55",
    "approve_data_template": "0x095ea7b30000000000000000000000001f50dc80ddd085a85aab11b431c7cf689cab3ef4ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "supply_data_template": "0x8340f54900000000000000000000000060a84ebc3483fefb251b76aea5b8458026ef4bea0000000000000000000000005adf1045c4a7c3e2176dbcbd09a7e6d1b0f75cfb000000000000000000000000000000000000000000000000010b2a00671c0000",
    "repay_approve_data_template": "0x095ea7b3000000000000000000000000a1ab30dd0b3a6f6d28d0fd0765136d571e19da55ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "borrow_data_template": "0x5224372c00000000000000000000000060a84ebc3483fefb251b76aea5b8458026ef4bea0000000000000000000000005adf1045c4a7c3e2176dbcbd09a7e6d1b0f75cfb00000000000000000000000000000000000000000000000000000000002cd3ee",
    "repay_data_template": "0x1da649cf00000000000000000000000060a84ebc3483fefb251b76aea5b8458026ef4bea0000000000000000000000005adf1045c4a7c3e2176dbcbd09a7e6d1b0f75cfb00000000000000000000000000000000000000000000000000000000002cd3ee",
}

# Lester
LESTER_TX_TEMPLATE = {
    "chainId": 4441,
    "data": "0x1575ea5700000000000000000000000000000000000000000000000000000000000000e00000000000000000000000000000000000000000000000000000000000000120000000000000000000000000000000000000000000084595161401484a00000000000000000000000000000000000000000000000000000000000000000000120000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000008534958534556454e00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000045349535600000000000000000000000000000000000000000000000000000000",
    "gas": 1292099,
    "gasPrice": 12000000,
    "to": "0x93acc61fcdc2e3407A0c03450Adfd8aE78964948",
    "value": 50000000000000000,
}

# Caldera faucet
CALDERA_FAUCET = {
    "rollup_subdomain": "liteforge",
    "endpoint": "https://liteforge.hub.caldera.xyz/api/trpc/faucet.requestFaucetFunds?batch=1",
    "origin": "https://liteforge.hub.caldera.xyz",
    "turnstile_sitekey": "0x4AAAAAAASRorjU_k9HAdVc",
    "turnstile_pageurl": "https://liteforge.hub.caldera.xyz/",
}

# Caldera Hub «bridge» (Metalayer Metarouter): L2 native → Sepolia zkLTC после крана (см. HAR bridge / bridgeclaim).
CALDERA_BRIDGE = {
    "metarouter_base": "https://metarouter-staging.caldera.dev",
    "sdk_version": "1.0.8",
    "liteforge_chain_id": 4441,
    "destination_chain_id": 11155111,
    "source_token": "0x0000000000000000000000000000000000000000",
    "destination_token": "0xaE9190aEca45F50dCDa0483c0223E191E6811ad2",
}

# Omni.fun
OMNI = {
    "origin": "https://app.onmi.fun",
    "api": "https://api.onmi.fun",
    "tasks_endpoint": "https://api.onmi.fun/api/tasks",
    "wallet_progress_endpoint": "https://api.onmi.fun/api/tasks/wallet-progress",
    "task_progress_endpoint": "https://api.onmi.fun/api/tasks/progress",
    "user_profile_endpoint": "https://api.onmi.fun/api/user-profile",
    "latest_trades_endpoint": "https://api.onmi.fun/api/trades/latest",
    "tokens_endpoint": "https://api.onmi.fun/api/tokens/getToken",
    "summary_volume_endpoint": "https://api.onmi.fun/api/summary/volume24h-by-chain",
    "marketcap_prices_endpoint": "https://api.onmi.fun/api/marketcap/chain-prices",
}
OMNI_SWAP_BUY_TEMPLATE = {
    "chainId": 4441,
    "to": "0xe351c47c3b96844f46e9808a7d5bba8101bffb57",
    "data": "0x7ff36ab5000000000000000000000000000000000000000000000035d9063818c6b512de00000000000000000000000000000000000000000000000000000000000000800000000000000000000000002fa61740ab41b879f82cbba7735857d07e569cb50000000000000000000000000000000000000000000000000000000069f358a5000000000000000000000000000000000000000000000000000000000000000200000000000000000000000060a84ebc3483fefb251b76aea5b8458026ef4bea00000000000000000000000023abe128808fd54e19781dc48eca9be0345cf33b",
    "value": 1000000000000000,
    "gas": 242228,
    "gasPrice": 12000000,
}
OMNI_SWAP_APPROVE_TEMPLATE = {
    "chainId": 4441,
    "to": "0x23abe128808fd54e19781dc48eca9be0345cf33b",
    "data": "0x095ea7b3000000000000000000000000e351c47c3b96844f46e9808a7d5bba8101bffb57ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "value": 0,
    "gas": 70632,
    "gasPrice": 12000000,
}
OMNI_SWAP_SELL_TEMPLATE = {
    "chainId": 4441,
    "to": "0xe351c47c3b96844f46e9808a7d5bba8101bffb57",
    "data": "0x18cbafe500000000000000000000000000000000000000000000001b1ae4d6e2ef5000000000000000000000000000000000000000000000000000000001c3dc5c0bbd7100000000000000000000000000000000000000000000000000000000000000a00000000000000000000000002fa61740ab41b879f82cbba7735857d07e569cb50000000000000000000000000000000000000000000000000000000069f35a7e000000000000000000000000000000000000000000000000000000000000000200000000000000000000000023abe128808fd54e19781dc48eca9be0345cf33b00000000000000000000000060a84ebc3483fefb251b76aea5b8458026ef4bea",
    "value": 0,
    "gas": 239703,
    "gasPrice": 12000000,
}
OMNI_ADD_LIQUIDITY_TEMPLATE = {
    "chainId": 4441,
    "to": "0xe351c47c3b96844f46e9808a7d5bba8101bffb57",
    "data": "0xf305d71900000000000000000000000023abe128808fd54e19781dc48eca9be0345cf33b0000000000000000000000000000000000000000000000056bc75e2d6310000000000000000000000000000000000000000000000000000564d702d38f5e000000000000000000000000000000000000000000000000000000005a98e8f011990000000000000000000000002fa61740ab41b879f82cbba7735857d07e569cb50000000000000000000000000000000000000000000000000000000069f35a7e",
    "value": 100000000000000,
    "gas": 271935,
    "gasPrice": 12000000,
}

OMNI_TOKEN_MAP = {
    "WZKLTC": "0x60a84ebc3483fefb251b76aea5b8458026ef4bea",
    "LTS": "0x23abe128808fd54e19781dc48eca9be0345cf33b",
    "LESTER": "0xfc73cdb75f37b0da829c4e54511f410d525b76b2",
    "PEPE": "0x6858790e164a8761a711bad1178220c5aebcf7ec",
    "AIZU": "0xff3be06327199bc261fe937547d08f6bc8b90c6d",
    "LMIVE": "0xf52e5f0b5b9d5a65eb81c1e97735e0b343618bff",
    "SSSL": "0xda27f2312b9ea1c01b9bef111b6e5872cb92ef23",
    "CHAWLEE": "0xff8355941adc15418ca6ad48c0a03016c40bb79a",
    # Add addresses to enable these symbols in random swaps:
    # "FAG": "0x...",
    # "QOIN": "0x...",
}

# LiteSwap
LITESWAP = {
    "origin": "https://liteswap.app",
    "rpc": "https://liteforge.rpc.caldera.xyz/infra-partner-http",
    "market_board_endpoint": "https://liteswap.app/api/market-board",
}
LITESWAP_MINT_TX_TEMPLATES = (
    {
        "chainId": 4441,
        "to": "0x308cbcd9a2b3c9a6a2a71e0a64c14e3a5cfa5951",
        "data": "0x40c10f1900000000000000000000000025c1452f9e6a075ac11d3a14dbc26ea8d52611970000000000000000000000000000000000000000000000878678326eac900000",
        "value": 0,
        "gas": 140000,
        "gasPrice": 12000000,
    },
    {
        "chainId": 4441,
        "to": "0xbc963f0dc2a5fb9f38aa5fab98208cf8619ebeba",
        "data": "0x40c10f1900000000000000000000000025c1452f9e6a075ac11d3a14dbc26ea8d526119700000000000000000000000000000000000000000000054b40b1f852bda00000",
        "value": 0,
        "gas": 140000,
        "gasPrice": 12000000,
    },
)

# InfinityName
INFINITYNAME = {
    "origin": "https://infinityname.com",
    "page_path": "/litvm",
    "siwe_nonce_endpoint": "https://nvasbkkskipzdfnbgxus.supabase.co/functions/v1/siwe-nonce",
    "siwe_verify_endpoint": "https://nvasbkkskipzdfnbgxus.supabase.co/functions/v1/siwe-verify",
    "domain_mints_endpoint": "https://nvasbkkskipzdfnbgxus.supabase.co/rest/v1/domain_mints",
    "tld": ".litevm",
}
INFINITYNAME_MINT_TX_TEMPLATE = {
    "chainId": 4441,
    "to": "0x76a816efa69e3183972ff7a231f5c8d7b065d9de",
    "data": "0x1e59c5290000000000000000000000000000000000000000000000000000000000000040000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000096277657261736466670000000000000000000000000000000000000000000000",
    "value": 320000000000000,
    "gas": 314415,
    "gasPrice": 12000000,
}

# OmniHub NFT
OMNIHUB_NFT = {
    "origin": "https://omnihub.xyz",
    "collection_slug": "litvm-testnet",
    "collection_contract": "0xCe29a8993CE78E420BfC7646f4AEa90B42bFd9D9",
    "request_nonce_endpoint": "https://api-v2.omnihub.xyz/auth/request-nonce",
    "login_endpoint": "https://api-v2.omnihub.xyz/auth/login",
    "phases_verify_endpoint": "https://api-v2.omnihub.xyz/collections/1813516/phases/verify",
    "mint_time_endpoint": "https://api-v2.omnihub.xyz/collections/litvm-testnet/0xCe29a8993CE78E420BfC7646f4AEa90B42bFd9D9/mint-time",
}
OMNIHUB_COLLECTION = {
    "origin": "https://omnihub.xyz",
    "chain": "litvm-testnet",
    "create_page": "https://omnihub.xyz/create",
    "auth_me_endpoint": "https://api-v2.omnihub.xyz/auth/me",
    "collections_store_endpoint": "https://api-v2.omnihub.xyz/collections/store",
}

# OKU (from HAR: www.oku.xyz/lithea)
OKU_XYZNFT = {
    "origin": "https://www.oku.xyz",
    "page_url": "https://www.oku.xyz/lithea",
    "head_url": "https://www.oku.xyz/lithea",
    "nft_config_endpoint": "https://okucdn.xyz/nft-config.json",
}

# Arkada (from HAR: app.arkada.gg/en/wallet)
ARKADA = {
    "origin": "https://app.arkada.gg",
    "wallet_page": "https://app.arkada.gg/en/wallet",
    "api": "https://app-api.arkada.gg",
    "address_exists_endpoint": "https://app-api.arkada.gg/users/address-exists/{address}",
    "signup_endpoint": "https://app-api.arkada.gg/auth/signup",
    "user_endpoint": "https://app-api.arkada.gg/user",
    "wallet_verify_endpoint": "https://app-api.arkada.gg/wallet/verify",
}

# LitDeX swap module (from HAR: litdex.test-hub.xyz/swap)
LITDEX = {
    "origin": "https://litdex.test-hub.xyz",
    "swap_page": "https://litdex.test-hub.xyz/swap",
    "rpc": "https://liteforge.rpc.caldera.xyz/http",
    "router": "0xfa1f665c6ee5167f78454d85bc56d263d5da4576",
    "wzkltc": "0x60a84ebc3483fefb251b76aea5b8458026ef4bea",
    "usdc": "0xfc43abe529cdc61b7f0aa2e677451afd83d2b304",
}
LITDEX_DEPLOY_TX_TEMPLATE = {
    "chainId": 4441,
    "to": "0xafb82a10118544e22596f5ef335b648ea1ebbe7a",
    "data": "0x5da3082700000000000000000000000000000000000000000000000000000000000000e00000000000000000000000000000000000000000000000000000000000000120000000000000000000000000000000000000000000000000000000000000001200000000000000000000000000000000000000000000000000000000000f42400000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000008534958534556454e00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000045349535600000000000000000000000000000000000000000000000000000000",
    "value": 50000000000000000,
    "gas": 2450000,
    "gasPrice": 12000000,
}
LITDEX_DEPLOY_TX_TEMPLATE_V2 = {
    "chainId": 4441,
    "to": "0xdd56517bffdf6915918dbedf1124b5f21d26f684",
    "data": "0x08b89be900000000000000000000000000000000000000000000000000000000000000e00000000000000000000000000000000000000000000000000000000000000120000000000000000000000000000000000000000000000000000000000000001200000000000000000000000000000000000000000000000000000000000f42400000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000000100000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000008534958534556454e00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000045349535600000000000000000000000000000000000000000000000000000000",
    "value": 50000000000000000,
    "gas": 1603352,
    "gasPrice": 12000000,
}
OMNIHUB_NFT_MINT_TX_TEMPLATE = {
    "chainId": 4441,
    "to": "0xce29a8993ce78e420bfc7646f4aea90b42bfd9d9",
    "data": "0xa25ffea800000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000800000000000000000000000000000000000000000000000000000000000000000",
    "value": 20000000000000000,
    "gas": 205328,
    "gasPrice": 12000000,
}

# SweepHaus mint (HAR sweep.haus.har — страница /Mr_Lit, claim 0x57bc3d78 на Drop)
SWEEP_HAUS = {
    "origin": "https://sweep.haus",
    "mint_path": "/Mr_Lit",
    "chain_id": 4441,
    "contract": "0x7508835027b31713fBb1a685221fab5f556CC5C5",
    "rpc_url": "https://liteforge.rpc.caldera.xyz/http",
    # Из HAR (eth_estimateGas), если eth_call getClaimConditionById не декодируется
    "fallback_price_wei": 202387344890538,
}
