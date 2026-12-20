# llm-tools-paymos

Hardened [Paymos](https://paymos.io/) `Toolbox` plugin for Simon Willison's [`llm`](https://llm.datasette.io/) CLI (`llm >= 0.26`).

`llm-tools-paymos` registers the `Paymos` toolbox so language models running via `llm` can check Paymos API server time, inspect custodial merchant ledger balances, fetch or create invoices with verified Hosted Checkout URLs, query the offline asset/network catalog, and verify `X-Webhook-Signature` deliveries offline — without ever exposing API keys, signing secrets, webhook secrets, or arbitrary network targets as LLM tool arguments.

## Installation

```bash
llm install llm-tools-paymos
```

Verify that `llm` discovered the `Paymos` toolbox and all 6 tools:

```bash
llm plugins
llm tools
```

## Configuration

Paymos uses a single shared API host (`https://api.paymos.io`) and the same canonical resource paths (`/v1/balances`, `/v1/invoices`, `/v1/invoices/{id}`) for both Production (`pk_live_*` / `rk_live_*`) and Sandbox (`pk_test_*` / `rk_test_*`); environment is selected purely by API key prefix (only simulation endpoints live under `/v1/sandbox/...`). Self-serve onboarding requires no KYC/KYB gating at sign-up.

Credentials are loaded strictly from environment variables or the `llm` key store (never passed as LLM tool parameters):

```bash
# Option 1: llm key store
llm keys set paymos-api-key
llm keys set paymos-api-secret
llm keys set paymos-webhook-secret
llm keys set paymos-previous-webhook-secret   # optional key rotation
llm keys set paymos-project-id                # optional default project_id

# Option 2: environment variables
export PAYMOS_API_KEY="pk_test_..."
export PAYMOS_API_SECRET="sk_test_..."
export PAYMOS_WEBHOOK_SECRET="whsec_..."
export PAYMOS_PREVIOUS_WEBHOOK_SECRET="whsec_..."   # optional
export PAYMOS_PROJECT_ID="prj_..."                  # optional
```

> **Role isolation:** Payment keys (`pk_live_*` / `pk_test_*`) are required for `get_invoice` and `create_invoice`. Payout keys (`rk_live_*` / `rk_test_*`) are required for `get_balances`. `check_server_time`, `list_supported_assets_and_networks`, and `verify_webhook_signature` do not require API keys.

## CLI Usage

```bash
# Inspect supported assets, networks, fiats, statuses, events, and fees offline
llm -T Paymos "List all Paymos stablecoins, gold-backed assets, and deposit-only networks."

# Check API clock skew via unsigned GET /v1/time
llm -T Paymos "Check the Paymos server clock and tell me the local skew."

# Create a sandbox invoice (requires pk_test_* + sk_test_*)
llm -T Paymos "Create a sandbox Paymos invoice for 25.00 USD for order order-1042."

# Retrieve an invoice by ID
llm -T Paymos "Look up sandbox Paymos invoice inv_74BPZFhr9qy9Uz2fbRkdJX."

# Check custodial balances (requires rk_test_* + sk_test_* for sandbox)
llm -T Paymos "Show my sandbox Paymos balances."

# Verify a webhook signature offline (uses PAYMOS_WEBHOOK_SECRET)
llm -T Paymos "Verify this Paymos X-Webhook-Signature header and payload."
```

## Python API Usage

```python
import llm
from llm_tools_paymos import Paymos

toolbox = Paymos(timeout_seconds=15.0)
print(toolbox.list_supported_assets_and_networks())
print(toolbox.check_server_time())

# Pass the toolbox directly to an llm conversation
model = llm.get_model("gpt-4o-mini")
chain = model.chain("Which Paymos networks are deposit-only?", tools=[toolbox])
print(chain.text())
```

## Available Tools (`class Paymos(llm.Toolbox)`)

| Tool | Network | Credentials | Description |
| --- | --- | --- | --- |
| `check_server_time()` | Unsigned `GET /v1/time` (`<= 64 KiB`) | None | Returns `server_time`, `local_time`, and `skew_seconds`. |
| `get_balances(sandbox=False)` | Signed `GET /v1/balances` (env selected by key prefix) | `rk_*` + `sk_*` | Returns custodial double-entry ledger balances per asset. |
| `get_invoice(invoice_id, sandbox=False)` | Signed `GET /v1/invoices/{id}` (env selected by key prefix) | `pk_*` + `sk_*` | Validates `invoice_id` & Hosted Checkout URL, returns redacted JSON. |
| `create_invoice(amount, currency, external_order_id=None, description=None, sandbox=False)` | Signed `POST /v1/invoices` (env selected by key prefix) | `pk_*` + `sk_*` | Validates exact minor units and returns verified Hosted Checkout URL (`checkout.paymos.io/invoice/{id}` or `pay.paymos.io/i/{id}`). |
| `list_supported_assets_and_networks()` | Offline | None | Returns canonical assets, networks, fiats, statuses, webhook events, and fees. |
| `verify_webhook_signature(signature_header, raw_body, tolerance_seconds=300, now_seconds=None)` | Offline | `PAYMOS_WEBHOOK_SECRET` (+ optional `PAYMOS_PREVIOUS_WEBHOOK_SECRET`) | Constant-time `X-Webhook-Signature` verification and strict RFC 8259 envelope check. |

## Supported Assets, Networks & Fees

- **Model:** Custodial crypto payment processor with unified double-entry merchant balances per asset.
- **Assets (strictly separated):**
  - **4 stablecoins:** `USDT`, `USDC`, `USD1`, `DAI` (2 invoice decimal places).
  - **1 gold-backed asset:** `XAUT` (6 invoice decimal places).
- **13 mainnet deposit networks:** `TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR` *(deposit-only)*, `SUI` *(deposit-only)*, `PLASMA`.
- **11 withdrawal & Payment Channel networks:** all deposit networks except `NEAR` and `SUI`.
- **45 ISO 4217 fiat currencies:** 4 zero-decimal (`JPY`, `KRW`, `VND`, `CLP`), 2 three-decimal (`BHD`, `KWD`), and 39 two-decimal currencies.
- **Fees:** 1.0% standard incoming processing fee (down to 0.3% on request for high-volume merchants) and 0% Paymos withdrawal commission (disclosed subsidised network fee only).

## Documentation

- [Paymos Overview](https://paymos.io/docs/overview)
- [Server SDKs](https://paymos.io/docs/server-sdks)
- [Webhooks](https://paymos.io/docs/webhooks)
- [Webhook Verification](https://paymos.io/docs/webhooks/verify)
- [Sandbox Testing](https://paymos.io/docs/testing)
- [Error Codes](https://paymos.io/docs/errors/codes)

## License

MIT — Copyright (c) 2026 Paymos Labs.
