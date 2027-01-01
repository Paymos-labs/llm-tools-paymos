# Changelog

All notable changes to `llm-tools-paymos` are documented in this file.

## [Unreleased]

## [1.0.1] - 2027-01-01

- fix(plugins): normalize LF contract SHA-256 across 38 plugins and dynamic POM JAR versions in 8 Java CIs

## [1.0.0] - 2026-12-20

### Added

- Genuine `llm` 0.26+ `Toolbox` plugin (`class Paymos(llm.Toolbox)`) registered via `[project.entry-points.llm]` (`paymos = "llm_tools_paymos"`) exposing 6 hardened tools:
  - `check_server_time`: unsigned `GET /v1/time` over TLS 1.2+ with SSRF IP filtering, IP pinning, zero redirects, `<= 64 KiB` streaming read cap, and single wall-clock timeout.
  - `get_balances`: signed `GET /v1/balances` (Production and Sandbox share canonical paths on `https://api.paymos.io`, selected by key prefix) enforcing Payout key (`rk_*`) and Live/Sandbox environment match.
  - `get_invoice`: signed `GET /v1/invoices/{invoice_id}` with strict `invoice_id` and Hosted Checkout URL validation.
  - `create_invoice`: signed `POST /v1/invoices` validating exact fixed-decimal minor units across 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`; 2dp), gold-backed `XAUT` (6dp), and 45 ISO 4217 fiat currencies (`0`/`2`/`3` dp).
  - `list_supported_assets_and_networks`: offline canonical catalog of Paymos assets, 13 deposit networks (`NEAR`/`SUI` marked deposit-only), 11 withdrawal/Payment Channel networks, 45 fiats, 9 `InvoiceStatus` values, 18 webhook events, and official fees.
  - `verify_webhook_signature`: offline constant-time branchless `X-Webhook-Signature` verifier supporting key rotation (`PAYMOS_WEBHOOK_SECRET` + `PAYMOS_PREVIOUS_WEBHOOK_SECRET`) and strict RFC 8259 JSON envelope validation.
- Hardened linear-time O(N) `redactor` (`sanitize_for_display`, `redact_secrets`, `redact_and_truncate`), canonical `signer`, RFC 9457 `problem_details`, `webhook` framing & verifier, and stdlib SSRF-pinned `http_client`.
- Full 20/20 conformance test coverage against the canonical Paymos SDK contract vectors.
