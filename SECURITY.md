# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `llm-tools-paymos`, please email
`security@paymos.io` with reproduction details rather than opening a public GitHub issue.
We acknowledge reports promptly and coordinate disclosure once a fix is released.

## Security Guarantees

- **Zero secret arguments on LLM tools:** `PAYMOS_API_KEY`, `PAYMOS_API_SECRET`,
  `PAYMOS_WEBHOOK_SECRET`, `PAYMOS_PREVIOUS_WEBHOOK_SECRET`, and `base_url` are NEVER
  accepted as LLM-callable tool arguments. Credentials are read strictly from constructor
  configuration, environment variables, or `llm.get_key()`.
- **Fail-closed output scrubbing:** Every tool response and every caught exception is
  scrubbed through the O(N) `redactor` (`sanitize_for_display`) before returning to the
  LLM context, preventing credential leaks, raw upstream error disclosure, and terminal
  ANSI/control-sequence injection.
- **Origin locking & SSRF defense:** API requests are strictly locked to
  `https://api.paymos.io` over TLS 1.2+ with X.509 hostname verification, zero HTTP
  redirects, single-lookup DNS resolution with TCP IP pinning against DNS rebinding,
  IPv4/IPv6 SSRF blocking (including `192.88.99.0/24`, private, link-local, metadata,
  CGNAT, non-`2000::/3`, IPv4-mapped IPv6, NAT64, `2002::/16`, `2001::/23`, and zoned
  IPv6), bounded streaming reads (`<= 64 KiB` for `/v1/time`, `<= 1 MiB` otherwise),
  and a single wall-clock deadline covering DNS, connect, TLS, and full body read.
- **Constant-time webhook verification:** `X-Webhook-Signature` verification uses
  branchless `hmac.compare_digest` across all `(secret, v1)` pairs with a non-prefixed
  constant-work dummy key when secret material is missing or invalid, failing closed
  with HTTP 401 RFC 9457 `ProblemDetails` whenever the primary secret is missing or invalid.
