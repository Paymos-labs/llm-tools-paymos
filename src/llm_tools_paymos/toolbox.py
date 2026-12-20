"""``llm.Toolbox`` implementation exposing hardened Paymos tools to the ``llm`` CLI & Python API.

Security invariants:
- Secrets (``PAYMOS_API_KEY``, ``PAYMOS_API_SECRET``, ``PAYMOS_WEBHOOK_SECRET``,
  ``PAYMOS_PREVIOUS_WEBHOOK_SECRET``) and API ``base_url`` are NEVER accepted as
  LLM-callable method arguments — they are resolved ONLY from constructor config,
  environment variables, or the ``llm`` key store (``llm.get_key``).
- Every public method on :class:`Paymos` validates all LLM-supplied inputs strictly
  (prompt-injection resistant), enforces key role (``pk_*`` vs ``rk_*``) and
  environment (Live vs Sandbox) match, and returns canonical JSON scrubbed through
  :func:`sanitize_for_display`.
- Every caught exception is converted into a redacted RFC 9457 ``ProblemDetails``
  JSON string so secret material, raw upstream bodies, and ANSI control sequences
  can never reach the LLM context window.
"""

import json
import os
import ssl
import time
from collections.abc import Callable, Mapping, Sequence
from typing import Any, Optional

import llm

from .catalog import (
    API_BASE_URL,
    DEFAULT_TIMEOUT_SECONDS,
    DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    build_hosted_checkout_url,
    catalog_snapshot,
    format_amount_for_currency,
    validate_api_base_url,
    validate_hosted_checkout_url,
    validate_invoice_id,
)
from .http_client import (
    DnsResolver,
    HttpTransport,
    PaymosApiError,
    PaymosConfigurationError,
    PaymosError,
    PaymosHttpClient,
    PaymosRedirectError,
    PaymosResponseTooLargeError,
    PaymosSSRFError,
    PaymosTimeoutError,
    _default_dns_resolver,
    _DEFAULT_SSL_CONTEXT,
)
from .problem_details import (
    ProblemDetails,
    build_problem_details,
)
from .redactor import (
    KeyEnvironment,
    KeyRole,
    contains_anchored_secret_prefix,
    contains_control_char,
    contains_lone_surrogate,
    mask_key,
    redact_secrets,
    sanitize_for_display,
    validate_credential_pair,
)
from .signer import utf16_len
from .webhook import (
    WebhookError,
    parse_webhook_event,
    webhook_error_to_problem,
)

__all__ = (
    "ENV_API_KEY",
    "ENV_API_SECRET",
    "ENV_PREVIOUS_WEBHOOK_SECRET",
    "ENV_PROJECT_ID",
    "ENV_WEBHOOK_SECRET",
    "LLM_KEY_API_KEY",
    "LLM_KEY_API_SECRET",
    "LLM_KEY_PREVIOUS_WEBHOOK_SECRET",
    "LLM_KEY_PROJECT_ID",
    "LLM_KEY_WEBHOOK_SECRET",
    "Paymos",
)

ENV_API_KEY = "PAYMOS_API_KEY"
ENV_API_SECRET = "PAYMOS_API_SECRET"
ENV_WEBHOOK_SECRET = "PAYMOS_WEBHOOK_SECRET"
ENV_PREVIOUS_WEBHOOK_SECRET = "PAYMOS_PREVIOUS_WEBHOOK_SECRET"
ENV_PROJECT_ID = "PAYMOS_PROJECT_ID"

LLM_KEY_API_KEY = "paymos-api-key"
LLM_KEY_API_SECRET = "paymos-api-secret"
LLM_KEY_WEBHOOK_SECRET = "paymos-webhook-secret"
LLM_KEY_PREVIOUS_WEBHOOK_SECRET = "paymos-previous-webhook-secret"
LLM_KEY_PROJECT_ID = "paymos-project-id"

_MAX_EXTERNAL_ORDER_ID_UTF16 = 128
_MAX_DESCRIPTION_CHARS = 2000
_MAX_PRODUCT_TITLE_CHARS = 200


def _scrub_json_value(value: Any, secrets: Sequence[str], *, depth: int = 0) -> Any:
    """Recursively sanitize every string key and value through ``sanitize_for_display``."""
    if depth > 32:
        return "[REDACTED]"
    if isinstance(value, str):
        return sanitize_for_display(value, secrets)
    if isinstance(value, bool) or value is None or isinstance(value, (int, float)):
        return value
    if isinstance(value, Mapping):
        cleaned: dict[str, Any] = {}
        for k, v in value.items():
            safe_k = sanitize_for_display(str(k), secrets)
            cleaned[safe_k] = _scrub_json_value(v, secrets, depth=depth + 1)
        return cleaned
    if isinstance(value, (list, tuple)):
        return [_scrub_json_value(item, secrets, depth=depth + 1) for item in value]
    return sanitize_for_display(str(value), secrets)


def _dump_scrubbed_json(payload: Any, secrets: Sequence[str] = ()) -> str:
    """Serialize ``payload`` to compact UTF-8 JSON after deep redaction and display scrubbing."""
    scrubbed = _scrub_json_value(payload, secrets)
    serialized = json.dumps(scrubbed, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    if redact_secrets(serialized, secrets) != serialized:
        fallback = build_problem_details(
            500,
            "redaction_guard",
            "Output suppressed by fail-closed secret redaction guard.",
        )
        return fallback.to_json()
    return serialized


def _problem_json(problem: ProblemDetails, secrets: Sequence[str] = ()) -> str:
    return _dump_scrubbed_json(problem.to_dict(), secrets)


class Paymos(llm.Toolbox):
    """Hardened Paymos custodial crypto payment processor tools for ``llm`` 0.26+.

    Credentials and API origin are configured ONLY via constructor parameters,
    environment variables (``PAYMOS_API_KEY``, ``PAYMOS_API_SECRET``,
    ``PAYMOS_WEBHOOK_SECRET``, ``PAYMOS_PREVIOUS_WEBHOOK_SECRET``, ``PAYMOS_PROJECT_ID``),
    or the ``llm`` key store (``llm keys set paymos-api-key``). They are never
    accepted as LLM-callable tool arguments.
    """

    def __init__(
        self,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        project_id: Optional[str] = None,
        *,
        api_key: Optional[str] = None,
        api_secret: Optional[str] = None,
        webhook_secret: Optional[str] = None,
        previous_webhook_secret: Optional[str] = None,
        base_url: str = API_BASE_URL,
        allow_loopback_http: bool = False,
        max_retries: int = 0,
    ) -> None:
        try:
            self._base_url = validate_api_base_url(
                base_url,
                allow_loopback_http=allow_loopback_http,
            )
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc)) from exc
        if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, (int, float)):
            raise PaymosConfigurationError("timeout_seconds must be a finite number (int or float).")
        self._allow_loopback_http = allow_loopback_http
        self._timeout_seconds = float(timeout_seconds)
        self._max_retries = max_retries
        self._project_id = project_id
        self._api_key = api_key
        self._api_secret = api_secret
        self._webhook_secret = webhook_secret
        self._previous_webhook_secret = previous_webhook_secret
        self._transport: Optional[HttpTransport] = None
        self._dns_resolver: DnsResolver = _default_dns_resolver
        self._ssl_context: ssl.SSLContext = _DEFAULT_SSL_CONTEXT
        self._clock: Callable[[], int] = lambda: int(time.time())
        self._monotonic: Callable[[], float] = time.monotonic
        self._sleep: Callable[[float], None] = time.sleep

        # Validate timeout/retry bounds eagerly using a client check.
        PaymosHttpClient(
            base_url=self._base_url,
            allow_loopback_http=self._allow_loopback_http,
            timeout_seconds=self._timeout_seconds,
            max_retries=self._max_retries,
        )

    @classmethod
    def _for_testing(
        cls,
        *,
        api_key: Optional[str] = None,
        api_secret: Optional[str] = None,
        webhook_secret: Optional[str] = None,
        previous_webhook_secret: Optional[str] = None,
        project_id: Optional[str] = None,
        base_url: str = API_BASE_URL,
        allow_loopback_http: bool = False,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        max_retries: int = 0,
        transport: Optional[HttpTransport] = None,
        dns_resolver: Optional[DnsResolver] = None,
        ssl_context: Optional[ssl.SSLContext] = None,
        clock: Optional[Callable[[], int]] = None,
        monotonic: Optional[Callable[[], float]] = None,
        sleep: Optional[Callable[[float], None]] = None,
    ) -> "Paymos":
        """Internal factory for automated tests injecting transport, DNS resolver, or clock."""
        inst = cls(
            timeout_seconds=timeout_seconds,
            project_id=project_id,
            api_key=api_key,
            api_secret=api_secret,
            webhook_secret=webhook_secret,
            previous_webhook_secret=previous_webhook_secret,
            base_url=base_url,
            allow_loopback_http=allow_loopback_http,
            max_retries=max_retries,
        )
        inst._transport = transport
        if dns_resolver is not None:
            inst._dns_resolver = dns_resolver
        if ssl_context is not None:
            inst._ssl_context = ssl_context
        if clock is not None:
            inst._clock = clock
        if monotonic is not None:
            inst._monotonic = monotonic
        if sleep is not None:
            inst._sleep = sleep
        return inst

    def __repr__(self) -> str:
        return (
            f"Paymos(base_url={self._base_url!r}, "
            f"api_key={mask_key(self._api_key)!r}, "
            f"timeout_seconds={self._timeout_seconds!r})"
        )

    def _resolve_config_value(
        self,
        explicit: Optional[str],
        env_var: str,
        llm_alias: str,
    ) -> Optional[str]:
        if explicit is not None:
            return explicit
        env_val = os.environ.get(env_var)
        if env_val is not None and env_val != "":
            return env_val
        try:
            key_val = llm.get_key(None, llm_alias, env_var)
        except Exception:
            return None
        if isinstance(key_val, str) and key_val != "":
            return key_val
        return None

    def _collect_known_secrets(
        self,
        *extra: Optional[str],
    ) -> tuple[str, ...]:
        secrets: list[str] = []
        seen: set[str] = set()
        for candidate in (
            self._api_key,
            self._api_secret,
            self._webhook_secret,
            self._previous_webhook_secret,
            os.environ.get(ENV_API_KEY),
            os.environ.get(ENV_API_SECRET),
            os.environ.get(ENV_WEBHOOK_SECRET),
            os.environ.get(ENV_PREVIOUS_WEBHOOK_SECRET),
            *extra,
        ):
            if isinstance(candidate, str) and candidate and candidate not in seen:
                seen.add(candidate)
                secrets.append(candidate)
        return tuple(secrets)

    def _resolve_and_verify_api_credentials(
        self,
        *,
        required_role: KeyRole,
        sandbox: bool,
    ) -> tuple[str, str, tuple[str, ...]]:
        api_key = self._resolve_config_value(self._api_key, ENV_API_KEY, LLM_KEY_API_KEY)
        api_secret = self._resolve_config_value(
            self._api_secret, ENV_API_SECRET, LLM_KEY_API_SECRET
        )
        active_secrets = self._collect_known_secrets(api_key, api_secret)

        if not api_key or not api_secret:
            raise PaymosConfigurationError(
                "Missing Paymos credentials: configure PAYMOS_API_KEY and PAYMOS_API_SECRET "
                "via environment variables or 'llm keys set paymos-api-key' and "
                "'llm keys set paymos-api-secret'.",
                secrets=active_secrets,
            )

        try:
            meta = validate_credential_pair(api_key, api_secret)
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc), secrets=active_secrets) from exc

        if meta.role != required_role:
            if required_role == KeyRole.PAYOUT:
                raise PaymosConfigurationError(
                    "This operation requires a Paymos Payout key (rk_live_* or rk_test_*).",
                    secrets=active_secrets,
                )
            raise PaymosConfigurationError(
                "This operation requires a Paymos Payment key (pk_live_* or pk_test_*).",
                secrets=active_secrets,
            )

        expected_env = KeyEnvironment.SANDBOX if sandbox else KeyEnvironment.LIVE
        if meta.environment != expected_env:
            if sandbox:
                raise PaymosConfigurationError(
                    "sandbox=True requires Sandbox credentials (*_test_* + sk_test_*).",
                    secrets=active_secrets,
                )
            raise PaymosConfigurationError(
                "sandbox=False requires Production credentials (*_live_* + sk_live_*).",
                secrets=active_secrets,
            )

        return api_key, api_secret, active_secrets

    def _build_client(
        self,
        *,
        api_key: Optional[str] = None,
        api_secret: Optional[str] = None,
    ) -> PaymosHttpClient:
        return PaymosHttpClient(
            api_key=api_key,
            api_secret=api_secret,
            base_url=self._base_url,
            allow_loopback_http=self._allow_loopback_http,
            timeout_seconds=self._timeout_seconds,
            max_retries=self._max_retries,
            transport=self._transport,
            dns_resolver=self._dns_resolver,
            ssl_context=self._ssl_context,
            clock=self._clock,
            monotonic=self._monotonic,
            sleep=self._sleep,
        )

    def _exception_to_problem_json(
        self,
        exc: Exception,
        secrets: Sequence[str] = (),
    ) -> str:
        if isinstance(exc, PaymosApiError):
            return _problem_json(exc.problem, secrets)
        if isinstance(exc, WebhookError):
            return _problem_json(webhook_error_to_problem(exc), secrets)
        if isinstance(exc, PaymosSSRFError):
            return _problem_json(
                build_problem_details(
                    403,
                    "ssrf_blocked",
                    "Target network address was blocked by SSRF protections.",
                    secrets=secrets,
                ),
                secrets,
            )
        if isinstance(exc, PaymosTimeoutError):
            return _problem_json(
                build_problem_details(
                    504,
                    "request_timeout",
                    "Paymos API request exceeded its wall-clock timeout.",
                    secrets=secrets,
                ),
                secrets,
            )
        if isinstance(exc, PaymosRedirectError):
            return _problem_json(
                build_problem_details(
                    502,
                    "redirect_rejected",
                    "Paymos API rejected an unexpected HTTP redirect.",
                    secrets=secrets,
                ),
                secrets,
            )
        if isinstance(exc, PaymosResponseTooLargeError):
            return _problem_json(
                build_problem_details(
                    502,
                    "response_too_large",
                    "Paymos API response exceeded maximum allowed byte size.",
                    secrets=secrets,
                ),
                secrets,
            )
        if isinstance(exc, (PaymosConfigurationError, ValueError)):
            return _problem_json(
                build_problem_details(
                    400,
                    "validation",
                    sanitize_for_display(str(exc), secrets) or "Invalid request parameters.",
                    secrets=secrets,
                ),
                secrets,
            )
        if isinstance(exc, PaymosError):
            return _problem_json(
                build_problem_details(
                    502,
                    "upstream_error",
                    sanitize_for_display(str(exc), secrets) or "Paymos API request failed.",
                    secrets=secrets,
                ),
                secrets,
            )
        return _problem_json(
            build_problem_details(
                500,
                "internal_error",
                "An internal Paymos tool error occurred.",
                secrets=secrets,
            ),
            secrets,
        )

    # -----------------------------------------------------------------------
    # Public LLM-callable tools (EXACTLY 6 tools exposed to llm.Toolbox)
    # -----------------------------------------------------------------------

    def check_server_time(self) -> str:
        """Check Paymos API server Unix time and local clock skew via unsigned GET /v1/time (no API keys required)."""
        secrets = self._collect_known_secrets()
        try:
            client = self._build_client()
            payload = client.get_server_time()
            server_time = payload["server_time"]
            local_time = int(self._clock())
            result = {
                "server_time": server_time,
                "local_time": local_time,
                "skew_seconds": server_time - local_time,
            }
            return _dump_scrubbed_json(result, secrets)
        except Exception as exc:
            return self._exception_to_problem_json(exc, secrets)

    def get_balances(self, sandbox: bool = False) -> str:
        """Fetch custodial Paymos merchant balances via signed GET /v1/balances (requires rk_live_* or rk_test_* for sandbox=True from env or llm keys)."""
        secrets = self._collect_known_secrets()
        try:
            if not isinstance(sandbox, bool):
                raise PaymosConfigurationError("sandbox must be a boolean (true or false).")
            api_key, api_secret, secrets = self._resolve_and_verify_api_credentials(
                required_role=KeyRole.PAYOUT,
                sandbox=sandbox,
            )
            client = self._build_client(api_key=api_key, api_secret=api_secret)
            balances = client.get_balances(sandbox=sandbox)
            result = {
                "environment": "sandbox" if sandbox else "live",
                "balances": balances,
            }
            return _dump_scrubbed_json(result, secrets)
        except Exception as exc:
            return self._exception_to_problem_json(exc, secrets)

    def get_invoice(self, invoice_id: str, sandbox: bool = False) -> str:
        """Retrieve a Paymos invoice via signed GET /v1/invoices/{invoice_id} with verified Hosted Checkout URL (requires pk_live_* or pk_test_* for sandbox=True from env or llm keys)."""
        secrets = self._collect_known_secrets()
        try:
            if not isinstance(sandbox, bool):
                raise PaymosConfigurationError("sandbox must be a boolean (true or false).")
            clean_id = validate_invoice_id(invoice_id)
            api_key, api_secret, secrets = self._resolve_and_verify_api_credentials(
                required_role=KeyRole.PAYMENT,
                sandbox=sandbox,
            )
            client = self._build_client(api_key=api_key, api_secret=api_secret)
            invoice = dict(client.get_invoice(clean_id, sandbox=sandbox))
            if invoice.get("hosted_checkout_url") is not None:
                validate_hosted_checkout_url(invoice["hosted_checkout_url"])
            if "payment_url" in invoice and invoice["payment_url"] is not None:
                validate_hosted_checkout_url(invoice["payment_url"])
                invoice["hosted_checkout_url"] = invoice["payment_url"]
            elif isinstance(invoice.get("invoice_id"), str):
                resp_id = validate_invoice_id(invoice["invoice_id"])
                invoice["hosted_checkout_url"] = build_hosted_checkout_url(resp_id)
            return _dump_scrubbed_json(invoice, secrets)
        except Exception as exc:
            return self._exception_to_problem_json(exc, secrets)

    def create_invoice(
        self,
        amount: str,
        currency: str,
        external_order_id: Optional[str] = None,
        description: Optional[str] = None,
        sandbox: bool = False,
    ) -> str:
        """Create a Paymos invoice via signed POST /v1/invoices with exact currency minor units (2dp stablecoins, 6dp XAUT, 0/2/3dp fiats) and verified Hosted Checkout URL."""
        secrets = self._collect_known_secrets()
        try:
            if not isinstance(sandbox, bool):
                raise PaymosConfigurationError("sandbox must be a boolean (true or false).")
            if not isinstance(amount, str) or len(amount) > 64:
                raise PaymosConfigurationError(
                    "amount must be a positive fixed-decimal string (e.g. '25.00')."
                )
            if (
                not isinstance(currency, str)
                or not currency
                or len(currency) > 16
                or currency != currency.strip()
                or contains_control_char(currency)
                or contains_lone_surrogate(currency)
            ):
                raise PaymosConfigurationError(
                    "currency must be an uppercase currency code string without whitespace or controls."
                )
            clean_currency = currency.upper()
            formatted_amount = format_amount_for_currency(amount, clean_currency)

            payload: dict[str, Any] = {
                "amount": formatted_amount,
                "currency": clean_currency,
            }

            project_id = self._resolve_config_value(
                self._project_id, ENV_PROJECT_ID, LLM_KEY_PROJECT_ID
            )
            clean_project_id: Optional[str] = None
            if project_id is not None:
                if (
                    not isinstance(project_id, str)
                    or len(project_id) > 256
                    or not project_id.strip()
                    or contains_control_char(project_id)
                    or contains_lone_surrogate(project_id)
                    or contains_anchored_secret_prefix(project_id)
                    or redact_secrets(project_id, secrets) != project_id
                ):
                    raise PaymosConfigurationError("Configured PAYMOS_PROJECT_ID is invalid.")
                clean_project_id = project_id.strip()
                payload["project_id"] = clean_project_id

            clean_order: Optional[str] = None
            if external_order_id is not None:
                if (
                    not isinstance(external_order_id, str)
                    or len(external_order_id) > 512
                    or "\x00" in external_order_id
                    or contains_control_char(external_order_id)
                    or contains_lone_surrogate(external_order_id)
                    or not external_order_id.strip()
                    or utf16_len(external_order_id.strip()) > _MAX_EXTERNAL_ORDER_ID_UTF16
                ):
                    raise PaymosConfigurationError(
                        "external_order_id must be 1..128 UTF-16 code units without controls."
                    )
                clean_order = external_order_id.strip()
                if (
                    clean_order.lower().startswith("wgt_")
                    or contains_anchored_secret_prefix(clean_order)
                    or redact_secrets(clean_order, secrets) != clean_order
                ):
                    raise PaymosConfigurationError(
                        "external_order_id must not start with 'wgt_' or contain credentials."
                    )
                payload["external_order_id"] = clean_order

            clean_desc: Optional[str] = None
            if description is not None:
                if (
                    not isinstance(description, str)
                    or len(description) > 2064
                    or "\x00" in description
                    or contains_control_char(description)
                    or contains_lone_surrogate(description)
                    or not description.strip()
                    or len(description.strip()) > _MAX_DESCRIPTION_CHARS
                ):
                    raise PaymosConfigurationError(
                        f"description must be 1..{_MAX_DESCRIPTION_CHARS} characters without controls."
                    )
                clean_desc = description.strip()
                if (
                    contains_anchored_secret_prefix(clean_desc)
                    or redact_secrets(clean_desc, secrets) != clean_desc
                ):
                    raise PaymosConfigurationError(
                        "description must not contain Paymos credentials or sensitive tokens."
                    )
                product_item: dict[str, Any] = {
                    "title": clean_desc[:_MAX_PRODUCT_TITLE_CHARS],
                    "quantity": 1,
                    "unit_amount": formatted_amount,
                }
                if len(clean_desc) > _MAX_PRODUCT_TITLE_CHARS:
                    product_item["description"] = clean_desc
                payload["products"] = [product_item]

            api_key, api_secret, secrets = self._resolve_and_verify_api_credentials(
                required_role=KeyRole.PAYMENT,
                sandbox=sandbox,
            )
            # Re-check user/config fields against resolved key-store credentials before transmitting.
            for field_name, field_val in (
                ("PAYMOS_PROJECT_ID", clean_project_id),
                ("external_order_id", clean_order),
                ("description", clean_desc),
            ):
                if field_val is not None and redact_secrets(field_val, secrets) != field_val:
                    raise PaymosConfigurationError(
                        f"{field_name} must not contain Paymos credentials or sensitive tokens.",
                        secrets=secrets,
                    )
            client = self._build_client(api_key=api_key, api_secret=api_secret)
            invoice = dict(client.create_invoice(payload, sandbox=sandbox))

            if invoice.get("hosted_checkout_url") is not None:
                validate_hosted_checkout_url(invoice["hosted_checkout_url"])
            if "payment_url" in invoice and invoice["payment_url"] is not None:
                validate_hosted_checkout_url(invoice["payment_url"])
                invoice["hosted_checkout_url"] = invoice["payment_url"]
            elif isinstance(invoice.get("invoice_id"), str):
                resp_id = validate_invoice_id(invoice["invoice_id"])
                invoice["hosted_checkout_url"] = build_hosted_checkout_url(resp_id)

            return _dump_scrubbed_json(invoice, secrets)
        except Exception as exc:
            return self._exception_to_problem_json(exc, secrets)

    def list_supported_assets_and_networks(self) -> str:
        """Return the offline canonical Paymos catalog: 4 stablecoins, gold-backed XAUT, 13 deposit / 11 withdrawal networks (NEAR/SUI deposit-only), 45 fiats, 9 statuses, 18 webhook events, and fees."""
        secrets = self._collect_known_secrets()
        try:
            return _dump_scrubbed_json(catalog_snapshot(), secrets)
        except Exception as exc:
            return self._exception_to_problem_json(exc, secrets)

    def verify_webhook_signature(
        self,
        signature_header: str,
        raw_body: str,
        tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
        now_seconds: Optional[int] = None,
    ) -> str:
        """Verify a Paymos X-Webhook-Signature header and RFC 8259 JSON payload offline using PAYMOS_WEBHOOK_SECRET (+ optional PAYMOS_PREVIOUS_WEBHOOK_SECRET) from env or llm keys."""
        primary_secret = self._resolve_config_value(
            self._webhook_secret, ENV_WEBHOOK_SECRET, LLM_KEY_WEBHOOK_SECRET
        )
        previous_secret = self._resolve_config_value(
            self._previous_webhook_secret,
            ENV_PREVIOUS_WEBHOOK_SECRET,
            LLM_KEY_PREVIOUS_WEBHOOK_SECRET,
        )
        secrets = self._collect_known_secrets(primary_secret, previous_secret)
        try:
            if not isinstance(signature_header, str):
                return _problem_json(
                    build_problem_details(
                        401,
                        "invalid_signature",
                        "Webhook signature verification failed.",
                        secrets=secrets,
                    ),
                    secrets,
                )
            if not isinstance(raw_body, str):
                return _problem_json(
                    build_problem_details(
                        400,
                        "invalid_payload",
                        "Webhook raw_body must be a UTF-8 JSON string.",
                        secrets=secrets,
                    ),
                    secrets,
                )

            ref_now = int(self._clock()) if now_seconds is None else now_seconds
            event, res = parse_webhook_event(
                raw_body=raw_body,
                signature_header=signature_header,
                secret=primary_secret,
                previous_webhook_secret=previous_secret,
                tolerance_seconds=tolerance_seconds,
                now_seconds=ref_now,
            )
            summary = {
                "valid": True,
                "event_id": event.event_id,
                "event_type": event.event_type,
                "version": event.version,
                "occurred_at": event.occurred_at,
                "is_known_event_type": event.is_known_event_type,
                "slot": res.matched_secret_slot,
                "timestamp": res.timestamp,
                "skew_seconds": res.skew_seconds,
            }
            return _dump_scrubbed_json(summary, secrets)
        except Exception as exc:
            return self._exception_to_problem_json(exc, secrets)
