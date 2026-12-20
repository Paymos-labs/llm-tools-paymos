"""Constant-time Paymos ``X-Webhook-Signature`` verification, strict framing, and JSON parsing.

Security guarantees:
- Branchless ``hmac.compare_digest`` across ALL ``(secret_slot, v1)`` pairs with ZERO early exit.
- Non-prefixed constant-work dummy HMAC key (``b"paymos-llm-constant-work-pad0"``) when
  primary or previous secret material is missing/invalid; fails closed with HTTP 401
  whenever the primary secret is missing/invalid EVEN IF ``previous_webhook_secret`` is valid.
- Replay tolerance window ``0..86400`` seconds (explicitly allowing ``0`` for exact-second match).
- Strict case-sensitive ``"POST"`` method enforcement and UTF-8-aware ``_method`` query
  override detection (zero 405 false-positives on valid UTF-8 keys such as
  ``/webhook?café%201=1``).
- Canonical HTTP framing precedence:
  ``405`` (+ ``Allow: POST``) -> ``413`` (1 MiB) -> ``415`` (Content-Encoding) ->
  ``400`` (RFC 9110 headers, CL+TE, TE, CL, forbidden aliases, duplicate signature headers) ->
  ``415`` (Content-Type) -> ``401`` (missing/invalid signature or secret) ->
  ``400`` (strict RFC 8259 JSON & webhook envelope schema, rejecting duplicate keys,
  depth > 32, BOM, lone surrogates, oversized numbers, and non-finite floats like ``9e308``).
"""

from __future__ import annotations

import email.message
import hashlib
import hmac
import json
import math
import re
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Union

from .catalog import (
    DEFAULT_MAX_WEBHOOK_BODY_BYTES,
    DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    MAX_UNIX_TIMESTAMP,
    MAX_WEBHOOK_TOLERANCE_SECONDS,
    MIN_WEBHOOK_TOLERANCE_SECONDS,
    WEBHOOK_SIGNATURE_HEADER,
    inspect_multi_pass_percent,
    is_webhook_event,
)
from .problem_details import (
    ProblemDetails,
    build_problem_details,
)
from .redactor import (
    contains_control_char,
    contains_lone_surrogate,
    redact_secrets,
    validate_webhook_secret,
)

__all__ = (
    "FORBIDDEN_SIGNATURE_ALIASES",
    "FORBIDDEN_SIGNATURE_ALIAS_SET",
    "MAX_JSON_EXPONENT",
    "MAX_JSON_NUMBER_CHARS",
    "MAX_WEBHOOK_HEADER_LENGTH",
    "MAX_WEBHOOK_JSON_DEPTH",
    "MAX_WEBHOOK_SIGNATURES",
    "PAYMOS_WWW_AUTHENTICATE",
    "HeaderInput",
    "ParsedWebhookHeader",
    "PaymosWebhookEvent",
    "RawBodyInput",
    "WebhookError",
    "WebhookHeaderError",
    "WebhookMethodNotAllowedError",
    "WebhookPayloadError",
    "WebhookPayloadTooLargeError",
    "WebhookUnsupportedMediaTypeError",
    "WebhookVerificationError",
    "WebhookVerificationResult",
    "build_webhook_signature_header",
    "decode_and_validate_payload",
    "extract_webhook_signature_header",
    "has_comma_joined_duplicate_signature",
    "is_method_override_query_param",
    "is_valid_rfc9110_header_name",
    "parse_webhook_event",
    "parse_webhook_signature_header",
    "sign_webhook_payload",
    "strict_json_loads",
    "validate_content_encoding_values",
    "validate_content_type_values",
    "validate_http_webhook_request",
    "validate_transfer_encoding_values",
    "validate_webhook_envelope",
    "verify_webhook_signature",
    "verify_webhook_signature_detailed",
    "webhook_error_to_problem",
)

RawBodyInput = Union[bytes, bytearray, memoryview, str]
HeaderInput = Union[Mapping[str, Any], Sequence[tuple[str, str]]]

MAX_WEBHOOK_HEADER_LENGTH = 8192
MAX_WEBHOOK_SIGNATURES = 16
MAX_WEBHOOK_JSON_DEPTH = 32
MAX_JSON_NUMBER_CHARS = 64
MAX_JSON_EXPONENT = 10_000
MAX_IDENTIFIER_LENGTH = 256
MAX_VERSION_INT = 2_147_483_647
PAYMOS_WWW_AUTHENTICATE = 'HMAC-SHA256 realm="paymos-webhook"'

# Non-prefixed constant-work dummy HMAC key (ZERO whsec_ prefix).
_DUMMY_TIMING_KEY = b"paymos-llm-constant-work-pad0"

_NON_VISIBLE_ASCII_RE = re.compile(r"[^\x21-\x7e]")
_CANONICAL_POSITIVE_INT_RE = re.compile(r"^[1-9][0-9]{0,11}\Z", re.ASCII)
_CANONICAL_NONNEG_INT_RE = re.compile(r"^(?:0|[1-9][0-9]{0,18})\Z", re.ASCII)
_CANONICAL_CL_RE = re.compile(r"^(?:0|[1-9][0-9]*)\Z", re.ASCII)
_LOWER_HEX_64_RE = re.compile(r"^[0-9a-f]{64}\Z", re.ASCII)
_LOWER_HEX_RE = re.compile(r"^[0-9a-f]+\Z", re.ASCII)
_FUTURE_VERSION_KEY_RE = re.compile(r"^v[2-9][0-9]*\Z", re.ASCII)
_RFC9110_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+\-.^_`|~]{1,128}\Z", re.ASCII)
_HEADER_VALUE_FORBIDDEN_RE = re.compile(r"[\x00-\x08\x0a-\x1f\x7f-\x9f\u2028\u2029]")

_CANONICAL_HEADER_LOWER = WEBHOOK_SIGNATURE_HEADER.lower()
_ASCII_OWS = " \t"

_ALIAS_VENDOR = "paymos"
FORBIDDEN_SIGNATURE_ALIASES: tuple[str, ...] = (
    f"x-{_ALIAS_VENDOR}-signature",
    f"x-{_ALIAS_VENDOR}-webhook",
    f"x-{_ALIAS_VENDOR}-webhook-signature",
    f"{_ALIAS_VENDOR}-signature",
    f"{_ALIAS_VENDOR}-webhook-signature",
    "webhook-signature",
    "webhook-signatures",
    "x-webhook-signatures",
    "x-signature",
    "x-hub-signature",
    "x-hub-signature-256",
)
FORBIDDEN_SIGNATURE_ALIAS_SET: frozenset[str] = frozenset(FORBIDDEN_SIGNATURE_ALIASES)

_METHOD_OVERRIDE_HEADERS: frozenset[str] = frozenset(
    {
        "x-http-method-override",
        "x-method-override",
        "x-http-method",
    }
)
_ENVELOPE_CORE_KEYS: frozenset[str] = frozenset(
    {"event_id", "event_type", "version", "occurred_at", "data"}
)


class WebhookError(ValueError):
    """Base error for Paymos webhook signature, header, framing, and payload failures."""

    http_status: int = 400
    problem_code: str = "invalid_webhook"

    def __init__(
        self,
        message: str,
        *,
        reason: str = "invalid_webhook",
        problem_code: str | None = None,
    ) -> None:
        super().__init__(redact_secrets(message))
        self.reason = reason
        if problem_code is not None:
            self.problem_code = problem_code


class WebhookVerificationError(WebhookError):
    """Raised when ``X-Webhook-Signature`` cryptographic, syntax, or replay verification fails."""

    http_status = 401
    problem_code = "invalid_signature"

    def __init__(
        self,
        message: str = "Webhook signature verification failed.",
        *,
        reason: str = "invalid_signature",
    ) -> None:
        super().__init__(message, reason=reason, problem_code="invalid_signature")


class WebhookHeaderError(WebhookError):
    """Raised when webhook request headers are malformed, duplicated, conflicting, or aliased."""

    http_status = 400
    problem_code = "invalid_header"

    def __init__(
        self,
        message: str = "Webhook request headers are invalid.",
        *,
        reason: str = "invalid_header",
        problem_code: str = "invalid_header",
    ) -> None:
        super().__init__(message, reason=reason, problem_code=problem_code)


class WebhookPayloadTooLargeError(WebhookError):
    """Raised when a webhook request exceeds ``max_body_bytes``."""

    http_status = 413
    problem_code = "payload_too_large"

    def __init__(
        self,
        message: str = "Webhook payload exceeds maximum allowed size.",
        *,
        reason: str = "payload_too_large",
    ) -> None:
        super().__init__(message, reason=reason, problem_code="payload_too_large")


class WebhookPayloadError(WebhookError):
    """Raised when a verified webhook payload fails UTF-8, JSON, or envelope validation."""

    http_status = 400
    problem_code = "invalid_payload"

    def __init__(
        self,
        message: str = "Webhook payload is malformed.",
        *,
        reason: str = "invalid_payload",
    ) -> None:
        super().__init__(message, reason=reason, problem_code="invalid_payload")


class WebhookMethodNotAllowedError(WebhookError):
    """Raised when a webhook endpoint receives a non-POST request or method override."""

    http_status = 405
    problem_code = "method_not_allowed"

    def __init__(
        self,
        message: str = "Webhook endpoint requires HTTP POST.",
        *,
        reason: str = "method_not_allowed",
    ) -> None:
        super().__init__(message, reason=reason, problem_code="method_not_allowed")


class WebhookUnsupportedMediaTypeError(WebhookError):
    """Raised when Content-Encoding is non-identity or Content-Type is not application/json."""

    http_status = 415
    problem_code = "unsupported_media_type"

    def __init__(
        self,
        message: str = "Unsupported Content-Encoding or Content-Type for Paymos webhook.",
        *,
        reason: str = "unsupported_media_type",
    ) -> None:
        super().__init__(message, reason=reason, problem_code="unsupported_media_type")


@dataclass(frozen=True)
class ParsedWebhookHeader:
    """Parsed Paymos ``X-Webhook-Signature`` header."""

    timestamp: int
    timestamp_str: str
    signatures: tuple[str, ...]
    digests: tuple[bytes, ...]


@dataclass(frozen=True)
class WebhookVerificationResult:
    """Structured fail-closed webhook signature verification result."""

    valid: bool
    reason: str | None = None
    message: str = ""
    timestamp: int | None = None
    matched_index: int | None = None
    matched_secret_slot: str | None = None
    signature_count: int = 0
    skew_seconds: int | None = None


@dataclass(frozen=True)
class PaymosWebhookEvent:
    """Typed, immutable Paymos webhook event verified from exact raw UTF-8 bytes."""

    event_id: str
    event_type: str
    version: int
    occurred_at: int
    data: dict[str, Any]
    raw_body: bytes = field(default=b"", repr=False)
    signature_timestamp: int | None = None
    matched_secret_slot: str | None = None
    extra: Mapping[str, Any] = field(default_factory=lambda: MappingProxyType({}), repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self.extra, MappingProxyType):
            object.__setattr__(self, "extra", MappingProxyType(dict(self.extra)))

    @property
    def is_known_event_type(self) -> bool:
        """Return ``True`` iff ``event_type`` is one of the 18 canonical Paymos webhook events."""
        return is_webhook_event(self.event_type)

    @property
    def is_test(self) -> bool | None:
        """Return ``data['is_test']`` when present as a boolean, else ``None``."""
        raw = self.data.get("is_test")
        return raw if isinstance(raw, bool) else None

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = dict(self.extra)
        result.update(
            {
                "event_id": self.event_id,
                "event_type": self.event_type,
                "version": self.version,
                "occurred_at": self.occurred_at,
                "data": dict(self.data),
            }
        )
        return result


_FIXED_HEADER_PROBLEMS: Mapping[str, tuple[str, str]] = MappingProxyType(
    {
        "unsupported_signature_header": (
            "unsupported_signature_header",
            "Legacy or aliased webhook signature headers are not accepted; use X-Webhook-Signature only.",
        ),
        "duplicate_signature_header": (
            "duplicate_signature_header",
            "Duplicate X-Webhook-Signature headers are not allowed.",
        ),
        "invalid_content_length": (
            "invalid_content_length",
            "Request Content-Length header is invalid or conflicting.",
        ),
        "invalid_transfer_encoding": (
            "invalid_transfer_encoding",
            "Request Transfer-Encoding header is invalid.",
        ),
        "invalid_framing": (
            "invalid_framing",
            "Conflicting or invalid HTTP framing headers are not permitted.",
        ),
        "invalid_header": (
            "invalid_header",
            "Request contains malformed HTTP headers.",
        ),
    }
)


def webhook_error_to_problem(exc: WebhookError) -> ProblemDetails:
    """Map a :class:`WebhookError` to a fixed, non-oracle RFC 9457 :class:`ProblemDetails`."""
    if isinstance(exc, WebhookPayloadTooLargeError):
        return build_problem_details(
            413,
            "payload_too_large",
            "Webhook payload exceeds maximum allowed size.",
        )
    if isinstance(exc, WebhookMethodNotAllowedError):
        return build_problem_details(
            405,
            "method_not_allowed",
            "Webhook endpoint requires HTTP POST.",
        )
    if isinstance(exc, WebhookUnsupportedMediaTypeError):
        return build_problem_details(
            415,
            "unsupported_media_type",
            "Webhook Content-Encoding must be identity and Content-Type must be application/json.",
        )
    if isinstance(exc, WebhookHeaderError):
        code, detail = _FIXED_HEADER_PROBLEMS.get(
            exc.problem_code,
            ("invalid_header", "Request contains malformed HTTP headers."),
        )
        return build_problem_details(400, code, detail)
    if isinstance(exc, WebhookPayloadError):
        return build_problem_details(
            400,
            "invalid_payload",
            "Webhook payload is malformed.",
        )
    return build_problem_details(
        401,
        "invalid_signature",
        "Webhook signature verification failed.",
    )


def is_valid_rfc9110_header_name(name: Any) -> bool:
    """Return ``True`` iff ``name`` is a valid RFC 9110 HTTP field-name token."""
    return isinstance(name, str) and bool(_RFC9110_HEADER_NAME_RE.fullmatch(name))


def has_comma_joined_duplicate_signature(value: str) -> bool:
    """Return ``True`` in O(N) time if ``value`` contains >= 2 comma-separated ``t=`` parts."""
    if not isinstance(value, str) or "," not in value:
        return False
    t_count = 0
    for part in value.split(","):
        key, sep, _ = part.partition("=")
        if sep and key.strip(_ASCII_OWS) == "t":
            t_count += 1
            if t_count >= 2:
                return True
    return False


def is_method_override_query_param(raw_query: str | None) -> bool:
    """Detect ``_method`` query overrides across ``&``/``;`` and multi-pass UTF-8 percent-decoding.

    UTF-8-aware: valid UTF-8 parameter names such as ``café%201=1`` return ``False`` (no
    405 false-positive), while ``_method``, encoded variants (``%5fmethod``, ``%255Fmethod``),
    invalid UTF-8 percent bytes, malformed escapes, or >6-pass nesting fail closed (``True``).
    """
    if raw_query is None or raw_query == "":
        return False
    if not isinstance(raw_query, str) or contains_lone_surrogate(raw_query):
        return True
    q = raw_query[1:] if raw_query.startswith("?") else raw_query
    if not q:
        return False
    for seg in re.split(r"[&;]", q):
        if not seg:
            continue
        raw_key = seg.split("=", 1)[0]
        if raw_key.lower() == "_method":
            return True
        if "%" not in raw_key:
            continue
        try:
            passes, exceeded = inspect_multi_pass_percent(raw_key)
        except ValueError:
            return True
        if exceeded:
            return True
        for candidate in passes:
            if candidate.lower() == "_method":
                return True
    return False


def validate_content_encoding_values(values: Sequence[str]) -> None:
    """Strictly allow absence or a single ``identity`` Content-Encoding token (ASCII OWS only)."""
    if not values:
        return
    tokens: list[str] = []
    for raw_ce in values:
        if (
            not isinstance(raw_ce, str)
            or contains_lone_surrogate(raw_ce)
            or contains_control_char(raw_ce)
        ):
            raise WebhookUnsupportedMediaTypeError(reason="unsupported_content_encoding")
        for part in raw_ce.split(","):
            tok = part.strip(_ASCII_OWS)
            if not tok or not tok.isascii() or tok.lower() != "identity":
                raise WebhookUnsupportedMediaTypeError(reason="unsupported_content_encoding")
            tokens.append(tok.lower())
    if len(tokens) != 1 or tokens[0] != "identity":
        raise WebhookUnsupportedMediaTypeError(reason="unsupported_content_encoding")


def validate_content_type_values(values: Sequence[str]) -> None:
    """Strictly require a single ``application/json`` Content-Type (optional ``charset=utf-8``)."""
    if len(values) != 1:
        raise WebhookUnsupportedMediaTypeError(reason="unsupported_content_type")
    val = values[0]
    if (
        not isinstance(val, str)
        or not val
        or contains_lone_surrogate(val)
        or contains_control_char(val)
        or "," in val
    ):
        raise WebhookUnsupportedMediaTypeError(reason="unsupported_content_type")
    parts = val.split(";")
    media_type = parts[0].strip(_ASCII_OWS)
    if not media_type.isascii() or media_type.lower() != "application/json":
        raise WebhookUnsupportedMediaTypeError(reason="unsupported_content_type")
    seen_charset = False
    for raw_param in parts[1:]:
        param = raw_param.strip(_ASCII_OWS)
        if not param or "=" not in param:
            raise WebhookUnsupportedMediaTypeError(reason="unsupported_content_type")
        p_name, p_val = param.split("=", 1)
        p_name = p_name.strip(_ASCII_OWS)
        p_val = p_val.strip(_ASCII_OWS)
        if len(p_val) >= 2 and p_val.startswith('"') and p_val.endswith('"'):
            p_val = p_val[1:-1]
        if (
            seen_charset
            or not p_name.isascii()
            or not p_val.isascii()
            or p_name.lower() != "charset"
            or p_val.lower() != "utf-8"
        ):
            raise WebhookUnsupportedMediaTypeError(reason="unsupported_content_type")
        seen_charset = True


def validate_transfer_encoding_values(values: Sequence[str]) -> None:
    """Strictly allow only a single ``chunked`` Transfer-Encoding token (ASCII OWS only)."""
    tokens: list[str] = []
    for raw_te in values:
        if not isinstance(raw_te, str):
            raise WebhookHeaderError(
                "Transfer-Encoding header must be a string.",
                reason="invalid_transfer_encoding",
                problem_code="invalid_transfer_encoding",
            )
        for part in raw_te.split(","):
            tok = part.strip(_ASCII_OWS)
            if not tok or not tok.isascii() or tok.lower() != "chunked":
                raise WebhookHeaderError(
                    "Transfer-Encoding must be strictly 'chunked'.",
                    reason="invalid_transfer_encoding",
                    problem_code="invalid_transfer_encoding",
                )
            tokens.append(tok.lower())
    if len(tokens) != 1 or tokens[0] != "chunked":
        raise WebhookHeaderError(
            "Transfer-Encoding must specify a single 'chunked' token.",
            reason="invalid_transfer_encoding",
            problem_code="invalid_transfer_encoding",
        )


def _iter_header_pairs(headers: HeaderInput) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    if isinstance(headers, email.message.Message):
        for raw_name, raw_val in headers.items():
            if not isinstance(raw_name, str) or not isinstance(raw_val, str):
                raise WebhookHeaderError("HTTP header names and values must be strings.")
            pairs.append((raw_name, raw_val))
        return pairs

    if isinstance(headers, Mapping):
        for raw_name, raw_val in headers.items():
            if not isinstance(raw_name, str):
                raise WebhookHeaderError("HTTP header name must be a string.")
            if isinstance(raw_val, str):
                pairs.append((raw_name, raw_val))
            elif isinstance(raw_val, Sequence) and not isinstance(raw_val, (bytes, bytearray)):
                for item in raw_val:
                    if not isinstance(item, str):
                        raise WebhookHeaderError("HTTP header value must be a string.")
                    pairs.append((raw_name, item))
            else:
                raise WebhookHeaderError("HTTP header value must be a string.")
        return pairs

    if isinstance(headers, Sequence) and not isinstance(headers, (str, bytes, bytearray)):
        for entry in headers:
            if (
                not isinstance(entry, tuple)
                or len(entry) != 2
                or not isinstance(entry[0], str)
                or not isinstance(entry[1], str)
            ):
                raise WebhookHeaderError("HTTP header pairs must be (name, value) string tuples.")
            pairs.append((entry[0], entry[1]))
        return pairs

    raise WebhookHeaderError("HTTP headers must be a mapping or sequence of (name, value) tuples.")


def extract_webhook_signature_header(
    headers: HeaderInput,
    *,
    reject_non_identity_content_encoding: bool = False,
) -> str:
    """Strictly extract the single ``X-Webhook-Signature`` header with RFC 9110 validation."""
    pairs = _iter_header_pairs(headers)
    matched_values: list[str] = []
    content_encoding_values: list[str] = []
    has_forbidden_alias = False

    for name, value in pairs:
        if not is_valid_rfc9110_header_name(name):
            raise WebhookHeaderError(
                "HTTP header name violates RFC 9110 token syntax.",
                reason="invalid_header_name",
                problem_code="invalid_header",
            )
        if _HEADER_VALUE_FORBIDDEN_RE.search(value) or contains_lone_surrogate(value):
            raise WebhookHeaderError(
                "HTTP header value contains disallowed control characters.",
                reason="invalid_header_value",
                problem_code="invalid_header",
            )
        lower_name = name.lower()
        if lower_name == "content-encoding":
            content_encoding_values.append(value)
        elif lower_name in FORBIDDEN_SIGNATURE_ALIAS_SET:
            has_forbidden_alias = True
        elif lower_name == _CANONICAL_HEADER_LOWER:
            matched_values.append(value)

    if reject_non_identity_content_encoding and content_encoding_values:
        validate_content_encoding_values(content_encoding_values)

    if has_forbidden_alias:
        raise WebhookHeaderError(
            f"Rejected non-canonical signature header alias; use {WEBHOOK_SIGNATURE_HEADER} only.",
            reason="forbidden_header_alias",
            problem_code="unsupported_signature_header",
        )
    if len(matched_values) > 1 or any(
        has_comma_joined_duplicate_signature(val) for val in matched_values
    ):
        raise WebhookHeaderError(
            f"Duplicate {WEBHOOK_SIGNATURE_HEADER} headers are not allowed.",
            reason="duplicate_signature_header",
            problem_code="duplicate_signature_header",
        )
    if not matched_values:
        raise WebhookVerificationError(
            f"Missing {WEBHOOK_SIGNATURE_HEADER} header.",
            reason="missing_signature",
        )
    return matched_values[0]


def validate_http_webhook_request(
    *,
    method: str,
    headers: HeaderInput,
    raw_body: RawBodyInput,
    query_string: str = "",
    max_body_bytes: int = DEFAULT_MAX_WEBHOOK_BODY_BYTES,
) -> tuple[bytes, str]:
    """Enforce strict webhook HTTP framing precedence.

    Priority order:
    1. ``405`` (strict case-sensitive ``"POST"``, UTF-8-aware ``_method`` query param, override headers)
    2. ``413`` (body > ``max_body_bytes`` or declared canonical Content-Length > ``max_body_bytes``)
    3. ``415`` (Content-Encoding must be absent or single ``identity``)
    4. ``400`` (RFC 9110 header syntax, CL+TE conflict, TE, CL, forbidden aliases, duplicate signatures)
    5. ``415`` (Content-Type must be single ``application/json`` with optional ``charset=utf-8``)
    6. ``401`` (missing ``X-Webhook-Signature``)
    """
    if (
        isinstance(max_body_bytes, bool)
        or not isinstance(max_body_bytes, int)
        or not (1 <= max_body_bytes <= DEFAULT_MAX_WEBHOOK_BODY_BYTES)
    ):
        raise ValueError(
            f"max_body_bytes must be an integer between 1 and {DEFAULT_MAX_WEBHOOK_BODY_BYTES}."
        )

    # 1. 405 strict case-sensitive POST + _method + override headers
    if not isinstance(method, str) or method != "POST":
        raise WebhookMethodNotAllowedError()
    if is_method_override_query_param(query_string):
        raise WebhookMethodNotAllowedError(reason="method_override_query")

    pairs = _iter_header_pairs(headers)
    for name, _val in pairs:
        if name.lower() in _METHOD_OVERRIDE_HEADERS:
            raise WebhookMethodNotAllowedError(reason="method_override_header")

    # Fast O(1) length bound before UTF-8 encoding or lone-surrogate scanning.
    if isinstance(raw_body, (bytes, bytearray, memoryview, str)) and len(raw_body) > max_body_bytes:
        raise WebhookPayloadTooLargeError()

    body_bytes = _to_required_bytes(raw_body)
    if body_bytes is None:
        raise WebhookPayloadError("Webhook raw body must be bytes or valid UTF-8 string.")

    te_vals: list[str] = []
    cl_vals: list[str] = []
    ce_vals: list[str] = []
    ct_vals: list[str] = []
    sig_vals: list[str] = []
    has_alias = False

    for name, val in pairs:
        lower = name.lower()
        if lower in FORBIDDEN_SIGNATURE_ALIAS_SET:
            has_alias = True
        elif lower == "transfer-encoding":
            te_vals.append(val)
        elif lower == "content-length":
            cl_vals.append(val)
        elif lower == "content-encoding":
            ce_vals.append(val)
        elif lower == "content-type":
            ct_vals.append(val)
        elif lower == _CANONICAL_HEADER_LOWER:
            sig_vals.append(val)

    # 2. 413 body cap BEFORE 415 Content-Encoding
    if len(body_bytes) > max_body_bytes:
        raise WebhookPayloadTooLargeError()
    if (
        not te_vals
        and len(cl_vals) == 1
        and _CANONICAL_CL_RE.fullmatch(cl_vals[0])
        and (len(cl_vals[0]) > 18 or int(cl_vals[0]) > max_body_bytes)
    ):
        raise WebhookPayloadTooLargeError()

    # 3. 415 Content-Encoding
    validate_content_encoding_values(ce_vals)

    # 4. 400 RFC 9110 header syntax, CL+TE, TE, CL, forbidden aliases, duplicate signatures
    for name, val in pairs:
        if not is_valid_rfc9110_header_name(name):
            raise WebhookHeaderError(
                "HTTP header name violates RFC 9110 token syntax.",
                reason="invalid_header_name",
                problem_code="invalid_header",
            )
        if _HEADER_VALUE_FORBIDDEN_RE.search(val) or contains_lone_surrogate(val):
            raise WebhookHeaderError(
                "HTTP header value contains disallowed control characters.",
                reason="invalid_header_value",
                problem_code="invalid_header",
            )

    if te_vals and cl_vals:
        raise WebhookHeaderError(
            "Conflicting Content-Length and Transfer-Encoding headers are not permitted.",
            reason="cl_te_conflict",
            problem_code="invalid_framing",
        )
    if te_vals:
        validate_transfer_encoding_values(te_vals)
    if cl_vals:
        if len(cl_vals) > 1:
            raise WebhookHeaderError(
                "Duplicate Content-Length headers are not permitted.",
                reason="duplicate_content_length",
                problem_code="invalid_content_length",
            )
        cl_raw = cl_vals[0]
        if "," in cl_raw or not _CANONICAL_NONNEG_INT_RE.fullmatch(cl_raw):
            raise WebhookHeaderError(
                "Content-Length must be a canonical non-negative integer.",
                reason="invalid_content_length",
                problem_code="invalid_content_length",
            )
        if int(cl_raw) != len(body_bytes):
            raise WebhookHeaderError(
                "Webhook body length does not match declared Content-Length.",
                reason="content_length_mismatch",
                problem_code="invalid_content_length",
            )
    if has_alias:
        raise WebhookHeaderError(
            f"Rejected non-canonical signature header alias; use {WEBHOOK_SIGNATURE_HEADER} only.",
            reason="forbidden_header_alias",
            problem_code="unsupported_signature_header",
        )
    if len(sig_vals) > 1 or any(has_comma_joined_duplicate_signature(v) for v in sig_vals):
        raise WebhookHeaderError(
            f"Duplicate {WEBHOOK_SIGNATURE_HEADER} headers are not allowed.",
            reason="duplicate_signature_header",
            problem_code="duplicate_signature_header",
        )

    # 5. 415 Content-Type
    validate_content_type_values(ct_vals)

    # 6. 401 missing X-Webhook-Signature
    if not sig_vals:
        raise WebhookVerificationError(
            f"Missing {WEBHOOK_SIGNATURE_HEADER} header.",
            reason="missing_signature",
        )
    return body_bytes, sig_vals[0]


def _to_required_bytes(body: Any) -> bytes | None:
    if isinstance(body, (bytes, bytearray, memoryview)):
        return bytes(body)
    if isinstance(body, str):
        if contains_lone_surrogate(body):
            return None
        try:
            return body.encode("utf-8")
        except UnicodeEncodeError:
            return None
    return None


def parse_webhook_signature_header(header: str | None) -> ParsedWebhookHeader | None:
    """Strictly parse ``X-Webhook-Signature: t={unix},v1={64-lower-hex}[,v1=...]``."""
    if (
        not isinstance(header, str)
        or not header
        or len(header) > MAX_WEBHOOK_HEADER_LENGTH
        or _NON_VISIBLE_ASCII_RE.search(header)
    ):
        return None

    timestamp: int | None = None
    timestamp_str = ""
    timestamp_count = 0
    signatures: list[str] = []
    digests: list[bytes] = []

    parts = header.split(",")
    if len(parts) > 64:
        return None

    for part in parts:
        if not part:
            return None
        key, sep, value = part.partition("=")
        if not sep or not key or not value or "=" in value:
            return None

        if key == "t":
            timestamp_count += 1
            if timestamp_count > 1 or not _CANONICAL_POSITIVE_INT_RE.fullmatch(value):
                return None
            ts_val = int(value)
            if ts_val < 1 or ts_val > MAX_UNIX_TIMESTAMP:
                return None
            timestamp = ts_val
            timestamp_str = value
        elif key == "v1":
            if len(signatures) >= MAX_WEBHOOK_SIGNATURES:
                return None
            if not _LOWER_HEX_64_RE.fullmatch(value):
                return None
            signatures.append(value)
            digests.append(bytes.fromhex(value))
        else:
            if not (
                _FUTURE_VERSION_KEY_RE.fullmatch(key)
                and len(value) >= 2
                and (len(value) % 2 == 0)
                and _LOWER_HEX_RE.fullmatch(value)
            ):
                return None

    if timestamp is None or not digests:
        return None
    return ParsedWebhookHeader(
        timestamp=timestamp,
        timestamp_str=timestamp_str,
        signatures=tuple(signatures),
        digests=tuple(digests),
    )


def sign_webhook_payload(
    secret: str,
    timestamp: int,
    raw_body: RawBodyInput,
) -> str:
    """Compute Paymos ``v1`` lowercase hex HMAC-SHA256 over ``{t}.{raw_utf8_body}``."""
    clean_secret = validate_webhook_secret(secret)
    if isinstance(timestamp, bool) or not isinstance(timestamp, int) or not (1 <= timestamp <= MAX_UNIX_TIMESTAMP):
        raise ValueError("Webhook timestamp must be a positive Unix integer.")
    body_bytes = _to_required_bytes(raw_body)
    if body_bytes is None:
        raise ValueError("Webhook raw body must be bytes or valid UTF-8 string.")
    signed_payload = f"{timestamp}.".encode("ascii") + body_bytes
    return hmac.new(clean_secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()


def build_webhook_signature_header(
    secret: str,
    timestamp: int,
    raw_body: RawBodyInput,
    *,
    secondary_secret: str | None = None,
) -> str:
    """Build a valid ``X-Webhook-Signature: t={ts},v1={sig}[,v1={sig2}]`` header."""
    sig = sign_webhook_payload(secret, timestamp, raw_body)
    header = f"t={timestamp},v1={sig}"
    if secondary_secret is not None and secondary_secret != "":
        sig2 = sign_webhook_payload(secondary_secret, timestamp, raw_body)
        header = f"{header},v1={sig2}"
    return header


def _match_digests_branchless(
    digests: tuple[bytes, ...],
    expected_digest: bytes,
) -> tuple[int, int]:
    """Compare ``expected_digest`` against EVERY candidate digest without short-circuiting."""
    matched = 0
    first_idx = -1
    for idx, candidate in enumerate(digests):
        eq = 1 if hmac.compare_digest(expected_digest, candidate) else 0
        take = eq & (1 ^ matched)
        mask = -take
        first_idx = (idx & mask) | (first_idx & ~mask)
        matched |= eq
    return matched, first_idx


def _prepare_secret_slot(candidate: Any) -> tuple[bytes, int]:
    """Return ``(key_bytes, active_bit)`` substituting non-prefixed dummy key when absent/invalid."""
    if not isinstance(candidate, str) or not candidate:
        return _DUMMY_TIMING_KEY, 0
    try:
        clean = validate_webhook_secret(candidate)
        return clean.encode("utf-8"), 1
    except ValueError:
        return _DUMMY_TIMING_KEY, 0


def verify_webhook_signature_detailed(
    *,
    raw_body: RawBodyInput,
    signature_header: str | None,
    secret: str | None,
    previous_webhook_secret: str | None = None,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    now_seconds: int | None = None,
    max_body_bytes: int = DEFAULT_MAX_WEBHOOK_BODY_BYTES,
) -> WebhookVerificationResult:
    """Verify Paymos ``X-Webhook-Signature`` in branchless constant time with zero secret oracle.

    Enforces:
    - Body size cap (``max_body_bytes``)
    - Tolerance bounds ``0..86400`` seconds (allowing ``0``)
    - Primary-required fail-closed ``401`` (even if ``previous_webhook_secret`` is valid)
    - Branchless ``hmac.compare_digest`` across ALL ``(slot, v1)`` pairs with constant-work
      non-prefixed dummy key ``b"paymos-llm-constant-work-pad0"``
    """
    if (
        isinstance(max_body_bytes, bool)
        or not isinstance(max_body_bytes, int)
        or not (1 <= max_body_bytes <= DEFAULT_MAX_WEBHOOK_BODY_BYTES)
    ):
        return WebhookVerificationResult(
            valid=False,
            reason="invalid_max_body",
            message="max_body_bytes must be between 1 and 1 MiB.",
        )

    # Fast O(1) length bound before UTF-8 encoding or lone-surrogate scanning.
    if isinstance(raw_body, (bytes, bytearray, memoryview, str)) and len(raw_body) > max_body_bytes:
        return WebhookVerificationResult(
            valid=False,
            reason="payload_too_large",
            message="Webhook payload exceeds maximum allowed size.",
        )

    body_bytes = _to_required_bytes(raw_body)
    if body_bytes is None:
        return WebhookVerificationResult(
            valid=False,
            reason="invalid_body_encoding",
            message="Webhook body must be bytes or valid UTF-8 string.",
        )
    if len(body_bytes) > max_body_bytes:
        return WebhookVerificationResult(
            valid=False,
            reason="payload_too_large",
            message="Webhook payload exceeds maximum allowed size.",
        )

    if (
        isinstance(tolerance_seconds, bool)
        or not isinstance(tolerance_seconds, int)
        or not (MIN_WEBHOOK_TOLERANCE_SECONDS <= tolerance_seconds <= MAX_WEBHOOK_TOLERANCE_SECONDS)
    ):
        return WebhookVerificationResult(
            valid=False,
            reason="invalid_tolerance",
            message="tolerance_seconds must be an integer between 0 and 86400.",
        )

    ref_now = int(time.time()) if now_seconds is None else now_seconds
    if (
        isinstance(ref_now, bool)
        or not isinstance(ref_now, int)
        or not (1 <= ref_now <= MAX_UNIX_TIMESTAMP)
    ):
        return WebhookVerificationResult(
            valid=False,
            reason="invalid_clock",
            message="now_seconds must be a positive Unix integer.",
        )

    if not isinstance(signature_header, str) or not signature_header:
        return WebhookVerificationResult(
            valid=False,
            reason="missing_signature",
            message="Missing X-Webhook-Signature header.",
        )

    parsed = parse_webhook_signature_header(signature_header)
    if parsed is None:
        return WebhookVerificationResult(
            valid=False,
            reason="malformed_header",
            message="Malformed X-Webhook-Signature header.",
        )

    age = ref_now - parsed.timestamp
    skew = abs(age)
    if age > tolerance_seconds:
        return WebhookVerificationResult(
            valid=False,
            reason="timestamp_expired",
            message="Webhook timestamp is older than tolerance_seconds.",
            timestamp=parsed.timestamp,
            signature_count=len(parsed.digests),
            skew_seconds=skew,
        )
    if -age > tolerance_seconds:
        return WebhookVerificationResult(
            valid=False,
            reason="timestamp_in_future",
            message="Webhook timestamp exceeds future tolerance_seconds.",
            timestamp=parsed.timestamp,
            signature_count=len(parsed.digests),
            skew_seconds=skew,
        )

    # Primary secret MUST be present and valid; non-empty previous_webhook_secret MUST also be valid.
    primary_key, primary_valid = _prepare_secret_slot(secret)
    has_prev_arg = previous_webhook_secret is not None and previous_webhook_secret != ""
    if has_prev_arg:
        prev_key, prev_valid = _prepare_secret_slot(previous_webhook_secret)
        config_ok = primary_valid & prev_valid
    else:
        prev_key, prev_valid = _DUMMY_TIMING_KEY, 0
        config_ok = primary_valid

    signed_payload = f"{parsed.timestamp_str}.".encode("ascii") + body_bytes

    # Always compute BOTH slots (primary + previous/dummy) and compare ALL v1 digests branchlessly.
    primary_digest = hmac.new(primary_key, signed_payload, hashlib.sha256).digest()
    prev_digest = hmac.new(prev_key, signed_payload, hashlib.sha256).digest()

    p_matched, p_idx = _match_digests_branchless(parsed.digests, primary_digest)
    s_matched, s_idx = _match_digests_branchless(parsed.digests, prev_digest)

    p_hit = p_matched & config_ok
    s_hit = s_matched & config_ok & prev_valid & (1 ^ p_hit)
    any_hit = p_hit | s_hit

    if any_hit == 1:
        matched_slot = "primary" if p_hit == 1 else "previous"
        matched_idx = p_idx if p_hit == 1 else s_idx
        return WebhookVerificationResult(
            valid=True,
            reason=None,
            message="Webhook signature verified.",
            timestamp=parsed.timestamp,
            matched_index=matched_idx,
            matched_secret_slot=matched_slot,
            signature_count=len(parsed.digests),
            skew_seconds=skew,
        )

    return WebhookVerificationResult(
        valid=False,
        reason="invalid_signature",
        message="Webhook signature verification failed.",
        timestamp=parsed.timestamp,
        signature_count=len(parsed.digests),
        skew_seconds=skew,
    )


def verify_webhook_signature(
    *,
    raw_body: RawBodyInput,
    signature_header: str | None,
    secret: str | None,
    previous_webhook_secret: str | None = None,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    now_seconds: int | None = None,
    max_body_bytes: int = DEFAULT_MAX_WEBHOOK_BODY_BYTES,
) -> WebhookVerificationResult:
    """Verify ``X-Webhook-Signature`` or raise :class:`WebhookError` on failure."""
    res = verify_webhook_signature_detailed(
        raw_body=raw_body,
        signature_header=signature_header,
        secret=secret,
        previous_webhook_secret=previous_webhook_secret,
        tolerance_seconds=tolerance_seconds,
        now_seconds=now_seconds,
        max_body_bytes=max_body_bytes,
    )
    if res.valid:
        return res
    if res.reason == "payload_too_large":
        raise WebhookPayloadTooLargeError()
    if res.reason in ("invalid_max_body", "invalid_tolerance", "invalid_clock"):
        raise ValueError(res.message)
    if res.reason == "invalid_body_encoding":
        raise WebhookPayloadError(res.message, reason="invalid_body_encoding")
    raise WebhookVerificationError("Webhook signature verification failed.", reason=res.reason or "invalid_signature")


# ---------------------------------------------------------------------------
# Strict RFC 8259 JSON parser & webhook envelope validation
# ---------------------------------------------------------------------------


def _reject_json_constant(token: str) -> Any:
    raise WebhookPayloadError(f"Non-standard JSON constant not permitted: {token}")


def _strict_parse_int(token: str) -> int:
    if len(token) > MAX_JSON_NUMBER_CHARS:
        raise WebhookPayloadError("JSON integer token exceeds maximum allowed length.")
    return int(token)


def _reject_json_float(token: str) -> Any:
    raise WebhookPayloadError(f"Raw JSON float not permitted: {token}")


def _strict_parse_float(token: str) -> float:
    if len(token) > MAX_JSON_NUMBER_CHARS:
        raise WebhookPayloadError("JSON numeric token exceeds maximum allowed length.")
    e_idx = token.find("e")
    if e_idx == -1:
        e_idx = token.find("E")
    if e_idx != -1:
        exp_str = token[e_idx + 1 :]
        if exp_str.startswith(("+", "-")):
            exp_str = exp_str[1:]
        if not exp_str or len(exp_str) > 5 or int(exp_str) > MAX_JSON_EXPONENT:
            raise WebhookPayloadError("JSON numeric exponent exceeds maximum allowed bound.")
    val = float(token)
    if not math.isfinite(val):
        raise WebhookPayloadError("JSON float overflowed to non-finite value.")
    return val


def _check_json_depth(text: str) -> None:
    depth = 0
    in_string = False
    escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
        else:
            if ch == '"':
                in_string = True
            elif ch in ("{", "["):
                depth += 1
                if depth > MAX_WEBHOOK_JSON_DEPTH:
                    raise WebhookPayloadError("JSON nesting depth exceeds maximum allowed limit.")
            elif ch in ("}", "]"):
                if depth > 0:
                    depth -= 1


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if key in obj:
            raise WebhookPayloadError("Duplicate JSON object key is not permitted.")
        obj[key] = val
    return obj


def strict_json_loads(raw_body: RawBodyInput, *, reject_floats: bool = False) -> Any:
    """Strictly decode UTF-8 and parse RFC 8259 JSON rejecting BOM, duplicates, deep nesting, and non-finite floats."""
    body_bytes = _to_required_bytes(raw_body)
    if body_bytes is None:
        raise WebhookPayloadError("Webhook body must be valid UTF-8.")
    if body_bytes.startswith(b"\xef\xbb\xbf"):
        raise WebhookPayloadError("UTF-8 BOM is not permitted in webhook JSON payload.")
    try:
        text = body_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise WebhookPayloadError("Webhook payload is not valid UTF-8.") from exc
    if not text.strip():
        raise WebhookPayloadError("Webhook payload must not be empty.")
    if contains_lone_surrogate(text):
        raise WebhookPayloadError("Webhook JSON must not contain lone UTF-16 surrogates.")

    _check_json_depth(text)
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_json_constant,
            parse_int=_strict_parse_int,
            parse_float=_reject_json_float if reject_floats else _strict_parse_float,
        )
    except WebhookPayloadError:
        raise
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise WebhookPayloadError("Webhook body is not valid RFC 8259 JSON.") from exc

    stack: list[tuple[Any, int]] = [(parsed, 0)]
    while stack:
        node, depth = stack.pop()
        if isinstance(node, str):
            if contains_lone_surrogate(node):
                raise WebhookPayloadError("Lone UTF-16 surrogate in JSON string value.")
        elif isinstance(node, dict):
            next_depth = depth + 1
            if next_depth > MAX_WEBHOOK_JSON_DEPTH:
                raise WebhookPayloadError("JSON nesting depth exceeds maximum allowed limit.")
            for k, v in node.items():
                if isinstance(k, str) and contains_lone_surrogate(k):
                    raise WebhookPayloadError("Lone UTF-16 surrogate in JSON object key.")
                stack.append((v, next_depth))
        elif isinstance(node, list):
            next_depth = depth + 1
            if next_depth > MAX_WEBHOOK_JSON_DEPTH:
                raise WebhookPayloadError("JSON nesting depth exceeds maximum allowed limit.")
            for item in node:
                stack.append((item, next_depth))
    return parsed


def validate_webhook_envelope(
    payload: Any,
    *,
    raw_body: bytes = b"",
    signature_timestamp: int | None = None,
    matched_secret_slot: str | None = None,
) -> PaymosWebhookEvent:
    """Validate required Paymos webhook envelope fields while preserving ``null`` values inside ``data``."""
    if not isinstance(payload, dict):
        raise WebhookPayloadError("Webhook JSON payload must be an object.")

    event_id = payload.get("event_id")
    if (
        not isinstance(event_id, str)
        or not event_id
        or event_id != event_id.strip()
        or len(event_id) > MAX_IDENTIFIER_LENGTH
        or contains_control_char(event_id)
        or contains_lone_surrogate(event_id)
    ):
        raise WebhookPayloadError(
            "Webhook event_id must be a trimmed non-empty control-free string (1..256 chars)."
        )

    event_type = payload.get("event_type")
    if (
        not isinstance(event_type, str)
        or not event_type
        or event_type != event_type.strip()
        or len(event_type) > MAX_IDENTIFIER_LENGTH
        or contains_control_char(event_type)
        or contains_lone_surrogate(event_type)
    ):
        raise WebhookPayloadError(
            "Webhook event_type must be a trimmed non-empty control-free string (1..256 chars)."
        )

    version = payload.get("version")
    if isinstance(version, bool) or not isinstance(version, int) or not (1 <= version <= MAX_VERSION_INT):
        raise WebhookPayloadError("Webhook version must be a positive 32-bit integer.")

    occurred_at = payload.get("occurred_at")
    if (
        isinstance(occurred_at, bool)
        or not isinstance(occurred_at, int)
        or not (1 <= occurred_at <= MAX_UNIX_TIMESTAMP)
    ):
        raise WebhookPayloadError("Webhook occurred_at must be a positive Unix timestamp.")

    data = payload.get("data")
    if not isinstance(data, dict):
        raise WebhookPayloadError("Webhook data must be a JSON object.")

    extra = {k: v for k, v in payload.items() if k not in _ENVELOPE_CORE_KEYS}
    return PaymosWebhookEvent(
        event_id=event_id,
        event_type=event_type,
        version=version,
        occurred_at=occurred_at,
        data=data,
        raw_body=raw_body,
        signature_timestamp=signature_timestamp,
        matched_secret_slot=matched_secret_slot,
        extra=extra,
    )


def decode_and_validate_payload(
    raw_body: RawBodyInput,
    *,
    signature_timestamp: int | None = None,
    matched_secret_slot: str | None = None,
) -> PaymosWebhookEvent:
    """Parse strict RFC 8259 JSON and validate the Paymos webhook event envelope."""
    body_bytes = _to_required_bytes(raw_body)
    if body_bytes is None:
        raise WebhookPayloadError("Webhook payload must be valid UTF-8.")
    parsed = strict_json_loads(body_bytes)
    return validate_webhook_envelope(
        parsed,
        raw_body=body_bytes,
        signature_timestamp=signature_timestamp,
        matched_secret_slot=matched_secret_slot,
    )


def parse_webhook_event(
    *,
    raw_body: RawBodyInput,
    signature_header: str | None,
    secret: str | None,
    previous_webhook_secret: str | None = None,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    now_seconds: int | None = None,
    max_body_bytes: int = DEFAULT_MAX_WEBHOOK_BODY_BYTES,
) -> tuple[PaymosWebhookEvent, WebhookVerificationResult]:
    """Verify ``X-Webhook-Signature`` BEFORE parsing strict JSON and validating the webhook envelope."""
    res = verify_webhook_signature(
        raw_body=raw_body,
        signature_header=signature_header,
        secret=secret,
        previous_webhook_secret=previous_webhook_secret,
        tolerance_seconds=tolerance_seconds,
        now_seconds=now_seconds,
        max_body_bytes=max_body_bytes,
    )
    event = decode_and_validate_payload(
        raw_body,
        signature_timestamp=res.timestamp,
        matched_secret_slot=res.matched_secret_slot,
    )
    return event, res
