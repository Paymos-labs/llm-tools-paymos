"""Tests for Wave 52 hardened webhook verifier, framing priority, and RFC 9457 ProblemDetails."""

from __future__ import annotations

import pytest

from llm_tools_paymos.problem_details import (
    FieldError,
    build_problem_details,
    is_safe_problem_code,
    parse_problem_details,
    problem_response_headers,
    validate_problem_type_uri,
)
from llm_tools_paymos.webhook import (
    _DUMMY_TIMING_KEY,
    WebhookHeaderError,
    WebhookMethodNotAllowedError,
    WebhookPayloadError,
    WebhookPayloadTooLargeError,
    WebhookUnsupportedMediaTypeError,
    WebhookVerificationError,
    build_webhook_signature_header,
    is_method_override_query_param,
    parse_webhook_event,
    strict_json_loads,
    validate_http_webhook_request,
    verify_webhook_signature_detailed,
    webhook_error_to_problem,
)


def test_dummy_timing_key_is_non_prefixed() -> None:
    assert _DUMMY_TIMING_KEY == b"paymos-llm-constant-work-pad0"
    assert not _DUMMY_TIMING_KEY.startswith(b"whsec_")


def test_primary_required_fail_closed_401_and_rotation() -> None:
    body = '{"event_id":"evt_rot","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}'
    primary = "whsec_primary_alpha"
    previous = "whsec_previous_beta"
    hdr_prev = build_webhook_signature_header(previous, 1700000000, body)

    # Rotation succeeds when primary is valid AND signature matches previous.
    ev, res = parse_webhook_event(
        raw_body=body,
        signature_header=hdr_prev,
        secret=primary,
        previous_webhook_secret=previous,
        now_seconds=1700000000,
    )
    assert res.valid is True
    assert res.matched_secret_slot == "previous"
    assert ev.event_id == "evt_rot"

    # Primary missing / empty / invalid MUST fail closed 401 EVEN WHEN previous is valid!
    for bad_primary in (None, "", "invalid_no_prefix", "whsec_"):
        det = verify_webhook_signature_detailed(
            raw_body=body,
            signature_header=hdr_prev,
            secret=bad_primary,
            previous_webhook_secret=previous,
            now_seconds=1700000000,
        )
        assert det.valid is False
        assert det.reason == "invalid_signature"
        with pytest.raises(WebhookVerificationError) as exc_info:
            parse_webhook_event(
                raw_body=body,
                signature_header=hdr_prev,
                secret=bad_primary,
                previous_webhook_secret=previous,
                now_seconds=1700000000,
            )
        prob = webhook_error_to_problem(exc_info.value)
        assert prob.status == 401
        assert prob.code == "invalid_signature"


def test_tolerance_bounds_0_to_86400_allowing_zero() -> None:
    body = '{"event_id":"evt_tol","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}'
    secret = "whsec_tol_secret"
    hdr = build_webhook_signature_header(secret, 1700000000, body)

    # tolerance_seconds=0 allows exact-second match and rejects +/- 1s.
    ok_zero = verify_webhook_signature_detailed(
        raw_body=body,
        signature_header=hdr,
        secret=secret,
        tolerance_seconds=0,
        now_seconds=1700000000,
    )
    assert ok_zero.valid is True
    assert ok_zero.skew_seconds == 0

    fail_1s = verify_webhook_signature_detailed(
        raw_body=body,
        signature_header=hdr,
        secret=secret,
        tolerance_seconds=0,
        now_seconds=1700000001,
    )
    assert fail_1s.valid is False
    assert fail_1s.reason == "timestamp_expired"

    # 86400s boundary allowed; -1, 86401, and bool rejected.
    ok_max = verify_webhook_signature_detailed(
        raw_body=body,
        signature_header=hdr,
        secret=secret,
        tolerance_seconds=86400,
        now_seconds=1700086400,
    )
    assert ok_max.valid is True

    for bad_tol in (-1, 86401, True, False):
        det = verify_webhook_signature_detailed(
            raw_body=body,
            signature_header=hdr,
            secret=secret,
            tolerance_seconds=bad_tol,  # type: ignore[arg-type]
            now_seconds=1700000000,
        )
        assert det.valid is False
        assert det.reason == "invalid_tolerance"


def test_strict_case_sensitive_post_and_utf8_method_override() -> None:
    # UTF-8 query keys like café%201=1 and percent-encoded literal '%' (rate%25=1) MUST NOT 405.
    assert is_method_override_query_param("café%201=1") is False
    assert is_method_override_query_param("?café%201=1&page=2") is False
    assert is_method_override_query_param("rate%25=1") is False
    assert is_method_override_query_param("?discount%25=10&café%201=1") is False

    # Actual _method overrides and malformed percent escapes MUST trigger 405.
    for bad_q in (
        "_method=DELETE",
        "foo=1;_method=PUT",
        "%5fmethod=GET",
        "%255Fmethod=PATCH",
        "bad=%ff&%ff=1",
        "%ZZ=1",
    ):
        assert is_method_override_query_param(bad_q) is True

    body = b"{}"
    hdr = build_webhook_signature_header("whsec_method_check", 1700000000, body)
    headers = {
        "Content-Type": "application/json; charset=utf-8",
        "X-Webhook-Signature": hdr,
    }

    # Case-sensitive POST succeeds with UTF-8 and literal-% query params (LOW-6).
    out_body, out_sig = validate_http_webhook_request(
        method="POST",
        headers=headers,
        raw_body=body,
        query_string="café%201=1&rate%25=1",
    )
    assert out_body == body
    assert out_sig == hdr

    # MEDIUM-7: Oversized str raw_body fails closed with 413/payload_too_large in O(1) even with lone surrogates.
    oversized_str = "a" * (1_048_576 + 1) + "\ud800"
    with pytest.raises(WebhookPayloadTooLargeError):
        validate_http_webhook_request(method="POST", headers=headers, raw_body=oversized_str)
    det_large = verify_webhook_signature_detailed(
        raw_body=oversized_str,
        signature_header=hdr,
        secret="whsec_method_check",
        now_seconds=1700000000,
    )
    assert det_large.valid is False
    assert det_large.reason == "payload_too_large"

    # Lowercase "post", "Post", "GET", and override headers MUST raise 405.
    for bad_method in ("post", "Post", "GET", "PUT"):
        with pytest.raises(WebhookMethodNotAllowedError):
            validate_http_webhook_request(method=bad_method, headers=headers, raw_body=body)
    with pytest.raises(WebhookMethodNotAllowedError):
        validate_http_webhook_request(
            method="POST",
            headers={**headers, "X-HTTP-Method-Override": "DELETE"},
            raw_body=body,
        )


def test_http_framing_priority_413_415ce_400_415ct_401_400json() -> None:
    oversized = b"x" * (1_048_576 + 1)

    # 1. 413 beats 415 CE, 400 header errors, 415 CT, and 401 missing signature.
    with pytest.raises(WebhookPayloadTooLargeError):
        validate_http_webhook_request(
            method="POST",
            headers={"Content-Encoding": "gzip", "Content-Type": "text/plain"},
            raw_body=oversized,
        )

    # 2. 415 CE beats 400 forbidden alias, 415 CT, and 401.
    alias_hdr = "X-" + "Paymos" + "-Signature"
    with pytest.raises(WebhookUnsupportedMediaTypeError) as ce_exc:
        validate_http_webhook_request(
            method="POST",
            headers={"Content-Encoding": "gzip", alias_hdr: "abc", "Content-Type": "text/plain"},
            raw_body=b"{}",
        )
    assert ce_exc.value.reason == "unsupported_content_encoding"

    # 3. 400 (CL+TE / alias / duplicate sig) beats 415 CT and 401.
    with pytest.raises(WebhookHeaderError):
        validate_http_webhook_request(
            method="POST",
            headers={
                "Content-Length": "2",
                "Transfer-Encoding": "chunked",
                "Content-Type": "text/plain",
            },
            raw_body=b"{}",
        )
    with pytest.raises(WebhookHeaderError):
        validate_http_webhook_request(
            method="POST",
            headers={alias_hdr: "t=1,v1=abc", "Content-Type": "text/plain"},
            raw_body=b"{}",
        )

    # 4. 415 CT beats 401 missing signature.
    with pytest.raises(WebhookUnsupportedMediaTypeError) as ct_exc:
        validate_http_webhook_request(
            method="POST",
            headers={"Content-Type": "text/plain"},
            raw_body=b"{}",
        )
    assert ct_exc.value.reason == "unsupported_content_type"

    # 5. 401 missing signature beats 400 invalid JSON.
    with pytest.raises(WebhookVerificationError):
        validate_http_webhook_request(
            method="POST",
            headers={"Content-Type": "application/json"},
            raw_body=b"not-json",
        )


def test_strict_json_rejects_non_finite_floats_9e308_duplicates_and_depth() -> None:
    for bad_json in (
        b'{"v":9e308}',
        b'{"v":1e309}',
        b'{"v":NaN}',
        b'{"v":Infinity}',
        b'{"a":1,"a":2}',
        b"\xef\xbb\xbf{}",
        ("{" * 35 + "}" * 35).encode("ascii"),
        b'{"a":"\\uD800"}',
        ('{"n":' + ("9" * 100) + "}").encode("ascii"),
    ):
        with pytest.raises(WebhookPayloadError):
            strict_json_loads(bad_json)
        with pytest.raises(WebhookPayloadError):
            strict_json_loads(bad_json, reject_floats=True)

    # HIGH-2: reject_floats=True rejects raw floats while preserving all strict_json_loads invariants.
    with pytest.raises(WebhookPayloadError):
        strict_json_loads(b'[{"currency":"USDT","available":12.34}]', reject_floats=True)
    assert strict_json_loads(b'[{"currency":"USDT","available":"12.34"}]', reject_floats=True) == [
        {"currency": "USDT", "available": "12.34"}
    ]

    assert parse_problem_details('{"status":400,"title":"Bad","detail":"x","n":9e308}') is None


def test_problem_details_code_uri_and_header_collision_guards() -> None:
    # is_safe_problem_code blocks anchored credential prefixes and explicit secrets.
    assert is_safe_problem_code("validation_failed") is True
    assert is_safe_problem_code("pk_test_leak") is False
    assert is_safe_problem_code("sk_leak") is False
    assert is_safe_problem_code("whsec_leak") is False
    assert is_safe_problem_code("custom_secret", ("custom_secret",)) is False

    # FieldError rejects credential prefixes in code too.
    with pytest.raises(ValueError):
        FieldError(code="pk_leak", message="bad")

    # build_problem_details sanitizes explicit secret in errors[].code safely.
    fe = FieldError(code="alpha_token", field="amount", message="bad amount")
    pd = build_problem_details(400, "alpha_token", "detail", errors=(fe,), secrets=("alpha_token",))
    assert pd.code == "validation"
    (sanitized_err,) = pd.errors
    assert sanitized_err.code == "validation"

    # validate_problem_type_uri checks.
    assert validate_problem_type_uri("about:blank") is True
    assert validate_problem_type_uri("https://paymos.io/docs/errors/codes#validation") is True
    assert validate_problem_type_uri("https://[2001:4860:4860::8888]:443/err") is True

    for bad_uri in (
        "http://example.com/errors/codes",
        "https://user@example.com/errors/codes",
        "https://example.com:/errors/codes",
        "https://example.com:0/errors/codes",
        "https://example.com:0443/errors/codes",
        "https://example.com:65536/errors/codes",
        "https://example.com/errors/[bad]",
        "https://example.com/errors/bad]path",
        "https://example.com/errors/<script>",
        'https://example.com/errors/a"b',
        "https://example.com/errors/a'b",
        "https://example.com/errors/a`b",
        "https://example.com/errors/a{b}",
        "https://example.com/errors/a|b",
        "https://example.com/errors/a^b",
        "https://example.com/errors/pk_test_leak",
        "https://example.com/errors#a#b",
    ):
        assert validate_problem_type_uri(bad_uri) is False, f"expected reject for {bad_uri}"

    # Case-insensitive header collision prevention & locked security headers.
    hdrs = problem_response_headers(
        {
            "content-type": "text/html",
            "Cache-Control": "public",
            "X-Trace-Id": "tr-1",
            "x-trace-id": "tr-2",
            "Authorization": "HMAC-SHA256 pk_test_a:sig",
        }
    )
    assert hdrs["Content-Type"] == "application/problem+json; charset=utf-8"
    assert hdrs["X-Content-Type-Options"] == "nosniff"
    assert hdrs["Cache-Control"] == "no-store"
    assert hdrs["X-Trace-Id"] == "tr-1"
    assert "x-trace-id" not in hdrs
    assert "Authorization" not in hdrs
