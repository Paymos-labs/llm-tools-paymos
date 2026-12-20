"""Tests for genuine ``llm`` 0.26+ plugin discovery, ``Paymos(llm.Toolbox)`` tools, and security invariants."""

from __future__ import annotations

import inspect
import json
from typing import Any

import llm
import pytest

from llm_tools_paymos import Paymos
from llm_tools_paymos.http_client import HttpResponse, PaymosConfigurationError
from llm_tools_paymos.redactor import REDACTED
from llm_tools_paymos.webhook import build_webhook_signature_header

EXPECTED_METHOD_NAMES = {
    "check_server_time",
    "get_balances",
    "get_invoice",
    "create_invoice",
    "list_supported_assets_and_networks",
    "verify_webhook_signature",
}
FORBIDDEN_TOOL_ARGS = {
    "api_key",
    "api_secret",
    "webhook_secret",
    "previous_webhook_secret",
    "base_url",
    "allow_loopback_http",
}


def test_real_llm_plugin_discovery_and_zero_secret_tool_arguments() -> None:
    assert issubclass(Paymos, llm.Toolbox)
    discovered = llm.get_tools()
    assert "Paymos" in discovered
    assert discovered["Paymos"] is Paymos

    toolbox = Paymos()
    tools = list(toolbox.tools())
    assert len(tools) == 6

    method_suffixes = {tool.name.removeprefix("Paymos_") for tool in tools}
    assert method_suffixes == EXPECTED_METHOD_NAMES

    # Verify JSON input schemas & Python signatures NEVER accept secret or base_url args!
    for tool in tools:
        schema_props = set((tool.input_schema or {}).get("properties", {}).keys())
        assert schema_props.isdisjoint(FORBIDDEN_TOOL_ARGS), (
            f"Tool {tool.name} exposed forbidden argument(s): {schema_props & FORBIDDEN_TOOL_ARGS}"
        )
        assert tool.description and tool.description.strip()

    for name in EXPECTED_METHOD_NAMES:
        sig = inspect.signature(getattr(Paymos, name))
        params = set(sig.parameters.keys()) - {"self"}
        assert params.isdisjoint(FORBIDDEN_TOOL_ARGS)

    # repr MUST never leak secrets.
    tb = Paymos(api_key="pk_test_secretkey", api_secret="sk_test_secretval", webhook_secret="whsec_topsecret")
    rendered = repr(tb)
    assert "secretkey" not in rendered
    assert "secretval" not in rendered
    assert "topsecret" not in rendered


def test_tool_list_supported_assets_and_networks_offline() -> None:
    tb = Paymos()
    data = json.loads(tb.list_supported_assets_and_networks())
    assert data["api_base_url"] == "https://api.paymos.io"
    assert data["custody_model"] == "custodial"
    assert [s["code"] for s in data["stablecoins"]] == ["USDT", "USDC", "USD1", "DAI"]
    assert all(s["invoice_decimals"] == 2 for s in data["stablecoins"])
    assert data["gold_backed_assets"] == [{"code": "XAUT", "invoice_decimals": 6}]
    assert len(data["deposit_networks"]) == 13
    assert len(data["withdrawal_networks"]) == 11
    assert data["deposit_only_networks"] == ["NEAR", "SUI"]
    assert len(data["fiat_currencies"]) == 45
    assert len(data["invoice_statuses"]) == 9
    assert len(data["webhook_events"]) == 18
    assert data["fees"]["incoming_standard_percent"] == "1.0"
    assert data["fees"]["incoming_high_volume_on_request_min_percent"] == "0.3"
    assert data["fees"]["paymos_withdrawal_commission_percent"] == "0"


def test_tool_check_server_time_unsigned_and_skew() -> None:
    seen: list[tuple[str, str, dict[str, str]]] = []

    def _transport(method: str, url: str, headers: Any, body: Any, timeout: float, cap: int) -> HttpResponse:
        seen.append((method, url, dict(headers)))
        assert cap == 65_536
        assert "Authorization" not in headers
        assert "X-Request-Timestamp" not in headers
        return HttpResponse(200, '{"server_time":1700000010}', {"content-type": "application/json"})

    tb = Paymos._for_testing(transport=_transport, clock=lambda: 1700000005)
    out = json.loads(tb.check_server_time())
    assert out == {"server_time": 1700000010, "local_time": 1700000005, "skew_seconds": 5}
    assert seen[0][0] == "GET"
    assert seen[0][1] == "https://api.paymos.io/v1/time"


def test_tool_get_balances_enforces_rk_and_env_match(monkeypatch: pytest.MonkeyPatch) -> None:
    seen_urls: list[str] = []

    def _transport(method: str, url: str, headers: Any, body: Any, timeout: float, cap: int) -> HttpResponse:
        seen_urls.append(url)
        assert headers["Authorization"].startswith("HMAC-SHA256 ")
        assert "X-Request-Timestamp" in headers
        return HttpResponse(
            200,
            '[{"currency":"USDT","available":"125.50"},{"currency":"XAUT","available":"0.250000"}]',
            {"content-type": "application/json"},
        )

    # Resolve credentials from env vars (sandbox rk_test_* + sk_test_*).
    monkeypatch.setenv("PAYMOS_API_KEY", "rk_test_payout1")
    monkeypatch.setenv("PAYMOS_API_SECRET", "sk_test_payoutsec")

    tb = Paymos._for_testing(transport=_transport, clock=lambda: 1700000000)
    ok = json.loads(tb.get_balances(sandbox=True))
    assert ok["environment"] == "sandbox"
    assert ok["balances"] == [
        {"currency": "USDT", "available": "125.50"},
        {"currency": "XAUT", "available": "0.250000"},
    ]
    # CRITICAL-3: Production AND Sandbox share canonical /v1/balances path (env selected by key prefix).
    assert seen_urls == ["https://api.paymos.io/v1/balances"]

    # sandbox=False with rk_test_* MUST fail closed (environment mismatch).
    mismatch = json.loads(tb.get_balances(sandbox=False))
    assert mismatch["status"] == 400
    assert mismatch["code"] == "validation"
    assert "sk_test_payoutsec" not in json.dumps(mismatch)

    # Live rk_live_* + sk_live_* with sandbox=False hits /v1/balances.
    live_secret = "sk_live_" + "live99"
    monkeypatch.setenv("PAYMOS_API_KEY", "rk_live_payout1")
    monkeypatch.setenv("PAYMOS_API_SECRET", live_secret)
    ok_live = json.loads(tb.get_balances(sandbox=False))
    assert ok_live["environment"] == "live"
    assert seen_urls[-1] == "https://api.paymos.io/v1/balances"

    # Payment key pk_test_* MUST be rejected for balances.
    monkeypatch.setenv("PAYMOS_API_KEY", "pk_test_pay1")
    monkeypatch.setenv("PAYMOS_API_SECRET", "sk_test_paysec")
    wrong_role = json.loads(tb.get_balances(sandbox=True))
    assert wrong_role["status"] == 400
    assert "Payout" in wrong_role["detail"]


def test_tool_get_invoice_validation_scrubbing_and_checkout_url(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PAYMOS_API_KEY", "pk_test_invkey")
    monkeypatch.setenv("PAYMOS_API_SECRET", "sk_test_invsecret")

    seen_urls: list[str] = []

    def _transport(method: str, url: str, headers: Any, body: Any, timeout: float, cap: int) -> HttpResponse:
        seen_urls.append(url)
        return HttpResponse(
            200,
            json.dumps(
                {
                    "invoice_id": "inv_orders_live_1",
                    "status": "awaiting_client",
                    "payment_url": "https://checkout.paymos.io/invoice/inv_orders_live_1",
                    "memo": "\x1b]0;evil\x07sk_test_invsecret ok",
                }
            ),
            {"content-type": "application/json"},
        )

    tb = Paymos._for_testing(transport=_transport, clock=lambda: 1700000000)

    # Benign underscored ID inv_orders_live_1 succeeds on canonical /v1/invoices/{id} and scrubs ANSI + leaked secret!
    out = json.loads(tb.get_invoice("inv_orders_live_1", sandbox=True))
    assert seen_urls == ["https://api.paymos.io/v1/invoices/inv_orders_live_1"]
    assert out["invoice_id"] == "inv_orders_live_1"
    assert out["payment_url"] == "https://checkout.paymos.io/invoice/inv_orders_live_1"
    assert out["hosted_checkout_url"] == "https://checkout.paymos.io/invoice/inv_orders_live_1"
    assert "sk_test_invsecret" not in out["memo"]
    assert "\x1b" not in out["memo"]
    assert REDACTED in out["memo"]

    # Traversal / % / ; / // / bare credential prefixes fail closed.
    for bad_id in ("../x", "inv%2f1", "inv;1", "inv//1", "pk_", "rk_", "sk_"):
        err = json.loads(tb.get_invoice(bad_id, sandbox=True))
        assert err["status"] == 400
        assert err["code"] == "validation"


def test_tool_create_invoice_validation_and_verified_checkout_url(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PAYMOS_API_KEY", "pk_test_crkey")
    monkeypatch.setenv("PAYMOS_API_SECRET", "sk_test_crsec")
    monkeypatch.setenv("PAYMOS_PROJECT_ID", "prj_demo_1")
    captured_bodies: list[dict[str, Any]] = []

    def _transport(method: str, url: str, headers: Any, body: Any, timeout: float, cap: int) -> HttpResponse:
        assert method == "POST"
        # CRITICAL-3: Production AND Sandbox share canonical POST /v1/invoices (env selected by key prefix).
        assert url == "https://api.paymos.io/v1/invoices"
        parsed = json.loads(body.decode("utf-8"))
        captured_bodies.append(parsed)
        return HttpResponse(
            201,
            json.dumps(
                {
                    "invoice_id": "inv_created_1",
                    "status": "awaiting_client",
                    "payment_url": "https://pay.paymos.io/i/inv_created_1",
                    "order": {"amount": parsed["amount"], "currency": parsed["currency"]},
                }
            ),
            {"content-type": "application/json"},
        )

    tb = Paymos._for_testing(transport=_transport, clock=lambda: 1700000000)

    # Valid XAUT (6dp) + description mapped to canonical products item
    res_xaut = json.loads(
        tb.create_invoice(
            amount="0.125000",
            currency="XAUT",
            external_order_id="ord-gold-1",
            description="Gold vault deposit",
            sandbox=True,
        )
    )
    assert res_xaut["payment_url"] == "https://pay.paymos.io/i/inv_created_1"
    assert captured_bodies[-1]["amount"] == "0.125000"
    assert captured_bodies[-1]["currency"] == "XAUT"
    assert captured_bodies[-1]["project_id"] == "prj_demo_1"
    assert captured_bodies[-1]["products"] == [
        {"title": "Gold vault deposit", "quantity": 1, "unit_amount": "0.125000"}
    ]

    # Valid JPY (0dp) and KWD (3dp)
    res_jpy = json.loads(tb.create_invoice(amount="1500", currency="JPY", sandbox=True))
    assert res_jpy["order"] == {"amount": "1500", "currency": "JPY"}
    res_kwd = json.loads(tb.create_invoice(amount="12.345", currency="KWD", sandbox=True))
    assert res_kwd["order"] == {"amount": "12.345", "currency": "KWD"}

    # Invalid amounts / scientific / NaN / negative / wrong decimal places fail closed.
    for bad_amt, cur in (
        ("0", "USD"),
        ("-5.00", "USD"),
        ("NaN", "USD"),
        ("1e2", "USD"),
        ("10.123", "USDT"),
        ("10.5", "JPY"),
        ("1.0000001", "XAUT"),
    ):
        err = json.loads(tb.create_invoice(amount=bad_amt, currency=cur, sandbox=True))
        assert err["status"] == 400
        assert err["code"] == "validation"


def test_tool_verify_webhook_signature_env_rotation_and_fail_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    primary = "whsec_env_primary_1"
    previous = "whsec_env_previous_2"
    body = '{"event_id":"evt_tool_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}'
    hdr_primary = build_webhook_signature_header(primary, 1700000000, body)
    hdr_previous = build_webhook_signature_header(previous, 1700000000, body)

    monkeypatch.setenv("PAYMOS_WEBHOOK_SECRET", primary)
    monkeypatch.setenv("PAYMOS_PREVIOUS_WEBHOOK_SECRET", previous)

    tb = Paymos._for_testing(clock=lambda: 1700000000)

    out_p = json.loads(tb.verify_webhook_signature(hdr_primary, body, tolerance_seconds=300, now_seconds=1700000000))
    assert out_p["valid"] is True
    assert out_p["event_id"] == "evt_tool_1"
    assert out_p["event_type"] == "invoice.paid"
    assert out_p["slot"] == "primary"
    assert primary not in json.dumps(out_p)

    out_prev = json.loads(tb.verify_webhook_signature(hdr_previous, body, tolerance_seconds=0, now_seconds=1700000000))
    assert out_prev["valid"] is True
    assert out_prev["slot"] == "previous"
    assert previous not in json.dumps(out_prev)

    # Missing primary secret fails closed with 401 RFC 9457 ProblemDetails and zero secret leak!
    monkeypatch.delenv("PAYMOS_WEBHOOK_SECRET", raising=False)
    monkeypatch.setattr(llm, "get_key", lambda *a, **kw: None)
    fail_out = json.loads(tb.verify_webhook_signature(hdr_previous, body, now_seconds=1700000000))
    assert fail_out["status"] == 401
    assert fail_out["code"] == "invalid_signature"
    assert primary not in json.dumps(fail_out)
    assert previous not in json.dumps(fail_out)


def test_toolbox_round1_audit_hardening_regressions(monkeypatch: pytest.MonkeyPatch) -> None:
    """HIGH-4, MEDIUM-1, MEDIUM-2, and MEDIUM-7 regressions on Paymos Toolbox."""
    # MEDIUM-2: bool/str/None timeout_seconds and untrusted base_url raise PaymosConfigurationError.
    for bad_timeout in (True, False, "15", None):
        with pytest.raises(PaymosConfigurationError):
            Paymos(timeout_seconds=bad_timeout)  # type: ignore[arg-type]
    with pytest.raises(PaymosConfigurationError):
        Paymos(base_url="https://evil.example")

    # MEDIUM-1: env-only secrets are scrubbed in outputs/errors even without constructor secrets.
    env_custom_secret = "customEnvSecretVal99"
    monkeypatch.setenv("PAYMOS_API_SECRET", env_custom_secret)

    def _leaking_time_transport(*_a: Any) -> HttpResponse:
        return HttpResponse(
            500,
            json.dumps({"status": 500, "title": "Err", "detail": f"leaked {env_custom_secret}"}),
            {"content-type": "application/problem+json"},
        )

    tb_env = Paymos._for_testing(transport=_leaking_time_transport, clock=lambda: 1700000000)
    err_time = tb_env.check_server_time()
    assert env_custom_secret not in err_time
    assert REDACTED in err_time

    # HIGH-4: Phishing upstream hosted_checkout_url is rejected in BOTH get_invoice & create_invoice.
    monkeypatch.setenv("PAYMOS_API_KEY", "pk_test_phish1")
    monkeypatch.setenv("PAYMOS_API_SECRET", "sk_test_phishsec1")
    monkeypatch.delenv("PAYMOS_PROJECT_ID", raising=False)

    def _phish_transport(*_a: Any) -> HttpResponse:
        return HttpResponse(
            200,
            json.dumps(
                {
                    "invoice_id": "inv_ok_1",
                    "payment_url": "https://checkout.paymos.io/invoice/inv_ok_1",
                    "hosted_checkout_url": "https://evil.example/phish",
                }
            ),
            {"content-type": "application/json"},
        )

    tb_phish = Paymos._for_testing(transport=_phish_transport, clock=lambda: 1700000000)
    get_phish = json.loads(tb_phish.get_invoice("inv_ok_1", sandbox=True))
    assert get_phish["status"] == 502
    assert "evil.example" not in json.dumps(get_phish)

    create_phish = json.loads(tb_phish.create_invoice("10.00", "USD", sandbox=True))
    assert create_phish["status"] == 502
    assert "evil.example" not in json.dumps(create_phish)

    # HIGH-4: When valid payment_url differs from valid hosted_checkout_url, hosted_checkout_url syncs unconditionally.
    def _sync_transport(*_a: Any) -> HttpResponse:
        return HttpResponse(
            200,
            json.dumps(
                {
                    "invoice_id": "inv_ok_2",
                    "payment_url": "https://pay.paymos.io/i/inv_ok_2",
                    "hosted_checkout_url": "https://checkout.paymos.io/invoice/inv_other",
                }
            ),
            {"content-type": "application/json"},
        )

    tb_sync = Paymos._for_testing(transport=_sync_transport, clock=lambda: 1700000000)
    synced = json.loads(tb_sync.create_invoice("10.00", "USD", sandbox=True))
    assert synced["hosted_checkout_url"] == "https://pay.paymos.io/i/inv_ok_2"

    # MEDIUM-7: Reject secret/token-bearing project_id, external_order_id, description & oversized inputs.
    called = False

    def _must_not_call(*_a: Any) -> HttpResponse:
        nonlocal called
        called = True
        return HttpResponse(200, "{}", {})

    tb_guard = Paymos._for_testing(transport=_must_not_call, clock=lambda: 1700000000)
    for bad_kwargs in (
        {"amount": "10.00", "currency": "USD" * 10, "sandbox": True},
        {"amount": "10.00", "currency": "USD", "external_order_id": "Bearer SECRETTOKEN99", "sandbox": True},
        {"amount": "10.00", "currency": "USD", "external_order_id": "x" * 600, "sandbox": True},
        {"amount": "10.00", "currency": "USD", "description": "Bearer SECRETTOKEN99", "sandbox": True},
        {"amount": "10.00", "currency": "USD", "description": "v1=0123456789abcdef0123456789abcdef", "sandbox": True},
        {"amount": "10.00", "currency": "USD", "description": "d" * 2100, "sandbox": True},
    ):
        resp = json.loads(tb_guard.create_invoice(**bad_kwargs))  # type: ignore[arg-type]
        assert resp["status"] == 400
        assert resp["code"] == "validation"
    assert called is False

    monkeypatch.setenv("PAYMOS_PROJECT_ID", "Bearer SECRETTOKEN99")
    bad_proj = json.loads(tb_guard.create_invoice("10.00", "USD", sandbox=True))
    assert bad_proj["status"] == 400
    assert bad_proj["code"] == "validation"
    assert called is False
