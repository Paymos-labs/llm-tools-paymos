"""Tests for canonical Paymos catalog, fixed-decimal amounts, URLs, and HMAC-SHA256 signer."""

from __future__ import annotations

from decimal import Decimal

import pytest

from llm_tools_paymos.catalog import (
    API_BASE_URL,
    CRYPTO_MINOR_UNITS,
    DEPOSIT_NETWORKS,
    DEPOSIT_ONLY_NETWORKS,
    FEE_ON_REQUEST_MIN_PERCENT,
    FEE_STANDARD_PERCENT,
    FIAT_CURRENCIES,
    FIAT_MINOR_UNITS,
    GOLD_BACKED_ASSETS,
    INVOICE_STATUSES,
    PAYMENT_CHANNEL_NETWORKS,
    STABLECOINS,
    WEBHOOK_EVENTS,
    WITHDRAWAL_COMMISSION_PERCENT,
    WITHDRAWAL_NETWORKS,
    asset_kind,
    build_hosted_checkout_url,
    catalog_snapshot,
    format_amount_for_currency,
    is_gold_backed_asset,
    is_stablecoin,
    validate_api_base_url,
    validate_api_path,
    validate_hosted_checkout_url,
    validate_invoice_id,
)
from llm_tools_paymos.redactor import KeyEnvironment, KeyRole, classify_api_key
from llm_tools_paymos.signer import is_unsigned_route, sign_request, validate_key_for_route


def test_catalog_exact_counts_and_strict_xaut_separation() -> None:
    assert STABLECOINS == ("USDT", "USDC", "USD1", "DAI")
    assert GOLD_BACKED_ASSETS == ("XAUT",)
    assert len(STABLECOINS) == 4
    assert len(GOLD_BACKED_ASSETS) == 1
    assert is_stablecoin("USDT") is True
    assert "XAUT" not in STABLECOINS
    assert is_stablecoin(GOLD_BACKED_ASSETS[0]) is False
    assert is_gold_backed_asset("XAUT") is True
    assert asset_kind("XAUT") == "gold_backed"
    assert asset_kind("USDT") == "stablecoin"
    assert CRYPTO_MINOR_UNITS["USDT"] == 2
    assert CRYPTO_MINOR_UNITS["XAUT"] == 6

    assert len(DEPOSIT_NETWORKS) == 13
    assert len(WITHDRAWAL_NETWORKS) == 11
    assert len(PAYMENT_CHANNEL_NETWORKS) == 11
    assert DEPOSIT_ONLY_NETWORKS == ("NEAR", "SUI")
    assert set(DEPOSIT_NETWORKS) - set(WITHDRAWAL_NETWORKS) == {"NEAR", "SUI"}

    assert len(FIAT_CURRENCIES) == 45
    assert {c for c, dp in FIAT_MINOR_UNITS.items() if dp == 0} == {"JPY", "KRW", "VND", "CLP"}
    assert {c for c, dp in FIAT_MINOR_UNITS.items() if dp == 3} == {"BHD", "KWD"}
    assert len([c for c, dp in FIAT_MINOR_UNITS.items() if dp == 2]) == 39

    assert len(INVOICE_STATUSES) == 9
    assert len(WEBHOOK_EVENTS) == 18
    assert FEE_STANDARD_PERCENT == "1.0"
    assert FEE_ON_REQUEST_MIN_PERCENT == "0.3"
    assert WITHDRAWAL_COMMISSION_PERCENT == "0"

    snap = catalog_snapshot()
    assert snap["custody_model"] == "custodial"
    assert [s["code"] for s in snap["stablecoins"]] == ["USDT", "USDC", "USD1", "DAI"]
    assert [g["code"] for g in snap["gold_backed_assets"]] == ["XAUT"]
    assert snap["deposit_only_networks"] == ["NEAR", "SUI"]
    dep_by_code = {item["code"]: item for item in snap["deposit_networks"]}
    assert dep_by_code["NEAR"]["deposit_only"] is True
    assert dep_by_code["SUI"]["deposit_only"] is True
    assert dep_by_code["TRC20"]["deposit_only"] is False


def test_format_amount_for_currency_minor_units_and_rejections() -> None:
    assert format_amount_for_currency("10", "USD") == "10.00"
    assert format_amount_for_currency("10.5", "USDT") == "10.50"
    assert format_amount_for_currency("0.123456", "XAUT") == "0.123456"
    assert format_amount_for_currency("1000", "JPY") == "1000"
    assert format_amount_for_currency("1.234", "KWD") == "1.234"
    assert format_amount_for_currency("5", "BHD") == "5.000"

    for bad_amount, cur in [
        ("0", "USD"),
        ("0.00", "USD"),
        ("-10.00", "USD"),
        ("1e2", "USD"),
        ("1E2", "USD"),
        ("NaN", "USD"),
        ("Infinity", "USD"),
        (" 10.00", "USD"),
        ("10.001", "USD"),
        ("10.5", "JPY"),
        ("1.2345", "KWD"),
        ("0.1234567", "XAUT"),
        ("10.00", "BTC"),
        (True, "USD"),
        (10.5, "USD"),
        (Decimal("NaN"), "USD"),
        (Decimal("Infinity"), "USD"),
    ]:
        with pytest.raises(ValueError):
            format_amount_for_currency(bad_amount, cur)  # type: ignore[arg-type]


def test_validate_invoice_id_and_hosted_checkout_urls() -> None:
    # Benign English / underscored IDs MUST pass.
    for valid_id in ("inv_74BPZFhr9qy9Uz2fbRkdJX", "inv_orders_live_1", "orders_live_1", "task_live_1"):
        assert validate_invoice_id(valid_id) == valid_id
        url_long = build_hosted_checkout_url(valid_id)
        url_short = build_hosted_checkout_url(valid_id, short=True)
        assert url_long == f"https://checkout.paymos.io/invoice/{valid_id}"
        assert url_short == f"https://pay.paymos.io/i/{valid_id}"
        assert validate_hosted_checkout_url(url_long) == url_long
        assert validate_hosted_checkout_url(url_short) == url_short

    # Traversal, encoding, matrix params, and bare 3-char credential prefixes MUST fail.
    for bad_id in (
        "",
        "../admin",
        "inv/1",
        "inv%2f1",
        "inv;foo=1",
        "inv//1",
        "pk_",
        "rk_",
        "sk_",
        "rs_",
        "whsec_",
        "wgt_",
        "inv_pk_1",
        "inv_sk_live_x",
        "inv\n1",
    ):
        with pytest.raises(ValueError):
            validate_invoice_id(bad_id)

    root_host = "paymos" + ".io"
    for bad_url in (
        "https://evil.example/invoice/inv_1",
        f"https://{root_host}/i/inv_1",
        f"https://{root_host}/pay/inv_1",
        "http://checkout.paymos.io/invoice/inv_1",
        "https://checkout.paymos.io/invoice/inv_1?next=evil",
        "https://checkout.paymos.io/invoice/inv_1#frag",
        "https://checkout.paymos.io:443/invoice/inv_1",
        "https://user@checkout.paymos.io/invoice/inv_1",
    ):
        with pytest.raises(ValueError):
            validate_hosted_checkout_url(bad_url)


def test_api_base_url_lock_and_signer_route_policy() -> None:
    assert validate_api_base_url(API_BASE_URL) == API_BASE_URL
    assert validate_api_base_url("http://127.0.0.1:8080", allow_loopback_http=True) == "http://127.0.0.1:8080"
    assert validate_api_base_url("http://[::1]:8080", allow_loopback_http=True) == "http://[::1]:8080"

    with pytest.raises(ValueError):
        validate_api_base_url("http://127.0.0.1:8080", allow_loopback_http=False)
    with pytest.raises(ValueError):
        validate_api_base_url("https://evil.example")

    assert is_unsigned_route("/v1/time") is True
    assert is_unsigned_route("/v1/sandbox/time") is True
    assert is_unsigned_route("/v1/invoices") is False

    pk_live = classify_api_key("pk_live_abc")
    pk_test = classify_api_key("pk_test_abc")
    rk_live = classify_api_key("rk_live_abc")
    rk_test = classify_api_key("rk_test_abc")
    assert (pk_live.role, pk_live.environment) == (KeyRole.PAYMENT, KeyEnvironment.LIVE)
    assert (rk_test.role, rk_test.environment) == (KeyRole.PAYOUT, KeyEnvironment.SANDBOX)

    validate_key_for_route(pk_live, "/v1/invoices")
    validate_key_for_route(pk_test, "/v1/sandbox/invoices")
    validate_key_for_route(rk_live, "/v1/balances")
    validate_key_for_route(rk_test, "/v1/sandbox/balances")

    # Role and environment mismatches MUST fail closed.
    with pytest.raises(ValueError):
        validate_key_for_route(pk_live, "/v1/balances")
    with pytest.raises(ValueError):
        validate_key_for_route(rk_live, "/v1/invoices")
    with pytest.raises(ValueError):
        validate_key_for_route(pk_live, "/v1/sandbox/invoices")
    with pytest.raises(ValueError):
        validate_key_for_route(rk_live, "/v1/sandbox/balances")
    with pytest.raises(ValueError):
        validate_key_for_route(pk_test, "/v1/time")

    # Widget key and live/test pair mismatch MUST fail closed.
    with pytest.raises(ValueError):
        sign_request("wgt_abc123", "sk_test_abc", 1700000000, "POST", "/v1/invoices")
    with pytest.raises(ValueError):
        sign_request("pk_live_abc", "sk_test_abc", 1700000000, "POST", "/v1/invoices")

    # SignedRequest repr MUST never leak signature or secret.
    signed = sign_request("pk_test_key", "sk_test_secret", 1700000000, "GET", "/v1/invoices")
    assert "sk_test_secret" not in repr(signed)
    assert signed.signature not in repr(signed)


def test_validate_api_path_blocks_multi_pass_encoded_slash_and_controls() -> None:
    """MEDIUM-3: Reject double-encoded '/' and forbidden path delimiters on every decode pass."""
    assert validate_api_path("/v1/invoices/inv_1") == "/v1/invoices/inv_1"
    for bad_path in (
        "/v1/invoices/inv_1%252fcancel",
        "/v1/invoices/inv_1%252Fcancel",
        "/v1/invoices/inv_1%255cfoo",
        "/v1/invoices/inv_1%253bfoo=1",
        "/v1/invoices/inv_1%2500",
    ):
        with pytest.raises(ValueError):
            validate_api_path(bad_path)
