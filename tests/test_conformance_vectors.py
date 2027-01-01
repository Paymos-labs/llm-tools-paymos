"""20/20 canonical Paymos SDK conformance vector tests against ``tests/fixtures/contract.json``."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from llm_tools_paymos.catalog import (
    API_BASE_URL,
    HTTP_ERROR_CATEGORIES,
    USER_AGENT,
    validate_hosted_checkout_url,
)
from llm_tools_paymos.problem_details import parse_problem_details
from llm_tools_paymos.signer import sha256_body_hash, sign_request
from llm_tools_paymos.webhook import parse_webhook_event, verify_webhook_signature_detailed

CONTRACT_PATH = Path(__file__).resolve().parent / "fixtures" / "contract.json"
EXPECTED_CONTRACT_SHA256 = "d1f162106fe7583f1843b197f37bc652bc36513d619b1eafef6dc38f5a7bf975"


@pytest.fixture(scope="module")
def contract() -> dict[str, Any]:
    raw_bytes = CONTRACT_PATH.read_bytes().replace(b"\r\n", b"\n")
    assert hashlib.sha256(raw_bytes).hexdigest() == EXPECTED_CONTRACT_SHA256
    return json.loads(raw_bytes.decode("utf-8"))


def _get_nested(mapping: dict[str, Any], path: list[str]) -> Any:
    current: Any = mapping
    for step in path:
        current = current[step]
    return current


def test_contract_core_metadata(contract: dict[str, Any]) -> None:
    assert contract["base_url"] == API_BASE_URL
    assert USER_AGENT.startswith(contract["user_agent_prefix"])
    for status_str, category in contract["errors"].items():
        assert HTTP_ERROR_CATEGORIES[int(status_str)] == category


def test_vector_post_signing(contract: dict[str, Any]) -> None:
    vec = contract["vectors"]["post_signing"]
    assert sha256_body_hash(vec["body"]) == vec["body_sha256"]
    signed = sign_request(
        vec["api_key"],
        vec["api_secret"],
        vec["timestamp"],
        vec["method"],
        vec["path"],
        vec["query"],
        vec["body"],
    )
    assert signed.body_hash == vec["body_sha256"]
    assert signed.signature == vec["signature"]
    assert signed.signature == "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="
    assert signed.authorization == vec["authorization"]
    assert signed.headers["Authorization"] == vec["authorization"]
    assert signed.headers["X-Request-Timestamp"] == vec["timestamp"]


def test_vector_post_empty_body_signing(contract: dict[str, Any]) -> None:
    vec = contract["vectors"]["post_empty_body_signing"]
    assert sha256_body_hash(vec["body"]) == ""
    assert sha256_body_hash(None) == ""
    signed = sign_request(
        vec["api_key"],
        vec["api_secret"],
        vec["timestamp"],
        vec["method"],
        vec["path"],
        vec["query"],
        vec["body"],
    )
    assert signed.body_hash == ""
    assert signed.signature == vec["signature"]
    assert signed.signature == "3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8="
    assert signed.authorization == vec["authorization"]


def test_vector_get_query_signing(contract: dict[str, Any]) -> None:
    vec = contract["vectors"]["get_query_signing"]
    signed = sign_request(
        vec["api_key"],
        vec["api_secret"],
        vec["timestamp"],
        vec["method"],
        vec["path"],
        vec["query"],
        vec["body"],
    )
    assert signed.signature == vec["signature"]
    assert signed.signature == "O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0="

    # Also verify dict input with unsorted keys & repeated values yields identical signature.
    signed_from_dict = sign_request(
        vec["api_key"],
        vec["api_secret"],
        vec["timestamp"],
        vec["method"],
        vec["path"],
        {"status": ["paid_over", "paid"], "project_id": "prj/a", "limit": 50},
        None,
    )
    assert signed_from_dict.signature == vec["signature"]


def test_vector_primary_webhook(contract: dict[str, Any]) -> None:
    vec = contract["vectors"]["webhook"]
    assert vec["signature"] == "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"
    event, res = parse_webhook_event(
        raw_body=vec["raw_body"],
        signature_header=vec["header"],
        secret=vec["secret"],
        tolerance_seconds=vec["tolerance_seconds"],
        now_seconds=vec["now"],
    )
    assert res.valid is True
    assert res.matched_index == 1
    assert res.matched_secret_slot == "primary"
    assert res.signature_count == 2
    assert event.event_id == "evt_123"
    assert event.event_type == "invoice.paid"
    assert event.version == 1
    assert event.occurred_at == 1700000000
    assert event.data["invoice_id"] == "inv_123"


def test_all_16_ton_webhook_vectors(contract: dict[str, Any]) -> None:
    ton = contract["vectors"]["ton_webhooks"]
    vectors = ton["vectors"]
    assert len(vectors) == 16
    secret = ton["secret"]
    now = ton["now"]

    for vec in vectors:
        res = verify_webhook_signature_detailed(
            raw_body=vec["raw_body"],
            signature_header=vec["header"],
            secret=secret,
            now_seconds=now,
        )
        assert res.valid is True, f"TON vector {vec['name']} failed verification: {res}"
        event, _ = parse_webhook_event(
            raw_body=vec["raw_body"],
            signature_header=vec["header"],
            secret=secret,
            now_seconds=now,
        )
        assert event.event_id == vec["event_id"]
        assert event.event_type == vec["event_type"]
        assert event.version == vec["version"]
        assert event.is_known_event_type is True
        for assertion in vec["expect"]:
            assert _get_nested(event.data, assertion["path"]) == assertion["value"]


def test_vector_problem_details_flat_and_multi(contract: dict[str, Any]) -> None:
    flat_raw = json.dumps(contract["vectors"]["problem_details"]["flat"])
    flat = parse_problem_details(flat_raw, expected_status=409)
    assert flat is not None
    assert flat.type == "about:blank"
    assert flat.title == "Conflict"
    assert flat.status == 409
    assert flat.code == "conflict"
    assert flat.field == "client_request_id"
    assert flat.errors == ()

    multi_raw = json.dumps(contract["vectors"]["problem_details"]["multi"])
    multi = parse_problem_details(multi_raw, expected_status=400)
    assert multi is not None
    assert multi.type == "about:blank"
    assert multi.status == 400
    assert multi.code == "validation_failed"
    assert multi.field is None
    assert len(multi.errors) == 1
    (first_err,) = multi.errors
    assert first_err.code == "field_required"
    assert first_err.field == "address"
    assert first_err.message == "Required."


def test_vector_invoice_checkout_urls_and_wire_contracts(contract: dict[str, Any]) -> None:
    invoices = contract["vectors"]["invoices"]
    for key in (
        "create_single_product",
        "create_multi_product",
        "legacy_without_products",
        "null_products",
    ):
        resp = invoices[key]["response"]
        url = resp["payment_url"]
        assert validate_hosted_checkout_url(url) == url
