"""Wave 52 hardened Redactor tests: UTF-8 safety, Esc2 modes, 5-bit selective unwrap,
ctrl_sig run-endpoint retention, full dedup key, cumulative decode_passes + rem_passes,
fail-closed view cap, <100ms 26 KB benchmarks, and zero \\x1b[R CSI fusion.
"""

from __future__ import annotations

import time

import pytest

from llm_tools_paymos import redactor
from llm_tools_paymos.redactor import (
    REDACTED,
    redact_and_truncate,
    redact_secrets,
    sanitize_for_display,
    scrub_control_chars,
)


def test_utf8_safe_control_string_scanning_preserves_multibyte_unicode() -> None:
    sample = "Übung Straße 😀 Привет 支付 order=42"
    assert scrub_control_chars(sample) == sample
    assert sanitize_for_display(sample) == sample

    # Multi-byte Unicode inside terminated OSC must be stripped cleanly without
    # mistaking continuation bytes (0x9C/0x9F/0x98/0x90) for C1 controls.
    osc_utf8 = "\x1b]0;Übung Straße 😀 Привет 支付\x07visible"
    assert scrub_control_chars(osc_utf8) == "visible"

    # Percent-encoded UTF-8 words remain intact while percent-encoded C1 controls are stripped.
    pct_secret = "Übung %1b]0;Straße 😀\x07sk_test_UTF8SEC99 支付"
    out = sanitize_for_display(pct_secret)
    assert "UTF8SEC99" not in out
    assert "Übung" in out
    assert "支付" in out


def test_zero_csi_r_fusion_on_preceding_bare_esc() -> None:
    raw = "\x1bsk_test_CSIFUSION99"
    redacted = redact_secrets(raw)
    assert "\x1b[R" not in redacted
    assert redacted == REDACTED
    assert sanitize_for_display(raw) == REDACTED

    raw_multi_esc = "prefix \x1b\x1bpk_test_CSIFUSION88 suffix"
    cleaned = sanitize_for_display(raw_multi_esc)
    assert cleaned == f"prefix {REDACTED} suffix"
    assert " EDACTED]" not in cleaned


@pytest.mark.parametrize(
    ("name", "payload", "needle"),
    [
        # Bare ESC + CSI / OSC / DCS / SOS / PM / APC
        ("bare_esc_csi", "s\x1bk\x1b[0m_test_SECRET99", "SECRET99"),
        ("bare_esc_osc_bel", "s\x1bk\x1b]0;hi\x07_test_SECRET99", "SECRET99"),
        ("bare_esc_dcs_st", "s\x1bk\x1bPfoo\x1b\\_test_SECRET99", "SECRET99"),
        ("bare_esc_sos_st", "s\x1bk\x1bXfoo\x1b\\_test_SECRET99", "SECRET99"),
        ("bare_esc_pm_st", "s\x1bk\x1b^foo\x1b\\_test_SECRET99", "SECRET99"),
        ("bare_esc_apc_st", "s\x1bk\x1b_foo\x1b\\_test_SECRET99", "SECRET99"),
        # Esc2 modes: all when has_2byte_ident is true in Modes 3d/4/5
        ("esc2_all_in_selective_apc", "pk_\x1bM\x1b]0;hi\x07\x1b_test_ALPHA2B99\x1b\\", "ALPHA2B99"),
        ("esc2_all_in_mode4_osc", "\x1b]0;sk_\x1bMtest_ALPHA2B88\x07", "ALPHA2B88"),
        ("esc2_all_in_mode5_apc", "pk\x1bM\x1b_test_ALPHA2B77\x1b\\", "ALPHA2B77"),
        # Esc2 modes: non_ident in Modes 3d/4/5 (bare ESC before 7/8 inside control strings)
        ("esc2_non_ident_osc_sk78", "\x1b]0;sk_test_\x1b7\x1b8\x1b7\x1b8\x07", "sk_test_"),
        ("esc2_non_ident_osc_v1_8", "\x1b]0;v1=\x1b8f62822925c2d12a\x07", "f62822925c2d12a"),
        ("esc2_non_ident_selective_apc", "pk\x1b]0;hi\x07\x1b_test_\x1b7\x1b8\x1b7\x1b8\x1b\\", "7878"),
        # Esc2 VT100 + other digit
        ("esc2_vt100_v1_digit", "v\x1b7\x1b1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b", "8f62822925c2d12a"),
        ("esc2_vt100_hmac_256", "HMAC-SHA\x1b7\x1b256 mySecretSig99", "mySecretSig99"),
        # 5-bit selective unwrap: strip_intro_2byte=True for all 5 kinds
        ("sel_true_osc_dcs", "pk_\x1b]0;hi\x07\x1bPtest_SELDCS99\x1b\\", "SELDCS99"),
        ("sel_true_osc_sos", "pk_\x1b]0;hi\x07\x1bXtest_SELSOS99\x1b\\", "SELSOS99"),
        ("sel_true_osc_pm", "pk_\x1b]0;hi\x07\x1b^test_SELPM99\x1b\\", "SELPM99"),
        ("sel_true_osc_apc", "pk_\x1b]0;hi\x07\x1b_test_SELAPC99\x1b\\", "SELAPC99"),
        ("sel_true_dcs_osc", "pk_\x1bPfoo\x1b\\\x1b]test_SELOSC99\x07", "SELOSC99"),
        # 5-bit selective unwrap: strip_intro_2byte=False for [APC, DCS, SOS]
        ("sel_false_osc_apc_keep_us", "pk\x1b]0;hi\x07\x1b_test_KEEPUS99\x1b\\", "KEEPUS99"),
        ("sel_false_osc_dcs_keep_p", "\x1b]0;hi\x07\x1bPk_test_KEEPP99\x1b\\", "KEEPP99"),
        ("sel_false_osc_sos_keep_x", "sk_test_\x1b]0;hi\x07\x1bXKEEPX99\x1b\\", "KEEPX99"),
        # 8-bit C1 controls
        ("c1_csi", "sk_\x9b0mtest_C1RAW99", "C1RAW99"),
        ("c1_osc_apc", "pk\x9d0;hi\x9c\x1b_test_C1APC99\x1b\\", "C1APC99"),
    ],
)
def test_wave52_esc2_and_5bit_selective_unwrap(name: str, payload: str, needle: str) -> None:
    red = redact_secrets(payload)
    assert needle not in red, f"case {name} leaked {needle!r} in redact_secrets={red!r}"
    assert REDACTED in red, f"case {name} missed REDACTED in redact_secrets={red!r}"

    out = sanitize_for_display(payload)
    assert needle not in out, f"case {name} leaked {needle!r} in sanitize_for_display={out!r}"


def test_cumulative_decode_passes_and_rem_passes_ansi_split_7_to_12_passes() -> None:
    # 7-pass ANSI-split: 4 passes before ANSI strip -> %\x1b[0m25252561 -> 3 more passes (total 7 > 6)
    split_7 = "%252525%2525251b[0m25252561"
    assert redact_secrets(split_7) == REDACTED

    # 8-pass ANSI-split: 4 passes before + 4 passes after
    split_8 = "%252525%2525251b[0m2525252561"
    assert redact_secrets(split_8) == REDACTED

    # 12-pass ANSI-split: 6 passes before + 6 passes after
    split_12 = "%252525252525\x1b[0m25252525252561"
    assert redact_secrets(split_12) == REDACTED

    # Direct 7-pass percent encoding -> fail closed
    direct_7 = "%2525252525252561"
    assert redact_secrets(direct_7) == REDACTED

    # 6-pass ANSI-split (3 before + 3 after = 6 <= MAX_DECODE_PASSES) redacts cleanly without fail-closing benign text.
    split_6_ok = "ok pk_%2525\x1b[0m252574est_SIXPASS99 done"
    out = sanitize_for_display(split_6_ok)
    assert "SIXPASS99" not in out
    assert out.startswith("ok ")
    assert out.endswith(" done")


def test_ctrl_sig_run_endpoint_retention_detects_decoded_terminators() -> None:
    # A percent-encoded \x07 (BEL) or \n appearing at an intermediate decode pass alters OSC span;
    # ctrl_sig MUST distinguish it so no secret is missed.
    raw = "prefix \x1b]0;hi%2507sk_test_MIDPASS99 end"
    out = sanitize_for_display(raw)
    assert "MIDPASS99" not in out
    assert REDACTED in out

    # Explicit secret containing raw percent-encoding at pass 0 AND ANSI controls across 6 passes
    # is preserved (true 6-pass %252525252561, NOT 7-pass).
    explicit_secret = "tok%20secret99"
    payload = "\x1b]0;title\x07" + explicit_secret + " %252525252561"
    out2 = sanitize_for_display(payload, (explicit_secret,))
    assert "secret99" not in out2
    assert REDACTED in out2


def test_r3_c1_interior_decode_passes_all_7_pocs() -> None:
    """CRITICAL-1: NEVER skip interior decode passes when ctrl_sig is unchanged."""
    cases = [
        ("%2573k%1b]0;hi%07_test_%25252520SECRET99", (), "SECRET99"),
        ("%2573k%1b[31m_test_%25252520SECRET99", (), "SECRET99"),
        ("%2573uper%1b]0;hi%07secret%25252520123", ("supersecret%2520123",), "123"),
        ("%2542earer%1b]0;hi%07 AB%25252520SECRETTOKEN99", (), "SECRETTOKEN99"),
        ("%25761=%1b]0;hi%070123456789abcdef%25252567", (), "0123456789abcdef"),
        ("%73k\x1b[31m_test_%252520SECRET99", (), "SECRET99"),
        ("\\\\x73k\\x1b[31m_test_\\\\\\\\x20SECRET99", (), "SECRET99"),
    ]
    for payload, secrets, needle in cases:
        red = redact_secrets(payload, secrets)
        assert needle not in red, f"redact_secrets leaked {needle!r} for {payload!r} -> {red!r}"
        assert REDACTED in red, f"redact_secrets missed REDACTED for {payload!r} -> {red!r}"
        disp = sanitize_for_display(payload, secrets)
        assert needle not in disp, f"sanitize_for_display leaked {needle!r} for {payload!r} -> {disp!r}"


def test_worklist_ansi_split_percent_1b_all_6_pocs() -> None:
    """CRITICAL-2: Post-strip decoded views that introduce new ANSI/C1/C0 controls re-enter worklist."""
    cases = [
        ("s\x1b[31m%1\x1b[31mb[31mk_live_REALSECRET999", (), "REALSECRET999"),
        ("s\x1b[31m%1\x1b[31mb]0;hi\x07k_live_REALSECRET999", (), "REALSECRET999"),
        ("sup\x1b[31m%1\x1b[31mb]0;hi\x07ersecret123", ("supersecret123",), "ersecret123"),
        ("s\x1b[31m\\u00\x1b[31m1b[31mk_live_REALSECRET999", (), "REALSECRET999"),
        ("s\x1b[31m%9\x1b[31mb31mk_live_REALSECRET999", (), "REALSECRET999"),
        ("s\x00%1\x00b[31mk_live_REALSECRET999", (), "REALSECRET999"),
    ]
    for payload, secrets, needle in cases:
        red = redact_secrets(payload, secrets)
        assert needle not in red, f"redact_secrets leaked {needle!r} for {payload!r} -> {red!r}"
        assert REDACTED in red
        disp = sanitize_for_display(payload, secrets)
        assert needle not in disp, f"sanitize_for_display leaked {needle!r} for {payload!r} -> {disp!r}"


def test_unbounded_leading_zeros_braced_unicode_escape_tail() -> None:
    """HIGH-1: Arbitrary leading zeros inside \\u{000... split by ANSI fail-closed or redact cleanly."""
    assert redact_secrets("%252525252525\\u{000000000000\x1b[31m61}") == REDACTED

    split_sk = "s\\u{000000000000\x1b[31m6b}_test_SECRET99"
    red = redact_secrets(split_sk)
    assert "SECRET99" not in red
    assert REDACTED in red
    assert "SECRET99" not in sanitize_for_display(split_sk)


def test_nf_and_zero_param_csi_ident_eating_and_redacted_fusion_guard() -> None:
    """MEDIUM-6, LOW-5, & R2-HIGH-1: Preserve identifier final bytes of nF/0-param CSI (incl. +\\x1bM) and prevent [REDACTED] fusion."""
    cases = [
        ("\x1b sk\x1b[31m_test_SECRET99", "SECRET99"),
        ("\x1b whsec\x1b[31m_MYWEBHOOK99", "MYWEBHOOK99"),
        ("Bearer\x1b MY\x1b[31mSECRETTOKEN99", "SECRETTOKEN99"),
        ("v1=\x1b 01234567\x1b[31m89abcdef", "01234567"),
        ("\x1b[sk\x1b[31m_test_SECRET99", "SECRET99"),
        # R2-HIGH-1: nF / 0-param CSI combined with alpha 2-byte ESC (\x1bM)
        ("\x1b sk\x1bM_test_SECRET99", "SECRET99"),
        ("\x1b[sk\x1bM_test_SECRET99", "SECRET99"),
    ]
    for payload, needle in cases:
        red = redact_secrets(payload)
        assert needle not in red, f"redact_secrets leaked {needle!r} for {payload!r} -> {red!r}"
        assert REDACTED in red
        disp = sanitize_for_display(payload)
        assert needle not in disp
        assert REDACTED in disp

    # LOW-5 & R2-HIGH-1: nF / CSI immediately preceding a redacted secret must produce "[REDACTED]", never "REDACTED]".
    assert redact_secrets("\x1b sk_test_SECRET99") == REDACTED
    assert sanitize_for_display("\x1b sk_test_SECRET99") == REDACTED
    assert redact_secrets("\x1b[sk_test_SECRET99") == REDACTED
    assert sanitize_for_display("\x1b[sk_test_SECRET99") == REDACTED
    assert sanitize_for_display("\x1b[31;sk_test_SECRET99") == REDACTED
    assert redact_secrets("\x1b sk\x1bM_test_SECRET99") == REDACTED
    assert sanitize_for_display("\x1b sk\x1bM_test_SECRET99") == REDACTED
    assert redact_secrets("\x1b[sk\x1bM_test_SECRET99") == REDACTED
    assert sanitize_for_display("\x1b[sk\x1bM_test_SECRET99") == REDACTED


def test_fail_closed_when_view_cap_exceeded(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(redactor, "MAX_TOTAL_VIEWS", 3)
    payload = "\x1b]0;a\x07\x1bPb\x1b\\\x1bXc\x1b\\\x1b^d\x1b\\\x1b_e\x1b\\\x1b7\x1b8\x1b1 sk_test_CAP99"
    assert redact_secrets(payload) == REDACTED


def test_26kb_all_5_plus_vt_and_6pct_under_100ms() -> None:
    """HIGH-3: True 6-pass (%252525252561) + all_5_plus_vt 26 KB with triggers & explicit secrets < 100ms."""
    trigger_pad = "p r s w b t h v _ 1 = : " * 1084  # ~26 KB containing all builtin trigger chars
    active_secrets = ("sk_test_active_secret_99",)
    cases = [
        (
            "all_5_plus_vt",
            "\x1b]0;a\x07\x1bPb\x1b\\\x1bXc\x1b\\\x1b^d\x1b\\\x1b_e\x1b\\\x1b7\x1b8\x1b1" + ("x" * 26_000),
            (),
        ),
        (
            "all_5_plus_vt_triggers_and_secret",
            "\x1b]0;a\x07\x1bPb\x1b\\\x1bXc\x1b\\\x1b^d\x1b\\\x1b_e\x1b\\\x1b7\x1b8\x1b1" + trigger_pad,
            active_secrets,
        ),
        (
            "all_5_plus_vt_6pct",
            "\x1b]0;a\x07\x1bPb\x1b\\\x1bXc\x1b\\\x1b^d\x1b\\\x1b_e\x1b\\\x1b7\x1b8\x1b1%252525252561" + ("x" * 26_000),
            (),
        ),
        (
            "all_5_plus_vt_6pct_triggers_and_secret",
            "\x1b]0;a\x07\x1bPb\x1b\\\x1bXc\x1b\\\x1b^d\x1b\\\x1b_e\x1b\\\x1b7\x1b8\x1b1%252525252561" + trigger_pad,
            active_secrets,
        ),
        (
            "all_5_plus_vt_6pct_all_triggers_sec",
            "\x1b]0;a\x07\x1bPb\x1b\\\x1bXc\x1b\\\x1b^d\x1b\\\x1b_e\x1b\\\x1b7\x1b8\x1b1%252525252561"
            + ("x" * 26_000)
            + " Bearer Basic v1 pk_",
            active_secrets,
        ),
        (
            "all_5_plus_vt_6pct_quote_challenge_sec",
            "\x1b]0;a\x07\x1bPb\x1b\\\x1bXc\x1b\\\x1b^d\x1b\\\x1b_e\x1b\\\x1b7\x1b8\x1b1%252525252561"
            + ("x" * 26_000)
            + ' Bearer realm="Paymos" Basic v1 pk_',
            active_secrets,
        ),
        ("osc_25k", ("\x1b]" * 12_500) + "\x07", ()),
        ("dcs_25k", ("\x1bP" * 12_500) + "\x1b\\", ()),
    ]
    for name, payload, sec in cases:
        t0 = time.perf_counter()
        _ = scrub_control_chars(payload)
        red = redact_secrets(payload, sec)
        disp = sanitize_for_display(payload, sec)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert elapsed_ms < 100.0, f"{name} took {elapsed_ms:.1f}ms (budget 100ms)"
        # Benign 6-pass payload MUST NOT fail-closed to [REDACTED] due to view cap overflow.
        if "all_5_plus_vt" in name:
            assert red != REDACTED, f"{name} unexpectedly tripped fail-closed cap"
            assert disp != REDACTED, f"{name} unexpectedly tripped fail-closed cap"


def test_quote_nesting_rfc9110_challenge_and_truncate_safety() -> None:
    # Basic/Bearer RFC 9110 challenges preserved; real tokens redacted.
    assert redact_secrets('WWW-Authenticate: Basic realm="Paymos"') == 'WWW-Authenticate: Basic realm="Paymos"'
    assert redact_secrets("Basic dXNlcjpwYXNz") == f"Basic {REDACTED}"
    assert redact_secrets("Token realm=Paymos") == f"Token {REDACTED}"
    assert redact_secrets("It's fine and I'm at 5 o'clock with users' Basic realm=\"Paymos\"") == (
        "It's fine and I'm at 5 o'clock with users' Basic realm=\"Paymos\""
    )

    # Explicit multi-line secret redacted across CRLF / LF / 1-space / 2-space.
    secret_ml = "lineOne\nlineTwo"
    assert REDACTED in sanitize_for_display("leak lineOne\r\nlineTwo end", (secret_ml,))
    assert REDACTED in sanitize_for_display("leak lineOne lineTwo end", (secret_ml,))
    assert REDACTED in sanitize_for_display("leak lineOne  lineTwo end", (secret_ml,))

    # redact_and_truncate never splits [REDACTED] or leaks secrets via ellipsis.
    truncated = redact_and_truncate("key=pk_test_SECRET123456 tail", 16)
    assert len(truncated) <= 16
    assert "SECRET" not in truncated
    assert "[REDAC" not in truncated
