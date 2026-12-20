"""Strictly O(N) fail-closed secret redactor, key masker, and ECMA-48 ANSI/control scrubber.

Security invariants:
- Strictly linear-time O(N) character scanners with zero catastrophic regex backtracking.
- UTF-8-safe control-string scanning (preserving multi-byte Unicode such as ``Übung``,
  ``Straße``, ``😀``, ``Привет``, ``支付`` while still detecting standalone C1 controls).
- Monotonic OSC and ST watermarks guarantee O(N) performance on adversarial 7-bit and
  8-bit C1 CSI, OSC, DCS/SOS/PM/APC, nF ESC, VT100, and 2-byte ESC floods (26 KB
  ``all_5_plus_vt`` and ``all_5_plus_vt_6pct`` complete well under 100ms, including
  with active explicit secrets and trigger characters).
- Processes EVERY escape-decoded pass (zero interior-pass skipping) and uses a bounded
  worklist for post-strip decoded views that introduce new ANSI/C1/C0 controls (catching
  ANSI-split ``%1b`` / ``\\u001b`` / ``%9b`` evasion) while enforcing cumulative
  ``decode_passes <= 6`` and fail-closed ``MAX_TOTAL_VIEWS``.
- Complete ``Esc2`` equivalence modes (``all``, ``non_ident``, ``vt100``, ``non_alpha``),
  5-bit selective control-string unwrapping (``strip_intro_2byte=True`` for all 5 kinds
  and ``False`` for ``[APC, DCS, SOS]``), plus alternate views preserving identifier final
  bytes of nF ESC and 0-param CSI sequences (e.g. ``\\x1b s``, ``\\x1b[s``).
- Exact full ``(chars, orig_starts, orig_ends, bs_level)`` view deduplication using
  lazy compact ``array('I')`` / ``bytearray`` offset materialization.
- Arbitrary-length ``\\u{000...`` leading-zero tracking in O(N) amortized time.
- Preceding bare ``\\x1b`` absorption and nF/CSI ``[REDACTED]`` guards eliminate
  ``\\x1b[R`` and ``\\x1b [`` fusion.
- Scoped O(N) quote-nesting stack with strict English contractions, plural possessives,
  odd/even backslash run depths, raw-only newline reset, and ``basic``/``bearer``-only
  RFC 9110 ``tchar`` challenge parameter preservation.
- O(N) Aho-Corasick explicit secret matcher across CRLF/CR/LF/1-space/2-space, JSON,
  ``\\/``, percent-encoded, and control-scrubbed variants.
"""

from __future__ import annotations

import json
import re
from array import array
from bisect import bisect_right
from collections import deque
from collections.abc import Sequence
from dataclasses import dataclass
from enum import Enum
from urllib.parse import quote

__all__ = (
    "CHALLENGE_PARAM_NAMES",
    "CREDENTIAL_PREFIXES",
    "MAX_CREDENTIAL_LENGTH",
    "MAX_DECODE_PASSES",
    "MAX_TOTAL_VIEWS",
    "MIN_EXPLICIT_SECRET_LENGTH",
    "REDACTED",
    "KeyEnvironment",
    "KeyMetadata",
    "KeyRole",
    "classify_api_key",
    "contains_anchored_secret_prefix",
    "contains_control_char",
    "contains_lone_surrogate",
    "contains_whitespace_or_control",
    "decode_escaped_variants",
    "mask_key",
    "redact_and_truncate",
    "redact_secrets",
    "sanitize_for_display",
    "scrub_control_chars",
    "validate_api_secret",
    "validate_credential_pair",
    "validate_webhook_secret",
)

REDACTED = "[REDACTED]"
MIN_EXPLICIT_SECRET_LENGTH = 6
MAX_CREDENTIAL_LENGTH = 256
MAX_DECODE_PASSES = 6
MAX_TOTAL_VIEWS = 512

CREDENTIAL_PREFIXES: tuple[str, ...] = (
    "pk_live_",
    "pk_test_",
    "rk_live_",
    "rk_test_",
    "sk_live_",
    "sk_test_",
    "rs_live_",
    "rs_test_",
    "whsec_",
    "wgt_",
)

_SHORT_ANCHORED_PREFIXES: tuple[str, ...] = (
    "pk_",
    "rk_",
    "sk_",
    "rs_",
    "whsec_",
    "wgt_",
)

_API_KEY_RE = re.compile(r"^(pk|rk)_(live|test)_([!-9;-~]+)\Z", re.ASCII)
_API_SECRET_RE = re.compile(r"^sk_(live|test)_([\x21-\x7e]+)\Z", re.ASCII)
_WEBHOOK_SECRET_RE = re.compile(r"^whsec_[\x21-\x7e]+\Z", re.ASCII)

CHALLENGE_PARAM_NAMES: frozenset[str] = frozenset(
    {
        "realm",
        "charset",
        "error",
        "error_description",
        "error_uri",
        "scope",
    }
)

_MAX_CHALLENGE_PARAM_LEN = max(len(p) for p in CHALLENGE_PARAM_NAMES)
_MAX_CHALLENGE_VALUE_LEN = 128
_MAX_UNQUOTED_CHALLENGE_VAL_LEN = 64
_MAX_ESC_NF_INTERMEDIATES = 16
_REDACTED_UPPER = REDACTED.upper()
_REPLACEMENT_CHAR = "\ufffd"

# 2-byte ECMA-48 ESC handling modes (bitmask over ident class 1=7/8, 2=other digits, 3=alpha)
_ESC2_NON_IDENT = 0   # mask 0b0000: strip ONLY non-ident 2-byte ESC (preserve 7/8, digits, alpha)
_ESC2_VT100 = 1       # mask 0b0010: strip non-ident + VT100 7/8 (preserve other digits, alpha)
_ESC2_NON_ALPHA = 2   # mask 0b0110: strip non-ident + 7/8 + other digits (preserve alpha)
_ESC2_ALL = 3         # mask 0b1110: strip ALL 2-byte ECMA-48 ESC (incl. alpha)

_ESC2_MASKS: tuple[int, ...] = (0b0000, 0b0010, 0b0110, 0b1110)

# Control-string stripping modes
_CS_STRIP_NONE = 0
_CS_STRIP_SELECTIVE = 1
_CS_STRIP_ALL = 2

# 5-bit control-string kind bitmask
_CS_KIND_NONE = 0
_CS_KIND_OSC = 1 << 0  # \x1b] / 0x9D
_CS_KIND_DCS = 1 << 1  # \x1bP / 0x90
_CS_KIND_SOS = 1 << 2  # \x1bX / 0x98
_CS_KIND_PM = 1 << 3   # \x1b^ / 0x9E
_CS_KIND_APC = 1 << 4  # \x1b_ / 0x9F

_NON_APC_CS_KINDS: tuple[int, ...] = (
    _CS_KIND_OSC,
    _CS_KIND_DCS,
    _CS_KIND_SOS,
    _CS_KIND_PM,
)
_KEEP_INTRO_CHAR_CS_KINDS: tuple[int, ...] = (
    _CS_KIND_DCS,
    _CS_KIND_SOS,
)

# Identifier-eating nF / 0-param CSI handling modes
_IDENT_SEQ_STRIP_FULL = 0   # strip full sequence (incl. final byte)
_IDENT_SEQ_BARE_ESC = 1     # strip only bare \x1b (preserves space/intermediates & final byte)
_IDENT_SEQ_KEEP_FINAL = 2   # strip intro + intermediates, preserve final ident byte

_QUOTE_RAW = 0
_QUOTE_DECODED = 1
_QUOTE_ESCAPED = 2

_CREDENTIAL_DELIMITERS = frozenset(
    {
        '"',
        "'",
        "`",
        "<",
        ">",
        ",",
        ";",
        "(",
        ")",
        "[",
        "]",
        "{",
        "}",
        "\\",
        "&",
    }
)
_AUTH_SEPARATORS = frozenset({" ", "\t", "\n", "\r", "\x0b", "\x0c", "+"})
_V1_WHITESPACE = frozenset({" ", "\t", "\n", "\r", "\x0b", "\x0c"})

_AUTH_PROSE_STOPWORDS = frozenset(
    {
        "authentication",
        "authorization",
        "basic",
        "bearer",
        "credentials",
        "credential",
        "token",
        "tokens",
        "header",
        "headers",
        "scheme",
        "signature",
        "signing",
        "secret",
        "verification",
        "digest",
        "validation",
        "setup",
        "mode",
        "access",
        "auth",
        "request",
        "payload",
        "mismatch",
        "missing",
        "invalid",
        "required",
        "failed",
        "error",
        "paymos",
        "expired",
        "revoked",
        "refreshed",
        "format",
        "type",
        "prefix",
        "length",
        "status",
    }
)

_CHALLENGE_VALUE_BAD_START = frozenset(
    {" ", "\t", "\n", "\r", ",", ";", ":", "}", "]", ")", '"', "'", "\\", "<", ">", "&"}
)
_CHALLENGE_AFTER_CLOSE_OK = frozenset(
    {" ", "\t", "\n", "\r", ",", ";", ")", "]", "}", '"', "'"}
)
_RFC9110_UNQUOTED_TCHAR_EXTRA = frozenset("!#$%&'*-^_`|~")
_JSON_CONTROL_ESCAPES: dict[str, str] = {
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "b": "\b",
    "f": "\f",
}
_RAW_C1_SEQUENCE_BYTES = frozenset({0x90, 0x98, 0x9B, 0x9C, 0x9D, 0x9E, 0x9F})
_C1_CONTROL_STRING_INTRODUCERS = frozenset({0x90, 0x98, 0x9D, 0x9E, 0x9F})
_CREDENTIAL_FIRST_CHARS = frozenset("pPrRsSwW")

# Strictly linear finite-automaton candidate locators (zero backtracking).
_BUILTIN_TRIGGER_RE = re.compile(r"[\\\%prswbthv]", re.IGNORECASE | re.ASCII)
_CTRL_OR_ESCAPE_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029\ufffd\ud800-\udfff\\%]")
_CTRL_ONLY_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029\ufffd\ud800-\udfff]")
_CREDENTIAL_CANDIDATE_RE = re.compile(
    r"(?:pk|rk|sk|rs)_(?:live|test)_|whsec_|wgt_",
    re.IGNORECASE | re.ASCII,
)
_AUTH_SCHEME_CANDIDATE_RE = re.compile(
    r"hmac-sha256|bearer|basic|token",
    re.IGNORECASE | re.ASCII,
)
_V1_CANDIDATE_RE = re.compile(r"v1", re.IGNORECASE | re.ASCII)
_QUOTE_TRACKER_JUMP_RE = re.compile(r'[\r\n\\"\']')

_TRIGGER_BIT_BY_ORD: tuple[int, ...] = tuple(
    {
        ord("_"): 1 << 0,
        ord("1"): 1 << 1,
        ord("="): 1 << 2,
        ord("-"): 1 << 3,
        ord("a"): 1 << 4, ord("A"): 1 << 4,
        ord("b"): 1 << 5, ord("B"): 1 << 5,
        ord("c"): 1 << 6, ord("C"): 1 << 6,
        ord("e"): 1 << 7, ord("E"): 1 << 7,
        ord("g"): 1 << 8, ord("G"): 1 << 8,
        ord("h"): 1 << 9, ord("H"): 1 << 9,
        ord("i"): 1 << 10, ord("I"): 1 << 10,
        ord("k"): 1 << 11, ord("K"): 1 << 11,
        ord("m"): 1 << 12, ord("M"): 1 << 12,
        ord("n"): 1 << 13, ord("N"): 1 << 13,
        ord("o"): 1 << 14, ord("O"): 1 << 14,
        ord("p"): 1 << 15, ord("P"): 1 << 15,
        ord("r"): 1 << 16, ord("R"): 1 << 16,
        ord("s"): 1 << 17, ord("S"): 1 << 17,
        ord("t"): 1 << 18, ord("T"): 1 << 18,
        ord("v"): 1 << 19, ord("V"): 1 << 19,
        ord("w"): 1 << 20, ord("W"): 1 << 20,
        ord(":"): 1 << 21,
    }.get(idx, 0)
    for idx in range(128)
)


class KeyRole(str, Enum):
    """Paymos Merchant API key role determined by prefix."""

    PAYMENT = "payment"
    PAYOUT = "payout"


class KeyEnvironment(str, Enum):
    """Paymos environment determined purely by key/secret prefix on ``https://api.paymos.io``."""

    LIVE = "live"
    SANDBOX = "sandbox"


@dataclass(frozen=True)
class KeyMetadata:
    """Validated metadata parsed from a Paymos Merchant API key."""

    role: KeyRole
    environment: KeyEnvironment
    masked_key: str


_RootSpan = tuple[int, ...]


def _push_root_span(out: list[_RootSpan], span: _RootSpan) -> None:
    if span[0] == 1 and span[3] == 1 and span[2] == span[1] + 1 and span[4] == 0:
        span = (0, span[1], span[2])
    if out:
        prev = out[-1]
        if prev[0] == 0 and span[0] == 0 and prev[2] == span[1]:
            out[-1] = (0, prev[1], span[2])
            return
        if (
            prev[0] == 1
            and span[0] == 1
            and prev[1] == span[1]
            and prev[2] == span[2]
            and prev[4] == span[4]
        ):
            out[-1] = (1, prev[1], prev[2], prev[3] + span[3], prev[4])
            return
    out.append(span)


def _compose_root_spans(
    parent_spans: tuple[_RootSpan, ...],
    ops: Sequence[tuple[int, ...]],
) -> tuple[_RootSpan, ...]:
    prefix_starts: list[int] = []
    pos = 0
    for seg in parent_spans:
        prefix_starts.append(pos)
        pos += (seg[2] - seg[1]) if seg[0] == 0 else seg[3]

    out: list[_RootSpan] = []
    for op in ops:
        if op[0] == 0:
            a, b = op[1], op[2]
            if a >= b:
                continue
            k = bisect_right(prefix_starts, a) - 1
            cur = a
            while cur < b:
                seg = parent_spans[k]
                seg_start = prefix_starts[k]
                seg_len = (seg[2] - seg[1]) if seg[0] == 0 else seg[3]
                seg_end = seg_start + seg_len
                take_end = b if b < seg_end else seg_end
                take_len = take_end - cur
                off = cur - seg_start
                if seg[0] == 0:
                    _push_root_span(out, (0, seg[1] + off, seg[1] + off + take_len))
                else:
                    _push_root_span(out, (1, seg[1], seg[2], take_len, seg[4]))
                cur = take_end
                k += 1
        else:
            _, sa, sb, cnt, lv = op
            ka = bisect_right(prefix_starts, sa) - 1
            seg_a = parent_spans[ka]
            s0 = (seg_a[1] + (sa - prefix_starts[ka])) if seg_a[0] == 0 else seg_a[1]
            kb = bisect_right(prefix_starts, sb) - 1
            seg_b = parent_spans[kb]
            e0 = (seg_b[1] + (sb - prefix_starts[kb]) + 1) if seg_b[0] == 0 else seg_b[2]
            _push_root_span(out, (1, s0, e0, cnt, lv))
    return tuple(out)


class _MappedView:
    """Escape/control-transformed view with O(segments) canonical root spans and lazy C-array maps."""

    __slots__ = (
        "text",
        "decode_passes",
        "root_spans",
        "_prefix_starts",
        "_orig_starts",
        "_orig_ends",
        "_bs_level",
    )

    def __init__(
        self,
        text: str,
        decode_passes: int = 0,
        *,
        parent: _MappedView | None = None,
        ops: list[tuple[int, ...]] | None = None,
    ) -> None:
        self.text = text
        self.decode_passes = decode_passes
        if parent is None:
            n = len(text)
            self.root_spans: tuple[_RootSpan, ...] = ((0, 0, n),) if n > 0 else ()
        else:
            self.root_spans = _compose_root_spans(parent.root_spans, ops or ())
        self._prefix_starts: list[int] | None = None
        self._orig_starts: array[int] | None = None
        self._orig_ends: array[int] | None = None
        self._bs_level: bytearray | None = None

    def char_info(self, idx: int) -> tuple[int, int, int]:
        """Return ``(orig_start, orig_end, bs_level)`` at output index ``idx`` in O(log segments)."""
        if self._orig_starts is not None:
            return self._orig_starts[idx], self._orig_ends[idx], self._bs_level[idx]  # type: ignore[index]
        starts = self._prefix_starts
        if starts is None:
            starts = []
            pos = 0
            for seg in self.root_spans:
                starts.append(pos)
                pos += (seg[2] - seg[1]) if seg[0] == 0 else seg[3]
            self._prefix_starts = starts
        k = bisect_right(starts, idx) - 1
        seg = self.root_spans[k]
        if seg[0] == 0:
            s0 = seg[1] + (idx - starts[k])
            return s0, s0 + 1, 0
        return seg[1], seg[2], seg[4]

    def maps(self) -> tuple[array[int], array[int], bytearray]:
        """Materialize ``(orig_starts, orig_ends, bs_level)`` on demand ONLY when a scanner matches."""
        if self._orig_starts is not None:
            return self._orig_starts, self._orig_ends, self._bs_level  # type: ignore[return-value]

        os_arr: array[int] = array("I")
        oe_arr: array[int] = array("I")
        lv_arr = bytearray()
        for seg in self.root_spans:
            if seg[0] == 0:
                a, b = seg[1], seg[2]
                os_arr.extend(range(a, b))
                oe_arr.extend(range(a + 1, b + 1))
                lv_arr.extend(b"\x00" * (b - a))
            else:
                _, s0, e0, cnt, lv = seg
                if cnt == 1:
                    os_arr.append(s0)
                    oe_arr.append(e0)
                    lv_arr.append(lv)
                else:
                    os_arr.extend([s0] * cnt)
                    oe_arr.extend([e0] * cnt)
                    lv_arr.extend(bytes([lv]) * cnt)
        self._orig_starts = os_arr
        self._orig_ends = oe_arr
        self._bs_level = lv_arr
        return os_arr, oe_arr, lv_arr


class _CtrlStringWatermark:
    """Strictly O(N) monotonic terminator watermark for OSC / ST control strings."""

    __slots__ = ("next_term", "term_end")

    def __init__(self) -> None:
        self.next_term = -1
        self.term_end = -1


class _ControlEvents:
    """Pre-parsed O(N) ANSI/ECMA-48/splice control events for a single view."""

    __slots__ = ("ev_pos", "ev_type", "ev_kind", "ev_full_end", "has_ident_eating_seq")

    def __init__(
        self,
        ev_pos: list[int],
        ev_type: list[int],
        ev_kind: list[int],
        ev_full_end: list[int],
        has_ident_eating_seq: bool,
    ) -> None:
        self.ev_pos = ev_pos
        self.ev_type = ev_type
        self.ev_kind = ev_kind
        self.ev_full_end = ev_full_end
        self.has_ident_eating_seq = has_ident_eating_seq


def _is_hex_code(code: int) -> bool:
    return (0x30 <= code <= 0x39) or (0x41 <= code <= 0x46) or (0x61 <= code <= 0x66)


def _hex_value(ch: str) -> int:
    code = ord(ch)
    if 0x30 <= code <= 0x39:
        return code - 0x30
    if 0x41 <= code <= 0x46:
        return code - 0x41 + 10
    if 0x61 <= code <= 0x66:
        return code - 0x61 + 10
    return -1


def _is_ascii_upper(code: int) -> bool:
    return 0x41 <= code <= 0x5A


def _is_ascii_lower(code: int) -> bool:
    return 0x61 <= code <= 0x7A


def _is_ascii_digit(code: int) -> bool:
    return 0x30 <= code <= 0x39


def _is_ascii_alpha(code: int) -> bool:
    return (0x41 <= code <= 0x5A) or (0x61 <= code <= 0x7A)


def _is_ascii_alnum(code: int) -> bool:
    return (0x30 <= code <= 0x39) or (0x41 <= code <= 0x5A) or (0x61 <= code <= 0x7A)


def _is_ident_code(code: int) -> bool:
    return _is_ascii_alnum(code) or code == 0x5F


def _is_printable_ascii_only(value: str) -> bool:
    for ch in value:
        code = ord(ch)
        if code < 0x21 or code > 0x7E:
            return False
    return True


def _starts_with_ascii_ci(text: str, offset: int, target_lower: str) -> bool:
    t_len = len(target_lower)
    if offset < 0 or offset + t_len > len(text):
        return False
    return text[offset : offset + t_len].lower() == target_lower


def _is_disallowed_control_code(code: int) -> bool:
    return (
        code <= 0x1F
        or (0x7F <= code <= 0x9F)
        or code == 0x2028
        or code == 0x2029
    )


def _cs_kind_7bit(code: int) -> int:
    if code == 0x5D:  # ']'
        return _CS_KIND_OSC
    if code == 0x50:  # 'P'
        return _CS_KIND_DCS
    if code == 0x58:  # 'X'
        return _CS_KIND_SOS
    if code == 0x5E:  # '^'
        return _CS_KIND_PM
    if code == 0x5F:  # '_'
        return _CS_KIND_APC
    return _CS_KIND_NONE


def _cs_kind_c1(code: int) -> int:
    if code == 0x9D:
        return _CS_KIND_OSC
    if code == 0x90:
        return _CS_KIND_DCS
    if code == 0x98:
        return _CS_KIND_SOS
    if code == 0x9E:
        return _CS_KIND_PM
    if code == 0x9F:
        return _CS_KIND_APC
    return _CS_KIND_NONE


def _is_two_byte_ecma48_esc(code: int) -> bool:
    if code < 0x30 or code > 0x7E:
        return False
    return code not in (0x5B, 0x5D, 0x50, 0x58, 0x5E, 0x5F)


def _popcount5(mask: int) -> int:
    c = 0
    while mask:
        c += mask & 1
        mask >>= 1
    return c


def contains_lone_surrogate(value: str | None) -> bool:
    """Return ``True`` if ``value`` contains any lone UTF-16 surrogate code point."""
    if not isinstance(value, str):
        return False
    for ch in value:
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            return True
    return False


def contains_control_char(value: str | None) -> bool:
    """Return ``True`` if ``value`` contains C0/DEL/C1 controls or U+2028/U+2029."""
    if not isinstance(value, str):
        return False
    for ch in value:
        if _is_disallowed_control_code(ord(ch)):
            return True
    return False


def contains_whitespace_or_control(value: str | None) -> bool:
    """Return ``True`` if ``value`` contains any whitespace or disallowed control character."""
    if not isinstance(value, str):
        return False
    for ch in value:
        if ch.isspace() or _is_disallowed_control_code(ord(ch)):
            return True
    return False


def contains_anchored_secret_prefix(value: str | None) -> bool:
    """Return ``True`` if ``value`` contains a separator-anchored Paymos credential prefix.

    Rejects anchored ``pk_``, ``rk_``, ``sk_``, ``rs_``, ``whsec_``, and ``wgt_`` prefixes
    (including bare 3-character ``pk_``/``rk_``/``sk_``/``rs_``) while allowing benign
    identifiers such as ``task_live_1``, ``orders_live_1``, and ``inv_orders_live_1``.
    """
    if not isinstance(value, str) or len(value) < 3:
        return False
    length = len(value)
    for i in range(length):
        if i > 0 and _is_ascii_alnum(ord(value[i - 1])):
            continue
        if value[i] not in _CREDENTIAL_FIRST_CHARS:
            continue
        for pref in _SHORT_ANCHORED_PREFIXES:
            if _starts_with_ascii_ci(value, i, pref):
                return True
    return False


# ---------------------------------------------------------------------------
# O(N) monotonic control-string scanning and ANSI scrubbing (UTF-8 safe)
# ---------------------------------------------------------------------------


def _scan_control_string_term(
    text: str,
    body_start: int,
    allow_bel: bool,
    wm: _CtrlStringWatermark,
) -> int:
    """Find exclusive end index of OSC/DCS/SOS/PM/APC terminator in O(N) amortized time."""
    if body_start <= wm.next_term:
        if wm.term_end >= 0:
            return wm.term_end
        if body_start < wm.next_term:
            return -1

    length = len(text)
    j = body_start
    c1_intro = _C1_CONTROL_STRING_INTRODUCERS
    _ord = ord
    while j < length:
        code = _ord(text[j])
        if (allow_bel and code == 0x07) or code == 0x9C:
            wm.next_term = j
            wm.term_end = j + 1
            return j + 1
        if code == 0x1B:
            if j + 1 < length and text[j + 1] == "\\":
                wm.next_term = j
                wm.term_end = j + 2
                return j + 2
            wm.next_term = j
            wm.term_end = -1
            return -1
        if code == 0x0A or code == 0x0D or code == 0x9B or code in c1_intro:
            wm.next_term = j
            wm.term_end = -1
            return -1
        j += 1

    wm.next_term = length
    wm.term_end = -1
    return -1


def _consume_csi_tail(text: str, start_idx: int, fallback: int) -> int:
    length = len(text)
    j = start_idx
    _ord = ord
    while j < length and 0x30 <= _ord(text[j]) <= 0x3F:
        j += 1
    while j < length and 0x20 <= _ord(text[j]) <= 0x2F:
        j += 1
    if j < length and 0x40 <= _ord(text[j]) <= 0x7E:
        if text.startswith(REDACTED, j):
            return fallback
        return j + 1
    return fallback


def scrub_control_chars(text: str | None) -> str:
    """Strip 7-bit/8-bit ANSI CSI/OSC/DCS/SOS/PM/APC/nF/2-byte ESC, lone surrogates, and controls in O(N)."""
    if not isinstance(text, str) or not text:
        return ""
    first = _CTRL_ONLY_RE.search(text)
    if first is None:
        return text
    length = len(text)
    out: list[str] = []
    out_append = out.append
    osc_wm = _CtrlStringWatermark()
    st_wm = _CtrlStringWatermark()
    _ord = ord
    _search = _CTRL_ONLY_RE.search
    i = 0
    m: re.Match[str] | None = first
    while m is not None:
        pos = m.start()
        if pos > i:
            out_append(text[i:pos])
        i = pos
        ch = text[i]
        code = _ord(ch)
        if code == 0x1B:
            if i + 1 >= length:
                i += 1
            else:
                nxt = text[i + 1]
                nxt_code = _ord(nxt)
                if nxt == "[":
                    if text.startswith(REDACTED, i + 1):
                        i += 1
                    else:
                        i = _consume_csi_tail(text, i + 2, i + 1)
                else:
                    cs_k = _cs_kind_7bit(nxt_code)
                    if cs_k != _CS_KIND_NONE:
                        if i + 2 < length and text[i + 2] == "\x1b" and (i + 3 >= length or text[i + 3] != "\\"):
                            i += 1
                        else:
                            allow_bel = cs_k == _CS_KIND_OSC
                            wm = osc_wm if allow_bel else st_wm
                            end_idx = _scan_control_string_term(text, i + 2, allow_bel, wm)
                            i = end_idx if end_idx >= 0 else i + 1
                    elif 0x20 <= nxt_code <= 0x2F:
                        j = i + 1
                        limit = min(length, i + 1 + _MAX_ESC_NF_INTERMEDIATES)
                        while j < limit and 0x20 <= _ord(text[j]) <= 0x2F:
                            j += 1
                        if j > i + 1 and j < length and 0x30 <= _ord(text[j]) <= 0x7E:
                            # Never let nF ESC (e.g. "\x1b [") swallow the '[' of "[REDACTED]".
                            if text.startswith(REDACTED, j):
                                i += 1
                            else:
                                i = j + 1
                        else:
                            i += 1
                    elif _is_two_byte_ecma48_esc(nxt_code):
                        i += 2
                    else:
                        i += 1
        elif code == 0x9B:
            i = _consume_csi_tail(text, i + 1, i + 1)
        elif code in _C1_CONTROL_STRING_INTRODUCERS:
            c1_k = _cs_kind_c1(code)
            if code == 0x9D and i + 1 < length and text[i + 1] == "\x9d":
                i += 1
            else:
                allow_bel = c1_k == _CS_KIND_OSC
                wm = osc_wm if allow_bel else st_wm
                end_idx = _scan_control_string_term(text, i + 1, allow_bel, wm)
                i = end_idx if end_idx >= 0 else i + 1
        elif code == 0x0D:
            out_append(" ")
            i += 2 if (i + 1 < length and text[i + 1] == "\n") else 1
        elif code == 0x0A or code == 0x09 or code == 0x2028 or code == 0x2029:
            out_append(" ")
            i += 1
        elif code == 0xFFFD:
            out_append(ch)
            i += 1
        else:
            i += 1
        m = _search(text, i) if i < length else None

    if i < length:
        out_append(text[i:])
    return "".join(out)


# ---------------------------------------------------------------------------
# Key masking and Paymos credential classification/validation
# ---------------------------------------------------------------------------


def mask_key(key: str | None) -> str:
    """Return a log-safe masked representation of a Paymos key (e.g. ``pk_test_****``)."""
    if not isinstance(key, str) or not key.strip():
        return "(not configured)"
    if contains_control_char(key) or contains_lone_surrogate(key):
        return "(invalid)"
    scrubbed = scrub_control_chars(key).strip()
    if not scrubbed:
        return "(not configured)"
    for prefix in CREDENTIAL_PREFIXES:
        if _starts_with_ascii_ci(scrubbed, 0, prefix):
            return scrubbed[: len(prefix)] + "****"
    if len(scrubbed) <= 4:
        return "****"
    return scrubbed[:4] + "****"


def classify_api_key(api_key: str) -> KeyMetadata:
    """Validate and classify a Paymos Merchant API key using strict lowercase prefixes."""
    if not isinstance(api_key, str) or not api_key:
        raise ValueError("API key is required.")
    if len(api_key) > MAX_CREDENTIAL_LENGTH:
        raise ValueError("API key exceeds maximum allowed length.")
    if (
        contains_whitespace_or_control(api_key)
        or contains_lone_surrogate(api_key)
        or not _is_printable_ascii_only(api_key)
        or ":" in api_key
    ):
        raise ValueError(
            "API key must contain printable ASCII characters without ':', whitespace, or controls."
        )
    if api_key.startswith("wgt_") or _starts_with_ascii_ci(api_key, 0, "wgt_"):
        raise ValueError(
            "Widget keys (wgt_*) are public client keys and cannot sign Merchant API requests."
        )
    match = _API_KEY_RE.fullmatch(api_key)
    if match is None:
        raise ValueError(
            "API key must use a strict lowercase prefix: 'pk_live_', 'pk_test_', 'rk_live_', or 'rk_test_'."
        )
    role_prefix, env_prefix = match.group(1), match.group(2)
    role = KeyRole.PAYMENT if role_prefix == "pk" else KeyRole.PAYOUT
    env = KeyEnvironment.LIVE if env_prefix == "live" else KeyEnvironment.SANDBOX
    return KeyMetadata(role=role, environment=env, masked_key=mask_key(api_key))


def validate_api_secret(api_secret: str) -> KeyEnvironment:
    """Validate a Paymos Merchant API signing secret (``sk_live_*`` or ``sk_test_*``)."""
    if not isinstance(api_secret, str) or not api_secret:
        raise ValueError("API secret is required.")
    if len(api_secret) > MAX_CREDENTIAL_LENGTH:
        raise ValueError("API secret exceeds maximum allowed length.")
    if (
        contains_whitespace_or_control(api_secret)
        or contains_lone_surrogate(api_secret)
        or not _is_printable_ascii_only(api_secret)
    ):
        raise ValueError(
            "API secret must contain printable non-whitespace ASCII characters without controls."
        )
    match = _API_SECRET_RE.fullmatch(api_secret)
    if match is None:
        raise ValueError("API secret must use a strict lowercase prefix: 'sk_live_' or 'sk_test_'.")
    return KeyEnvironment.LIVE if match.group(1) == "live" else KeyEnvironment.SANDBOX


def validate_credential_pair(api_key: str, api_secret: str) -> KeyMetadata:
    """Validate that ``api_key`` and ``api_secret`` are valid and share the same environment."""
    meta = classify_api_key(api_key)
    secret_env = validate_api_secret(api_secret)
    if meta.environment != secret_env:
        raise ValueError(
            "API key and API secret environments must match (live with sk_live_, test with sk_test_)."
        )
    return meta


def validate_webhook_secret(secret: str) -> str:
    """Validate a Paymos webhook signing secret (``whsec_<printable-ascii>``)."""
    if not isinstance(secret, str) or not secret:
        raise ValueError("Webhook secret is required.")
    if len(secret) > MAX_CREDENTIAL_LENGTH:
        raise ValueError("Webhook secret exceeds maximum allowed length.")
    if (
        contains_whitespace_or_control(secret)
        or contains_lone_surrogate(secret)
        or not _WEBHOOK_SECRET_RE.fullmatch(secret)
    ):
        raise ValueError(
            "Webhook secret must match whsec_<printable-ascii> without whitespace or controls."
        )
    lower = secret.lower()
    if lower in ("whsec_", "whsec_live_", "whsec_test_"):
        raise ValueError("Webhook secret must include secret material after the prefix.")
    return secret


# ---------------------------------------------------------------------------
# Multi-pass O(N) escape decoder with lazy compact span ops
# ---------------------------------------------------------------------------


def _is_valid_percent_at(s: str, i: int) -> bool:
    return (
        i + 2 < len(s)
        and s[i] == "%"
        and _is_hex_code(ord(s[i + 1]))
        and _is_hex_code(ord(s[i + 2]))
    )


def _is_n_hex_at(s: str, start: int, count: int) -> bool:
    if start + count > len(s):
        return False
    for k in range(start, start + count):
        if not _is_hex_code(ord(s[k])):
            return False
    return True


def _parse_braced_unicode(s: str, brace_idx: int) -> tuple[int, int] | None:
    """Parse ``{000...HEX}`` with unbounded leading zeros and <= 6 significant hex digits (<= 0x10FFFF)."""
    length = len(s)
    if brace_idx >= length or s[brace_idx] != "{":
        return None
    p = brace_idx + 1
    saw_zero = False
    while p < length and s[p] == "0":
        saw_zero = True
        p += 1
    sig_start = p
    sig_digits = 0
    while p < length and sig_digits < 6 and _is_hex_code(ord(s[p])):
        p += 1
        sig_digits += 1
    if (not saw_zero and sig_digits == 0) or p >= length or s[p] != "}":
        return None
    cp = 0 if sig_digits == 0 else int(s[sig_start:p], 16)
    if cp > 0x10FFFF:
        return None
    return p, cp


def _parse_8hex_unicode(s: str, start: int) -> int | None:
    if not _is_n_hex_at(s, start, 8):
        return None
    cp = int(s[start : start + 8], 16)
    if cp > 0x10FFFF:
        return None
    return cp


def _is_nonquote_escape_target_at(s: str, pos: int) -> bool:
    if pos >= len(s):
        return False
    ch = s[pos]
    return (
        ch == "/"
        or ch in _JSON_CONTROL_ESCAPES
        or (ch in ("x", "X") and _is_n_hex_at(s, pos + 1, 2))
        or (ch == "U" and _parse_8hex_unicode(s, pos + 1) is not None)
        or (
            ch in ("u", "U")
            and (_is_n_hex_at(s, pos + 1, 4) or _parse_braced_unicode(s, pos + 1) is not None)
        )
    )


def _has_decodable_escape(s: str) -> bool:
    if "%" not in s and "\\" not in s:
        return False
    length = len(s)
    pos = s.find("%")
    while pos != -1:
        if _is_valid_percent_at(s, pos):
            return True
        pos = s.find("%", pos + 1)
    pos = s.find("\\")
    while pos != -1:
        run_end = pos + 1
        while run_end < length and s[run_end] == "\\":
            run_end += 1
        if run_end < length:
            after = s[run_end]
            if after in ('"', "'"):
                if (run_end - pos) & 1:
                    return True
            elif _is_nonquote_escape_target_at(s, run_end):
                return True
        pos = s.find("\\", run_end)
    return False


def _decode_utf8_bytes_preserving_c1(raw_bytes: bytes) -> list[str]:
    """Decode RFC 3629 UTF-8 bytes while preserving standalone raw C1 sequence bytes (0x90..0x9F)."""
    out: list[str] = []
    n = len(raw_bytes)
    i = 0
    while i < n:
        b0 = raw_bytes[i]
        if b0 < 0x80:
            out.append(chr(b0))
            i += 1
            continue
        if 0xC2 <= b0 <= 0xDF and i + 1 < n:
            b1 = raw_bytes[i + 1]
            if (b1 & 0xC0) == 0x80:
                cp = ((b0 & 0x1F) << 6) | (b1 & 0x3F)
                out.append(chr(cp))
                i += 2
                continue
        elif 0xE0 <= b0 <= 0xEF and i + 2 < n:
            b1 = raw_bytes[i + 1]
            b2 = raw_bytes[i + 2]
            if (b1 & 0xC0) == 0x80 and (b2 & 0xC0) == 0x80:
                cp = ((b0 & 0x0F) << 12) | ((b1 & 0x3F) << 6) | (b2 & 0x3F)
                if cp >= 0x0800 and not (0xD800 <= cp <= 0xDFFF):
                    out.append(chr(cp))
                    i += 3
                    continue
        elif 0xF0 <= b0 <= 0xF4 and i + 3 < n:
            b1 = raw_bytes[i + 1]
            b2 = raw_bytes[i + 2]
            b3 = raw_bytes[i + 3]
            if (b1 & 0xC0) == 0x80 and (b2 & 0xC0) == 0x80 and (b3 & 0xC0) == 0x80:
                cp = (
                    ((b0 & 0x07) << 18)
                    | ((b1 & 0x3F) << 12)
                    | ((b2 & 0x3F) << 6)
                    | (b3 & 0x3F)
                )
                if 0x10000 <= cp <= 0x10FFFF:
                    out.append(chr(cp))
                    i += 4
                    continue
        if b0 in _RAW_C1_SEQUENCE_BYTES:
            out.append(chr(b0))
        else:
            out.append(_REPLACEMENT_CHAR)
        i += 1
    return out


def _decode_one_mapped_pass(view: _MappedView) -> tuple[_MappedView, bool]:
    s = view.text
    pass_num = view.decode_passes + 1
    length = len(s)

    out_chunks: list[str] = []
    ops: list[tuple[int, ...]] = []
    changed = False
    i = 0

    while i < length:
        next_bs = s.find("\\", i)
        next_pct = s.find("%", i)
        if next_bs == -1 and next_pct == -1:
            if i == 0:
                return view, False
            out_chunks.append(s[i:])
            ops.append((0, i, length))
            break
        if next_bs == -1:
            nxt_special = next_pct
        elif next_pct == -1:
            nxt_special = next_bs
        else:
            nxt_special = next_bs if next_bs < next_pct else next_pct

        if nxt_special > i:
            out_chunks.append(s[i:nxt_special])
            ops.append((0, i, nxt_special))
            i = nxt_special

        ch = s[i]

        # 1. Contiguous backslash runs before quotes or non-quote targets
        if ch == "\\":
            run_end = i + 1
            while run_end < length and s[run_end] == "\\":
                run_end += 1
            k = run_end - i
            after = s[run_end] if run_end < length else ""
            if after in ('"', "'"):
                if (k & 1) == 0:
                    out_chunks.append(s[i:run_end])
                    ops.append((0, i, run_end))
                    i = run_end
                    continue
                if (k % 4) == 1:
                    lit_pairs = (k - 1) // 2
                    for m in range(lit_pairs):
                        p0 = i + (m * 2)
                        out_chunks.append("\\")
                        ops.append((1, p0, p0 + 1, 1, 0))
                    out_chunks.append(after)
                    ops.append((1, run_end - 1, run_end, 1, pass_num))
                    changed = True
                    i = run_end + 1
                    continue
                new_count = (k - 1) // 2
                for m in range(new_count):
                    p0 = i + (m * 2)
                    en = (run_end - 1) if m == new_count - 1 else (p0 + 1)
                    out_chunks.append("\\")
                    ops.append((1, p0, en, 1, 0))
                changed = True
                i = run_end
                continue

            if k >= 2:
                if _is_nonquote_escape_target_at(s, run_end):
                    out_chunks.append("\\")
                    ops.append((1, i, i + 1, 1, 0))
                    changed = True
                    i += 2
                    continue
                out_chunks.append(s[i:run_end])
                ops.append((0, i, run_end))
                i = run_end
                continue

            # Single backslash escapes
            if i + 1 < length:
                nxt = s[i + 1]
                # 2. Braced Unicode escape \u{000...HEX}
                if nxt in ("u", "U"):
                    braced = _parse_braced_unicode(s, i + 2)
                    if braced is not None:
                        close_brace, cp = braced
                        emitted = _REPLACEMENT_CHAR if (cp > 0x10FFFF or 0xD800 <= cp <= 0xDFFF) else chr(cp)
                        out_chunks.append(emitted)
                        ops.append((1, i, close_brace, 1, 0))
                        changed = True
                        i = close_brace + 1
                        continue
                    # 3a. 8-hex Unicode escape \UXXXXXXXX
                    if nxt == "U":
                        cp8 = _parse_8hex_unicode(s, i + 2)
                        if cp8 is not None:
                            emitted = _REPLACEMENT_CHAR if (0xD800 <= cp8 <= 0xDFFF) else chr(cp8)
                            out_chunks.append(emitted)
                            ops.append((1, i, i + 9, 1, 0))
                            changed = True
                            i += 10
                            continue
                    # 3b. 4-hex Unicode escape \uXXXX (with surrogate pair combining)
                    if _is_n_hex_at(s, i + 2, 4):
                        cu = int(s[i + 2 : i + 6], 16)
                        if (
                            0xD800 <= cu <= 0xDBFF
                            and i + 11 < length
                            and s[i + 6] == "\\"
                            and s[i + 7] in ("u", "U")
                            and _is_n_hex_at(s, i + 8, 4)
                        ):
                            lo = int(s[i + 8 : i + 12], 16)
                            if 0xDC00 <= lo <= 0xDFFF:
                                combined = 0x10000 + ((cu - 0xD800) << 10) + (lo - 0xDC00)
                                out_chunks.append(chr(combined))
                                ops.append((1, i, i + 11, 1, 0))
                                changed = True
                                i += 12
                                continue
                        emitted = _REPLACEMENT_CHAR if (0xD800 <= cu <= 0xDFFF) else chr(cu)
                        out_chunks.append(emitted)
                        ops.append((1, i, i + 5, 1, 0))
                        changed = True
                        i += 6
                        continue
                # 4. 2-hex escape \xXX
                if nxt in ("x", "X") and _is_n_hex_at(s, i + 2, 2):
                    cp = int(s[i + 2 : i + 4], 16)
                    out_chunks.append(chr(cp))
                    ops.append((1, i, i + 3, 1, 0))
                    changed = True
                    i += 4
                    continue
                # 5. JSON escaped slash \/ and single-char control escapes
                if nxt == "/":
                    out_chunks.append("/")
                    ops.append((1, i, i + 1, 1, 0))
                    changed = True
                    i += 2
                    continue
                ctrl_mapped = _JSON_CONTROL_ESCAPES.get(nxt)
                if ctrl_mapped is not None:
                    out_chunks.append(ctrl_mapped)
                    ops.append((1, i, i + 1, 1, 0))
                    changed = True
                    i += 2
                    continue

        # 6. Percent-encoding %XX
        if ch == "%" and _is_valid_percent_at(s, i):
            byte_val = (_hex_value(s[i + 1]) << 4) | _hex_value(s[i + 2])
            if byte_val < 0x80:
                out_chunks.append(chr(byte_val))
                ops.append((1, i, i + 2, 1, 0))
                changed = True
                i += 3
                continue
            run_start = i
            raw_bytes = bytearray()
            while i < length and _is_valid_percent_at(s, i):
                b = (_hex_value(s[i + 1]) << 4) | _hex_value(s[i + 2])
                if b < 0x80:
                    break
                raw_bytes.append(b)
                i += 3
            decoded_chars = _decode_utf8_bytes_preserving_c1(bytes(raw_bytes))
            out_chunks.append("".join(decoded_chars))
            ops.append((1, run_start, i - 1, len(decoded_chars), 0))
            changed = True
            continue

        out_chunks.append(ch)
        ops.append((0, i, i + 1))
        i += 1

    if not changed:
        return view, False
    return _MappedView("".join(out_chunks), pass_num, parent=view, ops=ops), True


# ---------------------------------------------------------------------------
# Pre-parsed O(N) control event builder, 5-bit selective unwrap, & worklist
# ---------------------------------------------------------------------------


def _has_non_st_escape_prefix(s: str) -> bool:
    if "%" in s:
        return True
    pos = s.find("\\")
    while pos != -1:
        if pos == 0 or s[pos - 1] != "\x1b":
            return True
        pos = s.find("\\", pos + 1)
    return False


class _IncompleteEscapeTailChecker:
    """Strictly O(N) amortized checker for incomplete ``%``, ``\\x``, ``\\u``, ``\\U``, and ``\\u{000...`` prefixes."""

    __slots__ = ("_scanned_zero_floor",)

    def __init__(self) -> None:
        self._scanned_zero_floor = 0

    def check(self, chunks: list[str], total_emitted: int) -> bool:
        if total_emitted == 0:
            return False

        # Walk backward across chunks without allocating a joined copy.
        def _iter_rev():
            pos = total_emitted
            for idx in range(len(chunks) - 1, -1, -1):
                part = chunks[idx]
                p_len = len(part)
                for j in range(p_len - 1, -1, -1):
                    pos -= 1
                    yield pos, part[j]

        it = _iter_rev()
        first = next(it, None)
        if first is None:
            return False
        pos0, ch0 = first
        if ch0 == "%" or ch0 == "\\":
            return True

        # Check 2-char '%H' immediately.
        second = next(it, None)
        if second is None:
            return False
        if _is_hex_code(ord(ch0)) and second[1] == "%":
            return True

        # Re-walk with cur = first, nxt = second using a small lookahead stream.
        look = [first, second]
        idx_l = 0

        def _next_pair():
            nonlocal idx_l
            if idx_l < len(look):
                val = look[idx_l]
                idx_l += 1
                return val
            return next(it, None)

        # Consume hex digits (and unbounded '0's inside a braced \u{000... prefix).
        hex_count = 0
        non_zero_hex = 0
        while True:
            item = _next_pair()
            if item is None:
                return False
            cur_pos, cur_ch = item
            if cur_ch == "0":
                hex_count += 1
                if cur_pos < self._scanned_zero_floor:
                    return False
                continue
            if _is_hex_code(ord(cur_ch)) and non_zero_hex < 8 and hex_count < 8:
                hex_count += 1
                non_zero_hex += 1
                continue
            break

        # Case A: '\u{' or '\U{' with arbitrary leading zeros and <= 6 significant hex digits.
        if cur_ch == "{" and non_zero_hex <= 6:
            p1 = _next_pair()
            p2 = _next_pair()
            if p1 is not None and p2 is not None and p1[1] in ("u", "U") and p2[1] == "\\":
                return True
            self._scanned_zero_floor = total_emitted
            return False

        # Case B: '\u...', '\U...', '\x...', '\X...' (<= 8 hex digits) or bare '\'.
        if hex_count <= 8:
            if cur_ch == "\\":
                return True
            if cur_ch in ("u", "U", "x", "X"):
                prev = _next_pair()
                if prev is not None and prev[1] == "\\":
                    return True

        if hex_count > 8:
            self._scanned_zero_floor = total_emitted
        return False


def _view_control_flags(
    s: str,
) -> tuple[bool, bool, bool, bool, int, int]:
    """Scan control properties in a single O(N) pass."""
    has_ansi = False
    has_non_ansi_ctrl = False
    has_esc = False
    has_2byte_ident = False
    esc2_present_bits = 0
    cs_mask = _CS_KIND_NONE

    n = len(s)
    for m in _CTRL_ONLY_RE.finditer(s):
        i = m.start()
        code = ord(s[i])
        if code == 0x1B:
            has_ansi = True
            has_esc = True
            if i + 1 < n:
                nxt_code = ord(s[i + 1])
                if nxt_code < 0x80:
                    k = _cs_kind_7bit(nxt_code)
                    if k != _CS_KIND_NONE:
                        cs_mask |= k
                    elif _is_two_byte_ecma48_esc(nxt_code) and _is_ident_code(nxt_code):
                        has_2byte_ident = True
                        if nxt_code in (0x37, 0x38):
                            esc2_present_bits |= 1 << 1
                        elif 0x30 <= nxt_code <= 0x39:
                            esc2_present_bits |= 1 << 2
                        else:
                            esc2_present_bits |= 1 << 3
        elif code in (0x9B, 0x90, 0x98, 0x9D, 0x9E, 0x9F):
            has_ansi = True
            k = _cs_kind_c1(code)
            if k != _CS_KIND_NONE:
                cs_mask |= k
        elif (
            code == 0xFFFD
            or (0xD800 <= code <= 0xDFFF)
            or code == 0x7F
            or (0x80 <= code <= 0x9F)
            or code == 0x2028
            or code == 0x2029
            or (code <= 0x1F and code not in (0x0A, 0x0D, 0x09))
        ):
            has_non_ansi_ctrl = True

    return (
        has_ansi,
        has_non_ansi_ctrl,
        has_esc,
        has_2byte_ident,
        esc2_present_bits,
        cs_mask,
    )


def _preparse_control_events(view: _MappedView) -> _ControlEvents:
    """Pre-parse all ANSI/ECMA-48/splice control events ONCE in strict O(N) time."""
    s = view.text
    n = len(s)
    ev_pos: list[int] = []
    ev_type: list[int] = []
    ev_kind: list[int] = []
    ev_full_end: list[int] = []
    has_ident_eating_seq = False
    osc_wm = _CtrlStringWatermark()
    st_wm = _CtrlStringWatermark()
    _ord = ord

    for m in _CTRL_ONLY_RE.finditer(s):
        i = m.start()
        code = _ord(s[i])
        if code == 0x1B:
            if i + 1 >= n:
                ev_pos.append(i)
                ev_type.append(5)
                ev_kind.append(0)
                ev_full_end.append(i + 1)
                continue
            nxt = s[i + 1]
            nxt_code = _ord(nxt)
            if nxt == "[":
                if s.startswith(REDACTED, i + 1):
                    ev_pos.append(i)
                    ev_type.append(1)
                    ev_kind.append(0)
                    ev_full_end.append(i + 1)
                    continue
                j = i + 2
                has_param = False
                while j < n and 0x30 <= _ord(s[j]) <= 0x3F:
                    has_param = True
                    j += 1
                while j < n and 0x20 <= _ord(s[j]) <= 0x2F:
                    j += 1
                if j < n and 0x40 <= _ord(s[j]) <= 0x7E and not s.startswith(REDACTED, j):
                    f_end = j + 1
                    if not has_param and _is_ident_code(_ord(s[j])):
                        has_ident_eating_seq = True
                        ev_pos.append(i)
                        ev_type.append(6)
                        ev_kind.append(0)
                        ev_full_end.append(f_end)
                    else:
                        ev_pos.append(i)
                        ev_type.append(1)
                        ev_kind.append(0)
                        ev_full_end.append(f_end)
                else:
                    ev_pos.append(i)
                    ev_type.append(1)
                    ev_kind.append(0)
                    ev_full_end.append(i + 1)
            elif nxt_code < 0x80 and _cs_kind_7bit(nxt_code) != _CS_KIND_NONE:
                cs_k = _cs_kind_7bit(nxt_code)
                allow_bel = cs_k == _CS_KIND_OSC
                wm = osc_wm if allow_bel else st_wm
                if i + 2 < n and s[i + 2] == "\x1b" and (i + 3 >= n or s[i + 3] != "\\"):
                    f_end = i + 1
                else:
                    term_end = _scan_control_string_term(s, i + 2, allow_bel, wm)
                    f_end = term_end if term_end >= 0 else i + 1
                ev_pos.append(i)
                ev_type.append(2)
                ev_kind.append(cs_k)
                ev_full_end.append(f_end)
            elif 0x20 <= nxt_code <= 0x2F:
                j = i + 1
                limit = min(n, i + 1 + _MAX_ESC_NF_INTERMEDIATES)
                while j < limit and 0x20 <= _ord(s[j]) <= 0x2F:
                    j += 1
                if j > i + 1 and j < n and 0x30 <= _ord(s[j]) <= 0x7E and not s.startswith(REDACTED, j):
                    f_end = j + 1
                    if _is_ident_code(_ord(s[j])):
                        has_ident_eating_seq = True
                        ev_pos.append(i)
                        ev_type.append(6)
                        ev_kind.append(1)
                        ev_full_end.append(f_end)
                    else:
                        ev_pos.append(i)
                        ev_type.append(1)
                        ev_kind.append(0)
                        ev_full_end.append(f_end)
                else:
                    ev_pos.append(i)
                    ev_type.append(1)
                    ev_kind.append(0)
                    ev_full_end.append(i + 1)
            elif nxt_code < 0x80 and _is_two_byte_ecma48_esc(nxt_code):
                if not _is_ident_code(nxt_code):
                    ev_pos.append(i)
                    ev_type.append(1)
                    ev_kind.append(0)
                    ev_full_end.append(i + 2)
                else:
                    if nxt_code in (0x37, 0x38):
                        cls = 1
                    elif 0x30 <= nxt_code <= 0x39:
                        cls = 2
                    else:
                        cls = 3
                    ev_pos.append(i)
                    ev_type.append(4)
                    ev_kind.append(cls)
                    ev_full_end.append(i + 2)
            else:
                ev_pos.append(i)
                ev_type.append(5)
                ev_kind.append(0)
                ev_full_end.append(i + 1)
        elif code == 0x9B:
            j = i + 1
            has_param = False
            while j < n and 0x30 <= _ord(s[j]) <= 0x3F:
                has_param = True
                j += 1
            while j < n and 0x20 <= _ord(s[j]) <= 0x2F:
                j += 1
            if j < n and 0x40 <= _ord(s[j]) <= 0x7E and not s.startswith(REDACTED, j):
                f_end = j + 1
                if not has_param and _is_ident_code(_ord(s[j])):
                    has_ident_eating_seq = True
                    ev_pos.append(i)
                    ev_type.append(6)
                    ev_kind.append(0)
                    ev_full_end.append(f_end)
                else:
                    ev_pos.append(i)
                    ev_type.append(1)
                    ev_kind.append(0)
                    ev_full_end.append(f_end)
            else:
                ev_pos.append(i)
                ev_type.append(1)
                ev_kind.append(0)
                ev_full_end.append(i + 1)
        elif code in _C1_CONTROL_STRING_INTRODUCERS:
            cs_k = _cs_kind_c1(code)
            allow_bel = cs_k == _CS_KIND_OSC
            wm = osc_wm if allow_bel else st_wm
            if code == 0x9D and i + 1 < n and s[i + 1] == "\x9d":
                f_end = i + 1
            else:
                term_end = _scan_control_string_term(s, i + 1, allow_bel, wm)
                f_end = term_end if term_end >= 0 else i + 1
            ev_pos.append(i)
            ev_type.append(3)
            ev_kind.append(cs_k)
            ev_full_end.append(f_end)
        elif (
            code == 0xFFFD
            or (0xD800 <= code <= 0xDFFF)
            or code == 0x7F
            or (0x80 <= code <= 0x9F)
            or code == 0x2028
            or code == 0x2029
            or (code <= 0x1F and code not in (0x0A, 0x0D, 0x09))
        ):
            ev_pos.append(i)
            ev_type.append(0)
            ev_kind.append(0)
            ev_full_end.append(i + 1)

    return _ControlEvents(ev_pos, ev_type, ev_kind, ev_full_end, has_ident_eating_seq)


def _strip_from_events(
    view: _MappedView,
    events: _ControlEvents,
    *,
    strip_all_controls: bool,
    cs_mode: int,
    unwrap_kind: int,
    strip_intro_2byte: bool,
    mode_2byte: int,
    check_new_esc: bool,
    ident_seq_mode: int = _IDENT_SEQ_STRIP_FULL,
) -> tuple[_MappedView, bool, bool]:
    s = view.text
    n = len(s)

    ev_pos = events.ev_pos
    ev_type = events.ev_type
    ev_kind = events.ev_kind
    ev_full_end = events.ev_full_end
    num_ev = len(ev_pos)

    esc2_strip_mask = _ESC2_MASKS[mode_2byte]
    intro_delta = 2 if strip_intro_2byte else 1

    out_chunks: list[str] = []
    ops: list[tuple[int, ...]] = []
    total_emitted = 0
    changed = False
    new_escape_possible = False
    tail_checker = _IncompleteEscapeTailChecker() if check_new_esc else None

    cursor = 0
    for e in range(num_ev):
        pos = ev_pos[e]
        if pos < cursor:
            continue
        etype = ev_type[e]
        if etype == 0 and not strip_all_controls:
            continue

        if pos > cursor:
            seg = s[cursor:pos]
            out_chunks.append(seg)
            ops.append((0, cursor, pos))
            total_emitted += len(seg)

        changed = True
        if tail_checker is not None and not new_escape_possible:
            if tail_checker.check(out_chunks, total_emitted):
                new_escape_possible = True

        if etype == 2:  # 7-bit control string
            if cs_mode == _CS_STRIP_NONE or (cs_mode == _CS_STRIP_SELECTIVE and ev_kind[e] == unwrap_kind):
                cursor = pos + intro_delta
            else:
                cursor = ev_full_end[e]
        elif etype == 4:  # 2-byte ECMA-48 ESC before ident
            cursor = (pos + 2) if ((esc2_strip_mask >> ev_kind[e]) & 1) else (pos + 1)
        elif etype == 3:  # C1 control string
            if cs_mode == _CS_STRIP_NONE or (cs_mode == _CS_STRIP_SELECTIVE and ev_kind[e] == unwrap_kind):
                cursor = pos + 1
            else:
                cursor = ev_full_end[e]
        elif etype == 6:  # identifier-eating nF or 0-param CSI
            if ident_seq_mode == _IDENT_SEQ_BARE_ESC:
                cursor = pos + 1
            elif ident_seq_mode == _IDENT_SEQ_KEEP_FINAL:
                cursor = ev_full_end[e] - 1
            else:
                cursor = ev_full_end[e]
        else:  # etype 0, 1, 5
            cursor = ev_full_end[e]

    if not changed:
        return view, False, False

    if cursor < n:
        out_chunks.append(s[cursor:n])
        ops.append((0, cursor, n))

    return (
        _MappedView("".join(out_chunks), view.decode_passes, parent=view, ops=ops),
        True,
        new_escape_possible,
    )


def _view_trigger_mask(s: str) -> int:
    """Exact necessary-condition trigger bitmask for built-in scanners."""
    tbl = _TRIGGER_BIT_BY_ORD
    m = 0
    for ch in set(s):
        code = ord(ch)
        if code < 128:
            m |= tbl[code]
    mask = 0
    if (
        (m & 0x100B0) == 0x100B0
        or (m & 0x20470) == 0x20470
        or (m & 0x46880) == 0x46880
        or (m & 0x01258) == 0x01258
    ):
        mask |= 1
    if (m & 0x80002) == 0x80002 and ((m & 0x04) or (m & (1 << 21))):
        mask |= 2
    if (m & 1) and (m & 0x138000) and (m & 0x20B00):
        mask |= 4
    return mask


def _build_mapped_views(
    text: str,
    *,
    include_control_views: bool = True,
    only_builtin: bool = False,
) -> tuple[list[_MappedView], bool]:
    """Build raw + ALL escape-decoded + worklist control-stripped views; fail-closed on >6 passes or view cap."""
    initial = _MappedView(text, 0)
    views: list[_MappedView] = [initial]

    # Exact full-key dedup on canonical (chars, root_spans) === (chars, orig_starts, orig_ends, bs_level).
    seen_keys: set[tuple[str, tuple[_RootSpan, ...]]] = {(text, initial.root_spans)}

    def _register_view(v: _MappedView) -> tuple[bool, bool]:
        if not v.text:
            return False, False
        key = (v.text, v.root_spans)
        if key in seen_keys:
            return False, False
        if len(views) >= MAX_TOTAL_VIEWS:
            return False, True
        views.append(v)
        seen_keys.add(key)
        return True, False

    worklist: deque[_MappedView] = deque()

    def _enqueue_if_has_controls(v: _MappedView) -> None:
        if include_control_views and _CTRL_ONLY_RE.search(v.text):
            worklist.append(v)

    def _append_bounded_decodes(
        start_view: _MappedView,
        rem_passes: int,
        *,
        enqueue_new: bool,
    ) -> bool:
        """Decode up to ``rem_passes`` cumulative passes; return ``True`` if >6 passes or view cap exceeded."""
        current = start_view
        if rem_passes <= 0:
            if _has_decodable_escape(current.text):
                probe, probe_changed = _decode_one_mapped_pass(current)
                if probe_changed and probe.text != current.text:
                    return True
            return False
        for step in range(1, rem_passes + 1):
            if not _has_decodable_escape(current.text):
                return False
            nxt, changed = _decode_one_mapped_pass(current)
            if not changed or nxt.text == current.text:
                return False
            added, cap_hit = _register_view(nxt)
            if cap_hit:
                return True
            if added and enqueue_new:
                _enqueue_if_has_controls(nxt)
            current = nxt
            if step == rem_passes and _has_decodable_escape(current.text):
                probe, probe_changed = _decode_one_mapped_pass(current)
                if probe_changed and probe.text != current.text:
                    return True
        return False

    if "\\" in text or "%" in text:
        if _append_bounded_decodes(initial, MAX_DECODE_PASSES, enqueue_new=False):
            return views, True

    if not include_control_views:
        return views, False

    # Enqueue ALL base views (raw + EVERY decode pass, zero interior-pass skipping!).
    for base_view in list(views):
        _enqueue_if_has_controls(base_view)

    while worklist:
        base = worklist.popleft()
        fl = _view_control_flags(base.text)
        has_ansi, has_non_ansi_ctrl, has_esc, has_2byte_ident, esc2_present_bits, cs_mask = fl
        if not has_ansi and not has_non_ansi_ctrl:
            continue

        base_has_non_st_esc = _has_non_st_escape_prefix(base.text)

        # Exact soundness pruning when no caller explicit secrets exist:
        if only_builtin and not base_has_non_st_esc and _view_trigger_mask(base.text) == 0:
            continue

        events = _preparse_control_events(base)

        # Compute exact distinct effective Esc2 modes for the 2-byte ESC classes present.
        distinct_esc2_modes: list[int] = [_ESC2_VT100]
        seen_eff_masks = {_ESC2_MASKS[_ESC2_VT100] & esc2_present_bits}
        for cand_mode in (_ESC2_NON_IDENT, _ESC2_NON_ALPHA, _ESC2_ALL):
            eff = _ESC2_MASKS[cand_mode] & esc2_present_bits
            if eff not in seen_eff_masks:
                seen_eff_masks.add(eff)
                distinct_esc2_modes.append(cand_mode)

        def _add_derived(v: _MappedView, ch: bool, new_esc_possible: bool) -> bool:
            if not ch:
                return False
            added, cap_hit = _register_view(v)
            if cap_hit:
                return True
            if not added or not new_esc_possible:
                return False
            rem_passes = MAX_DECODE_PASSES - v.decode_passes
            return _append_bounded_decodes(v, rem_passes, enqueue_new=True)

        def _emit_esc_modes(cs_mode: int, unwrap_kind: int, strip_intro_2byte: bool) -> bool:
            for esc2_mode in distinct_esc2_modes:
                v, ch, ne = _strip_from_events(
                    base,
                    events,
                    strip_all_controls=True,
                    cs_mode=cs_mode,
                    unwrap_kind=unwrap_kind,
                    strip_intro_2byte=strip_intro_2byte,
                    mode_2byte=esc2_mode,
                    check_new_esc=base_has_non_st_esc,
                )
                if _add_derived(v, ch, ne):
                    return True
            return False

        # Mode 1: Full ANSI strip (preserves non-ANSI controls like BEL/C0)
        if has_ansi:
            v1, ch1, ne1 = _strip_from_events(
                base,
                events,
                strip_all_controls=False,
                cs_mode=_CS_STRIP_ALL,
                unwrap_kind=_CS_KIND_NONE,
                strip_intro_2byte=False,
                mode_2byte=_ESC2_ALL,
                check_new_esc=base_has_non_st_esc,
            )
            if _add_derived(v1, ch1, ne1):
                return views, True

        # Mode 2: Full ANSI + all non-ANSI controls
        if has_non_ansi_ctrl:
            v2, ch2, ne2 = _strip_from_events(
                base,
                events,
                strip_all_controls=True,
                cs_mode=_CS_STRIP_ALL,
                unwrap_kind=_CS_KIND_NONE,
                strip_intro_2byte=False,
                mode_2byte=_ESC2_ALL,
                check_new_esc=base_has_non_st_esc,
            )
            if _add_derived(v2, ch2, ne2):
                return views, True

        # Alternate views when nF ESC or 0-param CSI consumes an identifier final byte (MEDIUM-6 / R2-HIGH-1)
        if events.has_ident_eating_seq:
            for imode in (_IDENT_SEQ_BARE_ESC, _IDENT_SEQ_KEEP_FINAL):
                for esc2_mode in distinct_esc2_modes:
                    vi, chi, nei = _strip_from_events(
                        base,
                        events,
                        strip_all_controls=True,
                        cs_mode=_CS_STRIP_ALL,
                        unwrap_kind=_CS_KIND_NONE,
                        strip_intro_2byte=False,
                        mode_2byte=esc2_mode,
                        check_new_esc=base_has_non_st_esc,
                        ident_seq_mode=imode,
                    )
                    if _add_derived(vi, chi, nei):
                        return views, True
            if cs_mask != _CS_KIND_NONE:
                for imode in (_IDENT_SEQ_BARE_ESC, _IDENT_SEQ_KEEP_FINAL):
                    for esc2_mode in distinct_esc2_modes:
                        vi2, chi2, nei2 = _strip_from_events(
                            base,
                            events,
                            strip_all_controls=True,
                            cs_mode=_CS_STRIP_NONE,
                            unwrap_kind=_CS_KIND_NONE,
                            strip_intro_2byte=True,
                            mode_2byte=esc2_mode,
                            check_new_esc=base_has_non_st_esc,
                            ident_seq_mode=imode,
                        )
                        if _add_derived(vi2, chi2, nei2):
                            return views, True

        # Modes 3a/3b/3c: Exact equivalence classes for 2-byte ESC before identifier chars
        if has_2byte_ident:
            if _emit_esc_modes(_CS_STRIP_ALL, _CS_KIND_NONE, False):
                return views, True

        # Mode 3d (5-bit selective unwrap):
        if cs_mask & _CS_KIND_APC:
            if _emit_esc_modes(_CS_STRIP_SELECTIVE, _CS_KIND_APC, False):
                return views, True
            if _emit_esc_modes(_CS_STRIP_SELECTIVE, _CS_KIND_APC, True):
                return views, True

        if _popcount5(cs_mask) >= 2:
            for target_kind in _NON_APC_CS_KINDS:
                if cs_mask & target_kind:
                    if _emit_esc_modes(_CS_STRIP_SELECTIVE, target_kind, True):
                        return views, True
            for keep_kind in _KEEP_INTRO_CHAR_CS_KINDS:
                if cs_mask & keep_kind:
                    if _emit_esc_modes(_CS_STRIP_SELECTIVE, keep_kind, False):
                        return views, True

        # Mode 4: Unwrap all control strings stripping 2-byte introducers
        if cs_mask != _CS_KIND_NONE:
            if _emit_esc_modes(_CS_STRIP_NONE, _CS_KIND_NONE, True):
                return views, True

        # Mode 5: Unwrap all control strings stripping only bare ESC
        if has_esc and cs_mask != _CS_KIND_NONE:
            if _emit_esc_modes(_CS_STRIP_NONE, _CS_KIND_NONE, False):
                return views, True

    return views, False


def decode_escaped_variants(text: str) -> tuple[str, ...]:
    """Return bounded multi-pass escape-decoded text variants (raw + up to 6 passes)."""
    if not isinstance(text, str) or not text:
        return ()
    views, _ = _build_mapped_views(text, include_control_views=False)
    return tuple(v.text for v in views)


# ---------------------------------------------------------------------------
# O(N) Aho-Corasick explicit secret matcher (with C-speed prefilter)
# ---------------------------------------------------------------------------


class _AhoCorasickMatcher:
    """Linear-time multi-pattern matcher for expanded explicit caller secrets."""

    __slots__ = ("_next", "_fail", "_max_len", "_patterns")

    def __init__(self, patterns: Sequence[str]) -> None:
        self._patterns: tuple[str, ...] = tuple(p for p in patterns if p)
        self._next: list[dict[str, int]] = [{}]
        self._fail: list[int] = [0]
        self._max_len: list[int] = [0]

        for pattern in self._patterns:
            state = 0
            for ch in pattern:
                nxt = self._next[state].get(ch)
                if nxt is None:
                    nxt = len(self._next)
                    self._next[state][ch] = nxt
                    self._next.append({})
                    self._fail.append(0)
                    self._max_len.append(0)
                state = nxt
            if len(pattern) > self._max_len[state]:
                self._max_len[state] = len(pattern)

        queue: deque[int] = deque()
        for child in self._next[0].values():
            self._fail[child] = 0
            queue.append(child)

        while queue:
            current = queue.popleft()
            cur_fail = self._fail[current]
            for ch, child in self._next[current].items():
                f = cur_fail
                while f != 0 and ch not in self._next[f]:
                    f = self._fail[f]
                fail_target = self._next[f].get(ch, 0)
                self._fail[child] = fail_target
                if self._max_len[fail_target] > self._max_len[child]:
                    self._max_len[child] = self._max_len[fail_target]
                queue.append(child)

    def collect_spans(self, view: _MappedView, out_spans: list[tuple[int, int]]) -> None:
        if len(self._next) <= 1:
            return
        s = view.text
        # C-speed fast-path prefilter when pattern set is bounded (eliminates Python
        # per-char loop on 26 KB non-matching views while staying O(N)).
        if len(self._patterns) <= 64:
            if not any(pat in s for pat in self._patterns):
                return
        os_, oe_, _ = view.maps()
        next_table = self._next
        fail_table = self._fail
        max_len_table = self._max_len
        state = 0
        for i, ch in enumerate(s):
            while state != 0 and ch not in next_table[state]:
                state = fail_table[state]
            state = next_table[state].get(ch, 0)
            match_len = max_len_table[state]
            if match_len > 0:
                start_idx = i - match_len + 1
                out_spans.append((os_[start_idx], oe_[i]))


def _expand_explicit_secrets(secrets: Sequence[str]) -> list[str]:
    variants: set[str] = set()

    def _add(candidate: str | None) -> None:
        if not candidate or len(candidate) < MIN_EXPLICIT_SECRET_LENGTH:
            return
        if not candidate.strip():
            return
        if candidate.upper() in _REDACTED_UPPER:
            return
        variants.add(candidate)

    def _expand_one(base: str) -> None:
        if len(base) < MIN_EXPLICIT_SECRET_LENGTH or not base.strip() or base.upper() in _REDACTED_UPPER:
            return
        _add(base)
        if not contains_lone_surrogate(base):
            try:
                json_utf8 = json.dumps(base, ensure_ascii=False)[1:-1]
                _add(json_utf8)
                if "/" in json_utf8:
                    _add(json_utf8.replace("/", "\\/"))
            except (TypeError, ValueError):
                pass
            try:
                json_ascii = json.dumps(base, ensure_ascii=True)[1:-1]
                _add(json_ascii)
            except (TypeError, ValueError):
                pass
            try:
                pct = quote(base, safe="")
                _add(pct)
                _add(pct.lower())
                _add(quote(pct, safe=""))
            except UnicodeEncodeError:
                pass
        if "/" in base:
            _add(base.replace("/", "\\/"))

    def _expand_with_trim(candidate: str) -> None:
        _expand_one(candidate)
        trimmed = candidate.strip()
        if trimmed != candidate:
            _expand_one(trimmed)

    for item in secrets:
        if not isinstance(item, str) or not item:
            continue
        _expand_with_trim(item)
        if "\r" in item or "\n" in item:
            lf = item.replace("\r\n", "\n").replace("\r", "\n")
            if lf != item:
                _expand_with_trim(lf)
            crlf = lf.replace("\n", "\r\n")
            if crlf != item and crlf != lf:
                _expand_with_trim(crlf)
            cr = lf.replace("\n", "\r")
            if cr != item and cr != lf:
                _expand_with_trim(cr)
            _expand_with_trim(lf.replace("\n", " "))
            _expand_with_trim(lf.replace("\n", "  "))
            scrubbed_lf = scrub_control_chars(lf)
            if scrubbed_lf != lf:
                _expand_with_trim(scrubbed_lf)
        if contains_control_char(item) or contains_lone_surrogate(item):
            scrubbed = scrub_control_chars(item)
            if scrubbed and scrubbed != item:
                _expand_with_trim(scrubbed)

    return list(variants)


# ---------------------------------------------------------------------------
# Linear-time span scanners (C-speed candidate jump + O(log S) span lookup)
# ---------------------------------------------------------------------------


def _is_credential_body_char(ch: str) -> bool:
    code = ord(ch)
    if code <= 0x20 or code >= 0x7F:
        return False
    return ch not in _CREDENTIAL_DELIMITERS


def _is_basic_token_char(code: int) -> bool:
    return _is_ascii_alnum(code) or code in (0x2B, 0x2F, 0x3D, 0x3A, 0x2D, 0x5F)


def _is_redacted_placeholder_token(token: str) -> bool:
    return token == REDACTED or token == f"{REDACTED}."


def _is_auth_prose_word(token: str) -> bool:
    if not token or not token.isascii() or not token.isalpha():
        return False
    if token.islower() or token.istitle() or token.isupper():
        return token.lower() in _AUTH_PROSE_STOPWORDS
    return False


def _looks_like_bearer_token(token: str) -> bool:
    if len(token) < 4 or _is_redacted_placeholder_token(token) or _is_auth_prose_word(token):
        return False
    if len(token) >= 6:
        return True
    return any(not _is_ascii_lower(ord(ch)) for ch in token)


def _looks_like_basic_token(token: str) -> bool:
    if len(token) < 4 or _is_redacted_placeholder_token(token) or _is_auth_prose_word(token):
        return False
    has_upper = False
    has_lower = False
    has_special = False
    for ch in token:
        code = ord(ch)
        if _is_ascii_upper(code):
            has_upper = True
        elif _is_ascii_lower(code):
            has_lower = True
        elif _is_ascii_digit(code) or code in (0x2B, 0x2F, 0x3D, 0x3A, 0x2D, 0x5F):
            has_special = True
        else:
            return False
    if len(token) >= 8:
        return True
    return (has_upper and has_lower) or has_special


def _match_auth_scheme_at(s: str, offset: int) -> tuple[str, int] | None:
    if offset + 5 > len(s):
        return None
    c0 = s[offset]
    c1 = s[offset + 1]
    if c0 in ("b", "B"):
        if c1 in ("e", "E") and _starts_with_ascii_ci(s, offset, "bearer"):
            return ("bearer", 6)
        if c1 in ("a", "A") and _starts_with_ascii_ci(s, offset, "basic"):
            return ("basic", 5)
        return None
    if c0 in ("t", "T"):
        if c1 in ("o", "O") and _starts_with_ascii_ci(s, offset, "token"):
            return ("token", 5)
        return None
    if c0 in ("h", "H"):
        if c1 in ("m", "M") and _starts_with_ascii_ci(s, offset, "hmac-sha256"):
            return ("hmac", 11)
        return None
    return None


def _is_adjacent_auth_scheme(s: str, pos: int, length: int) -> bool:
    matched = _match_auth_scheme_at(s, pos)
    if matched is None:
        return False
    after = pos + matched[1]
    if after >= length:
        return True
    ch = s[after]
    return ch in _AUTH_SEPARATORS or ch == ":" or not _is_credential_body_char(ch)


def _escaped_backslash_level(odd_k: int) -> int:
    v = odd_k + 1
    tz = 0
    while (v & 1) == 0:
        v >>= 1
        tz += 1
    return tz


def _is_english_contraction_at(s: str, idx: int) -> bool:
    n = len(s)
    if idx <= 0 or idx + 1 >= n or s[idx] != "'" or not _is_ascii_alpha(ord(s[idx - 1])):
        return False
    if _is_adjacent_auth_scheme(s, idx + 1, n):
        return False
    word_start = idx - 1
    while word_start > 0 and _is_ascii_alpha(ord(s[word_start - 1])):
        word_start -= 1
    word_len = idx - word_start

    if word_len == 1 and s[word_start] in ("o", "O"):
        if word_start == 0 or not _is_ascii_alnum(ord(s[word_start - 1])):
            if idx + 6 <= n and (idx + 6 == n or not _is_ascii_alnum(ord(s[idx + 6]))):
                tail = s[idx + 1 : idx + 6]
                if tail == "clock" or (s[word_start] == "O" and tail == "CLOCK"):
                    return True
        return False

    if word_len == 1 and s[word_start] in ("I", "i"):
        if word_start == 0 or not _is_ascii_alnum(ord(s[word_start - 1])):
            upper_prefix = s[word_start] == "I"
            c1 = s[idx + 1]
            if idx + 2 >= n or not _is_ascii_alnum(ord(s[idx + 2])):
                if c1 in ("m", "d") or (upper_prefix and c1 in ("M", "D")):
                    return True
            if idx + 3 <= n and (idx + 3 == n or not _is_ascii_alnum(ord(s[idx + 3]))):
                t2 = s[idx + 1 : idx + 3]
                if t2 in ("ve", "ll") or (upper_prefix and t2 in ("VE", "LL")):
                    return True
        return False

    if word_len < 2:
        return False

    prev_all_upper = s[word_start:idx].isupper()
    c1 = s[idx + 1]
    if idx + 2 >= n or not _is_ascii_alnum(ord(s[idx + 2])):
        if c1 in ("s", "t", "m", "d"):
            return True
        if prev_all_upper and c1 in ("S", "T", "M", "D"):
            return True
        return False
    if idx + 3 <= n and (idx + 3 == n or not _is_ascii_alnum(ord(s[idx + 3]))):
        t2 = s[idx + 1 : idx + 3]
        if t2 in ("re", "ve", "ll"):
            return True
        if prev_all_upper and t2 in ("RE", "VE", "LL"):
            return True
    return False


def _is_english_plural_possessive_at(s: str, idx: int) -> bool:
    return (
        idx >= 2
        and s[idx] == "'"
        and s[idx - 1] in ("s", "S")
        and _is_ascii_alpha(ord(s[idx - 2]))
        and (idx + 1 >= len(s) or not _is_ascii_alnum(ord(s[idx + 1])))
    )


def _has_left_boundary_view(
    view: _MappedView,
    s: str,
    i: int,
    *,
    allow_underscore: bool = True,
) -> bool:
    if i == 0:
        return True
    prev_code = ord(s[i - 1])
    if not _is_ascii_alnum(prev_code) and (allow_underscore or prev_code != 0x5F):
        return True
    cur_os, _, _ = view.char_info(i)
    _, prev_oe, _ = view.char_info(i - 1)
    return cur_os > prev_oe


def _iter_ascii_ci_spans(
    s: str,
    s_low: str,
    needles: tuple[str, ...],
    fallback_re: re.Pattern[str],
) -> list[tuple[int, int]]:
    """Find all case-insensitive occurrences of ASCII ``needles`` using C ``str.find`` when index-preserving."""
    if len(s_low) != len(s):
        return [(m.start(), m.end()) for m in fallback_re.finditer(s)]
    hits: list[tuple[int, int]] = []
    for needle in needles:
        nlen = len(needle)
        pos = s_low.find(needle)
        while pos != -1:
            hits.append((pos, pos + nlen))
            pos = s_low.find(needle, pos + 1)
    if len(hits) > 1:
        hits.sort()
    return hits


_AUTH_NEEDLES: tuple[str, ...] = ("hmac-sha256", "bearer", "basic", "token")
_V1_NEEDLES: tuple[str, ...] = ("v1",)


class _QuoteTracker:
    """Scoped O(N) quote-nesting stack keyed by (quote_char, kind, level) with C ``str.find``/regex jump."""

    __slots__ = ("_view", "_s", "_pos", "_stack")

    def __init__(self, view: _MappedView) -> None:
        self._view = view
        self._s = view.text
        self._pos = 0
        self._stack: list[tuple[str, int, int]] = []

    def is_open(self, q: str, kind: int, level: int) -> bool:
        for fq, fkind, flvl in self._stack:
            if fq == q and fkind == kind and flvl == level:
                return True
        return False

    def _toggle(self, q: str, kind: int, level: int) -> None:
        for idx in range(len(self._stack) - 1, -1, -1):
            fq, fkind, flvl = self._stack[idx]
            if fq == q and fkind == kind and flvl == level:
                del self._stack[idx:]
                return
        self._stack.append((q, kind, level))

    def advance_to(self, target: int) -> None:
        s = self._s
        view = self._view
        n = len(s)
        limit = target if target < n else n
        search = _QUOTE_TRACKER_JUMP_RE.search
        while self._pos < limit:
            if not self._stack:
                # When stack is empty, newlines are no-ops and backslashes only matter right before a quote.
                dq = s.find('"', self._pos, limit)
                sq = s.find("'", self._pos, limit)
                if dq == -1 and sq == -1:
                    self._pos = limit
                    return
                if dq == -1:
                    qpos = sq
                elif sq == -1:
                    qpos = dq
                else:
                    qpos = dq if dq < sq else sq
                idx = qpos
                while idx > self._pos and s[idx - 1] == "\\":
                    idx -= 1
                self._pos = idx
            else:
                m = search(s, self._pos, limit)
                if m is None:
                    self._pos = limit
                    return
                idx = m.start()
                self._pos = idx
            ch = s[idx]
            if ch in ("\n", "\r"):
                os_i, oe_i, _ = view.char_info(idx)
                if oe_i - os_i == 1:
                    self._stack.clear()
                self._pos += 1
                continue
            if ch == "\\":
                bs_start = idx
                while self._pos < limit and s[self._pos] == "\\":
                    self._pos += 1
                k = self._pos - bs_start
                if (k & 1) == 1 and self._pos < limit:
                    esc_ch = s[self._pos]
                    if esc_ch in ('"', "'"):
                        esc_lvl = _escaped_backslash_level(k)
                        if esc_ch == "'" and _is_english_contraction_at(s, self._pos):
                            self._pos += 1
                            continue
                        if (
                            esc_ch == "'"
                            and not self.is_open("'", _QUOTE_ESCAPED, esc_lvl)
                            and _is_english_plural_possessive_at(s, self._pos)
                        ):
                            self._pos += 1
                            continue
                        self._toggle(esc_ch, _QUOTE_ESCAPED, esc_lvl)
                    self._pos += 1
                continue
            _, _, dl = view.char_info(idx)
            kind = _QUOTE_DECODED if dl > 0 else _QUOTE_RAW
            if ch == "'" and _is_english_contraction_at(s, idx):
                self._pos += 1
                continue
            if (
                ch == "'"
                and not self.is_open("'", kind, dl)
                and _is_english_plural_possessive_at(s, idx)
            ):
                self._pos += 1
                continue
            self._toggle(ch, kind, dl)
            self._pos += 1


def _is_strict_unquoted_challenge_value(s: str, start_idx: int, end_idx: int) -> bool:
    length = end_idx - start_idx
    if length <= 0 or length > _MAX_UNQUOTED_CHALLENGE_VAL_LEN:
        return False
    dots = 0
    for k in range(start_idx, end_idx):
        ch = s[k]
        if ch == ".":
            dots += 1
            if dots >= 2:
                return False
        elif not _is_ascii_alnum(ord(ch)) and ch not in _RFC9110_UNQUOTED_TCHAR_EXTRA:
            return False
    return True


def _is_rfc9110_quoted_challenge_param_at(
    view: _MappedView,
    s: str,
    raw_qt: _QuoteTracker,
    view_qt: _QuoteTracker,
    core_end: int,
) -> bool:
    n = len(s)
    if core_end >= n:
        return False

    ch = s[core_end]
    q = ""
    esc_lvl = 0
    dec_lvl = 0
    val_start = 0

    if ch == "\\":
        bs_end = core_end
        while bs_end < n and s[bs_end] == "\\":
            bs_end += 1
        run_k = bs_end - core_end
        if (run_k & 1) == 1 and bs_end < n and s[bs_end] in ('"', "'"):
            q = s[bs_end]
            esc_lvl = _escaped_backslash_level(run_k)
            val_start = bs_end + 1
        else:
            return False
    elif ch in ('"', "'"):
        q = ch
        _, _, dl_at_end = view.char_info(core_end)
        if dl_at_end > 0:
            dec_lvl = dl_at_end
            val_start = core_end + 1
        else:
            if raw_qt.is_open(q, _QUOTE_RAW, 0) or view_qt.is_open(q, _QUOTE_RAW, 0):
                return False
            val_start = core_end + 1
    else:
        return False

    if esc_lvl > 0 and view_qt.is_open(q, _QUOTE_ESCAPED, esc_lvl):
        return False
    if dec_lvl > 0 and view_qt.is_open(q, _QUOTE_DECODED, dec_lvl):
        return False
    if val_start >= n or s[val_start] in _CHALLENGE_VALUE_BAD_START:
        return False

    scan_limit = min(n, val_start + _MAX_CHALLENGE_VALUE_LEN)
    found_close = -1
    after_close = -1
    p = val_start

    while p < scan_limit:
        c = s[p]
        code = ord(c)
        if code <= 0x1F or code >= 0x7F or c in ("{", "}", "[", "]"):
            return False
        if esc_lvl > 0:
            if c == q:
                return False
            if c == "\\":
                bs_end = p
                while bs_end < n and s[bs_end] == "\\":
                    bs_end += 1
                run_k = bs_end - p
                if bs_end < n and s[bs_end] == q:
                    if (run_k & 1) == 0:
                        return False
                    c_lvl = _escaped_backslash_level(run_k)
                    if c_lvl == esc_lvl:
                        found_close = p
                        after_close = bs_end + 1
                        break
                    if c_lvl < esc_lvl:
                        return False
                    p = bs_end + 1
                    continue
                p = bs_end + (1 if ((run_k & 1) == 1 and bs_end < n) else 0)
                continue
        elif dec_lvl > 0:
            if c == q:
                _, _, p_lvl = view.char_info(p)
                if p_lvl == dec_lvl:
                    found_close = p
                    after_close = p + 1
                    break
                if p_lvl < dec_lvl:
                    return False
        else:
            if c == "\\":
                if p + 1 < n:
                    p += 2
                    continue
                return False
            if c == q and view.char_info(p)[2] == 0:
                found_close = p
                after_close = p + 1
                break
        p += 1

    if found_close <= val_start:
        return False
    if after_close < n and s[after_close] not in _CHALLENGE_AFTER_CLOSE_OK:
        if not ((esc_lvl > 0 or dec_lvl > 0) and s[after_close] == "\\"):
            return False
    return True


def _collect_auth_scheme_spans(
    raw_view: _MappedView,
    view: _MappedView,
    s_low: str,
    out_spans: list[tuple[int, int]],
    *,
    matches: list[tuple[int, int]] | None = None,
) -> None:
    s = view.text
    if (
        " " not in s
        and "+" not in s
        and ":" not in s
        and "\t" not in s
        and "\n" not in s
        and "\r" not in s
        and "\x0b" not in s
        and "\x0c" not in s
    ):
        return
    if matches is None:
        matches = _iter_ascii_ci_spans(s, s_low, _AUTH_NEEDLES, _AUTH_SCHEME_CANDIDATE_RE)
    if not matches:
        return

    n = len(s)
    raw_len = len(raw_view.text)
    raw_is_identity = len(raw_view.root_spans) == 1 and raw_view.root_spans[0][0] == 0
    raw_qt: _QuoteTracker | None = None
    view_qt: _QuoteTracker | None = None
    raw_idx = 0

    cached_run_start = -1
    cached_run_end = -1
    cached_core_end = -1
    cached_basic_last_bad = -2
    cached_basic_checked_from = -1

    min_pos = 0
    for i, _m_end in matches:
        if i < min_pos:
            continue
        if not _has_left_boundary_view(view, s, i, allow_underscore=False):
            continue
        matched = _match_auth_scheme_at(s, i)
        if matched is None:
            continue
        scheme, scheme_len = matched

        ws_start = i + scheme_len
        ws_end = ws_start
        while ws_end < n and (s[ws_end] in _AUTH_SEPARATORS or s[ws_end] == ":"):
            ws_end += 1
        if ws_end == ws_start or ws_end >= n:
            min_pos = max(ws_end, i + 1)
            continue

        quoted = s[ws_end] in ('"', "'") and view.char_info(ws_end)[2] == 0
        inner_start = ws_end + 1 if quoted else ws_end
        if inner_start >= n:
            min_pos = max(ws_end, i + 1)
            continue

        if _is_adjacent_auth_scheme(s, inner_start, n):
            min_pos = inner_start
            continue

        if not quoted and cached_run_start <= inner_start < cached_run_end:
            tok_end = cached_run_end
            core_end = cached_core_end
        else:
            tok_end = inner_start
            while tok_end < n:
                if quoted and s[tok_end] == s[ws_end]:
                    break
                if s.startswith(REDACTED, tok_end):
                    tok_end += len(REDACTED)
                elif _is_credential_body_char(s[tok_end]):
                    tok_end += 1
                elif s[tok_end] == "\\" and tok_end + 1 < n and s[tok_end + 1] == "/":
                    tok_end += 2
                else:
                    break
            core_end = tok_end
            if tok_end == n or not _is_credential_body_char(s[tok_end]):
                while core_end > inner_start and s[core_end - 1] == ".":
                    core_end -= 1
            if not quoted:
                cached_run_start = inner_start
                cached_run_end = tok_end
                cached_core_end = core_end
                cached_basic_last_bad = -2
                cached_basic_checked_from = core_end

        if core_end > inner_start:
            if not quoted and scheme in ("basic", "bearer"):
                eq_limit = min(core_end, inner_start + _MAX_CHALLENGE_PARAM_LEN + 1)
                eq_idx = s.find("=", inner_start, eq_limit)
                if (
                    eq_idx > inner_start
                    and not (eq_idx + 1 < n and s[eq_idx + 1] == "=")
                    and s[inner_start:eq_idx].lower() in CHALLENGE_PARAM_NAMES
                ):
                    if eq_idx + 1 < core_end:
                        if _is_strict_unquoted_challenge_value(s, eq_idx + 1, core_end):
                            min_pos = max(ws_end, i + 1)
                            continue
                    elif core_end < n and s[core_end] in ('"', "'", "\\"):
                        if raw_qt is None:
                            raw_qt = _QuoteTracker(raw_view)
                            view_qt = _QuoteTracker(view)
                        orig_pos = view.char_info(i)[0]
                        if raw_is_identity:
                            raw_idx = orig_pos if orig_pos < raw_len else raw_len
                        else:
                            while raw_idx < raw_len and raw_view.char_info(raw_idx)[0] < orig_pos:
                                raw_idx += 1
                        raw_qt.advance_to(raw_idx)
                        assert view_qt is not None
                        view_qt.advance_to(i)
                        if _is_rfc9110_quoted_challenge_param_at(view, s, raw_qt, view_qt, core_end):
                            min_pos = max(ws_end, i + 1)
                            continue

            if scheme == "basic":
                if not quoted:
                    if cached_basic_last_bad == -2:
                        found_bad = -1
                        for idx in range(core_end - 1, inner_start - 1, -1):
                            if not _is_basic_token_char(ord(s[idx])):
                                found_bad = idx
                                break
                        cached_basic_last_bad = found_bad
                        cached_basic_checked_from = inner_start if found_bad == -1 else found_bad
                    elif cached_basic_last_bad == -1 and inner_start < cached_basic_checked_from:
                        for idx in range(cached_basic_checked_from - 1, inner_start - 1, -1):
                            if not _is_basic_token_char(ord(s[idx])):
                                cached_basic_last_bad = idx
                                break
                        cached_basic_checked_from = inner_start
                    if cached_basic_last_bad >= inner_start:
                        min_pos = max(ws_end, i + 1)
                        continue
                should_redact = _looks_like_basic_token(s[inner_start:core_end])
            elif scheme == "hmac":
                token = s[inner_start:core_end]
                should_redact = (
                    not _is_redacted_placeholder_token(token)
                    and not _is_auth_prose_word(token)
                    and (":" in token or len(token) >= 6)
                )
            else:
                should_redact = _looks_like_bearer_token(s[inner_start:core_end])

            if should_redact:
                out_spans.append((view.char_info(inner_start)[0], view.char_info(core_end - 1)[1]))
                min_pos = tok_end + 1 if (quoted and tok_end < n and s[tok_end] == s[ws_end]) else tok_end
                continue

        min_pos = inner_start if quoted else max(ws_end, i + 1)


def _collect_v1_hex_spans(view: _MappedView, s_low: str, out_spans: list[tuple[int, int]]) -> None:
    s = view.text
    n = len(s)
    if n < 19 or ("=" not in s and ":" not in s):
        return
    matches = _iter_ascii_ci_spans(s, s_low, _V1_NEEDLES, _V1_CANDIDATE_RE)
    if not matches:
        return

    min_pos = 0
    for i, _m_end in matches:
        if i < min_pos or i > n - 3:
            continue
        p = i + 2
        if i > 0 and s[i - 1] in ('"', "'") and p < n and s[p] == s[i - 1]:
            p += 1
        while p < n and s[p] in _V1_WHITESPACE:
            p += 1
        if p >= n or s[p] not in ("=", ":"):
            continue
        if not _has_left_boundary_view(view, s, i, allow_underscore=True):
            continue
        p += 1
        while p < n and s[p] in _V1_WHITESPACE:
            p += 1
        quoted = p < n and s[p] in ('"', "'")
        quote_char = s[p] if quoted else ""
        if quoted:
            p += 1
        hex_start = p
        while p < n and _is_hex_code(ord(s[p])):
            p += 1
        hex_len = p - hex_start
        right_ok = p == n or (quoted and s[p] == quote_char) or not _is_ascii_alnum(ord(s[p]))
        if hex_len >= 64 or (hex_len >= 16 and right_ok):
            out_spans.append((view.char_info(hex_start)[0], view.char_info(p - 1)[1]))
            min_pos = p + 1 if (quoted and p < n and s[p] == quote_char) else p
        else:
            min_pos = hex_start if quoted else max(p, i + 2)


def _collect_credential_prefix_spans(view: _MappedView, s_low: str, out_spans: list[tuple[int, int]]) -> None:
    s = view.text
    n = len(s)
    if n < 5 or "_" not in s:
        return
    matches = _iter_ascii_ci_spans(s, s_low, CREDENTIAL_PREFIXES, _CREDENTIAL_CANDIDATE_RE)
    if not matches:
        return

    min_pos = 0
    for i, body_start in matches:
        if i < min_pos:
            continue
        if not _has_left_boundary_view(view, s, i, allow_underscore=True):
            continue
        body_end = body_start
        while body_end < n:
            ch = s[body_end]
            if ch == "%":
                if _is_valid_percent_at(s, body_end):
                    dec_byte = (_hex_value(s[body_end + 1]) << 4) | _hex_value(s[body_end + 2])
                    if (
                        dec_byte <= 0x20
                        or dec_byte == 0x7F
                        or (dec_byte < 0x80 and chr(dec_byte) in _CREDENTIAL_DELIMITERS)
                    ):
                        break
                    body_end += 3
                    continue
                body_end += 1
            elif _is_credential_body_char(ch):
                body_end += 1
            elif ch == "\\" and body_end + 1 < n:
                nxt_bs = s[body_end + 1]
                if nxt_bs == "/" or nxt_bs == "\\":
                    body_end += 2
                elif nxt_bs in ("x", "X") and _is_n_hex_at(s, body_end + 2, 2):
                    dec_hex = (_hex_value(s[body_end + 2]) << 4) | _hex_value(s[body_end + 3])
                    if dec_hex < 0x20 or dec_hex == 0x7F:
                        break
                    body_end += 4
                else:
                    break
            else:
                break

        core_end = body_end
        if body_end > body_start and (body_end == n or not _is_credential_body_char(s[body_end])):
            trimmed = core_end
            while trimmed > body_start and s[trimmed - 1] == ".":
                trimmed -= 1
            if trimmed > body_start:
                core_end = trimmed

        if core_end > body_start:
            stars_start = core_end
            while stars_start > body_start and s[stars_start - 1] == "*":
                stars_start -= 1
            if stars_start == body_start:
                min_pos = max(body_end, body_start)
                continue
            out_spans.append((view.char_info(i)[0], view.char_info(core_end - 1)[1]))
        min_pos = max(body_end, body_start)


def _merge_spans(spans: list[tuple[int, int]], text_len: int) -> list[tuple[int, int]]:
    valid = [(s, e) for s, e in spans if 0 <= s < e <= text_len]
    if len(valid) <= 1:
        return valid
    valid.sort(key=lambda item: (item[0], item[1]))
    merged: list[tuple[int, int]] = [valid[0]]
    for start, end in valid[1:]:
        last_start, last_end = merged[-1]
        if start <= last_end:
            if end > last_end:
                merged[-1] = (last_start, end)
        else:
            merged.append((start, end))
    return merged


def _absorb_preceding_ansi_fusion_prefix(text: str, start: int) -> int:
    """Absorb preceding bare ESC, nF ESC (``ESC inter+``), or incomplete CSI (``ESC[`` / ``0x9B``)
    so replacing ``[start, end)`` with ``[REDACTED]`` can NEVER fuse with ``[`` into a valid
    CSI or nF escape sequence (``\\x1b[R``, ``\\x1b [``, ``\\x1b[[``).
    """
    st = start
    while st > 0:
        prev = text[st - 1]
        if prev == "\x1b" or prev == "\x9b":
            st -= 1
            continue
        if prev == "[" and st >= 2 and text[st - 2] == "\x1b":
            st -= 2
            continue
        # Walk back over optional nF / CSI intermediates (0x20..0x2F) and CSI params (0x30..0x3F)
        j = st
        inter_limit = max(0, st - _MAX_ESC_NF_INTERMEDIATES)
        while j > inter_limit and 0x20 <= ord(text[j - 1]) <= 0x2F:
            j -= 1
        # Check nF ESC: ESC + 1..16 intermediates immediately before '[' of '[REDACTED]'
        if j < st and j > 0 and text[j - 1] == "\x1b":
            st = j - 1
            continue
        # Check CSI: (ESC '[' | 0x9B) + param* + inter* immediately before '[' of '[REDACTED]'
        p = j
        param_limit = max(0, p - 64)
        while p > param_limit and 0x30 <= ord(text[p - 1]) <= 0x3F:
            p -= 1
        if p < st:
            if p > 0 and text[p - 1] == "\x9b":
                st = p - 1
                continue
            if p >= 2 and text[p - 1] == "[" and text[p - 2] == "\x1b":
                st = p - 2
                continue
        break
    return st


def _apply_spans(text: str, spans: list[tuple[int, int]]) -> str:
    merged = _merge_spans(spans, len(text))
    if not merged:
        return text

    # Absorb any immediately preceding bare ESC, nF ESC, or incomplete CSI so "[REDACTED]"
    # can NEVER fuse with ESC into CSI "\x1b[R" or nF "\x1b [" during subsequent display/scrub.
    extended: list[tuple[int, int]] = []
    for start, end in merged:
        st = _absorb_preceding_ansi_fusion_prefix(text, start)
        extended.append((st, end))
    merged = _merge_spans(extended, len(text))

    parts: list[str] = []
    cursor = 0
    for start, end in merged:
        if start > cursor:
            parts.append(text[cursor:start])
        parts.append(REDACTED)
        cursor = end
    if cursor < len(text):
        parts.append(text[cursor:])
    return "".join(parts)


def _has_full_credential_prefix_fast(s_low: str) -> bool:
    return "_" in s_low and (
        "pk_live_" in s_low
        or "pk_test_" in s_low
        or "rk_live_" in s_low
        or "rk_test_" in s_low
        or "sk_live_" in s_low
        or "sk_test_" in s_low
        or "rs_live_" in s_low
        or "rs_test_" in s_low
        or "whsec_" in s_low
        or "wgt_" in s_low
    )


def _has_builtin_candidate_fast(s_low: str) -> bool:
    if (
        "bearer" in s_low
        or "basic" in s_low
        or "token" in s_low
        or "hmac-sha256" in s_low
        or "v1" in s_low
    ):
        return True
    return _has_full_credential_prefix_fast(s_low)


def _collect_all_spans_across_views(
    views: list[_MappedView],
    explicit_matcher: _AhoCorasickMatcher | None,
) -> list[tuple[int, int]]:
    if not views:
        return []
    raw_view = views[0]
    spans: list[tuple[int, int]] = []
    for view in views:
        if explicit_matcher is not None:
            explicit_matcher.collect_spans(view, spans)
        s = view.text
        s_low = s.lower()
        auth_matches = _iter_ascii_ci_spans(s, s_low, _AUTH_NEEDLES, _AUTH_SCHEME_CANDIDATE_RE)
        if auth_matches:
            _collect_auth_scheme_spans(raw_view, view, s_low, spans, matches=auth_matches)
        if ("=" in s or ":" in s) and "v1" in s_low:
            _collect_v1_hex_spans(view, s_low, spans)
        if _has_full_credential_prefix_fast(s_low):
            _collect_credential_prefix_spans(view, s_low, spans)
    return spans


def _redact_explicit_secrets_only(text: str, control_secrets: Sequence[str]) -> str:
    if not text or not control_secrets:
        return text
    expanded = _expand_explicit_secrets(control_secrets)
    if not expanded:
        return text
    matcher = _AhoCorasickMatcher(expanded)
    views, exceeded = _build_mapped_views(text, include_control_views=True, only_builtin=False)
    if exceeded:
        return REDACTED
    spans: list[tuple[int, int]] = []
    for view in views:
        matcher.collect_spans(view, spans)
    if not spans:
        return text
    return _apply_spans(text, spans)


def redact_secrets(text: str | None, secrets: Sequence[str] = ()) -> str:
    """Redact Paymos credentials, auth schemes, webhook ``v1=`` signatures, and explicit secrets in O(N)."""
    if not isinstance(text, str) or not text:
        return ""

    expanded = _expand_explicit_secrets(secrets)
    if not expanded:
        if not _BUILTIN_TRIGGER_RE.search(text):
            return text
        if not _CTRL_OR_ESCAPE_RE.search(text) and not _has_builtin_candidate_fast(text.lower()):
            return text

    matcher = _AhoCorasickMatcher(expanded) if expanded else None
    only_builtin = matcher is None

    views, exceeded = _build_mapped_views(
        text,
        include_control_views=True,
        only_builtin=only_builtin,
    )
    if exceeded:
        return REDACTED

    spans = _collect_all_spans_across_views(views, matcher)
    if not spans:
        return text

    result = _apply_spans(text, spans)

    check_views, check_exceeded = _build_mapped_views(
        result,
        include_control_views=True,
        only_builtin=only_builtin,
    )
    if check_exceeded:
        return REDACTED
    if _collect_all_spans_across_views(check_views, matcher):
        return REDACTED
    return result


def sanitize_for_display(text: str | None, secrets: Sequence[str] = ()) -> str:
    """Redact all secrets and strip ANSI/control characters for safe LLM, CLI, and log display."""
    if not isinstance(text, str) or not text:
        return ""
    work = text
    control_bearing = [
        s
        for s in secrets
        if isinstance(s, str) and s and (contains_control_char(s) or contains_lone_surrogate(s))
    ]
    if control_bearing:
        work = _redact_explicit_secrets_only(work, control_bearing)
    work = redact_secrets(work, secrets)
    scrubbed = scrub_control_chars(work)
    return redact_secrets(scrubbed, secrets).strip()


def redact_and_truncate(
    text: str | None,
    max_length: int,
    secrets: Sequence[str] = (),
    *,
    ellipsis: str = "...",
) -> str:
    """Sanitize ``text`` for display and safely truncate to ``<= max_length`` characters."""
    if (
        not isinstance(text, str)
        or not text
        or isinstance(max_length, bool)
        or not isinstance(max_length, int)
        or max_length <= 0
    ):
        return ""

    sanitized = sanitize_for_display(text, secrets)
    if len(sanitized) <= max_length:
        return sanitized

    safe_ellipsis = sanitize_for_display(ellipsis, secrets)
    if len(safe_ellipsis) > max_length:
        safe_ellipsis = ""
    cut = max_length - len(safe_ellipsis)

    marker_len = len(REDACTED)
    search_pos = 0
    while True:
        found = sanitized.find(REDACTED, search_pos)
        if found < 0 or found >= cut:
            break
        if found < cut < found + marker_len:
            cut = found
            break
        search_pos = found + marker_len

    if safe_ellipsis:
        while cut > 0 and sanitized[cut - 1] == " ":
            cut -= 1

    out = sanitized[:cut] + safe_ellipsis
    if contains_control_char(out) or redact_secrets(out, secrets) != out:
        return REDACTED if max_length >= len(REDACTED) else ""
    return out
