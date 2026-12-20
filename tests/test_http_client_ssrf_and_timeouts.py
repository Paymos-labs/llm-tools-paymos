"""Tests for SSRF IPv4/IPv6 filtering, DNS rebinding IP pinning, zero redirects, caps, and Slowloris deadlines."""

from __future__ import annotations

import gzip
import http.server
import json
import socket
import threading
import time
from typing import Any

import pytest

from llm_tools_paymos.http_client import (
    HttpResponse,
    PaymosConfigurationError,
    PaymosError,
    PaymosHttpClient,
    PaymosRedirectError,
    PaymosResponseTooLargeError,
    PaymosSSRFError,
    PaymosTimeoutError,
    _DeadlineSocket,
    _PinnedHTTPConnection,
    is_blocked_ssrf_ip,
)


@pytest.mark.parametrize(
    "blocked_ip",
    [
        # IPv4 private / loopback / link-local / metadata / CGNAT / multicast / reserved / 6to4 relay
        "0.0.0.0",
        "10.0.0.1",
        "100.64.0.1",
        "127.0.0.1",
        "169.254.169.254",
        "172.16.0.1",
        "192.0.0.1",
        "192.0.2.1",
        "192.88.99.1",  # 6to4 relay anycast (RFC 3068 / RFC 7526)
        "192.168.1.1",
        "198.18.0.1",
        "198.51.100.1",
        "203.0.113.1",
        "224.0.0.1",
        "240.0.0.1",
        "255.255.255.255",
        # IPv6 non-2000::/3, loopback, IPv4-mapped, NAT64, 2002::/16, 2001::/23, zoned
        "::",
        "::1",
        "::ffff:127.0.0.1",
        "::ffff:1.1.1.1",
        "::ffff:0:1.1.1.1",
        "64:ff9b::1.1.1.1",
        "64:ff9b:1::1",
        "100::1",
        "2001::1",
        "2001:db8::1",
        "2002:c000:0204::1",
        "3fff::1",
        "4000::1",
        "fc00::1",
        "fd12::1",
        "fe80::1",
        "fe80::1%eth0",
        "2606:4700:4700::1111%1",
        "fec0::1",
        "ff02::1",
        "not-an-ip",
    ],
)
def test_ssrf_blocks_disallowed_ipv4_and_ipv6_ranges(blocked_ip: str) -> None:
    assert is_blocked_ssrf_ip(blocked_ip, allow_loopback=False) is True


def test_ssrf_allows_public_ips_and_explicit_loopback_only() -> None:
    assert is_blocked_ssrf_ip("1.1.1.1") is False
    assert is_blocked_ssrf_ip("8.8.8.8") is False
    assert is_blocked_ssrf_ip("2606:4700:4700::1111") is False

    # Loopback allowed ONLY with explicit allow_loopback=True (and never via IPv4-mapped/zoned).
    assert is_blocked_ssrf_ip("127.0.0.1", allow_loopback=True) is False
    assert is_blocked_ssrf_ip("::1", allow_loopback=True) is False
    assert is_blocked_ssrf_ip("::ffff:127.0.0.1", allow_loopback=True) is True
    assert is_blocked_ssrf_ip("::1%lo", allow_loopback=True) is True


def _start_local_server(handler_cls: type[http.server.BaseHTTPRequestHandler]) -> tuple[http.server.ThreadingHTTPServer, int]:
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    server.daemon_threads = True
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, port


def test_dns_rebinding_ip_pinning_and_ssrf_block_on_dns_result() -> None:
    # 1. DNS returning a blocked IP (192.88.99.1 or metadata 169.254.169.254) MUST fail closed.
    for evil_ip in ("169.254.169.254", "192.88.99.1", "10.0.0.1"):
        client = PaymosHttpClient(
            dns_resolver=lambda host, port, ip=evil_ip: [
                (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (ip, port))
            ],
            max_retries=0,
        )
        with pytest.raises(PaymosSSRFError):
            client.get_server_time()

    # 2. DNS rebinding protection: resolver is invoked EXACTLY ONCE; second call would return metadata IP!
    seen_headers: dict[str, str] = {}

    class _TimeHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            for k, v in self.headers.items():
                seen_headers[k.lower()] = v
            payload = json.dumps({"server_time": 1700000123}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, format: str, *args: Any) -> None:
            return

    server, port = _start_local_server(_TimeHandler)
    resolve_calls = 0

    def _rebinding_resolver(host: str, target_port: int) -> list[tuple[Any, ...]]:
        nonlocal resolve_calls
        resolve_calls += 1
        if resolve_calls == 1:
            return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("127.0.0.1", target_port))]
        return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("169.254.169.254", target_port))]

    try:
        client = PaymosHttpClient(
            base_url=f"http://localhost:{port}",
            allow_loopback_http=True,
            dns_resolver=_rebinding_resolver,
            max_retries=0,
        )
        result = client.get_server_time()
        assert result == {"server_time": 1700000123}
        assert resolve_calls == 1
        assert "authorization" not in seen_headers
        assert "x-request-timestamp" not in seen_headers
    finally:
        server.shutdown()
        server.server_close()


def test_zero_redirects_bounded_64kib_and_gzip_bomb_rejection() -> None:
    class _SecurityHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/v1/time":
                # > 64 KiB body
                body = b'{"server_time":1700000000,"pad":"' + (b"a" * 70_000) + b'"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif self.path == "/v1/balances":
                self.send_response(302)
                self.send_header("Location", "https://evil.example/steal")
                self.send_header("Content-Length", "0")
                self.end_headers()
            elif self.path == "/v1/invoices/inv_bomb":
                # 2 MiB uncompressed gzip bomb (compresses to ~2 KiB on wire)
                compressed = gzip.compress(b'{"a":"' + (b"z" * 2_000_000) + b'"}')
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Encoding", "gzip")
                self.send_header("Content-Length", str(len(compressed)))
                self.end_headers()
                self.wfile.write(compressed)

        def log_message(self, format: str, *args: Any) -> None:
            return

    server, port = _start_local_server(_SecurityHandler)
    try:
        base = f"http://127.0.0.1:{port}"
        unsigned_client = PaymosHttpClient(base_url=base, allow_loopback_http=True, max_retries=0)
        with pytest.raises(PaymosResponseTooLargeError):
            unsigned_client.get_server_time()

        payout_client = PaymosHttpClient(
            api_key="rk_test_k1",
            api_secret="sk_test_s1",
            base_url=base,
            allow_loopback_http=True,
            max_retries=0,
        )
        with pytest.raises(PaymosRedirectError) as redir_exc:
            payout_client.get_balances(sandbox=True)
        assert redir_exc.value.status == 302

        payment_client = PaymosHttpClient(
            api_key="pk_test_k1",
            api_secret="sk_test_s1",
            base_url=base,
            allow_loopback_http=True,
            max_retries=0,
        )
        with pytest.raises(PaymosResponseTooLargeError):
            payment_client.get_invoice("inv_bomb", sandbox=True)
    finally:
        server.shutdown()
        server.server_close()


def test_single_wall_clock_deadline_defeats_slowloris_and_hung_dns() -> None:
    # 1. Slowloris trickle server: trickles 1 byte every 50ms -> cut off within 0.25s wall-clock deadline!
    stop_evt = threading.Event()

    class _SlowlorisHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            for _ in range(40):
                if stop_evt.is_set():
                    break
                try:
                    self.wfile.write(b" ")
                    self.wfile.flush()
                except OSError:
                    break
                time.sleep(0.05)

        def log_message(self, format: str, *args: Any) -> None:
            return

    server, port = _start_local_server(_SlowlorisHandler)
    try:
        client = PaymosHttpClient(
            base_url=f"http://127.0.0.1:{port}",
            allow_loopback_http=True,
            timeout_seconds=0.25,
            max_retries=0,
        )
        t0 = time.monotonic()
        with pytest.raises(PaymosTimeoutError):
            client.get_server_time()
        elapsed = time.monotonic() - t0
        assert elapsed < 1.2, f"Slowloris request took {elapsed:.2f}s (expected < 1.2s)"
    finally:
        stop_evt.set()
        server.shutdown()
        server.server_close()

    # 2. Hung DNS resolver cut off by single wall-clock deadline.
    dns_release = threading.Event()

    def _hung_dns(host: str, port: int) -> list[tuple[Any, ...]]:
        dns_release.wait(timeout=2.0)
        return []

    dns_client = PaymosHttpClient(
        timeout_seconds=0.15,
        dns_resolver=_hung_dns,
        max_retries=0,
    )
    t1 = time.monotonic()
    try:
        with pytest.raises(PaymosTimeoutError):
            dns_client.get_server_time()
        assert (time.monotonic() - t1) < 1.0
    finally:
        dns_release.set()


def test_slowloris_header_trickle_blocked_by_deadline_socket() -> None:
    """MEDIUM-4: Drip 1 response-header byte every 40ms -> cut off within 0.25s wall-clock deadline."""
    stop_evt = threading.Event()
    srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv_sock.bind(("127.0.0.1", 0))
    port = srv_sock.getsockname()[1]
    srv_sock.listen(4)
    srv_sock.settimeout(0.2)

    def _trickle_server() -> None:
        while not stop_evt.is_set():
            try:
                conn, _addr = srv_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                conn.settimeout(0.5)
                try:
                    conn.recv(4096)
                except OSError:
                    pass
                header_bytes = b"HTTP/1.1 200 OK\r\n" + (b"X-Slow: " + b"a" * 80 + b"\r\n") * 5
                for idx in range(len(header_bytes)):
                    if stop_evt.is_set():
                        break
                    try:
                        conn.sendall(header_bytes[idx : idx + 1])
                    except OSError:
                        break
                    time.sleep(0.04)
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

    thread = threading.Thread(target=_trickle_server, daemon=True)
    thread.start()
    try:
        client = PaymosHttpClient(
            base_url=f"http://127.0.0.1:{port}",
            allow_loopback_http=True,
            timeout_seconds=0.25,
            max_retries=0,
        )
        t0 = time.monotonic()
        with pytest.raises(PaymosTimeoutError):
            client.get_server_time()
        elapsed = time.monotonic() - t0
        assert elapsed < 1.2, f"Header-trickle Slowloris took {elapsed:.2f}s (expected < 1.2s)"
    finally:
        stop_evt.set()
        try:
            srv_sock.close()
        except OSError:
            pass
        thread.join(timeout=1.0)


def test_ssrf_resolver_family_socktype_scope_id_and_https_loopback_hardening() -> None:
    """MEDIUM-5: Reject non-INET, non-STREAM, non-zero IPv6 scope_id, and HTTPS loopback even if allow_loopback_http=True."""
    bad_entries = [
        [(getattr(socket, "AF_UNIX", 1), socket.SOCK_STREAM, 0, "", ("1.1.1.1", 443))],
        [(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP, "", ("1.1.1.1", 443))],
        [(socket.AF_INET6, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("2606:4700:4700::1111", 443, 0, 2))],
        [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("127.0.0.1", 443))],
    ]
    for entries in bad_entries:
        client = PaymosHttpClient(
            base_url="https://api.paymos.io",
            allow_loopback_http=True,
            dns_resolver=lambda host, port, e=entries: e,
            max_retries=0,
        )
        with pytest.raises(PaymosSSRFError):
            client.get_server_time()


def test_http_client_sandbox_mismatch_bool_cap_reject_floats_and_phishing_checkout_url() -> None:
    """CRITICAL-3, HIGH-2, HIGH-4, LOW-3 regressions on PaymosHttpClient."""
    # CRITICAL-3: Sandbox key MUST fail closed when sandbox=False (and live key when sandbox=True).
    test_payment = PaymosHttpClient(
        api_key="pk_test_k1",
        api_secret="sk_test_s1",
        transport=lambda *a: HttpResponse(200, "{}", {}),
        max_retries=0,
    )
    with pytest.raises(PaymosConfigurationError):
        test_payment.get_invoice("inv_1", sandbox=False)
    with pytest.raises(PaymosConfigurationError):
        test_payment.create_invoice({"amount": "1.00", "currency": "USD"}, sandbox=False)

    test_payout = PaymosHttpClient(
        api_key="rk_test_k1",
        api_secret="sk_test_s1",
        transport=lambda *a: HttpResponse(200, "[]", {}),
        max_retries=0,
    )
    with pytest.raises(PaymosConfigurationError):
        test_payout.get_balances(sandbox=False)

    live_secret = "sk_live_" + "s1"
    live_payment = PaymosHttpClient(
        api_key="pk_live_k1",
        api_secret=live_secret,
        transport=lambda *a: HttpResponse(200, "{}", {}),
        max_retries=0,
    )
    with pytest.raises(PaymosConfigurationError):
        live_payment.get_invoice("inv_1", sandbox=True)

    # LOW-3: bool max_response_bytes rejected in request_json.
    with pytest.raises(PaymosConfigurationError):
        test_payment.request_json("GET", "/v1/time", max_response_bytes=True)  # type: ignore[arg-type]

    # HIGH-2: reject_floats=True enforces strict_json_loads (duplicates, \uD800, depth 2000, 100-digit int, raw float).
    for bad_body in (
        '[{"currency":"USDT","available":"1.00","currency":"USDC"}]',
        '[{"currency":"\\uD800","available":"1.00"}]',
        "[" * 2000 + "]" * 2000,
        '[{"currency":"USDT","n":' + ("9" * 100) + ',"available":"1.00"}]',
        '[{"currency":"USDT","available":1.25}]',
    ):
        bal_client = PaymosHttpClient(
            api_key="rk_test_k1",
            api_secret="sk_test_s1",
            transport=lambda *a, b=bad_body: HttpResponse(200, b, {"content-type": "application/json"}),
            max_retries=0,
        )
        with pytest.raises(PaymosError):
            bal_client.get_balances(sandbox=True)

    # HIGH-4: Untrusted hosted_checkout_url rejected on BOTH get_invoice and create_invoice.
    phishing_resp = json.dumps(
        {
            "invoice_id": "inv_phish_1",
            "payment_url": "https://checkout.paymos.io/invoice/inv_phish_1",
            "hosted_checkout_url": "https://evil.example/steal",
        }
    )
    phish_client = PaymosHttpClient(
        api_key="pk_test_k1",
        api_secret="sk_test_s1",
        transport=lambda *a: HttpResponse(200, phishing_resp, {"content-type": "application/json"}),
        max_retries=0,
    )
    with pytest.raises(PaymosError):
        phish_client.get_invoice("inv_phish_1", sandbox=True)
    with pytest.raises(PaymosError):
        phish_client.create_invoice({"amount": "10.00", "currency": "USD"}, sandbox=True)


def test_deadline_socket_ssl_recv_into_semantics() -> None:
    """R2-CRITICAL-1: _DeadlineSocket.recv_into MUST honor ssl.SSLSocket semantics (nbytes=None, NEVER 0)."""
    wire_response = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: application/json\r\n"
        b"Content-Length: 26\r\n"
        b"\r\n"
        b'{"server_time":1700000000}'
    )

    class _FakeSSLSocket:
        def __init__(self, incoming: bytes) -> None:
            self._buf = bytearray(incoming)
            self.sent = bytearray()
            self.timeouts: list[float | None] = []
            self.closed = False

        def settimeout(self, val: float | None) -> None:
            self.timeouts.append(val)

        def recv_into(self, buffer: Any, nbytes: int | None = None, flags: int = 0) -> int:
            if flags != 0:
                raise ValueError("non-zero flags not allowed in calls to recv_into() on SSLSocket")
            with memoryview(buffer) as mv, mv.cast("B") as byte_mv:
                if nbytes is None:
                    nbytes = len(byte_mv)
                # Exact CPython ssl.SSLSocket behavior: nbytes == 0 calls self.read(0, buffer) -> 0 (EOF)!
                if nbytes == 0:
                    return 0
                take = min(nbytes, len(self._buf))
                byte_mv[:take] = self._buf[:take]
                del self._buf[:take]
                return take

        def send(self, data: Any, flags: int = 0) -> int:
            if flags != 0:
                raise ValueError("non-zero flags not allowed in calls to send() on SSLSocket")
            with memoryview(data) as mv, mv.cast("B") as byte_mv:
                chunk = bytes(byte_mv[:16])
                self.sent.extend(chunk)
                return len(chunk)

        def close(self) -> None:
            self.closed = True

    # 1. Direct makefile("rb") readline() & read1() through _DeadlineSocket
    fake1 = _FakeSSLSocket(wire_response)
    ds1 = _DeadlineSocket(fake1, deadline=time.monotonic() + 5.0, monotonic=time.monotonic)  # type: ignore[arg-type]
    ds1.sendall(b"GET /v1/time HTTP/1.1\r\nHost: api.paymos.io\r\n\r\n")
    assert bytes(fake1.sent) == b"GET /v1/time HTTP/1.1\r\nHost: api.paymos.io\r\n\r\n"
    fp = ds1.makefile("rb")
    assert fp.readline() == b"HTTP/1.1 200 OK\r\n"
    assert fp.readline() == b"Content-Type: application/json\r\n"
    assert fp.readline() == b"Content-Length: 26\r\n"
    assert fp.readline() == b"\r\n"
    assert fp.read1(64) == b'{"server_time":1700000000}'
    fp.close()
    ds1.close()
    assert fake1.closed is True
    assert len(fake1.timeouts) >= 4

    # 2. Full _PinnedHTTPConnection + HTTPResponse over _FakeSSLSocket
    fake2 = _FakeSSLSocket(wire_response)
    ds2 = _DeadlineSocket(fake2, deadline=time.monotonic() + 5.0, monotonic=time.monotonic)  # type: ignore[arg-type]
    conn = _PinnedHTTPConnection("api.paymos.io", 443, ds2, timeout=5.0)
    conn.connect()
    conn.request("GET", "/v1/time")
    resp = conn.getresponse()
    assert resp.status == 200
    assert resp.read1(64) == b'{"server_time":1700000000}'
    resp.close()
    conn.close()
    assert fake2.closed is True
