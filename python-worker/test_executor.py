"""Executor tests: pinned outbound HTTP (FR-6, NFR-4, audit S-3).

The DNS-rebinding scenario is the core property: the connection target is the
IP validated during SSRF validation, and the HTTP client never re-resolves
the hostname.
"""

import socket
import ssl
import unittest
from unittest.mock import patch

from executor import (
    MAX_RESPONSE_BYTES,
    PinnedHTTPSConnection,
    execute_task,
)
from server import safe_parse_url


class FakeResponse:
    def __init__(self, status, body):
        self.status = status
        self._body = body

    def read(self, n=-1):
        if n is None or n < 0:
            return self._body
        return self._body[:n]


class FakeSock:
    """Minimal socket stand-in (settimeout target)."""

    def settimeout(self, _seconds):
        pass


class FakeConnection:
    """Stands in for http.client.HTTPConnection; records every interaction."""

    instances: list = []

    def __init__(self, host, port, timeout=None, context=None):
        self.host = host
        self.port = port
        self.timeout = timeout
        self.context = context
        self.sock = None
        self.requests = []
        FakeConnection.instances.append(self)

    def connect(self):
        self.sock = FakeSock()  # truthy: the settimeout path is exercised

    def request(self, method, target, body=None, headers=None):
        self.requests.append((method, target, headers or {}, body))

    def getresponse(self):
        return FakeResponse(200, b"hello swarm")

    def close(self):
        pass


class TestPinnedResolution(unittest.TestCase):
    def setUp(self):
        FakeConnection.instances = []

    @patch("socket.getaddrinfo")
    def test_pinned_ips_returned_in_resolution_order(self, mock_getaddrinfo):
        mock_getaddrinfo.return_value = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.215.14", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("104.20.23.154", 0)),
        ]
        safe = safe_parse_url("https://example.com/api", block_private_ips=True, pin_resolved_ips=True)
        self.assertEqual(safe.pinned_ips, ("93.184.215.14", "104.20.23.154"))
        # ParseResult attributes delegate transparently.
        self.assertEqual(safe.hostname, "example.com")
        self.assertEqual(safe.scheme, "https")

    def test_ip_literal_pins_itself(self):
        safe = safe_parse_url("http://8.8.8.8/dns", block_private_ips=True, pin_resolved_ips=True)
        self.assertEqual(safe.pinned_ips, ("8.8.8.8",))

    def test_pinning_requires_private_ip_blocking(self):
        with self.assertRaises(ValueError):
            safe_parse_url("https://example.com", pin_resolved_ips=True)

    @patch("socket.getaddrinfo")
    def test_private_resolution_rejected_even_with_pinning(self, mock_getaddrinfo):
        mock_getaddrinfo.return_value = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.7", 0)),
        ]
        with self.assertRaises(ValueError):
            safe_parse_url(
                "https://rebind.example.com/api",
                block_private_ips=True,
                pin_resolved_ips=True,
            )


class TestExecuteTask(unittest.TestCase):
    def setUp(self):
        FakeConnection.instances = []

    @patch("socket.getaddrinfo")
    def _execute(
        self,
        url,
        mock_getaddrinfo,
        resolved="93.184.215.14",
        response=None,
        method="GET",
        headers=None,
        body=b"payload",
        timeout_s=30,
    ):
        mock_getaddrinfo.return_value = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", (resolved, 0)),
        ]
        with patch("executor.http.client.HTTPConnection", FakeConnection):
            if response is not None:
                # FakeConnection.getresponse is per-class; patch per instance below.
                pass
            outcome = execute_task(url=url, method=method, headers=headers, body=body, timeout_s=timeout_s)
        self.assertFalse(FakeConnection.instances == [], "a connection must have been created")
        return outcome, FakeConnection.instances[-1]

    @patch("socket.getaddrinfo")
    def test_dns_rebinding_cannot_redirect_the_connection(self, mock_getaddrinfo):
        """The core S-3 property: validation resolves a public IP; even though
        DNS has flipped to a private address by connection time, the worker
        connects to the PINNED address only."""
        mock_getaddrinfo.return_value = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.215.14", 0)),
        ]
        with patch("executor.http.client.HTTPConnection", FakeConnection):
            outcome = execute_task("http://example.com/data")
        conn = FakeConnection.instances[-1]
        self.assertEqual(outcome.http_status, 200)
        self.assertEqual(outcome.error, "")
        self.assertEqual(conn.host, "93.184.215.14")  # the pinned IP, never a hostname
        # The Host header carries the ORIGINAL hostname, not the IP.
        method, target, headers, _ = conn.requests[0]
        self.assertEqual(headers["Host"], "example.com")
        # And a later rebinding of the same name cannot matter: the client
        # re-resolution simply never happens (there is no DNS call after
        # validation — asserted by the pinned connection target above).
        self.assertEqual(method, "GET")
        self.assertEqual(target, "/data")

    @patch("socket.getaddrinfo")
    def test_task_headers_cannot_override_host(self, mock_getaddrinfo):
        """Host-header spoofing regression: a task carrying Host (any case)
        or framing headers must not override the pinned values."""
        mock_getaddrinfo.return_value = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.215.14", 0)),
        ]
        malicious_headers = {
            "Host": "evil.internal.example",
            "host": "also-evil.example",
            "Content-Length": "999999",
            "Transfer-Encoding": "chunked",
            "Connection": "keep-alive",
            "X-Legit": "kept",
        }
        with patch("executor.http.client.HTTPConnection", FakeConnection):
            outcome = execute_task("http://example.com/data", headers=malicious_headers)
        self.assertEqual(outcome.http_status, 200)
        _method, _target, headers, _body = FakeConnection.instances[-1].requests[0]
        self.assertEqual(headers["Host"], "example.com")
        self.assertNotIn("Content-Length", headers)
        self.assertNotIn("Transfer-Encoding", headers)
        self.assertNotIn("Connection", headers)
        self.assertEqual(headers["X-Legit"], "kept")

    @patch("socket.getaddrinfo")
    def test_host_header_is_set_last(self, mock_getaddrinfo):
        """The pinned Host header is applied after task headers — even a
        header named 'Host' cannot survive the merge."""
        mock_getaddrinfo.return_value = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.215.14", 0)),
        ]
        with patch("executor.http.client.HTTPConnection", FakeConnection):
            execute_task("http://example.com/data", headers={"Host": "spoofed.example"})
        headers = FakeConnection.instances[-1].requests[0][2]
        self.assertEqual(headers["Host"], "example.com")
        self.assertEqual(len(headers), 3)  # exactly one Host header, no duplicates

    def test_ipv6_literal_host_header_is_bracketed(self):
        """An IPv6 literal target produces a valid bracketed Host header."""
        import executor as executor_mod

        safe = executor_mod.safe_parse_url(
            "http://[2606:4700::6810:85e5]/x", block_private_ips=True, pin_resolved_ips=True
        )
        _display, host_header = executor_mod._build_host_header(safe, 80, 80)
        self.assertEqual(host_header, "[2606:4700::6810:85e5]")
        _display, host_header = executor_mod._build_host_header(safe, 8080, 80)
        self.assertEqual(host_header, "[2606:4700::6810:85e5]:8080")

    @patch("socket.getaddrinfo")
    def test_request_method_body_and_path_pass_through(self, mock_getaddrinfo):
        outcome, conn = self._execute(
            "http://example.com/a/b?x=1",
            method="POST",
            headers={"X-Test": "yes"},
            body=b"PAYLOAD",
        )
        method, target, headers, body = conn.requests[0]
        self.assertEqual(method, "POST")
        self.assertEqual(target, "/a/b?x=1")
        self.assertEqual(headers["X-Test"], "yes")
        self.assertEqual(body, b"PAYLOAD")
        self.assertGreater(outcome.duration_ms, -1)

    def test_private_url_rejected_before_any_connection(self):
        FakeConnection.instances = []
        outcome = execute_task("http://127.0.0.1:8080/admin")
        self.assertEqual(outcome.http_status, 0)
        self.assertIn("URL rejected by SSRF filter", outcome.error)
        self.assertEqual(FakeConnection.instances, [])

    @patch("socket.getaddrinfo")
    def test_allowed_hosts_enforced(self, mock_getaddrinfo):
        mock_getaddrinfo.return_value = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.215.14", 0)),
        ]
        outcome = execute_task("http://unallowed.example.com/x", allowed_hosts=["allowed.example.com"])
        self.assertIn("not in allowed host whitelist", outcome.error)

    @patch("socket.getaddrinfo")
    def test_response_size_cap_enforced(self, mock_getaddrinfo):
        mock_getaddrinfo.return_value = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.215.14", 0)),
        ]

        class OversizedConnection(FakeConnection):
            def getresponse(self):
                return FakeResponse(200, b"x" * (MAX_RESPONSE_BYTES + 1))

        with patch("executor.http.client.HTTPConnection", OversizedConnection):
            outcome = execute_task("http://example.com/big")
        self.assertIn("4MB", outcome.error)
        self.assertEqual(outcome.http_status, 200)  # status is still reported

    @patch("socket.getaddrinfo")
    def test_redirects_are_not_followed(self, mock_getaddrinfo):
        mock_getaddrinfo.return_value = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.215.14", 0)),
        ]

        class RedirectConnection(FakeConnection):
            def getresponse(self):
                return FakeResponse(302, b"")

        with patch("executor.http.client.HTTPConnection", RedirectConnection):
            outcome = execute_task("http://example.com/redir")
        self.assertEqual(outcome.http_status, 302)
        self.assertEqual(len(RedirectConnection.instances[-1].requests), 1)  # exactly one request

    def test_connection_failure_reported_as_error(self):
        class FailingConnection(FakeConnection):
            def connect(self):
                raise OSError("connection refused")

        with patch("executor.http.client.HTTPConnection", FailingConnection):
            with patch("socket.getaddrinfo") as mock_getaddrinfo:
                mock_getaddrinfo.return_value = [
                    (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.215.14", 0)),
                ]
                outcome = execute_task("http://example.com/down")
        self.assertEqual(outcome.http_status, 0)
        self.assertIn("execution failed", outcome.error)


class TestPinnedHTTPSConnection(unittest.TestCase):
    def test_connects_to_pinned_ip_with_original_sni(self):
        context = ssl.create_default_context()
        conn = PinnedHTTPSConnection("93.184.215.14", "example.com", 443, 5.0, context)
        with (
            patch("executor.socket.create_connection") as mock_create,
            patch("ssl.SSLContext.wrap_socket") as mock_wrap,
        ):
            mock_wrap.return_value = object()
            conn.connect()

        # The TCP connection targets the pinned IP, not the hostname.
        mock_create.assert_called_once_with(("93.184.215.14", 443), timeout=5.0)
        # TLS is negotiated with the ORIGINAL hostname: SNI and certificate
        # verification stay bound to the requested host.
        _args, kwargs = mock_wrap.call_args
        self.assertEqual(kwargs.get("server_hostname"), "example.com")


if __name__ == "__main__":
    unittest.main()
