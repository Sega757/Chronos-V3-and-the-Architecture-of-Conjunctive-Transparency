"""Pinned outbound HTTP execution (FR-6, NFR-4 — closes audit S-3/TOCTOU).

A task URL is validated exactly once through the SSRF filter with
``pin_resolved_ips=True``. The outbound connection then targets the
validated IP directly while presenting the ORIGINAL hostname as TLS SNI
(and in the Host header), so the transport can never re-resolve the DNS
name — the classic DNS-rebinding window between validation and use is
closed by construction.

Redirects are deliberately NOT followed automatically: every hop would
require fresh SSRF validation, and a Location header must not become an
open redirect primitive. The 3xx response is reported as the task result.
"""

import dataclasses
import http.client
import socket
import ssl
import time

from server import safe_parse_url

CONNECT_TIMEOUT_S = 5.0  # FR-6: connect budget
DEFAULT_TASK_TIMEOUT_S = 30.0  # FR-6: total budget
MAX_TASK_TIMEOUT_S = 60.0
MAX_RESPONSE_BYTES = 4 * 1024 * 1024  # symmetric with the gRPC limit (FR-6)
USER_AGENT = "chronos-v3-worker/1.0"


@dataclasses.dataclass
class TaskOutcome:
    """Result of one outbound task execution (proto TaskResult fields)."""

    http_status: int = 0
    body: bytes = b""
    error: str = ""
    duration_ms: int = 0


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection to a pinned IP.

    ``server_hostname`` passed to wrap_socket drives BOTH the SNI and the
    certificate verification against the ORIGINAL hostname — the pinned IP
    never leaks into the TLS identity checks.
    """

    def __init__(self, pinned_ip, sni_host, port, timeout, context):
        super().__init__(pinned_ip, port, timeout=timeout, context=context)
        self._sni_host = sni_host

    def connect(self):
        sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self._sni_host)


def execute_task(url, method="GET", headers=None, body=None, timeout_s=0, allowed_hosts=None):
    """Validates and executes one outbound task, always through the pinned IP.

    Never raises: every failure mode is reported as a TaskOutcome with an
    error string (which MetaCore counts as a failed attempt).
    """
    start = time.monotonic()
    outcome = _execute(url, method, headers, body, timeout_s, allowed_hosts, start)
    outcome.duration_ms = int((time.monotonic() - start) * 1000)
    return outcome


# Headers a task may never override: Host pins the HTTP layer to the validated
# hostname (S-3), and the transport-framing headers belong to the executor
# (CWE-113 request smuggling, Host-header spoofing / virtual-host SSRF).
HOP_BY_HOP_AND_FRAMING_HEADERS = frozenset({"host", "content-length", "transfer-encoding", "connection"})


def _build_host_header(safe, port, default_port):
    """Returns (display_host, host_header) for a validated URL.

    RFC 3986 / RFC 7230: an IPv6 literal in a Host header MUST be bracketed.
    """
    display_host = safe.hostname
    if ":" in display_host and not display_host.startswith("["):
        display_host = f"[{display_host}]"
    if port == default_port:
        return display_host, display_host
    return display_host, f"{display_host}:{port}"


def _execute(url, method, headers, body, timeout_s, allowed_hosts, start):
    # 1) Validation + pinning: one DNS resolution, one validation pass (S-3).
    try:
        safe = safe_parse_url(
            url,
            allowed_hosts=allowed_hosts,
            block_private_ips=True,
            pin_resolved_ips=True,
        )
    except ValueError as exc:
        return TaskOutcome(error=f"URL rejected by SSRF filter: {exc}")

    if not safe.pinned_ips:
        return TaskOutcome(error="no validated address to pin")

    timeout = float(timeout_s) if timeout_s else DEFAULT_TASK_TIMEOUT_S
    timeout = max(1.0, min(timeout, MAX_TASK_TIMEOUT_S))
    pinned_ip = safe.pinned_ips[0]

    scheme = safe.scheme.lower()
    default_port = 443 if scheme == "https" else 80
    port = safe.port or default_port
    _display_host, host_header = _build_host_header(safe, port, default_port)
    request_target = safe.path or "/"
    if safe.query:
        request_target += "?" + safe.query

    conn = None
    try:
        if scheme == "https":
            context = ssl.create_default_context()  # system roots + hostname verification
            conn = PinnedHTTPSConnection(pinned_ip, safe.hostname, port, CONNECT_TIMEOUT_S, context)
        else:
            conn = http.client.HTTPConnection(pinned_ip, port, timeout=CONNECT_TIMEOUT_S)

        conn.connect()
        remaining = timeout - (time.monotonic() - start)
        if remaining <= 0:
            return TaskOutcome(error="total task timeout exceeded before request")
        if conn.sock is not None:
            conn.sock.settimeout(remaining)

        merged = {
            "User-Agent": USER_AGENT,
            "Accept-Encoding": "identity",  # keep the 4MB cap meaningful
        }
        if headers:
            merged.update(
                {
                    k: v
                    for k, v in dict(headers).items()
                    if k.strip().lower() not in HOP_BY_HOP_AND_FRAMING_HEADERS
                }
            )
        # Set last and never overridable: the pinned Host header keeps the
        # HTTP layer bound to the validated hostname.
        merged["Host"] = host_header
        conn.request((method or "GET").upper(), request_target, body=body, headers=merged)

        resp = conn.getresponse()
        data = resp.read(MAX_RESPONSE_BYTES + 1)
        if len(data) > MAX_RESPONSE_BYTES:
            return TaskOutcome(
                http_status=resp.status,
                error="response exceeded the 4MB transport limit",
            )
        return TaskOutcome(http_status=resp.status, body=data)
    except (OSError, http.client.HTTPException, ValueError) as exc:
        return TaskOutcome(error=f"execution failed: {exc}")
    finally:
        if conn is not None:
            try:
                conn.close()
            except OSError:
                pass
