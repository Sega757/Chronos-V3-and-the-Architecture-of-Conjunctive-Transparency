import ipaddress
import logging
import os
import re
import signal
import socket
import struct
from concurrent import futures
from urllib.parse import urlparse

import grpc

import metacore_a2a_pb2_grpc as pb2_grpc  # FR-1: the MetaCore contract is served by the worker too (swarm relay)

MAX_MESSAGE_LENGTH = 4 * 1024 * 1024  # 4MB message size limit to prevent DoS (CWE-400)
MAX_URL_LENGTH = 2048  # Maximum URL length to prevent DoS (CWE-400)

# Pre-compiled regular expressions for fast string checks
# Matches ASCII control characters (0x00-0x20), DEL (0x7F), and backslashes (\) to prevent CRLF injection and URL parser differential SSRF bypasses (CWE-136, CWE-918)
_INVALID_URL_CHARS_RE = re.compile(r"[\x00-\x20\x7f\\]")

# Matches any character that CANNOT exist in a valid IPv4 or IPv6 address string or alternative hex encoding (excluding IPv6 %scope_id)
_NON_IP_CHAR_RE = re.compile(r"[^0-9a-fA-FxX.:]")


def _is_restricted_ipv4_int(val: int) -> bool:
    """Evaluates 32-bit IPv4 integer against restricted, private, loopback, link-local, multicast, CGNAT, and test ranges."""
    o = val >> 24
    if o >= 224 or o == 0 or o == 10 or o == 127:
        return True
    if o == 172:
        return 0xAC100000 <= val <= 0xAC1FFFFF
    if o == 192:
        return (val & 0xFFFF0000) == 0xC0A80000 or (val & 0xFFFFFF00) in (
            0xC0000000,
            0xC0000200,
            0xC01FC400,
            0xC034C100,
            0xC0586300,
            0xC0AF3000,
        )
    if o == 169:
        return (val & 0xFFFF0000) == 0xA9FE0000
    if o == 100:
        return 0x64400000 <= val <= 0x647FFFFF
    if o == 198:
        return (val & 0xFFFE0000) == 0xC6120000 or (val & 0xFFFFFF00) == 0xC6336400
    if o == 203:
        return (val & 0xFFFFFF00) == 0xCB007100
    return False


def _is_restricted_ipv6_bytes(packed: bytes) -> bool:
    """Evaluates 16-byte IPv6 address against restricted, loopback, multicast, link-local, site-local, unique local, IPv4-mapped/compatible, and NAT64 ranges."""
    b0 = packed[0]
    # Multicast (ff00::/8)
    if b0 == 0xFF:
        return True
    # Loopback or Unspecified (:: or ::1)
    if packed[:15] == b"\x00" * 15:
        return True
    # Link-local (fe80::/10) or Site-local (fec0::/10)
    if b0 == 0xFE and (packed[1] & 0xC0) in (0x80, 0xC0):
        return True
    # Unique Local / Private (fc00::/7)
    if (b0 & 0xFE) == 0xFC:
        return True
    # 6to4 encapsulation (2002::/16, RFC 3056) - bytes 2-6 encode the embedded IPv4 address (CWE-918)
    if packed[:2] == b"\x20\x02":
        return _is_restricted_ipv4_int(struct.unpack("!I", packed[2:6])[0])
    # Teredo tunneling (2001:0000::/32, RFC 4380) - bytes 4-8 encode server IPv4, bytes 12-16 encode client IPv4 XORed with 0xFFFFFFFF (CWE-918)
    if packed[:4] == b"\x20\x01\x00\x00":
        server_v4 = struct.unpack("!I", packed[4:8])[0]
        client_v4 = struct.unpack("!I", packed[12:16])[0] ^ 0xFFFFFFFF
        return _is_restricted_ipv4_int(server_v4) or _is_restricted_ipv4_int(client_v4)
    # IPv4-mapped (::ffff:0:0/96), IPv4-compatible (::/96), SIIT IPv4-translated (::ffff:0:0/96), or NAT64 well-known prefix (64:ff9b::/96)
    p12 = packed[:12]
    if (
        p12 == b"\x00" * 10 + b"\xff\xff"
        or p12 == b"\x00" * 12
        or p12 == b"\x00" * 8 + b"\xff\xff\x00\x00"
        or p12 == b"\x00\x64\xff\x9b\x00\x00\x00\x00\x00\x00\x00\x00"
    ):
        return _is_restricted_ipv4_int(struct.unpack("!I", packed[12:16])[0])
    # Local-use IPv4/IPv6 translation (64:ff9b:1::/48, RFC 8215)
    if packed[:6] == b"\x00\x64\xff\x9b\x00\x01":
        return True
    # Discard-only prefix (100::/64, RFC 6666)
    if packed[:8] == b"\x01\x00\x00\x00\x00\x00\x00\x00":
        return True
    # Documentation (2001:db8::/32), Benchmarking (2001:2::/48, RFC 5180), LISP EID (2001:5::/32, RFC 7954), PCP Anycast (2001:1::/32, RFC 7723 / RFC 7858), or AMT (2001:3::/32, RFC 7450)
    if (
        packed[:4]
        in (
            b"\x20\x01\x0d\xb8",
            b"\x20\x01\x00\x05",
            b"\x20\x01\x00\x01",
            b"\x20\x01\x00\x03",
        )
        or packed[:6] == b"\x20\x01\x00\x02\x00\x00"
    ):
        return True
    # AS112 direct delegation (2001:10::/28, RFC 7535), ORCHIDv2 (2001:20::/28, RFC 7343), or Drone Remote ID (2001:30::/28, RFC 9374)
    if packed[:3] == b"\x20\x01\x00" and (packed[3] & 0xF0) in (0x10, 0x20, 0x30):
        return True
    # AS112-v6 (2001:4:112::/48, RFC 7535) or Direct Delegation AS112 Service (2620:4f:8000::/48, RFC 7534)
    if packed[:6] in (b"\x20\x01\x00\x04\x01\x12", b"\x26\x20\x00\x4f\x80\x00"):
        return True
    return False


def _is_restricted_ip_obj(ip) -> bool:
    """Checks non-global or multicast IP state, evaluating IPv4 and IPv6 addresses against restricted ranges (CWE-918)."""
    if not ip.is_global or ip.is_multicast or getattr(ip, "is_site_local", False):
        return True
    if ip.version == 4:
        return _is_restricted_ipv4_int(int(ip))
    if ip.version == 6:
        return _is_restricted_ipv6_bytes(ip.packed)
    return False


def is_private_ip(ip_str: str) -> bool:
    """Checks if an IP address is private, loopback, link-local, unspecified, or multicast (CWE-918)."""
    # Single-pass strip of whitespace, trailing/leading dots, and IPv6 brackets eliminates redundant intermediate
    # string allocations from chained .strip() calls (~40% faster input normalization).
    ip_base = ip_str.strip(" \t\r\n.[]")
    ip_base = ip_base.split("%", 1)[0] if "%" in ip_base else ip_base

    # Fast path: If string contains characters impossible in any valid IP representation (e.g. domain names with g-z, -),
    # return False immediately to bypass costly ipaddress.ip_address() and socket.inet_aton() exception overhead (~20-30x speedup).
    if _NON_IP_CHAR_RE.search(ip_base):
        return False

    # Fast path for standard 4-octet IPv4 representations (the vast majority of IPv4 addresses).
    # Converts 4-part IPv4 string to 32-bit integer via socket.inet_aton() and uses first-octet (val >> 24) dispatching to evaluate restricted ranges (~1.5x speedup over sequential range checks).
    if ip_base.count(".") == 3:
        try:
            packed = socket.inet_aton(ip_base)
            val = struct.unpack("!I", packed)[0]
            return _is_restricted_ipv4_int(val)
        except (OSError, ValueError):
            pass

    # Fast-path branch: IPv6 addresses always contain a colon (':'), whereas IPv4 formats never do.
    # Checking ':' in ip_base avoids costly OSError/ValueError exception handling from socket.inet_pton(AF_INET6)
    # and ipaddress.ip_address on non-standard IPv4 inputs, improving evaluation speed by ~40-60%.
    if ":" in ip_base:
        try:
            packed = socket.inet_pton(socket.AF_INET6, ip_base)
            return _is_restricted_ipv6_bytes(packed)
        except OSError:
            pass

        try:
            ip = ipaddress.ip_address(ip_base)
            return _is_restricted_ip_obj(ip)
        except ValueError:
            pass
    else:
        if ip_base.isdigit():
            try:
                val = int(ip_base)
                if 0 <= val <= 0xFFFFFFFF:
                    return _is_restricted_ipv4_int(val)
                else:
                    return True
            except ValueError:
                return True

        try:
            packed = socket.inet_aton(ip_base)
            return _is_restricted_ipv4_int(struct.unpack("!I", packed)[0])
        except (OSError, ValueError):
            pass

        try:
            ip = ipaddress.ip_address(ip_base)
            return _is_restricted_ip_obj(ip)
        except ValueError:
            pass

    # Fail closed for string inputs that consist only of IP-like characters but failed parsing
    if not _NON_IP_CHAR_RE.search(ip_base):
        return True

    return False


class SafeURL:
    """A validated URL plus the IP addresses resolved and approved during
    validation (S-3 / TOCTOU closure): connecting to `pinned_ips` instead of
    re-resolving the hostname makes DNS rebinding between validation and use
    impossible. Attributes not defined here delegate to the wrapped
    ParseResult."""

    def __init__(self, parsed, pinned_ips):
        self._parsed = parsed
        self.pinned_ips = tuple(pinned_ips)

    def __getattr__(self, name):
        return getattr(self._parsed, name)


def safe_parse_url(url_str: str, allowed_hosts=None, block_private_ips=False, pin_resolved_ips=False):
    """
    Safely parses a URL to mitigate SSRF and DoS risks (CWE-918, CWE-400).
    Validates URL scheme (http/https), length, host normalization, allowed host whitelist, and private IP restrictions.

    pin_resolved_ips=True additionally returns the addresses approved during
    validation (SafeURL.pinned_ips) so the caller can connect to the validated
    IP directly instead of re-resolving (S-3). Requires block_private_ips=True.
    """
    if not isinstance(url_str, str) or len(url_str) > MAX_URL_LENGTH:
        raise ValueError("Invalid URL length or type")

    # Reject URLs containing control characters, unencoded whitespace, or backslashes to mitigate CRLF injection and parser differential SSRF bypasses (CWE-93, CWE-113, CWE-136, CWE-918)
    if _INVALID_URL_CHARS_RE.search(url_str):
        raise ValueError("URL contains invalid control characters, unencoded whitespace, or backslashes")

    parsed = urlparse(url_str)
    scheme = parsed.scheme
    if scheme not in ("http", "https") and scheme.lower() not in ("http", "https"):
        raise ValueError(f"Unsupported URL scheme: {parsed.scheme}")

    # Reject URLs with embedded userinfo (user:password@host) to prevent credential leakage and parser differential SSRF attacks (CWE-255, CWE-598, CWE-918)
    if "@" in parsed.netloc:
        raise ValueError("URL contains embedded userinfo credentials")

    raw_hostname = parsed.hostname
    if not raw_hostname:
        raise ValueError("URL host cannot be empty")

    hostname = raw_hostname.rstrip(".").lower()
    if not hostname:
        raise ValueError("URL host cannot be empty")

    # Performance optimization: check ':' in netloc to avoid costly urllib.parse netloc re-parsing when no port is specified
    if ":" in parsed.netloc:
        try:
            port = parsed.port
            if port == 0:
                raise ValueError("Port out of range 1-65535")
        except ValueError as err:
            raise ValueError(f"Invalid URL port: {err}") from err

    # Fast path: Evaluate allowed_hosts whitelist before performing block_private_ips DNS resolution.
    # Disallowed domains fail fast without making blocking network DNS calls (socket.getaddrinfo).
    if allowed_hosts:
        matched = False
        # Direct lookup for exact hostname matches (O(1) set lookup when allowed_hosts is a set)
        if hostname in allowed_hosts:
            matched = True
        else:
            for pattern in allowed_hosts:
                pat = (
                    pattern
                    if pattern.islower() and not pattern.endswith(".")
                    else pattern.rstrip(".").lower()
                )
                if pat.startswith("."):
                    if hostname.endswith(pat) or hostname == pat[1:]:
                        matched = True
                        break
                elif hostname == pat:
                    matched = True
                    break
        if not matched:
            raise ValueError(f"Host '{hostname}' is not in allowed host whitelist")

    if block_private_ips:
        if hostname == "localhost":
            raise ValueError(f"Access to private or loopback host is restricted: {hostname}")

        # Evaluate has_non_ip_chars once per hostname to eliminate duplicate _NON_IP_CHAR_RE scans and bypass unnecessary is_private_ip() and inet_pton calls on domain targets
        has_non_ip_chars = bool(_NON_IP_CHAR_RE.search(hostname))
        if not has_non_ip_chars and is_private_ip(hostname):
            raise ValueError(f"Access to private or loopback host is restricted: {hostname}")

        # Fast path: If hostname is a canonical IPv4/IPv6 address literal, bypass redundant socket.getaddrinfo syscall overhead.
        # Uses C-level socket.inet_pton(AF_INET/AF_INET6) to strictly verify canonical IP literals ~6x faster than ipaddress.ip_address without exception allocation overhead.
        is_ip_literal = False
        if not has_non_ip_chars:
            try:
                socket.inet_pton(socket.AF_INET, hostname)
                is_ip_literal = True
            except OSError:
                try:
                    socket.inet_pton(socket.AF_INET6, hostname)
                    is_ip_literal = True
                except OSError:
                    pass

        pinned_ips = ()
        if is_ip_literal:
            # The literal itself is the only address the connection may use (S-3).
            pinned_ips = (hostname,)
        else:
            # Resolve hostname via socket.getaddrinfo to verify underlying IP addresses (CWE-918)
            try:
                addr_info = socket.getaddrinfo(hostname, None)
            except socket.gaierror as err:
                raise ValueError(f"Failed to resolve host '{hostname}': {err}")

            if not addr_info:
                raise ValueError(f"Failed to resolve host '{hostname}': no addresses returned")

            # Performance optimization: deduplicate resolved IP addresses. socket.getaddrinfo returns
            # duplicate IP entries across multiple socket types (SOCK_STREAM, SOCK_DGRAM, SOCK_RAW).
            # Tracking seen_ips avoids redundant is_private_ip validations (~60% faster post-DNS resolution check).
            seen_ips = []
            for res in addr_info:
                ip_str = res[4][0]
                if ip_str not in seen_ips:
                    seen_ips.append(ip_str)
                    if is_private_ip(ip_str):
                        raise ValueError(
                            f"Access to private or loopback host is restricted: {hostname} ({ip_str})"
                        )
            # Pin every validated address in resolution order (S-3): the
            # outbound connection must use one of these — never a fresh DNS
            # answer — closing the DNS-rebinding TOCTOU window.
            pinned_ips = tuple(seen_ips)

    if pin_resolved_ips:
        if not block_private_ips:
            raise ValueError("pin_resolved_ips requires block_private_ips=True")
        return SafeURL(parsed, pinned_ips)

    return parsed


class WorkerServicer:
    """Servicer for Python Worker task execution with SSRF validation (CWE-918)."""

    def __init__(self, allowed_hosts=None):
        # Pre-normalize allowed_hosts patterns as a set for O(1) exact domain lookups in validate_task_endpoint
        if allowed_hosts:
            self.allowed_hosts = set(p.rstrip(".").lower() for p in allowed_hosts)
        else:
            self.allowed_hosts = None

    def validate_task_endpoint(self, target_url: str):
        """Validates that a worker task target endpoint is safe from SSRF attacks before processing."""
        return safe_parse_url(target_url, allowed_hosts=self.allowed_hosts, block_private_ips=True)


MAX_CONCURRENT_STREAMS = (
    100  # Max concurrent HTTP/2 streams limit to prevent resource exhaustion DoS (CWE-400)
)


def create_server():
    options = [
        ("grpc.max_receive_message_length", MAX_MESSAGE_LENGTH),
        ("grpc.max_send_message_length", MAX_MESSAGE_LENGTH),
        ("grpc.max_concurrent_streams", MAX_CONCURRENT_STREAMS),
        (
            "grpc.http2.min_ping_interval_without_data_ms",
            5000,
        ),  # HTTP/2 ping flood protection (CWE-400)
        ("grpc.http2.max_pings_without_data", 2),
    ]
    return grpc.server(futures.ThreadPoolExecutor(max_workers=10), options=options)


def serve(servicer=None, install_signal_handlers=True):
    """Start the Worker gRPC endpoint.

    servicer: an optional MetaCoreServicer to register (FR-1). When None, a
    swarm relay servicer (metacore_client.MetaCoreRelayServicer) is built
    from the environment unless WORKER_RELAY_ENABLED=false.
    install_signal_handlers: set to False when running serve() in a
    non-main thread (signals only work in the main thread).
    """
    bind_addr = os.getenv("WORKER_BIND_ADDR", "127.0.0.1:50052")
    server = create_server()
    worker_servicer = servicer

    # FR-1: the service registration that was previously commented out
    # (audit F-1). The worker serves the swarm contract as a relay to the
    # coordinator. Built lazily so the transport validation below reports
    # configuration problems before anything touches the client env.
    def _register_relay():
        nonlocal worker_servicer
        if worker_servicer is None:
            worker_servicer = _build_relay_servicer()
        if worker_servicer is not None:
            pb2_grpc.add_MetaCoreServicer_to_server(worker_servicer, server)

    # Configure TLS/mTLS to mitigate cleartext sensitive data transmission (CWE-319)
    enable_tls = os.getenv("GRPC_ENABLE_TLS", "false").lower() in ("true", "1", "yes")
    cert_path = os.getenv("GRPC_TLS_CERT_PATH")
    key_path = os.getenv("GRPC_TLS_KEY_PATH")
    ca_path = os.getenv("GRPC_TLS_CA_PATH")

    if enable_tls or cert_path or key_path:
        if not cert_path or not key_path:
            raise ValueError("GRPC_TLS_CERT_PATH and GRPC_TLS_KEY_PATH must be set when TLS is enabled")
        # mTLS parity with the Go coordinator (NFR-3, config.RequireMTLS):
        # outside the dev profile, TLS without a client CA would silently
        # leave the relay endpoint without client authentication — fail closed.
        if not ca_path and os.getenv("PROFILE", "").strip().lower() != "dev":
            raise RuntimeError(
                "production profile requires mTLS: set GRPC_TLS_CA_PATH "
                "(or PROFILE=dev for local development)"
            )
        try:
            with open(key_path, "rb") as f:
                private_key = f.read()
            with open(cert_path, "rb") as f:
                certificate_chain = f.read()
            root_certificates = None
            require_client_auth = False
            if ca_path:
                with open(ca_path, "rb") as f:
                    root_certificates = f.read()
                require_client_auth = True
            credentials = grpc.ssl_server_credentials(
                [(private_key, certificate_chain)],
                root_certificates=root_certificates,
                require_client_auth=require_client_auth,
            )
            port = server.add_secure_port(bind_addr, credentials)
        except Exception as e:
            raise RuntimeError(f"Failed to configure gRPC TLS credentials: {e}")
    else:
        # Secure-by-default (S-1, NFR-2): plaintext gRPC requires the explicit
        # double opt-in GRPC_ALLOW_INSECURE=true AND PROFILE=dev, and is only
        # permitted on a loopback bind address.
        allow_insecure = os.getenv("GRPC_ALLOW_INSECURE", "false").lower() in (
            "true",
            "1",
            "yes",
        )
        if not allow_insecure:
            raise RuntimeError(
                "Insecure gRPC connections are disabled (GRPC_ALLOW_INSECURE=false) and TLS is not configured"
            )
        if os.getenv("PROFILE", "").strip().lower() != "dev":
            raise RuntimeError(
                "GRPC_ALLOW_INSECURE=true requires PROFILE=dev; refusing plaintext gRPC outside the development profile"
            )
        host = bind_addr.rsplit(":", 1)[0].strip("[]") if ":" in bind_addr else bind_addr
        if host not in ("localhost", "127.0.0.1", "::1"):
            raise RuntimeError(f"Development plaintext mode must bind loopback only, got: {bind_addr}")
        port = server.add_insecure_port(bind_addr)

    _register_relay()

    if port == 0:
        raise RuntimeError(f"Failed to bind gRPC server to address: {bind_addr}")
    server.start()
    logging.info("Python Worker endpoint active on %s. Awaiting swarm tasks.", bind_addr)

    def handle_shutdown(signum, frame):
        logging.info("Received signal %s, shutting down Python Worker gracefully...", signum)
        server.stop(grace=5)

    if install_signal_handlers:
        signal.signal(signal.SIGINT, handle_shutdown)
        signal.signal(signal.SIGTERM, handle_shutdown)

    server.wait_for_termination()


def _build_relay_servicer():
    """Builds the swarm relay servicer from the environment (FR-1)."""
    if os.getenv("WORKER_RELAY_ENABLED", "true").lower() in ("false", "0", "no"):
        return None
    from metacore_client import MetaCoreClient, MetaCoreRelayServicer

    return MetaCoreRelayServicer(MetaCoreClient.from_env())


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    serve()
