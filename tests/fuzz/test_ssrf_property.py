"""Property-based fuzzing of the SSRF validator (NFR-20).

Invariants (spec NFR-20):
  1. is_private_ip never raises for any input string;
  2. it fails CLOSED for IP-like strings (only IP characters but unparseable);
  3. safe_parse_url accepts only http/https;
  4. with block_private_ips=True every accepted domain URL resolves
     exclusively to global addresses — and those addresses are exactly what
     the executor pins (S-3);
  5. private/loopback literals are always rejected.

Run count: FUZZ_EXAMPLES env (default 300 locally, 10000 in CI).
"""

import os
import socket
import string

from hypothesis import given, settings, strategies as st

from server import is_private_ip, safe_parse_url

FUZZ_EXAMPLES = int(os.getenv("FUZZ_EXAMPLES", "300"))

ip_like = st.text(alphabet=string.digits + "abcdefABCDEFxX.:", min_size=1, max_size=45)
any_text = st.text(max_size=64)
hosts = st.sampled_from([
    "example.com", "localhost", "127.0.0.1", "10.0.0.1", "8.8.8.8",
    "0x7f000001", "2130706433", "127.1", "::1", "[::1]", "::ffff:127.0.0.1",
    "64:ff9b::8.8.8.8", "192.168.1.1", "172.16.0.1", "169.254.169.254",
    "fe80::1%eth0", "not-an-ip.example.org",
])
schemes = st.sampled_from(["http", "https", "HTTP", "HTTPS", "ftp", "file", "gopher", ""])
paths = st.sampled_from(["", "/", "/api", "/a?b=1#c", "/x%20y"])


@settings(max_examples=FUZZ_EXAMPLES, deadline=None)
@given(any_text)
def test_is_private_ip_never_crashes(text):
    result = is_private_ip(text)
    assert isinstance(result, bool)


@settings(max_examples=FUZZ_EXAMPLES, deadline=None)
@given(ip_like)
def test_is_private_ip_fails_closed_for_ip_like_strings(text):
    """Fail-closed: a string built purely from IP characters may only be
    declared NOT private when it actually parses as an address in one of the
    accepted representations (canonical v4/v6 or inet_aton's alternative
    encodings). Unparseable IP-like strings must always be restricted."""
    if not is_private_ip(text):
        assert _parses_as_address(text), \
            f"{text!r} is unparseable but was declared non-private"


def _parses_as_address(text):
    stripped = text.strip(" \t\r\n.[]").split("%", 1)[0]
    for family in (socket.AF_INET, socket.AF_INET6):
        try:
            socket.inet_pton(family, stripped)
            return True
        except OSError:
            continue
    try:
        socket.inet_aton(stripped)
        return True
    except OSError:
        return False


@settings(max_examples=FUZZ_EXAMPLES, deadline=None)
@given(schemes, hosts, paths)
def test_safe_parse_url_scheme_policy(scheme, host, path):
    url = f"{scheme}://{host}{path}"
    try:
        safe_parse_url(url)
    except ValueError:
        return  # rejected is always acceptable
    # If accepted, the scheme must be http/https — no parser differentials.
    assert scheme.lower() in ("http", "https")


@settings(max_examples=FUZZ_EXAMPLES, deadline=None)
@given(hosts, paths)
def test_private_literals_always_rejected(host, path):
    private_hosts = ("localhost", "127.0.0.1", "10.0.0.1", "192.168.1.1",
                     "169.254.169.254", "0x7f000001", "2130706433", "127.1",
                     "::1", "::ffff:127.0.0.1", "64:ff9b::8.8.8.8")
    if host not in private_hosts:
        return
    try:
        safe_parse_url(f"https://{host}{path}", block_private_ips=True)
    except ValueError:
        return
    raise AssertionError(f"private host {host!r} must always be rejected")


@settings(max_examples=FUZZ_EXAMPLES, deadline=None)
@given(st.sampled_from(["a.example", "rebind.example", "multi.example"]),
       paths)
def test_pinning_covers_only_global_addresses(monkeypatch_host, path):
    """Accepted URLs pin exactly the validated global addresses (S-3)."""
    import unittest.mock as mock

    public = "93.184.215.14"
    with mock.patch("socket.getaddrinfo") as mock_getaddrinfo:
        mock_getaddrinfo.return_value = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", (public, 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("104.20.23.154", 0)),
        ]
        try:
            safe = safe_parse_url(f"https://{monkeypatch_host}{path}",
                                  block_private_ips=True, pin_resolved_ips=True)
        except ValueError:
            return
    assert set(safe.pinned_ips) == {public, "104.20.23.154"}
    for ip in safe.pinned_ips:
        assert not is_private_ip(ip), f"pinned address {ip} must be global"


@settings(max_examples=FUZZ_EXAMPLES, deadline=None)
@given(any_text)
def test_safe_parse_url_never_crashes(text):
    try:
        safe_parse_url(text)
    except (ValueError, TypeError):
        pass
