# Security model

This document describes the threat model, the controls and the CWE classes the
system closes. It extends [SECURITY.md](../SECURITY.md) (reporting policy).

## Trust boundaries

```
external endpoints  ←→  Worker (outbound HTTP, SSRF-validated + IP-pinned)
agents / operators  ←→  MetaCore (gRPC, TLS 1.2+, mTLS in production)
MetaCore            ←→  PostgreSQL (server-side network, TLS per DSN)
```

The worker relay endpoint (the MetaCore contract served on the worker, FR-1)
trusts only the coordinator: every relayed RPC is forwarded to MetaCore over
its own authenticated channel — the worker holds no local swarm state that
could drift or be tampered with.

## Identity and authorization (NFR-3)

| Aspect | Production | Dev profile |
|---|---|---|
| Transport | mTLS mandatory (TLS 1.2+, `RequireAndVerifyClientCert`) | TLS recommended; plaintext requires explicit double opt-in |
| Agent identity | client certificate; CN = agent designation | optional shared API key (`x-metacore-agent-api-key`) |
| Agent binding | `agent_id` payload must resolve to the caller's designation | same, with the API-key fallback |
| Operator | `CN=metacore-ops` (`METACORE_OPERATOR_ID`), required for `EnqueueTask` | any authenticated caller |

Spoofing attempts (`PERMISSION_DENIED`) are audited: structured log entry
(claimed identity, certificate CN, peer address) plus the
`metacore_authz_failures_total` counter.

## Secure-by-default (NFR-2)

`GRPC_ALLOW_INSECURE` defaults to **false** in both services. A plaintext
listener requires `PROFILE=dev` **and** `GRPC_ALLOW_INSECURE=true`, and is
then only permitted on a loopback bind address. Production TLS additionally
requires a CA — there is no "TLS without client verification" production
mode. These rules are enforced at configuration load time and covered by
tests (`tests/integration/test_security.py`, acceptance criterion 9.5).

## SSRF hardening (Worker outbound)

The validator in `python-worker/server.py` — preserved from the original
repository, extended with the pinning mode — covers (with fail-closed
semantics throughout):

- alternative IPv4 encodings: hex `0x7f000001`, octal `0177.0.0.1`, dword
  `2130706433`, shorthand `127.1`;
- IPv6 tunneling: IPv4-mapped (`::ffff:0:0/96`), IPv4-compatible (`::/96`),
  SIIT, NAT64 (`64:ff9b::/96`), local-use translation (`64:ff9b:1::/48`),
  6to4 (`2002::/16` with the embedded IPv4 inspected), Teredo
  (`2001:0::/32` with the XOR-obfuscated client IPv4 de-obfuscated);
- ranges Python's `ipaddress` wrongly considers global: PCP/DoT, AMT,
  benchmarking, LISP, ORCHIDv2, Drone Remote ID, AS112 (v4 and v6), the
  deprecated 6to4 relay anycast;
- URL hygiene: scheme allowlist (http/https), userinfo rejection, control
  characters / backslashes / unencoded whitespace rejection, port range
  checks, length limits, optional domain whitelist (fail-fast before DNS);
- DNS: **all** A/AAAA records validated; DNS failures fail closed.

### IP pinning (TOCTOU closure, audit S-3)

`safe_parse_url(..., pin_resolved_ips=True)` returns the addresses validated
during resolution. The executor connects **directly to the pinned IP** while
presenting the original hostname as TLS SNI (and `Host` header) — the
transport never re-resolves the DNS name, so a rebinding answer between
validation and use cannot redirect the connection. Redirects are not
followed automatically: a `Location` header is returned to the coordinator
as the task result, never followed by the worker.

## CWE coverage

| CWE | Class | Control | Regression tests |
|---|---|---|---|
| CWE-918 | SSRF | validator above + IP pinning | `test_server.py`, `test_executor.py`, fuzz suite |
| CWE-93/113/136 | parser differentials / CRLF | control-char & encoding checks, userinfo rejection | `test_server.py` (original 24 tests) |
| CWE-400 | resource exhaustion | 4 MB messages, 100 streams, keepalive policy, rate limits (FetchTask 10 QPS/agent, SyncMemory 100 RPS), 4 MB response cap | transport tests + service tests |
| CWE-319 | cleartext transmission | TLS 1.2+ mandatory by default, mTLS in production | `server_test.go`, integration tests |
| CWE-598 | credentials in URLs | userinfo in netloc rejected | `test_server.py` |
| CWE-248 | uncaught errors | recovery interceptor (Go) / never-raise executor (Python) | interceptor tests |

## Task queue specifics

- claims are atomic (`UPDATE ... FOR UPDATE SKIP LOCKED`) — a task is never
  executed twice within one attempt round;
- reports are bound to the claimer identity — only the claiming agent can
  report a task's result;
- retry budget: 3 attempts with exponential backoff; a claim without a report
  is re-queued (or failed after the budget) by the background reaper;
- the poll loop is jittered (150–350 ms): a fixed interval phase-locks with
  the 2^n-second backoffs and could let one hot worker starve the queue.

## Secrets

- `.env.example` contains only placeholders; CI runs gitleaks;
- compose mounts certificates read-only from `certs/` (gitignored);
- production certificates come from the operator's own PKI — the generated
  development certificates must never leave a laptop.
