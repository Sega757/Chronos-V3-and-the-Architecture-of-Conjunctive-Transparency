# Contributing

Thank you for improving Chronos V3. The swarm is security-sensitive software:
please read [docs/security.md](docs/security.md) before touching anything
under `python-worker/server.py` or the TLS configuration.

## Branch and PR process

- Branch from `main` using `feat/<id>-<slug>` / `fix/<id>-<slug>`; squash-merge.
- Direct pushes to `main` are forbidden; every change goes through a PR.
- Every PR must reference the FR/NFR identifiers it implements (traceability,
  specification Appendix A), e.g. `Implements: FR-6, NFR-4`.
- Required CI checks (all must pass):
  1. lint — golangci-lint, gofmt, ruff, proto drift check, gitleaks
  2. unit tests — Go (`-race`) and Python, on Linux and macOS
  3. integration — real PostgreSQL+pgvector
  4. image build + Trivy scan (fail on HIGH/CRITICAL)
  5. govulncheck + pip-audit
  6. coverage gate — 85% of the gated Go packages; Python gate is 85%
- Minimum one approving human review. PRs touching `python-worker/server.py`
  (the SSRF validator) or TLS configuration are labelled `security` and
  **require the owner's personal review** — the SSRF validator's existing
  tests must stay green with unmodified expectations (extensions allowed).

## Working conventions

- **Commits**: conventional commits (`feat:`, `fix(security):`, `perf:`,
  `test:`, `docs:`, `chore:`, `ci:`), as in the existing history.
- **Proto changes**: edit `proto/metacore_a2a.proto`, run `make proto`, commit
  the regenerated stubs — CI verifies they are up to date.
- **Database changes**: add a new numbered migration under
  `go-metacore/migrations/` (never edit an applied one); both `.up.sql` and
  `.down.sql` are required.
- **Security-relevant learnings**: append an entry to `.jules/sentinel.md`
  (vulnerability → mechanism → prevention); performance learnings go to
  `.jules/bolt.md`.
- **Comments**: mark protective code with the CWE class it closes, as in the
  existing code base.

## Development loop

```bash
make up            # full local stack
make test          # unit tests (Go -race + Python coverage gate)
make test-integration   # end-to-end (needs TEST_DB_DSN; compose.test.yml provides a db)
make fuzz          # property-based fuzzing (FUZZ_EXAMPLES=10000 in CI)
make lint
```

## Reporting vulnerabilities

See [SECURITY.md](SECURITY.md) — never open a public issue for a suspected
vulnerability.
