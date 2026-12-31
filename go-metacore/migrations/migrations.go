// Package migrations embeds the golang-migrate SQL files (FR-10, FR-11).
// The embedded FS replaces the static sql/postgres_schema.sql artifact: a
// single source of truth, applied idempotently at startup or via
// `make migrate` / `-migrate-only`.
package migrations

import "embed"

//go:embed *.sql
var FS embed.FS
