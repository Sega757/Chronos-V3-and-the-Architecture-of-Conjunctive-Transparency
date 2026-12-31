#!/usr/bin/env bash
# Coverage gate (NFR-26.6): enforces the 85% unit-coverage threshold per Go
# package. Packages whose logic requires a live PostgreSQL instance are
# excluded from the UNIT gate — they are covered by the integration suite
# (tests/integration), which is a separate required CI job.
#
# Usage: scripts/coverage-gate.sh go-metacore/coverage.out
set -euo pipefail

COVERAGE_FILE="${1:-go-metacore/coverage.out}"
THRESHOLD="${COVERAGE_MIN:-85}"
# Packages not gated by unit coverage (see header comment):
#   metacore            — process wiring only (main)
#   internal/store       — SQL layer, integration-tested against real PostgreSQL
#   internal/metacore/pb — generated protobuf code
EXCLUDED=(metacore metacore/internal/store metacore/internal/metacore/pb)

if [[ ! -f "${COVERAGE_FILE}" ]]; then
    echo "coverage gate: coverage profile not found: ${COVERAGE_FILE}" >&2
    exit 1
fi

is_excluded() {
    local pkg="$1" ex
    for ex in "${EXCLUDED[@]}"; do
        [[ "${pkg}" == "${ex}" ]] && return 0
    done
    return 1
}

failed=0
while read -r pkg pct; do
    if is_excluded "${pkg}"; then
        printf "  SKIP  %-42s %6.1f%% (excluded: wiring/generated/integration-covered)\n" "${pkg}" "${pct}"
        continue
    fi
    if awk -v p="${pct}" -v t="${THRESHOLD}" 'BEGIN { exit (p < t) ? 0 : 1 }'; then
        printf "  FAIL  %-42s %6.1f%% < %s%%\n" "${pkg}" "${pct}" "${THRESHOLD}"
        failed=1
    else
        printf "  PASS  %-42s %6.1f%%\n" "${pkg}" "${pct}"
    fi
done < <(awk '
    /^mode:/ { next }
    {
        idx = index($0, ":")
        file = substr($0, 1, idx - 1)
        rest = substr($0, idx + 1)
        split(rest, a, " ")
        stmts = a[2] + 0
        cnt = a[3] + 0
        pkg = file
        sub(/\/[^\/]*\.go$/, "", pkg)
        total[pkg] += stmts
        if (cnt > 0) covered[pkg] += stmts
    }
    END {
        for (p in total) {
            pc = (total[p] > 0) ? covered[p] * 100 / total[p] : 100
            printf "%s %.1f\n", p, pc
        }
    }' "${COVERAGE_FILE}" | sort)

if (( failed )); then
    echo "coverage gate: FAILED (threshold ${THRESHOLD}% per gated package)" >&2
    exit 1
fi
echo "coverage gate: PASSED (threshold ${THRESHOLD}% per gated package)"
