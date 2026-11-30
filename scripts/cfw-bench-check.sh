#!/usr/bin/env bash
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
#
# Performance-budget check for cfw_bench (docs/testing-roadmap.md,
# "Performance-budget tests").
#
# Runs the loopback keep-alive benchmark and fails when req/s drops
# below a floor. This is a catastrophe tripwire, not a benchmark:
# absolute throughput is machine-dependent, so the default floor is set
# far below typical hardware (~1/3 of a modest dev box) and exists to
# catch order-of-magnitude regressions (accidental O(n^2), lock
# convoys, per-request allocation storms). Calibrate per environment
# with CFW_BENCH_MIN_RPS.
#
# Usage: scripts/cfw-bench-check.sh [bench-binary]
#   bench-binary defaults to build/release/tests/cfw_bench; pass any
#   built cfw_bench (e.g. a release or bench-rel-iouring build) to
#   check a specific configuration.
#
# Environment:
#   CFW_BENCH_MIN_RPS    req/s floor (default 8000)
#   CFW_BENCH_REQUESTS   measured exchanges per client (default 20000)
#   CFW_BENCH_WARMUP     unmeasured exchanges per client (default 1000)
#   CFW_BENCH_WORKERS    server/client threads (default 1)
set -euo pipefail

cd "$(dirname "$0")/.."

bench="${1:-build/release/tests/cfw_bench}"
min_rps="${CFW_BENCH_MIN_RPS:-8000}"
requests="${CFW_BENCH_REQUESTS:-20000}"
warmup="${CFW_BENCH_WARMUP:-1000}"
workers="${CFW_BENCH_WORKERS:-1}"

if [[ ! -x "$bench" ]]; then
    echo "cfw-bench-check: bench binary not found or not executable:" >&2
    echo "  $bench" >&2
    echo "build the release preset first: cmake --preset release && \\" >&2
    echo "  cmake --build --preset release --target cfw_bench" >&2
    exit 2
fi

echo "cfw-bench-check: running $bench ($requests reqs, $workers worker(s))"
out="$("$bench" "$requests" "$warmup" "$workers")"
echo "$out"

rps="$(printf '%s\n' "$out" | awk '/^req\/s:/ {print $2; exit}')"
if [[ -z "$rps" ]]; then
    echo "cfw-bench-check: could not parse req/s from bench output" >&2
    exit 1
fi

# Integer floor comparison via awk (rps may be fractional in theory).
if awk -v rps="$rps" -v min="$min_rps" 'BEGIN { exit !(rps >= min) }'; then
    echo "cfw-bench-check: OK - ${rps} req/s >= floor ${min_rps} req/s"
    exit 0
fi

echo "cfw-bench-check: FAIL - ${rps} req/s below floor ${min_rps} req/s" >&2
echo "if this hardware is legitimately slower, raise CFW_BENCH_MIN_RPS" \
    "is wrong — lower it via CFW_BENCH_MIN_RPS only after confirming" \
    "the drop is environmental, not a regression" >&2
exit 1
