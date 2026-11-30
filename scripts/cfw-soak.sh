#!/usr/bin/env bash
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
#
# Soak check for cfw (docs/testing-roadmap.md, "Soak and regression
# infrastructure"). Runs the sanitizer-instrumented test suite once,
# then drives cfw_bench through sustained keep-alive traffic under
# ASan/UBSan/LSan. LeakSanitizer runs at every process exit, so a
# per-connection or per-request leak that the short ctest runs miss
# surfaces here; sanitizer aborts fail the run immediately.
#
# This is a nightly/manual job, not a per-commit gate: it trades
# minutes of runtime for hours-equivalent allocator coverage.
#
# Usage: scripts/cfw-soak.sh [build-dir] [bench-requests] [rounds]
#   build-dir       preset build dir (default build/sanitizers)
#   bench-requests  measured exchanges per bench round
#                   (default 500000, ~40s/round under ASan)
#   rounds          bench repetitions (default 3)
#
# Env overrides: CFW_SOAK_SKIP_CTEST=1 skips the ctest leg.
set -euo pipefail

cd "$(dirname "$0")/.."

build_dir="${1:-build/sanitizers}"
bench_requests="${2:-500000}"
rounds="${3:-3}"

bench_bin="$build_dir/tests/cfw_bench"
unit_bin="$build_dir/tests/cfw_unit_tests"
integ_bin="$build_dir/tests/cfw_integration_tests"
sec_bin="$build_dir/tests/cfw_security_tests"

if [[ ! -x "$bench_bin" || ! -x "$unit_bin" ]]; then
    echo "cfw-soak: sanitizer build not found under $build_dir" >&2
    echo "run: cmake --preset sanitizers && cmake --build --preset sanitizers" >&2
    exit 2
fi

echo "cfw-soak: build dir $build_dir"

if [[ "${CFW_SOAK_SKIP_CTEST:-0}" != "1" ]]; then
    echo "cfw-soak: running sanitizer ctest suite"
    (cd "$build_dir" && ctest --output-on-failure)
fi

for ((round = 1; round <= rounds; round++)); do
    echo "cfw-soak: bench round $round/$rounds ($bench_requests requests)"
    "$bench_bin" "$bench_requests" 10000 1
done

echo "cfw-soak: OK - $rounds bench rounds + ctest clean under sanitizers"
