#!/usr/bin/env bash
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
#
# Flake check for cfw (docs/testing-roadmap.md, "Flake management").
# Re-runs the test binaries `runs` times and tallies per-test
# failures, so intermittent failures surface as a per-test pass rate
# instead of a single green/red ctest run. Any test that fails at
# least once is listed with its failure count; the job fails so the
# flake is visible, and the report artifact gives the trend data.
#
# Usage: scripts/cfw-flake-check.sh [build-dir] [runs] [binary ...]
#   build-dir  preset build dir (default build/debug)
#   runs       repetitions per binary (default 10)
#   binary     test binary names under <build-dir>/tests
#              (default: cfw_unit_tests cfw_security_tests
#               cfw_integration_tests)
#
# Env overrides:
#   CFW_FLAKE_FILTER  extra --filter argument passed to every binary
#   CFW_FLAKE_REPORT  report output path (default build/flake-report.txt)
set -euo pipefail

cd "$(dirname "$0")/.."

build_dir="${1:-build/debug}"
runs="${2:-10}"
shift $(( $# >= 2 ? 2 : $# ))
binaries=("$@")
if [[ ${#binaries[@]} -eq 0 ]]; then
    binaries=(cfw_unit_tests cfw_security_tests cfw_integration_tests)
fi

report="${CFW_FLAKE_REPORT:-build/flake-report.txt}"
mkdir -p "$(dirname "$report")"
: > "$report"

declare -A fails=()
total_tests=0

for bin in "${binaries[@]}"; do
    binpath="$build_dir/tests/$bin"
    if [[ ! -x "$binpath" ]]; then
        echo "cfw-flake: skipping missing binary $binpath" >&2
        continue
    fi
    echo "cfw-flake: $bin x$runs"
    for ((i = 1; i <= runs; i++)); do
        out="$("$binpath" ${CFW_FLAKE_FILTER:+--filter "$CFW_FLAKE_FILTER"} 2>&1 || true)"
        # Count executed tests from the summary line.
        n=$(printf '%s\n' "$out" | sed -n 's/^summary: \([0-9]*\) executed.*/\1/p' | tail -1)
        total_tests=$((total_tests + ${n:-0}))
        while IFS= read -r line; do
            case "$line" in
                FAIL\ *)
                    name="${line#FAIL }"
                    fails["$bin/$name"]=$(( ${fails["$bin/$name"]:-0} + 1 ))
                    ;;
            esac
        done <<< "$out"
    done
done

{
    echo "cfw flake report"
    echo "build_dir: $build_dir"
    echo "runs_per_binary: $runs"
    echo "binaries: ${binaries[*]}"
    echo "test_executions: $total_tests"
    echo "flaky_tests: ${#fails[@]}"
    if [[ ${#fails[@]} -gt 0 ]]; then
        for key in "${!fails[@]}"; do
            printf '%s failures=%d/%d\n' "$key" "${fails[$key]}" "$runs"
        done | sort
    fi
} | tee "$report"

if [[ ${#fails[@]} -gt 0 ]]; then
    echo "cfw-flake: FAIL - ${#fails[@]} test(s) flaked; see $report" >&2
    exit 1
fi
echo "cfw-flake: OK - $total_tests executions, no flakes"
