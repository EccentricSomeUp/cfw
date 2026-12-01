#!/usr/bin/env bash
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
#
# Source-based coverage report for the cfw test suite (Clang
# -fprofile-instr-generate + llvm-cov). Configures and builds the
# `coverage` preset, runs the full ctest suite while recording
# .profraw profiles, merges them, and prints a per-file and total
# line/branch/function coverage report for src/cfw plus a JSON export.
#
# Usage: scripts/cfw-coverage.sh [build-dir]
#   build-dir defaults to build/coverage (the coverage preset).
#
# Requires clang/clang++ and the llvm-cov/llvm-profdata tools matching
# the clang major version (llvm-cov, llvm-cov-18, ... are probed).
# Outputs: build/coverage/coverage.profdata, coverage-report.txt,
# coverage.json.
#
# Optional ratchet gates: set CFW_COV_MIN_REGION, CFW_COV_MIN_LINE,
# CFW_COV_MIN_BRANCH, and/or CFW_COV_MIN_FUNCTION (percentages) to
# fail when total coverage drops below the floor, and/or
# CFW_COV_MIN_FILE to a comma-separated list of "file.c:metric:floor"
# entries (metric = region|line|branch|function) for per-module
# floors. Unset = report only.
set -euo pipefail

cd "$(dirname "$0")/.."

build_dir="${1:-build/coverage}"

find_tool() {
    local name="$1"
    if command -v "$name" >/dev/null 2>&1; then
        command -v "$name"
        return 0
    fi
    local v
    for v in 19 18 17 16 15 14; do
        if command -v "${name}-${v}" >/dev/null 2>&1; then
            command -v "${name}-${v}"
            return 0
        fi
    done
    return 1
}

llvm_cov="$(find_tool llvm-cov || true)"
llvm_profdata="$(find_tool llvm-profdata || true)"
if [[ -z "$llvm_cov" || -z "$llvm_profdata" ]]; then
    echo "cfw-coverage: llvm-cov/llvm-profdata not found" >&2
    exit 1
fi

cmake --preset coverage >/dev/null
cmake --build --preset coverage --parallel >/dev/null

prof_dir="$build_dir/profiles"
mkdir -p "$prof_dir"
rm -f "$prof_dir"/*.profraw

echo "cfw-coverage: running ctest under instrumentation"
(
    cd "$build_dir"
    LLVM_PROFILE_FILE="$PWD/profiles/cfw-%p.profraw" \
        ctest --output-on-failure
) || {
    echo "cfw-coverage: test suite failed; coverage report skipped" >&2
    exit 1
}

profdata="$build_dir/coverage.profdata"
"$llvm_profdata" merge -sparse "$prof_dir"/*.profraw -o "$profdata"

# Coverage objects: the test binaries each statically link libcfw, so
# reporting across all of them unions the exercised paths.
mapfile -t objects < <(
    find "$build_dir/tests" -maxdepth 1 -type f -executable \
        -name 'cfw_*' | sort
)
if [[ ${#objects[@]} -eq 0 ]]; then
    echo "cfw-coverage: no test binaries found under $build_dir/tests" >&2
    exit 1
fi

"$llvm_cov" report "${objects[@]}" \
    -instr-profile="$profdata" \
    "$PWD/src" > "$build_dir/coverage-report.txt"
"$llvm_cov" export "${objects[@]}" \
    -instr-profile="$profdata" \
    -format=text "$PWD/src" > "$build_dir/coverage.json"

echo "cfw-coverage: report written to $build_dir/coverage-report.txt"
tail -5 "$build_dir/coverage-report.txt"

# Optional ratchet gate: fail when total coverage drops below the
# floors below. Set via environment; unset means report-only. Values
# are percentages; comparisons are numeric, not string.
min_region="${CFW_COV_MIN_REGION:-}"
min_line="${CFW_COV_MIN_LINE:-}"
min_branch="${CFW_COV_MIN_BRANCH:-}"
min_function="${CFW_COV_MIN_FUNCTION:-}"
if [[ -n "$min_region$min_line$min_branch$min_function" ]]; then
    total="$(awk '$1 == "TOTAL" {print; exit}' \
        "$build_dir/coverage-report.txt")"
    if [[ -z "$total" ]]; then
        echo "cfw-coverage: could not find TOTAL row in report" >&2
        exit 1
    fi
    # Columns: name regions miss % functions miss % lines miss %
    #          branches miss %
    region_pct="$(printf '%s\n' "$total" | awk '{print $4}')"
    line_pct="$(printf '%s\n' "$total" | awk '{print $10}')"
    branch_pct="$(printf '%s\n' "$total" | awk '{print $13}')"
    func_pct="$(printf '%s\n' "$total" | awk '{print $7}')"
    gate_fail=0
    check_floor() {
        local label="$1" actual="$2" floor="$3"
        if [[ -n "$floor" ]]; then
            if awk -v a="$actual" -v f="$floor" \
                'BEGIN { exit !(a + 0 >= f + 0) }'; then
                printf 'cfw-coverage: %-9s %6s%% >= floor %s%%\n' \
                    "$label" "$actual" "$floor"
            else
                printf 'cfw-coverage: %-9s %6s%% BELOW floor %s%%\n' \
                    "$label" "$actual" "$floor" >&2
                gate_fail=1
            fi
        fi
    }
    check_floor region "$region_pct" "$min_region"
    check_floor line "$line_pct" "$min_line"
    check_floor branch "$branch_pct" "$min_branch"
    check_floor function "$func_pct" "$min_function"
    if [[ $gate_fail -ne 0 ]]; then
        echo "cfw-coverage: coverage gate FAILED" >&2
        exit 1
    fi
    echo "cfw-coverage: coverage gate passed"
fi

# Optional per-file floors: CFW_COV_MIN_FILE is a comma-separated list of
# "file.c:metric:floor" entries where metric is region|line|branch|
# function. Use for modules whose coverage must not silently erode even
# while the total stays above the global floor. Files absent from the
# report (e.g. TLS stubs in a non-TLS build) are skipped with a warning.
min_files="${CFW_COV_MIN_FILE:-}"
if [[ -n "$min_files" ]]; then
    # Column map for the llvm-cov report table.
    col_for() {
        case "$1" in
            region)   echo 4 ;;
            function) echo 7 ;;
            line)     echo 10 ;;
            branch)   echo 13 ;;
            *)        echo "" ;;
        esac
    }
    file_gate_fail=0
    IFS=',' read -ra file_entries <<< "$min_files"
    for entry in "${file_entries[@]}"; do
        entry="${entry// /}"
        [[ -z "$entry" ]] && continue
        file="${entry%%:*}"
        rest="${entry#*:}"
        metric="${rest%%:*}"
        floor="${rest##*:}"
        col="$(col_for "$metric")"
        if [[ -z "$col" || "$metric" == "$floor" || -z "$floor" ]]; then
            echo "cfw-coverage: bad CFW_COV_MIN_FILE entry '$entry'" >&2
            file_gate_fail=1
            continue
        fi
        row="$(awk -v f="$file" '$1 == f {print; exit}' \
            "$build_dir/coverage-report.txt")"
        if [[ -z "$row" ]]; then
            echo "cfw-coverage: warning: '$file' not in coverage report; skipped" >&2
            continue
        fi
        actual="$(printf '%s\n' "$row" | awk -v c="$col" '{print $c}')"
        label="$file $metric"
        if awk -v a="$actual" -v f="$floor" \
            'BEGIN { exit !(a + 0 >= f + 0) }'; then
            printf 'cfw-coverage: %-28s %6s%% >= floor %s%%\n' \
                "$label" "$actual" "$floor"
        else
            printf 'cfw-coverage: %-28s %6s%% BELOW floor %s%%\n' \
                "$label" "$actual" "$floor" >&2
            file_gate_fail=1
        fi
    done
    if [[ $file_gate_fail -ne 0 ]]; then
        echo "cfw-coverage: per-file coverage gate FAILED" >&2
        exit 1
    fi
    echo "cfw-coverage: per-file coverage gate passed"
fi
