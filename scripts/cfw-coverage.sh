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
