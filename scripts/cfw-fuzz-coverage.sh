#!/bin/sh
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
#
# Per-target fuzz coverage report (docs/testing-roadmap.md "Per-target
# coverage reporting"). Replays tests/fuzz/corpus through each libFuzzer
# target with -runs=0 -print_coverage=1 and summarizes which src/cfw
# functions/edges the corpus reaches — the input for writing targeted
# seeds at unreached parser states.
#
# Usage:
#   cmake --preset fuzz && cmake --build --preset fuzz
#   scripts/cfw-fuzz-coverage.sh [build-dir] [target ...]
#
# Defaults: build dir build/fuzz, all targets. Requires Clang-built
# libFuzzer targets (the standalone driver has no -print_coverage).

set -eu

cd "$(dirname "$0")/.."

BUILD_DIR="${1:-build/fuzz}"
shift || true

if [ "$#" -eq 0 ]; then
    set -- http uri query multipart head_reader ws_proto crypto \
           http1_conn http1_seq http2_seq ws_client ws_server http_client static compress cookie
fi

printf '%-14s %8s %8s %7s\n' target funcs edges pct
for target in "$@"; do
    bin="$BUILD_DIR/tests/cfw_fuzz_$target"
    if [ ! -x "$bin" ]; then
        echo "skip $target (not built: $bin)" >&2
        continue
    fi
    out=$("$bin" -runs=0 -print_coverage=1 tests/fuzz/corpus 2>&1 || true)
    # Only src/cfw functions count toward the parser-coverage metric.
    funcs=$(printf '%s\n' "$out" | grep -cE '^(COVERED|UNCOVERED)_FUNC:.*src/cfw/')
    covered=$(printf '%s\n' "$out" | grep -E '^COVERED_FUNC:.*src/cfw/' | wc -l)
    # Edge totals: sum "edges: a/b" over src/cfw funcs.
    edges=$(printf '%s\n' "$out" | grep -oE 'edges: [0-9]+/[0-9]+.*src/cfw/' \
            | awk '{split($2,e,"/"); a+=e[1]; b+=e[2]} END {print a+0 "/" b+0}')
    ea=${edges%/*}; eb=${edges#*/}
    pct=0
    if [ "$eb" -gt 0 ]; then
        pct=$(awk "BEGIN {printf \"%.0f\", 100*$ea/$eb}")
    fi
    printf '%-14s %8s %8s %6s%%\n' "$target" "$covered/$funcs" "$edges" "$pct"
done

if [ "${VERBOSE:-0}" = "1" ]; then
    echo
    echo "== uncovered src/cfw functions per target =="
    for target in "$@"; do
        bin="$BUILD_DIR/tests/cfw_fuzz_$target"
        [ -x "$bin" ] || continue
        echo "--- $target"
        "$bin" -runs=0 -print_coverage=1 tests/fuzz/corpus 2>&1 \
            | grep -E '^UNCOVERED_FUNC:.*src/cfw/' \
            | sed -E 's/.* (cfw_[a-zA-Z0-9_]+) .*src\/cfw\/([a-zA-Z0-9_]+\.c):.*/\2 \1/' \
            | sort -u | head -20
    done
fi
