#!/bin/sh
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
#
# Differential oracle: diff cfw_analyze findings against GCC's
# -fanalyzer over the same sources (docs/tools-roadmap.md item 9).
#
# Intersections are high-confidence bugs both tools agree on;
# gcc-only findings reveal where the hand-rolled analyzer is weak
# (usually interprocedural lifetime through callbacks); cfw_analyze-
# only findings are candidates for new rules or triage.
#
# Advisory only — slow (a full -fanalyzer pass takes minutes) and not
# wired into CI. Usage:
#   scripts/cfw-analyze-compare.sh [build-dir]
# build-dir defaults to build/debug and supplies the generated
# cfw_config.h include path; configure that preset first.

set -eu

cd "$(dirname "$0")/.."

BUILD="${1:-build/debug}"
INC="-Iinclude -I${BUILD}/include -Isrc"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# 1. GCC -fanalyzer over every src/cfw translation unit.
ls src/cfw/*.c | xargs -P "$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 4)" \
    -I{} sh -c 'gcc -fanalyzer -O1 -std=c11 '"$INC"' -c "{}" -o /dev/null \
        2>&1 | grep "warning:" | sed -n "s|^\([^:]*\):\([0-9]*\):[0-9]*: warning:.*|\1:\2|p"' \
    | sort -u > "$WORK/gcc.txt"

# 2. cfw_analyze findings (raw — the baseline would hide exactly the
#    historical noise this comparison wants to see).
env PYTHONPATH=tools/analyzer python3 -m cfw_analyze \
    --include-generated --json src/cfw include/cfw \
    | python3 -c "
import json, sys
d = json.load(sys.stdin)
for f in d['findings']:
    print(f['file'] + ':' + str(f['line']))
" | sort -u > "$WORK/cfw.txt"

# 3. Diff.
GCC_N=$(wc -l < "$WORK/gcc.txt" | tr -d " ")
CFW_N=$(wc -l < "$WORK/cfw.txt" | tr -d " ")
BOTH=$(comm -12 "$WORK/gcc.txt" "$WORK/cfw.txt")
BOTH_N=$(printf "%s" "$BOTH" | grep -c . || true)

echo "gcc -fanalyzer findings: $GCC_N"
echo "cfw_analyze findings:     $CFW_N"
echo "intersection:             $BOTH_N"

if [ "$BOTH_N" -gt 0 ]; then
    echo "--- both tools flag ---"
    printf "%s\n" "$BOTH"
fi

echo "--- gcc-only (cfw_analyze blind spots) ---"
comm -23 "$WORK/gcc.txt" "$WORK/cfw.txt"

echo "--- cfw_analyze-only ---"
comm -13 "$WORK/gcc.txt" "$WORK/cfw.txt"
