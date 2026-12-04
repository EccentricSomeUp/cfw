#!/usr/bin/env bash
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
#
# ABI drift check for the stable public ABI (docs/api-stability.md).
#
# Builds libcfw as a shared library at HEAD and at the most recent
# release tag that is an ancestor of HEAD (excluding HEAD itself), then
# diffs the exported dynamic symbols. The frozen ABI is additive-only:
# every symbol exported by the baseline must still be exported with the
# same symbol type. New symbols are reported but allowed.
#
# Only symbol names and ELF symbol types are compared; struct layout and
# calling-convention drift are source-level concerns covered by review
# and the public-struct rules in docs/api-stability.md.
#
# Usage: scripts/cfw-abi-check.sh [baseline-ref]
#   baseline-ref defaults to the newest v* tag that is an ancestor of
#   HEAD but not HEAD itself (so a freshly tagged release still diffs
#   against the previous release).
#
# Requires: cmake, a C compiler, git, and nm (binutils). Linux-focused;
# on macOS nm -gU is used instead of nm -D.
set -euo pipefail

cd "$(dirname "$0")/.."

usage() {
    echo "usage: $0 [baseline-ref]" >&2
    exit 2
}

baseline="${1:-}"
if [[ $# -gt 1 ]]; then
    usage
fi

if [[ -z "$baseline" ]]; then
    head_commit="$(git rev-parse HEAD)"
    while IFS= read -r tag; do
        tag_commit="$(git rev-parse "${tag}^{commit}")"
        if [[ "$tag_commit" == "$head_commit" ]]; then
            continue
        fi
        if git merge-base --is-ancestor "$tag" HEAD 2>/dev/null; then
            baseline="$tag"
            break
        fi
    done < <(git tag --sort=-v:refname --list 'v*')
    if [[ -z "$baseline" ]]; then
        echo "cfw-abi-check: no release tag ancestor of HEAD found;" >&2
        echo "pass a baseline ref explicitly (e.g. v1.0.0)." >&2
        exit 1
    fi
fi

# Verify the baseline resolves before doing any build work.
git rev-parse --verify --quiet "${baseline}^{commit}" >/dev/null || {
    echo "cfw-abi-check: baseline ref '$baseline' does not resolve" >&2
    exit 1
}

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

src="$work/baseline-src"
mkdir -p "$src"
git archive "$baseline" | tar -x -C "$src"

build_lib() {
    local srcdir="$1" builddir="$2" werror="$3"
    # The baseline is only built to extract its dynamic symbol table;
    # its -Werror gate must not break the check when newer compilers
    # flag warnings the release predates (e.g. GCC's
    # -Wunterminated-string-initialization on the h2 preface literal).
    cmake -S "$srcdir" -B "$builddir" \
        -DCMAKE_BUILD_TYPE=Release \
        -DCFW_BUILD_SHARED=ON \
        -DCFW_BUILD_TESTING=OFF \
        -DCFW_BUILD_EXAMPLES=OFF \
        -DCFW_ENABLE_WERROR="${werror}" \
        >/dev/null
    cmake --build "$builddir" --target cfw --parallel \
        >/dev/null
}

extract_symbols() {
    local so="$1" out="$2"
    # ELF dynamic symbol table: "<addr> <type> <name>". nm -D is GNU
    # binutils; nm -gU is the BSD/macOS equivalent for defined external
    # symbols. Both emit type+name columns we can normalize.
    if nm -D --defined-only "$so" >/dev/null 2>&1; then
        nm -D --defined-only "$so" | awk 'NF >= 3 {print $2, $3}'
    elif nm -gU "$so" >/dev/null 2>&1; then
        nm -gU "$so" | awk 'NF >= 3 {print $2, $3}'
    else
        echo "cfw-abi-check: could not extract symbols from $so" >&2
        return 1
    fi | sort -u >"$out"
}

echo "cfw-abi-check: baseline $baseline"

build_lib "$src" "$work/baseline-build" OFF
build_lib "$PWD" "$work/head-build" ON

baseline_so="$(find "$work/baseline-build" -name 'libcfw.so*' -type f | head -1)"
head_so="$(find "$work/head-build" -name 'libcfw.so*' -type f | head -1)"
if [[ -z "$baseline_so" || -z "$head_so" ]]; then
    echo "cfw-abi-check: libcfw.so not found after build" >&2
    exit 1
fi

extract_symbols "$baseline_so" "$work/baseline.syms"
extract_symbols "$head_so" "$work/head.syms"

# Split into "type name" records; compare per-name type stability and
# name presence.
removed="$(comm -23 \
    <(awk '{print $2}' "$work/baseline.syms" | sort -u) \
    <(awk '{print $2}' "$work/head.syms" | sort -u))"
added="$(comm -13 \
    <(awk '{print $2}' "$work/baseline.syms" | sort -u) \
    <(awk '{print $2}' "$work/head.syms" | sort -u))"

status=0
if [[ -n "$removed" ]]; then
    echo "cfw-abi-check: FAIL - symbols removed or renamed since $baseline:" >&2
    echo "$removed" | sed 's/^/  - /' >&2
    status=1
fi

# Type changes (e.g. function -> object) are ABI breaks even when the
# name survives.
type_changes="$(join -j 2 -o 1.1,2.1,0 \
    <(sort -k2 "$work/baseline.syms") \
    <(sort -k2 "$work/head.syms") \
    | awk '$1 != $2 {print $3 " (" $1 " -> " $2 ")"}')" || true
if [[ -n "$type_changes" ]]; then
    echo "cfw-abi-check: FAIL - symbol type changes since $baseline:" >&2
    echo "$type_changes" | sed 's/^/  - /' >&2
    status=1
fi

if [[ -n "$added" ]]; then
    count="$(echo "$added" | wc -l)"
    echo "cfw-abi-check: $count symbol(s) added since $baseline (allowed)"
fi

if [[ $status -eq 0 ]]; then
    echo "cfw-abi-check: OK - no ABI drift vs $baseline"
fi
exit "$status"
