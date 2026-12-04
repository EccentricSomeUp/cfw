#!/bin/sh
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
#
# Runs the fuzz targets with their grammar dictionaries.
#
# Usage:
#   cmake --preset fuzz && cmake --build --preset fuzz
#   tests/fuzz/run.sh [build-dir] [seconds-per-target]
#
# Defaults: build dir build/fuzz, 60 seconds per target. Dictionaries
# live in tests/fuzz/dicts/ and are passed to libFuzzer via -dict= when
# the targets were built with Clang (-fsanitize=fuzzer). On other
# toolchains the targets are standalone corpus-replay drivers
# (fuzz_driver.c): dictionaries do not apply, so the script replays
# the shared seed corpus instead. Rebuild with CC=clang to enable
# libFuzzer mode.
#
# Crash artifacts land in build/fuzz-artifacts/; minimize and add
# them to tests/fuzz/corpus/ as regression seeds (see README.md).

set -eu

cd "$(dirname "$0")/../.."

BUILD_DIR="${1:-build/fuzz}"
SECONDS_PER_TARGET="${2:-60}"
CORPUS_DIR="tests/fuzz/corpus"
DICT_DIR="tests/fuzz/dicts"

# Detect libFuzzer vs the standalone driver once, using the first
# built target. libFuzzer prints its flag help for -help=1; the
# driver reports the flag as an unopenable file instead.
first_bin=""
for target in http uri query cookie multipart head_reader ws_proto crypto http1_conn http1_seq http2_seq ws_client ws_server http_client static compress; do
    if [ -x "$BUILD_DIR/tests/cfw_fuzz_$target" ]; then
        first_bin="$BUILD_DIR/tests/cfw_fuzz_$target"
        break
    fi
done
if [ -z "$first_bin" ]; then
    echo "no fuzz targets found under $BUILD_DIR (run: cmake --preset fuzz && cmake --build --preset fuzz)" >&2
    exit 1
fi

if "$first_bin" -help=1 2>&1 | grep -q -- "-runs="; then
    libfuzzer=1
else
    libfuzzer=0
fi

mkdir -p build/fuzz-artifacts

for target in http uri query cookie multipart head_reader ws_proto crypto http1_conn http1_seq http2_seq ws_client ws_server http_client static compress; do
    bin="$BUILD_DIR/tests/cfw_fuzz_$target"
    if [ ! -x "$bin" ]; then
        echo "skip $target (not built: $bin)" >&2
        continue
    fi
    if [ "$libfuzzer" -eq 0 ]; then
        echo "=== cfw_fuzz_$target (driver: corpus replay) ==="
        "$bin" "$CORPUS_DIR" || true
        continue
    fi
    dict=""
    case "$target" in
        http|http1_conn|http1_seq|http_client|head_reader) dict="$DICT_DIR/http.dict" ;;
        http2_seq) dict="$DICT_DIR/h2.dict" ;;
        ws_proto|ws_client|ws_server) dict="$DICT_DIR/ws.dict" ;;
        uri|query) dict="$DICT_DIR/uri.dict" ;;
        cookie) dict="$DICT_DIR/cookie.dict" ;;
        multipart) dict="$DICT_DIR/multipart.dict" ;;
        static) dict="$DICT_DIR/static.dict" ;;
    esac
    args="-max_total_time=$SECONDS_PER_TARGET -artifact_prefix=$PWD/build/fuzz-artifacts/ -print_final_stats=1"
    if [ -n "$dict" ]; then
        args="$args -dict=$dict"
    fi
    echo "=== cfw_fuzz_$target (dict: ${dict:-none}) ==="
    "$bin" "$CORPUS_DIR" $args || true
done
