#!/bin/sh
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
#
# Change -> test mapping (docs/testing-roadmap.md "Targeted test
# selection"). Given a list of changed files (or the working-tree diff
# when no args are given), prints the narrowest test commands that
# exercise them. Agents and developers run this subset for inner-loop
# verification; CI still runs everything.
#
# Usage:
#   scripts/cfw-test-map.sh [file ...]
#
# Output is shell-ready commands for the debug preset build. Filters
# are substring-matched against "suite/case" names by the unit-test
# harness (--filter), so a filter may cover several suites.

set -eu

if [ "$#" -eq 0 ]; then
    # Working-tree changes: modified, staged, and untracked files.
    set -- $(git status --porcelain | sed 's/^...//' | sed 's/^"//;s/"$//')
fi

if [ "$#" -eq 0 ]; then
    echo "no changed files; nothing to suggest" >&2
    exit 0
fi

unit_filters=""
security=0
integration=0
integration_filters=""
sim=0
fuzz_replay=""
diff_oracle=0
full=0

add_filter() {
    case " $unit_filters " in
        *" $1 "*) ;;
        *) unit_filters="$unit_filters $1" ;;
    esac
}

add_ifilter() {
    case " $integration_filters " in
        *" $1 "*) ;;
        *) integration_filters="$integration_filters $1" ;;
    esac
}

add_fuzz() {
    case " $fuzz_replay " in
        *" $1 "*) ;;
        *) fuzz_replay="$fuzz_replay $1" ;;
    esac
}

for f in "$@"; do
    case "$f" in
        src/cfw/http1.c|src/cfw/http.c|include/cfw/http1*.h|include/cfw/http.h|tests/unit/test_http*.c|tests/security/*)
            add_filter http
            add_filter http1
            security=1
            add_fuzz http http1_conn head_reader
            diff_oracle=1
            add_ifilter chaos
            add_ifilter integration_
            sim=1
            ;;
        src/cfw/http1_conn.c|include/cfw/http1_conn.h|tests/unit/test_http1_conn.c)
            add_filter http1_conn
            add_filter http1
            security=1
            add_fuzz http1_conn
            diff_oracle=1
            add_ifilter chaos
            add_ifilter integration_
            sim=1
            ;;
        src/cfw/http2_app.c|src/cfw/http2_conn.c|src/cfw/http2_frame.c|src/cfw/hpack.c|include/cfw/http2_app.h|include/cfw/http2_conn.h|include/cfw/http2_frame.h|include/cfw/hpack.h|tests/unit/test_http2_app.c|tests/unit/test_http2_conn.c|tests/unit/test_http2_frame.c|tests/unit/test_hpack.c)
            add_filter http2
            add_filter h2
            add_filter hpack
            add_fuzz http1_conn
            add_ifilter chaos
            ;;
        src/cfw/ws*.c|include/cfw/ws*.h|tests/unit/test_ws*.c)
            add_filter ws
            add_fuzz ws_proto ws_client ws_server
            add_ifilter ws_client
            ;;
        src/cfw/server.c|include/cfw/server.h|tests/unit/test_server.c|tests/integration/*)
            add_filter server
            integration=1
            security=1
            ;;
        src/cfw/dispatch.c|src/cfw/route.c|include/cfw/dispatch.h|include/cfw/route.h|tests/unit/test_dispatch.c|tests/unit/test_route.c)
            add_filter dispatch
            add_filter route
            add_ifilter integration_
            ;;
        src/cfw/static.c|include/cfw/static.h|tests/unit/test_static.c)
            add_filter static
            ;;
        src/cfw/tls.c|include/cfw/tls.h|tests/unit/test_tls.c|examples/tls_server.c|examples/mtls_authz.c)
            add_filter tls
            add_ifilter ws_client
            ;;
        src/cfw/net.c|src/cfw/pollset.c|src/cfw/fd.c|include/cfw/net.h|include/cfw/pollset.h|include/cfw/fd.h)
            add_filter net
            add_filter pollset
            add_filter fd
            add_ifilter chaos
            ;;
        src/cfw/thread.c|src/cfw/sync.c|include/cfw/thread.h|include/cfw/sync.h|tests/unit/test_thread.c|tests/unit/test_sync.c)
            add_filter thread
            add_filter sync
            add_ifilter chaos
            ;;
        src/cfw/platform.c|include/cfw/platform.h|tests/unit/test_platform.c)
            add_filter platform
            ;;
        src/cfw/crypto.c|src/cfw/random.c|include/cfw/crypto.h|include/cfw/random.h|tests/unit/test_crypto.c|tests/unit/test_random.c)
            add_filter crypto
            add_filter random
            ;;
        src/cfw/cookie.c|src/cfw/session.c|src/cfw/csrf.c|src/cfw/signed.c|include/cfw/cookie.h|include/cfw/session.h|include/cfw/csrf.h|include/cfw/signed.h)
            add_filter cookie
            add_filter session
            add_filter csrf
            add_filter signed
            ;;
        src/cfw/arena.c|src/cfw/buffer.c|src/cfw/span.c|src/cfw/strview.c|include/cfw/arena.h|include/cfw/buffer.h|include/cfw/span.h|include/cfw/strview.h)
            add_filter arena
            add_filter buffer
            add_filter span
            add_filter strview
            ;;
        src/cfw/http_async.c|src/cfw/http_client.c|src/cfw/http_proxy.c|src/cfw/http2_client*.c|include/cfw/http_async.h|include/cfw/http_client.h|include/cfw/http_proxy.h|include/cfw/http2_client*.h)
            add_filter http_async
            add_filter http_client
            add_filter http_proxy
            add_filter http2_client
            add_filter proxy
            add_ifilter client_
            ;;
        src/cfw/log.c|src/cfw/metrics.c|src/cfw/trace.c|src/cfw/tracer.c|include/cfw/log.h|include/cfw/metrics.h|include/cfw/trace.h|include/cfw/tracer.h)
            add_filter log
            add_filter metrics
            add_filter trace
            ;;
        src/cfw/multipart.c|src/cfw/query.c|src/cfw/uri.c|src/cfw/validate.c|src/cfw/codec.c|include/cfw/multipart.h|include/cfw/query.h|include/cfw/uri.h|include/cfw/validate.h|include/cfw/codec.h)
            add_filter multipart
            add_filter query
            add_filter uri
            add_filter validate
            add_filter codec
            add_fuzz uri query multipart
            ;;
        src/cfw/fs.c|src/cfw/fdpass.c|include/cfw/fs.h|include/cfw/fdpass.h)
            add_filter fs
            add_filter fdpass
            ;;
        src/cfw/time.c|src/cfw/checked_arithmetic.c|include/cfw/time.h|include/cfw/checked_arithmetic.h)
            add_filter time
            add_filter checked
            ;;
        src/cfw/error_response.c|src/cfw/security_headers.c|src/cfw/status.c|include/cfw/error_response.h|include/cfw/security_headers.h|include/cfw/status.h)
            add_filter error_response
            add_filter security_headers
            add_filter status
            ;;
        src/cfw/version.c|include/cfw/version.h)
            add_filter version
            ;;
        src/cfw/config.c|include/cfw/config.h)
            add_filter config
            ;;
        src/cfw/ratelimit.c|include/cfw/ratelimit.h)
            add_filter ratelimit
            ;;
        CMakeLists.txt|CMakePresets.json|tests/CMakeLists.txt|cmake/*|include/cfw/cfw.h|include/cfw/export.h|include/cfw/config.h)
            full=1
            ;;
        tests/sim/*)
            sim=1
            ;;
        tests/*)
            # Test-only changes: run the touched suite's neighbors is
            # overkill; the file itself tells us little, so suggest the
            # unit suite matching its name when possible.
            base=$(basename "$f" .c)
            case "$base" in
                test_*) add_filter "${base#test_}" ;;
            esac
            ;;
        scripts/*|docs/*|.github/*|examples/*)
            : # tooling/docs/examples: covered by build+full suite in CI
            ;;
        *)
            add_filter "${f#src/cfw/}" 
            add_filter "$(basename "$f" .c)"
            ;;
    esac
done

# The analyzer is the fastest memory-safety signal for any src/cfw
# change; suggest it once regardless of which subsystem moved.
analyze=0
for f in "$@"; do
    case "$f" in
        src/cfw/*|include/cfw/*) analyze=1; break ;;
    esac
done

if [ "$full" -eq 1 ]; then
    cat <<'EOF'
build/config change: run the full debug suite
  cmake --preset debug && cmake --build --preset debug
  ctest --preset debug --output-on-failure
EOF
    exit 0
fi

echo "# suggested targeted tests for: $*"
echo

if [ "$analyze" -eq 1 ]; then
    echo "scripts/cfw-analyze.sh"
    echo
fi

if [ -n "$unit_filters" ]; then
    for filt in $unit_filters; do
        echo "./build/debug/tests/cfw_unit_tests --filter $filt"
    done
    echo
fi

if [ "$security" -eq 1 ]; then
    echo "./build/debug/tests/cfw_security_tests"
    echo
fi

if [ "$integration" -eq 1 ]; then
    echo "ctest --test-dir build/debug -R cfw_integration --output-on-failure"
    echo
elif [ -n "$integration_filters" ]; then
    # cfw_integration_tests and cfw_security_tests accept --filter
    # (substring match on the case name); suite prefixes are
    # chaos_*, client_*, integration_*, ws_client_*.
    for filt in $integration_filters; do
        echo "./build/debug/tests/cfw_integration_tests --filter $filt"
    done
    echo
fi

if [ "$sim" -eq 1 ]; then
    echo "./build/debug/tests/cfw_sim_tests"
    echo
fi

if [ -n "$fuzz_replay" ]; then
    echo "# corpus replay (build fuzz preset first: cmake --preset fuzz && cmake --build --preset fuzz)"
    for t in $fuzz_replay; do
        echo "./build/fuzz/tests/cfw_fuzz_$t tests/fuzz/corpus"
    done
    echo
fi

if [ "$diff_oracle" -eq 1 ]; then
    echo "python3 tests/differential/http1_diff.py --enforce"
    echo
fi

if [ -z "$unit_filters" ] && [ "$security" -eq 0 ] && \
   [ "$integration" -eq 0 ] && [ -z "$integration_filters" ] && \
   [ "$sim" -eq 0 ] && [ -z "$fuzz_replay" ] && [ "$diff_oracle" -eq 0 ] && \
   [ "$analyze" -eq 0 ]; then
    echo "# no targeted mapping; run the debug suite"
    echo "ctest --preset debug --output-on-failure"
fi
