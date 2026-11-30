#!/usr/bin/env bash
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
#
# TLS interop battery for cfw (testing-roadmap "TLS battery" item):
# drives the real `openssl s_client` against a live cfw TLS server,
# covering protocol-version negotiation, ALPN selection, session
# resumption, and CA/hostname verification — the legs that in-process
# unit tests cannot exercise because they share one OpenSSL context.
#
# Prerequisites:
#   cmake --preset debug-tls && cmake --build --preset debug-tls
#   (builds cfw_example_tls_server, examples, and tests/tls-certs/*)
#
# Usage: scripts/cfw-tls-interop.sh [build-dir]
#   build-dir defaults to build/debug-tls.
set -euo pipefail

cd "$(dirname "$0")/.."

build_dir="${1:-build/debug-tls}"
server_bin="$build_dir/cfw_example_tls_server"
cert_dir="$build_dir/tests/tls-certs"
ca="$cert_dir/ca.crt"
server_crt="$cert_dir/server.crt"
server_key="$cert_dir/server.key"

for f in "$server_bin" "$ca" "$server_crt" "$server_key"; do
    if [[ ! -e "$f" ]]; then
        echo "cfw-tls-interop: missing $f" >&2
        echo "build the debug-tls preset first" >&2
        exit 1
    fi
done
if ! command -v openssl >/dev/null 2>&1; then
    echo "cfw-tls-interop: openssl CLI not found" >&2
    exit 1
fi

port_base="${CFW_TLS_INTEROP_PORT:-18443}"
port="$port_base"
alpn_port=$((port_base + 1))
work="$(mktemp -d)"
servers=()

cleanup() {
    for pid in "${servers[@]:-}"; do
        kill "$pid" 2>/dev/null || true
    done
    rm -rf "$work"
}
trap cleanup EXIT

start_server() {
    # $1 port, $2 optional alpn csv; echoes the server PID.
    if [[ $# -ge 2 && -n "$2" ]]; then
        "$server_bin" "$server_crt" "$server_key" "$2" "$1" \
            >"$work/server-$1.log" 2>&1 &
    else
        "$server_bin" "$server_crt" "$server_key" "" "$1" \
            >"$work/server-$1.log" 2>&1 &
    fi
    servers+=("$!")
    echo "$!"
}

wait_port() {
    local p="$1" pid="$2" i
    for i in $(seq 1 100); do
        # The port must be answered by OUR server: a stray process on
        # the same port would otherwise pass the probe while our
        # instance failed to bind.
        if ! kill -0 "$pid" 2>/dev/null; then
            echo "cfw-tls-interop: server on port $p exited early" >&2
            cat "$work"/server-"$p".log >&2 || true
            exit 1
        fi
        if (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null; then
            exec 3>&- 3<&-
            return 0
        fi
        sleep 0.1
    done
    echo "cfw-tls-interop: server on port $p did not start" >&2
    cat "$work"/server-"$p".log >&2 || true
    exit 1
}

fail() {
    echo "cfw-tls-interop: FAIL - $1" >&2
    exit 1
}

https_get() {
    # $1 port, remaining args passed to s_client. Prints response body.
    local p="$1"
    shift
    printf 'GET /hello HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n' \
        | timeout 15 openssl s_client -connect "127.0.0.1:$p" \
            -servername localhost "$@" -quiet 2>"$work/sclient.err" \
        || return 1
}

echo "cfw-tls-interop: starting servers on ports $port, $alpn_port"
port_pid="$(start_server "$port")"
alpn_pid="$(start_server "$alpn_port" "h2,http/1.1")"
wait_port "$port" "$port_pid"
wait_port "$alpn_port" "$alpn_pid"

# Leg 1: TLS 1.3 handshake + real HTTPS exchange.
out="$(https_get "$port" -tls1_3)" || fail "TLS 1.3 handshake/GET failed"
grep -q "Hello over TLS!" <<<"$out" || fail "TLS 1.3 response missing body"
echo "  ok: TLS 1.3 GET"

# Leg 2: TLS 1.2 negotiation (server must accept the older protocol).
out="$(https_get "$port" -tls1_2)" || fail "TLS 1.2 handshake/GET failed"
grep -q "Hello over TLS!" <<<"$out" || fail "TLS 1.2 response missing body"
echo "  ok: TLS 1.2 GET"

# Leg 3: ALPN selection. The ALPN server lists h2 first; each client
# offer must negotiate exactly the offered protocol. (-brief output
# omits the ALPN line, so these legs use the full session print.)
alpn_out="$(timeout 15 openssl s_client -connect "127.0.0.1:$alpn_port" \
    -servername localhost -alpn h2 </dev/null 2>&1)" \
    || fail "ALPN h2 handshake failed"
grep -q "ALPN protocol: h2" <<<"$alpn_out" || fail "ALPN h2 not negotiated"
echo "  ok: ALPN h2"

alpn_out="$(timeout 15 openssl s_client -connect "127.0.0.1:$alpn_port" \
    -servername localhost -alpn http/1.1 </dev/null 2>&1)" \
    || fail "ALPN http/1.1 handshake failed"
grep -q "ALPN protocol: http/1.1" <<<"$alpn_out" \
    || fail "ALPN http/1.1 not negotiated"
echo "  ok: ALPN http/1.1"

# Client offers a protocol the server does not list: handshake must
# still succeed with no ALPN result (RFC 7301 fallback, ADR 0060).
alpn_out="$(timeout 15 openssl s_client -connect "127.0.0.1:$alpn_port" \
    -servername localhost -alpn bogus/1.0 </dev/null 2>&1)" \
    || fail "no-match ALPN handshake failed"
if grep -q "ALPN protocol:" <<<"$alpn_out"; then
    fail "unexpected ALPN result for unmatched offer"
fi
echo "  ok: ALPN no-match fallback"

# Leg 4: session resumption — TLS 1.2 session-ID resumption is
# deterministic; TLS 1.3 tickets depend on post-handshake timing that
# s_client's stdin-EOF shutdown does not reliably capture. stdin is
# held open briefly so the handshake completes and -sess_out is
# written on shutdown.
timeout 15 bash -c '(echo -n ""; sleep 3) | openssl s_client \
    -connect 127.0.0.1:'"$port"' -servername localhost -tls1_2 \
    -sess_out '"$work"'/sess.pem >/dev/null 2>&1' \
    || fail "resumption seed handshake failed"
[[ -s "$work/sess.pem" ]] || fail "resumption session was not saved"
resumed="$(timeout 15 bash -c '(echo -n ""; sleep 3) | openssl s_client \
    -connect 127.0.0.1:'"$port"' -servername localhost -tls1_2 \
    -sess_in '"$work"'/sess.pem 2>&1')" \
    || fail "resumption handshake failed"
grep -q "Reused" <<<"$resumed" || fail "session was not resumed"
echo "  ok: session resumption (TLS 1.2)"

# Leg 5: CA + hostname verification. Positive leg trusts the test CA
# and checks the localhost SAN; negative leg uses the client cert
# (not a CA for this chain) and must fail verification.
out="$(timeout 15 openssl s_client -connect "127.0.0.1:$port" \
    -servername localhost -verify_return_error -verify_hostname localhost \
    -CAfile "$ca" -brief </dev/null 2>&1)" \
    || fail "CA/hostname verification leg failed"
echo "  ok: CA + hostname verify"

if timeout 15 openssl s_client -connect "127.0.0.1:$port" \
    -servername localhost -verify_return_error -CAfile "$cert_dir/client.crt" \
    -brief </dev/null >/dev/null 2>&1; then
    fail "untrusted-CA leg unexpectedly verified"
fi
echo "  ok: untrusted CA rejected"

echo "cfw-tls-interop: all legs passed"
