<!-- SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 -->

# Audit: kTLS offload option (ADR 0093)

- Date: 2026-11-30
- Auditor: Devin (agent)
- Commit: <pending>
- Category: audit catalog items 1 (memory safety), 4 (API misuse),
  7 (platform portability), 8 (cryptography and transport),
  10 (documentation and ABI)
- Scope: `include/cfw/tls.h`, `src/cfw/tls.c`,
  `tests/unit/test_tls.c`, `docs/decisions/0093-ktls-offload.md`

## Goals

- Confirm the opt-in `ktls` context flag cannot change default
  behavior, weaken peer verification, or alter the nonblocking I/O
  contract.
- Verify the engagement query reports only what OpenSSL actually
  offloaded, on every platform and build variant.
- Confirm the borrowed-fd contract stays intact: offload must never
  cause `cfw` to close, dup, or otherwise take ownership of the
  descriptor, and must not interact with `cfw_net_sendfile` or other
  raw-fd users.

## Method

- Code review of the diff: one appended options field
  (`cfw_tls_ctx_options_t.ktls`, default 0 → identical code path as
  before), one `SSL_CTX_set_options(SSL_OP_ENABLE_KTLS)` call guarded
  by `#ifdef SSL_OP_ENABLE_KTLS`, and one query function reading
  OpenSSL's `BIO_get_ktls_send`/`BIO_get_ktls_recv` BIO controls —
  no `linux/tls.h`, no `setsockopt`, no platform ifdefs in the new
  code.
- ABI review: the options struct grew by one trailing `int` per the
  documented struct-extension convention; the new enum and function
  are additive; the non-TLS stub returns `CFW_TLS_KTLS_NONE`.
- Empirical probe on the dev host (Linux 7.0.0-44-generic, OpenSSL
  3.0.13): with `ktls=1` on both peers the handshake completed and
  echo round-tripped correctly while `cfw_tls_conn_ktls_offload`
  reported `NONE` on both ends — the `tls` kernel module
  (`CONFIG_TLS=m`) is present but not loaded in this environment, so
  OpenSSL correctly declined offload and stayed in userspace. This
  exercises exactly the intended fallback path.
- New tests `tls_ktls_request_echo` (ktls=1 both sides: handshake +
  bidirectional echo + mask sanity) and
  `tls_ktls_disabled_reports_none` (ktls=0: mask always NONE,
  including NULL conn).

## Findings

| ID | Severity | Location | Summary | Disposition |
|----|----------|----------|---------|-------------|
| A-001 | medium | docs/decisions/0093 | Once TX/RX offload engages, raw fd I/O (send/recv/sendfile/splice) on the borrowed descriptor would bypass or corrupt kernel crypto; the pre-existing "TLS bytes only through cfw_tls" rule becomes load-bearing | accepted — documented in `include/cfw/tls.h` module comment, the `ktls` field comment, and the ADR; no `cfw` code path performs raw fd I/O on a TLS conn's descriptor |
| A-002 | low | src/cfw/tls.c | `cfw_tls_pending` reports OpenSSL-internal buffered plaintext only; under kTLS RX the kernel holds decrypted bytes, so pending stays 0 — pollset integrations already arm fd readability, so no stall | accepted — pending is a hint, not a correctness signal; verified against pollset usage in `cfw_server` |
| A-003 | info | environment | Dev host lacks a loaded kernel TLS module, so live engagement could not be observed here; fallback path verified instead | deferred — engagement verification belongs to a kernel-TLS-capable CI leg or operator host; the query API exists precisely to confirm it |
| A-004 | info | src/cfw/tls.c | OpenSSL silently declines offload for unsupported cipher suites (non-AEAD, e.g. CBC) and TLS 1.3 middlebox/0-RTT edge cases; behavior is identical to userspace, only slower | accepted — inherent to best-effort design; no cipher policy change |

## Verification

```text
cmake --build --preset debug-tls   # clean, -Werror
./build/debug-tls/tests/cfw_unit_tests --filter tls
# 28 executed, 0 failed (incl. tls_ktls_request_echo,
#  tls_ktls_disabled_reports_none)
ctest --preset debug        --output-on-failure  # 6/6
ctest --preset debug-tls    --output-on-failure  # 6/6
ctest --preset sanitizers   --output-on-failure  # 5/5
```

Probe (not committed): `ktls=1` server+client over TCP loopback —
handshake OK, 16-byte echo matched, offload mask `NONE`/`NONE`
(kernel TLS unavailable → userspace fallback, as designed).

## Follow-up

- FreeBSD kTLS engagement check on the FreeBSD CI legs (OpenSSL
  supports it there; untested in this environment).
- Optional future work (own ADR): `SSL_sendfile` integration so
  `cfw_static`'s zero-copy path can also offload under TLS.
