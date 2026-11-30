<!-- SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 -->

# Audit: zero-copy file bodies over kTLS (ADR 0105)

- Date: 2026-11-30
- Auditor: Devin (agent)
- Commit: working tree on `main` (pre-commit)
- Category: API misuse/ownership/lifetime, memory safety,
  denial-of-service resistance, platform-specific behavior
- Scope: `include/cfw/tls.h`, `src/cfw/tls.c` (`cfw_tls_sendfile`),
  `src/cfw/server.c` (file_send eligibility, pump, interest),
  `tests/unit/test_server.c`, header/doc comments

## Goals

- Verify the sendfile path cannot emit file bytes out of order
  relative to queued TLS/plaintext output.
- Verify fallback to the buffered stream is always safe (no
  duplicated or skipped bytes) and bounded (no infinite retry).
- Verify the new POLLOUT arming cannot spin the event loop.
- Verify `cfw_tls_sendfile` argument validation and error mapping.

## Method

- Ordering: the pump already refuses sendfile while
  `cfw_http1_conn_pending_out != 0` — TLS record bytes queued in the
  http layer always precede file bytes. `cfw_tls_sendfile` adds the
  kTLS-TX gate so userspace TLS can never reach `SSL_sendfile`.
- Fallback safety: eligibility requires kTLS TX up front;
  `cfw_tls_sendfile` errors before the first emitted byte
  (`stream_sent == 0`) disable `file_send` permanently and the
  buffered stream re-reads from the explicit offset — sendfile never
  advanced the file position, so no byte is duplicated. A
  zero-byte success maps to `CFW_ERROR_IO` (truncated file) rather
  than an infinite `continue` in the pump.
- Error mapping: `SSL_ERROR_WANT_READ`/`WANT_WRITE` →
  `CFW_ERROR_WOULDBLOCK`; want flags recorded so
  `cfw_tls_conn_want_*` stay accurate. `POLL_IN` is already armed
  during streaming (input open), covering WANT_READ (TLS 1.3
  KeyUpdate); the new POLLOUT arming covers WANT_WRITE/socket-
  buffer-full. POLLOUT is level-triggered: it only fires when the
  socket is writable, and each pump invocation either progresses or
  re-blocks — no spin.
- `sent == 0 && CFW_OK` is treated as fatal (file shorter than the
  declared `file_body.size`) instead of looping.
- Validation: NULL conn/ssl/sent, negative file_handle, and
  `offset > INT64_MAX` rejected before touching OpenSSL.
- Test: `server_tls_sendfile_file_body` runs a real TLS server with
  `ktls` ctx option; the handler poisons the stream only when
  `cfw_tls_conn_ktls_offload` reports TX, proving the zero-copy path
  when the kernel engages and the buffered path otherwise —
  kernel-independent.

## Findings

- Fixed during development: none in final code; the POLLOUT stall
  was a latent cleartext bug (ADR 0090) found by review and fixed
  here.
- `cfw_tls_sendfile` returns `CFW_ERROR_UNAVAILABLE` (not INVALID)
  when kTLS TX is absent — documented; the server treats first-
  attempt UNAVAILABLE as degrade-to-stream.

## Results

- `debug`: full suite green (see commit).
- `debug-tls`: full suite green including the new test; ktls unit
  tests unaffected.
- `sanitizers`: see commit-time verification.
- Applicable catalog audits: API misuse/ownership, memory safety,
  integer bounds, DoS resistance, platform behavior — covered;
  parser/concurrency/license surfaces unchanged (single-threaded
  conn state, additive API).
