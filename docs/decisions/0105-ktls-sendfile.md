# ADR 0105: Zero-copy file bodies over kTLS-offloaded TLS

- Status: accepted
- Date: 2026-11-30

## Context

ADR 0090 added opt-in zero-copy static bodies: `cfw_static` attaches a
`cfw_file_body_t` hint and cleartext HTTP/1.1 servers deliver it via
`sendfile(2)`, bypassing the userspace copy entirely. TLS connections
were excluded outright (`conn->file_send` requires
`conn->http.transport == NULL`), leaving HTTPS deployments on the
buffered stream path.

ADR 0093 added opt-in kernel TLS (kTLS) offload. Once the kernel
encrypts records, a `sendfile` into the socket is encrypted
in-kernel — the same zero-copy win applies to TLS connections whose
TX direction is offloaded. OpenSSL exposes `SSL_sendfile()` for
exactly this case; per its documentation it is only usable when
kernel TLS is enabled, which makes engagement state the natural
gate.

## Decision

1. New transport API `cfw_tls_sendfile(conn, file_handle, offset,
   count, sent)` in `cfw/tls.h`/`tls.c`, mirroring
   `cfw_net_sendfile`'s contract (`CFW_OK`/`WOULDBLOCK`/`IO`/
   `UNAVAILABLE`). The OpenSSL backend requires
   `CFW_TLS_KTLS_TX` engagement (reported by
   `cfw_tls_conn_ktls_offload`) and delegates to `SSL_sendfile`;
   `SSL_ERROR_WANT_READ`/`WANT_WRITE` map to `CFW_ERROR_WOULDBLOCK`,
   a zero-byte success maps to `CFW_ERROR_IO` (truncated file), and
   the no-TLS stub returns `CFW_ERROR_UNAVAILABLE`.

2. `cfw_server` engages `file_send` for a TLS connection only when
   `cfw_tls_conn_ktls_offload` reports `CFW_TLS_KTLS_TX`. Userspace
   TLS keeps the buffered stream path unchanged — raw sendfile there
   would bypass the TLS record layer entirely.

3. First-attempt degradation: any `cfw_tls_sendfile` error before a
   single file byte has been emitted hands the body back to the
   buffered stream (`file_send = 0`), matching the existing
   `CFW_ERROR_UNAVAILABLE` fallback. Kernels that engage kTLS but
   reject `sendfile` on the socket degrade once instead of killing
   the response; explicit-offset sendfile never moved the file
   position, so the stream fallback stays correct. Cleartext
   semantics are unchanged (only `UNAVAILABLE` falls back).

4. Interest fix (latent cleartext bug found while here): the stream
   pump returns on sendfile `WOULDBLOCK` with the http output queue
   empty, so `pending_out == 0` and POLLOUT was never armed — a file
   body larger than the socket buffer could stall until the
   keep-alive timeout. `cfw_server_update_conn_interest` now arms
   `CFW_POLL_OUT` whenever `stream_fn != NULL && file_send`; level-
   triggered POLLOUT only fires when the socket is writable, and the
   pump always makes progress or re-blocks, so there is no spin.
   `POLL_IN` was already armed during streaming, covering the
   `SSL_ERROR_WANT_READ` (TLS 1.3 KeyUpdate) case.

## Consequences

- HTTPS static-file serving gets kernel-encrypted zero-copy when
  kTLS engages; every other case is bit-identical to today.
- `cfw_tls_sendfile` is additive API; no ABI break.
- `docs/operations.md` kTLS guidance updated: the "no raw sendfile"
  rule now distinguishes userspace TLS (still forbidden) from
  kTLS-offloaded conns, where file bodies go through
  `cfw_tls_sendfile` — never by handing the fd to other subsystems.

## Verification

- Unit/integration: TLS server test with `ktls` ctx option serving a
  `file_body` response asserts byte-exact delivery (engages the new
  gate whether or not the kernel supports kTLS).
- Presets: debug, sanitizers.
