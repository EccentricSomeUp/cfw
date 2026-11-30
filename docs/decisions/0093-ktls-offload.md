# ADR 0093: kTLS offload behind the cfw_tls boundary

- Status: accepted
- Date: 2026-11-30
- Phase: 13 (performance and operational depth)

## Context

Phase 13 lists "kTLS offload behind the `cfw_tls` boundary where the
kernel supports it, reducing per-byte TLS cost for high-throughput
deployments." Today every TLS record is encrypted and decrypted in
userspace by OpenSSL inside `cfw_tls_conn_t`. Linux (>= 4.13/4.17,
TLS 1.3 needs newer kernels) and FreeBSD can offload record
protection to the kernel once the handshake completes, removing the
per-byte crypto cost from user space while keeping the TLS wire
protocol and all of `cfw`'s transport semantics unchanged.

Constraints from the project rules:

- "Secure core, optional breadth": offload must be opt-in, never
  change default behavior, and must not weaken verification,
  protocol floors, or error semantics.
- Platform-specific code stays isolated behind internal boundaries;
  kTLS is Linux/FreeBSD-only and must degrade silently elsewhere.
- ABI stability: additive-only changes to the frozen `1.x` API.

## Decision

Expose kernel TLS as a best-effort, context-level option on the
existing `cfw_tls` module:

- `cfw_tls_ctx_options_t.ktls` (appended field, default 0) requests
  offload. When nonzero, `cfw_tls_ctx_create` sets
  `SSL_OP_ENABLE_KTLS` on the `SSL_CTX`; every `cfw_tls_conn_t`
  created from that context then negotiates offload automatically
  after the handshake.
- Offload is **best-effort, never required**: when the kernel, the
  OpenSSL build (`OPENSSL_NO_KTLS`), or the negotiated cipher suite
  does not support offload, the connection silently remains in
  userspace — identical to today's behavior. The handshake never
  fails because offload is unavailable.
- New query `cfw_tls_conn_ktls_offload()` returns a bitmask
  (`CFW_TLS_KTLS_TX` / `CFW_TLS_KTLS_RX`) reporting which directions
  the kernel currently offloads, read from OpenSSL's
  `BIO_get_ktls_send`/`BIO_get_ktls_recv` BIO controls. This is the
  observability surface for deployments that want to verify offload
  actually engaged; 0 means userspace.
- No raw `linux/tls.h`/`setsockopt` code in `cfw`: OpenSSL performs
  and tracks the offload, so the same code path works on Linux and
  FreeBSD and reports 0 on unsupported platforms.

### Semantics that do not change

- `cfw_tls_read`/`write`/`shutdown`, the nonblocking
  `CFW_ERROR_WOULDBLOCK` contract, want-read/want-write hints, ALPN,
  SNI, peer-cert, session resumption, and `cfw_tls_pending` keep
  their exact meaning — callers never branch on offload state.
- TLS 1.2 floor, `verify_peer`, cipher defaults, and
  `allow_moving_write_buffer` are untouched. Offload cannot weaken
  peer verification: it moves record crypto into the kernel only
  after the handshake has fully completed and verified.
- Cipher suites the kernel cannot offload (e.g. CBC, RC4-era,
  non-AEAD) simply stay in userspace; there is no cipher allowlist
  change and no new failure mode.

### Contract added for callers

Once `cfw_tls_conn_ktls_offload()` reports a direction engaged, the
underlying descriptor must only be touched through the TLS API —
raw `send`/`recv`/`sendfile` on the fd would bypass or corrupt the
kernel crypto context. This was already the contract (the fd is
borrowed and owned by the caller for lifecycle only); offload makes
the "TLS bytes only through cfw_tls" rule load-bearing for data
correctness, so it is documented in the header.

## Consequences

- High-throughput TLS deployments on supported kernels get kernel
  record offload for free by setting one flag; everything else is
  unchanged.
- The feature is inherently platform- and kernel-dependent, so the
  audit verifies engagement where supported and confirms silent
  fallback elsewhere rather than promising offload.
- `cfw_net_sendfile`-style zero-copy paths remain userspace-only
  for TLS: OpenSSL's `SSL_sendfile` integration is a separate future
  optimization and is not part of this ADR.
- FreeBSD kTLS is covered by the same OpenSSL mechanism; explicit
  per-platform verification is tracked as a follow-up (CI has
  FreeBSD legs).
