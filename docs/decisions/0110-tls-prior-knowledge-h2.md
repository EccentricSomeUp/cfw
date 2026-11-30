<!-- SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 -->

# ADR 0110: TLS prior-knowledge HTTP/2 without ALPN

- Status: accepted
- Date: 2026-11-30

## Context

ADR 0089 Phase D selects the protocol for `cfw_server_t` connections
with `options.http2` enabled: TLS connections decide once from the
ALPN result (`"h2"` selects HTTP/2, anything else HTTP/1.x), and
cleartext connections are sniffed for the RFC 9113 client preface
(prior-knowledge h2c) or an `Upgrade: h2c` request (ADR 0109). The
roadmap explicitly deferred "TLS-without-ALPN prior knowledge": a TLS
connection whose handshake completes with no ALPN result is committed
to HTTP/1.x even when the client opens with the HTTP/2 connection
preface.

RFC 9113 §3.3 permits exactly this case: a client may learn out of
band that a server supports HTTP/2 and send the connection preface
directly, without ALPN. Real deployments hit it whenever the server
context has no `alpn_protos` configured or the client TLS stack does
not offer ALPN — today such clients get a 400 on the preface bytes.

## Decision

1. **Empty ALPN means undecided, not HTTP/1.x.** When `options.http2`
   is enabled and the TLS handshake completes with an empty ALPN
   result, the connection stays `proto_unknown` and enters a TLS
   preface sniff. An explicit non-`h2` ALPN result (for example
   `http/1.1`) remains a final HTTP/1.x decision; ALPN `"h2"` still
   selects HTTP/2 immediately without sniffing.

2. **Consume-and-replay instead of peek.** TLS offers no `MSG_PEEK`
   equivalent, so the sniff reads at most the 24-byte client preface
   through `cfw_tls_read` into a fixed per-connection buffer
   (`tls_prefix`). Bytes are compared incrementally against the
   preface: a mismatch at any position settles HTTP/1.x immediately,
   `CFW_ERROR_WOULDBLOCK` keeps the connection pending, and EOF or a
   transport error marks it dead.

3. **Replay through the transport seam.** `conn->transport.user`
   becomes the connection (was the `cfw_tls_conn_t`) so the read
   callback can drain `tls_prefix` before calling `cfw_tls_read`.
   Whichever protocol wins sees the identical byte stream: the HTTP/2
   connection reads the replayed preface and validates it as usual,
   and the HTTP/1.1 reader receives the consumed bytes ahead of any
   new TLS records. At most 24 bytes are ever held, and never more
   than the preface length is consumed.

4. **Scope.** The sniff runs only for TLS connections on servers with
   `options.http2` enabled; cleartext detection (preface peek and
   h2c Upgrade) is unchanged, as is the `Upgrade` hook and all
   HTTP/1.x framing.

## Consequences

- The HTTP/2 transport-detection matrix is complete: TLS+ALPN,
  TLS prior-knowledge, cleartext prior-knowledge, and h2c Upgrade all
  reach `cfw_http2_app`.
- A stalled sniff holds a connection slot exactly like the existing
  cleartext preface peek; no new deadline class is introduced.
- `cfw_server_conn_t` gains a 24-byte fixed array plus two counters —
  no allocation, no ABI-visible struct change (the type is opaque).
- Audits: protocol state machine and downgrade ordering (audit 3/8),
  fixed-buffer bounds and prefix replay ownership (audit 1),
  single-threaded per-connection concurrency (audit 5), and
  denial-of-service exposure of the pending-sniff state (audit 9).
