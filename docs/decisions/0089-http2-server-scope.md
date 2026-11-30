<!-- SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 -->

# ADR 0089: HTTP/2 server support — scope and phasing

- Status: Accepted (scoping; implementation phased, see below)
- Date: 2026-11-30

## Context

Phase 12 lists HTTP/2 server support (h2c upgrade and TLS ALPN) as an
opt-in module: HPACK, connection state machine, flow control, stream
prioritization, and CONTINUATION-flooding defenses. The roadmap flags
the open design question of whether h2 shares or parallels the
dispatch pipeline.

Relevant existing seams:

- `cfw_http1_transport_t` (ADR 0058) is a read/write byte-stream
  override on `cfw_http1_conn_t`; TLS rides it today. The contract
  (nonblocking read/write, WOULDBLOCK retry) is protocol-agnostic
  and directly reusable by an h2 connection object.
- `cfw_tls_ctx_options_t.alpn_protos` + `cfw_tls_conn_alpn` (ADR
  0060/0063) already implement server-side ALPN selection, so "h2"
  negotiation needs only configuration, not new TLS code.
- `cfw_dispatch_request_ex` consumes a parsed
  `cfw_http_request_head_t` + body span + headers and produces a
  `cfw_response_t`; middleware, routing, validation policies, error
  mapping, audit, and request IDs all live behind that one call. An
  h2 stream adapter that synthesizes those inputs reuses the entire
  application surface unchanged.
- `cfw_pollset` + `cfw_net_*` provide the nonblocking I/O substrate
  every phase needs; `cfw_proxy` (ADR 0088) demonstrates the
  accept/splice/timeout patterns at L4.

HTTP/2 is the largest single module this project has attempted. It
must land in reviewable phases, each independently testable and
committable, rather than one monolithic change.

## Decision

1. **Scope: server-side HTTP/2 only.** No h2 client, no server push,
   no RFC 8441 extended CONNECT (WebSocket-over-h2). Prioritization
   is limited to what RFC 9218 mandates for correctness (streams are
   served fairly); PRIORITY frames are parsed and ignored in v1.

2. **Transport detection.** Two paths, both opt-in:
   - TLS: applications add `"h2"` to `alpn_protos`; after the
     handshake `cfw_tls_conn_alpn` reports the selection and the
     server hands the conn to the h2 module instead of http1.
   - Cleartext: h2c **prior knowledge** only in v1 — a connection
     whose first bytes are the `PRI * HTTP/2.0` preface goes to h2.
     The HTTP/1.1 `Upgrade: h2c` mechanism is deferred (it requires
     speaking HTTP/1.1 first and buffering the upgrade response);
     prior-knowledge covers browsers' and most clients' h2c usage
     and keeps v1 tractable.

3. **Phased delivery** (each phase its own commit series + tests):
   - **Phase A — codec (pure, no I/O):** `cfw/hpack.h` +
     `cfw/http2_frame.h` — HPACK encoder/decoder (static table,
     dynamic table with bounded size, Huffman) and the 9-octet frame
     header + all frame types. Allocation-bounded, fuzz-tested like
     the HTTP/1 parser. No connection logic.
   - **Phase B — connection:** `cfw/http2_conn.h` mirroring
     `cfw_http1_conn_t`'s contract (init takes fd ownership,
     `next_event`-style API, pending-out, transport override). Preface
     + SETTINGS handshake, stream state machine (idle → open →
     half-closed → closed, plus reserved states), per-stream
     reassembly buffers, connection + stream flow-control windows,
     PING/GOAWAY, and the security limits below.
   - **Phase C — dispatch integration:** an adapter that maps each
     HEADERS-terminated request stream to `cfw_http_request_head_t`
     + body + headers and calls `cfw_dispatch_request_ex`; the
     `cfw_response_t` is serialized as HEADERS (+CONTINUATION) +
     DATA frames honoring stream flow control. Request bodies stream
     through DATA frames into a bounded buffer (size from the
     existing route body policy where applicable); responses larger
     than the stream window pause on `CFW_POLL_OUT`-equivalent
     stream-level backpressure.
   - **Phase D — server wiring:** `cfw_server` learns the per-conn
     protocol decision (ALPN result or preface sniff) and instantiates
     `cfw_http2_conn` alongside `cfw_http1_conn`. Audit records gain
     the negotiated protocol (`"h2"` vs `"http/1.1").

4. **h2 shares the dispatch pipeline** via the Phase-C adapter —
   not a parallel router. This is the answer to the roadmap's open
   question: one application surface, two wire protocols. Consequence:
   h2 inherits every dispatch feature (middleware, route policies,
   error mapping, request IDs, audit hooks) for free, and feature
   parity is automatic.

5. **Security requirements (non-negotiable, from the start):**
   - CONTINUATION flood: cap total header-list size and continuation
     count per header block (mirror the http1 head-size limit).
   - HPACK bomb: dynamic table size clamped to the peer's SETTINGS;
     decoded header list capped; Huffman decode bounded.
   - Stream/conn limits: `max_concurrent_streams` enforced and
     SETTINGS-advertised; rapid-reset mitigation — cap streams
     opened-then-closed within a window (CVE-2023-44487 class).
   - Frame-size cap from SETTINGS; PING/SETTINGS flood pacing;
     padding counted against flow-control windows per RFC 7540.
   - All parser state machines get fuzz targets under the existing
     `fuzz/` harness before Phase C lands.

## Consequences

- HTTP/2 arrives incrementally; Phases A–B are useful standalone
  (codec + conn) even if C/D slip, and each is independently
  auditable.
- The dispatch adapter means zero new application-facing API for
  routing/handlers — the only new public surface is the h2 module
  itself plus a server option to enable it.
- Deferred explicitly: h2c Upgrade mechanism, server push, priority
  trees, RFC 8441, h2 client, trailer-specific semantics beyond what
  dispatch already models. Each needs its own ADR when scheduled.
- Largest risk is Phase C's streaming body mapping (flow control ×
  bounded buffers × dispatch's buffer-at-a-time body contract);
  mitigated by starting with buffered request bodies and documenting
  the streaming-body limitation until a follow-up.
- Audits: parser/HPACK state machines (audit 3), memory bounds
  (audit 1/6), concurrency model stays single-threaded per conn
  (audit 5), protocol downgrade resistance via ALPN/prior-knowledge
  detection ordering (audit 8).
