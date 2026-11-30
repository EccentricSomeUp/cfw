<!-- SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 -->

# ADR 0111: HTTP/2 client

- Status: accepted
- Date: 2026-11-30

## Context

ADR 0089 delivered server-side HTTP/2 in phases (frame codec, HPACK,
connection state machine, dispatch adapter, server wiring) and
deliberately deferred the client side; `cfw/http_async.h` already
names "an h2 client" as a motivating use case for the asynchronous
client work (ADR 0094). Without it, `cfw` cannot speak HTTP/2 to
origins — the most common transport for CDNs and modern backends —
which also blocks h2 upstreams for `cfw_http_proxy_t`.

The codec layers are already role-agnostic: `cfw_http2_frame` parses
and serializes frames, `cfw_hpack_encoder`/`cfw_hpack_decoder` cover
both directions, and `cfw_http2_conn` demonstrates the full
connection state machine (SETTINGS handshake, flow control, stream
table, event pump) — but it is written for the server role: it
*reads* the client preface and *sends* responses. A client needs the
mirror image: it *sends* the preface and request streams and *reads*
responses.

## Decision

1. **Phased delivery, mirroring ADR 0089.** This ADR scopes the whole
   client effort; implementation lands in phases:
   - **Phase A (this change):** `cfw_http2_client_conn_t`, a
     transport-agnostic client connection in the style of
     `cfw_http2_conn_t` — prior-knowledge preface + SETTINGS send at
     init, server SETTINGS/frames parse, request HEADERS (+CONTINUATION
     via `cfw_hpack_encoder`) and flow-controlled DATA send, response
     HEADERS/DATA/END_STREAM/RST_STREAM/GOAWAY/WINDOW_UPDATE/PING/
     SETTINGS-ACK handling, and the same readiness contract
     (`next_event`/`flush`/`pending_out`/`is_closed`).
   - **Phase B (landed):** the high-level event-driven
     `cfw_http2_client_t` on the `cfw_http_async_client_t` model —
     `perform` queues requests (method, target, headers, buffered or
     pull-style streaming bodies, per-request deadline, response
     head/body sinks); `step`/`run` drive pooled
     `cfw_http2_client_conn_t` connections keyed by (remote, host,
     tls_ctx) with per-request `done` callbacks, WOULDBLOCK sink
     pause/resume, and `stop` shutdown.
   - **Phase C (deferred):** h2 upstreams for `cfw_http_proxy_t`.

2. **Separate module, shared primitives.** The client connection is a
   new public type in `cfw/http2_client.h` reusing
   `cfw_http2_frame`, `cfw_hpack_*`, `cfw_http2_event_t`, and the
   `cfw_http1_transport_t` seam. `cfw_http2_conn_t` stays
   server-only; generalizing it would couple two roles with
   different invariants (stream-id parity, preface direction, frame
   legality) for little gain.

3. **Prior-knowledge only in v1.** The client always sends the RFC
   9113 connection preface + SETTINGS immediately — correct for
   cleartext h2c and for TLS where the server selected "h2" via ALPN
   or accepts prior knowledge (ADR 0110). The deprecated RFC 7540
   `Upgrade: h2c` client dance is not implemented.

4. **Stream model.** Client-initiated streams use odd, monotonically
   increasing ids; `open` allocates the next id gated by the peer's
   SETTINGS_MAX_CONCURRENT_STREAMS and GOAWAY state. Request bodies
   are sent with the same windowed `send_data` contract as the server
   conn (`accepted` may be partial; retry on `CFW_H2_EV_SEND_WINDOW`).
   Response trailers surface as a second HEADERS event and are the
   caller's concern in v1; PUSH_PROMISE is a PROTOCOL_ERROR (the
   client advertises ENABLE_PUSH=0); PRIORITY frames are ignored per
   RFC 9113 deprecation.

5. **Security posture.** Same bounds discipline as the server conn:
   capped input buffering (header + max_frame_size), HPACK decode
   limits, flow-control window enforcement with protocol-error
   teardown on violations, GOAWAY on local failure, and no dynamic
   allocation proportional to peer-controlled counts beyond the
   stream table cap.

## Consequences

- `cfw` gains the missing client half of HTTP/2; Phase B unblocks
  h2 upstream proxying and gives applications a modern transport.
- Two connection implementations now exist (server `cfw_http2_conn`,
  client `cfw_http2_client_conn`); shared fixes must be evaluated
  against both — the frame/HPACK layers remain the single source of
  codec truth.
- Public API additions are purely additive (new header, new types);
  no existing symbol changes.
- Audits: protocol state machine and peer-validation rules (audit
  3/8), memory safety and bounds (audit 1), resource exhaustion via
  stream/header/window floods (audit 9), single-threaded ownership
  contract (audit 5).
