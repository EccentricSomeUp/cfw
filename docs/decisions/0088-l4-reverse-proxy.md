<!-- SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 -->

# ADR 0088: L4 TCP reverse proxy module

- Status: Accepted
- Date: 2026-11-30

## Context

Phase 12 lists a "reverse proxy / upstream module built on
`cfw_http_client`: load balancing, health checks, and
least-connection scheduling as opt-in middleware". That phrasing
assumes an L7 (HTTP-aware) proxy, but `cfw_http_client` is a
*synchronous* client — its `perform` blocks the calling thread for
connect + handshake + write + read. Dispatch handlers run on the
server's event-loop thread, so an L7 middleware built on it would
serialize every proxied request behind one blocking call and stall
all other traffic on that worker. A correct L7 proxy needs an
asynchronous HTTP client, which does not exist and is itself a
project comparable to HTTP/2.

The operational value of a reverse proxy — TLS passthrough, WebSocket
and arbitrary-protocol support, connection splicing — does not
require HTTP awareness. The platform seam already provides every
primitive an L4 splice needs: nonblocking sockets
(`cfw_net_set_nonblocking`/`connect`/`send`/`recv`/`so_error`),
`cfw_pollset` readiness, `cfw_addr_*` resolution, and the
arena/pollset opaque-type conventions.

## Decision

1. **v1 is an L4 TCP reverse proxy**: `cfw/proxy.h` +
   `src/cfw/proxy.c`, an opaque `cfw_proxy_t` with
   create/step/run/stop/destroy mirroring `cfw_server`'s API shape.
   Each accepted client connection is spliced to an upstream over two
   nonblocking sockets with bounded per-direction buffers; the proxy
   never parses payload bytes, so it is protocol-agnostic (HTTP,
   WebSocket, TLS passthrough, anything).

2. **Upstreams**: a fixed array of `{host, port}` specs resolved once
   at init via `cfw_addr_resolve` (blocking DNS at init, matching the
   `cfw_http_client` guidance; IPv4 preferred with IPv6 fallback, the
   same order `cfw_http_client` uses for connect fallback). Selection
   is round-robin per accepted
   connection; a failed connect (refused/reset/timeout) advances to
   the next upstream, bounded at one full pass through the list —
   all-fail closes the client connection. Health checks and
   least-connection scheduling are deferred: round-robin is the v1
   policy and the ADR records that richer scheduling is future work.

3. **Flow control**: per-direction pending buffers of
   `buffer_size`. A readable socket is drained into the opposite
   direction's pending buffer only while it has space (backpressure:
   a full buffer stops reads on that direction); pending bytes flush
   on `CFW_POLL_OUT`. `idle_timeout` (optional) sweeps connections
   with no traffic; `connect_timeout` bounds upstream connects.
   `max_connections` bounds memory: conn state + both buffers are
   carved from the caller's arena once at init. `step()` caps each
   poll wait at ~100ms so `cfw_proxy_stop` is observed promptly
   without a dedicated wake channel (simpler than `cfw_server`'s;
   one extra wakeup per 100ms idle is negligible).

4. **EOF semantics (documented simplification)**: there is no
   `shutdown()` in the platform seam, so when one direction sees EOF
   the proxy keeps flushing that direction's pending bytes and then
   closes *both* sockets once drained. Half-close propagation (client
   FIN while upstream still sends) is a known v1 limitation —
   acceptable for request/response protocols, noted for WebSocket
   long-lived flows where both sides close together anyway.

5. **L7 proxy deferred**: an HTTP-aware proxy (header rewriting,
   path routing, response buffering) requires the async client
   discussed above and gets its own ADR when that client exists.

## Consequences

- Deployments get a working, bounded, protocol-agnostic reverse proxy
  using only existing tested primitives — no new platform code.
- Memory is fully predictable: `max_connections * (state + 2 *
  buffer_size)` from the caller's arena, plus fixed upstream table.
- Round-robin without health checks can send traffic to dead
  upstreams; connect-failure failover mitigates but does not detect
  application-level failure — documented in operations guidance.
- Audits: DoS (audit 6 — bounded conns/buffers/timeouts), API misuse
  (audit 4 — opaque type, arena lifetime), concurrency (audit 5 —
  single-threaded event loop, stop-from-thread like server).
