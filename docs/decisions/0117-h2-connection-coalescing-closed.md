<!-- SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 -->

# ADR 0117: HTTP/1.1–HTTP/2 connection-coalescing groundwork — closed

- Status: accepted (closed, no further work)
- Date: 2026-11-30

## Context

Phase 12's HTTP/1.1 polish item deferred "connection-coalescing
groundwork shared with HTTP/2" to the HTTP/2 ADR, and ADR 0087
reconfirmed that the groundwork "has no meaning outside HTTP/2 and is
better designed inside the HTTP/2 ADR." Phase 14 asks whether anything
remains to be done now that the HTTP/2 server (ADR 0089, 0109, 0110),
client (ADR 0111), and proxy upstreams (ADR 0112) have all landed.

"Connection coalescing" in the HTTP/2 sense means one connection
carrying streams for multiple requests — and, for clients, reusing a
single connection across requests to the same origin instead of
opening per-request connections.

## Decision

The deferred item is closed: the shipped HTTP/2 implementation already
provides the coalescing property, and no speculative HTTP/1.1-side
groundwork was ever needed.

- **Server side:** `cfw_http2_app_t`/`cfw_http2_conn_t` multiplex
  arbitrary concurrent streams over one connection by construction —
  coalescing is the protocol, not an optimization.
- **Client side:** `cfw_http2_client_t` (ADR 0111 phase B) keeps a
  shared h2 connection per upstream and multiplexes requests onto it;
  `cfw_http_proxy_t` h2 upstreams (ADR 0112) inherit that pooling, so
  proxy traffic to one origin coalesces automatically.
- **The transport seam the deferral anticipated** landed independently
  as `cfw_http1_transport_t` (ADR 0073) and is reused by the h2c
  upgrade path (ADR 0109), so there is no missing plumbing between the
  HTTP/1.1 and HTTP/2 connection objects.

## Consequences

- Phase 12 and Phase 14 checklist items are marked met-by-decision;
  no code change results.
- If a future need arises for cross-origin connection reuse (client
  certificate and `:authority` coalescing rules per RFC 9113 §9.1.1),
  it belongs to a new client-side ADR — the server stack is unaffected.
- No API or ABI change.
