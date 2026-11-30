<!-- SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 -->

# ADR 0112: HTTP/2 upstreams for cfw_http_proxy_t

- Status: accepted
- Date: 2026-11-30

## Context

ADR 0111 phases A and B delivered the client half of HTTP/2:
`cfw_http2_client_conn_t` (transport-agnostic connection state
machine) and `cfw_http2_client_t` (multiplexed, event-driven request
client on the `cfw_http_async_client_t` model). ADR 0096's L7 reverse
proxy (`cfw/http_proxy.h`) forwards every upstream request through a
single shared `cfw_http_async_client_t`, which is HTTP/1.1-only — so
an origin that only speaks h2 (or prefers it) is unreachable, and an
h1 upstream pays a full handshake per request when pooling is off.

The proxy's request/response pipeline is already protocol-shaped at
exactly two seams: `cfw_hp_dispatch` builds an
`cfw_http_async_request_t` and `cfw_hp_on_head`/`cfw_hp_on_body`/
`cfw_hp_on_done` adapt async-client callbacks into downstream
HTTP/1.1 serialization. Everything else — downstream
`cfw_http1_conn_t` parsing, header staging with hop-by-hop stripping
and X-Forwarded-For synthesis, upstream selection, health tracking,
tunnel handling, flow control — is upstream-protocol agnostic.

## Decision

1. **Per-upstream protocol flag.** `cfw_http_proxy_upstream_t` gains
   `use_http2` (appended; zero keeps HTTP/1.1). Upstreams are still
   selected per request by the existing round-robin /
   least-connections / health-filter logic — the flag only chooses
   which client carries the request.

2. **One shared `cfw_http2_client_t` per proxy.** Created at
   `cfw_http_proxy_create` only when at least one upstream sets
   `use_http2`. Its options derive from `client_options` field-by-
   field where the semantics match (`max_pending`, `max_head_size`,
   `max_body_size`, `connect_timeout`, `request_timeout`,
   `idle_timeout`, `max_connections`); h2-specific knobs keep their
   defaults. Requests multiplex over pooled h2 connections keyed by
   (remote, host, tls_ctx), so `use_http2` upstreams get keep-alive
   and stream multiplexing regardless of `client_options.keep_alive`.

3. **Same callbacks, h2-shaped adapters.** `cfw_hp_dispatch` builds
   a `cfw_http2_client_request_t` for `use_http2` upstreams: staged
   headers pass through unchanged (the staging layer already removes
   every header the h2 client forbids), `body_source` reuses
   `cfw_hp_req_source` verbatim (identical pull contract), and
   `body_sink` reuses `cfw_hp_on_body` (identical signature). New
   adapters cover the differences: `cfw_hp_on_head_h2` serializes
   the downstream head from `status_code` + HPACK fields (no reason
   phrase, no upstream framing hints — body framing is always
   chunked/close-delimited when `cfw_http_response_has_body` allows
   a body, and content-length is never trusted from h2), and
   `cfw_hp_on_done_h2` mirrors `cfw_hp_on_done` minus the
   upgrade-detach path (h2 has no Upgrade; see below).

4. **Upgrade/tunnel requests degrade gracefully.** A downstream
   `Upgrade` request routed to a `use_http2` upstream is forwarded
   as an ordinary h2 request — the Upgrade header was already
   stripped at staging — so the upstream simply declines the
   upgrade and the downstream sees a normal response. WebSocket and
   other Upgrade tunnels therefore require an h1 upstream; no
   protocol negotiation is added in v1.

5. **Health probes speak h2 too.** `use_http2` upstreams are probed
   through the h2 client with the same `health_check_path` GET and
   the same success/failure accounting via a `cfw_hp_probe_done_h2`
   adapter; probe bodies are discarded by a sink.

6. **TLS upstreams use prior knowledge.** `use_http2` + `tls_ctx`
   sends the RFC 9113 preface immediately after the handshake. This
   works against servers that select "h2" via ALPN or accept
   prior-knowledge h2 (including cfw's own ADR 0110 path when ALPN
   is unconfigured); servers that mandate ALPN "h2" negotiation
   before the preface are not supported in v1 and will fail their
   exchanges into the ADR 0099 cooldown.

7. **Downstream stays HTTP/1.1.** h2 termination downstream remains
   the `cfw_http2_app`/`cfw_server` path; this proxy does not
   terminate or originate h2 downstream connections.

## Consequences

- `cfw` proxies can now front h2-only origins and multiplex many
  downstream requests over few upstream h2 connections.
- Response semantics tighten slightly for h2 upstreams: downstream
  bodies are always chunked (HTTP/1.1) or close-delimited
  (HTTP/1.0) since h2 gives no content-length guarantee; upstream
  `content-length` is stripped when a body is possible and preserved
  only for bodyless statuses, matching existing strip rules.
- A nonconforming h2 upstream that emits connection-specific header
  fields is handled defensively: the h2 head adapter applies the
  same strip list plus a Connection-token scan over the HPACK field
  set before serializing downstream.
- Public API change is additive only: one appended field on
  `cfw_http_proxy_upstream_t` and internal client plumbing.
- Audits: protocol translation correctness (audit 3/8), header
  injection/ hop-by-hop leakage across the h1↔h2 boundary (audit
  8), memory safety in the new adapters (audit 1), resource
  exhaustion via multiplexed streams (audit 9).
