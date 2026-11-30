# ADR 0098: Upstream scheduling for the L7 proxy

Status: accepted
Date: 2026-12-01
Supersedes: none
Related: ADR 0096 (L7 reverse proxy), ADR 0097 (streaming relay)

## Context

ADR 0096 selects upstreams round-robin per request. Round-robin is
fair but blind to upstream load: a slow or saturated upstream keeps
receiving its share of requests while idle upstreams wait. The
roadmap listed least-connection scheduling as an open item.

## Decision

Add `cfw_http_proxy_options_t.least_connections` (default 0 =
round-robin, unchanged). When enabled, each upstream tracks its
in-flight request count (`struct cfw_hp_upstream.active`, incremented
after a successful `cfw_http_async_perform` and decremented exactly
once in the done callback — including the orphan path). Dispatch
picks the upstream with the lowest active count, scanning from the
round-robin cursor so ties rotate fairly. Per-request selection is
preserved: a keep-alive downstream connection's requests may still
land on different upstreams.

The counter is plain `size_t`: all mutation happens on the proxy's
loop thread inside dispatch/done.

## Consequences

- Slow upstreams shed load automatically; no configuration beyond
  the flag.
- Selection is O(upstream_count) per request — bounded by
  CFW_HP_MAX_UPSTREAMS (64).
- Health checking (marking upstreams down) remains a separate item:
  least-connections reacts to load, not to dead upstreams (connect
  failures already surface as 502 per request).
