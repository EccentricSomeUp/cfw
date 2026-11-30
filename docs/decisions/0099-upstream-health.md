# ADR 0099: Reactive upstream health for the L7 proxy

Status: accepted
Date: 2026-12-01
Supersedes: none
Related: ADR 0096 (L7 reverse proxy), ADR 0098 (upstream scheduling)

## Context

ADR 0096/0098 select upstreams round-robin or least-connections with
no health awareness: a dead or hung upstream keeps receiving its
share of requests and every one fails (502 or timeout) until it
recovers. Active health probing was considered but adds background
traffic, probe endpoints to configure, and another failure domain.

## Decision

Reactive, failure-driven health — no probing:

- Each upstream tracks `consecutive_failures` (transport-level
  failures only: `done` status != CFW_OK; any HTTP status counts as
  success) and a `down_deadline`.
- `cfw_http_proxy_options_t.upstream_failure_threshold` (default 3)
  consecutive failures mark the upstream down until
  `upstream_retry_cooldown` (default 30 s) after the last failure —
  a sliding cooldown refreshed by each further failure.
- `cfw_hp_pick_upstream` skips down upstreams for both round-robin
  and least-connections selection. When EVERY upstream is down the
  health filter is bypassed — a fully degraded pool still serves
  (last-resort behaviour beats refusing all traffic).
- A successful exchange resets the failure count; after the cooldown
  expires the upstream is eligible again and the next request is the
  probe — success clears the state, failure re-arms the cooldown
  after one strike (the count is already past threshold).

All state lives on the proxy loop thread inside dispatch/done.

## Consequences

- Dead upstreams shed load within `threshold` requests instead of
  failing forever; recovery needs no probe traffic.
- A flapping upstream oscillates between cooldown and one-strike
  re-down — bounded by the cooldown, never a hot loop.
- Threshold/cooldown are per-proxy options; per-upstream overrides
  are deliberately out of scope.
