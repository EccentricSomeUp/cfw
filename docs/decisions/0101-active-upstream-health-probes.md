# ADR 0101: Active L7 upstream health probes

- Status: accepted
- Date: 2026-11-30
- Supersedes: none
- Related: ADR 0094 (async HTTP client), ADR 0096 (L7 reverse proxy),
  ADR 0098 (least-connections scheduling), ADR 0099 (reactive upstream
  health), ADR 0100 (streaming request bodies)

## Context

ADR 0099 added reactive upstream health: an upstream that fails
`upstream_failure_threshold` consecutive transport-level exchanges is
skipped for `upstream_retry_cooldown`. That only reacts to real
traffic — an upstream that dies while idle stays in rotation until the
next request fails, and a recovered upstream is not noticed until the
cooldown expires *and* a real request succeeds.

The proxy roadmap listed active L7 health probes as the remaining open
item. This ADR adds opt-in active probing on top of the ADR 0099
machinery rather than a parallel health model.

## Decision

`cfw_http_proxy_options_t` gains three appended fields:

- `health_check_path`: when non-NULL and non-empty, enables probes.
  The value is an origin-form request target (must begin with `/`,
  length bounded) issued as `GET <path>`; the proxy copies the string
  at create. NULL/empty disables probing entirely — default off.
- `health_check_interval`: delay between probe starts per upstream;
  0 selects 10 seconds.
- `health_check_timeout`: per-probe deadline override; 0 selects the
  client default `request_timeout`.

Each enabled upstream is probed through the same shared
`cfw_http_async_client_t` used for proxied traffic, so probes inherit
TLS upstreams, keep-alive pooling, connect/request timeouts, and the
connection budget. A probe is a bodyless `GET` with `host` set to the
upstream authority; it never touches `upstream.active`, so
least-connections scheduling is unaffected.

Probe verdicts feed the ADR 0099 counters directly:

- **Healthy**: the exchange completed *and* the response status is
  below 500. Resets `consecutive_failures` and clears `down_deadline`,
  so a recovered upstream rejoins selection at the next probe rather
  than waiting out the cooldown.
- **Unhealthy**: transport failure (connect/IO/timeout/protocol) or a
  complete response with status >= 500. Increments
  `consecutive_failures`; crossing `upstream_failure_threshold` marks
  the upstream down for `upstream_retry_cooldown`, refreshed by
  further failures — identical semantics to proxied requests.

Probes continue while an upstream is down (on the same interval), so
recovery is detected proactively. At most one probe per upstream is in
flight; `perform` failures (pending queue full) retry on the next step
without consuming the interval.

The first probe for each upstream is scheduled one interval after
create; deadlines are paced from dispatch, not completion, so a hung
probe cannot compress the schedule.

## Consequences

- Idle upstreams are checked continuously; the reactive cooldown now
  measures *probe*-confirmed downtime, not just observed request
  failures.
- Probe traffic is real HTTP load on upstreams — operators should
  point `health_check_path` at a cheap endpoint. Disabled by default,
  so existing deployments are unaffected.
- Probes share the async client's connection/pending budgets; with
  many upstreams and a small `max_connections`, probes queue behind
  real traffic (and vice versa). Bounded by `upstream_count` <= 64.
- A 5xx response counts as unhealthy even though the transport
  succeeded — deliberate: a health endpoint returning 503 means the
  upstream is not serving. Operators wanting transport-only checks can
  point at an endpoint that never 5xxs.
- The API is additive: new trailing option fields and one query
  function (`cfw_http_proxy_upstream_down`) for observability.

## Alternatives considered

- **TCP-connect-only probes:** rejected; cheaper but cannot distinguish
  a listening socket from a serving HTTP stack, and would need a
  separate code path duplicating TLS/connect logic the async client
  already owns.
- **Separate probe client/pool:** rejected; doubles connection state
  and bypasses the keep-alive pool, adding load for no isolation the
  shared bounded client does not already provide.
- **Probe-result hysteresis (N successes to recover):** rejected for
  v1; a single healthy probe clears the cooldown. Flapping upstreams
  are better handled by tuning `upstream_retry_cooldown`.
- **Always-on probing:** rejected; health endpoints are
  deployment-specific and unrequested traffic is a surprising default.

## Verification

- Unit tests cover: probe success keeping an upstream in rotation,
  probe failure marking it down and skipping selection, recovery via a
  later successful probe, disabled-by-default behavior, and probe
  traffic not inflating `upstream.active`.
- Sanitizer and TSan presets cover the new callback and scheduling
  paths.
