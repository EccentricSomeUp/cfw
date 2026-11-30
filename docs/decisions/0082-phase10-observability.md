<!-- SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 -->

# ADR 0082: Observability primitives — metrics, trace context, audit schema

- Status: Accepted
- Date: 2026-11-30

## Context

Phase 10 of `docs/roadmap.md` calls for observability and operations
support: structured request/trace context hooks, a metrics interface
with stable naming and high-cardinality-safe defaults, liveness/
readiness guidance, and an audit-event schema extension building on
the ADR 0055 completion hook.

The framework deliberately has no metrics or tracing dependency —
adding one would violate the dependency-free design center. What it
CAN provide is the small, stable substrate applications need:

- a bounded-cardinality metrics registry so apps don't hand-roll
  label maps (the classic source of unbounded memory and TSDB
  explosions),
- W3C trace-context helpers so `traceparent` propagation is correct
  by construction rather than per-app regex,
- a route-pattern field on the audit record — the single most
  valuable observability dimension, currently unavailable because
  `cfw_route_t` discards the pattern text after parsing,
- deployment guidance separating liveness from readiness.

## Decision

### `cfw/metrics.h` — bounded metrics registry

- `cfw_metrics_t` is an opaque heap registry
  (`cfw_metrics_create`/`cfw_metrics_destroy`, pollset-style).
- Instruments are registered once and referenced by a small integer
  id — `cfw_metrics_register_counter`, `_gauge`, `_histogram` —
  returning `cfw_metric_id_t`. Names are validated at registration:
  `[a-zA-Z_:][a-zA-Z0-9_:]*`, max 128 chars, unique per kind. This is
  the stable-naming contract; documentation states names must be
  compile-time constants, never request-derived.
- Operations: `cfw_metrics_counter_add`, `cfw_metrics_gauge_set` /
  `_add`, `cfw_metrics_histogram_observe` (fixed bucket bounds given
  at registration, stored as cumulative counts + sum). All values
  are `int64_t`/`uint64_t` — no floating point.
- `cfw_metrics_visit(m, fn, user)` iterates instruments for
  exposition; the module defines NO output format — apps render to
  Prometheus/OTLP/etc. themselves.
- Cardinality is bounded BY CONSTRUCTION: instruments exist only via
  explicit registration, ids are u32, and the registry has a fixed
  capacity option (`max_instruments`). There is no label API in v1 —
  dimensionality is expressed as separate instrument names chosen at
  registration time.

### `cfw_metrics_http_observe` — fixed-series HTTP helper

One call per completed request (typically from the ADR 0055 audit
hook or a middleware epilogue) records into a FIXED internal series
set — no dynamic names, ~16 instruments total:

- `cfw_http_requests_{method}_total` — one counter per HTTP method
  (get/post/put/delete/head/options/patch/trace/connect/other), so
  method slicing costs a fixed 10 series
- `cfw_http_errors_4xx_total`, `cfw_http_errors_5xx_total` — status
  >= 400 bucketed by class (per-status codes would be unbounded)
- `cfw_http_request_duration_seconds` — histogram, fixed buckets
  [0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, +Inf]
- `cfw_http_request_bytes_total`, `cfw_http_response_bytes_total` —
  counters summing payload bytes

Signature: `cfw_metrics_http_observe(metrics, method, status,
duration_ns, request_bytes, response_bytes)`. Per-path or per-route
dimensionality is deliberately unsupported — route patterns belong
in logs/audit (see below), not metric labels.

### `cfw/trace.h` — W3C traceparent helpers

- `cfw_traceparent_parse(view, out)` — validates the W3C
  `traceparent` header format `00-<32hex>-<16hex>-<2hex>`: version
  `00` only (future versions pass through per spec — accept any
  2-hex version but require the 00 layout), trace-id and parent-id
  must be 32/16 lowercase-or-uppercase hex with at least one nonzero
  nibble each, flags exactly 2 hex. Returns the parsed fields.
- `cfw_traceparent_format(...)` — renders a valid header value.
- `cfw_traceparent_is_valid(view)` — cheap predicate.
- Deliberately NO dispatch integration: the framework's
  `request_id` (ADR 0079) already provides correlation; trace
  context is an application-layer concern layered on top. Apps
  parse inbound `traceparent` in middleware/handlers, keep it in
  their request context, and format it for outbound `cfw_http_client`
  calls. Documented in the header.

### Audit-event schema extension (ADR 0055)

- `cfw_request_record_t` gains `route_pattern` (strview, appended
  last per the struct-extension convention): the registered route
  pattern (e.g. `/users/{id}`) when a route matched, empty
  otherwise. This is the bounded-cardinality dimension metrics and
  logs need — raw `target` has unbounded cardinality and stays for
  debugging only.
- Requires `cfw_route_t` to retain its pattern: `cfw_router_add`
  already receives the pattern strview; the router copies it into
  the route's arena allocation. New accessor
  `cfw_route_pattern(const cfw_route_t *, cfw_strview_t *out)`.
  Internal-only change plus one additive public accessor — no ABI
  break (opaque type).

### Operations documentation

New `docs/operations.md` covering:

- liveness vs readiness: readiness MAY depend on subsystems
  (listen socket bound, TLS ctx initialized); liveness must answer
  "is the process wedged" only — never gate liveness on dependency
  outages or the process will restart-loop.
- Metrics exposition guidance: `cfw_metrics_visit` → text format is
  the app's choice; names are `cfw_`-prefixed snake_case per the
  naming contract.
- Request-ID + traceparent correlation pattern across logs, audit
  records, and outbound calls.

## Alternatives considered

- **Pull-based metrics with labels**: rejected — label maps are the
  cardinality-explosion vector the roadmap warns about; fixed
  predeclared series give the 90% case safely. Apps needing exotic
  dimensionality register explicit instruments.
- **OpenTelemetry SDK integration**: rejected — third-party
  dependency, violates design center; the registry + visit API is
  exporter-agnostic.
- **Histogram with dynamic buckets**: rejected — buckets are part of
  the instrument definition (registration-time), keeping observe()
  O(1) and exposition deterministic.
- **Trace context inside dispatch**: rejected — request_id already
  covers correlation; traceparent is app-layer propagation, and
  baking W3C semantics into dispatch would couple the framework to
  one tracing standard.
- **Storing route pattern as NUL-terminated string**: rejected —
  strview into arena storage matches the zero-copy convention.

## Consequences

- New `cfw/metrics.h`, `cfw/trace.h` modules; `cfw/route.h` gains one
  accessor; `cfw/server.h` record gains a trailing field (ABI-safe
  per convention); `src/cfw/route.c` retains pattern text in arena.
- Security review: metrics registry is fixed-capacity (DoS-safe by
  construction); traceparent parser is a bounded hex parser —
  covered by parser/bounds audit items.
- MINOR release material (v1.3.0 candidate along with Phase 9).
- Apps still write their own exposition/trace exporters — documented
  as intentional.
