<!-- SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 -->

# Operations guidance

Deployment and runtime guidance for `cfw` applications. For build,
testing, and release procedure see `docs/process/`; for the request
audit hook see ADR 0055 and `include/cfw/server.h`.

## Liveness vs readiness

The two probes answer different questions and MUST NOT be conflated:

- **Readiness** — "should this instance receive traffic?" May depend
  on subsystems: the listen socket must be bound, the TLS context
  (if used) initialized, and any application-level warmup (caches,
  schema checks) complete. A not-ready instance should be removed
  from rotation without being restarted.
- **Liveness** — "is the process wedged?" Must answer only whether
  the process can make progress. Do NOT gate liveness on dependency
  outages (database down, upstream unreachable, disk full): a
  dependency failure would then restart-loop every instance exactly
  when the dependency recovers least, amplifying the outage. If the
  event loop is alive — `cfw_server_step` is being called and
  returning — the process is live, full stop.

A common correct split for a `cfw_server_t` app: readiness = listen
fd valid + TLS ctx present when configured; liveness = a heartbeat
counter incremented inside the server loop (or simply "process
responds on a management socket").

## Metrics

`cfw/metrics.h` (ADR 0082) provides a bounded registry: instruments
are registered once and referenced by id, names are validated
(`[A-Za-z_][A-Za-z0-9_]*`, unique, compile-time constants), and
there is no label API — cardinality is bounded by construction.

- For HTTP services, `cfw_metrics_http_init` +
  `cfw_metrics_http_observe` record ~15 fixed instruments
  (`cfw_http_requests_{method}_total`, `cfw_http_errors_{4xx,5xx}_total`,
  `cfw_http_request_duration_ns`, byte totals). Call observe once per
  completed request from the `cfw_request_done_fn` audit hook — it
  already carries status, byte counts, and duration.
- Render metrics your own way: `cfw_metrics_visit` yields
  read-only snapshots; the framework intentionally defines no output
  format. Prometheus text exposition is a straightforward mapping
  (counter/gauge → single sample, histogram → `_bucket{le=...}` +
  `_sum`/`_count`).
- Never register instruments with request-derived names (paths,
  IDs, tokens) — that reintroduces the unbounded-cardinality problem
  the design prevents. Use the audit record's `route_pattern` for
  per-route analysis in logs/traces instead.

## Correlation: request IDs and traces

Every request can carry a correlation ID end-to-end:

- Enable `cfw_dispatch_options_t.request_id_generate` /
  `request_id_adopt` / `request_id_echo` (ADR 0079). Handlers read
  `cfw_request_t.request_id`; the audit record exposes it as
  `cfw_request_record_t.request_id`; transports copy it out via
  `cfw_dispatch_request_info_t.request_id_buf`.
- For W3C trace context, parse the inbound `traceparent` header with
  `cfw_traceparent_parse` (`cfw/trace.h`), carry the
  `cfw_traceparent_t` in your request context alongside the request
  ID, and format it into outbound `cfw_http_client` headers so a
  trace spans services. `cfw_traceparent_generate` mints ids at
  trust boundaries.
- Log both values on every audit/access record; they are the join
  keys across logs, metrics annotations, and downstream traces.
