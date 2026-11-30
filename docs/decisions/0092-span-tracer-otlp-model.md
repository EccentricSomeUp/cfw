# ADR 0092: Bounded span tracer with OTLP-compatible data model

- Status: accepted
- Date: 2025-11-30
- Phase: 13 (performance and operational depth)

## Context

Phase 10 (ADR 0082) added W3C `traceparent` propagation helpers and
the roadmap's Phase 13 calls for "structured tracing export
compatible with OTLP/HTTP semantics — cfw emits span data; an
exporter remains an application concern."

The framework therefore needs a span model and collection mechanism
whose fields map cleanly onto OTLP `Span`/`SpanContext`/
`KeyValue`/`Status` so an application-side exporter can serialize to
OTLP/HTTP (protobuf or JSON) without re-modeling. It must not pull in
a tracing dependency, a gRPC/protobuf stack, or an exporter — those
remain application concerns, matching how `cfw_metrics_visit` hands
snapshots to the app for Prometheus/OTLP rendering.

## Decision

Add `cfw_tracer_t` (`include/cfw/tracer.h`, `src/cfw/tracer.c`):

- **Span lifecycle**: `cfw_span_start` creates a span from a name,
  kind, and optional parent context; `cfw_span_end` stamps the end
  time and completes it. Attributes and status are set while the
  span is open.
- **Context propagation**: a span's context is a `cfw_traceparent_t`
  (trace id, span id as parent-id, flags) — the same type the
  existing helpers parse/format, so W3C propagation needs no new
  code. `cfw_span_context` exposes it; sampled-ness rides in the
  flags byte (bit 0x01).
- **OTLP field alignment**: span kind values match OTLP `SpanKind`
  (UNSPECIFIED/INTERNAL/SERVER/CLIENT/PRODUCER/CONSUMER = 0..5);
  status codes match OTLP `StatusCode` (UNSET/OK/ERROR = 0..2);
  timestamps are Unix-epoch nanoseconds (`int64_t`), matching OTLP
  `start_time_unix_nano`/`end_time_unix_nano`. Attribute values
  support the OTLP scalar subset: string, bool, int64, double.
- **Bounded storage**: at most `max_spans` span slots exist
  (open + completed), each with fixed caps on attribute count,
  name/status-message lengths, and attribute string lengths — no
  allocation after `cfw_tracer_create`, so a tracer cannot become a
  memory or cardinality liability. When every slot is in use,
  `cfw_span_start` fails `CFW_ERROR_NOMEM`; the application decides
  whether tracing is worth a slot, which is the sampling decision
  point.
- **Collection**: `cfw_tracer_drain` visits completed spans
  oldest-first and removes them, handing `const cfw_span_record_t`
  snapshots (strviews point into tracer-owned storage, valid only
  for the visit) to an application callback. This is the same
  snapshot/visit contract as `cfw_metrics_visit`.
- **Threading**: single-threaded like the rest of cfw; share across
  threads only with external synchronization.
- **Clock**: a new `cfw_time_wall_now_ns` helper returns Unix-epoch
  nanoseconds for span timestamps (OTLP requires wall time, unlike
  the monotonic `cfw_time_now` used for timeouts).

## Consequences

- Applications get end-to-end trace contexts (inbound
  `traceparent` → `cfw_traceparent_parse` → span parent → outbound
  `cfw_traceparent_format`) and a drain point to feed an OTLP/HTTP
  exporter of their choosing.
- No exporter, sampler pipeline, or span-processor chain in v1;
  sampling is the application's decision at `cfw_span_start` time
  (it chooses whether to start a span at all, or clears the sampled
  flag on the propagated context).
- Span events and links (OTLP `Event`/`Link`) are deferred; the
  record layout leaves room but v1 does not emit them.
- Fixed caps mean very attribute-heavy instrumentation truncates or
  rejects rather than growing — consistent with the metrics
  registry's cardinality-by-construction philosophy.
