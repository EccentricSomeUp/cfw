/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#ifndef CFW_METRICS_H
#define CFW_METRICS_H

#include <cfw/buffer.h>
#include <cfw/http.h>
#include <cfw/status.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Bounded-cardinality metrics registry (ADR 0082).
 *
 * Instruments (counters, gauges, histograms) are registered once and
 * referenced by a small integer id. There is deliberately NO label
 * API: dimensionality is expressed as separate instrument names
 * chosen at registration time, and names must be compile-time
 * constants — never request-derived. Cardinality is bounded by
 * construction: a fixed instrument capacity, no dynamic series, and
 * validated names (`[A-Za-z_][A-Za-z0-9_]*`, max 128 chars, unique
 * across all kinds).
 *
 * The registry is single-threaded like the rest of cfw; share it
 * across threads only with external synchronization (cfw/sync.h).
 * The module defines NO exposition format — cfw_metrics_visit hands
 * read-only snapshots to the application, which renders Prometheus,
 * OTLP, or anything else.
 *
 * cfw_metrics_http_init/observe provide the fixed-series HTTP
 * helper: ~15 predeclared instruments covering request counts by
 * method, 4xx/5xx error counts, a duration histogram, and request/
 * response byte totals. Call observe once per completed request —
 * typically from the cfw_request_done_fn audit hook (ADR 0055).
 */

#define CFW_METRIC_NAME_MAX 128u
#define CFW_METRIC_MAX_INSTRUMENTS_DEFAULT 256u

typedef struct cfw_metrics cfw_metrics_t;
typedef uint32_t cfw_metric_id_t;

/* CFW_METRIC_ID_INVALID is never a valid instrument id. */
#define CFW_METRIC_ID_INVALID UINT32_MAX

typedef enum cfw_metric_kind {
    CFW_METRIC_COUNTER = 0,
    CFW_METRIC_GAUGE,
    CFW_METRIC_HISTOGRAM
} cfw_metric_kind_t;

typedef struct cfw_metrics_options {
    /* Maximum registered instruments; 0 selects the default (256). */
    size_t max_instruments;
} cfw_metrics_options_t;

CFW_API cfw_status_t cfw_metrics_create(
    const cfw_metrics_options_t *options, cfw_metrics_t **out);
CFW_API void cfw_metrics_destroy(cfw_metrics_t *metrics);

/* Registers an instrument and returns its id via id_out. `name`
 * must satisfy [A-Za-z_][A-Za-z0-9_]* and be unique across all
 * kinds. For histograms, `bounds`/`bound_count` define the bucket
 * upper bounds in the observation's own units (sorted ascending,
 * duplicates rejected); there is always an implicit +Inf bucket.
 * Returns CFW_ERROR_INVALID_ARGUMENT for bad names/bounds/NULL,
 * CFW_ERROR_NOMEM when the registry is full or allocation fails. */
CFW_API cfw_status_t cfw_metrics_register(cfw_metrics_t *metrics,
                                         cfw_metric_kind_t kind,
                                         const char *name,
                                         const int64_t *bounds,
                                         size_t bound_count,
                                         cfw_metric_id_t *id_out);

/* Counter: adds `delta` (may be negative; saturation at int64
 * limits). CFW_ERROR_INVALID_ARGUMENT for a bad id. */
CFW_API cfw_status_t cfw_metrics_counter_add(cfw_metrics_t *metrics,
                                            cfw_metric_id_t id,
                                            int64_t delta);

/* Gauge: sets or adds the current value. Same error contract. */
CFW_API cfw_status_t cfw_metrics_gauge_set(cfw_metrics_t *metrics,
                                          cfw_metric_id_t id, int64_t value);
CFW_API cfw_status_t cfw_metrics_gauge_add(cfw_metrics_t *metrics,
                                          cfw_metric_id_t id, int64_t delta);

/* Histogram: observes one value (same units as its bounds).
 * Same error contract. */
CFW_API cfw_status_t cfw_metrics_histogram_observe(cfw_metrics_t *metrics,
                                                  cfw_metric_id_t id,
                                                  int64_t value);

typedef struct cfw_metric_snapshot {
    cfw_metric_id_t id;
    cfw_metric_kind_t kind;
    const char *name;
    /* COUNTER/GAUGE: current value. */
    int64_t value;
    /* HISTOGRAM only: `bound_count` upper bounds (ascending),
     * `bucket_counts` has bound_count+1 entries — counts per bucket,
     * NOT cumulative; `sum` is the total of all observations. */
    const int64_t *bounds;
    const uint64_t *bucket_counts;
    size_t bound_count;
    int64_t sum;
} cfw_metric_snapshot_t;

typedef cfw_status_t (*cfw_metrics_visit_fn)(
    const cfw_metric_snapshot_t *snapshot, void *user);

/* Visits every registered instrument in registration order.
 * Returning non-OK from fn stops iteration and propagates the
 * status. */
CFW_API cfw_status_t cfw_metrics_visit(cfw_metrics_t *metrics,
                                      cfw_metrics_visit_fn fn, void *user);

/* --- Fixed-series HTTP helper (ADR 0082) --- */

/* Caller-allocated handle holding the fixed series' instrument ids.
 * Initialize once per registry, then observe per request. All fields
 * are instrument ids; CFW_METRIC_ID_INVALID marks an unregistered
 * series (init failed partway — check the return status). */
typedef struct cfw_metrics_http {
    /* Indexed by cfw_http_method_t value (0..9); "other" bucket for
     * UNKNOWN/out-of-range methods. */
    cfw_metric_id_t requests_by_method[10];
    cfw_metric_id_t errors_4xx;
    cfw_metric_id_t errors_5xx;
    cfw_metric_id_t duration_ns; /* histogram, bounds in ns */
    cfw_metric_id_t request_bytes;
    cfw_metric_id_t response_bytes;
} cfw_metrics_http_t;

/* Registers the fixed HTTP series on `metrics`. Idempotent per
 * registry ONLY if the app keeps one cfw_metrics_http_t per
 * registry — re-calling init registers duplicate names and fails
 * with CFW_ERROR_INVALID_ARGUMENT. */
CFW_API cfw_status_t cfw_metrics_http_init(cfw_metrics_t *metrics,
                                          cfw_metrics_http_t *http);

/* Records one completed request: increments the method counter,
 * the 4xx/5xx error counter when status >= 400, observes
 * `duration_ns` in the duration histogram, and adds the byte
 * counters. status is the final HTTP status; method UNKNOWN maps to
 * the "other" bucket. */
CFW_API cfw_status_t cfw_metrics_http_observe(cfw_metrics_t *metrics,
                                             cfw_metrics_http_t *http,
                                             cfw_http_method_t method,
                                             int status,
                                             int64_t duration_ns,
                                             uint64_t request_bytes,
                                             uint64_t response_bytes);

/* --- Prometheus text exposition (Phase 13) --- */

/* Appends the Prometheus text exposition format (0.0.4) for every
 * registered instrument to `out`. Counter/gauge instruments emit one
 * sample each; histograms emit cumulative `le` buckets (the implicit
 * +Inf bucket equals the total observation count), `_sum`, and
 * `_count`. Instrument names are already validated to the Prometheus
 * metric-name grammar, so no escaping is needed; there are no labels
 * by design — cardinality cannot grow at render time.
 *
 * `out` must be initialized (cfw_buffer_init) and is appended to,
 * never cleared. Returns CFW_OK, or CFW_ERROR_NOMEM when the buffer
 * cannot grow. */
CFW_API cfw_status_t cfw_metrics_prometheus_render(
    cfw_metrics_t *metrics, cfw_buffer_t *out);

#ifdef __cplusplus
}
#endif

#endif /* CFW_METRICS_H */
