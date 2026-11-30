/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#ifndef CFW_TRACER_H
#define CFW_TRACER_H

#include <cfw/status.h>
#include <cfw/strview.h>
#include <cfw/time.h>
#include <cfw/trace.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Bounded span tracer with an OTLP-compatible data model (ADR 0092).
 *
 * cfw_tracer_t records spans and hands completed ones to the
 * application via cfw_tracer_drain — cfw emits span data; exporting
 * to OTLP/HTTP (protobuf or JSON), Jaeger, or anything else remains
 * an application concern, exactly like cfw_metrics_visit hands
 * snapshots to the app for Prometheus rendering.
 *
 * Field alignment with OTLP:
 *   - cfw_span_kind_t values match OTLP SpanKind (0..5).
 *   - cfw_span_status_code_t values match OTLP StatusCode (0..2).
 *   - Timestamps are Unix-epoch nanoseconds, matching OTLP
 *     start_time_unix_nano / end_time_unix_nano.
 *   - Trace context is the existing cfw_traceparent_t (W3C), whose
 *     parent-id field carries the span id — the same value OTLP
 *     calls span_id.
 *
 * Bounds are fixed at creation: at most `max_spans` span slots
 * (open + completed) exist, each with at most CFW_SPAN_MAX_ATTRIBUTES
 * attributes and fixed-size name/key/value buffers. When no slot is
 * free, cfw_span_start fails CFW_ERROR_NOMEM — the application
 * decides whether tracing is worth a slot (this is the sampling
 * decision point). A tracer therefore cannot grow without bound.
 *
 * The tracer is single-threaded like the rest of cfw; share it
 * across threads only with external synchronization (cfw/sync.h).
 * cfw_trace_span_t handles must not be used after cfw_span_end — the slot
 * may be recycled by a later span.
 */

#define CFW_TRACER_MAX_SPANS_DEFAULT 256u
#define CFW_SPAN_NAME_MAX 128u
#define CFW_SPAN_MAX_ATTRIBUTES 16u
#define CFW_SPAN_ATTR_KEY_MAX 64u
#define CFW_SPAN_ATTR_STRING_MAX 256u
#define CFW_SPAN_STATUS_MESSAGE_MAX 256u

typedef struct cfw_tracer cfw_tracer_t;
typedef struct cfw_trace_span cfw_trace_span_t;

/* OTLP SpanKind values (opentelemetry.proto trace.v1.Span.SpanKind). */
typedef enum cfw_span_kind {
    CFW_SPAN_KIND_UNSPECIFIED = 0,
    CFW_SPAN_KIND_INTERNAL = 1,
    CFW_SPAN_KIND_SERVER = 2,
    CFW_SPAN_KIND_CLIENT = 3,
    CFW_SPAN_KIND_PRODUCER = 4,
    CFW_SPAN_KIND_CONSUMER = 5
} cfw_span_kind_t;

/* OTLP StatusCode values (opentelemetry.proto trace.v1.StatusCode). */
typedef enum cfw_span_status_code {
    CFW_SPAN_STATUS_UNSET = 0,
    CFW_SPAN_STATUS_OK = 1,
    CFW_SPAN_STATUS_ERROR = 2
} cfw_span_status_code_t;

/* OTLP AnyValue scalar subset. STRING carries a strview (bytes are
 * copied into span storage); the numeric/bool forms are by value. */
typedef enum cfw_span_attr_type {
    CFW_SPAN_ATTR_STRING = 0,
    CFW_SPAN_ATTR_BOOL,
    CFW_SPAN_ATTR_INT,
    CFW_SPAN_ATTR_DOUBLE
} cfw_span_attr_type_t;

typedef struct cfw_span_attr_value {
    cfw_span_attr_type_t type;
    union {
        cfw_strview_t string;
        int boolean;
        int64_t integer;
        double real;
    } as;
} cfw_span_attr_value_t;

/* One attribute as stored on a span and exposed to drain visitors.
 * `key` is NUL-terminated; STRING values are exposed as strviews into
 * tracer-owned storage valid only for the duration of the visit. */
typedef struct cfw_span_attribute {
    const char *key;
    cfw_span_attr_value_t value;
} cfw_span_attribute_t;

typedef struct cfw_tracer_options {
    /* Total span slots (open + completed); 0 selects the default
     * (256). There is no hard maximum beyond addressable memory, but
     * each slot costs ~4 KiB — size deliberately. */
    size_t max_spans;
} cfw_tracer_options_t;

typedef struct cfw_span_start_options {
    /* Span name: NUL-terminated, 1..CFW_SPAN_NAME_MAX chars. */
    const char *name;
    cfw_span_kind_t kind;
    /* Optional parent context (e.g. parsed from an inbound
     * `traceparent` header). When non-NULL the child inherits the
     * parent's trace id and flags; when NULL a fresh trace id is
     * generated. */
    const cfw_traceparent_t *parent;
    /* Trace flags for the new context (bit 0x01 = sampled). OR-ed
     * over the inherited flags when a parent is given; only the low
     * 8 bits are kept. */
    unsigned flags;
} cfw_span_start_options_t;

/* One completed span as handed to cfw_tracer_drain visitors.
 * All pointers reference tracer-owned storage and are valid only
 * for the duration of the visit callback. */
typedef struct cfw_span_record {
    /* W3C context: trace_id is the trace, parent_id carries THIS
     * span's id (what a child would use as its parent), flags holds
     * the sampled bit. Convert with cfw_traceparent_format for
     * outbound propagation. */
    cfw_traceparent_t context;
    const char *name;
    /* Unix-epoch nanoseconds (OTLP start/end_time_unix_nano). */
    int64_t start_unix_nano;
    int64_t end_unix_nano;
    cfw_span_kind_t kind;
    cfw_span_status_code_t status;
    /* Non-NULL only when a status message was set; NUL-terminated. */
    const char *status_message;
    const cfw_span_attribute_t *attributes;
    size_t attribute_count;
} cfw_span_record_t;

typedef cfw_status_t (*cfw_span_visit_fn)(const cfw_span_record_t *record,
                                          void *user);

CFW_API cfw_status_t cfw_tracer_create(
    const cfw_tracer_options_t *options, cfw_tracer_t **out);
CFW_API void cfw_tracer_destroy(cfw_tracer_t *tracer);

/* Starts a span. Fails CFW_ERROR_NOMEM when every slot is in use —
 * the application decides whether tracing is worth a slot (this is
 * the sampling decision point). */
CFW_API cfw_status_t cfw_span_start(cfw_tracer_t *tracer,
                                   const cfw_span_start_options_t *options,
                                   cfw_trace_span_t **out);

/* Returns the span's W3C context for propagation to children or
 * outbound requests. */
CFW_API cfw_status_t cfw_span_context(const cfw_trace_span_t *span,
                                      cfw_traceparent_t *out);

/* Appends an attribute. Duplicate keys are allowed (OTLP repeats
 * KeyValue pairs). Fails CFW_ERROR_NOMEM at CFW_SPAN_MAX_ATTRIBUTES,
 * CFW_ERROR_OVERFLOW when a string value exceeds
 * CFW_SPAN_ATTR_STRING_MAX, CFW_ERROR_INVALID_ARGUMENT for a bad
 * key (empty, > CFW_SPAN_ATTR_KEY_MAX, or non-UTF8 is NOT checked —
 * OTLP requires UTF-8 but validation is the exporter's concern) or
 * a finished span. */
CFW_API cfw_status_t cfw_span_set_attribute(cfw_trace_span_t *span,
                                        const char *key,
                                        const cfw_span_attr_value_t *value);

/* Sets the span's OTLP status. `message` may be NULL (no message);
 * when non-NULL it is copied, NUL-terminated, up to
 * CFW_SPAN_STATUS_MESSAGE_MAX bytes. */
CFW_API cfw_status_t cfw_span_set_status(cfw_trace_span_t *span,
                                         cfw_span_status_code_t code,
                                         const char *message,
                                         size_t message_len);

/* Completes the span: stamps the end time and moves it to the
 * completed queue for cfw_tracer_drain. Returns
 * CFW_ERROR_INVALID_ARGUMENT on a NULL/already-ended span, or
 * CFW_ERROR_UNAVAILABLE if the wall clock fails (the span stays
 * open and may be retried). cfw_trace_span_t must not be used after a
 * successful end — the slot may be recycled by a later span. */
CFW_API cfw_status_t cfw_span_end(cfw_trace_span_t *span);

/* Visits completed spans oldest-first, removing each visited span
 * and recycling its slot. Returning non-OK from fn stops the drain;
 * unvisited spans remain queued. */
CFW_API cfw_status_t cfw_tracer_drain(cfw_tracer_t *tracer,
                                      cfw_span_visit_fn fn, void *user);

#ifdef __cplusplus
}
#endif

#endif /* CFW_TRACER_H */
