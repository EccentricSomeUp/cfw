// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

/* Must precede every CRT header: the strcpy call site below copies
 * into a malloc(strlen(name) + 1) destination. */
#if defined(_MSC_VER)
    #ifndef _CRT_SECURE_NO_WARNINGS
        #define _CRT_SECURE_NO_WARNINGS
    #endif
#endif

#include <cfw/metrics.h>

#include <ctype.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct cfw_metric {
    char *name;
    cfw_metric_kind_t kind;
    int64_t value;   /* COUNTER/GAUGE current value */
    int64_t sum;     /* HISTOGRAM total of observations */
    int64_t *bounds; /* HISTOGRAM upper bounds, bound_count entries */
    uint64_t *buckets; /* HISTOGRAM counts, bound_count+1 entries */
    size_t bound_count;
} cfw_metric_t;

struct cfw_metrics {
    size_t capacity;
    size_t count;
    cfw_metric_t *items;
};

static int cfw_metrics_name_valid(const char *name)
{
    size_t len;
    size_t i;

    if (name == NULL) {
        return 0;
    }
    len = strlen(name);
    if (len == 0 || len > CFW_METRIC_NAME_MAX) {
        return 0;
    }
    if (!isalpha((unsigned char)name[0]) && name[0] != '_') {
        return 0;
    }
    for (i = 1; i < len; ++i) {
        unsigned char c = (unsigned char)name[i];
        if (!isalnum(c) && c != '_') {
            return 0;
        }
    }
    return 1;
}

static int64_t cfw_metrics_add_sat(int64_t a, int64_t b)
{
    if (b > 0 && a > INT64_MAX - b) {
        return INT64_MAX;
    }
    if (b < 0 && a < INT64_MIN - b) {
        return INT64_MIN;
    }
    return a + b;
}

cfw_status_t cfw_metrics_create(const cfw_metrics_options_t *options,
                                cfw_metrics_t **out)
{
    cfw_metrics_t *m;
    size_t capacity;

    if (out == NULL) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    capacity = (options != NULL && options->max_instruments != 0)
                   ? options->max_instruments
                   : CFW_METRIC_MAX_INSTRUMENTS_DEFAULT;
    if (capacity == 0 || capacity > UINT32_MAX) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }

    m = (cfw_metrics_t *)calloc(1, sizeof(*m));
    if (m == NULL) {
        return CFW_ERROR_NOMEM;
    }
    m->items = (cfw_metric_t *)calloc(capacity, sizeof(*m->items));
    if (m->items == NULL) {
        free(m);
        return CFW_ERROR_NOMEM;
    }
    m->capacity = capacity;
    *out = m;
    return CFW_OK;
}

static void cfw_metrics_free_instrument(cfw_metric_t *item)
{
    free(item->name);
    free(item->bounds);
    free(item->buckets);
    memset(item, 0, sizeof(*item));
}

void cfw_metrics_destroy(cfw_metrics_t *metrics)
{
    size_t i;

    if (metrics == NULL) {
        return;
    }
    for (i = 0; i < metrics->count; ++i) {
        cfw_metrics_free_instrument(&metrics->items[i]);
    }
    free(metrics->items);
    free(metrics);
}

static int cfw_metrics_name_taken(const cfw_metrics_t *m, const char *name)
{
    size_t i;
    for (i = 0; i < m->count; ++i) {
        if (strcmp(m->items[i].name, name) == 0) {
            return 1;
        }
    }
    return 0;
}

static int cfw_metrics_bounds_valid(const int64_t *bounds,
                                    size_t bound_count)
{
    size_t i;
    if (bound_count == 0) {
        return bounds == NULL;
    }
    if (bounds == NULL) {
        return 0;
    }
    for (i = 1; i < bound_count; ++i) {
        if (bounds[i] <= bounds[i - 1]) {
            return 0;
        }
    }
    return 1;
}

cfw_status_t cfw_metrics_register(cfw_metrics_t *metrics,
                                  cfw_metric_kind_t kind, const char *name,
                                  const int64_t *bounds, size_t bound_count,
                                  cfw_metric_id_t *id_out)
{
    cfw_metric_t *item;

    if (metrics == NULL || id_out == NULL ||
        !cfw_metrics_name_valid(name) ||
        cfw_metrics_name_taken(metrics, name)) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    if (kind == CFW_METRIC_HISTOGRAM) {
        if (!cfw_metrics_bounds_valid(bounds, bound_count)) {
            return CFW_ERROR_INVALID_ARGUMENT;
        }
    } else if (bounds != NULL || bound_count != 0) {
        return CFW_ERROR_INVALID_ARGUMENT;
    } else if (kind != CFW_METRIC_COUNTER && kind != CFW_METRIC_GAUGE) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }

    if (metrics->count >= metrics->capacity) {
        return CFW_ERROR_NOMEM;
    }

    item = &metrics->items[metrics->count];
    memset(item, 0, sizeof(*item));
    item->name = (char *)malloc(strlen(name) + 1);
    if (item->name == NULL) {
        return CFW_ERROR_NOMEM;
    }
    strcpy(item->name, name);
    item->kind = kind;

    if (kind == CFW_METRIC_HISTOGRAM) {
        /* bound_count may be 0: a single implicit +Inf bucket. */
        item->buckets =
            (uint64_t *)calloc(bound_count + 1, sizeof(*item->buckets));
        if (bound_count > 0) {
            item->bounds =
                (int64_t *)malloc(bound_count * sizeof(*item->bounds));
        }
        if (item->buckets == NULL ||
            (bound_count > 0 && item->bounds == NULL)) {
            cfw_metrics_free_instrument(item);
            return CFW_ERROR_NOMEM;
        }
        if (bound_count > 0) {
            memcpy(item->bounds, bounds,
                   bound_count * sizeof(*item->bounds));
        }
        item->bound_count = bound_count;
    }

    *id_out = (cfw_metric_id_t)metrics->count;
    metrics->count++;
    return CFW_OK;
}

static cfw_metric_t *cfw_metrics_find(cfw_metrics_t *metrics,
                                      cfw_metric_id_t id,
                                      cfw_metric_kind_t kind)
{
    if (metrics == NULL || id >= metrics->count ||
        metrics->items[id].kind != kind) {
        return NULL;
    }
    return &metrics->items[id];
}

cfw_status_t cfw_metrics_counter_add(cfw_metrics_t *metrics,
                                     cfw_metric_id_t id, int64_t delta)
{
    cfw_metric_t *item = cfw_metrics_find(metrics, id, CFW_METRIC_COUNTER);
    if (item == NULL) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    item->value = cfw_metrics_add_sat(item->value, delta);
    return CFW_OK;
}

cfw_status_t cfw_metrics_gauge_set(cfw_metrics_t *metrics,
                                   cfw_metric_id_t id, int64_t value)
{
    cfw_metric_t *item = cfw_metrics_find(metrics, id, CFW_METRIC_GAUGE);
    if (item == NULL) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    item->value = value;
    return CFW_OK;
}

cfw_status_t cfw_metrics_gauge_add(cfw_metrics_t *metrics,
                                   cfw_metric_id_t id, int64_t delta)
{
    cfw_metric_t *item = cfw_metrics_find(metrics, id, CFW_METRIC_GAUGE);
    if (item == NULL) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    item->value = cfw_metrics_add_sat(item->value, delta);
    return CFW_OK;
}

cfw_status_t cfw_metrics_histogram_observe(cfw_metrics_t *metrics,
                                           cfw_metric_id_t id, int64_t value)
{
    cfw_metric_t *item = cfw_metrics_find(metrics, id, CFW_METRIC_HISTOGRAM);
    size_t bucket = 0;

    if (item == NULL) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    while (bucket < item->bound_count && value > item->bounds[bucket]) {
        bucket++;
    }
    if (item->buckets[bucket] < UINT64_MAX) {
        item->buckets[bucket]++;
    }
    item->sum = cfw_metrics_add_sat(item->sum, value);
    return CFW_OK;
}

cfw_status_t cfw_metrics_visit(cfw_metrics_t *metrics,
                               cfw_metrics_visit_fn fn, void *user)
{
    size_t i;
    cfw_status_t status;

    if (metrics == NULL || fn == NULL) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    for (i = 0; i < metrics->count; ++i) {
        cfw_metric_t *item = &metrics->items[i];
        cfw_metric_snapshot_t snap;

        memset(&snap, 0, sizeof(snap));
        snap.id = (cfw_metric_id_t)i;
        snap.kind = item->kind;
        snap.name = item->name;
        snap.value = item->value;
        snap.bounds = item->bounds;
        snap.bucket_counts = item->buckets;
        snap.bound_count = item->bound_count;
        snap.sum = item->sum;

        status = fn(&snap, user);
        if (status != CFW_OK) {
            return status;
        }
    }
    return CFW_OK;
}

/* Fixed HTTP series (ADR 0082). Method suffixes follow the
 * cfw_http_method_t ordering: index 0 is the "other" bucket, 1..9
 * map to the enum values directly. */
static const char *const cfw_metrics_method_names[10] = {
    "other", "get", "head", "post", "put", "delete",
    "connect", "options", "trace", "patch",
};

/* Duration histogram bounds in nanoseconds:
 * 1ms, 5ms, 10ms, 25ms, 50ms, 100ms, 250ms, 500ms, 1s, 2.5s, 5s. */
static const int64_t cfw_metrics_duration_bounds[] = {
    1000000ll,   5000000ll,   10000000ll,  25000000ll, 50000000ll,
    100000000ll, 250000000ll, 500000000ll, 1000000000ll, 2500000000ll,
    5000000000ll,
};

cfw_status_t cfw_metrics_http_init(cfw_metrics_t *metrics,
                                   cfw_metrics_http_t *http)
{
    char name[CFW_METRIC_NAME_MAX + 1];
    cfw_status_t status;
    size_t i;

    if (metrics == NULL || http == NULL) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    memset(http, 0, sizeof(*http));
    for (i = 0; i < sizeof(http->requests_by_method) /
                        sizeof(http->requests_by_method[0]);
         ++i) {
        http->requests_by_method[i] = CFW_METRIC_ID_INVALID;
    }
    http->errors_4xx = CFW_METRIC_ID_INVALID;
    http->errors_5xx = CFW_METRIC_ID_INVALID;
    http->duration_ns = CFW_METRIC_ID_INVALID;
    http->request_bytes = CFW_METRIC_ID_INVALID;
    http->response_bytes = CFW_METRIC_ID_INVALID;

    for (i = 0; i < 10; ++i) {
        int n = snprintf(name, sizeof(name), "cfw_http_requests_%s_total",
                         cfw_metrics_method_names[i]);
        if (n < 0 || (size_t)n >= sizeof(name)) {
            return CFW_ERROR_OVERFLOW;
        }
        status = cfw_metrics_register(metrics, CFW_METRIC_COUNTER, name,
                                      NULL, 0, &http->requests_by_method[i]);
        if (status != CFW_OK) {
            return status;
        }
    }

    status = cfw_metrics_register(metrics, CFW_METRIC_COUNTER,
                                  "cfw_http_errors_4xx_total", NULL, 0,
                                  &http->errors_4xx);
    if (status != CFW_OK) {
        return status;
    }
    status = cfw_metrics_register(metrics, CFW_METRIC_COUNTER,
                                  "cfw_http_errors_5xx_total", NULL, 0,
                                  &http->errors_5xx);
    if (status != CFW_OK) {
        return status;
    }
    status = cfw_metrics_register(
        metrics, CFW_METRIC_HISTOGRAM, "cfw_http_request_duration_ns",
        cfw_metrics_duration_bounds,
        sizeof(cfw_metrics_duration_bounds) /
            sizeof(cfw_metrics_duration_bounds[0]),
        &http->duration_ns);
    if (status != CFW_OK) {
        return status;
    }
    status = cfw_metrics_register(metrics, CFW_METRIC_COUNTER,
                                  "cfw_http_request_bytes_total", NULL, 0,
                                  &http->request_bytes);
    if (status != CFW_OK) {
        return status;
    }
    return cfw_metrics_register(metrics, CFW_METRIC_COUNTER,
                                "cfw_http_response_bytes_total", NULL, 0,
                                &http->response_bytes);
}

cfw_status_t cfw_metrics_http_observe(cfw_metrics_t *metrics,
                                      cfw_metrics_http_t *http,
                                      cfw_http_method_t method, int status,
                                      int64_t duration_ns,
                                      uint64_t request_bytes,
                                      uint64_t response_bytes)
{
    size_t midx;
    cfw_status_t rc;
    cfw_status_t result = CFW_OK;

    if (metrics == NULL || http == NULL) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    midx = (method >= CFW_HTTP_METHOD_GET && method <= CFW_HTTP_METHOD_PATCH)
               ? (size_t)method
               : 0;

    rc = cfw_metrics_counter_add(metrics, http->requests_by_method[midx], 1);
    if (rc != CFW_OK) {
        result = rc;
    }
    if (status >= 400 && status < 500) {
        rc = cfw_metrics_counter_add(metrics, http->errors_4xx, 1);
        if (rc != CFW_OK) {
            result = rc;
        }
    } else if (status >= 500) {
        rc = cfw_metrics_counter_add(metrics, http->errors_5xx, 1);
        if (rc != CFW_OK) {
            result = rc;
        }
    }
    rc = cfw_metrics_histogram_observe(metrics, http->duration_ns,
                                       duration_ns < 0 ? 0 : duration_ns);
    if (rc != CFW_OK) {
        result = rc;
    }
    rc = cfw_metrics_counter_add(metrics, http->request_bytes,
                                 (int64_t)request_bytes);
    if (rc != CFW_OK) {
        result = rc;
    }
    rc = cfw_metrics_counter_add(metrics, http->response_bytes,
                                 (int64_t)response_bytes);
    if (rc != CFW_OK) {
        result = rc;
    }
    return result;
}

/* --- Prometheus text exposition (Phase 13) --- */

static cfw_status_t cfw_metrics_renderf(cfw_buffer_t *out,
                                        const char *fmt, ...)
{
    char line[384];
    va_list ap;
    int n;

    va_start(ap, fmt);
    /* Format strings are call-site literals checked by review; MSVC
     * has no -Wformat-nonliteral equivalent and does not understand
     * GCC diagnostic pragmas (same pattern as cfw_log). */
#if !defined(_MSC_VER)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wformat-nonliteral"
#endif
    n = vsnprintf(line, sizeof(line), fmt, ap);
#if !defined(_MSC_VER)
#pragma GCC diagnostic pop
#endif
    va_end(ap);
    if (n < 0 || (size_t)n >= sizeof(line)) {
        /* Names are capped at 128 chars and values at int64 width, so
         * a truncated line means a caller bug; refuse rather than
         * emit malformed exposition. */
        return CFW_ERROR_NOMEM;
    }
    return cfw_buffer_append(out, line, (size_t)n);
}

typedef struct {
    cfw_buffer_t *out;
} cfw_metrics_render_ctx_t;

static cfw_status_t cfw_metrics_render_visit(
    const cfw_metric_snapshot_t *snap, void *user)
{
    cfw_metrics_render_ctx_t *ctx =
        (cfw_metrics_render_ctx_t *)user;
    cfw_buffer_t *out = ctx->out;
    const char *type;
    cfw_status_t st;

    switch (snap->kind) {
    case CFW_METRIC_COUNTER:
        type = "counter";
        break;
    case CFW_METRIC_GAUGE:
        type = "gauge";
        break;
    default:
        type = "histogram";
        break;
    }
    st = cfw_metrics_renderf(out, "# TYPE %s %s\n", snap->name, type);
    if (st != CFW_OK) {
        return st;
    }

    if (snap->kind != CFW_METRIC_HISTOGRAM) {
        return cfw_metrics_renderf(out, "%s %lld\n", snap->name,
                                   (long long)snap->value);
    }

    /* Cumulative le buckets: snapshot counts are per-bucket, so
     * accumulate while walking the ascending bounds. */
    {
        uint64_t cumulative = 0;
        uint64_t total = 0;
        size_t i;

        for (i = 0; i <= snap->bound_count; ++i) {
            total += snap->bucket_counts[i];
        }
        for (i = 0; i < snap->bound_count; ++i) {
            cumulative += snap->bucket_counts[i];
            st = cfw_metrics_renderf(
                out, "%s_bucket{le=\"%lld\"} %llu\n", snap->name,
                (long long)snap->bounds[i],
                (unsigned long long)cumulative);
            if (st != CFW_OK) {
                return st;
            }
        }
        st = cfw_metrics_renderf(out, "%s_bucket{le=\"+Inf\"} %llu\n",
                                 snap->name, (unsigned long long)total);
        if (st != CFW_OK) {
            return st;
        }
        st = cfw_metrics_renderf(out, "%s_sum %lld\n", snap->name,
                                 (long long)snap->sum);
        if (st != CFW_OK) {
            return st;
        }
        return cfw_metrics_renderf(out, "%s_count %llu\n", snap->name,
                                   (unsigned long long)total);
    }
}

cfw_status_t cfw_metrics_prometheus_render(cfw_metrics_t *metrics,
                                           cfw_buffer_t *out)
{
    cfw_metrics_render_ctx_t ctx;

    if (metrics == NULL || out == NULL) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    ctx.out = out;
    return cfw_metrics_visit(metrics, cfw_metrics_render_visit, &ctx);
}
