/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#include <cfw/cfw.h>

#include "test_harness.h"

#include <stdlib.h>
#include <string.h>

typedef struct cfw_test_collect {
    cfw_metric_kind_t kinds[64];
    char names[64][160];
    int64_t values[64];
    int64_t sums[64];
    int64_t bounds[64][16];
    uint64_t buckets[64][16];
    size_t bound_counts[64];
    size_t n;
} cfw_test_collect_t;

static cfw_status_t cfw_test_collect_fn(const cfw_metric_snapshot_t *snap,
                                        void *user)
{
    cfw_test_collect_t *c = (cfw_test_collect_t *)user;
    size_t i;

    if (c->n >= 64) {
        return CFW_ERROR_INTERNAL;
    }
    i = c->n++;
    c->kinds[i] = snap->kind;
    snprintf(c->names[i], sizeof(c->names[i]), "%s", snap->name);
    c->values[i] = snap->value;
    c->sums[i] = snap->sum;
    c->bound_counts[i] = snap->bound_count;
    if (snap->bounds != NULL) {
        memcpy(c->bounds[i], snap->bounds,
               snap->bound_count * sizeof(int64_t));
    }
    if (snap->bucket_counts != NULL) {
        memcpy(c->buckets[i], snap->bucket_counts,
               (snap->bound_count + 1) * sizeof(uint64_t));
    }
    return CFW_OK;
}

static int cfw_test_find(cfw_test_collect_t *c, const char *name)
{
    size_t i;
    for (i = 0; i < c->n; ++i) {
        if (strcmp(c->names[i], name) == 0) {
            return (int)i;
        }
    }
    return -1;
}

static int test_metrics_counter_gauge(void)
{
    cfw_metrics_options_t opts;
    cfw_metrics_t *m = NULL;
    cfw_metric_id_t cid = CFW_METRIC_ID_INVALID;
    cfw_metric_id_t gid = CFW_METRIC_ID_INVALID;
    cfw_test_collect_t c;

    memset(&opts, 0, sizeof(opts));
    opts.max_instruments = 8;
    CFW_TEST_ASSERT_EQ(cfw_metrics_create(&opts, &m), CFW_OK);
    CFW_TEST_ASSERT_TRUE(m != NULL);

    CFW_TEST_ASSERT_EQ(cfw_metrics_register(m, CFW_METRIC_COUNTER,
                                           "requests_total", NULL, 0, &cid),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_metrics_register(m, CFW_METRIC_GAUGE,
                                           "queue_depth", NULL, 0, &gid),
                       CFW_OK);

    CFW_TEST_ASSERT_EQ(cfw_metrics_counter_add(m, cid, 5), CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_metrics_counter_add(m, cid, -2), CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_metrics_gauge_set(m, gid, 42), CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_metrics_gauge_add(m, gid, -10), CFW_OK);

    /* Wrong-kind and bad ids rejected. */
    CFW_TEST_ASSERT_EQ(cfw_metrics_counter_add(m, gid, 1),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_metrics_gauge_set(m, cid, 1),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_metrics_counter_add(m, 99, 1),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_metrics_counter_add(NULL, cid, 1),
                       CFW_ERROR_INVALID_ARGUMENT);

    /* Single-NULL arguments are rejected without dereferencing the
     * valid pointer. */
    CFW_TEST_ASSERT_EQ(cfw_metrics_register(NULL, CFW_METRIC_COUNTER,
                                           "x", NULL, 0, &cid),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_metrics_register(m, CFW_METRIC_COUNTER,
                                           "no_id", NULL, 0, NULL),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_metrics_visit(NULL, cfw_test_collect_fn, &c),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_metrics_visit(m, NULL, &c),
                       CFW_ERROR_INVALID_ARGUMENT);

    memset(&c, 0, sizeof(c));
    CFW_TEST_ASSERT_EQ(cfw_metrics_visit(m, cfw_test_collect_fn, &c), CFW_OK);
    CFW_TEST_ASSERT_EQ(c.n, 2);
    {
        int i = cfw_test_find(&c, "requests_total");
        CFW_TEST_ASSERT_TRUE(i >= 0);
        CFW_TEST_ASSERT_EQ(c.kinds[i], CFW_METRIC_COUNTER);
        CFW_TEST_ASSERT_EQ(c.values[i], 3);
        i = cfw_test_find(&c, "queue_depth");
        CFW_TEST_ASSERT_TRUE(i >= 0);
        CFW_TEST_ASSERT_EQ(c.values[i], 32);
    }

    cfw_metrics_destroy(m);
    cfw_metrics_destroy(NULL);
    return 0;
}

static int test_metrics_histogram(void)
{
    cfw_metrics_t *m = NULL;
    cfw_metric_id_t hid = CFW_METRIC_ID_INVALID;
    static const int64_t bounds[] = {10, 100, 1000};
    cfw_test_collect_t c;
    int64_t obs[] = {5, 10, 50, 500, 5000, -3};
    size_t i;

    CFW_TEST_ASSERT_EQ(cfw_metrics_create(NULL, &m), CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_metrics_register(m, CFW_METRIC_HISTOGRAM,
                                           "latency", bounds, 3, &hid),
                       CFW_OK);

    /* Non-histogram kinds reject bounds; histograms require sorted
     * unique bounds. */
    CFW_TEST_ASSERT_EQ(cfw_metrics_register(m, CFW_METRIC_COUNTER, "bad1",
                                           bounds, 1, &hid),
                       CFW_ERROR_INVALID_ARGUMENT);
    {
        static const int64_t unsorted[] = {100, 10};
        cfw_metric_id_t tmp;
        CFW_TEST_ASSERT_EQ(cfw_metrics_register(m, CFW_METRIC_HISTOGRAM,
                                               "bad2", unsorted, 2, &tmp),
                           CFW_ERROR_INVALID_ARGUMENT);
        static const int64_t dup[] = {10, 10};
        CFW_TEST_ASSERT_EQ(cfw_metrics_register(m, CFW_METRIC_HISTOGRAM,
                                               "bad3", dup, 2, &tmp),
                           CFW_ERROR_INVALID_ARGUMENT);
    }

    for (i = 0; i < sizeof(obs) / sizeof(obs[0]); ++i) {
        CFW_TEST_ASSERT_EQ(cfw_metrics_histogram_observe(m, hid, obs[i]),
                           CFW_OK);
    }
    /* Wrong kind rejected. */
    {
        cfw_metric_id_t cid;
        CFW_TEST_ASSERT_EQ(cfw_metrics_register(m, CFW_METRIC_COUNTER,
                                               "cnt", NULL, 0, &cid),
                           CFW_OK);
        CFW_TEST_ASSERT_EQ(cfw_metrics_histogram_observe(m, cid, 1),
                           CFW_ERROR_INVALID_ARGUMENT);
    }

    memset(&c, 0, sizeof(c));
    CFW_TEST_ASSERT_EQ(cfw_metrics_visit(m, cfw_test_collect_fn, &c), CFW_OK);
    {
        int idx = cfw_test_find(&c, "latency");
        CFW_TEST_ASSERT_TRUE(idx >= 0);
        CFW_TEST_ASSERT_EQ(c.kinds[idx], CFW_METRIC_HISTOGRAM);
        CFW_TEST_ASSERT_EQ(c.bound_counts[idx], 3);
        /* Buckets: <=10: {5,10,-3}=3; <=100: {50}=1; <=1000: {500}=1;
         * +Inf: {5000}=1. */
        CFW_TEST_ASSERT_EQ(c.buckets[idx][0], 3);
        CFW_TEST_ASSERT_EQ(c.buckets[idx][1], 1);
        CFW_TEST_ASSERT_EQ(c.buckets[idx][2], 1);
        CFW_TEST_ASSERT_EQ(c.buckets[idx][3], 1);
        CFW_TEST_ASSERT_EQ(c.sums[idx], 5 + 10 + 50 + 500 + 5000 - 3);
    }

    cfw_metrics_destroy(m);
    return 0;
}

static int test_metrics_names_and_capacity(void)
{
    cfw_metrics_options_t opts;
    cfw_metrics_t *m = NULL;
    cfw_metric_id_t id;

    memset(&opts, 0, sizeof(opts));
    opts.max_instruments = 2;
    CFW_TEST_ASSERT_EQ(cfw_metrics_create(&opts, &m), CFW_OK);

    /* Name validation. */
    CFW_TEST_ASSERT_EQ(cfw_metrics_register(m, CFW_METRIC_COUNTER, "",
                                           NULL, 0, &id),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_metrics_register(m, CFW_METRIC_COUNTER, "9bad",
                                           NULL, 0, &id),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_metrics_register(m, CFW_METRIC_COUNTER,
                                           "has-dash", NULL, 0, &id),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_metrics_register(m, CFW_METRIC_COUNTER,
                                           "has space", NULL, 0, &id),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_metrics_register(m, CFW_METRIC_COUNTER, NULL,
                                           NULL, 0, &id),
                       CFW_ERROR_INVALID_ARGUMENT);
    {
        char longname[CFW_METRIC_NAME_MAX + 2];
        memset(longname, 'a', sizeof(longname) - 1);
        longname[0] = 'x';
        longname[sizeof(longname) - 1] = '\0';
        CFW_TEST_ASSERT_EQ(cfw_metrics_register(m, CFW_METRIC_COUNTER,
                                               longname, NULL, 0, &id),
                           CFW_ERROR_INVALID_ARGUMENT);
    }

    /* Valid edge names. */
    CFW_TEST_ASSERT_EQ(cfw_metrics_register(m, CFW_METRIC_COUNTER, "_ok9",
                                           NULL, 0, &id),
                       CFW_OK);
    /* ':' is outside the [A-Za-z0-9_] alphabet. */
    CFW_TEST_ASSERT_EQ(cfw_metrics_register(m, CFW_METRIC_COUNTER, "Z:z",
                                           NULL, 0, &id),
                       CFW_ERROR_INVALID_ARGUMENT);

    /* Duplicate names rejected across kinds. */
    {
        cfw_metric_id_t id2;
        CFW_TEST_ASSERT_EQ(cfw_metrics_register(m, CFW_METRIC_GAUGE, "_ok9",
                                               NULL, 0, &id2),
                           CFW_ERROR_INVALID_ARGUMENT);
    }

    /* Capacity enforced (max_instruments = 2). */
    {
        cfw_metric_id_t id2;
        cfw_metric_id_t id3;
        CFW_TEST_ASSERT_EQ(cfw_metrics_register(m, CFW_METRIC_COUNTER,
                                               "second", NULL, 0, &id2),
                           CFW_OK);
        CFW_TEST_ASSERT_EQ(cfw_metrics_register(m, CFW_METRIC_COUNTER, "third",
                                               NULL, 0, &id3),
                           CFW_ERROR_NOMEM);
    }

    /* Bad kind. */
    CFW_TEST_ASSERT_EQ(cfw_metrics_register(m, (cfw_metric_kind_t)99, "k",
                                           NULL, 0, &id),
                       CFW_ERROR_INVALID_ARGUMENT);

    cfw_metrics_destroy(m);
    return 0;
}

static int test_metrics_http_observe(void)
{
    cfw_metrics_t *m = NULL;
    cfw_metrics_http_t http;
    cfw_test_collect_t c;
    int i;

    CFW_TEST_ASSERT_EQ(cfw_metrics_create(NULL, &m), CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_metrics_http_init(m, &http), CFW_OK);

    /* Two GET 200s, one POST 404, one GET 500, one UNKNOWN-method 200. */
    CFW_TEST_ASSERT_EQ(cfw_metrics_http_observe(m, &http, CFW_HTTP_METHOD_GET,
                                               200, 500000ll, 100, 50),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_metrics_http_observe(m, &http, CFW_HTTP_METHOD_GET,
                                               200, 700000ll, 100, 60),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_metrics_http_observe(m, &http, CFW_HTTP_METHOD_POST,
                                               404, 2000000ll, 200, 30),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_metrics_http_observe(m, &http, CFW_HTTP_METHOD_GET,
                                               500, 9000000ll, 100, 20),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_metrics_http_observe(m, &http,
                                               CFW_HTTP_METHOD_UNKNOWN, 200,
                                               100000ll, 10, 10),
                       CFW_OK);

    memset(&c, 0, sizeof(c));
    CFW_TEST_ASSERT_EQ(cfw_metrics_visit(m, cfw_test_collect_fn, &c), CFW_OK);

    i = cfw_test_find(&c, "cfw_http_requests_get_total");
    CFW_TEST_ASSERT_TRUE(i >= 0);
    CFW_TEST_ASSERT_EQ(c.values[i], 3);
    i = cfw_test_find(&c, "cfw_http_requests_post_total");
    CFW_TEST_ASSERT_TRUE(i >= 0);
    CFW_TEST_ASSERT_EQ(c.values[i], 1);
    i = cfw_test_find(&c, "cfw_http_requests_other_total");
    CFW_TEST_ASSERT_TRUE(i >= 0);
    CFW_TEST_ASSERT_EQ(c.values[i], 1);
    i = cfw_test_find(&c, "cfw_http_errors_4xx_total");
    CFW_TEST_ASSERT_TRUE(i >= 0);
    CFW_TEST_ASSERT_EQ(c.values[i], 1);
    i = cfw_test_find(&c, "cfw_http_errors_5xx_total");
    CFW_TEST_ASSERT_TRUE(i >= 0);
    CFW_TEST_ASSERT_EQ(c.values[i], 1);
    i = cfw_test_find(&c, "cfw_http_request_bytes_total");
    CFW_TEST_ASSERT_TRUE(i >= 0);
    CFW_TEST_ASSERT_EQ(c.values[i], 510);
    i = cfw_test_find(&c, "cfw_http_response_bytes_total");
    CFW_TEST_ASSERT_TRUE(i >= 0);
    CFW_TEST_ASSERT_EQ(c.values[i], 170);
    i = cfw_test_find(&c, "cfw_http_request_duration_ns");
    CFW_TEST_ASSERT_TRUE(i >= 0);
    CFW_TEST_ASSERT_EQ(c.kinds[i], CFW_METRIC_HISTOGRAM);
    CFW_TEST_ASSERT_EQ(c.sums[i], 500000 + 700000 + 2000000 + 9000000 +
                                  100000);
    /* Durations 0.5/0.7/2/9/0.1 ms against 1/5/10ms bounds:
     * <=1ms: 3, <=5ms: 1, <=10ms: 1. */
    CFW_TEST_ASSERT_EQ(c.buckets[i][0], 3);
    CFW_TEST_ASSERT_EQ(c.buckets[i][1], 1);
    CFW_TEST_ASSERT_EQ(c.buckets[i][2], 1);

    /* NULL args rejected. */
    CFW_TEST_ASSERT_EQ(cfw_metrics_http_observe(NULL, &http,
                                               CFW_HTTP_METHOD_GET, 200, 0,
                                               0, 0),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_metrics_http_init(NULL, &http),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_metrics_http_init(m, NULL),
                       CFW_ERROR_INVALID_ARGUMENT);

    cfw_metrics_destroy(m);
    return 0;
}

/* Prometheus text exposition: TYPE lines, scalar samples, and
 * cumulative histogram buckets including +Inf/_sum/_count. */
static int test_metrics_prometheus_render(void)
{
    cfw_metrics_t *m = NULL;
    cfw_metric_id_t counter = CFW_METRIC_ID_INVALID;
    cfw_metric_id_t gauge = CFW_METRIC_ID_INVALID;
    cfw_metric_id_t hist = CFW_METRIC_ID_INVALID;
    static const int64_t bounds[] = {10, 100};
    cfw_buffer_t out;

    CFW_TEST_ASSERT_EQ(cfw_metrics_create(NULL, &m), CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_metrics_register(m, CFW_METRIC_COUNTER,
                                            "req_total", NULL, 0,
                                            &counter),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_metrics_register(m, CFW_METRIC_GAUGE,
                                            "in_flight", NULL, 0, &gauge),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_metrics_register(m, CFW_METRIC_HISTOGRAM,
                                            "lat_ms", bounds, 2, &hist),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_metrics_counter_add(m, counter, 42), CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_metrics_gauge_set(m, gauge, 7), CFW_OK);
    /* Observations: 5 (<=10), 50 (<=100), 500 (>100). */
    CFW_TEST_ASSERT_EQ(cfw_metrics_histogram_observe(m, hist, 5),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_metrics_histogram_observe(m, hist, 50),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_metrics_histogram_observe(m, hist, 500),
                       CFW_OK);

    CFW_TEST_ASSERT_EQ(cfw_buffer_init(&out), CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_metrics_prometheus_render(m, &out), CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_metrics_prometheus_render(NULL, &out),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_metrics_prometheus_render(m, NULL),
                       CFW_ERROR_INVALID_ARGUMENT);

    /* buffer is not NUL-terminated; copy for strstr checks. */
    {
        char *text = (char *)malloc(out.size + 1);
        CFW_TEST_ASSERT_TRUE(text != NULL);
        memcpy(text, out.data, out.size);
        text[out.size] = '\0';

        CFW_TEST_ASSERT_TRUE(strstr(text, "# TYPE req_total counter\n") !=
                             NULL);
        CFW_TEST_ASSERT_TRUE(strstr(text, "req_total 42\n") != NULL);
        CFW_TEST_ASSERT_TRUE(strstr(text, "# TYPE in_flight gauge\n") !=
                             NULL);
        CFW_TEST_ASSERT_TRUE(strstr(text, "in_flight 7\n") != NULL);
        CFW_TEST_ASSERT_TRUE(strstr(text, "# TYPE lat_ms histogram\n") !=
                             NULL);
        /* Cumulative buckets: <=10 -> 1, <=100 -> 2, +Inf -> 3. */
        CFW_TEST_ASSERT_TRUE(strstr(text,
                                    "lat_ms_bucket{le=\"10\"} 1\n") !=
                             NULL);
        CFW_TEST_ASSERT_TRUE(strstr(text,
                                    "lat_ms_bucket{le=\"100\"} 2\n") !=
                             NULL);
        CFW_TEST_ASSERT_TRUE(strstr(text,
                                    "lat_ms_bucket{le=\"+Inf\"} 3\n") !=
                             NULL);
        CFW_TEST_ASSERT_TRUE(strstr(text, "lat_ms_sum 555\n") != NULL);
        CFW_TEST_ASSERT_TRUE(strstr(text, "lat_ms_count 3\n") != NULL);
        free(text);
    }

    cfw_buffer_free(&out);
    cfw_metrics_destroy(m);
    return 0;
}

const cfw_test_case cfw_test_metrics_cases[] = {
    {"metrics_counter_gauge", test_metrics_counter_gauge},
    {"metrics_histogram", test_metrics_histogram},
    {"metrics_names_and_capacity", test_metrics_names_and_capacity},
    {"metrics_http_observe", test_metrics_http_observe},
    {"metrics_prometheus_render", test_metrics_prometheus_render},
    {NULL, NULL},
};
