/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#include <cfw/cfw.h>

#include "test_harness.h"

#include <string.h>

typedef struct cfw_test_spans {
    cfw_span_record_t records[8];
    char names[8][CFW_SPAN_NAME_MAX + 1];
    char keys[8][8][CFW_SPAN_ATTR_KEY_MAX + 1];
    char strings[8][8][CFW_SPAN_ATTR_STRING_MAX + 1];
    size_t string_lens[8][8];
    cfw_span_attr_type_t types[8][8];
    int64_t ints[8][8];
    double doubles[8][8];
    int bools[8][8];
    size_t attr_counts[8];
    int64_t start_nanos[8];
    int64_t end_nanos[8];
    size_t n;
} cfw_test_spans_t;

static cfw_status_t cfw_test_collect_span(const cfw_span_record_t *record,
                                          void *user)
{
    cfw_test_spans_t *c = (cfw_test_spans_t *)user;
    size_t i;
    size_t j;

    if (c->n >= 8 || record->attribute_count > 8) {
        return CFW_ERROR_INTERNAL;
    }
    i = c->n++;
    snprintf(c->names[i], sizeof(c->names[i]), "%s", record->name);
    c->attr_counts[i] = record->attribute_count;
    c->start_nanos[i] = record->start_unix_nano;
    c->end_nanos[i] = record->end_unix_nano;
    for (j = 0; j < record->attribute_count; j++) {
        const cfw_span_attribute_t *a = &record->attributes[j];
        snprintf(c->keys[i][j], sizeof(c->keys[i][j]), "%s", a->key);
        c->types[i][j] = a->value.type;
        switch (a->value.type) {
        case CFW_SPAN_ATTR_STRING:
            CFW_TEST_ASSERT(a->value.as.string.size <=
                            CFW_SPAN_ATTR_STRING_MAX);
            memcpy(c->strings[i][j], a->value.as.string.data,
                   a->value.as.string.size);
            c->strings[i][j][a->value.as.string.size] = '\0';
            c->string_lens[i][j] = a->value.as.string.size;
            break;
        case CFW_SPAN_ATTR_BOOL:
            c->bools[i][j] = a->value.as.boolean;
            break;
        case CFW_SPAN_ATTR_INT:
            c->ints[i][j] = a->value.as.integer;
            break;
        case CFW_SPAN_ATTR_DOUBLE:
            c->doubles[i][j] = a->value.as.real;
            break;
        }
    }
    return CFW_OK;
}

typedef struct cfw_test_stop {
    int fail_after;
    int calls;
} cfw_test_stop_t;

static cfw_status_t cfw_test_stop_fn(const cfw_span_record_t *record,
                                     void *user)
{
    cfw_test_stop_t *s = (cfw_test_stop_t *)user;
    (void)record;
    s->calls++;
    if (s->calls > s->fail_after) {
        return CFW_ERROR_INTERNAL;
    }
    return CFW_OK;
}

static int cfw_test_span_nonzero_id(const unsigned char *id, size_t len)
{
    size_t i;
    for (i = 0; i < len; i++) {
        if (id[i] != 0) {
            return 1;
        }
    }
    return 0;
}

static int test_tracer_lifecycle(void)
{
    cfw_tracer_t *tracer = NULL;
    cfw_tracer_options_t opts;

    CFW_TEST_ASSERT_EQ(cfw_tracer_create(NULL, NULL),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_tracer_create(NULL, &tracer), CFW_OK);
    CFW_TEST_ASSERT_TRUE(tracer != NULL);
    cfw_tracer_destroy(tracer);
    cfw_tracer_destroy(NULL);

    memset(&opts, 0, sizeof(opts));
    opts.max_spans = 4;
    CFW_TEST_ASSERT_EQ(cfw_tracer_create(&opts, &tracer), CFW_OK);

    /* Span-kind bounds: CONSUMER (5) is the highest valid kind, 6 is
     * rejected. */
    {
        cfw_span_start_options_t sopts;
        cfw_trace_span_t *span = NULL;
        memset(&sopts, 0, sizeof(sopts));
        sopts.name = "kind.consumer";
        sopts.kind = CFW_SPAN_KIND_CONSUMER;
        CFW_TEST_ASSERT_EQ(cfw_span_start(tracer, &sopts, &span),
                           CFW_OK);
        CFW_TEST_ASSERT_EQ(cfw_span_end(span), CFW_OK);
        sopts.kind = (cfw_span_kind_t)6;
        CFW_TEST_ASSERT_EQ(cfw_span_start(tracer, &sopts, &span),
                           CFW_ERROR_INVALID_ARGUMENT);
    }
    cfw_tracer_destroy(tracer);
    return 0;
}

static int test_tracer_span_roundtrip(void)
{
    cfw_tracer_t *tracer = NULL;
    cfw_tracer_options_t opts;
    cfw_span_start_options_t sopts;
    cfw_trace_span_t *span = NULL;
    cfw_traceparent_t ctx;
    cfw_test_spans_t collected;
    int64_t before;
    int64_t after;

    memset(&opts, 0, sizeof(opts));
    opts.max_spans = 8;
    CFW_TEST_ASSERT_EQ(cfw_tracer_create(&opts, &tracer), CFW_OK);
    memset(&sopts, 0, sizeof(sopts));
    sopts.name = "handler.get";
    sopts.kind = CFW_SPAN_KIND_SERVER;
    sopts.flags = 0x01;
    CFW_TEST_ASSERT_EQ(cfw_time_wall_now_ns(&before), CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_span_start(tracer, &sopts, &span), CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_time_wall_now_ns(&after), CFW_OK);
    CFW_TEST_ASSERT_TRUE(span != NULL);

    CFW_TEST_ASSERT_EQ(cfw_span_context(span, &ctx), CFW_OK);
    CFW_TEST_ASSERT_TRUE(cfw_test_span_nonzero_id(ctx.trace_id, 16));
    CFW_TEST_ASSERT_TRUE(cfw_test_span_nonzero_id(ctx.parent_id, 8));
    CFW_TEST_ASSERT_EQ(ctx.flags & 0x01, 1);

    {
        cfw_span_attr_value_t v;
        memset(&v, 0, sizeof(v));
        v.type = CFW_SPAN_ATTR_STRING;
        cfw_strview_from_cstr(&v.as.string, "route=/users");
        CFW_TEST_ASSERT_EQ(cfw_span_set_attribute(span, "http.route", &v),
                           CFW_OK);
        v.type = CFW_SPAN_ATTR_INT;
        v.as.integer = 42;
        CFW_TEST_ASSERT_EQ(cfw_span_set_attribute(span, "http.status", &v),
                           CFW_OK);
    }
    CFW_TEST_ASSERT_EQ(cfw_span_set_status(span, CFW_SPAN_STATUS_OK,
                                           NULL, 0),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_span_end(span), CFW_OK);
    /* Ended span rejects further mutation. */
    {
        cfw_span_attr_value_t v;
        memset(&v, 0, sizeof(v));
        v.type = CFW_SPAN_ATTR_INT;
        v.as.integer = 1;
        CFW_TEST_ASSERT_EQ(cfw_span_set_attribute(span, "late", &v),
                           CFW_ERROR_INVALID_ARGUMENT);
        CFW_TEST_ASSERT_EQ(cfw_span_context(span, &ctx),
                           CFW_ERROR_INVALID_ARGUMENT);
        CFW_TEST_ASSERT_EQ(cfw_span_end(span),
                           CFW_ERROR_INVALID_ARGUMENT);
    }

    memset(&collected, 0, sizeof(collected));
    CFW_TEST_ASSERT_EQ(cfw_tracer_drain(tracer, cfw_test_collect_span,
                                        &collected),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(collected.n, 1);
    CFW_TEST_ASSERT_TRUE(strcmp(collected.names[0], "handler.get") == 0);
    CFW_TEST_ASSERT_EQ(collected.attr_counts[0], 2);
    CFW_TEST_ASSERT_EQ(collected.types[0][0], CFW_SPAN_ATTR_STRING);
    CFW_TEST_ASSERT_TRUE(strcmp(collected.keys[0][0], "http.route") ==
                         0);
    CFW_TEST_ASSERT_TRUE(strcmp(collected.strings[0][0],
                                "route=/users") == 0);
    CFW_TEST_ASSERT_EQ(collected.string_lens[0][0], 12);
    CFW_TEST_ASSERT_EQ(collected.types[0][1], CFW_SPAN_ATTR_INT);
    CFW_TEST_ASSERT_EQ(collected.ints[0][1], 42);

    /* Drain again: nothing left. */
    memset(&collected, 0, sizeof(collected));
    CFW_TEST_ASSERT_EQ(cfw_tracer_drain(tracer, cfw_test_collect_span,
                                        &collected),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(collected.n, 0);

    /* Re-run one span to check timestamps bracket the call. */
    memset(&sopts, 0, sizeof(sopts));
    sopts.name = "timed";
    sopts.kind = CFW_SPAN_KIND_INTERNAL;
    CFW_TEST_ASSERT_EQ(cfw_time_wall_now_ns(&before), CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_span_start(tracer, &sopts, &span), CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_span_end(span), CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_time_wall_now_ns(&after), CFW_OK);
    memset(&collected, 0, sizeof(collected));
    CFW_TEST_ASSERT_EQ(cfw_tracer_drain(tracer, cfw_test_collect_span,
                                        &collected),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(collected.n, 1);
    CFW_TEST_ASSERT_TRUE(collected.start_nanos[0] >= before);
    CFW_TEST_ASSERT_TRUE(collected.start_nanos[0] <= after);
    CFW_TEST_ASSERT_TRUE(collected.end_nanos[0] >=
                         collected.start_nanos[0]);
    CFW_TEST_ASSERT_TRUE(collected.end_nanos[0] <= after);

    cfw_tracer_destroy(tracer);
    return 0;
}

static int test_tracer_parent_inheritance(void)
{
    cfw_tracer_t *tracer = NULL;
    cfw_span_start_options_t sopts;
    cfw_trace_span_t *parent_span = NULL;
    cfw_trace_span_t *child = NULL;
    cfw_traceparent_t pctx;
    cfw_traceparent_t cctx;
    cfw_test_spans_t collected;
    char wire[CFW_TRACEPARENT_LEN + 1];
    cfw_strview_t wire_view;

    CFW_TEST_ASSERT_EQ(cfw_tracer_create(NULL, &tracer), CFW_OK);
    memset(&sopts, 0, sizeof(sopts));
    sopts.name = "root";
    sopts.kind = CFW_SPAN_KIND_SERVER;
    sopts.flags = 0x01;
    CFW_TEST_ASSERT_EQ(cfw_span_start(tracer, &sopts, &parent_span),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_span_context(parent_span, &pctx), CFW_OK);

    /* Propagate through the W3C wire format like a real hop. */
    CFW_TEST_ASSERT_EQ(cfw_traceparent_format(&pctx, wire,
                                              sizeof(wire), NULL),
                       CFW_OK);
    cfw_strview_init(&wire_view, wire, CFW_TRACEPARENT_LEN);
    {
        cfw_traceparent_t parsed;
        memset(&sopts, 0, sizeof(sopts));
        sopts.name = "child";
        sopts.kind = CFW_SPAN_KIND_CLIENT;
        CFW_TEST_ASSERT_EQ(cfw_traceparent_parse(&wire_view, &parsed),
                           CFW_OK);
        sopts.parent = &parsed;
        CFW_TEST_ASSERT_EQ(cfw_span_start(tracer, &sopts, &child),
                           CFW_OK);
    }
    CFW_TEST_ASSERT_EQ(cfw_span_context(child, &cctx), CFW_OK);
    CFW_TEST_ASSERT_TRUE(memcmp(pctx.trace_id, cctx.trace_id, 16) == 0);
    CFW_TEST_ASSERT_TRUE(memcmp(pctx.parent_id, cctx.parent_id, 8) !=
                         0);
    CFW_TEST_ASSERT_EQ(cctx.flags & 0x01, 1);

    CFW_TEST_ASSERT_EQ(cfw_span_end(parent_span), CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_span_end(child), CFW_OK);
    memset(&collected, 0, sizeof(collected));
    CFW_TEST_ASSERT_EQ(cfw_tracer_drain(tracer, cfw_test_collect_span,
                                        &collected),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(collected.n, 2);
    CFW_TEST_ASSERT_TRUE(strcmp(collected.names[0], "root") == 0);
    CFW_TEST_ASSERT_TRUE(strcmp(collected.names[1], "child") == 0);

    cfw_tracer_destroy(tracer);
    return 0;
}

static int test_tracer_capacity(void)
{
    cfw_tracer_t *tracer = NULL;
    cfw_tracer_options_t opts;
    cfw_span_start_options_t sopts;
    cfw_trace_span_t *spans[4];
    cfw_trace_span_t *extra = NULL;
    cfw_test_spans_t collected;
    int i;

    memset(&opts, 0, sizeof(opts));
    opts.max_spans = 2;
    CFW_TEST_ASSERT_EQ(cfw_tracer_create(&opts, &tracer), CFW_OK);
    memset(&sopts, 0, sizeof(sopts));
    sopts.name = "s";
    sopts.kind = CFW_SPAN_KIND_INTERNAL;

    CFW_TEST_ASSERT_EQ(cfw_span_start(tracer, &sopts, &spans[0]),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_span_start(tracer, &sopts, &spans[1]),
                       CFW_OK);
    /* Both slots open: third start is refused. */
    CFW_TEST_ASSERT_EQ(cfw_span_start(tracer, &sopts, &extra),
                       CFW_ERROR_NOMEM);

    /* Ending fills the completed queue but frees nothing until
     * drain; a new start still fails while both are READY. */
    CFW_TEST_ASSERT_EQ(cfw_span_end(spans[0]), CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_span_end(spans[1]), CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_span_start(tracer, &sopts, &extra),
                       CFW_ERROR_NOMEM);

    memset(&collected, 0, sizeof(collected));
    CFW_TEST_ASSERT_EQ(cfw_tracer_drain(tracer, cfw_test_collect_span,
                                        &collected),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(collected.n, 2);
    /* Slots recycled: starts succeed again. */
    for (i = 0; i < 2; i++) {
        CFW_TEST_ASSERT_EQ(cfw_span_start(tracer, &sopts, &extra),
                           CFW_OK);
        CFW_TEST_ASSERT_EQ(cfw_span_end(extra), CFW_OK);
    }

    cfw_tracer_destroy(tracer);
    return 0;
}

static int test_tracer_attr_bounds(void)
{
    cfw_tracer_t *tracer = NULL;
    cfw_span_start_options_t sopts;
    cfw_trace_span_t *span = NULL;
    cfw_span_attr_value_t v;
    char big[CFW_SPAN_ATTR_STRING_MAX + 8];
    char long_key[CFW_SPAN_ATTR_KEY_MAX + 8];
    size_t i;

    CFW_TEST_ASSERT_EQ(cfw_tracer_create(NULL, &tracer), CFW_OK);
    memset(&sopts, 0, sizeof(sopts));
    sopts.name = "s";
    sopts.kind = CFW_SPAN_KIND_INTERNAL;
    CFW_TEST_ASSERT_EQ(cfw_span_start(tracer, &sopts, &span), CFW_OK);

    memset(&v, 0, sizeof(v));
    v.type = CFW_SPAN_ATTR_STRING;
    /* Empty key rejected. */
    CFW_TEST_ASSERT_EQ(cfw_span_set_attribute(span, "", &v),
                       CFW_ERROR_INVALID_ARGUMENT);
    /* Over-long key rejected. */
    memset(long_key, 'k', sizeof(long_key) - 1);
    long_key[sizeof(long_key) - 1] = '\0';
    CFW_TEST_ASSERT_EQ(cfw_span_set_attribute(span, long_key, &v),
                       CFW_ERROR_INVALID_ARGUMENT);
    /* Over-long string value rejected with OVERFLOW. */
    memset(big, 'v', sizeof(big) - 1);
    big[sizeof(big) - 1] = '\0';
    cfw_strview_init(&v.as.string, big, sizeof(big) - 1);
    CFW_TEST_ASSERT_EQ(cfw_span_set_attribute(span, "k", &v),
                       CFW_ERROR_OVERFLOW);
    /* NULL data with nonzero size rejected. */
    v.as.string.data = NULL;
    v.as.string.size = 4;
    CFW_TEST_ASSERT_EQ(cfw_span_set_attribute(span, "k", &v),
                       CFW_ERROR_INVALID_ARGUMENT);
    /* Invalid type rejected. */
    v.type = (cfw_span_attr_type_t)99;
    CFW_TEST_ASSERT_EQ(cfw_span_set_attribute(span, "k", &v),
                       CFW_ERROR_INVALID_ARGUMENT);

    /* Fill to capacity, then NOMEM. */
    v.type = CFW_SPAN_ATTR_INT;
    v.as.integer = 7;
    for (i = 0; i < CFW_SPAN_MAX_ATTRIBUTES; i++) {
        char key[8];
        snprintf(key, sizeof(key), "k%zu", i);
        CFW_TEST_ASSERT_EQ(cfw_span_set_attribute(span, key, &v),
                           CFW_OK);
    }
    CFW_TEST_ASSERT_EQ(cfw_span_set_attribute(span, "one-more", &v),
                       CFW_ERROR_NOMEM);

    /* Status message truncates at the cap rather than failing. */
    {
        char msg[CFW_SPAN_STATUS_MESSAGE_MAX + 16];
        memset(msg, 'm', sizeof(msg) - 1);
        msg[sizeof(msg) - 1] = '\0';
        CFW_TEST_ASSERT_EQ(cfw_span_set_status(
                               span, CFW_SPAN_STATUS_ERROR, msg,
                               sizeof(msg) - 1),
                           CFW_OK);
    }
    CFW_TEST_ASSERT_EQ(cfw_span_end(span), CFW_OK);

    {
        cfw_test_spans_t collected;
        memset(&collected, 0, sizeof(collected));
        /* Collector caps attr storage at 8 per record; this span has
         * 16, so use a drain fn that only counts. */
        CFW_TEST_ASSERT_EQ(cfw_tracer_drain(tracer,
                                            cfw_test_collect_span,
                                            &collected),
                           CFW_ERROR_INTERNAL);
    }
    cfw_tracer_destroy(tracer);
    return 0;
}

static int test_tracer_drain_order_and_stop(void)
{
    cfw_tracer_t *tracer = NULL;
    cfw_span_start_options_t sopts;
    cfw_trace_span_t *a = NULL;
    cfw_trace_span_t *b = NULL;
    cfw_trace_span_t *c = NULL;
    cfw_test_spans_t collected;

    CFW_TEST_ASSERT_EQ(cfw_tracer_create(NULL, &tracer), CFW_OK);
    memset(&sopts, 0, sizeof(sopts));
    sopts.kind = CFW_SPAN_KIND_INTERNAL;
    sopts.name = "first";
    CFW_TEST_ASSERT_EQ(cfw_span_start(tracer, &sopts, &a), CFW_OK);
    sopts.name = "second";
    CFW_TEST_ASSERT_EQ(cfw_span_start(tracer, &sopts, &b), CFW_OK);
    sopts.name = "third";
    CFW_TEST_ASSERT_EQ(cfw_span_start(tracer, &sopts, &c), CFW_OK);
    /* End out of order: completion order is end order. */
    CFW_TEST_ASSERT_EQ(cfw_span_end(b), CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_span_end(a), CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_span_end(c), CFW_OK);

    memset(&collected, 0, sizeof(collected));
    CFW_TEST_ASSERT_EQ(cfw_tracer_drain(tracer, cfw_test_collect_span,
                                        &collected),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(collected.n, 3);
    CFW_TEST_ASSERT_TRUE(strcmp(collected.names[0], "second") == 0);
    CFW_TEST_ASSERT_TRUE(strcmp(collected.names[1], "first") == 0);
    CFW_TEST_ASSERT_TRUE(strcmp(collected.names[2], "third") == 0);

    /* Early-stop drain leaves the rest queued. */
    sopts.name = "x1";
    CFW_TEST_ASSERT_EQ(cfw_span_start(tracer, &sopts, &a), CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_span_end(a), CFW_OK);
    sopts.name = "x2";
    CFW_TEST_ASSERT_EQ(cfw_span_start(tracer, &sopts, &b), CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_span_end(b), CFW_OK);

    {
        cfw_test_stop_t stop;
        memset(&stop, 0, sizeof(stop));
        stop.fail_after = 1;
        CFW_TEST_ASSERT_EQ(cfw_tracer_drain(tracer,
                                            cfw_test_stop_fn, &stop),
                           CFW_ERROR_INTERNAL);
        CFW_TEST_ASSERT_EQ(stop.calls, 2);
    }
    /* The unvisited span is still queued and drains normally. */
    memset(&collected, 0, sizeof(collected));
    CFW_TEST_ASSERT_EQ(cfw_tracer_drain(tracer, cfw_test_collect_span,
                                        &collected),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(collected.n, 1);
    CFW_TEST_ASSERT_TRUE(strcmp(collected.names[0], "x2") == 0);

    cfw_tracer_destroy(tracer);
    return 0;
}

const cfw_test_case cfw_test_tracer_cases[] = {
    {"tracer_lifecycle", test_tracer_lifecycle},
    {"tracer_span_roundtrip", test_tracer_span_roundtrip},
    {"tracer_parent_inheritance", test_tracer_parent_inheritance},
    {"tracer_capacity", test_tracer_capacity},
    {"tracer_attr_bounds", test_tracer_attr_bounds},
    {"tracer_drain_order_and_stop", test_tracer_drain_order_and_stop},
    {NULL, NULL},
};
