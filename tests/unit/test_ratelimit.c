/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#include <cfw/cfw.h>

#include "test_harness.h"

#include <string.h>

static cfw_strview_t cfw_test_sv(const char *text)
{
    cfw_strview_t view = {NULL, 0};
    cfw_strview_init(&view, text, strlen(text));
    return view;
}

static cfw_timepoint_t cfw_test_tp(int64_t nanos)
{
    cfw_timepoint_t tp = {nanos};
    return tp;
}

static cfw_ratelimit_t *cfw_test_limiter(size_t capacity, uint64_t burst,
                                         uint64_t rate, size_t max_key)
{
    cfw_ratelimit_options_t opts;
    cfw_ratelimit_t *rl = NULL;
    memset(&opts, 0, sizeof(opts));
    opts.capacity_entries = capacity;
    opts.burst_tokens = burst;
    opts.refill_tokens_per_sec = rate;
    opts.max_key_size = max_key;
    if (cfw_ratelimit_create(&opts, &rl) != CFW_OK) {
        return NULL;
    }
    return rl;
}

static cfw_ratelimit_result_t cfw_test_take(cfw_ratelimit_t *rl,
                                           const char *key, int64_t nanos,
                                           int64_t *retry)
{
    cfw_strview_t k = cfw_test_sv(key);
    cfw_timepoint_t tp = cfw_test_tp(nanos);
    cfw_ratelimit_result_t result = CFW_RATELIMIT_DENIED;
    if (cfw_ratelimit_take(rl, &k, &tp, &result, retry) != CFW_OK) {
        return CFW_RATELIMIT_DENIED;
    }
    return result;
}

static int test_ratelimit_burst_and_refill(void)
{
    cfw_ratelimit_t *rl = cfw_test_limiter(16, 3, 10, 64);
    int64_t t0 = 1000000000ll; /* 1s in ns */
    int64_t retry = -1;

    CFW_TEST_ASSERT_TRUE(rl != NULL);

    /* Burst of 3 allowed, 4th denied. */
    CFW_TEST_ASSERT_EQ(cfw_test_take(rl, "ip-1", t0, NULL),
                       CFW_RATELIMIT_ALLOWED);
    CFW_TEST_ASSERT_EQ(cfw_test_take(rl, "ip-1", t0, NULL),
                       CFW_RATELIMIT_ALLOWED);
    CFW_TEST_ASSERT_EQ(cfw_test_take(rl, "ip-1", t0, NULL),
                       CFW_RATELIMIT_ALLOWED);
    CFW_TEST_ASSERT_EQ(cfw_test_take(rl, "ip-1", t0, &retry),
                       CFW_RATELIMIT_DENIED);
    CFW_TEST_ASSERT_TRUE(retry > 0 && retry <= 1000);

    /* After 100ms at 10 tok/s -> +1 token. */
    CFW_TEST_ASSERT_EQ(cfw_test_take(rl, "ip-1", t0 + 100000000ll, NULL),
                       CFW_RATELIMIT_ALLOWED);
    CFW_TEST_ASSERT_EQ(cfw_test_take(rl, "ip-1", t0 + 100000000ll, NULL),
                       CFW_RATELIMIT_DENIED);

    /* After another 100ms -> +1 more. */
    CFW_TEST_ASSERT_EQ(cfw_test_take(rl, "ip-1", t0 + 200000000ll, NULL),
                       CFW_RATELIMIT_ALLOWED);

    /* Long idle refills only up to burst, never beyond. */
    CFW_TEST_ASSERT_EQ(cfw_test_take(rl, "ip-1", t0 + 60000000000ll, NULL),
                       CFW_RATELIMIT_ALLOWED);
    CFW_TEST_ASSERT_EQ(cfw_test_take(rl, "ip-1", t0 + 60000000000ll, NULL),
                       CFW_RATELIMIT_ALLOWED);
    CFW_TEST_ASSERT_EQ(cfw_test_take(rl, "ip-1", t0 + 60000000000ll, NULL),
                       CFW_RATELIMIT_ALLOWED);
    CFW_TEST_ASSERT_EQ(cfw_test_take(rl, "ip-1", t0 + 60000000000ll, NULL),
                       CFW_RATELIMIT_DENIED);

    cfw_ratelimit_destroy(rl);
    return 0;
}

static int test_ratelimit_key_isolation(void)
{
    cfw_ratelimit_t *rl = cfw_test_limiter(16, 1, 1, 64);
    int64_t t0 = 5000000000ll;

    CFW_TEST_ASSERT_TRUE(rl != NULL);
    CFW_TEST_ASSERT_EQ(cfw_test_take(rl, "a", t0, NULL),
                       CFW_RATELIMIT_ALLOWED);
    CFW_TEST_ASSERT_EQ(cfw_test_take(rl, "a", t0, NULL),
                       CFW_RATELIMIT_DENIED);
    /* Different key has its own full bucket. */
    CFW_TEST_ASSERT_EQ(cfw_test_take(rl, "b", t0, NULL),
                       CFW_RATELIMIT_ALLOWED);
    /* Keys differing only in case / bytes are distinct. */
    CFW_TEST_ASSERT_EQ(cfw_test_take(rl, "A", t0, NULL),
                       CFW_RATELIMIT_ALLOWED);
    cfw_ratelimit_destroy(rl);
    return 0;
}

static int test_ratelimit_eviction(void)
{
    /* capacity 2, burst 1, slow refill so buckets stay empty. */
    cfw_ratelimit_t *rl = cfw_test_limiter(2, 1, 1, 64);
    int64_t t0 = 9000000000ll;

    CFW_TEST_ASSERT_TRUE(rl != NULL);
    CFW_TEST_ASSERT_EQ(cfw_test_take(rl, "a", t0, NULL),
                       CFW_RATELIMIT_ALLOWED);
    CFW_TEST_ASSERT_EQ(cfw_test_take(rl, "b", t0, NULL),
                       CFW_RATELIMIT_ALLOWED);
    /* Third key evicts the LRU entry ("a" — used before "b"). */
    CFW_TEST_ASSERT_EQ(cfw_test_take(rl, "c", t0, NULL),
                       CFW_RATELIMIT_ALLOWED);
    /* "b" survived: its bucket is still empty. */
    CFW_TEST_ASSERT_EQ(cfw_test_take(rl, "b", t0, NULL),
                       CFW_RATELIMIT_DENIED);
    /* "a" was evicted: re-inserted with a fresh full bucket. */
    CFW_TEST_ASSERT_EQ(cfw_test_take(rl, "a", t0, NULL),
                       CFW_RATELIMIT_ALLOWED);
    cfw_ratelimit_destroy(rl);
    return 0;
}

static int test_ratelimit_retry_after(void)
{
    cfw_ratelimit_t *rl = cfw_test_limiter(8, 1, 2, 64); /* 2 tok/s */
    int64_t t0 = 2000000000ll;
    int64_t retry = -1;

    CFW_TEST_ASSERT_TRUE(rl != NULL);
    CFW_TEST_ASSERT_EQ(cfw_test_take(rl, "k", t0, NULL),
                       CFW_RATELIMIT_ALLOWED);
    CFW_TEST_ASSERT_EQ(cfw_test_take(rl, "k", t0, &retry),
                       CFW_RATELIMIT_DENIED);
    /* 2 tok/s -> ~500ms per token. */
    CFW_TEST_ASSERT_TRUE(retry >= 400 && retry <= 600);

    /* Advancing by retry_after grants a token. */
    CFW_TEST_ASSERT_EQ(cfw_test_take(rl, "k", t0 + retry * 1000000ll, NULL),
                       CFW_RATELIMIT_ALLOWED);
    cfw_ratelimit_destroy(rl);
    return 0;
}

static int test_ratelimit_arguments(void)
{
    cfw_ratelimit_options_t opts;
    cfw_ratelimit_t *rl = NULL;
    cfw_strview_t k = cfw_test_sv("k");
    cfw_timepoint_t tp = cfw_test_tp(1000000000ll);
    cfw_ratelimit_result_t result = CFW_RATELIMIT_DENIED;

    memset(&opts, 0, sizeof(opts));
    opts.capacity_entries = 4;
    opts.burst_tokens = 1;
    opts.refill_tokens_per_sec = 1;
    opts.max_key_size = 8;

    CFW_TEST_ASSERT_EQ(cfw_ratelimit_create(NULL, &rl),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_ratelimit_create(&opts, NULL),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_ratelimit_take(NULL, &k, &tp, &result, NULL),
                       CFW_ERROR_INVALID_ARGUMENT);

    CFW_TEST_ASSERT_EQ(cfw_ratelimit_create(&opts, &rl), CFW_OK);
    CFW_TEST_ASSERT_TRUE(rl != NULL);

    /* Empty key, oversized key, NULL data. */
    {
        cfw_strview_t empty = cfw_test_sv("");
        cfw_strview_t big = cfw_test_sv("0123456789"); /* 10 > max_key 8 */
        cfw_strview_t nulldata = {NULL, 4};
        CFW_TEST_ASSERT_EQ(cfw_ratelimit_take(rl, &empty, &tp, &result,
                                             NULL),
                           CFW_ERROR_INVALID_ARGUMENT);
        CFW_TEST_ASSERT_EQ(cfw_ratelimit_take(rl, &big, &tp, &result, NULL),
                           CFW_ERROR_INVALID_ARGUMENT);
        CFW_TEST_ASSERT_EQ(cfw_ratelimit_take(rl, &nulldata, &tp, &result,
                                             NULL),
                           CFW_ERROR_INVALID_ARGUMENT);
        CFW_TEST_ASSERT_EQ(cfw_ratelimit_take(rl, NULL, &tp, &result,
                                             NULL),
                           CFW_ERROR_INVALID_ARGUMENT);
        CFW_TEST_ASSERT_EQ(cfw_ratelimit_take(rl, &k, NULL, &result, NULL),
                           CFW_ERROR_INVALID_ARGUMENT);
        CFW_TEST_ASSERT_EQ(cfw_ratelimit_take(rl, &k, &tp, NULL, NULL),
                           CFW_ERROR_INVALID_ARGUMENT);
    }

    /* Option validation. */
    {
        cfw_ratelimit_options_t bad;
        memset(&bad, 0, sizeof(bad));
        bad = opts;
        bad.capacity_entries = 0;
        CFW_TEST_ASSERT_EQ(cfw_ratelimit_create(&bad, &rl),
                           CFW_ERROR_INVALID_ARGUMENT);
        bad = opts;
        bad.burst_tokens = 0;
        CFW_TEST_ASSERT_EQ(cfw_ratelimit_create(&bad, &rl),
                           CFW_ERROR_INVALID_ARGUMENT);
        bad = opts;
        bad.refill_tokens_per_sec = 0;
        CFW_TEST_ASSERT_EQ(cfw_ratelimit_create(&bad, &rl),
                           CFW_ERROR_INVALID_ARGUMENT);
        bad = opts;
        bad.max_key_size = 0;
        CFW_TEST_ASSERT_EQ(cfw_ratelimit_create(&bad, &rl),
                           CFW_ERROR_INVALID_ARGUMENT);
        bad = opts;
        bad.refill_tokens_per_sec = 1000001;
        CFW_TEST_ASSERT_EQ(cfw_ratelimit_create(&bad, &rl),
                           CFW_ERROR_INVALID_ARGUMENT);
        /* Exactly CFW_RL_MAX_RATE (1000000) is still valid. */
        cfw_ratelimit_destroy(rl);
        rl = NULL;
        bad = opts;
        bad.refill_tokens_per_sec = 1000000;
        CFW_TEST_ASSERT_EQ(cfw_ratelimit_create(&bad, &rl), CFW_OK);
        cfw_ratelimit_destroy(rl);
        rl = NULL;
    }

    cfw_ratelimit_destroy(rl);
    cfw_ratelimit_destroy(NULL); /* NULL-safe */
    return 0;
}

const cfw_test_case cfw_test_ratelimit_cases[] = {
    {"ratelimit_burst_and_refill", test_ratelimit_burst_and_refill},
    {"ratelimit_key_isolation", test_ratelimit_key_isolation},
    {"ratelimit_eviction", test_ratelimit_eviction},
    {"ratelimit_retry_after", test_ratelimit_retry_after},
    {"ratelimit_arguments", test_ratelimit_arguments},
    {NULL, NULL},
};
