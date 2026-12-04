/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#include <cfw/cfw.h>

#include "private/random_hook.h"
#include "test_harness.h"

#include <string.h>

static int test_random_bytes(void)
{
    unsigned char buffer[64];
    unsigned char again[64];
    size_t i;
    int all_zero = 1;
    int all_same = 1;

    memset(buffer, 0, sizeof(buffer));
    CFW_TEST_ASSERT_EQ(cfw_random_bytes(buffer, sizeof(buffer)), CFW_OK);
    for (i = 0; i < sizeof(buffer); i++) {
        if (buffer[i] != 0) {
            all_zero = 0;
        }
        if (i > 0 && buffer[i] != buffer[0]) {
            all_same = 0;
        }
    }
    CFW_TEST_ASSERT_FALSE(all_zero);
    CFW_TEST_ASSERT_FALSE(all_same);

    /* Independent draws must differ with overwhelming probability. */
    CFW_TEST_ASSERT_EQ(cfw_random_bytes(again, sizeof(again)), CFW_OK);
    CFW_TEST_ASSERT(memcmp(buffer, again, sizeof(buffer)) != 0);

    CFW_TEST_ASSERT_EQ(cfw_random_bytes(NULL, 1), CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_random_bytes(buffer, 0), CFW_OK);
    return 0;
}

static int test_random_u64(void)
{
    uint64_t a;
    uint64_t b;

    CFW_TEST_ASSERT_EQ(cfw_random_u64(NULL), CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_random_u64(&a), CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_random_u64(&b), CFW_OK);
    CFW_TEST_ASSERT(a != b);
    return 0;
}

static int test_random_below(void)
{
    uint64_t value;
    uint64_t i;
    int ones = 0;

    CFW_TEST_ASSERT_EQ(cfw_random_below(0, &value),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_random_below(1, NULL),
                       CFW_ERROR_INVALID_ARGUMENT);

    /* Bound of 1 must always produce 0. */
    for (i = 0; i < 100; i++) {
        CFW_TEST_ASSERT_EQ(cfw_random_below(1, &value), CFW_OK);
        CFW_TEST_ASSERT_EQ(value, 0);
    }

    /* Values must stay strictly below the bound. */
    for (i = 0; i < 1000; i++) {
        CFW_TEST_ASSERT_EQ(cfw_random_below(7, &value), CFW_OK);
        CFW_TEST_ASSERT(value < 7);
    }
    CFW_TEST_ASSERT_EQ(cfw_random_below(UINT64_MAX, &value), CFW_OK);

    /* Loose distribution sanity check for bound 2. */
    for (i = 0; i < 10000; i++) {
        CFW_TEST_ASSERT_EQ(cfw_random_below(2, &value), CFW_OK);
        ones += (int)value;
    }
    CFW_TEST_ASSERT(ones > 4000 && ones < 6000);
    return 0;
}

/* Deterministic source hook (private/random_hook.h): while installed,
 * every cfw_random_* call draws from the hook; NULL restores the OS
 * source. Mirrors the cfw_time_set_now_hook pattern. The hook symbol
 * is hidden in shared builds, so this suite is static-only. */
#ifndef CFW_BUILD_SHARED
static uint64_t cfw_test_rand_state;

static cfw_status_t cfw_test_rand_bytes(void *buffer, size_t size)
{
    unsigned char *out = (unsigned char *)buffer;
    size_t i;
    for (i = 0; i < size; i++) {
        /* xorshift64*: deterministic, nonzero, position-dependent. */
        cfw_test_rand_state ^= cfw_test_rand_state >> 12;
        cfw_test_rand_state ^= cfw_test_rand_state << 25;
        cfw_test_rand_state ^= cfw_test_rand_state >> 27;
        out[i] = (unsigned char)(cfw_test_rand_state >> 56);
    }
    return CFW_OK;
}

static cfw_status_t cfw_test_rand_fail(void *buffer, size_t size)
{
    (void)buffer;
    (void)size;
    return CFW_ERROR_UNAVAILABLE;
}

static int test_random_hook(void)
{
    unsigned char buf[16];
    unsigned char expect[16];
    uint64_t a;
    uint64_t b;
    uint64_t below;

    cfw_test_rand_state = 0x9E3779B97F4A7C15ULL;
    cfw_random_set_bytes_hook(cfw_test_rand_bytes);

    /* Replaying from the same seed state must reproduce identical
     * bytes: reset, redraw, compare, then restore the stream. */
    CFW_TEST_ASSERT_EQ(cfw_random_bytes(buf, sizeof(buf)), CFW_OK);
    {
        uint64_t saved = cfw_test_rand_state;
        cfw_test_rand_state = 0x9E3779B97F4A7C15ULL;
        CFW_TEST_ASSERT_EQ(cfw_random_bytes(expect, sizeof(expect)),
                           CFW_OK);
        cfw_test_rand_state = saved;
    }
    CFW_TEST_ASSERT_EQ(memcmp(buf, expect, sizeof(buf)), 0);

    /* u64/below helpers route through the hook too. */
    CFW_TEST_ASSERT_EQ(cfw_random_u64(&a), CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_random_u64(&b), CFW_OK);
    CFW_TEST_ASSERT(a != b);
    CFW_TEST_ASSERT_EQ(cfw_random_below(8, &below), CFW_OK);
    CFW_TEST_ASSERT(below < 8);

    /* Hook errors propagate verbatim. */
    cfw_random_set_bytes_hook(cfw_test_rand_fail);
    CFW_TEST_ASSERT_EQ(cfw_random_bytes(buf, 1), CFW_ERROR_UNAVAILABLE);
    CFW_TEST_ASSERT_EQ(cfw_random_u64(&a), CFW_ERROR_UNAVAILABLE);

    /* Argument validation still applies ahead of the hook. */
    CFW_TEST_ASSERT_EQ(cfw_random_bytes(NULL, 1),
                       CFW_ERROR_INVALID_ARGUMENT);

    cfw_random_set_bytes_hook(NULL);
    /* Real source works again. */
    CFW_TEST_ASSERT_EQ(cfw_random_bytes(buf, sizeof(buf)), CFW_OK);
    return 0;
}
#endif /* !CFW_BUILD_SHARED */

const cfw_test_case cfw_test_random_cases[] = {
    {"random_bytes", test_random_bytes},
    {"random_u64", test_random_u64},
    {"random_below", test_random_below},
#ifndef CFW_BUILD_SHARED
    {"random_hook", test_random_hook},
#endif
    {NULL, NULL},
};
