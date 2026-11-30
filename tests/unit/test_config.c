/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#include "test_harness.h"

#include <cfw/config.h>

static int test_config_u64(void)
{
    uint64_t v = 0;

    CFW_TEST_ASSERT_EQ(cfw_config_u64("0", 0, 100, &v), CFW_OK);
    CFW_TEST_ASSERT_EQ(v, 0u);
    CFW_TEST_ASSERT_EQ(cfw_config_u64("42", 0, 100, &v), CFW_OK);
    CFW_TEST_ASSERT_EQ(v, 42u);
    CFW_TEST_ASSERT_EQ(cfw_config_u64("007", 0, 100, &v), CFW_OK);
    CFW_TEST_ASSERT_EQ(v, 7u);
    CFW_TEST_ASSERT_EQ(cfw_config_u64("18446744073709551615", 0,
                                      UINT64_MAX, &v),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(v, UINT64_MAX);

    /* Range enforcement. */
    CFW_TEST_ASSERT_EQ(cfw_config_u64("5", 10, 20, &v),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_config_u64("25", 10, 20, &v),
                       CFW_ERROR_INVALID_ARGUMENT);

    /* Strictness: signs, whitespace, junk, empty. */
    CFW_TEST_ASSERT_EQ(cfw_config_u64("-1", 0, 100, &v),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_config_u64("+1", 0, 100, &v),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_config_u64(" 1", 0, 100, &v),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_config_u64("1 ", 0, 100, &v),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_config_u64("1x", 0, 100, &v),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_config_u64("", 0, 100, &v),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_config_u64(NULL, 0, 100, &v),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_config_u64("1", 5, 4, &v),
                       CFW_ERROR_INVALID_ARGUMENT);

    /* Overflow. */
    CFW_TEST_ASSERT_EQ(cfw_config_u64("18446744073709551616", 0,
                                      UINT64_MAX, &v),
                       CFW_ERROR_OVERFLOW);
    CFW_TEST_ASSERT_EQ(cfw_config_u64("99999999999999999999999", 0,
                                      UINT64_MAX, &v),
                       CFW_ERROR_OVERFLOW);

    /* Out-param untouched on error. */
    v = 77;
    CFW_TEST_ASSERT_EQ(cfw_config_u64("junk", 0, 100, &v),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(v, 77u);
    return 0;
}

static int test_config_i64(void)
{
    int64_t v = 0;

    CFW_TEST_ASSERT_EQ(cfw_config_i64("0", INT64_MIN, INT64_MAX, &v),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(v, 0);
    CFW_TEST_ASSERT_EQ(cfw_config_i64("-42", INT64_MIN, INT64_MAX, &v),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(v, -42);
    CFW_TEST_ASSERT_EQ(cfw_config_i64("9223372036854775807",
                                      INT64_MIN, INT64_MAX, &v),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(v, INT64_MAX);
    CFW_TEST_ASSERT_EQ(cfw_config_i64("-9223372036854775808",
                                      INT64_MIN, INT64_MAX, &v),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(v, INT64_MIN);
    CFW_TEST_ASSERT_EQ(cfw_config_i64("-0", INT64_MIN, INT64_MAX, &v),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(v, 0);

    /* Range enforcement including INT64_MIN exclusion. */
    CFW_TEST_ASSERT_EQ(cfw_config_i64("-5", 0, 100, &v),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_config_i64("-9223372036854775808", -100, 100,
                                      &v),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_config_i64("9223372036854775808",
                                      INT64_MIN, INT64_MAX, &v),
                       CFW_ERROR_OVERFLOW);
    CFW_TEST_ASSERT_EQ(cfw_config_i64("-9223372036854775809",
                                      INT64_MIN, INT64_MAX, &v),
                       CFW_ERROR_OVERFLOW);
    CFW_TEST_ASSERT_EQ(cfw_config_i64("--1", INT64_MIN, INT64_MAX, &v),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_config_i64("-", INT64_MIN, INT64_MAX, &v),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_config_i64("+5", INT64_MIN, INT64_MAX, &v),
                       CFW_ERROR_INVALID_ARGUMENT);
    return 0;
}

static int test_config_bool(void)
{
    int v = -1;

    CFW_TEST_ASSERT_EQ(cfw_config_bool("1", &v), CFW_OK);
    CFW_TEST_ASSERT_EQ(v, 1);
    CFW_TEST_ASSERT_EQ(cfw_config_bool("TRUE", &v), CFW_OK);
    CFW_TEST_ASSERT_EQ(v, 1);
    CFW_TEST_ASSERT_EQ(cfw_config_bool("Yes", &v), CFW_OK);
    CFW_TEST_ASSERT_EQ(v, 1);
    CFW_TEST_ASSERT_EQ(cfw_config_bool("on", &v), CFW_OK);
    CFW_TEST_ASSERT_EQ(v, 1);
    CFW_TEST_ASSERT_EQ(cfw_config_bool("0", &v), CFW_OK);
    CFW_TEST_ASSERT_EQ(v, 0);
    CFW_TEST_ASSERT_EQ(cfw_config_bool("False", &v), CFW_OK);
    CFW_TEST_ASSERT_EQ(v, 0);
    CFW_TEST_ASSERT_EQ(cfw_config_bool("NO", &v), CFW_OK);
    CFW_TEST_ASSERT_EQ(v, 0);
    CFW_TEST_ASSERT_EQ(cfw_config_bool("off", &v), CFW_OK);
    CFW_TEST_ASSERT_EQ(v, 0);

    CFW_TEST_ASSERT_EQ(cfw_config_bool("2", &v),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_config_bool("", &v),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_config_bool(NULL, &v),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_config_bool("enabled", &v),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_config_bool(" true", &v),
                       CFW_ERROR_INVALID_ARGUMENT);
    v = -1;
    CFW_TEST_ASSERT_EQ(cfw_config_bool("bogus", &v),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(v, -1);
    return 0;
}

const cfw_test_case cfw_test_config_cases[] = {
    {"config_u64", test_config_u64},
    {"config_i64", test_config_i64},
    {"config_bool", test_config_bool},
    {NULL, NULL},
};
