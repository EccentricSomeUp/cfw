/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#include "test_harness.h"

#include <cfw/config.h>

#include <stdlib.h>
#include <string.h>

#if CFW_PLATFORM_WINDOWS
static void cfw_test_setenv(const char *name, const char *value,
                            int overwrite)
{
    (void)overwrite;
    (void)_putenv_s(name, value);
}

static void cfw_test_unsetenv(const char *name)
{
    /* "NAME=" deletes the variable on the Windows CRT. */
    char buf[160];
    snprintf(buf, sizeof(buf), "%s=", name);
    (void)_putenv(buf);
}
#else
static void cfw_test_setenv(const char *name, const char *value,
                            int overwrite)
{
    setenv(name, value, overwrite);
}

static void cfw_test_unsetenv(const char *name)
{
    unsetenv(name);
}
#endif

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

static int test_config_argv_find(void)
{
    const char *argv[] = {"prog", "--port", "8080", "--name=inline",
                          "--empty=", "--", "--port", "9999",
                          "positional"};
    const char *v = (const char *)0x1;

    /* --name value form. */
    CFW_TEST_ASSERT_EQ(cfw_config_argv_find(9, argv, "port", &v), 1);
    CFW_TEST_ASSERT_STR_EQ(v, "8080");
    /* --name=value form. */
    CFW_TEST_ASSERT_EQ(cfw_config_argv_find(9, argv, "name", &v), 1);
    CFW_TEST_ASSERT_STR_EQ(v, "inline");
    /* Empty inline value is distinct from a flag. */
    CFW_TEST_ASSERT_EQ(cfw_config_argv_find(9, argv, "empty", &v), 1);
    CFW_TEST_ASSERT_STR_EQ(v, "");
    /* Trailing bare --flag is a flag (value NULL). */
    {
        const char *avf[] = {"p", "--verbose"};
        CFW_TEST_ASSERT_EQ(cfw_config_argv_find(2, avf, "verbose",
                                                &v),
                           1);
        CFW_TEST_ASSERT(v == NULL);
    }
    /* "--" terminates scanning: the second --port is positional. */
    v = (const char *)0x1;
    CFW_TEST_ASSERT_EQ(cfw_config_argv_find(9, argv, "missing", &v),
                       0);
    CFW_TEST_ASSERT(v == NULL);
    /* Exact matching: --portx and --name-y never match. */
    {
        const char *av2[] = {"p", "--portx", "1", "--name-y", "2"};
        CFW_TEST_ASSERT_EQ(cfw_config_argv_find(5, av2, "port", &v), 0);
        CFW_TEST_ASSERT_EQ(cfw_config_argv_find(5, av2, "name", &v), 0);
    }
    /* Value may itself start with '-'. */
    {
        const char *av3[] = {"p", "--level", "-1"};
        CFW_TEST_ASSERT_EQ(cfw_config_argv_find(3, av3, "level", &v), 1);
        CFW_TEST_ASSERT_STR_EQ(v, "-1");
    }
    /* Invalid inputs. */
    CFW_TEST_ASSERT_EQ(cfw_config_argv_find(0, argv, "port", &v), 0);
    CFW_TEST_ASSERT_EQ(cfw_config_argv_find(9, argv, "", &v), 0);
    CFW_TEST_ASSERT_EQ(cfw_config_argv_find(9, argv, "bad name", &v),
                       0);
    CFW_TEST_ASSERT_EQ(cfw_config_argv_find(9, argv, "port", NULL), 0);
    return 0;
}

static int test_config_env_get(void)
{
    char buf[64];
    size_t needed = 0;
    cfw_status_t st;

    cfw_test_setenv("CFW_TEST_CONFIG_ENV", "hello-env", 1);
    st = cfw_config_env_get("CFW_TEST_CONFIG_ENV", buf, sizeof(buf),
                            &needed);
    CFW_TEST_ASSERT_EQ(st, CFW_OK);
    CFW_TEST_ASSERT_STR_EQ(buf, "hello-env");
    CFW_TEST_ASSERT_EQ(needed, strlen("hello-env") + 1u);

    /* Exact-fit buffer succeeds; one byte short overflows with the
     * required size reported. */
    st = cfw_config_env_get("CFW_TEST_CONFIG_ENV", buf, needed, NULL);
    CFW_TEST_ASSERT_EQ(st, CFW_OK);
    st = cfw_config_env_get("CFW_TEST_CONFIG_ENV", buf, needed - 1,
                            &needed);
    CFW_TEST_ASSERT_EQ(st, CFW_ERROR_OVERFLOW);
    CFW_TEST_ASSERT_EQ(needed, strlen("hello-env") + 1u);

    /* Unset variable. */
    cfw_test_unsetenv("CFW_TEST_CONFIG_ENV_MISSING");
    st = cfw_config_env_get("CFW_TEST_CONFIG_ENV_MISSING", buf,
                            sizeof(buf), NULL);
    CFW_TEST_ASSERT_EQ(st, CFW_ERROR_NOT_FOUND);

#if !CFW_PLATFORM_WINDOWS
    /* Empty value is a successful empty string. Not exercised on
     * Windows: the CRT cannot represent a present-but-empty variable
     * (_putenv_s deletes it), so getenv reports NOT_FOUND there. */
    cfw_test_setenv("CFW_TEST_CONFIG_ENV_EMPTY", "", 1);
    st = cfw_config_env_get("CFW_TEST_CONFIG_ENV_EMPTY", buf,
                            sizeof(buf), NULL);
    CFW_TEST_ASSERT_EQ(st, CFW_OK);
    CFW_TEST_ASSERT_STR_EQ(buf, "");
#endif

    /* Invalid names rejected before lookup. */
    CFW_TEST_ASSERT_EQ(cfw_config_env_get("", buf, sizeof(buf), NULL),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_config_env_get("1BAD", buf, sizeof(buf),
                                          NULL),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_config_env_get("BAD NAME", buf,
                                          sizeof(buf), NULL),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_config_env_get(NULL, buf, sizeof(buf),
                                          NULL),
                       CFW_ERROR_INVALID_ARGUMENT);
    cfw_test_unsetenv("CFW_TEST_CONFIG_ENV");
    cfw_test_unsetenv("CFW_TEST_CONFIG_ENV_EMPTY");
    return 0;
}

static int test_config_argv_single_dash(void)
{
    /* A single-dash token is positional, not an option terminator:
     * scanning must continue past "-v" to find "--port". */
    const char *argv[] = {"prog", "-v", "--port", "8080"};
    const char *v = NULL;

    CFW_TEST_ASSERT_EQ(cfw_config_argv_find(4, argv, "port", &v), 1);
    CFW_TEST_ASSERT_STR_EQ(v, "8080");
    return 0;
}

const cfw_test_case cfw_test_config_cases[] = {
    {"config_u64", test_config_u64},
    {"config_i64", test_config_i64},
    {"config_bool", test_config_bool},
    {"config_argv_find", test_config_argv_find},
    {"config_argv_single_dash", test_config_argv_single_dash},
    {"config_env_get", test_config_env_get},
    {NULL, NULL},
};
