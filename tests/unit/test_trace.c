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

static cfw_strview_t cfw_test_sv_n(const char *text, size_t size)
{
    cfw_strview_t view = {NULL, 0};
    cfw_strview_init(&view, text, size);
    return view;
}

static int test_traceparent_parse_valid(void)
{
    /* W3C spec example. */
    static const char valid[] =
        "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01";
    cfw_traceparent_t tp;
    cfw_strview_t v = cfw_test_sv(valid);

    CFW_TEST_ASSERT_EQ(cfw_traceparent_parse(&v, &tp), CFW_OK);
    CFW_TEST_ASSERT_EQ(tp.version, 0);
    CFW_TEST_ASSERT_EQ(tp.flags, 0x01);
    CFW_TEST_ASSERT_EQ(tp.trace_id[0], 0x0a);
    CFW_TEST_ASSERT_EQ(tp.trace_id[15], 0x9c);
    CFW_TEST_ASSERT_EQ(tp.parent_id[0], 0xb7);
    CFW_TEST_ASSERT_EQ(tp.parent_id[7], 0x31);
    CFW_TEST_ASSERT_TRUE(cfw_traceparent_is_valid(&v));

    /* Uppercase hex accepted. */
    {
        char up[CFW_TRACEPARENT_LEN + 1];
        cfw_strview_t uv;
        size_t i;
        for (i = 0; i < strlen(valid); ++i) {
            char c = valid[i];
            up[i] = (c >= 'a' && c <= 'f')
                        ? (char)(c - 'a' + 'A')
                        : c;
        }
        up[CFW_TRACEPARENT_LEN] = '\0';
        uv = cfw_test_sv(up);
        CFW_TEST_ASSERT_TRUE(cfw_traceparent_is_valid(&uv));
    }

    /* Non-00 version parses (fields positional). */
    {
        char v2[] = "01-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-00";
        cfw_traceparent_t tp2;
        cfw_strview_t v2v = cfw_test_sv(v2);
        CFW_TEST_ASSERT_EQ(cfw_traceparent_parse(&v2v, &tp2), CFW_OK);
        CFW_TEST_ASSERT_EQ(tp2.version, 1);
    }
    return 0;
}

static int test_traceparent_parse_rejects(void)
{
    static const char base[] =
        "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01";
    char bad[CFW_TRACEPARENT_LEN + 1];
    cfw_strview_t v;
    cfw_traceparent_t tp;
    size_t i;

    /* Wrong length. */
    v = cfw_test_sv_n(base, CFW_TRACEPARENT_LEN - 1);
    CFW_TEST_ASSERT_EQ(cfw_traceparent_parse(&v, &tp),
                       CFW_ERROR_INVALID_ARGUMENT);
    v = cfw_test_sv_n(base, CFW_TRACEPARENT_LEN + 1);
    CFW_TEST_ASSERT_EQ(cfw_traceparent_parse(&v, &tp),
                       CFW_ERROR_INVALID_ARGUMENT);

    /* All-zero trace-id and parent-id rejected. */
    {
        static const char zeros[] =
            "00-00000000000000000000000000000000-0000000000000000-00";
        v = cfw_test_sv(zeros);
        CFW_TEST_ASSERT_EQ(cfw_traceparent_parse(&v, &tp),
                           CFW_ERROR_INVALID_ARGUMENT);
    }
    /* Zero trace-id only. */
    {
        static const char zt[] =
            "00-00000000000000000000000000000000-b7ad6b7169203331-01";
        v = cfw_test_sv(zt);
        CFW_TEST_ASSERT_EQ(cfw_traceparent_parse(&v, &tp),
                           CFW_ERROR_INVALID_ARGUMENT);
    }
    /* Zero parent-id only. */
    {
        static const char zp[] =
            "00-0af7651916cd43dd8448eb211c80319c-0000000000000000-01";
        v = cfw_test_sv(zp);
        CFW_TEST_ASSERT_EQ(cfw_traceparent_parse(&v, &tp),
                           CFW_ERROR_INVALID_ARGUMENT);
    }

    /* Version ff forbidden. */
    memcpy(bad, base, sizeof(bad));
    bad[0] = 'f';
    bad[1] = 'f';
    bad[CFW_TRACEPARENT_LEN] = '\0';
    v = cfw_test_sv(bad);
    CFW_TEST_ASSERT_EQ(cfw_traceparent_parse(&v, &tp),
                       CFW_ERROR_INVALID_ARGUMENT);

    /* Corrupt each structural dash position and a hex field. */
    for (i = 0; i < CFW_TRACEPARENT_LEN; ++i) {
        if (base[i] == '-') {
            continue;
        }
        memcpy(bad, base, sizeof(bad));
        bad[i] = (base[i] == 'g') ? '0' : 'g'; /* 'g' is not hex */
        bad[CFW_TRACEPARENT_LEN] = '\0';
        v = cfw_test_sv(bad);
        CFW_TEST_ASSERT_EQ(cfw_traceparent_parse(&v, &tp),
                           CFW_ERROR_INVALID_ARGUMENT);
    }

    /* Missing dashes. */
    memcpy(bad, base, sizeof(bad));
    bad[2] = 'x';
    bad[CFW_TRACEPARENT_LEN] = '\0';
    v = cfw_test_sv(bad);
    CFW_TEST_ASSERT_EQ(cfw_traceparent_parse(&v, &tp),
                       CFW_ERROR_INVALID_ARGUMENT);

    /* NULL/empty args. */
    CFW_TEST_ASSERT_EQ(cfw_traceparent_parse(NULL, &tp),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_traceparent_parse(&v, NULL),
                       CFW_ERROR_INVALID_ARGUMENT);
    v = cfw_test_sv("");
    CFW_TEST_ASSERT_FALSE(cfw_traceparent_is_valid(&v));
    return 0;
}

static int test_traceparent_format_roundtrip(void)
{
    static const char original[] =
        "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01";
    cfw_traceparent_t tp;
    cfw_strview_t v = cfw_test_sv(original);
    char out[80];
    size_t written = 0;

    CFW_TEST_ASSERT_EQ(cfw_traceparent_parse(&v, &tp), CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_traceparent_format(&tp, out, sizeof(out),
                                             &written),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(written, CFW_TRACEPARENT_LEN);
    CFW_TEST_ASSERT_TRUE(strcmp(out, original) == 0);

    /* Overflow and bad args. */
    CFW_TEST_ASSERT_EQ(cfw_traceparent_format(&tp, out, 10, NULL),
                       CFW_ERROR_OVERFLOW);
    CFW_TEST_ASSERT_EQ(cfw_traceparent_format(NULL, out, sizeof(out),
                                             NULL),
                       CFW_ERROR_INVALID_ARGUMENT);
    tp.version = 0xff;
    CFW_TEST_ASSERT_EQ(cfw_traceparent_format(&tp, out, sizeof(out),
                                             NULL),
                       CFW_ERROR_INVALID_ARGUMENT);
    return 0;
}

static int test_traceparent_generate(void)
{
    cfw_traceparent_t a;
    cfw_traceparent_t b;
    char buf[80];
    size_t w1 = 0;

    CFW_TEST_ASSERT_EQ(cfw_traceparent_generate(&a), CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_traceparent_generate(&b), CFW_OK);
    CFW_TEST_ASSERT_EQ(a.version, 0);
    CFW_TEST_ASSERT_TRUE(memcmp(&a, &b, sizeof(a)) != 0);

    /* Generated values parse back cleanly. */
    CFW_TEST_ASSERT_EQ(cfw_traceparent_format(&a, buf, sizeof(buf), &w1),
                       CFW_OK);
    {
        cfw_strview_t v = cfw_test_sv_n(buf, w1);
        cfw_traceparent_t back;
        CFW_TEST_ASSERT_EQ(cfw_traceparent_parse(&v, &back), CFW_OK);
        CFW_TEST_ASSERT_TRUE(memcmp(back.trace_id, a.trace_id, 16) == 0);
        CFW_TEST_ASSERT_TRUE(memcmp(back.parent_id, a.parent_id, 8) == 0);
    }

    CFW_TEST_ASSERT_EQ(cfw_traceparent_generate(NULL),
                       CFW_ERROR_INVALID_ARGUMENT);
    return 0;
}

const cfw_test_case cfw_test_trace_cases[] = {
    {"traceparent_parse_valid", test_traceparent_parse_valid},
    {"traceparent_parse_rejects", test_traceparent_parse_rejects},
    {"traceparent_format_roundtrip", test_traceparent_format_roundtrip},
    {"traceparent_generate", test_traceparent_generate},
    {NULL, NULL},
};
