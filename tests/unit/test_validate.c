/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#include <cfw/cfw.h>

#include "test_harness.h"

#include <string.h>

static cfw_strview_t cfw_test_sv(const char *text)
{
    cfw_strview_t view = {NULL, 0};
    cfw_strview_from_cstr(&view, text);
    return view;
}

static cfw_span_t cfw_test_span(const char *text)
{
    cfw_span_t span;
    cfw_span_init(&span, text, strlen(text));
    return span;
}

static cfw_status_t cfw_test_query_get(cfw_request_t *req,
                                       const char *name,
                                       const cfw_validate_scratch_t *scratch,
                                       cfw_query_pair_t *pair)
{
    cfw_strview_t n = cfw_test_sv(name);
    return cfw_validate_query_get(req, &n, scratch, pair);
}

static cfw_status_t cfw_test_body_field_get(
    cfw_request_t *req, const char *name,
    const cfw_validate_scratch_t *scratch, cfw_query_pair_t *pair)
{
    cfw_strview_t n = cfw_test_sv(name);
    return cfw_validate_body_field_get(req, &n, scratch, pair);
}

static int test_validate_u64_i64(void)
{
    cfw_strview_t text = {NULL, 0};
    uint64_t u;
    int64_t s;

    text = cfw_test_sv("12345");
    CFW_TEST_ASSERT_EQ(cfw_validate_u64(&text, 0, UINT64_MAX, &u), CFW_OK);
    CFW_TEST_ASSERT_EQ(u, 12345);
    CFW_TEST_ASSERT_EQ(cfw_validate_u64(&text, 100, 20000, &u), CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_validate_u64(&text, 20000, 30000, &u),
                       CFW_ERROR_INVALID_ARGUMENT);

    /* Overflow and malformed inputs. */
    text = cfw_test_sv("18446744073709551616");
    CFW_TEST_ASSERT_EQ(cfw_validate_u64(&text, 0, UINT64_MAX, &u),
                       CFW_ERROR_INVALID_ARGUMENT);
    text = cfw_test_sv("12a45");
    CFW_TEST_ASSERT_EQ(cfw_validate_u64(&text, 0, UINT64_MAX, &u),
                       CFW_ERROR_INVALID_ARGUMENT);
    text = cfw_test_sv("+12");
    CFW_TEST_ASSERT_EQ(cfw_validate_u64(&text, 0, UINT64_MAX, &u),
                       CFW_ERROR_INVALID_ARGUMENT);
    text = cfw_test_sv(" 12");
    CFW_TEST_ASSERT_EQ(cfw_validate_u64(&text, 0, UINT64_MAX, &u),
                       CFW_ERROR_INVALID_ARGUMENT);
    text = cfw_test_sv("");
    CFW_TEST_ASSERT_EQ(cfw_validate_u64(&text, 0, UINT64_MAX, &u),
                       CFW_ERROR_INVALID_ARGUMENT);
    text = cfw_test_sv("007");
    CFW_TEST_ASSERT_EQ(cfw_validate_u64(&text, 0, 100, &u), CFW_OK);
    CFW_TEST_ASSERT_EQ(u, 7);
    text = cfw_test_sv("0");
    CFW_TEST_ASSERT_EQ(cfw_validate_u64(&text, 0, UINT64_MAX, &u),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(u, 0);
    CFW_TEST_ASSERT_EQ(cfw_validate_u64(NULL, 0, 1, &u),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_validate_u64(&text, 5, 1, &u),
                       CFW_ERROR_INVALID_ARGUMENT);

    /* Signed variants. */
    text = cfw_test_sv("-42");
    CFW_TEST_ASSERT_EQ(cfw_validate_i64(&text, INT64_MIN, INT64_MAX, &s),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(s, -42);
    text = cfw_test_sv("-9223372036854775808");
    CFW_TEST_ASSERT_EQ(cfw_validate_i64(&text, INT64_MIN, INT64_MAX, &s),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(s, INT64_MIN);
    text = cfw_test_sv("9223372036854775808");
    CFW_TEST_ASSERT_EQ(cfw_validate_i64(&text, INT64_MIN, INT64_MAX, &s),
                       CFW_ERROR_INVALID_ARGUMENT);
    text = cfw_test_sv("-9223372036854775809");
    CFW_TEST_ASSERT_EQ(cfw_validate_i64(&text, INT64_MIN, INT64_MAX, &s),
                       CFW_ERROR_INVALID_ARGUMENT);
    text = cfw_test_sv("--5");
    CFW_TEST_ASSERT_EQ(cfw_validate_i64(&text, INT64_MIN, INT64_MAX, &s),
                       CFW_ERROR_INVALID_ARGUMENT);
    text = cfw_test_sv("-0");
    CFW_TEST_ASSERT_EQ(cfw_validate_i64(&text, INT64_MIN, INT64_MAX, &s),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(s, 0);
    text = cfw_test_sv("5");
    CFW_TEST_ASSERT_EQ(cfw_validate_i64(&text, 10, 20, &s),
                       CFW_ERROR_INVALID_ARGUMENT);

    /* Token grammar. */
    text = cfw_test_sv("X-Custom_Header.1");
    CFW_TEST_ASSERT_TRUE(cfw_validate_token(&text));
    text = cfw_test_sv("has space");
    CFW_TEST_ASSERT_FALSE(cfw_validate_token(&text));
    text = cfw_test_sv("");
    CFW_TEST_ASSERT_FALSE(cfw_validate_token(&text));
    CFW_TEST_ASSERT_FALSE(cfw_validate_token(NULL));
    return 0;
}

typedef struct {
    cfw_request_t req;
    cfw_http_header_t headers[8];
    cfw_route_param_t params[8];
    char body_storage[128];
} cfw_test_vreq;

static void cfw_test_vreq_init(cfw_test_vreq *v, const char *target,
                               int is_get)
{
    memset(v, 0, sizeof(*v));
    v->req.method = is_get ? CFW_HTTP_METHOD_GET
                                : CFW_HTTP_METHOD_POST;
    cfw_strview_from_cstr(&v->req.target, target);
    v->req.path = v->req.target;
    v->req.headers = v->headers;
    v->req.params = v->params;
    (void)v->body_storage;
}

static void cfw_test_vreq_header(cfw_test_vreq *v, const char *name,
                                 const char *value)
{
    cfw_strview_from_cstr(&v->headers[v->req.header_count].name, name);
    cfw_strview_from_cstr(&v->headers[v->req.header_count].value, value);
    v->req.header_count++;
}

static void cfw_test_vreq_param(cfw_test_vreq *v, const char *name,
                                const char *value)
{
    cfw_strview_from_cstr(&v->params[v->req.params_written].name, name);
    cfw_strview_from_cstr(&v->params[v->req.params_written].value, value);
    v->req.params_written++;
}

static int test_validate_request_rules(void)
{
    cfw_test_vreq v;
    cfw_validate_rule_t rules[8];
    size_t failed;
    size_t i;

    cfw_test_vreq_init(&v, "/items?page=2&tag=x", 1);
    cfw_test_vreq_header(&v, "Host", "example.com");
    cfw_test_vreq_header(&v, "X-Token", "s3cret");
    cfw_test_vreq_header(&v, "Content-Type",
                         "Application/JSON; charset=utf-8");
    cfw_test_vreq_param(&v, "id", "42");
    v.req.body = cfw_test_span("0123456789");

    memset(rules, 0, sizeof(rules));
    i = 0;
    rules[i].kind = CFW_VALIDATE_METHOD;
    rules[i].number = 1u << CFW_HTTP_METHOD_GET;
    i++;
    rules[i].kind = CFW_VALIDATE_HEADER_PRESENT;
    rules[i].name = cfw_test_sv("X-Token");
    i++;
    rules[i].kind = CFW_VALIDATE_HEADER_EQUALS;
    rules[i].name = cfw_test_sv("X-Token");
    rules[i].value = cfw_test_sv("s3cret");
    i++;
    rules[i].kind = CFW_VALIDATE_CONTENT_TYPE;
    rules[i].value = cfw_test_sv("application/json");
    i++;
    rules[i].kind = CFW_VALIDATE_BODY_MAX;
    rules[i].number = 100;
    i++;
    rules[i].kind = CFW_VALIDATE_ROUTE_PARAM_U64;
    rules[i].name = cfw_test_sv("id");
    rules[i].number = 1;
    rules[i].number2 = 100;
    i++;
    rules[i].kind = CFW_VALIDATE_ROUTE_PARAM;
    rules[i].name = cfw_test_sv("id");
    i++;

    failed = SIZE_MAX;
    CFW_TEST_ASSERT_EQ(cfw_validate_request(&v.req, rules, i, NULL,
                                            &failed),
                       CFW_OK);

    /* Method mismatch fails at rule 0. */
    rules[0].number = 1u << CFW_HTTP_METHOD_POST;
    failed = SIZE_MAX;
    CFW_TEST_ASSERT_EQ(cfw_validate_request(&v.req, rules, i, NULL,
                                            &failed),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(failed, 0);
    rules[0].number = 1u << CFW_HTTP_METHOD_GET;

    /* Header value mismatch (exact) fails at rule 2. */
    rules[2].value = cfw_test_sv("other");
    failed = SIZE_MAX;
    CFW_TEST_ASSERT_EQ(cfw_validate_request(&v.req, rules, i, NULL,
                                            &failed),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(failed, 2);
    rules[2].value = cfw_test_sv("S3CRET");
    rules[2].flags = CFW_VALIDATE_ICASE;
    failed = SIZE_MAX;
    CFW_TEST_ASSERT_EQ(cfw_validate_request(&v.req, rules, i, NULL,
                                            &failed),
                       CFW_OK);
    rules[2].flags = 0;
    rules[2].value = cfw_test_sv("s3cret");

    /* Body cap and route-param range. */
    rules[4].number = 5;
    failed = SIZE_MAX;
    CFW_TEST_ASSERT_EQ(cfw_validate_request(&v.req, rules, i, NULL,
                                            &failed),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(failed, 4);
    rules[4].number = 100;
    rules[5].number2 = 10;
    failed = SIZE_MAX;
    CFW_TEST_ASSERT_EQ(cfw_validate_request(&v.req, rules, i, NULL,
                                            &failed),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(failed, 5);
    rules[5].number2 = 100;

    /* Malformed rules report their own index. */
    rules[1].name = cfw_test_sv("");
    failed = SIZE_MAX;
    CFW_TEST_ASSERT_EQ(cfw_validate_request(&v.req, rules, i, NULL,
                                            &failed),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(failed, 1);
    rules[1].name = cfw_test_sv("X-Token");
    rules[3].value = cfw_test_sv("text/plain; charset=x");
    failed = SIZE_MAX;
    CFW_TEST_ASSERT_EQ(cfw_validate_request(&v.req, rules, i, NULL,
                                            &failed),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(failed, 3);
    rules[3].value = cfw_test_sv("application/json");
    rules[0].flags = 0x8u;
    failed = SIZE_MAX;
    CFW_TEST_ASSERT_EQ(cfw_validate_request(&v.req, rules, i, NULL,
                                            &failed),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(failed, 0);
    rules[0].flags = 0;

    CFW_TEST_ASSERT_EQ(cfw_validate_request(NULL, rules, i, NULL,
                                            NULL),
                       CFW_ERROR_INVALID_ARGUMENT);
    return 0;
}

static int test_validate_query_rules(void)
{
    cfw_test_vreq v;
    cfw_validate_rule_t rules[4];
    cfw_validate_scratch_t scratch;
    cfw_query_pair_t pairs[8];
    char scratch_data[128];
    size_t failed;
    size_t i;

    cfw_test_vreq_init(&v, "/items?page=2&tag=hello%20world", 1);
    memset(scratch_data, 0, sizeof(scratch_data));
    scratch.data = scratch_data;
    scratch.size = sizeof(scratch_data);
    scratch.pairs = pairs;
    scratch.pair_capacity = 8;

    memset(rules, 0, sizeof(rules));
    i = 0;
    rules[i].kind = CFW_VALIDATE_QUERY_PARAM;
    rules[i].name = cfw_test_sv("page");
    i++;
    rules[i].kind = CFW_VALIDATE_QUERY_PARAM_U64;
    rules[i].name = cfw_test_sv("page");
    rules[i].number = 1;
    rules[i].number2 = 10;
    i++;
    rules[i].kind = CFW_VALIDATE_QUERY_PARAM;
    rules[i].name = cfw_test_sv("missing");
    i++;

    /* First two rules pass; the third fails. */
    failed = SIZE_MAX;
    CFW_TEST_ASSERT_EQ(cfw_validate_request(&v.req, rules, i, &scratch,
                                            &failed),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(failed, 2);

    /* Out-of-range numeric fails at rule 1. */
    rules[1].number2 = 1;
    failed = SIZE_MAX;
    CFW_TEST_ASSERT_EQ(cfw_validate_request(&v.req, rules, 2, &scratch,
                                            &failed),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(failed, 1);
    rules[1].number2 = 10;

    /* Missing scratch yields NOMEM with failed_index == SIZE_MAX. */
    failed = 0;
    CFW_TEST_ASSERT_EQ(cfw_validate_request(&v.req, rules, 1, NULL,
                                            &failed),
                       CFW_ERROR_NOMEM);
    CFW_TEST_ASSERT_EQ(failed, SIZE_MAX);

    /* Undersized decode scratch is also NOMEM. */
    scratch.size = 4;
    failed = SIZE_MAX;
    CFW_TEST_ASSERT_EQ(cfw_validate_request(&v.req, rules, 1, &scratch,
                                            &failed),
                       CFW_ERROR_NOMEM);
    CFW_TEST_ASSERT_EQ(failed, SIZE_MAX);
    scratch.size = sizeof(scratch_data);

    return 0;
}

static int test_validate_get_helpers(void)
{
    cfw_test_vreq v;
    cfw_validate_scratch_t scratch;
    cfw_query_pair_t pairs[8];
    cfw_query_pair_t found;
    char scratch_data[128];

    cfw_test_vreq_init(&v, "/items?page=2&tag=hello%20world", 0);
    v.req.body = cfw_test_span("name=alice&role=admin");
    memset(scratch_data, 0, sizeof(scratch_data));
    scratch.data = scratch_data;
    scratch.size = sizeof(scratch_data);
    scratch.pairs = pairs;
    scratch.pair_capacity = 8;

    /* Query extraction decodes percent-encoding. */
    CFW_TEST_ASSERT_EQ(cfw_test_query_get(&v.req, "tag", &scratch, &found),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(found.value.size, 11);
    CFW_TEST_ASSERT_TRUE(memcmp(found.value.data, "hello world", 11) ==
                         0);
    CFW_TEST_ASSERT_EQ(cfw_test_query_get(&v.req, "nope", &scratch,
                           &found),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_test_query_get(&v.req, "tag", NULL, &found),
                       CFW_ERROR_NOMEM);

    /* Form-body field extraction. */
    CFW_TEST_ASSERT_EQ(cfw_test_body_field_get(&v.req, "role", &scratch,
                           &found),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(found.value.size, 5);
    CFW_TEST_ASSERT_TRUE(memcmp(found.value.data, "admin", 5) == 0);
    CFW_TEST_ASSERT_EQ(cfw_test_body_field_get(&v.req, "page", &scratch,
                           &found),
                       CFW_ERROR_INVALID_ARGUMENT);

    /* Scratch sized to exactly encoded->size + 1 still suffices. */
    scratch.size = 22; /* strlen("name=alice&role=admin") + 1 */
    CFW_TEST_ASSERT_EQ(cfw_test_body_field_get(&v.req, "role", &scratch,
                           &found),
                       CFW_OK);

    /* Argument validation. */
    CFW_TEST_ASSERT_EQ(cfw_test_query_get(NULL, "a", &scratch, &found),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_test_query_get(&v.req, "", &scratch, &found),
                       CFW_ERROR_INVALID_ARGUMENT);
    return 0;
}

const cfw_test_case cfw_test_validate_cases[] = {
    {"validate_u64_i64", test_validate_u64_i64},
    {"validate_request_rules", test_validate_request_rules},
    {"validate_query_rules", test_validate_query_rules},
    {"validate_get_helpers", test_validate_get_helpers},
    {NULL, NULL},
};
