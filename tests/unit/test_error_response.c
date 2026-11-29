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

static int cfw_test_find_header(const cfw_response_t *res,
                                const char *name, cfw_strview_t *value)
{
    cfw_strview_t wanted = cfw_test_sv(name);
    size_t i;
    int found = 0;

    for (i = 0; i < res->header_count; i++) {
        int equal = 0;
        if (cfw_strview_equal_nocase(&res->headers[i].name, &wanted,
                                     &equal) == CFW_OK &&
            equal) {
            found++;
            if (value != NULL) {
                *value = res->headers[i].value;
            }
        }
    }
    return found;
}

static int cfw_test_body_is(const cfw_response_t *res, const char *text)
{
    size_t len = strlen(text);
    return res->body.size == len &&
           memcmp(res->body.data, text, len) == 0;
}

static cfw_status_t cfw_test_stream_fn(void *user, cfw_span_t *chunk,
                                       int *eof)
{
    (void)user;
    (void)chunk;
    (void)eof;
    return CFW_ERROR_INTERNAL;
}

static cfw_status_t cfw_test_ok_handler(cfw_request_t *req,
                                        cfw_response_t *res, void *user)
{
    (void)req;
    (void)user;
    res->status = CFW_HTTP_STATUS_OK;
    return CFW_OK;
}

static int test_error_respond_text(void)
{
    cfw_http_header_t headers[8];
    cfw_response_t res;
    cfw_strview_t ct = {NULL, 0};

    memset(&res, 0, sizeof(res));
    res.headers = headers;
    res.header_capacity = 8;
    res.stream = cfw_test_stream_fn; /* must be cleared */
    res.stream_size = 42;

    cfw_error_respond(&res, CFW_HTTP_STATUS_NOT_FOUND);
    CFW_TEST_ASSERT_EQ(res.status, CFW_HTTP_STATUS_NOT_FOUND);
    CFW_TEST_ASSERT_TRUE(cfw_test_body_is(&res, "Not Found"));
    CFW_TEST_ASSERT_TRUE(res.stream == NULL);
    CFW_TEST_ASSERT_EQ(res.stream_size, CFW_STREAM_SIZE_UNKNOWN);
    CFW_TEST_ASSERT_EQ(cfw_test_find_header(&res, "Content-Type", &ct), 1);
    CFW_TEST_ASSERT_EQ(ct.size, 25);
    CFW_TEST_ASSERT_TRUE(
        memcmp(ct.data, "text/plain; charset=utf-8", 25) == 0);

    /* NULL res is ignored. */
    cfw_error_respond(NULL, CFW_HTTP_STATUS_BAD_REQUEST);
    cfw_error_respond_json(NULL, CFW_HTTP_STATUS_BAD_REQUEST);
    return 0;
}

static int test_error_respond_json(void)
{
    cfw_http_header_t headers[8];
    cfw_response_t res;
    cfw_strview_t ct = {NULL, 0};

    memset(&res, 0, sizeof(res));
    res.headers = headers;
    res.header_capacity = 8;

    cfw_error_respond_json(&res, CFW_HTTP_STATUS_BAD_REQUEST);
    CFW_TEST_ASSERT_EQ(res.status, CFW_HTTP_STATUS_BAD_REQUEST);
    CFW_TEST_ASSERT_TRUE(
        cfw_test_body_is(&res, "{\"status\":400,\"reason\":\"Bad Request\"}"));
    CFW_TEST_ASSERT_EQ(cfw_test_find_header(&res, "Content-Type", &ct), 1);
    CFW_TEST_ASSERT_EQ(ct.size, 16);
    CFW_TEST_ASSERT_TRUE(memcmp(ct.data, "application/json", 16) == 0);

    /* An unrecognized status still sets status with an empty body. */
    memset(&res, 0, sizeof(res));
    res.headers = headers;
    res.header_capacity = 8;
    cfw_error_respond_json(&res, (cfw_http_status_t)599);
    CFW_TEST_ASSERT_EQ(res.status, (cfw_http_status_t)599);
    CFW_TEST_ASSERT_EQ(res.body.size, 0);

    memset(&res, 0, sizeof(res));
    res.headers = headers;
    res.header_capacity = 8;
    cfw_error_respond(&res, (cfw_http_status_t)0);
    CFW_TEST_ASSERT_EQ(res.status, (cfw_http_status_t)0);
    CFW_TEST_ASSERT_EQ(res.body.size, 0);
    return 0;
}

static int test_error_content_type_not_duplicated(void)
{
    cfw_http_header_t headers[8];
    cfw_response_t res;
    cfw_strview_t name = {NULL, 0};
    cfw_strview_t value = {NULL, 0};

    memset(&res, 0, sizeof(res));
    res.headers = headers;
    res.header_capacity = 8;
    name = cfw_test_sv("content-type");
    value = cfw_test_sv("application/problem+json");
    CFW_TEST_ASSERT_EQ(cfw_response_header_add(&res, &name, &value),
                       CFW_OK);

    cfw_error_respond(&res, CFW_HTTP_STATUS_FORBIDDEN);
    /* Existing (lowercase) Content-Type wins; no second header. */
    CFW_TEST_ASSERT_EQ(cfw_test_find_header(&res, "Content-Type", NULL),
                       1);
    return 0;
}

static cfw_status_t cfw_test_run_dispatch(cfw_dispatch_t *dispatch,
                                          const char *head_text,
                                          cfw_response_t *res,
                                          cfw_http_header_t *headers,
                                          cfw_route_param_t *params)
{
    cfw_http_request_head_t head;
    cfw_span_t body;
    cfw_strview_t view = {NULL, 0};
    cfw_status_t st;

    view = cfw_test_sv(head_text);
    st = cfw_http_request_head_parse(&view, &head);
    CFW_TEST_ASSERT_EQ(st, CFW_OK);
    memset(&body, 0, sizeof(body));
    memset(res, 0, sizeof(*res));
    res->headers = headers;
    res->header_capacity = 16;
    return cfw_dispatch_request(dispatch, &head, &body, headers, 16,
                                params, 8, res);
}

static int test_error_handler_via_dispatch(void)
{
    cfw_arena_t *arena = cfw_arena_create(8192);
    cfw_router_t router;
    cfw_dispatch_t dispatch;
    cfw_dispatch_options_t options;
    cfw_http_header_t res_headers[16];
    cfw_route_param_t params[8];
    cfw_response_t res;
    cfw_strview_t ct = {NULL, 0};
    static const char head_miss[] =
        "GET /missing HTTP/1.1\r\n"
        "Host: example.com\r\n"
        "\r\n";

    CFW_TEST_ASSERT_TRUE(arena != NULL);
    CFW_TEST_ASSERT_EQ(cfw_router_init(&router, arena), CFW_OK);
    memset(&options, 0, sizeof(options));
    options.router = &router;
    options.handler = cfw_test_ok_handler;
    options.error_handler = cfw_error_handler_json;
    options.max_middleware = 4;
    CFW_TEST_ASSERT_EQ(cfw_dispatch_init(&dispatch, arena, &options),
                       CFW_OK);

    /* Route miss produces a JSON 404 through the error handler. */
    CFW_TEST_ASSERT_EQ(cfw_test_run_dispatch(&dispatch, head_miss, &res,
                                             res_headers, params),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(res.status, CFW_HTTP_STATUS_NOT_FOUND);
    CFW_TEST_ASSERT_TRUE(
        cfw_test_body_is(&res, "{\"status\":404,\"reason\":\"Not Found\"}"));
    CFW_TEST_ASSERT_EQ(cfw_test_find_header(&res, "Content-Type", &ct), 1);
    CFW_TEST_ASSERT_EQ(ct.size, 16);

    cfw_arena_destroy(arena);
    return 0;
}

const cfw_test_case cfw_test_error_response_cases[] = {
    {"error_respond_text", test_error_respond_text},
    {"error_respond_json", test_error_respond_json},
    {"error_content_type_not_duplicated",
     test_error_content_type_not_duplicated},
    {"error_handler_via_dispatch", test_error_handler_via_dispatch},
    {NULL, NULL},
};
