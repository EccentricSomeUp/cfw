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

static cfw_status_t cfw_test_parse_head(const char *text,
                                        cfw_http_request_head_t *head)
{
    cfw_strview_t view = cfw_test_sv(text);
    return cfw_http_request_head_parse(&view, head);
}

static int cfw_test_find_header(const cfw_response_t *res,
                                const char *name, cfw_strview_t *value)
{
    cfw_strview_t wanted = cfw_test_sv(name);
    size_t i;

    for (i = 0; i < res->header_count; i++) {
        int equal = 0;
        if (cfw_strview_equal_nocase(&res->headers[i].name, &wanted,
                                     &equal) == CFW_OK &&
            equal) {
            if (value != NULL) {
                *value = res->headers[i].value;
            }
            return 1;
        }
    }
    return 0;
}

static cfw_status_t cfw_test_ok_handler(cfw_request_t *req,
                                        cfw_response_t *res, void *user)
{
    (void)req;
    (void)user;
    res->status = CFW_HTTP_STATUS_OK;
    return CFW_OK;
}

/* Handler that sets its own Content-Security-Policy to prove the
 * middleware never clobbers application output. */
static cfw_status_t cfw_test_csp_handler(cfw_request_t *req,
                                         cfw_response_t *res, void *user)
{
    cfw_strview_t name = cfw_test_sv("Content-Security-Policy");
    cfw_strview_t value = cfw_test_sv("default-src 'self'");
    (void)req;
    (void)user;
    res->status = CFW_HTTP_STATUS_OK;
    (void)cfw_response_header_add(res, &name, &value);
    return CFW_OK;
}

static int cfw_test_skip_all(const cfw_request_t *req, void *user)
{
    (void)req;
    return user != NULL;
}

static cfw_status_t cfw_test_run(cfw_dispatch_t *dispatch,
                                 const char *head_text, cfw_response_t *res,
                                 cfw_http_header_t *headers,
                                 size_t header_capacity,
                                 cfw_route_param_t *params,
                                 size_t param_capacity)
{
    cfw_http_request_head_t head;
    cfw_span_t body;
    cfw_status_t st;

    st = cfw_test_parse_head(head_text, &head);
    CFW_TEST_ASSERT_EQ(st, CFW_OK);
    memset(&body, 0, sizeof(body));
    memset(res, 0, sizeof(*res));
    res->headers = headers;
    res->header_capacity = header_capacity;
    return cfw_dispatch_request(dispatch, &head, &body, headers,
                                header_capacity, params, param_capacity, res);
}

static int test_sec_headers_init(void)
{
    cfw_sec_headers_t headers;
    cfw_sec_headers_options_t options;

    memset(&options, 0, sizeof(options));
    CFW_TEST_ASSERT_EQ(cfw_sec_headers_init(NULL, &options),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_sec_headers_init(&headers, NULL),
                       CFW_ERROR_INVALID_ARGUMENT);

    memset(&options, 0, sizeof(options));
    options.x_frame_options = (cfw_sec_headers_xfo_t)99;
    CFW_TEST_ASSERT_EQ(cfw_sec_headers_init(&headers, &options),
                       CFW_ERROR_INVALID_ARGUMENT);

    memset(&options, 0, sizeof(options));
    options.referrer_policy = "";
    CFW_TEST_ASSERT_EQ(cfw_sec_headers_init(&headers, &options),
                       CFW_ERROR_INVALID_ARGUMENT);

    /* Control characters are outside the field-value grammar. */
    memset(&options, 0, sizeof(options));
    options.content_security_policy = "default-src 'self'\r\nX: y";
    CFW_TEST_ASSERT_EQ(cfw_sec_headers_init(&headers, &options),
                       CFW_ERROR_INVALID_ARGUMENT);

    /* All-default options are valid and emit nothing. */
    memset(&options, 0, sizeof(options));
    CFW_TEST_ASSERT_EQ(cfw_sec_headers_init(&headers, &options), CFW_OK);
    CFW_TEST_ASSERT_TRUE(cfw_strview_is_empty(
        &headers.content_security_policy));

    memset(&options, 0, sizeof(options));
    options.content_security_policy = "default-src 'self'";
    options.referrer_policy = "no-referrer";
    options.permissions_policy = "camera=()";
    options.strict_transport_security = "max-age=31536000";
    options.x_content_type_options = 1;
    options.x_frame_options = CFW_SEC_HEADERS_XFO_SAMEORIGIN;
    CFW_TEST_ASSERT_EQ(cfw_sec_headers_init(&headers, &options), CFW_OK);
    CFW_TEST_ASSERT_EQ(headers.content_security_policy.size, 18);
    CFW_TEST_ASSERT_EQ(headers.x_frame_options.size, 10);

    return 0;
}

static int test_sec_headers_emit(void)
{
    cfw_arena_t *arena = cfw_arena_create(8192);
    cfw_router_t router;
    cfw_dispatch_t dispatch;
    cfw_sec_headers_t sec;
    cfw_sec_headers_options_t sec_options;
    cfw_http_header_t res_headers[16];
    cfw_route_param_t params[8];
    cfw_response_t res;
    cfw_strview_t value = {NULL, 0};
    static const char head[] =
        "GET /app HTTP/1.1\r\n"
        "Host: example.com\r\n"
        "\r\n";

    CFW_TEST_ASSERT_TRUE(arena != NULL);
    CFW_TEST_ASSERT_EQ(cfw_router_init(&router, arena), CFW_OK);
    {
        cfw_strview_t pattern = cfw_test_sv("/app");
        CFW_TEST_ASSERT_EQ(cfw_router_add(&router, CFW_HTTP_METHOD_GET,
                                          &pattern, NULL, NULL),
                           CFW_OK);
    }

    memset(&sec_options, 0, sizeof(sec_options));
    sec_options.content_security_policy = "default-src 'self'";
    sec_options.x_content_type_options = 1;
    sec_options.x_frame_options = CFW_SEC_HEADERS_XFO_DENY;
    CFW_TEST_ASSERT_EQ(cfw_sec_headers_init(&sec, &sec_options), CFW_OK);

    {
        cfw_dispatch_options_t options;
        memset(&options, 0, sizeof(options));
        options.router = &router;
        options.handler = cfw_test_ok_handler;
        options.max_middleware = 4;
        CFW_TEST_ASSERT_EQ(cfw_dispatch_init(&dispatch, arena, &options),
                           CFW_OK);
        CFW_TEST_ASSERT_EQ(
            cfw_dispatch_use(&dispatch, cfw_sec_headers_middleware, &sec),
            CFW_OK);
    }

    CFW_TEST_ASSERT_EQ(cfw_test_run(&dispatch, head, &res, res_headers, 16,
                                    params, 8),
                       CFW_OK);
    CFW_TEST_ASSERT_TRUE(cfw_test_find_header(
        &res, "Content-Security-Policy", &value));
    CFW_TEST_ASSERT_EQ(value.size, 18);
    CFW_TEST_ASSERT_TRUE(cfw_test_find_header(
        &res, "X-Content-Type-Options", &value));
    CFW_TEST_ASSERT_EQ(value.size, 7);
    CFW_TEST_ASSERT_TRUE(
        cfw_test_find_header(&res, "X-Frame-Options", &value));
    CFW_TEST_ASSERT_EQ(value.size, 4);
    /* Unconfigured headers are not emitted. */
    CFW_TEST_ASSERT_FALSE(
        cfw_test_find_header(&res, "Strict-Transport-Security", NULL));

    cfw_arena_destroy(arena);
    return 0;
}

static int test_sec_headers_handler_wins(void)
{
    cfw_arena_t *arena = cfw_arena_create(8192);
    cfw_router_t router;
    cfw_dispatch_t dispatch;
    cfw_sec_headers_t sec;
    cfw_sec_headers_options_t sec_options;
    cfw_http_header_t res_headers[16];
    cfw_route_param_t params[8];
    cfw_response_t res;
    size_t i;
    size_t csp_count = 0;
    static const char head[] =
        "GET /app HTTP/1.1\r\n"
        "Host: example.com\r\n"
        "\r\n";

    CFW_TEST_ASSERT_TRUE(arena != NULL);
    CFW_TEST_ASSERT_EQ(cfw_router_init(&router, arena), CFW_OK);
    {
        cfw_strview_t pattern = cfw_test_sv("/app");
        CFW_TEST_ASSERT_EQ(cfw_router_add(&router, CFW_HTTP_METHOD_GET,
                                          &pattern, NULL, NULL),
                           CFW_OK);
    }

    memset(&sec_options, 0, sizeof(sec_options));
    sec_options.content_security_policy = "default-src *";
    CFW_TEST_ASSERT_EQ(cfw_sec_headers_init(&sec, &sec_options), CFW_OK);

    {
        cfw_dispatch_options_t options;
        memset(&options, 0, sizeof(options));
        options.router = &router;
        options.handler = cfw_test_csp_handler;
        options.max_middleware = 4;
        CFW_TEST_ASSERT_EQ(cfw_dispatch_init(&dispatch, arena, &options),
                           CFW_OK);
        CFW_TEST_ASSERT_EQ(
            cfw_dispatch_use(&dispatch, cfw_sec_headers_middleware, &sec),
            CFW_OK);
    }

    CFW_TEST_ASSERT_EQ(cfw_test_run(&dispatch, head, &res, res_headers, 16,
                                    params, 8),
                       CFW_OK);
    for (i = 0; i < res.header_count; i++) {
        cfw_strview_t wanted = cfw_test_sv("Content-Security-Policy");
        int equal = 0;
        if (cfw_strview_equal_nocase(&res.headers[i].name, &wanted,
                                     &equal) == CFW_OK &&
            equal) {
            csp_count++;
            CFW_TEST_ASSERT_EQ(res.headers[i].value.size, 18);
        }
    }
    CFW_TEST_ASSERT_EQ(csp_count, 1);

    cfw_arena_destroy(arena);
    return 0;
}

static int test_sec_headers_skip_and_errors(void)
{
    cfw_arena_t *arena = cfw_arena_create(8192);
    cfw_router_t router;
    cfw_dispatch_t dispatch;
    cfw_sec_headers_t sec;
    cfw_sec_headers_options_t sec_options;
    cfw_http_header_t res_headers[16];
    cfw_route_param_t params[8];
    cfw_response_t res;
    static const char head_miss[] =
        "GET /missing HTTP/1.1\r\n"
        "Host: example.com\r\n"
        "\r\n";

    CFW_TEST_ASSERT_TRUE(arena != NULL);
    CFW_TEST_ASSERT_EQ(cfw_router_init(&router, arena), CFW_OK);

    memset(&sec_options, 0, sizeof(sec_options));
    sec_options.content_security_policy = "default-src 'self'";
    sec_options.skip = cfw_test_skip_all;
    sec_options.skip_user = (void *)1;
    CFW_TEST_ASSERT_EQ(cfw_sec_headers_init(&sec, &sec_options), CFW_OK);

    {
        cfw_dispatch_options_t options;
        memset(&options, 0, sizeof(options));
        options.router = &router;
        options.handler = cfw_test_ok_handler;
        options.max_middleware = 4;
        CFW_TEST_ASSERT_EQ(cfw_dispatch_init(&dispatch, arena, &options),
                           CFW_OK);
        CFW_TEST_ASSERT_EQ(
            cfw_dispatch_use(&dispatch, cfw_sec_headers_middleware, &sec),
            CFW_OK);
    }

    /* Skip callback suppresses headers even on the 404 path. */
    CFW_TEST_ASSERT_EQ(cfw_test_run(&dispatch, head_miss, &res, res_headers,
                                    16, params, 8),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(res.status, CFW_HTTP_STATUS_NOT_FOUND);
    CFW_TEST_ASSERT_FALSE(cfw_test_find_header(
        &res, "Content-Security-Policy", NULL));

    /* Without the skip callback, error responses carry the headers. */
    sec.skip = NULL;
    CFW_TEST_ASSERT_EQ(cfw_test_run(&dispatch, head_miss, &res, res_headers,
                                    16, params, 8),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(res.status, CFW_HTTP_STATUS_NOT_FOUND);
    CFW_TEST_ASSERT_TRUE(cfw_test_find_header(
        &res, "Content-Security-Policy", NULL));

    cfw_arena_destroy(arena);
    return 0;
}

const cfw_test_case cfw_test_security_headers_cases[] = {
    {"sec_headers_init", test_sec_headers_init},
    {"sec_headers_emit", test_sec_headers_emit},
    {"sec_headers_handler_wins", test_sec_headers_handler_wins},
    {"sec_headers_skip_and_errors", test_sec_headers_skip_and_errors},
    {NULL, NULL},
};
