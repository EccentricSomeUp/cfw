/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#include <cfw/cfw.h>

#include "test_harness.h"

#include <string.h>

static cfw_strview_t cfw_test_sv(const char *text)
{
    cfw_strview_t view;
    cfw_strview_from_cstr(&view, text);
    return view;
}

static cfw_status_t cfw_test_parse_head(const char *text,
                                        cfw_http_request_head_t *head)
{
    cfw_strview_t view = cfw_test_sv(text);
    return cfw_http_request_head_parse(&view, head);
}

static int cfw_test_router_add(cfw_router_t *router,
                               cfw_http_method_t method, const char *pattern,
                               void *user)
{
    cfw_strview_t view = cfw_test_sv(pattern);
    return cfw_router_add(router, method, &view, user, NULL) == CFW_OK
               ? 0
               : 1;
}

static int cfw_test_contains(const char *haystack, size_t haystack_len,
                             const char *needle, size_t needle_len)
{
    size_t i;
    if (needle_len == 0 || haystack_len < needle_len) {
        return 0;
    }
    for (i = 0; i + needle_len <= haystack_len; i++) {
        if (memcmp(haystack + i, needle, needle_len) == 0) {
            return 1;
        }
    }
    return 0;
}

typedef struct {
    int calls;
    cfw_http_status_t status;
    const char *body;
} cfw_test_handler_state;

static cfw_status_t cfw_test_handler(cfw_request_t *req, cfw_response_t *res,
                                     void *user)
{
    cfw_test_handler_state *state = user;
    cfw_strview_t body;
    (void)req;
    state->calls++;
    res->status = state->status;
    cfw_strview_from_cstr(&body, state->body);
    res->body.data = (const uint8_t *)body.data;
    res->body.size = body.size;
    return CFW_OK;
}

static cfw_status_t cfw_test_dispatch_run(
    cfw_dispatch_t *dispatch, const char *head_text, const char *body_text,
    cfw_http_header_t *headers, size_t header_capacity,
    cfw_route_param_t *params, size_t param_capacity, cfw_response_t *res)
{
    cfw_http_request_head_t head;
    cfw_span_t body;
    cfw_status_t st;

    st = cfw_test_parse_head(head_text, &head);
    CFW_TEST_ASSERT_EQ(st, CFW_OK);
    memset(&body, 0, sizeof(body));
    if (body_text != NULL) {
        cfw_span_init(&body, body_text, strlen(body_text));
    }
    memset(res, 0, sizeof(*res));
    res->headers = headers;
    res->header_capacity = header_capacity;
    return cfw_dispatch_request(dispatch, &head, &body, headers,
                                header_capacity, params, param_capacity, res);
}

static int test_dispatch_basic(void)
{
    cfw_arena_t *arena = cfw_arena_create(8192);
    cfw_router_t router;
    cfw_dispatch_t dispatch;
    cfw_dispatch_options_t options;
    cfw_test_handler_state handler = {0, CFW_HTTP_STATUS_OK, "hello"};
    cfw_http_header_t res_headers[8];
    cfw_route_param_t params[8];
    cfw_response_t res;
    static const char head[] =
        "GET /hello HTTP/1.1\r\n"
        "Host: example.com\r\n"
        "\r\n";

    CFW_TEST_ASSERT_TRUE(arena != NULL);
    CFW_TEST_ASSERT_EQ(cfw_router_init(&router, arena), CFW_OK);
    CFW_TEST_ASSERT_EQ(
        cfw_test_router_add(&router, CFW_HTTP_METHOD_GET, "/hello", NULL), 0);
    memset(&options, 0, sizeof(options));
    options.router = &router;
    options.handler = cfw_test_handler;
    options.handler_user = &handler;
    options.max_middleware = 4;
    CFW_TEST_ASSERT_EQ(cfw_dispatch_init(&dispatch, arena, &options), CFW_OK);

    CFW_TEST_ASSERT_EQ(cfw_test_dispatch_run(&dispatch, head, NULL,
                                             res_headers, 8, params, 8, &res),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(handler.calls, 1);
    CFW_TEST_ASSERT_EQ(res.status, CFW_HTTP_STATUS_OK);
    CFW_TEST_ASSERT_EQ(res.body.size, 5);
    CFW_TEST_ASSERT_EQ(memcmp(res.body.data, "hello", 5), 0);

    cfw_arena_destroy(arena);
    return 0;
}

typedef struct {
    int calls;
    int id;
    int cancel;
    int fail;
    int post;
    int *log;
    int *log_pos;
} cfw_test_mw_state;

static cfw_status_t cfw_test_mw(cfw_request_t *req, cfw_response_t *res,
                                cfw_dispatch_next_t next,
                                cfw_dispatch_frame_t *frame, void *user)
{
    cfw_test_mw_state *state = user;
    (void)req;

    state->calls++;
    state->log[(*state->log_pos)++] = state->id;
    if (state->fail) {
        return CFW_ERROR_INTERNAL;
    }
    if (state->cancel) {
        res->status = CFW_HTTP_STATUS_FORBIDDEN;
        return CFW_OK; /* short-circuit: never call next */
    }
    {
        cfw_status_t st = next(frame);
        if (st != CFW_OK) {
            return st;
        }
    }
    if (state->post) {
        cfw_strview_t name = cfw_test_sv("X-Post");
        cfw_strview_t val = cfw_test_sv("yes");
        cfw_response_header_add(res, &name, &val);
    }
    return CFW_OK;
}

static int test_dispatch_middleware_order_cancel(void)
{
    cfw_arena_t *arena = cfw_arena_create(8192);
    cfw_router_t router;
    cfw_dispatch_t dispatch;
    cfw_dispatch_options_t options;
    cfw_test_handler_state handler = {0, CFW_HTTP_STATUS_OK, "ok"};
    int log[8];
    int log_pos = 0;
    cfw_test_mw_state mw1 = {0, 1, 0, 0, 0, log, &log_pos};
    cfw_test_mw_state mw2 = {0, 2, 0, 0, 1, log, &log_pos};
    cfw_test_mw_state mw3 = {0, 3, 1, 0, 0, log, &log_pos}; /* cancels */
    cfw_http_header_t res_headers[8];
    cfw_route_param_t params[8];
    cfw_response_t res;
    static const char head[] = "GET /x HTTP/1.1\r\n\r\n";

    CFW_TEST_ASSERT_TRUE(arena != NULL);
    CFW_TEST_ASSERT_EQ(cfw_router_init(&router, arena), CFW_OK);
    CFW_TEST_ASSERT_EQ(
        cfw_test_router_add(&router, CFW_HTTP_METHOD_GET, "/x", NULL), 0);
    memset(&options, 0, sizeof(options));
    options.router = &router;
    options.handler = cfw_test_handler;
    options.handler_user = &handler;
    options.max_middleware = 4;
    CFW_TEST_ASSERT_EQ(cfw_dispatch_init(&dispatch, arena, &options), CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_dispatch_use(&dispatch, cfw_test_mw, &mw1),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_dispatch_use(&dispatch, cfw_test_mw, &mw2),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_dispatch_use(&dispatch, cfw_test_mw, &mw3),
                       CFW_OK);

    /* mw3 cancels: handler never runs; mw1/mw2 entered in order and
     * mw2's post-processing still runs after next() returns. */
    CFW_TEST_ASSERT_EQ(cfw_test_dispatch_run(&dispatch, head, NULL,
                                             res_headers, 8, params, 8, &res),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(handler.calls, 0);
    CFW_TEST_ASSERT_EQ(res.status, CFW_HTTP_STATUS_FORBIDDEN);
    CFW_TEST_ASSERT_EQ(log_pos, 3);
    CFW_TEST_ASSERT_EQ(log[0], 1);
    CFW_TEST_ASSERT_EQ(log[1], 2);
    CFW_TEST_ASSERT_EQ(log[2], 3);
    CFW_TEST_ASSERT_EQ(res.header_count, 1); /* X-Post from mw2 */

    cfw_arena_destroy(arena);
    return 0;
}

static int test_dispatch_no_route_and_errors(void)
{
    cfw_arena_t *arena = cfw_arena_create(8192);
    cfw_router_t router;
    cfw_dispatch_t dispatch;
    cfw_dispatch_options_t options;
    cfw_test_handler_state handler = {0, CFW_HTTP_STATUS_OK, "ok"};
    cfw_http_header_t res_headers[8];
    cfw_route_param_t params[8];
    cfw_response_t res;
    static const char head[] = "GET /missing HTTP/1.1\r\n\r\n";
    static const char bad_head[] =
        "POST /x HTTP/1.1\r\n"
        "Content-Length: 5\r\n"
        "Transfer-Encoding: chunked\r\n"
        "\r\n";
    static const char post_head[] =
        "POST /submit HTTP/1.1\r\nContent-Length: 5\r\n\r\n";

    CFW_TEST_ASSERT_TRUE(arena != NULL);
    CFW_TEST_ASSERT_EQ(cfw_router_init(&router, arena), CFW_OK);
    CFW_TEST_ASSERT_EQ(
        cfw_test_router_add(&router, CFW_HTTP_METHOD_GET, "/x", NULL), 0);
    CFW_TEST_ASSERT_EQ(
        cfw_test_router_add(&router, CFW_HTTP_METHOD_POST, "/submit", NULL),
        0);
    memset(&options, 0, sizeof(options));
    options.router = &router;
    options.handler = cfw_test_handler;
    options.handler_user = &handler;
    options.max_middleware = 2;
    CFW_TEST_ASSERT_EQ(cfw_dispatch_init(&dispatch, arena, &options), CFW_OK);

    /* No route → 404. */
    CFW_TEST_ASSERT_EQ(cfw_test_dispatch_run(&dispatch, head, NULL,
                                             res_headers, 8, params, 8, &res),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(res.status, CFW_HTTP_STATUS_NOT_FOUND);
    CFW_TEST_ASSERT_EQ(handler.calls, 0);

    /* Framing conflict → 400. */
    CFW_TEST_ASSERT_EQ(cfw_test_dispatch_run(&dispatch, bad_head, NULL,
                                             res_headers, 8, params, 8, &res),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(res.status, CFW_HTTP_STATUS_BAD_REQUEST);

    /* Body size mismatch (CL=5, empty body) → 400. */
    CFW_TEST_ASSERT_EQ(cfw_test_dispatch_run(&dispatch, post_head, NULL,
                                             res_headers, 8, params, 8, &res),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(res.status, CFW_HTTP_STATUS_BAD_REQUEST);

    /* Matching body → handler runs. */
    CFW_TEST_ASSERT_EQ(cfw_test_dispatch_run(&dispatch, post_head, "12345",
                                             res_headers, 8, params, 8, &res),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(handler.calls, 1);
    CFW_TEST_ASSERT_EQ(res.status, CFW_HTTP_STATUS_OK);

    cfw_arena_destroy(arena);
    return 0;
}

typedef struct {
    int calls;
    int saw_unmatched;
    int cancel;
} cfw_test_unmatched_mw_state;

/* Middleware that observes whether the request matched a route,
 * optionally short-circuiting it (the cfw_static_serve pattern —
 * ADR 0065). */
static cfw_status_t cfw_test_unmatched_mw(cfw_request_t *req,
                                          cfw_response_t *res,
                                          cfw_dispatch_next_t next,
                                          cfw_dispatch_frame_t *frame,
                                          void *user)
{
    cfw_test_unmatched_mw_state *state = user;
    (void)res;

    state->calls++;
    if (req->match.route == NULL) {
        state->saw_unmatched++;
    }
    if (state->cancel) {
        res->status = CFW_HTTP_STATUS_OK;
        return CFW_OK; /* short-circuit: never call next */
    }
    return next(frame);
}

static int test_dispatch_middleware_unmatched(void)
{
    cfw_arena_t *arena = cfw_arena_create(8192);
    cfw_router_t router;
    cfw_dispatch_t dispatch;
    cfw_dispatch_options_t options;
    cfw_test_handler_state handler = {0, CFW_HTTP_STATUS_OK, "ok"};
    cfw_test_unmatched_mw_state mw = {0, 0, 0};
    cfw_http_header_t res_headers[8];
    cfw_route_param_t params[8];
    cfw_response_t res;
    static const char head[] = "GET /missing HTTP/1.1\r\n\r\n";

    CFW_TEST_ASSERT_TRUE(arena != NULL);
    CFW_TEST_ASSERT_EQ(cfw_router_init(&router, arena), CFW_OK);
    CFW_TEST_ASSERT_EQ(
        cfw_test_router_add(&router, CFW_HTTP_METHOD_GET, "/x", NULL), 0);
    memset(&options, 0, sizeof(options));
    options.router = &router;
    options.handler = cfw_test_handler;
    options.handler_user = &handler;
    options.max_middleware = 2;
    CFW_TEST_ASSERT_EQ(cfw_dispatch_init(&dispatch, arena, &options), CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_dispatch_use(&dispatch, cfw_test_unmatched_mw,
                                        &mw),
                       CFW_OK);

    /* Pass-through: middleware sees the unmatched request, then the
     * chain terminal produces the 404. */
    CFW_TEST_ASSERT_EQ(cfw_test_dispatch_run(&dispatch, head, NULL,
                                             res_headers, 8, params, 8, &res),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(mw.calls, 1);
    CFW_TEST_ASSERT_EQ(mw.saw_unmatched, 1);
    CFW_TEST_ASSERT_EQ(res.status, CFW_HTTP_STATUS_NOT_FOUND);
    CFW_TEST_ASSERT_EQ(handler.calls, 0);

    /* Short-circuit: middleware answers the unmatched request itself
     * and the 404 never happens (cfw_static_serve interception). */
    mw.cancel = 1;
    CFW_TEST_ASSERT_EQ(cfw_test_dispatch_run(&dispatch, head, NULL,
                                             res_headers, 8, params, 8, &res),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(mw.calls, 2);
    CFW_TEST_ASSERT_EQ(res.status, CFW_HTTP_STATUS_OK);
    CFW_TEST_ASSERT_EQ(handler.calls, 0);

    cfw_arena_destroy(arena);
    return 0;
}

static cfw_status_t cfw_test_inspect_handler(cfw_request_t *req,
                                             cfw_response_t *res,
                                             void *user)
{
    cfw_strview_t value;
    cfw_strview_t name;
    (void)user;

    res->status = CFW_HTTP_STATUS_OK;

    /* Route param extraction. */
    name = cfw_test_sv("id");
    if (cfw_route_match_param(req->params, req->params_written, &name,
                              &value) != CFW_OK ||
        value.size != 2 || memcmp(value.data, "42", 2) != 0) {
        res->status = CFW_HTTP_STATUS_INTERNAL_SERVER_ERROR;
        return CFW_OK;
    }

    /* Header lookup is case-insensitive. */
    name = cfw_test_sv("x-custom");
    if (cfw_request_header(req, &name, &value) != CFW_OK ||
        value.size != 3 || memcmp(value.data, "yes", 3) != 0) {
        res->status = CFW_HTTP_STATUS_INTERNAL_SERVER_ERROR;
        return CFW_OK;
    }
    name = cfw_test_sv("X-CUSTOM");
    if (cfw_request_header(req, &name, &value) != CFW_OK) {
        res->status = CFW_HTTP_STATUS_INTERNAL_SERVER_ERROR;
        return CFW_OK;
    }

    /* Missing header fails. */
    name = cfw_test_sv("x-missing");
    if (cfw_request_header(req, &name, &value) !=
        CFW_ERROR_INVALID_ARGUMENT) {
        res->status = CFW_HTTP_STATUS_INTERNAL_SERVER_ERROR;
    }
    return CFW_OK;
}

static int test_dispatch_params_and_headers(void)
{
    cfw_arena_t *arena = cfw_arena_create(8192);
    cfw_router_t router;
    cfw_dispatch_t dispatch;
    cfw_dispatch_options_t options;
    cfw_http_header_t res_headers[8];
    cfw_route_param_t params[8];
    cfw_response_t res;
    static const char head[] =
        "GET /users/42/profile HTTP/1.1\r\n"
        "X-Custom: yes\r\n"
        "\r\n";

    CFW_TEST_ASSERT_TRUE(arena != NULL);
    CFW_TEST_ASSERT_EQ(cfw_router_init(&router, arena), CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_test_router_add(&router, CFW_HTTP_METHOD_GET,
                                           "/users/:id/profile", (void *)"route"),
                       0);
    memset(&options, 0, sizeof(options));
    options.router = &router;
    options.handler = cfw_test_inspect_handler;
    options.handler_user = NULL;
    options.max_middleware = 1;
    CFW_TEST_ASSERT_EQ(cfw_dispatch_init(&dispatch, arena, &options), CFW_OK);

    CFW_TEST_ASSERT_EQ(cfw_test_dispatch_run(&dispatch, head, NULL,
                                             res_headers, 8, params, 8, &res),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(res.status, CFW_HTTP_STATUS_OK);

    cfw_arena_destroy(arena);
    return 0;
}

static int test_dispatch_response_format(void)
{
    cfw_arena_t *arena = cfw_arena_create(8192);
    cfw_router_t router;
    cfw_dispatch_t dispatch;
    cfw_dispatch_options_t options;
    cfw_test_handler_state handler = {0, CFW_HTTP_STATUS_OK, "body-data"};
    cfw_http_header_t res_headers[8];
    cfw_route_param_t params[8];
    cfw_response_t res;
    cfw_request_t req;
    char buf[1024];
    size_t written = 0;
    static const char head[] = "GET /h HTTP/1.1\r\n\r\n";

    CFW_TEST_ASSERT_TRUE(arena != NULL);
    CFW_TEST_ASSERT_EQ(cfw_router_init(&router, arena), CFW_OK);
    CFW_TEST_ASSERT_EQ(
        cfw_test_router_add(&router, CFW_HTTP_METHOD_GET, "/h", NULL), 0);
    memset(&options, 0, sizeof(options));
    options.router = &router;
    options.handler = cfw_test_handler;
    options.handler_user = &handler;
    options.max_middleware = 1;
    CFW_TEST_ASSERT_EQ(cfw_dispatch_init(&dispatch, arena, &options), CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_test_dispatch_run(&dispatch, head, NULL,
                                             res_headers, 8, params, 8, &res),
                       CFW_OK);

    memset(&req, 0, sizeof(req));
    req.method = CFW_HTTP_METHOD_GET;
    req.version.major = 1;
    req.version.minor = 1;

    /* Auto Content-Length for a GET with body. */
    CFW_TEST_ASSERT_EQ(cfw_dispatch_response_head_format(&req, &res, buf,
                                                         sizeof(buf),
                                                         &written),
                       CFW_OK);
    CFW_TEST_ASSERT_TRUE(
        cfw_test_contains(buf, written, "Content-Length: 9", 17));
    CFW_TEST_ASSERT_TRUE(
        cfw_test_contains(buf, written, "\r\n\r\n", 4));

    /* HEAD mirrors GET headers: Content-Length is still emitted even
     * though the body itself is suppressed at the transport layer. */
    req.method = CFW_HTTP_METHOD_HEAD;
    written = 0;
    CFW_TEST_ASSERT_EQ(cfw_dispatch_response_head_format(&req, &res, buf,
                                                         sizeof(buf),
                                                         &written),
                       CFW_OK);
    CFW_TEST_ASSERT_TRUE(
        cfw_test_contains(buf, written, "Content-Length: 9", 17));

    /* Explicit Content-Length wins over auto. */
    req.method = CFW_HTTP_METHOD_GET;
    {
        cfw_strview_t n = cfw_test_sv("Content-Length");
        cfw_strview_t v = cfw_test_sv("3");
        res.headers[0].name = n;
        res.headers[0].value = v;
        res.header_count = 1;
        written = 0;
        CFW_TEST_ASSERT_EQ(cfw_dispatch_response_head_format(
                               &req, &res, buf, sizeof(buf), &written),
                           CFW_OK);
        CFW_TEST_ASSERT_TRUE(
            cfw_test_contains(buf, written, "Content-Length: 3", 17));
        /* Exactly one Content-Length occurrence. */
        {
            size_t count = 0;
            size_t i;
            for (i = 0; i + 14 <= written; i++) {
                if (memcmp(buf + i, "Content-Length", 14) == 0) {
                    count++;
                }
            }
            CFW_TEST_ASSERT_EQ(count, 1);
        }
        res.header_count = 0;
    }

    /* Tiny buffer → INVALID_ARGUMENT. */
    written = 0;
    CFW_TEST_ASSERT_EQ(cfw_dispatch_response_head_format(&req, &res, buf, 4,
                                                         &written),
                       CFW_ERROR_INVALID_ARGUMENT);

    cfw_arena_destroy(arena);
    return 0;
}

static int test_dispatch_validation(void)
{
    cfw_dispatch_t dispatch;
    cfw_response_t res;
    cfw_http_request_head_t head;
    cfw_span_t body;
    cfw_http_header_t headers[4];
    cfw_route_param_t params[4];

    memset(&dispatch, 0, sizeof(dispatch));
    memset(&res, 0, sizeof(res));
    memset(&head, 0, sizeof(head));
    memset(&body, 0, sizeof(body));

    CFW_TEST_ASSERT_EQ(cfw_dispatch_request(NULL, &head, &body, headers, 4,
                                            params, 4, &res),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_dispatch_request(&dispatch, &head, &body, headers,
                                            4, params, 4, NULL),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_dispatch_request(&dispatch, &head, &body, NULL,
                                            4, params, 4, &res),
                       CFW_ERROR_INVALID_ARGUMENT);

    /* Init validation. */
    {
        cfw_arena_t *arena = cfw_arena_create(1024);
        cfw_dispatch_options_t options;
        memset(&options, 0, sizeof(options));
        CFW_TEST_ASSERT_EQ(cfw_dispatch_init(NULL, arena, &options),
                           CFW_ERROR_INVALID_ARGUMENT);
        CFW_TEST_ASSERT_EQ(cfw_dispatch_init(&dispatch, NULL, &options),
                           CFW_ERROR_INVALID_ARGUMENT);
        options.router = (cfw_router_t *)1;
        options.handler = (cfw_handler_fn)1;
        options.max_middleware = 0;
        CFW_TEST_ASSERT_EQ(cfw_dispatch_init(&dispatch, arena, &options),
                           CFW_ERROR_INVALID_ARGUMENT);
        cfw_arena_destroy(arena);
    }

    /* Middleware capacity enforcement. */
    {
        cfw_arena_t *arena = cfw_arena_create(8192);
        cfw_router_t router;
        cfw_dispatch_t d;
        cfw_dispatch_options_t options;
        cfw_test_handler_state handler = {0, 200, "x"};
        memset(&options, 0, sizeof(options));
        CFW_TEST_ASSERT_EQ(cfw_router_init(&router, arena), CFW_OK);
        options.router = &router;
        options.handler = cfw_test_handler;
        options.handler_user = &handler;
        options.max_middleware = 1;
        CFW_TEST_ASSERT_EQ(cfw_dispatch_init(&d, arena, &options), CFW_OK);
        CFW_TEST_ASSERT_EQ(cfw_dispatch_use(&d, cfw_test_mw, NULL), CFW_OK);
        CFW_TEST_ASSERT_EQ(cfw_dispatch_use(&d, cfw_test_mw, NULL),
                           CFW_ERROR_INVALID_ARGUMENT);
        CFW_TEST_ASSERT_EQ(cfw_dispatch_use(&d, NULL, NULL),
                           CFW_ERROR_INVALID_ARGUMENT);
        cfw_arena_destroy(arena);
    }
    return 0;
}


static cfw_status_t cfw_test_route_handler(cfw_request_t *req,
                                           cfw_response_t *res, void *user)
{
    cfw_strview_t body;
    (void)req;
    res->status = CFW_HTTP_STATUS_ACCEPTED;
    cfw_strview_from_cstr(&body, (const char *)user);
    res->body.data = (const uint8_t *)body.data;
    res->body.size = body.size;
    return CFW_OK;
}

static int test_dispatch_route_handlers(void)
{
    cfw_arena_t *arena = cfw_arena_create(8192);
    cfw_router_t router;
    cfw_dispatch_t dispatch;
    cfw_dispatch_options_t options;
    cfw_test_handler_state global = {0, CFW_HTTP_STATUS_OK, "global"};
    cfw_http_header_t res_headers[8];
    cfw_route_param_t params[8];
    cfw_response_t res;
    static const char head_bound[] = "GET /bound HTTP/1.1\r\n\r\n";
    static const char head_plain[] = "GET /plain HTTP/1.1\r\n\r\n";

    CFW_TEST_ASSERT_TRUE(arena != NULL);
    CFW_TEST_ASSERT_EQ(cfw_router_init(&router, arena), CFW_OK);
    memset(&options, 0, sizeof(options));
    options.router = &router;
    options.handler = cfw_test_handler;
    options.handler_user = &global;
    options.max_middleware = 2;
    CFW_TEST_ASSERT_EQ(cfw_dispatch_init(&dispatch, arena, &options), CFW_OK);

    /* Bound route uses its own handler. */
    {
        cfw_strview_t pattern = cfw_test_sv("/bound");
        CFW_TEST_ASSERT_EQ(cfw_dispatch_add_route(
                               &dispatch, CFW_HTTP_METHOD_GET, &pattern,
                               cfw_test_route_handler,
                               (void *)"bound-body"),
                           CFW_OK);
    }
    /* Plain route falls back to the global handler. */
    CFW_TEST_ASSERT_EQ(cfw_test_router_add(&router, CFW_HTTP_METHOD_GET,
                                           "/plain", NULL),
                       0);

    CFW_TEST_ASSERT_EQ(cfw_test_dispatch_run(&dispatch, head_bound, NULL,
                                             res_headers, 8, params, 8, &res),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(res.status, CFW_HTTP_STATUS_ACCEPTED);
    CFW_TEST_ASSERT_EQ(res.body.size, 10);
    CFW_TEST_ASSERT_EQ(memcmp(res.body.data, "bound-body", 10), 0);
    CFW_TEST_ASSERT_EQ(global.calls, 0);

    CFW_TEST_ASSERT_EQ(cfw_test_dispatch_run(&dispatch, head_plain, NULL,
                                             res_headers, 8, params, 8, &res),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(res.status, CFW_HTTP_STATUS_OK);
    CFW_TEST_ASSERT_EQ(global.calls, 1);

    /* Validation: NULL handler rejected. */
    {
        cfw_strview_t pattern = cfw_test_sv("/nope");
        CFW_TEST_ASSERT_EQ(cfw_dispatch_add_route(
                               &dispatch, CFW_HTTP_METHOD_GET, &pattern,
                               NULL, NULL),
                           CFW_ERROR_INVALID_ARGUMENT);
    }

    cfw_arena_destroy(arena);
    return 0;
}

static cfw_status_t cfw_test_stream_fn(void *user, cfw_span_t *chunk,
                                       int *eof)
{
    (void)user;
    (void)chunk;
    *eof = 1;
    return CFW_OK;
}

static cfw_status_t cfw_test_stream_handler(cfw_request_t *req,
                                            cfw_response_t *res, void *user)
{
    (void)req;
    (void)user;
    res->status = CFW_HTTP_STATUS_OK;
    res->stream = cfw_test_stream_fn;
    return CFW_OK;
}

/* Reusing a cfw_response_t across dispatch calls must not leak a stale
 * stream source into a response that does not set one. */
static int test_dispatch_response_reset(void)
{
    cfw_arena_t *arena = cfw_arena_create(8192);
    cfw_router_t router;
    cfw_dispatch_t dispatch;
    cfw_dispatch_options_t options;
    cfw_test_handler_state state = {0, CFW_HTTP_STATUS_OK, "plain"};
    cfw_http_header_t res_headers[8];
    cfw_route_param_t params[8];
    cfw_response_t res;
    static const char head_stream[] = "GET /s HTTP/1.1\r\n\r\n";
    static const char head_plain[] = "GET /p HTTP/1.1\r\n\r\n";

    CFW_TEST_ASSERT_TRUE(arena != NULL);
    CFW_TEST_ASSERT_EQ(cfw_router_init(&router, arena), CFW_OK);
    memset(&options, 0, sizeof(options));
    options.router = &router;
    options.handler = cfw_test_handler;
    options.handler_user = &state;
    options.max_middleware = 1;
    CFW_TEST_ASSERT_EQ(cfw_dispatch_init(&dispatch, arena, &options),
                       CFW_OK);

    {
        cfw_strview_t pattern = cfw_test_sv("/s");
        CFW_TEST_ASSERT_EQ(cfw_dispatch_add_route(
                               &dispatch, CFW_HTTP_METHOD_GET, &pattern,
                               cfw_test_stream_handler, NULL),
                           CFW_OK);
    }
    CFW_TEST_ASSERT_EQ(cfw_test_router_add(&router, CFW_HTTP_METHOD_GET,
                                           "/p", NULL),
                       0);

    CFW_TEST_ASSERT_EQ(cfw_test_dispatch_run(&dispatch, head_stream, NULL,
                                             res_headers, 8, params, 8, &res),
                       CFW_OK);
    CFW_TEST_ASSERT_TRUE(res.stream != NULL);

    CFW_TEST_ASSERT_EQ(cfw_test_dispatch_run(&dispatch, head_plain, NULL,
                                             res_headers, 8, params, 8, &res),
                       CFW_OK);
    CFW_TEST_ASSERT_TRUE(res.stream == NULL);
    CFW_TEST_ASSERT_TRUE(res.stream_user == NULL);

    cfw_arena_destroy(arena);
    return 0;
}

/* --- Request-ID correlation (ADR 0079) --- */

typedef struct {
    char seen[CFW_REQUEST_ID_MAX + 1];
    size_t seen_len;
} cfw_test_id_state;

static cfw_status_t cfw_test_id_handler(cfw_request_t *req,
                                        cfw_response_t *res, void *user)
{
    cfw_test_id_state *state = user;
    (void)req;
    res->status = CFW_HTTP_STATUS_OK;
    if (req->request_id.size > 0 &&
        req->request_id.size <= CFW_REQUEST_ID_MAX) {
        memcpy(state->seen, req->request_id.data, req->request_id.size);
        state->seen[req->request_id.size] = '\0';
        state->seen_len = req->request_id.size;
    }
    return CFW_OK;
}

/* Handler that pins its own correlation header to prove echo never
 * clobbers application output. */
static cfw_status_t cfw_test_id_pin_handler(cfw_request_t *req,
                                            cfw_response_t *res,
                                            void *user)
{
    cfw_strview_t name = cfw_test_sv("X-Request-Id");
    cfw_strview_t value = cfw_test_sv("app-chosen");
    (void)req;
    (void)user;
    res->status = CFW_HTTP_STATUS_OK;
    (void)cfw_response_header_add(res, &name, &value);
    return CFW_OK;
}

/* Handler that emits an unrelated response header: the request-ID echo
 * must still be appended after it. */
static cfw_status_t cfw_test_id_other_header_handler(cfw_request_t *req,
                                                     cfw_response_t *res,
                                                     void *user)
{
    cfw_strview_t name = cfw_test_sv("X-Other");
    cfw_strview_t value = cfw_test_sv("yes");
    (void)req;
    (void)user;
    res->status = CFW_HTTP_STATUS_OK;
    (void)cfw_response_header_add(res, &name, &value);
    return CFW_OK;
}

static int cfw_test_response_header_value(const cfw_response_t *res,
                                          const char *name,
                                          cfw_strview_t *value)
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

static cfw_status_t cfw_test_dispatch_run_ex(
    cfw_dispatch_t *dispatch, const char *head_text,
    cfw_http_header_t *headers, size_t header_capacity,
    cfw_route_param_t *params, size_t param_capacity, cfw_response_t *res,
    const cfw_dispatch_request_info_t *info)
{
    cfw_http_request_head_t head;
    cfw_span_t body;
    cfw_strview_t view;
    cfw_status_t st;

    view = cfw_test_sv(head_text);
    st = cfw_http_request_head_parse(&view, &head);
    CFW_TEST_ASSERT_EQ(st, CFW_OK);
    memset(&body, 0, sizeof(body));
    memset(res, 0, sizeof(*res));
    res->headers = headers;
    res->header_capacity = header_capacity;
    return cfw_dispatch_request_ex(dispatch, &head, &body, headers,
                                   header_capacity, params, param_capacity,
                                   res, info);
}

static int cfw_test_is_hex32(const char *s)
{
    size_t i;
    for (i = 0; i < 32; i++) {
        char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
            return 0;
        }
    }
    return s[32] == '\0';
}

static int test_dispatch_request_id_generate_echo(void)
{
    cfw_arena_t *arena = cfw_arena_create(8192);
    cfw_router_t router;
    cfw_dispatch_t dispatch;
    cfw_dispatch_options_t options;
    cfw_test_id_state id_state;
    cfw_http_header_t res_headers[8];
    cfw_route_param_t params[8];
    cfw_response_t res;
    cfw_dispatch_request_info_t info;
    char id_buf[CFW_REQUEST_ID_MAX + 1];
    cfw_strview_t echoed = {NULL, 0};
    static const char head[] = "GET /x HTTP/1.1\r\n\r\n";

    CFW_TEST_ASSERT_TRUE(arena != NULL);
    CFW_TEST_ASSERT_EQ(cfw_router_init(&router, arena), CFW_OK);
    CFW_TEST_ASSERT_EQ(
        cfw_test_router_add(&router, CFW_HTTP_METHOD_GET, "/x", NULL), 0);
    memset(&options, 0, sizeof(options));
    options.router = &router;
    options.handler = cfw_test_id_handler;
    options.handler_user = &id_state;
    options.max_middleware = 4;
    options.request_id_generate = 1;
    options.request_id_echo = 1;
    CFW_TEST_ASSERT_EQ(cfw_dispatch_init(&dispatch, arena, &options),
                       CFW_OK);

    memset(&id_state, 0, sizeof(id_state));
    memset(id_buf, 0, sizeof(id_buf));
    memset(&info, 0, sizeof(info));
    info.request_id_buf = id_buf;
    info.request_id_size = sizeof(id_buf);
    CFW_TEST_ASSERT_EQ(cfw_test_dispatch_run_ex(
                           &dispatch, head, res_headers, 8, params, 8,
                           &res, &info),
                       CFW_OK);

    /* Handler saw a 32-char lowercase hex ID; the transport copy-out
     * and the echoed response header carry the same value. */
    CFW_TEST_ASSERT_EQ(id_state.seen_len, 32);
    CFW_TEST_ASSERT_TRUE(cfw_test_is_hex32(id_state.seen));
    CFW_TEST_ASSERT_TRUE(strcmp(id_buf, id_state.seen) == 0);
    CFW_TEST_ASSERT_EQ(cfw_test_response_header_value(
                           &res, "X-Request-Id", &echoed),
                       1);
    CFW_TEST_ASSERT_EQ(echoed.size, 32);
    CFW_TEST_ASSERT_TRUE(memcmp(echoed.data, id_state.seen, 32) == 0);

    cfw_arena_destroy(arena);
    return 0;
}

static int test_dispatch_request_id_adopt(void)
{
    cfw_arena_t *arena = cfw_arena_create(8192);
    cfw_router_t router;
    cfw_dispatch_t dispatch;
    cfw_dispatch_options_t options;
    cfw_test_id_state id_state;
    cfw_http_header_t res_headers[8];
    cfw_route_param_t params[8];
    cfw_response_t res;
    cfw_strview_t echoed = {NULL, 0};
    static const char head_ok[] =
        "GET /x HTTP/1.1\r\n"
        "X-Request-Id: abc-123_XYZ\r\n"
        "\r\n";
    static const char head_bad_chars[] =
        "GET /x HTTP/1.1\r\n"
        "X-Request-Id: bad id\r\n"
        "\r\n";
    static const char head_tilde[] =
        "GET /x HTTP/1.1\r\n"
        "X-Request-Id: tilde~id\r\n"
        "\r\n";

    CFW_TEST_ASSERT_TRUE(arena != NULL);
    CFW_TEST_ASSERT_EQ(cfw_router_init(&router, arena), CFW_OK);
    CFW_TEST_ASSERT_EQ(
        cfw_test_router_add(&router, CFW_HTTP_METHOD_GET, "/x", NULL), 0);
    memset(&options, 0, sizeof(options));
    options.router = &router;
    options.handler = cfw_test_id_handler;
    options.handler_user = &id_state;
    options.max_middleware = 4;
    options.request_id_adopt = 1;
    options.request_id_generate = 1;
    options.request_id_echo = 1;
    CFW_TEST_ASSERT_EQ(cfw_dispatch_init(&dispatch, arena, &options),
                       CFW_OK);

    /* A valid inbound ID is adopted verbatim (generate is the
     * fallback, not an override). */
    memset(&id_state, 0, sizeof(id_state));
    CFW_TEST_ASSERT_EQ(cfw_test_dispatch_run_ex(
                           &dispatch, head_ok, res_headers, 8, params, 8,
                           &res, NULL),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(id_state.seen_len, 11);
    CFW_TEST_ASSERT_TRUE(strcmp(id_state.seen, "abc-123_XYZ") == 0);
    CFW_TEST_ASSERT_EQ(cfw_test_response_header_value(
                           &res, "X-Request-Id", &echoed),
                       1);
    CFW_TEST_ASSERT_EQ(echoed.size, 11);

    /* The 0x7E boundary character '~' is valid and adopted verbatim. */
    memset(&id_state, 0, sizeof(id_state));
    CFW_TEST_ASSERT_EQ(cfw_test_dispatch_run_ex(
                           &dispatch, head_tilde, res_headers, 8,
                           params, 8, &res, NULL),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(id_state.seen_len, 8);
    CFW_TEST_ASSERT_TRUE(strcmp(id_state.seen, "tilde~id") == 0);

    /* An ID containing a space is rejected; generation takes over. */
    memset(&id_state, 0, sizeof(id_state));
    CFW_TEST_ASSERT_EQ(cfw_test_dispatch_run_ex(
                           &dispatch, head_bad_chars, res_headers, 8,
                           params, 8, &res, NULL),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(id_state.seen_len, 32);
    CFW_TEST_ASSERT_TRUE(cfw_test_is_hex32(id_state.seen));

    /* Oversized IDs are rejected the same way. */
    {
        char long_id[CFW_REQUEST_ID_MAX + 8];
        char head_long[384];
        size_t i;
        for (i = 0; i < sizeof(long_id) - 1; i++) {
            long_id[i] = 'a';
        }
        long_id[sizeof(long_id) - 1] = '\0';
        snprintf(head_long, sizeof(head_long),
                 "GET /x HTTP/1.1\r\nX-Request-Id: %s\r\n\r\n",
                 long_id);
        memset(&id_state, 0, sizeof(id_state));
        CFW_TEST_ASSERT_EQ(cfw_test_dispatch_run_ex(
                               &dispatch, head_long, res_headers, 8,
                               params, 8, &res, NULL),
                           CFW_OK);
        CFW_TEST_ASSERT_EQ(id_state.seen_len, 32);
        CFW_TEST_ASSERT_TRUE(cfw_test_is_hex32(id_state.seen));
    }

    cfw_arena_destroy(arena);
    return 0;
}

static int test_dispatch_request_id_disabled_and_dedup(void)
{
    cfw_arena_t *arena = cfw_arena_create(8192);
    cfw_router_t router;
    cfw_dispatch_t dispatch;
    cfw_dispatch_options_t options;
    cfw_test_id_state id_state;
    cfw_http_header_t res_headers[8];
    cfw_route_param_t params[8];
    cfw_response_t res;
    static const char head[] = "GET /x HTTP/1.1\r\n\r\n";

    CFW_TEST_ASSERT_TRUE(arena != NULL);
    CFW_TEST_ASSERT_EQ(cfw_router_init(&router, arena), CFW_OK);
    CFW_TEST_ASSERT_EQ(
        cfw_test_router_add(&router, CFW_HTTP_METHOD_GET, "/x", NULL), 0);

    /* Feature fully disabled: empty ID, no echo header. */
    memset(&options, 0, sizeof(options));
    options.router = &router;
    options.handler = cfw_test_id_handler;
    options.handler_user = &id_state;
    options.max_middleware = 4;
    CFW_TEST_ASSERT_EQ(cfw_dispatch_init(&dispatch, arena, &options),
                       CFW_OK);
    memset(&id_state, 0, sizeof(id_state));
    CFW_TEST_ASSERT_EQ(cfw_test_dispatch_run_ex(
                           &dispatch, head, res_headers, 8, params, 8,
                           &res, NULL),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(id_state.seen_len, 0);
    CFW_TEST_ASSERT_EQ(cfw_test_response_header_value(
                           &res, "X-Request-Id", NULL),
                       0);

    /* Echo enabled with generation: a handler-pinned header wins. */
    memset(&options, 0, sizeof(options));
    options.router = &router;
    options.handler = cfw_test_id_pin_handler;
    options.max_middleware = 4;
    options.request_id_generate = 1;
    options.request_id_echo = 1;
    CFW_TEST_ASSERT_EQ(cfw_dispatch_init(&dispatch, arena, &options),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_test_dispatch_run_ex(
                           &dispatch, head, res_headers, 8, params, 8,
                           &res, NULL),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_test_response_header_value(
                           &res, "X-Request-Id", NULL),
                       1);

    cfw_arena_destroy(arena);
    return 0;
}

static int test_dispatch_request_id_echo_with_other_header(void)
{
    cfw_arena_t *arena = cfw_arena_create(8192);
    cfw_router_t router;
    cfw_dispatch_t dispatch;
    cfw_dispatch_options_t options;
    cfw_http_header_t res_headers[8];
    cfw_route_param_t params[8];
    cfw_response_t res;
    cfw_strview_t echoed = {NULL, 0};
    static const char head[] =
        "GET /x HTTP/1.1\r\n"
        "X-Request-Id: corr-42\r\n"
        "\r\n";

    CFW_TEST_ASSERT_TRUE(arena != NULL);
    CFW_TEST_ASSERT_EQ(cfw_router_init(&router, arena), CFW_OK);
    CFW_TEST_ASSERT_EQ(
        cfw_test_router_add(&router, CFW_HTTP_METHOD_GET, "/x", NULL), 0);

    memset(&options, 0, sizeof(options));
    options.router = &router;
    options.handler = cfw_test_id_other_header_handler;
    options.max_middleware = 4;
    options.request_id_adopt = 1;
    options.request_id_echo = 1;
    CFW_TEST_ASSERT_EQ(cfw_dispatch_init(&dispatch, arena, &options),
                       CFW_OK);

    CFW_TEST_ASSERT_EQ(cfw_test_dispatch_run_ex(
                           &dispatch, head, res_headers, 8, params, 8,
                           &res, NULL),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_test_response_header_value(
                           &res, "X-Other", NULL),
                       1);
    CFW_TEST_ASSERT_EQ(cfw_test_response_header_value(
                           &res, "X-Request-Id", &echoed),
                       1);
    CFW_TEST_ASSERT_EQ(echoed.size, 7);
    CFW_TEST_ASSERT_TRUE(memcmp(echoed.data, "corr-42", 7) == 0);

    cfw_arena_destroy(arena);
    return 0;
}

static int test_dispatch_request_id_custom_and_init(void)
{
    cfw_arena_t *arena = cfw_arena_create(8192);
    cfw_router_t router;
    cfw_dispatch_t dispatch;
    cfw_dispatch_options_t options;
    cfw_test_id_state id_state;
    cfw_http_header_t res_headers[8];
    cfw_route_param_t params[8];
    cfw_response_t res;
    cfw_strview_t echoed = {NULL, 0};
    static const char head[] =
        "GET /x HTTP/1.1\r\n"
        "X-Correlation-ID: corr-42\r\n"
        "\r\n";

    CFW_TEST_ASSERT_TRUE(arena != NULL);
    CFW_TEST_ASSERT_EQ(cfw_router_init(&router, arena), CFW_OK);
    CFW_TEST_ASSERT_EQ(
        cfw_test_router_add(&router, CFW_HTTP_METHOD_GET, "/x", NULL), 0);

    /* Invalid header name fails init only when the feature is on. */
    memset(&options, 0, sizeof(options));
    options.router = &router;
    options.handler = cfw_test_id_handler;
    options.handler_user = &id_state;
    options.max_middleware = 4;
    options.request_id_header = "Bad Header";
    options.request_id_generate = 1;
    CFW_TEST_ASSERT_EQ(cfw_dispatch_init(&dispatch, arena, &options),
                       CFW_ERROR_INVALID_ARGUMENT);
    options.request_id_generate = 0;
    CFW_TEST_ASSERT_EQ(cfw_dispatch_init(&dispatch, arena, &options),
                       CFW_OK);

    /* Custom header name drives both adoption and echo. */
    memset(&options, 0, sizeof(options));
    options.router = &router;
    options.handler = cfw_test_id_handler;
    options.handler_user = &id_state;
    options.max_middleware = 4;
    options.request_id_header = "X-Correlation-ID";
    options.request_id_adopt = 1;
    options.request_id_echo = 1;
    CFW_TEST_ASSERT_EQ(cfw_dispatch_init(&dispatch, arena, &options),
                       CFW_OK);
    memset(&id_state, 0, sizeof(id_state));
    CFW_TEST_ASSERT_EQ(cfw_test_dispatch_run_ex(
                           &dispatch, head, res_headers, 8, params, 8,
                           &res, NULL),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(id_state.seen_len, 7);
    CFW_TEST_ASSERT_TRUE(strcmp(id_state.seen, "corr-42") == 0);
    CFW_TEST_ASSERT_EQ(cfw_test_response_header_value(
                           &res, "X-Correlation-ID", &echoed),
                       1);
    CFW_TEST_ASSERT_EQ(echoed.size, 7);
    /* The default name was not used. */
    CFW_TEST_ASSERT_EQ(cfw_test_response_header_value(
                           &res, "X-Request-Id", NULL),
                       0);

    cfw_arena_destroy(arena);
    return 0;
}

static int test_dispatch_request_id_copy_out_truncation(void)
{
    cfw_arena_t *arena = cfw_arena_create(8192);
    cfw_router_t router;
    cfw_dispatch_t dispatch;
    cfw_dispatch_options_t options;
    cfw_test_id_state id_state;
    cfw_http_header_t res_headers[8];
    cfw_route_param_t params[8];
    cfw_response_t res;
    cfw_dispatch_request_info_t info;
    char small_buf[10];
    static const char head[] =
        "GET /x HTTP/1.1\r\n"
        "X-Request-Id: abcdefghijklmnop\r\n"
        "\r\n";

    CFW_TEST_ASSERT_TRUE(arena != NULL);
    CFW_TEST_ASSERT_EQ(cfw_router_init(&router, arena), CFW_OK);
    CFW_TEST_ASSERT_EQ(
        cfw_test_router_add(&router, CFW_HTTP_METHOD_GET, "/x", NULL), 0);
    memset(&options, 0, sizeof(options));
    options.router = &router;
    options.handler = cfw_test_id_handler;
    options.handler_user = &id_state;
    options.max_middleware = 4;
    options.request_id_adopt = 1;
    options.request_id_echo = 1;
    CFW_TEST_ASSERT_EQ(cfw_dispatch_init(&dispatch, arena, &options),
                       CFW_OK);

    memset(small_buf, 0, sizeof(small_buf));
    memset(&info, 0, sizeof(info));
    info.request_id_buf = small_buf;
    info.request_id_size = sizeof(small_buf);
    memset(&id_state, 0, sizeof(id_state));
    CFW_TEST_ASSERT_EQ(cfw_test_dispatch_run_ex(
                           &dispatch, head, res_headers, 8, params, 8,
                           &res, &info),
                       CFW_OK);
    /* The full ID reached the handler; the copy-out truncated to
     * size-1 chars plus NUL, and echo used the truncated copy. */
    CFW_TEST_ASSERT_EQ(id_state.seen_len, 16);
    CFW_TEST_ASSERT_TRUE(strcmp(small_buf, "abcdefghi") == 0);

    cfw_arena_destroy(arena);
    return 0;
}

static int test_dispatch_request_out_route_pattern(void)
{
    cfw_arena_t *arena = cfw_arena_create(8192);
    cfw_router_t router;
    cfw_dispatch_t dispatch;
    cfw_dispatch_options_t options;
    cfw_test_handler_state handler = {0, CFW_HTTP_STATUS_OK, "ok"};
    cfw_http_header_t res_headers[8];
    cfw_route_param_t params[8];
    cfw_response_t res;
    cfw_dispatch_request_out_t dout;
    cfw_http_request_head_t head;
    cfw_span_t body;
    static const char head_matched[] =
        "GET /items/42 HTTP/1.1\r\n\r\n";
    static const char head_missed[] =
        "GET /nope HTTP/1.1\r\n\r\n";

    CFW_TEST_ASSERT_TRUE(arena != NULL);
    CFW_TEST_ASSERT_EQ(cfw_router_init(&router, arena), CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_test_router_add(&router, CFW_HTTP_METHOD_GET,
                                           "/items/:id", NULL),
                       0);
    memset(&options, 0, sizeof(options));
    options.router = &router;
    options.handler = cfw_test_handler;
    options.handler_user = &handler;
    options.max_middleware = 2;
    CFW_TEST_ASSERT_EQ(cfw_dispatch_init(&dispatch, arena, &options), CFW_OK);

    memset(&body, 0, sizeof(body));
    memset(&res, 0, sizeof(res));
    res.headers = res_headers;
    res.header_capacity = 8;

    /* Matched route reports its registered pattern. */
    CFW_TEST_ASSERT_EQ(cfw_test_parse_head(head_matched, &head), CFW_OK);
    memset(&dout, 0xAA, sizeof(dout));
    CFW_TEST_ASSERT_EQ(cfw_dispatch_request_ex2(
                           &dispatch, &head, &body, res_headers, 8, params,
                           8, &res, NULL, &dout),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(dout.route_pattern.size, 10);
    CFW_TEST_ASSERT_TRUE(memcmp(dout.route_pattern.data, "/items/:id", 10) ==
                         0);

    /* No match: out is reset to empty (not left as garbage). */
    CFW_TEST_ASSERT_EQ(cfw_test_parse_head(head_missed, &head), CFW_OK);
    memset(&res, 0, sizeof(res));
    res.headers = res_headers;
    res.header_capacity = 8;
    memset(&dout, 0xAA, sizeof(dout));
    CFW_TEST_ASSERT_EQ(cfw_dispatch_request_ex2(
                           &dispatch, &head, &body, res_headers, 8, params,
                           8, &res, NULL, &dout),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(dout.route_pattern.size, 0);

    cfw_arena_destroy(arena);
    return 0;
}

static int test_dispatch_route_policy(void)
{
    cfw_arena_t *arena = cfw_arena_create(16384);
    cfw_router_t router;
    cfw_dispatch_t dispatch;
    cfw_dispatch_options_t options;
    cfw_test_handler_state handler = {0, CFW_HTTP_STATUS_OK, "ok"};
    cfw_http_header_t res_headers[8];
    cfw_route_param_t params[8];
    cfw_response_t res;
    cfw_strview_t json_type;
    cfw_strview_t items_pat;
    cfw_route_policy_t policy;
    static const char items_path[] = "/items";
    static const char head_post_json[] =
        "POST /items HTTP/1.1\r\n"
        "Host: example.com\r\n"
        "Content-Type: application/json; charset=utf-8\r\n"
        "Content-Length: 2\r\n"
        "\r\n";
    static const char head_post_json_big[] =
        "POST /items HTTP/1.1\r\n"
        "Host: example.com\r\n"
        "Content-Type: application/json\r\n"
        "Content-Length: 17\r\n"
        "\r\n";
    static const char head_post_text[] =
        "POST /items HTTP/1.1\r\n"
        "Host: example.com\r\n"
        "Content-Type: text/plain\r\n"
        "Content-Length: 2\r\n"
        "\r\n";
    static const char head_post_noct[] =
        "POST /items HTTP/1.1\r\n"
        "Host: example.com\r\n"
        "Content-Length: 2\r\n"
        "\r\n";
    static const char head_get[] =
        "GET /items HTTP/1.1\r\n"
        "Host: example.com\r\n"
        "\r\n";

    CFW_TEST_ASSERT_TRUE(arena != NULL);
    CFW_TEST_ASSERT_EQ(cfw_router_init(&router, arena), CFW_OK);
    memset(&options, 0, sizeof(options));
    options.router = &router;
    options.handler = cfw_test_handler;
    options.handler_user = &handler;
    options.max_middleware = 2;
    CFW_TEST_ASSERT_EQ(cfw_dispatch_init(&dispatch, arena, &options), CFW_OK);

    cfw_strview_from_cstr(&items_pat, items_path);
    cfw_strview_from_cstr(&json_type, "application/json");
    memset(&policy, 0, sizeof(policy));
    policy.max_body_bytes = 16;
    policy.content_types = &json_type;
    policy.content_type_count = 1;
    CFW_TEST_ASSERT_EQ(cfw_dispatch_add_route_policy(
                           &dispatch, CFW_HTTP_METHOD_POST, &items_pat,
                           cfw_test_handler, &handler, &policy),
                       CFW_OK);
    /* Same path, GET without policy: bodyless requests pass. */
    CFW_TEST_ASSERT_EQ(cfw_dispatch_add_route(
                           &dispatch, CFW_HTTP_METHOD_GET, &items_pat,
                           cfw_test_handler, &handler),
                       CFW_OK);

    /* Allowed: matching media essence with parameters, small body. */
    CFW_TEST_ASSERT_EQ(cfw_test_dispatch_run(
                           &dispatch, head_post_json, "{}", res_headers, 8,
                           params, 8, &res),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(res.status, CFW_HTTP_STATUS_OK);
    CFW_TEST_ASSERT_EQ(handler.calls, 1);

    /* 415: disallowed media type. */
    CFW_TEST_ASSERT_EQ(cfw_test_dispatch_run(
                           &dispatch, head_post_text, "hi", res_headers, 8,
                           params, 8, &res),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(res.status, CFW_HTTP_STATUS_UNSUPPORTED_MEDIA_TYPE);
    CFW_TEST_ASSERT_EQ(handler.calls, 1);

    /* 415: body present but no Content-Type. */
    CFW_TEST_ASSERT_EQ(cfw_test_dispatch_run(
                           &dispatch, head_post_noct, "hi", res_headers, 8,
                           params, 8, &res),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(res.status, CFW_HTTP_STATUS_UNSUPPORTED_MEDIA_TYPE);
    CFW_TEST_ASSERT_EQ(handler.calls, 1);

    /* 413: body over the cap (with an allowed Content-Type). */
    CFW_TEST_ASSERT_EQ(cfw_test_dispatch_run(
                           &dispatch, head_post_json_big,
                           "0123456789abcdefg", res_headers, 8, params, 8,
                           &res),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(res.status, CFW_HTTP_STATUS_PAYLOAD_TOO_LARGE);
    CFW_TEST_ASSERT_EQ(handler.calls, 1);

    /* Bodyless GET on the unpolicied route still works. */
    CFW_TEST_ASSERT_EQ(cfw_test_dispatch_run(
                           &dispatch, head_get, NULL, res_headers, 8, params,
                           8, &res),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(res.status, CFW_HTTP_STATUS_OK);
    CFW_TEST_ASSERT_EQ(handler.calls, 2);

    cfw_arena_destroy(arena);
    return 0;
}

static int test_dispatch_route_policy_validation(void)
{
    cfw_arena_t *arena = cfw_arena_create(8192);
    cfw_router_t router;
    cfw_dispatch_t dispatch;
    cfw_dispatch_options_t options;
    cfw_test_handler_state handler = {0, CFW_HTTP_STATUS_OK, "ok"};
    cfw_route_policy_t policy;
    cfw_strview_t empty = {NULL, 0};
    cfw_strview_t types[1];
    static const char pattern[] = "/x";
    cfw_strview_t pat;

    CFW_TEST_ASSERT_TRUE(arena != NULL);
    CFW_TEST_ASSERT_EQ(cfw_router_init(&router, arena), CFW_OK);
    memset(&options, 0, sizeof(options));
    options.router = &router;
    options.handler = cfw_test_handler;
    options.handler_user = &handler;
    options.max_middleware = 1;
    CFW_TEST_ASSERT_EQ(cfw_dispatch_init(&dispatch, arena, &options), CFW_OK);
    cfw_strview_from_cstr(&pat, pattern);

    /* NULL policy is accepted (equivalent to add_route). */
    CFW_TEST_ASSERT_EQ(cfw_dispatch_add_route_policy(
                           &dispatch, CFW_HTTP_METHOD_GET, &pat,
                           cfw_test_handler, &handler, NULL),
                       CFW_OK);

    /* content_types NULL with nonzero count is invalid. */
    memset(&policy, 0, sizeof(policy));
    policy.content_type_count = 1;
    CFW_TEST_ASSERT_EQ(cfw_dispatch_add_route_policy(
                           &dispatch, CFW_HTTP_METHOD_POST, &pat,
                           cfw_test_handler, &handler, &policy),
                       CFW_ERROR_INVALID_ARGUMENT);

    /* Empty type string is invalid. */
    types[0] = empty;
    memset(&policy, 0, sizeof(policy));
    policy.content_types = types;
    policy.content_type_count = 1;
    CFW_TEST_ASSERT_EQ(cfw_dispatch_add_route_policy(
                           &dispatch, CFW_HTTP_METHOD_POST, &pat,
                           cfw_test_handler, &handler, &policy),
                       CFW_ERROR_INVALID_ARGUMENT);

    cfw_arena_destroy(arena);
    return 0;
}


static int test_dispatch_arg_validation(void)
{
    cfw_response_t res;
    cfw_request_t req;
    cfw_strview_t name;
    cfw_strview_t value;
    cfw_strview_t badname;
    char buf[256];
    size_t written = 0;

    memset(&res, 0, sizeof(res));
    memset(&req, 0, sizeof(req));
    cfw_strview_from_cstr(&name, "X-Test");
    cfw_strview_from_cstr(&value, "v");

    /* cfw_response_header_add: every invalid combination rejected. */
    CFW_TEST_ASSERT_EQ(cfw_response_header_add(NULL, &name, &value),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_response_header_add(&res, NULL, &value),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_response_header_add(&res, &name, NULL),
                       CFW_ERROR_INVALID_ARGUMENT);
    {
        cfw_strview_t empty;
        cfw_strview_from_cstr(&empty, "");
        CFW_TEST_ASSERT_EQ(cfw_response_header_add(&res, &empty, &value),
                           CFW_ERROR_INVALID_ARGUMENT);
        badname.data = NULL;
        badname.size = 3;
        CFW_TEST_ASSERT_EQ(cfw_response_header_add(&res, &badname, &value),
                           CFW_ERROR_INVALID_ARGUMENT);
    }
    /* A well-formed add still works. */
    {
        cfw_http_header_t slot[1];
        memset(&res, 0, sizeof(res));
        res.headers = slot;
        res.header_capacity = 1;
        CFW_TEST_ASSERT_EQ(cfw_response_header_add(&res, &name, &value),
                           CFW_OK);
        CFW_TEST_ASSERT_EQ(res.header_count, 1);
    }

    /* cfw_request_header: NULL/single-NULL arguments rejected. */
    CFW_TEST_ASSERT_EQ(cfw_request_header(NULL, &name, &value),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_request_header(&req, NULL, &value),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_request_header(&req, &name, NULL),
                       CFW_ERROR_INVALID_ARGUMENT);
    {
        cfw_strview_t empty;
        cfw_strview_from_cstr(&empty, "");
        CFW_TEST_ASSERT_EQ(cfw_request_header(&req, &empty, &value),
                           CFW_ERROR_INVALID_ARGUMENT);
        badname.data = NULL;
        badname.size = 3;
        CFW_TEST_ASSERT_EQ(cfw_request_header(&req, &badname, &value),
                           CFW_ERROR_INVALID_ARGUMENT);
    }

    /* cfw_dispatch_response_head_format: arg checks, including the
     * header_count!=0 && headers==NULL guard. */
    /* Fully valid req/res so a missed arg check reaches the buffer
     * write (and crashes) rather than failing earlier validation. */
    req.version.major = 1;
    req.version.minor = 1;
    res.status = CFW_HTTP_STATUS_OK;
    CFW_TEST_ASSERT_EQ(cfw_dispatch_response_head_format(
                           NULL, &res, buf, sizeof(buf), &written),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_dispatch_response_head_format(
                           &req, NULL, buf, sizeof(buf), &written),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_dispatch_response_head_format(
                           &req, &res, NULL, sizeof(buf), &written),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_dispatch_response_head_format(
                           &req, &res, buf, sizeof(buf), NULL),
                       CFW_ERROR_INVALID_ARGUMENT);
    memset(&res, 0, sizeof(res));
    res.header_count = 1; /* headers stays NULL */
    CFW_TEST_ASSERT_EQ(cfw_dispatch_response_head_format(
                           &req, &res, buf, sizeof(buf), &written),
                       CFW_ERROR_INVALID_ARGUMENT);

    /* params=NULL with param_capacity=0 is valid: extraction is
     * optional, not an argument error. */
    {
        cfw_arena_t *arena = cfw_arena_create(8192);
        cfw_router_t router;
        cfw_dispatch_t dispatch;
        cfw_dispatch_options_t options;
        cfw_test_handler_state handler = {0, CFW_HTTP_STATUS_OK, "ok"};
        cfw_http_request_head_t head;
        cfw_http_header_t res_headers[8];
        cfw_span_t body;
        cfw_response_t dres;
        cfw_strview_t hview;
        static const char head_text[] =
            "GET /x HTTP/1.1\r\nHost: h\r\n\r\n";

        CFW_TEST_ASSERT_TRUE(arena != NULL);
        CFW_TEST_ASSERT_EQ(cfw_router_init(&router, arena), CFW_OK);
        CFW_TEST_ASSERT_EQ(
            cfw_test_router_add(&router, CFW_HTTP_METHOD_GET, "/x", NULL), 0);
        memset(&options, 0, sizeof(options));
        options.router = &router;
        options.handler = cfw_test_handler;
        options.handler_user = &handler;
        options.max_middleware = 4;
        CFW_TEST_ASSERT_EQ(cfw_dispatch_init(&dispatch, arena, &options),
                           CFW_OK);
        hview.data = head_text;
        hview.size = sizeof(head_text) - 1;
        memset(&head, 0, sizeof(head));
        /* Parse via the same path the helper uses. */
        {
            cfw_strview_t hv = hview;
            CFW_TEST_ASSERT_EQ(cfw_http_request_head_parse(&hv, &head),
                               CFW_OK);
        }
        memset(&body, 0, sizeof(body));
        memset(&dres, 0, sizeof(dres));
        dres.headers = res_headers;
        dres.header_capacity = 8;
        CFW_TEST_ASSERT_EQ(cfw_dispatch_request_ex2(
                               &dispatch, &head, &body, res_headers, 8,
                               NULL, 0, &dres, NULL, NULL),
                           CFW_OK);
        CFW_TEST_ASSERT_EQ(handler.calls, 1);
        cfw_arena_destroy(arena);
    }
    return 0;
}

const cfw_test_case cfw_test_dispatch_cases[] = {
    {"dispatch_basic", test_dispatch_basic},
    {"dispatch_arg_validation", test_dispatch_arg_validation},
    {"dispatch_middleware_order_cancel", test_dispatch_middleware_order_cancel},
    {"dispatch_no_route_and_errors", test_dispatch_no_route_and_errors},
    {"dispatch_middleware_unmatched", test_dispatch_middleware_unmatched},
    {"dispatch_params_and_headers", test_dispatch_params_and_headers},
    {"dispatch_response_format", test_dispatch_response_format},
    {"dispatch_validation", test_dispatch_validation},
    {"dispatch_route_handlers", test_dispatch_route_handlers},
    {"dispatch_response_reset", test_dispatch_response_reset},
    {"dispatch_request_id_generate_echo",
     test_dispatch_request_id_generate_echo},
    {"dispatch_request_id_adopt", test_dispatch_request_id_adopt},
    {"dispatch_request_id_disabled_and_dedup",
     test_dispatch_request_id_disabled_and_dedup},
    {"dispatch_request_id_echo_with_other_header",
     test_dispatch_request_id_echo_with_other_header},
    {"dispatch_request_id_custom_and_init",
     test_dispatch_request_id_custom_and_init},
    {"dispatch_request_id_copy_out_truncation",
     test_dispatch_request_id_copy_out_truncation},
    {"dispatch_request_out_route_pattern",
     test_dispatch_request_out_route_pattern},
    {"dispatch_route_policy", test_dispatch_route_policy},
    {"dispatch_route_policy_validation",
     test_dispatch_route_policy_validation},
    {NULL, NULL},
};
