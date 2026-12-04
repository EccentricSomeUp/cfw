/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#include "test_harness.h"
#include "test_loopback.h"

#include <cfw/http2_client.h>
#include <cfw/http2_conn.h>

#include "private/h2cl_debug.h"

#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Assert macros that jump to the test's cleanup label so fixtures
 * are released on failure (same pattern as test_http_async.c). */
#define CFW_H2CL_ASSERT(cond)                                                     \
    do {                                                                          \
        if (!(cond)) {                                                           \
            fprintf(stderr, "  assertion failed: %s:%d: %s\n", __FILE__,          \
                    __LINE__, #cond);                                            \
            goto cleanup;                                                        \
        }                                                                         \
    } while (0)

#define CFW_H2CL_ASSERT_TRUE(cond) CFW_H2CL_ASSERT(cond)

#define CFW_H2CL_ASSERT_EQ(actual, expected)                                      \
    do {                                                                          \
        long long a_ = (long long)(actual);                                       \
        long long e_ = (long long)(expected);                                     \
        if (a_ != e_) {                                                           \
            fprintf(stderr,                                                       \
                    "  assertion failed: %s:%d: %s == %s (%lld != %lld)\n",      \
                    __FILE__, __LINE__, #actual, #expected, a_, e_);              \
            goto cleanup;                                                        \
        }                                                                         \
    } while (0)

/* Loopback harness for the multiplexed async client: a real TCP
 * listener on 127.0.0.1 whose accepted sockets are served by a
 * cfw_http2_conn_t server conn. Everything is driven on the test
 * thread — the server is pumped between client step() calls, so no
 * threads or timing sleeps are needed. */

typedef struct cfw_test_h2cl_result {
    atomic_int done;
    cfw_status_t status;
    uint32_t status_code;
    uint32_t error_code;
    size_t header_count;
    int saw_content_type;
    uint64_t body_bytes;
    size_t body_len;
    char body[8192];
    size_t trailer_count;
    int calls;
} cfw_test_h2cl_result_t;

static void cfw_test_h2cl_done(void *user,
                               const cfw_http2_client_result_t *result)
{
    cfw_test_h2cl_result_t *r = (cfw_test_h2cl_result_t *)user;
    size_t i;

    r->calls++;
    r->status = result->status;
    r->status_code = result->status_code;
    r->error_code = result->error_code;
    r->header_count = result->header_count;
    r->trailer_count = result->trailer_count;
    r->body_bytes = result->body_bytes;
    r->saw_content_type = 0;
    for (i = 0; i < result->header_count; i++) {
        cfw_strview_t want;
        int eq = 0;
        if (cfw_strview_from_cstr(&want, "content-type") == CFW_OK &&
            cfw_strview_equal_nocase(&result->headers[i].name, &want,
                                     &eq) == CFW_OK &&
            eq && result->headers[i].value.size == 10 &&
            memcmp(result->headers[i].value.data, "text/plain", 10) ==
                0) {
            r->saw_content_type = 1;
        }
    }
    if (result->body.size != 0) {
        size_t keep = result->body.size < sizeof(r->body) - 1
                          ? result->body.size
                          : sizeof(r->body) - 1;
        memcpy(r->body, result->body.data, keep);
        r->body_len = keep;
        r->body[keep] = '\0';
    }
    atomic_store_explicit(&r->done, 1, memory_order_release);
}

/* Server-side scripted responder. */
typedef struct cfw_test_h2cl_resp {
    int used;
    uint32_t sid;
    int hdr_sent;
    size_t sent;
} cfw_test_h2cl_resp_t;

typedef struct cfw_test_h2cl_server {
    cfw_fd_t listener;
    cfw_fd_t conn_fd; /* accepted socket, owned until h2 init */
    int have_conn;
    cfw_http2_conn_t h2;
    int h2_ready;
    int failed;
    int accepts;
    uint16_t port;
    int mode; /* 0 respond, 1 silent, 2 goaway-after-first-response */
    const char *status;
    const char *body;
    int conn_requests; /* requests seen on the current conn */
    int requests;      /* requests seen across all conns */
    uint64_t req_body_bytes;
    int saw_content_length;
    char last_path[256];
    char last_method[16];
    char last_x_custom[64];
    int fail_status; /* cfw_status_t behind srv->failed, 0 if none */
    int fail_ev;     /* ev.kind when next_event failed, -1 otherwise */
    cfw_test_h2cl_resp_t resps[16];
} cfw_test_h2cl_server_t;

static cfw_strview_t cfw_test_h2cl_sv(const char *s)
{
    cfw_strview_t v;
    v.data = s;
    v.size = strlen(s);
    return v;
}

static int cfw_test_h2cl_listen(cfw_test_h2cl_server_t *srv)
{
    cfw_addr_t bind_addr;
    cfw_addr_t local;
    cfw_status_t st;

    memset(srv, 0, sizeof(*srv));
    srv->status = "200";
    srv->body = "hello";
    srv->fail_ev = -1;
    cfw_fd_init(&srv->listener);
    cfw_fd_init(&srv->conn_fd);
    if (cfw_addr_any(0, 0, &bind_addr) != CFW_OK ||
        cfw_addr_resolve(&bind_addr, "127.0.0.1", 0,
                         CFW_ADDR_FAMILY_IPV4) != CFW_OK) {
        return -1;
    }
    st = cfw_net_socket(AF_INET, SOCK_STREAM, 0, &srv->listener);
    if (st != CFW_OK ||
        cfw_net_bind(&srv->listener, &bind_addr) != CFW_OK ||
        cfw_net_listen(&srv->listener, 8) != CFW_OK ||
        cfw_net_local_addr(&srv->listener, &local) != CFW_OK ||
        cfw_addr_port(&local, &srv->port) != CFW_OK) {
        return -1;
    }
    return 0;
}

static void cfw_test_h2cl_server_close_conn(cfw_test_h2cl_server_t *srv)
{
    if (srv->h2_ready) {
        cfw_http2_conn_free(&srv->h2);
        srv->h2_ready = 0;
    }
    if (cfw_fd_valid(&srv->conn_fd)) {
        cfw_fd_close(&srv->conn_fd);
    }
    cfw_fd_init(&srv->conn_fd);
    srv->have_conn = 0;
    srv->conn_requests = 0;
    memset(srv->resps, 0, sizeof(srv->resps));
}

static void cfw_test_h2cl_server_stop(cfw_test_h2cl_server_t *srv)
{
    cfw_test_h2cl_server_close_conn(srv);
    cfw_fd_close(&srv->listener);
}

static cfw_test_h2cl_resp_t *cfw_test_h2cl_resp_slot(
    cfw_test_h2cl_server_t *srv, uint32_t sid)
{
    size_t i;
    for (i = 0; i < sizeof(srv->resps) / sizeof(srv->resps[0]); i++) {
        if (srv->resps[i].used && srv->resps[i].sid == sid) {
            return &srv->resps[i];
        }
    }
    for (i = 0; i < sizeof(srv->resps) / sizeof(srv->resps[0]); i++) {
        if (!srv->resps[i].used) {
            srv->resps[i].used = 1;
            srv->resps[i].sid = sid;
            srv->resps[i].hdr_sent = 0;
            srv->resps[i].sent = 0;
            return &srv->resps[i];
        }
    }
    return NULL;
}

/* Records the :path and :method pseudo-headers from a decoded
 * request header block. */
static void cfw_test_h2cl_capture_head(cfw_test_h2cl_server_t *srv,
                                       const cfw_hpack_header_t *headers,
                                       size_t count)
{
    size_t i;
    srv->requests++;
    srv->conn_requests++;
    for (i = 0; i < count; i++) {
        cfw_strview_t name = headers[i].name;
        if (name.size == 5 && memcmp(name.data, ":path", 5) == 0 &&
            headers[i].value.size < sizeof(srv->last_path)) {
            memcpy(srv->last_path, headers[i].value.data,
                   headers[i].value.size);
            srv->last_path[headers[i].value.size] = '\0';
        } else if (name.size == 7 &&
                   memcmp(name.data, ":method", 7) == 0 &&
                   headers[i].value.size < sizeof(srv->last_method)) {
            memcpy(srv->last_method, headers[i].value.data,
                   headers[i].value.size);
            srv->last_method[headers[i].value.size] = '\0';
        } else if (name.size == 14 &&
                   memcmp(name.data, "content-length", 14) == 0) {
            srv->saw_content_length = 1;
        } else if (name.size == 15 &&
                   memcmp(name.data, "x-custom-header", 15) == 0 &&
                   headers[i].value.size < sizeof(srv->last_x_custom)) {
            memcpy(srv->last_x_custom, headers[i].value.data,
                   headers[i].value.size);
            srv->last_x_custom[headers[i].value.size] = '\0';
        }
    }
}

/* Queues/sends the scripted response for one ended stream. */
static void cfw_test_h2cl_server_respond(cfw_test_h2cl_server_t *srv,
                                         uint32_t sid)
{
    cfw_test_h2cl_resp_t *r;
    static const char ct_name[] = "content-type";
    static const char ct_value[] = "text/plain";
    cfw_hpack_header_t hdrs[1];
    cfw_strview_t status;
    size_t body_len;
    cfw_status_t st;

    if (srv->mode == 1) {
        return; /* silent: never respond */
    }
    r = cfw_test_h2cl_resp_slot(srv, sid);
    if (r == NULL) {
        srv->failed = 1;
        srv->fail_status = -1;
        return;
    }
    hdrs[0].name.data = ct_name;
    hdrs[0].name.size = sizeof(ct_name) - 1;
    hdrs[0].value.data = ct_value;
    hdrs[0].value.size = sizeof(ct_value) - 1;
    status = cfw_test_h2cl_sv(srv->status);
    body_len = strlen(srv->body);

    if (!r->hdr_sent) {
        st = cfw_http2_conn_send_response_headers(
            &srv->h2, sid, status, hdrs, 1, body_len == 0 && srv->mode != 3);
        if (st != CFW_OK) {
            srv->failed = 1;
            srv->fail_status = (int)st;
            srv->fail_ev = -2;
            return;
        }
        r->hdr_sent = 1;
        if (body_len == 0) {
            r->used = 0;
            return;
        }
    }
    {
        size_t accepted = 0;
        st = cfw_http2_conn_send_data(
            &srv->h2, sid, srv->body + r->sent, body_len - r->sent,
            srv->mode != 3, &accepted);
        if (st != CFW_OK) {
            srv->failed = 1;
            srv->fail_status = (int)st;
            srv->fail_ev = -3;
            return;
        }
        r->sent += accepted;
        if (srv->mode == 3 && r->sent == body_len) {
            static const char tn[] = "x-checksum";
            static const char tv[] = "abc123";
            cfw_hpack_header_t trailers[1];
            cfw_strview_t empty_status;
            trailers[0].name.data = tn;
            trailers[0].name.size = sizeof(tn) - 1;
            trailers[0].value.data = tv;
            trailers[0].value.size = sizeof(tv) - 1;
            empty_status.data = srv->status;
            empty_status.size = strlen(srv->status);
            st = cfw_http2_conn_send_response_headers(
                &srv->h2, sid, empty_status, trailers, 1, 1);
            if (st != CFW_OK) {
                srv->failed = 1;
                srv->fail_status = (int)st;
                srv->fail_ev = -4;
                return;
            }
            r->hdr_sent = 2;
            r->used = 0;
        }
        if (r->sent == body_len &&
            (srv->mode != 3 || r->hdr_sent == 2)) {
            r->used = 0;
        }
    }
}

/* One nonblocking server pass: accept, drain conn events, push
 * responses, flush. */
static void cfw_test_h2cl_server_pump(cfw_test_h2cl_server_t *srv)
{
    cfw_http2_event_t ev;
    cfw_status_t st;
    int spins;

    if (!srv->have_conn) {
        cfw_addr_t peer;
        cfw_fd_init(&srv->conn_fd);
        st = cfw_net_accept(&srv->listener, &peer, &srv->conn_fd);
        if (st == CFW_OK) {
            cfw_http2_conn_options_t opts;
            srv->accepts++;
            srv->have_conn = 1;
            memset(&opts, 0, sizeof(opts));
            opts.max_out_size = 1 << 20;
            st = cfw_http2_conn_init(&srv->h2, &srv->conn_fd, &opts);
            if (st != CFW_OK) {
                srv->failed = 1;
                srv->fail_status = (int)st;
                srv->fail_ev = -6;
                cfw_test_h2cl_server_close_conn(srv);
                return;
            }
            srv->h2_ready = 1;
        } else if (st != CFW_ERROR_WOULDBLOCK) {
            srv->failed = 1;
            srv->fail_status = (int)st;
            srv->fail_ev = -7;
        }
    }
    if (!srv->h2_ready) {
        return;
    }
    for (spins = 0; spins < 64; spins++) {
        memset(&ev, 0, sizeof(ev));
        st = cfw_http2_conn_next_event(&srv->h2, &ev);
        if (st == CFW_ERROR_WOULDBLOCK) {
            break;
        }
        if (st != CFW_OK) {
            srv->failed = 1;
            srv->fail_status = (int)st;
            srv->fail_ev = -5;
            break;
        }
        switch (ev.kind) {
        case CFW_H2_EV_HEADERS:
            cfw_test_h2cl_capture_head(srv, ev.headers, ev.header_count);
            break;
        case CFW_H2_EV_DATA:
            srv->req_body_bytes += ev.data_size;
            break;
        case CFW_H2_EV_STREAM_END:
            cfw_test_h2cl_server_respond(srv, ev.stream_id);
            if (srv->mode == 2 && srv->conn_requests == 1) {
                /* GOAWAY after the first response on this conn. */
                cfw_http2_conn_close_after_write(&srv->h2);
            }
            break;
        case CFW_H2_EV_SEND_WINDOW:
            break; /* pending responses retry every pump */
        case CFW_H2_EV_STREAM_RESET:
        case CFW_H2_EV_GOAWAY:
            break;
        case CFW_H2_EV_ERROR:
        default:
            srv->failed = 1;
            srv->fail_status = CFW_ERROR_PROTOCOL;
            srv->fail_ev = (int)ev.kind;
            break;
        }
        if (srv->failed) {
            break;
        }
    }
    /* Retry partially-sent responses. */
    {
        size_t i;
        for (i = 0; i < sizeof(srv->resps) / sizeof(srv->resps[0]); i++) {
            if (srv->resps[i].used) {
                cfw_test_h2cl_server_respond(srv, srv->resps[i].sid);
            }
        }
    }
    (void)cfw_http2_conn_flush(&srv->h2);
    if (cfw_http2_conn_is_closed(&srv->h2)) {
        cfw_test_h2cl_server_close_conn(srv);
    }
}

/* One client step with a short poll slice so the single-threaded
 * pump stays responsive. */
static void cfw_test_h2cl_client_step(cfw_http2_client_t *client)
{
    cfw_timepoint_t now;
    cfw_timepoint_t dl;
    cfw_duration_t d;
    const cfw_timepoint_t *p = NULL;

    if (cfw_time_now(&now) == CFW_OK &&
        cfw_duration_from_millis(5, &d) == CFW_OK &&
        cfw_timepoint_add(&now, &d, &dl) == CFW_OK) {
        p = &dl;
    }
    (void)cfw_http2_client_step(client, p);
}

/* Alternates server pump and client step until `done` or the step
 * budget is exhausted. */
static int cfw_test_h2cl_drive(cfw_http2_client_t *client,
                               cfw_test_h2cl_server_t *srv,
                               atomic_int *done, int max_steps)
{
    int i;
    for (i = 0; i < max_steps; i++) {
        cfw_test_h2cl_server_pump(srv);
        cfw_test_h2cl_client_step(client);
        cfw_http2_client_sink_resume(client);
        cfw_http2_client_source_resume(client);
        if (atomic_load_explicit(done, memory_order_acquire) != 0) {
            cfw_test_h2cl_server_pump(srv);
            return 0;
        }
    }
    cfw_test_h2cl_server_pump(srv);
    return atomic_load_explicit(done, memory_order_acquire) != 0 ? 0 : 1;
}

static cfw_status_t cfw_test_h2cl_addr(uint16_t port, cfw_addr_t *addr)
{
    return cfw_addr_from_str(addr, "127.0.0.1", port);
}

static cfw_status_t cfw_test_h2cl_client(cfw_http2_client_t **out,
                                         const cfw_http2_client_options_t *o)
{
    return cfw_http2_client_create(out, o);
}

/* ------------------------------------------------------------------ */
/* Tests                                                               */
/* ------------------------------------------------------------------ */

static int test_h2cl_perform_validation(void)
{
    cfw_http2_client_t *client = NULL;
    cfw_addr_t addr;
    cfw_http2_client_request_t req;
    cfw_http_header_t hdrs[1];
    cfw_strview_t nv;
    cfw_strview_t vv;
    int rc = 1;

    CFW_H2CL_ASSERT_EQ(cfw_http2_client_create(&client, NULL), CFW_OK);
    CFW_H2CL_ASSERT_EQ(cfw_test_h2cl_addr(80, &addr), CFW_OK);

    memset(&req, 0, sizeof(req));
    req.remote = &addr;
    req.method = CFW_HTTP_METHOD_GET;
    req.target = "/";
    req.done = cfw_test_h2cl_done;

    /* Missing done. */
    {
        cfw_http2_client_request_t bad = req;
        bad.done = NULL;
        CFW_H2CL_ASSERT_EQ(cfw_http2_client_perform(client, &bad),
                           CFW_ERROR_INVALID_ARGUMENT);
    }
    /* Missing remote. */
    {
        cfw_http2_client_request_t bad = req;
        bad.remote = NULL;
        CFW_H2CL_ASSERT_EQ(cfw_http2_client_perform(client, &bad),
                           CFW_ERROR_INVALID_ARGUMENT);
    }
    /* Bad targets. */
    {
        const char *bad_targets[] = {"", "no-slash", "/has space",
                                     "/ctl\x01"};
        size_t i;
        for (i = 0; i < sizeof(bad_targets) / sizeof(bad_targets[0]);
             i++) {
            cfw_http2_client_request_t bad = req;
            bad.target = bad_targets[i];
            CFW_H2CL_ASSERT_EQ(
                cfw_http2_client_perform(client, &bad),
                CFW_ERROR_INVALID_ARGUMENT);
        }
    }
    /* Unknown method. */
    {
        cfw_http2_client_request_t bad = req;
        bad.method = (cfw_http_method_t)9999;
        CFW_H2CL_ASSERT_EQ(cfw_http2_client_perform(client, &bad),
                           CFW_ERROR_INVALID_ARGUMENT);
    }
    /* Forbidden header names. */
    {
        static const char *const forbidden[] = {
            "host", "content-length", "connection", "te",
            "upgrade", ":status"};
        size_t i;
        for (i = 0; i < sizeof(forbidden) / sizeof(forbidden[0]); i++) {
            cfw_http2_client_request_t bad = req;
            (void)cfw_strview_from_cstr(&nv, forbidden[i]);
            vv.data = "x";
            vv.size = 1;
            hdrs[0].name = nv;
            hdrs[0].value = vv;
            bad.headers = hdrs;
            bad.header_count = 1;
            CFW_H2CL_ASSERT_EQ(
                cfw_http2_client_perform(client, &bad),
                CFW_ERROR_INVALID_ARGUMENT);
        }
    }
    /* body/body_source misuse. */
    {
        cfw_http2_client_request_t bad = req;
        bad.body = "x";
        bad.body_size = 0;
        CFW_H2CL_ASSERT_EQ(cfw_http2_client_perform(client, &bad),
                           CFW_ERROR_INVALID_ARGUMENT);
        bad.body = NULL;
        bad.body_size = 4;
        CFW_H2CL_ASSERT_EQ(cfw_http2_client_perform(client, &bad),
                           CFW_ERROR_INVALID_ARGUMENT);
    }
    /* A valid request is accepted into the pending queue. */
    CFW_H2CL_ASSERT_EQ(cfw_http2_client_perform(client, &req), CFW_OK);
    CFW_H2CL_ASSERT_EQ(cfw_http2_client_pending(client), 1);
    CFW_H2CL_ASSERT_EQ(cfw_http2_client_active(client), 0);
    rc = 0;

cleanup:
    cfw_http2_client_destroy(client);
    return rc;
}

static int test_h2cl_get_roundtrip(void)
{
    cfw_test_h2cl_server_t srv;
    cfw_http2_client_t *client = NULL;
    cfw_addr_t addr;
    cfw_http2_client_request_t req;
    cfw_test_h2cl_result_t result;
    cfw_http2_client_options_t opts;
    int rc = 1;

    CFW_H2CL_ASSERT_EQ(cfw_test_h2cl_listen(&srv), 0);
    memset(&opts, 0, sizeof(opts));
    opts.max_connections = 4;
    opts.max_streams_per_conn = 8;
    CFW_H2CL_ASSERT_EQ(cfw_test_h2cl_client(&client, &opts), CFW_OK);
    CFW_H2CL_ASSERT_EQ(cfw_test_h2cl_addr(srv.port, &addr), CFW_OK);

    memset(&result, 0, sizeof(result));
    atomic_init(&result.done, 0);
    memset(&req, 0, sizeof(req));
    req.remote = &addr;
    req.host = "example.test";
    req.method = CFW_HTTP_METHOD_GET;
    req.target = "/index.html?q=1";
    req.done = cfw_test_h2cl_done;
    req.user = &result;

    CFW_H2CL_ASSERT_EQ(cfw_http2_client_perform(client, &req), CFW_OK);
    CFW_H2CL_ASSERT_EQ(
        cfw_test_h2cl_drive(client, &srv, &result.done, 2000), 0);

    CFW_H2CL_ASSERT_EQ(result.calls, 1);
    CFW_H2CL_ASSERT_EQ(result.status, CFW_OK);
    CFW_H2CL_ASSERT_EQ(result.status_code, 200);
    CFW_H2CL_ASSERT_EQ(result.body_bytes, 5);
    CFW_H2CL_ASSERT_EQ(strcmp(result.body, "hello"), 0);
    CFW_H2CL_ASSERT_TRUE(result.saw_content_type);
    /* Server saw exactly one request on ":path". */
    CFW_H2CL_ASSERT_EQ(srv.requests, 1);
    CFW_H2CL_ASSERT_EQ(strcmp(srv.last_path, "/index.html?q=1"), 0);
    CFW_H2CL_ASSERT_EQ(strcmp(srv.last_method, "GET"), 0);
    CFW_H2CL_ASSERT_EQ(srv.accepts, 1);
    CFW_H2CL_ASSERT_EQ(cfw_http2_client_active(client), 0);
    rc = 0;

cleanup:
    cfw_http2_client_destroy(client);
    cfw_test_h2cl_server_stop(&srv);
    return rc;
}

/* Caller-supplied header names use canonical HTTP/1.x casing; the
 * wire format requires lowercase (RFC 9113 section 8.2.1), so the
 * client must lowercase them. The scripted server only recognizes
 * the lowercase name — an uppercase leak would leave
 * last_x_custom empty. */
static int test_h2cl_header_names_lowercased(void)
{
    cfw_test_h2cl_server_t srv;
    cfw_http2_client_t *client = NULL;
    cfw_addr_t addr;
    cfw_http2_client_request_t req;
    cfw_test_h2cl_result_t result;
    cfw_http2_client_options_t opts;
    cfw_http_header_t hdrs[1];
    cfw_strview_t hn, hv;
    int rc = 1;

    CFW_H2CL_ASSERT_EQ(cfw_test_h2cl_listen(&srv), 0);
    memset(&opts, 0, sizeof(opts));
    opts.max_connections = 4;
    opts.max_streams_per_conn = 8;
    CFW_H2CL_ASSERT_EQ(cfw_test_h2cl_client(&client, &opts), CFW_OK);
    CFW_H2CL_ASSERT_EQ(cfw_test_h2cl_addr(srv.port, &addr), CFW_OK);

    cfw_strview_from_cstr(&hn, "X-Custom-Header");
    cfw_strview_from_cstr(&hv, "yes");
    hdrs[0].name = hn;
    hdrs[0].value = hv;

    memset(&result, 0, sizeof(result));
    atomic_init(&result.done, 0);
    memset(&req, 0, sizeof(req));
    req.remote = &addr;
    req.host = "example.test";
    req.method = CFW_HTTP_METHOD_GET;
    req.target = "/";
    req.headers = hdrs;
    req.header_count = 1;
    req.done = cfw_test_h2cl_done;
    req.user = &result;

    CFW_H2CL_ASSERT_EQ(cfw_http2_client_perform(client, &req), CFW_OK);
    CFW_H2CL_ASSERT_EQ(
        cfw_test_h2cl_drive(client, &srv, &result.done, 2000), 0);

    CFW_H2CL_ASSERT_EQ(result.status, CFW_OK);
    CFW_H2CL_ASSERT_EQ(strcmp(srv.last_x_custom, "yes"), 0);
    rc = 0;

cleanup:
    cfw_http2_client_destroy(client);
    cfw_test_h2cl_server_stop(&srv);
    return rc;
}

/* Absolute-form targets are reduced to path-and-query on the wire. */
static int test_h2cl_absolute_form_target(void)
{
    cfw_test_h2cl_server_t srv;
    cfw_http2_client_t *client = NULL;
    cfw_addr_t addr;
    cfw_http2_client_request_t req;
    cfw_test_h2cl_result_t result;
    int rc = 1;

    CFW_H2CL_ASSERT_EQ(cfw_test_h2cl_listen(&srv), 0);
    CFW_H2CL_ASSERT_EQ(cfw_test_h2cl_client(&client, NULL), CFW_OK);
    CFW_H2CL_ASSERT_EQ(cfw_test_h2cl_addr(srv.port, &addr), CFW_OK);

    memset(&result, 0, sizeof(result));
    atomic_init(&result.done, 0);
    memset(&req, 0, sizeof(req));
    req.remote = &addr;
    req.host = "example.test";
    req.method = CFW_HTTP_METHOD_GET;
    req.target = "https://example.test/deep/path?x=1";
    req.done = cfw_test_h2cl_done;
    req.user = &result;

    CFW_H2CL_ASSERT_EQ(cfw_http2_client_perform(client, &req), CFW_OK);
    CFW_H2CL_ASSERT_EQ(
        cfw_test_h2cl_drive(client, &srv, &result.done, 2000), 0);

    CFW_H2CL_ASSERT_EQ(result.status, CFW_OK);
    CFW_H2CL_ASSERT_EQ(strcmp(srv.last_path, "/deep/path?x=1"), 0);
    rc = 0;

cleanup:
    cfw_http2_client_destroy(client);
    cfw_test_h2cl_server_stop(&srv);
    return rc;
}

static int test_h2cl_post_buffered_body(void)
{
    cfw_test_h2cl_server_t srv;
    cfw_http2_client_t *client = NULL;
    cfw_addr_t addr;
    cfw_http2_client_request_t req;
    cfw_test_h2cl_result_t result;
    static const char payload[] = "request-body-123";
    int rc = 1;

    CFW_H2CL_ASSERT_EQ(cfw_test_h2cl_listen(&srv), 0);
    srv.body = "created";
    srv.status = "201";
    CFW_H2CL_ASSERT_EQ(cfw_http2_client_create(&client, NULL), CFW_OK);
    CFW_H2CL_ASSERT_EQ(cfw_test_h2cl_addr(srv.port, &addr), CFW_OK);

    memset(&result, 0, sizeof(result));
    atomic_init(&result.done, 0);
    memset(&req, 0, sizeof(req));
    req.remote = &addr;
    req.host = "example.test";
    req.method = CFW_HTTP_METHOD_POST;
    req.target = "/submit";
    req.body = payload;
    req.body_size = sizeof(payload) - 1;
    req.done = cfw_test_h2cl_done;
    req.user = &result;

    CFW_H2CL_ASSERT_EQ(cfw_http2_client_perform(client, &req), CFW_OK);
    CFW_H2CL_ASSERT_EQ(
        cfw_test_h2cl_drive(client, &srv, &result.done, 2000), 0);

    CFW_H2CL_ASSERT_EQ(result.status, CFW_OK);
    CFW_H2CL_ASSERT_EQ(result.status_code, 201);
    CFW_H2CL_ASSERT_EQ(strcmp(result.body, "created"), 0);
    /* The server decoded the full request body and saw the
     * generated content-length. */
    CFW_H2CL_ASSERT_EQ(srv.req_body_bytes, sizeof(payload) - 1);
    CFW_H2CL_ASSERT_TRUE(srv.saw_content_length);
    CFW_H2CL_ASSERT_EQ(strcmp(srv.last_method, "POST"), 0);
    rc = 0;

cleanup:
    cfw_http2_client_destroy(client);
    cfw_test_h2cl_server_stop(&srv);
    return rc;
}

/* Streaming response body sink context. */
typedef struct {
    char *buf;
    size_t *len;
    size_t cap;
} cfw_test_h2cl_sink_ctx_t;

static cfw_status_t cfw_test_h2cl_sink(void *user, const void *data,
                                       size_t size)
{
    cfw_test_h2cl_sink_ctx_t *ctx = user;
    if (*ctx->len + size > ctx->cap) {
        return CFW_ERROR_OVERFLOW;
    }
    memcpy(ctx->buf + *ctx->len, data, size);
    *ctx->len += size;
    return CFW_OK;
}

/* Pull-style request body source. */
typedef struct {
    const char *chunks[3];
    size_t idx;
    int calls;
} cfw_test_h2cl_src_t;

static cfw_status_t cfw_test_h2cl_source(void *user, void *buf,
                                         size_t capacity, size_t *size,
                                         int *done)
{
    cfw_test_h2cl_src_t *src = (cfw_test_h2cl_src_t *)user;
    const char *chunk;
    size_t len;

    src->calls++;
    if (src->idx >= 3) {
        *size = 0;
        *done = 1;
        return CFW_OK;
    }
    chunk = src->chunks[src->idx++];
    len = strlen(chunk);
    if (len > capacity) {
        return CFW_ERROR_OVERFLOW;
    }
    memcpy(buf, chunk, len);
    *size = len;
    *done = 0;
    return CFW_OK;
}

static int test_h2cl_body_source(void)
{
    cfw_test_h2cl_server_t srv;
    cfw_http2_client_t *client = NULL;
    cfw_addr_t addr;
    cfw_http2_client_request_t req;
    cfw_test_h2cl_result_t result;
    cfw_test_h2cl_src_t src;
    int rc = 1;

    CFW_H2CL_ASSERT_EQ(cfw_test_h2cl_listen(&srv), 0);
    CFW_H2CL_ASSERT_EQ(cfw_http2_client_create(&client, NULL), CFW_OK);
    CFW_H2CL_ASSERT_EQ(cfw_test_h2cl_addr(srv.port, &addr), CFW_OK);

    memset(&src, 0, sizeof(src));
    src.chunks[0] = "alpha-";
    src.chunks[1] = "beta-";
    src.chunks[2] = "gamma";

    memset(&result, 0, sizeof(result));
    atomic_init(&result.done, 0);
    memset(&req, 0, sizeof(req));
    req.remote = &addr;
    req.host = "example.test";
    req.method = CFW_HTTP_METHOD_PUT;
    req.target = "/upload";
    req.body_source = cfw_test_h2cl_source;
    req.body_source_user = &src;
    req.done = cfw_test_h2cl_done;
    req.user = &result;

    CFW_H2CL_ASSERT_EQ(cfw_http2_client_perform(client, &req), CFW_OK);
    CFW_H2CL_ASSERT_EQ(
        cfw_test_h2cl_drive(client, &srv, &result.done, 2000), 0);

    CFW_H2CL_ASSERT_EQ(result.status, CFW_OK);
    CFW_H2CL_ASSERT_TRUE(src.calls > 0);
    CFW_H2CL_ASSERT_EQ(srv.req_body_bytes, 16); /* alpha-beta-gamma */
    rc = 0;

cleanup:
    cfw_http2_client_destroy(client);
    cfw_test_h2cl_server_stop(&srv);
    return rc;
}

/* Streaming response body via body_sink. */
static int test_h2cl_body_sink(void)
{
    cfw_test_h2cl_server_t srv;
    cfw_http2_client_t *client = NULL;
    cfw_addr_t addr;
    cfw_http2_client_request_t req;
    cfw_test_h2cl_result_t result;
    static char sink_body[8192];
    size_t sink_len = 0;
    cfw_test_h2cl_sink_ctx_t sctx;
    int rc = 1;

    CFW_H2CL_ASSERT_EQ(cfw_test_h2cl_listen(&srv), 0);
    srv.body = "sinked-response-body";
    CFW_H2CL_ASSERT_EQ(cfw_http2_client_create(&client, NULL), CFW_OK);
    CFW_H2CL_ASSERT_EQ(cfw_test_h2cl_addr(srv.port, &addr), CFW_OK);

    sctx.buf = sink_body;
    sctx.len = &sink_len;
    sctx.cap = sizeof(sink_body);

    memset(&result, 0, sizeof(result));
    atomic_init(&result.done, 0);
    memset(&req, 0, sizeof(req));
    req.remote = &addr;
    req.host = "example.test";
    req.method = CFW_HTTP_METHOD_GET;
    req.target = "/stream";
    req.body_sink = cfw_test_h2cl_sink;
    req.body_sink_user = &sctx;
    req.done = cfw_test_h2cl_done;
    req.user = &result;

    CFW_H2CL_ASSERT_EQ(cfw_http2_client_perform(client, &req), CFW_OK);
    CFW_H2CL_ASSERT_EQ(
        cfw_test_h2cl_drive(client, &srv, &result.done, 2000), 0);

    CFW_H2CL_ASSERT_EQ(result.status, CFW_OK);
    CFW_H2CL_ASSERT_EQ(sink_len, strlen("sinked-response-body"));
    CFW_H2CL_ASSERT_EQ(memcmp(sink_body, "sinked-response-body",
                              sink_len),
                       0);
    CFW_H2CL_ASSERT_EQ(result.body_bytes, sink_len);
    rc = 0;

cleanup:
    cfw_http2_client_destroy(client);
    cfw_test_h2cl_server_stop(&srv);
    return rc;
}

/* Multiplexing: several requests share one connection. */
static int test_h2cl_multiplex(void)
{
    enum { N = 4 };
    cfw_test_h2cl_server_t srv;
    cfw_http2_client_t *client = NULL;
    cfw_addr_t addr;
    cfw_http2_client_request_t reqs[N];
    cfw_test_h2cl_result_t results[N];
    char targets[N][32];
    cfw_http2_client_options_t opts;
    size_t i;
    int rc = 1;

    CFW_H2CL_ASSERT_EQ(cfw_test_h2cl_listen(&srv), 0);
    memset(&opts, 0, sizeof(opts));
    opts.max_connections = 4;
    opts.max_streams_per_conn = 8;
    CFW_H2CL_ASSERT_EQ(cfw_test_h2cl_client(&client, &opts), CFW_OK);
    CFW_H2CL_ASSERT_EQ(cfw_test_h2cl_addr(srv.port, &addr), CFW_OK);

    for (i = 0; i < N; i++) {
        snprintf(targets[i], sizeof(targets[i]), "/m%d", (int)i);
        memset(&results[i], 0, sizeof(results[i]));
        atomic_init(&results[i].done, 0);
        memset(&reqs[i], 0, sizeof(reqs[i]));
        reqs[i].remote = &addr;
        reqs[i].host = "example.test";
        reqs[i].method = CFW_HTTP_METHOD_GET;
        reqs[i].target = targets[i];
        reqs[i].done = cfw_test_h2cl_done;
        reqs[i].user = &results[i];
        CFW_H2CL_ASSERT_EQ(cfw_http2_client_perform(client, &reqs[i]),
                           CFW_OK);
    }
    /* Requests sit in the pending queue until the first step. */
    CFW_H2CL_ASSERT_EQ(cfw_http2_client_pending(client), N);

    /* Drive until all four complete. */
    {
        int spins = 0;
        int all_done = 0;
        while (spins++ < 4000 && !all_done) {
            cfw_test_h2cl_server_pump(&srv);
            cfw_test_h2cl_client_step(client);
            cfw_http2_client_sink_resume(client);
            cfw_http2_client_source_resume(client);
            all_done = 1;
            for (i = 0; i < N; i++) {
                if (atomic_load_explicit(&results[i].done,
                                         memory_order_acquire) == 0) {
                    all_done = 0;
                    break;
                }
            }
        }
        CFW_H2CL_ASSERT_TRUE(all_done);
    }
    for (i = 0; i < N; i++) {
        if (results[i].status != CFW_OK) {
            /* Diagnostics for async-loopback flakes: per-stream
             * status/error_code, the server's recorded failure, and
             * the client's last conn_fail_all snapshot. */
            cfw_h2cl_debug_fail_t dbg;
            memset(&dbg, 0, sizeof(dbg));
#ifndef CFW_BUILD_SHARED
            /* Hidden symbol: only linkable against static cfw. */
            cfw_h2cl_debug_last_fail(client, &dbg);
#endif
            fprintf(stderr,
                    "h2cl_multiplex stream %zu: status=%d "
                    "error_code=%u status_code=%u | srv.failed=%d "
                    "fail_status=%d fail_ev=%d requests=%d accepts=%d "
                    "| cli.fail_status=%d conn_state=%d h2_state=%d "
                    "flags=0x%x\n",
                    i, (int)results[i].status, results[i].error_code,
                    results[i].status_code, srv.failed, srv.fail_status,
                    srv.fail_ev, srv.requests, srv.accepts,
                    (int)dbg.status, dbg.conn_state, dbg.h2_state,
                    dbg.flags);
        }
    }
    for (i = 0; i < N; i++) {
        CFW_H2CL_ASSERT_EQ(results[i].status, CFW_OK);
        CFW_H2CL_ASSERT_EQ(results[i].status_code, 200);
    }
    /* All four multiplexed over a single TCP connection. */
    CFW_H2CL_ASSERT_EQ(srv.accepts, 1);
    CFW_H2CL_ASSERT_EQ(srv.requests, N);
    rc = 0;

cleanup:
    cfw_http2_client_destroy(client);
    cfw_test_h2cl_server_stop(&srv);
    return rc;
}

/* Pending queue: one conn, one stream at a time — requests run
 * sequentially over the same keep-alive connection. */
static int test_h2cl_pending_serial(void)
{
    enum { N = 3 };
    cfw_test_h2cl_server_t srv;
    cfw_http2_client_t *client = NULL;
    cfw_addr_t addr;
    cfw_http2_client_request_t reqs[N];
    cfw_test_h2cl_result_t results[N];
    cfw_http2_client_options_t opts;
    size_t i;
    int rc = 1;

    CFW_H2CL_ASSERT_EQ(cfw_test_h2cl_listen(&srv), 0);
    memset(&opts, 0, sizeof(opts));
    opts.max_connections = 1;
    opts.max_streams_per_conn = 1;
    opts.max_pending = 8;
    CFW_H2CL_ASSERT_EQ(cfw_test_h2cl_client(&client, &opts), CFW_OK);
    CFW_H2CL_ASSERT_EQ(cfw_test_h2cl_addr(srv.port, &addr), CFW_OK);

    for (i = 0; i < N; i++) {
        memset(&results[i], 0, sizeof(results[i]));
        atomic_init(&results[i].done, 0);
        memset(&reqs[i], 0, sizeof(reqs[i]));
        reqs[i].remote = &addr;
        reqs[i].host = "example.test";
        reqs[i].method = CFW_HTTP_METHOD_GET;
        reqs[i].done = cfw_test_h2cl_done;
        reqs[i].user = &results[i];
    }
    /* Targets must outlive the requests: use static storage. */
    {
        static char targets[N][16];
        for (i = 0; i < N; i++) {
            snprintf(targets[i], sizeof(targets[i]), "/s%zu", i);
            reqs[i].target = targets[i];
        }
    }
    for (i = 0; i < N; i++) {
        CFW_H2CL_ASSERT_EQ(cfw_http2_client_perform(client, &reqs[i]),
                           CFW_OK);
    }
    CFW_H2CL_ASSERT_EQ(cfw_http2_client_pending(client) +
                           cfw_http2_client_active(client),
                       N);

    {
        int spins = 0;
        int all_done = 0;
        while (spins++ < 6000 && !all_done) {
            cfw_test_h2cl_server_pump(&srv);
            cfw_test_h2cl_client_step(client);
            all_done = 1;
            for (i = 0; i < N; i++) {
                if (atomic_load_explicit(&results[i].done,
                                         memory_order_acquire) == 0) {
                    all_done = 0;
                    break;
                }
            }
        }
        CFW_H2CL_ASSERT_TRUE(all_done);
    }
    for (i = 0; i < N; i++) {
        CFW_H2CL_ASSERT_EQ(results[i].status, CFW_OK);
    }
    /* Sequential reuse of one keep-alive connection. */
    CFW_H2CL_ASSERT_EQ(srv.accepts, 1);
    CFW_H2CL_ASSERT_EQ(srv.requests, N);
    rc = 0;

cleanup:
    cfw_http2_client_destroy(client);
    cfw_test_h2cl_server_stop(&srv);
    return rc;
}

/* head_sink sees the decoded response head once. */
typedef struct {
    int calls;
    uint32_t status;
    int saw_ct;
} cfw_test_h2cl_head_t;

static cfw_status_t cfw_test_h2cl_head_sink(void *user,
                                            uint32_t status_code,
                                            const cfw_hpack_header_t *headers,
                                            size_t count)
{
    cfw_test_h2cl_head_t *h = user;
    size_t i;
    h->calls++;
    h->status = status_code;
    for (i = 0; i < count; i++) {
        cfw_strview_t want;
        int eq = 0;
        if (cfw_strview_from_cstr(&want, "content-type") == CFW_OK &&
            cfw_strview_equal_nocase(&headers[i].name, &want, &eq) ==
                CFW_OK &&
            eq) {
            h->saw_ct = 1;
        }
        /* Pseudo-headers must not be delivered. */
        if (headers[i].name.size != 0 &&
            headers[i].name.data[0] == ':') {
            return CFW_ERROR_INVALID_ARGUMENT;
        }
    }
    return CFW_OK;
}

static int test_h2cl_head_sink(void)
{
    cfw_test_h2cl_server_t srv;
    cfw_http2_client_t *client = NULL;
    cfw_addr_t addr;
    cfw_http2_client_request_t req;
    cfw_test_h2cl_result_t result;
    cfw_test_h2cl_head_t head;
    int rc = 1;

    CFW_H2CL_ASSERT_EQ(cfw_test_h2cl_listen(&srv), 0);
    CFW_H2CL_ASSERT_EQ(cfw_http2_client_create(&client, NULL), CFW_OK);
    CFW_H2CL_ASSERT_EQ(cfw_test_h2cl_addr(srv.port, &addr), CFW_OK);

    memset(&head, 0, sizeof(head));
    memset(&result, 0, sizeof(result));
    atomic_init(&result.done, 0);
    memset(&req, 0, sizeof(req));
    req.remote = &addr;
    req.host = "example.test";
    req.method = CFW_HTTP_METHOD_GET;
    req.target = "/head";
    req.head_sink = cfw_test_h2cl_head_sink;
    req.head_sink_user = &head;
    req.done = cfw_test_h2cl_done;
    req.user = &result;

    CFW_H2CL_ASSERT_EQ(cfw_http2_client_perform(client, &req), CFW_OK);
    CFW_H2CL_ASSERT_EQ(
        cfw_test_h2cl_drive(client, &srv, &result.done, 2000), 0);

    CFW_H2CL_ASSERT_EQ(result.status, CFW_OK);
    CFW_H2CL_ASSERT_EQ(head.calls, 1);
    CFW_H2CL_ASSERT_EQ(head.status, 200);
    CFW_H2CL_ASSERT_TRUE(head.saw_ct);
    rc = 0;

cleanup:
    cfw_http2_client_destroy(client);
    cfw_test_h2cl_server_stop(&srv);
    return rc;
}

static int test_h2cl_response_trailers(void)
{
    cfw_test_h2cl_server_t srv;
    cfw_http2_client_t *client = NULL;
    cfw_addr_t addr;
    cfw_http2_client_request_t req;
    cfw_test_h2cl_result_t result;
    int rc = 1;

    CFW_H2CL_ASSERT_EQ(cfw_test_h2cl_listen(&srv), 0);
    srv.mode = 3;
    CFW_H2CL_ASSERT_EQ(cfw_http2_client_create(&client, NULL), CFW_OK);
    CFW_H2CL_ASSERT_EQ(cfw_test_h2cl_addr(srv.port, &addr), CFW_OK);

    memset(&result, 0, sizeof(result));
    atomic_init(&result.done, 0);
    memset(&req, 0, sizeof(req));
    req.remote = &addr;
    req.host = "example.test";
    req.method = CFW_HTTP_METHOD_GET;
    req.target = "/trailers";
    req.done = cfw_test_h2cl_done;
    req.user = &result;

    CFW_H2CL_ASSERT_EQ(cfw_http2_client_perform(client, &req), CFW_OK);
    CFW_H2CL_ASSERT_EQ(
        cfw_test_h2cl_drive(client, &srv, &result.done, 2000), 0);

    CFW_H2CL_ASSERT_EQ(result.status, CFW_OK);
    CFW_H2CL_ASSERT_EQ(result.status_code, 200);
    CFW_H2CL_ASSERT_EQ(result.trailer_count, 1);
    CFW_H2CL_ASSERT_EQ(result.header_count, 0);
    rc = 0;

cleanup:
    cfw_http2_client_destroy(client);
    cfw_test_h2cl_server_stop(&srv);
    return rc;
}

/* Silent server: the request deadline produces CFW_ERROR_TIMEOUT. */
static int test_h2cl_timeout(void)
{
    cfw_test_h2cl_server_t srv;
    cfw_http2_client_t *client = NULL;
    cfw_addr_t addr;
    cfw_http2_client_request_t req;
    cfw_test_h2cl_result_t result;
    cfw_http2_client_options_t opts;
    cfw_duration_t timeout;
    int rc = 1;

    CFW_H2CL_ASSERT_EQ(cfw_test_h2cl_listen(&srv), 0);
    srv.mode = 1; /* never respond */
    memset(&opts, 0, sizeof(opts));
    CFW_H2CL_ASSERT_EQ(cfw_duration_from_millis(150, &timeout), CFW_OK);
    opts.request_timeout = timeout;
    CFW_H2CL_ASSERT_EQ(cfw_test_h2cl_client(&client, &opts), CFW_OK);
    CFW_H2CL_ASSERT_EQ(cfw_test_h2cl_addr(srv.port, &addr), CFW_OK);

    memset(&result, 0, sizeof(result));
    atomic_init(&result.done, 0);
    memset(&req, 0, sizeof(req));
    req.remote = &addr;
    req.host = "example.test";
    req.method = CFW_HTTP_METHOD_GET;
    req.target = "/slow";
    req.done = cfw_test_h2cl_done;
    req.user = &result;

    CFW_H2CL_ASSERT_EQ(cfw_http2_client_perform(client, &req), CFW_OK);
    CFW_H2CL_ASSERT_EQ(
        cfw_test_h2cl_drive(client, &srv, &result.done, 3000), 0);

    CFW_H2CL_ASSERT_EQ(result.status, CFW_ERROR_TIMEOUT);
    rc = 0;

cleanup:
    cfw_http2_client_destroy(client);
    cfw_test_h2cl_server_stop(&srv);
    return rc;
}

/* Connect to a dead port: the request fails with an IO error. */
static int test_h2cl_connect_refused(void)
{
    cfw_test_h2cl_server_t srv;

    /* Destroying NULL is a no-op. */
    cfw_http2_client_destroy(NULL);
    cfw_http2_client_t *client = NULL;
    cfw_addr_t addr;
    cfw_http2_client_request_t req;
    cfw_test_h2cl_result_t result;
    uint16_t dead_port;
    int rc = 1;

    /* Bind+listen then close to learn a port nothing serves. */
    CFW_H2CL_ASSERT_EQ(cfw_test_h2cl_listen(&srv), 0);
    dead_port = srv.port;
    cfw_test_h2cl_server_stop(&srv);

    CFW_H2CL_ASSERT_EQ(cfw_http2_client_create(&client, NULL), CFW_OK);
    CFW_H2CL_ASSERT_EQ(cfw_test_h2cl_addr(dead_port, &addr), CFW_OK);

    memset(&result, 0, sizeof(result));
    atomic_init(&result.done, 0);
    memset(&req, 0, sizeof(req));
    req.remote = &addr;
    req.host = "example.test";
    req.method = CFW_HTTP_METHOD_GET;
    req.target = "/";
    req.done = cfw_test_h2cl_done;
    req.user = &result;

    CFW_H2CL_ASSERT_EQ(cfw_http2_client_perform(client, &req), CFW_OK);
    {
        int spins = 0;
        while (spins++ < 2000 &&
               atomic_load_explicit(&result.done,
                                    memory_order_acquire) == 0) {
            cfw_test_h2cl_client_step(client);
        }
    }
    CFW_H2CL_ASSERT_TRUE(
        atomic_load_explicit(&result.done, memory_order_acquire) != 0);
    CFW_H2CL_ASSERT_TRUE(result.status == CFW_ERROR_IO ||
                         result.status == CFW_ERROR_UNAVAILABLE ||
                         result.status == CFW_ERROR_TIMEOUT);
    rc = 0;

cleanup:
    cfw_http2_client_destroy(client);
    return rc;
}

/* Server GOAWAYs after the first response; the next request opens a
 * fresh connection and still completes. */
static int test_h2cl_goaway_reconnect(void)
{
    cfw_test_h2cl_server_t srv;
    cfw_http2_client_t *client = NULL;
    cfw_addr_t addr;
    cfw_http2_client_request_t req1;
    cfw_http2_client_request_t req2;
    cfw_test_h2cl_result_t r1;
    cfw_test_h2cl_result_t r2;
    int rc = 1;

    CFW_H2CL_ASSERT_EQ(cfw_test_h2cl_listen(&srv), 0);
    srv.mode = 2; /* respond to first request, GOAWAY on second */
    CFW_H2CL_ASSERT_EQ(cfw_http2_client_create(&client, NULL), CFW_OK);
    CFW_H2CL_ASSERT_EQ(cfw_test_h2cl_addr(srv.port, &addr), CFW_OK);

    memset(&r1, 0, sizeof(r1));
    atomic_init(&r1.done, 0);
    memset(&req1, 0, sizeof(req1));
    req1.remote = &addr;
    req1.host = "example.test";
    req1.method = CFW_HTTP_METHOD_GET;
    req1.target = "/first";
    req1.done = cfw_test_h2cl_done;
    req1.user = &r1;
    CFW_H2CL_ASSERT_EQ(cfw_http2_client_perform(client, &req1), CFW_OK);
    CFW_H2CL_ASSERT_EQ(
        cfw_test_h2cl_drive(client, &srv, &r1.done, 2000), 0);
    CFW_H2CL_ASSERT_EQ(r1.status, CFW_OK);

    /* Let the GOAWAY/close propagate, then issue a second request —
     * it must land on a new connection (mode==2 GOAWAYs again, so
     * the server responds only to the FIRST request per conn; the
     * second conn's first request also gets a response). */
    {
        int spins;
        for (spins = 0; spins < 200; spins++) {
            cfw_test_h2cl_server_pump(&srv);
            cfw_test_h2cl_client_step(client);
        }
    }

    memset(&r2, 0, sizeof(r2));
    atomic_init(&r2.done, 0);
    memset(&req2, 0, sizeof(req2));
    req2.remote = &addr;
    req2.host = "example.test";
    req2.method = CFW_HTTP_METHOD_GET;
    req2.target = "/second";
    req2.done = cfw_test_h2cl_done;
    req2.user = &r2;
    CFW_H2CL_ASSERT_EQ(cfw_http2_client_perform(client, &req2), CFW_OK);

    /* Drive until r2 completes; the server responds to the first
     * request on each new conn, then GOAWAYs — but req2 IS the first
     * request on conn2, so it gets a response. */
    {
        int spins = 0;
        int done = 0;
        while (spins++ < 4000 && !done) {
            cfw_test_h2cl_server_pump(&srv);
            cfw_test_h2cl_client_step(client);
            done = atomic_load_explicit(&r2.done,
                                        memory_order_acquire) != 0;
        }
        CFW_H2CL_ASSERT_TRUE(done);
    }
    CFW_H2CL_ASSERT_EQ(r2.status, CFW_OK);
    /* At least two TCP connections were accepted. */
    CFW_H2CL_ASSERT_TRUE(srv.accepts >= 2);
    rc = 0;

cleanup:
    cfw_http2_client_destroy(client);
    cfw_test_h2cl_server_stop(&srv);
    return rc;
}

const cfw_test_case cfw_test_h2_client_async_cases[] = {
    {"h2cl_perform_validation", test_h2cl_perform_validation},
    {"h2cl_get_roundtrip", test_h2cl_get_roundtrip},
    {"h2cl_header_names_lowercased",
     test_h2cl_header_names_lowercased},
    {"h2cl_absolute_form_target", test_h2cl_absolute_form_target},
    {"h2cl_post_buffered_body", test_h2cl_post_buffered_body},
    {"h2cl_body_source", test_h2cl_body_source},
    {"h2cl_body_sink", test_h2cl_body_sink},
    {"h2cl_multiplex", test_h2cl_multiplex},
    {"h2cl_pending_serial", test_h2cl_pending_serial},
    {"h2cl_head_sink", test_h2cl_head_sink},
    {"h2cl_response_trailers", test_h2cl_response_trailers},
    {"h2cl_timeout", test_h2cl_timeout},
    {"h2cl_connect_refused", test_h2cl_connect_refused},
    {"h2cl_goaway_reconnect", test_h2cl_goaway_reconnect},
    {NULL, NULL},
};
