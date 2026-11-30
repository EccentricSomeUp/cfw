/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#include <cfw/cfw.h>

#include "test_harness.h"
#include "test_loopback.h"

#include <stdlib.h>
#include <string.h>

/* Local assert variants that jump to `cleanup` instead of returning,
 * so the server thread and client are always released. rc must be 1
 * on entry to cleanup for a failure. */
#define CFW_HA_ASSERT(cond)                                                     \
    do {                                                                        \
        if (!(cond)) {                                                         \
            fprintf(stderr,                                                     \
                    "  assertion failed: %s:%d: %s\n", __FILE__, __LINE__,    \
                    #cond);                                                    \
            goto cleanup;                                                      \
        }                                                                       \
    } while (0)

#define CFW_HA_ASSERT_EQ(actual, expected)                                      \
    do {                                                                        \
        long long a_ = (long long)(actual);                                     \
        long long e_ = (long long)(expected);                                   \
        if (a_ != e_) {                                                         \
            fprintf(stderr,                                                     \
                    "  assertion failed: %s:%d: %s == %s (%lld != %lld)\n",   \
                    __FILE__, __LINE__, #actual, #expected, a_, e_);            \
            goto cleanup;                                                      \
        }                                                                       \
    } while (0)

/* Scripted HTTP/1.1 test server: accepts connections, reads one
 * request (head + Content-Length body), then writes the next canned
 * response from `responses` and closes. `hold` accepts but never
 * responds, for deadline tests. */

typedef struct {
    cfw_fd_t listener;
    cfw_atomic_int done;
    const char *responses[8];
    size_t response_count;
    cfw_atomic_int response_idx;
    int hold;
    /* Keep-alive mode: serve multiple requests per accepted conn and
     * count connections separately from requests. close_after_response
     * shuts each conn after one response even when the client asked
     * for keep-alive (simulates an idle-timeout close for stale-pool
     * tests). */
    int keep_alive;
    int close_after_response;
    cfw_atomic_int conn_count;
    cfw_atomic_int request_count;
    cfw_thread_t workers[16];
    int worker_count;
    /* Last request received (sequential mode only), NUL-terminated
     * within capture[]. */
    char capture[16384];
    size_t capture_len;
    uint16_t port;
} cfw_test_httpd_t;

static int cfw_test_httpd_write_all(cfw_fd_t *conn, const char *data,
                                    size_t len)
{
    size_t off = 0;

    while (off < len) {
        size_t sent = 0;
        cfw_status_t st =
            cfw_net_send(conn, data + off, len - off, &sent);
        if (st == CFW_ERROR_WOULDBLOCK) {
            cfw_test_sleep_us(1000);
            continue;
        }
        if (st != CFW_OK || sent == 0) {
            return -1;
        }
        off += sent;
    }
    return 0;
}

/* Finds "content-length:" (case-insensitive) in [buf, buf+len) and
 * returns the parsed value, or (size_t)-1 when absent. */
static size_t cfw_test_httpd_content_length(const char *buf, size_t len)
{
    static const char needle[] = "content-length:";
    size_t i;

    for (i = 0; i + sizeof(needle) - 1 <= len; i++) {
        size_t j;
        int match = 1;
        for (j = 0; j < sizeof(needle) - 1; j++) {
            char c = buf[i + j];
            if (c >= 'A' && c <= 'Z') {
                c = (char)(c - 'A' + 'a');
            }
            if (c != needle[j]) {
                match = 0;
                break;
            }
        }
        if (match) {
            size_t k = i + sizeof(needle) - 1;
            size_t value = 0;
            int any = 0;
            while (k < len && buf[k] == ' ') {
                k++;
            }
            while (k < len && buf[k] >= '0' && buf[k] <= '9') {
                value = value * 10 + (size_t)(buf[k] - '0');
                any = 1;
                k++;
            }
            if (any) {
                return value;
            }
        }
    }
    return (size_t)-1;
}

/* Serves requests on one accepted conn until the peer closes, the
 * response script is exhausted, keep-alive mode ends, or `done`.
 * Returns 1 when the caller should exit its thread (hold mode). */
static int cfw_test_httpd_serve_conn(cfw_test_httpd_t *h, cfw_fd_t *conn)
{
    for (;;) {
        char buf[16384];
        size_t len = 0;
        size_t need = (size_t)-1;
        int head_done = 0;
        int req_keep_alive = 0;
        int serve_next;

        /* Read one request: head terminator plus any Content-Length
         * body bytes. */
        while (atomic_load_explicit(&h->done, memory_order_acquire) ==
               0) {
            size_t got = 0;
            cfw_status_t st = cfw_net_recv(
                conn, buf + len,
                sizeof(buf) - len > 0 ? sizeof(buf) - len : 0, &got);
            if (st == CFW_ERROR_WOULDBLOCK) {
                cfw_test_sleep_us(1000);
                continue;
            }
            if (st != CFW_OK || got == 0) {
                break;
            }
            len += got;
            if (!head_done) {
                const char *end =
                    cfw_test_memmem(buf, len, "\r\n\r\n", 4);
                if (end != NULL) {
                    size_t head_len = (size_t)(end - buf) + 4;
                    size_t cl =
                        cfw_test_httpd_content_length(buf, head_len);
                    need = head_len + (cl == (size_t)-1 ? 0 : cl);
                    head_done = 1;
                }
            }
            if (head_done && len >= need) {
                break;
            }
            if (len >= sizeof(buf)) {
                break;
            }
        }

        if (len > 0) {
            if (!h->keep_alive) {
                /* Sequential mode: safe to publish the capture. */
                size_t keep = len < sizeof(h->capture) - 1
                                  ? len
                                  : sizeof(h->capture) - 1;
                memcpy(h->capture, buf, keep);
                h->capture[keep] = '\0';
                h->capture_len = keep;
            }
            (void)atomic_fetch_add_explicit(&h->request_count, 1,
                                            memory_order_relaxed);
            req_keep_alive =
                cfw_test_memmem(buf, len, "connection: keep-alive",
                                22) != NULL;
        }

        if (h->hold) {
            while (atomic_load_explicit(&h->done,
                                        memory_order_acquire) == 0) {
                cfw_test_sleep_us(5000);
            }
            return 1;
        }
        if (!head_done) {
            break;
        }
        {
            int idx = atomic_fetch_add_explicit(&h->response_idx, 1,
                                                memory_order_relaxed);
            if ((size_t)idx >= h->response_count) {
                break;
            }
            (void)cfw_test_httpd_write_all(
                conn, h->responses[idx], strlen(h->responses[idx]));
        }
        serve_next = h->keep_alive && req_keep_alive &&
                     !h->close_after_response;
        if (!serve_next) {
            break;
        }
    }
    return 0;
}

typedef struct {
    cfw_test_httpd_t *h;
    cfw_fd_t conn;
} cfw_test_httpd_arg_t;

/* Per-connection worker for keep-alive mode: lets the listener keep
 * accepting while pooled conns stay open. */
static int cfw_test_httpd_worker(void *arg)
{
    cfw_test_httpd_arg_t *a = (cfw_test_httpd_arg_t *)arg;
    cfw_fd_t conn = a->conn;
    cfw_test_httpd_t *h = a->h;

    cfw_fd_init(&a->conn);
    free(a);
    (void)cfw_test_httpd_serve_conn(h, &conn);
    cfw_fd_close(&conn);
    return 0;
}

static int cfw_test_httpd_run(void *arg)
{
    cfw_test_httpd_t *h = (cfw_test_httpd_t *)arg;

    for (;;) {
        cfw_fd_t conn;
        cfw_addr_t peer;
        cfw_status_t st;

        cfw_fd_init(&conn);
        st = cfw_net_accept(&h->listener, &peer, &conn);
        if (st == CFW_ERROR_WOULDBLOCK || st != CFW_OK) {
            if (atomic_load_explicit(&h->done, memory_order_acquire) !=
                0) {
                return 0;
            }
            cfw_test_sleep_us(1000);
            continue;
        }
        (void)atomic_fetch_add_explicit(&h->conn_count, 1,
                                        memory_order_relaxed);

        if (h->keep_alive && h->worker_count < 16) {
            cfw_test_httpd_arg_t *a =
                (cfw_test_httpd_arg_t *)malloc(sizeof(*a));
            if (a != NULL) {
                a->h = h;
                a->conn = conn;
                cfw_fd_init(&conn);
                if (cfw_thread_create(
                        &h->workers[h->worker_count],
                        cfw_test_httpd_worker, a) == CFW_OK) {
                    h->worker_count++;
                    continue;
                }
                cfw_fd_close(&a->conn);
                free(a);
            }
        }
        (void)cfw_test_httpd_serve_conn(h, &conn);
        cfw_fd_close(&conn);
    }
}


static cfw_status_t cfw_test_httpd_start(cfw_test_httpd_t *h)
{
    cfw_addr_t addr;
    cfw_addr_t local;
    cfw_status_t st;

    cfw_fd_init(&h->listener);
    atomic_init(&h->done, 0);
    atomic_init(&h->response_idx, 0);
    atomic_init(&h->conn_count, 0);
    atomic_init(&h->request_count, 0);
    h->worker_count = 0;
    /* Script fields (responses, response_count, hold, capture) are
     * configured by the caller before start and left untouched. */

    st = cfw_addr_any(0, 0, &addr);
    if (st != CFW_OK) {
        return st;
    }
    st = cfw_addr_resolve(&addr, "127.0.0.1", 0, CFW_ADDR_FAMILY_IPV4);
    if (st != CFW_OK) {
        return st;
    }
    st = cfw_net_socket(AF_INET, SOCK_STREAM, 0, &h->listener);
    if (st != CFW_OK) {
        return st;
    }
    st = cfw_net_bind(&h->listener, &addr);
    if (st != CFW_OK) {
        return st;
    }
    st = cfw_net_listen(&h->listener, 8);
    if (st != CFW_OK) {
        return st;
    }
    st = cfw_net_local_addr(&h->listener, &local);
    if (st != CFW_OK) {
        return st;
    }
    return cfw_addr_port(&local, &h->port);
}

static void cfw_test_httpd_stop(cfw_test_httpd_t *h, cfw_thread_t *thread)
{
    int code = 0;
    int i;

    atomic_store_explicit(&h->done, 1, memory_order_release);
    if (thread != NULL) {
        (void)cfw_thread_join(thread, &code);
    }
    for (i = 0; i < h->worker_count; i++) {
        (void)cfw_thread_join(&h->workers[i], &code);
    }
    cfw_fd_close(&h->listener);
}

/* Drives the client until `flag` is set or ~10 s elapse. Returns 0 on
 * success (flag observed), 1 on timeout. */
static int cfw_test_drive(cfw_http_async_client_t *client,
                          cfw_atomic_int *flag)
{
    int spins;

    for (spins = 0; spins < 200; spins++) {
        if (atomic_load_explicit(flag, memory_order_acquire) != 0) {
            return 0;
        }
        if (cfw_http_async_step(client, NULL) != CFW_OK) {
            return 1;
        }
    }
    return atomic_load_explicit(flag, memory_order_acquire) != 0 ? 0 : 1;
}

typedef struct {
    cfw_atomic_int done;
    cfw_status_t status;
    uint32_t status_code;
    char body[8192];
    size_t body_len;
    uint64_t body_bytes;
    int calls;
} cfw_test_result_t;

static void cfw_test_done(void *user, const cfw_http_async_result_t *result)
{
    cfw_test_result_t *r = (cfw_test_result_t *)user;

    r->calls++;
    r->status = result->status;
    if (result->status == CFW_OK) {
        r->status_code = result->head.status_code;
        r->body_bytes = result->body_bytes;
        if (result->body.data != NULL && result->body.size > 0) {
            size_t keep = result->body.size < sizeof(r->body) - 1
                              ? result->body.size
                              : sizeof(r->body) - 1;
            memcpy(r->body, result->body.data, keep);
            r->body[keep] = '\0';
            r->body_len = keep;
        }
    }
    atomic_store_explicit(&r->done, 1, memory_order_release);
}

static cfw_status_t cfw_test_sink(void *user, const void *data,
                                  size_t size)
{
    cfw_test_result_t *r = (cfw_test_result_t *)user;
    size_t keep;

    if (r->body_len + size >= sizeof(r->body)) {
        return CFW_ERROR_OVERFLOW;
    }
    keep = size;
    memcpy(r->body + r->body_len, data, keep);
    r->body_len += keep;
    r->body[r->body_len] = '\0';
    return CFW_OK;
}

static cfw_status_t cfw_test_client_addr(uint16_t port, cfw_addr_t *addr)
{
    return cfw_addr_from_str(addr, "127.0.0.1", port);
}

static cfw_status_t cfw_test_make_client(cfw_http_async_client_t **out,
                                         size_t max_conn,
                                         size_t max_pending)
{
    cfw_http_async_options_t opts;

    memset(&opts, 0, sizeof(opts));
    opts.max_connections = max_conn;
    opts.max_pending = max_pending;
    return cfw_http_async_client_create(out, &opts);
}

static cfw_status_t cfw_test_make_client_ka(cfw_http_async_client_t **out,
                                            int keep_alive)
{
    cfw_http_async_options_t opts;

    memset(&opts, 0, sizeof(opts));
    opts.max_connections = 4;
    opts.max_pending = 16;
    opts.keep_alive = keep_alive;
    return cfw_http_async_client_create(out, &opts);
}

static int cfw_test_http_async_get_200(void)
{
    cfw_test_httpd_t httpd;
    cfw_thread_t thread;
    cfw_http_async_client_t *client = NULL;
    cfw_addr_t addr;
    cfw_http_async_request_t req;
    cfw_test_result_t result;
    int rc = 1;

    memset(&httpd, 0, sizeof(httpd));
    httpd.responses[0] =
        "HTTP/1.1 200 OK\r\n"
        "Content-Length: 5\r\n"
        "Content-Type: text/plain\r\n"
        "Connection: close\r\n"
        "\r\n"
        "hello";
    httpd.response_count = 1;
    CFW_HA_ASSERT(cfw_test_httpd_start(&httpd) == CFW_OK);
    CFW_HA_ASSERT(cfw_thread_create(&thread, cfw_test_httpd_run,
                                      &httpd) == CFW_OK);

    CFW_HA_ASSERT(cfw_test_client_addr(httpd.port, &addr) == CFW_OK);
    CFW_HA_ASSERT(cfw_test_make_client(&client, 4, 16) == CFW_OK);

    memset(&result, 0, sizeof(result));
    atomic_init(&result.done, 0);
    memset(&req, 0, sizeof(req));
    req.remote = &addr;
    req.host = "example.test";
    req.method = CFW_HTTP_METHOD_GET;
    req.target = "/index.html";
    req.done = cfw_test_done;
    req.user = &result;

    CFW_HA_ASSERT(cfw_http_async_perform(client, &req) == CFW_OK);
    CFW_HA_ASSERT(cfw_test_drive(client, &result.done) == 0);

    CFW_HA_ASSERT(result.calls == 1);
    CFW_HA_ASSERT(result.status == CFW_OK);
    CFW_HA_ASSERT_EQ(result.status_code, 200);
    CFW_HA_ASSERT_EQ(result.body_bytes, 5);
    CFW_HA_ASSERT(strcmp(result.body, "hello") == 0);
    /* Generated Host header carried the authority name. */
    CFW_HA_ASSERT(strstr(httpd.capture, "host: example.test:") !=
                    NULL);
    CFW_HA_ASSERT(strstr(httpd.capture, "GET /index.html") != NULL);
    CFW_HA_ASSERT(strstr(httpd.capture, "connection: close") !=
                    NULL);
    rc = 0;

cleanup:
    cfw_http_async_client_destroy(client);
    cfw_test_httpd_stop(&httpd, &thread);
    return rc;
}

static int cfw_test_http_async_post_body(void)
{
    cfw_test_httpd_t httpd;
    cfw_thread_t thread;
    cfw_http_async_client_t *client = NULL;
    cfw_addr_t addr;
    cfw_http_async_request_t req;
    cfw_test_result_t result;
    static const char payload[] = "ping-body";
    int rc = 1;

    memset(&httpd, 0, sizeof(httpd));
    httpd.responses[0] =
        "HTTP/1.1 201 Created\r\n"
        "Content-Length: 4\r\n"
        "Connection: close\r\n"
        "\r\n"
        "done";
    httpd.response_count = 1;
    CFW_HA_ASSERT(cfw_test_httpd_start(&httpd) == CFW_OK);
    CFW_HA_ASSERT(cfw_thread_create(&thread, cfw_test_httpd_run,
                                      &httpd) == CFW_OK);

    CFW_HA_ASSERT(cfw_test_client_addr(httpd.port, &addr) == CFW_OK);
    CFW_HA_ASSERT(cfw_test_make_client(&client, 4, 16) == CFW_OK);

    memset(&result, 0, sizeof(result));
    atomic_init(&result.done, 0);
    memset(&req, 0, sizeof(req));
    req.remote = &addr;
    req.method = CFW_HTTP_METHOD_POST;
    req.target = "/submit";
    req.body = payload;
    req.body_size = sizeof(payload) - 1;
    req.done = cfw_test_done;
    req.user = &result;

    CFW_HA_ASSERT(cfw_http_async_perform(client, &req) == CFW_OK);
    CFW_HA_ASSERT(cfw_test_drive(client, &result.done) == 0);

    CFW_HA_ASSERT(result.status == CFW_OK);
    CFW_HA_ASSERT_EQ(result.status_code, 201);
    CFW_HA_ASSERT(strcmp(result.body, "done") == 0);
    /* Server observed method, target, generated Content-Length, and
     * the verbatim body. */
    CFW_HA_ASSERT(strstr(httpd.capture, "POST /submit") != NULL);
    CFW_HA_ASSERT(strstr(httpd.capture, "content-length: 9") !=
                    NULL);
    CFW_HA_ASSERT(strstr(httpd.capture, payload) != NULL);
    rc = 0;

cleanup:
    cfw_http_async_client_destroy(client);
    cfw_test_httpd_stop(&httpd, &thread);
    return rc;
}

static int cfw_test_http_async_chunked(void)
{
    cfw_test_httpd_t httpd;
    cfw_thread_t thread;
    cfw_http_async_client_t *client = NULL;
    cfw_addr_t addr;
    cfw_http_async_request_t req;
    cfw_test_result_t result;
    int rc = 1;

    memset(&httpd, 0, sizeof(httpd));
    httpd.responses[0] =
        "HTTP/1.1 200 OK\r\n"
        "Transfer-Encoding: chunked\r\n"
        "Connection: close\r\n"
        "\r\n"
        "5\r\nhello\r\n"
        "6\r\n world\r\n"
        "0\r\n\r\n";
    httpd.response_count = 1;
    CFW_HA_ASSERT(cfw_test_httpd_start(&httpd) == CFW_OK);
    CFW_HA_ASSERT(cfw_thread_create(&thread, cfw_test_httpd_run,
                                      &httpd) == CFW_OK);

    CFW_HA_ASSERT(cfw_test_client_addr(httpd.port, &addr) == CFW_OK);
    CFW_HA_ASSERT(cfw_test_make_client(&client, 4, 16) == CFW_OK);

    memset(&result, 0, sizeof(result));
    atomic_init(&result.done, 0);
    memset(&req, 0, sizeof(req));
    req.remote = &addr;
    req.method = CFW_HTTP_METHOD_GET;
    req.target = "/stream";
    req.done = cfw_test_done;
    req.user = &result;

    CFW_HA_ASSERT(cfw_http_async_perform(client, &req) == CFW_OK);
    CFW_HA_ASSERT(cfw_test_drive(client, &result.done) == 0);

    CFW_HA_ASSERT(result.status == CFW_OK);
    CFW_HA_ASSERT_EQ(result.status_code, 200);
    CFW_HA_ASSERT_EQ(result.body_bytes, 11);
    CFW_HA_ASSERT(strcmp(result.body, "hello world") == 0);
    rc = 0;

cleanup:
    cfw_http_async_client_destroy(client);
    cfw_test_httpd_stop(&httpd, &thread);
    return rc;
}

static int cfw_test_http_async_sink(void)
{
    cfw_test_httpd_t httpd;
    cfw_thread_t thread;
    cfw_http_async_client_t *client = NULL;
    cfw_addr_t addr;
    cfw_http_async_request_t req;
    cfw_test_result_t result;
    int rc = 1;

    memset(&httpd, 0, sizeof(httpd));
    httpd.responses[0] =
        "HTTP/1.1 200 OK\r\n"
        "Transfer-Encoding: chunked\r\n"
        "Connection: close\r\n"
        "\r\n"
        "5\r\nhello\r\n"
        "6\r\n world\r\n"
        "0\r\n\r\n";
    httpd.response_count = 1;
    CFW_HA_ASSERT(cfw_test_httpd_start(&httpd) == CFW_OK);
    CFW_HA_ASSERT(cfw_thread_create(&thread, cfw_test_httpd_run,
                                      &httpd) == CFW_OK);

    CFW_HA_ASSERT(cfw_test_client_addr(httpd.port, &addr) == CFW_OK);
    CFW_HA_ASSERT(cfw_test_make_client(&client, 4, 16) == CFW_OK);

    memset(&result, 0, sizeof(result));
    atomic_init(&result.done, 0);
    memset(&req, 0, sizeof(req));
    req.remote = &addr;
    req.method = CFW_HTTP_METHOD_GET;
    req.target = "/sink";
    req.body_sink = cfw_test_sink;
    req.body_sink_user = &result;
    req.done = cfw_test_done;
    req.user = &result;

    CFW_HA_ASSERT(cfw_http_async_perform(client, &req) == CFW_OK);
    CFW_HA_ASSERT(cfw_test_drive(client, &result.done) == 0);

    CFW_HA_ASSERT(result.status == CFW_OK);
    CFW_HA_ASSERT_EQ(result.body_bytes, 11);
    /* Sink received the decoded stream; result.body stays empty. */
    CFW_HA_ASSERT(strcmp(result.body, "hello world") == 0);
    rc = 0;

cleanup:
    cfw_http_async_client_destroy(client);
    cfw_test_httpd_stop(&httpd, &thread);
    return rc;
}

static int cfw_test_http_async_timeout(void)
{
    cfw_test_httpd_t httpd;
    cfw_thread_t thread;
    cfw_http_async_client_t *client = NULL;
    cfw_addr_t addr;
    cfw_http_async_request_t req;
    cfw_test_result_t result;
    cfw_duration_t timeout;
    int rc = 1;

    memset(&httpd, 0, sizeof(httpd));
    httpd.hold = 1;
    CFW_HA_ASSERT(cfw_test_httpd_start(&httpd) == CFW_OK);
    CFW_HA_ASSERT(cfw_thread_create(&thread, cfw_test_httpd_run,
                                      &httpd) == CFW_OK);

    CFW_HA_ASSERT(cfw_test_client_addr(httpd.port, &addr) == CFW_OK);
    CFW_HA_ASSERT(cfw_test_make_client(&client, 4, 16) == CFW_OK);

    CFW_HA_ASSERT(cfw_duration_from_millis(200, &timeout) == CFW_OK);
    memset(&result, 0, sizeof(result));
    atomic_init(&result.done, 0);
    memset(&req, 0, sizeof(req));
    req.remote = &addr;
    req.method = CFW_HTTP_METHOD_GET;
    req.target = "/slow";
    req.timeout = timeout;
    req.done = cfw_test_done;
    req.user = &result;

    CFW_HA_ASSERT(cfw_http_async_perform(client, &req) == CFW_OK);
    CFW_HA_ASSERT(cfw_test_drive(client, &result.done) == 0);

    CFW_HA_ASSERT(result.calls == 1);
    CFW_HA_ASSERT_EQ(result.status, CFW_ERROR_TIMEOUT);
    rc = 0;

cleanup:
    cfw_http_async_client_destroy(client);
    cfw_test_httpd_stop(&httpd, &thread);
    return rc;
}

static int cfw_test_http_async_pending_overflow(void)
{
    cfw_test_httpd_t httpd;
    cfw_thread_t thread;
    cfw_http_async_client_t *client = NULL;
    cfw_addr_t addr;
    cfw_http_async_request_t req;
    cfw_test_result_t r1;
    cfw_test_result_t r2;
    int rc = 1;

    memset(&httpd, 0, sizeof(httpd));
    httpd.responses[0] =
        "HTTP/1.1 200 OK\r\n"
        "Content-Length: 2\r\n"
        "Connection: close\r\n"
        "\r\n"
        "ok";
    httpd.response_count = 1;
    CFW_HA_ASSERT(cfw_test_httpd_start(&httpd) == CFW_OK);
    CFW_HA_ASSERT(cfw_thread_create(&thread, cfw_test_httpd_run,
                                      &httpd) == CFW_OK);

    CFW_HA_ASSERT(cfw_test_client_addr(httpd.port, &addr) == CFW_OK);
    CFW_HA_ASSERT(cfw_test_make_client(&client, 1, 1) == CFW_OK);

    memset(&r1, 0, sizeof(r1));
    atomic_init(&r1.done, 0);
    memset(&r2, 0, sizeof(r2));
    atomic_init(&r2.done, 0);
    memset(&req, 0, sizeof(req));
    req.remote = &addr;
    req.method = CFW_HTTP_METHOD_GET;
    req.target = "/one";
    req.done = cfw_test_done;

    req.user = &r1;
    CFW_HA_ASSERT(cfw_http_async_perform(client, &req) == CFW_OK);
    /* Pending queue depth is 1 and no step has run: the second
     * perform must be rejected. */
    req.user = &r2;
    req.target = "/two";
    CFW_HA_ASSERT_EQ(cfw_http_async_perform(client, &req),
                       CFW_ERROR_OVERFLOW);

    CFW_HA_ASSERT(cfw_test_drive(client, &r1.done) == 0);
    CFW_HA_ASSERT(r1.status == CFW_OK);
    CFW_HA_ASSERT_EQ(r1.status_code, 200);
    CFW_HA_ASSERT(strcmp(r1.body, "ok") == 0);
    rc = 0;

cleanup:
    cfw_http_async_client_destroy(client);
    cfw_test_httpd_stop(&httpd, &thread);
    return rc;
}

static int cfw_test_http_async_rejects_managed_header(void)
{
    cfw_http_async_client_t *client = NULL;
    cfw_addr_t addr;
    cfw_http_async_request_t req;
    cfw_http_header_t hdr;
    cfw_strview_t name;
    cfw_strview_t value;
    int rc = 1;

    CFW_HA_ASSERT(cfw_addr_from_str(&addr, "127.0.0.1", 80) ==
                    CFW_OK);
    CFW_HA_ASSERT(cfw_test_make_client(&client, 4, 16) == CFW_OK);

    cfw_strview_from_cstr(&name, "Host");
    cfw_strview_from_cstr(&value, "evil.example");
    hdr.name = name;
    hdr.value = value;

    memset(&req, 0, sizeof(req));
    req.remote = &addr;
    req.method = CFW_HTTP_METHOD_GET;
    req.target = "/";
    req.headers = &hdr;
    req.header_count = 1;
    req.done = cfw_test_done;
    req.user = NULL;

    CFW_HA_ASSERT_EQ(cfw_http_async_perform(client, &req),
                       CFW_ERROR_INVALID_ARGUMENT);

    /* Missing required fields are rejected too. */
    memset(&req, 0, sizeof(req));
    req.method = CFW_HTTP_METHOD_GET;
    req.target = "/";
    req.done = cfw_test_done;
    CFW_HA_ASSERT_EQ(cfw_http_async_perform(client, &req),
                       CFW_ERROR_INVALID_ARGUMENT);

    rc = 0;

cleanup:
    cfw_http_async_client_destroy(client);
    return rc;
}

static const char cfw_test_resp_ka[] =
    "HTTP/1.1 200 OK\r\n"
    "Content-Length: 2\r\n"
    "\r\n"
    "ok";

static const char cfw_test_resp_close[] =
    "HTTP/1.1 200 OK\r\n"
    "Content-Length: 2\r\n"
    "Connection: close\r\n"
    "\r\n"
    "ok";

static void cfw_test_req_get(cfw_http_async_request_t *req,
                             cfw_addr_t *addr, const char *host,
                             const char *target, cfw_test_result_t *result)
{
    memset(req, 0, sizeof(*req));
    req->remote = addr;
    req->host = host;
    req->method = CFW_HTTP_METHOD_GET;
    req->target = target;
    req->done = cfw_test_done;
    req->user = result;
}

static int cfw_test_http_async_keepalive_reuse(void)
{
    cfw_test_httpd_t httpd;
    cfw_thread_t thread;
    cfw_http_async_client_t *client = NULL;
    cfw_addr_t addr;
    cfw_http_async_request_t req;
    cfw_test_result_t r1;
    cfw_test_result_t r2;
    int rc = 1;

    memset(&httpd, 0, sizeof(httpd));
    httpd.keep_alive = 1;
    httpd.responses[0] = cfw_test_resp_ka;
    httpd.responses[1] = cfw_test_resp_ka;
    httpd.response_count = 2;
    CFW_HA_ASSERT(cfw_test_httpd_start(&httpd) == CFW_OK);
    CFW_HA_ASSERT(cfw_thread_create(&thread, cfw_test_httpd_run,
                                    &httpd) == CFW_OK);

    CFW_HA_ASSERT(cfw_test_client_addr(httpd.port, &addr) == CFW_OK);
    CFW_HA_ASSERT(cfw_test_make_client_ka(&client, 1) == CFW_OK);

    memset(&r1, 0, sizeof(r1));
    atomic_init(&r1.done, 0);
    cfw_test_req_get(&req, &addr, "example.test", "/a", &r1);
    CFW_HA_ASSERT(cfw_http_async_perform(client, &req) == CFW_OK);
    CFW_HA_ASSERT(cfw_test_drive(client, &r1.done) == 0);
    CFW_HA_ASSERT(r1.status == CFW_OK);

    memset(&r2, 0, sizeof(r2));
    atomic_init(&r2.done, 0);
    cfw_test_req_get(&req, &addr, "example.test", "/b", &r2);
    CFW_HA_ASSERT(cfw_http_async_perform(client, &req) == CFW_OK);
    CFW_HA_ASSERT(cfw_test_drive(client, &r2.done) == 0);
    CFW_HA_ASSERT(r2.status == CFW_OK);
    CFW_HA_ASSERT(strcmp(r2.body, "ok") == 0);

    /* Both requests rode a single connection. */
    CFW_HA_ASSERT_EQ(atomic_load_explicit(&httpd.conn_count,
                                          memory_order_acquire),
                     1);
    CFW_HA_ASSERT_EQ(atomic_load_explicit(&httpd.request_count,
                                          memory_order_acquire),
                     2);
    rc = 0;

cleanup:
    cfw_http_async_client_destroy(client);
    cfw_test_httpd_stop(&httpd, &thread);
    return rc;
}

static int cfw_test_http_async_keepalive_close_not_pooled(void)
{
    cfw_test_httpd_t httpd;
    cfw_thread_t thread;
    cfw_http_async_client_t *client = NULL;
    cfw_addr_t addr;
    cfw_http_async_request_t req;
    cfw_test_result_t r1;
    cfw_test_result_t r2;
    int rc = 1;

    memset(&httpd, 0, sizeof(httpd));
    httpd.keep_alive = 1;
    httpd.responses[0] = cfw_test_resp_close;
    httpd.responses[1] = cfw_test_resp_close;
    httpd.response_count = 2;
    CFW_HA_ASSERT(cfw_test_httpd_start(&httpd) == CFW_OK);
    CFW_HA_ASSERT(cfw_thread_create(&thread, cfw_test_httpd_run,
                                    &httpd) == CFW_OK);

    CFW_HA_ASSERT(cfw_test_client_addr(httpd.port, &addr) == CFW_OK);
    CFW_HA_ASSERT(cfw_test_make_client_ka(&client, 1) == CFW_OK);

    memset(&r1, 0, sizeof(r1));
    atomic_init(&r1.done, 0);
    cfw_test_req_get(&req, &addr, "example.test", "/a", &r1);
    CFW_HA_ASSERT(cfw_http_async_perform(client, &req) == CFW_OK);
    CFW_HA_ASSERT(cfw_test_drive(client, &r1.done) == 0);

    memset(&r2, 0, sizeof(r2));
    atomic_init(&r2.done, 0);
    cfw_test_req_get(&req, &addr, "example.test", "/b", &r2);
    CFW_HA_ASSERT(cfw_http_async_perform(client, &req) == CFW_OK);
    CFW_HA_ASSERT(cfw_test_drive(client, &r2.done) == 0);
    CFW_HA_ASSERT(r2.status == CFW_OK);

    /* Connection: close in the response forced a second socket. */
    CFW_HA_ASSERT_EQ(atomic_load_explicit(&httpd.conn_count, memory_order_acquire), 2);
    CFW_HA_ASSERT_EQ(atomic_load_explicit(&httpd.request_count, memory_order_acquire), 2);
    rc = 0;

cleanup:
    cfw_http_async_client_destroy(client);
    cfw_test_httpd_stop(&httpd, &thread);
    return rc;
}

static int cfw_test_http_async_keepalive_stale_retry(void)
{
    cfw_test_httpd_t httpd;
    cfw_thread_t thread;
    cfw_http_async_client_t *client = NULL;
    cfw_addr_t addr;
    cfw_http_async_request_t req;
    cfw_test_result_t r1;
    cfw_test_result_t r2;
    int rc = 1;

    memset(&httpd, 0, sizeof(httpd));
    httpd.keep_alive = 1;
    /* Responses look keep-alive-able so the client pools the conn,
     * but the server closes it anyway — the classic idle-timeout
     * race the stale retry exists for. */
    httpd.close_after_response = 1;
    httpd.responses[0] = cfw_test_resp_ka;
    httpd.responses[1] = cfw_test_resp_ka;
    httpd.response_count = 2;
    CFW_HA_ASSERT(cfw_test_httpd_start(&httpd) == CFW_OK);
    CFW_HA_ASSERT(cfw_thread_create(&thread, cfw_test_httpd_run,
                                    &httpd) == CFW_OK);

    CFW_HA_ASSERT(cfw_test_client_addr(httpd.port, &addr) == CFW_OK);
    CFW_HA_ASSERT(cfw_test_make_client_ka(&client, 1) == CFW_OK);

    memset(&r1, 0, sizeof(r1));
    atomic_init(&r1.done, 0);
    cfw_test_req_get(&req, &addr, "example.test", "/a", &r1);
    CFW_HA_ASSERT(cfw_http_async_perform(client, &req) == CFW_OK);
    CFW_HA_ASSERT(cfw_test_drive(client, &r1.done) == 0);
    CFW_HA_ASSERT(r1.status == CFW_OK);

    /* Give the server's FIN a moment to arrive, then reuse the
     * pooled (now dead) connection: the client must transparently
     * reconnect and still deliver the response. */
    cfw_test_sleep_us(50000);

    memset(&r2, 0, sizeof(r2));
    atomic_init(&r2.done, 0);
    cfw_test_req_get(&req, &addr, "example.test", "/b", &r2);
    CFW_HA_ASSERT(cfw_http_async_perform(client, &req) == CFW_OK);
    CFW_HA_ASSERT(cfw_test_drive(client, &r2.done) == 0);
    CFW_HA_ASSERT(r2.status == CFW_OK);
    CFW_HA_ASSERT_EQ(r2.status_code, 200);
    CFW_HA_ASSERT(strcmp(r2.body, "ok") == 0);

    CFW_HA_ASSERT_EQ(atomic_load_explicit(&httpd.conn_count, memory_order_acquire), 2);
    CFW_HA_ASSERT_EQ(atomic_load_explicit(&httpd.request_count, memory_order_acquire), 2);
    rc = 0;

cleanup:
    cfw_http_async_client_destroy(client);
    cfw_test_httpd_stop(&httpd, &thread);
    return rc;
}

static int cfw_test_http_async_keepalive_key_isolation(void)
{
    cfw_test_httpd_t httpd;
    cfw_thread_t thread;
    cfw_http_async_client_t *client = NULL;
    cfw_addr_t addr;
    cfw_http_async_request_t req;
    cfw_test_result_t r1;
    cfw_test_result_t r2;
    int rc = 1;

    memset(&httpd, 0, sizeof(httpd));
    httpd.keep_alive = 1;
    httpd.responses[0] = cfw_test_resp_ka;
    httpd.responses[1] = cfw_test_resp_ka;
    httpd.response_count = 2;
    CFW_HA_ASSERT(cfw_test_httpd_start(&httpd) == CFW_OK);
    CFW_HA_ASSERT(cfw_thread_create(&thread, cfw_test_httpd_run,
                                    &httpd) == CFW_OK);

    CFW_HA_ASSERT(cfw_test_client_addr(httpd.port, &addr) == CFW_OK);
    CFW_HA_ASSERT(cfw_test_make_client_ka(&client, 1) == CFW_OK);

    memset(&r1, 0, sizeof(r1));
    atomic_init(&r1.done, 0);
    cfw_test_req_get(&req, &addr, "a.test", "/a", &r1);
    CFW_HA_ASSERT(cfw_http_async_perform(client, &req) == CFW_OK);
    CFW_HA_ASSERT(cfw_test_drive(client, &r1.done) == 0);

    memset(&r2, 0, sizeof(r2));
    atomic_init(&r2.done, 0);
    cfw_test_req_get(&req, &addr, "b.test", "/b", &r2);
    CFW_HA_ASSERT(cfw_http_async_perform(client, &req) == CFW_OK);
    CFW_HA_ASSERT(cfw_test_drive(client, &r2.done) == 0);
    CFW_HA_ASSERT(r2.status == CFW_OK);

    /* Different Host keys must not share a pooled connection. */
    CFW_HA_ASSERT_EQ(atomic_load_explicit(&httpd.conn_count, memory_order_acquire), 2);
    CFW_HA_ASSERT_EQ(atomic_load_explicit(&httpd.request_count, memory_order_acquire), 2);
    rc = 0;

cleanup:
    cfw_http_async_client_destroy(client);
    cfw_test_httpd_stop(&httpd, &thread);
    return rc;
}

#if CFW_HAVE_TLS
static int cfw_test_http_async_tls_get(void);
#endif

const cfw_test_case cfw_test_http_async_cases[] = {
    {"http_async_get_200", cfw_test_http_async_get_200},
    {"http_async_post_body", cfw_test_http_async_post_body},
    {"http_async_chunked", cfw_test_http_async_chunked},
    {"http_async_sink", cfw_test_http_async_sink},
    {"http_async_timeout", cfw_test_http_async_timeout},
    {"http_async_pending_overflow", cfw_test_http_async_pending_overflow},
    {"http_async_rejects_managed_header",
     cfw_test_http_async_rejects_managed_header},
    {"http_async_keepalive_reuse", cfw_test_http_async_keepalive_reuse},
    {"http_async_keepalive_close_not_pooled",
     cfw_test_http_async_keepalive_close_not_pooled},
    {"http_async_keepalive_stale_retry",
     cfw_test_http_async_keepalive_stale_retry},
    {"http_async_keepalive_key_isolation",
     cfw_test_http_async_keepalive_key_isolation},
#if CFW_HAVE_TLS
    {"http_async_tls_get", cfw_test_http_async_tls_get},
#endif
    {NULL, NULL},
};

#if CFW_HAVE_TLS

/* TLS variant of the scripted server: accepts one TCP connection per
 * iteration, wraps it in a server-role TLS conn, performs the
 * handshake cooperatively (WOULDBLOCK + sleep, since the client is
 * driven on the test thread), reads one request, writes the canned
 * response, closes. */

typedef struct {
    cfw_fd_t listener;
    cfw_tls_ctx_t *tls_ctx;
    cfw_atomic_int done;
    const char *response;
    char capture[16384];
    size_t capture_len;
    int failed;
    uint16_t port;
} cfw_test_tls_httpd_t;

static int cfw_test_tls_read(cfw_tls_conn_t *conn, char *buf,
                             size_t size, size_t *got)
{
    int spins;

    for (spins = 0; spins < 200000; spins++) {
        cfw_status_t st = cfw_tls_read(conn, buf, size, got);
        if (st == CFW_OK) {
            return 0;
        }
        if (st != CFW_ERROR_WOULDBLOCK) {
            return -1;
        }
        cfw_test_sleep_us(500);
    }
    return -1;
}

static int cfw_test_tls_write(cfw_tls_conn_t *conn, const char *data,
                              size_t len)
{
    size_t off = 0;

    while (off < len) {
        size_t sent = 0;
        cfw_status_t st;
        int inner;

        for (inner = 0; inner < 200000; inner++) {
            st = cfw_tls_write(conn, data + off, len - off, &sent);
            if (st == CFW_OK) {
                break;
            }
            if (st != CFW_ERROR_WOULDBLOCK) {
                return -1;
            }
            cfw_test_sleep_us(500);
        }
        if (inner >= 200000 || st != CFW_OK || sent == 0) {
            return -1;
        }
        off += sent;
    }
    return 0;
}

static int cfw_test_tls_httpd_run(void *arg)
{
    cfw_test_tls_httpd_t *h = (cfw_test_tls_httpd_t *)arg;

    for (;;) {
        cfw_fd_t conn;
        cfw_addr_t peer;
        cfw_tls_conn_t *tls;
        intptr_t raw;
        cfw_status_t st;
        char buf[16384];
        size_t len = 0;
        size_t need = (size_t)-1;
        int head_done = 0;
        int hs_spins;

        cfw_fd_init(&conn);
        st = cfw_net_accept(&h->listener, &peer, &conn);
        if (st == CFW_ERROR_WOULDBLOCK || st != CFW_OK) {
            if (atomic_load_explicit(&h->done, memory_order_acquire) !=
                0) {
                return h->failed;
            }
            cfw_test_sleep_us(1000);
            continue;
        }

        raw = cfw_fd_release(&conn);
        tls = NULL;
        st = cfw_tls_conn_create(h->tls_ctx, raw, &tls);
        if (st != CFW_OK) {
            h->failed = 1;
            cfw_test_close_raw(raw);
            continue;
        }

        for (hs_spins = 0; hs_spins < 200000; hs_spins++) {
            st = cfw_tls_handshake(tls);
            if (st == CFW_OK) {
                break;
            }
            if (st != CFW_ERROR_WOULDBLOCK) {
                h->failed = 1;
                break;
            }
            cfw_test_sleep_us(500);
        }
        if (st != CFW_OK) {
            cfw_tls_conn_destroy(tls);
            cfw_test_close_raw(raw);
            continue;
        }

        /* Read one request (same framing as the cleartext server). */
        while (atomic_load_explicit(&h->done, memory_order_acquire) ==
               0) {
            size_t got = 0;
            if (cfw_test_tls_read(tls, buf + len,
                                  sizeof(buf) - len, &got) != 0 ||
                got == 0) {
                break;
            }
            len += got;
            if (!head_done) {
                const char *end =
                    cfw_test_memmem(buf, len, "\r\n\r\n", 4);
                if (end != NULL) {
                    size_t head_len = (size_t)(end - buf) + 4;
                    size_t cl =
                        cfw_test_httpd_content_length(buf, head_len);
                    need = head_len +
                           (cl == (size_t)-1 ? 0 : cl);
                    head_done = 1;
                }
            }
            if ((head_done && len >= need) || len >= sizeof(buf)) {
                break;
            }
        }

        if (len > 0) {
            size_t keep = len < sizeof(h->capture) - 1
                              ? len
                              : sizeof(h->capture) - 1;
            memcpy(h->capture, buf, keep);
            h->capture[keep] = '\0';
            h->capture_len = keep;
        }

        if (head_done && h->response != NULL) {
            (void)cfw_test_tls_write(tls, h->response,
                                     strlen(h->response));
        }
        cfw_tls_conn_destroy(tls);
        cfw_test_close_raw(raw);
    }
}

static void cfw_test_tls_path(char *out, size_t size, const char *name)
{
    snprintf(out, size, "%s/%s", CFW_TEST_TLS_DIR, name);
}

#endif /* CFW_HAVE_TLS */

#if CFW_HAVE_TLS

static int cfw_test_http_async_tls_get(void)
{
    cfw_test_tls_httpd_t httpd;
    cfw_thread_t thread;
    int thread_started = 0;
    cfw_tls_ctx_t *server_ctx = NULL;
    cfw_tls_ctx_t *client_ctx = NULL;
    cfw_http_async_client_t *client = NULL;
    cfw_addr_t addr;
    cfw_addr_t bind_addr;
    cfw_addr_t local;
    cfw_http_async_request_t req;
    cfw_test_result_t result;
    cfw_tls_ctx_options_t o;
    char certpath[512];
    char keypath[512];
    char capath[512];
    int rc = 1;

    memset(&httpd, 0, sizeof(httpd));
    atomic_init(&httpd.done, 0);
    httpd.response =
        "HTTP/1.1 200 OK\r\n"
        "Content-Length: 10\r\n"
        "Connection: close\r\n"
        "\r\n"
        "tls-secret";

    memset(&o, 0, sizeof(o));
    o.role = CFW_TLS_SERVER;
    cfw_test_tls_path(certpath, sizeof(certpath), "server.crt");
    cfw_test_tls_path(keypath, sizeof(keypath), "server.key");
    o.cert_file = certpath;
    o.key_file = keypath;
    CFW_HA_ASSERT(cfw_tls_ctx_create(&o, &server_ctx) == CFW_OK);
    httpd.tls_ctx = server_ctx;

    memset(&o, 0, sizeof(o));
    o.role = CFW_TLS_CLIENT;
    cfw_test_tls_path(capath, sizeof(capath), "ca.crt");
    o.ca_file = capath;
    o.verify_peer = 1;
    CFW_HA_ASSERT(cfw_tls_ctx_create(&o, &client_ctx) == CFW_OK);

    CFW_HA_ASSERT(cfw_addr_any(0, 0, &bind_addr) == CFW_OK);
    CFW_HA_ASSERT(cfw_addr_resolve(&bind_addr, "127.0.0.1", 0,
                                   CFW_ADDR_FAMILY_IPV4) == CFW_OK);
    CFW_HA_ASSERT(cfw_net_socket(AF_INET, SOCK_STREAM, 0,
                                 &httpd.listener) == CFW_OK);
    CFW_HA_ASSERT(cfw_net_bind(&httpd.listener, &bind_addr) == CFW_OK);
    CFW_HA_ASSERT(cfw_net_listen(&httpd.listener, 8) == CFW_OK);
    CFW_HA_ASSERT(cfw_net_local_addr(&httpd.listener, &local) == CFW_OK);
    CFW_HA_ASSERT(cfw_addr_port(&local, &httpd.port) == CFW_OK);
    CFW_HA_ASSERT(cfw_thread_create(&thread, cfw_test_tls_httpd_run,
                                    &httpd) == CFW_OK);
    thread_started = 1;

    CFW_HA_ASSERT(cfw_test_client_addr(httpd.port, &addr) == CFW_OK);
    CFW_HA_ASSERT(cfw_test_make_client(&client, 4, 16) == CFW_OK);

    memset(&result, 0, sizeof(result));
    atomic_init(&result.done, 0);
    memset(&req, 0, sizeof(req));
    req.remote = &addr;
    req.host = "localhost";
    req.tls_ctx = client_ctx;
    req.method = CFW_HTTP_METHOD_GET;
    req.target = "/secure";
    req.done = cfw_test_done;
    req.user = &result;

    CFW_HA_ASSERT(cfw_http_async_perform(client, &req) == CFW_OK);
    CFW_HA_ASSERT(cfw_test_drive(client, &result.done) == 0);

    CFW_HA_ASSERT(result.calls == 1);
    CFW_HA_ASSERT(result.status == CFW_OK);
    CFW_HA_ASSERT_EQ(result.status_code, 200);
    CFW_HA_ASSERT_EQ(result.body_bytes, 10);
    CFW_HA_ASSERT(strcmp(result.body, "tls-secret") == 0);
    CFW_HA_ASSERT(strstr(httpd.capture, "GET /secure") != NULL);
    CFW_HA_ASSERT_EQ(httpd.failed, 0);
    rc = 0;

cleanup:
    cfw_http_async_client_destroy(client);
    if (server_ctx != NULL) {
        cfw_tls_ctx_destroy(server_ctx);
    }
    if (client_ctx != NULL) {
        cfw_tls_ctx_destroy(client_ctx);
    }
    atomic_store_explicit(&httpd.done, 1, memory_order_release);
    if (thread_started) {
        int code = 0;
        (void)cfw_thread_join(&thread, &code);
    }
    cfw_fd_close(&httpd.listener);
    return rc;
}

#endif /* CFW_HAVE_TLS */
