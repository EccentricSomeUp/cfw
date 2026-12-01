/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#include <cfw/cfw.h>
#include <cfw/http2_conn.h>

#include "test_harness.h"
#include "test_httpd.h"
#include "test_loopback.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Local assert variants that jump to `cleanup` so the upstream server
 * thread, downstream socket, and proxy are always released. */
#define CFW_HP_ASSERT(cond)                                                     \
    do {                                                                        \
        if (!(cond)) {                                                         \
            fprintf(stderr,                                                     \
                    "  assertion failed: %s:%d: %s\n", __FILE__, __LINE__,    \
                    #cond);                                                    \
            goto cleanup;                                                      \
        }                                                                       \
    } while (0)

#define CFW_HP_ASSERT_EQ(actual, expected)                                      \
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

/* Connects a downstream client to 127.0.0.1:port (blocking connect,
 * then restored to nonblocking — same pattern as cfw_test_socketpair). */
static cfw_status_t cfw_hp_test_connect(uint16_t port, cfw_fd_t *out)
{
    cfw_addr_t addr;
    cfw_status_t st;

    cfw_fd_init(out);
    st = cfw_addr_from_str(&addr, "127.0.0.1", port);
    if (st != CFW_OK) {
        return st;
    }
    st = cfw_net_socket(AF_INET, SOCK_STREAM, 0, out);
    if (st != CFW_OK) {
        return st;
    }
    (void)cfw_net_set_nonblocking(out, 0);
    st = cfw_net_connect(out, &addr);
    (void)cfw_net_set_nonblocking(out, 1);
    return st;
}

/* Sends `req` (blocking-style retry loop on the nonblocking socket),
 * then pumps proxy_step + recv until the response head and its
 * Content-Length body have arrived, the peer closes, or ~10 s elapse.
 * Returns 0 with *resp_len set, 1 on timeout/incomplete. */
static int cfw_hp_test_exchange(cfw_http_proxy_t *proxy, cfw_fd_t *client,
                                const char *req, char *resp,
                                size_t resp_cap, size_t *resp_len)
{
    size_t req_len = strlen(req);
    size_t req_off = 0;
    size_t len = 0;
    int spins;
    int closed = 0;

    *resp_len = 0;
    for (spins = 0; spins < 2000; spins++) {
        /* Push remaining request bytes. */
        while (req_off < req_len) {
            size_t sent = 0;
            cfw_status_t st = cfw_net_send(
                client, req + req_off, req_len - req_off, &sent);
            if (st == CFW_ERROR_WOULDBLOCK) {
                break;
            }
            if (st != CFW_OK || sent == 0) {
                return 1;
            }
            req_off += sent;
        }
        /* Drain whatever the proxy wrote. */
        for (;;) {
            size_t got = 0;
            cfw_status_t st = cfw_net_recv(
                client, resp + len,
                len < resp_cap ? resp_cap - len : 0, &got);
            if (st == CFW_ERROR_WOULDBLOCK) {
                break;
            }
            if (st != CFW_OK) {
                return 1;
            }
            if (got == 0) {
                closed = 1;
                break;
            }
            len += got;
            if (len >= resp_cap) {
                return 1;
            }
        }
        /* Completion: head + content-length satisfied, terminal
         * chunk for chunked responses, or EOF after some bytes
         * (connection-close responses). */
        {
            const char *end = cfw_test_memmem(resp, len, "\r\n\r\n", 4);
            if (end != NULL) {
                size_t head_len = (size_t)(end - resp) + 4;
                size_t cl = cfw_test_httpd_content_length(resp,
                                                        head_len);
                if (cl != (size_t)-1 && len >= head_len + cl) {
                    *resp_len = len;
                    return 0;
                }
                if (cl == (size_t)-1 &&
                    ((cfw_test_httpd_request_chunked(resp, head_len) &&
                      cfw_test_memmem(resp, len, "0\r\n\r\n", 5) !=
                          NULL) ||
                     closed)) {
                    *resp_len = len;
                    return 0;
                }
            }
        }
        if (cfw_http_proxy_step(proxy, NULL) != CFW_OK) {
            return 1;
        }
        cfw_test_sleep_us(1000);
    }
    *resp_len = len;
    return len > 0 ? 0 : 1;
}

static int cfw_hp_test_has(const char *hay, size_t hlen, const char *needle)
{
    return cfw_test_memmem(hay, hlen, needle, strlen(needle)) != NULL;
}

/* Finds a currently-unbound port by binding then closing. */
static uint16_t cfw_hp_test_free_port(void)
{
    cfw_addr_t addr;
    cfw_fd_t l;
    cfw_addr_t local;
    uint16_t port = 0;

    cfw_fd_init(&l);
    if (cfw_addr_any(0, 0, &addr) != CFW_OK ||
        cfw_net_socket(AF_INET, SOCK_STREAM, 0, &l) != CFW_OK ||
        cfw_net_bind(&l, &addr) != CFW_OK ||
        cfw_net_local_addr(&l, &local) != CFW_OK ||
        cfw_addr_port(&local, &port) != CFW_OK) {
        cfw_fd_close(&l);
        return 0;
    }
    cfw_fd_close(&l);
    return port;
}

typedef struct {
    cfw_test_httpd_t httpd;
    cfw_thread_t thread;
} cfw_hp_upstream_t;

/* Caller must zero `u` and configure httpd fields before calling. */
static int cfw_hp_upstream_start(cfw_hp_upstream_t *u, int keep_alive)
{
    u->httpd.keep_alive = keep_alive;
    if (cfw_test_httpd_start(&u->httpd) != CFW_OK) {
        return -1;
    }
    if (cfw_thread_create(&u->thread, cfw_test_httpd_run,
                          &u->httpd) != CFW_OK) {
        cfw_fd_close(&u->httpd.listener);
        return -1;
    }
    return 0;
}

static void cfw_hp_upstream_stop(cfw_hp_upstream_t *u)
{
    cfw_test_httpd_stop(&u->httpd, &u->thread);
}

static cfw_status_t cfw_hp_proxy_create_ex(cfw_http_proxy_t **out,
                                           cfw_hp_upstream_t *ups,
                                           size_t up_count,
                                           int client_keep_alive,
                                           uint64_t max_req_body,
                                           int least_connections)
{
    cfw_http_proxy_options_t opts;
    size_t i;
    cfw_http_proxy_upstream_t table[4];

    memset(&opts, 0, sizeof(opts));
    memset(table, 0, sizeof(table));
    for (i = 0; i < up_count && i < 4; i++) {
        table[i].host = "127.0.0.1";
        table[i].port = ups[i].httpd.port;
        table[i].tls_ctx = NULL;
    }
    opts.upstreams = table;
    opts.upstream_count = up_count;
    opts.client_options.keep_alive = client_keep_alive;
    opts.max_request_body_size = max_req_body;
    opts.least_connections = least_connections;
    return cfw_http_proxy_create(out, &opts);
}

static cfw_status_t cfw_hp_proxy_create(cfw_http_proxy_t **out,
                                        cfw_hp_upstream_t *ups,
                                        size_t up_count,
                                        int client_keep_alive,
                                        uint64_t max_req_body)
{
    return cfw_hp_proxy_create_ex(out, ups, up_count, client_keep_alive,
                                  max_req_body, 0);
}

/* ------------------------------------------------------------------ */

static int cfw_test_http_proxy_get_200(void)
{
    cfw_hp_upstream_t up;
    cfw_http_proxy_t *proxy = NULL;
    cfw_fd_t client;
    int rc = 1;
    char resp[8192];
    size_t resp_len = 0;
    static const char *script =
        "HTTP/1.1 200 OK\r\ncontent-length: 5\r\nx-upstream: yes\r\n\r\n"
        "hello";
    static const char *req =
        "GET /path?q=1 HTTP/1.1\r\n"
        "host: example.invalid\r\n"
        "x-custom: yes\r\n"
        "connection: x-hop\r\n"
        "x-hop: secret\r\n"
        "keep-alive: timeout=9\r\n"
        "\r\n";

    memset(&up, 0, sizeof(up));
    up.httpd.responses[0] = script;
    up.httpd.response_count = 1;
    CFW_HP_ASSERT(cfw_hp_upstream_start(&up, 0) == 0);
    CFW_HP_ASSERT(cfw_hp_proxy_create(&proxy, &up, 1, 0, 0) == CFW_OK);
    CFW_HP_ASSERT(cfw_hp_test_connect(cfw_http_proxy_port(proxy),
                                      &client) == CFW_OK);
    CFW_HP_ASSERT(cfw_hp_test_exchange(proxy, &client, req, resp,
                                       sizeof(resp), &resp_len) == 0);
    CFW_HP_ASSERT(resp_len > 0);
    CFW_HP_ASSERT(cfw_hp_test_has(resp, resp_len, "200"));
    CFW_HP_ASSERT(cfw_hp_test_has(resp, resp_len, "hello"));
    CFW_HP_ASSERT(cfw_hp_test_has(resp, resp_len, "x-upstream: yes"));
    /* Upstream saw the forwarded headers + synthesized XFF, and none
     * of the hop-by-hop/managed headers. */
    CFW_HP_ASSERT(cfw_hp_test_has(up.httpd.capture, up.httpd.capture_len,
                              "GET /path?q=1"));
    CFW_HP_ASSERT(cfw_hp_test_has(up.httpd.capture, up.httpd.capture_len,
                              "x-custom: yes"));
    CFW_HP_ASSERT(cfw_hp_test_has(up.httpd.capture, up.httpd.capture_len,
                              "x-forwarded-for: 127.0.0.1"));
    CFW_HP_ASSERT(!cfw_hp_test_has(up.httpd.capture, up.httpd.capture_len,
                               "x-hop:"));
    CFW_HP_ASSERT(!cfw_hp_test_has(up.httpd.capture, up.httpd.capture_len,
                               "keep-alive:"));
    CFW_HP_ASSERT(!cfw_hp_test_has(up.httpd.capture, up.httpd.capture_len,
                               "host: example.invalid"));
    rc = 0;
cleanup:
    cfw_fd_close(&client);
    if (proxy != NULL) {
        cfw_http_proxy_destroy(proxy);
    }
    cfw_hp_upstream_stop(&up);
    return rc;
}

static int cfw_test_http_proxy_post_body(void)
{
    cfw_hp_upstream_t up;
    cfw_http_proxy_t *proxy = NULL;
    cfw_fd_t client;
    int rc = 1;
    char resp[8192];
    size_t resp_len = 0;
    static const char *script =
        "HTTP/1.1 200 OK\r\ncontent-length: 7\r\n\r\ncreated";
    static const char *req =
        "POST /submit HTTP/1.1\r\n"
        "host: example.invalid\r\n"
        "content-type: application/x-www-form-urlencoded\r\n"
        "content-length: 10\r\n"
        "\r\n"
        "name=value";

    memset(&up, 0, sizeof(up));
    up.httpd.responses[0] = script;
    up.httpd.response_count = 1;
    CFW_HP_ASSERT(cfw_hp_upstream_start(&up, 0) == 0);
    CFW_HP_ASSERT(cfw_hp_proxy_create(&proxy, &up, 1, 0, 0) == CFW_OK);
    CFW_HP_ASSERT(cfw_hp_test_connect(cfw_http_proxy_port(proxy),
                                      &client) == CFW_OK);
    CFW_HP_ASSERT(cfw_hp_test_exchange(proxy, &client, req, resp,
                                       sizeof(resp), &resp_len) == 0);
    CFW_HP_ASSERT(cfw_hp_test_has(resp, resp_len, "created"));
    CFW_HP_ASSERT(cfw_hp_test_has(up.httpd.capture, up.httpd.capture_len,
                                  "POST /submit"));
    CFW_HP_ASSERT(cfw_hp_test_has(up.httpd.capture, up.httpd.capture_len,
                                  "name=value"));
    CFW_HP_ASSERT(cfw_hp_test_has(up.httpd.capture, up.httpd.capture_len,
                                  "content-type:"));
    rc = 0;
cleanup:
    cfw_fd_close(&client);
    if (proxy != NULL) {
        cfw_http_proxy_destroy(proxy);
    }
    cfw_hp_upstream_stop(&up);
    return rc;
}

/* A chunked downstream request body is relayed through the async
 * client's pull source and re-framed upstream as chunked (ADR 0100). */
static int cfw_test_http_proxy_request_chunked(void)
{
    cfw_hp_upstream_t up;
    cfw_http_proxy_t *proxy = NULL;
    cfw_fd_t client;
    int rc = 1;
    char resp[8192];
    size_t resp_len = 0;
    static const char *script =
        "HTTP/1.1 200 OK\r\ncontent-length: 7\r\n\r\ncreated";
    static const char *req =
        "POST /chunked-upload HTTP/1.1\r\n"
        "host: example.invalid\r\n"
        "x-custom: yes\r\n"
        "transfer-encoding: chunked\r\n"
        "\r\n"
        "5\r\nhello\r\n"
        "6\r\n world\r\n"
        "0\r\n\r\n";

    memset(&up, 0, sizeof(up));
    up.httpd.responses[0] = script;
    up.httpd.response_count = 1;
    CFW_HP_ASSERT(cfw_hp_upstream_start(&up, 0) == 0);
    CFW_HP_ASSERT(cfw_hp_proxy_create(&proxy, &up, 1, 0, 0) == CFW_OK);
    CFW_HP_ASSERT(cfw_hp_test_connect(cfw_http_proxy_port(proxy),
                                      &client) == CFW_OK);
    CFW_HP_ASSERT(cfw_hp_test_exchange(proxy, &client, req, resp,
                                       sizeof(resp), &resp_len) == 0);
    CFW_HP_ASSERT(cfw_hp_test_has(resp, resp_len, "created"));
    CFW_HP_ASSERT(cfw_hp_test_has(up.httpd.capture, up.httpd.capture_len,
                                  "POST /chunked-upload"));
    CFW_HP_ASSERT(cfw_hp_test_has(up.httpd.capture, up.httpd.capture_len,
                                  "x-custom: yes"));
    CFW_HP_ASSERT(cfw_hp_test_has(up.httpd.capture, up.httpd.capture_len,
                                  "transfer-encoding: chunked"));
    CFW_HP_ASSERT(cfw_hp_test_has(up.httpd.capture, up.httpd.capture_len,
                                  "hello"));
    CFW_HP_ASSERT(cfw_hp_test_has(up.httpd.capture, up.httpd.capture_len,
                                  " world"));
    CFW_HP_ASSERT(cfw_hp_test_has(up.httpd.capture, up.httpd.capture_len,
                                  "0\r\n\r\n"));
    CFW_HP_ASSERT(!cfw_hp_test_has(up.httpd.capture, up.httpd.capture_len,
                                   "content-length:"));
    rc = 0;
cleanup:
    cfw_fd_close(&client);
    if (proxy != NULL) {
        cfw_http_proxy_destroy(proxy);
    }
    cfw_hp_upstream_stop(&up);
    return rc;
}

/* Upstream sends hop-by-hop headers (including a Connection-nominated
 * token) plus a chunked body; the proxy must strip the hop-by-hop
 * headers and re-frame the decoded body as downstream chunked
 * (streaming relay, ADR 0097). */
static int cfw_test_http_proxy_response_rewrite(void)
{
    cfw_hp_upstream_t up;
    cfw_http_proxy_t *proxy = NULL;
    cfw_fd_t client;
    int rc = 1;
    char resp[8192];
    size_t resp_len = 0;
    static const char *script =
        "HTTP/1.1 200 OK\r\n"
        "connection: x-bad\r\n"
        "x-bad: 1\r\n"
        "keep-alive: timeout=5\r\n"
        "transfer-encoding: chunked\r\n"
        "x-good: kept\r\n"
        "\r\n"
        "5\r\nhello\r\n0\r\n\r\n";
    static const char *req = "GET / HTTP/1.1\r\nhost: h\r\n\r\n";

    memset(&up, 0, sizeof(up));
    up.httpd.responses[0] = script;
    up.httpd.response_count = 1;
    CFW_HP_ASSERT(cfw_hp_upstream_start(&up, 0) == 0);
    CFW_HP_ASSERT(cfw_hp_proxy_create(&proxy, &up, 1, 0, 0) == CFW_OK);
    CFW_HP_ASSERT(cfw_hp_test_connect(cfw_http_proxy_port(proxy),
                                      &client) == CFW_OK);
    CFW_HP_ASSERT(cfw_hp_test_exchange(proxy, &client, req, resp,
                                       sizeof(resp), &resp_len) == 0);
    CFW_HP_ASSERT(cfw_hp_test_has(resp, resp_len, "200"));
    CFW_HP_ASSERT(cfw_hp_test_has(resp, resp_len,
                                   "transfer-encoding: chunked"));
    CFW_HP_ASSERT(cfw_hp_test_has(resp, resp_len, "x-good: kept"));
    CFW_HP_ASSERT(cfw_hp_test_has(resp, resp_len, "5\r\nhello\r\n"));
    CFW_HP_ASSERT(cfw_hp_test_has(resp, resp_len, "0\r\n\r\n"));
    CFW_HP_ASSERT(!cfw_hp_test_has(resp, resp_len, "content-length:"));
    CFW_HP_ASSERT(!cfw_hp_test_has(resp, resp_len, "x-bad:"));
    CFW_HP_ASSERT(!cfw_hp_test_has(resp, resp_len, "keep-alive:"));
    rc = 0;
cleanup:
    cfw_fd_close(&client);
    if (proxy != NULL) {
        cfw_http_proxy_destroy(proxy);
    }
    cfw_hp_upstream_stop(&up);
    return rc;
}

/* Two sequential requests on one downstream conn with upstream
 * keep-alive pooling: the upstream sees one connection, two
 * requests. */
static int cfw_test_http_proxy_keepalive_reuse(void)
{
    cfw_hp_upstream_t up;
    cfw_http_proxy_t *proxy = NULL;
    cfw_fd_t client;
    int rc = 1;
    char resp[8192];
    size_t resp_len = 0;
    static const char *script =
        "HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";
    static const char *req = "GET / HTTP/1.1\r\nhost: h\r\n\r\n";

    memset(&up, 0, sizeof(up));
    up.httpd.responses[0] = script;
    up.httpd.responses[1] = script;
    up.httpd.response_count = 2;
    up.httpd.keep_alive = 1;
    CFW_HP_ASSERT(cfw_hp_upstream_start(&up, 1) == 0);
    CFW_HP_ASSERT(cfw_hp_proxy_create(&proxy, &up, 1, 1, 0) == CFW_OK);
    CFW_HP_ASSERT(cfw_hp_test_connect(cfw_http_proxy_port(proxy),
                                      &client) == CFW_OK);
    CFW_HP_ASSERT(cfw_hp_test_exchange(proxy, &client, req, resp,
                                       sizeof(resp), &resp_len) == 0);
    CFW_HP_ASSERT(cfw_hp_test_has(resp, resp_len, "ok"));
    CFW_HP_ASSERT(cfw_hp_test_exchange(proxy, &client, req, resp,
                                       sizeof(resp), &resp_len) == 0);
    CFW_HP_ASSERT(cfw_hp_test_has(resp, resp_len, "ok"));
    /* Give the proxy a few spins so the second response fully
     * drains and counters settle. */
    {
        int i;
        for (i = 0; i < 20; i++) {
            (void)cfw_http_proxy_step(proxy, NULL);
        }
    }
    CFW_HP_ASSERT_EQ(up.httpd.conn_count, 1);
    CFW_HP_ASSERT_EQ(up.httpd.request_count, 2);
    rc = 0;
cleanup:
    cfw_fd_close(&client);
    if (proxy != NULL) {
        cfw_http_proxy_destroy(proxy);
    }
    cfw_hp_upstream_stop(&up);
    return rc;
}

/* Upstream connection refused: the proxy must answer 502. */
static int cfw_test_http_proxy_upstream_down(void)
{
    cfw_hp_upstream_t up;
    cfw_http_proxy_t *proxy = NULL;
    cfw_fd_t client;
    int rc = 1;
    char resp[8192];
    size_t resp_len = 0;
    static const char *req = "GET / HTTP/1.1\r\nhost: h\r\n\r\n";

    memset(&up, 0, sizeof(up));
    up.httpd.keep_alive = 0;
    /* Never started: httpd.port stays 0 — instead bind-then-close a
     * port so connect is refused. */
    up.httpd.port = cfw_hp_test_free_port();
    CFW_HP_ASSERT(up.httpd.port != 0);
    /* cfw_hp_proxy_create resolves "127.0.0.1" + port; nothing
     * listens there. */
    {
        cfw_http_proxy_options_t opts;
        cfw_http_proxy_upstream_t table[1];
        memset(&opts, 0, sizeof(opts));
        memset(table, 0, sizeof(table));
        table[0].host = "127.0.0.1";
        table[0].port = up.httpd.port;
        opts.upstreams = table;
        opts.upstream_count = 1;
        CFW_HP_ASSERT(cfw_http_proxy_create(&proxy, &opts) == CFW_OK);
    }
    CFW_HP_ASSERT(cfw_hp_test_connect(cfw_http_proxy_port(proxy),
                                      &client) == CFW_OK);
    CFW_HP_ASSERT(cfw_hp_test_exchange(proxy, &client, req, resp,
                                       sizeof(resp), &resp_len) == 0);
    CFW_HP_ASSERT(cfw_hp_test_has(resp, resp_len, "502"));
    rc = 0;
cleanup:
    cfw_fd_close(&client);
    if (proxy != NULL) {
        cfw_http_proxy_destroy(proxy);
    }
    return rc;
}

/* Request body larger than max_request_body_size fails 413. */
static int cfw_test_http_proxy_body_too_large(void)
{
    cfw_hp_upstream_t up;
    cfw_http_proxy_t *proxy = NULL;
    cfw_fd_t client;
    int rc = 1;
    char resp[8192];
    size_t resp_len = 0;
    static const char *script =
        "HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";
    static const char *req =
        "POST /big HTTP/1.1\r\n"
        "host: h\r\n"
        "content-length: 64\r\n"
        "\r\n"
        "0123456789abcdef0123456789abcdef"
        "0123456789abcdef0123456789abcdef";

    memset(&up, 0, sizeof(up));
    up.httpd.responses[0] = script;
    up.httpd.response_count = 1;
    CFW_HP_ASSERT(cfw_hp_upstream_start(&up, 0) == 0);
    CFW_HP_ASSERT(cfw_hp_proxy_create(&proxy, &up, 1, 0, 16) == CFW_OK);
    CFW_HP_ASSERT(cfw_hp_test_connect(cfw_http_proxy_port(proxy),
                                      &client) == CFW_OK);
    CFW_HP_ASSERT(cfw_hp_test_exchange(proxy, &client, req, resp,
                                       sizeof(resp), &resp_len) == 0);
    CFW_HP_ASSERT(cfw_hp_test_has(resp, resp_len, "413"));
    rc = 0;
cleanup:
    cfw_fd_close(&client);
    if (proxy != NULL) {
        cfw_http_proxy_destroy(proxy);
    }
    cfw_hp_upstream_stop(&up);
    return rc;
}

/* Two upstreams: four sequential requests distribute round-robin. */
static int cfw_test_http_proxy_round_robin(void)
{
    cfw_hp_upstream_t up[2];
    cfw_http_proxy_t *proxy = NULL;
    cfw_fd_t client;
    int rc = 1;
    char resp[8192];
    size_t resp_len = 0;
    int i;
    static const char *script =
        "HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";
    static const char *req = "GET / HTTP/1.1\r\nhost: h\r\n\r\n";

    memset(up, 0, sizeof(up));
    up[0].httpd.responses[0] = script;
    up[0].httpd.responses[1] = script;
    up[0].httpd.response_count = 2;
    up[1].httpd.responses[0] = script;
    up[1].httpd.responses[1] = script;
    up[1].httpd.response_count = 2;
    CFW_HP_ASSERT(cfw_hp_upstream_start(&up[0], 0) == 0);
    CFW_HP_ASSERT(cfw_hp_upstream_start(&up[1], 0) == 0);
    CFW_HP_ASSERT(cfw_hp_proxy_create(&proxy, up, 2, 0, 0) == CFW_OK);
    CFW_HP_ASSERT(cfw_hp_test_connect(cfw_http_proxy_port(proxy),
                                      &client) == CFW_OK);
    for (i = 0; i < 4; i++) {
        CFW_HP_ASSERT(cfw_hp_test_exchange(proxy, &client, req, resp,
                                           sizeof(resp),
                                           &resp_len) == 0);
        CFW_HP_ASSERT(cfw_hp_test_has(resp, resp_len, "ok"));
    }
    {
        int spins;
        for (spins = 0; spins < 20; spins++) {
            (void)cfw_http_proxy_step(proxy, NULL);
        }
    }
    CFW_HP_ASSERT_EQ(up[0].httpd.request_count, 2);
    CFW_HP_ASSERT_EQ(up[1].httpd.request_count, 2);
    rc = 0;
cleanup:
    cfw_fd_close(&client);
    if (proxy != NULL) {
        cfw_http_proxy_destroy(proxy);
    }
    cfw_hp_upstream_stop(&up[0]);
    cfw_hp_upstream_stop(&up[1]);
    return rc;
}

/* Chunked upstream body larger than out_buffer_size: the streaming
 * relay must engage sink backpressure and still deliver the full
 * re-chunked body downstream (ADR 0097). */
static int cfw_test_http_proxy_stream_large_chunked(void)
{
    cfw_hp_upstream_t up;
    cfw_http_proxy_t *proxy = NULL;
    cfw_fd_t client;
    int rc = 1;
    char *resp = NULL;
    size_t resp_len = 0;
    char *script = NULL;
    size_t script_len;
    size_t i;
    size_t a_count = 0;
    static const char *req = "GET / HTTP/1.1\r\nhost: h\r\n\r\n";
    /* 5 chunks x 64 KiB = 320 KiB > default 256 KiB out buffer. */
    enum { NCHUNKS = 5, CHUNK = 65536 };

    memset(&up, 0, sizeof(up));
    script_len = 256 + (size_t)NCHUNKS * (16 + CHUNK + 16) + 16;
    script = (char *)malloc(script_len);
    resp = (char *)malloc(768 * 1024);
    CFW_HP_ASSERT(script != NULL && resp != NULL);
    {
        int n = snprintf(script, script_len,
                         "HTTP/1.1 200 OK\r\n"
                         "transfer-encoding: chunked\r\n"
                         "x-tag: stream\r\n"
                         "\r\n");
        CFW_HP_ASSERT(n > 0);
        {
            size_t off = (size_t)n;
            char *p = script + off;
            for (i = 0; i < (size_t)NCHUNKS; i++) {
                n = snprintf(p, script_len - off, "%x\r\n", CHUNK);
                CFW_HP_ASSERT(n > 0);
                p += (size_t)n;
                off += (size_t)n;
                memset(p, 'A', CHUNK);
                p += CHUNK;
                off += CHUNK;
                memcpy(p, "\r\n", 2);
                p += 2;
                off += 2;
            }
            memcpy(p, "0\r\n\r\n", 5);
            off += 5;
            script_len = off;
        }
        script[script_len] = '\0';
    }
    up.httpd.responses[0] = script;
    up.httpd.response_count = 1;
    CFW_HP_ASSERT(cfw_hp_upstream_start(&up, 0) == 0);
    CFW_HP_ASSERT(cfw_hp_proxy_create(&proxy, &up, 1, 0, 0) == CFW_OK);
    CFW_HP_ASSERT(cfw_hp_test_connect(cfw_http_proxy_port(proxy),
                                      &client) == CFW_OK);
    CFW_HP_ASSERT(cfw_hp_test_exchange(proxy, &client, req, resp,
                                       768 * 1024, &resp_len) == 0);
    CFW_HP_ASSERT(cfw_hp_test_has(resp, resp_len, "200"));
    CFW_HP_ASSERT(cfw_hp_test_has(resp, resp_len,
                                   "transfer-encoding: chunked"));
    CFW_HP_ASSERT(cfw_hp_test_has(resp, resp_len, "x-tag: stream"));
    /* Every upstream payload byte must appear exactly once as 'A'
     * (chunk-size hex is lowercase, never 'A'). */
    for (i = 0; i < resp_len; i++) {
        if (resp[i] == 'A') {
            a_count++;
        }
    }
    CFW_HP_ASSERT_EQ(a_count, (size_t)NCHUNKS * (size_t)CHUNK);
    CFW_HP_ASSERT(cfw_hp_test_has(resp, resp_len, "0\r\n\r\n"));
    rc = 0;
cleanup:
    free(resp);
    cfw_fd_close(&client);
    if (proxy != NULL) {
        cfw_http_proxy_destroy(proxy);
    }
    /* The scripted response buffer is read by the upstream thread's
     * last send(); it must stay valid until that thread is joined. */
    cfw_hp_upstream_stop(&up);
    free(script);
    return rc;
}

/* HTTP/1.0 downstream cannot do chunked: a chunked upstream body is
 * close-delimited instead (ADR 0097). */
static int cfw_test_http_proxy_stream_http10(void)
{
    cfw_hp_upstream_t up;
    cfw_http_proxy_t *proxy = NULL;
    cfw_fd_t client;
    int rc = 1;
    char resp[8192];
    size_t resp_len = 0;
    static const char *script =
        "HTTP/1.1 200 OK\r\n"
        "transfer-encoding: chunked\r\n"
        "\r\n"
        "5\r\nhello\r\n"
        "6\r\n world\r\n"
        "0\r\n\r\n";
    static const char *req = "GET / HTTP/1.0\r\n\r\n";

    memset(&up, 0, sizeof(up));
    up.httpd.responses[0] = script;
    up.httpd.response_count = 1;
    CFW_HP_ASSERT(cfw_hp_upstream_start(&up, 0) == 0);
    CFW_HP_ASSERT(cfw_hp_proxy_create(&proxy, &up, 1, 0, 0) == CFW_OK);
    CFW_HP_ASSERT(cfw_hp_test_connect(cfw_http_proxy_port(proxy),
                                      &client) == CFW_OK);
    CFW_HP_ASSERT(cfw_hp_test_exchange(proxy, &client, req, resp,
                                       sizeof(resp), &resp_len) == 0);
    CFW_HP_ASSERT(cfw_hp_test_has(resp, resp_len, "200"));
    CFW_HP_ASSERT(cfw_hp_test_has(resp, resp_len, "connection: close"));
    CFW_HP_ASSERT(cfw_hp_test_has(resp, resp_len, "hello world"));
    CFW_HP_ASSERT(!cfw_hp_test_has(resp, resp_len,
                                   "transfer-encoding:"));
    CFW_HP_ASSERT(!cfw_hp_test_has(resp, resp_len, "chunked"));
    rc = 0;
cleanup:
    cfw_fd_close(&client);
    if (proxy != NULL) {
        cfw_http_proxy_destroy(proxy);
    }
    cfw_hp_upstream_stop(&up);
    return rc;
}

/* Least-connections scheduling (ADR 0098): with one upstream held
 * (request never completes), subsequent requests must all land on
 * the idle upstream rather than rotating onto the busy one. */
static int cfw_test_http_proxy_least_connections(void)
{
    cfw_hp_upstream_t up[2];
    cfw_http_proxy_t *proxy = NULL;
    cfw_fd_t c1, c2, c3;
    int rc = 1;
    char resp[8192];
    size_t resp_len = 0;
    int spins;
    static const char *req = "GET / HTTP/1.1\r\nhost: h\r\n\r\n";
    static const char *ok_script =
        "HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nup1!!";

    memset(up, 0, sizeof(up));
    /* up0 accepts but never responds: its in-flight count stays 1. */
    up[0].httpd.hold = 1;
    up[0].httpd.responses[0] = ok_script;
    up[0].httpd.response_count = 1;
    up[1].httpd.responses[0] = ok_script;
    up[1].httpd.responses[1] = ok_script;
    up[1].httpd.response_count = 2;
    CFW_HP_ASSERT(cfw_hp_upstream_start(&up[0], 0) == 0);
    CFW_HP_ASSERT(cfw_hp_upstream_start(&up[1], 0) == 0);
    CFW_HP_ASSERT(cfw_hp_proxy_create_ex(&proxy, up, 2, 0, 0, 1) ==
                  CFW_OK);

    /* Request 1 pins up0 (first pick, tie -> cursor order). */
    CFW_HP_ASSERT(cfw_hp_test_connect(cfw_http_proxy_port(proxy),
                                      &c1) == CFW_OK);
    {
        size_t sent = 0;
        CFW_HP_ASSERT(cfw_net_send(&c1, req, strlen(req), &sent) ==
                          CFW_OK &&
                      sent == strlen(req));
        for (spins = 0; spins < 100; spins++) {
            (void)cfw_http_proxy_step(proxy, NULL);
        }
    }

    /* Requests 2 and 3 must both be served by up1: least-connections
     * sees up0.active == 1 while up1 drains back to 0. */
    CFW_HP_ASSERT(cfw_hp_test_connect(cfw_http_proxy_port(proxy),
                                      &c2) == CFW_OK);
    CFW_HP_ASSERT(cfw_hp_test_exchange(proxy, &c2, req, resp,
                                       sizeof(resp), &resp_len) == 0);
    CFW_HP_ASSERT(cfw_hp_test_has(resp, resp_len, "up1!"));

    CFW_HP_ASSERT(cfw_hp_test_connect(cfw_http_proxy_port(proxy),
                                      &c3) == CFW_OK);
    CFW_HP_ASSERT(cfw_hp_test_exchange(proxy, &c3, req, resp,
                                       sizeof(resp), &resp_len) == 0);
    CFW_HP_ASSERT(cfw_hp_test_has(resp, resp_len, "up1!"));
    rc = 0;
cleanup:
    cfw_fd_close(&c1);
    cfw_fd_close(&c2);
    cfw_fd_close(&c3);
    if (proxy != NULL) {
        cfw_http_proxy_destroy(proxy);
    }
    cfw_hp_upstream_stop(&up[0]);
    cfw_hp_upstream_stop(&up[1]);
    return rc;
}

/* ADR 0099: an upstream that keeps failing transport-level exchanges
 * is marked down and skipped by selection; the healthy upstream
 * absorbs all subsequent requests. */
static int cfw_test_http_proxy_upstream_health(void)
{
    cfw_hp_upstream_t up[2];
    cfw_http_proxy_t *proxy = NULL;
    cfw_fd_t c;
    int rc = 1;
    char resp[8192];
    size_t resp_len = 0;
    int i;
    uint16_t dead_port;
    cfw_http_proxy_options_t opts;
    cfw_http_proxy_upstream_t table[2];
    static const char *req = "GET / HTTP/1.1\r\nhost: h\r\n\r\n";
    static const char ok_script[] =
        "HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";

    memset(up, 0, sizeof(up));
    memset(&opts, 0, sizeof(opts));
    memset(table, 0, sizeof(table));
    dead_port = cfw_hp_test_free_port();
    CFW_HP_ASSERT(dead_port != 0);
    table[0].host = "127.0.0.1";
    table[0].port = dead_port; /* nothing listens here */
    table[1].host = "127.0.0.1";
    for (i = 0; i < 8; i++) {
        up[1].httpd.responses[i] = ok_script;
    }
    up[1].httpd.response_count = 8;
    CFW_HP_ASSERT(cfw_hp_upstream_start(&up[1], 0) == 0);
    table[1].port = up[1].httpd.port;

    opts.upstreams = table;
    opts.upstream_count = 2;
    opts.upstream_failure_threshold = 2;
    opts.upstream_retry_cooldown.nanoseconds = 60000000000ull;
    CFW_HP_ASSERT(cfw_http_proxy_create(&proxy, &opts) == CFW_OK);

    /* Round-robin order with up0 dead: r1->up0 (fail 1), r2->up1,
     * r3->up0 (fail 2 -> down), r4..r6->up1 (up0 skipped). */
    for (i = 0; i < 6; i++) {
        int want_502 = (i == 0 || i == 2);
        cfw_fd_init(&c);
        CFW_HP_ASSERT(cfw_hp_test_connect(cfw_http_proxy_port(proxy),
                                          &c) == CFW_OK);
        CFW_HP_ASSERT(cfw_hp_test_exchange(proxy, &c, req, resp,
                                           sizeof(resp),
                                           &resp_len) == 0);
        if (want_502) {
            CFW_HP_ASSERT(cfw_hp_test_has(resp, resp_len, "502"));
        } else {
            CFW_HP_ASSERT(cfw_hp_test_has(resp, resp_len, "200"));
        }
        cfw_fd_close(&c);
    }
    /* up1 served r2, r4, r5, r6 = 4 requests. */
    CFW_HP_ASSERT(
        atomic_load_explicit(&up[1].httpd.request_count,
                             memory_order_relaxed) == 4);
    rc = 0;
cleanup:
    if (proxy != NULL) {
        cfw_http_proxy_destroy(proxy);
    }
    cfw_hp_upstream_stop(&up[1]);
    return rc;
}

/* ADR 0101: active probes mark a dead upstream down without any
 * proxied request failing, selection skips it, and the query API
 * reports the state. */
static int cfw_test_http_proxy_health_probe(void)
{
    cfw_hp_upstream_t up[2];
    cfw_http_proxy_t *proxy = NULL;
    cfw_fd_t c;
    int rc = 1;
    char resp[8192];
    size_t resp_len = 0;
    int spins;
    uint16_t dead_port;
    cfw_http_proxy_options_t opts;
    cfw_http_proxy_upstream_t table[2];
    static const char *req = "GET / HTTP/1.1\r\nhost: h\r\n\r\n";
    static const char ok_script[] =
        "HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";

    memset(up, 0, sizeof(up));
    memset(&opts, 0, sizeof(opts));
    memset(table, 0, sizeof(table));
    dead_port = cfw_hp_test_free_port();
    CFW_HP_ASSERT(dead_port != 0);
    table[0].host = "127.0.0.1";
    table[0].port = dead_port; /* nothing listens here */
    table[1].host = "127.0.0.1";
    for (spins = 0; spins < 8; spins++) {
        up[1].httpd.responses[spins] = ok_script;
    }
    up[1].httpd.response_count = 8;
    CFW_HP_ASSERT(cfw_hp_upstream_start(&up[1], 0) == 0);
    table[1].port = up[1].httpd.port;

    opts.upstreams = table;
    opts.upstream_count = 2;
    opts.upstream_failure_threshold = 1;
    opts.upstream_retry_cooldown.nanoseconds = 60000000000ull;
    opts.health_check_path = "/healthz";
    opts.health_check_interval.nanoseconds = 300000000ull; /* 300 ms */
    CFW_HP_ASSERT(cfw_http_proxy_create(&proxy, &opts) == CFW_OK);
    CFW_HP_ASSERT_EQ(cfw_http_proxy_upstream_count(proxy), 2);

    /* ~1 s of steps: several probe rounds. up0's probes fail to
     * connect -> down after the first; up1's probes succeed. */
    for (spins = 0; spins < 1000; spins++) {
        (void)cfw_http_proxy_step(proxy, NULL);
        cfw_test_sleep_us(1000);
        if (cfw_http_proxy_upstream_down(proxy, 0) == 1) {
            break;
        }
    }
    CFW_HP_ASSERT_EQ(cfw_http_proxy_upstream_down(proxy, 0), 1);
    CFW_HP_ASSERT_EQ(cfw_http_proxy_upstream_down(proxy, 1), 0);
    CFW_HP_ASSERT_EQ(cfw_http_proxy_upstream_down(proxy, 2), -1);

    /* A proxied request must land on the healthy upstream even though
     * round-robin would otherwise visit up0 first. */
    cfw_fd_init(&c);
    CFW_HP_ASSERT(cfw_hp_test_connect(cfw_http_proxy_port(proxy),
                                      &c) == CFW_OK);
    CFW_HP_ASSERT(cfw_hp_test_exchange(proxy, &c, req, resp,
                                       sizeof(resp), &resp_len) == 0);
    CFW_HP_ASSERT(cfw_hp_test_has(resp, resp_len, "200"));
    /* up1 saw probe requests plus this one. */
    CFW_HP_ASSERT(
        atomic_load_explicit(&up[1].httpd.request_count,
                             memory_order_relaxed) >= 2);
    rc = 0;
cleanup:
    cfw_fd_close(&c);
    if (proxy != NULL) {
        cfw_http_proxy_destroy(proxy);
    }
    cfw_hp_upstream_stop(&up[1]);
    return rc;
}

/* WebSocket-style echo upstream for the tunnel test (ADR 0102):
 * accepts one conn, reads the request head, replies 101, then echoes
 * every subsequent byte back until the peer closes. */
typedef struct {
    cfw_fd_t listener;
    cfw_atomic_int done;
    uint16_t port;
    char capture[4096];
    size_t capture_len;
} cfw_hp_echo_up_t;

static int cfw_hp_echo_write_all(cfw_fd_t *conn, const char *data,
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

static int cfw_hp_echo_up_run(void *arg)
{
    cfw_hp_echo_up_t *u = (cfw_hp_echo_up_t *)arg;
    cfw_fd_t conn;
    cfw_addr_t peer;
    cfw_status_t st;
    char buf[8192];
    size_t len = 0;
    size_t head_len = 0;
    size_t echo_pos = 0;

    cfw_fd_init(&conn);
    for (;;) {
        st = cfw_net_accept(&u->listener, &peer, &conn);
        if (st == CFW_ERROR_WOULDBLOCK || st != CFW_OK) {
            if (atomic_load_explicit(&u->done, memory_order_acquire) !=
                0) {
                return 0;
            }
            cfw_test_sleep_us(1000);
            continue;
        }
        break;
    }
    while (atomic_load_explicit(&u->done, memory_order_acquire) == 0) {
        size_t got = 0;
        st = cfw_net_recv(&conn, buf + len, sizeof(buf) - len, &got);
        if (st == CFW_ERROR_WOULDBLOCK) {
            cfw_test_sleep_us(1000);
            continue;
        }
        if (st != CFW_OK || got == 0) {
            break;
        }
        len += got;
        if (head_len == 0) {
            const char *end =
                cfw_test_memmem(buf, len, "\r\n\r\n", 4);
            if (end != NULL) {
                static const char resp[] =
                    "HTTP/1.1 101 Switching Protocols\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    "\r\n";
                head_len = (size_t)(end - buf) + 4;
                {
                    size_t keep = head_len < sizeof(u->capture) - 1
                                      ? head_len
                                      : sizeof(u->capture) - 1;
                    memcpy(u->capture, buf, keep);
                    u->capture[keep] = '\0';
                    u->capture_len = keep;
                }
                if (cfw_hp_echo_write_all(&conn, resp,
                                          sizeof(resp) - 1) != 0) {
                    break;
                }
                echo_pos = head_len;
            }
        }
        if (head_len != 0 && len > echo_pos) {
            if (cfw_hp_echo_write_all(&conn, buf + echo_pos,
                                      len - echo_pos) != 0) {
                break;
            }
            echo_pos = len;
        }
    }
    cfw_fd_close(&conn);
    return 0;
}

static cfw_status_t cfw_hp_echo_start(cfw_hp_echo_up_t *u,
                                      cfw_thread_t *thread)
{
    cfw_addr_t addr;
    cfw_addr_t local;
    cfw_status_t st;

    memset(u, 0, sizeof(*u));
    atomic_init(&u->done, 0);
    cfw_fd_init(&u->listener);
    st = cfw_addr_any(0, 0, &addr);
    if (st != CFW_OK ||
        cfw_addr_resolve(&addr, "127.0.0.1", 0,
                         CFW_ADDR_FAMILY_IPV4) != CFW_OK ||
        cfw_net_socket(AF_INET, SOCK_STREAM, 0, &u->listener) !=
            CFW_OK ||
        cfw_net_bind(&u->listener, &addr) != CFW_OK ||
        cfw_net_listen(&u->listener, 4) != CFW_OK ||
        cfw_net_local_addr(&u->listener, &local) != CFW_OK ||
        cfw_addr_port(&local, &u->port) != CFW_OK) {
        cfw_fd_close(&u->listener);
        return CFW_ERROR_IO;
    }
    if (cfw_thread_create(thread, cfw_hp_echo_up_run, u) != CFW_OK) {
        cfw_fd_close(&u->listener);
        return CFW_ERROR_IO;
    }
    return CFW_OK;
}

static int cfw_test_http_proxy_upgrade_tunnel(void)
{
    cfw_hp_echo_up_t up;
    cfw_thread_t up_thread;
    cfw_http_proxy_t *proxy = NULL;
    cfw_fd_t client;
    char resp[8192];
    size_t resp_len = 0;
    int up_started = 0;
    const char *req =
        "GET /chat HTTP/1.1\r\n"
        "Host: example.test\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZQ==\r\n"
        "\r\n";
    int rc = 1;
    int spins;

    CFW_HP_ASSERT(cfw_hp_echo_start(&up, &up_thread) == CFW_OK);
    up_started = 1;

    {
        cfw_http_proxy_options_t opts;
        cfw_http_proxy_upstream_t table[1];
        memset(&opts, 0, sizeof(opts));
        memset(table, 0, sizeof(table));
        table[0].host = "127.0.0.1";
        table[0].port = up.port;
        opts.upstreams = table;
        opts.upstream_count = 1;
        CFW_HP_ASSERT(cfw_http_proxy_create(&proxy, &opts) == CFW_OK);
    }

    cfw_fd_init(&client);
    CFW_HP_ASSERT(cfw_hp_test_connect(cfw_http_proxy_port(proxy),
                                      &client) == CFW_OK);

    /* Send the upgrade request head. */
    {
        size_t sent = 0;
        CFW_HP_ASSERT(cfw_net_send(&client, req, strlen(req),
                                   &sent) == CFW_OK &&
                      sent == strlen(req));
    }

    /* Pump until the 101 head arrives downstream. */
    for (spins = 0; spins < 2000; spins++) {
        size_t got = 0;
        cfw_status_t st = cfw_net_recv(&client, resp + resp_len,
                                       sizeof(resp) - resp_len, &got);
        if (st == CFW_ERROR_WOULDBLOCK) {
            /* fall through to step */
        } else if (st != CFW_OK) {
            goto cleanup;
        } else {
            resp_len += got;
        }
        if (cfw_test_memmem(resp, resp_len, "\r\n\r\n", 4) != NULL) {
            break;
        }
        if (cfw_http_proxy_step(proxy, NULL) != CFW_OK) {
            goto cleanup;
        }
        cfw_test_sleep_us(1000);
    }
    CFW_HP_ASSERT(spins < 2000);
    CFW_HP_ASSERT(resp_len > 12);
    CFW_HP_ASSERT(memcmp(resp, "HTTP/1.1 101", 12) == 0 ||
                  memcmp(resp, "HTTP/1.0 101", 12) == 0);
    /* Upgrade headers survive the hop-by-hop strip on 101. */
    CFW_HP_ASSERT(cfw_hp_test_has(resp, resp_len, "websocket"));
    CFW_HP_ASSERT(cfw_hp_test_has(resp, resp_len, "Upgrade"));
    /* Upstream saw the generated upgrade headers. */
    CFW_HP_ASSERT(strstr(up.capture, "upgrade: websocket") != NULL);
    CFW_HP_ASSERT(strstr(up.capture, "connection: Upgrade") != NULL);

    /* Bidirectional splice: send a frame downstream, expect the echo
     * back through the tunnel. */
    {
        static const char frame[] = "FRAME-ONE";
        size_t sent = 0;
        size_t want = resp_len;
        int got_echo = 0;
        CFW_HP_ASSERT(cfw_net_send(&client, frame, sizeof(frame) - 1,
                                   &sent) == CFW_OK);
        for (spins = 0; spins < 2000 && !got_echo; spins++) {
            size_t got = 0;
            cfw_status_t st = cfw_net_recv(
                &client, resp + resp_len,
                sizeof(resp) - resp_len, &got);
            if (st == CFW_ERROR_WOULDBLOCK) {
                /* fall through */
            } else if (st == CFW_OK && got != 0) {
                resp_len += got;
            } else {
                goto cleanup;
            }
            if (cfw_test_memmem(resp + want, resp_len - want,
                                frame, sizeof(frame) - 1) != NULL) {
                got_echo = 1;
            }
            if (cfw_http_proxy_step(proxy, NULL) != CFW_OK) {
                goto cleanup;
            }
            cfw_test_sleep_us(1000);
        }
        CFW_HP_ASSERT(got_echo);
    }
    rc = 0;

cleanup:
    cfw_fd_close(&client);
    if (proxy != NULL) {
        cfw_http_proxy_destroy(proxy);
    }
    atomic_store_explicit(&up.done, 1, memory_order_release);
    if (up_started) {
        int code = 0;
        (void)cfw_thread_join(&up_thread, &code);
    }
    cfw_fd_close(&up.listener);
    return rc;
}

/* ------------------------------------------------------------------ */
/* Scripted HTTP/2 upstream (ADR 0112)                                  */
/* ------------------------------------------------------------------ */

/* Minimal threaded h2 origin: accepts cleartext prior-knowledge h2c,
 * serves scripted responses through cfw_http2_conn_t, and records
 * request metadata for assertions. */
typedef struct {
    cfw_fd_t listener;
    cfw_thread_t thread;
    cfw_http2_conn_t h2;
    int have_conn;
    uint16_t port;
    int accepts;
    int requests; /* HEADERS events seen */
    int failed;
    int stopped;
    atomic_int done;
    const char *status; /* ":status" digits, e.g. "200" */
    const char *body;
    char last_path[256];
    char last_method[16];
    uint64_t req_body_bytes;
} cfw_hp_h2_upstream_t;

static void cfw_hp_h2_capture(cfw_hp_h2_upstream_t *u,
                              const cfw_hpack_header_t *headers,
                              size_t count)
{
    size_t i;
    u->requests++;
    for (i = 0; i < count; i++) {
        cfw_strview_t name = headers[i].name;
        if (name.size == 5 && memcmp(name.data, ":path", 5) == 0 &&
            headers[i].value.size < sizeof(u->last_path)) {
            memcpy(u->last_path, headers[i].value.data,
                   headers[i].value.size);
            u->last_path[headers[i].value.size] = '\0';
        } else if (name.size == 7 &&
                   memcmp(name.data, ":method", 7) == 0 &&
                   headers[i].value.size < sizeof(u->last_method)) {
            memcpy(u->last_method, headers[i].value.data,
                   headers[i].value.size);
            u->last_method[headers[i].value.size] = '\0';
        }
    }
}

static void cfw_hp_h2_respond(cfw_hp_h2_upstream_t *u, uint32_t sid)
{
    static const char ct_name[] = "content-type";
    static const char ct_value[] = "text/plain";
    static const char xh_name[] = "x-h2-upstream";
    static const char xh_value[] = "yes";
    cfw_hpack_header_t hdrs[2];
    cfw_strview_t status;
    size_t body_len;
    size_t accepted = 0;
    cfw_status_t st;

    hdrs[0].name.data = ct_name;
    hdrs[0].name.size = sizeof(ct_name) - 1u;
    hdrs[0].value.data = ct_value;
    hdrs[0].value.size = sizeof(ct_value) - 1u;
    hdrs[1].name.data = xh_name;
    hdrs[1].name.size = sizeof(xh_name) - 1u;
    hdrs[1].value.data = xh_value;
    hdrs[1].value.size = sizeof(xh_value) - 1u;
    status.data = u->status;
    status.size = strlen(u->status);
    body_len = strlen(u->body);

    st = cfw_http2_conn_send_response_headers(
        &u->h2, sid, status, hdrs, 2, body_len == 0);
    if (st != CFW_OK) {
        u->failed = 1;
        return;
    }
    if (body_len != 0) {
        st = cfw_http2_conn_send_data(&u->h2, sid, u->body, body_len,
                                      1, &accepted);
        if (st != CFW_OK || accepted != body_len) {
            u->failed = 1;
        }
    }
}

static int cfw_hp_h2_upstream_run(void *arg)
{
    cfw_hp_h2_upstream_t *u = (cfw_hp_h2_upstream_t *)arg;

    for (;;) {
        if (atomic_load_explicit(&u->done, memory_order_acquire) !=
            0) {
            return 0;
        }
        if (!u->have_conn) {
            cfw_fd_t conn;
            cfw_addr_t peer;
            cfw_status_t st;
            cfw_fd_init(&conn);
            st = cfw_net_accept(&u->listener, &peer, &conn);
            if (st == CFW_OK) {
                cfw_http2_conn_options_t opts;
                u->accepts++;
                memset(&opts, 0, sizeof(opts));
                opts.max_out_size = 1u << 20;
                st = cfw_http2_conn_init(&u->h2, &conn, &opts);
                if (st != CFW_OK) {
                    u->failed = 1;
                } else {
                    u->have_conn = 1;
                }
            } else if (st != CFW_ERROR_WOULDBLOCK) {
                u->failed = 1;
            }
        }
        if (u->have_conn) {
            int spins;
            for (spins = 0; spins < 64; spins++) {
                cfw_http2_event_t ev;
                cfw_status_t st;
                memset(&ev, 0, sizeof(ev));
                st = cfw_http2_conn_next_event(&u->h2, &ev);
                if (st == CFW_ERROR_WOULDBLOCK) {
                    break;
                }
                if (st != CFW_OK) {
                    u->failed = 1;
                    break;
                }
                switch (ev.kind) {
                case CFW_H2_EV_HEADERS:
                    cfw_hp_h2_capture(u, ev.headers, ev.header_count);
                    break;
                case CFW_H2_EV_DATA:
                    u->req_body_bytes += ev.data_size;
                    break;
                case CFW_H2_EV_STREAM_END:
                    cfw_hp_h2_respond(u, ev.stream_id);
                    break;
                case CFW_H2_EV_STREAM_RESET:
                case CFW_H2_EV_GOAWAY:
                case CFW_H2_EV_SEND_WINDOW:
                    break;
                case CFW_H2_EV_ERROR:
                default:
                    u->failed = 1;
                    break;
                }
                if (u->failed) {
                    break;
                }
            }
            (void)cfw_http2_conn_flush(&u->h2);
            if (cfw_http2_conn_is_closed(&u->h2)) {
                cfw_http2_conn_free(&u->h2);
                u->have_conn = 0;
            }
        }
        cfw_test_sleep_us(500);
    }
}

static int cfw_hp_h2_upstream_start(cfw_hp_h2_upstream_t *u)
{
    cfw_addr_t addr;
    cfw_addr_t local;
    cfw_status_t st;

    cfw_fd_init(&u->listener);
    atomic_init(&u->done, 0);
    u->have_conn = 0;
    u->accepts = 0;
    u->requests = 0;
    u->failed = 0;
    u->stopped = 0;
    u->req_body_bytes = 0;
    u->last_path[0] = '\0';
    u->last_method[0] = '\0';

    st = cfw_addr_resolve(&addr, "127.0.0.1", 0, CFW_ADDR_FAMILY_IPV4);
    if (st != CFW_OK) {
        return -1;
    }
    st = cfw_net_socket(AF_INET, SOCK_STREAM, 0, &u->listener);
    if (st != CFW_OK ||
        cfw_net_bind(&u->listener, &addr) != CFW_OK ||
        cfw_net_listen(&u->listener, 8) != CFW_OK ||
        cfw_net_local_addr(&u->listener, &local) != CFW_OK ||
        cfw_addr_port(&local, &u->port) != CFW_OK) {
        cfw_fd_close(&u->listener);
        return -1;
    }
    if (cfw_thread_create(&u->thread, cfw_hp_h2_upstream_run, u) !=
        CFW_OK) {
        cfw_fd_close(&u->listener);
        return -1;
    }
    return 0;
}

static void cfw_hp_h2_upstream_stop(cfw_hp_h2_upstream_t *u)
{
    int code = 0;
    if (u->stopped) {
        return;
    }
    atomic_store_explicit(&u->done, 1, memory_order_release);
    (void)cfw_thread_join(&u->thread, &code);
    if (u->have_conn) {
        cfw_http2_conn_free(&u->h2);
        u->have_conn = 0;
    }
    cfw_fd_close(&u->listener);
    u->stopped = 1;
}

/* Creates a proxy whose single upstream is the h2 fixture. */
static cfw_status_t cfw_hp_h2_proxy_create(cfw_http_proxy_t **out,
                                           cfw_hp_h2_upstream_t *u)
{
    cfw_http_proxy_options_t opts;
    cfw_http_proxy_upstream_t table[1];

    memset(&opts, 0, sizeof(opts));
    memset(table, 0, sizeof(table));
    table[0].host = "127.0.0.1";
    table[0].port = u->port;
    table[0].tls_ctx = NULL;
    table[0].use_http2 = 1;
    opts.upstreams = table;
    opts.upstream_count = 1;
    return cfw_http_proxy_create(out, &opts);
}

/* GET through an h2 upstream: response head is re-serialized as
 * HTTP/1.1 chunked, upstream sees :method/:path, and the connection
 * is reused for a second request (multiplexing). */
static int cfw_test_http_proxy_h2_upstream(void)
{
    cfw_hp_h2_upstream_t up;
    cfw_http_proxy_t *proxy = NULL;
    cfw_fd_t client;
    int rc = 1;
    char resp[8192];
    size_t resp_len = 0;
    static const char *req1 =
        "GET /h2path?q=1 HTTP/1.1\r\n"
        "host: upstream.example\r\n"
        "x-custom: fwd\r\n"
        "\r\n";
    static const char *req2 =
        "GET /second HTTP/1.1\r\n"
        "host: upstream.example\r\n"
        "\r\n";

    memset(&up, 0, sizeof(up));
    up.status = "200";
    up.body = "h2-body";
    CFW_HP_ASSERT(cfw_hp_h2_upstream_start(&up) == 0);
    CFW_HP_ASSERT(cfw_hp_h2_proxy_create(&proxy, &up) == CFW_OK);
    CFW_HP_ASSERT(cfw_hp_test_connect(cfw_http_proxy_port(proxy),
                                      &client) == CFW_OK);

    CFW_HP_ASSERT(cfw_hp_test_exchange(proxy, &client, req1, resp,
                                       sizeof(resp), &resp_len) == 0);
    CFW_HP_ASSERT(cfw_hp_test_has(resp, resp_len, "200"));
    CFW_HP_ASSERT(cfw_hp_test_has(resp, resp_len, "x-h2-upstream: yes"));
    CFW_HP_ASSERT(cfw_hp_test_has(resp, resp_len,
                                  "transfer-encoding: chunked"));
    CFW_HP_ASSERT(cfw_hp_test_has(resp, resp_len, "h2-body"));
    /* Hop-by-hop/managed headers must not leak downstream. */
    CFW_HP_ASSERT(!cfw_hp_test_has(resp, resp_len, "content-type:") ||
                  cfw_hp_test_has(resp, resp_len,
                                  "content-type: text/plain"));

    CFW_HP_ASSERT(cfw_hp_test_exchange(proxy, &client, req2, resp,
                                       sizeof(resp), &resp_len) == 0);
    /* Join before reading fixture state so the assertions do not race
     * the upstream thread. */
    cfw_hp_h2_upstream_stop(&up);
    /* Both requests multiplexed over one upstream h2 connection. */
    CFW_HP_ASSERT_EQ(up.requests, 2);
    CFW_HP_ASSERT_EQ(up.accepts, 1);
    CFW_HP_ASSERT(!up.failed);
    CFW_HP_ASSERT(strcmp(up.last_path, "/second") == 0);
    CFW_HP_ASSERT(strcmp(up.last_method, "GET") == 0);
    rc = 0;
cleanup:
    cfw_fd_close(&client);
    if (proxy != NULL) {
        cfw_http_proxy_destroy(proxy);
    }
    cfw_hp_h2_upstream_stop(&up);
    return rc;
}

/* POST body through an h2 upstream: the pull-style request source
 * feeds DATA frames; upstream counts the decoded bytes. */
static int cfw_test_http_proxy_h2_post(void)
{
    cfw_hp_h2_upstream_t up;
    cfw_http_proxy_t *proxy = NULL;
    cfw_fd_t client;
    int rc = 1;
    char resp[8192];
    size_t resp_len = 0;
    static const char body[] = "proxy-h2-upload-payload";
    char req[512];
    int n;

    memset(&up, 0, sizeof(up));
    up.status = "201";
    up.body = "created";
    CFW_HP_ASSERT(cfw_hp_h2_upstream_start(&up) == 0);
    CFW_HP_ASSERT(cfw_hp_h2_proxy_create(&proxy, &up) == CFW_OK);
    CFW_HP_ASSERT(cfw_hp_test_connect(cfw_http_proxy_port(proxy),
                                      &client) == CFW_OK);

    n = snprintf(req, sizeof(req),
                 "POST /submit HTTP/1.1\r\n"
                 "host: upstream.example\r\n"
                 "content-length: %zu\r\n"
                 "\r\n%s",
                 sizeof(body) - 1u, body);
    CFW_HP_ASSERT(n > 0 && (size_t)n < sizeof(req));

    CFW_HP_ASSERT(cfw_hp_test_exchange(proxy, &client, req, resp,
                                       sizeof(resp), &resp_len) == 0);
    cfw_hp_h2_upstream_stop(&up);
    CFW_HP_ASSERT(cfw_hp_test_has(resp, resp_len, "201"));
    CFW_HP_ASSERT(cfw_hp_test_has(resp, resp_len, "created"));
    CFW_HP_ASSERT_EQ(up.requests, 1);
    CFW_HP_ASSERT_EQ(up.req_body_bytes, sizeof(body) - 1u);
    CFW_HP_ASSERT(strcmp(up.last_method, "POST") == 0);
    CFW_HP_ASSERT(!up.failed);
    rc = 0;
cleanup:
    cfw_fd_close(&client);
    if (proxy != NULL) {
        cfw_http_proxy_destroy(proxy);
    }
    cfw_hp_h2_upstream_stop(&up);
    return rc;
}

/* Mixed table: round-robin alternates h1 and h2 upstreams; each
 * protocol path carries its share of requests. */
static int cfw_test_http_proxy_mixed_protocols(void)
{
    cfw_hp_upstream_t h1up;
    cfw_hp_h2_upstream_t h2up;
    cfw_http_proxy_t *proxy = NULL;
    cfw_http_proxy_options_t opts;
    cfw_http_proxy_upstream_t table[2];
    cfw_fd_t client;
    int rc = 1;
    char resp[8192];
    size_t resp_len = 0;
    static const char *req =
        "GET /mix HTTP/1.1\r\n"
        "host: upstream.example\r\n"
        "\r\n";

    memset(&h1up, 0, sizeof(h1up));
    h1up.httpd.keep_alive = 0;
    h1up.httpd.responses[0] =
        "HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nh1";
    h1up.httpd.response_count = 1;
    memset(&h2up, 0, sizeof(h2up));
    h2up.status = "200";
    h2up.body = "h2";
    CFW_HP_ASSERT(cfw_hp_upstream_start(&h1up, 0) == 0);
    CFW_HP_ASSERT(cfw_hp_h2_upstream_start(&h2up) == 0);

    memset(&opts, 0, sizeof(opts));
    memset(table, 0, sizeof(table));
    table[0].host = "127.0.0.1";
    table[0].port = h1up.httpd.port;
    table[0].use_http2 = 0;
    table[1].host = "127.0.0.1";
    table[1].port = h2up.port;
    table[1].use_http2 = 1;
    opts.upstreams = table;
    opts.upstream_count = 2;
    CFW_HP_ASSERT(cfw_http_proxy_create(&proxy, &opts) == CFW_OK);
    CFW_HP_ASSERT(cfw_hp_test_connect(cfw_http_proxy_port(proxy),
                                      &client) == CFW_OK);

    /* Request 1 -> h1 upstream (round-robin cursor start). */
    CFW_HP_ASSERT(cfw_hp_test_exchange(proxy, &client, req, resp,
                                       sizeof(resp), &resp_len) == 0);
    /* Request 2 -> h2 upstream on the same downstream conn. */
    CFW_HP_ASSERT(cfw_hp_test_exchange(proxy, &client, req, resp,
                                       sizeof(resp), &resp_len) == 0);
    cfw_hp_h2_upstream_stop(&h2up);

    CFW_HP_ASSERT_EQ(h1up.httpd.request_count, 1);
    CFW_HP_ASSERT_EQ(h2up.requests, 1);
    CFW_HP_ASSERT(!h2up.failed);
    rc = 0;
cleanup:
    cfw_fd_close(&client);
    if (proxy != NULL) {
        cfw_http_proxy_destroy(proxy);
    }
    cfw_hp_h2_upstream_stop(&h2up);
    cfw_hp_upstream_stop(&h1up);
    return rc;
}

#if CFW_HAVE_TLS
static int cfw_test_http_proxy_tls_downstream(void);
#endif

static int cfw_test_http_proxy_max_upstreams(void)
{
    cfw_http_proxy_options_t opts;
    cfw_http_proxy_upstream_t table[65];
    cfw_http_proxy_t *proxy = NULL;
    uint16_t port;
    size_t i;
    int rc = 1;

    memset(&opts, 0, sizeof(opts));
    memset(table, 0, sizeof(table));
    port = cfw_hp_test_free_port();
    CFW_HP_ASSERT(port != 0);
    for (i = 0; i < 65; i++) {
        table[i].host = "127.0.0.1";
        table[i].port = port;
    }

    /* Exactly CFW_HP_MAX_UPSTREAMS (64) is accepted. */
    opts.upstreams = table;
    opts.upstream_count = 64;
    CFW_HP_ASSERT(cfw_http_proxy_create(&proxy, &opts) == CFW_OK);
    cfw_http_proxy_destroy(proxy);
    proxy = NULL;

    /* One past the cap is rejected. */
    opts.upstream_count = 65;
    CFW_HP_ASSERT(cfw_http_proxy_create(&proxy, &opts) ==
                  CFW_ERROR_INVALID_ARGUMENT);
    CFW_HP_ASSERT(proxy == NULL);
    rc = 0;
cleanup:
    if (proxy != NULL) {
        cfw_http_proxy_destroy(proxy);
    }
    return rc;
}

const cfw_test_case cfw_test_http_proxy_cases[] = {
    {"http_proxy_get_200", cfw_test_http_proxy_get_200},
    {"http_proxy_post_body", cfw_test_http_proxy_post_body},
    {"http_proxy_request_chunked", cfw_test_http_proxy_request_chunked},
    {"http_proxy_response_rewrite",
     cfw_test_http_proxy_response_rewrite},
    {"http_proxy_keepalive_reuse", cfw_test_http_proxy_keepalive_reuse},
    {"http_proxy_upstream_down", cfw_test_http_proxy_upstream_down},
    {"http_proxy_body_too_large", cfw_test_http_proxy_body_too_large},
    {"http_proxy_round_robin", cfw_test_http_proxy_round_robin},
    {"http_proxy_stream_large_chunked",
     cfw_test_http_proxy_stream_large_chunked},
    {"http_proxy_stream_http10", cfw_test_http_proxy_stream_http10},
    {"http_proxy_least_connections",
     cfw_test_http_proxy_least_connections},
    {"http_proxy_upstream_health",
     cfw_test_http_proxy_upstream_health},
    {"http_proxy_health_probe",
     cfw_test_http_proxy_health_probe},
    {"http_proxy_upgrade_tunnel",
     cfw_test_http_proxy_upgrade_tunnel},
    {"http_proxy_h2_upstream", cfw_test_http_proxy_h2_upstream},
    {"http_proxy_h2_post", cfw_test_http_proxy_h2_post},
    {"http_proxy_mixed_protocols",
     cfw_test_http_proxy_mixed_protocols},
    {"http_proxy_max_upstreams", cfw_test_http_proxy_max_upstreams},
#if CFW_HAVE_TLS
    {"http_proxy_tls_downstream", cfw_test_http_proxy_tls_downstream},
#endif
    {NULL, NULL},
};

#if CFW_HAVE_TLS

struct cfw_hp_tls_result {
    cfw_atomic_int done;
    cfw_status_t status;
    uint32_t status_code;
    char body[256];
    size_t body_len;
};

static void cfw_hp_tls_done(void *user,
                            const cfw_http_async_result_t *result)
{
    struct cfw_hp_tls_result *r = (struct cfw_hp_tls_result *)user;
    r->status = result->status;
    if (result->status == CFW_OK) {
        r->status_code = result->head.status_code;
        if (result->body.size > 0 &&
            result->body.size < sizeof(r->body)) {
            memcpy(r->body, result->body.data, result->body.size);
            r->body_len = result->body.size;
        }
    }
    atomic_store_explicit(&r->done, 1, memory_order_release);
}

static void cfw_hp_tls_path(char *out, size_t size, const char *name)
{
    snprintf(out, size, "%s/%s", CFW_TEST_TLS_DIR, name);
}

/* End-to-end: TLS downstream client -> cfw_http_proxy (TLS server
 * ctx) -> cleartext scripted upstream -> response back through TLS. */
static int cfw_test_http_proxy_tls_downstream(void)
{
    cfw_hp_upstream_t up;
    cfw_http_proxy_t *proxy = NULL;
    cfw_tls_ctx_t *server_ctx = NULL;
    cfw_tls_ctx_t *client_ctx = NULL;
    cfw_http_async_client_t *client = NULL;
    cfw_http_async_request_t req;
    cfw_addr_t addr;
    cfw_tls_ctx_options_t o;
    char certpath[512];
    char keypath[512];
    char capath[512];
    int rc = 1;
    int spins;
    struct cfw_hp_tls_result result;

    memset(&up, 0, sizeof(up));
    up.httpd.responses[0] =
        "HTTP/1.1 200 OK\r\ncontent-length: 11\r\n\r\n"
        "tls-origin!";
    up.httpd.response_count = 1;
    CFW_HP_ASSERT(cfw_hp_upstream_start(&up, 0) == 0);

    memset(&o, 0, sizeof(o));
    o.role = CFW_TLS_SERVER;
    cfw_hp_tls_path(certpath, sizeof(certpath), "server.crt");
    cfw_hp_tls_path(keypath, sizeof(keypath), "server.key");
    o.cert_file = certpath;
    o.key_file = keypath;
    CFW_HP_ASSERT(cfw_tls_ctx_create(&o, &server_ctx) == CFW_OK);

    memset(&o, 0, sizeof(o));
    o.role = CFW_TLS_CLIENT;
    cfw_hp_tls_path(capath, sizeof(capath), "ca.crt");
    o.ca_file = capath;
    o.verify_peer = 1;
    CFW_HP_ASSERT(cfw_tls_ctx_create(&o, &client_ctx) == CFW_OK);

    {
        cfw_http_proxy_options_t opts;
        cfw_http_proxy_upstream_t table[1];
        memset(&opts, 0, sizeof(opts));
        memset(table, 0, sizeof(table));
        table[0].host = "127.0.0.1";
        table[0].port = up.httpd.port;
        opts.upstreams = table;
        opts.upstream_count = 1;
        opts.tls_ctx = server_ctx;
        CFW_HP_ASSERT(cfw_http_proxy_create(&proxy, &opts) == CFW_OK);
    }

    {
        cfw_http_async_options_t copts;
        memset(&copts, 0, sizeof(copts));
        CFW_HP_ASSERT(cfw_http_async_client_create(&client, &copts) ==
                      CFW_OK);
    }
    CFW_HP_ASSERT(cfw_addr_from_str(&addr, "127.0.0.1",
                                    cfw_http_proxy_port(proxy)) ==
                  CFW_OK);

    memset(&result, 0, sizeof(result));
    atomic_init(&result.done, 0);
    memset(&req, 0, sizeof(req));
    req.remote = &addr;
    req.host = "localhost";
    req.tls_ctx = client_ctx;
    req.method = CFW_HTTP_METHOD_GET;
    req.target = "/tls";
    req.done = cfw_hp_tls_done;
    req.user = &result;
    CFW_HP_ASSERT(cfw_http_async_perform(client, &req) == CFW_OK);

    for (spins = 0; spins < 2000; spins++) {
        if (atomic_load_explicit(&result.done,
                                 memory_order_acquire) != 0) {
            break;
        }
        (void)cfw_http_proxy_step(proxy, NULL);
        (void)cfw_http_async_step(client, NULL);
        cfw_test_sleep_us(1000);
    }
    CFW_HP_ASSERT(atomic_load_explicit(&result.done,
                                       memory_order_acquire) != 0);
    CFW_HP_ASSERT(result.status == CFW_OK);
    CFW_HP_ASSERT(result.status_code == 200);
    CFW_HP_ASSERT(result.body_len == 11);
    CFW_HP_ASSERT(memcmp(result.body, "tls-origin!", 11) == 0);
    rc = 0;
cleanup:
    if (client != NULL) {
        cfw_http_async_client_destroy(client);
    }
    if (proxy != NULL) {
        cfw_http_proxy_destroy(proxy);
    }
    if (client_ctx != NULL) {
        cfw_tls_ctx_destroy(client_ctx);
    }
    if (server_ctx != NULL) {
        cfw_tls_ctx_destroy(server_ctx);
    }
    cfw_hp_upstream_stop(&up);
    return rc;
}

#endif /* CFW_HAVE_TLS */
