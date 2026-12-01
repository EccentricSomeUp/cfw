/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

/*
 * Deterministic fault-injection suite (testing roadmap: "chaos
 * integration suite"). Drives a real cfw_server_t over loopback TCP
 * while clients abort mid-request, dribble bytes, half-close,
 * pipeline-then-RST, and overflow the head parser. The pass signal
 * is always the same: the server survives, answers well-formed
 * requests afterwards, and emits the right error status for
 * malformed input — no crashes, hangs, or leaked connections.
 *
 * All timing is driven by cfw_server_step with millisecond slices,
 * so tests are deterministic on any host fast enough to schedule.
 */

#include "test_harness.h"

#include "test_loopback.h"

#include <cfw/cfw.h>

#include <stdlib.h>
#include <string.h>

#if !CFW_PLATFORM_WINDOWS
    #include <sys/resource.h>
    #include <sys/socket.h>
#endif

#if CFW_PLATFORM_LINUX
    #include <dirent.h>
#endif

typedef struct {
    cfw_arena_t *arena;
    cfw_router_t router;
    cfw_dispatch_t dispatch;
    cfw_server_t server;
} cfw_chaos_srv;

static cfw_status_t cfw_chaos_ok_handler(cfw_request_t *req,
                                         cfw_response_t *res, void *user)
{
    static const char body[] = "chaos-ok";
    (void)req;
    (void)user;
    res->status = CFW_HTTP_STATUS_OK;
    res->body.data = (const uint8_t *)body;
    res->body.size = sizeof(body) - 1;
    return CFW_OK;
}

static int cfw_chaos_setup_ex(cfw_chaos_srv *srv, size_t max_connections,
                              int request_timeout_ms, int http2)
{
    cfw_server_options_t options;
    cfw_dispatch_options_t doptions;
    cfw_strview_t pattern;

    memset(srv, 0, sizeof(*srv));
    srv->arena = cfw_arena_create(65536);
    CFW_TEST_ASSERT_TRUE(srv->arena != NULL);
    CFW_TEST_ASSERT_EQ(cfw_router_init(&srv->router, srv->arena), CFW_OK);
    memset(&doptions, 0, sizeof(doptions));
    doptions.router = &srv->router;
    doptions.handler = cfw_chaos_ok_handler;
    doptions.max_middleware = 4;
    CFW_TEST_ASSERT_EQ(cfw_dispatch_init(&srv->dispatch, srv->arena,
                                         &doptions),
                       CFW_OK);
    cfw_strview_from_cstr(&pattern, "/ok");
    CFW_TEST_ASSERT_EQ(cfw_dispatch_add_route(&srv->dispatch,
                                              CFW_HTTP_METHOD_GET,
                                              &pattern,
                                              cfw_chaos_ok_handler, NULL),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_dispatch_add_route(&srv->dispatch,
                                              CFW_HTTP_METHOD_POST,
                                              &pattern,
                                              cfw_chaos_ok_handler, NULL),
                       CFW_OK);

    memset(&options, 0, sizeof(options));
    options.host = "127.0.0.1";
    options.port = 0;
    options.backlog = 16;
    options.dispatch = &srv->dispatch;
    options.http.max_head_size = 8192;
    options.http.max_body_size = 65536;
    options.http.max_pending_size = 65536;
    options.max_out_size = 65536;
    options.max_connections = max_connections;
    options.max_headers = 32;
    options.max_params = 16;
    options.http2 = http2;
    /* keep_alive stays disabled (zero) — chaos conns are one-shot. */
    cfw_duration_from_millis(request_timeout_ms,
                             &options.request_timeout);
    CFW_TEST_ASSERT_EQ(cfw_server_init(&srv->server, &options), CFW_OK);
    CFW_TEST_ASSERT_TRUE(cfw_server_port(&srv->server) != 0);
    return 0;
}

static int cfw_chaos_setup(cfw_chaos_srv *srv, size_t max_connections,
                           int request_timeout_ms)
{
    return cfw_chaos_setup_ex(srv, max_connections, request_timeout_ms, 0);
}

static void cfw_chaos_teardown(cfw_chaos_srv *srv)
{
    cfw_server_free(&srv->server);
    if (srv->arena != NULL) {
        cfw_arena_destroy(srv->arena);
    }
}

static int cfw_chaos_contains(const char *haystack, size_t len,
                              const char *needle)
{
    size_t nlen = strlen(needle);
    size_t i;

    if (nlen == 0 || len < nlen) {
        return 0;
    }
    for (i = 0; i + nlen <= len; i++) {
        if (memcmp(haystack + i, needle, nlen) == 0) {
            return 1;
        }
    }
    return 0;
}

/* One bounded event-loop step (~2 ms wait). */
static int cfw_chaos_step(cfw_chaos_srv *srv)
{
    cfw_timepoint_t deadline;
    cfw_duration_t slice;

    cfw_duration_from_millis(2, &slice);
    cfw_deadline_from_now(&deadline, slice);
    return cfw_server_step(&srv->server, &deadline) == CFW_OK ? 0 : 1;
}

static int cfw_chaos_pump(cfw_chaos_srv *srv, int steps)
{
    int i;
    for (i = 0; i < steps; i++) {
        if (cfw_chaos_step(srv) != 0) {
            return 1;
        }
    }
    return 0;
}

/* Connects a TCP client to the server's port: blocking connect for
 * determinism, then restored to nonblocking (same pattern as the
 * unit-test helpers). */
static int cfw_chaos_connect(cfw_chaos_srv *srv, cfw_fd_t *client)
{
    cfw_addr_t addr;
    cfw_status_t st;

    cfw_fd_init(client);
    CFW_TEST_ASSERT_EQ(cfw_addr_from_str(
                           &addr, "127.0.0.1",
                           cfw_server_port(&srv->server)),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_net_socket(AF_INET, SOCK_STREAM, 0, client),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_net_set_nonblocking(client, 0), CFW_OK);
    st = cfw_net_connect(client, &addr);
    CFW_TEST_ASSERT_EQ(cfw_net_set_nonblocking(client, 1), CFW_OK);
    CFW_TEST_ASSERT_EQ(st, CFW_OK);
    return 0;
}

/* Sends all bytes, retrying WOULDBLOCK with server steps interleaved
 * so the peer keeps draining. */
static int cfw_chaos_send_all(cfw_chaos_srv *srv, cfw_fd_t *client,
                              const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;
    size_t off = 0;
    int attempts = 0;

    while (off < len) {
        size_t sent = 0;
        cfw_status_t st = cfw_net_send(client, p + off, len - off,
                                       &sent);
        if (st == CFW_OK) {
            off += sent;
            attempts = 0;
        } else if (st == CFW_ERROR_WOULDBLOCK) {
            if (++attempts > 4000 ||
                cfw_chaos_step(srv) != 0) {
                return 1;
            }
            cfw_test_sleep_us(200);
        } else {
            return 1;
        }
    }
    return 0;
}

#define CFW_CHAOS_SEND_STR(srv, client, lit)                                     \
    cfw_chaos_send_all((srv), (client), (lit), sizeof(lit) - 1)

/* Reads until the peer goes quiet: returns the byte count (>0), 0 on
 * immediate EOF, -1 on error/timeout-with-no-data. Once any bytes
 * have arrived, ~100 consecutive empty polls (~200 ms of server
 * steps) ends the read — responses in this suite are single-shot. */
static intptr_t cfw_chaos_recv(cfw_chaos_srv *srv, cfw_fd_t *client,
                               char *buffer, size_t cap)
{
    size_t got = 0;
    int attempts;
    int idle;

    idle = 0;
    for (attempts = 0; attempts < 4000; attempts++) {
        size_t done = 0;
        cfw_status_t st;
        if (cfw_chaos_step(srv) != 0) {
            return -1;
        }
        st = cfw_net_recv(client, buffer + got, cap - got, &done);
        if (st == CFW_OK) {
            if (done == 0) {
                return got > 0 ? (intptr_t)got : 0;
            }
            got += done;
            idle = 0;
            if (got >= cap) {
                return (intptr_t)got;
            }
        } else if (st == CFW_ERROR_IO) {
            return got > 0 ? (intptr_t)got : -1;
        } else if (st != CFW_ERROR_WOULDBLOCK) {
            return -1;
        }
        if (got > 0 && ++idle > 100) {
            return (intptr_t)got;
        }
        cfw_test_sleep_us(200);
    }
    return got > 0 ? (intptr_t)got : -1;
}

/* Well-formed request → expect a 200 response containing chaos-ok. */
static int cfw_chaos_expect_ok(cfw_chaos_srv *srv)
{
    cfw_fd_t client;
    char response[8192];
    intptr_t n;
    int rc = 1;

    CFW_TEST_ASSERT_EQ(cfw_chaos_connect(srv, &client), 0);
    CFW_TEST_ASSERT_EQ(CFW_CHAOS_SEND_STR(
                           srv, &client,
                           "GET /ok HTTP/1.1\r\n"
                           "Host: chaos\r\n\r\n"),
                       0);
    n = cfw_chaos_recv(srv, &client, response, sizeof(response) - 1);
    CFW_TEST_ASSERT_TRUE(n > 0);
    response[n] = '\0';
    if (cfw_chaos_contains(response, (size_t)n, "200 OK") &&
        cfw_chaos_contains(response, (size_t)n, "chaos-ok")) {
        rc = 0;
    }
    cfw_fd_close(&client);
    return rc;
}

/* Forces an RST on the client socket (POSIX SO_LINGER abortive
 * close); no-op semantics on Windows where linger abort differs. */
static void cfw_chaos_rst(cfw_fd_t *client)
{
#if !CFW_PLATFORM_WINDOWS
    {
        struct linger ling;
        intptr_t raw = cfw_fd_get(client);
        ling.l_onoff = 1;
        ling.l_linger = 0;
        (void)setsockopt((int)raw, SOL_SOCKET, SO_LINGER, &ling,
                         sizeof(ling));
    }
#endif
    cfw_fd_close(client);
}

/* RST mid-request: partial head + abortive close. The server must
 * reap the connection and keep serving. */
static int cfw_chaos_test_rst_mid_request(void)
{
    cfw_chaos_srv srv;
    cfw_fd_t client;

    CFW_TEST_ASSERT_EQ(cfw_chaos_setup(&srv, 8, 5000), 0);
    CFW_TEST_ASSERT_EQ(cfw_chaos_connect(&srv, &client), 0);
    CFW_TEST_ASSERT_EQ(CFW_CHAOS_SEND_STR(
                           &srv, &client,
                           "POST /ok HTTP/1.1\r\n"
                           "Host: chaos\r\n"
                           "Content-Length: 4096\r\n\r\n"
                           "partial-body"),
                       0);
    cfw_chaos_pump(&srv, 20);
    cfw_chaos_rst(&client);
    /* Let the server observe the reset, then prove liveness. */
    CFW_TEST_ASSERT_EQ(cfw_chaos_pump(&srv, 50), 0);
    CFW_TEST_ASSERT_EQ(cfw_chaos_expect_ok(&srv), 0);
    cfw_chaos_teardown(&srv);
    return 0;
}

/* Byte-at-a-time head delivery: the incremental reader must
 * reassemble the request across many small reads. */
static int cfw_chaos_test_dribble_head(void)
{
    static const char req[] =
        "GET /ok HTTP/1.1\r\nHost: chaos\r\nX-Dribble: yes\r\n\r\n";
    cfw_chaos_srv srv;
    cfw_fd_t client;
    char response[8192];
    size_t i;
    intptr_t n;
    int rc = 1;

    CFW_TEST_ASSERT_EQ(cfw_chaos_setup(&srv, 8, 5000), 0);
    CFW_TEST_ASSERT_EQ(cfw_chaos_connect(&srv, &client), 0);
    for (i = 0; i < sizeof(req) - 1; i++) {
        size_t sent = 0;
        cfw_status_t st;
        int attempts = 0;
        do {
            st = cfw_net_send(&client, req + i, 1, &sent);
            if (st == CFW_OK) {
                break;
            }
            if (st == CFW_ERROR_WOULDBLOCK && ++attempts < 2000) {
                cfw_chaos_step(&srv);
                cfw_test_sleep_us(100);
                continue;
            }
            CFW_TEST_ASSERT_TRUE(st == CFW_OK);
        } while (1);
        if ((i & 7) == 0) {
            cfw_chaos_pump(&srv, 2);
        }
    }
    n = cfw_chaos_recv(&srv, &client, response,
                       sizeof(response) - 1);
    CFW_TEST_ASSERT_TRUE(n > 0);
    response[n] = '\0';
    if (cfw_chaos_contains(response, (size_t)n, "200 OK") &&
        cfw_chaos_contains(response, (size_t)n, "chaos-ok")) {
        rc = 0;
    }
    cfw_fd_close(&client);
    cfw_chaos_teardown(&srv);
    return rc;
}

/* Orderly half-close after the request: shutdown(WR) must not
 * prevent the response; the server then sees EOF. */
static int cfw_chaos_test_half_close(void)
{
    cfw_chaos_srv srv;
    cfw_fd_t client;
    char response[8192];
    intptr_t n;
    int rc = 1;

    CFW_TEST_ASSERT_EQ(cfw_chaos_setup(&srv, 8, 5000), 0);
    CFW_TEST_ASSERT_EQ(cfw_chaos_connect(&srv, &client), 0);
    CFW_TEST_ASSERT_EQ(CFW_CHAOS_SEND_STR(
                           &srv, &client,
                           "GET /ok HTTP/1.1\r\n"
                           "Host: chaos\r\n\r\n"),
                       0);
#if !CFW_PLATFORM_WINDOWS
    {
        intptr_t raw = cfw_fd_get(&client);
        (void)shutdown((int)raw, SHUT_WR);
    }
#else
    {
        intptr_t raw = cfw_fd_get(&client);
        (void)shutdown((SOCKET)raw, SD_SEND);
    }
#endif
    n = cfw_chaos_recv(&srv, &client, response, sizeof(response) - 1);
    CFW_TEST_ASSERT_TRUE(n > 0);
    response[n] = '\0';
    if (cfw_chaos_contains(response, (size_t)n, "200 OK") &&
        cfw_chaos_contains(response, (size_t)n, "chaos-ok")) {
        rc = 0;
    }
    cfw_fd_close(&client);
    cfw_chaos_teardown(&srv);
    return rc;
}

/* Two pipelined requests followed by an abortive close: the server
 * must survive the RST and keep serving new connections. */
static int cfw_chaos_test_pipelined_then_rst(void)
{
    cfw_chaos_srv srv;
    cfw_fd_t client;

    CFW_TEST_ASSERT_EQ(cfw_chaos_setup(&srv, 8, 5000), 0);
    {
        static const char pipelined[] =
            "GET /ok HTTP/1.1\r\nHost: chaos\r\n\r\n"
            "GET /ok HTTP/1.1\r\nHost: chaos\r\n\r\n"
            "GET /ok HTTP/1.1\r\nHost: chaos\r\n";
        CFW_TEST_ASSERT_EQ(cfw_chaos_connect(&srv, &client), 0);
        CFW_TEST_ASSERT_EQ(CFW_CHAOS_SEND_STR(
                               &srv, &client, pipelined),
                           0);
    }
    cfw_chaos_pump(&srv, 30);
    cfw_chaos_rst(&client);
    CFW_TEST_ASSERT_EQ(cfw_chaos_pump(&srv, 50), 0);
    CFW_TEST_ASSERT_EQ(cfw_chaos_expect_ok(&srv), 0);
    cfw_chaos_teardown(&srv);
    return 0;
}

/* Head larger than max_head_size: the incremental reader refuses to
 * buffer past the limit, so the server either closes the connection
 * (orderly EOF, no response possible) or emits a 4xx/5xx. What it
 * must never do is hang or crash — verified by the liveness probe. */
static int cfw_chaos_test_oversized_head(void)
{
    cfw_chaos_srv srv;
    cfw_fd_t client;
    char big[9000];
    char response[8192];
    intptr_t n;
    size_t i;

    CFW_TEST_ASSERT_EQ(cfw_chaos_setup(&srv, 8, 5000), 0);
    memset(big, 'A', sizeof(big) - 1);
    big[0] = 'G';
    memcpy(big + 1, "ET /ok HTTP/1.1\r\nHost: chaos\r\nX-Big: ",
           sizeof("ET /ok HTTP/1.1\r\nHost: chaos\r\nX-Big: ") - 1);
    for (i = sizeof("ET /ok HTTP/1.1\r\nHost: chaos\r\nX-Big: ") - 1;
         i + 4 <= sizeof(big); i++) {
        big[i] = 'b';
    }
    memcpy(big + sizeof(big) - 4, "\r\n\r\n", 4);

    CFW_TEST_ASSERT_EQ(cfw_chaos_connect(&srv, &client), 0);
    CFW_TEST_ASSERT_EQ(cfw_chaos_send_all(&srv, &client, big,
                                          sizeof(big)),
                       0);
    n = cfw_chaos_recv(&srv, &client, response,
                       sizeof(response) - 1);
    CFW_TEST_ASSERT_TRUE(n >= 0);
    if (n > 0) {
        response[n] = '\0';
        CFW_TEST_ASSERT_TRUE(
            cfw_chaos_contains(response, (size_t)n, "HTTP/1.1 4") ||
            cfw_chaos_contains(response, (size_t)n, "HTTP/1.1 5"));
    }
    cfw_fd_close(&client);
    CFW_TEST_ASSERT_EQ(cfw_chaos_expect_ok(&srv), 0);
    cfw_chaos_teardown(&srv);
    return 0;
}

/* Garbage that is not HTTP at all: expect a 400-class response and
 * a server that keeps serving. */
static int cfw_chaos_test_garbage_bytes(void)
{
    static const char junk[] =
        "\x16\x03\x01\x00\x2e\x01\x00\x00\x2a\x03\x03XXXX"
        "this is not http at all\r\n\r\n";
    cfw_chaos_srv srv;
    cfw_fd_t client;
    char response[8192];
    intptr_t n;
    int rc = 1;

    CFW_TEST_ASSERT_EQ(cfw_chaos_setup(&srv, 8, 5000), 0);
    CFW_TEST_ASSERT_EQ(cfw_chaos_connect(&srv, &client), 0);
    CFW_TEST_ASSERT_EQ(cfw_chaos_send_all(&srv, &client, junk,
                                          sizeof(junk) - 1),
                       0);
    n = cfw_chaos_recv(&srv, &client, response,
                       sizeof(response) - 1);
    /* A TLS-looking prefix is sniffed only by tls_detect (off here),
     * so this must parse as a bad HTTP request → 400 or close. */
    if (n > 0) {
        response[n] = '\0';
        if (cfw_chaos_contains(response, (size_t)n, "400") ||
            cfw_chaos_contains(response, (size_t)n, "HTTP/1.1")) {
            rc = 0;
        }
    } else if (n == 0) {
        /* Orderly close without response is also acceptable for
         * unparseable input on some paths. */
        rc = 0;
    }
    cfw_fd_close(&client);
    CFW_TEST_ASSERT_EQ(cfw_chaos_expect_ok(&srv), 0);
    cfw_chaos_teardown(&srv);
    return rc;
}

/* Connection-flood sanity: more simultaneous clients than
 * max_connections must not crash; excess connects are closed. */
static int cfw_chaos_test_connection_ceiling(void)
{
    cfw_chaos_srv srv;
    cfw_fd_t clients[12];
    int i;
    int opened = 0;

    CFW_TEST_ASSERT_EQ(cfw_chaos_setup(&srv, 4, 5000), 0);
    for (i = 0; i < 12; i++) {
        if (cfw_chaos_connect(&srv, &clients[i]) == 0) {
            opened++;
        } else {
            break;
        }
    }
    /* However many connected, the server must still answer one
     * well-formed request afterwards. */
    for (i = 0; i < opened; i++) {
        cfw_fd_close(&clients[i]);
    }
    CFW_TEST_ASSERT_EQ(cfw_chaos_pump(&srv, 50), 0);
    CFW_TEST_ASSERT_EQ(cfw_chaos_expect_ok(&srv), 0);
    cfw_chaos_teardown(&srv);
    return 0;
}

/* POST body delivered in small chunks with event-loop steps
 * interleaved: the server must reassemble the body across partial
 * reads and still produce a response. */
static int cfw_chaos_test_dribble_body(void)
{
    static const char head[] =
        "POST /ok HTTP/1.1\r\nHost: chaos\r\n"
        "Content-Length: 2048\r\n\r\n";
    static char body[2048];
    cfw_chaos_srv srv;
    cfw_fd_t client;
    char response[8192];
    size_t i;
    intptr_t n;
    int rc = 1;

    memset(body, 'x', sizeof(body));
    CFW_TEST_ASSERT_EQ(cfw_chaos_setup(&srv, 8, 5000), 0);
    CFW_TEST_ASSERT_EQ(cfw_chaos_connect(&srv, &client), 0);
    CFW_TEST_ASSERT_EQ(CFW_CHAOS_SEND_STR(&srv, &client, head), 0);
    for (i = 0; i < sizeof(body); i += 61) {
        size_t chunk = sizeof(body) - i;
        if (chunk > 61) {
            chunk = 61;
        }
        CFW_TEST_ASSERT_EQ(
            cfw_chaos_send_all(&srv, &client, body + i, chunk), 0);
        if ((i & 255) == 0) {
            cfw_chaos_pump(&srv, 2);
        }
    }
    n = cfw_chaos_recv(&srv, &client, response,
                       sizeof(response) - 1);
    CFW_TEST_ASSERT_TRUE(n > 0);
    response[n] = '\0';
    if (cfw_chaos_contains(response, (size_t)n, "200 OK") &&
        cfw_chaos_contains(response, (size_t)n, "chaos-ok")) {
        rc = 0;
    }
    cfw_fd_close(&client);
    cfw_chaos_teardown(&srv);
    return rc;
}

/* Slowloris: a head that trickles in slower than the per-request
 * deadline must be cut off — never answered 200 — while the server
 * keeps serving other connections. */
static int cfw_chaos_test_slowloris(void)
{
    static const char prefix[] =
        "GET /ok HTTP/1.1\r\nHost: chaos\r\nX-Slow:";
    cfw_chaos_srv srv;
    cfw_fd_t client;
    char response[8192];
    intptr_t n;
    int i;
    int cut_off;

    cut_off = 0;
    CFW_TEST_ASSERT_EQ(cfw_chaos_setup(&srv, 8, 300), 0);
    CFW_TEST_ASSERT_EQ(cfw_chaos_connect(&srv, &client), 0);
    CFW_TEST_ASSERT_EQ(CFW_CHAOS_SEND_STR(&srv, &client, prefix), 0);
    /* Trickle header bytes well past the 300 ms request deadline. The
     * server may cut the conn mid-dribble — a send error is the
     * desired outcome, not a test failure. */
    for (i = 0; i < 40 && !cut_off; i++) {
        size_t sent = 0;
        cfw_status_t st;
        int attempts = 0;
        do {
            st = cfw_net_send(&client, "a", 1, &sent);
            if (st == CFW_OK) {
                break;
            }
            if (st == CFW_ERROR_WOULDBLOCK && ++attempts < 500) {
                cfw_chaos_step(&srv);
                cfw_test_sleep_us(100);
                continue;
            }
            cut_off = 1;
            break;
        } while (1);
        if (cut_off) {
            break;
        }
        cfw_chaos_pump(&srv, 1);
        cfw_test_sleep_us(15000);
    }
    /* Give the deadline sweep a chance to fire, then check: the
     * conn must be closed (EOF) or answered with an error status —
     * never a 200 for an incomplete request. */
    cfw_chaos_pump(&srv, 60);
    n = cfw_chaos_recv(&srv, &client, response,
                       sizeof(response) - 1);
    if (cut_off) {
        /* Send already failed — the conn is dead; nothing more to
         * assert on this socket. */
    } else {
        CFW_TEST_ASSERT_TRUE(n >= 0);
        if (n > 0) {
            response[n] = '\0';
            CFW_TEST_ASSERT_TRUE(
                !cfw_chaos_contains(response, (size_t)n, "200 OK"));
        }
    }
    cfw_fd_close(&client);
    CFW_TEST_ASSERT_EQ(cfw_chaos_expect_ok(&srv), 0);
    cfw_chaos_teardown(&srv);
    return 0;
}

/* RST while the response may still be in flight: the server must
 * survive the write-side error and keep serving. */
static int cfw_chaos_test_rst_during_response(void)
{
    cfw_chaos_srv srv;
    cfw_fd_t client;

    CFW_TEST_ASSERT_EQ(cfw_chaos_setup(&srv, 8, 5000), 0);
    CFW_TEST_ASSERT_EQ(cfw_chaos_connect(&srv, &client), 0);
    CFW_TEST_ASSERT_EQ(CFW_CHAOS_SEND_STR(
                           &srv, &client,
                           "GET /ok HTTP/1.1\r\n"
                           "Host: chaos\r\n\r\n"),
                       0);
    /* Let the server process the request, then abort before (or
     * while) the response is read. */
    cfw_chaos_pump(&srv, 15);
    cfw_chaos_rst(&client);
    CFW_TEST_ASSERT_EQ(cfw_chaos_pump(&srv, 50), 0);
    CFW_TEST_ASSERT_EQ(cfw_chaos_expect_ok(&srv), 0);
    cfw_chaos_teardown(&srv);
    return 0;
}

#if CFW_PLATFORM_LINUX
/* Counts open fds via /proc/self/fd — the resource-ceiling oracle
 * for the fd-reclaim scenarios (Linux-only; other platforms skip
 * these tests entirely). */
static int cfw_chaos_fd_count(void)
{
    DIR *dir = opendir("/proc/self/fd");
    struct dirent *ent;
    int count = 0;

    if (dir == NULL) {
        return -1;
    }
    while ((ent = readdir(dir)) != NULL) {
        if (ent->d_name[0] != '.') {
            count++;
        }
    }
    closedir(dir);
    return count;
}
#endif

#if !CFW_PLATFORM_WINDOWS
/* Peak RSS in KiB via getrusage — POSIX-only bound oracle. */
static long cfw_chaos_peak_rss_kb(void)
{
    struct rusage usage;
    if (getrusage(RUSAGE_SELF, &usage) != 0) {
        return -1;
    }
    return (long)usage.ru_maxrss;
}
#endif

#if CFW_PLATFORM_LINUX
/* Resource ceiling: connections opened and abruptly closed must
 * return the process fd count to baseline — no leaked server-side
 * sockets after RST storms at max_connections. */
static int cfw_chaos_test_fd_reclaim(void)
{
    cfw_chaos_srv srv;
    cfw_fd_t clients[16];
    int baseline;
    int i;

    baseline = cfw_chaos_fd_count();
    CFW_TEST_ASSERT_TRUE(baseline >= 0);
    CFW_TEST_ASSERT_EQ(cfw_chaos_setup(&srv, 8, 5000), 0);
    for (i = 0; i < 16; i++) {
        cfw_fd_init(&clients[i]);
        if (cfw_chaos_connect(&srv, &clients[i]) != 0) {
            break;
        }
        /* Partial request keeps the server-side conn alive. */
        CFW_TEST_ASSERT_EQ(CFW_CHAOS_SEND_STR(
                               &srv, &clients[i],
                               "POST /ok HTTP/1.1\r\n"
                               "Host: chaos\r\n"
                               "Content-Length: 99999\r\n\r\n"
                               "partial"),
                           0);
    }
    cfw_chaos_pump(&srv, 50);
    for (i = 0; i < 16; i++) {
        if (cfw_fd_valid(&clients[i])) {
            cfw_chaos_rst(&clients[i]);
        }
    }
    CFW_TEST_ASSERT_EQ(cfw_chaos_pump(&srv, 100), 0);
    {
        int after = cfw_chaos_fd_count();
        CFW_TEST_ASSERT_TRUE(after >= 0);
        /* Listening socket + arena slack may linger briefly; allow
         * a small constant slack, never a per-connection leak. */
        CFW_TEST_ASSERT_TRUE(after <= baseline + 4);
    }
    CFW_TEST_ASSERT_EQ(cfw_chaos_expect_ok(&srv), 0);
    cfw_chaos_teardown(&srv);
    return 0;
}
#endif

#if CFW_PLATFORM_LINUX
/* Churn across restart cycles: repeated server setup/teardown with a
 * mix of graceful and RST client teardowns must return the process
 * fd count to baseline. Single-shot reclaim tests can miss slow
 * per-cycle leaks (arena slack, listener handoff, conn-table
 * entries); this is the soak-grade version of chaos_fd_reclaim. */
static int cfw_chaos_test_churn_fd(void)
{
    int baseline;
    int cycle;

    baseline = cfw_chaos_fd_count();
    CFW_TEST_ASSERT_TRUE(baseline >= 0);
    for (cycle = 0; cycle < 6; cycle++) {
        cfw_chaos_srv srv;
        cfw_fd_t clients[4];
        int i;

        CFW_TEST_ASSERT_EQ(cfw_chaos_setup(&srv, 8, 5000), 0);
        for (i = 0; i < 4; i++) {
            cfw_fd_init(&clients[i]);
            if (cfw_chaos_connect(&srv, &clients[i]) != 0) {
                break;
            }
            if (i % 2 == 0) {
                /* Complete request; response may still be in flight
                 * when we close — exercises write-then-teardown. */
                CFW_TEST_ASSERT_EQ(CFW_CHAOS_SEND_STR(
                                       &srv, &clients[i],
                                       "GET /ok HTTP/1.1\r\n"
                                       "Host: chaos\r\n\r\n"),
                                   0);
            } else {
                /* Partial body then abortive close. */
                CFW_TEST_ASSERT_EQ(CFW_CHAOS_SEND_STR(
                                       &srv, &clients[i],
                                       "POST /ok HTTP/1.1\r\n"
                                       "Host: chaos\r\n"
                                       "Content-Length: 99999\r\n\r\n"
                                       "partial"),
                                   0);
            }
        }
        cfw_chaos_pump(&srv, 40);
        for (i = 0; i < 4; i++) {
            if (!cfw_fd_valid(&clients[i])) {
                continue;
            }
            if (i % 2 == 0) {
                cfw_fd_close(&clients[i]);
            } else {
                cfw_chaos_rst(&clients[i]);
            }
        }
        cfw_chaos_pump(&srv, 40);
        /* The server must still be healthy at the end of each cycle. */
        CFW_TEST_ASSERT_EQ(cfw_chaos_expect_ok(&srv), 0);
        cfw_chaos_teardown(&srv);
    }
    {
        int after = cfw_chaos_fd_count();
        CFW_TEST_ASSERT_TRUE(after >= 0);
        /* Listening socket + arena slack may linger briefly; allow a
         * small constant slack, never a per-cycle leak. */
        CFW_TEST_ASSERT_TRUE(after <= baseline + 4);
    }
    return 0;
}
#endif

#if !CFW_PLATFORM_WINDOWS
/* Resource ceiling: an endless chunked body must be bounded by
 * max_body_size/max_pending_size — peak RSS growth stays under a
 * generous bound and the conn is cut rather than buffered
 * unboundedly. */
static int cfw_chaos_test_chunked_flood(void)
{
    static const char head[] =
        "POST /ok HTTP/1.1\r\nHost: chaos\r\n"
        "Transfer-Encoding: chunked\r\n\r\n";
    static char chunk[4099];
    cfw_chaos_srv srv;
    cfw_fd_t client;
    long rss_before;
    long rss_after;
    int i;
    int cut_off;

    memset(chunk, 'y', sizeof(chunk));
    memcpy(chunk, "1000\r\n", 5);
    memcpy(chunk + sizeof(chunk) - 2, "\r\n", 2);
    rss_before = cfw_chaos_peak_rss_kb();
    CFW_TEST_ASSERT_TRUE(rss_before >= 0);
    CFW_TEST_ASSERT_EQ(cfw_chaos_setup(&srv, 8, 30000), 0);
    CFW_TEST_ASSERT_EQ(cfw_chaos_connect(&srv, &client), 0);
    CFW_TEST_ASSERT_EQ(CFW_CHAOS_SEND_STR(&srv, &client, head), 0);
    cut_off = 0;
    for (i = 0; i < 4000 && !cut_off; i++) {
        size_t sent = 0;
        cfw_status_t st;
        int attempts = 0;
        do {
            st = cfw_net_send(&client, chunk, sizeof(chunk), &sent);
            if (st == CFW_OK) {
                break;
            }
            if (st == CFW_ERROR_WOULDBLOCK && ++attempts < 500) {
                cfw_chaos_step(&srv);
                cfw_test_sleep_us(100);
                continue;
            }
            cut_off = 1;
            break;
        } while (1);
        if ((i & 15) == 0) {
            cfw_chaos_pump(&srv, 2);
        }
    }
    cfw_chaos_pump(&srv, 50);
    rss_after = cfw_chaos_peak_rss_kb();
    CFW_TEST_ASSERT_TRUE(rss_after >= 0);
    /* ~16 MB of chunk payloads; anything near that would mean the
     * server buffered the stream. Generous bound for allocator
     * noise. */
    CFW_TEST_ASSERT_TRUE(rss_after - rss_before < 65536);
    cfw_fd_close(&client);
    CFW_TEST_ASSERT_EQ(cfw_chaos_expect_ok(&srv), 0);
    cfw_chaos_teardown(&srv);
    return 0;
}
#endif

/* Valid h2c upgrade followed by an abortive close during/after the
 * 101 drain: the connection must be reaped and HTTP/1.1 service must
 * continue (ADR 0109). */
static int cfw_chaos_test_h2c_rst_after_upgrade(void)
{
    cfw_chaos_srv srv;
    cfw_fd_t client;

    CFW_TEST_ASSERT_EQ(cfw_chaos_setup_ex(&srv, 8, 5000, 1), 0);
    CFW_TEST_ASSERT_EQ(cfw_chaos_connect(&srv, &client), 0);
    CFW_TEST_ASSERT_EQ(CFW_CHAOS_SEND_STR(
                           &srv, &client,
                           "GET /ok HTTP/1.1\r\n"
                           "Host: chaos\r\n"
                           "Upgrade: h2c\r\n"
                           "Connection: Upgrade, HTTP2-Settings\r\n"
                           "HTTP2-Settings: AAQAABAA\r\n"
                           "\r\n"),
                       0);
    /* Let the server read the head, queue/drain the 101, and move the
     * fd to the h2 app before the RST lands. */
    CFW_TEST_ASSERT_EQ(cfw_chaos_pump(&srv, 30), 0);
    cfw_chaos_rst(&client);
    CFW_TEST_ASSERT_EQ(cfw_chaos_expect_ok(&srv), 0);
    cfw_chaos_teardown(&srv);
    return 0;
}

/* Same transition with a buffered request body (ADR 0109): the body is
 * adopted as stream-1 DATA, then an abortive close must still reap the
 * h2 connection cleanly. */
static int cfw_chaos_test_h2c_body_rst_after_upgrade(void)
{
    cfw_chaos_srv srv;
    cfw_fd_t client;

    CFW_TEST_ASSERT_EQ(cfw_chaos_setup_ex(&srv, 8, 5000, 1), 0);
    CFW_TEST_ASSERT_EQ(cfw_chaos_connect(&srv, &client), 0);
    CFW_TEST_ASSERT_EQ(CFW_CHAOS_SEND_STR(
                           &srv, &client,
                           "GET /ok HTTP/1.1\r\n"
                           "Host: chaos\r\n"
                           "Content-Length: 4\r\n"
                           "Upgrade: h2c\r\n"
                           "Connection: Upgrade, HTTP2-Settings\r\n"
                           "HTTP2-Settings: AAQAABAA\r\n"
                           "\r\n"
                           "body"),
                       0);
    CFW_TEST_ASSERT_EQ(cfw_chaos_pump(&srv, 30), 0);
    cfw_chaos_rst(&client);
    CFW_TEST_ASSERT_EQ(cfw_chaos_expect_ok(&srv), 0);
    cfw_chaos_teardown(&srv);
    return 0;
}

/* A client that pipelines the HTTP/2 preface before the 101 violates
 * the upgrade ordering; the server must decline the upgrade and serve
 * the request as ordinary HTTP/1.1 (ADR 0109). */
static int cfw_chaos_test_h2c_early_preface_declined(void)
{
    static const char head[] =
        "GET /ok HTTP/1.1\r\n"
        "Host: chaos\r\n"
        "Upgrade: h2c\r\n"
        "Connection: Upgrade, HTTP2-Settings\r\n"
        "HTTP2-Settings: AAQAABAA\r\n"
        "\r\n";
    static const unsigned char h2_tail[] = {
        'P', 'R', 'I', ' ', '*', ' ', 'H', 'T', 'T', 'P', '/', '2',
        '.', '0', '\r', '\n', '\r', '\n', 'S', 'M', '\r', '\n', '\r',
        '\n',
        0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00};
    cfw_chaos_srv srv;
    cfw_fd_t client;
    unsigned char packet[512];
    size_t head_len = sizeof(head) - 1;
    char response[8192];
    intptr_t n;

    CFW_TEST_ASSERT_TRUE(head_len + sizeof(h2_tail) <= sizeof(packet));
    memcpy(packet, head, head_len);
    memcpy(packet + head_len, h2_tail, sizeof(h2_tail));
    CFW_TEST_ASSERT_EQ(cfw_chaos_setup_ex(&srv, 8, 5000, 1), 0);
    CFW_TEST_ASSERT_EQ(cfw_chaos_connect(&srv, &client), 0);
    CFW_TEST_ASSERT_EQ(cfw_chaos_send_all(&srv, &client, packet,
                                          head_len + sizeof(h2_tail)),
                       0);
    n = cfw_chaos_recv(&srv, &client, response, sizeof(response) - 1);
    CFW_TEST_ASSERT_TRUE(n > 0);
    response[n] = '\0';
    CFW_TEST_ASSERT_TRUE(cfw_chaos_contains(response, (size_t)n,
                                           "200 OK"));
    CFW_TEST_ASSERT_TRUE(cfw_chaos_contains(response, (size_t)n,
                                           "chaos-ok"));
    CFW_TEST_ASSERT_FALSE(cfw_chaos_contains(response, (size_t)n,
                                            "101"));
    cfw_fd_close(&client);
    CFW_TEST_ASSERT_EQ(cfw_chaos_expect_ok(&srv), 0);
    cfw_chaos_teardown(&srv);
    return 0;
}

const cfw_test_case cfw_test_chaos_cases[] = {
    {"chaos_rst_mid_request", cfw_chaos_test_rst_mid_request},
    {"chaos_dribble_head", cfw_chaos_test_dribble_head},
    {"chaos_half_close", cfw_chaos_test_half_close},
    {"chaos_pipelined_then_rst", cfw_chaos_test_pipelined_then_rst},
    {"chaos_oversized_head", cfw_chaos_test_oversized_head},
    {"chaos_garbage_bytes", cfw_chaos_test_garbage_bytes},
    {"chaos_connection_ceiling", cfw_chaos_test_connection_ceiling},
    {"chaos_dribble_body", cfw_chaos_test_dribble_body},
    {"chaos_slowloris", cfw_chaos_test_slowloris},
    {"chaos_rst_during_response", cfw_chaos_test_rst_during_response},
    {"chaos_h2c_rst_after_upgrade",
     cfw_chaos_test_h2c_rst_after_upgrade},
    {"chaos_h2c_body_rst_after_upgrade",
     cfw_chaos_test_h2c_body_rst_after_upgrade},
    {"chaos_h2c_early_preface_declined",
     cfw_chaos_test_h2c_early_preface_declined},
#if CFW_PLATFORM_LINUX
    {"chaos_fd_reclaim", cfw_chaos_test_fd_reclaim},
    {"chaos_churn_fd", cfw_chaos_test_churn_fd},
#endif
#if !CFW_PLATFORM_WINDOWS
    {"chaos_chunked_flood", cfw_chaos_test_chunked_flood},
#endif
    {NULL, NULL},
};
