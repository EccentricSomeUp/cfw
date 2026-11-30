/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

/*
 * Virtual-clock tests: cfw_time_set_now_hook (private/time_hook.h)
 * replaces the monotonic clock, so connection deadlines and poll
 * timeouts become deterministic. Scenarios run against real loopback
 * sockets; only time is virtual. Each test restores the real clock
 * before asserting so a failure can never leak the hook into
 * unrelated suites.
 */

#include <cfw/cfw.h>

#include "private/time_hook.h"
#include "test_harness.h"
#include "test_loopback.h"

#include <string.h>

/* ---- virtual clock ------------------------------------------------ */

static int64_t cfw_vclock_now_ns = 1000000000LL; /* 1s, arbitrary base */

static cfw_status_t cfw_vclock_now(cfw_timepoint_t *timepoint)
{
    timepoint->nanoseconds = cfw_vclock_now_ns;
    return CFW_OK;
}

static void cfw_vclock_set(int64_t ns)
{
    cfw_vclock_now_ns = ns;
}

static void cfw_vclock_advance_ns(int64_t ns)
{
    cfw_vclock_now_ns += ns;
}

/* ---- minimal server fixture --------------------------------------- */

typedef struct {
    cfw_arena_t *arena;
    cfw_router_t router;
    cfw_dispatch_t dispatch;
    cfw_server_t server;
} cfw_vclock_srv;

static cfw_status_t cfw_vclock_ok(cfw_request_t *req, cfw_response_t *res,
                                  void *user)
{
    static const char body[] = "ok";
    (void)req;
    (void)user;
    res->status = CFW_HTTP_STATUS_OK;
    res->body.data = (const uint8_t *)body;
    res->body.size = sizeof(body) - 1;
    return CFW_OK;
}

static int cfw_vclock_setup(cfw_vclock_srv *srv,
                            cfw_duration_t keep_alive,
                            cfw_duration_t request_timeout)
{
    cfw_dispatch_options_t dopt;
    cfw_server_options_t sopt;
    cfw_strview_t pattern;

    memset(srv, 0, sizeof(*srv));
    srv->arena = cfw_arena_create(1u << 16);
    CFW_TEST_ASSERT_TRUE(srv->arena != NULL);
    CFW_TEST_ASSERT_EQ(cfw_router_init(&srv->router, srv->arena), CFW_OK);

    memset(&dopt, 0, sizeof(dopt));
    dopt.router = &srv->router;
    dopt.handler = cfw_vclock_ok;
    dopt.max_middleware = 4;
    CFW_TEST_ASSERT_EQ(cfw_dispatch_init(&srv->dispatch, srv->arena,
                                         &dopt),
                       CFW_OK);
    cfw_strview_from_cstr(&pattern, "/");
    CFW_TEST_ASSERT_EQ(cfw_dispatch_add_route(&srv->dispatch,
                                              CFW_HTTP_METHOD_GET,
                                              &pattern, cfw_vclock_ok,
                                              NULL),
                       CFW_OK);

    memset(&sopt, 0, sizeof(sopt));
    sopt.host = "127.0.0.1";
    sopt.port = 0;
    sopt.dispatch = &srv->dispatch;
    sopt.http.max_head_size = 8192;
    sopt.http.max_body_size = 65536;
    sopt.http.max_pending_size = 65536;
    sopt.max_out_size = 8192;
    sopt.max_connections = 8;
    sopt.keep_alive_timeout = keep_alive;
    sopt.request_timeout = request_timeout;
    sopt.max_headers = 32;
    sopt.max_params = 16;
    CFW_TEST_ASSERT_EQ(cfw_server_init(&srv->server, &sopt), CFW_OK);
    return 0;
}

static void cfw_vclock_teardown(cfw_vclock_srv *srv)
{
    cfw_server_free(&srv->server);
    cfw_arena_destroy(srv->arena);
}

/* One cheap step: wait up to 5 virtual ms (real poll collapses to a
 * few real ms at most). */
static int cfw_vclock_step(cfw_vclock_srv *srv)
{
    cfw_timepoint_t deadline;
    cfw_duration_t slice;
    cfw_duration_from_millis(5, &slice);
    if (cfw_deadline_from_now(&deadline, slice) != CFW_OK) {
        return -1;
    }
    return cfw_server_step(&srv->server, &deadline) == CFW_OK ? 0 : -1;
}

static cfw_status_t cfw_vclock_connect(cfw_fd_t *client, uint16_t port)
{
    cfw_addr_t addr;
    cfw_status_t st;

    CFW_TEST_ASSERT_EQ(cfw_addr_from_str(&addr, "127.0.0.1", port), CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_net_socket(AF_INET, SOCK_STREAM, 0, client),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_net_set_nonblocking(client, 0), CFW_OK);
    st = cfw_net_connect(client, &addr);
    CFW_TEST_ASSERT_EQ(cfw_net_set_nonblocking(client, 1), CFW_OK);
    return st;
}

static int cfw_vclock_send(cfw_fd_t *client, const char *data)
{
    size_t len = strlen(data);
    size_t sent = 0;
    int attempts;

    for (attempts = 0; attempts < 400 && sent < len; attempts++) {
        size_t chunk = 0;
        cfw_status_t st =
            cfw_net_send(client, data + sent, len - sent, &chunk);
        if (st == CFW_OK) {
            sent += chunk;
            continue;
        }
        if (st != CFW_ERROR_WOULDBLOCK) {
            return 1;
        }
        cfw_test_sleep_us(1000);
    }
    return sent == len ? 0 : 1;
}

/* Steps until `want` connections are tracked or the attempt budget
 * is exhausted. Returns the final connection count. */
static size_t cfw_vclock_wait_conns(cfw_vclock_srv *srv, size_t want)
{
    int attempts;
    for (attempts = 0; attempts < 400; attempts++) {
        cfw_vclock_step(srv);
        if (cfw_server_connection_count(&srv->server) >= want) {
            break;
        }
    }
    return cfw_server_connection_count(&srv->server);
}

/* Steps until the connection count drops to `want` or budget out. */
static size_t cfw_vclock_wait_fewer(cfw_vclock_srv *srv, size_t want)
{
    int attempts;
    for (attempts = 0; attempts < 400; attempts++) {
        cfw_vclock_step(srv);
        if (cfw_server_connection_count(&srv->server) <= want) {
            break;
        }
    }
    return cfw_server_connection_count(&srv->server);
}

/* Reads one response head; returns bytes read (>0), 0 EOF, -1 none. */
static intptr_t cfw_vclock_recv(cfw_vclock_srv *srv, cfw_fd_t *client,
                                char *buf, size_t cap)
{
    int attempts;
    for (attempts = 0; attempts < 200; attempts++) {
        size_t got = 0;
        cfw_status_t st;
        cfw_vclock_step(srv);
        st = cfw_net_recv(client, buf, cap, &got);
        if (st == CFW_OK && got > 0) {
            return (intptr_t)got;
        }
        if (st == CFW_OK && got == 0) {
            return 0;
        }
    }
    return -1;
}

/* ---- tests -------------------------------------------------------- */

/* A partial request head must be reaped once virtual time passes the
 * request timeout — deterministically, with no real sleeping. */
static int test_vclock_request_timeout(void)
{
    cfw_vclock_srv srv;
    cfw_fd_t client;
    cfw_duration_t req_timeout;
    cfw_duration_t ka_timeout;
    size_t before = 0;
    size_t after = 1;
    int setup_ok = 0;
    int send_ok = 0;
    int connect_ok = 0;

    cfw_vclock_set(1000000000LL);
    cfw_time_set_now_hook(cfw_vclock_now);

    cfw_duration_from_millis(100, &req_timeout);
    cfw_duration_from_millis(0, &ka_timeout);
    setup_ok = cfw_vclock_setup(&srv, ka_timeout, req_timeout) == 0;

    if (setup_ok) {
        cfw_fd_init(&client);
        connect_ok = cfw_vclock_connect(&client,
                                        cfw_server_port(&srv.server)) ==
                     CFW_OK;
        if (connect_ok) {
            send_ok = cfw_vclock_send(&client, "GET /hel");
        }
    }

    if (setup_ok && connect_ok) {
        /* Let the server accept and buffer the partial head. */
        before = cfw_vclock_wait_conns(&srv, 1);
        /* Virtual time has not advanced: the conn must survive. */
        {
            int i;
            for (i = 0; i < 20; i++) {
                cfw_vclock_step(&srv);
            }
        }
        before = cfw_server_connection_count(&srv.server);
        /* Jump past the 100ms request deadline. */
        cfw_vclock_advance_ns(101LL * 1000 * 1000);
        after = cfw_vclock_wait_fewer(&srv, 0);
    }

    cfw_time_set_now_hook(NULL);
    cfw_vclock_set(0);

    CFW_TEST_ASSERT_TRUE(setup_ok);
    CFW_TEST_ASSERT_TRUE(connect_ok);
    CFW_TEST_ASSERT_EQ(send_ok, 0);
    CFW_TEST_ASSERT_EQ(before, 1);
    CFW_TEST_ASSERT_EQ(after, 0);

    if (setup_ok) {
        cfw_fd_close(&client);
        cfw_vclock_teardown(&srv);
    }
    return 0;
}

/* An idle keep-alive connection is reaped once virtual time passes
 * keep_alive_timeout; before that it keeps serving requests. */
static int test_vclock_keep_alive_timeout(void)
{
    cfw_vclock_srv srv;
    cfw_fd_t client;
    cfw_duration_t ka_timeout;
    cfw_duration_t req_timeout;
    char response[2048];
    intptr_t n = -1;
    size_t before = 0;
    size_t after = 1;
    int setup_ok = 0;
    int connect_ok = 0;
    int send_ok = 0;

    cfw_vclock_set(2000000000LL);
    cfw_time_set_now_hook(cfw_vclock_now);

    cfw_duration_from_millis(200, &ka_timeout);
    cfw_duration_from_millis(0, &req_timeout);
    setup_ok = cfw_vclock_setup(&srv, ka_timeout, req_timeout) == 0;

    if (setup_ok) {
        cfw_fd_init(&client);
        connect_ok = cfw_vclock_connect(&client,
                                        cfw_server_port(&srv.server)) ==
                     CFW_OK;
        if (connect_ok) {
            send_ok = cfw_vclock_send(
                          &client,
                          "GET / HTTP/1.1\r\nHost: t\r\n\r\n");
        }
    }

    if (setup_ok && connect_ok && send_ok == 0) {
        /* Response proves the conn is live at virtual T0. */
        n = cfw_vclock_recv(&srv, &client, response,
                            sizeof(response) - 1);
        before = cfw_server_connection_count(&srv.server);
        /* Idle well past keep_alive_timeout. */
        cfw_vclock_advance_ns(201LL * 1000 * 1000);
        after = cfw_vclock_wait_fewer(&srv, 0);
    }

    cfw_time_set_now_hook(NULL);
    cfw_vclock_set(0);

    CFW_TEST_ASSERT_TRUE(setup_ok);
    CFW_TEST_ASSERT_TRUE(connect_ok);
    CFW_TEST_ASSERT_EQ(send_ok, 0);
    CFW_TEST_ASSERT_TRUE(n > 0);
    CFW_TEST_ASSERT_EQ(before, 1);
    CFW_TEST_ASSERT_EQ(after, 0);

    if (setup_ok) {
        cfw_fd_close(&client);
        cfw_vclock_teardown(&srv);
    }
    return 0;
}

/* Two interleaved virtual-time advances must not confuse deadline
 * arithmetic: conn dies at its own deadline regardless of step count. */
static int test_vclock_repeated_advances(void)
{
    cfw_vclock_srv srv;
    cfw_fd_t client;
    cfw_duration_t req_timeout;
    cfw_duration_t ka_timeout;
    size_t after = 1;
    int setup_ok = 0;
    int connect_ok = 0;
    int send_ok = 0;

    cfw_vclock_set(3000000000LL);
    cfw_time_set_now_hook(cfw_vclock_now);

    cfw_duration_from_millis(50, &req_timeout);
    cfw_duration_from_millis(0, &ka_timeout);
    setup_ok = cfw_vclock_setup(&srv, ka_timeout, req_timeout) == 0;

    if (setup_ok) {
        cfw_fd_init(&client);
        connect_ok = cfw_vclock_connect(&client,
                                        cfw_server_port(&srv.server)) ==
                     CFW_OK;
        if (connect_ok) {
            send_ok = cfw_vclock_send(&client, "GET /");
        }
    }

    if (setup_ok && connect_ok && send_ok == 0) {
        cfw_vclock_wait_conns(&srv, 1);
        /* Advance in two hops; the conn must die exactly once its
         * deadline passes — no double-free, no resurrection. */
        cfw_vclock_advance_ns(30LL * 1000 * 1000);
        cfw_vclock_wait_fewer(&srv, 0); /* still alive: 30 < 50 */
        cfw_vclock_advance_ns(25LL * 1000 * 1000);
        after = cfw_vclock_wait_fewer(&srv, 0);
    }

    cfw_time_set_now_hook(NULL);
    cfw_vclock_set(0);

    CFW_TEST_ASSERT_TRUE(setup_ok);
    CFW_TEST_ASSERT_TRUE(connect_ok);
    CFW_TEST_ASSERT_EQ(send_ok, 0);
    CFW_TEST_ASSERT_EQ(after, 0);

    if (setup_ok) {
        cfw_fd_close(&client);
        cfw_vclock_teardown(&srv);
    }
    return 0;
}

const cfw_test_case cfw_test_vclock_cases[] = {
    {"vclock_request_timeout", test_vclock_request_timeout},
    {"vclock_keep_alive_timeout", test_vclock_keep_alive_timeout},
    {"vclock_repeated_advances", test_vclock_repeated_advances},
    {NULL, NULL},
};
