/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#include <cfw/cfw.h>

#include "test_harness.h"
#include "test_loopback.h"

#include <stdlib.h>
#include <string.h>

typedef struct {
    cfw_fd_t listener;
    cfw_atomic_int done;
} cfw_test_echo_t;

/* Minimal echo upstream: accepts connections one at a time and
 * writes back every byte it reads, until `done` is set. */
static int cfw_test_echo_run(void *arg)
{
    cfw_test_echo_t *e = (cfw_test_echo_t *)arg;
    char buf[8192];

    for (;;) {
        cfw_fd_t client;
        cfw_addr_t peer;
        cfw_status_t st;

        cfw_fd_init(&client);
        st = cfw_net_accept(&e->listener, &peer, &client);
        if (st == CFW_ERROR_WOULDBLOCK) {
            if (atomic_load_explicit(&e->done, memory_order_acquire) !=
                0) {
                return 0;
            }
            cfw_test_sleep_us(1000);
            continue;
        }
        if (st != CFW_OK) {
            if (atomic_load_explicit(&e->done, memory_order_acquire) !=
                0) {
                return 0;
            }
            cfw_test_sleep_us(1000);
            continue;
        }
        for (;;) {
            size_t got = 0;
            size_t off = 0;

            st = cfw_net_recv(&client, buf, sizeof(buf), &got);
            if (st != CFW_OK || got == 0) {
                break;
            }
            while (off < got) {
                size_t sent = 0;
                st = cfw_net_send(&client, buf + off, got - off, &sent);
                if (st != CFW_OK || sent == 0) {
                    break;
                }
                off += sent;
            }
            if (st != CFW_OK) {
                break;
            }
        }
        cfw_fd_close(&client);
    }
}

static int cfw_test_proxy_run(void *arg)
{
    return cfw_proxy_run((cfw_proxy_t *)arg) == CFW_OK ? 0 : 1;
}

/* Binds a throwaway listener on 127.0.0.1:0 and returns its port in
 * *port while leaving the listener OPEN in *listener (caller closes). */
static cfw_status_t cfw_test_bind_echo(cfw_test_echo_t *echo,
                                       uint16_t *port)
{
    cfw_addr_t addr;
    cfw_addr_t local;
    cfw_status_t st;

    cfw_fd_init(&echo->listener);
    atomic_init(&echo->done, 0);
    st = cfw_addr_any(0, 0, &addr);
    if (st != CFW_OK) {
        return st;
    }
    st = cfw_addr_resolve(&addr, "127.0.0.1", 0, CFW_ADDR_FAMILY_IPV4);
    if (st != CFW_OK) {
        return st;
    }
    st = cfw_net_socket(AF_INET, SOCK_STREAM, 0, &echo->listener);
    if (st != CFW_OK) {
        return st;
    }
    st = cfw_net_bind(&echo->listener, &addr);
    if (st != CFW_OK) {
        return st;
    }
    st = cfw_net_listen(&echo->listener, 8);
    if (st != CFW_OK) {
        return st;
    }
    st = cfw_net_local_addr(&echo->listener, &local);
    if (st != CFW_OK) {
        return st;
    }
    return cfw_addr_port(&local, port);
}

/* Blocking client: connects, sends `req`, reads until `want` bytes of
 * echo come back (or EOF), and memcmps against `req`. */
static int cfw_test_proxy_roundtrip(uint16_t port, const void *req,
                                    size_t len)
{
    cfw_addr_t addr;
    cfw_fd_t client;
    unsigned char *buf = NULL;
    size_t got = 0;
    cfw_status_t st;
    int rc = 1;

    buf = (unsigned char *)malloc(len == 0 ? 1 : len);
    if (buf == NULL) {
        return 1;
    }
    cfw_fd_init(&client);
    st = cfw_addr_from_str(&addr, "127.0.0.1", port);
    if (st == CFW_OK) {
        st = cfw_net_socket(AF_INET, SOCK_STREAM, 0, &client);
    }
    if (st == CFW_OK &&
        cfw_net_set_nonblocking(&client, 0) != CFW_OK) {
        st = CFW_ERROR_IO;
    }
    if (st == CFW_OK) {
        st = cfw_net_connect(&client, &addr);
    }
    if (st == CFW_OK) {
        size_t off = 0;
        while (off < len) {
            size_t sent = 0;
            st = cfw_net_send(&client, (const char *)req + off,
                              len - off, &sent);
            if (st != CFW_OK || sent == 0) {
                break;
            }
            off += sent;
        }
        if (off == len) {
            st = CFW_OK;
        }
    }
    /* Read the echo. Blocking recv returns as data arrives; loop
     * until `len` bytes or EOF/error. */
    while (st == CFW_OK && got < len) {
        size_t n = 0;
        st = cfw_net_recv(&client, buf + got, len - got, &n);
        if (st != CFW_OK || n == 0) {
            break;
        }
        got += n;
    }
    if (st == CFW_OK && got == len &&
        memcmp(buf, req, len) == 0) {
        rc = 0;
    }
    cfw_fd_close(&client);
    free(buf);
    return rc;
}

static int test_proxy_create_validation(void)
{
    cfw_arena_t *arena;
    cfw_proxy_t *proxy = NULL;
    cfw_proxy_upstream_t ups[2];
    cfw_proxy_options_t opts;
    uint16_t port = 0;
    cfw_duration_t idle;

    memset(&opts, 0, sizeof(opts));
    CFW_TEST_ASSERT_EQ(cfw_proxy_create(NULL, &opts),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_proxy_create(&proxy, NULL),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_proxy_port(NULL), 0);
    CFW_TEST_ASSERT_EQ(cfw_proxy_connection_count(NULL), 0);
    CFW_TEST_ASSERT_EQ(cfw_proxy_is_stopping(NULL), 0);
    cfw_proxy_destroy(NULL);
    cfw_proxy_stop(NULL);

    arena = cfw_arena_create(64 * 1024);
    CFW_TEST_ASSERT_TRUE(arena != NULL);

    memset(&opts, 0, sizeof(opts));
    opts.arena = arena;
    opts.max_connections = 4;
    opts.buffer_size = 4096;
    /* No upstreams. */
    CFW_TEST_ASSERT_EQ(cfw_proxy_create(&proxy, &opts),
                       CFW_ERROR_INVALID_ARGUMENT);
    /* Upstreams but no arena. */
    memset(ups, 0, sizeof(ups));
    ups[0].host = "127.0.0.1";
    ups[0].port = 80;
    opts.upstreams = ups;
    opts.upstream_count = 1;
    opts.arena = NULL;
    CFW_TEST_ASSERT_EQ(cfw_proxy_create(&proxy, &opts),
                       CFW_ERROR_INVALID_ARGUMENT);
    opts.arena = arena;
    /* Bad upstream entries. */
    ups[0].host = NULL;
    CFW_TEST_ASSERT_EQ(cfw_proxy_create(&proxy, &opts),
                       CFW_ERROR_INVALID_ARGUMENT);
    ups[0].host = "127.0.0.1";
    ups[0].port = 0;
    CFW_TEST_ASSERT_EQ(cfw_proxy_create(&proxy, &opts),
                       CFW_ERROR_INVALID_ARGUMENT);
    ups[0].port = 80;
    /* Unresolvable upstream host. */
    ups[0].host = "nonexistent.invalid.";
    CFW_TEST_ASSERT_EQ(cfw_proxy_create(&proxy, &opts) != CFW_OK, 1);
    ups[0].host = "127.0.0.1";
    /* Zero capacity knobs. */
    opts.max_connections = 0;
    CFW_TEST_ASSERT_EQ(cfw_proxy_create(&proxy, &opts),
                       CFW_ERROR_INVALID_ARGUMENT);
    opts.max_connections = 4;
    opts.buffer_size = 0;
    CFW_TEST_ASSERT_EQ(cfw_proxy_create(&proxy, &opts),
                       CFW_ERROR_INVALID_ARGUMENT);
    opts.buffer_size = 4096;

    /* Minimal valid proxy on an ephemeral port. */
    cfw_duration_from_millis(0, &idle);
    opts.idle_timeout = idle;
    opts.connect_timeout = idle; /* zero -> 5s default */
    CFW_TEST_ASSERT_EQ(cfw_proxy_create(&proxy, &opts), CFW_OK);
    CFW_TEST_ASSERT_TRUE(proxy != NULL);
    port = cfw_proxy_port(proxy);
    CFW_TEST_ASSERT_TRUE(port != 0);
    CFW_TEST_ASSERT_EQ(cfw_proxy_connection_count(proxy), 0);
    cfw_proxy_destroy(proxy);

    cfw_arena_destroy(arena);
    return 0;
}

static int test_proxy_echo(void)
{
    cfw_arena_t *arena;
    cfw_test_echo_t echo;
    cfw_proxy_t *proxy = NULL;
    cfw_proxy_upstream_t ups[1];
    cfw_proxy_options_t opts;
    cfw_thread_t echo_thread;
    cfw_thread_t proxy_thread;
    uint16_t echo_port = 0;
    uint16_t proxy_port = 0;
    char small[64];
    char *large = NULL;
    size_t i;
    int attempts;
    cfw_status_t st;

    arena = cfw_arena_create(256 * 1024);
    CFW_TEST_ASSERT_TRUE(arena != NULL);

    memset(&echo, 0, sizeof(echo));
    CFW_TEST_ASSERT_EQ(cfw_test_bind_echo(&echo, &echo_port), CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_thread_create(&echo_thread, cfw_test_echo_run,
                                         &echo),
                       CFW_OK);

    memset(ups, 0, sizeof(ups));
    ups[0].host = "127.0.0.1";
    ups[0].port = echo_port;
    memset(&opts, 0, sizeof(opts));
    opts.upstreams = ups;
    opts.upstream_count = 1;
    opts.max_connections = 4;
    opts.buffer_size = 1024; /* small: forces multi-quantum splices */
    opts.arena = arena;
    CFW_TEST_ASSERT_EQ(cfw_proxy_create(&proxy, &opts), CFW_OK);
    proxy_port = cfw_proxy_port(proxy);
    CFW_TEST_ASSERT_TRUE(proxy_port != 0);
    CFW_TEST_ASSERT_EQ(cfw_thread_create(&proxy_thread, cfw_test_proxy_run,
                                         proxy),
                       CFW_OK);

    /* Small roundtrip. */
    memset(small, 'x', sizeof(small));
    CFW_TEST_ASSERT_EQ(cfw_test_proxy_roundtrip(proxy_port, small,
                                                sizeof(small)),
                       0);

    /* Payload larger than buffer_size exercises wrap/partial paths. */
    large = (char *)malloc(20000);
    CFW_TEST_ASSERT_TRUE(large != NULL);
    for (i = 0; i < 20000; i++) {
        large[i] = (char)('a' + (i % 26));
    }
    CFW_TEST_ASSERT_EQ(cfw_test_proxy_roundtrip(proxy_port, large, 20000),
                       0);
    free(large);

    /* Wait for the proxy to observe the client EOF and reap the conn. */
    for (attempts = 0; attempts < 500 &&
                        cfw_proxy_connection_count(proxy) != 0;
         attempts++) {
        cfw_test_sleep_us(1000);
    }
    CFW_TEST_ASSERT_EQ(cfw_proxy_connection_count(proxy), 0);

    cfw_proxy_stop(proxy);
    CFW_TEST_ASSERT_EQ(cfw_proxy_is_stopping(proxy), 1);
    cfw_proxy_stop(proxy); /* idempotent */
    st = cfw_proxy_run(proxy); /* already-stopped run returns OK */
    CFW_TEST_ASSERT_EQ(st, CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_thread_join(&proxy_thread, NULL), CFW_OK);
    cfw_proxy_destroy(proxy);

    atomic_store_explicit(&echo.done, 1, memory_order_release);
    CFW_TEST_ASSERT_EQ(cfw_thread_join(&echo_thread, NULL), CFW_OK);
    cfw_fd_close(&echo.listener);

    cfw_arena_destroy(arena);
    return 0;
}

static int test_proxy_failover(void)
{
    cfw_arena_t *arena;
    cfw_test_echo_t echo;
    cfw_fd_t dead_listener;
    cfw_addr_t dead_addr;
    cfw_addr_t dead_local;
    uint16_t dead_port = 0;
    cfw_proxy_t *proxy = NULL;
    cfw_proxy_upstream_t ups[2];
    cfw_proxy_options_t opts;
    cfw_thread_t echo_thread;
    cfw_thread_t proxy_thread;
    uint16_t echo_port = 0;
    uint16_t proxy_port = 0;
    char payload[128];
    cfw_status_t st;

    arena = cfw_arena_create(256 * 1024);
    CFW_TEST_ASSERT_TRUE(arena != NULL);

    memset(&echo, 0, sizeof(echo));
    CFW_TEST_ASSERT_EQ(cfw_test_bind_echo(&echo, &echo_port), CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_thread_create(&echo_thread, cfw_test_echo_run,
                                         &echo),
                       CFW_OK);

    /* Reserve then release a port so upstream[0] refuses connects. */
    cfw_fd_init(&dead_listener);
    CFW_TEST_ASSERT_EQ(cfw_addr_any(0, 0, &dead_addr), CFW_OK);
    CFW_TEST_ASSERT_EQ(
        cfw_addr_resolve(&dead_addr, "127.0.0.1", 0,
                         CFW_ADDR_FAMILY_IPV4),
        CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_net_socket(AF_INET, SOCK_STREAM, 0,
                                      &dead_listener),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_net_bind(&dead_listener, &dead_addr), CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_net_local_addr(&dead_listener, &dead_local),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_addr_port(&dead_local, &dead_port), CFW_OK);
    cfw_fd_close(&dead_listener);

    memset(ups, 0, sizeof(ups));
    ups[0].host = "127.0.0.1";
    ups[0].port = dead_port;
    ups[1].host = "127.0.0.1";
    ups[1].port = echo_port;
    memset(&opts, 0, sizeof(opts));
    opts.upstreams = ups;
    opts.upstream_count = 2;
    opts.max_connections = 4;
    opts.buffer_size = 4096;
    opts.arena = arena;
    CFW_TEST_ASSERT_EQ(cfw_proxy_create(&proxy, &opts), CFW_OK);
    proxy_port = cfw_proxy_port(proxy);
    CFW_TEST_ASSERT_EQ(cfw_thread_create(&proxy_thread, cfw_test_proxy_run,
                                         proxy),
                       CFW_OK);

    memset(payload, 'q', sizeof(payload));
    /* Round-robin may land on either upstream; retry until the echo
     * path proves failover works (dead upstream fails fast on
     * loopback, then the conn retries upstream[1] in the same
     * connect pass). */
    {
        int ok = 0;
        int attempt;
        for (attempt = 0; attempt < 20 && !ok; attempt++) {
            ok = cfw_test_proxy_roundtrip(proxy_port, payload,
                                          sizeof(payload)) == 0;
            if (!ok) {
                cfw_test_sleep_us(20000);
            }
        }
        CFW_TEST_ASSERT_TRUE(ok);
    }

    cfw_proxy_stop(proxy);
    st = cfw_thread_join(&proxy_thread, NULL);
    CFW_TEST_ASSERT_EQ(st, CFW_OK);
    cfw_proxy_destroy(proxy);

    atomic_store_explicit(&echo.done, 1, memory_order_release);
    CFW_TEST_ASSERT_EQ(cfw_thread_join(&echo_thread, NULL), CFW_OK);
    cfw_fd_close(&echo.listener);

    cfw_arena_destroy(arena);
    return 0;
}

const cfw_test_case cfw_test_proxy_cases[] = {
    {"proxy_create_validation", test_proxy_create_validation},
    {"proxy_echo", test_proxy_echo},
    {"proxy_failover", test_proxy_failover},
    {NULL, NULL},
};
