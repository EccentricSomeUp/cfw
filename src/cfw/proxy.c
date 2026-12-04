/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#include "private/platform_detect.h"

#include <cfw/proxy.h>

#include <cfw/net.h>
#include <cfw/pollset.h>

#if CFW_PLATFORM_WINDOWS
    #include <winsock2.h>
#else
    #include <sys/socket.h>
#endif
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* Same pattern as cfw_atomic_int in cfw/server.h: std::atomic<int> is
 * layout-compatible for C++ consumers. */
#ifdef __cplusplus
    #include <atomic>
    typedef std::atomic<int> cfw_proxy_stop_flag_t;
#else
    #include <stdatomic.h>
    typedef atomic_int cfw_proxy_stop_flag_t;
#endif

#define CFW_PROXY_MAX_EVENTS 128u
/* step() wakes at least this often so cfw_proxy_stop is observed
 * promptly without a dedicated wake channel (ADR 0088). */
#define CFW_PROXY_POLL_SLICE_MS 100LL
#define CFW_PROXY_DEFAULT_CONNECT_TIMEOUT_MS 5000LL
#define CFW_PROXY_LISTENER_TOKEN ((void *)(intptr_t)1)

typedef enum {
    CFW_PROXY_CONN_FREE = 0,
    CFW_PROXY_CONN_CONNECTING,
    CFW_PROXY_CONN_SPLICE
} cfw_proxy_conn_state_t;

/* One direction's pending queue: linear buffer drained from the
 * front; the live span is [start, start+len) within [0, cap). */
typedef struct {
    unsigned char *buf;
    size_t start;
    size_t len;
    int eof; /* source saw EOF; conn closes once this drains */
} cfw_proxy_dir_t;

typedef struct {
    cfw_fd_t client;
    cfw_fd_t upstream;
    cfw_proxy_conn_state_t state;
    /* dir[0]: client -> upstream pending. dir[1]: upstream -> client. */
    cfw_proxy_dir_t dir[2];
    size_t upstream_idx;
    unsigned upstream_tries;
    cfw_timepoint_t connect_deadline;
    cfw_timepoint_t last_active;
    int active;
} cfw_proxy_conn_t;

struct cfw_proxy {
    cfw_pollset_t *pollset;
    cfw_fd_t listener;
    cfw_addr_t *upstreams;
    size_t upstream_count;
    cfw_proxy_conn_t *conns;
    size_t max_connections;
    size_t buffer_size;
    /* Read by cfw_proxy_connection_count from any thread while the
     * run loop mutates it — must stay atomic. */
    _Atomic size_t active;
    size_t rr;
    cfw_timepoint_t last_active;
    cfw_proxy_stop_flag_t stopping;
    cfw_duration_t connect_timeout;
    cfw_duration_t idle_timeout;
    int listening;
    int listener_registered;
    uint16_t port;
    cfw_arena_t *arena;
};

/* Resets fd handles only: dir[].buf pointers are allocated once at
 * create and must survive conn reuse; all other fields are zeroed by
 * the arena or by cfw_proxy_conn_free. */
static void cfw_proxy_conn_init(cfw_proxy_conn_t *conn)
{
    cfw_fd_init(&conn->client);
    cfw_fd_init(&conn->upstream);
}

static void cfw_proxy_conn_close_fds(cfw_proxy_conn_t *conn)
{
    if (cfw_fd_valid(&conn->client)) {
        cfw_fd_close(&conn->client);
    }
    if (cfw_fd_valid(&conn->upstream)) {
        cfw_fd_close(&conn->upstream);
    }
}

/* Removes pollset registrations BEFORE closing fds (a closed handle
 * value must not linger in the pollset). */
static void cfw_proxy_conn_free(cfw_proxy_t *proxy,
                                cfw_proxy_conn_t *conn)
{
    if (cfw_fd_valid(&conn->client)) {
        (void)cfw_pollset_remove(proxy->pollset,
                                 cfw_fd_get(&conn->client));
    }
    if (cfw_fd_valid(&conn->upstream)) {
        (void)cfw_pollset_remove(proxy->pollset,
                                 cfw_fd_get(&conn->upstream));
    }
    cfw_proxy_conn_close_fds(conn);
    conn->state = CFW_PROXY_CONN_FREE;
    conn->dir[0].start = conn->dir[0].len = 0;
    conn->dir[0].eof = 0;
    conn->dir[1].start = conn->dir[1].len = 0;
    conn->dir[1].eof = 0;
    conn->upstream_idx = 0;
    conn->upstream_tries = 0;
    conn->active = 0;
    if (atomic_load_explicit(&proxy->active, memory_order_relaxed) != 0) {
        atomic_fetch_sub_explicit(&proxy->active, (size_t)1,
                                  memory_order_acq_rel);
    }
}

/* Ensures contiguous tail room in dir; returns 1 when at least one
 * byte can be appended, 0 when the pending buffer is full. */
static int cfw_proxy_dir_tail(cfw_proxy_t *proxy, cfw_proxy_dir_t *dir,
                              size_t *tail)
{
    if (dir->start + dir->len == proxy->buffer_size && dir->start != 0) {
        memmove(dir->buf, dir->buf + dir->start, dir->len);
        dir->start = 0;
    }
    *tail = proxy->buffer_size - dir->start - dir->len;
    return *tail != 0;
}

/* Reads from `src` into dir's pending buffer. Returns 1 to keep the
 * conn, 0 to close it; EOF is recorded in dir->eof. */
static int cfw_proxy_dir_read(cfw_proxy_t *proxy, cfw_proxy_conn_t *conn,
                              cfw_fd_t *src, int dir_idx)
{
    cfw_proxy_dir_t *dir = &conn->dir[dir_idx];
    size_t tail = 0;
    size_t got = 0;
    cfw_status_t st;

    if (!cfw_proxy_dir_tail(proxy, dir, &tail)) {
        return 1; /* pending full: kernel backpressure */
    }
    st = cfw_net_recv(src, dir->buf + dir->start + dir->len, tail,
                      &got);
    if (st == CFW_ERROR_WOULDBLOCK) {
        return 1;
    }
    if (st != CFW_OK) {
        return 0;
    }
    if (got == 0) {
        dir->eof = 1;
        return 1;
    }
    dir->len += got;
    return 1;
}

/* Drains dir toward fd. CFW_OK covers partial progress; any error
 * means close the conn. */
static cfw_status_t cfw_proxy_dir_flush(cfw_proxy_dir_t *dir,
                                        cfw_fd_t *fd)
{
    while (dir->len != 0) {
        size_t sent = 0;
        cfw_status_t st =
            cfw_net_send(fd, dir->buf + dir->start, dir->len, &sent);
        if (st == CFW_ERROR_WOULDBLOCK) {
            return CFW_OK;
        }
        if (st != CFW_OK) {
            return st;
        }
        dir->start += sent;
        dir->len -= sent;
        if (dir->len == 0) {
            dir->start = 0;
        }
    }
    return CFW_OK;
}

/* Recomputes pollset interest for a conn from its pending state:
 * IN always (until EOF), OUT only while the opposite direction has
 * undrained bytes for this fd to write. */
static void cfw_proxy_conn_update_poll(cfw_proxy_t *proxy,
                                       cfw_proxy_conn_t *conn)
{
    uint32_t client_ev;
    uint32_t up_ev;

    if (!conn->active) {
        return;
    }
    if (conn->state == CFW_PROXY_CONN_CONNECTING) {
        client_ev = CFW_POLL_IN;
        up_ev = CFW_POLL_OUT;
    } else {
        /* dir[0] is fed by client reads; once it hits EOF stop
         * polling the client for more input (same for dir[1] /
         * upstream). */
        client_ev = (conn->dir[0].eof ? 0u : CFW_POLL_IN) |
                    (conn->dir[1].len != 0 ? CFW_POLL_OUT : 0u);
        up_ev = (conn->dir[1].eof ? 0u : CFW_POLL_IN) |
                (conn->dir[0].len != 0 ? CFW_POLL_OUT : 0u);
    }
    if (cfw_fd_valid(&conn->client)) {
        (void)cfw_pollset_modify(proxy->pollset,
                                 cfw_fd_get(&conn->client), client_ev,
                                 conn);
    }
    if (cfw_fd_valid(&conn->upstream)) {
        (void)cfw_pollset_modify(proxy->pollset,
                                 cfw_fd_get(&conn->upstream), up_ev,
                                 conn);
    }
}

/* Attempts upstream connects until one is pending or the bounded
 * pass through the upstream table is exhausted. */
static void cfw_proxy_conn_connect(cfw_proxy_t *proxy,
                                   cfw_proxy_conn_t *conn)
{
    while (conn->upstream_tries < proxy->upstream_count) {
        cfw_addr_t *addr = &proxy->upstreams[conn->upstream_idx];
        int domain = cfw_addr_is_ipv6(addr) ? AF_INET6 : AF_INET;
        cfw_status_t st;

        cfw_fd_init(&conn->upstream);
        st = cfw_net_socket(domain, SOCK_STREAM, 0, &conn->upstream);
        if (st == CFW_OK) {
            st = cfw_net_connect(&conn->upstream, addr);
        }
        conn->upstream_tries++;
        if (st == CFW_OK || st == CFW_ERROR_WOULDBLOCK) {
            conn->state = CFW_PROXY_CONN_CONNECTING;
            (void)cfw_deadline_from_now(&conn->connect_deadline,
                                       proxy->connect_timeout);
            (void)cfw_pollset_add(proxy->pollset,
                                  cfw_fd_get(&conn->upstream),
                                  CFW_POLL_OUT, conn);
            return;
        }
        cfw_fd_close(&conn->upstream);
        cfw_fd_init(&conn->upstream);
        conn->upstream_idx =
            (conn->upstream_idx + 1) % proxy->upstream_count;
    }
    cfw_proxy_conn_free(proxy, conn);
}

static cfw_proxy_conn_t *cfw_proxy_conn_alloc(cfw_proxy_t *proxy)
{
    size_t i;
    for (i = 0; i < proxy->max_connections; i++) {
        if (!proxy->conns[i].active) {
            return &proxy->conns[i];
        }
    }
    return NULL;
}

static void cfw_proxy_accept(cfw_proxy_t *proxy)
{
    for (;;) {
        cfw_fd_t client;
        cfw_addr_t peer;
        cfw_proxy_conn_t *conn;
        cfw_status_t st;

        cfw_fd_init(&client);
        st = cfw_net_accept(&proxy->listener, &peer, &client);
        if (st != CFW_OK) {
            return; /* WOULD_BLOCK or error: drain later */
        }
        conn = cfw_proxy_conn_alloc(proxy);
        if (conn == NULL) {
            cfw_fd_close(&client); /* over capacity: drop */
            continue;
        }
        cfw_proxy_conn_init(conn);
        conn->client = client;
        conn->active = 1;
        conn->state = CFW_PROXY_CONN_CONNECTING;
        conn->upstream_idx = proxy->rr++ % proxy->upstream_count;
        conn->upstream_tries = 0;
        atomic_fetch_add_explicit(&proxy->active, (size_t)1,
                                  memory_order_acq_rel);
        if (cfw_time_now(&conn->last_active) != CFW_OK) {
            cfw_proxy_conn_free(proxy, conn);
            continue;
        }
        (void)cfw_pollset_add(proxy->pollset, cfw_fd_get(&conn->client),
                              CFW_POLL_IN, conn);
        cfw_proxy_conn_connect(proxy, conn);
    }
}

/* CONNECTING-state event: the upstream fd became writable (or errored). */
static void cfw_proxy_conn_connect_event(cfw_proxy_t *proxy,
                                         cfw_proxy_conn_t *conn)
{
    int err = 0;

    if (cfw_net_so_error(&conn->upstream, &err) != CFW_OK || err != 0) {
        (void)cfw_pollset_remove(proxy->pollset,
                                 cfw_fd_get(&conn->upstream));
        cfw_fd_close(&conn->upstream);
        cfw_fd_init(&conn->upstream);
        conn->upstream_idx =
            (conn->upstream_idx + 1) % proxy->upstream_count;
        cfw_proxy_conn_connect(proxy, conn);
        return;
    }
    /* kqueue reports POLL_OUT before a nonblocking connect() resolves
     * (SO_ERROR still 0); getpeername fails ENOTCONN until the
     * connection is established — stay CONNECTING and wait for the
     * next event. */
    {
        cfw_addr_t peer;
        if (cfw_net_peer_addr(&conn->upstream, &peer) != CFW_OK) {
            return;
        }
    }
    conn->state = CFW_PROXY_CONN_SPLICE;
    conn->last_active = proxy->last_active;
    (void)cfw_pollset_modify(proxy->pollset,
                             cfw_fd_get(&conn->upstream), CFW_POLL_IN,
                             conn);
    cfw_proxy_conn_update_poll(proxy, conn);
}

/* Event handler for one conn fd. During CONNECTING only client-side
 * reads are serviced (early request bytes buffer into dir[0]); the
 * upstream fd's event goes through cfw_proxy_conn_connect_event. */
static void cfw_proxy_conn_io(cfw_proxy_t *proxy, cfw_proxy_conn_t *conn,
                              cfw_fd_t *fd, uint32_t events)
{
    int is_client;
    int dir_idx;

    if (!conn->active) {
        return;
    }
    if (events & (CFW_POLL_ERR | CFW_POLL_HUP)) {
        cfw_proxy_conn_free(proxy, conn);
        return;
    }
    is_client = cfw_fd_get(fd) == cfw_fd_get(&conn->client);
    if (conn->state == CFW_PROXY_CONN_CONNECTING) {
        if (is_client && (events & CFW_POLL_IN) &&
            !cfw_proxy_dir_read(proxy, conn, fd, 0)) {
            cfw_proxy_conn_free(proxy, conn);
        }
        return;
    }
    if (conn->state != CFW_PROXY_CONN_SPLICE) {
        return;
    }
    dir_idx = is_client ? 0 : 1; /* pending fed by this fd's reads */

    if (events & CFW_POLL_IN) {
        if (!cfw_proxy_dir_read(proxy, conn, fd, dir_idx)) {
            cfw_proxy_conn_free(proxy, conn);
            return;
        }
    }
    /* Opportunistically flush both directions: sends are
     * nonblocking, and POLLOUT interest (update_poll) guarantees a
     * wakeup when a blocked direction becomes writable again. */
    if (conn->dir[0].len != 0 &&
        cfw_proxy_dir_flush(&conn->dir[0], &conn->upstream) != CFW_OK) {
        cfw_proxy_conn_free(proxy, conn);
        return;
    }
    if (conn->dir[1].len != 0 &&
        cfw_proxy_dir_flush(&conn->dir[1], &conn->client) != CFW_OK) {
        cfw_proxy_conn_free(proxy, conn);
        return;
    }
    /* EOF with an empty pending queue closes the conn (ADR 0088: no
     * half-close without shutdown()). */
    if ((conn->dir[0].eof && conn->dir[0].len == 0) ||
        (conn->dir[1].eof && conn->dir[1].len == 0)) {
        cfw_proxy_conn_free(proxy, conn);
        return;
    }
    conn->last_active = proxy->last_active;
    cfw_proxy_conn_update_poll(proxy, conn);
}

/* Sweeps expired connect deadlines and idle connections. */
static void cfw_proxy_sweep(cfw_proxy_t *proxy)
{
    cfw_timepoint_t now;
    size_t i;
    int have_now = 0;

    for (i = 0; i < proxy->max_connections; i++) {
        cfw_proxy_conn_t *conn = &proxy->conns[i];
        int expired = 0;

        if (!conn->active) {
            continue;
        }
        if (!have_now) {
            if (cfw_time_now(&now) != CFW_OK) {
                return;
            }
            have_now = 1;
        }
        if (conn->state == CFW_PROXY_CONN_CONNECTING &&
            cfw_deadline_expired(&conn->connect_deadline, &expired) ==
                    CFW_OK &&
            expired) {
            cfw_proxy_conn_free(proxy, conn);
            continue;
        }
        if (proxy->idle_timeout.nanoseconds != 0) {
            cfw_timepoint_t idle_deadline;
            if (cfw_timepoint_add(&conn->last_active,
                                  &proxy->idle_timeout,
                                  &idle_deadline) == CFW_OK &&
                cfw_deadline_expired(&idle_deadline, &expired) ==
                        CFW_OK &&
                expired) {
                cfw_proxy_conn_free(proxy, conn);
                continue;
            }
        }
    }
}

cfw_status_t cfw_proxy_create(cfw_proxy_t **out,
                              const cfw_proxy_options_t *options)
{
    cfw_proxy_t *proxy = NULL;
    cfw_addr_t addr;
    cfw_addr_family_t fam;
    cfw_status_t st;
    size_t i;

    if (out == NULL || options == NULL || options->arena == NULL ||
        options->upstreams == NULL || options->upstream_count == 0 ||
        options->max_connections == 0 || options->buffer_size == 0 ||
        options->upstream_count > 256 || options->max_connections > 65536 ||
        options->buffer_size > (size_t)16 * 1024 * 1024) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    if (options->host != NULL && options->host[0] != '\0' &&
        options->ipv6 != 0 && options->ipv6 != 1) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }

    proxy = calloc(1, sizeof(*proxy));
    if (proxy == NULL) {
        return CFW_ERROR_NOMEM;
    }
    proxy->arena = options->arena;
    proxy->max_connections = options->max_connections;
    proxy->buffer_size = options->buffer_size;
    proxy->upstream_count = options->upstream_count;
    proxy->connect_timeout = options->connect_timeout;
    if (proxy->connect_timeout.nanoseconds == 0) {
        if (cfw_duration_from_millis(CFW_PROXY_DEFAULT_CONNECT_TIMEOUT_MS,
                                     &proxy->connect_timeout) != CFW_OK) {
            free(proxy);
            return CFW_ERROR_INVALID_ARGUMENT;
        }
    }
    proxy->idle_timeout = options->idle_timeout;
    atomic_init(&proxy->stopping, 0);

    st = cfw_pollset_create(&proxy->pollset);
    if (st != CFW_OK) {
        free(proxy);
        return st;
    }

    /* Resolve upstreams once at create (blocking DNS, documented). */
    if (cfw_arena_alloc_zeroed(options->arena,
                               options->upstream_count *
                                   sizeof(cfw_addr_t),
                               (void **)&proxy->upstreams) != CFW_OK) {
        st = CFW_ERROR_NOMEM;
        goto fail;
    }
    for (i = 0; i < options->upstream_count; i++) {
        const cfw_proxy_upstream_t *u = &options->upstreams[i];
        if (u->host == NULL || u->host[0] == '\0' || u->port == 0) {
            st = CFW_ERROR_INVALID_ARGUMENT;
            goto fail;
        }
        /* Prefer IPv4, fall back to IPv6 (same order as
         * cfw_http_client's connect fallback). */
        st = cfw_addr_resolve(&proxy->upstreams[i], u->host, u->port,
                              CFW_ADDR_FAMILY_IPV4);
        if (st != CFW_OK) {
            st = cfw_addr_resolve(&proxy->upstreams[i], u->host,
                                  u->port, CFW_ADDR_FAMILY_IPV6);
        }
        if (st != CFW_OK) {
            goto fail;
        }
    }

    /* Connection pool: state structs + both direction buffers. */
    if (cfw_arena_alloc_zeroed(
            options->arena,
            options->max_connections * sizeof(cfw_proxy_conn_t),
            (void **)&proxy->conns) != CFW_OK) {
        st = CFW_ERROR_NOMEM;
        goto fail;
    }
    for (i = 0; i < options->max_connections; i++) {
        cfw_proxy_conn_t *conn = &proxy->conns[i];
        cfw_proxy_conn_init(conn);
        if (cfw_arena_alloc_zeroed(options->arena,
                                   proxy->buffer_size,
                                   (void **)&conn->dir[0].buf) != CFW_OK ||
            cfw_arena_alloc_zeroed(options->arena,
                                   proxy->buffer_size,
                                   (void **)&conn->dir[1].buf) != CFW_OK) {
            st = CFW_ERROR_NOMEM;
            goto fail;
        }
    }

    /* Listener. */
    st = cfw_net_socket(options->ipv6 ? AF_INET6 : AF_INET, SOCK_STREAM,
                        0, &proxy->listener);
    if (st != CFW_OK) {
        goto fail;
    }
    if (options->host != NULL && options->host[0] != '\0') {
        fam = options->ipv6 ? CFW_ADDR_FAMILY_IPV6
                           : CFW_ADDR_FAMILY_IPV4;
        st = cfw_addr_resolve(&addr, options->host, options->port, fam);
    } else {
        st = cfw_addr_any(options->port, options->ipv6, &addr);
    }
    if (st != CFW_OK ||
        cfw_net_bind(&proxy->listener, &addr) != CFW_OK ||
        cfw_net_listen(&proxy->listener, 128) != CFW_OK) {
        st = CFW_ERROR_IO;
        goto fail;
    }
    {
        cfw_addr_t bound;
        if (cfw_net_local_addr(&proxy->listener, &bound) == CFW_OK) {
            uint16_t p = 0;
            if (cfw_addr_port(&bound, &p) == CFW_OK) {
                proxy->port = p;
            }
        }
    }
    proxy->listening = 1;
    if (cfw_pollset_add(proxy->pollset, cfw_fd_get(&proxy->listener),
                        CFW_POLL_IN, CFW_PROXY_LISTENER_TOKEN) == CFW_OK) {
        proxy->listener_registered = 1;
    }

    *out = proxy;
    return CFW_OK;

fail:
    if (proxy->pollset != NULL) {
        cfw_pollset_destroy(proxy->pollset);
    }
    cfw_fd_close(&proxy->listener);
    free(proxy);
    return st;
}

void cfw_proxy_destroy(cfw_proxy_t *proxy)
{
    size_t i;
    if (proxy == NULL) {
        return;
    }
    if (proxy->conns != NULL) {
        for (i = 0; i < proxy->max_connections; i++) {
            cfw_proxy_conn_close_fds(&proxy->conns[i]);
        }
    }
    cfw_fd_close(&proxy->listener);
    if (proxy->pollset != NULL) {
        cfw_pollset_destroy(proxy->pollset);
    }
    free(proxy);
}

cfw_status_t cfw_proxy_step(cfw_proxy_t *proxy,
                            const cfw_timepoint_t *wait_deadline)
{
    cfw_poll_event_t events[CFW_PROXY_MAX_EVENTS];
    cfw_timepoint_t now;
    cfw_timepoint_t slice_end;
    cfw_timepoint_t effective;
    cfw_duration_t slice;
    size_t count = 0;
    size_t i;
    cfw_status_t st;

    if (proxy == NULL) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    /* Lazy listener shutdown on the loop thread after stop(). */
    if (atomic_load_explicit(&proxy->stopping,
                             memory_order_acquire) != 0 &&
        proxy->listener_registered) {
        (void)cfw_pollset_remove(proxy->pollset,
                                 cfw_fd_get(&proxy->listener));
        cfw_fd_close(&proxy->listener);
        proxy->listener_registered = 0;
        proxy->listening = 0;
    }

    if (cfw_time_now(&now) != CFW_OK) {
        return CFW_ERROR_INTERNAL;
    }
    if (cfw_duration_from_millis(CFW_PROXY_POLL_SLICE_MS, &slice) !=
            CFW_OK ||
        cfw_timepoint_add(&now, &slice, &slice_end) != CFW_OK) {
        return CFW_ERROR_INTERNAL;
    }
    effective = slice_end;
    if (wait_deadline != NULL) {
        cfw_duration_t diff;
        /* diff = wait_deadline - slice_end; negative => caller earlier. */
        if (cfw_timepoint_diff(wait_deadline, &slice_end, &diff) ==
                CFW_OK &&
            diff.nanoseconds < 0) {
            effective = *wait_deadline;
        }
    }

    st = cfw_pollset_wait(proxy->pollset, &effective, events,
                          CFW_PROXY_MAX_EVENTS, &count);
    if (st == CFW_ERROR_TIMEOUT) {
        count = 0;
    } else if (st != CFW_OK) {
        return st;
    }
    if (cfw_time_now(&proxy->last_active) != CFW_OK) {
        return CFW_ERROR_INTERNAL;
    }

    for (i = 0; i < count; i++) {
        intptr_t handle = events[i].handle;
        size_t j;
        cfw_proxy_conn_t *owner = NULL;
        int is_client = 0;

        if (handle == cfw_fd_get(&proxy->listener)) {
            if (proxy->listening) {
                cfw_proxy_accept(proxy);
            }
            continue;
        }
        for (j = 0; j < proxy->max_connections; j++) {
            cfw_proxy_conn_t *c = &proxy->conns[j];
            if (!c->active) {
                continue;
            }
            if (cfw_fd_valid(&c->client) &&
                cfw_fd_get(&c->client) == handle) {
                owner = c;
                is_client = 1;
                break;
            }
            if (cfw_fd_valid(&c->upstream) &&
                cfw_fd_get(&c->upstream) == handle) {
                owner = c;
                break;
            }
        }
        if (owner == NULL) {
            continue;
        }
        if (owner->state == CFW_PROXY_CONN_CONNECTING && !is_client) {
            cfw_proxy_conn_connect_event(proxy, owner);
        } else {
            cfw_fd_t *fd = is_client ? &owner->client : &owner->upstream;
            cfw_proxy_conn_io(proxy, owner, fd, events[i].events);
        }
    }
    cfw_proxy_sweep(proxy);
    return CFW_OK;
}

cfw_status_t cfw_proxy_run(cfw_proxy_t *proxy)
{
    cfw_status_t st;
    if (proxy == NULL) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    while (atomic_load_explicit(&proxy->stopping,
                                memory_order_acquire) == 0) {
        st = cfw_proxy_step(proxy, NULL);
        if (st != CFW_OK) {
            return st;
        }
    }
    return CFW_OK;
}

void cfw_proxy_stop(cfw_proxy_t *proxy)
{
    if (proxy == NULL) {
        return;
    }
    atomic_store_explicit(&proxy->stopping, 1, memory_order_release);
}

int cfw_proxy_is_stopping(const cfw_proxy_t *proxy)
{
    return proxy != NULL &&
           atomic_load_explicit(&proxy->stopping,
                                memory_order_acquire) != 0;
}

size_t cfw_proxy_connection_count(const cfw_proxy_t *proxy)
{
    /* Reading an _Atomic object is itself a seq_cst atomic load. */
    return proxy != NULL ? (size_t)proxy->active : 0;
}

uint16_t cfw_proxy_port(const cfw_proxy_t *proxy)
{
    return proxy != NULL ? proxy->port : 0;
}
