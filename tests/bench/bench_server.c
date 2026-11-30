/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

/*
 * Loopback HTTP/1.1 keep-alive benchmark for cfw_server_t.
 *
 * Runs one or more servers in worker threads and drives concurrent
 * request/response exchanges over keep-alive connections, reporting
 * aggregate requests/second and response bytes/second.
 *
 * With workers > 1 the servers share one listen address via
 * SO_REUSEPORT (ADR 0056) and each client thread is pinned to its own
 * connection — the kernel distributes accepts across the group.
 *
 * This is a manual measurement tool, not a pass/fail test; numbers are
 * only meaningful when comparing builds on the same machine.
 *
 * Usage: cfw_bench [requests] [warmup] [workers] [mode]
 *   requests  measured exchanges per client (default 20000)
 *   warmup    unmeasured exchanges per client first (default 1000)
 *   workers   server threads / client threads (default 1; >1 requires
 *             SO_REUSEPORT)
 *   mode      "tls" runs the same measurement over HTTPS (requires a
 *             CFW_ENABLE_TLS build and CFW_BENCH_TLS_CERT /
 *             CFW_BENCH_TLS_KEY, default server.crt/server.key);
 *             "static" serves a generated 256 KiB file through
 *             cfw_static with sendfile enabled (ADR 0090) instead of
 *             the dynamic /bench handler.
 *
 * POSIX only (uses the private socket layer like the unit tests).
 */

#include <cfw/net.h>

#include <cfw/cfw.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#define CFW_BENCH_BODY_SIZE 1024
#define CFW_BENCH_MAX_WORKERS 32
#define CFW_BENCH_REQUEST                                                 \
    "GET /bench HTTP/1.1\r\n"                                             \
    "Host: bench\r\n"                                                     \
    "\r\n"

typedef struct {
    cfw_mutex_t mutex;
    cfw_cond_t cond;
    int ready;
    int go;
    int failed;
} cfw_bench_gate;

typedef struct {
    cfw_server_t *server;
} cfw_bench_server_worker;

typedef struct {
    uint16_t port;
    long requests;
    long warmup;
    cfw_bench_gate *gate;
    int index;
    long done_reqs;
    long done_bytes;
    int64_t elapsed_ns;
    int failed;
} cfw_bench_client;

#define CFW_BENCH_STATIC_REQUEST                                             \
    "GET /static/blob.bin HTTP/1.1\r\n"                                      \
    "Host: bench\r\n"                                                        \
    "\r\n"
#define CFW_BENCH_STATIC_SIZE (256u * 1024u)

static char cfw_bench_body[CFW_BENCH_BODY_SIZE];
static const char *cfw_bench_request = CFW_BENCH_REQUEST;
static size_t cfw_bench_request_len = sizeof(CFW_BENCH_REQUEST) - 1;
static int cfw_bench_use_static = 0;
#if CFW_HAVE_TLS
static int cfw_bench_use_tls = 0;
static const char *cfw_bench_tls_cert = "server.crt";
static const char *cfw_bench_tls_key = "server.key";
#endif

static cfw_status_t cfw_bench_handler(cfw_request_t *req,
                                      cfw_response_t *res, void *user)
{
    (void)req;
    (void)user;
    res->status = CFW_HTTP_STATUS_OK;
    res->body.data = (const uint8_t *)cfw_bench_body;
    res->body.size = sizeof(cfw_bench_body);
    return CFW_OK;
}

static int cfw_bench_server_main(void *arg)
{
    cfw_bench_server_worker *w = arg;
    cfw_server_run(w->server);
    return 0;
}

#if CFW_HAVE_TLS
/* Sends the bench request through the TLS conn (the socket is
 * blocking, so writes complete without polling). */
static int cfw_bench_tls_send(cfw_tls_conn_t *conn)
{
    const char *p = cfw_bench_request;
    size_t left = cfw_bench_request_len;

    while (left > 0) {
        size_t done = 0;
        cfw_status_t st = cfw_tls_write(conn, p, left, &done);
        if (st == CFW_OK) {
            if (done == 0) {
                return -1;
            }
            p += done;
            left -= done;
        } else if (st != CFW_ERROR_WOULDBLOCK) {
            return -1;
        }
    }
    return 0;
}
#endif

/* Reads up to `cap` bytes from the client. Returns CFW_OK with `out`
 * set on success, CFW_ERROR_WOULDBLOCK for TLS retry, or another
 * error on failure/EOF. */
static cfw_status_t cfw_bench_read(cfw_fd_t *client, cfw_tls_conn_t *tls,
                                   void *buf, size_t cap, size_t *out)
{
    ssize_t n;

#if CFW_HAVE_TLS
    if (tls != NULL) {
        return cfw_tls_read(tls, buf, cap, out);
    }
#else
    (void)tls;
#endif
    n = recv((int)cfw_fd_get(client), buf, cap, 0);
    if (n <= 0) {
        return CFW_ERROR_IO;
    }
    *out = (size_t)n;
    return CFW_OK;
}

/* Sends one request and reads exactly one full response (head +
 * declared body). `tls` is NULL for cleartext. Returns total response
 * bytes on success, -1 on error. The head is accumulated separately
 * from the counted body so arbitrarily large bodies fit in fixed
 * stack buffers. */
static long cfw_bench_exchange(cfw_fd_t *client, cfw_tls_conn_t *tls,
                               size_t *response_bytes)
{
    char head[8192];
    char scratch[8192];
    size_t hused = 0;
    size_t head_len = 0;
    size_t content_length = 0;
    uint64_t body = 0;
    struct timeval tv;

    tv.tv_sec = 10;
    tv.tv_usec = 0;
    (void)setsockopt((int)cfw_fd_get(client), SOL_SOCKET, SO_RCVTIMEO,
                     &tv, sizeof(tv));

    /* Phase 1: accumulate the response head. */
    for (;;) {
        size_t got = 0;
        cfw_status_t st = cfw_bench_read(client, tls, head + hused,
                                       sizeof(head) - 1 - hused, &got);
        char *cl;
        if (st == CFW_ERROR_WOULDBLOCK) {
            continue;
        }
        if (st != CFW_OK || got == 0) {
            return -1;
        }
        hused += got;
        head[hused] = '\0';
        cl = strstr(head, "\r\n\r\n");
        if (cl != NULL) {
            char *len = strstr(head, "Content-Length:");
            head_len = (size_t)(cl - head) + 4;
            if (len == NULL || len >= cl) {
                return -1;
            }
            content_length = (size_t)strtoul(len + 15, NULL, 10);
            /* Bytes past the head terminator are already body. */
            body = hused - head_len;
            if (body > content_length) {
                return -1;
            }
            if (content_length == 0) {
                *response_bytes = head_len;
                return (long)head_len;
            }
            break;
        }
        if (hused + 1 >= sizeof(head)) {
            return -1;
        }
    }

    /* Phase 2: count exactly Content-Length body bytes. */
    while (body < content_length) {
        size_t want = content_length - (size_t)body;
        size_t got = 0;
        cfw_status_t st;
        if (want > sizeof(scratch)) {
            want = sizeof(scratch);
        }
        st = cfw_bench_read(client, tls, scratch, want, &got);
        if (st == CFW_ERROR_WOULDBLOCK) {
            continue;
        }
        if (st != CFW_OK || got == 0) {
            return -1;
        }
        body += got;
    }
    *response_bytes = head_len + (size_t)body;
    return (long)(head_len + body);
}

static int cfw_bench_client_connect(cfw_bench_client *c, cfw_fd_t *out)
{
    cfw_addr_t addr;
    if (cfw_addr_from_str(&addr, "127.0.0.1", c->port) != CFW_OK ||
        cfw_net_socket(AF_INET, SOCK_STREAM, 0, out) != CFW_OK ||
        cfw_net_set_nonblocking(out, 0) != CFW_OK ||
        connect((int)cfw_fd_get(out),
                (const struct sockaddr *)&addr.storage,
                addr.length) != 0) {
        return -1;
    }
    return 0;
}

static int cfw_bench_client_main(void *arg)
{
    cfw_bench_client *c = arg;
    cfw_fd_t client;
    long i;
    cfw_timepoint_t start;
    cfw_timepoint_t end;
    cfw_duration_t elapsed;
    int abort = 0;
#if CFW_HAVE_TLS
    cfw_tls_ctx_t *tls_ctx = NULL;
    cfw_tls_conn_t *tls = NULL;
#endif

    cfw_fd_init(&client);
    if (cfw_bench_client_connect(c, &client) != 0) {
        c->failed = 1;
        goto out;
    }
#if CFW_HAVE_TLS
    if (cfw_bench_use_tls) {
        cfw_tls_ctx_options_t topt;
        memset(&topt, 0, sizeof(topt));
        topt.role = CFW_TLS_CLIENT;
        if (cfw_tls_ctx_create(&topt, &tls_ctx) != CFW_OK ||
            cfw_tls_conn_create(tls_ctx, cfw_fd_get(&client),
                                &tls) != CFW_OK) {
            c->failed = 1;
            goto out_close;
        }
        for (i = 0; i < 100000; i++) {
            cfw_status_t st = cfw_tls_handshake(tls);
            if (st == CFW_OK) {
                break;
            }
            if (st != CFW_ERROR_WOULDBLOCK) {
                c->failed = 1;
                goto out_close;
            }
        }
        if (i >= 100000 || !cfw_tls_handshake_done(tls)) {
            c->failed = 1;
            goto out_close;
        }
    }
#endif
    for (i = 0; i < c->warmup; i++) {
        size_t rb = 0;
#if CFW_HAVE_TLS
        if (cfw_bench_use_tls && tls != NULL) {
            if (cfw_bench_tls_send(tls) != 0 ||
                cfw_bench_exchange(&client, tls, &rb) < 0) {
                c->failed = 1;
                goto out_close;
            }
        } else
#endif
        if (send((int)cfw_fd_get(&client), cfw_bench_request,
                 cfw_bench_request_len, 0) !=
                (ssize_t)cfw_bench_request_len ||
            cfw_bench_exchange(&client, NULL, &rb) < 0) {
            c->failed = 1;
            goto out_close;
        }
    }

    /* Startup gate: all clients begin measuring together. */
    cfw_mutex_lock(&c->gate->mutex);
    c->gate->ready++;
    cfw_cond_broadcast(&c->gate->cond);
    while (!c->gate->go && !c->gate->failed) {
        (void)cfw_cond_wait(&c->gate->cond, &c->gate->mutex, NULL);
    }
    abort = c->gate->failed;
    cfw_mutex_unlock(&c->gate->mutex);
    if (abort) {
        c->failed = 1;
        goto out_close;
    }

    if (cfw_time_now(&start) != CFW_OK) {
        c->failed = 1;
        goto out_close;
    }
    for (i = 0; i < c->requests; i++) {
        size_t rb = 0;
#if CFW_HAVE_TLS
        if (cfw_bench_use_tls && tls != NULL) {
            if (cfw_bench_tls_send(tls) != 0 ||
                cfw_bench_exchange(&client, tls, &rb) < 0) {
                c->failed = 1;
                break;
            }
        } else
#endif
        if (send((int)cfw_fd_get(&client), cfw_bench_request,
                 cfw_bench_request_len, 0) !=
                (ssize_t)cfw_bench_request_len ||
            cfw_bench_exchange(&client, NULL, &rb) < 0) {
            c->failed = 1;
            break;
        }
        c->done_reqs++;
        c->done_bytes += (long)rb;
    }
    if (cfw_time_now(&end) == CFW_OK &&
        cfw_timepoint_diff(&end, &start, &elapsed) == CFW_OK) {
        c->elapsed_ns = elapsed.nanoseconds;
    }

out_close:
#if CFW_HAVE_TLS
    if (tls != NULL) {
        cfw_tls_conn_destroy(tls);
    }
    if (tls_ctx != NULL) {
        cfw_tls_ctx_destroy(tls_ctx);
    }
#endif
    if (cfw_fd_valid(&client)) {
        cfw_fd_close(&client);
    }
out:
    /* Wake the gate if we failed before reaching it. */
    cfw_mutex_lock(&c->gate->mutex);
    if (c->failed) {
        c->gate->failed = 1;
    }
    cfw_cond_broadcast(&c->gate->cond);
    cfw_mutex_unlock(&c->gate->mutex);
    return c->failed ? 1 : 0;
}

/* Removes the generated static-file tree (file + dir). No-op when
 * static mode was not used. */
static void cfw_bench_static_cleanup(char *dir)
{
    char path[600];
    if (dir[0] == '\0') {
        return;
    }
    snprintf(path, sizeof(path), "%s/blob.bin", dir);
    (void)unlink(path);
    (void)rmdir(dir);
}

int main(int argc, char **argv)
{
    long requests = argc > 1 ? atol(argv[1]) : 20000;
    long warmup = argc > 2 ? atol(argv[2]) : 1000;
    int workers = argc > 3 ? atoi(argv[3]) : 1;
#if CFW_HAVE_TLS
    cfw_tls_ctx_t *tls_ctx = NULL;
#endif
    /* Per-worker dispatch state: cfw_static mounts and dispatch
     * request paths mutate arena-backed slot rings, so each server
     * thread needs its own router/dispatch/arena set (and its own
     * mount in static mode). */
    cfw_arena_t *arenas[CFW_BENCH_MAX_WORKERS];
    cfw_arena_t *static_arenas[CFW_BENCH_MAX_WORKERS];
    cfw_static_mount_t static_mounts[CFW_BENCH_MAX_WORKERS];
    cfw_router_t routers[CFW_BENCH_MAX_WORKERS];
    cfw_dispatch_t dispatches[CFW_BENCH_MAX_WORKERS];
    char static_dir[128] = "";
    cfw_dispatch_options_t dopt;
    cfw_server_options_t sopt;
    cfw_strview_t pattern;
    cfw_server_t servers[CFW_BENCH_MAX_WORKERS];
    cfw_bench_server_worker server_workers[CFW_BENCH_MAX_WORKERS];
    cfw_bench_client clients[CFW_BENCH_MAX_WORKERS];
    cfw_thread_t server_threads[CFW_BENCH_MAX_WORKERS];
    cfw_thread_t client_threads[CFW_BENCH_MAX_WORKERS];
    cfw_bench_gate gate;
    uint16_t port = 0;
    long total_reqs = 0;
    long total_bytes = 0;
    int64_t wall_ns = 0;
    int i;
    int spawned_servers = 0;
    int spawned_clients = 0;
    int servers_inited = 0;
    int workers_inited = 0;

    if (requests <= 0 || workers < 1 || workers > CFW_BENCH_MAX_WORKERS) {
        fprintf(stderr, "usage: cfw_bench [requests] [warmup] [workers] "
                        "[tls]\n"
                        "  requests > 0, workers in 1..%d\n",
                CFW_BENCH_MAX_WORKERS);
        return 1;
    }
#if CFW_HAVE_TLS
    if (argc > 4 && strcmp(argv[4], "tls") == 0) {
        cfw_tls_ctx_options_t topt;
        const char *cert = getenv("CFW_BENCH_TLS_CERT");
        const char *key = getenv("CFW_BENCH_TLS_KEY");
        cfw_bench_use_tls = 1;
        cfw_bench_tls_cert = cert != NULL ? cert : "server.crt";
        cfw_bench_tls_key = key != NULL ? key : "server.key";
        memset(&topt, 0, sizeof(topt));
        topt.role = CFW_TLS_SERVER;
        topt.cert_file = cfw_bench_tls_cert;
        topt.key_file = cfw_bench_tls_key;
        if (cfw_tls_ctx_create(&topt, &tls_ctx) != CFW_OK) {
            fprintf(stderr, "cfw_bench: cannot load TLS cert/key "
                            "(%s, %s); set CFW_BENCH_TLS_CERT/KEY\n",
                    cfw_bench_tls_cert, cfw_bench_tls_key);
            return 1;
        }
    } else if (argc > 4 && strcmp(argv[4], "static") == 0) {
        cfw_bench_use_static = 1;
    } else if (argc > 4) {
        fprintf(stderr, "cfw_bench: unknown mode '%s'\n", argv[4]);
        return 1;
    }
#else
    if (argc > 4 && strcmp(argv[4], "static") == 0) {
        cfw_bench_use_static = 1;
    } else if (argc > 4) {
        fprintf(stderr, "cfw_bench: unknown mode '%s' "
                        "(TLS requires a CFW_ENABLE_TLS build)\n",
                argv[4]);
        return 1;
    }
#endif
    memset(cfw_bench_body, 'x', sizeof(cfw_bench_body));
    memset(&gate, 0, sizeof(gate));
    if (cfw_mutex_init(&gate.mutex) != CFW_OK ||
        cfw_cond_init(&gate.cond) != CFW_OK) {
        return 1;
    }

    memset(arenas, 0, sizeof(arenas));
    memset(static_arenas, 0, sizeof(static_arenas));

    if (cfw_bench_use_static) {
        /* Generate a 256 KiB file shared read-only by every worker's
         * mount. static_dir must stay in scope: mounts retain
         * `root`. */
        char path[600];
        FILE *f;
        size_t chunk;

        cfw_bench_request = CFW_BENCH_STATIC_REQUEST;
        cfw_bench_request_len = sizeof(CFW_BENCH_STATIC_REQUEST) - 1;

        strcpy(static_dir, "/tmp/cfw-bench-static-XXXXXX");
        if (mkdtemp(static_dir) == NULL) {
            goto fail_workers;
        }
        snprintf(path, sizeof(path), "%s/blob.bin", static_dir);
        f = fopen(path, "wb");
        if (f == NULL) {
            goto fail_workers;
        }
        for (chunk = 0;
             chunk < CFW_BENCH_STATIC_SIZE / sizeof(cfw_bench_body);
             chunk++) {
            if (fwrite(cfw_bench_body, 1, sizeof(cfw_bench_body), f) !=
                sizeof(cfw_bench_body)) {
                fclose(f);
                goto fail_workers;
            }
        }
        fclose(f);
    }

    memset(&dopt, 0, sizeof(dopt));
    dopt.handler = cfw_bench_handler;
    dopt.max_middleware = 4;

    /* One router/dispatch/arena set per worker: dispatch request paths
     * allocate from dispatch->arena (e.g. the 405 Allow header) and
     * cfw_static slot rings are single-threaded, so sharing them
     * across server threads is unsafe. */
    for (i = 0; i < workers && i < CFW_BENCH_MAX_WORKERS; i++) {
        arenas[i] = cfw_arena_create(1u << 20);
        if (arenas[i] == NULL ||
            cfw_router_init(&routers[i], arenas[i]) != CFW_OK) {
            goto fail_workers;
        }
        dopt.router = &routers[i];
        if (cfw_dispatch_init(&dispatches[i], arenas[i], &dopt) !=
                CFW_OK ||
            cfw_strview_from_cstr(&pattern, "/bench") != CFW_OK ||
            cfw_dispatch_add_route(&dispatches[i], CFW_HTTP_METHOD_GET,
                                   &pattern, cfw_bench_handler,
                                   NULL) != CFW_OK) {
            goto fail_workers;
        }
        if (cfw_bench_use_static) {
            cfw_static_options_t mopts;
            memset(&mopts, 0, sizeof(mopts));
            mopts.root = static_dir;
            mopts.url_prefix = "/static";
            mopts.max_concurrent = 64;
            mopts.buffer_size = 16384;
            mopts.sendfile = 1;
            static_arenas[i] = cfw_arena_create(4u << 20);
            if (static_arenas[i] == NULL) {
                goto fail_workers;
            }
            mopts.arena = static_arenas[i];
            if (cfw_static_mount_init(&static_mounts[i], &mopts) !=
                    CFW_OK ||
                cfw_dispatch_use(&dispatches[i], cfw_static_serve,
                                 &static_mounts[i]) != CFW_OK) {
                goto fail_workers;
            }
        }
        workers_inited++;
    }

    /* Servers: worker 0 binds an ephemeral port first so the rest can
     * share it; reuse_port is only needed (and only meaningful) when
     * workers > 1. */
    for (i = 0; i < workers && i < CFW_BENCH_MAX_WORKERS; i++) {
        memset(&sopt, 0, sizeof(sopt));
        sopt.host = "127.0.0.1";
        sopt.port = port;
        sopt.dispatch = &dispatches[i];
        sopt.http.max_head_size = 8192;
        sopt.http.max_body_size = 65536;
        sopt.http.max_pending_size = 65536;
        sopt.max_out_size = 1u << 20;
        sopt.max_connections = 64;
        sopt.max_headers = 32;
        sopt.max_params = 16;
        sopt.reuse_port = workers > 1 ? 1 : 0;
#if CFW_HAVE_TLS
        sopt.tls_ctx = tls_ctx;
#endif
        if (cfw_server_init(&servers[i], &sopt) != CFW_OK) {
            fprintf(stderr, "server %d init failed\n", i);
            goto fail_servers;
        }
        if (i == 0) {
            port = cfw_server_port(&servers[0]);
            if (port == 0) {
                goto fail_servers;
            }
        }
        servers_inited++;
        server_workers[i].server = &servers[i];
        if (cfw_thread_create(&server_threads[i],
                              cfw_bench_server_main,
                              &server_workers[i]) != CFW_OK) {
            fprintf(stderr, "server thread %d create failed\n", i);
            goto fail_servers;
        }
        spawned_servers++;
    }

    memset(clients, 0, sizeof(clients));
    for (i = 0; i < workers && i < CFW_BENCH_MAX_WORKERS; i++) {
        clients[i].port = port;
        clients[i].requests = requests;
        clients[i].warmup = warmup;
        clients[i].gate = &gate;
        clients[i].index = i;
        if (cfw_thread_create(&client_threads[i], cfw_bench_client_main,
                              &clients[i]) != CFW_OK) {
            fprintf(stderr, "client thread %d create failed\n", i);
            goto fail_clients;
        }
        spawned_clients++;
    }

    /* Release the measurement gate once every client is ready. */
    cfw_mutex_lock(&gate.mutex);
    while (!gate.failed && gate.ready < spawned_clients) {
        (void)cfw_cond_wait(&gate.cond, &gate.mutex, NULL);
    }
    gate.go = 1;
    gate.failed = gate.failed || spawned_clients == 0;
    cfw_cond_broadcast(&gate.cond);
    cfw_mutex_unlock(&gate.mutex);

    for (i = 0; i < spawned_clients; i++) {
        int code = 0;
        cfw_thread_join(&client_threads[i], &code);
        if (code != 0) {
            gate.failed = 1;
        }
    }

    if (gate.failed) {
        fprintf(stderr, "benchmark failed\n");
        goto fail_servers;
    }

    for (i = 0; i < spawned_clients && i < CFW_BENCH_MAX_WORKERS; i++) {
        total_reqs += clients[i].done_reqs;
        total_bytes += clients[i].done_bytes;
        if (clients[i].elapsed_ns > wall_ns) {
            wall_ns = clients[i].elapsed_ns;
        }
    }
    if (wall_ns <= 0) {
        wall_ns = 1;
    }

    printf("workers:       %d\n", workers);
    printf("mode:          %s\n", cfw_bench_use_static ? "static" : "dynamic");
#if CFW_HAVE_TLS
    printf("tls:           %s\n", cfw_bench_use_tls ? "on" : "off");
#endif
    printf("requests:      %ld (total %ld)\n", requests, total_reqs);
    printf("seconds:       %.3f\n", (double)wall_ns / 1e9);
    printf("req/s:         %.0f\n",
           (double)total_reqs * 1e9 / (double)wall_ns);
    printf("response MiB/s: %.2f\n",
           (double)total_bytes / (1024.0 * 1024.0) * 1e9 /
               (double)wall_ns);

    for (i = 0; i < spawned_servers; i++) {
        cfw_server_stop(&servers[i]);
    }
    for (i = 0; i < spawned_servers; i++) {
        int code = 0;
        cfw_thread_join(&server_threads[i], &code);
    }
    for (i = 0; i < servers_inited; i++) {
        cfw_server_free(&servers[i]);
    }
    cfw_mutex_destroy(&gate.mutex);
    cfw_cond_destroy(&gate.cond);
    for (i = 0; i < workers_inited; i++) {
        if (static_arenas[i] != NULL) {
            cfw_arena_destroy(static_arenas[i]);
        }
        if (arenas[i] != NULL) {
            cfw_arena_destroy(arenas[i]);
        }
    }
    cfw_bench_static_cleanup(static_dir);
#if CFW_HAVE_TLS
    if (tls_ctx != NULL) {
        cfw_tls_ctx_destroy(tls_ctx);
    }
#endif
    return 0;

fail_clients:
    gate.failed = 1;
    cfw_mutex_lock(&gate.mutex);
    gate.go = 1;
    cfw_cond_broadcast(&gate.cond);
    cfw_mutex_unlock(&gate.mutex);
    for (i = 0; i < spawned_clients; i++) {
        int code = 0;
        cfw_thread_join(&client_threads[i], &code);
    }
fail_servers:
    for (i = 0; i < spawned_servers; i++) {
        cfw_server_stop(&servers[i]);
    }
    for (i = 0; i < spawned_servers; i++) {
        int code = 0;
        cfw_thread_join(&server_threads[i], &code);
    }
    for (i = 0; i < servers_inited; i++) {
        cfw_server_free(&servers[i]);
    }
fail_workers:
    for (i = 0; i < workers_inited; i++) {
        if (static_arenas[i] != NULL) {
            cfw_arena_destroy(static_arenas[i]);
        }
        if (arenas[i] != NULL) {
            cfw_arena_destroy(arenas[i]);
        }
    }
    cfw_bench_static_cleanup(static_dir);
    cfw_cond_destroy(&gate.cond);
    cfw_mutex_destroy(&gate.mutex);
#if CFW_HAVE_TLS
    if (tls_ctx != NULL) {
        cfw_tls_ctx_destroy(tls_ctx);
    }
#endif
    return 1;
}
