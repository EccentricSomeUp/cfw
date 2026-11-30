/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#ifndef CFW_PROXY_H
#define CFW_PROXY_H

#include <cfw/arena.h>
#include <cfw/fd.h>
#include <cfw/net.h>
#include <cfw/pollset.h>
#include <cfw/status.h>
#include <cfw/time.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
#include <atomic>
extern "C" {
#endif

/*
 * L4 TCP reverse proxy (ADR 0088). cfw_proxy accepts TCP connections
 * and splices each one to an upstream chosen round-robin, pumping
 * bytes in both directions without parsing them — the proxy is
 * protocol-agnostic: HTTP, WebSocket, TLS passthrough, and arbitrary
 * TCP all work unchanged.
 *
 * This is deliberately NOT an HTTP-aware (L7) proxy: header
 * rewriting, path routing, and response buffering are out of scope;
 * they are unblocked by the asynchronous client in cfw/http_async.h
 * (ADR 0094) but require their own module and ADR.
 *
 * Lifecycle mirrors cfw_server:
 *
 *     cfw_proxy_t *proxy;
 *     cfw_proxy_options_t opts = { ... };
 *     cfw_proxy_create(&proxy, &opts);
 *     cfw_proxy_run(proxy);              // blocks until cfw_proxy_stop
 *     cfw_proxy_destroy(proxy);
 *
 * Threading: cfw_proxy_stop is the supported cross-thread shutdown
 * path (same contract as cfw_server_stop). All other calls are
 * single-threaded on the event-loop thread.
 *
 * Memory: all connection state and I/O buffers are carved from
 * `arena` once at create — max_connections * (state + 2 *
 * buffer_size) — so memory use is fixed and predictable. The arena
 * must outlive the proxy.
 *
 * DNS: listen host and upstream hosts are resolved once at create
 * (blocking, like cfw_http_client's init-time guidance). Changing
 * upstreams requires recreating the proxy.
 *
 * EOF semantics: the platform seam has no shutdown(), so when one
 * direction sees EOF the proxy drains that direction's pending bytes
 * and then closes BOTH sockets. Half-close propagation is a known
 * limitation (ADR 0088).
 */

typedef struct {
    /* DNS name or numeric IP literal; resolved once at create. */
    const char *host;
    /* TCP port, 1-65535. */
    uint16_t port;
} cfw_proxy_upstream_t;

typedef struct cfw_proxy_options {
    /* Listen host: NULL or "" selects the wildcard address. A name or
     * literal is resolved at create. */
    const char *host;
    /* Nonzero listens on IPv6 (wildcard [::] or a v6 host); zero on
     * IPv4. */
    int ipv6;
    /* Listen TCP port; 0 selects an ephemeral port (query with
     * cfw_proxy_port after create). */
    uint16_t port;
    /* Upstream table; must be non-NULL with upstream_count >= 1.
     * Entries are copied by value; host strings must outlive create
     * only (resolution happens inside create). */
    const cfw_proxy_upstream_t *upstreams;
    size_t upstream_count;
    /* Maximum simultaneous proxied connections; conn state and both
     * direction buffers are allocated up front. */
    size_t max_connections;
    /* Per-direction pending buffer size in bytes; also caps each
     * recv/send quantum. */
    size_t buffer_size;
    /* Arena for all proxy state; must outlive the proxy. */
    cfw_arena_t *arena;
    /* Upstream connect deadline; zero selects 5 seconds. */
    cfw_duration_t connect_timeout;
    /* Idle deadline: connections with no traffic in either direction
     * for this long are closed. Zero disables idle reaping. */
    cfw_duration_t idle_timeout;
} cfw_proxy_options_t;

typedef struct cfw_proxy cfw_proxy_t;

/* Creates a proxy bound and listening on the configured address.
 * Returns CFW_ERROR_INVALID_ARGUMENT for bad options, CFW_ERROR_IO
 * for socket/bind/listen failures, CFW_ERROR_NOMEM on allocation
 * failure. On success *proxy is owned by the caller. */
CFW_API cfw_status_t cfw_proxy_create(cfw_proxy_t **proxy,
                                      const cfw_proxy_options_t *options);

/* Stops accepting new connections, closes the listener, and frees
 * all connection state (in-flight splices are cut). For graceful
 * shutdown call cfw_proxy_stop, then keep calling cfw_proxy_step
 * until cfw_proxy_connection_count reaches 0 before destroy. */
CFW_API void cfw_proxy_destroy(cfw_proxy_t *proxy);

/* One event-loop iteration: waits for readiness up to wait_deadline
 * (the wait is additionally capped at ~100ms so cfw_proxy_stop is
 * observed promptly), services events, and reaps expired
 * connections. Safe to call after cfw_proxy_stop to finish
 * draining. */
CFW_API cfw_status_t cfw_proxy_step(cfw_proxy_t *proxy,
                                    const cfw_timepoint_t *wait_deadline);

/* Blocks in the event loop until cfw_proxy_stop is called or a fatal
 * error occurs. Returns CFW_OK on clean stop. */
CFW_API cfw_status_t cfw_proxy_run(cfw_proxy_t *proxy);

/* Requests shutdown: sets the stopping flag, unregisters the
 * listener, wakes a blocked run()/step(), and run() returns.
 * Idempotent; safe to call from a different thread than the event
 * loop. */
CFW_API void cfw_proxy_stop(cfw_proxy_t *proxy);

CFW_API int cfw_proxy_is_stopping(const cfw_proxy_t *proxy);

/* Number of currently active proxied connections (connecting or
 * splicing). */
CFW_API size_t cfw_proxy_connection_count(const cfw_proxy_t *proxy);

/* The bound listen port — differs from options.port when 0 was
 * requested (ephemeral). Returns 0 before create succeeds. */
CFW_API uint16_t cfw_proxy_port(const cfw_proxy_t *proxy);

#ifdef __cplusplus
}
#endif

#endif /* CFW_PROXY_H */
