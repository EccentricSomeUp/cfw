/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#ifndef CFW_HTTP_PROXY_H
#define CFW_HTTP_PROXY_H

#include <cfw/http1.h>
#include <cfw/http1_conn.h>
#include <cfw/http2_client.h>
#include <cfw/http_async.h>
#include <cfw/net.h>
#include <cfw/pollset.h>
#include <cfw/status.h>
#include <cfw/time.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * L7 HTTP/1.1 reverse proxy (ADR 0096). cfw_http_proxy accepts
 * downstream HTTP/1.1 connections, parses requests with
 * cfw_http1_conn_t, forwards them through a shared
 * cfw_http_async_client_t to a round-robin upstream table, and
 * writes the response back — the HTTP-aware counterpart to the L4
 * splice in cfw/proxy.h (ADR 0088).
 *
 * v1 scope: request bodies stream through a bounded per-connection
 * queue once the downstream head is parsed, response bodies stream
 * through the async client's sink (ADR 0097/0100); hop-by-hop
 * headers are stripped both ways and X-Forwarded-For is injected.
 * Upstreams may speak HTTP/1.1 or HTTP/2 (ADR 0112,
 * cfw_http_proxy_upstream_t.use_http2); the downstream leg remains
 * HTTP/1.1 and Upgrade tunnels require an h1 upstream.
 *
 * Lifecycle mirrors cfw_proxy:
 *
 *     cfw_http_proxy_t *proxy;
 *     cfw_http_proxy_options_t opts = { ... };
 *     cfw_http_proxy_create(&proxy, &opts);
 *     cfw_http_proxy_run(proxy);            // blocks until stop
 *     cfw_http_proxy_destroy(proxy);
 *
 * Threading: cfw_http_proxy_stop is the supported cross-thread
 * shutdown path. All other calls are single-threaded on the
 * event-loop thread.
 *
 * Memory: per-connection state is heap-allocated and bounded by
 * max_connections * (request/response caps + buffers). The async
 * client's upstream connections are bounded by client_options.
 *
 * DNS: listen host and upstream hosts are resolved once at create
 * (blocking). Changing upstreams requires recreating the proxy.
 */

typedef struct {
    /* DNS name or numeric IP literal; resolved once at create and
     * used for the upstream Host authority and TLS SNI. */
    const char *host;
    /* TCP port, 1-65535. */
    uint16_t port;
    /* Optional client-role cfw_tls_ctx_t enabling TLS to this
     * upstream; NULL selects cleartext. Must outlive the proxy. */
    cfw_tls_ctx_t *tls_ctx;
    /* Nonzero selects HTTP/2 for this upstream (ADR 0112): requests
     * are multiplexed through a shared cfw_http2_client_t — cleartext
     * sends the prior-knowledge h2c preface; TLS sends the preface
     * after the handshake (works with ALPN "h2" or no ALPN, not with
     * ALPN-mandatory servers). Zero keeps HTTP/1.1. */
    int use_http2;
} cfw_http_proxy_upstream_t;

typedef struct cfw_http_proxy_options {
    /* Listen host: NULL or "" selects the wildcard address. */
    const char *host;
    /* Nonzero listens on IPv6; zero on IPv4. */
    int ipv6;
    /* Listen TCP port; 0 selects an ephemeral port. */
    uint16_t port;
    /* Upstream table; must be non-NULL with upstream_count >= 1.
     * Entries are copied by value; host strings must outlive
     * create only. */
    const cfw_http_proxy_upstream_t *upstreams;
    size_t upstream_count;
    /* Maximum simultaneous downstream connections. 0 selects 128. */
    size_t max_connections;
    /* Optional server-role cfw_tls_ctx_t terminating TLS on the
     * downstream leg (ADR 0058 transport seam). NULL selects
     * cleartext HTTP. Must outlive the proxy; requires a TLS-enabled
     * build (CFW_HAVE_TLS). */
    cfw_tls_ctx_t *tls_ctx;
    /* Options for the shared upstream async client (timeouts,
     * pooling, upstream connection budget). memset to zero first;
     * zero-valued fields select the async client defaults. When any
     * upstream sets use_http2, matching fields seed the shared
     * cfw_http2_client_t options (max_pending, max_head_size,
     * max_body_size, connect_timeout, request_timeout, idle_timeout,
     * max_connections); h2-specific knobs keep client defaults. */
    cfw_http_async_options_t client_options;
    /* Maximum decoded downstream request-body bytes per connection;
     * larger uploads fail 413. Streaming relay keeps only a bounded
     * unread queue (64 KiB high-water), so this is a total-body cap,
     * not a per-connection allocation bound. 0 selects 1 MiB. */
    uint64_t max_request_body_size;
    /* Per-connection downstream output queue cap in bytes; response
     * writes are sliced to fit. 0 selects 256 KiB. */
    size_t out_buffer_size;
    /* Downstream request-head limits passed to cfw_http1_conn_t
     * (max_head_size, max_pending_size; max_body_size is taken from
     * max_request_body_size). Zero fields select the
     * cfw_http1_server_t defaults applied by the proxy. */
    cfw_http1_server_options_t http;
    /* Idle deadline for downstream connections with no complete
     * in-flight upstream request; 0 selects 30 seconds. */
    cfw_duration_t idle_timeout;
    /* Slice of each step() wait spent on the downstream pollset;
     * the upstream client step uses the same quantum. 0 selects
     * 10 milliseconds. Bounds added latency when both legs are
     * idle. */
    cfw_duration_t step_quantum;
    /* Nonzero selects least-connections upstream scheduling
     * (ADR 0098): each request goes to the upstream with the fewest
     * in-flight requests, ties rotating from the round-robin
     * cursor. 0 (default) keeps pure round-robin. */
    int least_connections;
    /* Consecutive transport-level upstream failures before an
     * upstream is marked down and skipped by selection (ADR 0099).
     * 0 selects 3. HTTP error statuses do not count — only failed
     * exchanges (connect/IO/timeout/protocol). */
    size_t upstream_failure_threshold;
    /* How long a failed upstream stays marked down, refreshed by each
     * further failure while down. 0 selects 30 seconds. When every
     * upstream is down the health filter is bypassed. */
    cfw_duration_t upstream_retry_cooldown;
    /* Active upstream health probes (ADR 0101): when non-NULL and
     * non-empty, each upstream is sent `GET <path>` every
     * health_check_interval through the shared async client. The
     * value must be an origin-form target beginning with '/'; the
     * proxy copies it at create. NULL/empty disables probing.
     * Point it at a cheap endpoint — probes are real upstream load. */
    const char *health_check_path;
    /* Delay between probe starts per upstream; 0 selects 10 seconds.
     * Only used when health_check_path is set. */
    cfw_duration_t health_check_interval;
    /* Per-probe deadline override covering connect, handshake, and
     * response; 0 selects the client default request_timeout. */
    cfw_duration_t health_check_timeout;
} cfw_http_proxy_options_t;

typedef struct cfw_http_proxy cfw_http_proxy_t;

/* Creates a proxy bound and listening on the configured address.
 * Returns CFW_ERROR_INVALID_ARGUMENT for bad options,
 * CFW_ERROR_IO for socket/bind/listen/resolution failures,
 * CFW_ERROR_NOMEM on allocation failure. On success *proxy is owned
 * by the caller. */
CFW_API cfw_status_t cfw_http_proxy_create(cfw_http_proxy_t **proxy,
                                           const cfw_http_proxy_options_t *options);

/* Stops accepting, closes the listener, and frees all state.
 * In-flight upstream requests are abandoned WITHOUT their done
 * callbacks. For graceful shutdown call cfw_http_proxy_stop, keep
 * stepping until cfw_http_proxy_connection_count reaches 0, then
 * destroy. NULL-safe. */
CFW_API void cfw_http_proxy_destroy(cfw_http_proxy_t *proxy);

/* One event-loop iteration: pumps the upstream client for up to
 * step_quantum, waits on the downstream pollset for up to
 * step_quantum, services ready connections, and reaps expired
 * idle ones. Safe to call after cfw_http_proxy_stop to finish
 * draining. */
CFW_API cfw_status_t cfw_http_proxy_step(cfw_http_proxy_t *proxy,
                                         const cfw_timepoint_t *wait_deadline);

/* Blocks in the event loop until cfw_http_proxy_stop is called or a
 * fatal error occurs. Returns CFW_OK on clean stop. */
CFW_API cfw_status_t cfw_http_proxy_run(cfw_http_proxy_t *proxy);

/* Requests shutdown: prevents new accepts, wakes a blocked
 * run()/step(), and run() returns. Idempotent; safe to call from a
 * different thread than the event loop. */
CFW_API void cfw_http_proxy_stop(cfw_http_proxy_t *proxy);

CFW_API int cfw_http_proxy_is_stopping(const cfw_http_proxy_t *proxy);

/* Number of currently open downstream connections. */
CFW_API size_t cfw_http_proxy_connection_count(const cfw_http_proxy_t *proxy);

/* The bound listen port — differs from options.port when 0 was
 * requested (ephemeral). Returns 0 before create succeeds. */
CFW_API uint16_t cfw_http_proxy_port(const cfw_http_proxy_t *proxy);

/* Number of configured upstreams (0 before create or for NULL). */
CFW_API size_t cfw_http_proxy_upstream_count(const cfw_http_proxy_t *proxy);

/* Returns 1 while upstream `index` is inside its ADR 0099 failure
 * cooldown (reactive or probe-confirmed), 0 when eligible, and -1
 * for an out-of-range index or NULL proxy. */
CFW_API int cfw_http_proxy_upstream_down(const cfw_http_proxy_t *proxy,
                                         size_t index);

#ifdef __cplusplus
}
#endif

#endif /* CFW_HTTP_PROXY_H */
