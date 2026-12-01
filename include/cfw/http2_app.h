/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#ifndef CFW_HTTP2_APP_H
#define CFW_HTTP2_APP_H

#include <cfw/dispatch.h>
#include <cfw/fd.h>
#include <cfw/http.h>
#include <cfw/http2_conn.h>
#include <cfw/status.h>
#include <cfw/strview.h>
#include <cfw/time.h>
#include <cfw/tls.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * HTTP/2 application adapter (ADR 0089 Phase C). cfw_http2_app_t owns a
 * cfw_http2_conn_t and drives each request stream through the shared
 * cfw_dispatch pipeline — the same router, middleware, handlers, and
 * error mapping used by HTTP/1.1 — then serializes the resulting
 * cfw_response_t back as HEADERS (+CONTINUATION) + DATA frames.
 *
 * Request mapping: the first HEADERS block on a stream is decoded by
 * the connection layer; the adapter synthesizes an http1-compatible
 * request head (request line from :method/:path, an accurate
 * Content-Length injected when the peer did not supply one, :authority
 * emitted as Host) so dispatch's header parsing, routing, body-policy,
 * and request-ID machinery work unchanged. DATA frames accumulate
 * into a bounded per-stream buffer; the request is dispatched when
 * END_STREAM arrives, matching the buffered-body model of the HTTP/1
 * server path. Trailer HEADERS blocks are ignored in v1.
 *
 * Response mapping: cfw_response_t.status becomes :status, response
 * headers are HPACK-encoded minus hop-by-hop fields (Connection,
 * Keep-Alive, Proxy-Connection, Transfer-Encoding, TE, Upgrade) and
 * Content-Length, which is re-emitted with the exact byte count when
 * determinable. res.body and res.stream are pumped through
 * cfw_http2_conn_send_data, pausing on CFW_H2_EV_SEND_WINDOW; there is
 * no chunked encoding — END_STREAM delimits bodies. HEAD requests get
 * headers only, and 1xx/204/304 suppress bodies exactly as in HTTP/1.
 *
 * Drive model: call cfw_http2_app_step until it returns
 * CFW_ERROR_WOULDBLOCK, then cfw_http2_app_flush and poll the fd for
 * read (and write when cfw_http2_app_pending_out > 0). Per-request
 * completion is reported through the done callback for audit/metrics.
 */

typedef struct cfw_http2_app cfw_http2_app_t;

/* Per-request completion record handed to the done callback. All
 * strview fields reference adapter/router storage and are valid only
 * for the duration of the callback. */
typedef struct cfw_h2_app_result {
    uint32_t stream_id;
    /* HTTP method parsed from :method (CFW_HTTP_METHOD_UNKNOWN for
     * extension methods the dispatch enum cannot represent). */
    cfw_http_method_t method;
    /* The :path pseudo-header (path + query). */
    cfw_strview_t target;
    /* Matched route pattern when a route matched (empty otherwise). */
    cfw_strview_t route_pattern;
    /* Request correlation ID produced by dispatch (empty when none). */
    cfw_strview_t request_id;
    /* HTTP status of the produced response; 0 when the stream ended
     * before any response (reset or abandoned). */
    int status;
    /* Nonzero when the response was fully sent; zero when the stream
     * was reset or the connection died mid-request. */
    int completed;
    /* Request body bytes received and response DATA payload bytes
     * queued (header blocks excluded). */
    uint64_t request_bytes;
    uint64_t response_bytes;
    /* Monotonic timepoint captured when the stream's first HEADERS
     * block arrived; diff against cfw_time_now for request duration.
     * Zero when the clock was unavailable. Appended per the
     * struct-extension convention (docs/api-stability.md). */
    cfw_timepoint_t start;
} cfw_h2_app_result_t;

typedef void (*cfw_http2_app_done_fn)(void *user,
                                      const cfw_h2_app_result_t *result);

typedef struct cfw_http2_app_options {
    /* Dispatch pipeline; required. The adapter borrows the pointer —
     * it must outlive the app. */
    const cfw_dispatch_t *dispatch;
    /* Per-stream scratch capacities. 0 selects defaults:
     * max_headers 32, max_response_headers = max_headers,
     * max_params 16. */
    size_t max_headers;
    size_t max_response_headers;
    size_t max_params;
    /* Buffered request-body cap per stream in bytes; exceeding it
     * produces an immediate 413 response and the rest of the upload is
     * discarded. 0 means unlimited (conn flow control still bounds
     * in-flight bytes; memory grows with body size — set a limit for
     * untrusted peers). */
    uint64_t max_body_size;
    /* Per-stream cap on staged-but-unsent response bytes. Larger
     * buffered bodies should use cfw_response_t.stream instead.
     * 0 selects 1 MiB. */
    size_t max_response_stage;
    /* Transport metadata forwarded to dispatch via
     * cfw_dispatch_request_info_t; both borrowed and must outlive the
     * app (the remote_addr strview must stay valid for the connection
     * lifetime). Either may be NULL. */
    const cfw_strview_t *remote_addr;
    const cfw_tls_conn_t *tls_conn;
    /* Optional per-request completion hook (audit/metrics). Invoked
     * once per stream that produced a HEADERS event, on normal
     * completion, reset, or app teardown. */
    cfw_http2_app_done_fn done;
    void *done_user;
    /* Dynamic response compression (ADR 0119). When compress_gzip is
     * nonzero, buffered response bodies are gzip-compressed for
     * clients whose Accept-Encoding permits it, subject to
     * compress_min_size (0 selects the 1 KiB default) and the ADR
     * 0119 eligibility rules. Requires a CFW_ENABLE_ZLIB build;
     * otherwise ignored and responses stay identity. Zero preserves
     * the previous behavior exactly. */
    int compress_gzip;
    size_t compress_min_size;
} cfw_http2_app_options_t;

struct cfw_http2_app {
    cfw_http2_conn_t conn;
    cfw_http2_app_options_t opts;
    void *streams;      /* internal per-stream table; do not access */
    size_t stream_count;
    size_t stream_cap;
    int peer_goaway;
    int dead;           /* fatal adapter error; conn is closing */
};

/* Initializes the app on an accepted nonblocking socket; takes fd
 * ownership exactly like cfw_http2_conn_init. Both option structs are
 * required; options->dispatch must be non-NULL and conn_options must
 * set max_out_size (see cfw_http2_conn_options_t). */
CFW_API cfw_status_t cfw_http2_app_init(cfw_http2_app_t *app, cfw_fd_t *fd,
                                        const cfw_http2_conn_options_t *conn_options,
                                        const cfw_http2_app_options_t *options);

/* Adopts the HTTP/1.1 request that triggered an h2c Upgrade as stream
 * 1 (ADR 0109). The connection must have been initialized with
 * conn_options.upgrade_settings; this function marks stream 1
 * half-closed (remote), synthesizes the same internal request view
 * the HPACK path produces (hop-by-hop fields and HTTP2-Settings are
 * stripped, Content-Length is injected when needed), and dispatches
 * it immediately. The caller must have already sent the HTTP/1.1 101
 * response; the app's queued output begins with its SETTINGS frame.
 * `head` and `body` are borrowed only for the call. */
CFW_API cfw_status_t cfw_http2_app_adopt_upgrade(
    cfw_http2_app_t *app, const cfw_http_request_head_t *head,
    const cfw_span_t *body);

CFW_API void cfw_http2_app_free(cfw_http2_app_t *app);

/* Consumes all currently available connection events, runs dispatch
 * for completed requests, and pumps window-limited response bytes.
 * Returns CFW_OK when work was performed or output was queued,
 * CFW_ERROR_WOULDBLOCK when the connection needs more inbound data,
 * or an error status when the connection/adapter failed. */
CFW_API cfw_status_t cfw_http2_app_step(cfw_http2_app_t *app);

CFW_API cfw_status_t cfw_http2_app_flush(cfw_http2_app_t *app);
CFW_API size_t cfw_http2_app_pending_out(const cfw_http2_app_t *app);
CFW_API int cfw_http2_app_is_closed(const cfw_http2_app_t *app);
CFW_API void cfw_http2_app_close_after_write(cfw_http2_app_t *app);
CFW_API void cfw_http2_app_close(cfw_http2_app_t *app);

/* Escape hatch for transport-level inspection (peer settings, error
 * code). The returned pointer is borrowed; do not free. */
CFW_API const cfw_http2_conn_t *cfw_http2_app_conn(
    const cfw_http2_app_t *app);

#ifdef __cplusplus
}
#endif

#endif /* CFW_HTTP2_APP_H */
