/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#ifndef CFW_HTTP_ASYNC_H
#define CFW_HTTP_ASYNC_H

#include <cfw/buffer.h>
#include <cfw/http.h>
#include <cfw/net.h>
#include <cfw/pollset.h>
#include <cfw/status.h>
#include <cfw/time.h>
#include <cfw/tls.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Asynchronous HTTP/1.1 client (ADR 0094). cfw_http_async_client_t is
 * an event-driven counterpart to the synchronous cfw_http_client:
 * requests are queued with cfw_http_async_perform and driven by
 * cfw_http_async_step / cfw_http_async_run on the caller's thread,
 * completing through a per-request done callback. It exists so HTTP
 * client work can run inside cfw event loops — the missing piece
 * behind L7 proxying, an h2 client, ACME issuance, and agent-facing
 * HTTP tooling.
 *
 * Model (mirrors cfw_proxy / cfw_server):
 *
 *     cfw_http_async_client_t *client;
 *     cfw_http_async_client_create(&client, &opts);
 *     cfw_http_async_perform(client, &req);   // enqueue, nonblocking
 *     cfw_http_async_run(client);             // until cfw_http_async_client_stop
 *     cfw_http_async_client_destroy(client);
 *
 * Each request opens its own connection: nonblocking connect, optional
 * TLS handshake (client-role cfw_tls_ctx_t through the same transport
 * seam as the server, ADR 0058), request write, response read. There
 * is NO keep-alive pooling, redirect following, or retry in v1 —
 * `Connection: close` is always sent and the socket closes after the
 * response. Pooling is opt-in via options.keep_alive (ADR 0095);
 * redirects/retries stay application concerns.
 *
 * Memory is bounded at create: at most max_connections sockets each
 * holding io_buffer_size read staging plus serialized-head and
 * (optionally accumulated) body buffers, and at most max_pending
 * queued requests.
 *
 * Threading: perform/step/run/count queries are single-threaded on
 * the loop thread. cfw_http_async_client_stop is the supported
 * cross-thread shutdown path (same contract as cfw_proxy_stop).
 * cfw_http_async_client_destroy must not race step/run.
 *
 * DNS: `remote` must already be resolved (cfw_addr_resolve is a
 * blocking call — resolve at init, never inside the loop).
 */

typedef struct cfw_http_async_options {
    /* Maximum simultaneous upstream connections; each owns its I/O
     * buffers. 0 selects 32. */
    size_t max_connections;
    /* Maximum queued (not yet connected) requests; perform fails
     * CFW_ERROR_OVERFLOW beyond it. 0 selects 256. */
    size_t max_pending;
    /* Per-connection socket read/write quantum in bytes; also bounds
     * the serialized request head staging. 0 selects 16384. */
    size_t io_buffer_size;
    /* Maximum accepted response-head size in bytes; 0 selects 65536.
     * Exceeding it fails the request CFW_ERROR_OVERFLOW. */
    size_t max_head_size;
    /* Maximum cumulative decoded response-body size in bytes; 0
     * selects 4 MiB. Exceeding it fails the request
     * CFW_ERROR_OVERFLOW — for both sink and buffered delivery. */
    uint64_t max_body_size;
    /* Deadline for the TCP connect (and TLS handshake when no
     * per-request timeout overrides); 0 selects 5 seconds. */
    cfw_duration_t connect_timeout;
    /* Default per-request deadline covering connect, handshake,
     * write, and read; 0 selects 30 seconds. A request may override
     * with its own timeout field. */
    cfw_duration_t request_timeout;
    /* Nonzero enables keep-alive pooling (ADR 0095): requests send
     * `Connection: keep-alive` and cleanly completed connections
     * return to an idle pool, reused by later requests with the same
     * remote address, host string, and tls_ctx pointer. Default 0
     * disables pooling — every request opens and closes its own
     * connection. */
    int keep_alive;
    /* Maximum idle pooled connections; 0 selects max_connections.
     * Idle connections occupy connection slots; when no slot is
     * free, the oldest idle entry is evicted to make room — active
     * work always wins over pooled capacity. */
    size_t max_idle_connections;
    /* Lifetime of an idle pooled connection; 0 selects 30 seconds.
     * Expired idle connections are closed during step(). */
    cfw_duration_t idle_timeout;
} cfw_http_async_options_t;

/* Completion record delivered to the request's done callback. All
 * views (head fields, body) point into client-owned storage and are
 * valid ONLY for the duration of the callback — copy anything that
 * must outlive it. */
/* Detached upgraded connection (ADR 0102): populated in
 * cfw_http_async_result_t.upgrade when a request with
 * upgrade_protocol receives a 101 response. Ownership of all three
 * members transfers to the caller at the done callback: close fd
 * with cfw_fd_close, destroy tls with cfw_tls_conn_destroy when
 * non-NULL, and cfw_buffer_free pending. pending holds bytes already
 * read past the 101 head (early protocol frames) — drain it before
 * reading the socket. For TLS upstreams perform record I/O through
 * cfw_tls_read/cfw_tls_write on tls, never raw fd I/O. */
typedef struct {
    cfw_fd_t fd;
    cfw_tls_conn_t *tls;
    cfw_buffer_t pending;
} cfw_http_async_upgrade_t;

typedef struct cfw_http_async_result {
    /* CFW_OK when a complete response was received (check
     * head.status_code for the HTTP status — any code is "success"
     * here, matching the synchronous client). Otherwise the failure:
     * CFW_ERROR_IO transport/protocol failure, CFW_ERROR_TIMEOUT
     * deadline expiry, CFW_ERROR_OVERFLOW head/body cap,
     * CFW_ERROR_INVALID_ARGUMENT malformed response, CFW_ERROR_NOMEM. */
    cfw_status_t status;
    /* Parsed response head; meaningful only when status == CFW_OK. */
    cfw_http_response_head_t head;
    /* Accumulated decoded body when the request supplied no
     * body_sink; empty otherwise. Valid only during the callback. */
    cfw_strview_t body;
    /* Total decoded body bytes delivered (to sink or buffer). */
    uint64_t body_bytes;
    /* Detached transport when the request set upgrade_protocol and
     * the response was 101 Switching Protocols (ADR 0102); invalid
     * otherwise — check head.status_code == 101 and the request's
     * upgrade_protocol. Ownership transfers at the callback; see
     * cfw_http_async_upgrade_t. */
    cfw_http_async_upgrade_t upgrade;
} cfw_http_async_result_t;

typedef void (*cfw_http_async_done_fn)(void *user,
                                       const cfw_http_async_result_t *result);

/* Pull-style request-body source (ADR 0100). Invoked on the loop thread
 * when the client needs body bytes; it must not block. On CFW_OK the
 * callback sets *size to the number of bytes written to buf (capacity
 * bytes are available) and *done to nonzero when no more body bytes
 * will be produced. CFW_ERROR_WOULDBLOCK pauses production without
 * consuming bytes; any other non-OK status fails the request.
 * CFW_OK with size == 0 and done == 0 is invalid. */
typedef cfw_status_t (*cfw_http_async_body_source_fn)(
    void *user, void *buf, size_t capacity, size_t *size, int *done);

typedef enum cfw_http_async_body_mode {
    /* Existing buffered body/body_size delivery (default). */
    CFW_HTTP_ASYNC_BODY_BUFFERED = 0,
    /* body_source supplies exactly body_size bytes; sends
     * Content-Length. */
    CFW_HTTP_ASYNC_BODY_CONTENT_LENGTH,
    /* body_source supplies an unknown-length body; sends
     * Transfer-Encoding: chunked. body_size must be zero. */
    CFW_HTTP_ASYNC_BODY_CHUNKED
} cfw_http_async_body_mode_t;

typedef struct cfw_http_async_client cfw_http_async_client_t;

typedef struct cfw_http_async_request {
    /* Resolved connect target including port (cfw_addr_resolve output
     * or cfw_addr_from_str). Required. */
    const cfw_addr_t *remote;
    /* Optional authority name for the generated Host header and TLS
     * SNI. When NULL the numeric address text is used for Host and no
     * SNI is sent. Need not be the DNS name `remote` resolved from —
     * it is a presentation/routing hint only. */
    const char *host;
    /* Optional client-role cfw_tls_ctx_t enabling TLS on this
     * request. NULL is cleartext. Must be client-role; a server-role
     * ctx will stall the handshake until the request times out. */
    cfw_tls_ctx_t *tls_ctx;
    /* HTTP method; must be a known cfw_http_method_t value. */
    cfw_http_method_t method;
    /* Request target in origin-form ("/path?query") or absolute-form.
     * Required; validated like the synchronous client. */
    const char *target;
    /* Additional request headers. The framework-managed headers
     * (Host, User-Agent, Content-Length, Connection, and the other
     * framing/routing headers rejected by the synchronous client)
     * are generated; supplying them fails perform with
     * CFW_ERROR_INVALID_ARGUMENT. */
    const cfw_http_header_t *headers;
    size_t header_count;
    /* Optional request body; body_size bytes are sent verbatim with
     * a generated Content-Length. Caller must keep it valid until
     * the done callback fires. NULL only when body_size == 0. */
    const void *body;
    size_t body_size;
    /* Per-request deadline override covering the whole exchange;
     * zero selects the client default request_timeout. */
    cfw_duration_t timeout;
    /* Optional streaming response-body sink (same contract as the
     * synchronous client): invoked on the loop thread with decoded
     * chunks; must return CFW_OK to continue, any other status aborts
     * the request with that status — EXCEPT CFW_ERROR_WOULDBLOCK,
     * which pauses delivery without consuming bytes (ADR 0097): the
     * client retains the refused chunk privately and stops reading
     * the socket until cfw_http_async_sink_resume is called. On
     * WOULDBLOCK the sink MUST NOT have consumed any part of the
     * chunk; the same bytes are retried verbatim. When NULL the body
     * accumulates (bounded by max_body_size) into result.body. */
    cfw_status_t (*body_sink)(void *user, const void *data,
                              size_t size);
    void *body_sink_user;
    /* Caller context passed to the done callback. */
    void *user;
    /* Completion callback; invoked exactly once per accepted request,
     * on the loop thread, before the connection slot is released.
     * Requests abandoned by destroy never invoke it. Required. */
    cfw_http_async_done_fn done;
    /* Optional response-head callback (ADR 0097): invoked exactly
     * once on the loop thread when the final response head has been
     * parsed and body framing determined — interim 1xx responses are
     * skipped, matching done semantics. head and framing point into
     * client-owned storage valid only for the call. Return CFW_OK to
     * proceed to body delivery; any other status fails the request
     * and done fires with that status. There is no pause semantics —
     * the callback must not block. NULL skips the callback. */
    cfw_status_t (*head_sink)(void *user,
                              const cfw_http_response_head_t *head,
                              const cfw_http_message_framing_t *framing);
    void *head_sink_user;
    /* Streaming request body (ADR 0100), appended for ABI
     * compatibility. When body_mode is CONTENT_LENGTH or CHUNKED,
     * body_source is required, body must be NULL, and body_size is
     * the declared total for CONTENT_LENGTH (must be 0 for CHUNKED).
     * body_source and its user pointer must remain valid until done.
     * Paused sources resume via cfw_http_async_source_resume; the
     * request deadline still applies. Streaming requests are not
     * eligible for the pooled stale-connection retry. */
    cfw_http_async_body_source_fn body_source;
    void *body_source_user;
    cfw_http_async_body_mode_t body_mode;
    /* Upgrade passthrough (ADR 0102), appended for ABI
     * compatibility. When non-NULL it must be an HTTP token (e.g.
     * "websocket", <= 64 bytes) sent as the generated
     * `Upgrade: <value>` header together with `Connection: Upgrade`;
     * a 101 response then detaches the transport into
     * result.upgrade instead of delivering a body. NULL disables —
     * 101 responses are then treated as ordinary responses. */
    const char *upgrade_protocol;
} cfw_http_async_request_t;

/* Allocates a client. Returns CFW_ERROR_INVALID_ARGUMENT for NULL
 * out-param or out-of-range options, CFW_ERROR_NOMEM on allocation
 * failure, CFW_ERROR_UNAVAILABLE without a poll backend. */
CFW_API cfw_status_t cfw_http_async_client_create(
    cfw_http_async_client_t **client, const cfw_http_async_options_t *options);

/* Releases the client and all connection/queue state. In-flight and
 * pending requests are abandoned WITHOUT their done callbacks —
 * call only when no callbacks are still needed (typically after
 * cfw_http_async_run returned or on the loop thread). NULL-safe. */
CFW_API void cfw_http_async_client_destroy(cfw_http_async_client_t *client);

/* Enqueues a request. Nonblocking: the request starts on a later
 * step/run iteration once a connection slot frees. Copies the
 * request struct by value; every pointer field must stay valid
 * until the done callback fires. Returns CFW_ERROR_INVALID_ARGUMENT
 * for malformed requests (missing remote/target/done, forbidden
 * managed header names, bad method), CFW_ERROR_OVERFLOW when the
 * pending queue is full, CFW_ERROR_UNAVAILABLE after stop. */
CFW_API cfw_status_t cfw_http_async_perform(
    cfw_http_async_client_t *client, const cfw_http_async_request_t *request);

/* One event-loop iteration: waits for readiness up to wait_deadline
 * (additionally capped at ~100 ms so cfw_http_async_client_stop is
 * observed promptly, and at the earliest pending request deadline so
 * expiries fire on time), services ready connections, fails expired
 * requests, and pulls queued requests onto free slots. Safe to call
 * after stop — it keeps servicing in-flight work so callers can
 * drain manually. */
CFW_API cfw_status_t cfw_http_async_step(
    cfw_http_async_client_t *client, const cfw_timepoint_t *wait_deadline);

/* Blocks in step() until cfw_http_async_client_stop is called, then
 * returns CFW_OK — in-flight requests are NOT drained (their done
 * callbacks will not fire; destroy releases them). For graceful
 * shutdown, stop new performs, keep stepping until the count
 * queries reach zero, then destroy. */
CFW_API cfw_status_t cfw_http_async_run(cfw_http_async_client_t *client);

/* Resumes every connection whose body_sink paused delivery by
 * returning CFW_ERROR_WOULDBLOCK (ADR 0097). Each paused connection
 * retries its held chunk once; sinks that still cannot accept remain
 * paused, and any other sink error fails that request. Call whenever
 * downstream capacity may have freed — typically after draining a
 * response buffer. Safe to call with no paused connections. Must be
 * called on the loop thread (same threading contract as step). */
CFW_API void cfw_http_async_sink_resume(cfw_http_async_client_t *client);

/* Resumes every connection whose body_source paused by returning
 * CFW_ERROR_WOULDBLOCK (ADR 0100). Each paused connection retries its
 * source once; sources that still cannot produce remain paused. Call
 * whenever upstream body capacity or source data may have become
 * available — typically each event-loop iteration. Safe to call with
 * no paused sources. Must be called on the loop thread. */
CFW_API void cfw_http_async_source_resume(cfw_http_async_client_t *client);

/* Requests shutdown: prevents new performs and wakes a blocked
 * run()/step(). Idempotent; safe to call from a different thread
 * than the loop. */
CFW_API void cfw_http_async_client_stop(cfw_http_async_client_t *client);

CFW_API int cfw_http_async_client_is_stopping(const cfw_http_async_client_t *client);

/* Number of requests with a live connection (connecting through
 * final response byte). */
CFW_API size_t cfw_http_async_client_active(const cfw_http_async_client_t *client);

/* Number of accepted requests still waiting for a connection slot. */
CFW_API size_t cfw_http_async_client_pending(const cfw_http_async_client_t *client);

#ifdef __cplusplus
}
#endif

#endif /* CFW_HTTP_ASYNC_H */
