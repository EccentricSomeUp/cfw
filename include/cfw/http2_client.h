/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#ifndef CFW_HTTP2_CLIENT_H
#define CFW_HTTP2_CLIENT_H

#include <cfw/http.h>
#include <cfw/http2_conn.h>
#include <cfw/net.h>
#include <cfw/status.h>
#include <cfw/time.h>
#include <cfw/tls.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * HTTP/2 client connection (ADR 0111, Phase A). Client-side of the
 * RFC 9113 connection: sends the connection preface and local
 * SETTINGS at init, performs the server SETTINGS handshake, encodes
 * request HEADERS (+CONTINUATION) through cfw_hpack_encode, frames
 * request DATA under connection+stream flow-control windows, and
 * decodes response HEADERS/DATA into the same cfw_http2_event_t
 * stream the server-side cfw_http2_conn_t produces.
 *
 * Transport-agnostic like cfw_http2_conn_t: socket I/O goes through
 * cfw_net_* or the optional cfw_http1_transport_t override (TLS).
 * Prior-knowledge only: the client always opens with the RFC 9113
 * preface — correct for cleartext h2c and for TLS where ALPN
 * selected "h2" or the server accepts prior knowledge (ADR 0110).
 * The deprecated RFC 7540 Upgrade: h2c dance is not implemented.
 *
 * Ownership: cfw_http2_client_conn_init takes ownership of *fd. free
 * or close releases it.
 *
 * Readiness contract (same as cfw_http2_conn_t):
 * - Poll CFW_POLL_IN while the connection is open.
 * - Poll CFW_POLL_OUT while cfw_http2_client_conn_pending_out() > 0.
 *
 * Event contract: identical to cfw_http2_conn_next_event — HEADERS
 * events carry the decoded response header block (pseudo-headers
 * appear as ordinary ":"-prefixed entries, including ":status"),
 * DATA events borrow conn storage valid until the next next_event
 * call, and STREAM_END/STREAM_RESET/GOAWAY/SEND_WINDOW/ERROR mirror
 * the server conn semantics. Response trailers surface as a second
 * HEADERS event on the same stream; PUSH_PROMISE is a protocol
 * error (the client advertises ENABLE_PUSH=0).
 */

typedef struct cfw_http2_client_conn_options {
    /* Our advertised SETTINGS (see cfw_http2_settings_t). */
    cfw_http2_settings_t local_settings;
    /* Inbound limits — same meanings as cfw_http2_conn_options_t. */
    size_t max_header_block;
    size_t max_header_fields;
    /* Maximum concurrent open client streams this endpoint allows
     * itself to keep in flight; also bounds the stream table.
     * 0 selects 128. The peer's SETTINGS_MAX_CONCURRENT_STREAMS is
     * enforced separately and wins when smaller. */
    uint32_t max_streams;
    /* Maximum queued outbound frame bytes; must be > 0. */
    size_t max_out_size;
    /* Optional transport override (TLS); same contract as
     * cfw_http1_transport_t. */
    const cfw_http1_transport_t *transport;
} cfw_http2_client_conn_options_t;

/*
 * Connection state. Opaque to callers in practice: the struct is
 * public only so callers can allocate it on the stack (same pattern
 * as cfw_http2_conn_t); do not access fields directly.
 */
typedef struct cfw_h2c_stream {
    uint32_t id;
    int state;
    cfw_buffer_t frag;   /* assembled response HPACK block bytes */
    int end_stream;      /* END_STREAM seen on response HEADERS/DATA */
    int in_hdr;          /* response header block accumulating */
    int64_t in_window;   /* remaining inbound flow-control window */
    size_t in_used;      /* bytes consumed since last WINDOW_UPDATE */
    int64_t out_window;  /* remaining outbound flow-control window */
    int win_ev_pending;  /* SEND_WINDOW event already queued */
    int local_end;       /* we sent END_STREAM on this stream */
    int head_sent;       /* request HEADERS already emitted */
} cfw_h2c_stream_t;

typedef struct cfw_http2_client_conn cfw_http2_client_conn_t;

struct cfw_http2_client_conn {
    cfw_fd_t fd;
    cfw_buffer_t in;
    size_t in_pos;
    cfw_buffer_t out;
    size_t out_pos;
    const cfw_http1_transport_t *transport;

    int state;
    int failed;
    int input_closed;
    int close_after_write;
    int goaway_queued;
    int goaway_received;
    uint32_t goaway_last;
    uint32_t goaway_error;

    cfw_http2_settings_t local;
    cfw_http2_settings_t peer;
    int peer_settings_seen;
    uint32_t our_max_frame_size;
    uint32_t peer_max_streams;
    uint32_t window_threshold;

    size_t max_header_block;
    size_t max_header_fields;
    size_t max_out_size;

    int64_t conn_in_window;
    size_t conn_in_used;
    int64_t conn_out_window;
    int conn_win_ev_pending;

    cfw_h2c_stream_t *streams;
    size_t stream_count;
    size_t stream_cap;
    uint32_t next_stream_id; /* next client-initiated (odd) id */
    uint32_t highest_stream_id;
    uint32_t continuation_stream; /* 0 = no open header block */

    cfw_hpack_decoder_t *hpack_dec;
    cfw_hpack_encoder_t *hpack_enc; /* lazy: created on first request */
    cfw_hpack_header_t *hdr_scratch;
    size_t hdr_scratch_cap;
    cfw_buffer_t data_scratch;
    cfw_buffer_t blk_scratch; /* outbound HPACK block assembly */

    cfw_h2_pending_ev_t pending[CFW_H2_MAX_PENDING_EVENTS];
    size_t pending_head;
    size_t pending_count;

    cfw_http2_event_t cur;
};

/* Takes ownership of *fd, which must be a valid nonblocking socket.
 * On success *fd is invalidated and the connection preface plus the
 * local SETTINGS frame are queued for transmission. */
CFW_API cfw_status_t cfw_http2_client_conn_init(
    cfw_http2_client_conn_t *conn, cfw_fd_t *fd,
    const cfw_http2_client_conn_options_t *options);
CFW_API void cfw_http2_client_conn_free(cfw_http2_client_conn_t *conn);

/* Produces the next connection event, reading from the socket as
 * needed. Same contract as cfw_http2_conn_next_event. */
CFW_API cfw_status_t cfw_http2_client_conn_next_event(
    cfw_http2_client_conn_t *conn, cfw_http2_event_t *event);

CFW_API cfw_status_t cfw_http2_client_conn_flush(
    cfw_http2_client_conn_t *conn);
CFW_API size_t cfw_http2_client_conn_pending_out(
    const cfw_http2_client_conn_t *conn);
CFW_API int cfw_http2_client_conn_is_closed(
    const cfw_http2_client_conn_t *conn);

/* Queues a GOAWAY frame and closes the connection once the output
 * queue drains. */
CFW_API void cfw_http2_client_conn_close_after_write(
    cfw_http2_client_conn_t *conn);

/* Closes the socket immediately, discarding queued output. */
CFW_API void cfw_http2_client_conn_close(cfw_http2_client_conn_t *conn);

/* The peer's effective SETTINGS values (RFC defaults applied for
 * parameters the peer did not send). Valid after the handshake;
 * returns 0 before the peer's first SETTINGS frame arrives. */
CFW_API int cfw_http2_client_conn_peer_settings(
    const cfw_http2_client_conn_t *conn, cfw_http2_settings_t *out);

/*
 * Stream lifecycle and request serialization.
 *
 * cfw_http2_client_conn_open allocates the next client-initiated
 * stream id (odd, monotonically increasing) and returns it via
 * `stream_id`. It fails CFW_ERROR_OVERFLOW while the peer's
 * SETTINGS_MAX_CONCURRENT_STREAMS or local max_streams is exhausted
 * and CFW_ERROR_INVALID_ARGUMENT after GOAWAY. The stream exists in
 * the OPEN state: request headers may be sent immediately.
 *
 * cfw_http2_client_conn_send_request_headers emits :method,
 * :scheme, :authority, :path (in that order) followed by `headers`
 * (regular fields only — pseudo-header-looking names are the
 * caller's responsibility and are encoded in array order), split
 * into HEADERS + CONTINUATION frames at the peer's
 * SETTINGS_MAX_FRAME_SIZE. Field names must already be lowercase —
 * HTTP/2 requires it on the wire (RFC 9113 section 8.2.1) and this
 * low-level entry point does not rewrite them; the higher-level
 * cfw_http2_client_t request API lowercases caller headers for you.
 * end_stream marks the request complete;
 * a body may still be sent via send_data only while end_stream was
 * not set. method must be a known cfw_http_method_t value.
 *
 * cfw_http2_client_conn_send_data frames up to the available
 * conn+stream windows and peer frame-size cap; `accepted` receives
 * the payload bytes actually queued (may be less than `size`, or 0
 * when the window is exhausted). Callers retry the remainder on
 * CFW_H2_EV_SEND_WINDOW. end_stream on the final chunk half-closes
 * the stream. Request HEADERS may be sent once per stream and must
 * precede any DATA; request trailers are not supported in v1.
 *
 * cfw_http2_client_conn_reset_stream queues RST_STREAM and closes
 * the stream locally.
 */
CFW_API cfw_status_t cfw_http2_client_conn_open(
    cfw_http2_client_conn_t *conn, uint32_t *stream_id);
CFW_API cfw_status_t cfw_http2_client_conn_send_request_headers(
    cfw_http2_client_conn_t *conn, uint32_t stream_id,
    cfw_http_method_t method, cfw_strview_t scheme,
    cfw_strview_t authority, cfw_strview_t path,
    const cfw_hpack_header_t *headers, size_t header_count,
    int end_stream);
CFW_API cfw_status_t cfw_http2_client_conn_send_data(
    cfw_http2_client_conn_t *conn, uint32_t stream_id, const void *data,
    size_t size, int end_stream, size_t *accepted);
CFW_API cfw_status_t cfw_http2_client_conn_reset_stream(
    cfw_http2_client_conn_t *conn, uint32_t stream_id,
    uint32_t error_code);

/* ------------------------------------------------------------------ */
/* High-level multiplexed client (ADR 0111, Phase B)                   */
/* ------------------------------------------------------------------ */

/*
 * cfw_http2_client_t is the event-driven counterpart to
 * cfw_http_async_client_t for HTTP/2: requests are queued with
 * cfw_http2_client_perform and driven by cfw_http2_client_step /
 * cfw_http2_client_run on the caller's thread, completing through a
 * per-request done callback.
 *
 * Unlike the HTTP/1.1 async client (one connection per request), h2
 * multiplexes: the client maintains a small pool of
 * cfw_http2_client_conn_t connections keyed by (remote address, host
 * string, tls_ctx pointer), and each connection carries up to
 * max_streams_per_conn concurrent requests. Requests matching an
 * existing connection's key reuse it while it has stream capacity;
 * otherwise a new connection is opened (bounded by max_connections).
 *
 * Transport: cleartext is prior-knowledge h2c (the RFC 9113 preface
 * is sent immediately — correct for h2c-only origins). With
 * request.tls_ctx set, the client performs a nonblocking TLS
 * handshake first; the negotiated ALPN must be "h2" or empty
 * (prior-knowledge h2 per ADR 0110) — any other protocol fails the
 * request's connection. The deprecated RFC 7540 Upgrade: h2c dance
 * is not implemented.
 *
 * Memory is bounded at create: max_connections sockets each with
 * conn buffers plus max_streams_per_conn per-stream request/response
 * staging, and max_pending queued requests.
 *
 * Threading: perform/step/run/count queries are single-threaded on
 * the loop thread. cfw_http2_client_stop is the supported
 * cross-thread shutdown path. cfw_http2_client_destroy must not race
 * step/run.
 *
 * DNS: `remote` must already be resolved (cfw_addr_resolve is a
 * blocking call — resolve at init, never inside the loop).
 */

typedef struct cfw_http2_client_options {
    /* Maximum simultaneous h2 connections; each multiplexes up to
     * max_streams_per_conn requests. 0 selects 8. */
    size_t max_connections;
    /* Maximum concurrent streams per connection (also bounds the
     * per-conn stream table). The peer's SETTINGS_MAX_CONCURRENT_STREAMS
     * may lower it further. 0 selects 32. */
    size_t max_streams_per_conn;
    /* Maximum queued (not yet assigned to a stream) requests;
     * perform fails CFW_ERROR_OVERFLOW beyond it. 0 selects 256. */
    size_t max_pending;
    /* Maximum bytes of decoded response header fields retained per
     * request (name+value octets, excluding the strview array).
     * 0 selects 65536. Exceeding it fails the request
     * CFW_ERROR_OVERFLOW. */
    size_t max_head_size;
    /* Maximum cumulative decoded response-body size per request;
     * 0 selects 4 MiB. Exceeding it fails the request
     * CFW_ERROR_OVERFLOW — for both sink and buffered delivery. */
    uint64_t max_body_size;
    /* Deadline for TCP connect (and TLS handshake); 0 selects 5 s. */
    cfw_duration_t connect_timeout;
    /* Default per-request deadline covering queueing, connect,
     * handshake, and the full exchange; 0 selects 30 s. A request
     * may override with its own timeout field. */
    cfw_duration_t request_timeout;
    /* Lifetime of an idle connection (no active streams); 0 selects
     * 30 s. Expired connections are closed during step(). */
    cfw_duration_t idle_timeout;
    /* SETTINGS advertised to each peer in the client preface.
     * Zero fields select the cfw_http2_settings_t defaults; clients
     * always advertise ENABLE_PUSH=0. */
    cfw_http2_settings_t settings;
    /* Maximum queued outbound frame bytes per connection; 0 selects
     * 1 MiB. */
    size_t max_out_size;
} cfw_http2_client_options_t;

/* Completion record delivered to the request's done callback. All
 * views (headers, body) point into client-owned storage and are
 * valid ONLY for the duration of the callback — copy anything that
 * must outlive it. */
typedef struct cfw_http2_client_result {
    /* CFW_OK when a complete response was received (check
     * status_code for the HTTP status — any code is "success"
     * here, matching the synchronous client). Otherwise the failure:
     * CFW_ERROR_IO transport/protocol failure, CFW_ERROR_TIMEOUT
     * deadline expiry, CFW_ERROR_OVERFLOW head/body cap,
     * CFW_ERROR_UNAVAILABLE after GOAWAY/connection refusal,
     * CFW_ERROR_INVALID_ARGUMENT malformed response, CFW_ERROR_NOMEM. */
    cfw_status_t status;
    /* Response :status pseudo-header as an integer (e.g. 200). 0
     * when status != CFW_OK or the peer sent no :status. */
    uint32_t status_code;
    /* RFC 9113 error code when the stream/connection failed with a
     * protocol error (RST_STREAM/GOAWAY/CONNECTION_ERROR); 0
     * otherwise. */
    uint32_t error_code;
    /* Decoded response header fields excluding pseudo-headers
     * (":status" is reported via status_code; other ":"-prefixed
     * fields, including trailers, are not delivered in v1). Valid
     * only during the callback. */
    const cfw_hpack_header_t *headers;
    size_t header_count;
    /* Decoded response trailer fields when a second HEADERS block
     * arrived before stream end. Valid only during the done callback;
     * trailer_count is zero when no trailers were received. */
    const cfw_hpack_header_t *trailers;
    size_t trailer_count;
    /* Accumulated decoded body when the request supplied no
     * body_sink; empty otherwise. Valid only during the callback. */
    cfw_strview_t body;
    /* Total decoded body bytes delivered (to sink or buffer). */
    uint64_t body_bytes;
} cfw_http2_client_result_t;

typedef void (*cfw_http2_client_done_fn)(
    void *user, const cfw_http2_client_result_t *result);

/* Pull-style request-body source (same contract as
 * cfw_http_async_body_source_fn): invoked on the loop thread when the
 * client needs body bytes; must not block. On CFW_OK the callback
 * sets *size to the bytes written to buf (capacity available) and
 * *done to nonzero when no more body bytes will be produced.
 * CFW_ERROR_WOULDBLOCK pauses production; any other non-OK status
 * fails the request. CFW_OK with size == 0 and done == 0 is invalid. */
typedef cfw_status_t (*cfw_http2_client_body_source_fn)(
    void *user, void *buf, size_t capacity, size_t *size, int *done);

typedef struct cfw_http2_client cfw_http2_client_t;

typedef struct cfw_http2_client_request {
    /* Resolved connect target including port (cfw_addr_resolve output
     * or cfw_addr_from_str). Required. */
    const cfw_addr_t *remote;
    /* Optional authority name for the :authority pseudo-header and
     * TLS SNI. When NULL the numeric address text (with port) is
     * used. Need not be the DNS name `remote` resolved from. */
    const char *host;
    /* Optional client-role cfw_tls_ctx_t enabling TLS on the
     * connection this request is assigned to. NULL is cleartext
     * prior-knowledge h2c. Must be client-role. Requests with
     * different (remote, host, tls_ctx) keys never share a
     * connection. */
    cfw_tls_ctx_t *tls_ctx;
    /* HTTP method; must be a known cfw_http_method_t value. */
    cfw_http_method_t method;
    /* Request target: origin-form ("/path?query"), absolute-form
     * ("http://host/path"), or "*" for OPTIONS. Converted to :path;
     * must not contain control characters or whitespace. Required. */
    const char *target;
    /* Additional request headers sent after the pseudo-headers.
     * Hop-by-hop/framing headers are generated or forbidden: "host",
     * "content-length", "connection", "keep-alive",
     * "proxy-connection", "transfer-encoding", "upgrade", "te",
     * "trailer", "expect", and any name beginning with ':' are
     * rejected by perform. content-length is generated automatically
     * for buffered bodies. Field names may use any casing; the client
     * lowercases them for the wire (RFC 9113 section 8.2.1). */
    const cfw_http_header_t *headers;
    size_t header_count;
    /* Optional buffered request body; body_size bytes are sent as
     * flow-controlled DATA frames with END_STREAM on the last chunk.
     * Caller must keep it valid until the done callback fires.
     * NULL only when body_size == 0. Mutually exclusive with
     * body_source. */
    const void *body;
    size_t body_size;
    /* Optional streaming request body (pull model, same contract as
     * cfw_http2_client_body_source_fn). When set, body must be NULL
     * and no Content-Length is generated (h2 has no chunked
     * framing). body_source and its user pointer must remain valid
     * until done fires. */
    cfw_http2_client_body_source_fn body_source;
    void *body_source_user;
    /* Per-request deadline override covering the whole exchange;
     * zero selects the client default request_timeout. */
    cfw_duration_t timeout;
    /* Optional streaming response-body sink (same contract as the
     * synchronous client): invoked on the loop thread with decoded
     * DATA payloads; must return CFW_OK to continue. On
     * CFW_ERROR_WOULDBLOCK the chunk is retained privately and the
     * connection stops delivering until
     * cfw_http2_client_sink_resume is called (head-of-line: other
     * streams on the same connection pause too). Any other non-OK
     * status fails the request. When NULL the body accumulates
     * (bounded by max_body_size) into result.body. */
    cfw_status_t (*body_sink)(void *user, const void *data,
                              size_t size);
    void *body_sink_user;
    /* Optional response-head callback: invoked exactly once on the
     * loop thread when the response HEADERS block has been decoded —
     * status_code and headers are valid only for the call. Return
     * CFW_OK to proceed to body delivery; any other status fails the
     * request and done fires with that status. There is no pause
     * semantics — the callback must not block. NULL skips it. */
    cfw_status_t (*head_sink)(void *user, uint32_t status_code,
                              const cfw_hpack_header_t *headers,
                              size_t header_count);
    void *head_sink_user;
    /* Caller context passed to the done callback. */
    void *user;
    /* Completion callback; invoked exactly once per accepted
     * request, on the loop thread. Requests abandoned by destroy
     * never invoke it. Required. */
    cfw_http2_client_done_fn done;
} cfw_http2_client_request_t;

/* Allocates a client. Returns CFW_ERROR_INVALID_ARGUMENT for NULL
 * out-param or out-of-range options, CFW_ERROR_NOMEM on allocation
 * failure, CFW_ERROR_UNAVAILABLE without a poll backend. */
CFW_API cfw_status_t cfw_http2_client_create(
    cfw_http2_client_t **client,
    const cfw_http2_client_options_t *options);

/* Releases the client and all connection/queue state. In-flight and
 * pending requests are abandoned WITHOUT their done callbacks —
 * call only when no callbacks are still needed. NULL-safe. */
CFW_API void cfw_http2_client_destroy(cfw_http2_client_t *client);

/* Enqueues a request. Nonblocking: the request starts on a later
 * step/run iteration once a connection with stream capacity is
 * available. Copies the request struct by value; every pointer
 * field must stay valid until the done callback fires. Returns
 * CFW_ERROR_INVALID_ARGUMENT for malformed requests (missing
 * remote/target/done, forbidden header names, bad method, bad
 * target, body/body_source misuse), CFW_ERROR_OVERFLOW when the
 * pending queue is full, CFW_ERROR_UNAVAILABLE after stop. */
CFW_API cfw_status_t cfw_http2_client_perform(
    cfw_http2_client_t *client,
    const cfw_http2_client_request_t *request);

/* One event-loop iteration: waits for readiness up to wait_deadline
 * (additionally capped at ~100 ms so cfw_http2_client_stop is
 * observed promptly, and at the earliest pending deadline so
 * expiries fire on time), services ready connections, fails expired
 * requests, and assigns queued requests to free stream slots.
 * Safe to call after stop — it keeps servicing in-flight work so
 * callers can drain manually. */
CFW_API cfw_status_t cfw_http2_client_step(
    cfw_http2_client_t *client,
    const cfw_timepoint_t *wait_deadline);

/* Blocks in step() until cfw_http2_client_stop is called, then
 * returns CFW_OK — in-flight requests are NOT drained. For graceful
 * shutdown, stop new performs, keep stepping until the count
 * queries reach zero, then destroy. */
CFW_API cfw_status_t cfw_http2_client_run(cfw_http2_client_t *client);

/* Resumes every stream whose body_sink paused delivery by returning
 * CFW_ERROR_WOULDBLOCK. Each paused stream retries its held chunk
 * once; sinks that still cannot accept remain paused, and any other
 * sink error fails that request. Call whenever downstream capacity
 * may have freed. Must be called on the loop thread. */
CFW_API void cfw_http2_client_sink_resume(cfw_http2_client_t *client);

/* Resumes every stream whose body_source paused by returning
 * CFW_ERROR_WOULDBLOCK. Call whenever upstream body capacity or
 * source data may have become available. Must be called on the loop
 * thread. */
CFW_API void cfw_http2_client_source_resume(cfw_http2_client_t *client);

/* Requests shutdown: prevents new performs and wakes a blocked
 * run()/step(). Idempotent; safe to call from a different thread
 * than the loop. */
CFW_API void cfw_http2_client_stop(cfw_http2_client_t *client);

CFW_API int cfw_http2_client_is_stopping(
    const cfw_http2_client_t *client);

/* Number of requests with a live stream or waiting for one on a
 * live connection (connecting through final response byte). */
CFW_API size_t cfw_http2_client_active(const cfw_http2_client_t *client);

/* Number of accepted requests still waiting for a stream slot. */
CFW_API size_t cfw_http2_client_pending(const cfw_http2_client_t *client);

#ifdef __cplusplus
}
#endif

#endif /* CFW_HTTP2_CLIENT_H */
