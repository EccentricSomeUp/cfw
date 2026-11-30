/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#ifndef CFW_HTTP2_CLIENT_H
#define CFW_HTTP2_CLIENT_H

#include <cfw/http.h>
#include <cfw/http2_conn.h>
#include <cfw/status.h>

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
 * SETTINGS_MAX_FRAME_SIZE. end_stream marks the request complete;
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

#ifdef __cplusplus
}
#endif

#endif /* CFW_HTTP2_CLIENT_H */
