/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#ifndef CFW_HTTP2_CONN_H
#define CFW_HTTP2_CONN_H

#include <cfw/buffer.h>
#include <cfw/fd.h>
#include <cfw/hpack.h>
#include <cfw/http1_conn.h>
#include <cfw/http2_frame.h>
#include <cfw/status.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * HTTP/2 server connection (ADR 0089, Phase B). Client-side of the
 * RFC 9113 connection: validates the connection preface, performs
 * the SETTINGS handshake, decodes HEADERS (+CONTINUATION) header
 * blocks through cfw_hpack_decode, reassembles DATA frames into
 * body events, and enforces connection/stream flow-control windows.
 *
 * Transport-agnostic like cfw_http1_conn_t: socket I/O goes through
 * cfw_net_* or the optional cfw_http1_transport_t override (TLS).
 *
 * Ownership: cfw_http2_conn_init takes ownership of *fd. free or
 * close releases it.
 *
 * Readiness contract (same as http1 conn):
 * - Poll CFW_POLL_IN while the connection is open.
 * - Poll CFW_POLL_OUT while cfw_http2_conn_pending_out() > 0.
 *
 * Outbound scope (Phase B1): the connection emits its SETTINGS frame
 * at init and automatically answers SETTINGS/PING with ACKs, sends
 * WINDOW_UPDATE frames to replenish consumed flow-control windows,
 * RST_STREAM for refused streams, and GOAWAY on close_after_write.
 * Serializing application responses (HEADERS/DATA for streams) is
 * the Phase C dispatch adapter's job and lands separately.
 *
 * Event contract: each cfw_http2_conn_next_event call produces at
 * most one event; returned views (headers array, data span) remain
 * valid until the next next_event call or conn_free — copy them if
 * they must outlive that.
 */

/* Connection preface length (RFC 9113 3.4). */
#define CFW_H2_PREFACE_SIZE 24u
/* Maximum queued simple events (STREAM_END etc.) per connection. */
#define CFW_H2_MAX_PENDING_EVENTS 16u

/* Event kinds produced by cfw_http2_conn_next_event. */
typedef enum cfw_http2_event_kind {
    /* A request header block completed decoding on `stream_id`.
     * event.headers/header_count are valid (pseudo-headers appear
     * as ordinary entries with colon-prefixed names). */
    CFW_H2_EV_HEADERS = 0,
    /* A request body chunk arrived on an open stream. event.data/
     * data_size borrow conn storage; padding is stripped and does
     * not appear here. */
    CFW_H2_EV_DATA,
    /* The peer signalled END_STREAM on `stream_id` (either on the
     * HEADERS frame — emitted after CFW_H2_EV_HEADERS — or on a
     * DATA frame — emitted after the final CFW_H2_EV_DATA). */
    CFW_H2_EV_STREAM_END,
    /* The peer reset `stream_id` (RST_STREAM frame) or the stream
     * was torn down by a connection-level failure. event.error_code
     * carries the wire error code (0 when locally generated). */
    CFW_H2_EV_STREAM_RESET,
    /* The peer sent GOAWAY; event.error_code and event.last_stream_id
     * describe it. No new streams will be accepted afterwards. */
    CFW_H2_EV_GOAWAY,
    /* The peer granted more outbound flow-control window: a
     * WINDOW_UPDATE arrived for the connection (stream_id == 0) or
     * for `stream_id`. Callers blocked on send_data should retry.
     * At most one such event is pending per stream/connection. */
    CFW_H2_EV_SEND_WINDOW,
    /* A protocol or transport error occurred; the connection is
     * closing (a GOAWAY was queued when the failure allows it).
     * Check the return status of next_event for the error class. */
    CFW_H2_EV_ERROR
} cfw_http2_event_kind_t;

typedef struct cfw_http2_event {
    cfw_http2_event_kind_t kind;
    uint32_t stream_id;
    /* HEADERS events: decoded field list (conn-owned). */
    const cfw_hpack_header_t *headers;
    size_t header_count;
    /* DATA events: payload bytes (conn-owned). */
    const unsigned char *data;
    size_t data_size;
    /* RESET/GOAWAY/ERROR events: wire error code (RFC 9113 7). */
    uint32_t error_code;
    /* GOAWAY events: last stream the peer processed. */
    uint32_t last_stream_id;
} cfw_http2_event_t;

/* The SETTINGS values this endpoint advertises to the peer in its
 * initial SETTINGS frame. Zero fields select RFC defaults:
 * header_table_size 4096, enable_push 1, initial_window_size 65535,
 * max_frame_size 16384, max_header_list_size unlimited.
 * max_concurrent_streams 0 selects the enforced stream cap
 * (options.max_streams, itself defaulting to 128) so the advertised
 * value always matches what the endpoint actually allows. Values are
 * clamped to the RFC legal ranges at init. */
typedef struct cfw_http2_settings {
    uint32_t header_table_size;
    uint32_t enable_push;
    uint32_t max_concurrent_streams;
    uint32_t initial_window_size;
    uint32_t max_frame_size;
    uint32_t max_header_list_size;
} cfw_http2_settings_t;

typedef struct cfw_http2_conn_options {
    /* Our advertised SETTINGS (see above). */
    cfw_http2_settings_t local_settings;
    /* Inbound limits. */
    /* Maximum assembled HPACK header-block bytes per header list
     * (HEADERS + CONTINUATION fragments), bounding the decompression
     * state. 0 selects 65536. */
    size_t max_header_block;
    /* Maximum decoded header fields per header list. 0 selects 128. */
    size_t max_header_fields;
    /* Maximum concurrent open streams enforced locally (also what we
     * advertise unless local_settings.max_concurrent_streams says
     * otherwise — the smaller of the two wins). 0 selects 128. */
    uint32_t max_streams;
    /* Maximum queued outbound frame bytes; must be > 0. */
    size_t max_out_size;
    /* Optional transport override (TLS); same contract as
     * cfw_http1_conn_options_t.transport. */
    const cfw_http1_transport_t *transport;
    /* h2c Upgrade support (ADR 0109): when non-NULL, `size` bytes are
     * the decoded HTTP2-Settings payload from the HTTP/1.1 upgrade
     * request. They are applied as the peer's initial SETTINGS before
     * the first frame (no SETTINGS ACK is emitted for them; the
     * subsequent client preface SETTINGS is still acknowledged). The
     * payload must be a multiple of 6 octets. Server-managed; cleartext
     * h2c only — TLS uses ALPN. */
    const unsigned char *upgrade_settings;
    size_t upgrade_settings_size;
} cfw_http2_conn_options_t;


/*
 * Connection state. Opaque to callers in practice: the struct is
 * public only so callers can allocate it on the stack (same pattern
 * as cfw_http1_conn_t); do not access fields directly.
 */
typedef struct cfw_h2_stream {
    uint32_t id;
    int state;
    cfw_buffer_t frag;   /* assembled HPACK block bytes */
    int end_stream;      /* END_STREAM seen on the HEADERS frame */
    int64_t in_window;   /* remaining inbound flow-control window */
    size_t in_used;      /* bytes consumed since last WINDOW_UPDATE */
    int64_t out_window;  /* remaining outbound flow-control window */
    int win_ev_pending;  /* SEND_WINDOW event already queued */
    int local_end;       /* we sent END_STREAM on this stream */
} cfw_h2_stream_t;

typedef struct cfw_h2_pending_ev {
    cfw_http2_event_kind_t kind;
    uint32_t stream_id;
    uint32_t error_code;
} cfw_h2_pending_ev_t;

struct cfw_http2_conn {
    cfw_fd_t fd;
    cfw_buffer_t in;
    size_t in_pos;
    cfw_buffer_t out;
    size_t out_pos;
    const cfw_http1_transport_t *transport;

    int state;
    unsigned char preface[CFW_H2_PREFACE_SIZE];
    size_t preface_got;

    cfw_http2_settings_t local;
    cfw_http2_settings_t peer;
    int peer_settings_seen;
    uint32_t our_max_frame_size;
    uint32_t our_max_streams;
    uint32_t window_threshold;

    size_t max_header_block;
    size_t max_header_fields;
    size_t max_out_size;

    int64_t conn_in_window;
    size_t conn_in_used;
    int64_t conn_out_window;
    int conn_win_ev_pending;
    int goaway_received;
    uint32_t goaway_last;
    uint32_t goaway_error;

    cfw_h2_stream_t *streams;
    size_t stream_count;
    size_t stream_cap;
    size_t refused_count;
    uint32_t last_stream_id;
    uint32_t continuation_stream; /* 0 = no open header block */

    cfw_hpack_decoder_t *hpack_dec;
    cfw_hpack_encoder_t *hpack_enc; /* lazy: created on first response */
    cfw_hpack_header_t *hdr_scratch;
    size_t hdr_scratch_cap;
    cfw_buffer_t data_scratch;
    cfw_buffer_t blk_scratch; /* outbound HPACK block assembly */

    cfw_h2_pending_ev_t pending[CFW_H2_MAX_PENDING_EVENTS];
    size_t pending_head;
    size_t pending_count;

    cfw_http2_event_t cur;
    int failed;
    int input_closed;
    int close_after_write;
    int goaway_queued;
};


typedef struct cfw_http2_conn cfw_http2_conn_t;

/* Takes ownership of *fd, which must be a valid nonblocking socket.
 * On success *fd is invalidated and the local SETTINGS frame is
 * queued for transmission. */
CFW_API cfw_status_t cfw_http2_conn_init(cfw_http2_conn_t *conn,
                                         cfw_fd_t *fd,
                                         const cfw_http2_conn_options_t
                                             *options);
/* Adopts the HTTP/1.1 request that triggered an h2c Upgrade as stream
 * 1 (ADR 0109): the stream is created already half-closed (remote)
 * so the application can emit the response without a HEADERS event.
 * Must be called once, before any client frames are processed, on a
 * connection initialized with upgrade_settings. Fails when stream 1
 * already exists or the stream table is full. */
CFW_API cfw_status_t cfw_http2_conn_adopt_upgrade(cfw_http2_conn_t *conn);
CFW_API void cfw_http2_conn_free(cfw_http2_conn_t *conn);

/* Produces the next connection event, reading from the socket as
 * needed. Returns CFW_OK with event->kind set,
 * CFW_ERROR_WOULDBLOCK when no event is available and more input
 * would block (or the connection is closed/drained), CFW_ERROR_IO
 * on socket errors. Protocol errors surface as CFW_ERROR_INVALID_
 * ARGUMENT/INTERNAL with the connection marked failed; a GOAWAY is
 * queued when possible. */
CFW_API cfw_status_t cfw_http2_conn_next_event(cfw_http2_conn_t *conn,
                                               cfw_http2_event_t *event);

CFW_API cfw_status_t cfw_http2_conn_flush(cfw_http2_conn_t *conn);
CFW_API size_t cfw_http2_conn_pending_out(const cfw_http2_conn_t *conn);
CFW_API int cfw_http2_conn_is_closed(const cfw_http2_conn_t *conn);

/* Queues a GOAWAY frame and closes the connection once the output
 * queue drains. */
CFW_API void cfw_http2_conn_close_after_write(cfw_http2_conn_t *conn);

/* Closes the socket immediately, discarding queued output. */
CFW_API void cfw_http2_conn_close(cfw_http2_conn_t *conn);

/*
 * Response serialization (ADR 0089 Phase B2). These queue HEADERS
 * (+CONTINUATION when the block exceeds the peer's max frame size)
 * and DATA frames on an open stream, honoring outbound flow
 * control: at most min(remaining conn+stream windows, peer
 * SETTINGS_MAX_FRAME_SIZE) bytes are framed per call.
 *
 * cfw_http2_conn_send_response_headers emits :status (a strview like
 * "200") followed by `headers` (regular fields only — pseudo-headers
 * other than :status are the caller's responsibility and are encoded
 * in array order after :status). end_stream marks the response
 * complete (trailers may follow via a second call while the stream
 * remains open).
 *
 * cfw_http2_conn_send_data frames up to the available window and
 * peer frame-size cap; `accepted` receives the payload bytes
 * actually queued (may be less than `size`, or 0 when the window is
 * exhausted). Callers retry the remainder on CFW_H2_EV_SEND_WINDOW.
 * end_stream on the final chunk half-closes the stream.
 */
CFW_API cfw_status_t cfw_http2_conn_send_response_headers(
    cfw_http2_conn_t *conn, uint32_t stream_id, cfw_strview_t status,
    const cfw_hpack_header_t *headers, size_t header_count,
    int end_stream);
CFW_API cfw_status_t cfw_http2_conn_send_data(
    cfw_http2_conn_t *conn, uint32_t stream_id, const void *data,
    size_t size, int end_stream, size_t *accepted);

/* The peer's effective SETTINGS values (RFC defaults applied for
 * parameters the peer did not send). Valid after the handshake;
 * returns 0 before the peer's first SETTINGS frame arrives. */
CFW_API int cfw_http2_conn_peer_settings(const cfw_http2_conn_t *conn,
                                         cfw_http2_settings_t *out);

#ifdef __cplusplus
}
#endif

#endif /* CFW_HTTP2_CONN_H */
