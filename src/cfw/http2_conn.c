/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#include "private/platform_detect.h"

#include <cfw/http2_conn.h>

#include <cfw/net.h>

#include <stdlib.h>
#include <string.h>

#define CFW_H2_CONN_READ_SIZE 16384u

#define CFW_H2_DEFAULT_MAX_STREAMS 128u
#define CFW_H2_DEFAULT_MAX_HEADER_BLOCK 65536u
#define CFW_H2_DEFAULT_MAX_HEADER_FIELDS 128u
#define CFW_H2_WINDOW_REPLENISH_MAX 16384u

/* RFC 9113 section 7 error codes. */
enum {
    CFW_H2_ERR_NO_ERROR = 0x0,
    CFW_H2_ERR_PROTOCOL_ERROR = 0x1,
    CFW_H2_ERR_INTERNAL_ERROR = 0x2,
    CFW_H2_ERR_FLOW_CONTROL_ERROR = 0x3,
    CFW_H2_ERR_STREAM_CLOSED = 0x5,
    CFW_H2_ERR_FRAME_SIZE_ERROR = 0x6,
    CFW_H2_ERR_REFUSED_STREAM = 0x7,
    CFW_H2_ERR_COMPRESSION_ERROR = 0x9,
    CFW_H2_ERR_ENHANCE_YOUR_CALM = 0xb
};

/* Connection states. */
enum {
    CFW_H2_STATE_PREFACE = 0,
    CFW_H2_STATE_FIRST_FRAME,
    CFW_H2_STATE_OPEN,
    CFW_H2_STATE_FAILED
};

/* Per-stream states. */
enum {
    CFW_H2_STREAM_IDLE = 0, /* slot unused */
    CFW_H2_STREAM_HEADERS_PENDING, /* fragment accumulation */
    CFW_H2_STREAM_OPEN,
    CFW_H2_STREAM_HALF_CLOSED_REMOTE,
    CFW_H2_STREAM_CLOSED,
    CFW_H2_STREAM_REFUSED /* draining a refused header block */
};

static const unsigned char cfw_h2_preface_magic[CFW_H2_PREFACE_SIZE] =
    "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

static void cfw_h2_conn_do_close(cfw_http2_conn_t *conn)
{
    if (conn->transport != NULL && conn->transport->close != NULL) {
        conn->transport->close(conn->transport->user);
    }
    cfw_fd_close(&conn->fd);
    conn->out_pos = 0;
    conn->input_closed = 1;
}

static cfw_h2_stream_t *cfw_h2_stream_find(cfw_http2_conn_t *conn,
                                           uint32_t id)
{
    size_t i;
    for (i = 0; i < conn->stream_count; i++) {
        if (conn->streams[i].state != CFW_H2_STREAM_IDLE &&
            conn->streams[i].id == id) {
            return &conn->streams[i];
        }
    }
    return NULL;
}

/* Finds a slot for a new stream, reusing CLOSED slots first. */
static cfw_h2_stream_t *cfw_h2_stream_alloc(cfw_http2_conn_t *conn,
                                            uint32_t id)
{
    size_t i;
    cfw_h2_stream_t *victim = NULL;

    if (conn->stream_count == conn->stream_cap) {
        size_t ncap = conn->stream_cap == 0 ? 16 : conn->stream_cap * 2;
        cfw_h2_stream_t *n = (cfw_h2_stream_t *)realloc(
            conn->streams, ncap * sizeof(*n));
        if (n == NULL) {
            return NULL;
        }
        memset(n + conn->stream_cap, 0,
               (ncap - conn->stream_cap) * sizeof(*n));
        conn->streams = n;
        conn->stream_cap = ncap;
    }
    for (i = 0; i < conn->stream_count; i++) {
        if (conn->streams[i].state == CFW_H2_STREAM_IDLE) {
            victim = &conn->streams[i];
            break;
        }
        if (conn->streams[i].state == CFW_H2_STREAM_CLOSED &&
            victim == NULL) {
            victim = &conn->streams[i];
        }
    }
    if (victim == NULL) {
        if (conn->stream_count < conn->stream_cap) {
            victim = &conn->streams[conn->stream_count++];
        }
    }
    if (victim == NULL) {
        return NULL;
    }
    if (victim->state == CFW_H2_STREAM_CLOSED ||
        victim->state == CFW_H2_STREAM_IDLE) {
        /* Slot may hold a stale frag buffer; reset cleanly. */
        cfw_buffer_clear(&victim->frag);
    }
    victim->id = id;
    victim->state = CFW_H2_STREAM_HEADERS_PENDING;
    victim->end_stream = 0;
    victim->local_end = 0;
    victim->in_window = (int64_t)conn->local.initial_window_size;
    victim->in_used = 0;
    victim->out_window = (int64_t)conn->peer.initial_window_size;
    victim->win_ev_pending = 0;
    return victim;
}

static size_t cfw_h2_open_stream_count(const cfw_http2_conn_t *conn)
{
    size_t i;
    size_t n = 0;
    for (i = 0; i < conn->stream_count; i++) {
        if (conn->streams[i].state == CFW_H2_STREAM_HEADERS_PENDING ||
            conn->streams[i].state == CFW_H2_STREAM_OPEN ||
            conn->streams[i].state == CFW_H2_STREAM_HALF_CLOSED_REMOTE) {
            n++;
        }
    }
    return n;
}

cfw_status_t cfw_http2_conn_adopt_upgrade(cfw_http2_conn_t *conn)
{
    cfw_h2_stream_t *s;

    if (conn == NULL || conn->failed || conn->state == CFW_H2_STATE_FAILED ||
        conn->state != CFW_H2_STATE_PREFACE || conn->goaway_received ||
        conn->last_stream_id != 0 ||
        cfw_h2_stream_find(conn, 1) != NULL ||
        cfw_h2_open_stream_count(conn) >= conn->our_max_streams) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    s = cfw_h2_stream_alloc(conn, 1);
    if (s == NULL) {
        return CFW_ERROR_NOMEM;
    }
    /* RFC 7540 3.2: the HTTP/1.1 upgrade request is stream 1 and is
     * implicitly half-closed from the client; only the response side
     * remains open. */
    s->state = CFW_H2_STREAM_HALF_CLOSED_REMOTE;
    conn->last_stream_id = 1;
    return CFW_OK;
}

/* Queues a raw frame (header + payload) into the outbound buffer,
 * honoring max_out_size. */
static cfw_status_t cfw_h2_conn_queue_frame(cfw_http2_conn_t *conn,
                                            uint8_t type, uint8_t flags,
                                            uint32_t stream_id,
                                            const void *payload,
                                            size_t payload_size)
{
    cfw_h2_frame_t f;
    unsigned char hdr[CFW_H2_FRAME_HEADER_SIZE];
    size_t logical;
    cfw_status_t st;

    if (payload_size > 0xFFFFFFu || stream_id >= 0x80000000u) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    logical = conn->out.size - conn->out_pos;
    if (payload_size + CFW_H2_FRAME_HEADER_SIZE >
            conn->max_out_size ||
        logical > conn->max_out_size - payload_size -
                      CFW_H2_FRAME_HEADER_SIZE) {
        return CFW_ERROR_OVERFLOW;
    }
    if (conn->out_pos != 0) {
        memmove(conn->out.data, conn->out.data + conn->out_pos,
                logical);
        conn->out.size = logical;
        conn->out_pos = 0;
    }
    memset(&f, 0, sizeof(f));
    f.length = (uint32_t)payload_size;
    f.type = type;
    f.flags = flags;
    f.stream_id = stream_id;
    f.payload = payload;
    st = cfw_h2_frame_encode_header(hdr, &f);
    if (st != CFW_OK) {
        return st;
    }
    st = cfw_buffer_append(&conn->out, hdr, sizeof(hdr));
    if (st != CFW_OK) {
        return st;
    }
    if (payload_size != 0) {
        st = cfw_buffer_append(&conn->out, payload, payload_size);
        if (st != CFW_OK) {
            return st;
        }
    }
    return CFW_OK;
}

static cfw_status_t cfw_h2_conn_queue_settings_ack(cfw_http2_conn_t *conn)
{
    return cfw_h2_conn_queue_frame(conn, CFW_H2_FRAME_SETTINGS,
                                   CFW_H2_FLAG_ACK, 0, NULL, 0);
}

static cfw_status_t cfw_h2_conn_queue_ping_ack(cfw_http2_conn_t *conn,
                                               const unsigned char *data)
{
    return cfw_h2_conn_queue_frame(conn, CFW_H2_FRAME_PING,
                                   CFW_H2_FLAG_ACK, 0, data, 8);
}

static cfw_status_t cfw_h2_conn_queue_window_update(cfw_http2_conn_t *conn,
                                                    uint32_t stream_id,
                                                    uint32_t increment)
{
    unsigned char payload[4];
    payload[0] = (unsigned char)(increment >> 24);
    payload[1] = (unsigned char)(increment >> 16);
    payload[2] = (unsigned char)(increment >> 8);
    payload[3] = (unsigned char)increment;
    return cfw_h2_conn_queue_frame(conn, CFW_H2_FRAME_WINDOW_UPDATE, 0,
                                   stream_id, payload, 4);
}

static cfw_status_t cfw_h2_conn_queue_rst_stream(cfw_http2_conn_t *conn,
                                                 uint32_t stream_id,
                                                 uint32_t error_code)
{
    unsigned char payload[4];
    payload[0] = (unsigned char)(error_code >> 24);
    payload[1] = (unsigned char)(error_code >> 16);
    payload[2] = (unsigned char)(error_code >> 8);
    payload[3] = (unsigned char)error_code;
    return cfw_h2_conn_queue_frame(conn, CFW_H2_FRAME_RST_STREAM, 0,
                                   stream_id, payload, 4);
}

static cfw_status_t cfw_h2_conn_queue_goaway(cfw_http2_conn_t *conn,
                                             uint32_t error_code)
{
    unsigned char payload[8];
    uint32_t last = 0x7FFFFFFFu;
    payload[0] = (unsigned char)(last >> 24);
    payload[1] = (unsigned char)(last >> 16);
    payload[2] = (unsigned char)(last >> 8);
    payload[3] = (unsigned char)last;
    payload[4] = (unsigned char)(error_code >> 24);
    payload[5] = (unsigned char)(error_code >> 16);
    payload[6] = (unsigned char)(error_code >> 8);
    payload[7] = (unsigned char)error_code;
    conn->goaway_queued = 1;
    return cfw_h2_conn_queue_frame(conn, CFW_H2_FRAME_GOAWAY, 0, 0,
                                   payload, 8);
}

static void cfw_h2_pending_push(cfw_http2_conn_t *conn,
                                cfw_http2_event_kind_t kind,
                                uint32_t stream_id, uint32_t error_code)
{
    cfw_h2_pending_ev_t *p;
    if (conn->pending_count >= CFW_H2_MAX_PENDING_EVENTS) {
        return; /* saturated: drop (only END/RESET ordering events) */
    }
    p = &conn->pending[(conn->pending_head + conn->pending_count) %
                       CFW_H2_MAX_PENDING_EVENTS];
    p->kind = kind;
    p->stream_id = stream_id;
    p->error_code = error_code;
    conn->pending_count++;
}

static int cfw_h2_pending_pop(cfw_http2_conn_t *conn,
                              cfw_http2_event_t *event)
{
    cfw_h2_pending_ev_t *p;
    if (conn->pending_count == 0) {
        return 0;
    }
    p = &conn->pending[conn->pending_head];
    conn->pending_head =
        (conn->pending_head + 1) % CFW_H2_MAX_PENDING_EVENTS;
    conn->pending_count--;
    memset(event, 0, sizeof(*event));
    event->kind = p->kind;
    event->stream_id = p->stream_id;
    event->error_code = p->error_code;
    if (p->kind == CFW_H2_EV_SEND_WINDOW) {
        if (p->stream_id == 0) {
            conn->conn_win_ev_pending = 0;
        } else {
            cfw_h2_stream_t *st = cfw_h2_stream_find(conn, p->stream_id);
            if (st != NULL) {
                st->win_ev_pending = 0;
            }
        }
    }
    return 1;
}

/* Marks the connection failed: queues GOAWAY (unless one was already
 * queued or the peer is gone), arranges close-after-write, and
 * returns the supplied status to the caller. */
static cfw_status_t cfw_h2_conn_fail(cfw_http2_conn_t *conn,
                                     uint32_t error_code,
                                     cfw_status_t status)
{
    if (!conn->failed) {
        conn->failed = 1;
        conn->state = CFW_H2_STATE_FAILED;
        if (!conn->goaway_queued) {
            (void)cfw_h2_conn_queue_goaway(conn, error_code);
        }
        conn->close_after_write = 1;
    }
    return status;
}

static cfw_status_t cfw_h2_conn_protocol_error(cfw_http2_conn_t *conn)
{
    return cfw_h2_conn_fail(conn, CFW_H2_ERR_PROTOCOL_ERROR,
                            CFW_ERROR_INVALID_ARGUMENT);
}

/* Applies peer SETTINGS values with RFC 7540 6.5.2 / 6.9.2 semantics:
 * INITIAL_WINDOW_SIZE changes adjust the connection window and every
 * open stream window by the delta. */
static cfw_status_t cfw_h2_conn_apply_settings(cfw_http2_conn_t *conn,
                                               const unsigned char *p,
                                               size_t len)
{
    size_t i;
    uint32_t new_initial = conn->peer.initial_window_size;

    for (i = 0; i + 6 <= len; i += 6) {
        /* Entry layout: 2-octet identifier + 4-octet value. */
        uint32_t id = ((uint32_t)p[i] << 8) | (uint32_t)p[i + 1];
        uint32_t val = ((uint32_t)p[i + 2] << 24) |
                       ((uint32_t)p[i + 3] << 16) |
                       ((uint32_t)p[i + 4] << 8) | (uint32_t)p[i + 5];
        switch (id) {
        case CFW_H2_SETTINGS_HEADER_TABLE_SIZE:
            conn->peer.header_table_size = val;
            if (conn->hpack_enc != NULL) {
                /* The encoder's table limit is fixed at create
                 * time; drop it so the lazy path recreates it with
                 * the new limit (emitting the required dynamic
                 * table size update). Dynamic-table contents stay
                 * consistent: indices are relative to the newest
                 * entry and the peer's decoder simply never sees
                 * references to entries our fresh encoder lacks. */
                cfw_hpack_encoder_destroy(conn->hpack_enc);
                conn->hpack_enc = NULL;
            }
            break;
        case CFW_H2_SETTINGS_ENABLE_PUSH:
            conn->peer.enable_push = val;
            break;
        case CFW_H2_SETTINGS_MAX_CONCURRENT_STREAMS:
            conn->peer.max_concurrent_streams = val;
            break;
        case CFW_H2_SETTINGS_INITIAL_WINDOW_SIZE:
            if (val > 0x7FFFFFFFu) {
                return CFW_ERROR_INVALID_ARGUMENT;
            }
            new_initial = val;
            break;
        case CFW_H2_SETTINGS_MAX_FRAME_SIZE:
            if (val < CFW_H2_MIN_MAX_FRAME_SIZE ||
                val > CFW_H2_HARD_MAX_FRAME_SIZE) {
                return CFW_ERROR_INVALID_ARGUMENT;
            }
            conn->peer.max_frame_size = val;
            break;
        case CFW_H2_SETTINGS_MAX_HEADER_LIST_SIZE:
            conn->peer.max_header_list_size = val;
            break;
        default:
            break; /* unknown settings are ignored per RFC */
        }
    }

    if (new_initial != conn->peer.initial_window_size) {
        int64_t delta = (int64_t)new_initial -
                        (int64_t)conn->peer.initial_window_size;
        size_t s;
        conn->peer.initial_window_size = new_initial;
        conn->conn_out_window += delta;
        if (conn->conn_out_window < 0 ||
            conn->conn_out_window > 0x7FFFFFFFLL) {
            return CFW_ERROR_INVALID_ARGUMENT;
        }
        for (s = 0; s < conn->stream_count; s++) {
            cfw_h2_stream_t *st = &conn->streams[s];
            if (st->state == CFW_H2_STREAM_IDLE ||
                st->state == CFW_H2_STREAM_CLOSED) {
                continue;
            }
            st->out_window += delta;
            if (st->out_window < 0) {
                return CFW_ERROR_INVALID_ARGUMENT;
            }
        }
    }
    conn->peer_settings_seen = 1;
    return CFW_OK;
}

/* Decodes the assembled header block in stream->frag and produces a
 * HEADERS event; queues STREAM_END when END_STREAM was seen. */
static cfw_status_t cfw_h2_emit_headers(cfw_http2_conn_t *conn,
                                        cfw_h2_stream_t *stream)
{
    cfw_hpack_header_t *hdrs;
    size_t count = 0;
    cfw_status_t st;
    size_t need = conn->max_header_fields;
    if (conn->hdr_scratch_cap < need) {
        cfw_hpack_header_t *n = (cfw_hpack_header_t *)realloc(
            conn->hdr_scratch, need * sizeof(*n));
        if (n == NULL) {
            return CFW_ERROR_NOMEM;
        }
        conn->hdr_scratch = n;
        conn->hdr_scratch_cap = need;
    }
    hdrs = conn->hdr_scratch;
    st = cfw_hpack_decode(conn->hpack_dec, stream->frag.data,
                          stream->frag.size, hdrs, need, &count);
    if (st != CFW_OK) {
        return cfw_h2_conn_fail(conn, CFW_H2_ERR_COMPRESSION_ERROR,
                                st == CFW_ERROR_OVERFLOW
                                    ? CFW_ERROR_OVERFLOW
                                    : CFW_ERROR_INVALID_ARGUMENT);
    }
    cfw_buffer_clear(&stream->frag);
    conn->continuation_stream = 0;

    memset(&conn->cur, 0, sizeof(conn->cur));
    conn->cur.kind = CFW_H2_EV_HEADERS;
    conn->cur.stream_id = stream->id;
    conn->cur.headers = hdrs;
    conn->cur.header_count = count;

    if (stream->end_stream) {
        stream->state = stream->local_end
                            ? CFW_H2_STREAM_CLOSED
                            : CFW_H2_STREAM_HALF_CLOSED_REMOTE;
        cfw_h2_pending_push(conn, CFW_H2_EV_STREAM_END, stream->id, 0);
        stream->end_stream = 0;
    } else {
        stream->state = CFW_H2_STREAM_OPEN;
    }
    return CFW_OK; /* caller emits conn->cur */
}

/* Handles one complete inbound frame. Returns CFW_OK when an event
 * was produced (conn->cur set or a pending simple event queued),
 * CFW_ERROR_WOULDBLOCK when the frame was consumed without producing
 * an event, or an error status (connection failed). */
static cfw_status_t cfw_h2_conn_handle_frame(cfw_http2_conn_t *conn,
                                             const cfw_h2_frame_t *f)
{
    const unsigned char *p = f->payload;
    size_t len = f->length;
    uint32_t sid = f->stream_id;
    /* While a header block is incomplete, only the matching
     * CONTINUATION frame may arrive (RFC 9113 6.10). */
    if (conn->continuation_stream != 0 &&
        !(f->type == CFW_H2_FRAME_CONTINUATION &&
          f->stream_id == conn->continuation_stream)) {
        return cfw_h2_conn_protocol_error(conn);
    }

    /* Stream-0-only frames must not carry a stream id; stream frames
     * must not use stream 0 (PRIORITY excepted, handled below). */
    switch (f->type) {
    case CFW_H2_FRAME_SETTINGS:
        if (sid != 0) {
            return cfw_h2_conn_protocol_error(conn);
        }
        if ((f->flags & CFW_H2_FLAG_ACK) != 0) {
            if (len != 0) {
                return cfw_h2_conn_protocol_error(conn);
            }
            return CFW_ERROR_WOULDBLOCK;
        }
        if (!cfw_h2_frame_settings_payload_valid(f)) {
            return cfw_h2_conn_protocol_error(conn);
        }
        {
            cfw_status_t st = cfw_h2_conn_apply_settings(conn, p, len);
            if (st != CFW_OK) {
                return cfw_h2_conn_fail(conn, CFW_H2_ERR_PROTOCOL_ERROR,
                                        st);
            }
            st = cfw_h2_conn_queue_settings_ack(conn);
            if (st != CFW_OK) {
                return cfw_h2_conn_fail(conn, CFW_H2_ERR_INTERNAL_ERROR,
                                        st);
            }
            if (conn->state == CFW_H2_STATE_FIRST_FRAME) {
                conn->state = CFW_H2_STATE_OPEN;
            }
            return CFW_ERROR_WOULDBLOCK;
        }
    case CFW_H2_FRAME_PING:
        if (sid != 0) {
            return cfw_h2_conn_protocol_error(conn);
        }
        if (len != 8) {
            return cfw_h2_conn_fail(conn, CFW_H2_ERR_FRAME_SIZE_ERROR,
                                    CFW_ERROR_INVALID_ARGUMENT);
        }
        if ((f->flags & CFW_H2_FLAG_ACK) != 0) {
            return CFW_ERROR_WOULDBLOCK;
        }
        {
            cfw_status_t st = cfw_h2_conn_queue_ping_ack(conn, p);
            if (st != CFW_OK) {
                return cfw_h2_conn_fail(conn, CFW_H2_ERR_INTERNAL_ERROR,
                                        st);
            }
            return CFW_ERROR_WOULDBLOCK;
        }
    case CFW_H2_FRAME_GOAWAY:
        if (sid != 0 || len < 8) {
            return cfw_h2_conn_protocol_error(conn);
        }
        conn->goaway_received = 1;
        conn->goaway_last =
            ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
            ((uint32_t)p[2] << 8) | (uint32_t)p[3];
        conn->goaway_last &= 0x7FFFFFFFu;
        conn->goaway_error = ((uint32_t)p[4] << 24) |
                             ((uint32_t)p[5] << 16) |
                             ((uint32_t)p[6] << 8) | (uint32_t)p[7];
        memset(&conn->cur, 0, sizeof(conn->cur));
        conn->cur.kind = CFW_H2_EV_GOAWAY;
        conn->cur.error_code = conn->goaway_error;
        conn->cur.last_stream_id = conn->goaway_last;
        return CFW_OK;
    case CFW_H2_FRAME_WINDOW_UPDATE:
        if (len != 4) {
            return cfw_h2_conn_fail(conn, CFW_H2_ERR_FRAME_SIZE_ERROR,
                                    CFW_ERROR_INVALID_ARGUMENT);
        }
        {
            uint32_t inc =
                ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
                ((uint32_t)p[2] << 8) | (uint32_t)p[3];
            inc &= 0x7FFFFFFFu;
            if (inc == 0) {
                return cfw_h2_conn_fail(conn, CFW_H2_ERR_PROTOCOL_ERROR,
                                        CFW_ERROR_INVALID_ARGUMENT);
            }
            if (sid == 0) {
                conn->conn_out_window += inc;
                if (conn->conn_out_window > 0x7FFFFFFFLL) {
                    return cfw_h2_conn_fail(
                        conn, CFW_H2_ERR_FLOW_CONTROL_ERROR,
                        CFW_ERROR_INVALID_ARGUMENT);
                }
                if (!conn->conn_win_ev_pending) {
                    conn->conn_win_ev_pending = 1;
                    cfw_h2_pending_push(conn, CFW_H2_EV_SEND_WINDOW, 0,
                                        0);
                }
            } else {
                cfw_h2_stream_t *s = cfw_h2_stream_find(conn, sid);
                if (s == NULL) {
                    if (sid > conn->last_stream_id) {
                        return cfw_h2_conn_protocol_error(conn);
                    }
                    return CFW_ERROR_WOULDBLOCK; /* closed: ignore */
                }
                if (s->state == CFW_H2_STREAM_IDLE) {
                    return cfw_h2_conn_protocol_error(conn);
                }
                s->out_window += inc;
                if (s->out_window > 0x7FFFFFFFLL) {
                    return cfw_h2_conn_fail(
                        conn, CFW_H2_ERR_FLOW_CONTROL_ERROR,
                        CFW_ERROR_INVALID_ARGUMENT);
                }
                if (!s->win_ev_pending) {
                    s->win_ev_pending = 1;
                    cfw_h2_pending_push(conn, CFW_H2_EV_SEND_WINDOW, sid,
                                        0);
                }
            }
            return CFW_ERROR_WOULDBLOCK;
        }
    case CFW_H2_FRAME_PRIORITY:
        return CFW_ERROR_WOULDBLOCK; /* priorities are not implemented */
    default:
        break;
    }

    if (f->type == CFW_H2_FRAME_PUSH_PROMISE) {
        return cfw_h2_conn_protocol_error(conn);
    }
    if (f->type != CFW_H2_FRAME_DATA &&
        f->type != CFW_H2_FRAME_HEADERS &&
        f->type != CFW_H2_FRAME_CONTINUATION &&
        f->type != CFW_H2_FRAME_RST_STREAM) {
        return CFW_ERROR_WOULDBLOCK; /* unknown frame types ignored */
    }
    if (sid == 0) {
        return cfw_h2_conn_protocol_error(conn);
    }

    switch (f->type) {
    case CFW_H2_FRAME_HEADERS: {
        cfw_h2_stream_t *s;
        size_t off = 0;
        size_t padlen = 0;
        size_t frag_len;
        int padded = (f->flags & CFW_H2_FLAG_PADDED) != 0;
        int priority = (f->flags & CFW_H2_FLAG_PRIORITY) != 0;
        cfw_status_t st;

        if (padded) {
            if (len < 1) {
                return cfw_h2_conn_protocol_error(conn);
            }
            padlen = p[0];
            off = 1;
        }
        if (priority) {
            if (len < off + 5) {
                return cfw_h2_conn_protocol_error(conn);
            }
            off += 5;
        }
        if (len < off + padlen || len - off - padlen > len) {
            return cfw_h2_conn_protocol_error(conn);
        }
        frag_len = len - off - padlen;

        s = cfw_h2_stream_find(conn, sid);
        if (s == NULL) {
            /* New stream: must be odd, increasing, within limits. */
            if ((sid & 1u) == 0 || sid <= conn->last_stream_id) {
                return cfw_h2_conn_protocol_error(conn);
            }
            {
                int refuse = 0;
                if (conn->goaway_received && sid > conn->goaway_last) {
                    refuse = 1;
                } else if (cfw_h2_open_stream_count(conn) >=
                           conn->our_max_streams) {
                    refuse = 1;
                } else if (conn->refused_count >= conn->our_max_streams) {
                    /* Refused-block flood bound: refuse tracking
                     * itself is capped. */
                    return cfw_h2_conn_protocol_error(conn);
                }
                s = cfw_h2_stream_alloc(conn, sid);
                if (s == NULL) {
                    return cfw_h2_conn_fail(conn, CFW_H2_ERR_INTERNAL_ERROR,
                                            CFW_ERROR_NOMEM);
                }
                conn->last_stream_id = sid;
                if (refuse) {
                    (void)cfw_h2_conn_queue_rst_stream(
                        conn, sid, CFW_H2_ERR_REFUSED_STREAM);
                    s->state = CFW_H2_STREAM_REFUSED;
                    conn->refused_count++;
                }
            }
        } else {
            if (s->state != CFW_H2_STREAM_OPEN || s->local_end) {
                /* HEADERS before CONTINUATION finished, on a
                 * refused/closed stream, or after END_STREAM: all
                 * illegal. */
                return cfw_h2_conn_protocol_error(conn);
            }
            /* Trailer block on an open stream. */
            cfw_buffer_clear(&s->frag);
        }

        if (frag_len != 0) {
            if (s->frag.size + frag_len > conn->max_header_block) {
                return cfw_h2_conn_fail(conn, CFW_H2_ERR_ENHANCE_YOUR_CALM,
                                        CFW_ERROR_OVERFLOW);
            }
            st = cfw_buffer_append(&s->frag, p + off, frag_len);
            if (st != CFW_OK) {
                return cfw_h2_conn_fail(conn, CFW_H2_ERR_INTERNAL_ERROR,
                                        st);
            }
        }
        if ((f->flags & CFW_H2_FLAG_END_STREAM) != 0) {
            s->end_stream = 1;
        }
        if ((f->flags & CFW_H2_FLAG_END_HEADERS) == 0) {
            conn->continuation_stream = sid;
            return CFW_ERROR_WOULDBLOCK;
        }
        return cfw_h2_emit_headers(conn, s);
    }
    case CFW_H2_FRAME_CONTINUATION: {
        cfw_h2_stream_t *s = cfw_h2_stream_find(conn, sid);
        cfw_status_t st;
        if (s == NULL ||
            (s->state != CFW_H2_STREAM_HEADERS_PENDING &&
             s->state != CFW_H2_STREAM_REFUSED)) {
            return cfw_h2_conn_protocol_error(conn);
        }
        if (len > conn->max_header_block ||
            s->frag.size + len > conn->max_header_block) {
            return cfw_h2_conn_fail(conn, CFW_H2_ERR_ENHANCE_YOUR_CALM,
                                    CFW_ERROR_OVERFLOW);
        }
        if (len != 0) {
            st = cfw_buffer_append(&s->frag, p, len);
            if (st != CFW_OK) {
                return cfw_h2_conn_fail(conn, CFW_H2_ERR_INTERNAL_ERROR,
                                        st);
            }
        }
        if ((f->flags & CFW_H2_FLAG_END_HEADERS) == 0) {
            return CFW_ERROR_WOULDBLOCK;
        }
        conn->continuation_stream = 0;
        if (s->state == CFW_H2_STREAM_REFUSED) {
            cfw_buffer_clear(&s->frag);
            s->state = CFW_H2_STREAM_CLOSED;
            conn->refused_count--;
            return CFW_ERROR_WOULDBLOCK;
        }
        return cfw_h2_emit_headers(conn, s);
    }
    case CFW_H2_FRAME_DATA: {
        cfw_h2_stream_t *s = cfw_h2_stream_find(conn, sid);
        size_t off = 0;
        size_t padlen = 0;
        size_t dlen;
        cfw_status_t st;

        if (s == NULL) {
            if (sid > conn->last_stream_id) {
                return cfw_h2_conn_protocol_error(conn);
            }
            return CFW_ERROR_WOULDBLOCK; /* unknown/closed: ignore */
        }
        if (s->state == CFW_H2_STREAM_HEADERS_PENDING ||
            s->state == CFW_H2_STREAM_REFUSED) {
            return cfw_h2_conn_protocol_error(conn);
        }
        if (s->state == CFW_H2_STREAM_HALF_CLOSED_REMOTE ||
            s->state == CFW_H2_STREAM_CLOSED || s->local_end) {
            (void)cfw_h2_conn_queue_rst_stream(conn, sid,
                                               CFW_H2_ERR_STREAM_CLOSED);
            s->state = CFW_H2_STREAM_CLOSED;
            return CFW_ERROR_WOULDBLOCK;
        }
        if ((f->flags & CFW_H2_FLAG_PADDED) != 0) {
            if (len < 1) {
                return cfw_h2_conn_protocol_error(conn);
            }
            padlen = p[0];
            off = 1;
        }
        if (len < off + padlen) {
            return cfw_h2_conn_protocol_error(conn);
        }
        dlen = len - off - padlen;

        /* Flow control: the whole DATA payload (padding included)
         * counts against both windows (RFC 9113 6.9). */
        if ((int64_t)len > conn->conn_in_window ||
            (int64_t)len > s->in_window) {
            return cfw_h2_conn_fail(conn, CFW_H2_ERR_FLOW_CONTROL_ERROR,
                                    CFW_ERROR_INVALID_ARGUMENT);
        }
        conn->conn_in_window -= (int64_t)len;
        s->in_window -= (int64_t)len;
        conn->conn_in_used += len;
        s->in_used += len;

        /* Replenish windows past the threshold. */
        if (conn->conn_in_used >= conn->window_threshold &&
            conn->conn_in_window < 0x7FFFFFFFLL) {
            uint32_t inc = (uint32_t)conn->conn_in_used;
            conn->conn_in_used = 0;
            st = cfw_h2_conn_queue_window_update(conn, 0, inc);
            if (st != CFW_OK) {
                return cfw_h2_conn_fail(conn, CFW_H2_ERR_INTERNAL_ERROR,
                                        st);
            }
            conn->conn_in_window += inc;
        }
        if (s->in_used >= conn->window_threshold &&
            s->in_window < 0x7FFFFFFFLL) {
            uint32_t inc = (uint32_t)s->in_used;
            s->in_used = 0;
            st = cfw_h2_conn_queue_window_update(conn, sid, inc);
            if (st != CFW_OK) {
                return cfw_h2_conn_fail(conn, CFW_H2_ERR_INTERNAL_ERROR,
                                        st);
            }
            s->in_window += inc;
        }

        if (dlen != 0) {
            st = cfw_buffer_reserve(&conn->data_scratch, dlen);
            if (st != CFW_OK) {
                return cfw_h2_conn_fail(conn, CFW_H2_ERR_INTERNAL_ERROR,
                                        st);
            }
            cfw_buffer_clear(&conn->data_scratch);
            st = cfw_buffer_append(&conn->data_scratch, p + off, dlen);
            if (st != CFW_OK) {
                return cfw_h2_conn_fail(conn, CFW_H2_ERR_INTERNAL_ERROR,
                                        st);
            }
            memset(&conn->cur, 0, sizeof(conn->cur));
            conn->cur.kind = CFW_H2_EV_DATA;
            conn->cur.stream_id = sid;
            conn->cur.data = conn->data_scratch.data;
            conn->cur.data_size = dlen;
            if ((f->flags & CFW_H2_FLAG_END_STREAM) != 0) {
                s->state = s->local_end ? CFW_H2_STREAM_CLOSED
                                        : CFW_H2_STREAM_HALF_CLOSED_REMOTE;
                cfw_h2_pending_push(conn, CFW_H2_EV_STREAM_END, sid, 0);
            }
            return CFW_OK;
        }
        if ((f->flags & CFW_H2_FLAG_END_STREAM) != 0) {
            s->state = s->local_end ? CFW_H2_STREAM_CLOSED
                                    : CFW_H2_STREAM_HALF_CLOSED_REMOTE;
            cfw_h2_pending_push(conn, CFW_H2_EV_STREAM_END, sid, 0);
        }
        return CFW_ERROR_WOULDBLOCK;
    }
    case CFW_H2_FRAME_RST_STREAM: {
        cfw_h2_stream_t *s;
        uint32_t err;
        if (len != 4) {
            return cfw_h2_conn_fail(conn, CFW_H2_ERR_FRAME_SIZE_ERROR,
                                    CFW_ERROR_INVALID_ARGUMENT);
        }
        err = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
              ((uint32_t)p[2] << 8) | (uint32_t)p[3];
        s = cfw_h2_stream_find(conn, sid);
        if (s == NULL) {
            return CFW_ERROR_WOULDBLOCK;
        }
        if (s->state == CFW_H2_STREAM_REFUSED) {
            cfw_buffer_clear(&s->frag);
            s->state = CFW_H2_STREAM_CLOSED;
            conn->refused_count--;
            conn->continuation_stream = 0;
            return CFW_ERROR_WOULDBLOCK;
        }
        if (conn->continuation_stream == sid) {
            conn->continuation_stream = 0;
        }
        cfw_buffer_clear(&s->frag);
        s->state = CFW_H2_STREAM_CLOSED;
        memset(&conn->cur, 0, sizeof(conn->cur));
        conn->cur.kind = CFW_H2_EV_STREAM_RESET;
        conn->cur.stream_id = sid;
        conn->cur.error_code = err;
        return CFW_OK;
    }
    default:
        return CFW_ERROR_WOULDBLOCK;
    }
}

/* Consumes complete frames from the input buffer, producing at most
 * one event (conn->cur) or queueing pending simple events. Returns
 * CFW_OK when conn->cur holds an event, CFW_ERROR_WOULDBLOCK when
 * more input is needed, or an error status. */
static cfw_status_t cfw_h2_conn_pump(cfw_http2_conn_t *conn)
{
    for (;;) {
        cfw_h2_frame_t f;
        const unsigned char *buf;
        cfw_status_t st;
        size_t avail;

        /* Compact consumed input. */
        if (conn->in_pos != 0) {
            memmove(conn->in.data, conn->in.data + conn->in_pos,
                    conn->in.size - conn->in_pos);
            conn->in.size -= conn->in_pos;
            conn->in_pos = 0;
        }
        buf = (const unsigned char *)conn->in.data;
        avail = conn->in.size;

        /* Preface phase. */
        if (conn->state == CFW_H2_STATE_PREFACE) {
            size_t want = CFW_H2_PREFACE_SIZE - conn->preface_got;
            size_t take = avail < want ? avail : want;
            if (take != 0 &&
                memcmp(buf, cfw_h2_preface_magic + conn->preface_got,
                       take) != 0) {
                return cfw_h2_conn_fail(conn, CFW_H2_ERR_PROTOCOL_ERROR,
                                        CFW_ERROR_INVALID_ARGUMENT);
            }
            conn->preface_got += take;
            conn->in_pos += take;
            if (conn->preface_got < CFW_H2_PREFACE_SIZE) {
                return CFW_ERROR_WOULDBLOCK;
            }
            conn->state = CFW_H2_STATE_FIRST_FRAME;
            continue;
        }

        if (avail < CFW_H2_FRAME_HEADER_SIZE) {
            return CFW_ERROR_WOULDBLOCK;
        }
        st = cfw_h2_frame_parse_header(buf, avail, &f);
        if (st != CFW_OK) {
            return cfw_h2_conn_fail(conn, CFW_H2_ERR_PROTOCOL_ERROR, st);
        }
        f.payload = buf + CFW_H2_FRAME_HEADER_SIZE;
        if (f.length > conn->our_max_frame_size) {
            return cfw_h2_conn_fail(conn, CFW_H2_ERR_FRAME_SIZE_ERROR,
                                    CFW_ERROR_INVALID_ARGUMENT);
        }
        if (avail < CFW_H2_FRAME_HEADER_SIZE + f.length) {
            /* Bound the input buffer: a peer cannot make us buffer
             * more than header + max_frame_size for one frame. */
            if (conn->in.size > CFW_H2_FRAME_HEADER_SIZE +
                                   conn->our_max_frame_size +
                                   CFW_H2_CONN_READ_SIZE) {
                return cfw_h2_conn_fail(conn, CFW_H2_ERR_FRAME_SIZE_ERROR,
                                        CFW_ERROR_INVALID_ARGUMENT);
            }
            return CFW_ERROR_WOULDBLOCK;
        }
        /* Enforce the first-frame-must-be-SETTINGS rule. */
        if (conn->state == CFW_H2_STATE_FIRST_FRAME &&
            (f.type != CFW_H2_FRAME_SETTINGS ||
             (f.flags & CFW_H2_FLAG_ACK) != 0 || f.stream_id != 0)) {
            return cfw_h2_conn_fail(conn, CFW_H2_ERR_PROTOCOL_ERROR,
                                    CFW_ERROR_INVALID_ARGUMENT);
        }

        conn->in_pos += CFW_H2_FRAME_HEADER_SIZE + f.length;
        /* Frame payload borrows conn->in.data; handle_frame may
         * append to buffers but never mutates conn->in, so the
         * pointer stays valid for the call. */
        st = cfw_h2_conn_handle_frame(conn, &f);
        if (st == CFW_OK) {
            return CFW_OK; /* conn->cur holds the event */
        }
        if (st != CFW_ERROR_WOULDBLOCK) {
            return st;
        }
        /* Frame consumed without an event; loop for the next. */
        if (conn->failed) {
            return CFW_ERROR_WOULDBLOCK;
        }
    }
}

static cfw_status_t cfw_h2_conn_read_more(cfw_http2_conn_t *conn)
{
    char buffer[CFW_H2_CONN_READ_SIZE];
    size_t got = 0;
    cfw_status_t st;

    if (conn->transport != NULL && conn->transport->read != NULL) {
        st = conn->transport->read(conn->transport->user, buffer,
                                   sizeof(buffer), &got);
        if (st == CFW_OK) {
            if (got == 0) {
                conn->input_closed = 1;
                return CFW_ERROR_WOULDBLOCK;
            }
        } else if (st == CFW_ERROR_WOULDBLOCK) {
            return CFW_ERROR_WOULDBLOCK;
        } else {
            conn->failed = 1;
            return CFW_ERROR_IO;
        }
    } else {
        st = cfw_net_recv(&conn->fd, buffer, sizeof(buffer), &got);
        if (st == CFW_OK) {
            if (got == 0) {
                conn->input_closed = 1;
                return CFW_ERROR_WOULDBLOCK;
            }
        } else if (st == CFW_ERROR_WOULDBLOCK) {
            return CFW_ERROR_WOULDBLOCK;
        } else {
            conn->failed = 1;
            return CFW_ERROR_IO;
        }
    }
    st = cfw_buffer_append(&conn->in, buffer, got);
    if (st != CFW_OK) {
        return cfw_h2_conn_fail(conn, CFW_H2_ERR_INTERNAL_ERROR, st);
    }
    return CFW_OK;
}

static void cfw_h2_settings_fill_payload(const cfw_http2_settings_t *s,
                                         unsigned char *out)
{
    /* Written manually to keep C89-friendly layout; six 6-octet
     * entries: id(2) + value(4). */
    {
        unsigned char *p = out;
        uint32_t v;
        v = s->header_table_size;
        *p++ = 0; *p++ = 1;
        *p++ = (unsigned char)(v >> 24); *p++ = (unsigned char)(v >> 16);
        *p++ = (unsigned char)(v >> 8); *p++ = (unsigned char)v;
        v = s->enable_push;
        *p++ = 0; *p++ = 2;
        *p++ = (unsigned char)(v >> 24); *p++ = (unsigned char)(v >> 16);
        *p++ = (unsigned char)(v >> 8); *p++ = (unsigned char)v;
        v = s->max_concurrent_streams;
        *p++ = 0; *p++ = 3;
        *p++ = (unsigned char)(v >> 24); *p++ = (unsigned char)(v >> 16);
        *p++ = (unsigned char)(v >> 8); *p++ = (unsigned char)v;
        v = s->initial_window_size;
        *p++ = 0; *p++ = 4;
        *p++ = (unsigned char)(v >> 24); *p++ = (unsigned char)(v >> 16);
        *p++ = (unsigned char)(v >> 8); *p++ = (unsigned char)v;
        v = s->max_frame_size;
        *p++ = 0; *p++ = 5;
        *p++ = (unsigned char)(v >> 24); *p++ = (unsigned char)(v >> 16);
        *p++ = (unsigned char)(v >> 8); *p++ = (unsigned char)v;
        v = s->max_header_list_size;
        *p++ = 0; *p++ = 6;
        *p++ = (unsigned char)(v >> 24); *p++ = (unsigned char)(v >> 16);
        *p++ = (unsigned char)(v >> 8); *p++ = (unsigned char)v;
    }
}

cfw_status_t cfw_http2_conn_init(cfw_http2_conn_t *conn, cfw_fd_t *fd,
                                 const cfw_http2_conn_options_t *options)
{
    cfw_status_t status;
    cfw_hpack_decoder_options_t hopts;
    unsigned char settings_payload[36];
    cfw_http2_settings_t local;

    if (conn == NULL || fd == NULL || options == NULL ||
        options->max_out_size == 0 || !cfw_fd_valid(fd) ||
        (options->upgrade_settings_size != 0 &&
         (options->upgrade_settings == NULL ||
          options->upgrade_settings_size % 6u != 0))) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }

    memset(conn, 0, sizeof(*conn));
    cfw_fd_init(&conn->fd);

    /* Local settings with RFC defaults for unset fields. */
    local = options->local_settings;
    if (local.header_table_size == 0) {
        local.header_table_size = 4096;
    }
    if (local.initial_window_size == 0) {
        local.initial_window_size = 65535;
    }
    if (local.max_frame_size == 0) {
        local.max_frame_size = CFW_H2_DEFAULT_MAX_FRAME_SIZE;
    }
    conn->our_max_frame_size = local.max_frame_size;
    conn->our_max_streams = options->max_streams != 0
                               ? options->max_streams
                               : (local.max_concurrent_streams != 0
                                      ? local.max_concurrent_streams
                                      : CFW_H2_DEFAULT_MAX_STREAMS);
    /* The smaller of the two caps wins (see options docs). */
    if (local.max_concurrent_streams != 0 &&
        local.max_concurrent_streams < conn->our_max_streams) {
        conn->our_max_streams = local.max_concurrent_streams;
    }
    /* Advertise the enforced limit: a literal 0 on the wire tells
     * the peer no streams may be opened (RFC 9113 6.5.2), so unset
     * fields must be normalized before SETTINGS is serialized. */
    local.max_concurrent_streams = conn->our_max_streams;
    conn->local = local;
    conn->max_header_block = options->max_header_block != 0
                                 ? options->max_header_block
                                 : CFW_H2_DEFAULT_MAX_HEADER_BLOCK;
    conn->max_header_fields = options->max_header_fields != 0
                                  ? options->max_header_fields
                                  : CFW_H2_DEFAULT_MAX_HEADER_FIELDS;
    conn->max_out_size = options->max_out_size;
    conn->transport = options->transport;
    /* Replenish threshold tracks OUR advertised receive window: send
     * WINDOW_UPDATE once half of it has been consumed (bounded). */
    conn->window_threshold =
        (uint32_t)(local.initial_window_size / 2u >
                           CFW_H2_WINDOW_REPLENISH_MAX
                       ? CFW_H2_WINDOW_REPLENISH_MAX
                       : (local.initial_window_size / 2u != 0
                              ? local.initial_window_size / 2u
                              : 1u));

    /* Peer settings start at RFC defaults; the peer's SETTINGS frame
     * adjusts them (INITIAL_WINDOW_SIZE delta semantics). */
    conn->peer.header_table_size = 4096;
    conn->peer.enable_push = 1;
    conn->peer.max_concurrent_streams = 0xFFFFFFFFu;
    conn->peer.initial_window_size = 65535;
    conn->peer.max_frame_size = CFW_H2_DEFAULT_MAX_FRAME_SIZE;
    conn->peer.max_header_list_size = 0;
    conn->conn_in_window = (int64_t)local.initial_window_size;
    conn->conn_out_window = 65535; /* peer default until SETTINGS */

    /* h2c Upgrade: HTTP2-Settings is the peer's first SETTINGS
     * payload; apply it before the client preface's own SETTINGS
     * frame so window/header limits are correct from the start. */
    if (options->upgrade_settings_size != 0) {
        status = cfw_h2_conn_apply_settings(
            conn, options->upgrade_settings,
            options->upgrade_settings_size);
        if (status != CFW_OK) {
            return status;
        }
    }

    status = cfw_buffer_init(&conn->in);
    if (status != CFW_OK) {
        return status;
    }
    status = cfw_buffer_init(&conn->out);
    if (status != CFW_OK) {
        cfw_buffer_free(&conn->in);
        return status;
    }
    status = cfw_buffer_init(&conn->data_scratch);
    if (status != CFW_OK) {
        cfw_buffer_free(&conn->in);
        cfw_buffer_free(&conn->out);
        return status;
    }
    status = cfw_buffer_init(&conn->blk_scratch);
    if (status != CFW_OK) {
        cfw_buffer_free(&conn->in);
        cfw_buffer_free(&conn->out);
        cfw_buffer_free(&conn->data_scratch);
        return status;
    }

    memset(&hopts, 0, sizeof(hopts));
    hopts.max_table_size = local.header_table_size;
    hopts.max_decoded_bytes = conn->max_header_block * 2u;
    status = cfw_hpack_decoder_create(&conn->hpack_dec, &hopts);
    if (status != CFW_OK) {
        cfw_buffer_free(&conn->in);
        cfw_buffer_free(&conn->out);
        cfw_buffer_free(&conn->data_scratch);
        cfw_buffer_free(&conn->blk_scratch);
        return status;
    }

    conn->fd.handle = cfw_fd_release(fd);
    conn->state = CFW_H2_STATE_PREFACE;

    /* Queue our SETTINGS frame immediately (RFC 7540 3.5: the
     * server sends its connection preface as a SETTINGS frame). */
    cfw_h2_settings_fill_payload(&local, settings_payload);
    status = cfw_h2_conn_queue_frame(conn, CFW_H2_FRAME_SETTINGS, 0, 0,
                                     settings_payload,
                                     sizeof(settings_payload));
    if (status != CFW_OK) {
        cfw_http2_conn_free(conn);
        return status;
    }
    return CFW_OK;
}

void cfw_http2_conn_free(cfw_http2_conn_t *conn)
{
    size_t i;
    if (conn == NULL) {
        return;
    }
    cfw_fd_close(&conn->fd);
    cfw_buffer_free(&conn->in);
    cfw_buffer_free(&conn->out);
    cfw_buffer_free(&conn->data_scratch);
    cfw_buffer_free(&conn->blk_scratch);
    if (conn->streams != NULL) {
        for (i = 0; i < conn->stream_count; i++) {
            cfw_buffer_free(&conn->streams[i].frag);
        }
        free(conn->streams);
    }
    free(conn->hdr_scratch);
    cfw_hpack_decoder_destroy(conn->hpack_dec);
    cfw_hpack_encoder_destroy(conn->hpack_enc);
    memset(conn, 0, sizeof(*conn));
    cfw_fd_init(&conn->fd);
}

cfw_status_t cfw_http2_conn_next_event(cfw_http2_conn_t *conn,
                                       cfw_http2_event_t *event)
{
    cfw_status_t st;

    if (conn == NULL || event == NULL) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }

    /* Drains queued simple events (STREAM_END etc.) first — they
     * stay valid even if the connection has since failed. */
    if (cfw_h2_pending_pop(conn, event)) {
        return CFW_OK;
    }
    if (!cfw_fd_valid(&conn->fd) || conn->failed) {
        return CFW_ERROR_WOULDBLOCK;
    }

    for (;;) {
        st = cfw_h2_conn_pump(conn);
        if (st == CFW_OK) {
            *event = conn->cur;
            memset(&conn->cur, 0, sizeof(conn->cur));
            return CFW_OK;
        }
        if (st != CFW_ERROR_WOULDBLOCK) {
            return st;
        }
        if (conn->input_closed || conn->failed) {
            return CFW_ERROR_WOULDBLOCK;
        }
        st = cfw_h2_conn_read_more(conn);
        if (st == CFW_OK) {
            continue;
        }
        if (st == CFW_ERROR_WOULDBLOCK) {
            return CFW_ERROR_WOULDBLOCK;
        }
        return st;
    }
}

cfw_status_t cfw_http2_conn_flush(cfw_http2_conn_t *conn)
{
    if (conn == NULL) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    if (!cfw_fd_valid(&conn->fd)) {
        return CFW_OK;
    }
    while (conn->out_pos < conn->out.size) {
        if (conn->transport != NULL && conn->transport->write != NULL) {
            size_t done = 0;
            cfw_status_t tst =
                conn->transport->write(conn->transport->user,
                                       conn->out.data + conn->out_pos,
                                       conn->out.size - conn->out_pos,
                                       &done);
            if (tst == CFW_OK && done > 0) {
                conn->out_pos += done;
                continue;
            }
            if (tst == CFW_ERROR_WOULDBLOCK) {
                return CFW_ERROR_WOULDBLOCK;
            }
            return CFW_ERROR_IO;
        }
        {
            size_t sent = 0;
            cfw_status_t sst = cfw_net_send(
                &conn->fd, conn->out.data + conn->out_pos,
                conn->out.size - conn->out_pos, &sent);
            if (sst == CFW_OK && sent > 0) {
                conn->out_pos += sent;
                continue;
            }
            if (sst == CFW_ERROR_WOULDBLOCK) {
                return CFW_ERROR_WOULDBLOCK;
            }
            return CFW_ERROR_IO;
        }
    }
    conn->out.size = 0;
    conn->out_pos = 0;
    if (conn->close_after_write) {
        cfw_h2_conn_do_close(conn);
    }
    return CFW_OK;
}

size_t cfw_http2_conn_pending_out(const cfw_http2_conn_t *conn)
{
    if (conn == NULL) {
        return 0;
    }
    return conn->out.size - conn->out_pos;
}

int cfw_http2_conn_is_closed(const cfw_http2_conn_t *conn)
{
    return conn == NULL || !cfw_fd_valid(&conn->fd);
}

void cfw_http2_conn_close_after_write(cfw_http2_conn_t *conn)
{
    if (conn == NULL) {
        return;
    }
    if (!conn->goaway_queued && !conn->failed) {
        (void)cfw_h2_conn_queue_goaway(conn, CFW_H2_ERR_NO_ERROR);
    }
    conn->close_after_write = 1;
}

void cfw_http2_conn_close(cfw_http2_conn_t *conn)
{
    if (conn == NULL) {
        return;
    }
    cfw_h2_conn_do_close(conn);
}

int cfw_http2_conn_peer_settings(const cfw_http2_conn_t *conn,
                                 cfw_http2_settings_t *out)
{
    if (conn == NULL || out == NULL || !conn->peer_settings_seen) {
        return 0;
    }
    *out = conn->peer;
    return 1;
}

/* --- Response serialization (Phase B2) --- */

static cfw_hpack_encoder_t *cfw_h2_ensure_encoder(cfw_http2_conn_t *conn)
{
    cfw_hpack_encoder_options_t opts;
    cfw_status_t st;

    if (conn->hpack_enc != NULL) {
        return conn->hpack_enc;
    }
    memset(&opts, 0, sizeof(opts));
    opts.max_table_size = conn->peer.header_table_size;
    st = cfw_hpack_encoder_create(&conn->hpack_enc, &opts);
    if (st != CFW_OK) {
        return NULL;
    }
    return conn->hpack_enc;
}

/* Compacts the outbound buffer and reports whether `need` more bytes
 * fit under max_out_size. */
static int cfw_h2_conn_out_room(cfw_http2_conn_t *conn, size_t need)
{
    size_t logical;
    if (conn->out_pos != 0) {
        memmove(conn->out.data, conn->out.data + conn->out_pos,
                conn->out.size - conn->out_pos);
        conn->out.size -= conn->out_pos;
        conn->out_pos = 0;
    }
    logical = conn->out.size;
    return need <= conn->max_out_size &&
           logical <= conn->max_out_size - need;
}

/* Marks local END_STREAM sent; closes the stream when the remote
 * side already ended too. */
static void cfw_h2_stream_local_end(cfw_h2_stream_t *s)
{
    s->local_end = 1;
    if (s->state == CFW_H2_STREAM_HALF_CLOSED_REMOTE) {
        s->state = CFW_H2_STREAM_CLOSED;
    }
}

static cfw_status_t cfw_h2_conn_send_header_block(
    cfw_http2_conn_t *conn, cfw_h2_stream_t *s,
    const cfw_buffer_t *block, int end_stream)
{
    size_t cap = conn->peer.max_frame_size;
    size_t off = 0;
    cfw_status_t st;

    if (block->size <= cap) {
        st = cfw_h2_conn_queue_frame(
            conn, CFW_H2_FRAME_HEADERS,
            (uint8_t)((end_stream ? CFW_H2_FLAG_END_STREAM : 0) |
                      CFW_H2_FLAG_END_HEADERS),
            s->id, block->size ? block->data : NULL, block->size);
        if (st != CFW_OK) {
            return st;
        }
    } else {
        /* HEADERS carries END_STREAM but not END_HEADERS; the final
         * CONTINUATION carries END_HEADERS (RFC 9113 6.2, 6.10). */
        st = cfw_h2_conn_queue_frame(
            conn, CFW_H2_FRAME_HEADERS,
            (uint8_t)(end_stream ? CFW_H2_FLAG_END_STREAM : 0), s->id,
            block->data, cap);
        if (st != CFW_OK) {
            return st;
        }
        off = cap;
        for (;;) {
            size_t chunk = block->size - off;
            int last;
            if (chunk > cap) {
                chunk = cap;
            }
            last = (off + chunk == block->size);
            st = cfw_h2_conn_queue_frame(
                conn, CFW_H2_FRAME_CONTINUATION,
                (uint8_t)(last ? CFW_H2_FLAG_END_HEADERS : 0), s->id,
                (const unsigned char *)block->data + off, chunk);
            if (st != CFW_OK) {
                return st;
            }
            off += chunk;
            if (last) {
                break;
            }
        }
    }
    if (end_stream) {
        cfw_h2_stream_local_end(s);
    }
    return CFW_OK;
}

cfw_status_t cfw_http2_conn_send_response_headers(
    cfw_http2_conn_t *conn, uint32_t stream_id, cfw_strview_t status,
    const cfw_hpack_header_t *headers, size_t header_count,
    int end_stream)
{
    cfw_h2_stream_t *s;
    cfw_hpack_encoder_t *enc;
    cfw_hpack_header_t pseudo;
    size_t i;
    size_t total_need;
    cfw_status_t st;

    if (conn == NULL || status.data == NULL || status.size == 0 ||
        (headers == NULL && header_count != 0)) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    s = cfw_h2_stream_find(conn, stream_id);
    if (s == NULL ||
        (s->state != CFW_H2_STREAM_OPEN &&
         s->state != CFW_H2_STREAM_HALF_CLOSED_REMOTE) ||
        s->local_end) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    enc = cfw_h2_ensure_encoder(conn);
    if (enc == NULL) {
        return CFW_ERROR_NOMEM;
    }

    /* Encode :status then the caller's fields into blk_scratch.
     * Upper bound per field: name+value+16 covers index prefixes,
     * string-length prefixes, and table bookkeeping. */
    cfw_buffer_clear(&conn->blk_scratch);
    pseudo.name.data = ":status";
    pseudo.name.size = 7;
    pseudo.value = status;
    total_need = status.size + 16;
    for (i = 0; i < header_count; i++) {
        total_need += headers[i].name.size + headers[i].value.size + 16;
    }
    st = cfw_buffer_reserve(&conn->blk_scratch, total_need);
    if (st != CFW_OK) {
        return st;
    }
    {
        size_t w = 0;
        st = cfw_hpack_encode_header(enc, pseudo.name, pseudo.value,
                                     conn->blk_scratch.data,
                                     conn->blk_scratch.capacity, &w);
        if (st != CFW_OK) {
            return st;
        }
        conn->blk_scratch.size = w;
    }
    for (i = 0; i < header_count; i++) {
        size_t w = 0;
        size_t need = conn->blk_scratch.size +
                      headers[i].name.size + headers[i].value.size + 16;
        if (need > conn->blk_scratch.capacity) {
            st = cfw_buffer_reserve(&conn->blk_scratch, need);
            if (st != CFW_OK) {
                return st;
            }
        }
        st = cfw_hpack_encode_header(
            enc, headers[i].name, headers[i].value,
            conn->blk_scratch.data + conn->blk_scratch.size,
            conn->blk_scratch.capacity - conn->blk_scratch.size, &w);
        if (st != CFW_OK) {
            return st;
        }
        conn->blk_scratch.size += w;
    }

    /* Pre-flight the whole frame sequence so a full outbound queue
     * fails atomically instead of emitting a partial header block. */
    {
        size_t cap = conn->peer.max_frame_size;
        size_t total;
        if (conn->blk_scratch.size <= cap) {
            total = CFW_H2_FRAME_HEADER_SIZE + conn->blk_scratch.size;
        } else {
            size_t rem = conn->blk_scratch.size - cap;
            total = CFW_H2_FRAME_HEADER_SIZE + cap;
            while (rem > 0) {
                size_t c = rem > cap ? cap : rem;
                total += CFW_H2_FRAME_HEADER_SIZE + c;
                rem -= c;
            }
        }
        if (!cfw_h2_conn_out_room(conn, total)) {
            return CFW_ERROR_OVERFLOW;
        }
    }
    return cfw_h2_conn_send_header_block(conn, s, &conn->blk_scratch,
                                         end_stream);
}

cfw_status_t cfw_http2_conn_send_data(cfw_http2_conn_t *conn,
                                      uint32_t stream_id,
                                      const void *data, size_t size,
                                      int end_stream, size_t *accepted)
{
    cfw_h2_stream_t *s;
    const unsigned char *p;
    size_t done = 0;
    cfw_status_t st = CFW_OK;

    if (conn == NULL || accepted == NULL ||
        (data == NULL && size != 0)) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    *accepted = 0;
    s = cfw_h2_stream_find(conn, stream_id);
    if (s == NULL ||
        (s->state != CFW_H2_STREAM_OPEN &&
         s->state != CFW_H2_STREAM_HALF_CLOSED_REMOTE) ||
        s->local_end) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    p = (const unsigned char *)data;

    if (size == 0) {
        if (end_stream) {
            /* Empty DATA frame carrying END_STREAM. */
            st = cfw_h2_conn_queue_frame(conn, CFW_H2_FRAME_DATA,
                                         CFW_H2_FLAG_END_STREAM,
                                         stream_id, NULL, 0);
            if (st != CFW_OK) {
                return st;
            }
            cfw_h2_stream_local_end(s);
        }
        return CFW_OK;
    }

    while (done < size) {
        int64_t room_stream = s->out_window;
        int64_t room_conn = conn->conn_out_window;
        int64_t room = room_stream < room_conn ? room_stream : room_conn;
        size_t chunk;
        size_t frame_cap = conn->peer.max_frame_size;
        uint8_t flags;

        if (room <= 0) {
            break; /* window exhausted: wait for SEND_WINDOW */
        }
        chunk = size - done;
        if ((int64_t)chunk > room) {
            chunk = (size_t)room;
        }
        if (chunk > frame_cap) {
            chunk = frame_cap;
        }
        flags = (uint8_t)((done + chunk == size && end_stream)
                              ? CFW_H2_FLAG_END_STREAM
                              : 0);
        /* Queue atomically: each DATA frame is independent, so a
         * queue-full stop leaves only complete frames behind. */
        if (!cfw_h2_conn_out_room(
                conn, CFW_H2_FRAME_HEADER_SIZE + chunk)) {
            if (done == 0) {
                return CFW_ERROR_OVERFLOW;
            }
            break;
        }
        st = cfw_h2_conn_queue_frame(conn, CFW_H2_FRAME_DATA, flags,
                                     stream_id, p + done, chunk);
        if (st != CFW_OK) {
            if (done == 0) {
                return st;
            }
            break;
        }
        s->out_window -= (int64_t)chunk;
        conn->conn_out_window -= (int64_t)chunk;
        done += chunk;
        if (done == size) {
            break;
        }
    }
    *accepted = done;
    if (done == size && end_stream) {
        cfw_h2_stream_local_end(s);
    }
    return CFW_OK;
}
