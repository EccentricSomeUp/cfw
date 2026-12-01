/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

/*
 * Stateful event-sequence fuzz target for cfw_http2_conn — the HTTP/2
 * counterpart of fuzz_http1_seq.c (roadmap: "stateful
 * event-sequence fuzzing"). The input is the same action script:
 *
 *   [op:1][len:2 little-endian][payload:len]
 *
 * op & 3 selects the action:
 *   0 SEND  - write payload bytes to the peer (dribbled out across
 *             pump iterations so socket backpressure is exercised)
 *   1 EOF   - shutdown(SHUT_WR) on the peer: orderly half-close
 *             mid-stream
 *   2 CLOSE - close the peer fd entirely: abrupt teardown
 *   3 WAIT  - consume an iteration boundary with no new input,
 *             letting the conn drain events before the next action
 *
 * Payloads are raw HTTP/2 bytes: the client preface, SETTINGS,
 * HEADERS/DATA/RST_STREAM/WINDOW_UPDATE/GOAWAY/PING frames, and
 * arbitrary mutations thereof. Interleavings unreachable from a flat
 * byte stream — half a header block then EOF, RST mid-body, GOAWAY
 * between streams, WINDOW_UPDATE-starved responses — are reachable
 * here.
 *
 * The target also acts as a minimal server: each completed request
 * header block triggers a canned 200 response whose body exceeds the
 * default flow-control window, so send_data retries, SEND_WINDOW
 * events, and stream teardown paths are exercised continuously.
 */

#include "test_loopback.h"

#include <cfw/cfw.h>

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "fuzz_mutate.h"

#define CFW_FUZZ_H2_SEQ_MAX_INPUT (64u * 1024u)
#define CFW_FUZZ_H2_SEQ_MAX_ITERS 60000
#define CFW_FUZZ_H2_SEQ_HDR 3u
#define CFW_FUZZ_H2_MAX_PENDING 16
/* Larger than the default 65535 stream/connection windows so every
 * response exercises WINDOW_UPDATE-driven retries. */
#define CFW_FUZZ_H2_BODY_SIZE 70000u

enum {
    CFW_FUZZ_H2_OP_SEND = 0,
    CFW_FUZZ_H2_OP_EOF = 1,
    CFW_FUZZ_H2_OP_CLOSE = 2,
    CFW_FUZZ_H2_OP_WAIT = 3
};

typedef struct cfw_fuzz_h2_stream {
    uint32_t sid;
    size_t off;   /* body bytes already accepted by send_data */
    int headers;  /* response headers queued */
} cfw_fuzz_h2_stream_t;

static unsigned char cfw_fuzz_h2_body[CFW_FUZZ_H2_BODY_SIZE];
static int cfw_fuzz_h2_body_ready;

static void cfw_fuzz_h2_body_init(void)
{
    size_t i;
    if (cfw_fuzz_h2_body_ready) {
        return;
    }
    for (i = 0; i < CFW_FUZZ_H2_BODY_SIZE; i++) {
        cfw_fuzz_h2_body[i] =
            (unsigned char)((i * 131u + (i >> 3)) & 0xffu);
    }
    cfw_fuzz_h2_body_ready = 1;
}

static cfw_fuzz_h2_stream_t *cfw_fuzz_h2_stream_find(
    cfw_fuzz_h2_stream_t *streams, size_t n, uint32_t sid)
{
    size_t i;
    for (i = 0; i < n; i++) {
        if (streams[i].sid == sid) {
            return &streams[i];
        }
    }
    return NULL;
}

static void cfw_fuzz_h2_stream_drop(cfw_fuzz_h2_stream_t *streams,
                                    size_t n, uint32_t sid)
{
    cfw_fuzz_h2_stream_t *s = cfw_fuzz_h2_stream_find(streams, n, sid);
    if (s != NULL) {
        s->sid = 0;
    }
}

/* Queues response progress for every tracked stream: headers once,
 * then body chunks until the flow-control window or the output queue
 * stalls. Mirrors the http2_app pump contract: send_data is called
 * with end_stream armed on the tail; the conn only emits END_STREAM
 * once the offered span is fully consumed, so partial accepts are
 * safe to retry. */
static void cfw_fuzz_h2_pump(cfw_http2_conn_t *conn,
                             cfw_fuzz_h2_stream_t *streams, size_t n)
{
    static const char status[] = "200";
    static const char hname[] = "content-type";
    static const char hval[] = "text/plain";
    cfw_hpack_header_t hdr;
    cfw_strview_t status_sv, name_sv, val_sv;
    size_t i;

    cfw_fuzz_h2_body_init();
    cfw_strview_from_cstr(&status_sv, status);
    cfw_strview_from_cstr(&name_sv, hname);
    cfw_strview_from_cstr(&val_sv, hval);
    hdr.name = name_sv;
    hdr.value = val_sv;

    for (i = 0; i < n; i++) {
        cfw_fuzz_h2_stream_t *s = &streams[i];
        int guard = 0;
        if (s->sid == 0) {
            continue;
        }
        if (!s->headers) {
            if (cfw_http2_conn_send_response_headers(conn, s->sid,
                                                     status_sv, &hdr, 1,
                                                     0) != CFW_OK) {
                s->sid = 0; /* stream gone or not respondable */
                continue;
            }
            s->headers = 1;
        }
        while (s->off < CFW_FUZZ_H2_BODY_SIZE && guard++ < 8) {
            size_t accepted = 0;
            cfw_status_t st = cfw_http2_conn_send_data(
                conn, s->sid, cfw_fuzz_h2_body + s->off,
                CFW_FUZZ_H2_BODY_SIZE - s->off, 1, &accepted);
            if (st == CFW_ERROR_OVERFLOW) {
                break; /* output queue full: flush drains it */
            }
            if (st != CFW_OK || accepted == 0) {
                if (st != CFW_OK) {
                    s->sid = 0;
                }
                break;
            }
            s->off += accepted;
        }
        if (s->off >= CFW_FUZZ_H2_BODY_SIZE) {
            s->sid = 0; /* END_STREAM was armed on the final chunk */
        }
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    cfw_fd_t pair[2];
    cfw_http2_conn_t conn;
    cfw_http2_conn_options_t options;
    cfw_fuzz_h2_stream_t streams[CFW_FUZZ_H2_MAX_PENDING];
    const uint8_t *cursor = data;
    const uint8_t *end = data + size;
    const uint8_t *pending = NULL;
    size_t pending_len = 0;
    int peer_open = 1;
    int peer_eof = 0;
    int closed = 0;
    int idle = 0;
    int iters;

    if (size == 0 || size > CFW_FUZZ_H2_SEQ_MAX_INPUT ||
        cfw_test_socketpair(pair) != CFW_OK) {
        return 0;
    }

    memset(&options, 0, sizeof(options));
    options.max_out_size = 65536;
    if (cfw_http2_conn_init(&conn, &pair[0], &options) != CFW_OK) {
        cfw_fd_close(&pair[0]);
        cfw_fd_close(&pair[1]);
        return 0;
    }
    memset(streams, 0, sizeof(streams));

    for (iters = 0; iters < CFW_FUZZ_H2_SEQ_MAX_ITERS && !closed; iters++) {
        cfw_http2_event_t event;
        unsigned char drain[2048];
        size_t got = 0;
        cfw_status_t st;

        /* Stage the next peer action when nothing is in flight. */
        if (pending_len == 0 && peer_open && cursor < end) {
            size_t left = (size_t)(end - cursor);
            unsigned op;
            size_t len;

            if (left < CFW_FUZZ_H2_SEQ_HDR) {
                cursor = end; /* truncated header: end the script */
            } else {
                op = cursor[0] & 3u;
                len = (size_t)cursor[1] |
                      ((size_t)cursor[2] << 8);
                cursor += CFW_FUZZ_H2_SEQ_HDR;
                left -= CFW_FUZZ_H2_SEQ_HDR;
                if (len > left) {
                    len = left;
                }
                switch (op) {
                case CFW_FUZZ_H2_OP_SEND:
                    pending = cursor;
                    pending_len = len;
                    break;
                case CFW_FUZZ_H2_OP_EOF:
                    if (!peer_eof) {
#if CFW_PLATFORM_WINDOWS
                        shutdown((intptr_t)pair[1].handle, SD_SEND);
#else
                        shutdown((int)pair[1].handle, SHUT_WR);
#endif
                        peer_eof = 1;
                    }
                    break;
                case CFW_FUZZ_H2_OP_CLOSE:
                    cfw_fd_close(&pair[1]);
                    peer_open = 0;
                    break;
                default: /* WAIT */
                    break;
                }
                cursor += len;
            }
        }

        /* Dribble pending SEND bytes to the peer. */
        if (pending_len != 0) {
            size_t want = pending_len > 512 ? 512 : pending_len;
            size_t chunk = 0;
            st = cfw_net_send(&pair[1], pending, want, &chunk);
            if (st == CFW_OK) {
                pending += chunk;
                pending_len -= chunk;
            } else if (st != CFW_ERROR_WOULDBLOCK) {
                pending_len = 0;
                pending = NULL;
            }
        }

        /* Drain whatever the conn wrote so its send buffer never
         * fills and stalls the pump. */
        for (;;) {
            st = cfw_net_recv(&pair[1], drain, sizeof(drain), &got);
            if (st != CFW_OK || got == 0) {
                break;
            }
        }

        st = cfw_http2_conn_next_event(&conn, &event);
        if (st == CFW_ERROR_WOULDBLOCK) {
            (void)cfw_http2_conn_flush(&conn);
            cfw_fuzz_h2_pump(&conn, streams,
                             sizeof(streams) / sizeof(streams[0]));
            /* Script exhausted and conn idle: further iterations can
             * never make progress. */
            if (cursor >= end && pending_len == 0 && ++idle > 500) {
                break;
            }
            continue;
        }
        idle = 0;
        if (st != CFW_OK) {
            break;
        }

        switch (event.kind) {
        case CFW_H2_EV_HEADERS: {
            cfw_fuzz_h2_stream_t *s =
                cfw_fuzz_h2_stream_find(streams,
                                        sizeof(streams) /
                                            sizeof(streams[0]),
                                        event.stream_id);
            if (s == NULL) {
                size_t i;
                for (i = 0; i < sizeof(streams) / sizeof(streams[0]);
                     i++) {
                    if (streams[i].sid == 0) {
                        streams[i].sid = event.stream_id;
                        streams[i].off = 0;
                        streams[i].headers = 0;
                        break;
                    }
                }
            }
            break;
        }
        case CFW_H2_EV_STREAM_RESET:
            cfw_fuzz_h2_stream_drop(streams,
                                    sizeof(streams) / sizeof(streams[0]),
                                    event.stream_id);
            break;
        case CFW_H2_EV_GOAWAY:
            /* No new streams accepted; keep pumping existing ones. */
            break;
        case CFW_H2_EV_ERROR:
            closed = 1;
            break;
        default:
            break;
        }
        cfw_fuzz_h2_pump(&conn, streams,
                         sizeof(streams) / sizeof(streams[0]));
        (void)cfw_http2_conn_flush(&conn);
        if (cfw_http2_conn_is_closed(&conn)) {
            closed = 1;
        }
    }

    /* conn owns pair[0] (released at init); conn_free closes it.
     * pair[1] may already be closed by a CLOSE action. */
    cfw_http2_conn_free(&conn);
    if (peer_open) {
        cfw_fd_close(&pair[1]);
    }
    return 0;
}

size_t LLVMFuzzerCustomMutator(uint8_t *data, size_t size,
                               size_t max_size, unsigned int seed)
{
    return cfw_fuzz_mutate(data, size, max_size, (uint64_t)seed,
                           CFW_FUZZ_FAMILY_H2);
}

size_t LLVMFuzzerCustomCrossOver(const uint8_t *d1, size_t s1,
                                 const uint8_t *d2, size_t s2,
                                 uint8_t *out, size_t max_out,
                                 unsigned int seed)
{
    return cfw_fuzz_crossover(d1, s1, d2, s2, out, max_out,
                              (uint64_t)seed, CFW_FUZZ_FAMILY_H2);
}
