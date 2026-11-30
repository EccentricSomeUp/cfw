/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

/*
 * Stateful event-sequence fuzz target for cfw_http1_conn (roadmap:
 * "stateful event-sequence fuzzing"). Unlike fuzz_http1_conn, which
 * feeds one byte stream, this interprets the input as a script of
 * peer actions so interleavings the byte stream cannot express are
 * reachable:
 *
 *   send head fragment -> half body -> orderly EOF (SHUT_WR)
 *   -> pipelined second request -> abrupt peer close
 *
 * Script format: a sequence of actions
 *
 *   [op:1][len:2 little-endian][payload:len]
 *
 * op & 3 selects the action:
 *   0 SEND  - write payload bytes to the peer (dribbled out across
 *             pump iterations so socket backpressure is exercised)
 *   1 EOF   - shutdown(SHUT_WR) on the peer: orderly half-close
 *             mid-message
 *   2 CLOSE - close the peer fd entirely: abrupt teardown
 *   3 WAIT  - consume an iteration boundary with no new input,
 *             letting the conn drain events before the next action
 *
 * len is capped at the remaining input; unknown/short trailing bytes
 * simply end the script. Once the script is exhausted the target
 * keeps pumping until the conn closes or goes idle, matching
 * fuzz_http1_conn's termination behavior.
 */

#include "test_loopback.h"

#include <cfw/cfw.h>

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "fuzz_mutate.h"

#define CFW_FUZZ_SEQ_MAX_INPUT (64u * 1024u)
#define CFW_FUZZ_SEQ_MAX_ITERS 60000
#define CFW_FUZZ_SEQ_HDR 3u

static const char cfw_fuzz_seq_response[] =
    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";

enum {
    CFW_FUZZ_SEQ_OP_SEND = 0,
    CFW_FUZZ_SEQ_OP_EOF = 1,
    CFW_FUZZ_SEQ_OP_CLOSE = 2,
    CFW_FUZZ_SEQ_OP_WAIT = 3
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    cfw_fd_t pair[2];
    cfw_http1_conn_t conn;
    cfw_http1_conn_options_t options;
    const uint8_t *cursor = data;
    const uint8_t *end = data + size;
    const uint8_t *pending = NULL;
    size_t pending_len = 0;
    int peer_open = 1;
    int peer_eof = 0;
    int closed = 0;
    int idle = 0;
    int iters;

    if (size == 0 || size > CFW_FUZZ_SEQ_MAX_INPUT ||
        cfw_test_socketpair(pair) != CFW_OK) {
        return 0;
    }

    memset(&options, 0, sizeof(options));
    options.http.max_head_size = 8192;
    options.http.max_body_size = 65536;
    options.http.max_pending_size = 1u << 20;
    options.max_out_size = 8192;
    if (cfw_http1_conn_init(&conn, &pair[0], &options) != CFW_OK) {
        cfw_fd_close(&pair[0]);
        cfw_fd_close(&pair[1]);
        return 0;
    }

    for (iters = 0; iters < CFW_FUZZ_SEQ_MAX_ITERS && !closed; iters++) {
        cfw_http1_event_t event;
        unsigned char drain[2048];
        size_t got = 0;
        cfw_status_t st;

        /* Stage the next peer action when nothing is in flight. */
        if (pending_len == 0 && peer_open && cursor < end) {
            size_t left = (size_t)(end - cursor);
            unsigned op;
            size_t len;

            if (left < CFW_FUZZ_SEQ_HDR) {
                cursor = end; /* truncated header: end the script */
            } else {
                op = cursor[0] & 3u;
                len = (size_t)cursor[1] |
                      ((size_t)cursor[2] << 8);
                cursor += CFW_FUZZ_SEQ_HDR;
                left -= CFW_FUZZ_SEQ_HDR;
                if (len > left) {
                    len = left;
                }
                switch (op) {
                case CFW_FUZZ_SEQ_OP_SEND:
                    pending = cursor;
                    pending_len = len;
                    break;
                case CFW_FUZZ_SEQ_OP_EOF:
                    if (!peer_eof) {
#if CFW_PLATFORM_WINDOWS
                        shutdown((intptr_t)pair[1].handle, SD_SEND);
#else
                        shutdown((int)pair[1].handle, SHUT_WR);
#endif
                        peer_eof = 1;
                    }
                    break;
                case CFW_FUZZ_SEQ_OP_CLOSE:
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

        st = cfw_http1_conn_next_event(&conn, &event);
        if (st == CFW_ERROR_WOULDBLOCK) {
            (void)cfw_http1_conn_flush(&conn);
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
        case CFW_HTTP1_EV_MESSAGE_DONE:
            (void)cfw_http1_conn_queue(&conn, cfw_fuzz_seq_response,
                                       sizeof(cfw_fuzz_seq_response) - 1);
            (void)cfw_http1_conn_flush(&conn);
            break;
        case CFW_HTTP1_EV_ERROR:
            closed = 1;
            break;
        default:
            break;
        }
        if (cfw_http1_conn_is_closed(&conn)) {
            closed = 1;
        }
    }

    /* conn owns pair[0] (released at init); conn_free closes it.
     * pair[1] may already be closed by a CLOSE action. */
    cfw_http1_conn_free(&conn);
    if (peer_open) {
        cfw_fd_close(&pair[1]);
    }
    return 0;
}

size_t LLVMFuzzerCustomMutator(uint8_t *data, size_t size,
                               size_t max_size, unsigned int seed)
{
    return cfw_fuzz_mutate(data, size, max_size, (uint64_t)seed,
                           CFW_FUZZ_FAMILY_HTTP);
}

size_t LLVMFuzzerCustomCrossOver(const uint8_t *d1, size_t s1,
                               const uint8_t *d2, size_t s2,
                               uint8_t *out, size_t max_out,
                               unsigned int seed)
{
    return cfw_fuzz_crossover(d1, s1, d2, s2, out, max_out,
                              (uint64_t)seed, CFW_FUZZ_FAMILY_HTTP);
}
