/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

/*
 * HTTP/2 differential-oracle probe (testing roadmap, Phase 15).
 *
 * Reads a raw client->server byte stream on stdin (connection preface
 * plus HEADERS/DATA/RST_STREAM/WINDOW_UPDATE/GOAWAY/PING frames),
 * feeds it through an in-memory transport into cfw_http2_conn_t, and
 * prints a canonical event trace on stdout for tests/differential/
 * h2_diff.py to compare against python-h2.
 *
 * Output format (one token per line):
 *   EV HEADERS sid=<n>            followed by one HDR line per field
 *   HDR <name>: <value>           (non-printable bytes -> '?')
 *   EV DATA sid=<n> bytes=<n>
 *   EV STREAM_END sid=<n>
 *   EV STREAM_RESET sid=<n> err=<n>
 *   EV GOAWAY err=<n> last=<n>
 *   EV SEND_WINDOW sid=<n>
 *   EV ERROR err=<status>
 *   OUT <frame tokens mirroring python-h2 data_to_send output>
 *   STATUS <ok|error|closed>
 *
 * The trace deliberately mirrors what a strict RFC 9113 peer observes:
 * which streams produced a complete header list, which ended, which
 * were reset, which protocol frames the endpoint emitted, and whether
 * the connection itself survived. Exit status is always 0 — verdicts
 * are in the trace, not the exit code.
 */

#include "../unit/test_loopback.h"

#include <cfw/http2_conn.h>
#include <cfw/http2_frame.h>
#include <cfw/fd.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PROBE_MAX_OUT 65536u

/* Minimal in-memory transport: separate inbound and outbound byte
 * channels so the oracle can compare the protocol frames cfw emits
 * against python-h2's data_to_send. */
typedef struct probe_chan {
    unsigned char *data;
    size_t len;
    size_t cap;
    size_t pos; /* read cursor (inbound only) */
} probe_chan_t;

typedef struct probe_io {
    probe_chan_t in;
    probe_chan_t out;
} probe_io_t;

static cfw_status_t probe_read(void *user, void *buf, size_t size,
                               size_t *done)
{
    probe_chan_t *ch = &((probe_io_t *)user)->in;
    size_t avail = ch->len - ch->pos;
    size_t n = avail < size ? avail : size;

    *done = 0;
    if (n == 0) {
        return CFW_ERROR_WOULDBLOCK;
    }
    memcpy(buf, ch->data + ch->pos, n);
    ch->pos += n;
    *done = n;
    return CFW_OK;
}

static cfw_status_t probe_write(void *user, const void *data,
                                size_t size, size_t *done)
{
    probe_chan_t *ch = &((probe_io_t *)user)->out;
    unsigned char *nd;
    size_t ncap;

    *done = 0;
    if (ch->len + size > ch->cap) {
        ncap = ch->cap == 0 ? 4096 : ch->cap * 2;
        while (ncap < ch->len + size) {
            ncap *= 2;
        }
        nd = (unsigned char *)realloc(ch->data, ncap);
        if (nd == NULL) {
            return CFW_ERROR_NOMEM;
        }
        ch->data = nd;
        ch->cap = ncap;
    }
    memcpy(ch->data + ch->len, data, size);
    ch->len += size;
    *done = size;
    return CFW_OK;
}

static void probe_close(void *user)
{
    (void)user;
}

/* Walks the captured outbound byte stream as HTTP/2 frames and prints
 * one OUT line per protocol frame, matching the tokens h2_diff.py
 * derives from python-h2's data_to_send(). Partial trailing frames
 * are ignored (a blocked write would resume later; the oracle feeds
 * unbounded channels so this only occurs on truncated streams). */
static void probe_dump_outbound(const probe_chan_t *ch)
{
    size_t pos = 0;
    while (pos + 9 <= ch->len) {
        const unsigned char *h = ch->data + pos;
        uint32_t flen = ((uint32_t)h[0] << 16) | ((uint32_t)h[1] << 8) |
                       (uint32_t)h[2];
        uint8_t type = h[3];
        uint8_t flags = h[4];
        uint32_t sid = (((uint32_t)h[5] << 24) | ((uint32_t)h[6] << 16) |
                        ((uint32_t)h[7] << 8) | (uint32_t)h[8]) &
                       0x7FFFFFFFu;
        const unsigned char *p;
        if (flen > ch->len - pos - 9) {
            break; /* incomplete frame */
        }
        p = ch->data + pos + 9;
        switch (type) {
        case 0x4: /* SETTINGS */
            printf("OUT %s\n",
                   (flags & 0x1) ? "SETTINGS_ACK" : "SETTINGS");
            break;
        case 0x6: /* PING */
            printf("OUT %s\n",
                   (flags & 0x1) ? "PING_ACK" : "PING");
            break;
        case 0x8: /* WINDOW_UPDATE */
            if (flen >= 4) {
                uint32_t inc = (((uint32_t)p[0] << 24) |
                                ((uint32_t)p[1] << 16) |
                                ((uint32_t)p[2] << 8) | (uint32_t)p[3]) &
                               0x7FFFFFFFu;
                printf("OUT WINDOW_UPDATE sid=%u inc=%u\n", sid, inc);
            }
            break;
        case 0x3: /* RST_STREAM */
            if (flen >= 4) {
                uint32_t err = ((uint32_t)p[0] << 24) |
                               ((uint32_t)p[1] << 16) |
                               ((uint32_t)p[2] << 8) | (uint32_t)p[3];
                printf("OUT RST_STREAM sid=%u err=%u\n", sid, err);
            }
            break;
        case 0x7: /* GOAWAY */
            if (flen >= 8) {
                uint32_t last = (((uint32_t)p[0] << 24) |
                                 ((uint32_t)p[1] << 16) |
                                 ((uint32_t)p[2] << 8) | (uint32_t)p[3]) &
                                0x7FFFFFFFu;
                uint32_t err = ((uint32_t)p[4] << 24) |
                               ((uint32_t)p[5] << 16) |
                               ((uint32_t)p[6] << 8) | (uint32_t)p[7];
                printf("OUT GOAWAY err=%u last=%u\n", err, last);
            }
            break;
        default:
            printf("OUT OTHER type=%u\n", type);
            break;
        }
        pos += 9 + flen;
    }
}

static void print_sanitized(const unsigned char *data, size_t size)
{
    size_t i;
    for (i = 0; i < size; i++) {
        unsigned char c = data[i];
        putchar((c >= 0x20 && c < 0x7f) ? (int)c : '?');
    }
}

static void probe_print_event(const cfw_http2_event_t *ev)
{
    switch (ev->kind) {
    case CFW_H2_EV_HEADERS:
        printf("EV HEADERS sid=%u\n", ev->stream_id);
        {
            size_t i;
            for (i = 0; i < ev->header_count; i++) {
                printf("HDR ");
                print_sanitized((const unsigned char *)
                                ev->headers[i].name.data,
                                ev->headers[i].name.size);
                printf(": ");
                print_sanitized((const unsigned char *)
                                ev->headers[i].value.data,
                                ev->headers[i].value.size);
                printf("\n");
            }
        }
        break;
    case CFW_H2_EV_DATA:
        printf("EV DATA sid=%u bytes=%zu\n", ev->stream_id,
               ev->data_size);
        break;
    case CFW_H2_EV_STREAM_END:
        printf("EV STREAM_END sid=%u\n", ev->stream_id);
        break;
    case CFW_H2_EV_STREAM_RESET:
        printf("EV STREAM_RESET sid=%u err=%u\n", ev->stream_id,
               ev->error_code);
        break;
    case CFW_H2_EV_GOAWAY:
        printf("EV GOAWAY err=%u last=%u\n", ev->error_code,
               ev->last_stream_id);
        break;
    case CFW_H2_EV_SEND_WINDOW:
        printf("EV SEND_WINDOW sid=%u\n", ev->stream_id);
        break;
    case CFW_H2_EV_ERROR:
        printf("EV ERROR err=%u\n", ev->error_code);
        break;
    default:
        printf("EV UNKNOWN\n");
        break;
    }
}

int main(void)
{
    probe_io_t io;
    cfw_http1_transport_t transport;
    cfw_http2_conn_t conn;
    cfw_http2_conn_options_t options;
    cfw_fd_t pair[2];
    cfw_status_t st;
    const char *status = "ok";
    int fatal = 0;

    memset(&io, 0, sizeof(io));
    {
        size_t cap = 1 << 16;
        io.in.data = (unsigned char *)malloc(cap);
        if (io.in.data == NULL) {
            return 2;
        }
        for (;;) {
            size_t n;
            if (io.in.len == cap) {
                unsigned char *nb;
                cap *= 2;
                nb = (unsigned char *)realloc(io.in.data, cap);
                if (nb == NULL) {
                    free(io.in.data);
                    return 2;
                }
                io.in.data = nb;
            }
            n = fread(io.in.data + io.in.len, 1, cap - io.in.len,
                      stdin);
            if (n == 0) {
                break;
            }
            io.in.len += n;
        }
    }

    memset(&transport, 0, sizeof(transport));
    transport.user = &io;
    transport.read = probe_read;
    transport.write = probe_write;
    transport.close = probe_close;

    st = cfw_test_socketpair(pair);
    if (st != CFW_OK) {
        fprintf(stderr, "probe: socketpair failed\n");
        free(io.in.data);
        return 2;
    }

    memset(&options, 0, sizeof(options));
    options.max_out_size = PROBE_MAX_OUT;
    options.transport = &transport;
    st = cfw_http2_conn_init(&conn, &pair[1], &options);
    if (st != CFW_OK) {
        fprintf(stderr, "probe: conn init failed\n");
        cfw_fd_close(&pair[0]);
        cfw_fd_close(&pair[1]);
        free(io.in.data);
        return 2;
    }

    /* No EOF is signalled: the oracle compares mid-connection state,
     * matching the python-h2 side which simply stops feeding bytes. */
    for (;;) {
        cfw_http2_event_t ev;
        st = cfw_http2_conn_next_event(&conn, &ev);
        if (st == CFW_ERROR_WOULDBLOCK) {
            break;
        }
        if (st != CFW_OK) {
            /* Fatal status: drain events queued before the failure
             * first (they chronologically precede it, matching
             * python-h2's ordering), then print the fatal marker. */
            fatal = 1;
            status = "error";
            for (;;) {
                cfw_http2_event_t dev;
                if (cfw_http2_conn_next_event(&conn, &dev) != CFW_OK) {
                    break;
                }
                probe_print_event(&dev);
            }
            printf("EV ERROR err=%d\n", (int)st);
            break;
        }
        probe_print_event(&ev);
        if (ev.kind == CFW_H2_EV_ERROR) {
            fatal = 1;
            status = "error";
            break;
        }
    }

    if (!fatal && cfw_http2_conn_is_closed(&conn)) {
        status = "closed";
    }
    /* Outbound protocol frames, then the terminal status. cfw may
     * still have queued frames the event loop never flushed; one
     * best-effort flush drains what fits the (unbounded) channel. */
    (void)cfw_http2_conn_flush(&conn);
    probe_dump_outbound(&io.out);
    printf("STATUS %s\n", status);

    cfw_http2_conn_free(&conn);
    cfw_fd_close(&pair[0]);
    free(io.in.data);
    free(io.out.data);
    return 0;
}
