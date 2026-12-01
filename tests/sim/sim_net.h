/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#ifndef CFW_SIM_NET_H
#define CFW_SIM_NET_H

/*
 * Virtual network link for deterministic simulation tests (ADR 0121,
 * Phase A). A sim_link_t is an in-memory full-duplex byte channel
 * between a test "peer" and a cfw_http1_conn_t: the peer pushes bytes
 * into c2s, the connection's transport reads them; the connection's
 * writes collect in s2c for the peer to drain. Channels support
 * bounded capacity (backpressure -> WOULDBLOCK), orderly EOF (FIN),
 * and reset (RST -> transport error) injection. No kernel sockets
 * carry test traffic — the conn still needs a valid fd for ownership
 * and close semantics, which the caller supplies separately.
 */

#include <cfw/cfw.h>
#include <cfw/http1_conn.h>

#include <stdlib.h>
#include <string.h>

typedef struct sim_chan {
    unsigned char *data;
    size_t len;
    size_t cap;      /* 0 = unbounded */
    int eof;         /* FIN: reads yield CFW_OK + done == 0 once drained */
    int rst;         /* RST: reads yield CFW_ERROR_IO */
} sim_chan_t;

typedef struct sim_link {
    sim_chan_t c2s;  /* peer -> connection */
    sim_chan_t s2c;  /* connection -> peer */
    int closed;      /* transport close hook fired (must be <= 1) */
} sim_link_t;

typedef struct sim_transport_ctx {
    sim_chan_t *in;
    sim_chan_t *out;
    sim_link_t *link;
} sim_transport_ctx_t;

static void sim_chan_free(sim_chan_t *ch)
{
    free(ch->data);
    memset(ch, 0, sizeof(*ch));
}

static void sim_link_init(sim_link_t *link, size_t cap)
{
    memset(link, 0, sizeof(*link));
    link->c2s.cap = cap;
    link->s2c.cap = cap;
}

static void sim_link_free(sim_link_t *link)
{
    sim_chan_free(&link->c2s);
    sim_chan_free(&link->s2c);
    memset(link, 0, sizeof(*link));
}

/* Appends bytes to a channel honouring its capacity bound. Returns
 * CFW_OK, CFW_ERROR_WOULDBLOCK when a bounded channel is full, or
 * CFW_ERROR_IO after RST. */
static cfw_status_t sim_chan_push(sim_chan_t *ch, const void *data,
                                  size_t size)
{
    if (ch->rst) {
        return CFW_ERROR_IO;
    }
    if (size == 0) {
        return CFW_OK;
    }
    if (ch->cap != 0 && ch->len + size > ch->cap) {
        return CFW_ERROR_WOULDBLOCK;
    }
    {
        size_t need = ch->len + size;
        size_t ncap = ch->cap != 0 ? ch->cap : (ch->len ? ch->len * 2 : 256);
        unsigned char *nd;
        if (need > ncap) {
            ncap = need;
        }
        nd = (unsigned char *)realloc(ch->data, ncap);
        if (nd == NULL) {
            return CFW_ERROR_NOMEM;
        }
        ch->data = nd;
        memcpy(ch->data + ch->len, data, size);
        ch->len += size;
    }
    return CFW_OK;
}

/* Peer -> connection direction. */
static cfw_status_t sim_peer_send(sim_link_t *link, const void *data,
                                  size_t size)
{
    return sim_chan_push(&link->c2s, data, size);
}

static void sim_peer_eof(sim_link_t *link)
{
    link->c2s.eof = 1;
}

static void sim_peer_rst(sim_link_t *link)
{
    link->c2s.rst = 1;
}

/* Drains connection -> peer bytes into out (capacity-bounded). */
static size_t sim_peer_read(sim_link_t *link, void *out, size_t cap)
{
    sim_chan_t *ch = &link->s2c;
    size_t n = ch->len < cap ? ch->len : cap;
    if (n != 0) {
        memcpy(out, ch->data, n);
        memmove(ch->data, ch->data + n, ch->len - n);
        ch->len -= n;
    }
    return n;
}

/* Transport callbacks bound to a direction of the link. */
static cfw_status_t sim_transport_read(void *user, void *buf,
                                       size_t size, size_t *done)
{
    sim_transport_ctx_t *ctx = user;
    sim_chan_t *ch = ctx->in;
    size_t n;

    *done = 0;
    if (ch->rst) {
        return CFW_ERROR_IO;
    }
    n = ch->len < size ? ch->len : size;
    if (n != 0) {
        memcpy(buf, ch->data, n);
        memmove(ch->data, ch->data + n, ch->len - n);
        ch->len -= n;
        *done = n;
        return CFW_OK;
    }
    if (ch->eof) {
        return CFW_OK; /* *done == 0 signals orderly EOF */
    }
    return CFW_ERROR_WOULDBLOCK;
}

static cfw_status_t sim_transport_write(void *user, const void *data,
                                        size_t size, size_t *done)
{
    sim_transport_ctx_t *ctx = user;
    sim_chan_t *ch = ctx->out;
    size_t writable;

    *done = 0;
    if (ch->rst) {
        return CFW_ERROR_IO;
    }
    /* Partial-write semantics like a real socket: accept as much as
     * fits, report done; WOULDBLOCK only when nothing fits. */
    if (ch->cap != 0) {
        writable = ch->cap > ch->len ? ch->cap - ch->len : 0;
    } else {
        writable = size;
    }
    if (writable == 0) {
        return CFW_ERROR_WOULDBLOCK;
    }
    if (writable > size) {
        writable = size;
    }
    {
        cfw_status_t st = sim_chan_push(ch, data, writable);
        if (st != CFW_OK) {
            return st;
        }
    }
    *done = writable;
    return CFW_OK;
}

static void sim_transport_close(void *user)
{
    sim_transport_ctx_t *ctx = user;
    ctx->link->closed++;
}

static void sim_transport_init(sim_transport_ctx_t *ctx,
                               sim_link_t *link)
{
    memset(ctx, 0, sizeof(*ctx));
    ctx->in = &link->c2s;
    ctx->out = &link->s2c;
    ctx->link = link;
}

static cfw_http1_transport_t sim_transport_make(sim_transport_ctx_t *ctx)
{
    cfw_http1_transport_t t;
    memset(&t, 0, sizeof(t));
    t.user = ctx;
    t.read = sim_transport_read;
    t.write = sim_transport_write;
    t.close = sim_transport_close;
    return t;
}

#endif /* CFW_SIM_NET_H */
