/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#include "test_harness.h"
#include "test_loopback.h"

#include <cfw/http2_app.h>

#include <stdlib.h>
#include <string.h>

/* --- wire helpers (mirrors test_http2_conn) --- */

static size_t cfw_test_h2a_frame(unsigned char *out, uint8_t type,
                                 uint8_t flags, uint32_t stream_id,
                                 const unsigned char *payload,
                                 size_t len)
{
    out[0] = (unsigned char)(len >> 16);
    out[1] = (unsigned char)(len >> 8);
    out[2] = (unsigned char)len;
    out[3] = type;
    out[4] = flags;
    out[5] = (unsigned char)(stream_id >> 24);
    out[6] = (unsigned char)(stream_id >> 16);
    out[7] = (unsigned char)(stream_id >> 8);
    out[8] = (unsigned char)stream_id;
    if (len != 0) {
        memcpy(out + 9, payload, len);
    }
    return 9 + len;
}

static cfw_strview_t cfw_test_h2a_sv(const char *s)
{
    cfw_strview_t v;
    v.data = s;
    v.size = strlen(s);
    return v;
}

static const unsigned char cfw_test_h2a_preface[] =
    "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

static void cfw_test_h2a_send_all(cfw_fd_t *fd, const unsigned char *data,
                                  size_t len)
{
    size_t off = 0;
    int spins = 0;
    while (off < len) {
        size_t sent = 0;
        cfw_status_t st = cfw_net_send(fd, data + off, len - off, &sent);
        if (st == CFW_OK && sent > 0) {
            off += sent;
            spins = 0;
            continue;
        }
        if (spins++ > 10000) {
            break;
        }
        cfw_test_sleep_us(100);
    }
}

/* Loopback delivery is not synchronous on every platform: BSD/macOS
 * defer loopback xmit through netisr/taskqueue, so bytes sent by the
 * peer may still be in flight when the next recv/step runs. Helpers
 * therefore tolerate WOULDBLOCK within a bounded budget, matching
 * test_http1_conn.c. */

/* Drains whatever the peer currently has queued, waiting for
 * in-flight bytes: up to ~300ms for the first byte and ~30ms of
 * silence once data is flowing. */
static size_t cfw_test_h2a_drain(cfw_fd_t *fd, unsigned char *buf,
                                 size_t cap)
{
    size_t total = 0;
    int quiet = 0;
    int spins = 0;
    for (;;) {
        size_t got = 0;
        cfw_status_t st =
            cfw_net_recv(fd, buf + total, cap - total, &got);
        if (st == CFW_OK) {
            if (got == 0) {
                break; /* orderly EOF */
            }
            total += got;
            quiet = 0;
            spins = 0;
            if (total >= cap) {
                break;
            }
            continue;
        }
        if (st != CFW_ERROR_WOULDBLOCK) {
            break;
        }
        if (total == 0) {
            if (++spins > 300) {
                break;
            }
        } else if (++quiet > 30) {
            break;
        }
        cfw_test_sleep_us(1000);
    }
    return total;
}

static void cfw_test_h2a_handshake(cfw_fd_t *client,
                                   const unsigned char *settings_payload,
                                   size_t settings_len)
{
    unsigned char buf[128];
    size_t n = 24;
    memcpy(buf, cfw_test_h2a_preface, 24);
    n += cfw_test_h2a_frame(buf + n, CFW_H2_FRAME_SETTINGS, 0, 0,
                            settings_payload, settings_len);
    cfw_test_h2a_send_all(client, buf, n);
}

/* HPACK-encodes a request header block from parallel C-string arrays
 * using a fresh encoder (literal-only output; the peer decoder's
 * dynamic table simply stays unused). */
static cfw_status_t cfw_test_h2a_encode_block(
    const char *const *names, const char *const *values, size_t count,
    unsigned char *out, size_t cap, size_t *out_len)
{
    cfw_hpack_encoder_t *enc;
    cfw_hpack_encoder_options_t opts;
    size_t pos = 0;
    size_t i;
    cfw_status_t st;

    memset(&opts, 0, sizeof(opts));
    st = cfw_hpack_encoder_create(&enc, &opts);
    if (st != CFW_OK) {
        return st;
    }
    for (i = 0; i < count; i++) {
        size_t w = 0;
        cfw_strview_t n = cfw_test_h2a_sv(names[i]);
        cfw_strview_t v = cfw_test_h2a_sv(values[i]);
        st = cfw_hpack_encode_header(enc, n, v, out + pos, cap - pos, &w);
        if (st != CFW_OK) {
            cfw_hpack_encoder_destroy(enc);
            return st;
        }
        pos += w;
    }
    cfw_hpack_encoder_destroy(enc);
    *out_len = pos;
    return CFW_OK;
}

/* Parses the next frame; returns payload pointer, advances *off. */
static const unsigned char *cfw_test_h2a_next_frame(
    const unsigned char *buf, size_t total, size_t *off, uint8_t *type,
    uint8_t *flags, uint32_t *stream_id, size_t *payload_len)
{
    const unsigned char *p = buf + *off;
    size_t len = ((size_t)p[0] << 16) | ((size_t)p[1] << 8) | p[2];
    *type = p[3];
    *flags = p[4];
    *stream_id = ((uint32_t)p[5] << 24) | ((uint32_t)p[6] << 16) |
                 ((uint32_t)p[7] << 8) | (uint32_t)p[8];
    *stream_id &= 0x7FFFFFFFu;
    *payload_len = len;
    *off += 9 + len;
    (void)total;
    return p + 9;
}

/* Collected response view for one stream. */
typedef struct {
    int saw_headers;
    int headers_end_stream;
    unsigned char hdr[16384];
    size_t hdr_len;
    int saw_data;
    int data_end_stream;
    unsigned char data[16384];
    size_t data_len;
} cfw_test_h2a_resp_t;

/* Scans drained bytes for frames on `sid`, merging HEADERS +
 * CONTINUATION payloads and concatenating DATA payloads. */
static void cfw_test_h2a_collect(const unsigned char *buf, size_t total,
                                 uint32_t sid, cfw_test_h2a_resp_t *r)
{
    size_t off = 0;
    memset(r, 0, sizeof(*r));
    while (off + 9 <= total) {
        uint8_t type, flags;
        uint32_t fsid;
        size_t plen;
        const unsigned char *p = cfw_test_h2a_next_frame(
            buf, total, &off, &type, &flags, &fsid, &plen);
        if (fsid != sid || off > total) {
            continue;
        }
        if (type == CFW_H2_FRAME_HEADERS) {
            r->saw_headers = 1;
            if ((flags & CFW_H2_FLAG_END_STREAM) != 0) {
                r->headers_end_stream = 1;
            }
            if (r->hdr_len + plen <= sizeof(r->hdr)) {
                memcpy(r->hdr + r->hdr_len, p, plen);
                r->hdr_len += plen;
            }
        } else if (type == CFW_H2_FRAME_CONTINUATION) {
            if (r->hdr_len + plen <= sizeof(r->hdr)) {
                memcpy(r->hdr + r->hdr_len, p, plen);
                r->hdr_len += plen;
            }
        } else if (type == CFW_H2_FRAME_DATA) {
            r->saw_data = 1;
            if ((flags & CFW_H2_FLAG_END_STREAM) != 0) {
                r->data_end_stream = 1;
            }
            if (r->data_len + plen <= sizeof(r->data)) {
                memcpy(r->data + r->data_len, p, plen);
                r->data_len += plen;
            }
        }
    }
}

/* Pumps the app until inbound processing goes quiet: WOULDBLOCK must
 * persist for ~50 consecutive ms before returning (loopback delivery
 * is asynchronous on some platforms), flushing each round. */
static int cfw_test_h2a_pump(cfw_http2_app_t *app)
{
    int quiet = 0;
    int spins = 0;
    for (;;) {
        cfw_status_t st = cfw_http2_app_step(app);
        if (st == CFW_ERROR_WOULDBLOCK) {
            if (++quiet > 50 || ++spins > 4000) {
                break;
            }
            (void)cfw_http2_app_flush(app);
            cfw_test_sleep_us(500);
            continue;
        }
        quiet = 0;
        CFW_TEST_ASSERT_TRUE(st == CFW_OK);
        (void)cfw_http2_app_flush(app);
        if (spins++ > 4000) {
            break;
        }
        cfw_test_sleep_us(500);
    }
    (void)cfw_http2_app_flush(app);
    return 0;
}

/* --- dispatch fixture --- */

typedef struct {
    int calls;
    cfw_http_status_t status;
    const char *body;
    int echo_body;
    int use_stream;
    int stream_calls;
    int stream_end_calls;
    int saw_accept;
} cfw_test_h2a_handler_state;

static cfw_status_t cfw_test_h2a_stream_fn(void *user, cfw_span_t *chunk,
                                           int *eof)
{
    cfw_test_h2a_handler_state *st = user;
    static const char c1[] = "chunk-one|";
    static const char c2[] = "chunk-two";
    st->stream_calls++;
    if (st->stream_calls == 1) {
        chunk->data = (const uint8_t *)c1;
        chunk->size = sizeof(c1) - 1;
        *eof = 0;
    } else {
        chunk->data = (const uint8_t *)c2;
        chunk->size = sizeof(c2) - 1;
        *eof = 1;
    }
    return CFW_OK;
}

static void cfw_test_h2a_stream_end(void *user)
{
    cfw_test_h2a_handler_state *st = user;
    st->stream_end_calls++;
}

static cfw_status_t cfw_test_h2a_handler(cfw_request_t *req,
                                         cfw_response_t *res, void *user)
{
    cfw_test_h2a_handler_state *st = user;
    st->calls++;
    {
        cfw_strview_t hn, hv;
        cfw_strview_from_cstr(&hn, "accept");
        hv.data = NULL;
        hv.size = 0;
        st->saw_accept =
            cfw_request_header(req, &hn, &hv) == CFW_OK && hv.size > 0;
    }
    res->status = st->status;
    {
        cfw_strview_t hn, hv;
        cfw_strview_from_cstr(&hn, "content-type");
        cfw_strview_from_cstr(&hv, "text/plain");
        (void)cfw_response_header_add(res, &hn, &hv);
    }
    if (st->use_stream) {
        res->stream = cfw_test_h2a_stream_fn;
        res->stream_user = st;
        res->stream_end = cfw_test_h2a_stream_end;
        res->stream_size = CFW_STREAM_SIZE_UNKNOWN;
        return CFW_OK;
    }
    if (st->echo_body) {
        res->body = req->body;
        return CFW_OK;
    }
    {
        cfw_strview_t b = cfw_test_h2a_sv(st->body != NULL ? st->body : "");
        res->body.data = (const uint8_t *)b.data;
        res->body.size = b.size;
    }
    return CFW_OK;
}

typedef struct {
    cfw_arena_t *arena;
    cfw_router_t router;
    cfw_dispatch_t dispatch;
} cfw_test_h2a_dispatch_t;

static int cfw_test_h2a_dispatch_init(cfw_test_h2a_dispatch_t *d,
                                       cfw_test_h2a_handler_state *handler,
                                       const char *method_path)
{
    cfw_dispatch_options_t options;
    const char *space = strchr(method_path, ' ');
    char meth[16];
    const char *path;
    cfw_http_method_t m = CFW_HTTP_METHOD_GET;
    size_t ml;

    CFW_TEST_ASSERT_TRUE(space != NULL);
    ml = (size_t)(space - method_path);
    CFW_TEST_ASSERT_TRUE(ml < sizeof(meth));
    memcpy(meth, method_path, ml);
    meth[ml] = '\0';
    path = space + 1;
    if (strcmp(meth, "POST") == 0) {
        m = CFW_HTTP_METHOD_POST;
    } else if (strcmp(meth, "HEAD") == 0) {
        m = CFW_HTTP_METHOD_HEAD;
    } else if (strcmp(meth, "PUT") == 0) {
        m = CFW_HTTP_METHOD_PUT;
    }

    d->arena = cfw_arena_create(16384);
    CFW_TEST_ASSERT_TRUE(d->arena != NULL);
    CFW_TEST_ASSERT_EQ(cfw_router_init(&d->router, d->arena), CFW_OK);
    {
        cfw_strview_t pat = cfw_test_h2a_sv(path);
        CFW_TEST_ASSERT_EQ(cfw_router_add(&d->router, m, &pat, NULL, NULL),
                           CFW_OK);
    }
    memset(&options, 0, sizeof(options));
    options.router = &d->router;
    options.handler = cfw_test_h2a_handler;
    options.handler_user = handler;
    options.error_handler = cfw_error_handler_text;
    options.max_middleware = 4;
    CFW_TEST_ASSERT_EQ(cfw_dispatch_init(&d->dispatch, d->arena, &options),
                       CFW_OK);
    return 0;
}

static void cfw_test_h2a_dispatch_free(cfw_test_h2a_dispatch_t *d)
{
    cfw_arena_destroy(d->arena);
}

/* --- done callback recorder --- */

typedef struct {
    int calls;
    int last_status;
    int last_completed;
    uint64_t last_resp_bytes;
    uint64_t last_req_bytes;
    cfw_http_method_t last_method;
    char last_target[256];
    char last_route[128];
    char last_req_id[96];
} cfw_test_h2a_done_t;

static void cfw_test_h2a_done(void *user, const cfw_h2_app_result_t *r)
{
    cfw_test_h2a_done_t *d = user;
    d->calls++;
    d->last_status = r->status;
    d->last_completed = r->completed;
    d->last_resp_bytes = r->response_bytes;
    d->last_req_bytes = r->request_bytes;
    d->last_method = r->method;
    d->last_target[0] = '\0';
    d->last_route[0] = '\0';
    d->last_req_id[0] = '\0';
    if (r->target.size < sizeof(d->last_target)) {
        memcpy(d->last_target, r->target.data, r->target.size);
        d->last_target[r->target.size] = '\0';
    }
    if (r->route_pattern.size < sizeof(d->last_route)) {
        memcpy(d->last_route, r->route_pattern.data,
               r->route_pattern.size);
        d->last_route[r->route_pattern.size] = '\0';
    }
    if (r->request_id.size < sizeof(d->last_req_id)) {
        memcpy(d->last_req_id, r->request_id.data, r->request_id.size);
        d->last_req_id[r->request_id.size] = '\0';
    }
}

/* --- fixture --- */

typedef struct {
    cfw_fd_t pair[2];
    cfw_http2_app_t app;
} cfw_test_h2a_t;

static int cfw_test_h2a_setup(cfw_test_h2a_t *fx,
                               cfw_test_h2a_dispatch_t *d,
                               cfw_test_h2a_handler_state *handler,
                               cfw_test_h2a_done_t *done,
                               const cfw_http2_app_options_t *extra)
{
    cfw_http2_conn_options_t conn_opts;
    cfw_http2_app_options_t app_opts;
    cfw_status_t st;

    memset(&conn_opts, 0, sizeof(conn_opts));
    conn_opts.max_out_size = 1 << 20;
    memset(&app_opts, 0, sizeof(app_opts));
    app_opts.dispatch = &d->dispatch;
    app_opts.done = cfw_test_h2a_done;
    app_opts.done_user = done;
    if (extra != NULL) {
        /* Merge only the fields the caller cares about. */
        if (extra->max_body_size != 0) {
            app_opts.max_body_size = extra->max_body_size;
        }
        if (extra->max_response_stage != 0) {
            app_opts.max_response_stage = extra->max_response_stage;
        }
    }
    st = cfw_test_socketpair(fx->pair);
    CFW_TEST_ASSERT_EQ(st, CFW_OK);
    st = cfw_http2_app_init(&fx->app, &fx->pair[1], &conn_opts,
                            &app_opts);
    CFW_TEST_ASSERT_EQ(st, CFW_OK);
    (void)handler;
    return 0;
}

static void cfw_test_h2a_teardown(cfw_test_h2a_t *fx)
{
    cfw_http2_app_free(&fx->app);
    cfw_test_close_raw(cfw_fd_release(&fx->pair[0]));
}

/* Sends a request HEADERS frame built from name/value lists. */
static int cfw_test_h2a_send_request(cfw_fd_t *client,
                                      const char *const *names,
                                      const char *const *values,
                                      size_t count, uint32_t sid,
                                      int end_stream)
{
    unsigned char blk[8192];
    unsigned char wire[8300];
    size_t blen = 0, n;
    cfw_status_t st = cfw_test_h2a_encode_block(names, values, count, blk,
                                              sizeof(blk), &blen);
    CFW_TEST_ASSERT_EQ(st, CFW_OK);
    n = cfw_test_h2a_frame(
        wire, CFW_H2_FRAME_HEADERS,
        (uint8_t)(CFW_H2_FLAG_END_HEADERS |
                  (end_stream ? CFW_H2_FLAG_END_STREAM : 0)),
        sid, blk, blen);
    cfw_test_h2a_send_all(client, wire, n);
    return 0;
}

/* --- tests --- */

static int test_h2a_get_response(void)
{
    cfw_test_h2a_dispatch_t d;
    cfw_test_h2a_handler_state handler;
    cfw_test_h2a_done_t done;
    cfw_test_h2a_t fx;
    unsigned char out[32768];
    size_t got;
    cfw_test_h2a_resp_t resp;
    cfw_hpack_decoder_t *hdec;
    cfw_hpack_decoder_options_t hopts;
    cfw_hpack_header_t dh[32];
    size_t dcount = 0;
    int i, found_status = 0, found_ct = 0, found_cl = 0, found_date = 0;
    static const char *names[] = {":method", ":scheme", ":path",
                                  ":authority", "accept"};
    static const char *values[] = {"GET", "https", "/hello", "example.com",
                                   "text/html"};

    memset(&handler, 0, sizeof(handler));
    handler.status = CFW_HTTP_STATUS_OK;
    handler.body = "hello";
    memset(&done, 0, sizeof(done));
    CFW_TEST_ASSERT_EQ(cfw_test_h2a_dispatch_init(&d, &handler, "GET /hello"), 0);
    CFW_TEST_ASSERT_EQ(cfw_test_h2a_setup(&fx, &d, &handler, &done, NULL), 0);
    cfw_test_h2a_handshake(&fx.pair[0], NULL, 0);
    CFW_TEST_ASSERT_EQ(cfw_test_h2a_send_request(&fx.pair[0], names, values, 5, 1, 1), 0);
    CFW_TEST_ASSERT_EQ(cfw_test_h2a_pump(&fx.app), 0);
    got = cfw_test_h2a_drain(&fx.pair[0], out, sizeof(out));
    cfw_test_h2a_collect(out, got, 1, &resp);

    CFW_TEST_ASSERT_TRUE(resp.saw_headers);
    CFW_TEST_ASSERT_TRUE(resp.saw_data);
    CFW_TEST_ASSERT_TRUE(resp.data_end_stream);
    CFW_TEST_ASSERT_EQ(resp.data_len, 5u);
    CFW_TEST_ASSERT_EQ(memcmp(resp.data, "hello", 5), 0);

    /* Decode response headers client-side. */
    memset(&hopts, 0, sizeof(hopts));
    CFW_TEST_ASSERT_EQ(cfw_hpack_decoder_create(&hdec, &hopts), CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_hpack_decode(hdec, resp.hdr, resp.hdr_len, dh,
                                      32, &dcount),
                       CFW_OK);
    for (i = 0; i < (int)dcount; i++) {
        if (dh[i].name.size == 7 &&
            memcmp(dh[i].name.data, ":status", 7) == 0) {
            found_status = dh[i].value.size == 3 &&
                           memcmp(dh[i].value.data, "200", 3) == 0;
        }
        if (dh[i].name.size == 12 &&
            memcmp(dh[i].name.data, "content-type", 12) == 0) {
            found_ct = 1;
        }
        if (dh[i].name.size == 14 &&
            memcmp(dh[i].name.data, "content-length", 14) == 0) {
            found_cl = dh[i].value.size == 1 &&
                       dh[i].value.data[0] == '5';
        }
        if (dh[i].name.size == 4 &&
            memcmp(dh[i].name.data, "date", 4) == 0) {
            found_date = 1;
        }
    }
    CFW_TEST_ASSERT_TRUE(found_status);
    CFW_TEST_ASSERT_TRUE(found_ct);
    CFW_TEST_ASSERT_TRUE(found_cl);
    CFW_TEST_ASSERT_TRUE(found_date);
    cfw_hpack_decoder_destroy(hdec);

    CFW_TEST_ASSERT_EQ(done.calls, 1);
    CFW_TEST_ASSERT_EQ(done.last_status, 200);
    CFW_TEST_ASSERT_EQ(done.last_completed, 1);
    CFW_TEST_ASSERT_EQ(done.last_method, CFW_HTTP_METHOD_GET);
    CFW_TEST_ASSERT_EQ(strcmp(done.last_target, "/hello"), 0);
    CFW_TEST_ASSERT_EQ(done.last_resp_bytes, 5u);
    CFW_TEST_ASSERT_EQ(done.last_req_bytes, 0u);
    CFW_TEST_ASSERT_TRUE(handler.saw_accept);
    cfw_test_h2a_teardown(&fx);
    cfw_test_h2a_dispatch_free(&d);
    return 0;
}

static int test_h2a_post_echo_body(void)
{
    cfw_test_h2a_dispatch_t d;
    cfw_test_h2a_handler_state handler;
    cfw_test_h2a_done_t done;
    cfw_test_h2a_t fx;
    unsigned char out[32768];
    unsigned char wire[256];
    size_t n, got;
    cfw_test_h2a_resp_t resp;
    static const char *names[] = {":method", ":scheme", ":path",
                                  ":authority"};
    static const char *values[] = {"POST", "https", "/echo", "x"};
    const char *payload = "ping-pong";

    memset(&handler, 0, sizeof(handler));
    handler.status = CFW_HTTP_STATUS_OK;
    handler.echo_body = 1;
    memset(&done, 0, sizeof(done));
    CFW_TEST_ASSERT_EQ(cfw_test_h2a_dispatch_init(&d, &handler, "POST /echo"), 0);
    CFW_TEST_ASSERT_EQ(cfw_test_h2a_setup(&fx, &d, &handler, &done, NULL), 0);
    cfw_test_h2a_handshake(&fx.pair[0], NULL, 0);

    /* HEADERS without END_STREAM, then DATA with END_STREAM. */
    CFW_TEST_ASSERT_EQ(cfw_test_h2a_send_request(&fx.pair[0], names, values, 4, 1, 0), 0);
    n = cfw_test_h2a_frame(wire, CFW_H2_FRAME_DATA, CFW_H2_FLAG_END_STREAM,
                           1, (const unsigned char *)payload,
                           strlen(payload));
    cfw_test_h2a_send_all(&fx.pair[0], wire, n);
    CFW_TEST_ASSERT_EQ(cfw_test_h2a_pump(&fx.app), 0);
    got = cfw_test_h2a_drain(&fx.pair[0], out, sizeof(out));
    cfw_test_h2a_collect(out, got, 1, &resp);

    CFW_TEST_ASSERT_TRUE(resp.saw_data);
    CFW_TEST_ASSERT_EQ(resp.data_len, strlen(payload));
    CFW_TEST_ASSERT_EQ(memcmp(resp.data, payload, strlen(payload)), 0);
    CFW_TEST_ASSERT_TRUE(resp.data_end_stream);
    CFW_TEST_ASSERT_EQ(handler.calls, 1);
    CFW_TEST_ASSERT_EQ(done.last_req_bytes, strlen(payload));
    cfw_test_h2a_teardown(&fx);
    cfw_test_h2a_dispatch_free(&d);
    return 0;
}

static int test_h2a_body_too_large(void)
{
    cfw_test_h2a_dispatch_t d;
    cfw_test_h2a_handler_state handler;
    cfw_test_h2a_done_t done;
    cfw_test_h2a_t fx;
    cfw_http2_app_options_t extra;
    unsigned char out[32768];
    unsigned char wire[256];
    size_t n, got;
    cfw_test_h2a_resp_t resp;
    static const char *names[] = {":method", ":scheme", ":path",
                                  ":authority"};
    static const char *values[] = {"POST", "https", "/echo", "x"};
    const char *payload = "0123456789";

    memset(&handler, 0, sizeof(handler));
    handler.status = CFW_HTTP_STATUS_OK;
    handler.echo_body = 1;
    memset(&done, 0, sizeof(done));
    memset(&extra, 0, sizeof(extra));
    extra.max_body_size = 4;
    CFW_TEST_ASSERT_EQ(cfw_test_h2a_dispatch_init(&d, &handler, "POST /echo"), 0);
    CFW_TEST_ASSERT_EQ(cfw_test_h2a_setup(&fx, &d, &handler, &done, &extra), 0);
    cfw_test_h2a_handshake(&fx.pair[0], NULL, 0);

    CFW_TEST_ASSERT_EQ(cfw_test_h2a_send_request(&fx.pair[0], names, values, 4, 1, 0), 0);
    n = cfw_test_h2a_frame(wire, CFW_H2_FRAME_DATA, CFW_H2_FLAG_END_STREAM,
                           1, (const unsigned char *)payload,
                           strlen(payload));
    cfw_test_h2a_send_all(&fx.pair[0], wire, n);
    CFW_TEST_ASSERT_EQ(cfw_test_h2a_pump(&fx.app), 0);
    got = cfw_test_h2a_drain(&fx.pair[0], out, sizeof(out));
    cfw_test_h2a_collect(out, got, 1, &resp);

    CFW_TEST_ASSERT_EQ(handler.calls, 0);
    CFW_TEST_ASSERT_TRUE(resp.saw_headers);
    /* 413 Payload Too Large. */
    {
        cfw_hpack_decoder_t *hdec;
        cfw_hpack_decoder_options_t hopts;
        cfw_hpack_header_t dh[16];
        size_t dcount = 0;
        int found = 0;
        memset(&hopts, 0, sizeof(hopts));
        CFW_TEST_ASSERT_EQ(cfw_hpack_decoder_create(&hdec, &hopts),
                           CFW_OK);
        CFW_TEST_ASSERT_EQ(cfw_hpack_decode(hdec, resp.hdr, resp.hdr_len,
                                            dh, 16, &dcount),
                           CFW_OK);
        for (size_t i = 0; i < dcount; i++) {
            if (dh[i].name.size == 7 &&
                memcmp(dh[i].name.data, ":status", 7) == 0 &&
                dh[i].value.size == 3 &&
                memcmp(dh[i].value.data, "413", 3) == 0) {
                found = 1;
            }
        }
        CFW_TEST_ASSERT_TRUE(found);
        cfw_hpack_decoder_destroy(hdec);
    }
    CFW_TEST_ASSERT_EQ(done.last_status, 413);
    cfw_test_h2a_teardown(&fx);
    cfw_test_h2a_dispatch_free(&d);
    return 0;
}

static int test_h2a_missing_path_conn_error(void)
{
    /* A request header block without :path violates RFC 9113 8.3;
     * cfw_http2_conn rejects it as a connection error (GOAWAY)
     * before the app dispatch layer ever sees it. */
    cfw_test_h2a_dispatch_t d;
    cfw_test_h2a_handler_state handler;
    cfw_test_h2a_done_t done;
    cfw_test_h2a_t fx;
    unsigned char out[32768];
    size_t got;
    size_t off = 0;
    int saw_goaway = 0;
    cfw_test_h2a_resp_t resp;
    static const char *names[] = {":method", ":scheme", ":authority"};
    static const char *values[] = {"GET", "https", "x"};

    memset(&handler, 0, sizeof(handler));
    handler.status = CFW_HTTP_STATUS_OK;
    handler.body = "hi";
    memset(&done, 0, sizeof(done));
    CFW_TEST_ASSERT_EQ(cfw_test_h2a_dispatch_init(&d, &handler, "GET /hello"), 0);
    CFW_TEST_ASSERT_EQ(cfw_test_h2a_setup(&fx, &d, &handler, &done, NULL), 0);
    cfw_test_h2a_handshake(&fx.pair[0], NULL, 0);
    CFW_TEST_ASSERT_EQ(cfw_test_h2a_send_request(&fx.pair[0], names, values, 3, 1, 1), 0);
    /* The conn rejects the header block; app_step surfaces the
     * protocol error — pump tolerantly until it does. */
    {
        int saw_err = 0;
        int spins = 0;
        int quiet = 0;
        for (;;) {
            cfw_status_t st = cfw_http2_app_step(&fx.app);
            if (st == CFW_ERROR_WOULDBLOCK) {
                /* Loopback delivery is asynchronous on some
                 * platforms: the conn error only surfaces once the
                 * request bytes land, so wait out a quiet window. */
                if (++quiet > 100) {
                    break;
                }
                (void)cfw_http2_app_flush(&fx.app);
                CFW_TEST_ASSERT_TRUE(spins++ < 4000);
                cfw_test_sleep_us(500);
                continue;
            }
            quiet = 0;
            (void)cfw_http2_app_flush(&fx.app);
            if (st != CFW_OK) {
                saw_err = 1;
                break;
            }
            CFW_TEST_ASSERT_TRUE(spins++ < 2000);
            cfw_test_sleep_us(500);
        }
        CFW_TEST_ASSERT_TRUE(saw_err);
        (void)cfw_http2_app_flush(&fx.app);
    }
    got = cfw_test_h2a_drain(&fx.pair[0], out, sizeof(out));
    cfw_test_h2a_collect(out, got, 1, &resp);

    while (off + 9 <= got) {
        uint8_t type, flags;
        uint32_t fsid;
        size_t plen;
        cfw_test_h2a_next_frame(out, got, &off, &type, &flags, &fsid,
                                &plen);
        if (type == CFW_H2_FRAME_GOAWAY && fsid == 0) {
            saw_goaway = 1;
        }
    }

    CFW_TEST_ASSERT_EQ(handler.calls, 0);
    CFW_TEST_ASSERT_TRUE(resp.saw_headers == 0);
    CFW_TEST_ASSERT_TRUE(saw_goaway);
    cfw_test_h2a_teardown(&fx);
    cfw_test_h2a_dispatch_free(&d);
    return 0;
}

static int test_h2a_head_request(void)
{
    cfw_test_h2a_dispatch_t d;
    cfw_test_h2a_handler_state handler;
    cfw_test_h2a_done_t done;
    cfw_test_h2a_t fx;
    unsigned char out[32768];
    size_t got;
    cfw_test_h2a_resp_t resp;
    static const char *names[] = {":method", ":scheme", ":path",
                                  ":authority"};
    static const char *values[] = {"HEAD", "https", "/hello", "x"};

    memset(&handler, 0, sizeof(handler));
    handler.status = CFW_HTTP_STATUS_OK;
    handler.body = "hello";
    memset(&done, 0, sizeof(done));
    CFW_TEST_ASSERT_EQ(cfw_test_h2a_dispatch_init(&d, &handler, "HEAD /hello"), 0);
    CFW_TEST_ASSERT_EQ(cfw_test_h2a_setup(&fx, &d, &handler, &done, NULL), 0);
    cfw_test_h2a_handshake(&fx.pair[0], NULL, 0);
    CFW_TEST_ASSERT_EQ(cfw_test_h2a_send_request(&fx.pair[0], names, values, 4, 1, 1), 0);
    CFW_TEST_ASSERT_EQ(cfw_test_h2a_pump(&fx.app), 0);
    got = cfw_test_h2a_drain(&fx.pair[0], out, sizeof(out));
    cfw_test_h2a_collect(out, got, 1, &resp);

    CFW_TEST_ASSERT_TRUE(resp.saw_headers);
    CFW_TEST_ASSERT_TRUE(resp.headers_end_stream);
    CFW_TEST_ASSERT_TRUE(!resp.saw_data);
    CFW_TEST_ASSERT_EQ(handler.calls, 1);
    /* Content-Length should still reflect the suppressed body. */
    {
        cfw_hpack_decoder_t *hdec;
        cfw_hpack_decoder_options_t hopts;
        cfw_hpack_header_t dh[16];
        size_t dcount = 0;
        int found_cl = 0;
        memset(&hopts, 0, sizeof(hopts));
        CFW_TEST_ASSERT_EQ(cfw_hpack_decoder_create(&hdec, &hopts),
                           CFW_OK);
        CFW_TEST_ASSERT_EQ(cfw_hpack_decode(hdec, resp.hdr, resp.hdr_len,
                                            dh, 16, &dcount),
                           CFW_OK);
        for (size_t i = 0; i < dcount; i++) {
            if (dh[i].name.size == 14 &&
                memcmp(dh[i].name.data, "content-length", 14) == 0 &&
                dh[i].value.size == 1 && dh[i].value.data[0] == '5') {
                found_cl = 1;
            }
        }
        CFW_TEST_ASSERT_TRUE(found_cl);
        cfw_hpack_decoder_destroy(hdec);
    }
    cfw_test_h2a_teardown(&fx);
    cfw_test_h2a_dispatch_free(&d);
    return 0;
}

static int test_h2a_streaming_response(void)
{
    cfw_test_h2a_dispatch_t d;
    cfw_test_h2a_handler_state handler;
    cfw_test_h2a_done_t done;
    cfw_test_h2a_t fx;
    unsigned char out[32768];
    size_t got;
    cfw_test_h2a_resp_t resp;
    static const char *names[] = {":method", ":scheme", ":path",
                                  ":authority"};
    static const char *values[] = {"GET", "https", "/stream", "x"};

    memset(&handler, 0, sizeof(handler));
    handler.status = CFW_HTTP_STATUS_OK;
    handler.use_stream = 1;
    memset(&done, 0, sizeof(done));
    CFW_TEST_ASSERT_EQ(cfw_test_h2a_dispatch_init(&d, &handler, "GET /stream"), 0);
    CFW_TEST_ASSERT_EQ(cfw_test_h2a_setup(&fx, &d, &handler, &done, NULL), 0);
    cfw_test_h2a_handshake(&fx.pair[0], NULL, 0);
    CFW_TEST_ASSERT_EQ(cfw_test_h2a_send_request(&fx.pair[0], names, values, 4, 1, 1), 0);
    CFW_TEST_ASSERT_EQ(cfw_test_h2a_pump(&fx.app), 0);
    got = cfw_test_h2a_drain(&fx.pair[0], out, sizeof(out));
    cfw_test_h2a_collect(out, got, 1, &resp);

    CFW_TEST_ASSERT_TRUE(resp.saw_data);
    CFW_TEST_ASSERT_TRUE(resp.data_end_stream);
    CFW_TEST_ASSERT_EQ(resp.data_len, strlen("chunk-one|chunk-two"));
    CFW_TEST_ASSERT_EQ(memcmp(resp.data, "chunk-one|chunk-two",
                              resp.data_len),
                       0);
    CFW_TEST_ASSERT_EQ(handler.stream_end_calls, 1);
    CFW_TEST_ASSERT_EQ(done.last_completed, 1);
    cfw_test_h2a_teardown(&fx);
    cfw_test_h2a_dispatch_free(&d);
    return 0;
}

static int test_h2a_route_miss_404(void)
{
    cfw_test_h2a_dispatch_t d;
    cfw_test_h2a_handler_state handler;
    cfw_test_h2a_done_t done;
    cfw_test_h2a_t fx;
    unsigned char out[32768];
    size_t got;
    cfw_test_h2a_resp_t resp;
    static const char *names[] = {":method", ":scheme", ":path",
                                  ":authority"};
    static const char *values[] = {"GET", "https", "/missing", "x"};

    memset(&handler, 0, sizeof(handler));
    handler.status = CFW_HTTP_STATUS_OK;
    handler.body = "hi";
    memset(&done, 0, sizeof(done));
    CFW_TEST_ASSERT_EQ(cfw_test_h2a_dispatch_init(&d, &handler, "GET /hello"), 0);
    CFW_TEST_ASSERT_EQ(cfw_test_h2a_setup(&fx, &d, &handler, &done, NULL), 0);
    cfw_test_h2a_handshake(&fx.pair[0], NULL, 0);
    CFW_TEST_ASSERT_EQ(cfw_test_h2a_send_request(&fx.pair[0], names, values, 4, 1, 1), 0);
    CFW_TEST_ASSERT_EQ(cfw_test_h2a_pump(&fx.app), 0);
    got = cfw_test_h2a_drain(&fx.pair[0], out, sizeof(out));
    cfw_test_h2a_collect(out, got, 1, &resp);

    CFW_TEST_ASSERT_EQ(handler.calls, 0);
    CFW_TEST_ASSERT_TRUE(resp.saw_headers);
    CFW_TEST_ASSERT_EQ(done.last_status, 404);
    cfw_test_h2a_teardown(&fx);
    cfw_test_h2a_dispatch_free(&d);
    return 0;
}

static int test_h2a_window_limited_response(void)
{
    cfw_test_h2a_dispatch_t d;
    cfw_test_h2a_handler_state handler;
    cfw_test_h2a_done_t done;
    cfw_test_h2a_t fx;
    unsigned char settings_pl[6];
    unsigned char out[32768];
    unsigned char wire[256];
    size_t n, got;
    cfw_test_h2a_resp_t resp;
    static const char *names[] = {":method", ":scheme", ":path",
                                  ":authority"};
    static const char *values[] = {"GET", "https", "/big", "x"};
    const char *body = "0123456789abcdef"; /* 16 bytes > window 10 */

    memset(&handler, 0, sizeof(handler));
    handler.status = CFW_HTTP_STATUS_OK;
    handler.body = body;
    memset(&done, 0, sizeof(done));
    CFW_TEST_ASSERT_EQ(cfw_test_h2a_dispatch_init(&d, &handler, "GET /big"), 0);

    /* Peer SETTINGS: INITIAL_WINDOW_SIZE = 10. */
    settings_pl[0] = 0;
    settings_pl[1] = 4;
    settings_pl[2] = 0;
    settings_pl[3] = 0;
    settings_pl[4] = 0;
    settings_pl[5] = 10;

    {
        cfw_http2_conn_options_t conn_opts;
        cfw_http2_app_options_t app_opts;
        cfw_status_t st;
        memset(&conn_opts, 0, sizeof(conn_opts));
        conn_opts.max_out_size = 1 << 20;
        memset(&app_opts, 0, sizeof(app_opts));
        app_opts.dispatch = &d.dispatch;
        app_opts.done = cfw_test_h2a_done;
        app_opts.done_user = &done;
        st = cfw_test_socketpair(fx.pair);
        CFW_TEST_ASSERT_EQ(st, CFW_OK);
        st = cfw_http2_app_init(&fx.app, &fx.pair[1], &conn_opts,
                                &app_opts);
        CFW_TEST_ASSERT_EQ(st, CFW_OK);
    }
    cfw_test_h2a_handshake(&fx.pair[0], settings_pl,
                           sizeof(settings_pl));
    CFW_TEST_ASSERT_EQ(cfw_test_h2a_send_request(&fx.pair[0], names, values, 4, 1, 1), 0);
    CFW_TEST_ASSERT_EQ(cfw_test_h2a_pump(&fx.app), 0);

    /* First drain: only ~10 bytes of DATA should have been sent. */
    got = cfw_test_h2a_drain(&fx.pair[0], out, sizeof(out));
    cfw_test_h2a_collect(out, got, 1, &resp);
    CFW_TEST_ASSERT_TRUE(resp.saw_headers);
    CFW_TEST_ASSERT_TRUE(resp.data_len <= 10);
    CFW_TEST_ASSERT_EQ(done.last_completed, 0);

    /* Grant window on stream 1 and connection 0. */
    {
        /* WINDOW_UPDATE payload is only the 4-byte increment; the
         * stream id lives in the frame header. Both updates go in a
         * single write: split sends can lose the second frame's bytes
         * on this platform's loopback. */
        unsigned char wu[4];
        wu[0] = 0; wu[1] = 0; wu[2] = 0; wu[3] = 10;
        n = cfw_test_h2a_frame(wire, CFW_H2_FRAME_WINDOW_UPDATE, 0, 1, wu,
                               4);
        n += cfw_test_h2a_frame(wire + n, CFW_H2_FRAME_WINDOW_UPDATE, 0, 0,
                                wu, 4);
        cfw_test_h2a_send_all(&fx.pair[0], wire, n);
    }
    cfw_test_sleep_us(5000);
    CFW_TEST_ASSERT_EQ(cfw_test_h2a_pump(&fx.app), 0);
    got = cfw_test_h2a_drain(&fx.pair[0], out, sizeof(out));
    /* Merge the second drain's DATA with the first. */
    {
        cfw_test_h2a_resp_t resp2;
        cfw_test_h2a_collect(out, got, 1, &resp2);
        CFW_TEST_ASSERT_TRUE(resp2.saw_data);
        CFW_TEST_ASSERT_TRUE(resp2.data_end_stream);
        CFW_TEST_ASSERT_EQ(resp2.data_len, 6u);
    }
    CFW_TEST_ASSERT_EQ(done.last_completed, 1);
    CFW_TEST_ASSERT_EQ(done.last_resp_bytes, 16u);
    cfw_test_h2a_teardown(&fx);
    cfw_test_h2a_dispatch_free(&d);
    return 0;
}

/* adopt_upgrade validates its arguments before touching conn state:
 * NULL app/head and a body span with size but no data are all
 * rejected (found by tools/analyzer/cfw_analyze NULL_DEREF triage). */
static int test_h2a_adopt_upgrade_args(void)
{
    cfw_test_h2a_dispatch_t d;
    cfw_test_h2a_handler_state handler;
    cfw_test_h2a_done_t done;
    cfw_test_h2a_t fx;
    cfw_http_request_head_t head;
    cfw_span_t body;

    memset(&handler, 0, sizeof(handler));
    handler.status = CFW_HTTP_STATUS_OK;
    handler.body = "hi";
    memset(&done, 0, sizeof(done));
    CFW_TEST_ASSERT_EQ(cfw_test_h2a_dispatch_init(&d, &handler, "GET /x"), 0);
    CFW_TEST_ASSERT_EQ(cfw_test_h2a_setup(&fx, &d, &handler, &done, NULL), 0);

    memset(&head, 0, sizeof(head));
    memset(&body, 0, sizeof(body));

    CFW_TEST_ASSERT_EQ(cfw_http2_app_adopt_upgrade(NULL, &head, NULL),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_http2_app_adopt_upgrade(&fx.app, NULL, NULL),
                       CFW_ERROR_INVALID_ARGUMENT);
    body.size = 4; /* data stays NULL: malformed span */
    CFW_TEST_ASSERT_EQ(cfw_http2_app_adopt_upgrade(&fx.app, &head, &body),
                       CFW_ERROR_INVALID_ARGUMENT);

    cfw_test_h2a_teardown(&fx);
    cfw_test_h2a_dispatch_free(&d);
    return 0;
}

const cfw_test_case cfw_test_http2_app_cases[] = {
    {"h2a_get_response", test_h2a_get_response},
    {"h2a_post_echo_body", test_h2a_post_echo_body},
    {"h2a_body_too_large", test_h2a_body_too_large},
    {"h2a_missing_path_conn_error", test_h2a_missing_path_conn_error},
    {"h2a_head_request", test_h2a_head_request},
    {"h2a_streaming_response", test_h2a_streaming_response},
    {"h2a_route_miss_404", test_h2a_route_miss_404},
    {"h2a_window_limited_response", test_h2a_window_limited_response},
    {"h2a_adopt_upgrade_args", test_h2a_adopt_upgrade_args},
    {NULL, NULL},
};
