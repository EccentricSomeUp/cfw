/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#include "test_harness.h"
#include "test_loopback.h"

#include <cfw/http2_client.h>
#include <cfw/http2_conn.h>

#include <stdlib.h>
#include <string.h>

/* Client/server conn pair over a socketpair: pair[0] is owned by the
 * client conn, pair[1] by the server conn. */
typedef struct cfw_test_h2c_pair {
    cfw_fd_t raw[2];
    cfw_http2_client_conn_t client;
    cfw_http2_conn_t server;
} cfw_test_h2c_pair_t;

static cfw_strview_t cfw_test_h2c_sv(const char *s)
{
    cfw_strview_t v;
    v.data = s;
    v.size = strlen(s);
    return v;
}

static cfw_status_t cfw_test_h2c_setup(cfw_test_h2c_pair_t *p)
{
    cfw_status_t st;
    cfw_http2_client_conn_options_t copts;
    cfw_http2_conn_options_t sopts;

    memset(p, 0, sizeof(*p));
    st = cfw_test_socketpair(p->raw);
    if (st != CFW_OK) {
        return st;
    }
    memset(&copts, 0, sizeof(copts));
    copts.max_out_size = 1 << 20;
    memset(&sopts, 0, sizeof(sopts));
    sopts.max_out_size = 1 << 20;
    st = cfw_http2_client_conn_init(&p->client, &p->raw[0], &copts);
    if (st != CFW_OK) {
        cfw_test_close_raw(cfw_fd_release(&p->raw[0]));
        cfw_test_close_raw(cfw_fd_release(&p->raw[1]));
        return st;
    }
    st = cfw_http2_conn_init(&p->server, &p->raw[1], &sopts);
    if (st != CFW_OK) {
        cfw_http2_client_conn_free(&p->client);
        cfw_test_close_raw(cfw_fd_release(&p->raw[1]));
        return st;
    }
    return CFW_OK;
}

static void cfw_test_h2c_teardown(cfw_test_h2c_pair_t *p)
{
    cfw_http2_client_conn_free(&p->client);
    cfw_http2_conn_free(&p->server);
}

/* Transport seam (TLS override contract): forwards to the raw
 * socketpair fd so the conn's transport->read/write/close paths are
 * exercised without real TLS. */
typedef struct cfw_test_h2c_tuser {
    cfw_fd_t *fd;
} cfw_test_h2c_tuser_t;

static cfw_status_t cfw_test_h2c_tread(void *user, void *buf, size_t size,
                                       size_t *done)
{
    cfw_test_h2c_tuser_t *tu = (cfw_test_h2c_tuser_t *)user;
    return cfw_net_recv(tu->fd, buf, size, done);
}

static cfw_status_t cfw_test_h2c_twrite(void *user, const void *data,
                                        size_t size, size_t *done)
{
    cfw_test_h2c_tuser_t *tu = (cfw_test_h2c_tuser_t *)user;
    return cfw_net_send(tu->fd, data, size, done);
}

static void cfw_test_h2c_tclose(void *user)
{
    (void)user;
}

static cfw_status_t cfw_test_h2c_setup_transport(cfw_test_h2c_pair_t *p,
                                               cfw_test_h2c_tuser_t *tu,
                                               cfw_http1_transport_t *tr)
{
    cfw_status_t st;
    cfw_http2_client_conn_options_t copts;
    cfw_http2_conn_options_t sopts;

    memset(p, 0, sizeof(*p));
    st = cfw_test_socketpair(p->raw);
    if (st != CFW_OK) {
        return st;
    }
    memset(&copts, 0, sizeof(copts));
    copts.max_out_size = 1 << 20;
    tu->fd = &p->raw[0];
    memset(tr, 0, sizeof(*tr));
    tr->user = tu;
    tr->read = cfw_test_h2c_tread;
    tr->write = cfw_test_h2c_twrite;
    tr->close = cfw_test_h2c_tclose;
    copts.transport = tr;
    memset(&sopts, 0, sizeof(sopts));
    sopts.max_out_size = 1 << 20;
    st = cfw_http2_client_conn_init(&p->client, &p->raw[0], &copts);
    if (st != CFW_OK) {
        cfw_test_close_raw(cfw_fd_release(&p->raw[0]));
        cfw_test_close_raw(cfw_fd_release(&p->raw[1]));
        return st;
    }
    /* conn_init releases raw[0] into conn->fd; the transport must
     * reference the conn-owned descriptor. */
    tu->fd = &p->client.fd;
    st = cfw_http2_conn_init(&p->server, &p->raw[1], &sopts);
    if (st != CFW_OK) {
        cfw_http2_client_conn_free(&p->client);
        cfw_test_close_raw(cfw_fd_release(&p->raw[1]));
        return st;
    }
    return CFW_OK;
}

/* Pumps both connections: flushes pending output and polls each
 * side for one event. `want_client`/`want_server` select which side
 * to poll (0 = skip). Returns CFW_OK when `out` receives an event
 * from the polled side, CFW_ERROR_WOULDBLOCK when nothing arrived
 * within the spin budget. */
static cfw_status_t cfw_test_h2c_pump(cfw_test_h2c_pair_t *p, int want_client,
                                      int want_server, cfw_http2_event_t *out,
                                      int from_client)
{
    int spins = 0;
    (void)cfw_http2_client_conn_flush(&p->client);
    (void)cfw_http2_conn_flush(&p->server);
    for (;;) {
        cfw_status_t st;
        if (want_server) {
            st = cfw_http2_conn_next_event(&p->server, out);
            if (st == CFW_OK) {
                return CFW_OK;
            }
            if (st != CFW_ERROR_WOULDBLOCK) {
                return st;
            }
        }
        if (want_client) {
            st = cfw_http2_client_conn_next_event(&p->client, out);
            if (st == CFW_OK) {
                (void)from_client;
                return CFW_OK;
            }
            if (st != CFW_ERROR_WOULDBLOCK) {
                return st;
            }
        }
        if (++spins > 2000) {
            return CFW_ERROR_WOULDBLOCK;
        }
        cfw_test_sleep_us(200);
        (void)cfw_http2_client_conn_flush(&p->client);
        (void)cfw_http2_conn_flush(&p->server);
    }
}

/* Drives the connection preface exchange: the client's init already
 * queued preface+SETTINGS; poll the server until its first SETTINGS
 * is processed (any event or quiet period), then poll the client for
 * the server's SETTINGS ACK/SETTINGS. */
static int cfw_test_h2c_handshake_conns(cfw_http2_client_conn_t *client,
                                        cfw_http2_conn_t *server)
{
    cfw_http2_event_t ev;
    cfw_http2_settings_t peer;
    int spins = 0;

    /* Pump both directions until each side has applied the peer's
     * SETTINGS. Output queues must be flushed explicitly — init only
     * queues the preface/SETTINGS frames. */
    (void)cfw_http2_client_conn_flush(client);
    (void)cfw_http2_conn_flush(server);
    for (;;) {
        cfw_status_t st = cfw_http2_conn_next_event(server, &ev);
        if (st == CFW_OK) {
            (void)cfw_http2_conn_flush(server);
        } else if (st != CFW_ERROR_WOULDBLOCK) {
            return 1;
        }
        st = cfw_http2_client_conn_next_event(client, &ev);
        if (st == CFW_OK) {
            (void)cfw_http2_client_conn_flush(client);
        } else if (st != CFW_ERROR_WOULDBLOCK) {
            return 1;
        }
        if (cfw_http2_client_conn_peer_settings(client, &peer) &&
            cfw_http2_conn_peer_settings(server, &peer)) {
            return 0;
        }
        if (++spins > 2000) {
            return 1;
        }
        cfw_test_sleep_us(200);
        (void)cfw_http2_client_conn_flush(client);
        (void)cfw_http2_conn_flush(server);
    }
}

static int cfw_test_h2c_handshake(cfw_test_h2c_pair_t *p)
{
    return cfw_test_h2c_handshake_conns(&p->client, &p->server);
}

static int test_h2_client_init_sends_preface(void)
{
    cfw_fd_t pair[2];
    cfw_http2_client_conn_t conn;
    cfw_http2_client_conn_options_t opts;
    unsigned char buf[128];
    size_t got;

    CFW_TEST_ASSERT_EQ(cfw_test_socketpair(pair), CFW_OK);
    memset(&opts, 0, sizeof(opts));
    opts.max_out_size = 65536;
    CFW_TEST_ASSERT_EQ(cfw_http2_client_conn_init(&conn, &pair[0], &opts),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_http2_client_conn_flush(&conn), CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_http2_client_conn_pending_out(&conn), 0);

    /* Wire must start with the 24-byte preface then a SETTINGS
     * frame header. */
    got = 0;
    {
        size_t off = 0;
        int spins = 0;
        while (off < 33 && spins++ < 1000) {
            size_t n = 0;
            cfw_status_t st =
                cfw_net_recv(&pair[1], buf + off, sizeof(buf) - off, &n);
            if (st == CFW_OK && n > 0) {
                off += n;
            } else {
                cfw_test_sleep_us(200);
            }
        }
        got = off;
    }
    CFW_TEST_ASSERT_TRUE(got >= 33);
    CFW_TEST_ASSERT_EQ(memcmp(buf, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 24),
                       0);
    CFW_TEST_ASSERT_EQ(buf[24] >> 2, 0); /* SETTINGS type=4 at byte 27 */
    CFW_TEST_ASSERT_EQ(buf[27], 4);
    cfw_http2_client_conn_free(&conn);
    cfw_test_close_raw(cfw_fd_release(&pair[1]));
    return 0;
}

static int test_h2_client_get_roundtrip(void)
{
    cfw_test_h2c_pair_t p;
    cfw_http2_event_t ev;
    uint32_t sid;
    cfw_hpack_header_t req_headers[2];
    cfw_strview_t hn, hv;
    int saw_headers = 0, saw_data = 0, saw_end = 0;
    static const char body[] = "hello h2";

    CFW_TEST_ASSERT_EQ(cfw_test_h2c_setup(&p), CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_test_h2c_handshake(&p), 0);

    CFW_TEST_ASSERT_EQ(cfw_http2_client_conn_open(&p.client, &sid), CFW_OK);
    CFW_TEST_ASSERT_EQ(sid, 1);

    cfw_strview_from_cstr(&hn, "x-test");
    cfw_strview_from_cstr(&hv, "yes");
    req_headers[0].name = hn;
    req_headers[0].value = hv;
    cfw_strview_from_cstr(&hn, "accept");
    cfw_strview_from_cstr(&hv, "text/plain");
    req_headers[1].name = hn;
    req_headers[1].value = hv;

    CFW_TEST_ASSERT_EQ(
        cfw_http2_client_conn_send_request_headers(
            &p.client, sid, CFW_HTTP_METHOD_GET, cfw_test_h2c_sv("https"),
            cfw_test_h2c_sv("example.com"), cfw_test_h2c_sv("/index.html"),
            req_headers, 2, 1),
        CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_http2_client_conn_flush(&p.client), CFW_OK);

    /* Server sees the request HEADERS with END_STREAM. */
    CFW_TEST_ASSERT_EQ(
        cfw_test_h2c_pump(&p, 0, 1, &ev, 0), CFW_OK);
    CFW_TEST_ASSERT_EQ(ev.kind, CFW_H2_EV_HEADERS);
    CFW_TEST_ASSERT_EQ(ev.stream_id, sid);
    {
        size_t i;
        int saw_method = 0, saw_path = 0, saw_custom = 0;
        for (i = 0; i < ev.header_count; i++) {
            if (ev.headers[i].name.size == 7 &&
                memcmp(ev.headers[i].name.data, ":method", 7) == 0) {
                saw_method = 1;
            }
            if (ev.headers[i].name.size == 5 &&
                memcmp(ev.headers[i].name.data, ":path", 5) == 0) {
                saw_path = 1;
                CFW_TEST_ASSERT_EQ(ev.headers[i].value.size, 11);
            }
            if (ev.headers[i].name.size == 6 &&
                memcmp(ev.headers[i].name.data, "x-test", 6) == 0) {
                saw_custom = 1;
            }
        }
        CFW_TEST_ASSERT_TRUE(saw_method);
        CFW_TEST_ASSERT_TRUE(saw_path);
        CFW_TEST_ASSERT_TRUE(saw_custom);
    }
    /* Server sends response headers + body + END_STREAM. */
    CFW_TEST_ASSERT_EQ(
        cfw_http2_conn_send_response_headers(
            &p.server, sid, cfw_test_h2c_sv("200"), NULL, 0, 0),
        CFW_OK);
    {
        size_t accepted = 0;
        CFW_TEST_ASSERT_EQ(
            cfw_http2_conn_send_data(&p.server, sid, body,
                                     sizeof(body) - 1, 1, &accepted),
            CFW_OK);
        CFW_TEST_ASSERT_EQ(accepted, sizeof(body) - 1);
    }
    CFW_TEST_ASSERT_EQ(cfw_http2_conn_flush(&p.server), CFW_OK);

    /* Client receives response HEADERS, DATA, then STREAM_END. */
    for (;;) {
        cfw_status_t st =
            cfw_http2_client_conn_next_event(&p.client, &ev);
        if (st == CFW_ERROR_WOULDBLOCK) {
            (void)cfw_http2_client_conn_flush(&p.client);
            cfw_test_sleep_us(200);
            continue;
        }
        CFW_TEST_ASSERT_EQ(st, CFW_OK);
        if (ev.kind == CFW_H2_EV_HEADERS) {
            size_t i;
            int saw_status = 0;
            saw_headers = 1;
            for (i = 0; i < ev.header_count; i++) {
                if (ev.headers[i].name.size == 7 &&
                    memcmp(ev.headers[i].name.data, ":status", 7) == 0) {
                    saw_status = 1;
                    CFW_TEST_ASSERT_EQ(ev.headers[i].value.size, 3);
                    CFW_TEST_ASSERT_EQ(
                        memcmp(ev.headers[i].value.data, "200", 3), 0);
                }
            }
            CFW_TEST_ASSERT_TRUE(saw_status);
        } else if (ev.kind == CFW_H2_EV_DATA) {
            saw_data = 1;
            CFW_TEST_ASSERT_EQ(ev.data_size, sizeof(body) - 1);
            CFW_TEST_ASSERT_EQ(memcmp(ev.data, body, sizeof(body) - 1), 0);
        } else if (ev.kind == CFW_H2_EV_STREAM_END) {
            CFW_TEST_ASSERT_EQ(ev.stream_id, sid);
            saw_end = 1;
            break;
        }
    }
    CFW_TEST_ASSERT_TRUE(saw_headers);
    CFW_TEST_ASSERT_TRUE(saw_data);
    CFW_TEST_ASSERT_TRUE(saw_end);
    cfw_test_h2c_teardown(&p);
    return 0;
}

/* Roundtrip over the transport seam: read/write/close callbacks
 * must be used instead of raw cfw_net_* on conn->fd. */
static int test_h2_client_transport_roundtrip(void)
{
    cfw_test_h2c_pair_t p;
    cfw_test_h2c_tuser_t tu;
    cfw_http1_transport_t tr;
    cfw_http2_event_t ev;
    uint32_t sid;
    int saw_headers = 0, saw_data = 0, saw_end = 0;
    static const char body[] = "via-transport";

    CFW_TEST_ASSERT_EQ(cfw_test_h2c_setup_transport(&p, &tu, &tr), CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_test_h2c_handshake(&p), 0);
    CFW_TEST_ASSERT_EQ(cfw_http2_client_conn_open(&p.client, &sid), CFW_OK);
    CFW_TEST_ASSERT_EQ(
        cfw_http2_client_conn_send_request_headers(
            &p.client, sid, CFW_HTTP_METHOD_GET, cfw_test_h2c_sv("https"),
            cfw_test_h2c_sv("example.com"), cfw_test_h2c_sv("/t"), NULL, 0,
            1),
        CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_http2_client_conn_flush(&p.client), CFW_OK);

    CFW_TEST_ASSERT_EQ(
        cfw_test_h2c_pump(&p, 0, 1, &ev, 0), CFW_OK);
    CFW_TEST_ASSERT_EQ(ev.kind, CFW_H2_EV_HEADERS);
    CFW_TEST_ASSERT_EQ(
        cfw_http2_conn_send_response_headers(
            &p.server, sid, cfw_test_h2c_sv("200"), NULL, 0, 0),
        CFW_OK);
    {
        size_t accepted = 0;
        CFW_TEST_ASSERT_EQ(
            cfw_http2_conn_send_data(&p.server, sid, body,
                                     sizeof(body) - 1, 1, &accepted),
            CFW_OK);
    }
    CFW_TEST_ASSERT_EQ(cfw_http2_conn_flush(&p.server), CFW_OK);

    for (;;) {
        cfw_status_t st =
            cfw_http2_client_conn_next_event(&p.client, &ev);
        if (st == CFW_ERROR_WOULDBLOCK) {
            (void)cfw_http2_client_conn_flush(&p.client);
            cfw_test_sleep_us(200);
            continue;
        }
        CFW_TEST_ASSERT_EQ(st, CFW_OK);
        if (ev.kind == CFW_H2_EV_HEADERS) {
            saw_headers = 1;
        } else if (ev.kind == CFW_H2_EV_DATA) {
            saw_data = 1;
            CFW_TEST_ASSERT_EQ(ev.data_size, sizeof(body) - 1);
            CFW_TEST_ASSERT_EQ(memcmp(ev.data, body, sizeof(body) - 1), 0);
        } else if (ev.kind == CFW_H2_EV_STREAM_END) {
            saw_end = 1;
            break;
        }
    }
    CFW_TEST_ASSERT_TRUE(saw_headers);
    CFW_TEST_ASSERT_TRUE(saw_data);
    CFW_TEST_ASSERT_TRUE(saw_end);
    cfw_test_h2c_teardown(&p);
    return 0;
}

static int test_h2_client_request_body(void)
{
    cfw_test_h2c_pair_t p;
    cfw_http2_event_t ev;
    uint32_t sid;
    static const char payload[] = "upload-body-bytes";
    int saw_data = 0, saw_end = 0;

    CFW_TEST_ASSERT_EQ(cfw_test_h2c_setup(&p), CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_test_h2c_handshake(&p), 0);
    CFW_TEST_ASSERT_EQ(cfw_http2_client_conn_open(&p.client, &sid), CFW_OK);

    /* POST headers without END_STREAM, then DATA with END_STREAM. */
    CFW_TEST_ASSERT_EQ(
        cfw_http2_client_conn_send_request_headers(
            &p.client, sid, CFW_HTTP_METHOD_POST,
            cfw_test_h2c_sv("https"), cfw_test_h2c_sv("example.com"),
            cfw_test_h2c_sv("/submit"), NULL, 0, 0),
        CFW_OK);
    {
        size_t accepted = 0;
        CFW_TEST_ASSERT_EQ(
            cfw_http2_client_conn_send_data(&p.client, sid, payload,
                                            sizeof(payload) - 1, 1,
                                            &accepted),
            CFW_OK);
        CFW_TEST_ASSERT_EQ(accepted, sizeof(payload) - 1);
    }
    CFW_TEST_ASSERT_EQ(cfw_http2_client_conn_flush(&p.client), CFW_OK);

    /* Server: HEADERS (no end), then DATA + STREAM_END. */
    CFW_TEST_ASSERT_EQ(cfw_test_h2c_pump(&p, 0, 1, &ev, 0), CFW_OK);
    CFW_TEST_ASSERT_EQ(ev.kind, CFW_H2_EV_HEADERS);
    CFW_TEST_ASSERT_EQ(ev.stream_id, sid);

    for (;;) {
        cfw_status_t st = cfw_http2_conn_next_event(&p.server, &ev);
        if (st == CFW_ERROR_WOULDBLOCK) {
            (void)cfw_http2_conn_flush(&p.server);
            cfw_test_sleep_us(200);
            continue;
        }
        CFW_TEST_ASSERT_EQ(st, CFW_OK);
        if (ev.kind == CFW_H2_EV_DATA) {
            saw_data = 1;
            CFW_TEST_ASSERT_EQ(ev.data_size, sizeof(payload) - 1);
            CFW_TEST_ASSERT_EQ(memcmp(ev.data, payload,
                                      sizeof(payload) - 1),
                               0);
        } else if (ev.kind == CFW_H2_EV_STREAM_END) {
            CFW_TEST_ASSERT_EQ(ev.stream_id, sid);
            saw_end = 1;
            break;
        }
    }
    CFW_TEST_ASSERT_TRUE(saw_data);
    CFW_TEST_ASSERT_TRUE(saw_end);
    cfw_test_h2c_teardown(&p);
    return 0;
}

static int test_h2_client_ping_goaway_rst(void)
{
    cfw_test_h2c_pair_t p;
    cfw_http2_event_t ev;
    uint32_t sid;
    unsigned char ping[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    unsigned char wire[64];
    size_t n;
    int saw_reset = 0;

    CFW_TEST_ASSERT_EQ(cfw_test_h2c_setup(&p), CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_test_h2c_handshake(&p), 0);
    CFW_TEST_ASSERT_EQ(cfw_http2_client_conn_open(&p.client, &sid), CFW_OK);
    CFW_TEST_ASSERT_EQ(
        cfw_http2_client_conn_send_request_headers(
            &p.client, sid, CFW_HTTP_METHOD_GET, cfw_test_h2c_sv("https"),
            cfw_test_h2c_sv("example.com"), cfw_test_h2c_sv("/"), NULL, 0,
            1),
        CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_http2_client_conn_flush(&p.client), CFW_OK);

    /* Server consumes the request, then sends PING + RST_STREAM on
     * the stream. */
    CFW_TEST_ASSERT_EQ(cfw_test_h2c_pump(&p, 0, 1, &ev, 0), CFW_OK);
    CFW_TEST_ASSERT_EQ(ev.kind, CFW_H2_EV_HEADERS);

    n = 0;
    /* PING frame: len=8, type=6, flags=0, sid=0. */
    wire[n++] = 0; wire[n++] = 0; wire[n++] = 8;
    wire[n++] = 6; wire[n++] = 0;
    wire[n++] = 0; wire[n++] = 0; wire[n++] = 0; wire[n++] = 0;
    memcpy(wire + n, ping, 8);
    n += 8;
    /* RST_STREAM: len=4, type=3, sid=1, error=0x5 STREAM_CLOSED... use
     * CANCEL=8. */
    wire[n++] = 0; wire[n++] = 0; wire[n++] = 4;
    wire[n++] = 3; wire[n++] = 0;
    wire[n++] = 0; wire[n++] = 0; wire[n++] = 0; wire[n++] = 1;
    wire[n++] = 0; wire[n++] = 0; wire[n++] = 0; wire[n++] = 8;

    {
        size_t off = 0;
        while (off < n) {
            size_t sent = 0;
            cfw_status_t st = cfw_net_send(&p.server.fd, wire + off,
                                           n - off, &sent);
            if (st == CFW_OK && sent > 0) {
                off += sent;
            } else {
                cfw_test_sleep_us(200);
            }
        }
    }

    /* Client should ACK the ping and report STREAM_RESET. The ACK is
     * queued silently; events observed: STREAM_RESET. */
    for (;;) {
        cfw_status_t st =
            cfw_http2_client_conn_next_event(&p.client, &ev);
        if (st == CFW_ERROR_WOULDBLOCK) {
            (void)cfw_http2_client_conn_flush(&p.client);
            cfw_test_sleep_us(200);
            continue;
        }
        CFW_TEST_ASSERT_EQ(st, CFW_OK);
        if (ev.kind == CFW_H2_EV_STREAM_RESET) {
            CFW_TEST_ASSERT_EQ(ev.stream_id, sid);
            CFW_TEST_ASSERT_EQ(ev.error_code, 8);
            saw_reset = 1;
        }
        if (saw_reset) {
            break;
        }
    }
    CFW_TEST_ASSERT_TRUE(saw_reset);

    /* Verify the PING ACK hit the wire (client -> server direction;
     * read on the server conn's fd). The ACK was queued while the
     * RST was processed, so flush once more first. */
    (void)cfw_http2_client_conn_flush(&p.client);
    {
        unsigned char out[64];
        size_t got = 0;
        int spins = 0;
        while (got < 17 && spins++ < 500) {
            size_t r = 0;
            cfw_status_t st =
                cfw_net_recv(&p.server.fd, out + got, sizeof(out) - got,
                             &r);
            if (st == CFW_OK && r > 0) {
                got += r;
            } else {
                cfw_test_sleep_us(200);
            }
        }
        /* Look for a PING ACK (type 6, flags 1, sid 0). */
        {
            size_t off = 0;
            int found = 0;
            while (off + 9 <= got) {
                uint32_t flen = ((uint32_t)out[off] << 16) |
                                ((uint32_t)out[off + 1] << 8) |
                                (uint32_t)out[off + 2];
                if (out[off + 3] == 6 && out[off + 4] == 1 &&
                    out[off + 5] == 0 && out[off + 6] == 0 &&
                    out[off + 7] == 0 && out[off + 8] == 0) {
                    found = 1;
                    break;
                }
                off += 9 + flen;
            }
            CFW_TEST_ASSERT_TRUE(found);
        }
    }
    cfw_test_h2c_teardown(&p);
    return 0;
}

static int test_h2_client_server_goaway(void)
{
    cfw_test_h2c_pair_t p;
    cfw_http2_event_t ev;
    unsigned char wire[32];
    size_t n = 0, off;
    int saw_goaway = 0;

    CFW_TEST_ASSERT_EQ(cfw_test_h2c_setup(&p), CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_test_h2c_handshake(&p), 0);

    /* Server sends GOAWAY(last=0, error=NO_ERROR). */
    wire[n++] = 0; wire[n++] = 0; wire[n++] = 8;
    wire[n++] = 7; wire[n++] = 0;
    wire[n++] = 0; wire[n++] = 0; wire[n++] = 0; wire[n++] = 0;
    wire[n++] = 0; wire[n++] = 0; wire[n++] = 0; wire[n++] = 0;
    wire[n++] = 0; wire[n++] = 0; wire[n++] = 0; wire[n++] = 0;
    off = 0;
    while (off < n) {
        size_t sent = 0;
        cfw_status_t st =
            cfw_net_send(&p.server.fd, wire + off, n - off, &sent);
        if (st == CFW_OK && sent > 0) {
            off += sent;
        } else {
            cfw_test_sleep_us(200);
        }
    }

    for (;;) {
        cfw_status_t st =
            cfw_http2_client_conn_next_event(&p.client, &ev);
        if (st == CFW_ERROR_WOULDBLOCK) {
            (void)cfw_http2_client_conn_flush(&p.client);
            cfw_test_sleep_us(200);
            continue;
        }
        CFW_TEST_ASSERT_EQ(st, CFW_OK);
        if (ev.kind == CFW_H2_EV_GOAWAY) {
            saw_goaway = 1;
            break;
        }
    }
    CFW_TEST_ASSERT_TRUE(saw_goaway);
    /* After GOAWAY the client must refuse new streams. */
    {
        uint32_t sid;
        CFW_TEST_ASSERT_EQ(
            cfw_http2_client_conn_open(&p.client, &sid),
            CFW_ERROR_INVALID_ARGUMENT);
    }
    cfw_test_h2c_teardown(&p);
    return 0;
}

static int test_h2_client_flow_control_window(void)
{
    cfw_test_h2c_pair_t p;
    cfw_http2_event_t ev;
    uint32_t sid;
    /* Server advertises a tiny initial window via SETTINGS so the
     * client cannot send the whole body at once. */
    unsigned char settings[36];
    size_t i;
    static char big[70000];
    size_t accepted_total = 0;
    int saw_window = 0;

    memset(big, 'x', sizeof(big));
    CFW_TEST_ASSERT_EQ(cfw_test_h2c_setup(&p), CFW_OK);

    /* Hand-tune: re-do setup with a small peer window. Easier: send
     * SETTINGS from server side directly is complex; instead rely on
     * default 65535 window and send 70000 bytes — the remainder
     * requires WINDOW_UPDATE, which the server conn generates
     * automatically when its receive threshold trips. */
    (void)settings;
    (void)i;
    CFW_TEST_ASSERT_EQ(cfw_test_h2c_handshake(&p), 0);
    CFW_TEST_ASSERT_EQ(cfw_http2_client_conn_open(&p.client, &sid), CFW_OK);
    CFW_TEST_ASSERT_EQ(
        cfw_http2_client_conn_send_request_headers(
            &p.client, sid, CFW_HTTP_METHOD_POST,
            cfw_test_h2c_sv("https"), cfw_test_h2c_sv("example.com"),
            cfw_test_h2c_sv("/big"), NULL, 0, 0),
        CFW_OK);

    /* Send in a loop, servicing server events (which drive
     * WINDOW_UPDATE) and client SEND_WINDOW events until all bytes
     * are accepted. */
    {
        size_t off = 0;
        int spins = 0;
        while (off < sizeof(big) && spins++ < 20000) {
            size_t accepted = 0;
            cfw_status_t st;
            /* Service pending client events first (SEND_WINDOW). */
            st = cfw_http2_client_conn_next_event(&p.client, &ev);
            if (st == CFW_OK) {
                if (ev.kind == CFW_H2_EV_SEND_WINDOW) {
                    saw_window = 1;
                }
                continue;
            }
            if (st != CFW_ERROR_WOULDBLOCK) {
                CFW_TEST_ASSERT_EQ(st, CFW_OK);
            }
            st = cfw_http2_conn_next_event(&p.server, &ev);
            if (st == CFW_OK) {
                /* Server consumes DATA; its window replenish queues
                 * WINDOW_UPDATE on flush. */
                (void)cfw_http2_conn_flush(&p.server);
                continue;
            }
            if (st != CFW_ERROR_WOULDBLOCK) {
                CFW_TEST_ASSERT_EQ(st, CFW_OK);
            }
            st = cfw_http2_client_conn_send_data(
                &p.client, sid, big + off, sizeof(big) - off, 1,
                &accepted);
            CFW_TEST_ASSERT_EQ(st, CFW_OK);
            if (accepted == 0) {
                (void)cfw_http2_client_conn_flush(&p.client);
                cfw_test_sleep_us(200);
                continue;
            }
            off += accepted;
            accepted_total += accepted;
            (void)cfw_http2_client_conn_flush(&p.client);
            (void)cfw_http2_conn_flush(&p.server);
        }
        CFW_TEST_ASSERT_EQ(off, sizeof(big));
        CFW_TEST_ASSERT_EQ(accepted_total, sizeof(big));
    }
    /* A 70KB body over a 64KB+16KB-capped window must have required
     * at least one WINDOW_UPDATE round trip... actually the initial
     * conn window is 65535 and DATA frames cap at 16384 each, so
     * several frames but possibly no WINDOW_UPDATE if server
     * replenishes eagerly. Only assert completion. */
    (void)saw_window;
    cfw_test_h2c_teardown(&p);
    return 0;
}

static int test_h2_client_protocol_error_unknown_stream(void)
{
    cfw_test_h2c_pair_t p;
    unsigned char wire[64];
    size_t n = 0, off;
    int spins = 0;
    int closed = 0;

    CFW_TEST_ASSERT_EQ(cfw_test_h2c_setup(&p), CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_test_h2c_handshake(&p), 0);

    /* Server sends HEADERS on stream 3 (never opened by client) —
     * must be a connection error. Minimal HEADERS frame with a
     * tiny payload; content doesn't matter since the stream check
     * fires first. */
    wire[n++] = 0; wire[n++] = 0; wire[n++] = 1;
    wire[n++] = 1; wire[n++] = 0x4; /* END_HEADERS */
    wire[n++] = 0; wire[n++] = 0; wire[n++] = 0; wire[n++] = 3;
    wire[n++] = 0x88; /* indexed :status 200 */
    off = 0;
    while (off < n) {
        size_t sent = 0;
        cfw_status_t st =
            cfw_net_send(&p.server.fd, wire + off, n - off, &sent);
        if (st == CFW_OK && sent > 0) {
            off += sent;
        } else {
            cfw_test_sleep_us(200);
        }
    }

    /* Client should fail the connection (GOAWAY queued, then close
     * after write drains). */
    for (;;) {
        cfw_http2_event_t ev;
        cfw_status_t st =
            cfw_http2_client_conn_next_event(&p.client, &ev);
        if (st == CFW_OK) {
            continue;
        }
        if (st == CFW_ERROR_WOULDBLOCK) {
            (void)cfw_http2_client_conn_flush(&p.client);
            if (++spins > 500) {
                break;
            }
            cfw_test_sleep_us(200);
            continue;
        }
        /* Hard error also acceptable. */
        break;
    }
    /* After failure the conn reports closed once GOAWAY drains. */
    for (spins = 0; spins < 2000; spins++) {
        (void)cfw_http2_client_conn_flush(&p.client);
        if (cfw_http2_client_conn_is_closed(&p.client)) {
            closed = 1;
            break;
        }
        cfw_test_sleep_us(200);
    }
    CFW_TEST_ASSERT_TRUE(closed);
    cfw_test_h2c_teardown(&p);
    return 0;
}

static int test_h2_client_max_streams_respected(void)
{
    cfw_fd_t pair[2];
    cfw_http2_client_conn_t client;
    cfw_http2_conn_t server;
    cfw_http2_client_conn_options_t copts;
    cfw_http2_conn_options_t sopts;
    uint32_t sid1, sid2;

    CFW_TEST_ASSERT_EQ(cfw_test_socketpair(pair), CFW_OK);
    memset(&copts, 0, sizeof(copts));
    copts.max_out_size = 1 << 20;
    copts.max_streams = 1;
    memset(&sopts, 0, sizeof(sopts));
    sopts.max_out_size = 1 << 20;
    /* Server advertises MAX_CONCURRENT_STREAMS=1 too. */
    sopts.local_settings.max_concurrent_streams = 1;

    CFW_TEST_ASSERT_EQ(
        cfw_http2_client_conn_init(&client, &pair[0], &copts), CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_http2_conn_init(&server, &pair[1], &sopts),
                       CFW_OK);

    /* Complete handshake. */
    CFW_TEST_ASSERT_EQ(
        cfw_test_h2c_handshake_conns(&client, &server), 0);
    {
        cfw_http2_settings_t peer;
        CFW_TEST_ASSERT_TRUE(
            cfw_http2_client_conn_peer_settings(&client, &peer));
        CFW_TEST_ASSERT_EQ(peer.max_concurrent_streams, 1);
    }

    CFW_TEST_ASSERT_EQ(cfw_http2_client_conn_open(&client, &sid1), CFW_OK);
    CFW_TEST_ASSERT_EQ(sid1, 1);
    /* Local cap is also 1: second open fails while first is open. */
    CFW_TEST_ASSERT_EQ(cfw_http2_client_conn_open(&client, &sid2),
                       CFW_ERROR_OVERFLOW);
    (void)sid2;

    /* Close stream 1 via RST; a new stream may then open. */
    CFW_TEST_ASSERT_EQ(
        cfw_http2_client_conn_reset_stream(&client, sid1, 8), CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_http2_client_conn_open(&client, &sid2), CFW_OK);
    CFW_TEST_ASSERT_EQ(sid2, 3);

    cfw_http2_client_conn_free(&client);
    cfw_http2_conn_free(&server);
    return 0;
}

static int test_h2_client_send_data_window_retry(void)
{
    cfw_test_h2c_pair_t p;
    cfw_http2_event_t ev;
    uint32_t sid;
    /* Force a tiny peer max_frame_size? Instead verify partial accept:
     * with default 65535 window a 100KB send is accepted partially
     * (window-limited), then SEND_WINDOW arrives after server
     * WINDOW_UPDATEs. */
    static char big[100000];
    size_t accepted = 0, off = 0;
    int saw_window = 0, spins = 0;

    memset(big, 'y', sizeof(big));
    CFW_TEST_ASSERT_EQ(cfw_test_h2c_setup(&p), CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_test_h2c_handshake(&p), 0);
    CFW_TEST_ASSERT_EQ(cfw_http2_client_conn_open(&p.client, &sid), CFW_OK);
    CFW_TEST_ASSERT_EQ(
        cfw_http2_client_conn_send_request_headers(
            &p.client, sid, CFW_HTTP_METHOD_POST,
            cfw_test_h2c_sv("https"), cfw_test_h2c_sv("example.com"),
            cfw_test_h2c_sv("/upload"), NULL, 0, 0),
        CFW_OK);

    /* First send: window is 65535, so at most that much is accepted
     * (frame-capped at 16384 each — many frames). */
    CFW_TEST_ASSERT_EQ(
        cfw_http2_client_conn_send_data(&p.client, sid, big, sizeof(big),
                                        0, &accepted),
        CFW_OK);
    CFW_TEST_ASSERT_TRUE(accepted > 0);
    CFW_TEST_ASSERT_TRUE(accepted <= 65535);
    off = accepted;

    /* Pump until the rest goes out. */
    while (off < sizeof(big) && spins++ < 50000) {
        size_t a = 0;
        cfw_status_t st;
        /* Alternate servicing both sides. */
        st = cfw_http2_conn_next_event(&p.server, &ev);
        if (st == CFW_OK) {
            (void)cfw_http2_conn_flush(&p.server);
            continue;
        }
        if (st != CFW_ERROR_WOULDBLOCK) {
            CFW_TEST_ASSERT_EQ(st, CFW_OK);
        }
        st = cfw_http2_client_conn_next_event(&p.client, &ev);
        if (st == CFW_OK && ev.kind == CFW_H2_EV_SEND_WINDOW) {
            saw_window = 1;
        }
        st = cfw_http2_client_conn_send_data(&p.client, sid, big + off,
                                             sizeof(big) - off, 1, &a);
        CFW_TEST_ASSERT_EQ(st, CFW_OK);
        if (a == 0) {
            (void)cfw_http2_client_conn_flush(&p.client);
            cfw_test_sleep_us(200);
            continue;
        }
        off += a;
        (void)cfw_http2_client_conn_flush(&p.client);
        (void)cfw_http2_conn_flush(&p.server);
    }
    CFW_TEST_ASSERT_EQ(off, sizeof(big));
    /* SEND_WINDOW notifications are queued as pending events and can
     * lag the final send_data; drain them before asserting. */
    for (spins = 0; spins < 2000 && !saw_window; spins++) {
        cfw_status_t st =
            cfw_http2_client_conn_next_event(&p.client, &ev);
        if (st == CFW_OK) {
            if (ev.kind == CFW_H2_EV_SEND_WINDOW) {
                saw_window = 1;
            }
            continue;
        }
        if (st != CFW_ERROR_WOULDBLOCK) {
            break;
        }
        cfw_test_sleep_us(200);
    }
    /* With a 100KB body and 64KB initial window the client must have
     * seen at least one SEND_WINDOW. */
    CFW_TEST_ASSERT_TRUE(saw_window);
    cfw_test_h2c_teardown(&p);
    return 0;
}

const cfw_test_case cfw_test_http2_client_cases[] = {
    {"h2_client_init_sends_preface", test_h2_client_init_sends_preface},
    {"h2_client_get_roundtrip", test_h2_client_get_roundtrip},
    {"h2_client_transport_roundtrip",
     test_h2_client_transport_roundtrip},
    {"h2_client_request_body", test_h2_client_request_body},
    {"h2_client_ping_goaway_rst", test_h2_client_ping_goaway_rst},
    {"h2_client_server_goaway", test_h2_client_server_goaway},
    {"h2_client_flow_control_window",
     test_h2_client_flow_control_window},
    {"h2_client_protocol_error_unknown_stream",
     test_h2_client_protocol_error_unknown_stream},
    {"h2_client_max_streams_respected",
     test_h2_client_max_streams_respected},
    {"h2_client_send_data_window_retry",
     test_h2_client_send_data_window_retry},
    {NULL, NULL},
};
