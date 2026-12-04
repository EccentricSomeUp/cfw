/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#include "test_harness.h"
#include "test_loopback.h"

#include <cfw/http2_conn.h>

#include <stdlib.h>
#include <string.h>

/* Serializes one frame header+payload (test-side mirror of the
 * codec; the codec itself is covered by test_http2_frame). */
static size_t cfw_test_h2_frame(unsigned char *out, uint8_t type,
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

static cfw_strview_t cfw_test_sv(const char *s)
{
    cfw_strview_t v;
    v.data = s;
    v.size = strlen(s);
    return v;
}

static const unsigned char cfw_test_h2_preface[] =
    "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/* Sends all bytes on the client fd, retrying WOULDBLOCK. */
static void cfw_test_h2_send_all(cfw_fd_t *fd, const unsigned char *data,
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
 * peer may still be in flight when the next recv/next_event runs.
 * Helpers therefore retry WOULDBLOCK within a bounded budget,
 * matching the discipline in test_http1_conn.c. */

/* next_event with bounded WOULDBLOCK retry: returns the first
 * non-WOULDBLOCK status, or WOULDBLOCK after ~200ms of quiet (used
 * both for expecting a result and for pump-until-consumed sites). */
static cfw_status_t cfw_test_h2_next_event(cfw_http2_conn_t *conn,
                                           cfw_http2_event_t *ev)
{
    int spins = 0;
    cfw_status_t st;
    for (;;) {
        st = cfw_http2_conn_next_event(conn, ev);
        if (st != CFW_ERROR_WOULDBLOCK || ++spins > 200) {
            return st;
        }
        cfw_test_sleep_us(1000);
    }
}

/* Drains whatever the server currently has queued to the client,
 * waiting for in-flight bytes: up to ~300ms for the first byte and
 * ~30ms of silence once data is flowing (stragglers of one flush can
 * arrive as separate loopback segments on BSD/macOS). */
static size_t cfw_test_h2_drain(cfw_fd_t *fd, unsigned char *buf,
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

/* Common fixture: socketpair + server conn. pair[0] stays the raw
 * client; pair[1] is owned by conn. */
static cfw_status_t cfw_test_h2_setup(cfw_fd_t pair[2],
                                      cfw_http2_conn_t *conn,
                                      const cfw_http2_conn_options_t *opts)
{
    cfw_status_t st = cfw_test_socketpair(pair);
    if (st != CFW_OK) {
        return st;
    }
    return cfw_http2_conn_init(conn, &pair[1], opts);
}

static void cfw_test_h2_teardown(cfw_fd_t pair[2],
                                 cfw_http2_conn_t *conn)
{
    cfw_http2_conn_free(conn);
    cfw_test_close_raw(cfw_fd_release(&pair[0]));
}

/* Writes the client preface + an (optionally empty) SETTINGS frame. */
static void cfw_test_h2_handshake(cfw_fd_t *client,
                                  const unsigned char *settings_payload,
                                  size_t settings_len)
{
    unsigned char buf[128];
    size_t n = 0;
    memcpy(buf, cfw_test_h2_preface, 24);
    n = 24;
    n += cfw_test_h2_frame(buf + n, CFW_H2_FRAME_SETTINGS, 0, 0,
                           settings_payload, settings_len);
    cfw_test_h2_send_all(client, buf, n);
}

/* A minimal valid request header block: :method GET, :scheme http,
 * :path /, :authority "x" — 6 octets via static indexes + one
 * literal. */
static const unsigned char cfw_test_h2_headers_block[] = {
    0x82, 0x86, 0x84, 0x41, 0x01, 'x'};

static int test_h2_conn_init_and_settings(void)
{
    cfw_fd_t pair[2];
    cfw_http2_conn_t conn;
    cfw_http2_conn_options_t opts;
    unsigned char out[64];
    cfw_h2_frame_t f;

    memset(&opts, 0, sizeof(opts));
    opts.max_out_size = 65536;
    CFW_TEST_ASSERT_EQ(cfw_test_h2_setup(pair, &conn, &opts), CFW_OK);

    /* Our SETTINGS frame is queued immediately. */
    CFW_TEST_ASSERT_TRUE(cfw_http2_conn_pending_out(&conn) >= 9);
    cfw_http2_conn_flush(&conn);
    {
        size_t got = cfw_test_h2_drain(&pair[0], out, sizeof(out));
        CFW_TEST_ASSERT_EQ(got, 9u + 36u);
        CFW_TEST_ASSERT_EQ(cfw_h2_frame_parse_header(out, got, &f),
                           CFW_OK);
        CFW_TEST_ASSERT_EQ(f.type, CFW_H2_FRAME_SETTINGS);
        CFW_TEST_ASSERT_EQ(f.flags, 0u);
        CFW_TEST_ASSERT_EQ(f.stream_id, 0u);
        CFW_TEST_ASSERT_EQ(f.length, 36u);
    }
    CFW_TEST_ASSERT_EQ(cfw_http2_conn_is_closed(&conn), 0);
    cfw_test_h2_teardown(pair, &conn);
    return 0;
}

static int test_h2_conn_headers_and_stream_end(void)
{
    cfw_fd_t pair[2];
    cfw_http2_conn_t conn;
    cfw_http2_conn_options_t opts;
    unsigned char wire[256];
    unsigned char out[512];
    size_t n;
    cfw_http2_event_t ev;
    int seen_headers = 0;
    int seen_end = 0;
    int spins;

    memset(&opts, 0, sizeof(opts));
    opts.max_out_size = 65536;
    CFW_TEST_ASSERT_EQ(cfw_test_h2_setup(pair, &conn, &opts), CFW_OK);

    cfw_test_h2_handshake(&pair[0], NULL, 0);

    n = cfw_test_h2_frame(wire, CFW_H2_FRAME_HEADERS,
                          CFW_H2_FLAG_END_HEADERS | CFW_H2_FLAG_END_STREAM,
                          1, cfw_test_h2_headers_block,
                          sizeof(cfw_test_h2_headers_block));
    cfw_test_h2_send_all(&pair[0], wire, n);

    spins = 0;
    for (;;) {
        cfw_status_t st = cfw_http2_conn_next_event(&conn, &ev);
        if (st == CFW_ERROR_WOULDBLOCK) {
            CFW_TEST_ASSERT_TRUE(spins++ < 100);
            cfw_test_sleep_us(1000);
            continue;
        }
        CFW_TEST_ASSERT_EQ(st, CFW_OK);
        if (ev.kind == CFW_H2_EV_HEADERS) {
            size_t i;
            seen_headers = 1;
            CFW_TEST_ASSERT_EQ(ev.stream_id, 1u);
            CFW_TEST_ASSERT_EQ(ev.header_count, 4u);
            for (i = 0; i < ev.header_count; i++) {
                if (ev.headers[i].name.size == 7 &&
                    memcmp(ev.headers[i].name.data, ":method", 7) == 0) {
                    CFW_TEST_ASSERT_EQ(ev.headers[i].value.size, 3u);
                    CFW_TEST_ASSERT_EQ(
                        memcmp(ev.headers[i].value.data, "GET", 3), 0);
                }
                if (ev.headers[i].name.size == 10 &&
                    memcmp(ev.headers[i].name.data, ":authority",
                           10) == 0) {
                    CFW_TEST_ASSERT_EQ(ev.headers[i].value.size, 1u);
                    CFW_TEST_ASSERT_EQ(ev.headers[i].value.data[0], 'x');
                }
            }
        } else if (ev.kind == CFW_H2_EV_STREAM_END) {
            CFW_TEST_ASSERT_EQ(ev.stream_id, 1u);
            seen_end = 1;
            break;
        }
    }
    CFW_TEST_ASSERT_TRUE(seen_headers);
    CFW_TEST_ASSERT_TRUE(seen_end);

    /* Server should have queued a SETTINGS ACK for the client's
     * SETTINGS frame. */
    cfw_http2_conn_flush(&conn);
    {
        size_t got = cfw_test_h2_drain(&pair[0], out, sizeof(out));
        /* 45 bytes of our SETTINGS + 9-byte ACK. */
        CFW_TEST_ASSERT_EQ(got, 45u + 9u);
        {
            cfw_h2_frame_t f;
            CFW_TEST_ASSERT_EQ(cfw_h2_frame_parse_header(out + 45, 9,
                                                         &f),
                               CFW_OK);
            CFW_TEST_ASSERT_EQ(f.type, CFW_H2_FRAME_SETTINGS);
            CFW_TEST_ASSERT_EQ(f.flags, CFW_H2_FLAG_ACK);
            CFW_TEST_ASSERT_EQ(f.length, 0u);
        }
    }
    cfw_test_h2_teardown(pair, &conn);
    return 0;
}

static int test_h2_conn_data_and_flow_control(void)
{
    cfw_fd_t pair[2];
    cfw_http2_conn_t conn;
    cfw_http2_conn_options_t opts;
    unsigned char wire[512];
    unsigned char out[512];
    size_t n;
    cfw_http2_event_t ev;
    int seen_data = 0;
    int spins;

    memset(&opts, 0, sizeof(opts));
    opts.max_out_size = 65536;
    CFW_TEST_ASSERT_EQ(cfw_test_h2_setup(pair, &conn, &opts), CFW_OK);

    cfw_test_h2_handshake(&pair[0], NULL, 0);

    /* HEADERS without END_STREAM. */
    n = cfw_test_h2_frame(wire, CFW_H2_FRAME_HEADERS,
                          CFW_H2_FLAG_END_HEADERS, 1,
                          cfw_test_h2_headers_block,
                          sizeof(cfw_test_h2_headers_block));
    cfw_test_h2_send_all(&pair[0], wire, n);

    /* DATA "hello" with END_STREAM. */
    n = cfw_test_h2_frame(wire, CFW_H2_FRAME_DATA, CFW_H2_FLAG_END_STREAM,
                          1, (const unsigned char *)"hello", 5);
    cfw_test_h2_send_all(&pair[0], wire, n);

    spins = 0;
    {
        int got_headers = 0;
        int got_data = 0;
        int got_end = 0;
        for (;;) {
            cfw_status_t st = cfw_http2_conn_next_event(&conn, &ev);
            if (st == CFW_ERROR_WOULDBLOCK) {
                CFW_TEST_ASSERT_TRUE(spins++ < 100);
                cfw_test_sleep_us(1000);
                continue;
            }
            CFW_TEST_ASSERT_EQ(st, CFW_OK);
            if (ev.kind == CFW_H2_EV_HEADERS) {
                got_headers = 1;
            } else if (ev.kind == CFW_H2_EV_DATA) {
                got_data = 1;
                CFW_TEST_ASSERT_EQ(ev.data_size, 5u);
                CFW_TEST_ASSERT_EQ(memcmp(ev.data, "hello", 5), 0);
            } else if (ev.kind == CFW_H2_EV_STREAM_END) {
                got_end = 1;
                break;
            }
        }
        CFW_TEST_ASSERT_TRUE(got_headers);
        CFW_TEST_ASSERT_TRUE(got_data);
        CFW_TEST_ASSERT_TRUE(got_end);
    }
    (void)seen_data;
    (void)out;
    cfw_test_h2_teardown(pair, &conn);
    return 0;
}

static int test_h2_conn_ping_and_goaway(void)
{
    cfw_fd_t pair[2];
    cfw_http2_conn_t conn;
    cfw_http2_conn_options_t opts;
    unsigned char wire[128];
    unsigned char out[256];
    size_t n;
    cfw_http2_event_t ev;
    int spins;

    memset(&opts, 0, sizeof(opts));
    opts.max_out_size = 65536;
    CFW_TEST_ASSERT_EQ(cfw_test_h2_setup(pair, &conn, &opts), CFW_OK);

    cfw_test_h2_handshake(&pair[0], NULL, 0);

    /* PING with 8-byte payload. */
    {
        unsigned char pong[8] = {1, 2, 3, 4, 5, 6, 7, 8};
        n = cfw_test_h2_frame(wire, CFW_H2_FRAME_PING, 0, 0, pong, 8);
        cfw_test_h2_send_all(&pair[0], wire, n);
    }
    /* GOAWAY last_stream=0 error=0. */
    {
        unsigned char ga[8] = {0, 0, 0, 0, 0, 0, 0, 0};
        n = cfw_test_h2_frame(wire, CFW_H2_FRAME_GOAWAY, 0, 0, ga, 8);
        cfw_test_h2_send_all(&pair[0], wire, n);
    }

    spins = 0;
    {
        int got_ping_acked = 0;
        int got_goaway = 0;
        /* PING produces no event; GOAWAY does. Give the server a
         * moment then check outbound for the PING ACK. */
        for (;;) {
            cfw_status_t st = cfw_http2_conn_next_event(&conn, &ev);
            if (st == CFW_ERROR_WOULDBLOCK) {
                CFW_TEST_ASSERT_TRUE(spins++ < 200);
                cfw_test_sleep_us(1000);
                if (cfw_http2_conn_pending_out(&conn) > 0) {
                    cfw_http2_conn_flush(&conn);
                }
                continue;
            }
            CFW_TEST_ASSERT_EQ(st, CFW_OK);
            if (ev.kind == CFW_H2_EV_GOAWAY) {
                got_goaway = 1;
                break;
            }
        }
        (void)got_ping_acked;
        CFW_TEST_ASSERT_TRUE(got_goaway);
    }

    cfw_http2_conn_flush(&conn);
    {
        size_t got = cfw_test_h2_drain(&pair[0], out, sizeof(out));
        /* Expect: our SETTINGS (45) + SETTINGS ACK (9) + PING ACK (17).
         * Locate the PING ACK by scanning for type 6 flags 1. */
        size_t i;
        int found_ping_ack = 0;
        CFW_TEST_ASSERT_TRUE(got >= 45 + 9 + 17);
        for (i = 0; i + 17 <= got; i++) {
            if (out[i + 3] == CFW_H2_FRAME_PING &&
                out[i + 4] == CFW_H2_FLAG_ACK &&
                memcmp(out + i + 9, "\x01\x02\x03\x04\x05\x06\x07\x08",
                       8) == 0) {
                found_ping_ack = 1;
                break;
            }
        }
        CFW_TEST_ASSERT_TRUE(found_ping_ack);
    }
    cfw_test_h2_teardown(pair, &conn);
    return 0;
}

static int test_h2_conn_protocol_errors(void)
{
    cfw_fd_t pair[2];
    cfw_http2_conn_t conn;
    cfw_http2_conn_options_t opts;
    unsigned char wire[256];
    cfw_http2_event_t ev;
    size_t n;

    memset(&opts, 0, sizeof(opts));
    opts.max_out_size = 65536;

    /* Bad preface. */
    CFW_TEST_ASSERT_EQ(cfw_test_h2_setup(pair, &conn, &opts), CFW_OK);
    {
        unsigned char bad[24];
        memset(bad, 'X', sizeof(bad));
        cfw_test_h2_send_all(&pair[0], bad, sizeof(bad));
        CFW_TEST_ASSERT_EQ(cfw_test_h2_next_event(&conn, &ev),
                           CFW_ERROR_INVALID_ARGUMENT);
        CFW_TEST_ASSERT_EQ(cfw_http2_conn_is_closed(&conn), 0);
    }
    cfw_test_h2_teardown(pair, &conn);

    /* First frame not SETTINGS. */
    CFW_TEST_ASSERT_EQ(cfw_test_h2_setup(pair, &conn, &opts), CFW_OK);
    {
        unsigned char buf[64];
        size_t m = 0;
        memcpy(buf, cfw_test_h2_preface, 24);
        m = 24;
        m += cfw_test_h2_frame(buf + m, CFW_H2_FRAME_HEADERS,
                               CFW_H2_FLAG_END_HEADERS |
                                   CFW_H2_FLAG_END_STREAM,
                               1, cfw_test_h2_headers_block,
                               sizeof(cfw_test_h2_headers_block));
        cfw_test_h2_send_all(&pair[0], buf, m);
        CFW_TEST_ASSERT_EQ(cfw_test_h2_next_event(&conn, &ev),
                           CFW_ERROR_INVALID_ARGUMENT);
    }
    cfw_test_h2_teardown(pair, &conn);

    /* DATA on an idle stream. */
    CFW_TEST_ASSERT_EQ(cfw_test_h2_setup(pair, &conn, &opts), CFW_OK);
    cfw_test_h2_handshake(&pair[0], NULL, 0);
    n = cfw_test_h2_frame(wire, CFW_H2_FRAME_DATA, 0, 5,
                          (const unsigned char *)"x", 1);
    cfw_test_h2_send_all(&pair[0], wire, n);
    CFW_TEST_ASSERT_EQ(cfw_test_h2_next_event(&conn, &ev),
                       CFW_ERROR_INVALID_ARGUMENT);
    cfw_test_h2_teardown(pair, &conn);

    /* HEADERS on stream 0. */
    CFW_TEST_ASSERT_EQ(cfw_test_h2_setup(pair, &conn, &opts), CFW_OK);
    cfw_test_h2_handshake(&pair[0], NULL, 0);
    n = cfw_test_h2_frame(wire, CFW_H2_FRAME_HEADERS,
                          CFW_H2_FLAG_END_HEADERS, 0,
                          cfw_test_h2_headers_block,
                          sizeof(cfw_test_h2_headers_block));
    cfw_test_h2_send_all(&pair[0], wire, n);
    CFW_TEST_ASSERT_EQ(cfw_test_h2_next_event(&conn, &ev),
                       CFW_ERROR_INVALID_ARGUMENT);
    cfw_test_h2_teardown(pair, &conn);

    /* Stream id 0x80000000 is the reserved boundary: invalid. */
    CFW_TEST_ASSERT_EQ(cfw_test_h2_setup(pair, &conn, &opts), CFW_OK);
    cfw_test_h2_handshake(&pair[0], NULL, 0);
    n = cfw_test_h2_frame(wire, CFW_H2_FRAME_HEADERS,
                          CFW_H2_FLAG_END_HEADERS, 0x80000000u,
                          cfw_test_h2_headers_block,
                          sizeof(cfw_test_h2_headers_block));
    cfw_test_h2_send_all(&pair[0], wire, n);
    CFW_TEST_ASSERT_EQ(cfw_test_h2_next_event(&conn, &ev),
                       CFW_ERROR_INVALID_ARGUMENT);
    cfw_test_h2_teardown(pair, &conn);
    return 0;
}

static int test_h2_conn_rst_and_refused(void)
{
    cfw_fd_t pair[2];
    cfw_http2_conn_t conn;
    cfw_http2_conn_options_t opts;
    unsigned char wire[256];
    unsigned char out[512];
    size_t n;
    cfw_http2_event_t ev;
    int spins;

    memset(&opts, 0, sizeof(opts));
    opts.max_out_size = 65536;
    opts.max_streams = 1;
    CFW_TEST_ASSERT_EQ(cfw_test_h2_setup(pair, &conn, &opts), CFW_OK);
    cfw_test_h2_handshake(&pair[0], NULL, 0);

    /* Open stream 1 (no END_STREAM). */
    n = cfw_test_h2_frame(wire, CFW_H2_FRAME_HEADERS,
                          CFW_H2_FLAG_END_HEADERS, 1,
                          cfw_test_h2_headers_block,
                          sizeof(cfw_test_h2_headers_block));
    cfw_test_h2_send_all(&pair[0], wire, n);

    /* Stream 3 exceeds max_streams=1 -> REFUSED_STREAM RST. */
    n = cfw_test_h2_frame(wire, CFW_H2_FRAME_HEADERS,
                          CFW_H2_FLAG_END_HEADERS |
                              CFW_H2_FLAG_END_STREAM,
                          3, cfw_test_h2_headers_block,
                          sizeof(cfw_test_h2_headers_block));
    cfw_test_h2_send_all(&pair[0], wire, n);

    /* Drain the HEADERS event for stream 1. */
    spins = 0;
    for (;;) {
        cfw_status_t st = cfw_http2_conn_next_event(&conn, &ev);
        if (st == CFW_ERROR_WOULDBLOCK) {
            CFW_TEST_ASSERT_TRUE(spins++ < 100);
            cfw_test_sleep_us(1000);
            continue;
        }
        CFW_TEST_ASSERT_EQ(st, CFW_OK);
        if (ev.kind == CFW_H2_EV_HEADERS) {
            CFW_TEST_ASSERT_EQ(ev.stream_id, 1u);
            break;
        }
    }

    /* The refused stream's HEADERS produces no event; pump once more
     * so the conn processes it and queues the RST_STREAM. */
    cfw_test_sleep_us(10000);
    {
        cfw_status_t pst = cfw_test_h2_next_event(&conn, &ev);
        (void)pst;
    }

    cfw_http2_conn_flush(&conn);
    {
        size_t got = cfw_test_h2_drain(&pair[0], out, sizeof(out));
        /* Scan for an RST_STREAM frame on stream 3 with error 7. */
        size_t i;
        int found_rst = 0;
        for (i = 0; i + 13 <= got; i++) {
            if (out[i + 3] == CFW_H2_FRAME_RST_STREAM &&
                out[i + 5] == 0 && out[i + 6] == 0 && out[i + 7] == 0 &&
                out[i + 8] == 3 &&
                out[i + 9] == 0 && out[i + 10] == 0 && out[i + 11] == 0 &&
                out[i + 12] == 7) {
                found_rst = 1;
                break;
            }
        }
        CFW_TEST_ASSERT_TRUE(found_rst);
    }

    /* RST_STREAM on stream 1 -> STREAM_RESET event with the code. */
    {
        unsigned char rst[4] = {0, 0, 0, 8};
        n = cfw_test_h2_frame(wire, CFW_H2_FRAME_RST_STREAM, 0, 1, rst,
                              4);
        cfw_test_h2_send_all(&pair[0], wire, n);
    }
    spins = 0;
    for (;;) {
        cfw_status_t st = cfw_http2_conn_next_event(&conn, &ev);
        if (st == CFW_ERROR_WOULDBLOCK) {
            CFW_TEST_ASSERT_TRUE(spins++ < 100);
            cfw_test_sleep_us(1000);
            continue;
        }
        CFW_TEST_ASSERT_EQ(st, CFW_OK);
        if (ev.kind == CFW_H2_EV_STREAM_RESET) {
            CFW_TEST_ASSERT_EQ(ev.stream_id, 1u);
            CFW_TEST_ASSERT_EQ(ev.error_code, 8u);
            break;
        }
    }
    cfw_test_h2_teardown(pair, &conn);
    return 0;
}

static int test_h2_conn_continuation(void)
{
    cfw_fd_t pair[2];
    cfw_http2_conn_t conn;
    cfw_http2_conn_options_t opts;
    unsigned char wire[256];
    size_t n;
    cfw_http2_event_t ev;
    int spins;
    int got_headers = 0;

    memset(&opts, 0, sizeof(opts));
    opts.max_out_size = 65536;
    CFW_TEST_ASSERT_EQ(cfw_test_h2_setup(pair, &conn, &opts), CFW_OK);
    cfw_test_h2_handshake(&pair[0], NULL, 0);

    /* HEADERS without END_HEADERS carrying only ":method GET". */
    {
        unsigned char frag1[] = {0x82};
        n = cfw_test_h2_frame(wire, CFW_H2_FRAME_HEADERS, 0, 1, frag1,
                              sizeof(frag1));
        cfw_test_h2_send_all(&pair[0], wire, n);
    }
    /* CONTINUATION with the remaining fields + END_HEADERS. */
    {
        unsigned char frag2[] = {0x86, 0x84, 0x41, 0x01, 'x'};
        n = cfw_test_h2_frame(wire, CFW_H2_FRAME_CONTINUATION,
                              CFW_H2_FLAG_END_HEADERS, 1, frag2,
                              sizeof(frag2));
        cfw_test_h2_send_all(&pair[0], wire, n);
    }

    spins = 0;
    for (;;) {
        cfw_status_t st = cfw_http2_conn_next_event(&conn, &ev);
        if (st == CFW_ERROR_WOULDBLOCK) {
            CFW_TEST_ASSERT_TRUE(spins++ < 100);
            cfw_test_sleep_us(1000);
            continue;
        }
        CFW_TEST_ASSERT_EQ(st, CFW_OK);
        if (ev.kind == CFW_H2_EV_HEADERS) {
            CFW_TEST_ASSERT_EQ(ev.stream_id, 1u);
            CFW_TEST_ASSERT_EQ(ev.header_count, 4u);
            got_headers = 1;
            break;
        }
    }
    CFW_TEST_ASSERT_TRUE(got_headers);

    /* A PING arriving while a header block is open must be a
     * connection error. */
    {
        unsigned char buf[64];
        size_t m;
        unsigned char f1[] = {0x82};
        unsigned char pong[8] = {0};
        /* stream 3 HEADERS w/o END_HEADERS opens a header block. */
        m = cfw_test_h2_frame(buf, CFW_H2_FRAME_HEADERS, 0, 3, f1,
                              sizeof(f1));
        cfw_test_h2_send_all(&pair[0], buf, m);
        /* Interleaved PING -> PROTOCOL_ERROR. */
        m = cfw_test_h2_frame(buf, CFW_H2_FRAME_PING, 0, 0, pong, 8);
        cfw_test_h2_send_all(&pair[0], buf, m);
        CFW_TEST_ASSERT_EQ(cfw_test_h2_next_event(&conn, &ev),
                           CFW_ERROR_INVALID_ARGUMENT);
    }
    cfw_test_h2_teardown(pair, &conn);
    return 0;
}

static int test_h2_conn_window_update_replenish(void)
{
    cfw_fd_t pair[2];
    cfw_http2_conn_t conn;
    cfw_http2_conn_options_t opts;
    unsigned char wire[512];
    unsigned char out[1024];
    unsigned char settings_pl[6];
    size_t n;
    cfw_http2_event_t ev;
    int spins;

    memset(&opts, 0, sizeof(opts));
    opts.max_out_size = 65536;
    /* Our advertised receive window is 100 so the client's 150-byte
     * DATA exceeds it once replenished. */
    opts.local_settings.initial_window_size = 100;
    CFW_TEST_ASSERT_EQ(cfw_test_h2_setup(pair, &conn, &opts), CFW_OK);

    /* Client SETTINGS: INITIAL_WINDOW_SIZE = 100 (shrinks only our
     * outbound windows). */
    settings_pl[0] = 0;
    settings_pl[1] = 4;
    settings_pl[2] = 0;
    settings_pl[3] = 0;
    settings_pl[4] = 0;
    settings_pl[5] = 100;
    cfw_test_h2_handshake(&pair[0], settings_pl, sizeof(settings_pl));

    /* Pump the connection so the server reads the SETTINGS frame. */
    {
        cfw_status_t pst = cfw_test_h2_next_event(&conn, &ev);
        (void)pst;
    }
    {
        cfw_http2_settings_t ps;
        CFW_TEST_ASSERT_EQ(cfw_http2_conn_peer_settings(&conn, &ps), 1);
        CFW_TEST_ASSERT_EQ(ps.initial_window_size, 100u);
    }

    /* HEADERS (open) then DATA of 60 bytes -> exceeds half-window
     * threshold (50) so WINDOW_UPDATE frames are queued. */
    n = cfw_test_h2_frame(wire, CFW_H2_FRAME_HEADERS,
                          CFW_H2_FLAG_END_HEADERS, 1,
                          cfw_test_h2_headers_block,
                          sizeof(cfw_test_h2_headers_block));
    cfw_test_h2_send_all(&pair[0], wire, n);
    {
        unsigned char body[60];
        memset(body, 'd', sizeof(body));
        n = cfw_test_h2_frame(wire, CFW_H2_FRAME_DATA, 0, 1, body,
                              sizeof(body));
        cfw_test_h2_send_all(&pair[0], wire, n);
    }

    /* Consume events until the DATA event arrives. */
    spins = 0;
    for (;;) {
        cfw_status_t st = cfw_http2_conn_next_event(&conn, &ev);
        if (st == CFW_ERROR_WOULDBLOCK) {
            CFW_TEST_ASSERT_TRUE(spins++ < 100);
            cfw_test_sleep_us(1000);
            continue;
        }
        CFW_TEST_ASSERT_EQ(st, CFW_OK);
        if (ev.kind == CFW_H2_EV_DATA) {
            CFW_TEST_ASSERT_EQ(ev.data_size, 60u);
            break;
        }
    }

    cfw_http2_conn_flush(&conn);
    {
        size_t got = cfw_test_h2_drain(&pair[0], out, sizeof(out));
        /* Scan for WINDOW_UPDATE frames: stream 0 and stream 1. */
        int wu_conn = 0, wu_stream = 0;
        size_t i;
        for (i = 0; i + 13 <= got; i++) {
            if (out[i + 3] == CFW_H2_FRAME_WINDOW_UPDATE &&
                out[i + 4] == 0) {
                uint32_t sid = ((uint32_t)out[i + 5] << 24) |
                               ((uint32_t)out[i + 6] << 16) |
                               ((uint32_t)out[i + 7] << 8) |
                               (uint32_t)out[i + 8];
                uint32_t inc = ((uint32_t)out[i + 9] << 24) |
                               ((uint32_t)out[i + 10] << 16) |
                               ((uint32_t)out[i + 11] << 8) |
                               (uint32_t)out[i + 12];
                if (sid == 0 && inc == 60) {
                    wu_conn = 1;
                }
                if (sid == 1 && inc == 60) {
                    wu_stream = 1;
                }
            }
        }
        CFW_TEST_ASSERT_TRUE(wu_conn);
        CFW_TEST_ASSERT_TRUE(wu_stream);
    }

    /* Window replenished to ~100; a single 150-byte DATA exceeds it
     * -> FLOW_CONTROL_ERROR closes the conn. */
    {
        unsigned char body[150];
        memset(body, 'e', sizeof(body));
        n = cfw_test_h2_frame(wire, CFW_H2_FRAME_DATA, 0, 1, body,
                              sizeof(body));
        cfw_test_h2_send_all(&pair[0], wire, n);
    }
    spins = 0;
    for (;;) {
        cfw_status_t st = cfw_http2_conn_next_event(&conn, &ev);
        if (st == CFW_ERROR_WOULDBLOCK) {
            CFW_TEST_ASSERT_TRUE(spins++ < 100);
            cfw_test_sleep_us(1000);
            continue;
        }
        CFW_TEST_ASSERT_TRUE(st == CFW_ERROR_INVALID_ARGUMENT ||
                             st == CFW_ERROR_OVERFLOW);
        break;
    }
    cfw_test_h2_teardown(pair, &conn);
    return 0;
}

static int test_h2_conn_close_after_write(void)
{
    cfw_fd_t pair[2];
    cfw_http2_conn_t conn;
    cfw_http2_conn_options_t opts;
    unsigned char out[128];
    cfw_h2_frame_t f;

    memset(&opts, 0, sizeof(opts));
    opts.max_out_size = 65536;
    CFW_TEST_ASSERT_EQ(cfw_test_h2_setup(pair, &conn, &opts), CFW_OK);

    cfw_http2_conn_close_after_write(&conn);
    CFW_TEST_ASSERT_TRUE(cfw_http2_conn_pending_out(&conn) > 9);
    cfw_http2_conn_flush(&conn);
    CFW_TEST_ASSERT_EQ(cfw_http2_conn_is_closed(&conn), 1);
    cfw_test_h2_teardown(pair, &conn);
    (void)out;
    (void)f;
    return 0;
}


/* Parses the next frame from `buf` at *off; returns payload pointer
 * and advances *off past the frame. */
static const unsigned char *cfw_test_h2_next_frame(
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

static int test_h2_conn_send_response(void)
{
    cfw_fd_t pair[2];
    cfw_http2_conn_t conn;
    cfw_http2_conn_options_t opts;
    unsigned char wire[256];
    unsigned char out[4096];
    size_t n;
    cfw_http2_event_t ev;
    int spins;
    cfw_hpack_header_t rh[2];
    size_t accepted = 0;
    cfw_hpack_decoder_t *hdec;
    cfw_hpack_decoder_options_t hopts;
    cfw_hpack_header_t decoded[16];
    size_t dcount = 0;
    int i;
    int found_status = 0, found_ct = 0, found_xa = 0;

    memset(&opts, 0, sizeof(opts));
    opts.max_out_size = 1 << 20;
    CFW_TEST_ASSERT_EQ(cfw_test_h2_setup(pair, &conn, &opts), CFW_OK);
    cfw_test_h2_handshake(&pair[0], NULL, 0);

    /* Client opens stream 1 and ends it immediately. */
    n = cfw_test_h2_frame(wire, CFW_H2_FRAME_HEADERS,
                          CFW_H2_FLAG_END_HEADERS | CFW_H2_FLAG_END_STREAM,
                          1, cfw_test_h2_headers_block,
                          sizeof(cfw_test_h2_headers_block));
    cfw_test_h2_send_all(&pair[0], wire, n);
    spins = 0;
    for (;;) {
        cfw_status_t st = cfw_http2_conn_next_event(&conn, &ev);
        if (st == CFW_ERROR_WOULDBLOCK) {
            CFW_TEST_ASSERT_TRUE(spins++ < 100);
            cfw_test_sleep_us(1000);
            continue;
        }
        CFW_TEST_ASSERT_EQ(st, CFW_OK);
        if (ev.kind == CFW_H2_EV_STREAM_END) {
            break;
        }
    }

    /* Send a response: :status 200 + two headers, then "hello". */
    rh[0].name = cfw_test_sv("content-type");
    rh[0].value = cfw_test_sv("text/plain");
    rh[1].name = cfw_test_sv("x-a");
    rh[1].value = cfw_test_sv("b");
    CFW_TEST_ASSERT_EQ(
        cfw_http2_conn_send_response_headers(&conn, 1, cfw_test_sv("200"),
                                             rh, 2, 0),
        CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_http2_conn_send_data(&conn, 1,
                                              "hello", 5, 1, &accepted),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(accepted, 5u);
    cfw_http2_conn_flush(&conn);

    /* Parse the outbound frames after our SETTINGS + ACK. */
    {
        size_t got = cfw_test_h2_drain(&pair[0], out, sizeof(out));
        size_t off = 0;
        int saw_headers = 0, saw_data = 0;
        const unsigned char *hpayload = NULL;
        size_t hlen = 0;
        const unsigned char *dpayload = NULL;
        size_t dlen = 0;
        uint8_t type, flags;
        uint32_t sid;
        size_t plen;
        /* Skip our SETTINGS (45) and the ACK (9). */
        CFW_TEST_ASSERT_TRUE(got >= 54);
        off = 45;
        {
            const unsigned char *p =
                cfw_test_h2_next_frame(out, got, &off, &type, &flags,
                                       &sid, &plen);
            (void)p;
            CFW_TEST_ASSERT_EQ(type, CFW_H2_FRAME_SETTINGS);
            CFW_TEST_ASSERT_EQ(flags, CFW_H2_FLAG_ACK);
        }
        while (off < got) {
            const unsigned char *p = cfw_test_h2_next_frame(
                out, got, &off, &type, &flags, &sid, &plen);
            if (sid != 1) {
                continue;
            }
            if (type == CFW_H2_FRAME_HEADERS) {
                saw_headers = 1;
                hpayload = p;
                hlen = plen;
                CFW_TEST_ASSERT_TRUE(
                    (flags & CFW_H2_FLAG_END_HEADERS) != 0);
                CFW_TEST_ASSERT_TRUE(
                    (flags & CFW_H2_FLAG_END_STREAM) == 0);
            } else if (type == CFW_H2_FRAME_DATA) {
                saw_data = 1;
                dpayload = p;
                dlen = plen;
                CFW_TEST_ASSERT_TRUE(
                    (flags & CFW_H2_FLAG_END_STREAM) != 0);
            }
        }
        CFW_TEST_ASSERT_TRUE(saw_headers);
        CFW_TEST_ASSERT_TRUE(saw_data);
        CFW_TEST_ASSERT_EQ(dlen, 5u);
        CFW_TEST_ASSERT_EQ(memcmp(dpayload, "hello", 5), 0);

        /* Decode the HEADERS block client-side. */
        memset(&hopts, 0, sizeof(hopts));
        CFW_TEST_ASSERT_EQ(cfw_hpack_decoder_create(&hdec, &hopts),
                           CFW_OK);
        CFW_TEST_ASSERT_EQ(
            cfw_hpack_decode(hdec, hpayload, hlen, decoded, 16,
                             &dcount),
            CFW_OK);
        CFW_TEST_ASSERT_EQ(dcount, 3u);
        for (i = 0; i < (int)dcount; i++) {
            if (decoded[i].name.size == 7 &&
                memcmp(decoded[i].name.data, ":status", 7) == 0) {
                found_status = decoded[i].value.size == 3 &&
                               memcmp(decoded[i].value.data, "200", 3) ==
                                   0;
            }
            if (decoded[i].name.size == 12 &&
                memcmp(decoded[i].name.data, "content-type", 12) == 0) {
                found_ct = decoded[i].value.size == 10 &&
                           memcmp(decoded[i].value.data, "text/plain",
                                  10) == 0;
            }
            if (decoded[i].name.size == 3 &&
                memcmp(decoded[i].name.data, "x-a", 3) == 0) {
                found_xa = decoded[i].value.size == 1 &&
                           decoded[i].value.data[0] == 'b';
            }
        }
        CFW_TEST_ASSERT_TRUE(found_status);
        CFW_TEST_ASSERT_TRUE(found_ct);
        CFW_TEST_ASSERT_TRUE(found_xa);
        cfw_hpack_decoder_destroy(hdec);
    }
    cfw_test_h2_teardown(pair, &conn);
    return 0;
}

static int test_h2_conn_send_data_window_retry(void)
{
    cfw_fd_t pair[2];
    cfw_http2_conn_t conn;
    cfw_http2_conn_options_t opts;
    unsigned char settings_pl[6];
    unsigned char wire[256];
    unsigned char out[2048];
    size_t n;
    cfw_http2_event_t ev;
    int spins;
    char body[150];
    size_t accepted = 0;
    size_t off;
    uint8_t type, flags;
    uint32_t sid;
    size_t plen;
    int data_frames = 0;

    memset(&opts, 0, sizeof(opts));
    opts.max_out_size = 1 << 20;
    CFW_TEST_ASSERT_EQ(cfw_test_h2_setup(pair, &conn, &opts), CFW_OK);

    /* Peer initial window = 100 for both conn and stream windows. */
    settings_pl[0] = 0;
    settings_pl[1] = 4;
    settings_pl[2] = 0;
    settings_pl[3] = 0;
    settings_pl[4] = 0;
    settings_pl[5] = 100;
    cfw_test_h2_handshake(&pair[0], settings_pl, sizeof(settings_pl));
    {
        cfw_status_t pst = cfw_test_h2_next_event(&conn, &ev);
        (void)pst;
    }

    n = cfw_test_h2_frame(wire, CFW_H2_FRAME_HEADERS,
                          CFW_H2_FLAG_END_HEADERS |
                              CFW_H2_FLAG_END_STREAM,
                          1, cfw_test_h2_headers_block,
                          sizeof(cfw_test_h2_headers_block));
    cfw_test_h2_send_all(&pair[0], wire, n);
    spins = 0;
    for (;;) {
        cfw_status_t st = cfw_http2_conn_next_event(&conn, &ev);
        if (st == CFW_ERROR_WOULDBLOCK) {
            CFW_TEST_ASSERT_TRUE(spins++ < 100);
            cfw_test_sleep_us(1000);
            continue;
        }
        CFW_TEST_ASSERT_EQ(st, CFW_OK);
        if (ev.kind == CFW_H2_EV_STREAM_END) {
            break;
        }
    }

    memset(body, 'z', sizeof(body));
    /* 150 bytes > 100 window: only 100 accepted. */
    CFW_TEST_ASSERT_EQ(cfw_http2_conn_send_data(&conn, 1, body,
                                              sizeof(body), 1,
                                              &accepted),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(accepted, 100u);
    cfw_http2_conn_flush(&conn);

    /* Client grants +60 on stream 1 and +50 on the connection
     * (payload is the 4-byte increment; the stream id lives in the
     * frame header). */
    {
        unsigned char wu[4];
        wu[0] = 0; wu[1] = 0; wu[2] = 0; wu[3] = 60;
        n = cfw_test_h2_frame(wire, CFW_H2_FRAME_WINDOW_UPDATE, 0, 1, wu,
                              4);
        wu[3] = 50;
        n += cfw_test_h2_frame(wire + n, CFW_H2_FRAME_WINDOW_UPDATE, 0,
                               0, wu, 4);
        cfw_test_h2_send_all(&pair[0], wire, n);
    }

    /* Expect SEND_WINDOW events (stream then conn). */
    spins = 0;
    {
        int got_stream_ev = 0, got_conn_ev = 0;
        int guard = 0;
        while (!(got_stream_ev && got_conn_ev) && guard++ < 10) {
            cfw_status_t st = cfw_http2_conn_next_event(&conn, &ev);
            if (st == CFW_ERROR_WOULDBLOCK) {
                CFW_TEST_ASSERT_TRUE(spins++ < 200);
                cfw_test_sleep_us(1000);
                continue;
            }
            CFW_TEST_ASSERT_EQ(st, CFW_OK);
            if (ev.kind == CFW_H2_EV_SEND_WINDOW) {
                if (ev.stream_id == 1) {
                    got_stream_ev = 1;
                } else if (ev.stream_id == 0) {
                    got_conn_ev = 1;
                }
            }
        }
        CFW_TEST_ASSERT_TRUE(got_stream_ev);
        CFW_TEST_ASSERT_TRUE(got_conn_ev);
    }

    /* Retry the remaining 50 bytes with END_STREAM. */
    accepted = 0;
    CFW_TEST_ASSERT_EQ(cfw_http2_conn_send_data(&conn, 1, body + 100,
                                              sizeof(body) - 100, 1,
                                              &accepted),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(accepted, 50u);
    cfw_http2_conn_flush(&conn);

    /* Verify outbound DATA frames: 100 + 50 bytes, last has
     * END_STREAM. */
    {
        size_t got = cfw_test_h2_drain(&pair[0], out, sizeof(out));
        off = 45; /* skip our SETTINGS */
        /* Skip SETTINGS ACK. */
        {
            const unsigned char *p =
                cfw_test_h2_next_frame(out, got, &off, &type, &flags,
                                       &sid, &plen);
            (void)p;
        }
        /* WINDOW_UPDATEs we sent for inbound consumption may also
         * appear; scan all frames for DATA on stream 1. */
        while (off < got) {
            (void)cfw_test_h2_next_frame(out, got, &off, &type, &flags,
                                         &sid, &plen);
            if (type == CFW_H2_FRAME_DATA && sid == 1) {
                data_frames++;
                CFW_TEST_ASSERT_EQ(plen, data_frames == 1 ? 100u : 50u);
                if (data_frames == 2) {
                    CFW_TEST_ASSERT_TRUE(
                        (flags & CFW_H2_FLAG_END_STREAM) != 0);
                }
            }
        }
        CFW_TEST_ASSERT_EQ(data_frames, 2);
    }
    cfw_test_h2_teardown(pair, &conn);
    return 0;
}

static int test_h2_conn_send_errors(void)
{
    cfw_fd_t pair[2];
    cfw_http2_conn_t conn;
    cfw_http2_conn_options_t opts;
    unsigned char wire[256];
    size_t n;
    cfw_http2_event_t ev;
    int spins;
    size_t accepted = 0;
    cfw_hpack_header_t rh[1];

    memset(&opts, 0, sizeof(opts));
    opts.max_out_size = 65536;
    CFW_TEST_ASSERT_EQ(cfw_test_h2_setup(pair, &conn, &opts), CFW_OK);
    cfw_test_h2_handshake(&pair[0], NULL, 0);

    /* Send on a stream that does not exist. */
    CFW_TEST_ASSERT_EQ(cfw_http2_conn_send_data(&conn, 7, "x", 1, 0,
                                              &accepted),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_http2_conn_send_response_headers(
                           &conn, 7, cfw_test_sv("200"), NULL, 0, 0),
                       CFW_ERROR_INVALID_ARGUMENT);

    /* Open stream 1, respond, then try to respond again after
     * END_STREAM. */
    n = cfw_test_h2_frame(wire, CFW_H2_FRAME_HEADERS,
                          CFW_H2_FLAG_END_HEADERS, 1,
                          cfw_test_h2_headers_block,
                          sizeof(cfw_test_h2_headers_block));
    cfw_test_h2_send_all(&pair[0], wire, n);
    spins = 0;
    for (;;) {
        cfw_status_t st = cfw_http2_conn_next_event(&conn, &ev);
        if (st == CFW_ERROR_WOULDBLOCK) {
            CFW_TEST_ASSERT_TRUE(spins++ < 100);
            cfw_test_sleep_us(1000);
            continue;
        }
        CFW_TEST_ASSERT_EQ(st, CFW_OK);
        if (ev.kind == CFW_H2_EV_HEADERS) {
            break;
        }
    }
    rh[0].name = cfw_test_sv("x-a");
    rh[0].value = cfw_test_sv("b");
    CFW_TEST_ASSERT_EQ(cfw_http2_conn_send_response_headers(
                           &conn, 1, cfw_test_sv("200"), rh, 1, 1),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_http2_conn_send_response_headers(
                           &conn, 1, cfw_test_sv("200"), rh, 1, 0),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_http2_conn_send_data(&conn, 1, "x", 1, 0,
                                              &accepted),
                       CFW_ERROR_INVALID_ARGUMENT);
    /* Argument validation. */
    CFW_TEST_ASSERT_EQ(cfw_http2_conn_send_data(NULL, 1, "x", 1, 0,
                                              &accepted),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_http2_conn_send_response_headers(
                           &conn, 1, cfw_test_sv(""), rh, 1, 0),
                       CFW_ERROR_INVALID_ARGUMENT);
    cfw_test_h2_teardown(pair, &conn);
    return 0;
}

static int test_h2_conn_continuation_outbound(void)
{
    cfw_fd_t pair[2];
    cfw_http2_conn_t conn;
    cfw_http2_conn_options_t opts;
    unsigned char wire[256];
    unsigned char out[40000];
    size_t n;
    cfw_http2_event_t ev;
    int spins;
    cfw_hpack_header_t *rh;
    size_t i;
    size_t accepted = 0;
    size_t off, got;
    uint8_t type, flags;
    uint32_t sid;
    size_t plen;
    cfw_buffer_t block;
    int saw_continuation = 0;
    cfw_hpack_decoder_t *hdec;
    cfw_hpack_decoder_options_t hopts;
    cfw_hpack_header_t *dec_hdrs;
    size_t dcount = 0;

    memset(&opts, 0, sizeof(opts));
    opts.max_out_size = 1 << 20;
    CFW_TEST_ASSERT_EQ(cfw_test_h2_setup(pair, &conn, &opts), CFW_OK);
    cfw_test_h2_handshake(&pair[0], NULL, 0);

    n = cfw_test_h2_frame(wire, CFW_H2_FRAME_HEADERS,
                          CFW_H2_FLAG_END_HEADERS |
                              CFW_H2_FLAG_END_STREAM,
                          1, cfw_test_h2_headers_block,
                          sizeof(cfw_test_h2_headers_block));
    cfw_test_h2_send_all(&pair[0], wire, n);
    spins = 0;
    for (;;) {
        cfw_status_t st = cfw_http2_conn_next_event(&conn, &ev);
        if (st == CFW_ERROR_WOULDBLOCK) {
            CFW_TEST_ASSERT_TRUE(spins++ < 100);
            cfw_test_sleep_us(1000);
            continue;
        }
        CFW_TEST_ASSERT_EQ(st, CFW_OK);
        if (ev.kind == CFW_H2_EV_STREAM_END) {
            break;
        }
    }

    /* ~500 headers -> HPACK block comfortably over 16384 bytes. */
    rh = (cfw_hpack_header_t *)calloc(500, sizeof(*rh));
    CFW_TEST_ASSERT_TRUE(rh != NULL);
    for (i = 0; i < 500; i++) {
        char nm[32], vl[48];
        snprintf(nm, sizeof(nm), "x-pad-%03u", (unsigned)i);
        memset(vl, 'a' + (i % 26), sizeof(vl) - 1);
        vl[sizeof(vl) - 1] = '\0';
        /* strdup-free: point into a static pool is messy; use
         * strdup via malloc and free later. */
        {
            char *np = (char *)malloc(strlen(nm) + 1);
            char *vp = (char *)malloc(strlen(vl) + 1);
            CFW_TEST_ASSERT_TRUE(np != NULL && vp != NULL);
            strcpy(np, nm);
            strcpy(vp, vl);
            rh[i].name.data = np;
            rh[i].name.size = strlen(np);
            rh[i].value.data = vp;
            rh[i].value.size = strlen(vp);
        }
    }
    CFW_TEST_ASSERT_EQ(cfw_http2_conn_send_response_headers(
                           &conn, 1, cfw_test_sv("200"), rh, 500, 0),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_http2_conn_send_data(&conn, 1, "done", 4, 1,
                                              &accepted),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(accepted, 4u);
    cfw_http2_conn_flush(&conn);

    got = cfw_test_h2_drain(&pair[0], out, sizeof(out));
    CFW_TEST_ASSERT_TRUE(got > 16384);
    off = 45;
    {
        const unsigned char *p =
            cfw_test_h2_next_frame(out, got, &off, &type, &flags, &sid,
                                   &plen);
        (void)p;
        CFW_TEST_ASSERT_EQ(type, CFW_H2_FRAME_SETTINGS);
    }
    /* Assemble the header block from HEADERS + CONTINUATION frames
     * on stream 1 (skip our SETTINGS ACK and any WINDOW_UPDATEs). */
    CFW_TEST_ASSERT_EQ(cfw_buffer_init(&block), CFW_OK);
    while (off < got) {
        const unsigned char *p = cfw_test_h2_next_frame(
            out, got, &off, &type, &flags, &sid, &plen);
        if (sid != 1) {
            continue;
        }
        if (type == CFW_H2_FRAME_HEADERS) {
            CFW_TEST_ASSERT_EQ(flags & CFW_H2_FLAG_END_HEADERS, 0u);
            CFW_TEST_ASSERT_EQ(cfw_buffer_append(&block, p, plen),
                               CFW_OK);
        } else if (type == CFW_H2_FRAME_CONTINUATION) {
            saw_continuation = 1;
            CFW_TEST_ASSERT_EQ(cfw_buffer_append(&block, p, plen),
                               CFW_OK);
        }
    }
    CFW_TEST_ASSERT_TRUE(saw_continuation);
    CFW_TEST_ASSERT_TRUE(block.size > 16384);

    memset(&hopts, 0, sizeof(hopts));
    CFW_TEST_ASSERT_EQ(cfw_hpack_decoder_create(&hdec, &hopts), CFW_OK);
    dec_hdrs = (cfw_hpack_header_t *)calloc(600, sizeof(*dec_hdrs));
    CFW_TEST_ASSERT_TRUE(dec_hdrs != NULL);
    CFW_TEST_ASSERT_EQ(
        cfw_hpack_decode(hdec, block.data, block.size, dec_hdrs, 600,
                         &dcount),
        CFW_OK);
    CFW_TEST_ASSERT_EQ(dcount, 501u);
    /* Spot-check :status and a middle header. */
    CFW_TEST_ASSERT_EQ(dec_hdrs[0].name.size, 7u);
    CFW_TEST_ASSERT_EQ(memcmp(dec_hdrs[0].name.data, ":status", 7), 0);
    CFW_TEST_ASSERT_EQ(dec_hdrs[250].name.size, 9u);
    CFW_TEST_ASSERT_EQ(memcmp(dec_hdrs[250].name.data, "x-pad-249", 9),
                       0);
    cfw_hpack_decoder_destroy(hdec);
    free(dec_hdrs);
    cfw_buffer_free(&block);
    for (i = 0; i < 500; i++) {
        free((void *)rh[i].name.data);
        free((void *)rh[i].value.data);
    }
    free(rh);
    cfw_test_h2_teardown(pair, &conn);
    return 0;
}

static int test_h2_conn_adopt_upgrade(void)
{
    cfw_fd_t pair[2];
    cfw_http2_conn_t conn;
    cfw_http2_conn_options_t opts;
    unsigned char upgrade_settings[] = {0x00, 0x04, 0x00, 0x00, 0x10, 0x00};
    unsigned char out[1024];
    cfw_http2_event_t ev;
    int spins;
    size_t got, off;
    int saw_ack = 0, saw_headers = 0;

    memset(&opts, 0, sizeof(opts));
    opts.max_out_size = 1 << 20;
    opts.upgrade_settings = upgrade_settings;
    opts.upgrade_settings_size = sizeof(upgrade_settings);
    CFW_TEST_ASSERT_EQ(cfw_test_h2_setup(pair, &conn, &opts), CFW_OK);

    /* Stream 1 is adopted half-closed (remote); a second adoption and
     * any later client stream id <= 1 are rejected. */
    CFW_TEST_ASSERT_EQ(cfw_http2_conn_adopt_upgrade(&conn), CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_http2_conn_adopt_upgrade(&conn),
                       CFW_ERROR_INVALID_ARGUMENT);

    cfw_test_h2_handshake(&pair[0], NULL, 0);
    spins = 0;
    {
        int quiet = 0;
        for (;;) {
            cfw_status_t st = cfw_http2_conn_next_event(&conn, &ev);
            if (st == CFW_ERROR_WOULDBLOCK) {
                /* Loopback delivery is asynchronous on some
                 * platforms: only stop after a quiet window. */
                if (++quiet > 50) {
                    break;
                }
                CFW_TEST_ASSERT_TRUE(spins++ < 200);
                cfw_test_sleep_us(1000);
                continue;
            }
            quiet = 0;
            CFW_TEST_ASSERT_EQ(st, CFW_OK);
            CFW_TEST_ASSERT_TRUE(spins++ < 100);
            cfw_test_sleep_us(1000);
        }
    }

    /* The adopted stream accepts a response without a HEADERS event. */
    CFW_TEST_ASSERT_EQ(
        cfw_http2_conn_send_response_headers(&conn, 1, cfw_test_sv("200"),
                                             NULL, 0, 1),
        CFW_OK);
    cfw_http2_conn_flush(&conn);

    got = cfw_test_h2_drain(&pair[0], out, sizeof(out));
    CFW_TEST_ASSERT_TRUE(got >= 45);
    off = 0;
    while (off < got) {
        uint8_t type, flags;
        uint32_t sid;
        size_t plen;
        (void)cfw_test_h2_next_frame(out, got, &off, &type, &flags, &sid,
                                     &plen);
        if (sid == 0 && type == CFW_H2_FRAME_SETTINGS &&
            (flags & CFW_H2_FLAG_ACK) != 0) {
            saw_ack = 1;
        }
        if (sid == 1 && type == CFW_H2_FRAME_HEADERS) {
            CFW_TEST_ASSERT_TRUE((flags & CFW_H2_FLAG_END_HEADERS) != 0);
            CFW_TEST_ASSERT_TRUE((flags & CFW_H2_FLAG_END_STREAM) != 0);
            saw_headers = 1;
        }
    }
    CFW_TEST_ASSERT_TRUE(saw_ack);
    CFW_TEST_ASSERT_TRUE(saw_headers);
    cfw_test_h2_teardown(pair, &conn);
    return 0;
}

/* Drains inbound events until `want` kind is seen or spins run out;
 * returns 1 on match. */
static int cfw_test_h2_await_kind(cfw_http2_conn_t *conn,
                                  cfw_http2_event_kind_t want)
{
    cfw_http2_event_t ev;
    int spins = 0;
    for (;;) {
        cfw_status_t st = cfw_http2_conn_next_event(conn, &ev);
        if (st == CFW_ERROR_WOULDBLOCK) {
            CFW_TEST_ASSERT_TRUE(spins++ < 200);
            cfw_test_sleep_us(1000);
            continue;
        }
        CFW_TEST_ASSERT_EQ(st, CFW_OK);
        if (ev.kind == want) {
            return 1;
        }
    }
}

/* Sends handshake + one HEADERS frame, then expects the conn to
 * reject the header block as a connection error. */
static int cfw_test_h2_expect_headers_reject(
    const unsigned char *block, size_t block_len, uint8_t flags)
{
    cfw_fd_t pair[2];
    cfw_http2_conn_t conn;
    cfw_http2_conn_options_t opts;
    unsigned char wire[256];
    cfw_http2_event_t ev;
    size_t n;

    memset(&opts, 0, sizeof(opts));
    opts.max_out_size = 65536;
    CFW_TEST_ASSERT_EQ(cfw_test_h2_setup(pair, &conn, &opts), CFW_OK);
    cfw_test_h2_handshake(&pair[0], NULL, 0);
    n = cfw_test_h2_frame(wire, CFW_H2_FRAME_HEADERS, flags, 1, block,
                          block_len);
    cfw_test_h2_send_all(&pair[0], wire, n);
    CFW_TEST_ASSERT_EQ(cfw_test_h2_next_event(&conn, &ev),
                       CFW_ERROR_INVALID_ARGUMENT);
    cfw_test_h2_teardown(pair, &conn);
    return 0;
}

/* RFC 9113 8.3/8.2.1 header-field rules enforced at the conn layer. */
static int test_h2_conn_header_field_rules(void)
{
    /* :method GET, :path /, :authority x — :scheme missing. */
    static const unsigned char no_scheme[] = {
        0x82, 0x84, 0x41, 0x01, 'x'};
    /* :method CONNECT, :authority h — CONNECT omits :scheme/:path. */
    static const unsigned char connect_blk[] = {
        0x02, 0x07, 'C', 'O', 'N', 'N', 'E', 'C', 'T',
        0x01, 0x01, 'h'};
    /* :method GET, :scheme http, :path / — no :authority, no host. */
    static const unsigned char no_authority[] = {0x82, 0x86, 0x84};
    /* Same plus a host field (literal new name "host"). */
    static const unsigned char host_blk[] = {
        0x82, 0x86, 0x84, 0x00, 0x04, 'h', 'o', 's', 't',
        0x01, 'x'};

    cfw_fd_t pair[2];
    cfw_http2_conn_t conn;
    cfw_http2_conn_options_t opts;
    unsigned char wire[256];
    cfw_http2_event_t ev;
    size_t n;

    /* Missing :scheme -> connection error. */
    CFW_TEST_ASSERT_EQ(cfw_test_h2_expect_headers_reject(
                           no_scheme, sizeof(no_scheme),
                           CFW_H2_FLAG_END_HEADERS |
                               CFW_H2_FLAG_END_STREAM),
                       0);

    /* CONNECT without :scheme/:path is legal -> HEADERS event. */
    memset(&opts, 0, sizeof(opts));
    opts.max_out_size = 65536;
    CFW_TEST_ASSERT_EQ(cfw_test_h2_setup(pair, &conn, &opts), CFW_OK);
    cfw_test_h2_handshake(&pair[0], NULL, 0);
    n = cfw_test_h2_frame(wire, CFW_H2_FRAME_HEADERS,
                          CFW_H2_FLAG_END_HEADERS |
                              CFW_H2_FLAG_END_STREAM,
                          1, connect_blk, sizeof(connect_blk));
    cfw_test_h2_send_all(&pair[0], wire, n);
    CFW_TEST_ASSERT_TRUE(
        cfw_test_h2_await_kind(&conn, CFW_H2_EV_HEADERS));
    cfw_test_h2_teardown(pair, &conn);

    /* Neither :authority nor host -> connection error. */
    CFW_TEST_ASSERT_EQ(cfw_test_h2_expect_headers_reject(
                           no_authority, sizeof(no_authority),
                           CFW_H2_FLAG_END_HEADERS |
                               CFW_H2_FLAG_END_STREAM),
                       0);

    /* host satisfies the authority requirement -> HEADERS event. */
    memset(&opts, 0, sizeof(opts));
    opts.max_out_size = 65536;
    CFW_TEST_ASSERT_EQ(cfw_test_h2_setup(pair, &conn, &opts), CFW_OK);
    cfw_test_h2_handshake(&pair[0], NULL, 0);
    n = cfw_test_h2_frame(wire, CFW_H2_FRAME_HEADERS,
                          CFW_H2_FLAG_END_HEADERS |
                              CFW_H2_FLAG_END_STREAM,
                          1, host_blk, sizeof(host_blk));
    cfw_test_h2_send_all(&pair[0], wire, n);
    CFW_TEST_ASSERT_TRUE(
        cfw_test_h2_await_kind(&conn, CFW_H2_EV_HEADERS));
    cfw_test_h2_teardown(pair, &conn);

    /* A trailer HEADERS without END_STREAM -> connection error. */
    {
        static const unsigned char trailer_blk[] = {
            0x00, 0x03, 'x', '-', 't', 0x01, '1'};
        int spins = 0;
        cfw_status_t st = CFW_OK;

        memset(&opts, 0, sizeof(opts));
        opts.max_out_size = 65536;
        CFW_TEST_ASSERT_EQ(cfw_test_h2_setup(pair, &conn, &opts), CFW_OK);
        cfw_test_h2_handshake(&pair[0], NULL, 0);
        n = cfw_test_h2_frame(wire, CFW_H2_FRAME_HEADERS,
                              CFW_H2_FLAG_END_HEADERS, 1,
                              cfw_test_h2_headers_block,
                              sizeof(cfw_test_h2_headers_block));
        cfw_test_h2_send_all(&pair[0], wire, n);
        n = cfw_test_h2_frame(wire, CFW_H2_FRAME_DATA, 0, 1,
                              (const unsigned char *)"x", 1);
        cfw_test_h2_send_all(&pair[0], wire, n);
        n = cfw_test_h2_frame(wire, CFW_H2_FRAME_HEADERS,
                              CFW_H2_FLAG_END_HEADERS, 1,
                              trailer_blk, sizeof(trailer_blk));
        cfw_test_h2_send_all(&pair[0], wire, n);
        /* HEADERS and DATA arrive as events first; keep draining
         * until the trailer triggers the failure. */
        for (;;) {
            st = cfw_http2_conn_next_event(&conn, &ev);
            if (st == CFW_ERROR_WOULDBLOCK) {
                CFW_TEST_ASSERT_TRUE(spins++ < 400);
                cfw_test_sleep_us(1000);
                continue;
            }
            if (st != CFW_OK) {
                break;
            }
        }
        CFW_TEST_ASSERT_EQ(st, CFW_ERROR_INVALID_ARGUMENT);
        cfw_test_h2_teardown(pair, &conn);
    }
    return 0;
}

/* WINDOW_UPDATE flow-control edge cases: reserved increment bit and
 * surfacing of connection-window SEND_WINDOW events. */
static int test_h2_conn_window_update_edges(void)
{
    cfw_fd_t pair[2];
    cfw_http2_conn_t conn;
    cfw_http2_conn_options_t opts;
    unsigned char wire[64];
    unsigned char wu_rbit[4] = {0x80, 0x00, 0x00, 0x01};
    unsigned char wu_inc[4] = {0x00, 0x00, 0x03, 0xE8};
    cfw_http2_event_t ev;
    size_t n;
    int spins;

    memset(&opts, 0, sizeof(opts));
    opts.max_out_size = 65536;

    /* Reserved high bit of the increment set -> PROTOCOL_ERROR. */
    CFW_TEST_ASSERT_EQ(cfw_test_h2_setup(pair, &conn, &opts), CFW_OK);
    cfw_test_h2_handshake(&pair[0], NULL, 0);
    n = cfw_test_h2_frame(wire, CFW_H2_FRAME_WINDOW_UPDATE, 0, 0,
                          wu_rbit, 4);
    cfw_test_h2_send_all(&pair[0], wire, n);
    CFW_TEST_ASSERT_EQ(cfw_test_h2_next_event(&conn, &ev),
                       CFW_ERROR_INVALID_ARGUMENT);
    cfw_test_h2_teardown(pair, &conn);

    /* A connection-level WINDOW_UPDATE must surface a SEND_WINDOW
     * event without any further inbound input (regression: pending
     * events queued during the final pump used to be stranded). */
    CFW_TEST_ASSERT_EQ(cfw_test_h2_setup(pair, &conn, &opts), CFW_OK);
    cfw_test_h2_handshake(&pair[0], NULL, 0);
    n = cfw_test_h2_frame(wire, CFW_H2_FRAME_WINDOW_UPDATE, 0, 0,
                          wu_inc, 4);
    cfw_test_h2_send_all(&pair[0], wire, n);
    spins = 0;
    for (;;) {
        cfw_status_t st = cfw_http2_conn_next_event(&conn, &ev);
        if (st == CFW_ERROR_WOULDBLOCK) {
            CFW_TEST_ASSERT_TRUE(spins++ < 200);
            cfw_test_sleep_us(1000);
            continue;
        }
        CFW_TEST_ASSERT_EQ(st, CFW_OK);
        CFW_TEST_ASSERT_EQ(ev.kind, CFW_H2_EV_SEND_WINDOW);
        CFW_TEST_ASSERT_EQ(ev.stream_id, 0u);
        break;
    }
    cfw_test_h2_teardown(pair, &conn);
    return 0;
}

/* A SETTINGS ACK may legally be the client's first frame (the
 * server's SETTINGS always precedes it on the wire); it satisfies
 * the first-frame-must-be-SETTINGS rule. */
static int test_h2_conn_first_frame_settings_ack(void)
{
    cfw_fd_t pair[2];
    cfw_http2_conn_t conn;
    cfw_http2_conn_options_t opts;
    unsigned char buf[128];
    size_t m = 0;

    memset(&opts, 0, sizeof(opts));
    opts.max_out_size = 65536;
    CFW_TEST_ASSERT_EQ(cfw_test_h2_setup(pair, &conn, &opts), CFW_OK);
    memcpy(buf, cfw_test_h2_preface, 24);
    m = 24;
    m += cfw_test_h2_frame(buf + m, CFW_H2_FRAME_SETTINGS,
                           CFW_H2_FLAG_ACK, 0, NULL, 0);
    cfw_test_h2_send_all(&pair[0], buf, m);
    /* The ACK produces no event; verify the conn is still usable by
     * sending a valid request. */
    {
        unsigned char wire[128];
        size_t n = cfw_test_h2_frame(
            wire, CFW_H2_FRAME_HEADERS,
            CFW_H2_FLAG_END_HEADERS | CFW_H2_FLAG_END_STREAM, 1,
            cfw_test_h2_headers_block,
            sizeof(cfw_test_h2_headers_block));
        cfw_test_h2_send_all(&pair[0], wire, n);
    }
    CFW_TEST_ASSERT_TRUE(
        cfw_test_h2_await_kind(&conn, CFW_H2_EV_HEADERS));
    cfw_test_h2_teardown(pair, &conn);
    return 0;
}

/* GOAWAY error-code selection and the no-GOAWAY preface policy. */
static int test_h2_conn_goaway_codes(void)
{
    cfw_fd_t pair[2];
    cfw_http2_conn_t conn;
    cfw_http2_conn_options_t opts;
    unsigned char wire[64];
    unsigned char out[512];
    cfw_http2_event_t ev;
    size_t n;
    size_t got, off;
    int goaway_err = -1;
    int saw_goaway = 0;

    memset(&opts, 0, sizeof(opts));
    opts.max_out_size = 65536;

    /* SETTINGS payload length not a multiple of 6 -> FRAME_SIZE(6). */
    CFW_TEST_ASSERT_EQ(cfw_test_h2_setup(pair, &conn, &opts), CFW_OK);
    {
        unsigned char buf[64];
        size_t m = 0;
        memcpy(buf, cfw_test_h2_preface, 24);
        m = 24;
        m += cfw_test_h2_frame(buf + m, CFW_H2_FRAME_SETTINGS, 0, 0,
                               (const unsigned char *)"\x00\x04\x00"
                               "\x00\x00\x00",
                               5);
        cfw_test_h2_send_all(&pair[0], buf, m);
    }
    CFW_TEST_ASSERT_EQ(cfw_test_h2_next_event(&conn, &ev),
                       CFW_ERROR_INVALID_ARGUMENT);
    cfw_http2_conn_flush(&conn);
    got = cfw_test_h2_drain(&pair[0], out, sizeof(out));
    off = 0;
    while (off + 9 <= got) {
        uint8_t type, flags;
        uint32_t sid;
        size_t plen;
        const unsigned char *p = cfw_test_h2_next_frame(
            out, got, &off, &type, &flags, &sid, &plen);
        if (type == CFW_H2_FRAME_GOAWAY && sid == 0 && plen >= 8) {
            saw_goaway = 1;
            goaway_err = (int)(((uint32_t)p[4] << 24) |
                               ((uint32_t)p[5] << 16) |
                               ((uint32_t)p[6] << 8) | (uint32_t)p[7]);
        }
    }
    CFW_TEST_ASSERT_TRUE(saw_goaway);
    CFW_TEST_ASSERT_EQ(goaway_err, 6);
    cfw_test_h2_teardown(pair, &conn);

    /* GOAWAY payload shorter than 8 octets -> FRAME_SIZE(6). */
    CFW_TEST_ASSERT_EQ(cfw_test_h2_setup(pair, &conn, &opts), CFW_OK);
    cfw_test_h2_handshake(&pair[0], NULL, 0);
    n = cfw_test_h2_frame(wire, CFW_H2_FRAME_GOAWAY, 0, 0,
                          (const unsigned char *)"\x00\x00\x00\x00", 4);
    cfw_test_h2_send_all(&pair[0], wire, n);
    CFW_TEST_ASSERT_EQ(cfw_test_h2_next_event(&conn, &ev),
                       CFW_ERROR_INVALID_ARGUMENT);
    cfw_http2_conn_flush(&conn);
    got = cfw_test_h2_drain(&pair[0], out, sizeof(out));
    goaway_err = -1;
    saw_goaway = 0;
    off = 0;
    while (off + 9 <= got) {
        uint8_t type, flags;
        uint32_t sid;
        size_t plen;
        const unsigned char *p = cfw_test_h2_next_frame(
            out, got, &off, &type, &flags, &sid, &plen);
        if (type == CFW_H2_FRAME_GOAWAY && sid == 0 && plen >= 8) {
            saw_goaway = 1;
            goaway_err = (int)(((uint32_t)p[4] << 24) |
                               ((uint32_t)p[5] << 16) |
                               ((uint32_t)p[6] << 8) | (uint32_t)p[7]);
        }
    }
    CFW_TEST_ASSERT_TRUE(saw_goaway);
    CFW_TEST_ASSERT_EQ(goaway_err, 6);
    cfw_test_h2_teardown(pair, &conn);

    /* A malformed preface fails the connection without a GOAWAY —
     * the peer has not demonstrated it speaks HTTP/2. */
    CFW_TEST_ASSERT_EQ(cfw_test_h2_setup(pair, &conn, &opts), CFW_OK);
    {
        unsigned char bad[24];
        memset(bad, 'X', sizeof(bad));
        cfw_test_h2_send_all(&pair[0], bad, sizeof(bad));
    }
    CFW_TEST_ASSERT_EQ(cfw_test_h2_next_event(&conn, &ev),
                       CFW_ERROR_INVALID_ARGUMENT);
    cfw_http2_conn_flush(&conn);
    got = cfw_test_h2_drain(&pair[0], out, sizeof(out));
    saw_goaway = 0;
    off = 0;
    while (off + 9 <= got) {
        uint8_t type, flags;
        uint32_t sid;
        size_t plen;
        (void)cfw_test_h2_next_frame(out, got, &off, &type, &flags,
                                     &sid, &plen);
        if (type == CFW_H2_FRAME_GOAWAY) {
            saw_goaway = 1;
        }
    }
    CFW_TEST_ASSERT_TRUE(got >= 9); /* our SETTINGS still went out */
    CFW_TEST_ASSERT_TRUE(saw_goaway == 0);
    cfw_test_h2_teardown(pair, &conn);
    return 0;
}

const cfw_test_case cfw_test_http2_conn_cases[] = {
    {"h2_conn_init_and_settings", test_h2_conn_init_and_settings},
    {"h2_conn_headers_and_stream_end",
     test_h2_conn_headers_and_stream_end},
    {"h2_conn_data_and_flow_control", test_h2_conn_data_and_flow_control},
    {"h2_conn_ping_and_goaway", test_h2_conn_ping_and_goaway},
    {"h2_conn_protocol_errors", test_h2_conn_protocol_errors},
    {"h2_conn_rst_and_refused", test_h2_conn_rst_and_refused},
    {"h2_conn_continuation", test_h2_conn_continuation},
    {"h2_conn_window_update_replenish",
     test_h2_conn_window_update_replenish},
    {"h2_conn_close_after_write", test_h2_conn_close_after_write},
    {"h2_conn_send_response", test_h2_conn_send_response},
    {"h2_conn_send_data_window_retry",
     test_h2_conn_send_data_window_retry},
    {"h2_conn_send_errors", test_h2_conn_send_errors},
    {"h2_conn_continuation_outbound",
     test_h2_conn_continuation_outbound},
    {"h2_conn_adopt_upgrade", test_h2_conn_adopt_upgrade},
    {"h2_conn_header_field_rules", test_h2_conn_header_field_rules},
    {"h2_conn_window_update_edges", test_h2_conn_window_update_edges},
    {"h2_conn_goaway_codes", test_h2_conn_goaway_codes},
    {"h2_conn_first_frame_settings_ack",
     test_h2_conn_first_frame_settings_ack},
    {NULL, NULL},
};
