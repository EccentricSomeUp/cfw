/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#include "test_harness.h"
#include "test_loopback.h"

#include <cfw/http2_conn.h>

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

static const unsigned char cfw_test_h2_preface[24] =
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

/* Reads up to cap bytes; returns the count (0 on WOULDBLOCK). */
static size_t cfw_test_h2_recv(cfw_fd_t *fd, unsigned char *buf,
                               size_t cap)
{
    size_t got = 0;
    cfw_status_t st = cfw_net_recv(fd, buf, cap, &got);
    if (st == CFW_OK) {
        return got;
    }
    return 0;
}

/* Drains whatever the server currently has queued to the client. */
static size_t cfw_test_h2_drain(cfw_fd_t *fd, unsigned char *buf,
                                size_t cap)
{
    size_t total = 0;
    for (;;) {
        size_t got = cfw_test_h2_recv(fd, buf + total, cap - total);
        if (got == 0) {
            break;
        }
        total += got;
        if (total >= cap) {
            break;
        }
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
        CFW_TEST_ASSERT_EQ(cfw_http2_conn_next_event(&conn, &ev),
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
        CFW_TEST_ASSERT_EQ(cfw_http2_conn_next_event(&conn, &ev),
                           CFW_ERROR_INVALID_ARGUMENT);
    }
    cfw_test_h2_teardown(pair, &conn);

    /* DATA on an idle stream. */
    CFW_TEST_ASSERT_EQ(cfw_test_h2_setup(pair, &conn, &opts), CFW_OK);
    cfw_test_h2_handshake(&pair[0], NULL, 0);
    n = cfw_test_h2_frame(wire, CFW_H2_FRAME_DATA, 0, 5,
                          (const unsigned char *)"x", 1);
    cfw_test_h2_send_all(&pair[0], wire, n);
    CFW_TEST_ASSERT_EQ(cfw_http2_conn_next_event(&conn, &ev),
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
    CFW_TEST_ASSERT_EQ(cfw_http2_conn_next_event(&conn, &ev),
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
        cfw_status_t pst = cfw_http2_conn_next_event(&conn, &ev);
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
        CFW_TEST_ASSERT_EQ(cfw_http2_conn_next_event(&conn, &ev),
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
    CFW_TEST_ASSERT_EQ(cfw_test_h2_setup(pair, &conn, &opts), CFW_OK);

    /* Client SETTINGS: INITIAL_WINDOW_SIZE = 100. */
    settings_pl[0] = 0;
    settings_pl[1] = 4;
    settings_pl[2] = 0;
    settings_pl[3] = 0;
    settings_pl[4] = 0;
    settings_pl[5] = 100;
    cfw_test_h2_handshake(&pair[0], settings_pl, sizeof(settings_pl));

    /* Pump the connection so the server reads the SETTINGS frame. */
    {
        cfw_status_t pst = cfw_http2_conn_next_event(&conn, &ev);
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
    {NULL, NULL},
};
