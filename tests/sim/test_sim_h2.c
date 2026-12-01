/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

/*
 * Deterministic simulation tests for cfw_http2_conn_t over the same
 * virtual link as the HTTP/1.x suite (ADR 0121 Phase A). The peer
 * side is scripted raw HTTP/2 frames: client preface, SETTINGS,
 * HEADERS with a hand-encoded HPACK block, plus fragmentation,
 * EOF/RST injection, bounded-channel backpressure, and a seeded
 * interleaving fuzz. Outbound frames are validated by walking the
 * s2c channel with cfw_h2_frame_parse_header.
 */

#include "sim_net.h"
#include "../unit/test_harness.h"
#include "../unit/test_loopback.h"

#include <cfw/http2_conn.h>
#include <cfw/http2_frame.h>
#include <cfw/hpack.h>

#include <stdio.h>
#include <string.h>

#define SIM_H2_MAX_OUT 8192u

static cfw_strview_t sim_sv(const char *s)
{
    cfw_strview_t v;
    cfw_strview_from_cstr(&v, s);
    return v;
}

/* Wire bytes for one complete client request on stream 1:
 * preface + empty SETTINGS + HEADERS(END_HEADERS|END_STREAM)
 * carrying :method GET, :scheme http, :path /, :authority h. */
static const unsigned char SIM_H2_REQUEST[] = {
    'P', 'R', 'I', ' ', '*', ' ', 'H', 'T', 'T', 'P', '/', '2', '.',
    '0', '\r', '\n', '\r', '\n', 'S', 'M', '\r', '\n', '\r', '\n',
    /* SETTINGS, len 0, stream 0 */
    0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
    /* HEADERS len 6, type 1, flags END_HEADERS|END_STREAM, sid 1 */
    0x00, 0x00, 0x06, 0x01, 0x05, 0x00, 0x00, 0x00, 0x01,
    /* HPACK: :method GET(0x82) :scheme http(0x86) :path /(0x84)
     * :authority literal-inc-index name 1, value "h" */
    0x82, 0x86, 0x84, 0x41, 0x01, 'h',
};
#define SIM_H2_REQUEST_LEN (sizeof(SIM_H2_REQUEST))

/* splitmix64 — same generator as the h1 suite for replay parity. */
static uint64_t sim_h2_rng_state;

static uint64_t sim_h2_rng_next(void)
{
    uint64_t z = (sim_h2_rng_state += UINT64_C(0x9e3779b97f4a7c15));
    z = (z ^ (z >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94d049bb133111eb);
    return z ^ (z >> 31);
}

static size_t sim_h2_rng_below(size_t n)
{
    return (size_t)(sim_h2_rng_next() % n);
}

typedef struct sim_h2_env {
    sim_link_t link;
    sim_transport_ctx_t tctx;
    cfw_http1_transport_t transport;
    cfw_http2_conn_t conn;
    cfw_fd_t peer_fd;
    int have_peer_fd;
} sim_h2_env_t;

static cfw_status_t sim_h2_env_init(sim_h2_env_t *env, size_t chan_cap)
{
    cfw_fd_t pair[2];
    cfw_http2_conn_options_t options;
    cfw_status_t st;

    memset(env, 0, sizeof(*env));
    sim_link_init(&env->link, chan_cap);
    sim_transport_init(&env->tctx, &env->link);
    env->transport = sim_transport_make(&env->tctx);

    st = cfw_test_socketpair(pair);
    if (st != CFW_OK) {
        sim_link_free(&env->link);
        return st;
    }
    env->peer_fd = pair[0];
    env->have_peer_fd = 1;

    memset(&options, 0, sizeof(options));
    options.max_out_size = SIM_H2_MAX_OUT;
    options.transport = &env->transport;

    st = cfw_http2_conn_init(&env->conn, &pair[1], &options);
    if (st != CFW_OK) {
        cfw_fd_close(&env->peer_fd);
        env->have_peer_fd = 0;
        sim_link_free(&env->link);
        return st;
    }
    return CFW_OK;
}

static void sim_h2_env_free(sim_h2_env_t *env)
{
    cfw_http2_conn_free(&env->conn);
    if (env->have_peer_fd) {
        cfw_fd_close(&env->peer_fd);
    }
    sim_link_free(&env->link);
}

typedef struct sim_h2_collect {
    int saw_headers;
    int saw_stream_end;
    int saw_error;
    uint32_t headers_stream;
    int header_count;
} sim_h2_collect_t;

/* Services events until WOULDBLOCK/fatal, accumulating observations.
 * Returns event count, -1 on fatal status, -2 on out-of-range kind. */
static int sim_h2_collect(sim_h2_env_t *env, sim_h2_collect_t *col)
{
    int count = 0;
    for (;;) {
        cfw_http2_event_t ev;
        cfw_status_t st = cfw_http2_conn_next_event(&env->conn, &ev);
        if (st == CFW_ERROR_WOULDBLOCK) {
            break;
        }
        if (st != CFW_OK) {
            return -1;
        }
        if (ev.kind < CFW_H2_EV_HEADERS || ev.kind > CFW_H2_EV_ERROR) {
            return -2;
        }
        if (ev.kind == CFW_H2_EV_HEADERS) {
            col->saw_headers = 1;
            col->headers_stream = ev.stream_id;
            col->header_count = (int)ev.header_count;
        } else if (ev.kind == CFW_H2_EV_STREAM_END) {
            col->saw_stream_end = 1;
        } else if (ev.kind == CFW_H2_EV_ERROR) {
            col->saw_error = 1;
        }
        count++;
        if (count > 64) {
            return -3;
        }
    }
    return count;
}

static int sim_h2_case_request_response(void)
{
    sim_h2_env_t env;
    sim_h2_collect_t col;
    cfw_hpack_header_t rh[1];
    size_t accepted = 0;
    unsigned char buf[4096];
    size_t got;
    size_t off;
    int saw_resp_headers = 0;
    int saw_data = 0;

    memset(&col, 0, sizeof(col));
    CFW_TEST_ASSERT_EQ(sim_h2_env_init(&env, 0), CFW_OK);
    CFW_TEST_ASSERT_EQ(sim_peer_send(&env.link, SIM_H2_REQUEST,
                                     SIM_H2_REQUEST_LEN),
                       CFW_OK);
    /* conn_init queued our SETTINGS; flush so the peer sees it. */
    CFW_TEST_ASSERT_EQ(cfw_http2_conn_flush(&env.conn), CFW_OK);

    CFW_TEST_ASSERT(sim_h2_collect(&env, &col) >= 0);
    CFW_TEST_ASSERT(col.saw_headers);
    CFW_TEST_ASSERT(col.saw_stream_end);
    CFW_TEST_ASSERT_FALSE(col.saw_error);
    CFW_TEST_ASSERT_EQ(col.headers_stream, 1u);
    CFW_TEST_ASSERT_EQ(col.header_count, 4);

    rh[0].name = sim_sv("content-type");
    rh[0].value = sim_sv("text/plain");
    CFW_TEST_ASSERT_EQ(cfw_http2_conn_send_response_headers(
                           &env.conn, 1, sim_sv("200"), rh, 1, 0),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_http2_conn_send_data(&env.conn, 1,
                                              "hello", 5, 1, &accepted),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(accepted, 5u);
    CFW_TEST_ASSERT_EQ(cfw_http2_conn_flush(&env.conn), CFW_OK);

    /* Walk every server->client frame; expect SETTINGS(+ACK), then
     * HEADERS and DATA carrying "hello" on stream 1. */
    got = sim_peer_read(&env.link, buf, sizeof(buf));
    CFW_TEST_ASSERT(got > 0);
    off = 0;
    while (off + CFW_H2_FRAME_HEADER_SIZE <= got) {
        cfw_h2_frame_t frame;
        CFW_TEST_ASSERT_EQ(cfw_h2_frame_parse_header(
                               buf + off, got - off, &frame),
                           CFW_OK);
        CFW_TEST_ASSERT(frame.length <= got - off -
                        CFW_H2_FRAME_HEADER_SIZE);
        if (frame.type == 0x1 && frame.stream_id == 1) {
            saw_resp_headers = 1;
        }
        if (frame.type == 0x0 && frame.stream_id == 1 &&
            frame.length == 5) {
            CFW_TEST_ASSERT(memcmp(buf + off + CFW_H2_FRAME_HEADER_SIZE,
                                   "hello", 5) == 0);
            saw_data = 1;
        }
        off += CFW_H2_FRAME_HEADER_SIZE + frame.length;
    }
    CFW_TEST_ASSERT_EQ(off, got);
    CFW_TEST_ASSERT(saw_resp_headers);
    CFW_TEST_ASSERT(saw_data);

    sim_h2_env_free(&env);
    return 0;
}

static int sim_h2_case_dribble(void)
{
    sim_h2_env_t env;
    sim_h2_collect_t col;
    size_t i;

    memset(&col, 0, sizeof(col));
    CFW_TEST_ASSERT_EQ(sim_h2_env_init(&env, 0), CFW_OK);
    for (i = 0; i < SIM_H2_REQUEST_LEN; i++) {
        CFW_TEST_ASSERT_EQ(sim_peer_send(&env.link,
                                         SIM_H2_REQUEST + i, 1),
                           CFW_OK);
        CFW_TEST_ASSERT(sim_h2_collect(&env, &col) >= 0);
    }
    CFW_TEST_ASSERT(col.saw_headers);
    CFW_TEST_ASSERT(col.saw_stream_end);
    CFW_TEST_ASSERT_EQ(col.headers_stream, 1u);

    sim_h2_env_free(&env);
    return 0;
}

static int sim_h2_case_eof_mid_frame(void)
{
    sim_h2_env_t env;
    sim_h2_collect_t col;

    memset(&col, 0, sizeof(col));
    CFW_TEST_ASSERT_EQ(sim_h2_env_init(&env, 0), CFW_OK);
    /* Preface + SETTINGS + truncated HEADERS header (5 of 9 bytes). */
    CFW_TEST_ASSERT_EQ(sim_peer_send(&env.link, SIM_H2_REQUEST, 38),
                       CFW_OK);
    sim_peer_eof(&env.link);
    CFW_TEST_ASSERT(sim_h2_collect(&env, &col) >= 0);
    /* No HEADERS event: the frame never completed. */
    CFW_TEST_ASSERT_FALSE(col.saw_headers);
    CFW_TEST_ASSERT_EQ(cfw_http2_conn_is_closed(&env.conn), 0);

    sim_h2_env_free(&env);
    return 0;
}

static int sim_h2_case_rst(void)
{
    sim_h2_env_t env;
    cfw_http2_event_t ev;
    cfw_status_t st;

    CFW_TEST_ASSERT_EQ(sim_h2_env_init(&env, 0), CFW_OK);
    sim_peer_rst(&env.link);
    st = cfw_http2_conn_next_event(&env.conn, &ev);
    CFW_TEST_ASSERT(st != CFW_OK);

    sim_h2_env_free(&env);
    return 0;
}

static int sim_h2_case_backpressure(void)
{
    sim_h2_env_t env;
    cfw_hpack_header_t rh[1];
    unsigned char buf[256];
    size_t drained = 0;
    cfw_status_t st;
    int guard = 0;

    /* s2c cap 64 < server SETTINGS: even the initial flush stalls. */
    CFW_TEST_ASSERT_EQ(sim_h2_env_init(&env, 64), CFW_OK);
    CFW_TEST_ASSERT_EQ(sim_peer_send(&env.link, SIM_H2_REQUEST,
                                     SIM_H2_REQUEST_LEN),
                       CFW_OK);
    {
        sim_h2_collect_t col;
        memset(&col, 0, sizeof(col));
        /* Service the request so stream 1 exists before responding. */
        CFW_TEST_ASSERT(sim_h2_collect(&env, &col) >= 0);
        CFW_TEST_ASSERT(col.saw_headers);
    }

    rh[0].name = sim_sv("content-type");
    rh[0].value = sim_sv("text/plain");
    CFW_TEST_ASSERT_EQ(cfw_http2_conn_send_response_headers(
                           &env.conn, 1, sim_sv("200"), rh, 1, 1),
                       CFW_OK);

    /* Repeatedly flush/drain; every step must respect the output cap. */
    for (;;) {
        st = cfw_http2_conn_flush(&env.conn);
        CFW_TEST_ASSERT(st == CFW_OK || st == CFW_ERROR_WOULDBLOCK);
        CFW_TEST_ASSERT(cfw_http2_conn_pending_out(&env.conn) <=
                        SIM_H2_MAX_OUT);
        if (cfw_http2_conn_pending_out(&env.conn) == 0) {
            break;
        }
        {
            size_t n = sim_peer_read(&env.link, buf, sizeof(buf));
            CFW_TEST_ASSERT(n > 0);
            drained += n;
        }
        CFW_TEST_ASSERT(++guard < 1000);
    }
    /* Tail still sitting in the channel. */
    drained += sim_peer_read(&env.link, buf, sizeof(buf));
    CFW_TEST_ASSERT(drained > 0);

    sim_h2_env_free(&env);
    return 0;
}

/* Second request script: stream 3, POST with a DATA frame, for fuzz
 * corpus variety. */
static const unsigned char SIM_H2_REQUEST2[] = {
    'P', 'R', 'I', ' ', '*', ' ', 'H', 'T', 'T', 'P', '/', '2', '.',
    '0', '\r', '\n', '\r', '\n', 'S', 'M', '\r', '\n', '\r', '\n',
    0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
    /* HEADERS len 6, flags END_HEADERS (no END_STREAM), sid 3 */
    0x00, 0x00, 0x06, 0x01, 0x04, 0x00, 0x00, 0x00, 0x03,
    0x82, 0x86, 0x84, 0x41, 0x01, 'h',
    /* DATA len 4, flags END_STREAM, sid 3: "ping" */
    0x00, 0x00, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00, 0x03,
    'p', 'i', 'n', 'g',
};

static const unsigned char *const sim_h2_corpus[] = {
    SIM_H2_REQUEST, SIM_H2_REQUEST2,
};
static const size_t sim_h2_corpus_len[] = {
    SIM_H2_REQUEST_LEN, sizeof(SIM_H2_REQUEST2),
};
#define SIM_H2_CORPUS_N 2

static int sim_h2_run_seed(uint64_t seed)
{
    sim_h2_env_t env;
    static const size_t caps[] = {0, 64, 512};
    size_t chan_cap = caps[seed % 3];
    int eof_sent = 0;
    int rst_sent = 0;
    int step;

    sim_h2_rng_state = seed;
    if (sim_h2_env_init(&env, chan_cap) != CFW_OK) {
        return 1;
    }

    for (step = 0; step < 48; step++) {
        unsigned action = (unsigned)sim_h2_rng_below(7);
        cfw_status_t st;

        CFW_TEST_ASSERT(cfw_http2_conn_pending_out(&env.conn) <=
                        SIM_H2_MAX_OUT);

        switch (action) {
        case 0:
        case 1:
        case 2: {
            size_t ci = sim_h2_rng_below(SIM_H2_CORPUS_N);
            const unsigned char *msg = sim_h2_corpus[ci];
            size_t mlen = sim_h2_corpus_len[ci];
            size_t off = sim_h2_rng_below(mlen + 1);
            size_t len = sim_h2_rng_below(mlen - off + 1);
            st = sim_peer_send(&env.link, msg + off, len);
            CFW_TEST_ASSERT(st == CFW_OK || st == CFW_ERROR_WOULDBLOCK ||
                            st == CFW_ERROR_IO);
            break;
        }
        case 3:
            if (!eof_sent) {
                sim_peer_eof(&env.link);
                eof_sent = 1;
            }
            break;
        case 4:
            if (!rst_sent) {
                sim_peer_rst(&env.link);
                rst_sent = 1;
            }
            break;
        case 5: {
            int budget = 4;
            for (;;) {
                cfw_http2_event_t ev;
                st = cfw_http2_conn_next_event(&env.conn, &ev);
                if (st == CFW_ERROR_WOULDBLOCK) {
                    break;
                }
                if (st != CFW_OK) {
                    goto seed_done; /* fatal: conn failed */
                }
                CFW_TEST_ASSERT(ev.kind >= CFW_H2_EV_HEADERS &&
                                ev.kind <= CFW_H2_EV_ERROR);
                CFW_TEST_ASSERT(ev.stream_id < 0x80000000u);
                if (--budget <= 0) {
                    break;
                }
            }
            break;
        }
        default:
            cfw_http2_conn_flush(&env.conn);
            break;
        }
    }

seed_done:
    CFW_TEST_ASSERT(env.link.closed <= 1);
    CFW_TEST_ASSERT(cfw_http2_conn_pending_out(&env.conn) <=
                    SIM_H2_MAX_OUT);
    sim_h2_env_free(&env);
    return 0;
}

static int sim_h2_case_seeded_fuzz(void)
{
    uint64_t seed;
    for (seed = 1; seed <= 64; seed++) {
        if (sim_h2_run_seed(seed) != 0) {
            fprintf(stderr, "failing seed: %llu\n",
                    (unsigned long long)seed);
            return 1;
        }
    }
    return 0;
}

const cfw_test_case cfw_test_sim_h2_cases[] = {
    {"h2_request_response", sim_h2_case_request_response},
    {"h2_dribble", sim_h2_case_dribble},
    {"h2_eof_mid_frame", sim_h2_case_eof_mid_frame},
    {"h2_rst", sim_h2_case_rst},
    {"h2_backpressure", sim_h2_case_backpressure},
    {"h2_seeded_fuzz", sim_h2_case_seeded_fuzz},
    {NULL, NULL},
};
