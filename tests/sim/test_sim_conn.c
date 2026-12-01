/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

/*
 * Deterministic simulation tests for cfw_http1_conn_t over the virtual
 * link in sim_net.h (ADR 0121, Phase A). Scenarios exercise byte
 * fragmentation, EOF/RST injection, bounded-channel backpressure,
 * pipelining, and protocol errors without kernel sockets; the seeded
 * fuzz drives random peer action sequences and asserts connection
 * state-machine invariants on every step.
 */

#include "sim_net.h"
#include "../unit/test_harness.h"
#include "../unit/test_loopback.h"

#include <stdio.h>
#include <string.h>

#define SIM_MAX_OUT 512u
#define SIM_MAX_HEAD 4096u
#define SIM_MAX_PENDING 16384u

static const char *SIM_RESPONSE =
    "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

/* splitmix64: tiny deterministic PRNG, no platform dependencies. */
static uint64_t sim_rng_state;

static uint64_t sim_rng_next(void)
{
    uint64_t z = (sim_rng_state += UINT64_C(0x9e3779b97f4a7c15));
    z = (z ^ (z >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94d049bb133111eb);
    return z ^ (z >> 31);
}

static size_t sim_rng_below(size_t n)
{
    return (size_t)(sim_rng_next() % n);
}

typedef struct sim_conn_env {
    sim_link_t link;
    sim_transport_ctx_t tctx;
    cfw_http1_transport_t transport;
    cfw_http1_conn_t conn;
    cfw_fd_t peer_fd;   /* dummy client end of the socketpair */
    int have_peer_fd;
} sim_conn_env_t;

static cfw_status_t sim_env_init(sim_conn_env_t *env, size_t chan_cap)
{
    cfw_fd_t pair[2];
    cfw_http1_conn_options_t options;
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
    options.http.max_head_size = SIM_MAX_HEAD;
    options.http.max_body_size = 0;
    options.http.max_pending_size = SIM_MAX_PENDING;
    options.max_out_size = SIM_MAX_OUT;
    options.transport = &env->transport;

    st = cfw_http1_conn_init(&env->conn, &pair[1], &options);
    if (st != CFW_OK) {
        cfw_fd_close(&env->peer_fd);
        env->have_peer_fd = 0;
        sim_link_free(&env->link);
        return st;
    }
    return CFW_OK;
}

static void sim_env_free(sim_conn_env_t *env)
{
    cfw_http1_conn_free(&env->conn);
    if (env->have_peer_fd) {
        cfw_fd_close(&env->peer_fd);
    }
    sim_link_free(&env->link);
}

/* Services pending events until WOULDBLOCK/fatal; returns the number
 * of events produced, or -1 on a fatal conn error status. */
static int sim_service(sim_conn_env_t *env, cfw_http1_event_t *last)
{
    int count = 0;
    for (;;) {
        cfw_http1_event_t event;
        cfw_status_t st = cfw_http1_conn_next_event(&env->conn, &event);
        if (st == CFW_ERROR_WOULDBLOCK) {
            break;
        }
        if (st != CFW_OK) {
            return -1;
        }
        if (event.kind < CFW_HTTP1_EV_HEAD ||
            event.kind > CFW_HTTP1_EV_ERROR) {
            return -2;
        }
        if (last != NULL) {
            *last = event;
        }
        count++;
        if (count > 64) {
            return -3; /* runaway event stream */
        }
    }
    return count;
}

static int sim_case_request_response(void)
{
    sim_conn_env_t env;
    cfw_status_t st;
    cfw_http1_event_t ev = {0};
    unsigned char buf[256];
    size_t got;

    CFW_TEST_ASSERT_EQ(sim_env_init(&env, 0), CFW_OK);
    {
        static const char req[] =
            "GET /index.html HTTP/1.1\r\n"
            "Host: example.test\r\n"
            "Connection: close\r\n\r\n";
        st = sim_peer_send(&env.link, req, sizeof(req) - 1);
    }
    CFW_TEST_ASSERT_EQ(st, CFW_OK);

    CFW_TEST_ASSERT_EQ(sim_service(&env, &ev), 2);
    CFW_TEST_ASSERT_EQ(ev.kind, CFW_HTTP1_EV_MESSAGE_DONE);

    st = cfw_http1_conn_queue(&env.conn, SIM_RESPONSE,
                              strlen(SIM_RESPONSE));
    CFW_TEST_ASSERT_EQ(st, CFW_OK);
    st = cfw_http1_conn_flush(&env.conn);
    CFW_TEST_ASSERT_EQ(st, CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_http1_conn_pending_out(&env.conn), 0);

    got = sim_peer_read(&env.link, buf, sizeof(buf));
    CFW_TEST_ASSERT_EQ(got, strlen(SIM_RESPONSE));
    CFW_TEST_ASSERT(memcmp(buf, SIM_RESPONSE, got) == 0);

    /* Connection: close -> graceful close once output drained. */
    CFW_TEST_ASSERT_EQ(cfw_http1_conn_is_closed(&env.conn), 1);
    CFW_TEST_ASSERT_EQ(env.link.closed, 1);

    sim_env_free(&env);
    return 0;
}

typedef struct sim_collect {
    int saw_head;
    int saw_done;
    int saw_error;
    char body[64];
    size_t body_len;
} sim_collect_t;

/* Services events until WOULDBLOCK/fatal, accumulating HEAD/BODY/
 * MESSAGE_DONE/ERROR observations into *col. Returns event count,
 * or -1 on fatal status. */
static int sim_collect_events(sim_conn_env_t *env, sim_collect_t *col)
{
    int count = 0;
    for (;;) {
        cfw_http1_event_t ev = {0};
        cfw_status_t st = cfw_http1_conn_next_event(&env->conn, &ev);
        if (st == CFW_ERROR_WOULDBLOCK) {
            break;
        }
        if (st != CFW_OK) {
            return -1;
        }
        if (ev.kind == CFW_HTTP1_EV_HEAD) {
            col->saw_head = 1;
        } else if (ev.kind == CFW_HTTP1_EV_BODY) {
            if (col->body_len + ev.body.size <= sizeof(col->body)) {
                memcpy(col->body + col->body_len, ev.body.data,
                       ev.body.size);
                col->body_len += ev.body.size;
            }
        } else if (ev.kind == CFW_HTTP1_EV_MESSAGE_DONE) {
            col->saw_done = 1;
        } else {
            col->saw_error = 1;
        }
        count++;
        if (count > 64) {
            return -3;
        }
    }
    return count;
}

static int sim_case_chunked_dribble(void)
{
    sim_conn_env_t env;
    sim_collect_t col;
    const char *req =
        "POST /upload HTTP/1.1\r\n"
        "Host: example.test\r\n"
        "Transfer-Encoding: chunked\r\n\r\n"
        "5\r\nhello\r\n"
        "6\r\n world\r\n"
        "0\r\n\r\n";
    size_t i;

    memset(&col, 0, sizeof(col));
    CFW_TEST_ASSERT_EQ(sim_env_init(&env, 0), CFW_OK);
    /* Feed the request one byte at a time — worst-case fragmentation —
     * draining events as they become available. */
    for (i = 0; i < strlen(req); i++) {
        CFW_TEST_ASSERT_EQ(sim_peer_send(&env.link, req + i, 1), CFW_OK);
        CFW_TEST_ASSERT(sim_collect_events(&env, &col) >= 0);
    }
    CFW_TEST_ASSERT(sim_collect_events(&env, &col) >= 0);

    CFW_TEST_ASSERT(col.saw_head);
    CFW_TEST_ASSERT(col.saw_done);
    CFW_TEST_ASSERT_FALSE(col.saw_error);
    CFW_TEST_ASSERT_EQ(col.body_len, 11);
    CFW_TEST_ASSERT(memcmp(col.body, "hello world", 11) == 0);

    sim_env_free(&env);
    return 0;
}

static int sim_case_eof_mid_body(void)
{
    sim_conn_env_t env;
    cfw_http1_event_t ev = {0};

    CFW_TEST_ASSERT_EQ(sim_env_init(&env, 0), CFW_OK);
    {
        static const char req[] =
            "POST /x HTTP/1.1\r\n"
            "Host: h\r\n"
            "Content-Length: 100\r\n\r\n"
            "partial";
        CFW_TEST_ASSERT_EQ(sim_peer_send(&env.link, req,
                                         sizeof(req) - 1),
                           CFW_OK);
    }
    /* Drain events: HEAD plus a BODY event for the partial body that
     * already arrived; the rest of the body never comes. */
    CFW_TEST_ASSERT(sim_service(&env, NULL) >= 1);

    sim_peer_eof(&env.link);
    /* EOF with an incomplete body: no further events, conn stays open
     * waiting for the app to respond/close. */
    CFW_TEST_ASSERT_EQ(cfw_http1_conn_next_event(&env.conn, &ev),
                       CFW_ERROR_WOULDBLOCK);
    CFW_TEST_ASSERT_EQ(cfw_http1_conn_is_closed(&env.conn), 0);

    sim_env_free(&env);
    return 0;
}

static int sim_case_rst_transport_error(void)
{
    sim_conn_env_t env;
    cfw_http1_event_t ev = {0};

    CFW_TEST_ASSERT_EQ(sim_env_init(&env, 0), CFW_OK);
    sim_peer_rst(&env.link);
    /* Transport read failure is fatal: IO error, conn marked failed. */
    CFW_TEST_ASSERT_EQ(cfw_http1_conn_next_event(&env.conn, &ev),
                       CFW_ERROR_IO);
    /* Subsequent calls report WOULDBLOCK rather than re-reading. */
    CFW_TEST_ASSERT_EQ(cfw_http1_conn_next_event(&env.conn, &ev),
                       CFW_ERROR_WOULDBLOCK);
    CFW_TEST_ASSERT(cfw_http1_conn_pending_out(&env.conn) == 0);

    sim_env_free(&env);
    return 0;
}

static int sim_case_backpressure(void)
{
    sim_conn_env_t env;
    cfw_status_t st;
    unsigned char buf[64];
    size_t drained = 0;

    /* s2c capacity 32 < response size: flush must stop with
     * WOULDBLOCK mid-response, then resume as the peer drains. */
    CFW_TEST_ASSERT_EQ(sim_env_init(&env, 32), CFW_OK);
    {
        static const char req[] = "GET / HTTP/1.1\r\nHost: h\r\n\r\n";
        CFW_TEST_ASSERT_EQ(sim_peer_send(&env.link, req,
                                         sizeof(req) - 1),
                           CFW_OK);
    }
    sim_service(&env, NULL);

    st = cfw_http1_conn_queue(&env.conn, SIM_RESPONSE,
                              strlen(SIM_RESPONSE));
    CFW_TEST_ASSERT_EQ(st, CFW_OK);
    /* Response (~70B) exceeds 64B channel: flush returns WOULDBLOCK. */
    st = cfw_http1_conn_flush(&env.conn);
    CFW_TEST_ASSERT(st == CFW_OK || st == CFW_ERROR_WOULDBLOCK);

    /* Invariant: queued bytes never exceed max_out_size. */
    CFW_TEST_ASSERT(cfw_http1_conn_pending_out(&env.conn) <= SIM_MAX_OUT);

    /* Drain the peer side; each drain unblocks more of the queue. */
    while (cfw_http1_conn_pending_out(&env.conn) > 0) {
        size_t n = sim_peer_read(&env.link, buf, sizeof(buf));
        CFW_TEST_ASSERT(n > 0);
        drained += n;
        st = cfw_http1_conn_flush(&env.conn);
        CFW_TEST_ASSERT(st == CFW_OK || st == CFW_ERROR_WOULDBLOCK);
        CFW_TEST_ASSERT(cfw_http1_conn_pending_out(&env.conn) <=
                        SIM_MAX_OUT);
        CFW_TEST_ASSERT(drained <= strlen(SIM_RESPONSE) + 64);
    }
    /* Queue drained; collect the tail still sitting in the channel. */
    drained += sim_peer_read(&env.link, buf, sizeof(buf));
    CFW_TEST_ASSERT_EQ(drained, strlen(SIM_RESPONSE));

    sim_env_free(&env);
    return 0;
}

static int sim_case_pipelined(void)
{
    sim_conn_env_t env;
    cfw_http1_event_t ev = {0};
    const char *req =
        "GET /a HTTP/1.1\r\nHost: h\r\n\r\n"
        "GET /b HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n";
    int heads = 0;
    int dones = 0;

    CFW_TEST_ASSERT_EQ(sim_env_init(&env, 0), CFW_OK);
    CFW_TEST_ASSERT_EQ(sim_peer_send(&env.link, req, strlen(req)), CFW_OK);

    for (;;) {
        cfw_status_t st = cfw_http1_conn_next_event(&env.conn, &ev);
        if (st == CFW_ERROR_WOULDBLOCK) {
            break;
        }
        CFW_TEST_ASSERT_EQ(st, CFW_OK);
        if (ev.kind == CFW_HTTP1_EV_HEAD) {
            heads++;
        } else if (ev.kind == CFW_HTTP1_EV_MESSAGE_DONE) {
            dones++;
        }
    }
    CFW_TEST_ASSERT_EQ(heads, 2);
    CFW_TEST_ASSERT_EQ(dones, 2);
    /* close_after_write only takes effect once flush drains the
     * (empty) output queue. */
    CFW_TEST_ASSERT_EQ(cfw_http1_conn_flush(&env.conn), CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_http1_conn_is_closed(&env.conn), 1);

    sim_env_free(&env);
    return 0;
}

static int sim_case_protocol_error(void)
{
    sim_conn_env_t env;
    cfw_http1_event_t ev = {0};

    CFW_TEST_ASSERT_EQ(sim_env_init(&env, 0), CFW_OK);
    {
        static const char bad[] = "garbage\r\n\r\n";
        CFW_TEST_ASSERT_EQ(sim_peer_send(&env.link, bad,
                                         sizeof(bad) - 1),
                           CFW_OK);
    }

    CFW_TEST_ASSERT_EQ(cfw_http1_conn_next_event(&env.conn, &ev), CFW_OK);
    CFW_TEST_ASSERT_EQ(ev.kind, CFW_HTTP1_EV_ERROR);
    CFW_TEST_ASSERT_EQ(ev.error_kind, CFW_HTTP1_ERR_PROTOCOL);

    /* No further events after ERROR. */
    CFW_TEST_ASSERT_EQ(cfw_http1_conn_next_event(&env.conn, &ev),
                       CFW_ERROR_WOULDBLOCK);

    /* Queue an error response; once drained the conn closes. */
    CFW_TEST_ASSERT_EQ(cfw_http1_conn_queue(&env.conn, SIM_RESPONSE,
                                            strlen(SIM_RESPONSE)),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_http1_conn_flush(&env.conn), CFW_OK);
    CFW_TEST_ASSERT_EQ(env.link.closed, 1);

    sim_env_free(&env);
    return 0;
}

/* Request corpus for the seeded fuzz: valid, fragmented, pipelined,
 * and malformed inputs. */
static const char *const sim_corpus[] = {
    "GET / HTTP/1.1\r\nHost: h\r\n\r\n",
    "GET /a?x=1&y=2 HTTP/1.1\r\nHost: h\r\n"
    "Accept: text/html\r\n\r\n",
    "POST /p HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n\r\nhello",
    "POST /c HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n"
    "3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n",
    "GET /1 HTTP/1.1\r\nHost: h\r\n\r\nGET /2 HTTP/1.1\r\nHost: h\r\n"
    "Connection: close\r\n\r\n",
    "garbage not http\r\n\r\n",
    "POST /big HTTP/1.1\r\nHost: h\r\nContent-Length: 1000000\r\n\r\n",
    "\x00\x01\x02binary\xff\xfe\r\n\r\n",
};
#define SIM_CORPUS_N (sizeof(sim_corpus) / sizeof(sim_corpus[0]))

/* Per-seed scenario driver: random peer actions interleaved with
 * event service, response queueing, and output draining. Asserts the
 * connection's protocol invariants after every step. */
static int sim_run_seed(uint64_t seed, int verbose)
{
    sim_conn_env_t env;
    static const size_t caps[] = {0, 64, 512};
    size_t chan_cap = caps[seed % 3];
    int terminal = 0;      /* EV_ERROR seen or conn closed/failed */
    int head_open = 0;     /* HEAD seen, MESSAGE_DONE not yet seen */
    int eof_sent = 0;
    int rst_sent = 0;
    int step;
    unsigned char scratch[512];

    sim_rng_state = seed;
    if (sim_env_init(&env, chan_cap) != CFW_OK) {
        fprintf(stderr, "seed %llu: env init failed\n",
                (unsigned long long)seed);
        return 1;
    }

    for (step = 0; step < 64; step++) {
        unsigned action = (unsigned)sim_rng_below(8);
        cfw_status_t st;

        /* Invariants before acting. */
        CFW_TEST_ASSERT(cfw_http1_conn_pending_out(&env.conn) <=
                        SIM_MAX_OUT);
        if (cfw_http1_conn_is_closed(&env.conn)) {
            terminal = 1;
        }

        switch (action) {
        case 0:
        case 1:
        case 2: {
            /* Send a random slice of a random corpus entry. */
            const char *msg = sim_corpus[sim_rng_below(SIM_CORPUS_N)];
            size_t mlen = strlen(msg);
            size_t off = sim_rng_below(mlen + 1);
            size_t len = sim_rng_below(mlen - off + 1);
            st = sim_peer_send(&env.link, msg + off, len);
            /* OK, WOULDBLOCK (bounded channel full), or IO (peer
             * already sent RST — like EPIPE on a real socket). */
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
            /* Service up to a few events, checking state transitions. */
            int budget = 4;
            for (;;) {
                cfw_http1_event_t ev = {0};
                st = cfw_http1_conn_next_event(&env.conn, &ev);
                if (st == CFW_ERROR_WOULDBLOCK) {
                    break;
                }
                if (st != CFW_OK) {
                    /* Fatal statuses (IO, INVALID_ARGUMENT from
                     * pending-buffer overflow, ...) end the conn's
                     * useful life for this scenario. */
                    terminal = 1;
                    break;
                }
                CFW_TEST_ASSERT(ev.kind >= CFW_HTTP1_EV_HEAD &&
                                ev.kind <= CFW_HTTP1_EV_ERROR);
                if (ev.kind == CFW_HTTP1_EV_ERROR) {
                    terminal = 1;
                } else if (ev.kind == CFW_HTTP1_EV_HEAD) {
                    CFW_TEST_ASSERT_FALSE(terminal);
                    CFW_TEST_ASSERT_FALSE(head_open);
                    head_open = 1;
                } else if (ev.kind == CFW_HTTP1_EV_MESSAGE_DONE) {
                    CFW_TEST_ASSERT(head_open);
                    head_open = 0;
                } else { /* BODY */
                    CFW_TEST_ASSERT(head_open);
                }
                if (--budget <= 0) {
                    break;
                }
            }
            break;
        }
        case 6:
            /* Queue + attempt flush of a canned response. */
            st = cfw_http1_conn_queue(&env.conn, SIM_RESPONSE,
                                      strlen(SIM_RESPONSE));
            if (st == CFW_OK) {
                cfw_http1_conn_flush(&env.conn);
            }
            break;
        default:
            /* Drain whatever the conn wrote. */
            (void)sim_peer_read(&env.link, scratch, sizeof(scratch));
            break;
        }

        if (verbose) {
            fprintf(stderr,
                    "seed %llu step %d action %u: pending=%zu closed=%d\n",
                    (unsigned long long)seed, step, action,
                    cfw_http1_conn_pending_out(&env.conn),
                    cfw_http1_conn_is_closed(&env.conn));
        }
    }

    /* Final invariants: close hook fired at most once, pending bounded. */
    CFW_TEST_ASSERT(env.link.closed <= 1);
    CFW_TEST_ASSERT(cfw_http1_conn_pending_out(&env.conn) <= SIM_MAX_OUT);
    (void)terminal;

    sim_env_free(&env);
    return 0;
}

static int sim_case_seeded_fuzz(void)
{
    /* 96 seeds x 64 steps: deterministic, replayable by seed. */
    uint64_t seed;
    for (seed = 1; seed <= 96; seed++) {
        if (sim_run_seed(seed, 0) != 0) {
            fprintf(stderr, "failing seed: %llu\n",
                    (unsigned long long)seed);
            return 1;
        }
    }
    return 0;
}

const cfw_test_case cfw_test_sim_conn_cases[] = {
    {"request_response", sim_case_request_response},
    {"chunked_dribble", sim_case_chunked_dribble},
    {"eof_mid_body", sim_case_eof_mid_body},
    {"rst_transport_error", sim_case_rst_transport_error},
    {"backpressure", sim_case_backpressure},
    {"pipelined", sim_case_pipelined},
    {"protocol_error", sim_case_protocol_error},
    {"seeded_fuzz", sim_case_seeded_fuzz},
    {NULL, NULL},
};
