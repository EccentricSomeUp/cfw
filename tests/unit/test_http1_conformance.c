/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

/*
 * HTTP/1.x conformance battery: RFC 9112 message-format cases with
 * MUST-level expectations, complementing the smuggling-focused
 * tests/security/test_smuggling.c suite. Each case feeds one byte
 * stream into cfw_http1_server_t and asserts the emitted event-kind
 * sequence; selected cases also check parsed head fields.
 *
 * Only requirements the RFC states as MUST (accept or reject) are
 * encoded; permitted leniencies (e.g. duplicate identical
 * Content-Length deduplication, obs-text handling details) are left
 * to the fuzzers and the differential oracle.
 */

#include <cfw/cfw.h>

#include "test_harness.h"

#include <stdio.h>
#include <string.h>

typedef struct {
    const char *name;
    const char *input;
    /* Expected event kinds, in order, terminated by -1. */
    int kinds[8];
    int kind_count;
    /* Optional head assertions (checked on the HEAD event). */
    cfw_http_method_t method;
    const char *target;
    int version_major;
    int version_minor;
} cfw_conf_case;

#define K_HEAD CFW_HTTP1_EV_HEAD
#define K_BODY CFW_HTTP1_EV_BODY
#define K_DONE CFW_HTTP1_EV_MESSAGE_DONE
#define K_ERROR CFW_HTTP1_EV_ERROR

/* Result of one replay: event kinds plus the HEAD event's scalar
 * fields copied out before the server is freed (head strviews point
 * into server-owned storage and cannot outlive it). */
typedef struct {
    int count;
    int feed_failed;
    int kinds[16];
    int head_seen;
    cfw_http_method_t method;
    int version_major;
    int version_minor;
    char target[512];
    size_t target_len;
} cfw_conf_result;

/* Feeds `input`, drains events, and records kinds plus the first
 * HEAD's scalar fields. The server is always freed before returning
 * so assertion failures cannot leak state into later cases under
 * sanitizers. Returns the event count, or -1 on an unexpected
 * status. */
static int cfw_conf_collect(const char *input, cfw_conf_result *result)
{
    cfw_http1_server_options_t options = {8192, 0, 65536};
    cfw_http1_server_t server;
    cfw_http1_event_t event;
    cfw_span_t span;
    int count = 0;
    cfw_status_t st;

    memset(result, 0, sizeof(*result));
    result->method = (cfw_http_method_t)-1;
    result->version_major = -1;
    result->version_minor = -1;

    st = cfw_http1_server_init(&server, &options);
    if (st != CFW_OK) {
        return -1;
    }

    cfw_span_init(&span, input, strlen(input));
    st = cfw_http1_server_feed(&server, &span);
    if (st != CFW_OK) {
        result->feed_failed = 1;
        cfw_http1_server_free(&server);
        return -1;
    }

    for (;;) {
        if (count >= 16) {
            cfw_http1_server_free(&server);
            return -1;
        }
        st = cfw_http1_server_next_event(&server, &event);
        if (st == CFW_ERROR_WOULDBLOCK) {
            break;
        }
        if (st != CFW_OK) {
            cfw_http1_server_free(&server);
            return -1;
        }
        result->kinds[count] = (int)event.kind;
        if (event.kind == CFW_HTTP1_EV_HEAD && !result->head_seen) {
            result->head_seen = 1;
            result->method = event.head.request_line.method;
            result->version_major =
                (int)event.head.request_line.version.major;
            result->version_minor =
                (int)event.head.request_line.version.minor;
            result->target_len = event.head.request_line.target.size;
            if (result->target_len >= sizeof(result->target)) {
                result->target_len = sizeof(result->target) - 1;
            }
            memcpy(result->target, event.head.request_line.target.data,
                   result->target_len);
            result->target[result->target_len] = '\0';
        }
        count++;
    }

    result->count = count;
    cfw_http1_server_free(&server);
    return count;
}

static int cfw_conf_run(const cfw_conf_case *tc)
{
    cfw_conf_result result;
    int i;

    CFW_TEST_ASSERT_TRUE(cfw_conf_collect(tc->input, &result) >= 0);
    CFW_TEST_ASSERT_EQ(result.feed_failed, 0);
    if (result.count != tc->kind_count) {
        fprintf(stderr, "  %s: %d events, expected %d\n", tc->name,
                result.count, tc->kind_count);
        return 1;
    }

    for (i = 0; i < tc->kind_count && i < result.count; i++) {
        if (result.kinds[i] != tc->kinds[i]) {
            fprintf(stderr, "  %s: event %d kind %d, expected %d\n",
                    tc->name, i, result.kinds[i], tc->kinds[i]);
            return 1;
        }
    }

    /* Optional head field checks. */
    if (tc->method != (cfw_http_method_t)-1) {
        CFW_TEST_ASSERT_TRUE(result.head_seen);
        CFW_TEST_ASSERT_EQ(result.method, tc->method);
        if (tc->target != NULL) {
            CFW_TEST_ASSERT_EQ(result.target_len, strlen(tc->target));
            CFW_TEST_ASSERT_EQ(memcmp(result.target, tc->target,
                                      result.target_len),
                               0);
        }
        if (tc->version_major >= 0) {
            CFW_TEST_ASSERT_EQ(result.version_major, tc->version_major);
        }
        if (tc->version_minor >= 0) {
            CFW_TEST_ASSERT_EQ(result.version_minor, tc->version_minor);
        }
    }
    return 0;
}

/* Sentinel for "don't check this field". cfw_http_method_t is an enum;
 * -1 is never a valid enumerator. */
#define M_NONE ((cfw_http_method_t)-1)

static const cfw_conf_case cfw_conf_cases[] = {
    /* ---- request-target forms (RFC 9112 section 3.2.1) ---- */
    {"origin_form",
     "GET /path?q=1 HTTP/1.1\r\nHost: x\r\n\r\n",
     {K_HEAD, K_DONE, -1},
     2,
     CFW_HTTP_METHOD_GET,
     "/path?q=1",
     1,
     1},
    {"absolute_form",
     "GET http://example.com/x?y=1 HTTP/1.1\r\nHost: x\r\n\r\n",
     {K_HEAD, K_DONE, -1},
     2,
     CFW_HTTP_METHOD_GET,
     "http://example.com/x?y=1",
     1,
     1},
    {"asterisk_form",
     "OPTIONS * HTTP/1.1\r\nHost: x\r\n\r\n",
     {K_HEAD, K_DONE, -1},
     2,
     CFW_HTTP_METHOD_OPTIONS,
     "*",
     1,
     1},
    {"authority_form",
     "CONNECT example.com:443 HTTP/1.1\r\nHost: x\r\n\r\n",
     {K_HEAD, K_DONE, -1},
     2,
     CFW_HTTP_METHOD_CONNECT,
     "example.com:443",
     1,
     1},

    /* ---- version handling (RFC 9110 section 2.5, 9112 section 2.3)
     * ---- */
    {"http_1_0_request",
     "GET / HTTP/1.0\r\n\r\n",
     {K_HEAD, K_DONE, -1},
     2,
     CFW_HTTP_METHOD_GET,
     "/",
     1,
     0},
    {"http_1_2_minor_compatible",
     "GET / HTTP/1.2\r\nHost: x\r\n\r\n",
     {K_HEAD, K_DONE, -1},
     2,
     CFW_HTTP_METHOD_GET,
     "/",
     1,
     2},
    {"http_2_request_rejected",
     "GET / HTTP/2.0\r\nHost: x\r\n\r\n",
     {K_ERROR, -1},
     1,
     M_NONE,
     NULL,
     -1,
     -1},
    {"http_0_9_rejected",
     "GET /\r\n\r\n",
     {K_ERROR, -1},
     1,
     M_NONE,
     NULL,
     -1,
     -1},
    {"http_3_rejected",
     "GET / HTTP/3.0\r\nHost: x\r\n\r\n",
     {K_ERROR, -1},
     1,
     M_NONE,
     NULL,
     -1,
     -1},
    {"version_bad_format",
     "GET / HTTP/1.1.1\r\nHost: x\r\n\r\n",
     {K_ERROR, -1},
     1,
     M_NONE,
     NULL,
     -1,
     -1},
    {"version_bad_separator",
     "GET / HTTP/1x1\r\nHost: x\r\n\r\n",
     {K_ERROR, -1},
     1,
     M_NONE,
     NULL,
     -1,
     -1},

    /* ---- request-line syntax (RFC 9112 section 3) ---- */
    {"missing_version",
     "GET /\r\nHost: x\r\n\r\n",
     {K_ERROR, -1},
     1,
     M_NONE,
     NULL,
     -1,
     -1},
    {"extra_token",
     "GET / HTTP/1.1 extra\r\nHost: x\r\n\r\n",
     {K_ERROR, -1},
     1,
     M_NONE,
     NULL,
     -1,
     -1},
    {"empty_method",
     " / HTTP/1.1\r\nHost: x\r\n\r\n",
     {K_ERROR, -1},
     1,
     M_NONE,
     NULL,
     -1,
     -1},
    {"empty_target",
     "GET  HTTP/1.1\r\nHost: x\r\n\r\n",
     {K_ERROR, -1},
     1,
     M_NONE,
     NULL,
     -1,
     -1},
    {"double_space_separator",
     "GET  / HTTP/1.1\r\nHost: x\r\n\r\n",
     {K_ERROR, -1},
     1,
     M_NONE,
     NULL,
     -1,
     -1},
    {"tab_separator_rejected",
     "GET\t/ HTTP/1.1\r\nHost: x\r\n\r\n",
     {K_ERROR, -1},
     1,
     M_NONE,
     NULL,
     -1,
     -1},

    /* ---- header field syntax (RFC 9110 section 5.1) ---- */
    {"header_no_colon",
     "GET / HTTP/1.1\r\nBadHeader\r\n\r\n",
     {K_ERROR, -1},
     1,
     M_NONE,
     NULL,
     -1,
     -1},
    {"header_space_before_colon",
     "GET / HTTP/1.1\r\nHost : x\r\n\r\n",
     {K_ERROR, -1},
     1,
     M_NONE,
     NULL,
     -1,
     -1},
    {"header_empty_value_ok",
     "GET / HTTP/1.1\r\nHost: x\r\nX-Empty:\r\n\r\n",
     {K_HEAD, K_DONE, -1},
     2,
     CFW_HTTP_METHOD_GET,
     "/",
     1,
     1},
    {"header_no_space_after_colon",
     "GET / HTTP/1.1\r\nHost:x\r\n\r\n",
     {K_HEAD, K_DONE, -1},
     2,
     CFW_HTTP_METHOD_GET,
     "/",
     1,
     1},
    {"header_obs_fold_rejected",
     "GET / HTTP/1.1\r\nHost: x\r\nX-Fold: one\r\n two\r\n\r\n",
     {K_ERROR, -1},
     1,
     M_NONE,
     NULL,
     -1,
     -1},
    {"header_ctl_in_name",
     "GET / HTTP/1.1\r\nHost: x\r\nX\x01"
     "Bad: y\r\n\r\n",
     {K_ERROR, -1},
     1,
     M_NONE,
     NULL,
     -1,
     -1},

    /* ---- message length determination (RFC 9112 section 6) ---- */
    {"cl_zero_no_body",
     "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n",
     {K_HEAD, K_DONE, -1},
     2,
     CFW_HTTP_METHOD_POST,
     "/",
     1,
     1},
    {"cl_body",
     "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhello",
     {K_HEAD, K_BODY, K_DONE, -1},
     3,
     CFW_HTTP_METHOD_POST,
     "/",
     1,
     1},
    {"cl_body_fragmented",
     "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhel",
     {K_HEAD, K_BODY, -1},
     2,
     CFW_HTTP_METHOD_POST,
     "/",
     1,
     1},
    {"chunked_valid",
     "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n"
     "5\r\nhello\r\n0\r\n\r\n",
     {K_HEAD, K_BODY, K_DONE, -1},
     3,
     CFW_HTTP_METHOD_POST,
     "/",
     1,
     1},
    {"chunked_with_trailer",
     "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n"
     "5\r\nhello\r\n0\r\nX-Trailer: t\r\n\r\n",
     {K_HEAD, K_BODY, K_DONE, -1},
     3,
     CFW_HTTP_METHOD_POST,
     "/",
     1,
     1},
    {"chunked_bad_size",
     "POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n"
     "ZZ\r\nhello\r\n0\r\n\r\n",
     {K_HEAD, K_ERROR, -1},
     2,
     CFW_HTTP_METHOD_POST,
     "/",
     1,
     1},
    {"cl_te_conflict_rejected",
     "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n"
     "Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
     {K_ERROR, -1},
     1,
     M_NONE,
     NULL,
     -1,
     -1},
    {"cl_mismatch_rejected",
     "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n"
     "Content-Length: 6\r\n\r\nhello",
     {K_ERROR, -1},
     1,
     M_NONE,
     NULL,
     -1,
     -1},
    {"cl_non_digit_rejected",
     "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 5x\r\n\r\nhello",
     {K_ERROR, -1},
     1,
     M_NONE,
     NULL,
     -1,
     -1},
    /* cfw only supports a sole "chunked" coding; "gzip, chunked"
     * cannot be length-determined without gzip support, so the
     * framing layer rejects it before HEAD is emitted. */
    {"te_unsupported_coding_rejected",
     "POST / HTTP/1.1\r\nHost: x\r\n"
     "Transfer-Encoding: gzip, chunked\r\n\r\n"
     "5\r\nhello\r\n0\r\n\r\n",
     {K_ERROR, -1},
     1,
     M_NONE,
     NULL,
     -1,
     -1},

    {NULL, NULL, {-1}, 0, M_NONE, NULL, -1, -1},
};

static int test_http1_conformance_table(void)
{
    size_t i;
    for (i = 0; cfw_conf_cases[i].name != NULL; i++) {
        int rc = cfw_conf_run(&cfw_conf_cases[i]);
        if (rc != 0) {
            return rc;
        }
    }
    return 0;
}

/* ---- keep-alive semantics (RFC 9112 section 9) ---- */

static int cfw_conf_feed(cfw_http1_server_t *server, const char *data)
{
    cfw_span_t span;
    cfw_span_init(&span, data, strlen(data));
    CFW_TEST_ASSERT_EQ(cfw_http1_server_feed(server, &span), CFW_OK);
    return 0;
}

/* After a non-persistent message the parser emits no further events;
 * feeding a second request changes nothing. */
static int test_http1_conf_connection_close(void)
{
    cfw_http1_server_options_t options = {8192, 0, 65536};
    cfw_http1_server_t server;
    cfw_http1_event_t event;
    cfw_status_t st;

    CFW_TEST_ASSERT_EQ(cfw_http1_server_init(&server, &options), CFW_OK);

    CFW_TEST_ASSERT_EQ(cfw_conf_feed(
                           &server,
                           "GET / HTTP/1.1\r\nHost: x\r\n"
                           "Connection: close\r\n\r\n"),
                       0);

    CFW_TEST_ASSERT_EQ(cfw_http1_server_next_event(&server, &event),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(event.kind, CFW_HTTP1_EV_HEAD);
    CFW_TEST_ASSERT_EQ(cfw_http1_server_next_event(&server, &event),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(event.kind, CFW_HTTP1_EV_MESSAGE_DONE);

    /* Connection is closed at parser level: pipelined bytes produce
     * no further events. */
    {
        cfw_span_t span;
        cfw_span_init(&span, "GET /2 HTTP/1.1\r\n\r\n",
                      strlen("GET /2 HTTP/1.1\r\n\r\n"));
        st = cfw_http1_server_feed(&server, &span);
        /* Feeding a closed parser is a no-op: WOULDBLOCK. */
        CFW_TEST_ASSERT_EQ(st, CFW_ERROR_WOULDBLOCK);
    }
    CFW_TEST_ASSERT_EQ(cfw_http1_server_next_event(&server, &event),
                       CFW_ERROR_WOULDBLOCK);

    cfw_http1_server_free(&server);
    return 0;
}

/* HTTP/1.0 defaults to close; Connection: keep-alive restores
 * persistence and a pipelined second request parses. */
static int test_http1_conf_http10_keep_alive_token(void)
{
    cfw_http1_server_options_t options = {8192, 0, 65536};
    cfw_http1_server_t server;
    cfw_http1_event_t event;
    int heads = 0;
    int dones = 0;
    int i;

    CFW_TEST_ASSERT_EQ(cfw_http1_server_init(&server, &options), CFW_OK);

    CFW_TEST_ASSERT_EQ(cfw_conf_feed(
                           &server,
                           "GET / HTTP/1.0\r\n"
                           "Connection: keep-alive\r\n\r\n"
                           "GET /2 HTTP/1.0\r\n\r\n"),
                       0);

    for (i = 0; i < 8; i++) {
        cfw_status_t st = cfw_http1_server_next_event(&server, &event);
        if (st == CFW_ERROR_WOULDBLOCK) {
            break;
        }
        CFW_TEST_ASSERT_EQ(st, CFW_OK);
        if (event.kind == CFW_HTTP1_EV_HEAD) {
            heads++;
        } else if (event.kind == CFW_HTTP1_EV_MESSAGE_DONE) {
            dones++;
        }
    }
    CFW_TEST_ASSERT_EQ(heads, 2);
    CFW_TEST_ASSERT_EQ(dones, 2);

    cfw_http1_server_free(&server);
    return 0;
}

const cfw_test_case cfw_test_http1_conformance_cases[] = {
    {"http1_conformance_table", test_http1_conformance_table},
    {"http1_conf_connection_close", test_http1_conf_connection_close},
    {"http1_conf_http10_keep_alive_token",
     test_http1_conf_http10_keep_alive_token},
    {NULL, NULL},
};
