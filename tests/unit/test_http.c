/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#include <cfw/cfw.h>

#include "test_harness.h"

#include <string.h>

static cfw_strview_t cfw_test_view(const char *text)
{
    cfw_strview_t view;
    cfw_strview_init(&view, text, strlen(text));
    return view;
}

static int test_http_method_names_and_parse(void)
{
    cfw_strview_t token;
    cfw_http_method_t method;

    CFW_TEST_ASSERT_STR_EQ(cfw_http_method_name(CFW_HTTP_METHOD_GET), "GET");
    CFW_TEST_ASSERT_STR_EQ(cfw_http_method_name(CFW_HTTP_METHOD_DELETE),
                           "DELETE");
    CFW_TEST_ASSERT(cfw_http_method_name(CFW_HTTP_METHOD_UNKNOWN) == NULL);

    token = cfw_test_view("POST");
    CFW_TEST_ASSERT_EQ(cfw_http_method_parse(&token, &method), CFW_OK);
    CFW_TEST_ASSERT_EQ(method, CFW_HTTP_METHOD_POST);

    token = cfw_test_view("post"); /* methods are case-sensitive */
    CFW_TEST_ASSERT_EQ(cfw_http_method_parse(&token, &method), CFW_OK);
    CFW_TEST_ASSERT_EQ(method, CFW_HTTP_METHOD_UNKNOWN);

    token = cfw_test_view("FOO");
    CFW_TEST_ASSERT_EQ(cfw_http_method_parse(&token, &method), CFW_OK);
    CFW_TEST_ASSERT_EQ(method, CFW_HTTP_METHOD_UNKNOWN);

    CFW_TEST_ASSERT_EQ(cfw_http_method_parse(NULL, &method),
                       CFW_ERROR_INVALID_ARGUMENT);
    token = cfw_test_view("GET");
    CFW_TEST_ASSERT_EQ(cfw_http_method_parse(&token, NULL),
                       CFW_ERROR_INVALID_ARGUMENT);
    return 0;
}

static int test_http_method_status_exhaustive(void)
{
    static const cfw_http_method_t methods[] = {
        CFW_HTTP_METHOD_GET,   CFW_HTTP_METHOD_HEAD,
        CFW_HTTP_METHOD_POST,  CFW_HTTP_METHOD_PUT,
        CFW_HTTP_METHOD_DELETE, CFW_HTTP_METHOD_CONNECT,
        CFW_HTTP_METHOD_OPTIONS, CFW_HTTP_METHOD_TRACE,
        CFW_HTTP_METHOD_PATCH,
    };
    static const cfw_http_status_t statuses[] = {
        CFW_HTTP_STATUS_CONTINUE,           CFW_HTTP_STATUS_SWITCHING_PROTOCOLS,
        CFW_HTTP_STATUS_OK,                 CFW_HTTP_STATUS_CREATED,
        CFW_HTTP_STATUS_ACCEPTED,           CFW_HTTP_STATUS_NO_CONTENT,
        CFW_HTTP_STATUS_MOVED_PERMANENTLY,  CFW_HTTP_STATUS_FOUND,
        CFW_HTTP_STATUS_NOT_MODIFIED,       CFW_HTTP_STATUS_BAD_REQUEST,
        CFW_HTTP_STATUS_UNAUTHORIZED,       CFW_HTTP_STATUS_FORBIDDEN,
        CFW_HTTP_STATUS_NOT_FOUND,          CFW_HTTP_STATUS_METHOD_NOT_ALLOWED,
        CFW_HTTP_STATUS_REQUEST_TIMEOUT,    CFW_HTTP_STATUS_CONFLICT,
        CFW_HTTP_STATUS_PAYLOAD_TOO_LARGE,  CFW_HTTP_STATUS_URI_TOO_LONG,
        CFW_HTTP_STATUS_UNSUPPORTED_MEDIA_TYPE,
        CFW_HTTP_STATUS_EXPECTATION_FAILED, CFW_HTTP_STATUS_TOO_MANY_REQUESTS,
        CFW_HTTP_STATUS_INTERNAL_SERVER_ERROR,
        CFW_HTTP_STATUS_NOT_IMPLEMENTED,    CFW_HTTP_STATUS_BAD_GATEWAY,
        CFW_HTTP_STATUS_SERVICE_UNAVAILABLE, CFW_HTTP_STATUS_GATEWAY_TIMEOUT,
    };
    size_t i;

    /* Every known method must have a name that parses back to itself. */
    for (i = 0; i < sizeof(methods) / sizeof(methods[0]); i++) {
        const char *name = cfw_http_method_name(methods[i]);
        cfw_strview_t token;
        cfw_http_method_t parsed;
        CFW_TEST_ASSERT_TRUE(name != NULL);
        token = cfw_test_view(name);
        CFW_TEST_ASSERT_EQ(cfw_http_method_parse(&token, &parsed), CFW_OK);
        CFW_TEST_ASSERT_EQ(parsed, methods[i]);
    }

    /* Every known status must have a reason phrase and round-trip
     * through cfw_http_status_parse. */
    for (i = 0; i < sizeof(statuses) / sizeof(statuses[0]); i++) {
        cfw_http_status_t parsed;
        CFW_TEST_ASSERT_TRUE(cfw_http_status_reason(statuses[i]) != NULL);
        CFW_TEST_ASSERT_EQ(
            cfw_http_status_parse((uint32_t)statuses[i], &parsed), CFW_OK);
        CFW_TEST_ASSERT_EQ(parsed, statuses[i]);
    }

    /* Unknown codes must fail closed. */
    {
        cfw_http_status_t parsed;
        static const uint32_t bad[] = {0, 99, 199, 203, 418, 418 + 1000,
                                       600, 999};
        for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
            CFW_TEST_ASSERT_EQ(cfw_http_status_parse(bad[i], &parsed),
                               CFW_ERROR_INVALID_ARGUMENT);
        }
        CFW_TEST_ASSERT_EQ(cfw_http_status_parse(200, NULL),
                           CFW_ERROR_INVALID_ARGUMENT);
    }
    return 0;
}

static int test_http_version_parse_and_format(void)
{
    cfw_strview_t token;
    cfw_http_version_t version;
    char buffer[32];

    token = cfw_test_view("HTTP/1.1");
    CFW_TEST_ASSERT_EQ(cfw_http_version_parse(&token, &version), CFW_OK);
    CFW_TEST_ASSERT_EQ(version.major, 1);
    CFW_TEST_ASSERT_EQ(version.minor, 1);
    CFW_TEST_ASSERT_EQ(cfw_http_version_format(&version, buffer,
                                               sizeof(buffer)),
                       CFW_OK);
    CFW_TEST_ASSERT_STR_EQ(buffer, "HTTP/1.1");

    token = cfw_test_view("HTTP/2.0");
    CFW_TEST_ASSERT_EQ(cfw_http_version_parse(&token, &version), CFW_OK);
    CFW_TEST_ASSERT_EQ(version.major, 2);

    /* Malformed inputs must fail closed. */
    {
        static const char *bad[] = {
            "HTTP/1", "HTTP/1.", "HTTP/.1", "HTTP/1.1x", "http/1.1",
            "HTTP/01.1", "HTTP/1.01", "HTTP/999.1", "1.1", "",
            /* Junk where the major/minor separator dot belongs. */
            "HTTP/1x1", "HTTP/12x34",
        };
        size_t i;
        for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
            token = cfw_test_view(bad[i]);
            CFW_TEST_ASSERT_EQ(cfw_http_version_parse(&token, &version),
                               CFW_ERROR_INVALID_ARGUMENT);
        }
    }

    CFW_TEST_ASSERT_EQ(cfw_http_version_format(NULL, buffer, sizeof(buffer)),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_http_version_format(&version, NULL, 4),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_http_version_format(&version, buffer, 4),
                       CFW_ERROR_INVALID_ARGUMENT);
    return 0;
}

static int test_http_status_reason_and_parse(void)
{
    cfw_http_status_t status;

    CFW_TEST_ASSERT_STR_EQ(cfw_http_status_reason(CFW_HTTP_STATUS_OK), "OK");
    CFW_TEST_ASSERT_STR_EQ(
        cfw_http_status_reason(CFW_HTTP_STATUS_NOT_FOUND), "Not Found");
    CFW_TEST_ASSERT(cfw_http_status_reason((cfw_http_status_t)299) == NULL);

    CFW_TEST_ASSERT_EQ(cfw_http_status_parse(200, &status), CFW_OK);
    CFW_TEST_ASSERT_EQ(status, CFW_HTTP_STATUS_OK);
    CFW_TEST_ASSERT_EQ(cfw_http_status_parse(404, &status), CFW_OK);
    CFW_TEST_ASSERT_EQ(status, CFW_HTTP_STATUS_NOT_FOUND);
    CFW_TEST_ASSERT_EQ(cfw_http_status_parse(418, &status),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_http_status_parse(200, NULL),
                       CFW_ERROR_INVALID_ARGUMENT);
    return 0;
}

static cfw_strview_t cfw_test_view_n(const char *text, size_t size)
{
    cfw_strview_t view;
    cfw_strview_init(&view, text, size);
    return view;
}

static int test_http_headers_next_basic(void)
{
    static const char block[] =
        "Host: example.com\r\n"
        "Content-Type: text/html\r\n"
        "X-Empty:\r\n"
        "X-Spaces:   padded value  \r\n";
    cfw_strview_t view = cfw_test_view_n(block, sizeof(block) - 1);
    cfw_http_header_t header;
    size_t cursor = 0;
    int done = 0;

    CFW_TEST_ASSERT_EQ(cfw_http_headers_next(&view, &cursor, &header, &done),
                       CFW_OK);
    CFW_TEST_ASSERT_FALSE(done);
    CFW_TEST_ASSERT_EQ(header.name.size, 4);
    CFW_TEST_ASSERT(memcmp(header.name.data, "Host", 4) == 0);
    CFW_TEST_ASSERT_EQ(header.value.size, 11);
    CFW_TEST_ASSERT(memcmp(header.value.data, "example.com", 11) == 0);

    CFW_TEST_ASSERT_EQ(cfw_http_headers_next(&view, &cursor, &header, &done),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(header.name.size, 12);
    CFW_TEST_ASSERT(memcmp(header.name.data, "Content-Type", 12) == 0);

    CFW_TEST_ASSERT_EQ(cfw_http_headers_next(&view, &cursor, &header, &done),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(header.name.size, 7);
    CFW_TEST_ASSERT_EQ(header.value.size, 0);

    CFW_TEST_ASSERT_EQ(cfw_http_headers_next(&view, &cursor, &header, &done),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(header.value.size, 12);
    CFW_TEST_ASSERT(memcmp(header.value.data, "padded value", 12) == 0);

    CFW_TEST_ASSERT_EQ(cfw_http_headers_next(&view, &cursor, &header, &done),
                       CFW_OK);
    CFW_TEST_ASSERT_TRUE(done);
    CFW_TEST_ASSERT_EQ(cursor, sizeof(block) - 1);
    return 0;
}

static int test_http_headers_next_empty_block(void)
{
    cfw_strview_t view = cfw_test_view_n("", 0);
    cfw_http_header_t header;
    size_t cursor = 0;
    int done = 0;

    CFW_TEST_ASSERT_EQ(cfw_http_headers_next(&view, &cursor, &header, &done),
                       CFW_OK);
    CFW_TEST_ASSERT_TRUE(done);

    /* A block that is only the header terminator also reports done. */
    view = cfw_test_view("\r\n");
    cursor = 0;
    done = 0;
    CFW_TEST_ASSERT_EQ(cfw_http_headers_next(&view, &cursor, &header, &done),
                       CFW_OK);
    CFW_TEST_ASSERT_TRUE(done);
    return 0;
}

static int test_http_headers_next_rejects_malformed(void)
{
    static const char *bad[] = {
        "NoColon\r\n",
        "Bad Name: v\r\n",
        "Name:value\nNext: v\r\n",   /* bare LF */
        "Name: v\rX\r\n",            /* bare CR */
        " Name: v\r\n",              /* obs-fold leading space */
        "\tName: v\r\n",             /* obs-fold leading tab */
        "Name: v",                   /* unterminated line */
        ": v\r\n",                   /* empty name */
        "Name\x01: v\r\n",           /* invalid tchar */
    };
    size_t i;

    for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        cfw_strview_t view = cfw_test_view(bad[i]);
        cfw_http_header_t header;
        size_t cursor = 0;
        int done = 0;
        cfw_status_t status =
            cfw_http_headers_next(&view, &cursor, &header, &done);
        CFW_TEST_ASSERT_EQ(status, CFW_ERROR_INVALID_ARGUMENT);
    }
    return 0;
}

static int test_http_headers_next_invalid_args(void)
{
    cfw_strview_t view = cfw_test_view("A: b\r\n");
    cfw_http_header_t header;
    size_t cursor = 0;
    int done = 0;

    CFW_TEST_ASSERT_EQ(cfw_http_headers_next(NULL, &cursor, &header, &done),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_http_headers_next(&view, NULL, &header, &done),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_http_headers_next(&view, &cursor, NULL, &done),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_http_headers_next(&view, &cursor, &header, NULL),
                       CFW_ERROR_INVALID_ARGUMENT);

    cursor = view.size + 1;
    CFW_TEST_ASSERT_EQ(cfw_http_headers_next(&view, &cursor, &header, &done),
                       CFW_ERROR_INVALID_ARGUMENT);
    return 0;
}

static int test_http_request_line_parse(void)
{
    cfw_http_request_line_t req;
    cfw_strview_t line;

    line = cfw_test_view("GET /index.html HTTP/1.1");
    CFW_TEST_ASSERT_EQ(cfw_http_request_line_parse(&line, &req), CFW_OK);
    CFW_TEST_ASSERT_EQ(req.method, CFW_HTTP_METHOD_GET);
    CFW_TEST_ASSERT_EQ(req.target.size, 11);
    CFW_TEST_ASSERT(memcmp(req.target.data, "/index.html", 11) == 0);
    CFW_TEST_ASSERT_EQ(req.version.major, 1);
    CFW_TEST_ASSERT_EQ(req.version.minor, 1);

    line = cfw_test_view("POST http://example.com/a?b=c HTTP/1.0");
    CFW_TEST_ASSERT_EQ(cfw_http_request_line_parse(&line, &req), CFW_OK);
    CFW_TEST_ASSERT_EQ(req.method, CFW_HTTP_METHOD_POST);
    CFW_TEST_ASSERT_EQ(req.version.minor, 0);

    line = cfw_test_view("OPTIONS * HTTP/1.1");
    CFW_TEST_ASSERT_EQ(cfw_http_request_line_parse(&line, &req), CFW_OK);
    CFW_TEST_ASSERT_EQ(req.target.size, 1);

    line = cfw_test_view("CONNECT example.com:443 HTTP/1.1");
    CFW_TEST_ASSERT_EQ(cfw_http_request_line_parse(&line, &req), CFW_OK);
    CFW_TEST_ASSERT_EQ(req.method, CFW_HTTP_METHOD_CONNECT);

    /* Percent-encoded and UTF-8 targets are permitted. */
    line = cfw_test_view("GET /%20caf\xC3\xA9 HTTP/1.1");
    CFW_TEST_ASSERT_EQ(cfw_http_request_line_parse(&line, &req), CFW_OK);

    /* Malformed request lines fail closed. */
    {
        static const char *bad[] = {
            "",
            "GET",
            "GET /",
            "GET  / HTTP/1.1",      /* double space */
            "GET /  HTTP/1.1",      /* double space */
            " GET / HTTP/1.1",      /* leading space */
            "GET / HTTP/1.1 ",      /* trailing space */
            "GET / HTTP/1.1 extra", /* extra token */
            "get / HTTP/1.1",       /* lowercase method */
            "FOO / HTTP/1.1",       /* unknown method */
            "GET /path\tHTTP/1.1",  /* tab instead of space splits wrong */
            "GET /\x01 HTTP/1.1",   /* control char in target */
        };
        size_t i;
        for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
            line = cfw_test_view(bad[i]);
            CFW_TEST_ASSERT_EQ(cfw_http_request_line_parse(&line, &req),
                               CFW_ERROR_INVALID_ARGUMENT);
        }
    }

    CFW_TEST_ASSERT_EQ(cfw_http_request_line_parse(NULL, &req),
                       CFW_ERROR_INVALID_ARGUMENT);
    line = cfw_test_view("GET / HTTP/1.1");
    CFW_TEST_ASSERT_EQ(cfw_http_request_line_parse(&line, NULL),
                       CFW_ERROR_INVALID_ARGUMENT);
    return 0;
}

static int test_http_request_head_parse(void)
{
    cfw_http_request_head_t head;
    cfw_http_header_t header;
    size_t cursor;
    int done;

    /* Minimal head: no headers. */
    {
        cfw_strview_t view = cfw_test_view("GET / HTTP/1.1\r\n\r\n");
        CFW_TEST_ASSERT_EQ(cfw_http_request_head_parse(&view, &head), CFW_OK);
        CFW_TEST_ASSERT_EQ(head.request_line.method, CFW_HTTP_METHOD_GET);
        cursor = 0;
        CFW_TEST_ASSERT_EQ(cfw_http_headers_next(&head.headers, &cursor,
                                                 &header, &done),
                           CFW_OK);
        CFW_TEST_ASSERT_TRUE(done);
    }

    /* Head with headers. */
    {
        cfw_strview_t view = cfw_test_view(
            "POST /submit?a=1 HTTP/1.1\r\n"
            "Host: example.com\r\n"
            "Content-Length: 4\r\n"
            "\r\n");
        int seen_host = 0;
        int seen_length = 0;

        CFW_TEST_ASSERT_EQ(cfw_http_request_head_parse(&view, &head), CFW_OK);
        CFW_TEST_ASSERT_EQ(head.request_line.method, CFW_HTTP_METHOD_POST);
        CFW_TEST_ASSERT_EQ(head.request_line.target.size, 11);

        cursor = 0;
        for (;;) {
            CFW_TEST_ASSERT_EQ(cfw_http_headers_next(&head.headers, &cursor,
                                                     &header, &done),
                               CFW_OK);
            if (done) {
                break;
            }
            if (header.name.size == 4 &&
                memcmp(header.name.data, "Host", 4) == 0) {
                seen_host = 1;
            }
            if (header.name.size == 14 &&
                memcmp(header.name.data, "Content-Length", 14) == 0) {
                seen_length = 1;
                CFW_TEST_ASSERT_EQ(header.value.size, 1);
                CFW_TEST_ASSERT_EQ(header.value.data[0], '4');
            }
        }
        CFW_TEST_ASSERT_TRUE(seen_host);
        CFW_TEST_ASSERT_TRUE(seen_length);
    }

    /* Malformed heads fail closed. */
    {
        static const char *bad[] = {
            "",
            "GET / HTTP/1.1",
            "GET / HTTP/1.1\r\n",          /* missing terminator */
            "GET / HTTP/1.1\n\n",          /* LF only */
            "GET / HTTP/1.1\r\nBad Header\r\n\r\n",
            "GET / HTTP/1.1\r\n\r\nGARBAGE",
            "GET / HTTP/1.1\r\nA: b\r\n\r\nC: d\r\n\r\n",
            "BAD / HTTP/1.1\r\n\r\n",
        };
        size_t i;
        for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
            cfw_strview_t view = cfw_test_view(bad[i]);
            CFW_TEST_ASSERT_EQ(cfw_http_request_head_parse(&view, &head),
                               CFW_ERROR_INVALID_ARGUMENT);
        }
    }

    CFW_TEST_ASSERT_EQ(cfw_http_request_head_parse(NULL, &head),
                       CFW_ERROR_INVALID_ARGUMENT);
    return 0;
}

static int test_http_request_framing(void)
{
    static const struct {
        const char *head;
        cfw_http_body_framing_t framing;
        uint64_t length;
    } valid[] = {
        {"GET / HTTP/1.1\r\n\r\n", CFW_HTTP_BODY_NONE, 0},
        {"POST / HTTP/1.1\r\nContent-Length: 0\r\n\r\n",
         CFW_HTTP_BODY_CONTENT_LENGTH, 0},
        {"POST / HTTP/1.1\r\nContent-Length: 42\r\n\r\n",
         CFW_HTTP_BODY_CONTENT_LENGTH, 42},
        {"POST / HTTP/1.1\r\ncontent-length: 0042\r\n\r\n",
         CFW_HTTP_BODY_CONTENT_LENGTH, 42},
        {"POST / HTTP/1.1\r\nContent-Length: 7\r\nContent-Length: 7\r\n\r\n",
         CFW_HTTP_BODY_CONTENT_LENGTH, 7},
        {"POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n",
         CFW_HTTP_BODY_CHUNKED, 0},
        {"POST / HTTP/1.1\r\nTRANSFER-ENCODING: CHUNKED\r\n\r\n",
         CFW_HTTP_BODY_CHUNKED, 0},
        {"POST / HTTP/1.1\r\nX-Other: v\r\nContent-Length: 18446744073709551615\r\n\r\n",
         CFW_HTTP_BODY_CONTENT_LENGTH, UINT64_MAX},
    };
    static const char *invalid[] = {
        /* Conflicting or malformed Content-Length. */
        "POST / HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n",
        "POST / HTTP/1.1\r\nContent-Length: abc\r\n\r\n",
        "POST / HTTP/1.1\r\nContent-Length: -1\r\n\r\n",
        "POST / HTTP/1.1\r\nContent-Length: 1x\r\n\r\n",
        "POST / HTTP/1.1\r\nContent-Length:\r\n\r\n",
        "POST / HTTP/1.1\r\nContent-Length: 18446744073709551616\r\n\r\n",
        /* Smuggling pair. */
        "POST / HTTP/1.1\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n",
        "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n",
        /* Unsupported or ambiguous transfer codings. */
        "POST / HTTP/1.1\r\nTransfer-Encoding: gzip\r\n\r\n",
        "POST / HTTP/1.1\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
        "POST / HTTP/1.1\r\nTransfer-Encoding: chunked, gzip\r\n\r\n",
        "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n",
    };
    cfw_http_request_head_t head;
    cfw_http_message_framing_t framing;
    size_t i;

    for (i = 0; i < sizeof(valid) / sizeof(valid[0]); i++) {
        cfw_strview_t view = cfw_test_view(valid[i].head);
        CFW_TEST_ASSERT_EQ(cfw_http_request_head_parse(&view, &head), CFW_OK);
        CFW_TEST_ASSERT_EQ(cfw_http_request_framing(&head, &framing), CFW_OK);
        CFW_TEST_ASSERT_EQ((int)framing.framing, (int)valid[i].framing);
        CFW_TEST_ASSERT_EQ(framing.content_length, valid[i].length);
    }

    for (i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        cfw_strview_t view = cfw_test_view(invalid[i]);
        CFW_TEST_ASSERT_EQ(cfw_http_request_head_parse(&view, &head), CFW_OK);
        CFW_TEST_ASSERT_EQ(cfw_http_request_framing(&head, &framing),
                           CFW_ERROR_INVALID_ARGUMENT);
    }

    CFW_TEST_ASSERT_EQ(cfw_http_request_framing(NULL, &framing),
                       CFW_ERROR_INVALID_ARGUMENT);
    return 0;
}

/* Feeds a complete chunked body in pieces of `piece` bytes, collecting all
 * decoded output. Returns finished status via *finished_out. */
static cfw_status_t cfw_test_chunked_feed(const char *body, size_t body_len,
                                          size_t piece, char *collected,
                                          size_t *collected_len, int *finished)
{
    cfw_http_chunked_decoder_t decoder;
    size_t offset = 0;
    cfw_status_t status = CFW_OK;

    *collected_len = 0;
    *finished = 0;
    cfw_http_chunked_decoder_init(&decoder);

    while (offset < body_len) {
        cfw_span_t input;
        cfw_span_t output;
        size_t consumed;
        size_t chunk = body_len - offset;
        if (chunk > piece) {
            chunk = piece;
        }
        cfw_span_init(&input, body + offset, chunk);
        status = cfw_http_chunked_decode(&decoder, &input, &output,
                                         &consumed, finished);
        if (status != CFW_OK) {
            return status;
        }
        if (output.size > 0) {
            memcpy(collected + *collected_len, output.data, output.size);
            *collected_len += output.size;
        }
        offset += consumed;
        if (consumed == 0) {
            return CFW_ERROR_INTERNAL;
        }
        if (*finished) {
            break;
        }
    }
    return status;
}

static int test_http_chunked_decode(void)
{
    static const struct {
        const char *body;
        const char *expected;
        size_t expected_len;
    } cases[] = {
        {"4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n", "Wikipedia", 9},
        {"0\r\n\r\n", "", 0},
        {"0\r\nX-Trailer: yes\r\n\r\n", "", 0},
        {"a;foo=bar\r\n0123456789\r\n0\r\n\r\n", "0123456789", 10},
        {"1\r\nX\r\n1\r\nY\r\n0\r\n\r\n", "XY", 2},
        /* Extension bytes may be any printable ASCII, including the
         * 0x20/0x7E boundaries. */
        {"1;a b~c\r\nX\r\n0\r\n\r\n", "X", 1},
    };
    static const char *invalid[] = {
        "Z\r\n",                    /* bad hex */
        "4\nWiki\r\n0\r\n\r\n",     /* bare LF in size line */
        "4\r\nWikiXX\r\n0\r\n\r\n",/* missing CRLF after data */
        "4;\r\nWiki\r\n0\r\n\r\n",  /* empty extension */
        "0\r\nBad Trailer\r\n\r\n", /* trailer without colon */
        "0\r\nX: a\rb\r\n\r\n",     /* CTL in trailer value */
        "1;a\x01" "b\r\nX\r\n0\r\n\r\n", /* CTL in extension */
        "1;a\x7F" "b\r\nX\r\n0\r\n\r\n", /* DEL in extension */
    };
    size_t i;
    size_t piece;

    /* Every case at every split size from 1 byte up. */
    for (piece = 1; piece <= 9; piece++) {
        for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            char collected[64];
            size_t collected_len;
            int finished;
            CFW_TEST_ASSERT_EQ(
                cfw_test_chunked_feed(cases[i].body, strlen(cases[i].body),
                                      piece, collected, &collected_len,
                                      &finished),
                CFW_OK);
            CFW_TEST_ASSERT_TRUE(finished);
            CFW_TEST_ASSERT_EQ(collected_len, cases[i].expected_len);
            CFW_TEST_ASSERT_EQ(memcmp(collected, cases[i].expected,
                                      cases[i].expected_len),
                               0);
        }
    }

    /* Invalid bodies must fail. */
    for (i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        cfw_http_chunked_decoder_t decoder;
        cfw_span_t input;
        cfw_span_t output;
        size_t consumed;
        int finished = 0;
        size_t len = strlen(invalid[i]);

        cfw_http_chunked_decoder_init(&decoder);
        cfw_span_init(&input, invalid[i], len);
        CFW_TEST_ASSERT_EQ(cfw_http_chunked_decode(&decoder, &input,
                                                    &output, &consumed,
                                                    &finished),
                           CFW_ERROR_INVALID_ARGUMENT);
    }

    /* A size line missing its CR must also fail when the LF arrives as
     * the first byte of a later input span: the decoder then checks the
     * last buffered byte (nl == 0 path). Without the check, stripping
     * that byte would turn "4x" / "4 " into a valid size line. */
    {
        static const char *split_invalid[] = {
            "4x\nWiki\r\n0\r\n\r\n",
            "4 \nWiki\r\n0\r\n\r\n",
            "4\t\nWiki\r\n0\r\n\r\n",
        };
        for (i = 0; i < sizeof(split_invalid) / sizeof(split_invalid[0]);
             i++) {
            char collected[64];
            size_t collected_len;
            int finished;
            for (piece = 1; piece <= 3; piece++) {
                CFW_TEST_ASSERT_EQ(
                    cfw_test_chunked_feed(split_invalid[i],
                                          strlen(split_invalid[i]), piece,
                                          collected, &collected_len,
                                          &finished),
                    CFW_ERROR_INVALID_ARGUMENT);
            }
        }
    }

    /* Pipelined bytes after the terminal chunk are left unconsumed. */
    {
        static const char pipelined[] =
            "1\r\nA\r\n0\r\n\r\nGET /next HTTP/1.1\r\n\r\n";
        cfw_http_chunked_decoder_t decoder;
        cfw_span_t input;
        cfw_span_t output;
        size_t consumed;
        int finished = 0;
        const char *tail;

        cfw_http_chunked_decoder_init(&decoder);
        cfw_span_init(&input, pipelined, sizeof(pipelined) - 1);
        CFW_TEST_ASSERT_EQ(cfw_http_chunked_decode(&decoder, &input,
                                                    &output, &consumed,
                                                    &finished),
                           CFW_OK);
        CFW_TEST_ASSERT_TRUE(finished);
        CFW_TEST_ASSERT_EQ(consumed, 11);
        tail = pipelined + consumed;
        CFW_TEST_ASSERT_EQ(memcmp(tail, "GET /next", 9), 0);
        CFW_TEST_ASSERT_EQ(output.size, 1);
        CFW_TEST_ASSERT_EQ(output.data[0], 'A');
    }

    CFW_TEST_ASSERT_EQ(cfw_http_chunked_decode(NULL, NULL, NULL, NULL,
                                               NULL),
                       CFW_ERROR_INVALID_ARGUMENT);
    return 0;
}

static int test_http_response_serialize(void)
{
    cfw_http_version_t version = {1, 1};
    char buffer[512];
    size_t written;
    cfw_http_header_t headers[3];
    cfw_strview_t name;
    cfw_strview_t value;

    /* Status line. */
    CFW_TEST_ASSERT_EQ(cfw_http_status_line_format(&version,
                                                    CFW_HTTP_STATUS_OK,
                                                    buffer, sizeof(buffer),
                                                    &written),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(written, 17);
    CFW_TEST_ASSERT_EQ(memcmp(buffer, "HTTP/1.1 200 OK\r\n", 17), 0);

    /* Header line with validation. */
    cfw_strview_from_cstr(&name, "Content-Type");
    cfw_strview_from_cstr(&value, "text/html");
    CFW_TEST_ASSERT_EQ(cfw_http_header_line_format(&name, &value, buffer,
                                                    sizeof(buffer), &written),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(memcmp(buffer, "Content-Type: text/html\r\n", 25),
                       0);

    /* Full response head. */
    cfw_strview_from_cstr(&headers[0].name, "Content-Type");
    cfw_strview_from_cstr(&headers[0].value, "text/html");
    cfw_strview_from_cstr(&headers[1].name, "Content-Length");
    cfw_strview_from_cstr(&headers[1].value, "5");
    cfw_strview_from_cstr(&headers[2].name, "Connection");
    cfw_strview_from_cstr(&headers[2].value, "close");
    CFW_TEST_ASSERT_EQ(cfw_http_response_head_format(
                           &version, CFW_HTTP_STATUS_OK, headers, 3, buffer,
                           sizeof(buffer), &written),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(memcmp(buffer,
                              "HTTP/1.1 200 OK\r\n"
                              "Content-Type: text/html\r\n"
                              "Content-Length: 5\r\n"
                              "Connection: close\r\n"
                              "\r\n",
                              written),
                       0);

    /* Buffer too small fails without partial writes trusted. */
    CFW_TEST_ASSERT_EQ(cfw_http_response_head_format(
                           &version, CFW_HTTP_STATUS_OK, headers, 3, buffer,
                           10, &written),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_http_header_line_format(&name, &value, buffer,
                                                    5, &written),
                       CFW_ERROR_INVALID_ARGUMENT);

    /* Invalid inputs rejected. */
    {
        cfw_strview_t bad_name;
        cfw_strview_t bad_value;
        cfw_http_version_t bad_version = {10, 1};

        cfw_strview_from_cstr(&bad_name, "Bad Name");
        cfw_strview_from_cstr(&bad_value, "x");
        CFW_TEST_ASSERT_EQ(cfw_http_header_line_format(
                               &bad_name, &bad_value, buffer,
                               sizeof(buffer), &written),
                           CFW_ERROR_INVALID_ARGUMENT);

        cfw_strview_from_cstr(&bad_name, "X-Bad");
        cfw_strview_from_cstr(&bad_value, "a\rb");
        CFW_TEST_ASSERT_EQ(cfw_http_header_line_format(
                               &bad_name, &bad_value, buffer,
                               sizeof(buffer), &written),
                           CFW_ERROR_INVALID_ARGUMENT);

        CFW_TEST_ASSERT_EQ(cfw_http_status_line_format(
                               &bad_version, CFW_HTTP_STATUS_OK, buffer,
                               sizeof(buffer), &written),
                           CFW_ERROR_INVALID_ARGUMENT);
        /* Exact-fit boundary: "HTTP/1.1 200 OK\r\n" is 17 bytes; the
         * buffer must hold the NUL too, so capacity 17 must fail and
         * 18 must succeed with written == 17. */
        CFW_TEST_ASSERT_EQ(cfw_http_status_line_format(
                               &version, CFW_HTTP_STATUS_OK, buffer, 17,
                               &written),
                           CFW_ERROR_INVALID_ARGUMENT);
        CFW_TEST_ASSERT_EQ(cfw_http_status_line_format(
                               &version, CFW_HTTP_STATUS_OK, buffer, 18,
                               &written),
                           CFW_OK);
        CFW_TEST_ASSERT_EQ(written, 17);
        CFW_TEST_ASSERT_EQ(cfw_http_status_line_format(
                               &version, (cfw_http_status_t)299, buffer,
                               sizeof(buffer), &written),
                           CFW_ERROR_INVALID_ARGUMENT);
        CFW_TEST_ASSERT_EQ(cfw_http_response_head_format(
                               &version, CFW_HTTP_STATUS_OK, NULL, 1, buffer,
                               sizeof(buffer), &written),
                           CFW_ERROR_INVALID_ARGUMENT);
    }

    /* Body-allowance rules. */
    CFW_TEST_ASSERT_EQ(cfw_http_response_has_body(CFW_HTTP_METHOD_GET,
                                                  CFW_HTTP_STATUS_OK), 1);
    CFW_TEST_ASSERT_EQ(cfw_http_response_has_body(CFW_HTTP_METHOD_HEAD,
                                                  CFW_HTTP_STATUS_OK), 0);
    CFW_TEST_ASSERT_EQ(cfw_http_response_has_body(CFW_HTTP_METHOD_GET,
                                                  CFW_HTTP_STATUS_NO_CONTENT),
                       0);
    CFW_TEST_ASSERT_EQ(cfw_http_response_has_body(CFW_HTTP_METHOD_GET,
                                                  CFW_HTTP_STATUS_NOT_MODIFIED),
                       0);
    CFW_TEST_ASSERT_EQ(cfw_http_response_has_body(CFW_HTTP_METHOD_GET,
                                                  CFW_HTTP_STATUS_CONTINUE),
                       0);
    return 0;
}

static int test_http_head_reader(void)
{
    static const char request[] =
        "POST /submit HTTP/1.1\r\n"
        "Host: example.com\r\n"
        "Content-Length: 4\r\n"
        "\r\n"
        "BODY";
    cfw_http_head_reader_t reader;
    cfw_strview_t head;
    cfw_span_t input;
    cfw_http_request_head_t parsed;
    size_t consumed;
    size_t i;

    /* Feed byte-by-byte; head completes exactly at the terminator and the
     * body bytes are reported unconsumed. */
    CFW_TEST_ASSERT_EQ(cfw_http_head_reader_init(&reader, 4096), CFW_OK);
    for (i = 0; i < sizeof(request) - 1; i++) {
        cfw_span_init(&input, request + i, 1);
        CFW_TEST_ASSERT_EQ(cfw_http_head_reader_feed(&reader, &input,
                                                      &consumed),
                           CFW_OK);
        if (!cfw_http_head_reader_is_complete(&reader)) {
            CFW_TEST_ASSERT_EQ(consumed, 1);
        } else {
            break;
        }
    }
    CFW_TEST_ASSERT_TRUE(cfw_http_head_reader_is_complete(&reader));
    /* The completing feed consumed only the last terminator byte. */
    CFW_TEST_ASSERT_EQ(consumed, 1);

    CFW_TEST_ASSERT_EQ(cfw_http_head_reader_head(&reader, &head), CFW_OK);
    CFW_TEST_ASSERT_EQ(head.size, sizeof(request) - 1 - 4);
    {
        cfw_strview_t view = cfw_test_view(request);
        view.size = head.size;
        CFW_TEST_ASSERT_EQ(cfw_http_request_head_parse(&view, &parsed),
                           CFW_OK);
        CFW_TEST_ASSERT_EQ(parsed.request_line.method, CFW_HTTP_METHOD_POST);
    }

    /* Feeding after completion consumes nothing. */
    cfw_span_init(&input, "XXXX", 4);
    CFW_TEST_ASSERT_EQ(cfw_http_head_reader_feed(&reader, &input, &consumed),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(consumed, 0);
    cfw_http_head_reader_free(&reader);

    /* One-shot feed with head + pipelined tail. */
    {
        static const char two[] =
            "GET /a HTTP/1.1\r\n\r\nGET /b HTTP/1.1\r\n\r\n";
        CFW_TEST_ASSERT_EQ(cfw_http_head_reader_init(&reader, 4096), CFW_OK);
        cfw_span_init(&input, two, sizeof(two) - 1);
        CFW_TEST_ASSERT_EQ(cfw_http_head_reader_feed(&reader, &input,
                                                      &consumed),
                           CFW_OK);
        CFW_TEST_ASSERT_TRUE(cfw_http_head_reader_is_complete(&reader));
        CFW_TEST_ASSERT_EQ(consumed, 19);
        CFW_TEST_ASSERT_EQ(memcmp(two + consumed, "GET /b", 6), 0);
        cfw_http_head_reader_free(&reader);
    }

    /* Oversized head is rejected. */
    {
        char big[300];
        memset(big, 'A', sizeof(big));
        memcpy(big + sizeof(big) - 4, "\r\n\r\n", 4);
        CFW_TEST_ASSERT_EQ(cfw_http_head_reader_init(&reader, 128), CFW_OK);
        cfw_span_init(&input, big, sizeof(big));
        /* First feed fills the buffer to the limit without a terminator. */
        CFW_TEST_ASSERT_EQ(cfw_http_head_reader_feed(&reader, &input,
                                                      &consumed),
                           CFW_OK);
        CFW_TEST_ASSERT_EQ(consumed, 128);
        /* Any further byte proves the head can never complete. */
        CFW_TEST_ASSERT_EQ(cfw_http_head_reader_feed(&reader, &input,
                                                      &consumed),
                           CFW_ERROR_INVALID_ARGUMENT);
        cfw_http_head_reader_free(&reader);
    }

    /* Exact-limit head is accepted. */
    {
        /* "GET / HTTP/1.1\r\n\r\n" is 18 bytes; pad a header to reach 64. */
        char exact[64];
        size_t base = strlen("GET / HTTP/1.1\r\nX: ");
        memcpy(exact, "GET / HTTP/1.1\r\nX: ", base);
        memset(exact + base, 'a', sizeof(exact) - base - 4);
        memcpy(exact + sizeof(exact) - 4, "\r\n\r\n", 4);
        CFW_TEST_ASSERT_EQ(cfw_http_head_reader_init(&reader, 64), CFW_OK);
        cfw_span_init(&input, exact, sizeof(exact));
        CFW_TEST_ASSERT_EQ(cfw_http_head_reader_feed(&reader, &input,
                                                      &consumed),
                           CFW_OK);
        CFW_TEST_ASSERT_TRUE(cfw_http_head_reader_is_complete(&reader));
        cfw_http_head_reader_free(&reader);
    }

    CFW_TEST_ASSERT_EQ(cfw_http_head_reader_init(NULL, 10),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_http_head_reader_init(&reader, 0),
                       CFW_ERROR_INVALID_ARGUMENT);
    return 0;
}

static int test_http_date_format(void)
{
    char out[40];

    CFW_TEST_ASSERT_EQ(cfw_http_date_format(0, out, sizeof(out)), CFW_OK);
    CFW_TEST_ASSERT_STR_EQ(out, "Thu, 01 Jan 1970 00:00:00 GMT");

    CFW_TEST_ASSERT_EQ(cfw_http_date_format(784111777, out, sizeof(out)),
                       CFW_OK);
    CFW_TEST_ASSERT_STR_EQ(out, "Sun, 06 Nov 1994 08:49:37 GMT");

    /* 2000-02-29 12:34:56 UTC (leap day). */
    CFW_TEST_ASSERT_EQ(cfw_http_date_format(951827696, out, sizeof(out)),
                       CFW_OK);
    CFW_TEST_ASSERT_STR_EQ(out, "Tue, 29 Feb 2000 12:34:56 GMT");

    /* Upper boundary: 9999-12-31 23:59:59 UTC is the last formattable
     * instant; one second later is rejected below. */
    CFW_TEST_ASSERT_EQ(cfw_http_date_format(253402300799LL, out,
                                            sizeof(out)),
                       CFW_OK);
    CFW_TEST_ASSERT_STR_EQ(out, "Fri, 31 Dec 9999 23:59:59 GMT");

    CFW_TEST_ASSERT_EQ(cfw_http_date_format(-1, out, sizeof(out)),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_http_date_format(253402300800LL, out,
                                            sizeof(out)),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_http_date_format(0, out, 29),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_http_date_format(0, NULL, 30),
                       CFW_ERROR_INVALID_ARGUMENT);
    return 0;
}

static int test_http_date_parse(void)
{
    cfw_strview_t view;
    int64_t out = 0;

    /* IMF-fixdate and asctime share the same instant. */
    view = cfw_test_view("Sun, 06 Nov 1994 08:49:37 GMT");
    CFW_TEST_ASSERT_EQ(cfw_http_date_parse_at(&view, 0, &out), CFW_OK);
    CFW_TEST_ASSERT_EQ(out, 784111777);

    view = cfw_test_view("Sun Nov  6 08:49:37 1994");
    CFW_TEST_ASSERT_EQ(cfw_http_date_parse_at(&view, 0, &out), CFW_OK);
    CFW_TEST_ASSERT_EQ(out, 784111777);

    view = cfw_test_view("Tue, 29 Feb 2000 12:34:56 GMT");
    CFW_TEST_ASSERT_EQ(cfw_http_date_parse_at(&view, 0, &out), CFW_OK);
    CFW_TEST_ASSERT_EQ(out, 951827696);
    view = cfw_test_view("Sun, 29 Feb 1900 12:34:56 GMT");
    CFW_TEST_ASSERT_EQ(cfw_http_date_parse_at(&view, 0, &out),
                       CFW_ERROR_INVALID_ARGUMENT);

    /* RFC 850 resolves a two-digit year against the reference time:
     * with now in 1994, "94" is 1994; with now in 2000, "70" is more
     * than 50 years in the future as 2070 and slides back to 1970. */
    view = cfw_test_view("Sunday, 06-Nov-94 08:49:37 GMT");
    CFW_TEST_ASSERT_EQ(cfw_http_date_parse_at(&view, 784111777, &out),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(out, 784111777);

    view = cfw_test_view("Friday, 06-Nov-70 08:49:37 GMT");
    CFW_TEST_ASSERT_EQ(cfw_http_date_parse_at(&view, 946684800, &out),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(out, 26729377);

    /* RFC 850 boundary: a two-digit year exactly 50 years after `now`
     * is not "more than 50 years in the future", so it stays in the
     * current century even when the month/day/time is not later. */
    view = cfw_test_view("Saturday, 01-Jan-50 00:00:00 GMT");
    CFW_TEST_ASSERT_EQ(cfw_http_date_parse_at(&view, 946684800, &out),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(out, 2524608000);

    /* The wall-clock wrapper accepts absolute formats without needing
     * the RFC 850 reference time. */
    view = cfw_test_view("Sun, 06 Nov 1994 08:49:37 GMT");
    CFW_TEST_ASSERT_EQ(cfw_http_date_parse(&view, &out), CFW_OK);
    CFW_TEST_ASSERT_EQ(out, 784111777);

    /* Corrupting any single IMF-fixdate separator must fail: the
     * format check is a conjunction over every fixed position. */
    {
        static const char base[] = "Sun, 06 Nov 1994 08:49:37 GMT";
        static const size_t seps[] = {3, 4, 7, 10, 16, 19, 22, 25};
        char corrupt[sizeof(base)];
        size_t i;
        for (i = 0; i < sizeof(seps) / sizeof(seps[0]); i++) {
            memcpy(corrupt, base, sizeof(base));
            corrupt[seps[i]] = 'X';
            view = cfw_test_view(corrupt);
            CFW_TEST_ASSERT_EQ(cfw_http_date_parse_at(&view, 0, &out),
                               CFW_ERROR_INVALID_ARGUMENT);
        }
    }

    /* Rejections: malformed fields, impossible dates, trailing data,
     * and invalid arguments. */
    view = cfw_test_view("Sun, 30 Feb 1994 08:49:37 GMT");
    CFW_TEST_ASSERT_EQ(cfw_http_date_parse_at(&view, 0, &out),
                       CFW_ERROR_INVALID_ARGUMENT);
    view = cfw_test_view("Sun, 06 Nov 1994 24:49:37 GMT");
    CFW_TEST_ASSERT_EQ(cfw_http_date_parse_at(&view, 0, &out),
                       CFW_ERROR_INVALID_ARGUMENT);
    view = cfw_test_view("Sun, 06 Nov 1994 08:49:37 GMT ");
    CFW_TEST_ASSERT_EQ(cfw_http_date_parse_at(&view, 0, &out),
                       CFW_ERROR_INVALID_ARGUMENT);
    view = cfw_test_view("sun, 06 Nov 1994 08:49:37 GMT");
    CFW_TEST_ASSERT_EQ(cfw_http_date_parse_at(&view, 0, &out),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_http_date_parse_at(NULL, 0, &out),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_http_date_parse_at(&view, -1, &out),
                       CFW_ERROR_INVALID_ARGUMENT);
    view = cfw_test_view("not a date");
    CFW_TEST_ASSERT_EQ(cfw_http_date_parse_at(&view, 0, &out),
                       CFW_ERROR_INVALID_ARGUMENT);
    return 0;
}

static int test_http_response_head_parse(void)
{
    cfw_http_response_head_t head;
    cfw_strview_t view;
    cfw_strview_t hname;
    cfw_strview_t hvalue;
    size_t cursor;
    cfw_http_header_t header;
    int done;

    view = cfw_test_view("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n"
                         "X-Test: v\r\n\r\n");
    CFW_TEST_ASSERT_EQ(cfw_http_response_head_parse(&view, &head), CFW_OK);
    CFW_TEST_ASSERT_EQ(head.version.major, 1);
    CFW_TEST_ASSERT_EQ(head.version.minor, 1);
    CFW_TEST_ASSERT_EQ((int)head.status_code, 200);
    CFW_TEST_ASSERT(head.reason.size == 2 &&
                    memcmp(head.reason.data, "OK", 2) == 0);

    /* Iterate the header block. */
    cursor = 0;
    CFW_TEST_ASSERT_EQ(cfw_http_headers_next(&head.headers, &cursor,
                                             &header, &done),
                       CFW_OK);
    CFW_TEST_ASSERT_FALSE(done);
    cfw_strview_from_cstr(&hname, "content-length");
    cfw_strview_from_cstr(&hvalue, "5");
    CFW_TEST_ASSERT_EQ(cfw_strview_equal_nocase(&header.name, &hname,
                                                 &done),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(done, 1);
    CFW_TEST_ASSERT_EQ(cfw_strview_equal(&header.value, &hvalue, &done),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(done, 1);

    /* Empty reason phrase and unknown status codes are valid. */
    view = cfw_test_view("HTTP/1.0 599 \r\n\r\n");
    CFW_TEST_ASSERT_EQ(cfw_http_response_head_parse(&view, &head), CFW_OK);
    CFW_TEST_ASSERT_EQ((int)head.status_code, 599);
    CFW_TEST_ASSERT_EQ(head.reason.size, 0);

    view = cfw_test_view("HTTP/1.1 204\r\n\r\n");
    CFW_TEST_ASSERT_EQ(cfw_http_response_head_parse(&view, &head), CFW_OK);
    CFW_TEST_ASSERT_EQ((int)head.status_code, 204);

    /* Malformed status lines. */
    {
        static const char *invalid[] = {
            "HTTP/1.1 20 OK\r\n\r\n",          /* 2-digit code */
            "HTTP/1.1 2000 OK\r\n\r\n",        /* 4-digit code */
            "HTTP/1.1 20x OK\r\n\r\n",
            "HTTP/1.1 200 OK\n\r\n",           /* bare LF in line scan */
            "HTTP/1.1 200 OK\rX\r\n\r\n",
            "HTTP/1.1 200 O\x01K\r\n\r\n",     /* CTL in reason */
            "HTTP/1.1 200 OK\r\nBad Header\r\n\r\n",
            "HTTP/1.1 200 OK\r\n",             /* no header terminator */
            "garbage\r\n\r\n",
        };
        size_t i;
        for (i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
            view = cfw_test_view(invalid[i]);
            CFW_TEST_ASSERT_EQ(cfw_http_response_head_parse(&view, &head),
                               CFW_ERROR_INVALID_ARGUMENT);
        }
    }
    CFW_TEST_ASSERT_EQ(cfw_http_response_head_parse(NULL, &head),
                       CFW_ERROR_INVALID_ARGUMENT);
    return 0;
}

static int test_http_response_framing(void)
{
    static const struct {
        const char *head;
        cfw_http_method_t method;
        cfw_http_body_framing_t framing;
        uint64_t length;
    } valid[] = {
        {"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n",
         CFW_HTTP_METHOD_GET, CFW_HTTP_BODY_CONTENT_LENGTH, 5},
        {"HTTP/1.1 200 OK\r\n\r\n",
         CFW_HTTP_METHOD_GET, CFW_HTTP_BODY_UNTIL_CLOSE, 0},
        {"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
         CFW_HTTP_METHOD_GET, CFW_HTTP_BODY_CHUNKED, 0},
        /* TE overrides CL per RFC 9112. */
        {"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n"
         "Transfer-Encoding: chunked\r\n\r\n",
         CFW_HTTP_METHOD_GET, CFW_HTTP_BODY_CHUNKED, 0},
        /* No-body statuses ignore declared lengths. */
        {"HTTP/1.1 204 No Content\r\nContent-Length: 9\r\n\r\n",
         CFW_HTTP_METHOD_GET, CFW_HTTP_BODY_NONE, 0},
        {"HTTP/1.1 304 Not Modified\r\n\r\n",
         CFW_HTTP_METHOD_GET, CFW_HTTP_BODY_NONE, 0},
        {"HTTP/1.1 100 Continue\r\n\r\n",
         CFW_HTTP_METHOD_GET, CFW_HTTP_BODY_NONE, 0},
        /* HEAD never carries a body even with Content-Length. */
        {"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n",
         CFW_HTTP_METHOD_HEAD, CFW_HTTP_BODY_NONE, 0},
        {"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n",
         CFW_HTTP_METHOD_GET, CFW_HTTP_BODY_CONTENT_LENGTH, 5},
    };
    static const char *invalid[] = {
        "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: abc\r\n\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n",
        ("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n"
         "Transfer-Encoding: chunked\r\n\r\n"),
    };
    cfw_http_response_head_t head;
    cfw_http_message_framing_t framing;
    size_t i;

    for (i = 0; i < sizeof(valid) / sizeof(valid[0]); i++) {
        cfw_strview_t view = cfw_test_view(valid[i].head);
        CFW_TEST_ASSERT_EQ(cfw_http_response_head_parse(&view, &head),
                           CFW_OK);
        CFW_TEST_ASSERT_EQ(cfw_http_response_framing(&head,
                                                      valid[i].method,
                                                      &framing),
                           CFW_OK);
        CFW_TEST_ASSERT_EQ((int)framing.framing, (int)valid[i].framing);
        CFW_TEST_ASSERT_EQ(framing.content_length, valid[i].length);
    }
    for (i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        cfw_strview_t view = cfw_test_view(invalid[i]);
        CFW_TEST_ASSERT_EQ(cfw_http_response_head_parse(&view, &head),
                           CFW_OK);
        CFW_TEST_ASSERT_EQ(cfw_http_response_framing(&head,
                                                      CFW_HTTP_METHOD_GET,
                                                      &framing),
                           CFW_ERROR_INVALID_ARGUMENT);
    }
    CFW_TEST_ASSERT_EQ(cfw_http_response_framing(NULL,
                                               CFW_HTTP_METHOD_GET,
                                               &framing),
                       CFW_ERROR_INVALID_ARGUMENT);
    return 0;
}

static int test_http_request_head_format(void)
{
    char buffer[512];
    size_t written = 0;
    cfw_http_header_t headers[3];
    cfw_http_version_t version;
    cfw_strview_t target;
    cfw_strview_t hn, hv;

    version.major = 1;
    version.minor = 1;
    target = cfw_test_view("/path?q=1");
    cfw_strview_from_cstr(&hn, "X-Test");
    cfw_strview_from_cstr(&hv, "yes");
    headers[0].name = hn;
    headers[0].value = hv;
    cfw_strview_from_cstr(&hn, "Accept");
    cfw_strview_from_cstr(&hv, "*/*");
    headers[1].name = hn;
    headers[1].value = hv;
    headers[2].name = hn;
    headers[2].value = hv;

    CFW_TEST_ASSERT_EQ(cfw_http_request_head_format(
                           CFW_HTTP_METHOD_POST, &target, &version,
                           headers, 3, buffer, sizeof(buffer), &written),
                       CFW_OK);
    {
        static const char expected[] =
            "POST /path?q=1 HTTP/1.1\r\n"
            "X-Test: yes\r\n"
            "Accept: */*\r\n"
            "Accept: */*\r\n"
            "\r\n";
        CFW_TEST_ASSERT_EQ(written, sizeof(expected) - 1);
        CFW_TEST_ASSERT(memcmp(buffer, expected, written) == 0);
    }

    /* Round-trip: the formatted head parses back identically. */
    {
        cfw_http_request_head_t parsed;
        cfw_strview_t head_view;
        cfw_strview_init(&head_view, buffer, written);
        CFW_TEST_ASSERT_EQ(cfw_http_request_head_parse(&head_view,
                                                      &parsed),
                           CFW_OK);
        CFW_TEST_ASSERT_EQ(parsed.request_line.method,
                           CFW_HTTP_METHOD_POST);
    }

    /* Rejections: unknown method, bad target, bad header, small buffer. */
    CFW_TEST_ASSERT_EQ(cfw_http_request_head_format(
                           CFW_HTTP_METHOD_UNKNOWN, &target, &version,
                           NULL, 0, buffer, sizeof(buffer), &written),
                       CFW_ERROR_INVALID_ARGUMENT);
    target = cfw_test_view("/bad target");
    CFW_TEST_ASSERT_EQ(cfw_http_request_head_format(
                           CFW_HTTP_METHOD_GET, &target, &version,
                           NULL, 0, buffer, sizeof(buffer), &written),
                       CFW_ERROR_INVALID_ARGUMENT);
    target = cfw_test_view("/ok");
    cfw_strview_from_cstr(&hn, "Bad Name");
    headers[0].name = hn;
    headers[0].value = hv;
    CFW_TEST_ASSERT_EQ(cfw_http_request_head_format(
                           CFW_HTTP_METHOD_GET, &target, &version,
                           headers, 1, buffer, sizeof(buffer), &written),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_http_request_head_format(
                           CFW_HTTP_METHOD_GET, &target, &version,
                           NULL, 0, buffer, 4, &written),
                       CFW_ERROR_INVALID_ARGUMENT);
    return 0;
}

static int test_http_content_range_parse(void)
{
    cfw_content_range_t cr;
    cfw_strview_t v;

    /* Range form with explicit complete length. */
    v = cfw_test_view("bytes 0-99/200");
    CFW_TEST_ASSERT_EQ(cfw_http_content_range_parse(&v, &cr), CFW_OK);
    CFW_TEST_ASSERT_EQ(cr.start, 0);
    CFW_TEST_ASSERT_EQ(cr.end, 99);
    CFW_TEST_ASSERT_EQ(cr.complete, 200);
    CFW_TEST_ASSERT_EQ(cr.has_complete, 1);
    CFW_TEST_ASSERT_EQ(cr.unsatisfied, 0);

    /* Unknown total ("*") and case-insensitive unit. */
    v = cfw_test_view("BYTES 5-7/*");
    CFW_TEST_ASSERT_EQ(cfw_http_content_range_parse(&v, &cr), CFW_OK);
    CFW_TEST_ASSERT_EQ(cr.start, 5);
    CFW_TEST_ASSERT_EQ(cr.end, 7);
    CFW_TEST_ASSERT_EQ(cr.has_complete, 0);
    CFW_TEST_ASSERT_EQ(cr.unsatisfied, 0);

    /* Unsatisfied (asterisk) form. */
    v = cfw_test_view("bytes */1234");
    CFW_TEST_ASSERT_EQ(cfw_http_content_range_parse(&v, &cr), CFW_OK);
    CFW_TEST_ASSERT_EQ(cr.unsatisfied, 1);
    CFW_TEST_ASSERT_EQ(cr.complete, 1234);
    CFW_TEST_ASSERT_EQ(cr.has_complete, 1);

    /* OWS tolerance: leading/trailing and around punctuation. */
    v = cfw_test_view("  bytes 10 - 20 / 30  ");
    CFW_TEST_ASSERT_EQ(cfw_http_content_range_parse(&v, &cr), CFW_OK);
    CFW_TEST_ASSERT_EQ(cr.start, 10);
    CFW_TEST_ASSERT_EQ(cr.end, 20);
    CFW_TEST_ASSERT_EQ(cr.complete, 30);

    /* UINT64_MAX boundary values parse. */
    v = cfw_test_view("bytes 0-18446744073709551615/18446744073709551615");
    CFW_TEST_ASSERT_EQ(cfw_http_content_range_parse(&v, &cr), CFW_OK);
    CFW_TEST_ASSERT_EQ(cr.end, UINT64_MAX);
    CFW_TEST_ASSERT_EQ(cr.complete, UINT64_MAX);

    /* Malformed inputs all fail closed. */
    {
        static const char *bad[] = {
            "", "bytes", "bytes ", "bytes 0-1", "bytes 0-1/",
            "bytes 0-1/x", "bytes 0-1/2x", "bytes -1/2",
            "bytes 1-0/2", "bytes 0/2", "items 0-1/2",
            "bytes0-1/2", "bytes 0 - /2", "bytes */*",
            "bytes 0-1/02", "bytes 007-9/10", "bytes 0-1/99999999999999999999",
            "bytes 0-1/2 trailing",
        };
        size_t i;
        for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
            v = cfw_test_view(bad[i]);
            CFW_TEST_ASSERT_EQ(cfw_http_content_range_parse(&v, &cr),
                               CFW_ERROR_INVALID_ARGUMENT);
        }
    }

    /* Edge accepts: single zero; the asterisk form with complete=0 is
     * syntactically valid (semantic rejection is the app's job). */
    v = cfw_test_view("bytes 0-0/1");
    CFW_TEST_ASSERT_EQ(cfw_http_content_range_parse(&v, &cr), CFW_OK);
    CFW_TEST_ASSERT_EQ(cr.start, 0);
    CFW_TEST_ASSERT_EQ(cr.end, 0);

    CFW_TEST_ASSERT_EQ(cfw_http_content_range_parse(NULL, &cr),
                       CFW_ERROR_INVALID_ARGUMENT);
    v = cfw_test_view("bytes 0-1/2");
    CFW_TEST_ASSERT_EQ(cfw_http_content_range_parse(&v, NULL),
                       CFW_ERROR_INVALID_ARGUMENT);
    return 0;
}

const cfw_test_case cfw_test_http_cases[] = {
    {"http_method_names_and_parse", test_http_method_names_and_parse},
    {"http_method_status_exhaustive",
     test_http_method_status_exhaustive},
    {"http_version_parse_and_format", test_http_version_parse_and_format},
    {"http_status_reason_and_parse", test_http_status_reason_and_parse},
    {"http_headers_next_basic", test_http_headers_next_basic},
    {"http_headers_next_empty_block", test_http_headers_next_empty_block},
    {"http_headers_next_rejects_malformed",
     test_http_headers_next_rejects_malformed},
    {"http_headers_next_invalid_args", test_http_headers_next_invalid_args},
    {"http_request_line_parse", test_http_request_line_parse},
    {"http_request_head_parse", test_http_request_head_parse},
    {"http_request_framing", test_http_request_framing},
    {"http_chunked_decode", test_http_chunked_decode},
    {"http_response_serialize", test_http_response_serialize},
    {"http_head_reader", test_http_head_reader},
    {"http_date_format", test_http_date_format},
    {"http_date_parse", test_http_date_parse},
    {"http_response_head_parse", test_http_response_head_parse},
    {"http_response_framing", test_http_response_framing},
    {"http_request_head_format", test_http_request_head_format},
    {"http_content_range_parse", test_http_content_range_parse},
    {NULL, NULL},
};
