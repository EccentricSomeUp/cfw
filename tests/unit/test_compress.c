/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#include "test_harness.h"

#include <cfw/cfw_config.h>

#include "private/compress.h"

#if CFW_HAVE_ZLIB
    #include <zlib.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if CFW_HAVE_ZLIB

/* Builds a minimal request head: GET / HTTP/1.1 plus the given raw
 * header block (must include its terminating empty line). */
static void make_head(cfw_http_request_head_t *head, const char *headers,
                      cfw_http_method_t method)
{
    memset(head, 0, sizeof(*head));
    head->request_line.method = method;
    head->request_line.version.major = 1;
    head->request_line.version.minor = 1;
    cfw_strview_init(&head->request_line.target, "/", 1);
    cfw_strview_init(&head->headers, headers, strlen(headers));
}

static void make_res(cfw_response_t *res, cfw_http_header_t *headers,
                     size_t cap, const char *body, size_t body_len)
{
    memset(res, 0, sizeof(*res));
    res->status = CFW_HTTP_STATUS_OK;
    res->headers = headers;
    res->header_capacity = cap;
    res->body.data = (uint8_t *)body;
    res->body.size = body_len;
    cfw_file_init(&res->file_body.file);
}

static int header_has(const cfw_response_t *res, const char *name,
                      const char *value)
{
    size_t i;
    for (i = 0; i < res->header_count; i++) {
        int eq = 0;
        cfw_strview_t n, v;
        cfw_strview_from_cstr(&n, name);
        cfw_strview_from_cstr(&v, value);
        if (cfw_strview_equal_nocase(&res->headers[i].name, &n, &eq) ==
                CFW_OK &&
            eq &&
            cfw_strview_equal(&res->headers[i].value, &v, &eq) == CFW_OK &&
            eq) {
            return 1;
        }
    }
    return 0;
}

static char big_body[4096];

static cfw_status_t test_stream_fn(void *user, cfw_span_t *out,
                                   int *eof)
{
    (void)user;
    (void)out;
    (void)eof;
    return CFW_ERROR_INTERNAL;
}

static void fill_body(void)
{
    size_t i;
    for (i = 0; i < sizeof(big_body); i++) {
        big_body[i] = (char)('a' + (i % 26));
    }
}

/* inflate() round-trip check on the compressed body. */
static int gunzip_ok(const unsigned char *src, size_t srclen,
                     const char *expect, size_t expect_len)
{
    unsigned char out[8192];
    z_stream strm;
    int zst;
    int ok = 0;

    memset(&strm, 0, sizeof(strm));
    zst = inflateInit2(&strm, 15 + 16);
    if (zst != Z_OK) {
        return 0;
    }
    strm.next_in = (Bytef *)src;
    strm.avail_in = (uInt)srclen;
    strm.next_out = out;
    strm.avail_out = (uInt)sizeof(out);
    zst = inflate(&strm, Z_FINISH);
    if (zst == Z_STREAM_END && strm.total_out == expect_len &&
        memcmp(out, expect, expect_len) == 0) {
        ok = 1;
    }
    inflateEnd(&strm);
    return ok;
}

static int test_accepts_gzip_variants(void)
{
    static const struct {
        const char *ae;
        int want;
    } cases[] = {
        {"gzip", 1},
        {"GZip", 1},
        {"br, gzip", 1},
        {"gzip;q=0.8, deflate", 1},
        {"deflate", 0},
        {"identity", 0},
        {"gzip;q=0", 0},
        {"gzip; q=0.000", 0},
        {"gzip;q=0, *;q=1", 0},
        {"*;q=0.5", 1},
        {"*", 1},
        {"*;q=0", 0},
        {"br;q=1, *;q=0", 0},
    };
    size_t i;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        char block[256];
        cfw_http_request_head_t head;
        snprintf(block, sizeof(block),
                 "accept-encoding: %s\r\n\r\n", cases[i].ae);
        make_head(&head, block, CFW_HTTP_METHOD_GET);
        CFW_TEST_ASSERT_EQ(cfw_compress_accepts_gzip(&head),
                           cases[i].want);
    }
    return 0;
}

static int test_accepts_gzip_absent_and_malformed(void)
{
    cfw_http_request_head_t head;

    /* No Accept-Encoding at all. */
    make_head(&head, "host: example.com\r\n\r\n", CFW_HTTP_METHOD_GET);
    CFW_TEST_ASSERT_EQ(cfw_compress_accepts_gzip(&head), 0);

    /* Empty value. */
    make_head(&head, "accept-encoding:\r\n\r\n", CFW_HTTP_METHOD_GET);
    CFW_TEST_ASSERT_EQ(cfw_compress_accepts_gzip(&head), 0);

    /* Case-insensitive field name. */
    make_head(&head, "Accept-Encoding: gzip\r\n\r\n",
              CFW_HTTP_METHOD_GET);
    CFW_TEST_ASSERT_EQ(cfw_compress_accepts_gzip(&head), 1);

    /* Multiple fields combine. */
    make_head(&head,
              "accept-encoding: deflate\r\n"
              "accept-encoding: gzip\r\n\r\n",
              CFW_HTTP_METHOD_GET);
    CFW_TEST_ASSERT_EQ(cfw_compress_accepts_gzip(&head), 1);
    return 0;
}

static int test_compress_roundtrip(void)
{
    cfw_http_header_t headers[8];
    cfw_response_t res;
    cfw_buffer_t scratch;
    cfw_http_request_head_t head;
    char block[128];

    fill_body();
    snprintf(block, sizeof(block), "accept-encoding: gzip\r\n\r\n");
    make_head(&head, block, CFW_HTTP_METHOD_GET);
    make_res(&res, headers, 8, big_body, sizeof(big_body));
    CFW_TEST_ASSERT_EQ(cfw_buffer_init(&scratch), CFW_OK);

    cfw_compress_response(&head, &res, &scratch, 0);

    CFW_TEST_ASSERT_EQ(res.body.size, scratch.size);
    CFW_TEST_ASSERT(res.body.size < sizeof(big_body));
    CFW_TEST_ASSERT_EQ((unsigned char)res.body.data[0], 0x1f);
    CFW_TEST_ASSERT_EQ((unsigned char)res.body.data[1], 0x8b);
    CFW_TEST_ASSERT(header_has(&res, "Content-Encoding", "gzip"));
    CFW_TEST_ASSERT(header_has(&res, "Vary", "Accept-Encoding"));
    CFW_TEST_ASSERT(gunzip_ok((const unsigned char *)res.body.data,
                              res.body.size, big_body,
                              sizeof(big_body)));
    CFW_TEST_ASSERT(res.body.data != (const uint8_t *)big_body);
    cfw_buffer_free(&scratch);
    return 0;
}

static int test_below_threshold_stays_identity(void)
{
    cfw_http_header_t headers[8];
    cfw_response_t res;
    cfw_buffer_t scratch;
    cfw_http_request_head_t head;
    static const char small_buf[] = "tiny";
    char block[128];

    snprintf(block, sizeof(block), "accept-encoding: gzip\r\n\r\n");
    make_head(&head, block, CFW_HTTP_METHOD_GET);
    make_res(&res, headers, 8, small_buf, sizeof(small_buf) - 1);
    CFW_TEST_ASSERT_EQ(cfw_buffer_init(&scratch), CFW_OK);

    cfw_compress_response(&head, &res, &scratch, 0);

    CFW_TEST_ASSERT_EQ(res.body.size, sizeof(small_buf) - 1);
    CFW_TEST_ASSERT(res.body.data == (const uint8_t *)small_buf);
    CFW_TEST_ASSERT(!header_has(&res, "Content-Encoding", "gzip"));
    /* Vary is still emitted: compression was possible. */
    CFW_TEST_ASSERT(header_has(&res, "Vary", "Accept-Encoding"));
    cfw_buffer_free(&scratch);
    return 0;
}

static int test_no_accept_encoding_untouched(void)
{
    cfw_http_header_t headers[8];
    cfw_response_t res;
    cfw_buffer_t scratch;
    cfw_http_request_head_t head;

    fill_body();
    make_head(&head, "host: example.com\r\n\r\n", CFW_HTTP_METHOD_GET);
    make_res(&res, headers, 8, big_body, sizeof(big_body));
    CFW_TEST_ASSERT_EQ(cfw_buffer_init(&scratch), CFW_OK);

    cfw_compress_response(&head, &res, &scratch, 0);

    CFW_TEST_ASSERT_EQ(res.body.size, sizeof(big_body));
    CFW_TEST_ASSERT(res.body.data == (const uint8_t *)big_body);
    CFW_TEST_ASSERT_EQ(res.header_count, 0);
    cfw_buffer_free(&scratch);
    return 0;
}

static int test_existing_content_encoding_skipped(void)
{
    cfw_http_header_t headers[8];
    cfw_response_t res;
    cfw_buffer_t scratch;
    cfw_http_request_head_t head;
    char block[128];
    cfw_strview_t hn, hv;

    fill_body();
    snprintf(block, sizeof(block), "accept-encoding: gzip\r\n\r\n");
    make_head(&head, block, CFW_HTTP_METHOD_GET);
    make_res(&res, headers, 8, big_body, sizeof(big_body));
    cfw_strview_from_cstr(&hn, "Content-Encoding");
    cfw_strview_from_cstr(&hv, "br");
    CFW_TEST_ASSERT_EQ(cfw_response_header_add(&res, &hn, &hv), CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_buffer_init(&scratch), CFW_OK);

    cfw_compress_response(&head, &res, &scratch, 0);

    CFW_TEST_ASSERT_EQ(res.body.size, sizeof(big_body));
    CFW_TEST_ASSERT(res.body.data == (const uint8_t *)big_body);
    CFW_TEST_ASSERT_EQ(res.header_count, 1);
    cfw_buffer_free(&scratch);
    return 0;
}

static int test_stream_body_skipped(void)
{
    cfw_http_header_t headers[8];
    cfw_response_t res;
    cfw_buffer_t scratch;
    cfw_http_request_head_t head;
    char block[128];

    fill_body();
    snprintf(block, sizeof(block), "accept-encoding: gzip\r\n\r\n");
    make_head(&head, block, CFW_HTTP_METHOD_GET);
    make_res(&res, headers, 8, big_body, sizeof(big_body));
    res.stream = test_stream_fn; /* non-NULL: streaming excluded */
    CFW_TEST_ASSERT_EQ(cfw_buffer_init(&scratch), CFW_OK);

    cfw_compress_response(&head, &res, &scratch, 0);

    CFW_TEST_ASSERT_EQ(res.body.size, sizeof(big_body));
    CFW_TEST_ASSERT(res.body.data == (const uint8_t *)big_body);
    CFW_TEST_ASSERT_EQ(res.header_count, 0);
    cfw_buffer_free(&scratch);
    return 0;
}

static int test_no_body_status_skipped(void)
{
    cfw_http_header_t headers[8];
    cfw_response_t res;
    cfw_buffer_t scratch;
    cfw_http_request_head_t head;
    char block[128];

    fill_body();
    snprintf(block, sizeof(block), "accept-encoding: gzip\r\n\r\n");
    make_head(&head, block, CFW_HTTP_METHOD_GET);
    make_res(&res, headers, 8, big_body, sizeof(big_body));
    res.status = CFW_HTTP_STATUS_NO_CONTENT;
    CFW_TEST_ASSERT_EQ(cfw_buffer_init(&scratch), CFW_OK);

    cfw_compress_response(&head, &res, &scratch, 0);

    CFW_TEST_ASSERT_EQ(res.body.size, sizeof(big_body));
    CFW_TEST_ASSERT_EQ(res.header_count, 0);
    cfw_buffer_free(&scratch);
    return 0;
}

static int test_head_request_compresses_for_length(void)
{
    cfw_http_header_t headers[8];
    cfw_response_t res;
    cfw_buffer_t scratch;
    cfw_http_request_head_t head;
    char block[128];

    fill_body();
    snprintf(block, sizeof(block), "accept-encoding: gzip\r\n\r\n");
    make_head(&head, block, CFW_HTTP_METHOD_HEAD);
    make_res(&res, headers, 8, big_body, sizeof(big_body));
    CFW_TEST_ASSERT_EQ(cfw_buffer_init(&scratch), CFW_OK);

    cfw_compress_response(&head, &res, &scratch, 0);

    /* HEAD mirrors GET: the body is compressed so the emitted
     * Content-Length matches what a GET would produce. */
    CFW_TEST_ASSERT(header_has(&res, "Content-Encoding", "gzip"));
    CFW_TEST_ASSERT(res.body.size < sizeof(big_body));
    cfw_buffer_free(&scratch);
    return 0;
}

static int test_header_capacity_exhausted(void)
{
    cfw_http_header_t headers[2];
    cfw_response_t res;
    cfw_buffer_t scratch;
    cfw_http_request_head_t head;
    char block[128];
    cfw_strview_t hn, hv;

    fill_body();
    snprintf(block, sizeof(block), "accept-encoding: gzip\r\n\r\n");
    make_head(&head, block, CFW_HTTP_METHOD_GET);
    make_res(&res, headers, 2, big_body, sizeof(big_body));
    /* Pre-fill both slots: no room for Vary + Content-Encoding. */
    cfw_strview_from_cstr(&hn, "X-One");
    cfw_strview_from_cstr(&hv, "1");
    CFW_TEST_ASSERT_EQ(cfw_response_header_add(&res, &hn, &hv), CFW_OK);
    cfw_strview_from_cstr(&hn, "X-Two");
    cfw_strview_from_cstr(&hv, "2");
    CFW_TEST_ASSERT_EQ(cfw_response_header_add(&res, &hn, &hv), CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_buffer_init(&scratch), CFW_OK);

    cfw_compress_response(&head, &res, &scratch, 0);

    CFW_TEST_ASSERT_EQ(res.body.size, sizeof(big_body));
    CFW_TEST_ASSERT_EQ(res.header_count, 2);
    cfw_buffer_free(&scratch);
    return 0;
}

static int test_custom_min_size(void)
{
    cfw_http_header_t headers[8];
    cfw_response_t res;
    cfw_buffer_t scratch;
    cfw_http_request_head_t head;
    char block[128];
    static char body[2048];

    memset(body, 'x', sizeof(body));
    snprintf(block, sizeof(block), "accept-encoding: gzip\r\n\r\n");
    make_head(&head, block, CFW_HTTP_METHOD_GET);
    make_res(&res, headers, 8, body, sizeof(body));
    CFW_TEST_ASSERT_EQ(cfw_buffer_init(&scratch), CFW_OK);

    /* Threshold above the body: identity + Vary only. */
    cfw_compress_response(&head, &res, &scratch, sizeof(body) + 1);
    CFW_TEST_ASSERT_EQ(res.body.size, sizeof(body));
    CFW_TEST_ASSERT(!header_has(&res, "Content-Encoding", "gzip"));

    /* Threshold below the body: compressed. */
    cfw_compress_response(&head, &res, &scratch, 64);
    CFW_TEST_ASSERT(header_has(&res, "Content-Encoding", "gzip"));
    CFW_TEST_ASSERT(res.body.size < sizeof(body));
    cfw_buffer_free(&scratch);
    return 0;
}

static int test_vary_not_duplicated(void)
{
    cfw_http_header_t headers[8];
    cfw_response_t res;
    cfw_buffer_t scratch;
    cfw_http_request_head_t head;
    char block[128];
    cfw_strview_t hn, hv;

    fill_body();
    snprintf(block, sizeof(block), "accept-encoding: gzip\r\n\r\n");
    make_head(&head, block, CFW_HTTP_METHOD_GET);
    make_res(&res, headers, 8, big_body, sizeof(big_body));
    cfw_strview_from_cstr(&hn, "Vary");
    cfw_strview_from_cstr(&hv, "Accept-Encoding, Origin");
    CFW_TEST_ASSERT_EQ(cfw_response_header_add(&res, &hn, &hv), CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_buffer_init(&scratch), CFW_OK);

    cfw_compress_response(&head, &res, &scratch, 0);

    CFW_TEST_ASSERT(header_has(&res, "Content-Encoding", "gzip"));
    /* Exactly one Vary header, unchanged. */
    CFW_TEST_ASSERT_EQ(res.header_count, 2);
    cfw_buffer_free(&scratch);
    return 0;
}

#endif /* CFW_HAVE_ZLIB */

const cfw_test_case cfw_test_compress_cases[] = {
#if CFW_HAVE_ZLIB
    {"compress_accepts_gzip_variants", test_accepts_gzip_variants},
    {"compress_accepts_gzip_absent", test_accepts_gzip_absent_and_malformed},
    {"compress_roundtrip", test_compress_roundtrip},
    {"compress_below_threshold", test_below_threshold_stays_identity},
    {"compress_no_accept_encoding", test_no_accept_encoding_untouched},
    {"compress_existing_ce", test_existing_content_encoding_skipped},
    {"compress_stream_skipped", test_stream_body_skipped},
    {"compress_no_body_status", test_no_body_status_skipped},
    {"compress_head_request", test_head_request_compresses_for_length},
    {"compress_header_capacity", test_header_capacity_exhausted},
    {"compress_custom_min_size", test_custom_min_size},
    {"compress_vary_not_duplicated", test_vary_not_duplicated},
#endif
    {NULL, NULL},
};
