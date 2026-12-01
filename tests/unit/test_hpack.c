/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#include <cfw/cfw.h>

#include "test_harness.h"

#include <string.h>

static int test_hpack_integer_roundtrip(void)
{
    static const unsigned char enc1337[] = {0x1F, 0x9A, 0x0A};
    unsigned char buf[16];
    uint64_t value = 0;
    size_t consumed = 0;
    size_t written = 0;
    unsigned prefix;

    /* RFC 7541 5.1 worked example: 1337 with a 5-bit prefix. */
    CFW_TEST_ASSERT_EQ(
        cfw_hpack_decode_integer(enc1337, sizeof(enc1337), 5, &value,
                                 &consumed),
        CFW_OK);
    CFW_TEST_ASSERT_EQ(value, 1337u);
    CFW_TEST_ASSERT_EQ(consumed, 3u);

    /* Encode must reproduce it (first octet high bits left 0). */
    CFW_TEST_ASSERT_EQ(cfw_hpack_encode_integer(5, 1337, buf,
                                              sizeof(buf), &written),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(written, 3u);
    CFW_TEST_ASSERT_EQ(memcmp(buf, enc1337, 3), 0);

    /* Small values stay inside the prefix. */
    for (prefix = 1; prefix <= 8; prefix++) {
        uint64_t v;
        size_t n;
        size_t w;
        uint64_t max_small = prefix == 8 ? 254u : ((1u << prefix) - 2u);
        v = max_small;
        CFW_TEST_ASSERT_EQ(
            cfw_hpack_encode_integer(prefix, v, buf, sizeof(buf), &w),
            CFW_OK);
        CFW_TEST_ASSERT_EQ(w, 1u);
        CFW_TEST_ASSERT_EQ(
            cfw_hpack_decode_integer(buf, w, prefix, &v, &n), CFW_OK);
        CFW_TEST_ASSERT_EQ(v, max_small);
        CFW_TEST_ASSERT_EQ(n, 1u);
    }

    /* Boundary: value == mask-1 vs mask (forces continuation). */
    CFW_TEST_ASSERT_EQ(cfw_hpack_encode_integer(5, 30, buf,
                                              sizeof(buf), &written),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(written, 1u);
    CFW_TEST_ASSERT_EQ(buf[0], 30u);
    CFW_TEST_ASSERT_EQ(cfw_hpack_encode_integer(5, 31, buf,
                                              sizeof(buf), &written),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(written, 2u);
    CFW_TEST_ASSERT_EQ(buf[0], 31u);
    CFW_TEST_ASSERT_EQ(buf[1], 0u);

    /* Errors: bad prefix, truncation, overflow, capacity. */
    CFW_TEST_ASSERT_EQ(cfw_hpack_decode_integer(enc1337, 3, 0, &value,
                                              &consumed),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_hpack_decode_integer(enc1337, 3, 9, &value,
                                              &consumed),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_hpack_decode_integer(enc1337, 1, 5, &value,
                                              &consumed),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_hpack_decode_integer(NULL, 3, 5, &value,
                                              &consumed),
                       CFW_ERROR_INVALID_ARGUMENT);
    /* 0xFF continuation bytes never terminate within uint64. */
    {
        unsigned char huge[32];
        memset(huge, 0xFF, sizeof(huge));
        CFW_TEST_ASSERT_EQ(cfw_hpack_decode_integer(huge, sizeof(huge),
                                                  5, &value, &consumed),
                           CFW_ERROR_OVERFLOW);
    }
    CFW_TEST_ASSERT_EQ(cfw_hpack_encode_integer(5, 1337, buf, 2,
                                              &written),
                       CFW_ERROR_OVERFLOW);
    CFW_TEST_ASSERT_EQ(cfw_hpack_encode_integer(0, 1, buf,
                                              sizeof(buf), &written),
                       CFW_ERROR_INVALID_ARGUMENT);
    return 0;
}

static int test_hpack_huffman_rfc_vectors(void)
{
    /* RFC 7541 Appendix C request-example literals. */
    static const unsigned char enc_www[] = {
        0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0,
        0xab, 0x90, 0xf4, 0xff
    };
    static const unsigned char enc_nocache[] = {
        0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xbf
    };
    static const char *www = "www.example.com";
    static const char *nocache = "no-cache";
    unsigned char buf[64];
    unsigned char dec[64];
    size_t n = 0;
    size_t m = 0;

    CFW_TEST_ASSERT_EQ(cfw_hpack_huffman_decode(enc_www,
                                              sizeof(enc_www), dec,
                                              sizeof(dec), &n),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(n, strlen(www));
    CFW_TEST_ASSERT_EQ(memcmp(dec, www, n), 0);

    CFW_TEST_ASSERT_EQ(cfw_hpack_huffman_decode(enc_nocache,
                                              sizeof(enc_nocache), dec,
                                              sizeof(dec), &n),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(n, strlen(nocache));
    CFW_TEST_ASSERT_EQ(memcmp(dec, nocache, n), 0);

    /* Encoder output need not be byte-identical to the RFC's
     * (canonical codes are unique, so it actually is) — assert
     * decode(encode(x)) == x and exact match on these vectors. */
    CFW_TEST_ASSERT_EQ(cfw_hpack_huffman_encode(
                           (const unsigned char *)www, strlen(www),
                           buf, sizeof(buf), &m),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(m, sizeof(enc_www));
    CFW_TEST_ASSERT_EQ(memcmp(buf, enc_www, m), 0);
    CFW_TEST_ASSERT_EQ(cfw_hpack_huffman_encode(
                           (const unsigned char *)nocache,
                           strlen(nocache), buf, sizeof(buf), &m),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(m, sizeof(enc_nocache));
    CFW_TEST_ASSERT_EQ(memcmp(buf, enc_nocache, m), 0);
    return 0;
}

static int test_hpack_huffman_roundtrip_and_errors(void)
{
    static const char *samples[] = {
        "", "a", "GET", "/index.html", "text/html; charset=utf-8",
        "\x01\x02\xff\xfe binary \x80", "aaaaaaaaaaaaaaaaaaaa",
    };
    unsigned char enc[256];
    unsigned char dec[256];
    size_t i;

    for (i = 0; i < sizeof(samples) / sizeof(samples[0]); i++) {
        size_t in_len = strlen(samples[i]);
        size_t enc_len = 0;
        size_t dec_len = 0;
        CFW_TEST_ASSERT_EQ(cfw_hpack_huffman_encode(
                               (const unsigned char *)samples[i],
                               in_len, enc, sizeof(enc), &enc_len),
                           CFW_OK);
        /* Worst case is 30 bits per input octet plus pad. */
        CFW_TEST_ASSERT_TRUE(enc_len <= (in_len * 30u + 7u) / 8u + 1u);
        CFW_TEST_ASSERT_EQ(cfw_hpack_huffman_decode(
                               enc, enc_len, dec, sizeof(dec),
                               &dec_len),
                           CFW_OK);
        CFW_TEST_ASSERT_EQ(dec_len, in_len);
        CFW_TEST_ASSERT_EQ(memcmp(dec, samples[i], in_len), 0);
    }

    /* Bad padding: '0' (5-bit code 00000) + pad bits 00000 instead
     * of ones -> the leftover is not an EOS prefix. */
    {
        unsigned char bad[] = {0x00}; /* 00000 000: sym '0' + 3 zero pad */
        unsigned char dbuf[8];
        size_t n = 0;
        CFW_TEST_ASSERT_EQ(cfw_hpack_huffman_decode(bad, 1, dbuf,
                                                  sizeof(dec), &n),
                           CFW_ERROR_INVALID_ARGUMENT);
    }
    /* Valid: '0' + 3 one-pad bits = 0x07? '0' is 00000, pad 111 ->
     * bits 00000111 = 0x07. */
    {
        unsigned char good[] = {0x07};
        unsigned char dbuf[8];
        size_t n = 0;
        CFW_TEST_ASSERT_EQ(cfw_hpack_huffman_decode(good, 1, dbuf,
                                                  sizeof(dec), &n),
                           CFW_OK);
        CFW_TEST_ASSERT_EQ(n, 1u);
        CFW_TEST_ASSERT_EQ(dbuf[0], '0');
    }
    /* Output capacity. */
    {
        unsigned char enc2[8];
        size_t n = 0;
        CFW_TEST_ASSERT_EQ(cfw_hpack_huffman_encode(
                               (const unsigned char *)"abc", 3, enc2,
                               sizeof(enc2), &n),
                           CFW_OK);
        {
            unsigned char tiny[1];
            CFW_TEST_ASSERT_EQ(cfw_hpack_huffman_decode(
                                   enc2, n, tiny, sizeof(tiny), &n),
                               CFW_ERROR_OVERFLOW);
        }
        /* Encode capacity. */
        {
            size_t w = 0;
            CFW_TEST_ASSERT_EQ(cfw_hpack_huffman_encode(
                                   (const unsigned char *)"hello world",
                                   11, enc2, 2, &w),
                               CFW_ERROR_OVERFLOW);
        }
    }
    /* Argument validation. */
    {
        unsigned char dbuf[8];
        size_t n = 0;
        CFW_TEST_ASSERT_EQ(cfw_hpack_huffman_decode(NULL, 1, dbuf,
                                                  sizeof(dec), &n),
                           CFW_ERROR_INVALID_ARGUMENT);
        CFW_TEST_ASSERT_EQ(cfw_hpack_huffman_decode((const unsigned char *)"x",
                                                  1, NULL, 8, &n),
                           CFW_ERROR_INVALID_ARGUMENT);
        CFW_TEST_ASSERT_EQ(cfw_hpack_huffman_encode(NULL, 0,
                                                  enc, sizeof(enc),
                                                  &n),
                           CFW_OK); /* empty input */
        CFW_TEST_ASSERT_EQ(n, 0u);
        CFW_TEST_ASSERT_EQ(cfw_hpack_huffman_decode(
                               (const unsigned char *)"", 0, dbuf,
                               sizeof(dec), &n),
                           CFW_OK);
        CFW_TEST_ASSERT_EQ(n, 0u);
    }
    return 0;
}


/* --- Header-block decoder tests (RFC 7541 Appendix C vectors) --- */

static size_t cfw_test_hex(const char *hex, unsigned char *out,
                           size_t cap)
{
    size_t n = 0;
    while (hex[0] && hex[1] && n < cap) {
        unsigned v = 0;
        int i;
        for (i = 0; i < 2; i++) {
            char c = hex[i];
            v <<= 4;
            if (c >= '0' && c <= '9') v |= (unsigned)(c - '0');
            else if (c >= 'a' && c <= 'f') v |= (unsigned)(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') v |= (unsigned)(c - 'A' + 10);
        }
        out[n++] = (unsigned char)v;
        hex += 2;
        while (*hex == ' ') hex++;
    }
    return n;
}

static int cfw_test_expect_header(const cfw_hpack_header_t *h,
                                  const char *name,
                                  const char *value)
{
    return !(h->name.size == strlen(name) &&
             memcmp(h->name.data, name, h->name.size) == 0 &&
             h->value.size == strlen(value) &&
             memcmp(h->value.data, value, h->value.size) == 0);
}

/* Runs the three-request sequence on one decoder and checks each
 * block's decoded list. `hex3` may be NULL to stop after request 2. */
static int cfw_test_rfc_sequence(int huffman)
{
    const char *hex1 = huffman
        ? "8286 8441 8cf1 e3c2 e5f2 3a6b a0ab 90f4 ff"
        : "8286 8441 0f77 7777 2e65 7861 6d70 6c65 2e63 6f6d";
    const char *hex2 = huffman
        ? "8286 84be 5886 a8eb 1064 9cbf"
        : "8286 84be 5808 6e6f 2d63 6163 6865";
    const char *hex3 = huffman
        ? "8287 85bf 4088 25a8 49e9 5ba9 7d7f 8925 a849 e95b b8e8 b4bf"
        : "8287 85bf 400a 6375 7374 6f6d 2d6b 6579 0c63 7573 746f 6d2d 7661 6c75 65";
    cfw_hpack_decoder_t *dec;
    cfw_hpack_decoder_options_t opts;
    unsigned char block[256];
    cfw_hpack_header_t headers[16];
    size_t blen;
    size_t count = 0;
    int bad = 0;

    memset(&opts, 0, sizeof(opts));
    CFW_TEST_ASSERT_EQ(cfw_hpack_decoder_create(&dec, &opts), CFW_OK);

    /* Request 1: 4 headers. */
    blen = cfw_test_hex(hex1, block, sizeof(block));
    CFW_TEST_ASSERT_EQ(cfw_hpack_decode(dec, block, blen, headers,
                                      16, &count),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(count, 4u);
    bad |= cfw_test_expect_header(&headers[0], ":method", "GET");
    bad |= cfw_test_expect_header(&headers[1], ":scheme", "http");
    bad |= cfw_test_expect_header(&headers[2], ":path", "/");
    bad |= cfw_test_expect_header(&headers[3], ":authority",
                           "www.example.com");

    /* Request 2: 5 headers; :authority comes from the dynamic table
     * at wire index 62. */
    blen = cfw_test_hex(hex2, block, sizeof(block));
    CFW_TEST_ASSERT_EQ(cfw_hpack_decode(dec, block, blen, headers,
                                      16, &count),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(count, 5u);
    bad |= cfw_test_expect_header(&headers[3], ":authority",
                           "www.example.com");
    bad |= cfw_test_expect_header(&headers[4], "cache-control", "no-cache");

    /* Request 3: 5 headers; pseudo-headers + literal custom-key. */
    blen = cfw_test_hex(hex3, block, sizeof(block));
    CFW_TEST_ASSERT_EQ(cfw_hpack_decode(dec, block, blen, headers,
                                      16, &count),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(count, 5u);
    bad |= cfw_test_expect_header(&headers[1], ":scheme", "https");
    bad |= cfw_test_expect_header(&headers[2], ":path", "/index.html");
    bad |= cfw_test_expect_header(&headers[3], ":authority",
                           "www.example.com");
    bad |= cfw_test_expect_header(&headers[4], "custom-key", "custom-value");

    cfw_hpack_decoder_destroy(dec);
    CFW_TEST_ASSERT_EQ(bad, 0);
    return 0;
}

static int test_hpack_decode_rfc_no_huffman(void)
{
    return cfw_test_rfc_sequence(0);
}

static int test_hpack_decode_rfc_huffman(void)
{
    return cfw_test_rfc_sequence(1);
}

static int test_hpack_decode_literal_indexing(void)
{
    /* C.2.1: literal with incremental indexing inserts into the
     * dynamic table; a follow-up indexed field reuses it. */
    static const char *hex1 =
        "400a 6375 7374 6f6d 2d6b 6579 0d63 7573 746f 6d2d 6865 6164 6572";
    cfw_hpack_decoder_t *dec;
    cfw_hpack_decoder_options_t opts;
    unsigned char block[128];
    cfw_hpack_header_t headers[8];
    size_t blen;
    size_t count = 0;
    int bad = 0;

    memset(&opts, 0, sizeof(opts));
    CFW_TEST_ASSERT_EQ(cfw_hpack_decoder_create(&dec, &opts), CFW_OK);
    blen = cfw_test_hex(hex1, block, sizeof(block));
    CFW_TEST_ASSERT_EQ(cfw_hpack_decode(dec, block, blen, headers, 8,
                                      &count),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(count, 1u);
    bad |= cfw_test_expect_header(&headers[0], "custom-key", "custom-header");

    /* Indexed field referencing dynamic index 62 (0xbe). */
    block[0] = 0xbe;
    CFW_TEST_ASSERT_EQ(cfw_hpack_decode(dec, block, 1, headers, 8,
                                      &count),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(count, 1u);
    bad |= cfw_test_expect_header(&headers[0], "custom-key", "custom-header");

    /* C.2.2: literal WITHOUT indexing (0x04 = name idx 4 = :path)
     * must not enter the dynamic table — index 62 now resolves to
     * the older custom-key entry still. */
    {
        static const char *hex2 = "040c 2f73 616d 706c 652f 7061 7468";
        blen = cfw_test_hex(hex2, block, sizeof(block));
        CFW_TEST_ASSERT_EQ(cfw_hpack_decode(dec, block, blen, headers,
                                          8, &count),
                           CFW_OK);
        CFW_TEST_ASSERT_EQ(count, 1u);
        bad |= cfw_test_expect_header(&headers[0], ":path", "/sample/path");
    }
    /* Never-indexed variant: 0x14 (0001 0100 -> never, name idx 4). */
    block[0] = 0x14;
    {
        static const char *rest = "0c 2f73 616d 706c 652f 7061 7468";
        size_t rlen = cfw_test_hex(rest, block + 1, sizeof(block) - 1);
        CFW_TEST_ASSERT_EQ(cfw_hpack_decode(dec, block, 1 + rlen,
                                          headers, 8, &count),
                           CFW_OK);
        CFW_TEST_ASSERT_EQ(count, 1u);
        bad |= cfw_test_expect_header(&headers[0], ":path", "/sample/path");
    }
    CFW_TEST_ASSERT_EQ(bad, 0);
    cfw_hpack_decoder_destroy(dec);
    return 0;
}

static int test_hpack_decode_size_update(void)
{
    cfw_hpack_decoder_t *dec;
    cfw_hpack_decoder_options_t opts;
    unsigned char block[64];
    cfw_hpack_header_t headers[8];
    size_t blen;
    size_t count = 0;
    int bad = 0;

    memset(&opts, 0, sizeof(opts));
    opts.max_table_size = 128;
    CFW_TEST_ASSERT_EQ(cfw_hpack_decoder_create(&dec, &opts), CFW_OK);

    /* Update exceeding our advertised cap -> error. Value 200 with
     * a 5-bit prefix: 0x3f 0xa9 0x01. */
    {
        static const char *hex = "3f a9 01";
        blen = cfw_test_hex(hex, block, sizeof(block));
        CFW_TEST_ASSERT_EQ(cfw_hpack_decode(dec, block, blen, headers,
                                          8, &count),
                           CFW_ERROR_INVALID_ARGUMENT);
    }

    /* Update to 100 (<= cap): 100-31=69 -> 0x45, block "3f 45"? No:
     * 100 >= 31 so first byte low5=31 -> 0x3f, remainder 69 <128 ->
     * 0x45. */
    {
        static const char *hex = "3f 45";
        blen = cfw_test_hex(hex, block, sizeof(block));
        CFW_TEST_ASSERT_EQ(cfw_hpack_decode(dec, block, blen, headers,
                                          8, &count),
                           CFW_OK);
        CFW_TEST_ASSERT_EQ(count, 0u);
    }

    /* Insert an entry, then shrink table to 0 evicts it: update 0
     * is "20" (001 00000). */
    {
        static const char *ins =
            "400a 6375 7374 6f6d 2d6b 6579 0d63 7573 746f 6d2d 6865 6164 6572";
        blen = cfw_test_hex(ins, block, sizeof(block));
        CFW_TEST_ASSERT_EQ(cfw_hpack_decode(dec, block, blen, headers,
                                          8, &count),
                           CFW_OK);
        CFW_TEST_ASSERT_EQ(count, 1u);
        block[0] = 0x20;
        CFW_TEST_ASSERT_EQ(cfw_hpack_decode(dec, block, 1, headers, 8,
                                          &count),
                           CFW_OK);
        CFW_TEST_ASSERT_EQ(count, 0u);
        /* Dynamic index 62 is now out of range. */
        block[0] = 0xbe;
        CFW_TEST_ASSERT_EQ(cfw_hpack_decode(dec, block, 1, headers, 8,
                                          &count),
                           CFW_ERROR_INVALID_ARGUMENT);
    }
    CFW_TEST_ASSERT_EQ(bad, 0);
    cfw_hpack_decoder_destroy(dec);
    return 0;
}

static int test_hpack_decode_errors(void)
{
    cfw_hpack_decoder_t *dec;
    cfw_hpack_decoder_options_t opts;
    unsigned char block[64];
    cfw_hpack_header_t headers[4];
    size_t count = 0;
    size_t blen;

    memset(&opts, 0, sizeof(opts));
    CFW_TEST_ASSERT_EQ(cfw_hpack_decoder_create(&dec, &opts), CFW_OK);

    /* Indexed field with empty dynamic table and no static match:
     * 0xbe = index 62 -> invalid. */
    block[0] = 0xbe;
    CFW_TEST_ASSERT_EQ(cfw_hpack_decode(dec, block, 1, headers, 4,
                                      &count),
                       CFW_ERROR_INVALID_ARGUMENT);

    /* Truncated continuation integer: 0xff alone needs a next byte. */
    block[0] = 0xff;
    CFW_TEST_ASSERT_EQ(cfw_hpack_decode(dec, block, 1, headers, 4,
                                      &count),
                       CFW_ERROR_INVALID_ARGUMENT);

    /* Literal name length overruns the block: 0x40 0x7f (name len
     * 127+ continuation) then nothing. */
    block[0] = 0x40;
    block[1] = 0x7f;
    CFW_TEST_ASSERT_EQ(cfw_hpack_decode(dec, block, 2, headers, 4,
                                      &count),
                       CFW_ERROR_INVALID_ARGUMENT);

    /* Huffman string with bad padding inside a block: literal
     * without indexing, literal name "a" huffman 0x81? name len 1
     * huffman -> first byte 0x81, then coded byte 0x00 (bad pad). */
    block[0] = 0x00; /* without indexing, name idx 0 */
    block[1] = 0x81; /* huffman, len 1 */
    block[2] = 0x00; /* '0' + zero padding -> invalid */
    CFW_TEST_ASSERT_EQ(cfw_hpack_decode(dec, block, 3, headers, 4,
                                      &count),
                       CFW_ERROR_INVALID_ARGUMENT);

    /* Capacity: valid block, zero header slots. */
    {
        static const char *hex = "8286";
        blen = cfw_test_hex(hex, block, sizeof(block));
        CFW_TEST_ASSERT_EQ(cfw_hpack_decode(dec, block, blen, NULL, 0,
                                          &count),
                           CFW_ERROR_OVERFLOW);
        /* Same block with room decodes fine. */
        CFW_TEST_ASSERT_EQ(cfw_hpack_decode(dec, block, blen, headers,
                                          4, &count),
                           CFW_OK);
        CFW_TEST_ASSERT_EQ(count, 2u);
    }

    /* Argument validation. */
    CFW_TEST_ASSERT_EQ(cfw_hpack_decode(NULL, block, 1, headers, 4,
                                      &count),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_hpack_decode(dec, NULL, 1, headers, 4,
                                      &count),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_hpack_decode(dec, block, 1, headers, 4,
                                      NULL),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_hpack_decoder_create(NULL, NULL),
                       CFW_ERROR_INVALID_ARGUMENT);
    cfw_hpack_decoder_destroy(NULL);
    cfw_hpack_decoder_destroy(dec);
    return 0;
}


/* --- Encoder tests: encode -> decode round-trips --- */

static cfw_strview_t cfw_test_sv(const char *s)
{
    cfw_strview_t v;
    v.data = s;
    v.size = strlen(s);
    return v;
}

/* Encodes `fields` (name/value C-string pairs) with one encoder and
 * decodes the concatenated block with one decoder; verifies the
 * decoded list matches the input exactly. */
static int cfw_test_hpack_roundtrip(
    const char *const *names, const char *const *values, size_t n,
    size_t enc_table_max)
{
    cfw_hpack_encoder_t *enc;
    cfw_hpack_decoder_t *dec;
    cfw_hpack_encoder_options_t eopts;
    cfw_hpack_decoder_options_t dopts;
    unsigned char block[8192];
    size_t pos = 0;
    cfw_hpack_header_t headers[64];
    size_t count = 0;
    size_t i;
    int bad = 0;

    memset(&eopts, 0, sizeof(eopts));
    eopts.max_table_size = enc_table_max;
    memset(&dopts, 0, sizeof(dopts));
    dopts.max_table_size = enc_table_max;
    CFW_TEST_ASSERT_EQ(cfw_hpack_encoder_create(&enc, &eopts), CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_hpack_decoder_create(&dec, &dopts), CFW_OK);

    for (i = 0; i < n; i++) {
        size_t written = 0;
        CFW_TEST_ASSERT_EQ(
            cfw_hpack_encode_header(enc, cfw_test_sv(names[i]),
                                    cfw_test_sv(values[i]),
                                    block + pos, sizeof(block) - pos,
                                    &written),
            CFW_OK);
        pos += written;
    }
    CFW_TEST_ASSERT_EQ(cfw_hpack_decode(dec, block, pos, headers, 64,
                                      &count),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(count, n);
    for (i = 0; i < n && i < count; i++) {
        bad |= cfw_test_expect_header(&headers[i], names[i], values[i]);
    }
    cfw_hpack_encoder_destroy(enc);
    cfw_hpack_decoder_destroy(dec);
    CFW_TEST_ASSERT_EQ(bad, 0);
    return 0;
}

static int test_hpack_encode_static_and_literal(void)
{
    static const char *const names[] = {
        ":method", ":scheme", ":path", ":authority",
        "content-type", "x-custom-header"};
    static const char *const values[] = {
        "GET", "https", "/index.html", "www.example.com",
        "text/html; charset=utf-8", "some-value"};
    return cfw_test_hpack_roundtrip(names, values, 6, 0);
}

static int test_hpack_encode_dynamic_reuse(void)
{
    /* Repeat a custom header: the second encode should hit the
     * dynamic table (verified implicitly by round-trip; also check
     * the second block is smaller than literal re-encoding would
     * be by decoding successfully across two blocks). */
    cfw_hpack_encoder_t *enc;
    cfw_hpack_decoder_t *dec;
    cfw_hpack_encoder_options_t eopts;
    cfw_hpack_decoder_options_t dopts;
    unsigned char b1[256], b2[256];
    size_t w1 = 0, w2 = 0;
    cfw_hpack_header_t headers[8];
    size_t count = 0;
    int bad = 0;

    memset(&eopts, 0, sizeof(eopts));
    memset(&dopts, 0, sizeof(dopts));
    CFW_TEST_ASSERT_EQ(cfw_hpack_encoder_create(&enc, &eopts), CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_hpack_decoder_create(&dec, &dopts), CFW_OK);

    /* Block 1: two fields. */
    CFW_TEST_ASSERT_EQ(
        cfw_hpack_encode_header(enc, cfw_test_sv("x-repeat"),
                                cfw_test_sv("alpha-bravo-charlie"),
                                b1, sizeof(b1), &w1),
        CFW_OK);
    CFW_TEST_ASSERT_EQ(
        cfw_hpack_encode_header(enc, cfw_test_sv("x-other"),
                                cfw_test_sv("delta"), b1 + w1,
                                sizeof(b1) - w1, &w2),
        CFW_OK);
    w1 += w2;
    w2 = 0;
    CFW_TEST_ASSERT_EQ(cfw_hpack_decode(dec, b1, w1, headers, 8,
                                      &count),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(count, 2u);
    bad |= cfw_test_expect_header(&headers[0], "x-repeat",
                                  "alpha-bravo-charlie");
    bad |= cfw_test_expect_header(&headers[1], "x-other", "delta");

    /* Block 2: repeat the first field — dynamic-table hit, must be
     * a single indexed field (1 byte). */
    CFW_TEST_ASSERT_EQ(
        cfw_hpack_encode_header(enc, cfw_test_sv("x-repeat"),
                                cfw_test_sv("alpha-bravo-charlie"),
                                b2, sizeof(b2), &w2),
        CFW_OK);
    CFW_TEST_ASSERT_EQ(w2, 1u);
    CFW_TEST_ASSERT_TRUE((b2[0] & 0x80u) != 0);
    CFW_TEST_ASSERT_EQ(cfw_hpack_decode(dec, b2, w2, headers, 8,
                                      &count),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(count, 1u);
    bad |= cfw_test_expect_header(&headers[0], "x-repeat",
                                  "alpha-bravo-charlie");

    cfw_hpack_encoder_destroy(enc);
    cfw_hpack_decoder_destroy(dec);
    CFW_TEST_ASSERT_EQ(bad, 0);
    return 0;
}

static int test_hpack_encode_huffman_choice(void)
{
    /* A long ASCII-ish value must Huffman-encode (strictly smaller);
     * verify the H bit is set on the value string and the block
     * round-trips. */
    static const char *const names[] = {"x-huff"};
    static const char *const values[] = {
        "the quick brown fox jumps over the lazy dog "
        "the quick brown fox jumps over the lazy dog"};
    cfw_hpack_encoder_t *enc;
    cfw_hpack_decoder_t *dec;
    cfw_hpack_encoder_options_t eopts;
    cfw_hpack_decoder_options_t dopts;
    unsigned char block[512];
    size_t written = 0;
    cfw_hpack_header_t headers[4];
    size_t count = 0;
    int bad = 0;
    int saw_huff = 0;
    size_t i;

    memset(&eopts, 0, sizeof(eopts));
    memset(&dopts, 0, sizeof(dopts));
    CFW_TEST_ASSERT_EQ(cfw_hpack_encoder_create(&enc, &eopts), CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_hpack_decoder_create(&dec, &dopts), CFW_OK);
    CFW_TEST_ASSERT_EQ(
        cfw_hpack_encode_header(enc, cfw_test_sv(names[0]),
                                cfw_test_sv(values[0]), block,
                                sizeof(block), &written),
        CFW_OK);
    /* Scan for a string-literal length octet with the H bit set
     * (0x80|len where len < 0x80). */
    for (i = 0; i + 1 < written; i++) {
        if ((block[i] & 0x80u) != 0 && (block[i] & 0x7fu) < 0x7fu &&
            block[i] != 0xffu) {
            saw_huff = 1;
            break;
        }
    }
    CFW_TEST_ASSERT_TRUE(saw_huff);
    CFW_TEST_ASSERT_EQ(cfw_hpack_decode(dec, block, written, headers,
                                      4, &count),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(count, 1u);
    bad |= cfw_test_expect_header(&headers[0], "x-huff", values[0]);
    cfw_hpack_encoder_destroy(enc);
    cfw_hpack_decoder_destroy(dec);
    CFW_TEST_ASSERT_EQ(bad, 0);
    return 0;
}

static int test_hpack_encode_table_size_update(void)
{
    /* Peer advertises a 100-byte table: encoder must emit a size
     * update (001xxxxx) before the first field, and the decoder
     * configured with the same cap accepts it. */
    static const char *const names[] = {"x-a", "x-b"};
    static const char *const values[] = {"1", "2"};
    cfw_hpack_encoder_t *enc;
    cfw_hpack_decoder_t *dec;
    cfw_hpack_encoder_options_t eopts;
    cfw_hpack_decoder_options_t dopts;
    unsigned char block[256];
    size_t pos = 0;
    cfw_hpack_header_t headers[8];
    size_t count = 0;
    size_t i;
    int bad = 0;

    memset(&eopts, 0, sizeof(eopts));
    eopts.max_table_size = 100;
    memset(&dopts, 0, sizeof(dopts));
    dopts.max_table_size = 100;
    CFW_TEST_ASSERT_EQ(cfw_hpack_encoder_create(&enc, &eopts), CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_hpack_decoder_create(&dec, &dopts), CFW_OK);
    for (i = 0; i < 2; i++) {
        size_t written = 0;
        CFW_TEST_ASSERT_EQ(
            cfw_hpack_encode_header(enc, cfw_test_sv(names[i]),
                                    cfw_test_sv(values[i]),
                                    block + pos, sizeof(block) - pos,
                                    &written),
            CFW_OK);
        pos += written;
    }
    /* First byte: 001 prefix + size 100 -> 0x20 | (100-32=68) = 0x64? */
    /* 100 >= 31 -> low5=31 -> first byte 0x3f; cont 69 -> 0x45. */
    CFW_TEST_ASSERT_EQ(block[0], 0x3fu);
    CFW_TEST_ASSERT_EQ(block[1], 0x45u);
    CFW_TEST_ASSERT_EQ(cfw_hpack_decode(dec, block, pos, headers, 8,
                                      &count),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(count, 2u);
    for (i = 0; i < 2; i++) {
        bad |= cfw_test_expect_header(&headers[i], names[i], values[i]);
    }
    cfw_hpack_encoder_destroy(enc);
    cfw_hpack_decoder_destroy(dec);
    CFW_TEST_ASSERT_EQ(bad, 0);
    return 0;
}

static int test_hpack_encode_eviction_sync(void)
{
    /* Encode enough unique entries to exceed the 4096 default table
     * and force evictions; the decoder must stay in sync (round-trip
     * of the tail still resolves correctly). */
    cfw_hpack_encoder_t *enc;
    cfw_hpack_decoder_t *dec;
    cfw_hpack_encoder_options_t eopts;
    cfw_hpack_decoder_options_t dopts;
    unsigned char block[16384];
    size_t pos = 0;
    cfw_hpack_header_t headers[256];
    size_t count = 0;
    char name[32], value[64];
    int i;
    int bad = 0;

    memset(&eopts, 0, sizeof(eopts));
    memset(&dopts, 0, sizeof(dopts));
    CFW_TEST_ASSERT_EQ(cfw_hpack_encoder_create(&enc, &eopts), CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_hpack_decoder_create(&dec, &dopts), CFW_OK);

    /* ~120 entries * ~60 bytes each > 4096 table. */
    for (i = 0; i < 120; i++) {
        size_t written = 0;
        snprintf(name, sizeof(name), "x-evict-%03d", i);
        memset(value, 'a' + (i % 26), sizeof(value) - 1);
        value[sizeof(value) - 1] = '\0';
        CFW_TEST_ASSERT_EQ(
            cfw_hpack_encode_header(enc, cfw_test_sv(name),
                                    cfw_test_sv(value),
                                    block + pos, sizeof(block) - pos,
                                    &written),
            CFW_OK);
        pos += written;
        if (pos > sizeof(block) - 256) {
            break;
        }
    }
    CFW_TEST_ASSERT_TRUE(pos <= sizeof(block));
    CFW_TEST_ASSERT_EQ(cfw_hpack_decode(dec, block, pos, headers, 256,
                                      &count),
                       CFW_OK);
    /* Spot-check first and last decoded fields. Entry i used
     * fill char 'a' + (i % 26). */
    {
        char v0[64], vlast[64];
        char lname[32];
        memset(v0, 'a', sizeof(v0) - 1);
        v0[sizeof(v0) - 1] = '\0';
        memset(vlast, 'a' + (119 % 26), sizeof(vlast) - 1);
        vlast[sizeof(vlast) - 1] = '\0';
        snprintf(lname, sizeof(lname), "x-evict-%03d", 119);
        bad |= cfw_test_expect_header(&headers[0], "x-evict-000", v0);
        bad |= cfw_test_expect_header(&headers[count - 1], lname,
                                      vlast);
    }
    cfw_hpack_encoder_destroy(enc);
    cfw_hpack_decoder_destroy(dec);
    CFW_TEST_ASSERT_EQ(bad, 0);
    return 0;
}

static int test_hpack_encode_errors(void)
{
    cfw_hpack_encoder_t *enc;
    cfw_hpack_encoder_options_t opts;
    unsigned char out[64];
    size_t written = 0;
    cfw_strview_t name = cfw_test_sv("x-a");
    cfw_strview_t value = cfw_test_sv("v");

    memset(&opts, 0, sizeof(opts));
    CFW_TEST_ASSERT_EQ(cfw_hpack_encoder_create(&enc, &opts), CFW_OK);

    CFW_TEST_ASSERT_EQ(cfw_hpack_encode_header(NULL, name, value, out,
                                             sizeof(out), &written),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_hpack_encode_header(enc, name, value, out,
                                             sizeof(out), NULL),
                       CFW_ERROR_INVALID_ARGUMENT);
    {
        cfw_strview_t empty = {NULL, 0};
        CFW_TEST_ASSERT_EQ(cfw_hpack_encode_header(enc, empty, value,
                                                 out, sizeof(out),
                                                 &written),
                           CFW_ERROR_INVALID_ARGUMENT);
    }
    /* Capacity: a long value with a tiny buffer -> OVERFLOW. */
    {
        char big[300];
        cfw_strview_t bv;
        memset(big, 'x', sizeof(big) - 1);
        big[sizeof(big) - 1] = '\0';
        bv.data = big;
        bv.size = sizeof(big) - 1;
        CFW_TEST_ASSERT_EQ(cfw_hpack_encode_header(enc, name, bv, out,
                                                 4, &written),
                           CFW_ERROR_OVERFLOW);
    }
    cfw_hpack_encoder_destroy(NULL);
    cfw_hpack_encoder_destroy(enc);
    CFW_TEST_ASSERT_EQ(cfw_hpack_encoder_create(NULL, NULL),
                       CFW_ERROR_INVALID_ARGUMENT);
    return 0;
}

static int test_hpack_decoder_create_options(void)
{
    cfw_hpack_decoder_t *dec;
    cfw_hpack_decoder_options_t opts;
    unsigned char block[8];
    cfw_hpack_header_t headers[4];
    size_t count = 0;

    /* NULL options selects defaults (documented contract). */
    CFW_TEST_ASSERT_EQ(cfw_hpack_decoder_create(&dec, NULL), CFW_OK);
    cfw_hpack_decoder_destroy(dec);

    /* max_decoded_bytes == 0 means "use the default", not "decode
     * nothing": a small header block must still succeed. */
    memset(&opts, 0, sizeof(opts));
    CFW_TEST_ASSERT_EQ(cfw_hpack_decoder_create(&dec, &opts), CFW_OK);
    block[0] = 0x82; /* indexed :method GET (static index 2) */
    CFW_TEST_ASSERT_EQ(cfw_hpack_decode(dec, block, 1, headers, 4,
                                      &count),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(count, 1u);
    cfw_hpack_decoder_destroy(dec);
    return 0;
}

static int test_hpack_decode_oversized_evicts_all(void)
{
    cfw_hpack_decoder_t *dec;
    cfw_hpack_decoder_options_t opts;
    unsigned char block[256];
    cfw_hpack_header_t headers[8];
    size_t count = 0;
    size_t pos = 0;
    int bad = 0;

    memset(&opts, 0, sizeof(opts));
    opts.max_table_size = 128;
    CFW_TEST_ASSERT_EQ(cfw_hpack_decoder_create(&dec, &opts), CFW_OK);

    /* Three incremental-indexing inserts ("a"="b", "c"="d", "e"="f").
     * Each entry costs 1+1+32 = 34 bytes; 3 * 34 = 102 <= 128. */
    {
        static const unsigned char ins[] = {
            0x40, 0x01, 'a', 0x01, 'b',
            0x40, 0x01, 'c', 0x01, 'd',
            0x40, 0x01, 'e', 0x01, 'f',
        };
        memcpy(block, ins, sizeof(ins));
        pos = sizeof(ins);
    }
    CFW_TEST_ASSERT_EQ(cfw_hpack_decode(dec, block, pos, headers, 8,
                                      &count),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(count, 3u);

    /* Dynamic index 62 = newest entry ("e"="f"). */
    block[0] = 0xbe;
    CFW_TEST_ASSERT_EQ(cfw_hpack_decode(dec, block, 1, headers, 8,
                                      &count),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(count, 1u);
    bad |= cfw_test_expect_header(&headers[0], "e", "f");

    /* An entry larger than the whole table must empty the dynamic
     * table (RFC 7541 4.4): 100-byte name + 1-byte value + 32
     * overhead = 133 > 128. */
    pos = 0;
    block[pos++] = 0x40; /* literal inc-indexing, new name */
    block[pos++] = 100;  /* name length (7-bit prefix) */
    memset(block + pos, 'a', 100);
    pos += 100;
    block[pos++] = 0x01; /* value length */
    block[pos++] = 'g';
    CFW_TEST_ASSERT_EQ(cfw_hpack_decode(dec, block, pos, headers, 8,
                                      &count),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(count, 1u);

    /* The table is now empty: dynamic index 62 is out of range. */
    block[0] = 0xbe;
    CFW_TEST_ASSERT_EQ(cfw_hpack_decode(dec, block, 1, headers, 8,
                                      &count),
                       CFW_ERROR_INVALID_ARGUMENT);

    cfw_hpack_decoder_destroy(dec);
    CFW_TEST_ASSERT_EQ(bad, 0);
    return 0;
}

const cfw_test_case cfw_test_hpack_cases[] = {
    {"hpack_integer_roundtrip", test_hpack_integer_roundtrip},
    {"hpack_huffman_rfc_vectors", test_hpack_huffman_rfc_vectors},
    {"hpack_huffman_roundtrip_and_errors",
     test_hpack_huffman_roundtrip_and_errors},
    {"hpack_decode_rfc_no_huffman", test_hpack_decode_rfc_no_huffman},
    {"hpack_decode_rfc_huffman", test_hpack_decode_rfc_huffman},
    {"hpack_decode_literal_indexing",
     test_hpack_decode_literal_indexing},
    {"hpack_decode_size_update", test_hpack_decode_size_update},
    {"hpack_decode_errors", test_hpack_decode_errors},
    {"hpack_decoder_create_options",
     test_hpack_decoder_create_options},
    {"hpack_decode_oversized_evicts_all",
     test_hpack_decode_oversized_evicts_all},
    {"hpack_encode_static_and_literal",
     test_hpack_encode_static_and_literal},
    {"hpack_encode_dynamic_reuse", test_hpack_encode_dynamic_reuse},
    {"hpack_encode_huffman_choice", test_hpack_encode_huffman_choice},
    {"hpack_encode_table_size_update",
     test_hpack_encode_table_size_update},
    {"hpack_encode_eviction_sync", test_hpack_encode_eviction_sync},
    {"hpack_encode_errors", test_hpack_encode_errors},
    {NULL, NULL},
};
