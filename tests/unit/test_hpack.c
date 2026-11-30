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

const cfw_test_case cfw_test_hpack_cases[] = {
    {"hpack_integer_roundtrip", test_hpack_integer_roundtrip},
    {"hpack_huffman_rfc_vectors", test_hpack_huffman_rfc_vectors},
    {"hpack_huffman_roundtrip_and_errors",
     test_hpack_huffman_roundtrip_and_errors},
    {NULL, NULL},
};
