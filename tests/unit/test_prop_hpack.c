/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

/* Property tests: a seeded splitmix64 generator drives randomized
 * HPACK integer and Huffman payloads and asserts encode -> decode
 * round-trip invariants. Seeds and iteration counts are fixed so
 * failures reproduce deterministically; the printed seed localizes
 * any counterexample. See docs/testing-roadmap.md. */

#include <cfw/cfw.h>

#include "test_harness.h"
#include "test_prop.h"

#include <stdio.h>
#include <string.h>

#define CFW_PROP_SEEDS 8
#define CFW_PROP_ITERS 512
#define CFW_PROP_MAX_LEN 256

static int test_prop_hpack_int_roundtrip(void)
{
    /* Edge-weighted values exercise every prefix-length tier:
     * inline (<= prefix max), one continuation octet, and the
     * multi-octet / uint64 ceiling forms. */
    static const uint64_t edges[] = {
        0, 1, 2, 15, 16, 31, 32, 62, 63, 126, 127, 128, 255, 256,
        UINT64_C(0xFFFFFFFF), UINT64_C(0x100000000),
        UINT64_MAX - 1, UINT64_MAX,
    };
    unsigned char enc[16];
    size_t seed_i, iter;
    int failures = 0;

    for (seed_i = 0; seed_i < CFW_PROP_SEEDS && failures == 0; seed_i++) {
        cfw_test_prng_t rng;
        rng.state = UINT64_C(0x1A7E) + seed_i * UINT64_C(0x9E3779B1);
        for (iter = 0; iter < CFW_PROP_ITERS; iter++) {
            unsigned prefix = 1u + (unsigned)cfw_test_prng_below(&rng, 8);
            uint64_t value;
            uint64_t decoded = 0;
            size_t written = 0, consumed = 0;
            cfw_status_t st;

            if ((iter & 3u) == 0u) {
                value = edges[cfw_test_prng_below(
                    &rng, sizeof(edges) / sizeof(edges[0]))];
            } else {
                value = cfw_test_prng_next(&rng);
            }
            memset(enc, 0xEE, sizeof(enc));
            st = cfw_hpack_encode_integer(prefix, value, enc,
                                          sizeof(enc), &written);
            CFW_TEST_ASSERT_EQ(st, CFW_OK);
            CFW_TEST_ASSERT_TRUE(written >= 1 && written <= 16);
            /* The encoder leaves prefix bits zero; decode must read
             * exactly `written` octets and return `value`. */
            st = cfw_hpack_decode_integer(enc, written, prefix,
                                          &decoded, &consumed);
            if (st != CFW_OK || consumed != written || decoded != value) {
                fprintf(stderr, "prop hpack-int mismatch seed=%zu "
                        "iter=%zu prefix=%u value=%llu st=%d "
                        "consumed=%zu decoded=%llu\n",
                        seed_i, iter, prefix,
                        (unsigned long long)value, (int)st, consumed,
                        (unsigned long long)decoded);
                failures++;
                break;
            }
        }
    }
    return failures;
}

/* Returns nonzero when the Huffman payload does not round-trip.
 * Used for the property check and the shrinker. */
static int cfw_prop_huffman_pred(const unsigned char *data, size_t len,
                                 void *ctx)
{
    (void)ctx;
    unsigned char enc[CFW_PROP_MAX_LEN * 5u];
    unsigned char dec[CFW_PROP_MAX_LEN];
    size_t enclen = 0, declen = 0;

    if (cfw_hpack_huffman_encode(data, len, enc, sizeof(enc),
                                 &enclen) != CFW_OK) {
        return 1;
    }
    memset(dec, 0xEE, sizeof(dec));
    if (cfw_hpack_huffman_decode(enc, enclen, dec, sizeof(dec),
                                 &declen) != CFW_OK) {
        return 1;
    }
    return declen != len || memcmp(data, dec, len) != 0;
}

static int test_prop_hpack_huffman_roundtrip(void)
{
    unsigned char in[CFW_PROP_MAX_LEN];
    size_t seed_i, iter;
    int failures = 0;

    for (seed_i = 0; seed_i < CFW_PROP_SEEDS && failures == 0; seed_i++) {
        cfw_test_prng_t rng;
        rng.state = UINT64_C(0xBADC0DE) + seed_i * UINT64_C(0x27D4EB2F);
        for (iter = 0; iter < CFW_PROP_ITERS; iter++) {
            size_t len = cfw_test_prng_below(&rng, CFW_PROP_MAX_LEN + 1);
            cfw_test_prng_bytes(&rng, in, len);

            /* Huffman codes reach 30 bits, so the coded form can
             * exceed the input; 5x + padding slack is always enough. */
            if (cfw_prop_huffman_pred(in, len, NULL)) {
                fprintf(stderr, "prop hpack-huffman mismatch seed=%zu "
                        "iter=%zu len=%zu\n", seed_i, iter, len);
                cfw_test_prop_shrink_prefix(in, len,
                                            "hpack-huffman",
                                            cfw_prop_huffman_pred, NULL);
                failures++;
                break;
            }
        }
    }
    return failures;
}

static int test_prop_hpack_headers(void)
{
    /* Random header sequences encoded then decoded must round-trip
     * field-for-field through the dynamic table. */
    char names[8][24];
    char values[8][40];
    size_t nn[8], vn[8];
    cfw_hpack_encoder_t *enc = NULL;
    cfw_hpack_decoder_t *dec = NULL;
    cfw_hpack_encoder_options_t eopts;
    cfw_hpack_decoder_options_t dopts;
    unsigned char block[8192];
    cfw_hpack_header_t headers[16];
    size_t seed_i, iter;
    int failures = 0;

    for (seed_i = 0; seed_i < CFW_PROP_SEEDS / 2 && failures == 0;
         seed_i++) {
        cfw_test_prng_t rng;
        rng.state = UINT64_C(0xEA1E55) + seed_i * UINT64_C(0x9E3779B1);
        for (iter = 0; iter < CFW_PROP_ITERS / 4; iter++) {
            unsigned nh = 1 + (unsigned)cfw_test_prng_below(&rng, 8);
            unsigned char *pos;
            size_t count = 0, hi;
            int bad = 0;
            unsigned h;

            memset(&eopts, 0, sizeof(eopts));
            memset(&dopts, 0, sizeof(dopts));
            CFW_TEST_ASSERT_EQ(cfw_hpack_encoder_create(&enc, &eopts),
                               CFW_OK);
            CFW_TEST_ASSERT_EQ(cfw_hpack_decoder_create(&dec, &dopts),
                               CFW_OK);

            for (h = 0; h < nh; h++) {
                /* Name: 1..16 lowercase token chars (HTTP/2 field
                 * names must be lowercase). */
                static const char nc[] =
                    "abcdefghijklmnopqrstuvwxyz0123456789-";
                nn[h] = 1 + cfw_test_prng_below(&rng, 16);
                for (hi = 0; hi < nn[h]; hi++) {
                    names[h][hi] = nc[cfw_test_prng_below(
                        &rng, sizeof(nc) - 1)];
                }
                names[h][nn[h]] = '\0';
                /* Value: 0..32 printable chars, no NUL. */
                vn[h] = cfw_test_prng_below(&rng, 33);
                for (hi = 0; hi < vn[h]; hi++) {
                    unsigned char c;
                    do {
                        c = (unsigned char)cfw_test_prng_next(&rng);
                    } while (c < 0x20 || c > 0x7E);
                    values[h][hi] = (char)c;
                }
                values[h][vn[h]] = '\0';
            }

            pos = block;
            for (h = 0; h < nh; h++) {
                cfw_strview_t n, v;
                size_t written = 0;
                n.data = names[h];
                n.size = nn[h];
                v.data = values[h];
                v.size = vn[h];
                CFW_TEST_ASSERT_EQ(cfw_hpack_encode_header(
                                       enc, n, v, pos,
                                       sizeof(block) - (size_t)(pos - block),
                                       &written),
                                   CFW_OK);
                pos += written;
            }
            CFW_TEST_ASSERT_EQ(cfw_hpack_decode(
                                   dec, block, (size_t)(pos - block),
                                   headers, 16, &count),
                               CFW_OK);
            if (count != nh) {
                bad = 1;
            }
            for (hi = 0; hi < count && hi < nh && !bad; hi++) {
                if (headers[hi].name.size != nn[hi] ||
                    memcmp(headers[hi].name.data, names[hi], nn[hi]) ||
                    headers[hi].value.size != vn[hi] ||
                    memcmp(headers[hi].value.data, values[hi], vn[hi])) {
                    bad = 1;
                }
            }
            cfw_hpack_encoder_destroy(enc);
            cfw_hpack_decoder_destroy(dec);
            enc = NULL;
            dec = NULL;
            if (bad) {
                fprintf(stderr, "prop hpack-headers mismatch seed=%zu "
                        "iter=%zu nh=%u count=%zu\n",
                        seed_i, iter, nh, count);
                failures++;
                break;
            }
        }
        if (enc != NULL) {
            cfw_hpack_encoder_destroy(enc);
        }
        if (dec != NULL) {
            cfw_hpack_decoder_destroy(dec);
        }
    }
    return failures;
}


static int test_prop_hpack_eviction_roundtrip(void)
{
    /* Enough headers to overflow the 4096-byte dynamic table several
     * times over: encoder and decoder must evict identically or the
     * tail of the block desynchronizes. */
    enum { NH = 160 };
    char names[NH][20];
    char values[NH][72];
    size_t nn[NH], vn[NH];
    cfw_hpack_encoder_t *enc = NULL;
    cfw_hpack_decoder_t *dec = NULL;
    cfw_hpack_encoder_options_t eopts;
    cfw_hpack_decoder_options_t dopts;
    static unsigned char block[65536];
    static cfw_hpack_header_t headers[NH];
    cfw_test_prng_t rng;
    unsigned char *pos;
    size_t count = 0;
    size_t seed_i;
    int failures = 0;

    for (seed_i = 0; seed_i < CFW_PROP_SEEDS / 4 && failures == 0;
         seed_i++) {
        rng.state = UINT64_C(0xE71C7) + seed_i * UINT64_C(0x9E3779B1);
        memset(&eopts, 0, sizeof(eopts));
        memset(&dopts, 0, sizeof(dopts));
        CFW_TEST_ASSERT_EQ(cfw_hpack_encoder_create(&enc, &eopts),
                           CFW_OK);
        CFW_TEST_ASSERT_EQ(cfw_hpack_decoder_create(&dec, &dopts),
                           CFW_OK);

        for (size_t h = 0; h < NH; h++) {
            static const char nc[] =
                "abcdefghijklmnopqrstuvwxyz0123456789-";
            nn[h] = 8 + cfw_test_prng_below(&rng, 10);
            for (size_t i = 0; i < nn[h]; i++) {
                names[h][i] = nc[cfw_test_prng_below(
                    &rng, sizeof(nc) - 1)];
            }
            names[h][nn[h]] = '\0';
            /* Long values guarantee table pressure. */
            vn[h] = 40 + cfw_test_prng_below(&rng, 24);
            for (size_t i = 0; i < vn[h]; i++) {
                unsigned char c;
                do {
                    c = (unsigned char)cfw_test_prng_next(&rng);
                } while (c < 0x20 || c > 0x7E);
                values[h][i] = (char)c;
            }
            values[h][vn[h]] = '\0';
        }

        pos = block;
        for (size_t h = 0; h < NH; h++) {
            cfw_strview_t n, v;
            size_t written = 0;
            n.data = names[h];
            n.size = nn[h];
            v.data = values[h];
            v.size = vn[h];
            CFW_TEST_ASSERT_EQ(cfw_hpack_encode_header(
                                   enc, n, v, pos,
                                   sizeof(block) - (size_t)(pos - block),
                                   &written),
                               CFW_OK);
            pos += written;
        }
        CFW_TEST_ASSERT_EQ(cfw_hpack_decode(
                               dec, block, (size_t)(pos - block),
                               headers, NH, &count),
                           CFW_OK);
        if (count != NH) {
            fprintf(stderr, "prop hpack-evict count seed=%zu "
                    "count=%zu nh=%d\n", seed_i, count, NH);
            failures++;
        } else {
            for (size_t h = 0; h < NH && failures == 0; h++) {
                if (headers[h].name.size != nn[h] ||
                    memcmp(headers[h].name.data, names[h], nn[h]) ||
                    headers[h].value.size != vn[h] ||
                    memcmp(headers[h].value.data, values[h], vn[h])) {
                    fprintf(stderr, "prop hpack-evict field %zu "
                            "mismatch seed=%zu\n", h, seed_i);
                    failures++;
                }
            }
        }
        cfw_hpack_encoder_destroy(enc);
        cfw_hpack_decoder_destroy(dec);
        enc = NULL;
        dec = NULL;
    }
    return failures;
}

const cfw_test_case cfw_test_prop_hpack_cases[] = {
    {"prop_hpack_int_roundtrip", test_prop_hpack_int_roundtrip},
    {"prop_hpack_huffman_roundtrip",
     test_prop_hpack_huffman_roundtrip},
    {"prop_hpack_headers", test_prop_hpack_headers},
    {"prop_hpack_eviction_roundtrip", test_prop_hpack_eviction_roundtrip},
    {NULL, NULL},
};
