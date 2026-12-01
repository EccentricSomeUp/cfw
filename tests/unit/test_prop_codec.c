/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

/* Property tests: a seeded splitmix64 generator drives randomized
 * codec inputs and asserts encode -> decode round-trip invariants.
 * Seeds and iteration counts are fixed so failures reproduce
 * deterministically; the printed seed localizes any counterexample.
 * See docs/testing-roadmap.md (property-based testing). */

#include <cfw/cfw.h>

#include "test_harness.h"

#include <stdio.h>
#include <string.h>

#define CFW_PROP_SEEDS 8
#define CFW_PROP_ITERS 256
#define CFW_PROP_MAX_LEN 97

typedef struct {
    uint64_t state;
} cfw_test_prng_t;

static uint64_t cfw_test_prng_next(cfw_test_prng_t *p)
{
    uint64_t z;
    p->state += UINT64_C(0x9E3779B97F4A7C15);
    z = p->state;
    z = (z ^ (z >> 30)) * UINT64_C(0xBF58476D1CE4E5B9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94D049BB133111EB);
    return z ^ (z >> 31);
}

static size_t cfw_test_prng_below(cfw_test_prng_t *p, size_t bound)
{
    return (size_t)(cfw_test_prng_next(p) % (uint64_t)bound);
}

static void cfw_test_prng_bytes(cfw_test_prng_t *p, unsigned char *out,
                                size_t len)
{
    size_t i;
    for (i = 0; i < len; i++) {
        out[i] = (unsigned char)cfw_test_prng_next(p);
    }
}

static int cfw_test_prop_codec_roundtrip(
    cfw_status_t (*encode)(const void *, size_t, char *, size_t, size_t *),
    cfw_status_t (*decode)(const cfw_strview_t *, unsigned char *, size_t,
                           size_t *),
    size_t enc_bound(size_t), const char *name)
{
    unsigned char data[CFW_PROP_MAX_LEN];
    unsigned char back[CFW_PROP_MAX_LEN];
    char enc[4 * CFW_PROP_MAX_LEN + 8];
    cfw_strview_t in;
    size_t seed_i, iter;
    int failures = 0;

    for (seed_i = 0; seed_i < CFW_PROP_SEEDS && failures == 0; seed_i++) {
        cfw_test_prng_t rng;
        rng.state = UINT64_C(0xC0FFEE) + seed_i * UINT64_C(0x100000001B3);
        for (iter = 0; iter < CFW_PROP_ITERS; iter++) {
            size_t len = cfw_test_prng_below(&rng, CFW_PROP_MAX_LEN + 1);
            size_t enclen = 0, declen = 0;
            cfw_test_prng_bytes(&rng, data, len);

            CFW_TEST_ASSERT_EQ(encode(data, len, enc,
                                      enc_bound(len), &enclen),
                               CFW_OK);
            CFW_TEST_ASSERT_TRUE(enclen > 0);
            in.data = enc;
            in.size = enclen; /* `written` excludes the NUL */
            memset(back, 0xEE, sizeof(back));
            CFW_TEST_ASSERT_EQ(decode(&in, back, sizeof(back), &declen),
                               CFW_OK);
            if (declen != len || memcmp(data, back, len) != 0) {
                fprintf(stderr, "prop %s mismatch seed=%zu iter=%zu "
                        "len=%zu declen=%zu\n", name, seed_i, iter, len,
                        declen);
                failures++;
                break;
            }
        }
    }
    return failures;
}

static int test_prop_hex_roundtrip(void)
{
    return cfw_test_prop_codec_roundtrip(
        cfw_hex_encode, cfw_hex_decode, cfw_hex_encode_bound, "hex") == 0;
}

static int test_prop_base64_roundtrip(void)
{
    return cfw_test_prop_codec_roundtrip(
        cfw_base64_encode, cfw_base64_decode, cfw_base64_encode_bound,
        "base64") == 0;
}

static int test_prop_base64url_roundtrip(void)
{
    return cfw_test_prop_codec_roundtrip(
        cfw_base64url_encode, cfw_base64url_decode,
        cfw_base64url_encode_bound, "base64url") == 0;
}

static int test_prop_hex_odd_length_rejected(void)
{
    /* Any odd-length hex string must fail decode; the property holds
     * for arbitrary trailing nibbles. */
    cfw_test_prng_t rng;
    char buf[65];
    cfw_strview_t in;
    unsigned char out[32];
    size_t seed_i, iter;
    int failures = 0;

    for (seed_i = 0; seed_i < CFW_PROP_SEEDS && failures == 0; seed_i++) {
        rng.state = UINT64_C(0xB16B00B5) + seed_i;
        for (iter = 0; iter < CFW_PROP_ITERS; iter++) {
            size_t len = 1 + 2 * cfw_test_prng_below(&rng, 32);
            size_t i;
            for (i = 0; i < len; i++) {
                buf[i] = "0123456789abcdefABCDEF"[cfw_test_prng_below(
                    &rng, 22)];
            }
            in.data = buf;
            in.size = len;
            if (cfw_hex_decode(&in, out, sizeof(out), NULL) == CFW_OK) {
                fprintf(stderr, "prop hex-odd accepted seed=%zu iter=%zu "
                        "len=%zu\n", seed_i, iter, len);
                failures++;
                break;
            }
        }
    }
    return failures;
}

const cfw_test_case cfw_test_prop_codec_cases[] = {
    {"prop_hex_roundtrip", test_prop_hex_roundtrip},
    {"prop_base64_roundtrip", test_prop_base64_roundtrip},
    {"prop_base64url_roundtrip", test_prop_base64url_roundtrip},
    {"prop_hex_odd_length_rejected", test_prop_hex_odd_length_rejected},
    {NULL, NULL},
};
