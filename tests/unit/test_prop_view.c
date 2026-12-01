/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

/* Property tests for span/strview primitives: a seeded splitmix64
 * generator drives randomized views and asserts subspan geometry,
 * equality, prefix/suffix, and case-folding invariants.
 * Deterministic seeds print seed/iteration on mismatch. */

#include <cfw/cfw.h>

#include "test_harness.h"

#include <stdio.h>
#include <string.h>

#define CFW_PROP_SEEDS 8
#define CFW_PROP_ITERS 512
#define CFW_PROP_MAX_LEN 96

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

static int test_prop_span_subspan(void)
{
    unsigned char data[CFW_PROP_MAX_LEN];
    size_t seed_i, iter;
    int failures = 0;

    for (seed_i = 0; seed_i < CFW_PROP_SEEDS && failures == 0; seed_i++) {
        cfw_test_prng_t rng;
        rng.state = UINT64_C(0x5AB) + seed_i * UINT64_C(0x9E3779B1);
        for (iter = 0; iter < CFW_PROP_ITERS; iter++) {
            cfw_span_t parent, child;
            size_t len = cfw_test_prng_below(&rng, CFW_PROP_MAX_LEN + 1);
            size_t offset, length;
            cfw_status_t st;

            cfw_test_prng_bytes(&rng, data, len);
            CFW_TEST_ASSERT_EQ(cfw_span_init(&parent, data, len),
                               CFW_OK);
            /* Mix in-range and out-of-range probes. */
            offset = cfw_test_prng_below(&rng, len + 4);
            length = cfw_test_prng_below(&rng, len + 4);
            st = cfw_span_subspan(&parent, offset, length, &child);
            if (offset <= len && length <= len - offset) {
                if (st != CFW_OK || child.size != length ||
                    (length != 0 && child.data != data + offset)) {
                    fprintf(stderr, "prop span in-range mismatch "
                            "seed=%zu iter=%zu len=%zu off=%zu "
                            "ln=%zu st=%d\n",
                            seed_i, iter, len, offset, length, (int)st);
                    failures++;
                    break;
                }
            } else if (st == CFW_OK) {
                fprintf(stderr, "prop span out-of-range accepted "
                        "seed=%zu iter=%zu len=%zu off=%zu ln=%zu\n",
                        seed_i, iter, len, offset, length);
                failures++;
                break;
            }
        }
    }
    return failures;
}

static int test_prop_strview_equal_and_affixes(void)
{
    /* Random byte strings: equal iff identical; nocase iff equal up
     * to ASCII case; prefix/suffix iff the view literally starts or
     * ends with the candidate bytes. */
    unsigned char a[CFW_PROP_MAX_LEN], b[CFW_PROP_MAX_LEN];
    size_t seed_i, iter;
    int failures = 0;

    for (seed_i = 0; seed_i < CFW_PROP_SEEDS && failures == 0; seed_i++) {
        cfw_test_prng_t rng;
        rng.state = UINT64_C(0x5A17) + seed_i * UINT64_C(0x9E3779B1);
        for (iter = 0; iter < CFW_PROP_ITERS; iter++) {
            cfw_strview_t va, vb, vp;
            size_t alen = cfw_test_prng_below(&rng, CFW_PROP_MAX_LEN + 1);
            size_t blen = cfw_test_prng_below(&rng, CFW_PROP_MAX_LEN + 1);
            int eq = -1, eqnc = -1, pre = -1, suf = -1;
            int want_eq, want_nc, want_pre, want_suf;
            size_t i, n;

            cfw_test_prng_bytes(&rng, a, alen);
            cfw_test_prng_bytes(&rng, b, blen);
            /* b is a mutated copy of a prefix of a, or unrelated. */
            if ((iter & 1u) != 0u && alen > 0) {
                n = cfw_test_prng_below(&rng, alen + 1);
                memcpy(b, a, n > blen ? blen : n);
                blen = n > blen ? blen : n;
                for (i = 0; i < blen; i++) {
                    if (cfw_test_prng_below(&rng, 3) == 0) {
                        b[i] ^= 0x20; /* case-flip ASCII letters */
                    }
                }
            }
            va.data = (const char *)a;
            va.size = alen;
            vb.data = (const char *)b;
            vb.size = blen;

            want_eq = alen == blen && memcmp(a, b, alen) == 0;
            want_nc = alen == blen;
            if (want_nc) {
                for (i = 0; i < alen; i++) {
                    unsigned char ca = a[i], cb = b[i];
                    if (ca >= 'A' && ca <= 'Z') ca += 32;
                    if (cb >= 'A' && cb <= 'Z') cb += 32;
                    if (ca != cb) {
                        want_nc = 0;
                        break;
                    }
                }
            }
            /* Prefix/suffix probes use slices of a itself. */
            {
                size_t plen = cfw_test_prng_below(&rng, alen + 1);
                size_t slen = cfw_test_prng_below(&rng, alen + 1);
                int nonprefix = cfw_test_prng_below(&rng, 2) != 0 &&
                                alen > 1;
                vp.data = (const char *)(nonprefix ? a + 1 : a);
                vp.size = nonprefix && plen > 0 ? plen - 1 : plen;
                want_pre = vp.size <= alen &&
                           memcmp(a, vp.data, vp.size) == 0;
                CFW_TEST_ASSERT_EQ(cfw_strview_starts_with(&va, &vp,
                                                           &pre),
                                   CFW_OK);
                if (pre != want_pre) {
                    fprintf(stderr, "prop strview prefix mismatch "
                            "seed=%zu iter=%zu\n", seed_i, iter);
                    failures++;
                    break;
                }
                vp.data = (const char *)(a + (alen - slen));
                vp.size = slen;
                want_suf = 1;
                CFW_TEST_ASSERT_EQ(cfw_strview_ends_with(&va, &vp,
                                                         &suf),
                                   CFW_OK);
                if (suf != want_suf) {
                    fprintf(stderr, "prop strview suffix mismatch "
                            "seed=%zu iter=%zu\n", seed_i, iter);
                    failures++;
                    break;
                }
            }
            CFW_TEST_ASSERT_EQ(cfw_strview_equal(&va, &vb, &eq), CFW_OK);
            CFW_TEST_ASSERT_EQ(cfw_strview_equal_nocase(&va, &vb, &eqnc),
                               CFW_OK);
            if (eq != want_eq || eqnc != want_nc) {
                fprintf(stderr, "prop strview equality mismatch "
                        "seed=%zu iter=%zu alen=%zu blen=%zu "
                        "eq=%d/%d nc=%d/%d\n",
                        seed_i, iter, alen, blen, eq, want_eq, eqnc,
                        want_nc);
                failures++;
                break;
            }
        }
    }
    return failures;
}

const cfw_test_case cfw_test_prop_view_cases[] = {
    {"prop_span_subspan", test_prop_span_subspan},
    {"prop_strview_equal_and_affixes",
     test_prop_strview_equal_and_affixes},
    {NULL, NULL},
};
