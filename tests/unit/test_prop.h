/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

/* Shared helpers for generative property tests: a deterministic
 * splitmix64 PRNG and a minimal-prefix shrinker used to localize
 * counterexamples. All helpers are test-only and header-inline so
 * each property suite can include this without linking extra code. */

#ifndef CFW_TEST_PROP_H
#define CFW_TEST_PROP_H

#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    uint64_t state;
} cfw_test_prng_t;

static inline uint64_t cfw_test_prng_next(cfw_test_prng_t *p)
{
    uint64_t z;
    p->state += UINT64_C(0x9E3779B97F4A7C15);
    z = p->state;
    z = (z ^ (z >> 30)) * UINT64_C(0xBF58476D1CE4E5B9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94D049BB133111EB);
    return z ^ (z >> 31);
}

static inline size_t cfw_test_prng_below(cfw_test_prng_t *p, size_t bound)
{
    return (size_t)(cfw_test_prng_next(p) % (uint64_t)bound);
}

static inline void cfw_test_prng_bytes(cfw_test_prng_t *p,
                                       unsigned char *out, size_t len)
{
    size_t i;
    for (i = 0; i < len; i++) {
        out[i] = (unsigned char)cfw_test_prng_next(p);
    }
}

/* Property predicate: returns nonzero when data[0..len) violates the
 * invariant under test. The same predicate drives the property loop
 * and the shrinker. */
typedef int (*cfw_test_prop_pred_t)(const unsigned char *data,
                                    size_t len, void *ctx);

/* Minimal-prefix shrinker: finds the smallest leading length that
 * still fails and dumps it as hex for reproduction. */
static inline void cfw_test_prop_shrink_prefix(
    const unsigned char *data, size_t len, const char *name,
    cfw_test_prop_pred_t pred, void *ctx)
{
    size_t minlen = len;
    size_t l;
    size_t i;

    for (l = len; l-- > 1;) {
        if (pred(data, l, ctx)) {
            minlen = l;
        }
    }
    fprintf(stderr, "prop %s shrunk to len=%zu hex=", name, minlen);
    for (i = 0; i < minlen; i++) {
        fprintf(stderr, "%02x", data[i]);
    }
    fprintf(stderr, "\n");
}

#endif /* CFW_TEST_PROP_H */
