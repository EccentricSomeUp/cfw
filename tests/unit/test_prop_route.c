/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

/* Property tests for route matching: a seeded splitmix64 generator
 * builds random "/seg/:param" patterns plus a path that must match
 * them, then asserts the match returns the registered user data,
 * extracts exactly the declared parameters with verbatim (still
 * percent-encoded) values, and that systematic path mutations —
 * literal edits, extra/missing/empty segments, trailing slash —
 * never match. Method mismatches must report the path's method mask
 * via allowed_methods. Deterministic seeds print seed/iteration on
 * mismatch. See docs/testing-roadmap.md. */

#include <cfw/cfw.h>

#include "test_harness.h"
#include "test_prop.h"

#include <stdio.h>
#include <string.h>

#define CFW_PROP_SEEDS 8
#define CFW_PROP_ITERS 256
#define CFW_PROP_MAX_SEGS 4
#define CFW_PROP_SEG_CAP 40

typedef struct {
    int is_param;
    char text[CFW_PROP_SEG_CAP]; /* literal text or param name */
    size_t len;
    char value[CFW_PROP_SEG_CAP]; /* emitted path segment */
    size_t vlen;
} cfw_prop_seg_t;

/* Literal alphabet is deliberately tiny so generated paths collide
 * with mutations often enough to exercise near-miss matching. */
static void cfw_prop_gen_segment(cfw_test_prng_t *rng, int param_idx,
                                 cfw_prop_seg_t *seg)
{
    static const char lit[] = "abcde";
    size_t n;

    memset(seg, 0, sizeof(*seg));
    seg->is_param = param_idx >= 0;
    if (seg->is_param) {
        /* Param names: p0..p3 style, always valid [A-Za-z_][A-Za-z0-9_]*. */
        seg->len = (size_t)snprintf(seg->text, sizeof(seg->text), "p%d",
                                    param_idx);
    } else {
        n = 1 + cfw_test_prng_below(rng, 6);
        for (size_t i = 0; i < n; i++) {
            seg->text[i] = lit[cfw_test_prng_below(rng, sizeof(lit) - 1)];
        }
        seg->text[n] = '\0';
        seg->len = n;
    }
    /* Path value: literals emit their text; params emit 1-4 chars from
     * a small alphabet, sometimes percent-encoded (raw value must be
     * preserved verbatim in the match). */
    if (!seg->is_param) {
        memcpy(seg->value, seg->text, seg->len);
        seg->vlen = seg->len;
        return;
    }
    {
        /* Up to 4 units; each is one literal char or a %XX escape
         * (3 wire bytes). The raw encoded form must be preserved. */
        int units = 1 + (int)cfw_test_prng_below(rng, 4);
        int u;
        size_t w = 0;
        for (u = 0; u < units; u++) {
            if (cfw_test_prng_below(rng, 4) == 0) {
                static const char hexd[] = "0123456789ABCDEF";
                unsigned char c = (unsigned char)('A' +
                    cfw_test_prng_below(rng, 26));
                seg->value[w++] = '%';
                seg->value[w++] = hexd[c >> 4];
                seg->value[w++] = hexd[c & 15];
            } else {
                seg->value[w++] = "xyz01"[cfw_test_prng_below(rng, 5)];
            }
        }
        seg->vlen = w;
        seg->value[w] = '\0';
    }
}

static size_t cfw_prop_build_pattern(const cfw_prop_seg_t *segs, int nseg,
                                     char *out, size_t cap)
{
    size_t pos = 0;
    int i;
    for (i = 0; i < nseg; i++) {
        pos += (size_t)snprintf(out + pos, cap - pos, "/%s%s",
                                segs[i].is_param ? ":" : "",
                                segs[i].text);
    }
    return pos;
}

static size_t cfw_prop_build_path(const cfw_prop_seg_t *segs, int nseg,
                                  char *out, size_t cap)
{
    size_t pos = 0;
    int i;
    for (i = 0; i < nseg; i++) {
        pos += (size_t)snprintf(out + pos, cap - pos, "/%.*s",
                                (int)segs[i].vlen, segs[i].value);
    }
    return pos;
}

static int test_prop_route_match_and_mutations(void)
{
    static const cfw_http_method_t methods[] = {
        CFW_HTTP_METHOD_GET, CFW_HTTP_METHOD_POST, CFW_HTTP_METHOD_HEAD,
    };
    char pattern[CFW_PROP_MAX_SEGS * (CFW_PROP_SEG_CAP + 8) + 2];
    char path[CFW_PROP_MAX_SEGS * (CFW_PROP_SEG_CAP * 3 + 4) + 4];
    char mut[sizeof(path) + 8];
    cfw_prop_seg_t segs[CFW_PROP_MAX_SEGS];
    cfw_arena_t *arena;
    cfw_router_t router;
    cfw_strview_t pview;
    cfw_route_match_t match;
    cfw_route_param_t params[CFW_PROP_MAX_SEGS];
    size_t seed_i, iter;
    int failures = 0;
    int sentinel = 0xC0FFEE;

    for (seed_i = 0; seed_i < CFW_PROP_SEEDS && failures == 0; seed_i++) {
        cfw_test_prng_t rng;
        rng.state = UINT64_C(0xB007) + seed_i * UINT64_C(0x9E3779B1);
        for (iter = 0; iter < CFW_PROP_ITERS; iter++) {
            int nseg = 1 + (int)cfw_test_prng_below(&rng,
                                                    CFW_PROP_MAX_SEGS);
            int nparams = 0;
            int i, pi;
            cfw_http_method_t method;
            size_t plen, hlen;
            int bad = 0;

            for (i = 0; i < nseg; i++) {
                /* ~40% of segments are params, names unique via idx. */
                cfw_prop_gen_segment(&rng,
                                     cfw_test_prng_below(&rng, 10) < 4
                                         ? nparams++
                                         : -1,
                                     &segs[i]);
            }
            plen = cfw_prop_build_pattern(segs, nseg, pattern,
                                          sizeof(pattern));
            hlen = cfw_prop_build_path(segs, nseg, path, sizeof(path));
            method = methods[cfw_test_prng_below(
                &rng, sizeof(methods) / sizeof(methods[0]))];

            arena = cfw_arena_create(8192);
            if (arena == NULL ||
                cfw_router_init(&router, arena) != CFW_OK) {
                failures++;
                break;
            }
            pview.data = pattern;
            pview.size = plen;
            if (cfw_router_add(&router, method, &pview, &sentinel,
                               NULL) != CFW_OK) {
                fprintf(stderr, "prop route add rejected seed=%zu "
                        "iter=%zu pattern=[%.*s]\n",
                        seed_i, iter, (int)plen, pattern);
                cfw_arena_destroy(arena);
                failures++;
                break;
            }
            {
                cfw_strview_t hview;
                hview.data = path;
                hview.size = hlen;
                memset(&match, 0, sizeof(match));
                CFW_TEST_ASSERT_EQ(cfw_router_match(
                                       &router, method, &hview, params,
                                       CFW_PROP_MAX_SEGS, &match),
                                   CFW_OK);
                if (match.route == NULL || match.user != &sentinel ||
                    match.params_written != (size_t)nparams ||
                    match.param_count != (size_t)nparams) {
                    fprintf(stderr, "prop route match failed seed=%zu "
                            "iter=%zu pattern=[%.*s] path=[%.*s] "
                            "route=%p user=%p pw=%zu pc=%zu np=%d\n",
                            seed_i, iter, (int)plen, pattern,
                            (int)hlen, path, (void *)match.route,
                            match.user, match.params_written,
                            match.param_count, nparams);
                    bad = 1;
                }
                /* Each declared param must extract with its emitted
                 * value, findable by name. */
                pi = 0;
                for (i = 0; i < nseg && !bad; i++) {
                    if (!segs[i].is_param) {
                        continue;
                    }
                    if (pi >= (int)match.params_written ||
                        params[pi].name.size != segs[i].len ||
                        memcmp(params[pi].name.data, segs[i].text,
                               segs[i].len) != 0 ||
                        params[pi].value.size != segs[i].vlen ||
                        memcmp(params[pi].value.data, segs[i].value,
                               segs[i].vlen) != 0) {
                        fprintf(stderr, "prop route param %d mismatch "
                                "seed=%zu iter=%zu\n", pi, seed_i, iter);
                        bad = 1;
                        break;
                    }
                    pi++;
                }
                /* Method mismatch: a different concrete method must
                 * not match but must set the allowed-methods bit. */
                if (!bad) {
                    cfw_http_method_t other =
                        method == CFW_HTTP_METHOD_GET
                            ? CFW_HTTP_METHOD_POST
                            : CFW_HTTP_METHOD_GET;
                    memset(&match, 0, sizeof(match));
                    CFW_TEST_ASSERT_EQ(cfw_router_match(
                                           &router, other, &hview, NULL,
                                           0, &match),
                                       CFW_OK);
                    if (match.route != NULL ||
                        (match.allowed_methods & (1u << method)) == 0) {
                        fprintf(stderr, "prop route method-mask "
                                "mismatch seed=%zu iter=%zu method=%d "
                                "mask=%u\n",
                                seed_i, iter, (int)method,
                                match.allowed_methods);
                        bad = 1;
                    }
                }
            }
            /* Negative mutations of the consistent path. */
            if (!bad) {
                static const char *muts[] = {
                    "flip", "extra", "drop", "empty", "trail",
                };
                int m;
                for (m = 0; m < 5 && !bad; m++) {
                    size_t mlen;
                    cfw_strview_t mview;
                    memset(&match, 0, sizeof(match));
                    memcpy(mut, path, hlen);
                    switch (muts[m][0]) {
                    case 'f': /* flip a literal segment's first char */
                        memcpy(mut, path, hlen);
                        mlen = hlen;
                        for (i = 0; i < nseg; i++) {
                            if (!segs[i].is_param) {
                                /* find its '/' in path: segments are
                                 * emitted in order; locate by scanning. */
                                size_t off = 0;
                                int s;
                                for (s = 0; s <= i; s++) {
                                    const char *slash =
                                        memchr(path + off, '/',
                                               hlen - off);
                                    if (slash == NULL) {
                                        break;
                                    }
                                    off = (size_t)(slash - path) + 1;
                                }
                                if (off < mlen) {
                                    mut[off] =
                                        mut[off] == 'a' ? 'b' : 'a';
                                }
                                break;
                            }
                        }
                        break;
                    case 'e': /* append an extra segment */
                        mlen = hlen +
                            (size_t)snprintf(mut + hlen,
                                             sizeof(mut) - hlen,
                                             "/zz");
                        break;
                    case 'd': /* drop the last segment */
                        if (nseg < 2) {
                            continue;
                        }
                        mlen = hlen;
                        {
                            /* truncate at last '/' */
                            size_t last = hlen;
                            while (last > 0 && mut[last - 1] != '/') {
                                last--;
                            }
                            if (last > 0) {
                                last--;
                            }
                            mlen = last;
                        }
                        break;
                    case 'm': /* empty middle segment (//) */
                        if (nseg < 2) {
                            continue;
                        }
                        memcpy(mut, path, hlen);
                        {
                            /* insert '/' after first segment */
                            size_t off = 0;
                            const char *slash =
                                memchr(path, '/', hlen);
                            if (slash != NULL) {
                                off = (size_t)(slash - path) + 1;
                                memmove(mut + off + 1, mut + off,
                                        hlen - off);
                                mut[off] = '/';
                                mlen = hlen + 1;
                            } else {
                                mlen = hlen;
                            }
                        }
                        break;
                    default: /* trailing slash */
                        memcpy(mut, path, hlen);
                        mut[hlen] = '/';
                        mlen = hlen + 1;
                        break;
                    }
                    if (m == 0 && memcmp(mut, path, hlen) == 0 &&
                        mlen == hlen) {
                        continue; /* flip found no literal segment */
                    }
                    mview.data = mut;
                    mview.size = mlen;
                    CFW_TEST_ASSERT_EQ(cfw_router_match(
                                           &router, method, &mview, NULL,
                                           0, &match),
                                       CFW_OK);
                    if (match.route != NULL) {
                        fprintf(stderr, "prop route mutation %s matched "
                                "seed=%zu iter=%zu pattern=[%.*s] "
                                "mut=[%.*s]\n",
                                muts[m], seed_i, iter, (int)plen,
                                pattern, (int)mlen, mut);
                        bad = 1;
                    }
                }
            }
            cfw_arena_destroy(arena);
            if (bad) {
                failures++;
                break;
            }
        }
    }
    return failures;
}

const cfw_test_case cfw_test_prop_route_cases[] = {
    {"prop_route_match_and_mutations",
     test_prop_route_match_and_mutations},
    {NULL, NULL},
};
