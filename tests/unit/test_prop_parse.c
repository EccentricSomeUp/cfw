/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

/* Property tests for the URI/query decoders: a seeded splitmix64
 * generator produces structured inputs and asserts decode invariants
 * (identity on escape-free input, exact percent-expansion, query
 * pair splitting). Deterministic seeds print seed/iteration on
 * mismatch. See docs/testing-roadmap.md. */

#include <cfw/cfw.h>

#include "test_harness.h"
#include "test_prop.h"

#include <stdio.h>
#include <string.h>

#define CFW_PROP_SEEDS 8
#define CFW_PROP_ITERS 256
#define CFW_PROP_MAX_LEN 200

/* Printable ASCII except '%' (0x25), which starts an escape. */
static int cfw_test_safe_byte(unsigned char c)
{
    return c >= 0x21 && c <= 0x7E && c != 0x25;
}

static void cfw_test_prng_safe_string(cfw_test_prng_t *p, char *out,
                                      size_t *len)
{
    size_t n = cfw_test_prng_below(p, CFW_PROP_MAX_LEN + 1);
    size_t i = 0;
    while (i < n) {
        unsigned char c = (unsigned char)cfw_test_prng_next(p);
        if (cfw_test_safe_byte(c)) {
            out[i++] = (char)c;
        }
    }
    out[i] = '\0';
    *len = i;
}

static int test_prop_uri_identity(void)
{
    /* Escape-free input must decode to itself, NUL-terminated. */
    char src[CFW_PROP_MAX_LEN + 1];
    char dst[CFW_PROP_MAX_LEN + 2];
    size_t seed_i, iter;
    int failures = 0;

    for (seed_i = 0; seed_i < CFW_PROP_SEEDS && failures == 0; seed_i++) {
        cfw_test_prng_t rng;
        size_t len = 0;
        rng.state = UINT64_C(0x1D3C0DE) + seed_i * UINT64_C(0x9E3779B1);
        for (iter = 0; iter < CFW_PROP_ITERS; iter++) {
            size_t out_len = 0;
            cfw_test_prng_safe_string(&rng, src, &len);
            memset(dst, 0xEE, sizeof(dst));
            CFW_TEST_ASSERT_EQ(cfw_uri_decode(src, len, dst,
                                              sizeof(dst), &out_len,
                                              0),
                               CFW_OK);
            if (out_len != len || memcmp(src, dst, len) != 0 ||
                dst[len] != '\0') {
                fprintf(stderr, "prop uri-identity mismatch seed=%zu "
                        "iter=%zu len=%zu out_len=%zu\n",
                        seed_i, iter, len, out_len);
                failures++;
                break;
            }
        }
    }
    return failures;
}

static int test_prop_uri_percent_expansion(void)
{
    /* Inputs mixing literal safe bytes and valid %HH escapes must
     * decode to exactly the expanded byte stream. */
    static const char hexd[] = "0123456789abcdefABCDEF";
    char src[3 * CFW_PROP_MAX_LEN + 1];
    unsigned char expected[CFW_PROP_MAX_LEN + 1];
    char dst[CFW_PROP_MAX_LEN + 2];
    size_t seed_i, iter;
    int failures = 0;

    for (seed_i = 0; seed_i < CFW_PROP_SEEDS && failures == 0; seed_i++) {
        cfw_test_prng_t rng;
        rng.state = UINT64_C(0x9E37) + seed_i * UINT64_C(0x100000001B3);
        for (iter = 0; iter < CFW_PROP_ITERS; iter++) {
            size_t slen = 0, elen = 0, out_len = 0;
            /* Emit up to CFW_PROP_MAX_LEN output bytes worth of
             * tokens; escapes count as one output byte. */
            while (elen < CFW_PROP_MAX_LEN) {
                if (cfw_test_prng_below(&rng, 4) == 0) {
                    src[slen++] = '%';
                    src[slen++] = hexd[cfw_test_prng_below(&rng, 22)];
                    src[slen++] = hexd[cfw_test_prng_below(&rng, 22)];
                    /* Decode the two hex chars we just emitted. */
                    {
                        unsigned hi = (unsigned)(src[slen - 2] <= '9'
                            ? src[slen - 2] - '0'
                            : (src[slen - 2] | 32) - 'a' + 10);
                        unsigned lo = (unsigned)(src[slen - 1] <= '9'
                            ? src[slen - 1] - '0'
                            : (src[slen - 1] | 32) - 'a' + 10);
                        expected[elen++] = (unsigned char)((hi << 4) | lo);
                    }
                } else {
                    char c;
                    do {
                        c = (char)cfw_test_prng_next(&rng);
                    } while (!cfw_test_safe_byte((unsigned char)c));
                    src[slen++] = c;
                    expected[elen++] = (unsigned char)c;
                }
            }
            src[slen] = '\0';
            memset(dst, 0xEE, sizeof(dst));
            CFW_TEST_ASSERT_EQ(cfw_uri_decode(src, slen, dst,
                                              sizeof(dst), &out_len,
                                              0),
                               CFW_OK);
            if (out_len != elen || memcmp(expected, dst, elen) != 0 ||
                dst[elen] != '\0') {
                fprintf(stderr, "prop uri-pct mismatch seed=%zu "
                        "iter=%zu slen=%zu elen=%zu out_len=%zu\n",
                        seed_i, iter, slen, elen, out_len);
                failures++;
                break;
            }
        }
    }
    return failures;
}

static int test_prop_query_identity_pairs(void)
{
    /* Escape-free "n=v&n=v" queries must split into exactly the
     * generated pairs with verbatim names/values. */
    char query[8 * CFW_PROP_MAX_LEN + 16];
    char scratch[8 * CFW_PROP_MAX_LEN + 32];
    cfw_query_pair_t pairs[32];
    size_t seed_i, iter;
    int failures = 0;

    for (seed_i = 0; seed_i < CFW_PROP_SEEDS && failures == 0; seed_i++) {
        cfw_test_prng_t rng;
        rng.state = UINT64_C(0xC0FFEE11) + seed_i * UINT64_C(0x9E3779B1);
        for (iter = 0; iter < CFW_PROP_ITERS; iter++) {
            cfw_strview_t q;
            size_t count = 0, dropped = 0, pos = 0;
            unsigned npairs = (unsigned)cfw_test_prng_below(&rng, 8);
            cfw_status_t st;
            unsigned pi;
            int bad = 0;

            query[0] = '\0';
            for (pi = 0; pi < npairs; pi++) {
                char name[CFW_PROP_MAX_LEN + 1], value[CFW_PROP_MAX_LEN + 1];
                size_t nl, vl;
                cfw_test_prng_safe_string(&rng, name, &nl);
                cfw_test_prng_safe_string(&rng, value, &vl);
                /* Keep the whole query well under the scratch bound. */
                if (nl > 48) {
                    nl = 48;
                    name[nl] = '\0';
                }
                if (vl > 48) {
                    vl = 48;
                    value[vl] = '\0';
                }
                /* '=' and '&' must not appear inside components;
                 * the safe alphabet already excludes only '%', so
                 * strip them explicitly. */
                {
                    size_t i;
                    for (i = 0; i < nl; i++) {
                        if (name[i] == '=' || name[i] == '&' ||
                            name[i] == '+') {
                            name[i] = 'x';
                        }
                    }
                    for (i = 0; i < vl; i++) {
                        if (value[i] == '=' || value[i] == '&' ||
                            value[i] == '+') {
                            value[i] = 'y';
                        }
                    }
                }
                pos += (size_t)snprintf(query + pos,
                                        sizeof(query) - pos, "%s%s%s",
                                        pi ? "&" : "", name, "=");
                memcpy(query + pos, value, vl);
                pos += vl;
                query[pos] = '\0';
            }
            q.data = query;
            q.size = pos;
            st = cfw_query_parse(&q, pairs, 32, scratch,
                                 sizeof(scratch), &count, &dropped);
            if (st != CFW_OK || count != npairs || dropped != 0) {
                fprintf(stderr, "prop query split mismatch seed=%zu "
                        "iter=%zu npairs=%u count=%zu st=%d\n",
                        seed_i, iter, npairs, count, (int)st);
                failures++;
                break;
            }
            /* Verify each pair's bytes equal the generated
             * components (decode is identity without '%'). */
            {
                size_t off = 0;
                for (pi = 0; pi < npairs && !bad; pi++) {
                    const char *amp = strchr(query + off, '&');
                    size_t seglen = amp ? (size_t)(amp - (query + off))
                                        : strlen(query + off);
                    const char *eq = memchr(query + off, '=', seglen);
                    size_t nl2, vl2;
                    if (eq == NULL) {
                        bad = 1;
                        break;
                    }
                    nl2 = (size_t)(eq - (query + off));
                    vl2 = seglen - nl2 - 1;
                    if (pairs[pi].name.size != nl2 ||
                        memcmp(pairs[pi].name.data, query + off, nl2) ||
                        pairs[pi].value.size != vl2 ||
                        memcmp(pairs[pi].value.data, eq + 1, vl2)) {
                        bad = 1;
                    }
                    off += seglen + (amp ? 1 : 0);
                }
            }
            if (bad) {
                unsigned dj;
                fprintf(stderr, "prop query pair bytes mismatch "
                        "seed=%zu iter=%zu q=[%s] count=%zu\n",
                        seed_i, iter, query, count);
                for (dj = 0; dj < count && dj < 8; dj++) {
                    fprintf(stderr, "  pair%u name=[%.*s] value=[%.*s]\n",
                            dj, (int)pairs[dj].name.size,
                            pairs[dj].name.data ? pairs[dj].name.data : "",
                            (int)pairs[dj].value.size,
                            pairs[dj].value.data ? pairs[dj].value.data : "");
                }
                failures++;
                break;
            }
        }
    }
    return failures;
}

/* RFC 9110 tchar subset for cookie names. */
static int cfw_test_cookie_tchar(unsigned char c)
{
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
        (c >= '0' && c <= '9')) {
        return 1;
    }
    switch (c) {
    case '!': case '#': case '$': case '%': case '&': case '\'':
    case '*': case '+': case '-': case '.': case '^': case '_':
    case '`': case '|': case '~':
        return 1;
    default:
        return 0;
    }
}

/* RFC 6265 cookie-octet: visible ASCII except DQUOTE, comma,
 * semicolon, backslash. */
static int cfw_test_cookie_octet(unsigned char c)
{
    if (c == 0x21 || (c >= 0x23 && c <= 0x2b) ||
        (c >= 0x2d && c <= 0x3a) || (c >= 0x3c && c <= 0x5b) ||
        (c >= 0x5d && c <= 0x7e)) {
        return 1;
    }
    return 0;
}

static int test_prop_cookie_pairs(void)
{
    /* "name=value; name=value" headers must parse into exactly the
     * generated pairs; quoted values lose their DQUOTEs. */
    char header[8 * CFW_PROP_MAX_LEN + 32];
    cfw_cookie_pair_t pairs[16];
    char exp_name[16][32];
    char exp_value[16][40];
    size_t exp_nlen[16], exp_vlen[16];
    size_t seed_i, iter;
    int failures = 0;

    for (seed_i = 0; seed_i < CFW_PROP_SEEDS && failures == 0; seed_i++) {
        cfw_test_prng_t rng;
        rng.state = UINT64_C(0xC00C1E5) + seed_i * UINT64_C(0x9E3779B1);
        for (iter = 0; iter < CFW_PROP_ITERS; iter++) {
            unsigned npairs = 1 + (unsigned)cfw_test_prng_below(&rng, 8);
            size_t pos = 0, count = 0, dropped = 0;
            unsigned pi;
            cfw_strview_t h;
            int bad = 0;

            header[0] = '\0';
            for (pi = 0; pi < npairs; pi++) {
                size_t nl = 0, vl = 0;
                int quoted;
                /* Name: 1..16 tchar chars. */
                {
                    size_t target = 1 + cfw_test_prng_below(&rng, 16);
                    while (nl < target) {
                        unsigned char c;
                        do {
                            c = (unsigned char)cfw_test_prng_next(&rng);
                        } while (!cfw_test_cookie_tchar(c));
                        exp_name[pi][nl++] = (char)c;
                    }
                    exp_name[pi][nl] = '\0';
                }
                /* Value: 0..24 cookie-octets, sometimes DQUOTE-
                 * wrapped (inner bytes must exclude DQUOTE). */
                quoted = cfw_test_prng_below(&rng, 4) == 0;
                while (vl < 24 && cfw_test_prng_below(&rng, 3) != 0) {
                    unsigned char c;
                    do {
                        c = (unsigned char)cfw_test_prng_next(&rng);
                    } while (!cfw_test_cookie_octet(c) ||
                             (quoted && c == '"'));
                    exp_value[pi][vl++] = (char)c;
                }
                exp_value[pi][vl] = '\0';
                exp_nlen[pi] = nl;
                exp_vlen[pi] = vl;
                pos += (size_t)snprintf(header + pos,
                                        sizeof(header) - pos, "%s%s=",
                                        pi ? "; " : "", exp_name[pi]);
                if (quoted) {
                    header[pos++] = '"';
                }
                memcpy(header + pos, exp_value[pi], vl);
                pos += vl;
                if (quoted) {
                    header[pos++] = '"';
                }
                header[pos] = '\0';
            }
            h.data = header;
            h.size = pos;
            CFW_TEST_ASSERT_EQ(cfw_cookie_parse(&h, pairs, 16, &count,
                                                 &dropped),
                               CFW_OK);
            if (count != npairs || dropped != 0) {
                fprintf(stderr, "prop cookie count mismatch seed=%zu "
                        "iter=%zu npairs=%u count=%zu\\n",
                        seed_i, iter, npairs, count);
                failures++;
                break;
            }
            for (pi = 0; pi < npairs; pi++) {
                if (pairs[pi].name.size != exp_nlen[pi] ||
                    memcmp(pairs[pi].name.data, exp_name[pi],
                           exp_nlen[pi]) != 0 ||
                    pairs[pi].value.size != exp_vlen[pi] ||
                    memcmp(pairs[pi].value.data, exp_value[pi],
                           exp_vlen[pi]) != 0) {
                    bad = 1;
                }
            }
            if (bad) {
                fprintf(stderr, "prop cookie pair bytes mismatch "
                        "seed=%zu iter=%zu\\n", seed_i, iter);
                failures++;
                break;
            }
        }
    }
    return failures;
}

/* Deterministic chunked round-trip used for shrinking: fixed
 * chunk size and fixed feed pieces keep the predicate stable while
 * the body prefix varies. */
static int cfw_prop_chunked_pred(const unsigned char *body,
                                 size_t blen, void *ctx)
{
    (void)ctx;
    char wire[4 * 320 + 256];
    unsigned char got[320 + 16];
    cfw_http_chunked_decoder_t decoder;
    size_t wpos = 0, off = 0, glen = 0;
    int finished = 0;

    {
        size_t coff = 0;
        while (coff < blen) {
            size_t clen = blen - coff > 37 ? 37 : blen - coff;
            wpos += (size_t)snprintf(wire + wpos,
                                     sizeof(wire) - wpos, "%zx\r\n",
                                     clen);
            memcpy(wire + wpos, body + coff, clen);
            wpos += clen;
            memcpy(wire + wpos, "\r\n", 2);
            wpos += 2;
            coff += clen;
        }
        memcpy(wire + wpos, "0\r\nX-T: v\r\n\r\n", 13);
        wpos += 13;
    }
    cfw_http_chunked_decoder_init(&decoder);
    while (!finished) {
        cfw_span_t input, output;
        size_t consumed = 0, piece;
        if (off >= wpos) {
            return 1;
        }
        piece = wpos - off > 13 ? 13 : wpos - off;
        cfw_span_init(&input, wire + off, piece);
        if (cfw_http_chunked_decode(&decoder, &input, &output,
                                    &consumed, &finished) != CFW_OK) {
            return 1;
        }
        if (output.size > 0) {
            if (glen + output.size > sizeof(got)) {
                return 1;
            }
            memcpy(got + glen, output.data, output.size);
            glen += output.size;
        }
        if (consumed == 0 && output.size == 0 && !finished) {
            return 1;
        }
        off += consumed;
    }
    return glen != blen || memcmp(body, got, blen) != 0;
}

static int test_prop_chunked_roundtrip(void)
{
    /* Random bodies chunked-encoded with random chunk sizes must
     * decode back byte-identically even when the decoder is fed in
     * random-sized pieces. */
    unsigned char body[320];
    char wire[4 * sizeof(body) + 256];
    unsigned char got[sizeof(body) + 16];
    size_t seed_i, iter;
    int failures = 0;

    for (seed_i = 0; seed_i < CFW_PROP_SEEDS && failures == 0; seed_i++) {
        cfw_test_prng_t rng;
        rng.state = UINT64_C(0xC0C4ED) + seed_i * UINT64_C(0x9E3779B1);
        for (iter = 0; iter < CFW_PROP_ITERS / 4; iter++) {
            cfw_http_chunked_decoder_t decoder;
            size_t blen, wpos = 0, off = 0, glen = 0;
            int finished = 0, bad = 0;

            blen = cfw_test_prng_below(&rng, sizeof(body) + 1);
            {
                size_t i;
                for (i = 0; i < blen; i++) {
                    body[i] = (unsigned char)cfw_test_prng_next(&rng);
                }
            }
            /* Encode: random chunk sizes, optional simple trailer. */
            {
                size_t coff = 0;
                while (coff < blen) {
                    size_t clen = 1 + cfw_test_prng_below(
                        &rng, blen - coff > 173 ? 173 : blen - coff);
                    wpos += (size_t)snprintf(wire + wpos,
                                             sizeof(wire) - wpos,
                                             "%zx\r\n", clen);
                    memcpy(wire + wpos, body + coff, clen);
                    wpos += clen;
                    memcpy(wire + wpos, "\r\n", 2);
                    wpos += 2;
                    coff += clen;
                }
                if (cfw_test_prng_below(&rng, 2) == 0) {
                    memcpy(wire + wpos, "0\r\nX-T: v\r\n\r\n", 13);
                    wpos += 13;
                } else {
                    memcpy(wire + wpos, "0\r\n\r\n", 5);
                    wpos += 5;
                }
            }
            cfw_http_chunked_decoder_init(&decoder);
            while (!finished) {
                cfw_span_t input, output;
                size_t consumed = 0;
                size_t piece;
                if (off >= wpos) {
                    bad = 1;
                    break;
                }
                piece = 1 + cfw_test_prng_below(&rng, wpos - off);
                if (piece > wpos - off) {
                    piece = wpos - off;
                }
                cfw_span_init(&input, wire + off, piece);
                if (cfw_http_chunked_decode(&decoder, &input, &output,
                                            &consumed, &finished) !=
                    CFW_OK) {
                    bad = 1;
                    break;
                }
                if (output.size > 0) {
                    if (glen + output.size > sizeof(got)) {
                        bad = 1;
                        break;
                    }
                    memcpy(got + glen, output.data, output.size);
                    glen += output.size;
                }
                if (consumed == 0 && output.size == 0 && !finished) {
                    /* Decoder needs more input than this piece held;
                     * advance anyway — the loop refed the tail. */
                    bad = 1;
                    break;
                }
                off += consumed;
            }
            if (bad || glen != blen ||
                memcmp(body, got, blen) != 0) {
                fprintf(stderr, "prop chunked mismatch seed=%zu "
                        "iter=%zu blen=%zu glen=%zu bad=%d fin=%d\n",
                        seed_i, iter, blen, glen, bad, finished);
                if (!bad) {
                    cfw_test_prop_shrink_prefix(
                        body, blen, "chunked",
                        cfw_prop_chunked_pred, NULL);
                }
                failures++;
                break;
            }
        }
    }
    return failures;
}

static int cfw_test_prop_memmem(const char *hay, size_t hlen,
                                const char *needle, size_t nlen)
{
    size_t i;
    if (nlen > hlen) {
        return 0;
    }
    for (i = 0; i + nlen <= hlen; i++) {
        if (memcmp(hay + i, needle, nlen) == 0) {
            return 1;
        }
    }
    return 0;
}

static int test_prop_multipart_parts(void)
{
    /* Generated multipart bodies must parse into exactly the
     * emitted parts: names, filenames, content types, and raw
     * bodies all verified byte-for-byte. */
    static const char *ctypes[] = {
        "text/plain", "application/octet-stream", "image/png",
    };
    char wire[8 * 1024];
    char scratch[8 * 1024];
    unsigned char pbody[6][80];
    char pname[6][16], pfile[6][24];
    const char *pct[6];
    size_t pblen[6];
    cfw_multipart_part_t parts[8];
    size_t seed_i, iter;
    int failures = 0;

    for (seed_i = 0; seed_i < CFW_PROP_SEEDS && failures == 0; seed_i++) {
        cfw_test_prng_t rng;
        rng.state = UINT64_C(0xA9C4D) + seed_i * UINT64_C(0x9E3779B1);
        for (iter = 0; iter < CFW_PROP_ITERS / 4; iter++) {
            const char *boundary = "XyZ9bNd";
            unsigned nparts = 1 + (unsigned)cfw_test_prng_below(&rng, 6);
            size_t wpos = 0, count = 0, dropped = 0;
            cfw_span_t body;
            cfw_strview_t bnd;
            int skip = 0, bad = 0;
            unsigned pi;

            /* Emit parts; part bodies must never contain the
             * delimiter sequence (RFC 2046 requirement). */
            for (pi = 0; pi < nparts && !skip; pi++) {
                size_t nl = 1 + cfw_test_prng_below(&rng, 12);
                size_t i;
                for (i = 0; i < nl; i++) {
                    static const char nc[] =
                        "abcdefghijklmnopqrstuvwxyz"
                        "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-";
                    pname[pi][i] = nc[cfw_test_prng_below(&rng,
                                                         sizeof(nc) - 1)];
                }
                pname[pi][nl] = '\0';
                pblen[pi] = cfw_test_prng_below(&rng, sizeof(pbody[pi]));
                for (i = 0; i < pblen[pi]; i++) {
                    pbody[pi][i] =
                        (unsigned char)cfw_test_prng_next(&rng);
                }
                /* Guaranteed-unique check: bodies are random, so a
                 * delimiter collision is ~impossible; skip the case
                 * rather than assert if the PRNG ever produces one. */
                {
                    char delim[32];
                    size_t dn = (size_t)snprintf(delim, sizeof(delim),
                                                 "\r\n--%s", boundary);
                    if (cfw_test_prop_memmem(
                            (const char *)pbody[pi], pblen[pi],
                            delim, dn)) {
                        skip = 1;
                    }
                }
                pct[pi] = cfw_test_prng_below(&rng, 4) == 0
                              ? NULL
                              : ctypes[cfw_test_prng_below(
                                    &rng, sizeof(ctypes) /
                                               sizeof(ctypes[0]))];
                {
                    size_t fl = cfw_test_prng_below(&rng, 3);
                    if (fl == 0) {
                        size_t fi;
                        for (fi = 0; fi < 12; fi++) {
                            static const char fc[] =
                                "abcdefghijklmnopqrstuvwxyz"
                                "0123456789_.";
                            pfile[pi][fi] = fc[cfw_test_prng_below(
                                &rng, sizeof(fc) - 1)];
                        }
                        pfile[pi][12] = '\0';
                    } else {
                        pfile[pi][0] = '\0';
                    }
                }
            }
            if (skip) {
                continue;
            }
            /* Assemble the wire body. */
            for (pi = 0; pi < nparts; pi++) {
                wpos += (size_t)snprintf(wire + wpos,
                                         sizeof(wire) - wpos,
                                         "--%s\r\n"
                                         "Content-Disposition: "
                                         "form-data; name=\"%s\"",
                                         boundary, pname[pi]);
                if (pfile[pi][0] != '\0') {
                    wpos += (size_t)snprintf(
                        wire + wpos, sizeof(wire) - wpos,
                        "; filename=\"%s\"", pfile[pi]);
                }
                memcpy(wire + wpos, "\r\n", 2);
                wpos += 2;
                if (pct[pi] != NULL) {
                    wpos += (size_t)snprintf(
                        wire + wpos, sizeof(wire) - wpos,
                        "Content-Type: %s\r\n", pct[pi]);
                }
                memcpy(wire + wpos, "\r\n", 2);
                wpos += 2;
                memcpy(wire + wpos, pbody[pi], pblen[pi]);
                wpos += pblen[pi];
                memcpy(wire + wpos, "\r\n", 2);
                wpos += 2;
            }
            wpos += (size_t)snprintf(wire + wpos, sizeof(wire) - wpos,
                                     "--%s--\r\n", boundary);
            cfw_span_init(&body, wire, wpos);
            bnd.data = boundary;
            bnd.size = strlen(boundary);
            CFW_TEST_ASSERT_EQ(cfw_multipart_parse(
                                   &body, &bnd, parts, 8, scratch,
                                   sizeof(scratch), &count, &dropped),
                               CFW_OK);
            if (count != nparts || dropped != 0) {
                fprintf(stderr, "prop multipart count mismatch "
                        "seed=%zu iter=%zu nparts=%u count=%zu\\n",
                        seed_i, iter, nparts, count);
                failures++;
                break;
            }
            for (pi = 0; pi < nparts && !bad; pi++) {
                if (parts[pi].name.size != strlen(pname[pi]) ||
                    memcmp(parts[pi].name.data, pname[pi],
                           strlen(pname[pi])) != 0 ||
                    parts[pi].body.size != pblen[pi] ||
                    memcmp(parts[pi].body.data, pbody[pi],
                           pblen[pi]) != 0) {
                    bad = 1;
                }
                if (pfile[pi][0] != '\0' &&
                    (parts[pi].filename.size != strlen(pfile[pi]) ||
                     memcmp(parts[pi].filename.data, pfile[pi],
                            strlen(pfile[pi])) != 0)) {
                    bad = 1;
                }
                if (pct[pi] != NULL &&
                    (parts[pi].content_type.size != strlen(pct[pi]) ||
                     memcmp(parts[pi].content_type.data, pct[pi],
                            strlen(pct[pi])) != 0)) {
                    bad = 1;
                }
            }
            if (bad) {
                fprintf(stderr, "prop multipart part bytes mismatch "
                        "seed=%zu iter=%zu\\n", seed_i, iter);
                failures++;
                break;
            }
        }
    }
    return failures;
}

const cfw_test_case cfw_test_prop_parse_cases[] = {
    {"prop_uri_identity", test_prop_uri_identity},
    {"prop_uri_percent_expansion", test_prop_uri_percent_expansion},
    {"prop_query_identity_pairs", test_prop_query_identity_pairs},
    {"prop_cookie_pairs", test_prop_cookie_pairs},
    {"prop_chunked_roundtrip", test_prop_chunked_roundtrip},
    {"prop_multipart_parts", test_prop_multipart_parts},
    {NULL, NULL},
};
