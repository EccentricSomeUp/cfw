/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

/* Property tests for HTTP head serialization: a seeded splitmix64
 * generator builds random request/response heads, formats them with
 * cfw_http_{request,response}_head_format, parses the bytes back with
 * cfw_http_{request,response}_head_parse, and asserts every field —
 * method, target, version, status, and each header name/value —
 * round-trips byte-exactly. Deterministic seeds print seed/iteration
 * on mismatch. See docs/testing-roadmap.md. */

#include <cfw/cfw.h>

#include "test_harness.h"
#include "test_prop.h"

#include <stdio.h>
#include <string.h>

#define CFW_PROP_SEEDS 8
#define CFW_PROP_ITERS 256
#define CFW_PROP_MAX_HEADERS 8

static const cfw_http_method_t cfw_prop_methods[] = {
    CFW_HTTP_METHOD_GET,   CFW_HTTP_METHOD_HEAD,  CFW_HTTP_METHOD_POST,
    CFW_HTTP_METHOD_PUT,   CFW_HTTP_METHOD_DELETE, CFW_HTTP_METHOD_OPTIONS,
    CFW_HTTP_METHOD_PATCH,
};

static const cfw_http_status_t cfw_prop_statuses[] = {
    CFW_HTTP_STATUS_OK,                CFW_HTTP_STATUS_CREATED,
    CFW_HTTP_STATUS_NO_CONTENT,        CFW_HTTP_STATUS_MOVED_PERMANENTLY,
    CFW_HTTP_STATUS_NOT_MODIFIED,      CFW_HTTP_STATUS_BAD_REQUEST,
    CFW_HTTP_STATUS_NOT_FOUND,         CFW_HTTP_STATUS_INTERNAL_SERVER_ERROR,
};

/* RFC 7230 token characters for header names. */
static int cfw_prop_token_char(unsigned char c)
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

/* field-content characters: HTAB, SP, VCHAR. NUL, other CTLs, DEL,
 * and obs-text are excluded — the serializer is stricter than the
 * parser here, so the generator stays inside the shared grammar. */
static int cfw_prop_field_char(unsigned char c)
{
    return c == 0x09 || c == 0x20 || (c >= 0x21 && c <= 0x7E);
}

static void cfw_prop_gen_name(cfw_test_prng_t *rng, char *out,
                              size_t *len)
{
    size_t n = 1 + cfw_test_prng_below(rng, 12);
    size_t i = 0;
    while (i < n) {
        unsigned char c = (unsigned char)cfw_test_prng_next(rng);
        if (cfw_prop_token_char(c)) {
            out[i++] = (char)c;
        }
    }
    out[i] = '\0';
    *len = i;
}

static void cfw_prop_gen_value(cfw_test_prng_t *rng, char *out,
                               size_t *len)
{
    /* Length 1..24; leading/trailing OWS is generated too — the
     * formatter must reproduce whatever the parser accepts. */
    size_t n = 1 + cfw_test_prng_below(rng, 24);
    size_t i = 0;
    while (i < n) {
        unsigned char c = (unsigned char)cfw_test_prng_next(rng);
        if (cfw_prop_field_char(c)) {
            out[i++] = (char)c;
        }
    }
    out[i] = '\0';
    *len = i;
}

/* The parser trims leading/trailing OWS (SP/HTAB) from field values;
 * mirror that on the generated expectation. */
static void cfw_prop_trim_value(char *v, size_t *len)
{
    size_t start = 0;
    while (start < *len && (v[start] == ' ' || v[start] == '\t')) {
        start++;
    }
    while (*len > start &&
           (v[*len - 1] == ' ' || v[*len - 1] == '\t')) {
        (*len)--;
    }
    if (start != 0) {
        *len -= start;
        memmove(v, v + start, *len + 1);
    }
    v[*len] = '\0';
}

/* Compares the parsed header block against the generated headers by
 * iterating cfw_http_headers_next. Returns nonzero on mismatch. */
static int cfw_prop_headers_match(const cfw_strview_t *block,
                                  const cfw_http_header_t *want,
                                  size_t want_count, const char *what,
                                  size_t seed_i, size_t iter)
{
    cfw_strview_t cursor = *block;
    size_t byte_cursor = 0;
    size_t idx = 0;
    int done = 0;

    for (;;) {
        cfw_http_header_t got;
        cfw_status_t st = cfw_http_headers_next(&cursor, &byte_cursor,
                                                &got, &done);
        if (st != CFW_OK) {
            fprintf(stderr, "prop httpfmt %s headers_next error "
                    "seed=%zu iter=%zu st=%d\n", what, seed_i, iter,
                    (int)st);
            return 1;
        }
        if (done) {
            break;
        }
        if (idx >= want_count ||
            got.name.size != want[idx].name.size ||
            memcmp(got.name.data, want[idx].name.data,
                   want[idx].name.size) != 0 ||
            got.value.size != want[idx].value.size ||
            memcmp(got.value.data, want[idx].value.data,
                   want[idx].value.size) != 0) {
            fprintf(stderr, "prop httpfmt %s header %zu mismatch "
                    "seed=%zu iter=%zu\n", what, idx, seed_i, iter);
            return 1;
        }
        idx++;
    }
    if (idx != want_count) {
        fprintf(stderr, "prop httpfmt %s header count %zu != %zu "
                "seed=%zu iter=%zu\n", what, idx, want_count, seed_i,
                iter);
        return 1;
    }
    return 0;
}

static int test_prop_request_head_roundtrip(void)
{
    static const char *target_chars =
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
        "0123456789-._~:/?#[]@!$&'()*+,;=%";
    char target[96];
    char names[CFW_PROP_MAX_HEADERS][16];
    char values[CFW_PROP_MAX_HEADERS][32];
    cfw_http_header_t headers[CFW_PROP_MAX_HEADERS];
    char wire[4096];
    size_t seed_i, iter;
    int failures = 0;

    for (seed_i = 0; seed_i < CFW_PROP_SEEDS && failures == 0; seed_i++) {
        cfw_test_prng_t rng;
        rng.state = UINT64_C(0xFEED) + seed_i * UINT64_C(0x9E3779B1);
        for (iter = 0; iter < CFW_PROP_ITERS; iter++) {
            cfw_http_method_t method = cfw_prop_methods[
                cfw_test_prng_below(&rng,
                                    sizeof(cfw_prop_methods) /
                                        sizeof(cfw_prop_methods[0]))];
            cfw_http_version_t version = {
                (uint8_t)cfw_test_prng_below(&rng, 3) + 1,
                (uint8_t)cfw_test_prng_below(&rng, 2) == 0 ? 0 : 1,
            };
            cfw_strview_t tview;
            cfw_strview_t wire_view;
            cfw_http_request_head_t parsed;
            size_t nh = cfw_test_prng_below(&rng, CFW_PROP_MAX_HEADERS);
            size_t written = 0, tlen, i;
            int bad = 0;

            /* Target: "/"-prefixed path, sometimes absolute-form. */
            tlen = 1;
            target[0] = '/';
            if (cfw_test_prng_below(&rng, 4) == 0) {
                /* absolute-form prefix */
                tlen = (size_t)snprintf(target, sizeof(target),
                                        "http://example.test");
            }
            while (tlen < sizeof(target) - 1 &&
                   cfw_test_prng_below(&rng, 3) != 0) {
                target[tlen++] = target_chars[
                    cfw_test_prng_below(
                        &rng, sizeof(target_chars) - 1)];
            }
            target[tlen] = '\0';
            tview.data = target;
            tview.size = tlen;

            for (i = 0; i < nh; i++) {
                size_t nl, vl;
                cfw_prop_gen_name(&rng, names[i], &nl);
                cfw_prop_gen_value(&rng, values[i], &vl);
                cfw_prop_trim_value(values[i], &vl);
                headers[i].name.data = names[i];
                headers[i].name.size = nl;
                headers[i].value.data = values[i];
                headers[i].value.size = vl;
            }

            {
                cfw_status_t fst = cfw_http_request_head_format(
                    method, &tview, &version, headers, nh, wire,
                    sizeof(wire), &written);
                if (fst != CFW_OK) {
                    char tb[256];
                    size_t tn;
                    size_t hi;
                    fprintf(stderr, "fmt req rejected seed=%zu iter=%zu "
                            "nh=%zu method=%d target=[%.*s] ver=%u.%u\n",
                            seed_i, iter, nh, (int)method,
                            (int)tview.size, tview.data,
                            (unsigned)version.major,
                            (unsigned)version.minor);
                    for (hi = 0; hi < nh; hi++) {
                        cfw_status_t hs = cfw_http_header_line_format(
                            &headers[hi].name, &headers[hi].value, tb,
                            sizeof(tb), &tn);
                        fprintf(stderr,
                                "  h%zu st=%d name=[%.*s] value=[%.*s]\n",
                                hi, (int)hs,
                                (int)headers[hi].name.size,
                                headers[hi].name.data,
                                (int)headers[hi].value.size,
                                headers[hi].value.data);
                    }
                }
                CFW_TEST_ASSERT_EQ(fst, CFW_OK);
            }
            wire_view.data = wire;
            wire_view.size = written;
            memset(&parsed, 0, sizeof(parsed));
            CFW_TEST_ASSERT_EQ(cfw_http_request_head_parse(&wire_view,
                                                           &parsed),
                               CFW_OK);
            if (parsed.request_line.method != method ||
                parsed.request_line.target.size != tview.size ||
                memcmp(parsed.request_line.target.data, tview.data,
                       tview.size) != 0 ||
                parsed.request_line.version.major != version.major ||
                parsed.request_line.version.minor != version.minor) {
                fprintf(stderr, "prop req-head line mismatch seed=%zu "
                        "iter=%zu\n", seed_i, iter);
                bad = 1;
            }
            if (!bad && cfw_prop_headers_match(&parsed.headers, headers,
                                               nh, "req", seed_i,
                                               iter)) {
                bad = 1;
            }
            if (bad) {
                failures++;
                break;
            }
        }
    }
    return failures;
}

static int test_prop_response_head_roundtrip(void)
{
    char names[CFW_PROP_MAX_HEADERS][16];
    char values[CFW_PROP_MAX_HEADERS][32];
    cfw_http_header_t headers[CFW_PROP_MAX_HEADERS];
    char wire[4096];
    size_t seed_i, iter;
    int failures = 0;

    for (seed_i = 0; seed_i < CFW_PROP_SEEDS && failures == 0; seed_i++) {
        cfw_test_prng_t rng;
        rng.state = UINT64_C(0x5EED) + seed_i * UINT64_C(0x9E3779B1);
        for (iter = 0; iter < CFW_PROP_ITERS; iter++) {
            cfw_http_version_t version = {
                (uint8_t)cfw_test_prng_below(&rng, 3) + 1,
                (uint8_t)cfw_test_prng_below(&rng, 2) == 0 ? 0 : 1,
            };
            cfw_http_status_t status = cfw_prop_statuses[
                cfw_test_prng_below(&rng,
                                    sizeof(cfw_prop_statuses) /
                                        sizeof(cfw_prop_statuses[0]))];
            cfw_strview_t wire_view;
            cfw_http_response_head_t parsed;
            size_t nh = cfw_test_prng_below(&rng, CFW_PROP_MAX_HEADERS);
            size_t written = 0, i;
            int bad = 0;

            for (i = 0; i < nh; i++) {
                size_t nl, vl;
                cfw_prop_gen_name(&rng, names[i], &nl);
                cfw_prop_gen_value(&rng, values[i], &vl);
                cfw_prop_trim_value(values[i], &vl);
                headers[i].name.data = names[i];
                headers[i].name.size = nl;
                headers[i].value.data = values[i];
                headers[i].value.size = vl;
            }

            {
                cfw_status_t fst = cfw_http_response_head_format(
                    &version, status, headers, nh, wire, sizeof(wire),
                    &written);
                if (fst != CFW_OK) {
                    fprintf(stderr, "fmt resp rejected seed=%zu iter=%zu "
                            "nh=%zu status=%u\n", seed_i, iter, nh,
                            (unsigned)status);
                    for (i = 0; i < nh; i++) {
                        fprintf(stderr, "  h%zu name=[%.*s] value=[%.*s]\n",
                                i, (int)headers[i].name.size,
                                headers[i].name.data,
                                (int)headers[i].value.size,
                                headers[i].value.data);
                    }
                }
                CFW_TEST_ASSERT_EQ(fst, CFW_OK);
            }
            wire_view.data = wire;
            wire_view.size = written;
            memset(&parsed, 0, sizeof(parsed));
            CFW_TEST_ASSERT_EQ(cfw_http_response_head_parse(&wire_view,
                                                            &parsed),
                               CFW_OK);
            if (parsed.version.major != version.major ||
                parsed.version.minor != version.minor ||
                parsed.status_code != (uint32_t)status) {
                fprintf(stderr, "prop resp-head line mismatch seed=%zu "
                        "iter=%zu status=%u got=%u\n", seed_i, iter,
                        (unsigned)status, parsed.status_code);
                bad = 1;
            }
            if (!bad && cfw_prop_headers_match(&parsed.headers, headers,
                                               nh, "resp", seed_i,
                                               iter)) {
                bad = 1;
            }
            if (bad) {
                failures++;
                break;
            }
        }
    }
    return failures;
}

const cfw_test_case cfw_test_prop_httpfmt_cases[] = {
    {"prop_request_head_roundtrip", test_prop_request_head_roundtrip},
    {"prop_response_head_roundtrip", test_prop_response_head_roundtrip},
    {NULL, NULL},
};
