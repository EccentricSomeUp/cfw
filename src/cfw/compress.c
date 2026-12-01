/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#include "private/compress.h"

#include <cfw/cfw_config.h>

#include <stdint.h>
#include <string.h>

#if CFW_HAVE_ZLIB
    #include <zlib.h>
#endif

/* --- Accept-Encoding negotiation (ADR 0119) ---
 *
 * Only gzip is supported. An element accepts gzip when its token is
 * "gzip" (case-insensitive) or "*" with q != 0, unless an explicit
 * "gzip" element carries q=0 — mirroring the precedence rules the
 * static precompressed path (static.c, ADR 0085) already applies.
 * Element grammar matches that parser: comma-separated tokens with
 * optional ";param=value" sections; only a well-formed all-zero
 * numeric q rejects. */

static int cfw_compress_ieq(const unsigned char *tok, size_t len,
                            const char *word)
{
    size_t i;
    for (i = 0; i < len; i++) {
        unsigned char a = tok[i];
        unsigned char b = (unsigned char)word[i];
        if (a >= 'A' && a <= 'Z') {
            a = (unsigned char)(a - 'A' + 'a');
        }
        if (b >= 'A' && b <= 'Z') {
            b = (unsigned char)(b - 'A' + 'a');
        }
        if (a != b) {
            return 0;
        }
    }
    return word[len] == '\0';
}

/* Scans one element's parameter section for a q parameter whose
 * value is numerically zero. `p` points at the first ';' or ','
 * after the token (or at end). Returns 1 on q=0. */
static int cfw_compress_qzero(const unsigned char *p,
                              const unsigned char *end)
{
    while (p < end && *p == ';') {
        const unsigned char *seg;
        const unsigned char *seg_end;
        const unsigned char *v;
        const unsigned char *vend;
        int saw_digit = 0;
        int nonzero = 0;

        p++; /* consume ';' */
        seg = p;
        while (p < end && *p != ';' && *p != ',') {
            p++;
        }
        seg_end = p;
        while (seg < seg_end && (*seg == ' ' || *seg == '\t')) {
            seg++;
        }
        while (seg_end > seg &&
               (seg_end[-1] == ' ' || seg_end[-1] == '\t')) {
            seg_end--;
        }
        if ((size_t)(seg_end - seg) < 2 ||
            !((seg[0] == 'q' || seg[0] == 'Q') && seg[1] == '=')) {
            continue;
        }
        v = seg + 2;
        while (v < seg_end && (*v == ' ' || *v == '\t')) {
            v++;
        }
        vend = seg_end;
        while (vend > v && (vend[-1] == ' ' || vend[-1] == '\t')) {
            vend--;
        }
        while (v < vend &&
               ((*v >= '0' && *v <= '9') || *v == '.')) {
            if (*v >= '1' && *v <= '9') {
                nonzero = 1;
            }
            if (*v >= '0' && *v <= '9') {
                saw_digit = 1;
            }
            v++;
        }
        if (saw_digit && !nonzero && v == vend) {
            return 1;
        }
        return 0;
    }
    return 0;
}

int cfw_compress_accepts_gzip(const cfw_http_request_head_t *head)
{
    cfw_strview_t block;
    cfw_strview_t value;
    size_t cursor = 0;
    int gzip_ok = 0;
    int gzip_rejected = 0;
    int star_ok = 0;

    if (head == NULL) {
        return 0;
    }
    block = head->headers;
    for (;;) {
        cfw_http_header_t field;
        int done = 0;
        cfw_strview_t ae_name;
        int is_ae = 0;

        if (cfw_http_headers_next(&block, &cursor, &field, &done) !=
                CFW_OK ||
            done) {
            break;
        }
        cfw_strview_from_cstr(&ae_name, "accept-encoding");
        if (cfw_strview_equal_nocase(&field.name, &ae_name,
                                     &is_ae) != CFW_OK ||
            !is_ae) {
            continue;
        }
        value = field.value;

        /* Parse this element list; multiple Accept-Encoding fields
         * are combined (any accept wins unless explicitly rejected). */
        {
            const unsigned char *p =
                (const unsigned char *)value.data;
            const unsigned char *end = p + value.size;
            while (p < end) {
                const unsigned char *tok;
                const unsigned char *tok_end;
                int qzero;

                while (p < end &&
                       (*p == ' ' || *p == '\t' || *p == ',')) {
                    p++;
                }
                if (p >= end) {
                    break;
                }
                tok = p;
                while (p < end && *p != ',' && *p != ';') {
                    p++;
                }
                tok_end = p;
                while (tok_end > tok &&
                       (tok_end[-1] == ' ' || tok_end[-1] == '\t')) {
                    tok_end--;
                }
                qzero = cfw_compress_qzero(p, end);
                while (p < end && *p != ',') {
                    p++;
                }
                if (p < end) {
                    p++;
                }

                if (cfw_compress_ieq(tok, (size_t)(tok_end - tok),
                                     "gzip")) {
                    if (qzero) {
                        gzip_rejected = 1;
                    } else {
                        gzip_ok = 1;
                    }
                } else if (cfw_compress_ieq(tok,
                                            (size_t)(tok_end - tok),
                                            "*")) {
                    if (!qzero) {
                        star_ok = 1;
                    }
                }
            }
        }
    }
    if (gzip_rejected) {
        return 0;
    }
    return gzip_ok || star_ok;
}

/* --- response rewriting (zlib builds only) --- */

#if CFW_HAVE_ZLIB

static int cfw_compress_header_is(const cfw_response_t *res,
                                  const char *name)
{
    cfw_strview_t want;
    size_t i;
    cfw_strview_from_cstr(&want, name);
    for (i = 0; i < res->header_count; i++) {
        int eq = 0;
        if (cfw_strview_equal_nocase(&res->headers[i].name, &want,
                                     &eq) == CFW_OK &&
            eq) {
            return 1;
        }
    }
    return 0;
}

/* Returns nonzero when some Vary field already lists
 * accept-encoding (case-insensitive token match). */
static int cfw_compress_vary_has_ae(const cfw_response_t *res)
{
    size_t i;
    for (i = 0; i < res->header_count; i++) {
        cfw_strview_t name = res->headers[i].name;
        cfw_strview_t value = res->headers[i].value;
        cfw_strview_t want_name;
        const unsigned char *p;
        const unsigned char *end;
        int is_vary = 0;

        cfw_strview_from_cstr(&want_name, "vary");
        if (cfw_strview_equal_nocase(&name, &want_name, &is_vary) !=
                CFW_OK ||
            !is_vary) {
            continue;
        }
        p = (const unsigned char *)value.data;
        end = p + value.size;
        while (p < end) {
            const unsigned char *tok;
            const unsigned char *tok_end;
            while (p < end && (*p == ' ' || *p == '\t' || *p == ',')) {
                p++;
            }
            if (p >= end) {
                break;
            }
            tok = p;
            while (p < end && *p != ',') {
                p++;
            }
            tok_end = p;
            while (tok_end > tok &&
                   (tok_end[-1] == ' ' || tok_end[-1] == '\t')) {
                tok_end--;
            }
            if (cfw_compress_ieq(tok, (size_t)(tok_end - tok),
                                 "accept-encoding")) {
                return 1;
            }
        }
    }
    return 0;
}

static int cfw_compress_add(cfw_response_t *res, const char *name,
                            const char *value)
{
    cfw_strview_t n, v;
    cfw_strview_from_cstr(&n, name);
    cfw_strview_from_cstr(&v, value);
    return cfw_response_header_add(res, &n, &v) == CFW_OK;
}

/* Compresses src into dst (replaced). Returns nonzero on success.
 * Bodies larger than UINT_MAX stay identity: deflate's avail_in is
 * uInt and a chunked-feed loop is not worth the complexity at sizes
 * no supported deployment reaches (response bodies are already
 * bounded by server output limits). */
static int cfw_compress_gzip(const unsigned char *src, size_t srclen,
                             cfw_buffer_t *dst)
{
    z_stream strm;
    uLong bound;
    int zst;
    int ok = 0;

    if (srclen > (size_t)UINT32_MAX) {
        return 0;
    }
    memset(&strm, 0, sizeof(strm));
    /* windowBits 15 + 16 selects the gzip wrapper. */
    zst = deflateInit2(&strm, Z_DEFAULT_COMPRESSION, Z_DEFLATED,
                       15 + 16, 8, Z_DEFAULT_STRATEGY);
    if (zst != Z_OK) {
        return 0;
    }
    /* deflateBound needs an initialized stream (it reads stream
     * state); reserve the worst case up front so deflate cannot
     * fail on output space. */
    bound = deflateBound(&strm, (uLong)srclen);
    if (bound == 0 || bound > (uLong)UINT32_MAX ||
        cfw_buffer_reserve(dst, (size_t)bound) != CFW_OK) {
        deflateEnd(&strm);
        return 0;
    }
    strm.next_in = (Bytef *)src;
    strm.avail_in = (uInt)srclen;
    strm.next_out = dst->data;
    /* avail_out is uInt: bound (not capacity, which reserve may have
     * rounded past 4 GiB) is the guaranteed-sufficient size. */
    strm.avail_out = (uInt)bound;
    zst = deflate(&strm, Z_FINISH);
    if (zst == Z_STREAM_END) {
        dst->size = strm.total_out;
        ok = 1;
    }
    deflateEnd(&strm);
    return ok;
}

#endif /* CFW_HAVE_ZLIB (response rewriting) */

void cfw_compress_response(const cfw_http_request_head_t *head,
                           cfw_response_t *res, cfw_buffer_t *scratch,
                           size_t min_size)
{
    if (head == NULL || res == NULL || scratch == NULL ||
        res->body.data == NULL || res->body.size == 0) {
        return;
    }
#if !CFW_HAVE_ZLIB
    (void)min_size;
    return;
#else
    if (min_size == 0) {
        min_size = CFW_COMPRESS_DEFAULT_MIN_SIZE;
    }

    /* Eligibility: buffered non-streaming bodies only — streams and
     * file bodies keep their framing (ADR 0119 exclusions). */
    if (res->stream != NULL || cfw_file_valid(&res->file_body.file)) {
        return;
    }
    if (cfw_compress_header_is(res, "content-encoding")) {
        return;
    }
    if (!cfw_http_response_has_body(head->request_line.method,
                                    res->status) &&
        !(head->request_line.method == CFW_HTTP_METHOD_HEAD &&
          cfw_http_response_has_body(CFW_HTTP_METHOD_GET, res->status))) {
        return;
    }
    if (!cfw_compress_accepts_gzip(head)) {
        return;
    }

    /* Vary: Accept-Encoding whenever compression is possible, even
     * when this particular body stays identity. Needs one header
     * slot unless a Vary already lists it; bail when the scratch is
     * full (identity response is still correct). */
    if (!cfw_compress_vary_has_ae(res)) {
        if (res->header_count + 1 >= res->header_capacity ||
            !cfw_compress_add(res, "vary", "Accept-Encoding")) {
            return;
        }
    }

    if (res->body.size < min_size) {
        return; /* identity: CPU cost exceeds benefit */
    }
    /* Content-Encoding needs a second slot; check before mutating. */
    if (res->header_count + 1 >= res->header_capacity) {
        return;
    }
    cfw_buffer_clear(scratch);
    if (!cfw_compress_gzip((const unsigned char *)res->body.data,
                           res->body.size, scratch)) {
        cfw_buffer_clear(scratch);
        return; /* fall back to identity */
    }
    if (!cfw_compress_add(res, "content-encoding", "gzip")) {
        cfw_buffer_clear(scratch);
        return;
    }
    res->body.data = scratch->data;
    res->body.size = scratch->size;
#endif /* CFW_HAVE_ZLIB */
}
