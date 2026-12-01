/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

/*
 * Fuzz target for dynamic response compression (ADR 0119): Accept-
 * Encoding negotiation and the response-rewrite path in
 * src/cfw/compress.c.
 *
 * Input layout:
 *
 *   [flags:1][accept-encoding value:rest]
 *
 * flags bit 0: use HEAD instead of GET (body still compresses so
 *              Content-Length mirrors GET).
 * flags bit 1: pre-seed the response with Content-Encoding: br so
 *              the already-encoded exclusion is exercised.
 * flags bit 2: use a streaming response (res.stream set) to exercise
 *              the streaming exclusion.
 *
 * The remaining bytes become the Accept-Encoding field value with
 * CR/LF stripped (a parsed header value can never contain them, so
 * stripping keeps the input inside the reachable grammar while still
 * fuzzing element/q-value parsing). The response body is a fixed
 * 4 KiB compressible pattern; light post-conditions are asserted:
 * a gzip Content-Encoding implies gzip magic bytes, and compression
 * never grows the body.
 */

#include "private/compress.h"

#include <cfw/cfw.h>

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define CFW_FUZZ_COMPRESS_BODY_SIZE 4096u

static char cfw_fuzz_comp_body[CFW_FUZZ_COMPRESS_BODY_SIZE];
static int cfw_fuzz_comp_body_ready = 0;

static cfw_status_t cfw_fuzz_comp_stream(void *user, cfw_span_t *chunk,
                                         int *eof)
{
    (void)user;
    (void)chunk;
    (void)eof;
    return CFW_ERROR_INTERNAL;
}

static void cfw_fuzz_comp_fill_body(void)
{
    size_t i;
    if (cfw_fuzz_comp_body_ready) {
        return;
    }
    for (i = 0; i < sizeof(cfw_fuzz_comp_body); i++) {
        cfw_fuzz_comp_body[i] = (char)('a' + (i % 26));
    }
    cfw_fuzz_comp_body_ready = 1;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    cfw_http_request_head_t head;
    cfw_response_t res;
    cfw_http_header_t headers[8];
    cfw_buffer_t scratch;
    char block[8192];
    size_t blen = 0;
    size_t i;
    unsigned flags;
    cfw_http_method_t method;
    int have_ce;

    if (size < 2) {
        return 0;
    }
    cfw_fuzz_comp_fill_body();

    flags = data[0];
    method = (flags & 1) ? CFW_HTTP_METHOD_HEAD : CFW_HTTP_METHOD_GET;

    /* Sanitize the value into a synthesized header block. */
    memcpy(block, "accept-encoding: ", 16);
    blen = 16;
    for (i = 1; i < size && blen + 2 < sizeof(block); i++) {
        uint8_t c = data[i];
        if (c == '\r' || c == '\n' || c == '\0') {
            continue;
        }
        block[blen++] = (char)c;
    }
    memcpy(block + blen, "\r\n\r\n", 4);
    blen += 4;

    memset(&head, 0, sizeof(head));
    head.request_line.method = method;
    head.request_line.version.major = 1;
    head.request_line.version.minor = 1;
    cfw_strview_init(&head.request_line.target, "/", 1);
    cfw_strview_init(&head.headers, block, blen);

    memset(&res, 0, sizeof(res));
    res.status = CFW_HTTP_STATUS_OK;
    res.headers = headers;
    res.header_capacity = 8;
    res.body.data = (const uint8_t *)cfw_fuzz_comp_body;
    res.body.size = sizeof(cfw_fuzz_comp_body);
    cfw_file_init(&res.file_body.file);
    if (flags & 4) {
        res.stream = cfw_fuzz_comp_stream;
    }
    if (flags & 2) {
        cfw_strview_t hn, hv;
        cfw_strview_from_cstr(&hn, "content-encoding");
        cfw_strview_from_cstr(&hv, "br");
        (void)cfw_response_header_add(&res, &hn, &hv);
    }

    (void)cfw_compress_accepts_gzip(&head);

    if (cfw_buffer_init(&scratch) != CFW_OK) {
        return 0;
    }
    {
        size_t orig_size = res.body.size;
        cfw_compress_response(&head, &res, &scratch, 0);
        have_ce = 0;
        for (i = 0; i < res.header_count; i++) {
            cfw_strview_t want_n, want_v;
            int eq = 0;
            cfw_strview_from_cstr(&want_n, "content-encoding");
            cfw_strview_from_cstr(&want_v, "gzip");
            if (cfw_strview_equal_nocase(&res.headers[i].name, &want_n,
                                         &eq) == CFW_OK &&
                eq &&
                cfw_strview_equal(&res.headers[i].value, &want_v,
                                  &eq) == CFW_OK &&
                eq) {
                have_ce = 1;
            }
        }
        /* Post-conditions on this fixed compressible body: the
         * rewrite never grows it, and a content-encoding header
         * implies gzip magic bytes. */
        if (res.body.size > orig_size ||
            (have_ce &&
             !(res.body.data[0] == 0x1f && res.body.data[1] == 0x8b))) {
            abort();
        }
    }
    cfw_buffer_free(&scratch);
    return 0;
}
