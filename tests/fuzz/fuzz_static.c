/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

/*
 * Coverage-guided fuzz target for cfw_static_serve path handling
 * (ADR 0077): the mount root is the checked-in fuzz corpus
 * directory (read-only), so traversal attempts must be rejected
 * lexically before any filesystem access.
 *
 * Input grammar:
 *   line 1: "[METHOD SP] path [SP version]"
 *           - no space at all: the whole line is the path and the
 *             method is GET (legacy bare-path seeds keep working);
 *           - "GET"/"HEAD" select the method; any other token maps
 *             to POST, exercising the non-GET/HEAD pass-through;
 *           - when a second space follows the path, the remainder is
 *             treated as the HTTP version and ignored, so real
 *             request-line fragments parse as intended.
 *   rest:   "Name: value" lines become request headers (views into
 *           the input), reaching the conditional-request surface:
 *           If-Match, If-Unmodified-Since, If-None-Match,
 *           If-Modified-Since, If-Range, Range, Accept-Encoding.
 *           An empty line ends the header block.
 *
 * After serve() returns, an installed body stream is drained to EOF
 * and stream_end runs, releasing the mount slot — without this the
 * four stream slots would exhaust after four file hits and every
 * later input would see 503.
 *
 * Built with -DCFW_FUZZ_STATIC_ROOT=<dir>; without it the target is a
 * no-op.
 */

#include <cfw/cfw.h>
#include <cfw/static.h>

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "fuzz_mutate.h"

#ifndef CFW_FUZZ_STATIC_ROOT
    #define CFW_FUZZ_STATIC_ROOT ""
#endif

#define CFW_FUZZ_STATIC_MAX_INPUT 4096u
#define CFW_FUZZ_STATIC_MAX_HEADERS 32u
/* Stream chunks are buffer_size (1024) bytes; corpus files are small,
 * but cap the drain so a pathological mount cannot loop forever. */
#define CFW_FUZZ_STATIC_MAX_DRAIN 65536u

static cfw_status_t cfw_fuzz_static_next(cfw_dispatch_frame_t *frame)
{
    (void)frame;
    return CFW_OK;
}

static size_t cfw_fuzz_static_line(const uint8_t *data, size_t size,
                                   size_t *next)
{
    size_t end = 0;

    while (end < size && data[end] != '\n') {
        end++;
    }
    *next = end < size ? end + 1u : end;
    if (end > 0 && data[end - 1] == '\r') {
        end--;
    }
    return end;
}

static cfw_http_method_t cfw_fuzz_static_method(const uint8_t *tok,
                                                size_t len)
{
    if (len == 3u && memcmp(tok, "GET", 3u) == 0) {
        return CFW_HTTP_METHOD_GET;
    }
    if (len == 4u && memcmp(tok, "HEAD", 4u) == 0) {
        return CFW_HTTP_METHOD_HEAD;
    }
    return CFW_HTTP_METHOD_POST;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static cfw_arena_t *arena = NULL;
    static cfw_static_mount_t mount;
    static int ready = 0;
    cfw_request_t req;
    cfw_response_t res;
    cfw_http_header_t res_headers[16];
    cfw_http_header_t req_headers[CFW_FUZZ_STATIC_MAX_HEADERS];
    cfw_strview_t path;
    cfw_static_options_t opts;
    size_t pos;
    size_t line_len;
    size_t i;
    int have_space;

    if (size == 0 || size > CFW_FUZZ_STATIC_MAX_INPUT ||
        CFW_FUZZ_STATIC_ROOT[0] == '\0') {
        return 0;
    }

    if (!ready) {
        memset(&opts, 0, sizeof(opts));
        opts.root = CFW_FUZZ_STATIC_ROOT;
        opts.url_prefix = "/";
        opts.max_concurrent = 4;
        opts.buffer_size = 1024;
        opts.precompressed = 1;
        opts.sendfile = 1;
        arena = cfw_arena_create(64u * 1024u);
        if (arena == NULL) {
            return 0;
        }
        opts.arena = arena;
        memset(&mount, 0, sizeof(mount));
        if (cfw_static_mount_init(&mount, &opts) != CFW_OK) {
            return 0;
        }
        ready = 1;
    }

    memset(&req, 0, sizeof(req));
    req.method = CFW_HTTP_METHOD_GET;

    /* First line: optional "METHOD SP" prefix, then the path (up to a
     * second space, which starts the ignored version token). */
    pos = 0;
    line_len = cfw_fuzz_static_line(data, size, &pos);
    {
        const uint8_t *first = data;
        size_t first_len = line_len;
        size_t sp = first_len;

        for (i = 0; i < first_len; i++) {
            if (first[i] == ' ') {
                sp = i;
                break;
            }
        }
        have_space = sp < first_len;
        if (have_space) {
            req.method = cfw_fuzz_static_method(first, sp);
            first += sp + 1u;
            first_len -= sp + 1u;
            /* A second space begins the version token; the path is
             * the target only. */
            for (i = 0; i < first_len; i++) {
                if (first[i] == ' ') {
                    first_len = i;
                    break;
                }
            }
        }
        /* The path view borrows the fuzz input; serve() must validate
         * it without requiring NUL termination. */
        path.data = (const char *)first;
        path.size = first_len;
    }
    req.path = path;
    req.target = path;

    /* Remaining lines: "Name: value" header pairs; an empty line ends
     * the block. Lines without ':' are skipped (obs-fold continuations
     * and junk still consume a slot of fuzz budget harmlessly). */
    req.headers = req_headers;
    req.header_count = 0;
    req.headers_dropped = 0;
    while (pos < size && req.header_count < CFW_FUZZ_STATIC_MAX_HEADERS) {
        size_t start = pos;
        size_t lend;
        size_t next_rel = 0;
        const uint8_t *h;
        size_t colon = 0;
        size_t vi;

        lend = cfw_fuzz_static_line(data + pos, size - pos, &next_rel);
        pos += next_rel;
        if (lend == 0) {
            break;
        }
        h = data + start;
        for (i = 0; i < lend; i++) {
            if (h[i] == ':') {
                colon = i + 1u;
                break;
            }
        }
        if (colon == 0 || colon >= lend) {
            continue;
        }
        vi = colon;
        while (vi < lend && (h[vi] == ' ' || h[vi] == '\t')) {
            vi++;
        }
        while (lend > vi &&
               (h[lend - 1u] == ' ' || h[lend - 1u] == '\t')) {
            lend--;
        }
        req_headers[req.header_count].name.data =
            (const char *)(h);
        req_headers[req.header_count].name.size = colon - 1u;
        req_headers[req.header_count].value.data =
            (const char *)(h + vi);
        req_headers[req.header_count].value.size = lend - vi;
        req.header_count++;
    }

    memset(&res, 0, sizeof(res));
    res.headers = res_headers;
    res.header_capacity = sizeof(res_headers) / sizeof(res_headers[0]);
    res.status = CFW_HTTP_STATUS_OK;

    (void)cfw_static_serve(&req, &res, cfw_fuzz_static_next, NULL,
                           &mount);

    /* Drain an installed body stream so the mount slot is released
     * and the stream read path is exercised. */
    if (res.stream != NULL) {
        cfw_span_t chunk;
        int eof = 0;
        unsigned int guard = 0;

        memset(&chunk, 0, sizeof(chunk));
        while (!eof && guard < CFW_FUZZ_STATIC_MAX_DRAIN) {
            if (res.stream(res.stream_user, &chunk, &eof) != CFW_OK) {
                break;
            }
            guard++;
        }
        if (res.stream_end != NULL) {
            res.stream_end(res.stream_user);
        }
    }
    return 0;
}

size_t LLVMFuzzerCustomMutator(uint8_t *data, size_t size,
                               size_t max_size, unsigned int seed)
{
    return cfw_fuzz_mutate(data, size, max_size, (uint64_t)seed,
                           CFW_FUZZ_FAMILY_PATH);
}

size_t LLVMFuzzerCustomCrossOver(const uint8_t *d1, size_t s1,
                               const uint8_t *d2, size_t s2,
                               uint8_t *out, size_t max_out,
                               unsigned int seed)
{
    return cfw_fuzz_crossover(d1, s1, d2, s2, out, max_out,
                              (uint64_t)seed, CFW_FUZZ_FAMILY_PATH);
}
