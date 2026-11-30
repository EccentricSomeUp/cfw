/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#ifndef CFW_STATIC_H
#define CFW_STATIC_H

#include <cfw/arena.h>
#include <cfw/dispatch.h>
#include <cfw/status.h>

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Static file serving (ADR 0036, conditional requests and Range per
 * ADR 0039, entity-tag validators per ADR 0040). cfw_static_serve is
 * a dispatch middleware that intercepts GET/HEAD requests under a
 * configured URL prefix and streams the matching file from a document
 * root. It emits Last-Modified, an ETag validator, and
 * Accept-Ranges, and honors the full RFC 9110 conditional model
 * (If-Match, If-Unmodified-Since, If-None-Match, If-Modified-Since,
 * If-Range) plus single-range Range requests (206/416). All other
 * requests pass through to the router.
 *
 * Install once per dispatch:
 *
 *     cfw_static_mount_t mount;
 *     cfw_static_options_t opts = { ... };
 *     cfw_static_mount_init(&mount, &opts);
 *     cfw_dispatch_use(&dispatch, cfw_static_serve, &mount);
 *
 * `root` and `url_prefix` must outlive the mount. `arena` must outlive
 * the mount as well; stream slots are carved from it once at init.
 */
typedef struct cfw_static_options {
    /* Document root (trusted configuration). Joined with the decoded
     * URL suffix; the suffix is validated to contain no ".." segments,
     * NUL bytes, or backslashes. On POSIX the served file is opened
     * relative to this root without following symlink components
     * (ADR 0037); on Windows confinement is best-effort (no
     * openat2-style guarantees). */
    const char *root;
    /* URL prefix to intercept, e.g. "/static" or "/". Must start with
     * '/'; must not end with '/' unless it is exactly "/". */
    const char *url_prefix;
    /* Maximum concurrent file streams for this mount; exhaustion
     * yields 503. Slot memory is fixed: max_concurrent * (stream state
     * + buffer_size) plus a small header-value scratch ring, all
     * allocated once. */
    size_t max_concurrent;
    /* Per-slot read scratch, reused for every chunk. */
    size_t buffer_size;
    /* Arena for slot storage; must outlive the mount. */
    cfw_arena_t *arena;
    /* Nonzero enables precompressed variant serving (ADR 0085): for
     * GET/HEAD requests the mount negotiates Accept-Encoding and
     * serves <path>.br or <path>.gz when present, emitting
     * Content-Encoding and Vary: Accept-Encoding. 0 = identity only. */
    int precompressed;
    /* Nonzero lets the server deliver file bodies via zero-copy
     * sendfile(2) where supported (ADR 0090, ADR 0105): the response
     * carries a cfw_file_body_t hint alongside the usual stream.
     * Cleartext HTTP/1.1 connections and kTLS-offloaded TLS
     * connections use it; userspace TLS, HTTP/2, and platforms
     * without sendfile transparently keep the buffered stream path,
     * so this flag is always safe to enable. 0 = stream only. */
    int sendfile;
} cfw_static_options_t;

typedef struct cfw_static_mount {
    const char *root;
    const char *url_prefix;
    cfw_arena_t *arena;
    unsigned char *slots;
    size_t slot_count;
    size_t slot_stride;
    size_t buffer_size;
    int ready;
    /* Mirrors options.precompressed (ADR 0085). */
    int precompressed;
    /* Mirrors options.sendfile (ADR 0090). */
    int sendfile;
} cfw_static_mount_t;

CFW_API cfw_status_t cfw_static_mount_init(
    cfw_static_mount_t *mount, const cfw_static_options_t *options);

/* Dispatch middleware (cfw_middleware_fn signature). `user` must be
 * the mount pointer. Returns CFW_OK for both pass-through (next()
 * invoked) and short-circuited file responses. */
CFW_API cfw_status_t cfw_static_serve(cfw_request_t *req,
                                      cfw_response_t *res,
                                      cfw_dispatch_next_t next,
                                      cfw_dispatch_frame_t *frame,
                                      void *user);

#ifdef __cplusplus
}
#endif

#endif /* CFW_STATIC_H */
