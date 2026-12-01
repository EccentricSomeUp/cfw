/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#ifndef CFW_PRIVATE_COMPRESS_H
#define CFW_PRIVATE_COMPRESS_H

#include <cfw/buffer.h>
#include <cfw/dispatch.h>
#include <cfw/http.h>
#include <cfw/status.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Internal helpers for dynamic response compression (ADR 0119).
 * Everything here is a no-op returning identity-preserving results
 * when the build lacks zlib (CFW_HAVE_ZLIB == 0); callers never need
 * to gate on the feature macro themselves.
 */

/* Default minimum body size for compression when the caller passes 0
 * to cfw_compress_response (ADR 0119: ~1 KiB). */
#define CFW_COMPRESS_DEFAULT_MIN_SIZE 1024u

/* Returns nonzero when the request head's Accept-Encoding header
 * permits gzip: an explicit "gzip" element with nonzero q, or a "*"
 * wildcard with nonzero q and no explicit "gzip;q=0" rejection.
 * Absent or identity-only Accept-Encoding yields 0. */
int cfw_compress_accepts_gzip(const cfw_http_request_head_t *head);

/* Considers compressing res->body for the request described by
 * `head`. When every eligibility rule holds (non-streaming buffered
 * body, no Content-Encoding already present, method/status permit a
 * body, body.size >= min_size, and the peer accepts gzip), the body
 * is gzip-compressed into `scratch` (grown as needed) and res is
 * rewritten: body points into scratch, Content-Encoding: gzip and
 * Vary: Accept-Encoding are ensured. Vary is added whenever
 * compression is possible even if the body ends up identity
 * (below min_size or compression failure), per ADR 0119.
 *
 * Never fails the request: ineligible responses and any internal
 * error leave res in its original identity form (scratch may still
 * hold partial bytes — callers only read res->body). `scratch` must
 * be an initialized cfw_buffer_t; its contents are caller-owned.
 * min_size == 0 selects CFW_COMPRESS_DEFAULT_MIN_SIZE. */
void cfw_compress_response(const cfw_http_request_head_t *head,
                           cfw_response_t *res, cfw_buffer_t *scratch,
                           size_t min_size);

#ifdef __cplusplus
}
#endif

#endif /* CFW_PRIVATE_COMPRESS_H */
