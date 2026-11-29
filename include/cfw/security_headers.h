/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#ifndef CFW_SECURITY_HEADERS_H
#define CFW_SECURITY_HEADERS_H

#include <cfw/dispatch.h>
#include <cfw/status.h>
#include <cfw/strview.h>

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Security response headers (ADR 0079). cfw_sec_headers_t is opt-in
 * configuration for a dispatch middleware that appends a fixed set of
 * browser/security response headers on the way out of the chain, so
 * handler and error-mapped responses are covered uniformly.
 *
 * Every header is off unless explicitly configured — there is no
 * preset profile. Header values are validated at init against the
 * HTTP field-value grammar, so a misconfigured value fails
 * cfw_sec_headers_init instead of producing malformed responses at
 * request time.
 *
 * Install once per dispatch:
 *
 *     cfw_sec_headers_t sec;
 *     cfw_sec_headers_options_t opts = { ... };
 *     if (cfw_sec_headers_init(&sec, &opts) != CFW_OK) { ... }
 *     cfw_dispatch_use(&dispatch, cfw_sec_headers_middleware, &sec);
 *
 * `sec` must outlive the dispatch; option strings must outlive `sec`
 * (they are borrowed, not copied).
 *
 * Guidance: these are browser-oriented headers. CSP, HSTS, and
 * X-Frame-Options describe document/browser policy and generally do
 * not apply to non-browser API responses — configure per deployment
 * and use the skip callback for routes that must not carry them.
 */

/* X-Frame-Options emission selector (ADR 0079). ALLOW-FROM is
 * deprecated by browsers and intentionally not offered. */
typedef enum cfw_sec_headers_xfo {
    CFW_SEC_HEADERS_XFO_UNSET = 0,
    CFW_SEC_HEADERS_XFO_DENY,
    CFW_SEC_HEADERS_XFO_SAMEORIGIN
} cfw_sec_headers_xfo_t;

/* Per-request opt-out predicate. Return nonzero to skip all security
 * headers for this request (the middleware then behaves as pure
 * pass-through). `req` carries the completed route match, so the
 * callback may key off req->route_user or req->path. */
typedef int (*cfw_sec_headers_skip_fn)(const cfw_request_t *req,
                                       void *user);

typedef struct cfw_sec_headers_options {
    /* Content-Security-Policy header value; NULL omits the header.
     * The framework does not second-guess policy content. */
    const char *content_security_policy;
    /* Referrer-Policy header value; NULL omits. */
    const char *referrer_policy;
    /* Permissions-Policy header value; NULL omits. */
    const char *permissions_policy;
    /* Strict-Transport-Security header value; NULL omits. Typically
     * "max-age=31536000; includeSubDomains". Only meaningful for
     * HTTPS origins — the framework cannot detect the scheme here. */
    const char *strict_transport_security;
    /* Nonzero emits "X-Content-Type-Options: nosniff". */
    int x_content_type_options;
    /* X-Frame-Options value; CFW_SEC_HEADERS_XFO_UNSET omits. */
    cfw_sec_headers_xfo_t x_frame_options;
    /* Optional per-request opt-out; NULL disables the callback. */
    cfw_sec_headers_skip_fn skip;
    void *skip_user;
} cfw_sec_headers_options_t;

typedef struct cfw_sec_headers {
    cfw_strview_t content_security_policy;
    cfw_strview_t referrer_policy;
    cfw_strview_t permissions_policy;
    cfw_strview_t strict_transport_security;
    cfw_strview_t x_content_type_options;
    cfw_strview_t x_frame_options;
    cfw_sec_headers_skip_fn skip;
    void *skip_user;
} cfw_sec_headers_t;

/* Validates `options` and fills `headers`. Fails with
 * CFW_ERROR_INVALID_ARGUMENT when options is NULL, an enabled string
 * is empty or contains bytes outside the field-value grammar, or
 * x_frame_options is out of range. All fields are optional; an
 * all-default options produces a middleware that only runs the skip
 * callback. */
CFW_API cfw_status_t cfw_sec_headers_init(
    cfw_sec_headers_t *headers, const cfw_sec_headers_options_t *options);

/* Dispatch middleware (cfw_middleware_fn signature). `user` must be
 * the cfw_sec_headers_t pointer. Runs next() exactly once, then
 * appends each configured header that the response does not already
 * carry (handler-supplied values win, matched case-insensitively).
 * Header-scratch exhaustion is non-fatal: the response proceeds
 * without the header that did not fit. Returns whatever next()
 * returned; a NULL user passes through untouched (matching the
 * cfw_static_serve convention for unconfigured middleware). */
CFW_API cfw_status_t cfw_sec_headers_middleware(
    cfw_request_t *req, cfw_response_t *res, cfw_dispatch_next_t next,
    cfw_dispatch_frame_t *frame, void *user);

#ifdef __cplusplus
}
#endif

#endif /* CFW_SECURITY_HEADERS_H */
