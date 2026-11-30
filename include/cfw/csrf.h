/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#ifndef CFW_CSRF_H
#define CFW_CSRF_H

#include <cfw/cookie.h>
#include <cfw/status.h>
#include <cfw/strview.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * CSRF tokens via the synchronizer/double-submit pattern (ADR 0081).
 *
 * A CSRF token is a cfw_signed envelope (cfw/signed.h) whose payload
 * has a canonical binary layout:
 *
 *   context_len  : u16 big-endian   0..CFW_CSRF_MAX_CONTEXT
 *   context      : context_len bytes, binds the token (recommended:
 *                  the session subject; may be empty pre-auth)
 *   nonce        : 16 random bytes  (every issuance is unique)
 *   issued_unix  : u64 big-endian
 *   expires_unix : u64 big-endian
 *
 * Verification is double-submit: the token is delivered in a
 * readable cookie, the client echoes the SAME token in a header
 * (e.g. X-CSRF-Token), and cfw_csrf_verify requires byte-identical
 * values plus a valid, unexpired, context-matching token. This
 * defeats cookie-tossing from sibling subdomains; SameSite cookies
 * remain defense-in-depth, not the sole control.
 *
 * Cookie policy (set via cfw_csrf_cookie_set): SameSite=Lax or
 * Strict, Secure on TLS origins, and NOT HttpOnly by default so
 * browser JS can read the token into the header — override via the
 * cfw_cookie_t attributes when the app uses a different delivery
 * (e.g. meta tag + form field).
 */

/* Maximum CSRF context size in bytes. */
#define CFW_CSRF_MAX_CONTEXT 256u

/* Required `cap` for cfw_csrf_issue of a context_size-byte context,
 * or SIZE_MAX on overflow / oversized context. */
CFW_API size_t cfw_csrf_token_bound(size_t context_size);

/* Issues a fresh CSRF token into NUL-terminated `out`.
 * `now_unix`/`ttl_seconds` are wall-clock Unix values (cfw_time_wall_now);
 * ttl_seconds must be > 0. `written` (optional) excludes the
 * terminator. Returns CFW_ERROR_INVALID_ARGUMENT for NULL
 * context/out, oversized context, or nonpositive ttl; propagates
 * cfw_signed_encode / cfw_random_bytes errors. */
CFW_API cfw_status_t cfw_csrf_issue(const void *key, size_t key_size,
                                   const cfw_strview_t *context,
                                   int64_t now_unix, int64_t ttl_seconds,
                                   char *out, size_t cap,
                                   size_t *written);

/* Verifies a double-submit pair. `cookie_token` is the token read
 * from the request's cookie; `header_token` is the value the client
 * sent in the CSRF header — it must be byte-identical to
 * `cookie_token`. `context` must match the bound context.
 * `now_unix` is the current wall-clock Unix time.
 *
 * Returns CFW_OK only when the cookie token is a valid, unexpired,
 * context-matching token AND the header token equals it.
 * CFW_ERROR_INVALID_ARGUMENT covers every failure — malformed or
 * forged tokens, expiry, context mismatch, and header/cookie
 * mismatch are deliberately indistinguishable. */
CFW_API cfw_status_t cfw_csrf_verify(const void *key, size_t key_size,
                                    const cfw_strview_t *cookie_token,
                                    const cfw_strview_t *header_token,
                                    const cfw_strview_t *context,
                                    int64_t now_unix);

/* Renders `token` as a Set-Cookie header value into `dst`
 * (NUL-terminated) using `attrs` for name/path/flags (its `value`
 * field is ignored — the token becomes the cookie value).
 * Recommended attrs: path "/", SameSite=Lax or Strict, Secure on
 * TLS, HttpOnly OFF so JS can read the token. `written` (optional)
 * excludes the terminator. Same error contract as
 * cfw_session_cookie_set (cfw/session.h). */
CFW_API cfw_status_t cfw_csrf_cookie_set(const cfw_cookie_t *attrs,
                                         const cfw_strview_t *token,
                                         char *dst, size_t cap,
                                         size_t *written);

/* Renders an expired Set-Cookie for the CSRF cookie (logout /
 * token rotation). Same contract as cfw_csrf_cookie_set. */
CFW_API cfw_status_t cfw_csrf_cookie_clear(const cfw_cookie_t *attrs,
                                           char *dst, size_t cap,
                                           size_t *written);

#ifdef __cplusplus
}
#endif

#endif /* CFW_CSRF_H */
