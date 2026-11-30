/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#ifndef CFW_SESSION_H
#define CFW_SESSION_H

#include <cfw/dispatch.h>
#include <cfw/cookie.h>
#include <cfw/status.h>
#include <cfw/strview.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Stateless signed session tokens and cookie helpers (ADR 0081).
 *
 * A session token is a cfw_signed envelope (cfw/signed.h) whose
 * payload has a canonical binary layout:
 *
 *   expires_unix : u64 big-endian   absolute expiry, Unix seconds
 *   subject_len  : u16 big-endian   0..CFW_SESSION_MAX_SUBJECT
 *   subject      : subject_len bytes, application-defined opaque id
 *
 * The subject is an identifier (e.g. a user or session id), NOT a
 * secret — the payload is only base64-encoded inside the envelope,
 * never encrypted. Keep secrets out of it.
 *
 * The module is stateless: there is no server-side session store.
 * Revocation before expiry is an application concern (blocklist or
 * short TTLs). Rotation is application-driven: decode the current
 * token, issue a fresh one with a new cfw_session_id_generate
 * subject and extended expiry, and Set-Cookie it.
 *
 * Fixation resistance: ALWAYS generate a new subject on every
 * authentication event (login, privilege change, session
 * regeneration) via cfw_session_id_generate. Never carry a
 * pre-authentication subject into an authenticated session.
 */

/* Maximum session subject size in bytes. Keeps the rendered token
 * (~1.4 KB worst case) inside the ~4 KB cookie-value limit. */
#define CFW_SESSION_MAX_SUBJECT 1024u

/* 128-bit random session id rendered as 32 lowercase hex chars. */
#define CFW_SESSION_ID_HEX_LEN 32u

typedef struct cfw_session_claims {
    /* Absolute expiry as Unix seconds; must be > 0. */
    int64_t expires_unix;
    /* Application-defined opaque identifier bytes; may be empty. */
    cfw_strview_t subject;
} cfw_session_claims_t;

/* Required `cap` for cfw_session_encode of a subject_size-byte
 * subject (signed-envelope bound of the canonical payload), or
 * SIZE_MAX on overflow. */
CFW_API size_t cfw_session_token_bound(size_t subject_size);

/* Encodes `claims` into a NUL-terminated signed session token in
 * `out`. `written` (optional) excludes the terminator. Returns
 * CFW_ERROR_INVALID_ARGUMENT for NULL claims/out, a subject larger
 * than CFW_SESSION_MAX_SUBJECT, or a nonpositive expiry;
 * CFW_ERROR_OVERFLOW when `cap` is undersized; key errors propagate
 * from cfw_signed_encode. */
CFW_API cfw_status_t cfw_session_encode(const void *key, size_t key_size,
                                       const cfw_session_claims_t *claims,
                                       char *out, size_t cap,
                                       size_t *written);

/* Verifies `token` and recovers the claims. `payload_out` (at most
 * `payload_cap` bytes) receives the decoded envelope payload;
 * `claims_out->subject` points into it, so keep the buffer alive
 * while the claims are used. `now_unix` is the current wall-clock
 * Unix time (cfw_time_wall_now); tokens with expires_unix <=
 * now_unix are rejected. Malformed tokens, MAC mismatches, and
 * expiry all return CFW_ERROR_INVALID_ARGUMENT — deliberately
 * indistinguishable, like cfw_signed_decode. Returns
 * CFW_ERROR_OVERFLOW when `payload_cap` is too small for the
 * payload. */
CFW_API cfw_status_t cfw_session_decode(const void *key, size_t key_size,
                                       const cfw_strview_t *token,
                                       unsigned char *payload_out,
                                       size_t payload_cap,
                                       cfw_session_claims_t *claims_out,
                                       int64_t now_unix);

/* Writes a fresh random session subject — CFW_SESSION_ID_HEX_LEN
 * lowercase hex chars plus NUL — into `buf` (`cap` >= 33). Returns
 * CFW_ERROR_OVERFLOW when `cap` is undersized. */
CFW_API cfw_status_t cfw_session_id_generate(char *buf, size_t cap);

/* Renders `token` as a Set-Cookie header value into `dst`
 * (NUL-terminated). `attrs` supplies name/path/domain/flags; its
 * `value` field is ignored — the token becomes the cookie value.
 * Recommended policy: path "/", Secure + HttpOnly, SameSite=Lax,
 * and a "__Host-" name prefix when serving secure origins. `written`
 * (optional) excludes the terminator. Returns the same statuses as
 * cfw_cookie_serialize — including CFW_ERROR_INVALID_ARGUMENT when
 * `cap` is undersized or the attributes are invalid. */
CFW_API cfw_status_t cfw_session_cookie_set(const cfw_cookie_t *attrs,
                                            const cfw_strview_t *token,
                                            char *dst, size_t cap,
                                            size_t *written);

/* Renders an expired Set-Cookie (Max-Age=0, empty value, Expires at
 * the epoch) for logout into `dst`, using `attrs`' name/path/domain.
 * Same error contract as cfw_session_cookie_set. */
CFW_API cfw_status_t cfw_session_cookie_clear(const cfw_cookie_t *attrs,
                                              char *dst, size_t cap,
                                              size_t *written);

/* Extracts cookie `name`'s value from the request's Cookie header.
 * `pairs`/`pair_count` is caller-provided cfw_cookie_pair_t scratch
 * (size it for the server's max header count). On success `token_out`
 * (NUL-terminated, `token_cap` >= 1) holds a copy of the value.
 * Returns CFW_ERROR_INVALID_ARGUMENT when the Cookie header is
 * absent/malformed or the cookie is not present, CFW_ERROR_OVERFLOW
 * when `token_cap` is too small. */
CFW_API cfw_status_t cfw_session_cookie_read(const cfw_request_t *req,
                                             const cfw_strview_t *name,
                                             cfw_cookie_pair_t *pairs,
                                             size_t pair_cap,
                                             char *token_out,
                                             size_t token_cap);

#ifdef __cplusplus
}
#endif

#endif /* CFW_SESSION_H */
