// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

#include <cfw/csrf.h>

#include <cfw/cookie.h>
#include <cfw/random.h>
#include <cfw/session.h>
#include <cfw/signed.h>

#include <string.h>

/* Canonical CSRF payload:
 *   u16be context_len | context | 16B nonce | u64be issued |
 *   u64be expires
 * Fixed overhead is 34 bytes. */
#define CFW_CSRF_NONCE_LEN 16u
#define CFW_CSRF_MAX_PAYLOAD (2u + CFW_CSRF_MAX_CONTEXT + CFW_CSRF_NONCE_LEN + 16u)

static void cfw_csrf_put_u64(unsigned char *p, uint64_t v)
{
    unsigned i;
    for (i = 0; i < 8; ++i) {
        p[i] = (unsigned char)(v >> (56 - i * 8));
    }
}

static void cfw_csrf_put_u16(unsigned char *p, uint16_t v)
{
    p[0] = (unsigned char)(v >> 8);
    p[1] = (unsigned char)v;
}

static uint64_t cfw_csrf_get_u64(const unsigned char *p)
{
    uint64_t v = 0;
    unsigned i;
    for (i = 0; i < 8; ++i) {
        v = (v << 8) | p[i];
    }
    return v;
}

static uint16_t cfw_csrf_get_u16(const unsigned char *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

size_t cfw_csrf_token_bound(size_t context_size)
{
    if (context_size > CFW_CSRF_MAX_CONTEXT) {
        return SIZE_MAX;
    }
    return cfw_signed_encode_bound(2u + context_size + CFW_CSRF_NONCE_LEN +
                                   16u);
}

cfw_status_t cfw_csrf_issue(const void *key, size_t key_size,
                            const cfw_strview_t *context, int64_t now_unix,
                            int64_t ttl_seconds, char *out, size_t cap,
                            size_t *written)
{
    unsigned char payload[CFW_CSRF_MAX_PAYLOAD];
    unsigned char *p = payload;
    size_t context_len;
    uint64_t expires;
    cfw_status_t status;

    if (context == NULL || out == NULL || ttl_seconds <= 0 ||
        now_unix < 0 || now_unix > INT64_MAX - ttl_seconds ||
        context->size > CFW_CSRF_MAX_CONTEXT ||
        (context->size > 0 && context->data == NULL)) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    context_len = context->size;
    expires = (uint64_t)(now_unix + ttl_seconds);

    cfw_csrf_put_u16(p, (uint16_t)context_len);
    p += 2;
    if (context_len > 0) {
        memcpy(p, context->data, context_len);
        p += context_len;
    }
    status = cfw_random_bytes(p, CFW_CSRF_NONCE_LEN);
    if (status != CFW_OK) {
        return status;
    }
    p += CFW_CSRF_NONCE_LEN;
    cfw_csrf_put_u64(p, (uint64_t)now_unix);
    p += 8;
    cfw_csrf_put_u64(p, expires);
    p += 8;

    return cfw_signed_encode(key, key_size, payload,
                             (size_t)(p - payload), out, cap, written);
}

cfw_status_t cfw_csrf_verify(const void *key, size_t key_size,
                             const cfw_strview_t *cookie_token,
                             const cfw_strview_t *header_token,
                             const cfw_strview_t *context, int64_t now_unix)
{
    unsigned char payload[CFW_CSRF_MAX_PAYLOAD];
    size_t payload_size = 0;
    uint16_t context_len;
    const unsigned char *ctx;
    size_t fixed_tail;
    uint64_t expires;
    cfw_status_t status;

    if (cookie_token == NULL || header_token == NULL || context == NULL ||
        now_unix < 0 || cookie_token->size != header_token->size ||
        (cookie_token->size > 0 &&
         (cookie_token->data == NULL || header_token->data == NULL ||
          memcmp(cookie_token->data, header_token->data,
                 cookie_token->size) != 0))) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }

    status = cfw_signed_decode(key, key_size, cookie_token, payload,
                               sizeof(payload), &payload_size);
    if (status != CFW_OK) {
        return status;
    }

    /* Canonical form: u16 ctx_len | ctx | 16B nonce | u64 issued |
     * u64 expires. */
    fixed_tail = CFW_CSRF_NONCE_LEN + 16u;
    if (payload_size < 2u + fixed_tail) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    context_len = cfw_csrf_get_u16(payload);
    if ((size_t)2u + context_len + fixed_tail != payload_size ||
        context_len != context->size ||
        (context_len > 0 &&
         (context->data == NULL ||
          memcmp(payload + 2, context->data, context_len) != 0))) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }

    ctx = payload + 2 + context_len + CFW_CSRF_NONCE_LEN + 8u;
    expires = cfw_csrf_get_u64(ctx);
    if (expires == 0 || expires <= (uint64_t)now_unix) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    return CFW_OK;
}

cfw_status_t cfw_csrf_cookie_set(const cfw_cookie_t *attrs,
                                 const cfw_strview_t *token, char *dst,
                                 size_t cap, size_t *written)
{
    return cfw_session_cookie_set(attrs, token, dst, cap, written);
}

cfw_status_t cfw_csrf_cookie_clear(const cfw_cookie_t *attrs, char *dst,
                                   size_t cap, size_t *written)
{
    return cfw_session_cookie_clear(attrs, dst, cap, written);
}
