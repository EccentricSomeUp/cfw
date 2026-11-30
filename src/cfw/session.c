// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

#include <cfw/session.h>

#include <cfw/codec.h>
#include <cfw/cookie.h>
#include <cfw/random.h>
#include <cfw/signed.h>

#include <string.h>

/* Canonical session payload: u64be expires | u16be subject_len |
 * subject bytes. Fixed header is 10 bytes. */
#define CFW_SESSION_HDR 10u

static void cfw_session_put_u64(unsigned char *p, uint64_t v)
{
    unsigned i;
    for (i = 0; i < 8; ++i) {
        p[i] = (unsigned char)(v >> (56 - i * 8));
    }
}

static void cfw_session_put_u16(unsigned char *p, uint16_t v)
{
    p[0] = (unsigned char)(v >> 8);
    p[1] = (unsigned char)v;
}

static uint64_t cfw_session_get_u64(const unsigned char *p)
{
    uint64_t v = 0;
    unsigned i;
    for (i = 0; i < 8; ++i) {
        v = (v << 8) | p[i];
    }
    return v;
}

static uint16_t cfw_session_get_u16(const unsigned char *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

size_t cfw_session_token_bound(size_t subject_size)
{
    if (subject_size > CFW_SESSION_MAX_SUBJECT) {
        return SIZE_MAX;
    }
    return cfw_signed_encode_bound(CFW_SESSION_HDR + subject_size);
}

cfw_status_t cfw_session_encode(const void *key, size_t key_size,
                                const cfw_session_claims_t *claims,
                                char *out, size_t cap, size_t *written)
{
    unsigned char payload[CFW_SESSION_HDR + CFW_SESSION_MAX_SUBJECT];
    size_t payload_size;

    if (claims == NULL || out == NULL || claims->expires_unix <= 0 ||
        claims->subject.size > CFW_SESSION_MAX_SUBJECT ||
        (claims->subject.size > 0 && claims->subject.data == NULL)) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }

    payload_size = CFW_SESSION_HDR + claims->subject.size;
    cfw_session_put_u64(payload, (uint64_t)claims->expires_unix);
    cfw_session_put_u16(payload + 8, (uint16_t)claims->subject.size);
    if (claims->subject.size > 0) {
        memcpy(payload + CFW_SESSION_HDR, claims->subject.data,
               claims->subject.size);
    }

    return cfw_signed_encode(key, key_size, payload, payload_size, out, cap,
                             written);
}

cfw_status_t cfw_session_decode(const void *key, size_t key_size,
                                const cfw_strview_t *token,
                                unsigned char *payload_out,
                                size_t payload_cap,
                                cfw_session_claims_t *claims_out,
                                int64_t now_unix)
{
    size_t payload_size = 0;
    uint64_t expires;
    uint16_t subject_len;
    cfw_status_t status;

    if (token == NULL || claims_out == NULL) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }

    status = cfw_signed_decode(key, key_size, token, payload_out,
                               payload_cap, &payload_size);
    if (status != CFW_OK) {
        return status;
    }

    /* Canonical form only: exact header + subject, nothing else. */
    if (payload_size < CFW_SESSION_HDR || payload_out == NULL) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }

    expires = cfw_session_get_u64(payload_out);
    subject_len = cfw_session_get_u16(payload_out + 8);
    if ((size_t)CFW_SESSION_HDR + subject_len != payload_size ||
        expires == 0 || expires <= (uint64_t)now_unix) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }

    claims_out->expires_unix = (int64_t)expires;
    claims_out->subject.data = (const char *)(payload_out + CFW_SESSION_HDR);
    claims_out->subject.size = subject_len;
    return CFW_OK;
}

cfw_status_t cfw_session_id_generate(char *buf, size_t cap)
{
    unsigned char id[16];
    cfw_status_t status;

    if (buf == NULL) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    status = cfw_random_bytes(id, sizeof(id));
    if (status != CFW_OK) {
        return status;
    }
    return cfw_hex_encode(id, sizeof(id), buf, cap, NULL);
}

cfw_status_t cfw_session_cookie_set(const cfw_cookie_t *attrs,
                                    const cfw_strview_t *token, char *dst,
                                    size_t cap, size_t *written)
{
    cfw_cookie_t cookie;
    size_t local_written = 0;

    if (attrs == NULL || token == NULL || dst == NULL || cap == 0) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    cookie = *attrs;
    cookie.value = *token;
    return cfw_cookie_serialize(&cookie, dst, cap,
                                written != NULL ? written : &local_written);
}

cfw_status_t cfw_session_cookie_clear(const cfw_cookie_t *attrs, char *dst,
                                      size_t cap, size_t *written)
{
    cfw_cookie_t cookie;
    cfw_strview_t empty = {NULL, 0};
    size_t local_written = 0;

    if (attrs == NULL || dst == NULL || cap == 0) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    cookie = *attrs;
    cookie.value = empty;
    cookie.max_age_seconds = 0;
    cookie.expires_unix = 0; /* emits Expires at the epoch: already past */
    return cfw_cookie_serialize(&cookie, dst, cap,
                                written != NULL ? written : &local_written);
}

cfw_status_t cfw_session_cookie_read(const cfw_request_t *req,
                                     const cfw_strview_t *name,
                                     cfw_cookie_pair_t *pairs,
                                     size_t pair_cap, char *token_out,
                                     size_t token_cap)
{
    cfw_strview_t header;
    cfw_strview_t cookie_name;
    size_t count = 0;
    size_t dropped = 0;
    size_t i;
    cfw_status_t status;

    if (req == NULL || name == NULL || name->size == 0 || pairs == NULL ||
        token_out == NULL || token_cap == 0) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    cookie_name = *name;

    status = cfw_request_header(req, &(cfw_strview_t){"Cookie", 6}, &header);
    if (status != CFW_OK) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }

    status = cfw_cookie_parse(&header, pairs, pair_cap, &count, &dropped);
    if (status != CFW_OK) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }

    for (i = 0; i < count; ++i) {
        if (pairs[i].name.size == cookie_name.size &&
            memcmp(pairs[i].name.data, cookie_name.data,
                   cookie_name.size) == 0) {
            if (pairs[i].value.size + 1 > token_cap) {
                return CFW_ERROR_OVERFLOW;
            }
            memcpy(token_out, pairs[i].value.data, pairs[i].value.size);
            token_out[pairs[i].value.size] = '\0';
            return CFW_OK;
        }
    }
    return CFW_ERROR_INVALID_ARGUMENT;
}
