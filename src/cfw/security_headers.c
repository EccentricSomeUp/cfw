/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#include <cfw/security_headers.h>

#include "private/http_fields.h"

#include <string.h>

static int cfw_sec_headers_value_ok(const char *value)
{
    return value != NULL && value[0] != '\0' &&
           cfw_http_field_value_valid(value, strlen(value));
}

static cfw_status_t cfw_sec_headers_store(cfw_strview_t *out,
                                          const char *value)
{
    if (value == NULL) {
        memset(out, 0, sizeof(*out));
        return CFW_OK;
    }
    if (!cfw_sec_headers_value_ok(value)) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    return cfw_strview_from_cstr(out, value);
}

cfw_status_t cfw_sec_headers_init(
    cfw_sec_headers_t *headers, const cfw_sec_headers_options_t *options)
{
    cfw_status_t st;

    if (headers == NULL || options == NULL) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    if (options->x_frame_options < CFW_SEC_HEADERS_XFO_UNSET ||
        options->x_frame_options > CFW_SEC_HEADERS_XFO_SAMEORIGIN) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    memset(headers, 0, sizeof(*headers));

    if ((st = cfw_sec_headers_store(&headers->content_security_policy,
                                   options->content_security_policy)) !=
            CFW_OK ||
        (st = cfw_sec_headers_store(&headers->referrer_policy,
                                    options->referrer_policy)) != CFW_OK ||
        (st = cfw_sec_headers_store(&headers->permissions_policy,
                                    options->permissions_policy)) != CFW_OK ||
        (st = cfw_sec_headers_store(
                 &headers->strict_transport_security,
                 options->strict_transport_security)) != CFW_OK) {
        return st;
    }
    if (options->x_content_type_options) {
        if (cfw_strview_from_cstr(&headers->x_content_type_options,
                                  "nosniff") != CFW_OK) {
            return CFW_ERROR_INTERNAL;
        }
    }
    switch (options->x_frame_options) {
    case CFW_SEC_HEADERS_XFO_DENY:
        if (cfw_strview_from_cstr(&headers->x_frame_options, "DENY") !=
            CFW_OK) {
            return CFW_ERROR_INTERNAL;
        }
        break;
    case CFW_SEC_HEADERS_XFO_SAMEORIGIN:
        if (cfw_strview_from_cstr(&headers->x_frame_options,
                                  "SAMEORIGIN") != CFW_OK) {
            return CFW_ERROR_INTERNAL;
        }
        break;
    default:
        break;
    }
    headers->skip = options->skip;
    headers->skip_user = options->skip_user;
    return CFW_OK;
}

/* Appends `value` under `name` unless the response already carries a
 * header of that name (case-insensitive — handler output wins).
 * Scratch exhaustion is non-fatal. */
static void cfw_sec_headers_emit(cfw_response_t *res, const char *name,
                                 const cfw_strview_t *value)
{
    cfw_strview_t hn;
    size_t i;

    if (value->size == 0) {
        return;
    }
    cfw_strview_from_cstr(&hn, name);
    for (i = 0; i < res->header_count; i++) {
        int equal = 0;
        if (cfw_strview_equal_nocase(&res->headers[i].name, &hn,
                                     &equal) == CFW_OK &&
            equal) {
            return;
        }
    }
    (void)cfw_response_header_add(res, &hn, value);
}

cfw_status_t cfw_sec_headers_middleware(
    cfw_request_t *req, cfw_response_t *res, cfw_dispatch_next_t next,
    cfw_dispatch_frame_t *frame, void *user)
{
    cfw_sec_headers_t *headers = user;
    cfw_status_t st;

    if (req == NULL || res == NULL || next == NULL) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    if (headers == NULL) {
        return next(frame);
    }
    if (headers->skip != NULL && headers->skip(req, headers->skip_user)) {
        return next(frame);
    }
    st = next(frame);
    if (st != CFW_OK) {
        return st;
    }
    cfw_sec_headers_emit(res, "Content-Security-Policy",
                         &headers->content_security_policy);
    cfw_sec_headers_emit(res, "Referrer-Policy",
                         &headers->referrer_policy);
    cfw_sec_headers_emit(res, "Permissions-Policy",
                         &headers->permissions_policy);
    cfw_sec_headers_emit(res, "Strict-Transport-Security",
                         &headers->strict_transport_security);
    cfw_sec_headers_emit(res, "X-Content-Type-Options",
                         &headers->x_content_type_options);
    cfw_sec_headers_emit(res, "X-Frame-Options", &headers->x_frame_options);
    return CFW_OK;
}
