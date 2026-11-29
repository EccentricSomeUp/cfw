/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#ifndef CFW_ERROR_RESPONSE_H
#define CFW_ERROR_RESPONSE_H

#include <cfw/dispatch.h>
#include <cfw/http.h>
#include <cfw/status.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Standard error responses (ADR 0079). Two helpers fill a
 * cfw_response_t with a status and a generic, non-leaking body, and
 * two ready-made cfw_dispatch_error_fn implementations give
 * applications a consistent error surface — including route-miss
 * 404/405 responses — with one line of configuration:
 *
 *     cfw_dispatch_options_t options = {
 *         .router = &router,
 *         .handler = app_handler,
 *         .error_handler = cfw_error_handler_json,
 *         .max_middleware = 8,
 *     };
 *
 * Bodies never echo request data, internals, or exception text; the
 * standard reason phrase is the entire payload. All storage is
 * static, so the helpers are safe from any handler, middleware, or
 * error-handler context and impose no lifetime requirements.
 */

/* Fills `res` for a plain-text error response: status is set, the
 * body becomes the standard reason phrase ("Not Found", ...), any
 * streaming body fields are cleared, and "Content-Type:
 * text/plain; charset=utf-8" is appended unless the response already
 * carries a Content-Type header (matched case-insensitively).
 * Header-scratch exhaustion is non-fatal. For an unrecognized status
 * the body is left empty. NULL res is ignored. */
CFW_API void cfw_error_respond(cfw_response_t *res,
                               cfw_http_status_t status);

/* Same as cfw_error_respond but emits "Content-Type: application/json"
 * and a JSON body of the form {"status":404,"reason":"Not Found"}.
 * For an unrecognized status the body is left empty. */
CFW_API void cfw_error_respond_json(cfw_response_t *res,
                                    cfw_http_status_t status);

/* cfw_dispatch_error_fn implementation emitting the plain-text error
 * response for `status_hint`. Install as
 * cfw_dispatch_options_t.error_handler; `user` is ignored. */
CFW_API void cfw_error_handler_text(cfw_request_t *req,
                                    cfw_response_t *res,
                                    cfw_http_status_t status_hint,
                                    void *user);

/* cfw_dispatch_error_fn implementation emitting the JSON error
 * response for `status_hint`. Install as
 * cfw_dispatch_options_t.error_handler; `user` is ignored. */
CFW_API void cfw_error_handler_json(cfw_request_t *req,
                                    cfw_response_t *res,
                                    cfw_http_status_t status_hint,
                                    void *user);

#ifdef __cplusplus
}
#endif

#endif /* CFW_ERROR_RESPONSE_H */
