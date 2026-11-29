/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#include <cfw/error_response.h>

#include <cfw/strview.h>

#include <string.h>

/* JSON error bodies are static strings so the helpers impose no
 * storage or lifetime requirements on callers (ADR 0079). Reason
 * phrases mirror cfw_http_status_reason and are fixed RFC text —
 * none contain characters requiring JSON escaping. */
typedef struct cfw_error_json_entry {
    cfw_http_status_t status;
    const char *body;
} cfw_error_json_entry_t;

static const cfw_error_json_entry_t cfw_error_json[] = {
    {CFW_HTTP_STATUS_CONTINUE, "{\"status\":100,\"reason\":\"Continue\"}"},
    {CFW_HTTP_STATUS_SWITCHING_PROTOCOLS,
     "{\"status\":101,\"reason\":\"Switching Protocols\"}"},
    {CFW_HTTP_STATUS_OK, "{\"status\":200,\"reason\":\"OK\"}"},
    {CFW_HTTP_STATUS_CREATED, "{\"status\":201,\"reason\":\"Created\"}"},
    {CFW_HTTP_STATUS_ACCEPTED, "{\"status\":202,\"reason\":\"Accepted\"}"},
    {CFW_HTTP_STATUS_NO_CONTENT,
     "{\"status\":204,\"reason\":\"No Content\"}"},
    {CFW_HTTP_STATUS_PARTIAL_CONTENT,
     "{\"status\":206,\"reason\":\"Partial Content\"}"},
    {CFW_HTTP_STATUS_MOVED_PERMANENTLY,
     "{\"status\":301,\"reason\":\"Moved Permanently\"}"},
    {CFW_HTTP_STATUS_FOUND, "{\"status\":302,\"reason\":\"Found\"}"},
    {CFW_HTTP_STATUS_SEE_OTHER,
     "{\"status\":303,\"reason\":\"See Other\"}"},
    {CFW_HTTP_STATUS_NOT_MODIFIED,
     "{\"status\":304,\"reason\":\"Not Modified\"}"},
    {CFW_HTTP_STATUS_TEMPORARY_REDIRECT,
     "{\"status\":307,\"reason\":\"Temporary Redirect\"}"},
    {CFW_HTTP_STATUS_PERMANENT_REDIRECT,
     "{\"status\":308,\"reason\":\"Permanent Redirect\"}"},
    {CFW_HTTP_STATUS_BAD_REQUEST,
     "{\"status\":400,\"reason\":\"Bad Request\"}"},
    {CFW_HTTP_STATUS_UNAUTHORIZED,
     "{\"status\":401,\"reason\":\"Unauthorized\"}"},
    {CFW_HTTP_STATUS_FORBIDDEN,
     "{\"status\":403,\"reason\":\"Forbidden\"}"},
    {CFW_HTTP_STATUS_NOT_FOUND,
     "{\"status\":404,\"reason\":\"Not Found\"}"},
    {CFW_HTTP_STATUS_METHOD_NOT_ALLOWED,
     "{\"status\":405,\"reason\":\"Method Not Allowed\"}"},
    {CFW_HTTP_STATUS_REQUEST_TIMEOUT,
     "{\"status\":408,\"reason\":\"Request Timeout\"}"},
    {CFW_HTTP_STATUS_CONFLICT,
     "{\"status\":409,\"reason\":\"Conflict\"}"},
    {CFW_HTTP_STATUS_PRECONDITION_FAILED,
     "{\"status\":412,\"reason\":\"Precondition Failed\"}"},
    {CFW_HTTP_STATUS_PAYLOAD_TOO_LARGE,
     "{\"status\":413,\"reason\":\"Payload Too Large\"}"},
    {CFW_HTTP_STATUS_URI_TOO_LONG,
     "{\"status\":414,\"reason\":\"URI Too Long\"}"},
    {CFW_HTTP_STATUS_UNSUPPORTED_MEDIA_TYPE,
     "{\"status\":415,\"reason\":\"Unsupported Media Type\"}"},
    {CFW_HTTP_STATUS_RANGE_NOT_SATISFIABLE,
     "{\"status\":416,\"reason\":\"Range Not Satisfiable\"}"},
    {CFW_HTTP_STATUS_EXPECTATION_FAILED,
     "{\"status\":417,\"reason\":\"Expectation Failed\"}"},
    {CFW_HTTP_STATUS_TOO_MANY_REQUESTS,
     "{\"status\":429,\"reason\":\"Too Many Requests\"}"},
    {CFW_HTTP_STATUS_INTERNAL_SERVER_ERROR,
     "{\"status\":500,\"reason\":\"Internal Server Error\"}"},
    {CFW_HTTP_STATUS_NOT_IMPLEMENTED,
     "{\"status\":501,\"reason\":\"Not Implemented\"}"},
    {CFW_HTTP_STATUS_BAD_GATEWAY,
     "{\"status\":502,\"reason\":\"Bad Gateway\"}"},
    {CFW_HTTP_STATUS_SERVICE_UNAVAILABLE,
     "{\"status\":503,\"reason\":\"Service Unavailable\"}"},
    {CFW_HTTP_STATUS_GATEWAY_TIMEOUT,
     "{\"status\":504,\"reason\":\"Gateway Timeout\"}"},
};

static const char *cfw_error_json_body(cfw_http_status_t status,
                                       size_t *size)
{
    size_t i;

    for (i = 0; i < sizeof(cfw_error_json) / sizeof(cfw_error_json[0]);
         i++) {
        if (cfw_error_json[i].status == status) {
            *size = strlen(cfw_error_json[i].body);
            return cfw_error_json[i].body;
        }
    }
    *size = 0;
    return NULL;
}

/* Appends `value` under `name` unless the response already carries a
 * header of that name (case-insensitive). Scratch exhaustion is
 * non-fatal. */
static void cfw_error_header(cfw_response_t *res, const char *name,
                             const char *value)
{
    cfw_strview_t hn;
    cfw_strview_t hv;
    size_t i;

    cfw_strview_from_cstr(&hn, name);
    for (i = 0; i < res->header_count; i++) {
        int equal = 0;
        if (cfw_strview_equal_nocase(&res->headers[i].name, &hn,
                                     &equal) == CFW_OK &&
            equal) {
            return;
        }
    }
    cfw_strview_from_cstr(&hv, value);
    (void)cfw_response_header_add(res, &hn, &hv);
}

static void cfw_error_fill(cfw_response_t *res, cfw_http_status_t status,
                           const char *content_type, int json)
{
    const char *reason;
    const char *body = NULL;
    size_t body_size = 0;

    if (res == NULL) {
        return;
    }
    res->status = status;
    memset(&res->body, 0, sizeof(res->body));
    res->stream = NULL;
    res->stream_user = NULL;
    res->stream_end = NULL;
    res->stream_size = CFW_STREAM_SIZE_UNKNOWN;

    if (json) {
        body = cfw_error_json_body(status, &body_size);
    } else {
        reason = cfw_http_status_reason(status);
        if (reason != NULL) {
            body = reason;
            body_size = strlen(reason);
        }
    }
    if (body != NULL) {
        res->body.data = (const uint8_t *)body;
        res->body.size = body_size;
    }
    cfw_error_header(res, "Content-Type", content_type);
}

void cfw_error_respond(cfw_response_t *res, cfw_http_status_t status)
{
    cfw_error_fill(res, status, "text/plain; charset=utf-8", 0);
}

void cfw_error_respond_json(cfw_response_t *res, cfw_http_status_t status)
{
    cfw_error_fill(res, status, "application/json", 1);
}

void cfw_error_handler_text(cfw_request_t *req, cfw_response_t *res,
                            cfw_http_status_t status_hint, void *user)
{
    (void)req;
    (void)user;
    cfw_error_respond(res, status_hint);
}

void cfw_error_handler_json(cfw_request_t *req, cfw_response_t *res,
                            cfw_http_status_t status_hint, void *user)
{
    (void)req;
    (void)user;
    cfw_error_respond_json(res, status_hint);
}
