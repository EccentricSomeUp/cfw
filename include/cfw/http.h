/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#ifndef CFW_HTTP_H
#define CFW_HTTP_H

#include <cfw/buffer.h>
#include <cfw/export.h>
#include <cfw/status.h>
#include <cfw/strview.h>

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * HTTP/1.x primitives. Parsing functions operate on cfw_strview_t inputs
 * and never read past the view bounds. Unknown or malformed tokens are
 * reported distinctly from valid-but-uncommon values so callers can choose
 * between rejecting and tolerating input.
 */

typedef enum cfw_http_method {
    CFW_HTTP_METHOD_UNKNOWN = 0,
    CFW_HTTP_METHOD_GET,
    CFW_HTTP_METHOD_HEAD,
    CFW_HTTP_METHOD_POST,
    CFW_HTTP_METHOD_PUT,
    CFW_HTTP_METHOD_DELETE,
    CFW_HTTP_METHOD_CONNECT,
    CFW_HTTP_METHOD_OPTIONS,
    CFW_HTTP_METHOD_TRACE,
    CFW_HTTP_METHOD_PATCH
} cfw_http_method_t;

typedef struct cfw_http_version {
    uint8_t major;
    uint8_t minor;
} cfw_http_version_t;

typedef enum cfw_http_status {
    CFW_HTTP_STATUS_CONTINUE = 100,
    CFW_HTTP_STATUS_SWITCHING_PROTOCOLS = 101,
    CFW_HTTP_STATUS_OK = 200,
    CFW_HTTP_STATUS_CREATED = 201,
    CFW_HTTP_STATUS_ACCEPTED = 202,
    CFW_HTTP_STATUS_NO_CONTENT = 204,
    CFW_HTTP_STATUS_PARTIAL_CONTENT = 206,
    CFW_HTTP_STATUS_MOVED_PERMANENTLY = 301,
    CFW_HTTP_STATUS_FOUND = 302,
    CFW_HTTP_STATUS_SEE_OTHER = 303,
    CFW_HTTP_STATUS_NOT_MODIFIED = 304,
    CFW_HTTP_STATUS_TEMPORARY_REDIRECT = 307,
    CFW_HTTP_STATUS_PERMANENT_REDIRECT = 308,
    CFW_HTTP_STATUS_BAD_REQUEST = 400,
    CFW_HTTP_STATUS_UNAUTHORIZED = 401,
    CFW_HTTP_STATUS_FORBIDDEN = 403,
    CFW_HTTP_STATUS_NOT_FOUND = 404,
    CFW_HTTP_STATUS_METHOD_NOT_ALLOWED = 405,
    CFW_HTTP_STATUS_REQUEST_TIMEOUT = 408,
    CFW_HTTP_STATUS_CONFLICT = 409,
    CFW_HTTP_STATUS_PRECONDITION_FAILED = 412,
    CFW_HTTP_STATUS_PAYLOAD_TOO_LARGE = 413,
    CFW_HTTP_STATUS_URI_TOO_LONG = 414,
    CFW_HTTP_STATUS_UNSUPPORTED_MEDIA_TYPE = 415,
    CFW_HTTP_STATUS_RANGE_NOT_SATISFIABLE = 416,
    CFW_HTTP_STATUS_EXPECTATION_FAILED = 417,
    CFW_HTTP_STATUS_TOO_MANY_REQUESTS = 429,
    CFW_HTTP_STATUS_INTERNAL_SERVER_ERROR = 500,
    CFW_HTTP_STATUS_NOT_IMPLEMENTED = 501,
    CFW_HTTP_STATUS_BAD_GATEWAY = 502,
    CFW_HTTP_STATUS_SERVICE_UNAVAILABLE = 503,
    CFW_HTTP_STATUS_GATEWAY_TIMEOUT = 504
} cfw_http_status_t;

typedef struct cfw_http_header {
    cfw_strview_t name;
    cfw_strview_t value;
} cfw_http_header_t;

typedef struct cfw_http_request_line {
    cfw_http_method_t method;
    cfw_strview_t target;
    cfw_http_version_t version;
} cfw_http_request_line_t;

/* Parses one request line (no trailing CRLF) in origin, absolute,
 * authority, or asterisk form. The target is validated only for
 * control characters and whitespace; form-specific validation belongs to
 * the routing layer. */
CFW_API cfw_status_t cfw_http_request_line_parse(
    const cfw_strview_t *line, cfw_http_request_line_t *request_line);

typedef struct cfw_http_request_head {
    cfw_http_request_line_t request_line;
    /* Header section including its terminating empty line; iterate with
     * cfw_http_headers_next, which stops at the empty line. */
    cfw_strview_t headers;
} cfw_http_request_head_t;

/* Parses a complete request head: request line, header lines, and the
 * mandatory empty-line terminator. The input must contain exactly the head
 * bytes and nothing after the final CRLF. */
CFW_API cfw_status_t cfw_http_request_head_parse(
    const cfw_strview_t *head, cfw_http_request_head_t *request_head);

typedef enum cfw_http_body_framing {
    CFW_HTTP_BODY_NONE = 0,
    CFW_HTTP_BODY_CONTENT_LENGTH,
    CFW_HTTP_BODY_CHUNKED,
    /* Response bodies delimited by connection close: no
     * Content-Length or Transfer-Encoding was present. Only
     * cfw_http_response_framing produces this value; the caller must
     * read until EOF to obtain the complete body. */
    CFW_HTTP_BODY_UNTIL_CLOSE
} cfw_http_body_framing_t;

typedef struct cfw_http_message_framing {
    cfw_http_body_framing_t framing;
    /* Valid only when framing == CFW_HTTP_BODY_CONTENT_LENGTH. */
    uint64_t content_length;
} cfw_http_message_framing_t;

/* Determines request body framing from a parsed head using
 * request-smuggling-resistant rules:
 * - Content-Length must be 1*DIGIT; multiple occurrences must carry the
 *   same numeric value.
 * - Transfer-Encoding must appear at most once and its value must be
 *   exactly "chunked" (case-insensitive).
 * - Content-Length combined with Transfer-Encoding is rejected.
 * Returns CFW_ERROR_INVALID_ARGUMENT on any violation; the caller maps it
 * to 400 Bad Request. */
CFW_API cfw_status_t cfw_http_request_framing(
    const cfw_http_request_head_t *request_head,
    cfw_http_message_framing_t *framing);

/* ------------------------------------------------------------------ */
/* Response head parsing (client side)                                 */
/* ------------------------------------------------------------------ */

typedef struct cfw_http_response_head {
    cfw_http_version_t version;
    /* Raw three-digit status code (100-999). Map known codes with
     * cfw_http_status_parse; unrecognized codes are valid HTTP. */
    uint32_t status_code;
    /* Reason phrase; may be empty. */
    cfw_strview_t reason;
    /* Header section including its terminating empty line; iterate
     * with cfw_http_headers_next, which stops at the empty line. */
    cfw_strview_t headers;
} cfw_http_response_head_t;

/* Parses a complete response head: status line, header lines, and the
 * mandatory empty-line terminator. Mirrors cfw_http_request_head_parse:
 * the input must contain exactly the head bytes and nothing after the
 * final CRLF. The status code must be exactly three digits; the reason
 * phrase is optional and validated as a field of HTAB/SP/VCHAR/obs-text. */
CFW_API cfw_status_t cfw_http_response_head_parse(
    const cfw_strview_t *head, cfw_http_response_head_t *response_head);

/* Determines response body framing from a parsed head and the request
 * method, using request-smuggling-resistant rules:
 * - HEAD responses, 1xx, 204, and 304 responses never carry a body
 *   (framing NONE) regardless of declared lengths.
 * - A sole "chunked" Transfer-Encoding selects chunked framing and
 *   overrides Content-Length per RFC 9112 (the CL is ignored).
 * - Multiple or non-"chunked" Transfer-Encoding values are rejected.
 * - Without Transfer-Encoding, Content-Length must be 1*DIGIT with
 *   consistent duplicates; conflicting values are rejected.
 * - With neither, framing is CFW_HTTP_BODY_UNTIL_CLOSE.
 * Returns CFW_ERROR_INVALID_ARGUMENT on any violation. */
CFW_API cfw_status_t cfw_http_response_framing(
    const cfw_http_response_head_t *response_head,
    cfw_http_method_t method,
    cfw_http_message_framing_t *framing);

/* Incremental request-head reader for streamed transport. Accumulates
 * bytes until the "\r\n\r\n" terminator, enforcing a configurable size
 * limit, then exposes the head for cfw_http_request_head_parse. Bytes
 * past the terminator (body or pipelined data) are reported as unconsumed
 * so the caller retains them. */

typedef struct cfw_http_head_reader {
    cfw_buffer_t buffer;
    size_t max_size;
    int complete;
    size_t head_size;
} cfw_http_head_reader_t;

CFW_API cfw_status_t cfw_http_head_reader_init(cfw_http_head_reader_t *reader,
                                               size_t max_size);
CFW_API void cfw_http_head_reader_free(cfw_http_head_reader_t *reader);

/* Resets the reader for the next head on a persistent connection, keeping
 * the allocated buffer capacity. */
CFW_API void cfw_http_head_reader_reset(cfw_http_head_reader_t *reader);

/* Appends input to the pending head. On success *consumed receives the
 * number of input bytes belonging to the head; any remainder (body or
 * pipelined bytes) is not retained and must be handled by the caller.
 * Returns CFW_ERROR_INVALID_ARGUMENT once the accumulated head would
 * exceed max_size. Safe to call again after completion; it then consumes
 * nothing. */
CFW_API cfw_status_t cfw_http_head_reader_feed(cfw_http_head_reader_t *reader,
                                               const cfw_span_t *input,
                                               size_t *consumed);

CFW_API int cfw_http_head_reader_is_complete(
    const cfw_http_head_reader_t *reader);

/* Returns the accumulated head bytes (without bytes past the terminator)
 * once complete; CFW_ERROR_INVALID_ARGUMENT otherwise. The view is valid
 * until the next feed or free. */
CFW_API cfw_status_t cfw_http_head_reader_head(
    const cfw_http_head_reader_t *reader, cfw_strview_t *head);

/* Incremental chunked-transfer decoder. Consumes framing bytes and yields
 * decoded body bytes as a zero-copy view into the input; a single call may
 * return at most one contiguous body span, stopping at chunk boundaries so
 * the caller re-invokes with the remaining input. */

#define CFW_HTTP_CHUNKED_MAX_LINE 4096u

typedef enum cfw_http_chunked_state {
    CFW_HTTP_CHUNKED_STATE_SIZE = 0,
    CFW_HTTP_CHUNKED_STATE_DATA,
    CFW_HTTP_CHUNKED_STATE_DATA_CRLF,
    CFW_HTTP_CHUNKED_STATE_TRAILER,
    CFW_HTTP_CHUNKED_STATE_DONE
} cfw_http_chunked_state_t;

typedef struct cfw_http_chunked_decoder {
    cfw_http_chunked_state_t state;
    uint64_t remaining;
    int cr_pending;
    int done;
    size_t line_len;
    char line_buf[CFW_HTTP_CHUNKED_MAX_LINE];
} cfw_http_chunked_decoder_t;

CFW_API void cfw_http_chunked_decoder_init(cfw_http_chunked_decoder_t *decoder);

/* Feeds input bytes to the decoder. On return:
 * - output receives the decoded body bytes produced by this call (a view
 *   into input; empty when only framing bytes were consumed);
 * - consumed receives the number of input bytes used — bytes past it
 *   belong to the next pipelined message;
 * - finished is set to 1 once the terminal chunk and trailers are done.
 * The decoder must not be called again after finished == 1. Chunk-size and
 * trailer lines are bounded by CFW_HTTP_CHUNKED_MAX_LINE; chunk extensions
 * are accepted but must be printable ASCII. Trailer fields must satisfy the
 * same grammar as header fields. Bare LF and malformed hex sizes are
 * rejected with CFW_ERROR_INVALID_ARGUMENT. */
CFW_API cfw_status_t cfw_http_chunked_decode(
    cfw_http_chunked_decoder_t *decoder, const cfw_span_t *input,
    cfw_span_t *output, size_t *consumed, int *finished);

CFW_API cfw_status_t cfw_http_headers_next(const cfw_strview_t *block,
                                           size_t *cursor,
                                           cfw_http_header_t *header,
                                           int *done);

/* Extracts the path component of a request-target for routing:
 * - origin-form "/path?query" → "/path"
 * - absolute-form "http://host/path?query" → "/path" ("/" when absent)
 * - authority-form and asterisk-form have no path →
 *   CFW_ERROR_INVALID_ARGUMENT (also absolute-form lacking a path
 *   component, since no '/' byte exists to reference)
 * The returned view references the input; query and fragment are excluded. */
CFW_API cfw_status_t cfw_http_target_path(const cfw_strview_t *target,
                                         cfw_strview_t *path);

/* Extracts the query component of a request-target: the text after
 * the first '?' (an empty view when no '?' is present). Works for
 * every target form since it only scans for '?'. The returned view
 * references the input; pair it with cfw_query_parse (cfw/query.h)
 * for decoded access. */
CFW_API cfw_status_t cfw_http_target_query(const cfw_strview_t *target,
                                           cfw_strview_t *query);

CFW_API const char *cfw_http_method_name(cfw_http_method_t method);
CFW_API cfw_status_t cfw_http_method_parse(const cfw_strview_t *token,
                                           cfw_http_method_t *method);
CFW_API cfw_status_t cfw_http_version_format(const cfw_http_version_t *version,
                                             char *buffer, size_t capacity);
CFW_API cfw_status_t cfw_http_version_parse(const cfw_strview_t *token,
                                            cfw_http_version_t *version);
CFW_API const char *cfw_http_status_reason(cfw_http_status_t status);

/* Response serialization. Format functions write into caller-provided
 * buffers and return CFW_ERROR_INVALID_ARGUMENT when the buffer is too
 * small, matching cfw_http_version_format. */

/* Formats the status line "HTTP/D.D NNN Reason-Phrase\r\n". The status
 * must be a known cfw_http_status_t value. */
CFW_API cfw_status_t cfw_http_status_line_format(
    const cfw_http_version_t *version, cfw_http_status_t status,
    char *buffer, size_t capacity, size_t *written);

/* Formats one header field line "Name: value\r\n". The name must be a
 * valid HTTP token and the value must satisfy the field-value grammar
 * (VCHAR, obs-text, SP, HTAB; no other control characters). */
CFW_API cfw_status_t cfw_http_header_line_format(
    const cfw_strview_t *name, const cfw_strview_t *value,
    char *buffer, size_t capacity, size_t *written);

/* Formats a complete response head: status line, each header line, and
 * the terminating empty line. */
CFW_API cfw_status_t cfw_http_response_head_format(
    const cfw_http_version_t *version, cfw_http_status_t status,
    const cfw_http_header_t *headers, size_t header_count,
    char *buffer, size_t capacity, size_t *written);

/* Formats a complete request head (client side): request line
 * "METHOD target HTTP/x.y", each header line, and the terminating
 * empty line. The method must be a known cfw_http_method_t value; the
 * target must be nonempty and contain no control characters, SP, or
 * DEL (origin-, absolute-, authority-, and asterisk-forms are all
 * accepted — form validation belongs to the server). */
CFW_API cfw_status_t cfw_http_request_head_format(
    cfw_http_method_t method, const cfw_strview_t *target,
    const cfw_http_version_t *version,
    const cfw_http_header_t *headers, size_t header_count,
    char *buffer, size_t capacity, size_t *written);

/* Returns nonzero when a response to `method` with `status` may carry a
 * message body: false for HEAD, 1xx, 204, and 304 responses. */
CFW_API int cfw_http_response_has_body(cfw_http_method_t method,
                                       cfw_http_status_t status);
/* Formats `unix_seconds` (seconds since the Unix epoch) as an
 * IMF-fixdate HTTP-date, e.g. "Sun, 06 Nov 1994 08:49:37 GMT".
 * Requires capacity >= 30 (29 chars plus NUL). Seconds outside the
 * representable four-digit-year range are rejected. */
CFW_API cfw_status_t cfw_http_date_format(int64_t unix_seconds,
                                          char *out, size_t capacity);
/* Parses an HTTP-date (IMF-fixdate, obsolete RFC 850, or ANSI C
 * asctime) into seconds since the Unix epoch. IMF-fixdate and asctime
 * are absolute; RFC 850 two-digit years are resolved against `now`
 * (which must be non-negative) using the RFC 9110 50-year rule.
 * Malformed dates, out-of-range fields, and years outside 1900..9999
 * are rejected. cfw_http_date_parse uses the current wall clock for the
 * RFC 850 reference time; cfw_http_date_parse_at is the deterministic
 * variant for callers that already have one. */
CFW_API cfw_status_t cfw_http_date_parse_at(const cfw_strview_t *text,
                                            int64_t now_unix_seconds,
                                            int64_t *unix_seconds);
CFW_API cfw_status_t cfw_http_date_parse(const cfw_strview_t *text,
                                         int64_t *unix_seconds);
CFW_API cfw_status_t cfw_http_status_parse(uint32_t code,
                                           cfw_http_status_t *status);

/* Parsed Content-Range field value (RFC 9110 section 14.4, ADR 0087).
 * Two forms are recognized:
 * - "bytes <first>-<last>/<complete-length>" — a byte range;
 *   has_complete is 1 and complete holds the total, or the total was
 *   "*" and has_complete is 0.
 * - the unsatisfied form (asterisk range, e.g. "bytes * /<len>") —
 *   unsatisfied is 1 and start/end/has_complete are meaningless.
 * For the range form, first <= last is enforced; comparisons against
 * the resource's actual size are the caller's job. */
typedef struct cfw_content_range {
    uint64_t start;      /* First byte position, inclusive. */
    uint64_t end;        /* Last byte position, inclusive. */
    uint64_t complete;   /* Complete representation length. */
    int has_complete;    /* Nonzero when complete is a number. */
    int unsatisfied;     /* Nonzero for the asterisk-range form. */
} cfw_content_range_t;

/* Parses a Content-Range field value. Returns CFW_OK and fills `out`
 * (which must be non-NULL), or CFW_ERROR_INVALID_ARGUMENT for NULL
 * arguments, non-bytes units, malformed numbers, first > last, or
 * trailing garbage. Numbers must be canonical decimals: digits only,
 * no sign, no leading zeros (a single "0" is allowed), and no
 * uint64_t overflow. OWS around the value and single spaces inside
 * the grammar are tolerated; anything else is rejected. */
CFW_API cfw_status_t cfw_http_content_range_parse(
    const cfw_strview_t *value, cfw_content_range_t *out);

#ifdef __cplusplus
}
#endif

#endif /* CFW_HTTP_H */
