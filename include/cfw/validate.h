/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#ifndef CFW_VALIDATE_H
#define CFW_VALIDATE_H

#include <cfw/dispatch.h>
#include <cfw/query.h>
#include <cfw/status.h>
#include <cfw/strview.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Declarative, bounds-checked request validation helpers (ADR 0080).
 * Validation stays syntax-level: these helpers check that parameters,
 * headers, and body fields have the expected shape and range — they
 * never encode business rules, which remain application code.
 *
 * Two layers:
 *
 * - cfw_validate_request evaluates an ordered rule array against a
 *   cfw_request_t and reports the first failure by index. Pair a
 *   failure with cfw_error_respond (cfw/error_response.h) for a
 *   consistent 400.
 * - cfw_validate_u64 / _i64 / _token are pure scalar validators, and
 *   cfw_validate_query_get / _body_field_get extract decoded values.
 *
 * Query rules and extraction need cfw_validate_scratch_t: decoded
 * pairs require caller storage (the framework has no general
 * allocator). Size it once — an arena at dispatch setup or a fixed
 * buffer bounded by the server's max head/body size — and share it;
 * it is stateless between calls. Rule lists without query kinds may
 * pass scratch == NULL.
 */

typedef enum cfw_validate_kind {
    /* Reserved; kinds start at 1 so a zeroed rule is never valid. */
    CFW_VALIDATE_KIND_NONE = 0,
    /* number is a 1u << cfw_http_method_t bitmask of allowed methods. */
    CFW_VALIDATE_METHOD = 1,
    /* name must be present with a nonempty value. */
    CFW_VALIDATE_HEADER_PRESENT = 2,
    /* name's first value must equal `value`; CFW_VALIDATE_ICASE
     * compares case-insensitively (default: exact). */
    CFW_VALIDATE_HEADER_EQUALS = 3,
    /* Content-Type media type (parameters ignored) must equal `value`,
     * always case-insensitively; `value` must not contain ';'. */
    CFW_VALIDATE_CONTENT_TYPE = 4,
    /* req->body.size must be <= number. */
    CFW_VALIDATE_BODY_MAX = 5,
    /* name must be a matched route parameter. */
    CFW_VALIDATE_ROUTE_PARAM = 6,
    /* name must be a matched route parameter parsing as a decimal
     * integer in [number, number2] (inclusive). */
    CFW_VALIDATE_ROUTE_PARAM_U64 = 7,
    /* name must be present in the query string (first match wins). */
    CFW_VALIDATE_QUERY_PARAM = 8,
    /* name must be a query parameter parsing as a decimal integer in
     * [number, number2]; requires scratch. */
    CFW_VALIDATE_QUERY_PARAM_U64 = 9
} cfw_validate_kind_t;

/* Rule flags. */
#define CFW_VALIDATE_ICASE 0x1u

typedef struct cfw_validate_rule {
    cfw_validate_kind_t kind;
    /* Header/parameter name where the kind requires one. */
    cfw_strview_t name;
    /* Expected literal for *_EQUALS / CFW_VALIDATE_CONTENT_TYPE. */
    cfw_strview_t value;
    /* METHOD: method bitmask. BODY_MAX: max body bytes.
     * *_U64: inclusive minimum. */
    uint64_t number;
    /* *_U64: inclusive maximum. */
    uint64_t number2;
    /* CFW_VALIDATE_ICASE and friends; must be 0 or CFW_VALIDATE_ICASE. */
    uint32_t flags;
} cfw_validate_rule_t;

/* Caller scratch for query decoding; see the module comment. `data`
 * must be at least query->size + 1 bytes for the request being
 * validated; `pairs`/`pair_capacity` bound stored pairs (extras are
 * dropped, which only affects duplicate-name edge cases). */
typedef struct cfw_validate_scratch {
    char *data;
    size_t size;
    cfw_query_pair_t *pairs;
    size_t pair_capacity;
} cfw_validate_scratch_t;

/* Evaluates `rules` in order against `req`.
 *
 * Returns CFW_OK when every rule passes. On the first failure returns
 * CFW_ERROR_INVALID_ARGUMENT and, when failed_index is non-NULL, sets
 * it to the failing rule's index. Returns CFW_ERROR_NOMEM when a query
 * rule needs scratch that is absent or too small (failed_index is
 * then set to SIZE_MAX when non-NULL). Malformed rules (unknown kind,
 * missing name/value, min > max, unknown flags) also fail with
 * CFW_ERROR_INVALID_ARGUMENT and failed_index set to the rule index.
 *
 * Header and route-param lookups use first-match semantics, matching
 * cfw_request_header / cfw_route_match_param. Numeric rules accept
 * only canonical decimal text — percent-encoded digits are rejected.
 * `scratch` may be NULL when no query rule is present. */
CFW_API cfw_status_t cfw_validate_request(
    const cfw_request_t *req, const cfw_validate_rule_t *rules,
    size_t rule_count, const cfw_validate_scratch_t *scratch,
    size_t *failed_index);

/* Parses `text` as a canonical unsigned decimal integer ([0-9]+, no
 * sign, no whitespace, no leading '+') and requires min <= value <=
 * max (inclusive). Rejects empty input, non-digits, overflow, and
 * out-of-range values with CFW_ERROR_INVALID_ARGUMENT; `out` is only
 * written on success. min > max is invalid. */
CFW_API cfw_status_t cfw_validate_u64(const cfw_strview_t *text,
                                      uint64_t min, uint64_t max,
                                      uint64_t *out);

/* Parses `text` as a canonical signed decimal integer: optional single
 * leading '-', then digits; INT64_MIN is accepted. Same failure
 * contract as cfw_validate_u64. */
CFW_API cfw_status_t cfw_validate_i64(const cfw_strview_t *text,
                                      int64_t min, int64_t max,
                                      int64_t *out);

/* Returns nonzero when `text` consists solely of RFC 9110 token
 * characters and is nonempty. */
CFW_API int cfw_validate_token(const cfw_strview_t *text);

/* Returns the first decoded query pair named `name` (exact,
 * case-sensitive) into `pair`. The pair's views reference `scratch`
 * storage and remain valid until the next parse on the same scratch.
 * Returns CFW_ERROR_INVALID_ARGUMENT when absent, arguments are
 * invalid, or scratch is insufficient; CFW_ERROR_NOMEM when scratch
 * cannot hold the decode. */
CFW_API cfw_status_t cfw_validate_query_get(
    const cfw_request_t *req, const cfw_strview_t *name,
    const cfw_validate_scratch_t *scratch, cfw_query_pair_t *pair);

/* Same as cfw_validate_query_get but parses `req->body` as an
 * application/x-www-form-urlencoded body. Callers should gate on
 * CFW_VALIDATE_CONTENT_TYPE first; the helper parses regardless of
 * the declared type. */
CFW_API cfw_status_t cfw_validate_body_field_get(
    const cfw_request_t *req, const cfw_strview_t *name,
    const cfw_validate_scratch_t *scratch, cfw_query_pair_t *pair);

/* Extracts the media essence of a Content-Type field value: the
 * substring up to the first ';' (parameters), with trailing SP/TAB
 * trimmed. The result is a view into `content_type` — compare it
 * case-insensitively (cfw_strview_equal_nocase) against expected
 * types like "application/json". Used by CFW_VALIDATE_CONTENT_TYPE
 * and by the dispatch route policy (ADR 0084). */
CFW_API void cfw_content_type_essence(const cfw_strview_t *content_type,
                                      cfw_strview_t *essence);

#ifdef __cplusplus
}
#endif

#endif /* CFW_VALIDATE_H */
