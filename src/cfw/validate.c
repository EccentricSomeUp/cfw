/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#include <cfw/validate.h>

#include "private/http_fields.h"

#include <cfw/http.h>

#include <limits.h>
#include <string.h>

static int cfw_validate_rule_shape_ok(const cfw_validate_rule_t *rule)
{
    int needs_name;
    int needs_value;

    if (rule->flags & ~(uint32_t)CFW_VALIDATE_ICASE) {
        return 0;
    }
    switch (rule->kind) {
    case CFW_VALIDATE_METHOD:
    case CFW_VALIDATE_BODY_MAX:
        needs_name = 0;
        needs_value = 0;
        break;
    case CFW_VALIDATE_HEADER_PRESENT:
    case CFW_VALIDATE_ROUTE_PARAM:
    case CFW_VALIDATE_QUERY_PARAM:
        needs_name = 1;
        needs_value = 0;
        break;
    case CFW_VALIDATE_HEADER_EQUALS:
        needs_name = 1;
        needs_value = 1;
        break;
    case CFW_VALIDATE_CONTENT_TYPE:
        needs_name = 0;
        needs_value = 1;
        break;
    case CFW_VALIDATE_ROUTE_PARAM_U64:
    case CFW_VALIDATE_QUERY_PARAM_U64:
        needs_name = 1;
        needs_value = 0;
        if (rule->number > rule->number2) {
            return 0;
        }
        break;
    default:
        return 0;
    }
    if (needs_name &&
        (rule->name.data == NULL || rule->name.size == 0)) {
        return 0;
    }
    if (needs_value &&
        (rule->value.data == NULL || rule->value.size == 0)) {
        return 0;
    }
    if (rule->kind == CFW_VALIDATE_CONTENT_TYPE) {
        /* The compared essence never contains parameters. */
        if (memchr(rule->value.data, ';', rule->value.size) != NULL) {
            return 0;
        }
    }
    return 1;
}

cfw_status_t cfw_validate_u64(const cfw_strview_t *text, uint64_t min,
                              uint64_t max, uint64_t *out)
{
    uint64_t value = 0;
    size_t i;

    if (text == NULL || out == NULL || min > max ||
        (text->size != 0 && text->data == NULL) || text->size == 0) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    for (i = 0; i < text->size; i++) {
        unsigned char c = (unsigned char)text->data[i];
        uint64_t digit;
        if (c < '0' || c > '9') {
            return CFW_ERROR_INVALID_ARGUMENT;
        }
        digit = (uint64_t)(c - '0');
        if (value > (UINT64_MAX - digit) / 10) {
            return CFW_ERROR_INVALID_ARGUMENT;
        }
        value = value * 10 + digit;
    }
    if (value < min || value > max) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    *out = value;
    return CFW_OK;
}

cfw_status_t cfw_validate_i64(const cfw_strview_t *text, int64_t min,
                              int64_t max, int64_t *out)
{
    int negative = 0;
    uint64_t mag = 0;
    uint64_t mag_limit;
    size_t i;
    size_t start;
    int64_t value;

    if (text == NULL || out == NULL || min > max ||
        (text->size != 0 && text->data == NULL) || text->size == 0) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    start = 0;
    if (text->data[0] == '-') {
        negative = 1;
        start = 1;
    }
    if (text->size == start) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    /* 2^63 for negatives (INT64_MIN), 2^63 - 1 for positives. */
    mag_limit = negative ? (uint64_t)INT64_MAX + 1
                         : (uint64_t)INT64_MAX;
    for (i = start; i < text->size; i++) {
        unsigned char c = (unsigned char)text->data[i];
        uint64_t digit;
        if (c < '0' || c > '9') {
            return CFW_ERROR_INVALID_ARGUMENT;
        }
        digit = (uint64_t)(c - '0');
        if (mag > (mag_limit - digit) / 10) {
            return CFW_ERROR_INVALID_ARGUMENT;
        }
        mag = mag * 10 + digit;
    }
    if (negative) {
        if (mag == (uint64_t)INT64_MAX + 1) {
            value = INT64_MIN;
        } else {
            value = -(int64_t)mag;
        }
    } else {
        value = (int64_t)mag;
    }
    if (value < min || value > max) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    *out = value;
    return CFW_OK;
}

int cfw_validate_token(const cfw_strview_t *text)
{
    if (text == NULL) {
        return 0;
    }
    return cfw_http_field_name_valid(text);
}

/* Parses the request query (or, for body fields, req->body) into the
 * caller scratch and returns the decoded pair array. */
static cfw_status_t cfw_validate_parse_pairs(
    const cfw_strview_t *encoded, const cfw_validate_scratch_t *scratch,
    cfw_query_pair_t **pairs_out, size_t *count_out)
{
    cfw_status_t st;

    *pairs_out = NULL;
    *count_out = 0;
    if (encoded->size == 0) {
        return CFW_OK;
    }
    if (scratch == NULL || scratch->data == NULL ||
        scratch->size < encoded->size + 1 || scratch->pairs == NULL ||
        scratch->pair_capacity == 0) {
        return CFW_ERROR_NOMEM;
    }
    st = cfw_query_parse(encoded, scratch->pairs, scratch->pair_capacity,
                         scratch->data, scratch->size, count_out, NULL);
    if (st != CFW_OK) {
        return st;
    }
    *pairs_out = scratch->pairs;
    return CFW_OK;
}

static cfw_status_t cfw_validate_find_pair(
    const cfw_query_pair_t *pairs, size_t count, const cfw_strview_t *name,
    cfw_query_pair_t *pair)
{
    size_t i;

    for (i = 0; i < count; i++) {
        int equal = 0;
        if (cfw_strview_equal(&pairs[i].name, name, &equal) == CFW_OK &&
            equal) {
            *pair = pairs[i];
            return CFW_OK;
        }
    }
    return CFW_ERROR_INVALID_ARGUMENT;
}

static cfw_status_t cfw_validate_pairs_for(
    const cfw_request_t *req, const cfw_strview_t *encoded,
    const cfw_validate_scratch_t *scratch, cfw_query_pair_t **pairs_out,
    size_t *count_out)
{
    cfw_strview_t text;

    if (encoded != NULL) {
        text = *encoded;
    } else if (cfw_http_target_query(&req->target, &text) != CFW_OK) {
        memset(&text, 0, sizeof(text));
    }
    return cfw_validate_parse_pairs(&text, scratch, pairs_out, count_out);
}

cfw_status_t cfw_validate_query_get(
    const cfw_request_t *req, const cfw_strview_t *name,
    const cfw_validate_scratch_t *scratch, cfw_query_pair_t *pair)
{
    cfw_query_pair_t *pairs = NULL;
    size_t count = 0;
    cfw_status_t st;

    if (req == NULL || name == NULL || name->size == 0 ||
        name->data == NULL || pair == NULL) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    st = cfw_validate_pairs_for(req, NULL, scratch, &pairs, &count);
    if (st != CFW_OK) {
        return st;
    }
    return cfw_validate_find_pair(pairs, count, name, pair);
}

cfw_status_t cfw_validate_body_field_get(
    const cfw_request_t *req, const cfw_strview_t *name,
    const cfw_validate_scratch_t *scratch, cfw_query_pair_t *pair)
{
    cfw_strview_t body;
    cfw_query_pair_t *pairs = NULL;
    size_t count = 0;
    cfw_status_t st;

    if (req == NULL || name == NULL || name->size == 0 ||
        name->data == NULL || pair == NULL) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    if (cfw_strview_from_span(&req->body, &body) != CFW_OK) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    st = cfw_validate_pairs_for(req, &body, scratch, &pairs, &count);
    if (st != CFW_OK) {
        return st;
    }
    return cfw_validate_find_pair(pairs, count, name, pair);
}

cfw_status_t cfw_validate_request(
    const cfw_request_t *req, const cfw_validate_rule_t *rules,
    size_t rule_count, const cfw_validate_scratch_t *scratch,
    size_t *failed_index)
{
    cfw_query_pair_t *pairs = NULL;
    size_t pair_count = 0;
    int pairs_parsed = 0;
    size_t i;

    if (req == NULL || (rule_count != 0 && rules == NULL)) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    for (i = 0; i < rule_count; i++) {
        const cfw_validate_rule_t *rule = &rules[i];
        cfw_strview_t value;
        cfw_status_t st;
        int pass = 0;

        if (!cfw_validate_rule_shape_ok(rule)) {
            if (failed_index != NULL) {
                *failed_index = i;
            }
            return CFW_ERROR_INVALID_ARGUMENT;
        }
        switch (rule->kind) {
        case CFW_VALIDATE_METHOD:
            pass = (rule->number &
                    (1ull << (unsigned)req->method)) != 0;
            break;
        case CFW_VALIDATE_HEADER_PRESENT:
            st = cfw_request_header(req, &rule->name, &value);
            pass = st == CFW_OK && value.size != 0;
            break;
        case CFW_VALIDATE_HEADER_EQUALS:
            st = cfw_request_header(req, &rule->name, &value);
            if (st == CFW_OK) {
                if (rule->flags & CFW_VALIDATE_ICASE) {
                    pass = cfw_strview_equal_nocase(&value,
                                                     &rule->value,
                                                     &pass) == CFW_OK &&
                           pass;
                } else {
                    pass = cfw_strview_equal(&value, &rule->value,
                                             &pass) == CFW_OK &&
                           pass;
                }
            }
            break;
        case CFW_VALIDATE_CONTENT_TYPE: {
            cfw_strview_t ct_name;
            cfw_strview_t essence;
            size_t semi;
            cfw_strview_from_cstr(&ct_name, "Content-Type");
            st = cfw_request_header(req, &ct_name, &value);
            if (st == CFW_OK) {
                semi = value.size;
                {
                    size_t j;
                    for (j = 0; j < value.size; j++) {
                        if (value.data[j] == ';') {
                            semi = j;
                            break;
                        }
                    }
                }
                essence.data = value.data;
                essence.size = semi;
                /* Trim trailing OWS before the parameter section. */
                while (essence.size != 0 &&
                       (essence.data[essence.size - 1] == ' ' ||
                        essence.data[essence.size - 1] == '\t')) {
                    essence.size--;
                }
                pass = cfw_strview_equal_nocase(&essence, &rule->value,
                                                &pass) == CFW_OK &&
                       pass;
            }
            break;
        }
        case CFW_VALIDATE_BODY_MAX:
            pass = req->body.size <= rule->number;
            break;
        case CFW_VALIDATE_ROUTE_PARAM:
            pass = cfw_route_match_param(req->params, req->params_written,
                                         &rule->name, &value) == CFW_OK;
            break;
        case CFW_VALIDATE_ROUTE_PARAM_U64:
            if (cfw_route_match_param(req->params, req->params_written,
                                      &rule->name, &value) == CFW_OK) {
                uint64_t tmp;
                pass = cfw_validate_u64(&value, rule->number,
                                        rule->number2, &tmp) == CFW_OK;
            }
            break;
        case CFW_VALIDATE_QUERY_PARAM:
        case CFW_VALIDATE_QUERY_PARAM_U64:
            if (!pairs_parsed) {
                cfw_strview_t query;
                if (cfw_http_target_query(&req->target, &query) !=
                    CFW_OK) {
                    memset(&query, 0, sizeof(query));
                }
                st = cfw_validate_parse_pairs(&query, scratch, &pairs,
                                              &pair_count);
                if (st != CFW_OK) {
                    if (failed_index != NULL) {
                        *failed_index = SIZE_MAX;
                    }
                    return st;
                }
                pairs_parsed = 1;
            }
            {
                cfw_query_pair_t qp;
                st = cfw_validate_find_pair(pairs, pair_count,
                                            &rule->name, &qp);
                if (st == CFW_OK &&
                    rule->kind == CFW_VALIDATE_QUERY_PARAM_U64) {
                    uint64_t tmp;
                    pass = cfw_validate_u64(&qp.value, rule->number,
                                            rule->number2, &tmp) == CFW_OK;
                } else {
                    pass = st == CFW_OK;
                }
            }
            break;
        default:
            if (failed_index != NULL) {
                *failed_index = i;
            }
            return CFW_ERROR_INVALID_ARGUMENT;
        }
        if (!pass) {
            if (failed_index != NULL) {
                *failed_index = i;
            }
            return CFW_ERROR_INVALID_ARGUMENT;
        }
    }
    return CFW_OK;
}
