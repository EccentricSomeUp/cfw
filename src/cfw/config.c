/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#include <cfw/config.h>

#include <string.h>

static int cfw_config_digit(char c)
{
    return c >= '0' && c <= '9';
}

cfw_status_t cfw_config_u64(const char *text, uint64_t min, uint64_t max,
                            uint64_t *out)
{
    uint64_t value = 0;
    const unsigned char *p;

    if (text == NULL || out == NULL || min > max) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    p = (const unsigned char *)text;
    if (*p == '\0') {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    for (; *p != '\0'; p++) {
        unsigned digit;
        if (!cfw_config_digit((char)*p)) {
            return CFW_ERROR_INVALID_ARGUMENT;
        }
        digit = (unsigned)(*p - '0');
        if (value > (UINT64_MAX - digit) / 10u) {
            return CFW_ERROR_OVERFLOW;
        }
        value = value * 10u + digit;
    }
    if (value < min || value > max) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    *out = value;
    return CFW_OK;
}

cfw_status_t cfw_config_i64(const char *text, int64_t min, int64_t max,
                            int64_t *out)
{
    const unsigned char *p = (const unsigned char *)text;
    int neg = 0;
    uint64_t mag = 0;
    uint64_t limit;

    if (text == NULL || out == NULL || min > max) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    if (*p == '-') {
        neg = 1;
        p++;
    }
    if (*p == '\0') {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    for (; *p != '\0'; p++) {
        unsigned digit;
        if (!cfw_config_digit((char)*p)) {
            return CFW_ERROR_INVALID_ARGUMENT;
        }
        digit = (unsigned)(*p - '0');
        /* Accumulate as unsigned; the bound below rejects overflow
         * for both signs before it can wrap. */
        if (mag > (UINT64_MAX - digit) / 10u) {
            return CFW_ERROR_OVERFLOW;
        }
        mag = mag * 10u + digit;
    }
    /* Largest magnitude representable: 2^63 for negatives,
     * 2^63-1 for non-negative. */
    limit = neg ? (uint64_t)INT64_MAX + 1u : (uint64_t)INT64_MAX;
    if (mag > limit) {
        return CFW_ERROR_OVERFLOW;
    }
    if (neg) {
        if (mag == (uint64_t)INT64_MAX + 1u) {
            if (min > INT64_MIN) {
                return CFW_ERROR_INVALID_ARGUMENT;
            }
            *out = INT64_MIN;
            return CFW_OK;
        }
        {
            int64_t v = -(int64_t)mag;
            if (v < min || v > max) {
                return CFW_ERROR_INVALID_ARGUMENT;
            }
            *out = v;
            return CFW_OK;
        }
    }
    {
        int64_t v = (int64_t)mag;
        if (v < min || v > max) {
            return CFW_ERROR_INVALID_ARGUMENT;
        }
        *out = v;
        return CFW_OK;
    }
}

static int cfw_config_ieq(const char *a, const char *b)
{
    while (*a != '\0' && *b != '\0') {
        char ca = *a, cb = *b;
        if (ca >= 'A' && ca <= 'Z') {
            ca = (char)(ca - 'A' + 'a');
        }
        if (cb >= 'A' && cb <= 'Z') {
            cb = (char)(cb - 'A' + 'a');
        }
        if (ca != cb) {
            return 0;
        }
        a++;
        b++;
    }
    return *a == *b;
}

cfw_status_t cfw_config_bool(const char *text, int *out)
{
    if (text == NULL || out == NULL || text[0] == '\0') {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    if (cfw_config_ieq(text, "1") || cfw_config_ieq(text, "true") ||
        cfw_config_ieq(text, "yes") || cfw_config_ieq(text, "on")) {
        *out = 1;
        return CFW_OK;
    }
    if (cfw_config_ieq(text, "0") || cfw_config_ieq(text, "false") ||
        cfw_config_ieq(text, "no") || cfw_config_ieq(text, "off")) {
        *out = 0;
        return CFW_OK;
    }
    return CFW_ERROR_INVALID_ARGUMENT;
}
