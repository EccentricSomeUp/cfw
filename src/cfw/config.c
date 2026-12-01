/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

/* Must precede every CRT header: getenv has no bounds-checked
 * counterpart, and the env value is copied out through a caller-sized
 * buffer immediately below. */
#if defined(_MSC_VER)
    #ifndef _CRT_SECURE_NO_WARNINGS
        #define _CRT_SECURE_NO_WARNINGS
    #endif
#endif

#include <cfw/config.h>

#include <stdlib.h>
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

/* Shared env-var name validation (ADR 0103): non-empty, starts with
 * an ASCII letter or '_', then [A-Za-z0-9_-] only. */
static int cfw_config_name_valid(const char *name)
{
    const unsigned char *p = (const unsigned char *)name;

    if (name == NULL || *p == '\0' ||
        !((*p >= 'A' && *p <= 'Z') || (*p >= 'a' && *p <= 'z') ||
          *p == '_')) {
        return 0;
    }
    for (p++; *p != '\0'; p++) {
        if (!((*p >= 'A' && *p <= 'Z') || (*p >= 'a' && *p <= 'z') ||
              (*p >= '0' && *p <= '9') || *p == '_' || *p == '-')) {
            return 0;
        }
    }
    return 1;
}

int cfw_config_argv_find(int argc, const char *const argv[],
                         const char *name, const char **value)
{
    size_t nlen;
    int i;

    if (value == NULL) {
        return 0;
    }
    *value = NULL;
    if (argc <= 0 || argv == NULL ||
        !cfw_config_name_valid(name)) {
        return 0;
    }
    nlen = strlen(name);
    for (i = 0; i < argc; i++) {
        const char *arg = argv[i];
        size_t alen;
        if (arg == NULL) {
            continue;
        }
        if (arg[0] == '-' && arg[1] == '-' && arg[2] == '\0') {
            break; /* end of options */
        }
        if (arg[0] != '-' || arg[1] != '-') {
            continue;
        }
        alen = strlen(arg + 2);
        if (alen == nlen && memcmp(arg + 2, name, nlen) == 0) {
            /* Bare "--name": next element is the value, or a flag
             * when it is the last argument. */
            if (i + 1 < argc && argv[i + 1] != NULL) {
                *value = argv[i + 1];
            }
            return 1;
        }
        if (alen > nlen && memcmp(arg + 2, name, nlen) == 0 &&
            arg[2 + nlen] == '=') {
            *value = arg + 2 + nlen + 1;
            return 1;
        }
    }
    return 0;
}

cfw_status_t cfw_config_env_get(const char *name, char *buf, size_t size,
                                size_t *needed)
{
    const char *env;
    size_t len;

    if (!cfw_config_name_valid(name)) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    env = getenv(name);
    if (env == NULL) {
        return CFW_ERROR_NOT_FOUND;
    }
    len = strlen(env) + 1u;
    if (needed != NULL) {
        *needed = len;
    }
    if (size < len) {
        return CFW_ERROR_OVERFLOW;
    }
    if (buf == NULL) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    memcpy(buf, env, len);
    return CFW_OK;
}
