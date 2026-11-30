// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

#include <cfw/trace.h>

#include <cfw/random.h>

#include <string.h>

static int cfw_trace_hex_nibble(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

static int cfw_trace_hex_byte(const char *p, unsigned char *out)
{
    int hi = cfw_trace_hex_nibble(p[0]);
    int lo = cfw_trace_hex_nibble(p[1]);
    if (hi < 0 || lo < 0) {
        return 0;
    }
    *out = (unsigned char)((hi << 4) | lo);
    return 1;
}

/* Parses `hex_len` hex chars at `p` into `out` (hex_len/2 bytes).
 * Returns 0 on bad hex; sets *nonzero when any nibble is nonzero. */
static int cfw_trace_hex_field(const char *p, size_t hex_len,
                               unsigned char *out, int *nonzero)
{
    size_t i;
    *nonzero = 0;
    for (i = 0; i < hex_len; i += 2) {
        unsigned char byte;
        if (!cfw_trace_hex_byte(p + i, &byte)) {
            return 0;
        }
        out[i / 2] = byte;
        if (byte != 0) {
            *nonzero = 1;
        }
    }
    return 1;
}

cfw_status_t cfw_traceparent_parse(const cfw_strview_t *header,
                                   cfw_traceparent_t *out)
{
    const char *p;
    int nz_trace = 0;
    int nz_parent = 0;
    unsigned char version_bytes[1];
    unsigned char flags_bytes[1];

    if (header == NULL || out == NULL || header->data == NULL ||
        header->size != CFW_TRACEPARENT_LEN) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    p = header->data;

    /* Layout: vv-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx-xxxxxxxxxxxxxxxx-ff */
    if (p[2] != '-' || p[35] != '-' || p[52] != '-') {
        return CFW_ERROR_INVALID_ARGUMENT;
    }

    if (!cfw_trace_hex_field(p, 2, version_bytes, &nz_trace)) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    out->version = version_bytes[0];
    if (out->version == 0xff) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }

    if (!cfw_trace_hex_field(p + 3, 32, out->trace_id, &nz_trace) ||
        !nz_trace) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    if (!cfw_trace_hex_field(p + 36, 16, out->parent_id, &nz_parent) ||
        !nz_parent) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    if (!cfw_trace_hex_field(p + 53, 2, flags_bytes, &nz_parent)) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    out->flags = flags_bytes[0];
    return CFW_OK;
}

cfw_status_t cfw_traceparent_format(const cfw_traceparent_t *tp, char *out,
                                    size_t cap, size_t *written)
{
    static const char hexdig[] = "0123456789abcdef";
    size_t need = CFW_TRACEPARENT_LEN + 1;
    char *p;
    size_t i;

    if (tp == NULL || out == NULL || tp->version == 0xff) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    if (cap < need) {
        return CFW_ERROR_OVERFLOW;
    }

    p = out;
    *p++ = hexdig[tp->version >> 4];
    *p++ = hexdig[tp->version & 0x0f];
    *p++ = '-';
    for (i = 0; i < sizeof(tp->trace_id); ++i) {
        *p++ = hexdig[tp->trace_id[i] >> 4];
        *p++ = hexdig[tp->trace_id[i] & 0x0f];
    }
    *p++ = '-';
    for (i = 0; i < sizeof(tp->parent_id); ++i) {
        *p++ = hexdig[tp->parent_id[i] >> 4];
        *p++ = hexdig[tp->parent_id[i] & 0x0f];
    }
    *p++ = '-';
    *p++ = hexdig[tp->flags >> 4];
    *p++ = hexdig[tp->flags & 0x0f];
    *p = '\0';

    if (written != NULL) {
        *written = CFW_TRACEPARENT_LEN;
    }
    return CFW_OK;
}

int cfw_traceparent_is_valid(const cfw_strview_t *header)
{
    return cfw_traceparent_parse(header, &(cfw_traceparent_t){0}) == CFW_OK;
}

cfw_status_t cfw_traceparent_generate(cfw_traceparent_t *out)
{
    cfw_status_t status;

    if (out == NULL) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    memset(out, 0, sizeof(*out));
    status = cfw_random_bytes(out->trace_id, sizeof(out->trace_id));
    if (status != CFW_OK) {
        return status;
    }
    status = cfw_random_bytes(out->parent_id, sizeof(out->parent_id));
    if (status != CFW_OK) {
        return status;
    }
    /* Random ids are all-zero with negligible probability; force a
     * nonzero byte to satisfy the spec unconditionally. */
    {
        size_t i;
        int tz = 1;
        int pz = 1;
        for (i = 0; i < sizeof(out->trace_id); ++i) {
            if (out->trace_id[i] != 0) {
                tz = 0;
            }
        }
        for (i = 0; i < sizeof(out->parent_id); ++i) {
            if (out->parent_id[i] != 0) {
                pz = 0;
            }
        }
        if (tz) {
            out->trace_id[0] = 1;
        }
        if (pz) {
            out->parent_id[0] = 1;
        }
    }
    return CFW_OK;
}
