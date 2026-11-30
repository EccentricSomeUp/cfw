/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#include <cfw/hpack.h>

#include "private/hpack_huffman.h"

cfw_status_t cfw_hpack_decode_integer(const unsigned char *in,
                                      size_t size, unsigned prefix_bits,
                                      uint64_t *value, size_t *consumed)
{
    uint32_t mask;
    uint64_t result;
    size_t pos;
    unsigned shift;

    if (in == NULL || value == NULL || consumed == NULL ||
        prefix_bits < 1 || prefix_bits > 8 || size == 0) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    mask = prefix_bits == 8 ? 0xFFu : ((1u << prefix_bits) - 1u);
    result = in[0] & mask;
    pos = 1;
    if (result < mask) {
        *value = result;
        *consumed = 1;
        return CFW_OK;
    }
    /* Continuation bytes: 7 bits each, high bit = more. */
    result = mask;
    shift = 0;
    for (;;) {
        uint64_t partial;
        uint64_t shifted;
        unsigned char b;

        if (pos >= size) {
            return CFW_ERROR_INVALID_ARGUMENT; /* truncated */
        }
        if (shift >= 64) {
            return CFW_ERROR_OVERFLOW;
        }
        b = in[pos++];
        partial = (uint64_t)(b & 0x7Fu);
        /* partial << shift must fit: no high bits shifted out, and
         * the add must not wrap. */
        if (shift != 0 && (partial >> (64u - shift)) != 0) {
            return CFW_ERROR_OVERFLOW;
        }
        shifted = partial << shift;
        if (result > UINT64_MAX - shifted) {
            return CFW_ERROR_OVERFLOW;
        }
        result += shifted;
        if ((b & 0x80u) == 0) {
            break;
        }
        shift += 7;
    }
    *value = result;
    *consumed = pos;
    return CFW_OK;
}

cfw_status_t cfw_hpack_encode_integer(unsigned prefix_bits,
                                      uint64_t value,
                                      unsigned char *out, size_t cap,
                                      size_t *written)
{
    uint32_t mask;
    size_t pos = 0;

    if (out == NULL || written == NULL || prefix_bits < 1 ||
        prefix_bits > 8) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    mask = prefix_bits == 8 ? 0xFFu : ((1u << prefix_bits) - 1u);
    if (cap == 0) {
        return CFW_ERROR_OVERFLOW;
    }
    if (value < mask) {
        out[pos++] = (unsigned char)value; /* high bits left 0 */
        *written = pos;
        return CFW_OK;
    }
    out[pos++] = (unsigned char)mask;
    value -= mask;
    for (;;) {
        unsigned char b = (unsigned char)(value & 0x7Fu);
        value >>= 7;
        if (value != 0) {
            b |= 0x80u;
        }
        if (pos >= cap) {
            return CFW_ERROR_OVERFLOW;
        }
        out[pos++] = b;
        if (value == 0) {
            break;
        }
    }
    *written = pos;
    return CFW_OK;
}

/* Binary-searches the per-length decode range for `code` (exactly
 * `len` bits). Returns symbol or -1. */
static int cfw_hpack_huff_find(unsigned len, uint32_t code)
{
    uint16_t lo = cfw_hpack_huff_off[len];
    uint16_t hi = (uint16_t)(lo + cfw_hpack_huff_cnt[len]);

    while (lo < hi) {
        uint16_t mid = (uint16_t)((lo + hi) / 2);
        uint32_t mc = cfw_hpack_huff_dec[mid].code;
        if (mc < code) {
            lo = (uint16_t)(mid + 1);
        } else if (mc > code) {
            hi = mid;
        } else {
            return (int)cfw_hpack_huff_dec[mid].sym;
        }
    }
    return -1;
}

cfw_status_t cfw_hpack_huffman_decode(const unsigned char *in,
                                      size_t in_size, unsigned char *out,
                                      size_t out_cap, size_t *out_len)
{
    uint32_t code = 0;
    unsigned nbits = 0;
    size_t opos = 0;
    size_t i;

    if (in == NULL || out == NULL || out_len == NULL ||
        (in_size != 0 && in == NULL)) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    if (in_size == 0) {
        *out_len = 0;
        return CFW_OK;
    }
    for (i = 0; i < in_size * 8u; i++) {
        unsigned bit = (unsigned)((in[i / 8u] >> (7u - (i % 8u))) & 1u);
        int sym;

        code = (code << 1) | bit;
        nbits++;
        if (nbits > 30u) {
            return CFW_ERROR_INVALID_ARGUMENT;
        }
        sym = cfw_hpack_huff_find(nbits, code);
        if (sym < 0) {
            continue;
        }
        if (sym == 256) {
            return CFW_ERROR_INVALID_ARGUMENT; /* EOS in data */
        }
        if (opos >= out_cap) {
            return CFW_ERROR_OVERFLOW;
        }
        out[opos++] = (unsigned char)sym;
        code = 0;
        nbits = 0;
    }
    /* Trailing bits must be a strict EOS prefix: all ones, <= 7. */
    if (nbits != 0 &&
        (nbits > 7u || code != ((1u << nbits) - 1u))) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    *out_len = opos;
    return CFW_OK;
}

cfw_status_t cfw_hpack_huffman_encode(const unsigned char *in,
                                      size_t in_size, unsigned char *out,
                                      size_t out_cap, size_t *out_len)
{
    unsigned cur = 0;
    unsigned nbits = 0;
    size_t opos = 0;
    size_t i;

    if ((in == NULL && in_size != 0) || out == NULL ||
        out_len == NULL) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    for (i = 0; i < in_size; i++) {
        const cfw_hpack_huff_ent_t *e = &cfw_hpack_huff_enc[in[i]];
        unsigned left = e->len;
        uint32_t code = e->code;

        while (left != 0) {
            left--;
            cur = (cur << 1) | ((code >> left) & 1u);
            nbits++;
            if (nbits == 8u) {
                if (opos >= out_cap) {
                    return CFW_ERROR_OVERFLOW;
                }
                out[opos++] = (unsigned char)cur;
                cur = 0;
                nbits = 0;
            }
        }
    }
    if (nbits != 0) {
        /* Pad with 1-bits (EOS prefix) to the octet boundary. */
        cur = (cur << (8u - nbits)) | ((1u << (8u - nbits)) - 1u);
        if (opos >= out_cap) {
            return CFW_ERROR_OVERFLOW;
        }
        out[opos++] = (unsigned char)cur;
    }
    *out_len = opos;
    return CFW_OK;
}
