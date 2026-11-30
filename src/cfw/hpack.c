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

/* ------------------------------------------------------------------ */
/* Header-block decoder (RFC 7541 sections 2.3, 6.1)                  */
/* ------------------------------------------------------------------ */

#include <cfw/arena.h>

#include <stdlib.h>
#include <string.h>

#include "private/hpack_static.h"

#define CFW_HPACK_DEFAULT_TABLE_SIZE 4096u
#define CFW_HPACK_DEFAULT_DECODED_BYTES 65536u
#define CFW_HPACK_DYN_ENTRY_OVERHEAD 32u

typedef struct {
    unsigned char *data; /* name octets followed by value octets */
    size_t name_len;
    size_t value_len;
    size_t size; /* accounting size: name + value + 32 */
} cfw_hpack_dyn_entry_t;

struct cfw_hpack_decoder {
    cfw_hpack_dyn_entry_t *dyn;
    size_t dyn_count;
    size_t dyn_cap;
    size_t dyn_bytes;
    size_t table_limit; /* effective current dynamic-table limit */
    size_t table_cap;   /* advertised maximum (peer updates capped) */
    cfw_arena_t *scratch_arena;
    size_t max_decoded_bytes;
    size_t decoded_bytes;
    unsigned char **graveyard;
    size_t grave_count;
    size_t grave_cap;
};

static void cfw_hpack_dyn_free_entry(cfw_hpack_dyn_entry_t *e)
{
    free(e->data);
    e->data = NULL;
}

/* Defers an evicted entry's storage until the next decode begins so
 * strviews handed out during this decode stay valid (decoder
 * contract). */
static cfw_status_t cfw_hpack_graveyard_push(cfw_hpack_decoder_t *dec,
                                             unsigned char *data)
{
    if (dec->grave_count == dec->grave_cap) {
        size_t ncap = dec->grave_cap == 0 ? 8 : dec->grave_cap * 2;
        unsigned char **n =
            (unsigned char **)realloc(dec->graveyard,
                                      ncap * sizeof(*n));
        if (n == NULL) {
            return CFW_ERROR_NOMEM;
        }
        dec->graveyard = n;
        dec->grave_cap = ncap;
    }
    dec->graveyard[dec->grave_count++] = data;
    return CFW_OK;
}

static void cfw_hpack_graveyard_drain(cfw_hpack_decoder_t *dec)
{
    size_t i;
    for (i = 0; i < dec->grave_count; i++) {
        free(dec->graveyard[i]);
    }
    dec->grave_count = 0;
}

/* Evicts oldest entries until `incoming` accounting bytes fit under
 * table_limit. Returns CFW_ERROR_NOMEM only on graveyard failure;
 * eviction itself cannot fail. */
static cfw_status_t cfw_hpack_dyn_make_room(cfw_hpack_decoder_t *dec,
                                            size_t incoming)
{
    while (dec->dyn_count != 0 &&
           dec->dyn_bytes + incoming > dec->table_limit) {
        cfw_hpack_dyn_entry_t *old = &dec->dyn[0];
        cfw_status_t st = cfw_hpack_graveyard_push(dec, old->data);
        if (st != CFW_OK) {
            return st;
        }
        dec->dyn_bytes -= old->size;
        memmove(dec->dyn, dec->dyn + 1,
                (dec->dyn_count - 1) * sizeof(*dec->dyn));
        dec->dyn_count--;
    }
    return CFW_OK;
}

/* Inserts a copy of name/value into the dynamic table. Entries
 * larger than the whole table are dropped per RFC 7541 4.4. */
static cfw_status_t cfw_hpack_dyn_insert(cfw_hpack_decoder_t *dec,
                                         const unsigned char *name,
                                         size_t name_len,
                                         const unsigned char *value,
                                         size_t value_len)
{
    cfw_hpack_dyn_entry_t *e;
    size_t size;
    cfw_status_t st;

    if (name_len + value_len + CFW_HPACK_DYN_ENTRY_OVERHEAD >
        dec->table_limit) {
        /* Oversized: empty the table, add nothing. */
        while (dec->dyn_count != 0) {
            cfw_hpack_dyn_entry_t *old = &dec->dyn[0];
            st = cfw_hpack_graveyard_push(dec, old->data);
            if (st != CFW_OK) {
                return st;
            }
            dec->dyn_bytes -= old->size;
            memmove(dec->dyn, dec->dyn + 1,
                    (dec->dyn_count - 1) * sizeof(*dec->dyn));
            dec->dyn_count--;
        }
        return CFW_OK;
    }
    st = cfw_hpack_dyn_make_room(dec,
                                 name_len + value_len +
                                     CFW_HPACK_DYN_ENTRY_OVERHEAD);
    if (st != CFW_OK) {
        return st;
    }
    if (dec->dyn_count == dec->dyn_cap) {
        size_t ncap = dec->dyn_cap == 0 ? 16 : dec->dyn_cap * 2;
        cfw_hpack_dyn_entry_t *n =
            (cfw_hpack_dyn_entry_t *)realloc(
                dec->dyn, ncap * sizeof(*n));
        if (n == NULL) {
            return CFW_ERROR_NOMEM;
        }
        dec->dyn = n;
        dec->dyn_cap = ncap;
    }
    size = name_len + value_len + CFW_HPACK_DYN_ENTRY_OVERHEAD;
    e = &dec->dyn[dec->dyn_count];
    e->data = (unsigned char *)malloc(name_len + value_len);
    if (e->data == NULL) {
        return CFW_ERROR_NOMEM;
    }
    memcpy(e->data, name, name_len);
    memcpy(e->data + name_len, value, value_len);
    e->name_len = name_len;
    e->value_len = value_len;
    e->size = size;
    dec->dyn_count++;
    dec->dyn_bytes += size;
    return CFW_OK;
}

/* Resolves a 1-based HPACK index to name/value strviews. Index 1..61
 * is the static table; 62.. is the dynamic table with 62 = newest. */
static cfw_status_t cfw_hpack_index_resolve(
    const cfw_hpack_decoder_t *dec, uint64_t index,
    cfw_strview_t *name, cfw_strview_t *value)
{
    const cfw_hpack_static_entry_t *se;
    const cfw_hpack_dyn_entry_t *de;

    if (index >= 1 && index <= CFW_HPACK_STATIC_TABLE_SIZE) {
        se = &cfw_hpack_static_table[index];
        name->data = se->name;
        name->size = strlen(se->name);
        if (value != NULL) {
            value->data = se->value;
            value->size = strlen(se->value);
        }
        return CFW_OK;
    }
    if (index > CFW_HPACK_STATIC_TABLE_SIZE &&
        index <= CFW_HPACK_STATIC_TABLE_SIZE + dec->dyn_count) {
        /* Wire index 62 = newest (end of array). */
        de = &dec->dyn[dec->dyn_count - 1 -
                       (index - CFW_HPACK_STATIC_TABLE_SIZE - 1)];
        name->data = (const char *)de->data;
        name->size = de->name_len;
        if (value != NULL) {
            value->data = (const char *)(de->data + de->name_len);
            value->size = de->value_len;
        }
        return CFW_OK;
    }
    return CFW_ERROR_INVALID_ARGUMENT;
}

/* Decodes one string literal at *pos (H bit + 7-bit-prefix length,
 * raw or Huffman). Raw octets are viewed directly into the input
 * block (zero-copy); Huffman-decoded bytes are appended to the
 * per-decode scratch. */
static cfw_status_t cfw_hpack_decode_string(
    cfw_hpack_decoder_t *dec, const unsigned char *in, size_t size,
    size_t *pos, cfw_strview_t *out)
{
    uint64_t len;
    size_t used = 0;
    size_t remaining;
    int huff;
    cfw_status_t st;

    if (*pos >= size) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    huff = (in[*pos] & 0x80u) != 0;
    st = cfw_hpack_decode_integer(in + *pos, size - *pos, 7, &len,
                                  &used);
    if (st != CFW_OK) {
        return st;
    }
    *pos += used;
    remaining = size - *pos;
    if (len > remaining) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    if (!huff) {
        out->data = (const char *)(in + *pos);
        out->size = (size_t)len;
        *pos += (size_t)len;
    } else {
        /* Minimum Huffman code is 5 bits, so decoded length is at
         * most ~8/5 of the coded length; 2x + slack is a safe cap. */
        size_t cap = (size_t)len * 2u + 16u;
        unsigned char *tmp =
            (unsigned char *)malloc(cap == 0 ? 1 : cap);
        size_t dlen = 0;

        if (tmp == NULL) {
            return CFW_ERROR_NOMEM;
        }
        st = cfw_hpack_huffman_decode(in + *pos, (size_t)len, tmp, cap,
                                      &dlen);
        if (st != CFW_OK) {
            free(tmp);
            if (st == CFW_ERROR_OVERFLOW) {
                return CFW_ERROR_INVALID_ARGUMENT;
            }
            return st;
        }
        {
            unsigned char *dst = NULL;
            st = cfw_arena_alloc(dec->scratch_arena, dlen == 0 ? 1 : dlen,
                                 (void **)&dst);
            if (st == CFW_OK) {
                memcpy(dst, tmp, dlen);
                out->data = (const char *)dst;
                out->size = dlen;
            }
        }
        free(tmp);
        if (st != CFW_OK) {
            return st;
        }
        *pos += (size_t)len;
    }
    dec->decoded_bytes += out->size;
    if (dec->decoded_bytes > dec->max_decoded_bytes) {
        return CFW_ERROR_OVERFLOW;
    }
    return CFW_OK;
}

cfw_status_t cfw_hpack_decoder_create(
    cfw_hpack_decoder_t **out,
    const cfw_hpack_decoder_options_t *options)
{
    cfw_hpack_decoder_t *dec;
    size_t table_cap;

    if (out == NULL) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    table_cap = options != NULL && options->max_table_size != 0
                    ? options->max_table_size
                    : CFW_HPACK_DEFAULT_TABLE_SIZE;
    dec = (cfw_hpack_decoder_t *)calloc(1, sizeof(*dec));
    if (dec == NULL) {
        return CFW_ERROR_NOMEM;
    }
    dec->table_cap = table_cap;
    dec->table_limit = table_cap < CFW_HPACK_DEFAULT_TABLE_SIZE
                           ? table_cap
                           : CFW_HPACK_DEFAULT_TABLE_SIZE;
    dec->max_decoded_bytes =
        options != NULL && options->max_decoded_bytes != 0
            ? options->max_decoded_bytes
            : CFW_HPACK_DEFAULT_DECODED_BYTES;
    dec->scratch_arena = cfw_arena_create(4096);
    if (dec->scratch_arena == NULL) {
        free(dec);
        return CFW_ERROR_NOMEM;
    }
    *out = dec;
    return CFW_OK;
}

void cfw_hpack_decoder_destroy(cfw_hpack_decoder_t *dec)
{
    size_t i;
    if (dec == NULL) {
        return;
    }
    for (i = 0; i < dec->dyn_count; i++) {
        cfw_hpack_dyn_free_entry(&dec->dyn[i]);
    }
    free(dec->dyn);
    for (i = 0; i < dec->grave_count; i++) {
        free(dec->graveyard[i]);
    }
    free(dec->graveyard);
    cfw_arena_destroy(dec->scratch_arena);
    free(dec);
}

cfw_status_t cfw_hpack_decode(cfw_hpack_decoder_t *dec,
                              const unsigned char *block,
                              size_t block_size,
                              cfw_hpack_header_t *headers,
                              size_t header_capacity,
                              size_t *header_count)
{
    size_t pos = 0;
    size_t count = 0;
    cfw_status_t st;

    if (dec == NULL || header_count == NULL ||
        (block == NULL && block_size != 0) ||
        (header_capacity != 0 && headers == NULL)) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    /* Per-decode reset: scratch strings, deferred frees, counters. */
    cfw_arena_reset(dec->scratch_arena);
    cfw_hpack_graveyard_drain(dec);
    dec->decoded_bytes = 0;
    *header_count = 0;

    while (pos < block_size) {
        unsigned char b = block[pos];
        cfw_hpack_header_t *h;
        cfw_strview_t name;
        cfw_strview_t value;
        uint64_t idx = 0;
        size_t used = 0;
        int indexed_name = 0;

        name.data = NULL;
        name.size = 0;
        value.data = NULL;
        value.size = 0;

        if (count >= header_capacity) {
            return CFW_ERROR_OVERFLOW;
        }
        h = &headers[count];

        if ((b & 0x80u) != 0) {
            /* Indexed header field (7-bit prefix). */
            st = cfw_hpack_decode_integer(block + pos, block_size - pos,
                                          7, &idx, &used);
            if (st != CFW_OK) {
                return st;
            }
            pos += used;
            st = cfw_hpack_index_resolve(dec, idx, &name, &value);
            if (st != CFW_OK) {
                return st;
            }
        } else if ((b & 0xC0u) == 0x40u) {
            /* Literal with incremental indexing (6-bit name index). */
            st = cfw_hpack_decode_integer(block + pos, block_size - pos,
                                          6, &idx, &used);
            if (st != CFW_OK) {
                return st;
            }
            pos += used;
            if (idx != 0) {
                st = cfw_hpack_index_resolve(dec, idx, &name, NULL);
                if (st != CFW_OK) {
                    return st;
                }
                indexed_name = 1;
            }
            if (!indexed_name) {
                st = cfw_hpack_decode_string(dec, block, block_size,
                                             &pos, &name);
                if (st != CFW_OK) {
                    return st;
                }
            }
            st = cfw_hpack_decode_string(dec, block, block_size, &pos,
                                         &value);
            if (st != CFW_OK) {
                return st;
            }
            h->name = name;
            h->value = value;
            count++;
            {
                /* Copy into the dynamic table from stable storage:
                 * name/value may point into the input block or
                 * scratch, both valid for the duration of the
                 * insert. */
                st = cfw_hpack_dyn_insert(
                    dec, (const unsigned char *)name.data, name.size,
                    (const unsigned char *)value.data, value.size);
                if (st != CFW_OK) {
                    return st;
                }
            }
            continue;
        } else if ((b & 0xE0u) == 0x20u) {
            /* Dynamic table size update (5-bit prefix). */
            st = cfw_hpack_decode_integer(block + pos, block_size - pos,
                                          5, &idx, &used);
            if (st != CFW_OK) {
                return st;
            }
            pos += used;
            if (idx > dec->table_cap) {
                return CFW_ERROR_INVALID_ARGUMENT;
            }
            dec->table_limit = (size_t)idx;
            st = cfw_hpack_dyn_make_room(dec, 0);
            if (st != CFW_OK) {
                return st;
            }
            continue;
        } else {
            /* Literal without indexing (0000, 4-bit) or never
             * indexed (0001, 4-bit). Both decode identically; the
             * distinction is encoder policy. */
            st = cfw_hpack_decode_integer(block + pos, block_size - pos,
                                          4, &idx, &used);
            if (st != CFW_OK) {
                return st;
            }
            pos += used;
            if (idx != 0) {
                st = cfw_hpack_index_resolve(dec, idx, &name, NULL);
                if (st != CFW_OK) {
                    return st;
                }
                indexed_name = 1;
            }
            if (!indexed_name) {
                st = cfw_hpack_decode_string(dec, block, block_size,
                                             &pos, &name);
                if (st != CFW_OK) {
                    return st;
                }
            }
            st = cfw_hpack_decode_string(dec, block, block_size, &pos,
                                         &value);
            if (st != CFW_OK) {
                return st;
            }
            h->name = name;
            h->value = value;
            count++;
            continue;
        }

        h->name = name;
        h->value = value;
        count++;
    }
    *header_count = count;
    return CFW_OK;
}
