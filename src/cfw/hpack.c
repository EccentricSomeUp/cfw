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
} cfw_hpack_table_entry_t;

/* Deferred-free list. The decoder pushes evicted entry storage here
 * so strviews handed out during a decode stay valid until the next
 * decode; the encoder passes NULL and evicted storage is freed
 * immediately (it never exposes entry pointers). */
typedef struct {
    unsigned char **items;
    size_t count;
    size_t cap;
} cfw_hpack_graveyard_t;

typedef struct {
    cfw_hpack_table_entry_t *entries; /* entries[0] = oldest */
    size_t count;
    size_t cap;
    size_t bytes;
    size_t limit;    /* effective current table size limit */
    size_t max_size; /* hard cap on limit (protocol-advertised) */
} cfw_hpack_table_t;

struct cfw_hpack_decoder {
    cfw_hpack_table_t table;
    cfw_hpack_graveyard_t graveyard;
    cfw_arena_t *scratch_arena;
    size_t max_decoded_bytes;
    size_t decoded_bytes;
};

static void cfw_hpack_table_entry_free(cfw_hpack_table_entry_t *e)
{
    free(e->data);
    e->data = NULL;
}

static cfw_status_t cfw_hpack_graveyard_push(cfw_hpack_graveyard_t *g,
                                            unsigned char *data)
{
    if (g == NULL) {
        free(data);
        return CFW_OK;
    }
    if (g->count == g->cap) {
        size_t ncap = g->cap == 0 ? 8 : g->cap * 2;
        unsigned char **n =
            (unsigned char **)realloc(g->items, ncap * sizeof(*n));
        if (n == NULL) {
            /* Entry stays in the table; decode aborts with NOMEM. */
            return CFW_ERROR_NOMEM;
        }
        g->items = n;
        g->cap = ncap;
    }
    g->items[g->count++] = data;
    return CFW_OK;
}

static void cfw_hpack_graveyard_drain(cfw_hpack_graveyard_t *g)
{
    size_t i;
    if (g == NULL) {
        return;
    }
    for (i = 0; i < g->count; i++) {
        free(g->items[i]);
    }
    g->count = 0;
}

static void cfw_hpack_table_init(cfw_hpack_table_t *t, size_t max_size)
{
    memset(t, 0, sizeof(*t));
    t->max_size = max_size != 0 ? max_size : CFW_HPACK_DEFAULT_TABLE_SIZE;
    t->limit = t->max_size < CFW_HPACK_DEFAULT_TABLE_SIZE
                   ? t->max_size
                   : CFW_HPACK_DEFAULT_TABLE_SIZE;
}

/* Frees all entry storage immediately plus any deferred graveyard
 * contents. */
static void cfw_hpack_table_destroy(cfw_hpack_table_t *t,
                                    cfw_hpack_graveyard_t *g)
{
    size_t i;
    for (i = 0; i < t->count; i++) {
        cfw_hpack_table_entry_free(&t->entries[i]);
    }
    free(t->entries);
    memset(t, 0, sizeof(*t));
    cfw_hpack_graveyard_drain(g);
    if (g != NULL) {
        free(g->items);
        memset(g, 0, sizeof(*g));
    }
}

/* Evicts oldest entries until `incoming` accounting bytes fit under
 * limit. On NOMEM the failing entry stays in the table. */
static cfw_status_t cfw_hpack_table_make_room(cfw_hpack_table_t *t,
                                              size_t incoming,
                                              cfw_hpack_graveyard_t *g)
{
    while (t->count != 0 && t->bytes + incoming > t->limit) {
        cfw_hpack_table_entry_t *old = &t->entries[0];
        cfw_status_t st = cfw_hpack_graveyard_push(g, old->data);
        if (st != CFW_OK) {
            return st;
        }
        t->bytes -= old->size;
        memmove(t->entries, t->entries + 1,
                (t->count - 1) * sizeof(*t->entries));
        t->count--;
    }
    return CFW_OK;
}

/* Inserts a copy of name/value. Entries larger than the whole table
 * empty it and add nothing, per RFC 7541 4.4. */
static cfw_status_t cfw_hpack_table_insert(cfw_hpack_table_t *t,
                                           const unsigned char *name,
                                           size_t name_len,
                                           const unsigned char *value,
                                           size_t value_len,
                                           cfw_hpack_graveyard_t *g)
{
    cfw_hpack_table_entry_t *e;
    size_t size;

    if (name_len + value_len + CFW_HPACK_DYN_ENTRY_OVERHEAD >
        t->limit) {
        cfw_status_t st;
        while (t->count != 0) {
            cfw_hpack_table_entry_t *old = &t->entries[0];
            st = cfw_hpack_graveyard_push(g, old->data);
            if (st != CFW_OK) {
                return st;
            }
            t->bytes -= old->size;
            memmove(t->entries, t->entries + 1,
                    (t->count - 1) * sizeof(*t->entries));
            t->count--;
        }
        return CFW_OK;
    }
    {
        cfw_status_t st = cfw_hpack_table_make_room(
            t, name_len + value_len + CFW_HPACK_DYN_ENTRY_OVERHEAD, g);
        if (st != CFW_OK) {
            return st;
        }
    }
    if (t->count == t->cap) {
        size_t ncap = t->cap == 0 ? 16 : t->cap * 2;
        cfw_hpack_table_entry_t *n =
            (cfw_hpack_table_entry_t *)realloc(
                t->entries, ncap * sizeof(*n));
        if (n == NULL) {
            return CFW_ERROR_NOMEM;
        }
        t->entries = n;
        t->cap = ncap;
    }
    size = name_len + value_len + CFW_HPACK_DYN_ENTRY_OVERHEAD;
    e = &t->entries[t->count];
    e->data = (unsigned char *)malloc(name_len + value_len);
    if (e->data == NULL) {
        return CFW_ERROR_NOMEM;
    }
    memcpy(e->data, name, name_len);
    memcpy(e->data + name_len, value, value_len);
    e->name_len = name_len;
    e->value_len = value_len;
    e->size = size;
    t->count++;
    t->bytes += size;
    return CFW_OK;
}

/* Newest-first exact match; returns the 1-based wire index (62 =
 * newest dynamic entry) or 0 when absent. */
static uint64_t cfw_hpack_table_find_exact(const cfw_hpack_table_t *t,
                                           const unsigned char *name,
                                           size_t name_len,
                                           const unsigned char *value,
                                           size_t value_len)
{
    size_t i;
    for (i = t->count; i-- > 0;) {
        const cfw_hpack_table_entry_t *e = &t->entries[i];
        if (e->name_len == name_len && e->value_len == value_len &&
            memcmp(e->data, name, name_len) == 0 &&
            memcmp(e->data + e->name_len, value, value_len) == 0) {
            return CFW_HPACK_STATIC_TABLE_SIZE + 1 +
                   (t->count - 1 - i);
        }
    }
    return 0;
}

/* Newest-first name-only match; returns the wire index or 0. */
static uint64_t cfw_hpack_table_find_name(const cfw_hpack_table_t *t,
                                          const unsigned char *name,
                                          size_t name_len)
{
    size_t i;
    for (i = t->count; i-- > 0;) {
        const cfw_hpack_table_entry_t *e = &t->entries[i];
        if (e->name_len == name_len &&
            memcmp(e->data, name, name_len) == 0) {
            return CFW_HPACK_STATIC_TABLE_SIZE + 1 +
                   (t->count - 1 - i);
        }
    }
    return 0;
}

/* Resolves a 1-based HPACK index to name/value strviews. Index 1..61
 * is the static table; 62.. is the dynamic table with 62 = newest. */
static cfw_status_t cfw_hpack_index_resolve(
    const cfw_hpack_decoder_t *dec, uint64_t index,
    cfw_strview_t *name, cfw_strview_t *value)
{
    const cfw_hpack_static_entry_t *se;
    const cfw_hpack_table_entry_t *de;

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
        index <= CFW_HPACK_STATIC_TABLE_SIZE + dec->table.count) {
        /* Wire index 62 = newest (end of array). */
        de = &dec->table.entries[dec->table.count - 1 -
                                (index - CFW_HPACK_STATIC_TABLE_SIZE -
                                 1)];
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
    cfw_hpack_table_init(&dec->table, table_cap);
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
    if (dec == NULL) {
        return;
    }
    cfw_hpack_table_destroy(&dec->table, &dec->graveyard);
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
    cfw_hpack_graveyard_drain(&dec->graveyard);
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
                st = cfw_hpack_table_insert(
                    &dec->table, (const unsigned char *)name.data,
                    name.size, (const unsigned char *)value.data,
                    value.size, &dec->graveyard);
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
            if (idx > dec->table.max_size) {
                return CFW_ERROR_INVALID_ARGUMENT;
            }
            dec->table.limit = (size_t)idx;
            st = cfw_hpack_table_make_room(&dec->table, 0,
                                           &dec->graveyard);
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

/* --- Encoder --- */

struct cfw_hpack_encoder {
    cfw_hpack_table_t table;
    int size_update_pending; /* peer limit < 4096: must announce */
    int size_update_sent;
};

/* First static-table index whose name matches, or 0. */
static uint64_t cfw_hpack_static_find_name(const unsigned char *name,
                                           size_t name_len)
{
    size_t i;
    for (i = 1; i <= CFW_HPACK_STATIC_TABLE_SIZE; i++) {
        const cfw_hpack_static_entry_t *se = &cfw_hpack_static_table[i];
        if (strlen(se->name) == name_len &&
            memcmp(se->name, name, name_len) == 0) {
            return i;
        }
    }
    return 0;
}

/* First static-table index whose name AND value match, or 0. */
static uint64_t cfw_hpack_static_find_exact(const unsigned char *name,
                                            size_t name_len,
                                            const unsigned char *value,
                                            size_t value_len)
{
    size_t i;
    for (i = 1; i <= CFW_HPACK_STATIC_TABLE_SIZE; i++) {
        const cfw_hpack_static_entry_t *se = &cfw_hpack_static_table[i];
        if (strlen(se->name) == name_len &&
            memcmp(se->name, name, name_len) == 0 &&
            strlen(se->value) == value_len &&
            memcmp(se->value, value, value_len) == 0) {
            return i;
        }
    }
    return 0;
}

/* Emits one string literal (section 5.2) at *pos: Huffman-coded when
 * it is strictly smaller than the raw form, raw octets otherwise.
 * The H bit and 7-bit-prefix length are written by this helper. */
static cfw_status_t cfw_hpack_encode_string(const unsigned char *data,
                                            size_t len,
                                            unsigned char *out,
                                            size_t cap, size_t *pos)
{
    size_t hlen = 0;
    size_t used = 0;
    unsigned char *tmp = NULL;
    int use_huff = 0;
    cfw_status_t st;

    if (len != 0) {
        /* Worst case is 30 bits per symbol plus padding. */
        tmp = (unsigned char *)malloc(len * 4u + 8u);
        if (tmp == NULL) {
            return CFW_ERROR_NOMEM;
        }
        st = cfw_hpack_huffman_encode(data, len, tmp, len * 4u + 8u,
                                      &hlen);
        if (st == CFW_OK && hlen < len) {
            use_huff = 1;
        }
    }
    st = cfw_hpack_encode_integer(7, use_huff ? hlen : len,
                                  out + *pos, cap - *pos, &used);
    if (st != CFW_OK) {
        free(tmp);
        return st;
    }
    if (cap - *pos - used < (use_huff ? hlen : len)) {
        free(tmp);
        return CFW_ERROR_OVERFLOW;
    }
    if (use_huff) {
        out[*pos] |= 0x80u;
        memcpy(out + *pos + used, tmp, hlen);
        *pos += used + hlen;
    } else {
        memcpy(out + *pos + used, data, len);
        *pos += used + len;
    }
    free(tmp);
    return CFW_OK;
}

cfw_status_t cfw_hpack_encoder_create(
    cfw_hpack_encoder_t **out,
    const cfw_hpack_encoder_options_t *options)
{
    cfw_hpack_encoder_t *enc;

    if (out == NULL) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    enc = (cfw_hpack_encoder_t *)calloc(1, sizeof(*enc));
    if (enc == NULL) {
        return CFW_ERROR_NOMEM;
    }
    cfw_hpack_table_init(
        &enc->table,
        options != NULL ? options->max_table_size : 0);
    /* When the peer advertises less than the 4096 default we must
     * announce our smaller table before the first header block. */
    enc->size_update_pending =
        enc->table.max_size < CFW_HPACK_DEFAULT_TABLE_SIZE;
    *out = enc;
    return CFW_OK;
}

void cfw_hpack_encoder_destroy(cfw_hpack_encoder_t *enc)
{
    if (enc == NULL) {
        return;
    }
    cfw_hpack_table_destroy(&enc->table, NULL);
    free(enc);
}

cfw_status_t cfw_hpack_encode_header(cfw_hpack_encoder_t *enc,
                                     cfw_strview_t name,
                                     cfw_strview_t value,
                                     unsigned char *out, size_t cap,
                                     size_t *written)
{
    const unsigned char *n = (const unsigned char *)name.data;
    const unsigned char *v = (const unsigned char *)value.data;
    size_t pos = 0;
    size_t used = 0;
    uint64_t idx = 0;
    cfw_status_t st;

    if (enc == NULL || written == NULL || out == NULL ||
        name.data == NULL || name.size == 0 ||
        (value.data == NULL && value.size != 0)) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    *written = 0;

    /* Dynamic table size update precedes the first field of the
     * first header block when the peer limit is below 4096. */
    if (enc->size_update_pending && !enc->size_update_sent) {
        st = cfw_hpack_encode_integer(5, enc->table.limit,
                                      out, cap, &used);
        if (st != CFW_OK) {
            return st;
        }
        out[0] |= 0x20u;
        pos = used;
        enc->size_update_sent = 1;
        enc->size_update_pending = 0;
    }

    idx = cfw_hpack_static_find_exact(n, name.size, v, value.size);
    if (idx == 0) {
        idx = cfw_hpack_table_find_exact(&enc->table, n, name.size, v,
                                         value.size);
    }
    if (idx != 0) {
        /* Indexed header field: 1xxxxxxx, 7-bit prefix. */
        st = cfw_hpack_encode_integer(7, idx, out + pos, cap - pos,
                                      &used);
        if (st != CFW_OK) {
            return st;
        }
        out[pos] |= 0x80u;
        pos += used;
        *written = pos;
        return CFW_OK;
    }

    /* Literal: prefer incremental indexing when the entry fits the
     * dynamic table, else without indexing. */
    {
        uint64_t name_idx = cfw_hpack_static_find_name(n, name.size);
        int indexing;
        unsigned prefix_bits;
        unsigned char rep;

        if (name_idx == 0) {
            name_idx = cfw_hpack_table_find_name(&enc->table, n,
                                                 name.size);
        }
        indexing = name.size + value.size +
                       CFW_HPACK_DYN_ENTRY_OVERHEAD <=
                   enc->table.limit;
        prefix_bits = indexing ? 6u : 4u;
        rep = indexing ? 0x40u : 0x00u;

        st = cfw_hpack_encode_integer(prefix_bits, name_idx,
                                      out + pos, cap - pos, &used);
        if (st != CFW_OK) {
            return st;
        }
        out[pos] |= rep;
        pos += used;

        if (name_idx == 0) {
            st = cfw_hpack_encode_string(n, name.size, out, cap, &pos);
            if (st != CFW_OK) {
                return st;
            }
        }
        st = cfw_hpack_encode_string(v, value.size, out, cap, &pos);
        if (st != CFW_OK) {
            return st;
        }
        if (indexing) {
            st = cfw_hpack_table_insert(&enc->table, n, name.size, v,
                                        value.size, NULL);
            if (st != CFW_OK) {
                return st;
            }
        }
    }
    *written = pos;
    return CFW_OK;
}
