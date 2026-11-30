/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#ifndef CFW_HPACK_H
#define CFW_HPACK_H

#include <cfw/status.h>
#include <cfw/strview.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * HPACK primitives (RFC 7541, ADR 0089 Phase A). This layer exposes
 * the two wire codings every HPACK representation builds on:
 *
 * - Integer coding with an N-bit prefix (sections 5.1): used for
 *   indexed-name indexes, literal indexes, table-size updates, and
 *   string lengths.
 * - String literals (section 5.2): raw octets or Huffman-coded
 *   bits. Decoding MUST accept both forms (peers choose); encoding
 *   may always emit raw form — cfw_hpack_huffman_encode exists for
 *   callers that want the smaller representation.
 *
 * Header-block assembly (indexed/literal representations, dynamic
 * table, CONTINUATION handling) lands in a later increment; these
 * primitives are pure functions with no state.
 */

/* Decodes an HPACK integer (RFC 7541 section 5.1) from `in`.
 * `prefix_bits` is the representation's prefix width (1..8).
 * On CFW_OK, `value` holds the integer and `consumed` the octets
 * read. Returns CFW_ERROR_INVALID_ARGUMENT for NULL args or
 * prefix_bits outside 1..8, CFW_ERROR_OVERFLOW when the continuation
 * chain exceeds uint64, and CFW_ERROR_INVALID_ARGUMENT when the
 * input ends mid-integer. */
CFW_API cfw_status_t cfw_hpack_decode_integer(const unsigned char *in,
                                              size_t size,
                                              unsigned prefix_bits,
                                              uint64_t *value,
                                              size_t *consumed);

/* Encodes `value` as an HPACK integer with `prefix_bits` prefix bits
 * into `out` (capacity `cap`). The first octet's bits ABOVE
 * `prefix_bits` are left zero — the caller ORs its representation
 * pattern into `out[0]` afterward. On CFW_OK `written` holds the
 * octet count. Returns CFW_ERROR_OVERFLOW when `cap` is too small,
 * CFW_ERROR_INVALID_ARGUMENT for bad args or prefix_bits outside
 * 1..8. */
CFW_API cfw_status_t cfw_hpack_encode_integer(unsigned prefix_bits,
                                              uint64_t value,
                                              unsigned char *out,
                                              size_t cap,
                                              size_t *written);

/* Decodes a Huffman-coded string (RFC 7541 section 5.2 + Appendix
 * B). `in`/`in_size` are the coded octets; decoded bytes go to `out`
 * (capacity `out_cap`). On CFW_OK `out_len` holds the decoded length.
 * The trailing padding bits of the final octet must be a strict
 * prefix of the EOS code (all ones, at most 7 bits) per RFC 7541 —
 * violations return CFW_ERROR_INVALID_ARGUMENT, as does an EOS
 * symbol appearing in the data or a code exceeding 30 bits.
 * Returns CFW_ERROR_OVERFLOW when `out_cap` is too small (the
 * required size is NOT computed; callers size `out` to `in_size`,
 * which is always sufficient since Huffman only shrinks). */
CFW_API cfw_status_t cfw_hpack_huffman_decode(
    const unsigned char *in, size_t in_size, unsigned char *out,
    size_t out_cap, size_t *out_len);

/* Encodes `in`/`in_size` as a Huffman-coded string into `out`
 * (capacity `out_cap`); the final octet is padded with 1-bits.
 * On CFW_OK `out_len` holds the coded length. Returns
 * CFW_ERROR_OVERFLOW when `out_cap` is too small,
 * CFW_ERROR_INVALID_ARGUMENT for NULL args with nonzero sizes. */
CFW_API cfw_status_t cfw_hpack_huffman_encode(
    const unsigned char *in, size_t in_size, unsigned char *out,
    size_t out_cap, size_t *out_len);

/*
 * HPACK header-block decoder (RFC 7541 sections 2.3, 6.1; ADR 0089
 * Phase A). Decodes one header block — including CONTINUATION-
 * assembled payloads, which the caller concatenates before calling —
 * into caller-provided header slots. The decoder maintains the
 * dynamic table across calls (one decoder per direction: requests
 * and responses have independent tables).
 *
 * Returned name/value strviews reference: static storage (indexed
 * static entries), decoder-owned dynamic-entry storage (stable until
 * the entry is evicted AND the next decode begins), or the decoder's
 * per-decode scratch (literals). Contract: all returned views are
 * valid until the next cfw_hpack_decode call on the same decoder or
 * cfw_hpack_decoder_destroy — copy them if they must outlive that.
 */

/* One decoded header field. Pseudo-header fields (:method, :path,
 * ...) appear as ordinary entries with the colon-prefixed name. */
typedef struct cfw_hpack_header {
    cfw_strview_t name;
    cfw_strview_t value;
} cfw_hpack_header_t;

typedef struct cfw_hpack_decoder_options {
    /* Maximum dynamic-table size we advertise to the peer (our
     * SETTINGS_HEADER_TABLE_SIZE). Dynamic-table size updates in
     * header blocks exceeding this are rejected. 0 selects 4096
     * (the RFC default). */
    size_t max_table_size;
    /* Per-block cap on total decoded literal name+value bytes —
     * the HPACK-bomb bound (ADR 0089). 0 selects 65536. */
    size_t max_decoded_bytes;
} cfw_hpack_decoder_options_t;

typedef struct cfw_hpack_decoder cfw_hpack_decoder_t;

/* options may be NULL for defaults. The decoder allocates its
 * dynamic table lazily; all memory is freed by destroy. */
CFW_API cfw_status_t cfw_hpack_decoder_create(
    cfw_hpack_decoder_t **out,
    const cfw_hpack_decoder_options_t *options);
CFW_API void cfw_hpack_decoder_destroy(cfw_hpack_decoder_t *dec);

/* Decodes `block_size` octets of header-block fragment(s) into
 * `headers` (capacity `header_capacity`). On CFW_OK, `header_count`
 * receives the number of fields written. Returns
 * CFW_ERROR_INVALID_ARGUMENT for malformed blocks, out-of-range
 * indexes, oversized table updates, or bad arguments;
 * CFW_ERROR_OVERFLOW when header_capacity or max_decoded_bytes is
 * exceeded; CFW_ERROR_NOMEM on allocation failure. */
CFW_API cfw_status_t cfw_hpack_decode(
    cfw_hpack_decoder_t *dec, const unsigned char *block,
    size_t block_size, cfw_hpack_header_t *headers,
    size_t header_capacity, size_t *header_count);

/*
 * HPACK header-field encoder (RFC 7541 sections 2.1, 6.1; ADR 0089
 * Phase A). Encodes one header field at a time; the caller assembles
 * the bytes into header blocks (HEADERS/CONTINUATION payloads are a
 * connection-layer concern). One encoder per direction — request and
 * response header blocks have independent dynamic tables.
 *
 * Encoding strategy: exact static- then dynamic-table matches emit
 * indexed fields; other fields emit literal-with-incremental-
 * indexing when the entry fits the dynamic table (evicting oldest
 * entries as needed), else literal-without-indexing. Indexed names
 * are preferred over literal names. String literals use Huffman
 * coding only when strictly smaller than the raw form.
 *
 * When the peer's SETTINGS_HEADER_TABLE_SIZE is below the 4096
 * default, a dynamic-table size update is emitted automatically
 * before the first encoded field (pass it via
 * cfw_hpack_encoder_options_t.max_table_size at create time; mid-
 * connection SETTINGS changes are a connection-layer concern and
 * require recreating the encoder).
 */

typedef struct cfw_hpack_encoder_options {
    /* Peer's advertised SETTINGS_HEADER_TABLE_SIZE — the maximum
     * dynamic-table size this encoder may use. 0 selects 4096 (the
     * RFC/HTTP2 default). Values above 4096 are honored only up to
     * 4096 in v1 (no size update is emitted to grow the table). */
    size_t max_table_size;
} cfw_hpack_encoder_options_t;

typedef struct cfw_hpack_encoder cfw_hpack_encoder_t;

CFW_API cfw_status_t cfw_hpack_encoder_create(
    cfw_hpack_encoder_t **out,
    const cfw_hpack_encoder_options_t *options);
CFW_API void cfw_hpack_encoder_destroy(cfw_hpack_encoder_t *enc);

/* Appends the encoding of one header field to `out` (capacity
 * `cap`); `written` receives the octets produced by THIS call.
 * name.size must be nonzero; value may be empty. Returns
 * CFW_ERROR_OVERFLOW when `cap` is too small (partial output may
 * have been written — discard it), CFW_ERROR_NOMEM on allocation
 * failure, CFW_ERROR_INVALID_ARGUMENT for bad arguments. */
CFW_API cfw_status_t cfw_hpack_encode_header(
    cfw_hpack_encoder_t *enc, cfw_strview_t name, cfw_strview_t value,
    unsigned char *out, size_t cap, size_t *written);

#ifdef __cplusplus
}
#endif

#endif /* CFW_HPACK_H */
