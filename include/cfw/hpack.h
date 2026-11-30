/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#ifndef CFW_HPACK_H
#define CFW_HPACK_H

#include <cfw/status.h>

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

#ifdef __cplusplus
}
#endif

#endif /* CFW_HPACK_H */
