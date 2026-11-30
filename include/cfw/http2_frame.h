/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#ifndef CFW_HTTP2_FRAME_H
#define CFW_HTTP2_FRAME_H

#include <cfw/status.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * HTTP/2 frame layer (ADR 0089, Phase A). Pure codec: parses and
 * serializes the 9-octet frame header and validates frame-level
 * invariants. No connection state, no HPACK — HEADERS payloads are
 * opaque byte strings at this layer.
 *
 * Wire format (RFC 9113 section 4):
 *
 *   0                   1                   2                   3
 *   0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
 *  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 *  |                 Length (24)                   |
 *  +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 *  |   Type (8)    |   Flags (8)   |
 *  +-+-+-----------------------------------------------------------+
 *  |R|                 Stream Identifier (31)                      |
 *  +-+-------------------------------------------------------------+
 *  |                   Frame Payload (0..16,777,215 octets)        |
 *  +---------------------------------------------------------------+
 */

#define CFW_H2_FRAME_HEADER_SIZE 9u
/* Largest legal payload length field (24 bits). */
#define CFW_H2_FRAME_MAX_PAYLOAD 0xFFFFFFu
/* Default SETTINGS_MAX_FRAME_SIZE (RFC 9113 section 6.5.2). */
#define CFW_H2_DEFAULT_MAX_FRAME_SIZE 16384u
/* Smallest legal SETTINGS_MAX_FRAME_SIZE. */
#define CFW_H2_MIN_MAX_FRAME_SIZE 16384u
/* Largest legal SETTINGS_MAX_FRAME_SIZE. */
#define CFW_H2_HARD_MAX_FRAME_SIZE 16777215u

typedef enum cfw_h2_frame_type {
    CFW_H2_FRAME_DATA = 0x0,
    CFW_H2_FRAME_HEADERS = 0x1,
    CFW_H2_FRAME_PRIORITY = 0x2,
    CFW_H2_FRAME_RST_STREAM = 0x3,
    CFW_H2_FRAME_SETTINGS = 0x4,
    CFW_H2_FRAME_PUSH_PROMISE = 0x5,
    CFW_H2_FRAME_PING = 0x6,
    CFW_H2_FRAME_GOAWAY = 0x7,
    CFW_H2_FRAME_WINDOW_UPDATE = 0x8,
    CFW_H2_FRAME_CONTINUATION = 0x9
} cfw_h2_frame_type_t;

/* Flag bits shared across frame types (RFC 9113 sections 6.1, 6.2). */
#define CFW_H2_FLAG_END_STREAM 0x01u
#define CFW_H2_FLAG_ACK 0x01u
#define CFW_H2_FLAG_END_HEADERS 0x04u
#define CFW_H2_FLAG_PADDED 0x08u
#define CFW_H2_FLAG_PRIORITY 0x20u

/* SETTINGS parameter identifiers (RFC 9113 section 6.5.1). */
typedef enum cfw_h2_settings_id {
    CFW_H2_SETTINGS_HEADER_TABLE_SIZE = 0x1,
    CFW_H2_SETTINGS_ENABLE_PUSH = 0x2,
    CFW_H2_SETTINGS_MAX_CONCURRENT_STREAMS = 0x3,
    CFW_H2_SETTINGS_INITIAL_WINDOW_SIZE = 0x4,
    CFW_H2_SETTINGS_MAX_FRAME_SIZE = 0x5,
    CFW_H2_SETTINGS_MAX_HEADER_LIST_SIZE = 0x6
} cfw_h2_settings_id_t;

/* A parsed or to-be-encoded frame. `payload` borrows caller storage
 * on parse and is copied by encode; it may be NULL when length == 0.
 * `stream_id` is the 31-bit identifier (the reserved high bit is
 * masked off on parse and must be zero on encode — nonzero yields
 * CFW_ERROR_INVALID_ARGUMENT). */
typedef struct cfw_h2_frame {
    uint32_t length;
    uint8_t type;
    uint8_t flags;
    uint32_t stream_id;
    const unsigned char *payload;
} cfw_h2_frame_t;

/* Parses the 9-octet frame header at `buf` (must have at least
 * CFW_H2_FRAME_HEADER_SIZE readable bytes). On CFW_OK, `out` holds
 * length/type/flags/stream_id; `out->payload` is left NULL — the
 * caller binds it to the following bytes once the full frame has
 * been received. Returns CFW_ERROR_INVALID_ARGUMENT for NULL args or
 * a truncated header. Payload bytes are NOT validated here; frame
 * type/flag/payload consistency is the connection layer's job
 * (Phase B). */
CFW_API cfw_status_t cfw_h2_frame_parse_header(const unsigned char *buf,
                                               size_t size,
                                               cfw_h2_frame_t *out);

/* Encodes the frame header for `frame` into `out`, which must have
 * room for CFW_H2_FRAME_HEADER_SIZE bytes. `frame->payload` and
 * `frame->length` must agree: the header carries length only; the
 * caller appends payload bytes separately. Validates length <=
 * CFW_H2_FRAME_MAX_PAYLOAD, stream_id < 2^31, and non-NULL args. */
CFW_API cfw_status_t cfw_h2_frame_encode_header(unsigned char *out,
                                                const cfw_h2_frame_t *frame);

/* Returns nonzero when `frame` is a well-formed SETTINGS payload
 * frame: length % 6 == 0 for the ACK=0 form; ACK frames must have
 * length 0 (RFC 9113 6.5). Used by the connection layer; exposed for
 * tests and tooling. */
CFW_API int cfw_h2_frame_settings_payload_valid(const cfw_h2_frame_t *frame);

#ifdef __cplusplus
}
#endif

#endif /* CFW_HTTP2_FRAME_H */
