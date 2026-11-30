/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#ifndef CFW_TRACE_H
#define CFW_TRACE_H

#include <cfw/status.h>
#include <cfw/strview.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * W3C Trace Context `traceparent` header helpers (ADR 0082).
 *
 * Wire format: "<version>-<trace-id>-<parent-id>-<flags>" —
 * 2-hex version, 32-hex trace-id, 16-hex parent-id, 2-hex flags
 * (55 chars total, e.g. "00-0af7651916cd43dd8448eb211c80319c-
 * b7ad6b7169203331-01"). Hex digits may be upper- or lowercase.
 *
 * Validation follows the W3C spec's shape rules: version "ff" is
 * forbidden, trace-id and parent-id must contain at least one
 * nonzero nibble, and all fields must be exact-width hex. Fields
 * are parsed positionally; for versions other than 00 the meaning
 * of the id fields is version-defined — cfw_traceparent_parse still
 * returns them but applications should only interpret them for
 * versions they understand.
 *
 * There is deliberately NO dispatch integration: the framework's
 * request_id (ADR 0079) already provides request correlation, and
 * trace context is an application-layer propagation concern. Typical
 * use: parse the inbound `traceparent` header in middleware or a
 * handler, carry it in application request context, and format it
 * into outbound `cfw_http_client` requests so traces span services.
 */

typedef struct cfw_traceparent {
    /* Version as a byte (0x00 for the current format). */
    uint8_t version;
    /* 16-byte trace id and 8-byte parent (span) id, raw bytes. */
    unsigned char trace_id[16];
    unsigned char parent_id[8];
    /* Trace flags byte (bit 0 = sampled). */
    uint8_t flags;
} cfw_traceparent_t;

/* Length of a well-formed traceparent header value, in chars. */
#define CFW_TRACEPARENT_LEN 55u

/* Parses and validates `header`. On success fills `out`
 * (trace_id/parent_id are the raw bytes of the hex fields).
 * Returns CFW_OK or CFW_ERROR_INVALID_ARGUMENT — malformed shape,
 * bad hex, all-zero ids, or version 0xff all fail identically. */
CFW_API cfw_status_t cfw_traceparent_parse(const cfw_strview_t *header,
                                          cfw_traceparent_t *out);

/* Renders `tp` as a NUL-terminated traceparent value into `out`
 * (lowercase hex, version rendered as two digits). `written`
 * (optional) excludes the terminator. Returns
 * CFW_ERROR_OVERFLOW when `cap` is undersized,
 * CFW_ERROR_INVALID_ARGUMENT for NULL out or version 0xff. */
CFW_API cfw_status_t cfw_traceparent_format(const cfw_traceparent_t *tp,
                                           char *out, size_t cap,
                                           size_t *written);

/* Nonzero when `header` is a well-formed traceparent value.
 * Equivalent to cfw_traceparent_parse succeeding. */
CFW_API int cfw_traceparent_is_valid(const cfw_strview_t *header);

/* Generates a fresh traceparent: version 0, random trace-id and
 * parent-id (both guaranteed nonzero), flags 0. OR in flag bits as
 * needed (e.g. 0x01 sampled) before formatting. */
CFW_API cfw_status_t cfw_traceparent_generate(cfw_traceparent_t *out);

#ifdef __cplusplus
}
#endif

#endif /* CFW_TRACE_H */
