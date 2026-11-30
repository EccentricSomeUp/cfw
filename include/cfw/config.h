/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#ifndef CFW_CONFIG_H
#define CFW_CONFIG_H

#include <cfw/status.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Bounds-checked scalar parsing for argv/env-style configuration
 * (Phase 13). These helpers exist so applications do not
 * hand-roll atoi/strtol calls, which silently accept trailing junk,
 * whitespace, signs, and overflow.
 *
 * Contract for all parse functions:
 * - `text` must be a NUL-terminated string; NULL or empty input is
 *   CFW_ERROR_INVALID_ARGUMENT.
 * - The ENTIRE string must be consumed: no leading/trailing
 *   whitespace, no trailing characters, no sign characters for the
 *   unsigned variant.
 * - Out-of-range or unparseable input is CFW_ERROR_INVALID_ARGUMENT;
 *   arithmetic overflow during parsing is CFW_ERROR_OVERFLOW.
 * - On any error the out-parameter is left untouched.
 */

/* Parses a decimal unsigned integer into [min, max]. */
CFW_API cfw_status_t cfw_config_u64(const char *text, uint64_t min,
                                    uint64_t max, uint64_t *out);

/* Parses a decimal signed integer into [min, max]. Accepts an
 * optional single leading '-'. */
CFW_API cfw_status_t cfw_config_i64(const char *text, int64_t min,
                                    int64_t max, int64_t *out);

/* Parses a boolean word: "1", "0", "true", "false", "yes", "no",
 * "on", "off" (case-insensitive, ASCII only). Writes 1 or 0 to
 * `out`. */
CFW_API cfw_status_t cfw_config_bool(const char *text, int *out);

#ifdef __cplusplus
}
#endif

#endif /* CFW_CONFIG_H */
