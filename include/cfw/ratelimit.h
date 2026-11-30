/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#ifndef CFW_RATELIMIT_H
#define CFW_RATELIMIT_H

#include <cfw/status.h>
#include <cfw/strview.h>
#include <cfw/time.h>

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * In-memory token-bucket rate limiting (ADR 0081).
 *
 * Each key gets an independent bucket that starts full at
 * `burst_tokens` and refills at `refill_tokens_per_sec` up to the
 * burst. cfw_ratelimit_take consumes one token when available.
 *
 * IMPORTANT — per-instance semantics: every cfw_ratelimit_t keeps
 * its own table, and each SO_REUSEPORT worker process keeps its own
 * limiter. A deployment of N workers effectively allows N times the
 * configured rate per key. This module has no I/O and no shared
 * store; deployments needing a single global limit must front the
 * service with an external rate limiter. The table is fixed-size at
 * creation — keys are bounded by max_key_size and the entry count by
 * capacity_entries, so an attacker spraying unique keys cannot grow
 * memory; when full, the least-recently-used entry is evicted.
 *
 * The limiter is single-threaded like the rest of cfw: one
 * cfw_ratelimit_t must not be shared across threads without external
 * synchronization (cfw/sync.h).
 */

typedef struct cfw_ratelimit cfw_ratelimit_t;

typedef struct cfw_ratelimit_options {
    /* Maximum number of tracked keys; must be >= 1. */
    size_t capacity_entries;
    /* Bucket capacity per key (burst size); must be >= 1. */
    uint64_t burst_tokens;
    /* Steady-state refill rate in tokens per second; must be >= 1. */
    uint64_t refill_tokens_per_sec;
    /* Maximum key size in bytes; must be >= 1. Keys longer than this
     * are rejected by cfw_ratelimit_take. */
    size_t max_key_size;
} cfw_ratelimit_options_t;

typedef enum cfw_ratelimit_result {
    CFW_RATELIMIT_ALLOWED = 0,
    CFW_RATELIMIT_DENIED
} cfw_ratelimit_result_t;

/* Allocates a limiter. Returns CFW_ERROR_NOMEM on allocation
 * failure, CFW_ERROR_INVALID_ARGUMENT for NULL out or invalid
 * options. */
CFW_API cfw_status_t cfw_ratelimit_create(
    const cfw_ratelimit_options_t *options, cfw_ratelimit_t **out);

/* Releases the limiter; NULL-safe. */
CFW_API void cfw_ratelimit_destroy(cfw_ratelimit_t *ratelimit);

/* Attempts to consume one token for `key` at monotonic time `now`
 * (cfw_time_now). `result` receives CFW_RATELIMIT_ALLOWED or
 * CFW_RATELIMIT_DENIED. On denial, `retry_after_ms` (optional)
 * estimates the milliseconds until one token accrues — an upper
 * bound, since sub-token remainders are not carried between calls.
 *
 * Returns CFW_OK on success (result set either way),
 * CFW_ERROR_INVALID_ARGUMENT for NULL arguments or a key that is
 * empty, larger than max_key_size, or has NULL data. */
CFW_API cfw_status_t cfw_ratelimit_take(cfw_ratelimit_t *ratelimit,
                                       const cfw_strview_t *key,
                                       const cfw_timepoint_t *now,
                                       cfw_ratelimit_result_t *result,
                                       int64_t *retry_after_ms);

#ifdef __cplusplus
}
#endif

#endif /* CFW_RATELIMIT_H */
