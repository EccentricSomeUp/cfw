/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#ifndef CFW_PRIVATE_TIME_HOOK_H
#define CFW_PRIVATE_TIME_HOOK_H

#include <cfw/time.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Test-only hook for deterministic time. When a hook is installed via
 * cfw_time_set_now_hook, cfw_time_now delegates to it, so tests can
 * drive every monotonic-clock consumer (deadlines, timeouts, poll
 * wakeups) at virtual times. This is how the virtual-clock simulation
 * harness works: advance the virtual clock, then call
 * cfw_server_step — poll timeouts computed from the same virtual now
 * collapse to zero and deadline sweeps fire deterministically.
 *
 * NOT part of the public API: the symbol is hidden in shared builds
 * (C_VISIBILITY_PRESET hidden) and declared only here for tests that
 * link the static library. Install the hook before starting any
 * threads; changing it concurrently with readers is a data race.
 * Pass NULL to restore the real monotonic clock.
 */
typedef cfw_status_t (*cfw_time_now_fn)(cfw_timepoint_t *timepoint);

void cfw_time_set_now_hook(cfw_time_now_fn fn);

#ifdef __cplusplus
}
#endif

#endif /* CFW_PRIVATE_TIME_HOOK_H */
