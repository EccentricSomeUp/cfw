/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#ifndef CFW_PRIVATE_RANDOM_HOOK_H
#define CFW_PRIVATE_RANDOM_HOOK_H

#include <cfw/random.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Test-only hook for deterministic randomness. When a hook is
 * installed via cfw_random_set_bytes_hook, cfw_random_bytes (and the
 * u64/below helpers built on it) delegate to it, so tests can drive
 * session ids, nonces, and token generation at chosen byte streams.
 * This mirrors cfw_time_set_now_hook (private/time_hook.h): the
 * public cfw_random_* API remains OS-entropy only.
 *
 * NOT part of the public API: the symbol is hidden in shared builds
 * (C_VISIBILITY_PRESET hidden) and declared only here for tests that
 * link the static library. Install the hook before starting any
 * threads; changing it concurrently with readers is a data race.
 * Pass NULL to restore the OS random source.
 */
typedef cfw_status_t (*cfw_random_bytes_fn)(void *buffer, size_t size);

void cfw_random_set_bytes_hook(cfw_random_bytes_fn fn);

#ifdef __cplusplus
}
#endif

#endif /* CFW_PRIVATE_RANDOM_HOOK_H */
