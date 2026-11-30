/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

/*
 * Coverage-guided fuzz target for the HTTP/1.x parsing and dispatch
 * surface (ADR 0077). Runs the same cfw_fuzz_http_one pipeline as the
 * deterministic mutation fuzzer: request/response head parsers,
 * framing, dispatch, chunked decoder, and the in-memory
 * cfw_http1_server event pipeline.
 *
 * The dispatch context is initialized lazily on first input and kept
 * for the process lifetime — libFuzzer calls this entry point
 * millions of times, so per-input arena setup would dominate runtime.
 */

#include "fuzz_support.h"
#include "fuzz_mutate.h"

#include <stddef.h>
#include <stdint.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static cfw_fuzz_dispatch_t ctx;
    static int ready = 0;

    if (!ready) {
        if (cfw_fuzz_dispatch_init(&ctx) != CFW_OK) {
            return 0;
        }
        ready = 1;
    }
    cfw_fuzz_http_one(data, size, &ctx);
    return 0;
}

size_t LLVMFuzzerCustomMutator(uint8_t *data, size_t size,
                               size_t max_size, unsigned int seed)
{
    return cfw_fuzz_mutate(data, size, max_size, (uint64_t)seed,
                           CFW_FUZZ_FAMILY_HTTP);
}

size_t LLVMFuzzerCustomCrossOver(const uint8_t *d1, size_t s1,
                               const uint8_t *d2, size_t s2,
                               uint8_t *out, size_t max_out,
                               unsigned int seed)
{
    return cfw_fuzz_crossover(d1, s1, d2, s2, out, max_out,
                              (uint64_t)seed, CFW_FUZZ_FAMILY_HTTP);
}
