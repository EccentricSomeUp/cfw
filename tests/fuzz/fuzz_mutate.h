/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#ifndef CFW_FUZZ_MUTATE_H
#define CFW_FUZZ_MUTATE_H

/*
 * Grammar-fragment custom mutators for the libFuzzer targets
 * (ADR 0104). Once a target defines LLVMFuzzerCustomMutator it
 * replaces libFuzzer's built-in engine, so cfw_fuzz_mutate combines
 * fragment splicing with classic havoc operations; fragment tables
 * are per wire family so "valid prefix + mutated tail" inputs reach
 * deep parser states quickly.
 *
 * Both entry points are deterministic in `seed` (libFuzzer passes a
 * fresh seed per mutation), memory-safe under ASan/UBSan, and never
 * write beyond the caller-provided capacity.
 */

#include <stddef.h>
#include <stdint.h>

typedef enum cfw_fuzz_family {
    CFW_FUZZ_FAMILY_HTTP = 0,   /* request/response heads, chunked bodies */
    CFW_FUZZ_FAMILY_HTTP_RESP, /* client-side response parsing */
    CFW_FUZZ_FAMILY_URI,
    CFW_FUZZ_FAMILY_QUERY,
    CFW_FUZZ_FAMILY_MULTIPART,
    CFW_FUZZ_FAMILY_WS,   /* binary frame headers and UTF-8 payloads */
    CFW_FUZZ_FAMILY_PATH, /* static-file request paths */
    CFW_FUZZ_FAMILY_H2,   /* HTTP/2 frames, HPACK blocks, preface */
    CFW_FUZZ_FAMILY_COOKIE /* Cookie/Set-Cookie pair lists */
} cfw_fuzz_family_t;

/* Mutates `data` (size `size`, capacity `max_size`) in place and
 * returns the new size, always <= max_size. */
size_t cfw_fuzz_mutate(uint8_t *data, size_t size, size_t max_size,
                       uint64_t seed, cfw_fuzz_family_t family);

/* Splices parents d1/d2 at random cut points (optionally bridged by
 * a family fragment) into `out`, which has capacity `max_out`.
 * Returns the output length (0 produces no crossover). Output never
 * exceeds max_out. */
size_t cfw_fuzz_crossover(const uint8_t *d1, size_t s1,
                          const uint8_t *d2, size_t s2,
                          uint8_t *out, size_t max_out, uint64_t seed,
                          cfw_fuzz_family_t family);

#endif /* CFW_FUZZ_MUTATE_H */
