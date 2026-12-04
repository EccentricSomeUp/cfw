/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

/*
 * Coverage-guided fuzz target for the Cookie header parser and the
 * Set-Cookie serializer (ADR 0077). The input is treated as a raw
 * Cookie header value ("a=1; b=2"); stored pairs are then round-tripped
 * through cfw_cookie_serialize so both directions of the cookie-octet
 * validation see adversarial bytes.
 */

#include <cfw/cfw.h>
#include <cfw/cookie.h>

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "fuzz_mutate.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    cfw_cookie_pair_t pairs[16];
    cfw_strview_t header;
    size_t count = 0;
    size_t dropped = 0;
    size_t i;
    char out[512];

    if (size > (1u << 20)) {
        return 0;
    }

    memset(pairs, 0, sizeof(pairs));
    header.data = (const char *)data;
    header.size = size;
    if (cfw_cookie_parse(&header, pairs,
                         sizeof(pairs) / sizeof(pairs[0]), &count,
                         &dropped) == CFW_OK) {
        for (i = 0; i < count; i++) {
            cfw_cookie_t cookie;
            size_t written = 0;
            memset(&cookie, 0, sizeof(cookie));
            cookie.name = pairs[i].name;
            cookie.value = pairs[i].value;
            (void)cfw_cookie_serialize(&cookie, out, sizeof(out),
                                       &written);
        }
    }
    return 0;
}

size_t LLVMFuzzerCustomMutator(uint8_t *data, size_t size,
                               size_t max_size, unsigned int seed)
{
    return cfw_fuzz_mutate(data, size, max_size, (uint64_t)seed,
                           CFW_FUZZ_FAMILY_COOKIE);
}

size_t LLVMFuzzerCustomCrossOver(const uint8_t *d1, size_t s1,
                                 const uint8_t *d2, size_t s2,
                                 uint8_t *out, size_t max_out,
                                 unsigned int seed)
{
    return cfw_fuzz_crossover(d1, s1, d2, s2, out, max_out,
                              (uint64_t)seed, CFW_FUZZ_FAMILY_COOKIE);
}
