/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

/*
 * Coverage-guided fuzz target for the query-pair parser (ADR 0077).
 * The input is treated as a raw query string; percent-escapes, bare
 * '&' separators, and missing/empty values are all in scope.
 */

#include <cfw/cfw.h>
#include <cfw/query.h>

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "fuzz_mutate.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    cfw_query_pair_t pairs[16];
    cfw_strview_t query;
    char *scratch;
    size_t count = 0;
    size_t dropped = 0;

    if (size > (1u << 20)) {
        return 0;
    }

    scratch = (char *)malloc(size + 1);
    if (scratch == NULL) {
        return 0;
    }
    memset(pairs, 0, sizeof(pairs));
    query.data = data;
    query.size = size;
    (void)cfw_query_parse(&query, pairs,
                          sizeof(pairs) / sizeof(pairs[0]), scratch,
                          size + 1, &count, &dropped);
    free(scratch);
    return 0;
}

size_t LLVMFuzzerCustomMutator(uint8_t *data, size_t size,
                               size_t max_size, unsigned int seed)
{
    return cfw_fuzz_mutate(data, size, max_size, (uint64_t)seed,
                           CFW_FUZZ_FAMILY_QUERY);
}

size_t LLVMFuzzerCustomCrossOver(const uint8_t *d1, size_t s1,
                               const uint8_t *d2, size_t s2,
                               uint8_t *out, size_t max_out,
                               unsigned int seed)
{
    return cfw_fuzz_crossover(d1, s1, d2, s2, out, max_out,
                              (uint64_t)seed, CFW_FUZZ_FAMILY_QUERY);
}
