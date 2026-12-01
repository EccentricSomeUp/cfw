/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#include "../unit/test_harness.h"

#include <stdio.h>
#include <string.h>

extern const cfw_test_case cfw_test_sim_conn_cases[];
extern const cfw_test_case cfw_test_sim_h2_cases[];

typedef struct cfw_test_suite {
    const char *name;
    const cfw_test_case *cases;
} cfw_test_suite;

static const cfw_test_suite cfw_sim_suites[] = {
    {"sim_conn", cfw_test_sim_conn_cases},
    {"sim_h2", cfw_test_sim_h2_cases},
};

static int cfw_test_matches(const char *suite_name, const char *case_name,
                            const char *filter)
{
    if (filter == NULL) {
        return 1;
    }
    return strstr(suite_name, filter) != NULL ||
           strstr(case_name, filter) != NULL;
}

int main(int argc, char **argv)
{
    const char *filter = NULL;
    int executed = 0;
    int failed = 0;
    int argument_index;

    for (argument_index = 1; argument_index < argc; argument_index++) {
        if (strcmp(argv[argument_index], "--filter") == 0 &&
            argument_index + 1 < argc) {
            filter = argv[++argument_index];
        } else {
            fprintf(stderr, "usage: %s [--filter TEXT]\n", argv[0]);
            return 2;
        }
    }

    for (size_t suite_index = 0;
         suite_index < sizeof(cfw_sim_suites) / sizeof(cfw_sim_suites[0]);
         suite_index++) {
        const cfw_test_suite *suite = &cfw_sim_suites[suite_index];
        const cfw_test_case *test_case = suite->cases;

        while (test_case->name != NULL) {
            if (cfw_test_matches(suite->name, test_case->name, filter)) {
                executed++;
                printf("RUN  %s/%s\n", suite->name, test_case->name);
                if (test_case->function() != 0) {
                    failed++;
                    printf("FAIL %s/%s\n", suite->name, test_case->name);
                } else {
                    printf("PASS %s/%s\n", suite->name, test_case->name);
                }
            }
            test_case++;
        }
    }

    printf("summary: %d executed, %d failed\n", executed, failed);
    return failed == 0 && executed > 0 ? 0 : 1;
}
