/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#include "test_harness.h"

#include <stdio.h>
#include <string.h>

extern const cfw_test_case cfw_test_chaos_cases[];
extern const cfw_test_case cfw_test_http_client_cases[];
extern const cfw_test_case cfw_test_pipeline_cases[];
extern const cfw_test_case cfw_test_ws_client_cases[];

int main(int argc, char **argv)
{
    static const cfw_test_case *const suites[] = {
        cfw_test_chaos_cases,
        cfw_test_http_client_cases,
        cfw_test_pipeline_cases,
        cfw_test_ws_client_cases,
    };
    const char *filter = NULL;
    int executed = 0;
    int failed = 0;
    size_t suite;
    int argument_index;

    for (argument_index = 1; argument_index < argc; argument_index++) {
        if (strcmp(argv[argument_index], "--filter") == 0 &&
            argument_index + 1 < argc) {
            filter = argv[++argument_index];
        } else {
            fprintf(stderr, "unknown argument: %s\n", argv[argument_index]);
            fprintf(stderr, "usage: %s [--filter TEXT]\n", argv[0]);
            return 2;
        }
    }

    for (suite = 0; suite < sizeof(suites) / sizeof(suites[0]); suite++) {
        const cfw_test_case *test_case = suites[suite];
        while (test_case->name != NULL) {
            if (filter != NULL && strstr(test_case->name, filter) == NULL) {
                test_case++;
                continue;
            }
            executed++;
            printf("RUN  integration/%s\n", test_case->name);
            if (test_case->function() != 0) {
                failed++;
                printf("FAIL integration/%s\n", test_case->name);
            } else {
                printf("PASS integration/%s\n", test_case->name);
            }
            test_case++;
        }
    }

    printf("summary: %d executed, %d failed\n", executed, failed);
    return failed == 0 && executed > 0 ? 0 : 1;
}
