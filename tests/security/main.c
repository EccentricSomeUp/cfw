/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#include "test_harness.h"

#include <stdio.h>
#include <string.h>

extern const cfw_test_case cfw_test_security_cases[];

int main(int argc, char **argv)
{
    const char *filter = NULL;
    const cfw_test_case *test_case = cfw_test_security_cases;
    int executed = 0;
    int failed = 0;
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

    while (test_case->name != NULL) {
        if (filter != NULL && strstr(test_case->name, filter) == NULL) {
            test_case++;
            continue;
        }
        executed++;
        printf("RUN  security/%s\n", test_case->name);
        if (test_case->function() != 0) {
            failed++;
            printf("FAIL security/%s\n", test_case->name);
        } else {
            printf("PASS security/%s\n", test_case->name);
        }
        test_case++;
    }

    printf("summary: %d executed, %d failed\n", executed, failed);
    return failed == 0 && executed > 0 ? 0 : 1;
}
