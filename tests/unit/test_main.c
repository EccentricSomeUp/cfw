/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#include "test_harness.h"

#include <stdio.h>
#include <string.h>

#ifndef CFW_BUILD_SHARED
/* Deterministic-seed hooks are global state hidden in shared builds.
 * CFW_TEST_ASSERT returns early on failure, so a failing hook test
 * could leave its hook installed and poison every later test; reset
 * between cases. Static builds only — the symbols do not exist in
 * shared libraries and no shared-build test can install them. */
    #include "private/random_hook.h"
    #include "private/time_hook.h"
#endif

extern const cfw_test_case cfw_test_arena_cases[];
extern const cfw_test_case cfw_test_buffer_cases[];
extern const cfw_test_case cfw_test_checked_arithmetic_cases[];
extern const cfw_test_case cfw_test_codec_cases[];
extern const cfw_test_case cfw_test_compress_cases[];
extern const cfw_test_case cfw_test_config_cases[];
extern const cfw_test_case cfw_test_cookie_cases[];
extern const cfw_test_case cfw_test_crypto_cases[];
extern const cfw_test_case cfw_test_csrf_cases[];
extern const cfw_test_case cfw_test_dispatch_cases[];
extern const cfw_test_case cfw_test_error_response_cases[];
extern const cfw_test_case cfw_test_fd_cases[];
extern const cfw_test_case cfw_test_fdpass_cases[];
extern const cfw_test_case cfw_test_fs_cases[];
extern const cfw_test_case cfw_test_http_async_cases[];
extern const cfw_test_case cfw_test_http_cases[];
extern const cfw_test_case cfw_test_http_proxy_cases[];
extern const cfw_test_case cfw_test_http1_cases[];
extern const cfw_test_case cfw_test_http1_conformance_cases[];
extern const cfw_test_case cfw_test_http1_conn_cases[];
extern const cfw_test_case cfw_test_http_fuzz_cases[];
extern const cfw_test_case cfw_test_http_oracle_cases[];
extern const cfw_test_case cfw_test_http2_frame_cases[];
extern const cfw_test_case cfw_test_hpack_cases[];
extern const cfw_test_case cfw_test_http2_app_cases[];
extern const cfw_test_case cfw_test_http2_conn_cases[];
extern const cfw_test_case cfw_test_http2_client_cases[];
extern const cfw_test_case cfw_test_h2_client_async_cases[];
extern const cfw_test_case cfw_test_log_cases[];
extern const cfw_test_case cfw_test_metrics_cases[];
extern const cfw_test_case cfw_test_multipart_cases[];
extern const cfw_test_case cfw_test_net_cases[];
extern const cfw_test_case cfw_test_platform_cases[];
extern const cfw_test_case cfw_test_pollset_cases[];
extern const cfw_test_case cfw_test_prop_codec_cases[];
extern const cfw_test_case cfw_test_prop_hpack_cases[];
extern const cfw_test_case cfw_test_prop_httpfmt_cases[];
extern const cfw_test_case cfw_test_prop_parse_cases[];
extern const cfw_test_case cfw_test_prop_route_cases[];
extern const cfw_test_case cfw_test_prop_view_cases[];
extern const cfw_test_case cfw_test_proxy_cases[];
extern const cfw_test_case cfw_test_query_cases[];
extern const cfw_test_case cfw_test_random_cases[];
extern const cfw_test_case cfw_test_ratelimit_cases[];
extern const cfw_test_case cfw_test_route_cases[];
extern const cfw_test_case cfw_test_security_headers_cases[];
extern const cfw_test_case cfw_test_server_cases[];
extern const cfw_test_case cfw_test_session_cases[];
extern const cfw_test_case cfw_test_signed_cases[];
extern const cfw_test_case cfw_test_span_cases[];
extern const cfw_test_case cfw_test_static_cases[];
extern const cfw_test_case cfw_test_status_cases[];
extern const cfw_test_case cfw_test_strview_cases[];
extern const cfw_test_case cfw_test_sync_cases[];
extern const cfw_test_case cfw_test_thread_cases[];
extern const cfw_test_case cfw_test_time_cases[];
extern const cfw_test_case cfw_test_tls_cases[];
extern const cfw_test_case cfw_test_trace_cases[];
extern const cfw_test_case cfw_test_tracer_cases[];
extern const cfw_test_case cfw_test_uri_cases[];
#ifndef CFW_BUILD_SHARED
extern const cfw_test_case cfw_test_vclock_cases[];
#endif
extern const cfw_test_case cfw_test_validate_cases[];
extern const cfw_test_case cfw_test_version_cases[];
extern const cfw_test_case cfw_test_ws_cases[];

typedef struct cfw_test_suite {
    const char *name;
    const cfw_test_case *cases;
} cfw_test_suite;

static const cfw_test_suite cfw_test_suites[] = {
    {"arena", cfw_test_arena_cases},
    {"buffer", cfw_test_buffer_cases},
    {"checked_arithmetic", cfw_test_checked_arithmetic_cases},
    {"codec", cfw_test_codec_cases},
    {"compress", cfw_test_compress_cases},
    {"config", cfw_test_config_cases},
    {"cookie", cfw_test_cookie_cases},
    {"crypto", cfw_test_crypto_cases},
    {"csrf", cfw_test_csrf_cases},
    {"dispatch", cfw_test_dispatch_cases},
    {"error_response", cfw_test_error_response_cases},
    {"fd", cfw_test_fd_cases},
    {"fdpass", cfw_test_fdpass_cases},
    {"fs", cfw_test_fs_cases},
    {"http", cfw_test_http_cases},
    {"http1", cfw_test_http1_cases},
    {"http1_conformance", cfw_test_http1_conformance_cases},
    {"http1_conn", cfw_test_http1_conn_cases},
    {"fuzz", cfw_test_http_fuzz_cases},
    {"http_oracle", cfw_test_http_oracle_cases},
    {"http2_frame", cfw_test_http2_frame_cases},
    {"hpack", cfw_test_hpack_cases},
    {"http2_app", cfw_test_http2_app_cases},
    {"http2_conn", cfw_test_http2_conn_cases},
    {"http2_client", cfw_test_http2_client_cases},
    {"http2_client_async", cfw_test_h2_client_async_cases},
    {"http_async", cfw_test_http_async_cases},
    {"http_proxy", cfw_test_http_proxy_cases},
    {"log", cfw_test_log_cases},
    {"metrics", cfw_test_metrics_cases},
    {"multipart", cfw_test_multipart_cases},
    {"net", cfw_test_net_cases},
    {"platform", cfw_test_platform_cases},
    {"pollset", cfw_test_pollset_cases},
    {"prop_codec", cfw_test_prop_codec_cases},
    {"prop_hpack", cfw_test_prop_hpack_cases},
    {"prop_httpfmt", cfw_test_prop_httpfmt_cases},
    {"prop_parse", cfw_test_prop_parse_cases},
    {"prop_route", cfw_test_prop_route_cases},
    {"prop_view", cfw_test_prop_view_cases},
    {"proxy", cfw_test_proxy_cases},
    {"query", cfw_test_query_cases},
    {"random", cfw_test_random_cases},
    {"ratelimit", cfw_test_ratelimit_cases},
    {"route", cfw_test_route_cases},
    {"security_headers", cfw_test_security_headers_cases},
    {"server", cfw_test_server_cases},
    {"session", cfw_test_session_cases},
    {"signed", cfw_test_signed_cases},
    {"span", cfw_test_span_cases},
    {"static", cfw_test_static_cases},
    {"status", cfw_test_status_cases},
    {"strview", cfw_test_strview_cases},
    {"sync", cfw_test_sync_cases},
    {"thread", cfw_test_thread_cases},
    {"time", cfw_test_time_cases},
    {"tls", cfw_test_tls_cases},
    {"trace", cfw_test_trace_cases},
    {"tracer", cfw_test_tracer_cases},
    {"uri", cfw_test_uri_cases},
#ifndef CFW_BUILD_SHARED
    {"vclock", cfw_test_vclock_cases},
#endif
    {"validate", cfw_test_validate_cases},
    {"version", cfw_test_version_cases},
    {"ws", cfw_test_ws_cases},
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

static void cfw_test_list(void)
{
    size_t suite_index;

    for (suite_index = 0; suite_index < sizeof(cfw_test_suites) /
                                        sizeof(cfw_test_suites[0]);
         suite_index++) {
        const cfw_test_suite *suite = &cfw_test_suites[suite_index];
        const cfw_test_case *test_case = suite->cases;

        while (test_case->name != NULL) {
            printf("%s/%s\n", suite->name, test_case->name);
            test_case++;
        }
    }
}

int main(int argc, char **argv)
{
    const char *filter = NULL;
    int list_only = 0;
    int executed = 0;
    int failed = 0;
    int argument_index;

    for (argument_index = 1; argument_index < argc; argument_index++) {
        if (strcmp(argv[argument_index], "--list") == 0) {
            list_only = 1;
        } else if (strcmp(argv[argument_index], "--filter") == 0 &&
                   argument_index + 1 < argc) {
            filter = argv[++argument_index];
        } else {
            fprintf(stderr, "unknown argument: %s\n", argv[argument_index]);
            fprintf(stderr, "usage: %s [--list] [--filter TEXT]\n", argv[0]);
            return 2;
        }
    }

    if (list_only) {
        cfw_test_list();
        return 0;
    }

    for (size_t suite_index = 0; suite_index < sizeof(cfw_test_suites) /
                                              sizeof(cfw_test_suites[0]);
         suite_index++) {
        const cfw_test_suite *suite = &cfw_test_suites[suite_index];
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
#ifndef CFW_BUILD_SHARED
                cfw_random_set_bytes_hook(NULL);
                cfw_time_set_now_hook(NULL);
#endif
            }
            test_case++;
        }
    }

    printf("summary: %d executed, %d failed\n", executed, failed);
    return failed == 0 && executed > 0 ? 0 : 1;
}
