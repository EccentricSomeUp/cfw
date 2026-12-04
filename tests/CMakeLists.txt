# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

# Shared POSIX test helpers use plain fopen/fwrite; the MSVC CRT's
# "safe" variants would fork every call site for no test value.
if(MSVC)
    add_compile_definitions(_CRT_SECURE_NO_WARNINGS)
endif()

# TLS test certificates (ADR 0057): generated into the build tree at
# configure time so no private key material is ever committed. Requires
# the openssl CLI that ships with OpenSSL 3.x installations.
set(CFW_TEST_TLS_DIR "")
if(CFW_HAVE_TLS)
    # FindOpenSSL does not always locate the openssl CLI; fall back to
    # PATH. Certificate generation happens at configure time into the
    # build tree.
    if(NOT OPENSSL_EXECUTABLE)
        find_program(OPENSSL_EXECUTABLE openssl)
    endif()
    if(NOT OPENSSL_EXECUTABLE)
        message(FATAL_ERROR
            "CFW_ENABLE_TLS requires the openssl CLI to generate test "
            "certificates; install the OpenSSL tools package.")
    endif()
    set(CFW_TEST_TLS_DIR "${CMAKE_CURRENT_BINARY_DIR}/tls-certs")
    file(MAKE_DIRECTORY "${CFW_TEST_TLS_DIR}")
    set(_cfw_tls_cert_cmds
        "req -x509 -newkey rsa:2048 -nodes -days 3650 -subj /CN=cfw-test-ca -keyout ${CFW_TEST_TLS_DIR}/ca.key -out ${CFW_TEST_TLS_DIR}/ca.crt"
        # The server cert carries subjectAltName=DNS:localhost (added
        # to the CSR, copied into the cert): OpenSSL 4.x no longer
        # falls back to CN for X509_check_host, and SAN is the correct
        # modern mechanism anyway.
        "req -newkey rsa:2048 -nodes -subj /CN=localhost -addext subjectAltName=DNS:localhost -keyout ${CFW_TEST_TLS_DIR}/server.key -out ${CFW_TEST_TLS_DIR}/server.csr"
        "x509 -req -in ${CFW_TEST_TLS_DIR}/server.csr -CA ${CFW_TEST_TLS_DIR}/ca.crt -CAkey ${CFW_TEST_TLS_DIR}/ca.key -CAcreateserial -days 3650 -copy_extensions copy -out ${CFW_TEST_TLS_DIR}/server.crt"
        "req -newkey rsa:2048 -nodes -subj /CN=cfw-test-client -keyout ${CFW_TEST_TLS_DIR}/client.key -out ${CFW_TEST_TLS_DIR}/client.csr"
        "x509 -req -in ${CFW_TEST_TLS_DIR}/client.csr -CA ${CFW_TEST_TLS_DIR}/ca.crt -CAkey ${CFW_TEST_TLS_DIR}/ca.key -CAcreateserial -days 3650 -out ${CFW_TEST_TLS_DIR}/client.crt"
        # Negative fixtures (testing roadmap: TLS battery): a
        # self-signed cert no configured CA signed, and a CA-signed
        # cert whose entire validity window is in the past. Like the
        # positive fixtures, all key material is generated here.
        "req -x509 -newkey rsa:2048 -nodes -days 3650 -subj /CN=selfsigned-untrusted -keyout ${CFW_TEST_TLS_DIR}/selfsigned.key -out ${CFW_TEST_TLS_DIR}/selfsigned.crt"
        "req -newkey rsa:2048 -nodes -subj /CN=expired.example -keyout ${CFW_TEST_TLS_DIR}/expired.key -out ${CFW_TEST_TLS_DIR}/expired.csr"
    )
    # openssl ca needs a minimal CA database to mint the expired
    # certificate with explicit -startdate/-enddate (req -x509 cannot
    # backdate). The config and index live in the build tree next to
    # the generated certs; absolute paths keep them independent of
    # the openssl process working directory.
    file(WRITE "${CFW_TEST_TLS_DIR}/ca.cnf"
        "[ ca ]\n"
        "default_ca = CA_default\n"
        "[ CA_default ]\n"
        "database = ${CFW_TEST_TLS_DIR}/index.txt\n"
        "serial = ${CFW_TEST_TLS_DIR}/serial\n"
        "new_certs_dir = ${CFW_TEST_TLS_DIR}\n"
        "certificate = ${CFW_TEST_TLS_DIR}/ca.crt\n"
        "private_key = ${CFW_TEST_TLS_DIR}/ca.key\n"
        "default_md = sha256\n"
        "default_days = 365\n"
        "policy = policy_any\n"
        "copy_extensions = copy\n"
        "unique_subject = no\n"
        "[ policy_any ]\n"
        "countryName = optional\n"
        "stateOrProvinceName = optional\n"
        "organizationName = optional\n"
        "organizationalUnitName = optional\n"
        "commonName = supplied\n"
        "emailAddress = optional\n")
    file(WRITE "${CFW_TEST_TLS_DIR}/index.txt" "")
    file(WRITE "${CFW_TEST_TLS_DIR}/serial" "1000\n")
    list(APPEND _cfw_tls_cert_cmds
        "ca -batch -config ${CFW_TEST_TLS_DIR}/ca.cnf -startdate 20200101000000Z -enddate 20200102000000Z -in ${CFW_TEST_TLS_DIR}/expired.csr -out ${CFW_TEST_TLS_DIR}/expired.crt")
    foreach(_cfw_tls_cert_cmd IN LISTS _cfw_tls_cert_cmds)
        separate_arguments(_cfw_tls_cert_args NATIVE_COMMAND
            "${_cfw_tls_cert_cmd}")
        execute_process(
            COMMAND "${OPENSSL_EXECUTABLE}" ${_cfw_tls_cert_args}
            RESULT_VARIABLE _cfw_tls_cert_result
            OUTPUT_QUIET ERROR_QUIET)
        if(NOT _cfw_tls_cert_result EQUAL 0)
            message(FATAL_ERROR
                "TLS test certificate generation failed: "
                "${OPENSSL_EXECUTABLE} ${_cfw_tls_cert_cmd}")
        endif()
    endforeach()
endif()

add_executable(cfw_unit_tests
    ../src/cfw/compress.c
    ../src/cfw/net.c
    ../src/cfw/pollset.c
    unit/test_arena.c
    unit/test_buffer.c
    unit/test_checked_arithmetic.c
    unit/test_codec.c
    unit/test_compress.c
    unit/test_config.c
    unit/test_cookie.c
    unit/test_csrf.c
    unit/test_crypto.c
    unit/test_dispatch.c
    unit/test_error_response.c
    unit/test_fd.c
    unit/test_fdpass.c
    unit/test_fs.c
    unit/test_http.c
    unit/test_http1.c
    unit/test_http1_conformance.c
    unit/test_http1_conn.c
    unit/test_http_fuzz.c
    unit/test_http_oracle.c
    unit/test_http2_frame.c
    unit/test_hpack.c
    unit/test_http2_app.c
    unit/test_http2_conn.c
    unit/test_http2_client.c
    unit/test_http2_client_async.c
    unit/test_http_async.c
    unit/test_http_proxy.c
    fuzz/fuzz_support.c
    unit/test_log.c
    unit/test_main.c
    unit/test_metrics.c
    unit/test_multipart.c
    unit/test_net.c
    unit/test_platform.c
    unit/test_pollset.c
    unit/test_prop_codec.c
    unit/test_prop_hpack.c
    unit/test_prop_httpfmt.c
    unit/test_prop_parse.c
    unit/test_prop_route.c
    unit/test_prop_view.c
    unit/test_proxy.c
    unit/test_query.c
    unit/test_ratelimit.c
    unit/test_random.c
    unit/test_route.c
    unit/test_security_headers.c
    unit/test_server.c
    unit/test_session.c
    unit/test_signed.c
    unit/test_span.c
    unit/test_static.c
    unit/test_status.c
    unit/test_strview.c
    unit/test_sync.c
    unit/test_thread.c
    unit/test_tls.c
    unit/test_trace.c
    unit/test_uri.c
    unit/test_validate.c
    unit/test_ws.c
    unit/test_time.c
    unit/test_tracer.c
    unit/test_version.c
)

target_include_directories(cfw_unit_tests PRIVATE
    unit
    fuzz
    ${CMAKE_CURRENT_BINARY_DIR}
    ${CMAKE_SOURCE_DIR}/src/cfw
)
target_link_libraries(cfw_unit_tests PRIVATE cfw)
target_compile_definitions(cfw_unit_tests PRIVATE
    CFW_FUZZ_CORPUS_DIR="${CMAKE_CURRENT_SOURCE_DIR}/fuzz/corpus"
)
# The virtual-clock suite uses the private cfw_time_set_now_hook seam,
# which is hidden in shared builds; run it only against static cfw.
# CFW_TEST_HAVE_TIME_HOOK lets other suites guard hook-dependent cases.
if(NOT CFW_BUILD_SHARED)
    target_sources(cfw_unit_tests PRIVATE unit/test_vclock.c)
    target_compile_definitions(cfw_unit_tests PRIVATE
        CFW_TEST_HAVE_TIME_HOOK=1)
endif()

# Generate the corpus replay file list at configure time so the test does
# not need a portable directory-iteration API (dirent is POSIX-only).
file(GLOB _cfw_corpus_files "${CMAKE_CURRENT_SOURCE_DIR}/fuzz/corpus/*")
list(SORT _cfw_corpus_files)
set(_cfw_corpus_header "/* Generated by CMake; do not edit. */\nstatic const char *const cfw_test_corpus_files[] = {\n")
foreach(_cfw_corpus_file IN LISTS _cfw_corpus_files)
    file(RELATIVE_PATH _cfw_corpus_rel
        "${CMAKE_CURRENT_SOURCE_DIR}/fuzz/corpus" "${_cfw_corpus_file}")
    string(REPLACE "\\" "/" _cfw_corpus_rel "${_cfw_corpus_rel}")
    string(APPEND _cfw_corpus_header
        "    \"${_cfw_corpus_rel}\",\n")
endforeach()
string(APPEND _cfw_corpus_header "};\n"
    "static const size_t cfw_test_corpus_file_count =\n"
    "    sizeof(cfw_test_corpus_files) / sizeof(cfw_test_corpus_files[0]);\n")
file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/cfw_test_corpus_files.h"
    "${_cfw_corpus_header}")
if(CFW_HAVE_TLS)
    target_compile_definitions(cfw_unit_tests PRIVATE
        CFW_TEST_TLS_DIR="${CFW_TEST_TLS_DIR}"
    )
endif()

cfw_apply_strict_flags(cfw_unit_tests)
cfw_apply_hardening_flags(cfw_unit_tests)
cfw_apply_sanitizer_flags(cfw_unit_tests)

add_test(NAME cfw_unit COMMAND cfw_unit_tests)

add_executable(cfw_integration_tests
    ../src/cfw/pollset.c
    integration/main.c
    integration/test_chaos.c
    integration/test_http_client.c
    integration/test_http_pipeline.c
    integration/test_ws_client.c
)

target_include_directories(cfw_integration_tests PRIVATE
    unit
    ${CMAKE_SOURCE_DIR}/src/cfw
)
target_link_libraries(cfw_integration_tests PRIVATE cfw)
if(CFW_HAVE_TLS)
    target_compile_definitions(cfw_integration_tests PRIVATE
        CFW_TEST_TLS_DIR="${CFW_TEST_TLS_DIR}"
    )
endif()

cfw_apply_strict_flags(cfw_integration_tests)
cfw_apply_hardening_flags(cfw_integration_tests)
cfw_apply_sanitizer_flags(cfw_integration_tests)

add_test(NAME cfw_integration COMMAND cfw_integration_tests)

add_executable(cfw_security_tests
    ../src/cfw/pollset.c
    security/main.c
    security/test_smuggling.c
)

target_include_directories(cfw_security_tests PRIVATE
    unit
    ${CMAKE_SOURCE_DIR}/src/cfw
)
target_link_libraries(cfw_security_tests PRIVATE cfw)

cfw_apply_strict_flags(cfw_security_tests)
cfw_apply_hardening_flags(cfw_security_tests)
cfw_apply_sanitizer_flags(cfw_security_tests)

add_test(NAME cfw_security COMMAND cfw_security_tests)

# Deterministic simulation suite (ADR 0121, Phase A): drives
# cfw_http1_conn_t over an in-memory virtual link — no kernel sockets
# carry test traffic, so runs are fully deterministic and replayable.
add_executable(cfw_sim_tests
    sim/main.c
    sim/test_sim_conn.c
    sim/test_sim_h2.c
)

target_include_directories(cfw_sim_tests PRIVATE
    unit
    ${CMAKE_SOURCE_DIR}/src/cfw
)
target_link_libraries(cfw_sim_tests PRIVATE cfw)

cfw_apply_strict_flags(cfw_sim_tests)
cfw_apply_hardening_flags(cfw_sim_tests)
cfw_apply_sanitizer_flags(cfw_sim_tests)

add_test(NAME cfw_sim COMMAND cfw_sim_tests)

# Differential HTTP/2 oracle probe (testing roadmap, Phase 15):
# reads a raw client->server byte stream on stdin, feeds it through
# the in-memory sim transport into cfw_http2_conn_t, and prints a
# canonical event trace for tests/differential/h2_diff.py to compare
# against python-h2. Test-only; never linked into libcfw.
add_executable(cfw_h2_probe
    differential/h2_probe.c
)

target_include_directories(cfw_h2_probe PRIVATE
    unit
    ${CMAKE_SOURCE_DIR}/src/cfw
)
target_link_libraries(cfw_h2_probe PRIVATE cfw)

cfw_apply_strict_flags(cfw_h2_probe)
cfw_apply_hardening_flags(cfw_h2_probe)
cfw_apply_sanitizer_flags(cfw_h2_probe)

# Poll-backend variant: compiles the pollset suite against the poll()
# fallback (CFW_POLLF_BACKEND=poll) so the non-epoll/kqueue path is
# verified on every POSIX CI host.
if(NOT WIN32)
    add_executable(cfw_pollset_poll_tests
        ../src/cfw/pollset.c
        unit/test_pollset.c
        unit/test_pollset_main.c
    )

    target_include_directories(cfw_pollset_poll_tests PRIVATE
        unit
        ${CMAKE_SOURCE_DIR}/src/cfw
    )
    target_link_libraries(cfw_pollset_poll_tests PRIVATE cfw)
    target_compile_definitions(cfw_pollset_poll_tests PRIVATE
        CFW_POLLF_BACKEND=poll
    )

    cfw_apply_strict_flags(cfw_pollset_poll_tests)
    cfw_apply_hardening_flags(cfw_pollset_poll_tests)
    cfw_apply_sanitizer_flags(cfw_pollset_poll_tests)

    add_test(NAME cfw_pollset_poll COMMAND cfw_pollset_poll_tests)
endif()

# io_uring backend variant (ADR 0091): only built when the opt-in
# CFW_ENABLE_IOURING probe succeeded, so the suite exercises the real
# backend on capable kernels without changing default builds.
if(CFW_HAVE_IOURING)
    add_executable(cfw_pollset_iouring_tests
        ../src/cfw/pollset.c
        unit/test_pollset.c
        unit/test_pollset_main.c
    )

    target_include_directories(cfw_pollset_iouring_tests PRIVATE
        unit
        ${CMAKE_SOURCE_DIR}/src/cfw
    )
    target_link_libraries(cfw_pollset_iouring_tests PRIVATE cfw)
    target_compile_definitions(cfw_pollset_iouring_tests PRIVATE
        CFW_POLLF_BACKEND=iouring
    )

    cfw_apply_strict_flags(cfw_pollset_iouring_tests)
    cfw_apply_hardening_flags(cfw_pollset_iouring_tests)
    cfw_apply_sanitizer_flags(cfw_pollset_iouring_tests)

    add_test(NAME cfw_pollset_iouring COMMAND cfw_pollset_iouring_tests)
endif()

# IOCP backend variant (ADR 0120): only built on Windows when the
# opt-in CFW_ENABLE_IOCP probe succeeded, so the suite exercises the
# real completion-port backend on the Windows CI leg.
if(CFW_HAVE_IOCP)
    add_executable(cfw_pollset_iocp_tests
        ../src/cfw/pollset.c
        unit/test_pollset.c
        unit/test_pollset_main.c
    )

    target_include_directories(cfw_pollset_iocp_tests PRIVATE
        unit
        ${CMAKE_SOURCE_DIR}/src/cfw
    )
    target_link_libraries(cfw_pollset_iocp_tests PRIVATE cfw)
    target_compile_definitions(cfw_pollset_iocp_tests PRIVATE
        CFW_POLLF_BACKEND=iocp
    )

    cfw_apply_strict_flags(cfw_pollset_iocp_tests)
    cfw_apply_hardening_flags(cfw_pollset_iocp_tests)
    cfw_apply_sanitizer_flags(cfw_pollset_iocp_tests)

    add_test(NAME cfw_pollset_iocp COMMAND cfw_pollset_iocp_tests)
endif()

# Backend compile fixtures: these object targets verify that each backend
# selection still compiles when forced, without requiring the host to provide
# every platform's runtime headers. kqueue uses a minimal stub header on
# hosts without <sys/event.h>; real kqueue coverage remains on macOS/BSD CI.
if(CFW_HAVE_EPOLL)
    add_library(cfw_pollset_epoll_compile OBJECT
        ../src/cfw/pollset.c
    )
    target_include_directories(cfw_pollset_epoll_compile PRIVATE
        ${CMAKE_SOURCE_DIR}/include
        ${CMAKE_BINARY_DIR}/include
    )
    target_compile_definitions(cfw_pollset_epoll_compile PRIVATE
        CFW_POLLF_BACKEND=epoll
    )
    cfw_apply_strict_flags(cfw_pollset_epoll_compile)
endif()

if(NOT WIN32)
    add_library(cfw_pollset_poll_compile OBJECT
        ../src/cfw/pollset.c
    )
    target_include_directories(cfw_pollset_poll_compile PRIVATE
        ${CMAKE_SOURCE_DIR}/include
        ${CMAKE_BINARY_DIR}/include
    )
    target_compile_definitions(cfw_pollset_poll_compile PRIVATE
        CFW_POLLF_BACKEND=poll
    )
    cfw_apply_strict_flags(cfw_pollset_poll_compile)
endif()

if(NOT WIN32 AND NOT CFW_HAVE_KQUEUE)
    add_library(cfw_pollset_kqueue_compile OBJECT
        ../src/cfw/pollset.c
    )
    target_include_directories(cfw_pollset_kqueue_compile PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/stubs
        ${CMAKE_SOURCE_DIR}/include
        ${CMAKE_BINARY_DIR}/include
    )
    target_compile_definitions(cfw_pollset_kqueue_compile PRIVATE
        CFW_POLLF_BACKEND=kqueue
    )
    cfw_apply_strict_flags(cfw_pollset_kqueue_compile)
endif()

add_library(cfw_pollset_none_compile OBJECT
    ../src/cfw/pollset.c
)
target_include_directories(cfw_pollset_none_compile PRIVATE
    ${CMAKE_SOURCE_DIR}/include
    ${CMAKE_BINARY_DIR}/include
)
target_compile_definitions(cfw_pollset_none_compile PRIVATE
    CFW_POLLF_BACKEND=none
)
cfw_apply_strict_flags(cfw_pollset_none_compile)

# Loopback server benchmark: manual measurement tool (not a ctest).
# POSIX only — it uses the private socket layer like the unit tests.
if(NOT WIN32)
    add_executable(cfw_bench
        ../src/cfw/pollset.c
        bench/bench_server.c
    )

    target_include_directories(cfw_bench PRIVATE
        unit
        ${CMAKE_SOURCE_DIR}/src/cfw
    )
    target_link_libraries(cfw_bench PRIVATE cfw)

    cfw_apply_strict_flags(cfw_bench)
    cfw_apply_hardening_flags(cfw_bench)
    cfw_apply_sanitizer_flags(cfw_bench)
endif()

# Windows runtime smoke test (ADR 0072/0074): the POSIX unit/integration
# suites cannot execute on Windows, so this target exercises the public
# socket/pollset/server surface over loopback using only portable API.
if(WIN32)
    add_executable(cfw_windows_smoke windows_smoke.c)
    target_include_directories(cfw_windows_smoke PRIVATE
        ${CMAKE_SOURCE_DIR}/src/cfw
    )
    target_link_libraries(cfw_windows_smoke PRIVATE cfw)
    if(CFW_HAVE_TLS)
        target_compile_definitions(cfw_windows_smoke PRIVATE
            CFW_TEST_TLS_DIR="${CFW_TEST_TLS_DIR}"
        )
    endif()
    cfw_apply_strict_flags(cfw_windows_smoke)
    cfw_apply_hardening_flags(cfw_windows_smoke)
    cfw_apply_sanitizer_flags(cfw_windows_smoke)
    add_test(NAME cfw_windows_smoke COMMAND cfw_windows_smoke)
endif()

# C++ consumer smoke test: all public headers must compile as C++ and the
# exported symbols must link. Only built when a C++ compiler is available.
include(CheckLanguage)
check_language(CXX)
if(CMAKE_CXX_COMPILER)
    enable_language(CXX)
    add_executable(cfw_cpp_consumer cpp_consumer/main.cpp)
    target_link_libraries(cfw_cpp_consumer PRIVATE cfw)
    cfw_apply_strict_flags(cfw_cpp_consumer)
    cfw_apply_hardening_flags(cfw_cpp_consumer)
    cfw_apply_sanitizer_flags(cfw_cpp_consumer)
    add_test(NAME cfw_cpp_consumer COMMAND cfw_cpp_consumer)
endif()

# Install/package smoke test: installs into a scratch prefix, then configures,
# builds, and runs a consumer project against the installed package files.
# Skipped under the sanitizers and tsan presets: the installed static
# library is sanitizer-instrumented, and a plain consumer cannot link it
# without propagating sanitizer runtimes, which is out of scope for a
# packaging test.
if(NOT CFW_ENABLE_SANITIZERS AND NOT CFW_ENABLE_TSAN)
    add_test(NAME cfw_install_smoke
        COMMAND ${CMAKE_COMMAND}
            -DCMAKE_COMMAND=${CMAKE_COMMAND}
            -DSOURCE_DIR=${CMAKE_SOURCE_DIR}
            -DBINARY_DIR=${CMAKE_BINARY_DIR}
            -DPREFIX=${CMAKE_BINARY_DIR}/install-smoke
            -DEXPECTED_CONFIG=$<CONFIG>
            -P ${CMAKE_CURRENT_SOURCE_DIR}/install_smoke.cmake
    )
endif()

# Coverage-guided fuzz targets (ADR 0077). Off by default: requires a
# fuzzing-capable toolchain for the interesting mode. With Clang the
# targets link libFuzzer (-fsanitize=fuzzer); other compilers build the
# standalone corpus driver (fuzz_driver.c) so the same LLVMFuzzerTestOneInput
# entry points still run under ASan/UBSan for corpus replay and manual
# fuzzing.
if(CFW_ENABLE_FUZZING)
    set(_cfw_fuzz_targets http uri query cookie multipart head_reader ws_proto crypto http1_conn http1_seq http2_seq ws_client ws_server http_client static compress)
    # Targets with grammar-fragment custom mutators (ADR 0104); crypto
    # keeps libFuzzer's built-in engine.
    set(_cfw_fuzz_mutate_targets http uri query cookie multipart head_reader
        ws_proto http1_conn http1_seq http2_seq ws_client ws_server http_client static)
    set(_cfw_fuzz_libfuzzer FALSE)
    if(CMAKE_C_COMPILER_ID MATCHES "Clang")
        set(_cfw_fuzz_libfuzzer TRUE)
        # Instrument the library itself so libFuzzer gets coverage
        # feedback and ASan/UBSan checks inside cfw code, not just the
        # harness TU.
        target_compile_options(cfw PRIVATE
            -fsanitize=fuzzer-no-link,address,undefined)
    endif()

    foreach(_cfw_fuzz_t IN LISTS _cfw_fuzz_targets)
        set(_cfw_fuzz_srcs fuzz/fuzz_${_cfw_fuzz_t}.c)
        if(_cfw_fuzz_t STREQUAL "http")
            list(APPEND _cfw_fuzz_srcs fuzz/fuzz_support.c)
        endif()
        if(_cfw_fuzz_t IN_LIST _cfw_fuzz_mutate_targets)
            list(APPEND _cfw_fuzz_srcs fuzz/fuzz_mutate.c)
        endif()
        if(_cfw_fuzz_t STREQUAL "ws_proto")
            list(APPEND _cfw_fuzz_srcs ../src/cfw/private/ws_proto.c)
        endif()
        set(_cfw_fuzz_def "")
        if(_cfw_fuzz_t STREQUAL "static")
            set(_cfw_fuzz_def
                "CFW_FUZZ_STATIC_ROOT=\"${CMAKE_CURRENT_SOURCE_DIR}/fuzz/corpus\"")
        endif()
        if(NOT _cfw_fuzz_libfuzzer)
            list(APPEND _cfw_fuzz_srcs fuzz/fuzz_driver.c)
        endif()

        add_executable(cfw_fuzz_${_cfw_fuzz_t} ${_cfw_fuzz_srcs})
        target_include_directories(cfw_fuzz_${_cfw_fuzz_t} PRIVATE
            fuzz
            unit
            ${CMAKE_SOURCE_DIR}/src/cfw
        )
        target_link_libraries(cfw_fuzz_${_cfw_fuzz_t} PRIVATE cfw)
        if(_cfw_fuzz_def)
            target_compile_definitions(cfw_fuzz_${_cfw_fuzz_t} PRIVATE
                ${_cfw_fuzz_def})
        endif()

        if(_cfw_fuzz_libfuzzer)
            target_compile_options(cfw_fuzz_${_cfw_fuzz_t} PRIVATE
                -fsanitize=fuzzer-no-link,address,undefined)
            target_link_options(cfw_fuzz_${_cfw_fuzz_t} PRIVATE
                -fsanitize=fuzzer,address,undefined)
        elseif(MSVC)
            target_compile_options(cfw_fuzz_${_cfw_fuzz_t} PRIVATE
                /fsanitize=address)
        elseif(MINGW)
            # MinGW GCC has no ASan/UBSan runtime libraries; the
            # standalone driver still replays the corpus unsanitized.
        else()
            target_compile_options(cfw_fuzz_${_cfw_fuzz_t} PRIVATE
                -fsanitize=address,undefined)
            target_link_options(cfw_fuzz_${_cfw_fuzz_t} PRIVATE
                -fsanitize=address,undefined)
        endif()
    endforeach()
endif()

# Bound every registered test so a hung fixture fails the job instead of
# blocking the runner indefinitely (observed on Windows CI).
get_property(_cfw_all_tests DIRECTORY PROPERTY TESTS)
foreach(_cfw_t IN LISTS _cfw_all_tests)
    set_tests_properties(${_cfw_t} PROPERTIES TIMEOUT 900)
endforeach()
