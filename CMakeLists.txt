# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

cmake_minimum_required(VERSION 3.25)

project(cfw
    VERSION 1.7.0
    DESCRIPTION "A security-focused, dependency-free C web framework"
    LANGUAGES C
)

include(CTest)
include(CMakePackageConfigHelpers)
include(GNUInstallDirs)
include(cmake/cfw_compile_options.cmake)
include(cmake/cfw_platform_detection.cmake)

# Stable ABI lineage, exposed via CFW_ABI_VERSION / cfw_get_abi_version().
# 1 denotes the ABI frozen at the 1.0.0 release; bump only when a
# breaking ABI change ships (always a MAJOR release). See
# docs/api-stability.md.
set(CFW_ABI_VERSION 1 CACHE STRING "Stable public ABI version")

option(CFW_BUILD_TESTING "Build the cfw test suite" ON)
option(CFW_BUILD_EXAMPLES "Build the cfw example programs" ON)
option(CFW_BUILD_SHARED "Build cfw as a shared library" OFF)
option(CFW_ENABLE_WERROR "Treat compiler warnings as errors" ON)
option(CFW_ENABLE_SANITIZERS "Enable address and undefined behavior sanitizers" OFF)
option(CFW_ENABLE_TSAN "Enable the ThreadSanitizer data-race detector" OFF)
option(CFW_ENABLE_HARDENING "Enable available platform hardening flags" ON)
option(CFW_ENABLE_TLS "Build the optional OpenSSL-backed TLS module (ADR 0057)" OFF)
option(CFW_ENABLE_ZLIB "Build the optional zlib-backed response compression module (ADR 0119)" OFF)
option(CFW_ENABLE_FUZZING "Build coverage-guided fuzz targets (ADR 0077)" OFF)
option(CFW_ENABLE_IOURING "Build the opt-in io_uring pollset backend (ADR 0091, Linux only)" OFF)
option(CFW_ENABLE_IOCP "Build the opt-in IOCP pollset backend (ADR 0120, Windows only)" OFF)

# Detection must run after the options above: the io_uring probe is
# gated on CFW_ENABLE_IOURING (ADR 0091).
cfw_detect_platform()

if(CFW_ENABLE_TSAN)
    if(CFW_ENABLE_SANITIZERS)
        message(FATAL_ERROR
            "CFW_ENABLE_TSAN cannot be combined with CFW_ENABLE_SANITIZERS; "
            "ThreadSanitizer and AddressSanitizer are mutually exclusive")
    endif()
    # GCC's ThreadSanitizer runtime is unreliable on modern Linux
    # (fails with "unexpected memory mapping"); Clang is required.
    if(NOT CMAKE_C_COMPILER_ID MATCHES "Clang")
        message(FATAL_ERROR
            "CFW_ENABLE_TSAN requires Clang; GCC's ThreadSanitizer "
            "runtime is not supported (${CMAKE_C_COMPILER_ID} detected)")
    endif()
endif()

if(CFW_ENABLE_FUZZING AND CMAKE_C_COMPILER_ID MATCHES "Clang")
    # tests/CMakeLists.txt instruments libcfw with ASan/UBSan coverage
    # for libFuzzer; every executable in this build must link the
    # sanitizer runtimes to satisfy those references.
    add_link_options(-fsanitize=address,undefined)
endif()

set(CFW_HAVE_TLS 0)
if(CFW_ENABLE_TLS)
    # OpenSSL 3 builds and runs on Windows; tls.c is platform-neutral
    # OpenSSL API code (ADR 0075). Schannel was rejected to avoid a
    # second TLS backend.
    find_package(OpenSSL 3 REQUIRED)
    set(CFW_HAVE_TLS 1)
endif()

set(CFW_HAVE_ZLIB 0)
if(CFW_ENABLE_ZLIB)
    # zlib is ubiquitous and permissive-licensed (ADR 0119); the
    # default build stays dependency-free.
    find_package(ZLIB REQUIRED)
    set(CFW_HAVE_ZLIB 1)
endif()

configure_file(
    cmake/cfw_config.h.in
    "${CMAKE_CURRENT_BINARY_DIR}/include/cfw/cfw_config.h"
    @ONLY
)

set(CFW_SOURCES
    src/cfw/arena.c
    src/cfw/buffer.c
    src/cfw/checked_arithmetic.c
    src/cfw/codec.c
    src/cfw/compress.c
    src/cfw/config.c
    src/cfw/cookie.c
    src/cfw/csrf.c
    src/cfw/crypto.c
    src/cfw/fd.c
    src/cfw/fdpass.c
    src/cfw/dispatch.c
    src/cfw/error_response.c
    src/cfw/fs.c
    src/cfw/http.c
    src/cfw/http1.c
    src/cfw/http1_conn.c
    src/cfw/http_async.c
    src/cfw/http_client.c
    src/cfw/http_proxy.c
    src/cfw/http2_app.c
    src/cfw/http2_client.c
    src/cfw/http2_client_async.c
    src/cfw/http2_conn.c
    src/cfw/http2_frame.c
    src/cfw/hpack.c
    src/cfw/log.c
    src/cfw/metrics.c
    src/cfw/multipart.c
    src/cfw/net.c
    src/cfw/platform.c
    src/cfw/pollset.c
    src/cfw/proxy.c
    src/cfw/query.c
    src/cfw/ratelimit.c
    src/cfw/random.c
    src/cfw/route.c
    src/cfw/security_headers.c
    src/cfw/server.c
    src/cfw/session.c
    src/cfw/signed.c
    src/cfw/span.c
    src/cfw/static.c
    src/cfw/status.c
    src/cfw/strview.c
    src/cfw/sync.c
    src/cfw/thread.c
    src/cfw/time.c
    src/cfw/tls.c
    src/cfw/trace.c
    src/cfw/tracer.c
    src/cfw/uri.c
    src/cfw/validate.c
    src/cfw/version.c
    src/cfw/ws.c
    src/cfw/ws_client.c
    src/cfw/private/ws_proto.c
)

if(CFW_BUILD_SHARED)
    add_library(cfw SHARED ${CFW_SOURCES})
    target_compile_definitions(cfw PRIVATE CFW_BUILDING_DLL)
    target_compile_definitions(cfw PUBLIC CFW_BUILD_SHARED)
else()
    add_library(cfw STATIC ${CFW_SOURCES})
endif()

set_target_properties(cfw PROPERTIES
    C_STANDARD 11
    C_STANDARD_REQUIRED YES
    C_EXTENSIONS NO
    VERSION ${PROJECT_VERSION}
    SOVERSION ${PROJECT_VERSION_MAJOR}
)

# Public headers use C11 features (e.g. atomics); consumers must compile
# as C11 or later. Exported so find_package(cfw) users inherit it.
target_compile_features(cfw PUBLIC c_std_11)

if(MSVC)
    # <stdatomic.h> in the public headers additionally requires MSVC's
    # experimental C11 atomics switch; export it so consumers inherit it.
    target_compile_options(cfw PUBLIC
        $<$<COMPILE_LANGUAGE:C>:/experimental:c11atomics>)
endif()

target_include_directories(cfw
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<BUILD_INTERFACE:${CMAKE_CURRENT_BINARY_DIR}/include>
        $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
)

cfw_apply_strict_flags(cfw)
cfw_apply_hardening_flags(cfw)
cfw_apply_sanitizer_flags(cfw)

if(WIN32)
    target_link_libraries(cfw PRIVATE bcrypt ws2_32)
else()
    find_package(Threads REQUIRED)
    target_link_libraries(cfw PUBLIC Threads::Threads)
endif()

if(CFW_HAVE_TLS)
    target_link_libraries(cfw PUBLIC OpenSSL::SSL OpenSSL::Crypto)
endif()

if(CFW_HAVE_ZLIB)
    target_link_libraries(cfw PUBLIC ZLIB::ZLIB)
endif()

if(CFW_BUILD_SHARED)
    set_target_properties(cfw PROPERTIES
        C_VISIBILITY_PRESET hidden
        VISIBILITY_INLINES_HIDDEN YES
    )
endif()

install(TARGETS cfw
    EXPORT cfwTargets
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)

install(DIRECTORY include/
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
    FILES_MATCHING
    PATTERN "*.h"
)

install(FILES "${CMAKE_CURRENT_BINARY_DIR}/include/cfw/cfw_config.h"
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/cfw
)

install(EXPORT cfwTargets
    FILE cfwTargets.cmake
    NAMESPACE cfw::
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/cfw
)

configure_package_config_file(
    cmake/cfw-config.cmake.in
    "${CMAKE_CURRENT_BINARY_DIR}/cfwConfig.cmake"
    INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/cfw
)

write_basic_package_version_file(
    "${CMAKE_CURRENT_BINARY_DIR}/cfwConfigVersion.cmake"
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMajorVersion
)

install(FILES
    "${CMAKE_CURRENT_BINARY_DIR}/cfwConfig.cmake"
    "${CMAKE_CURRENT_BINARY_DIR}/cfwConfigVersion.cmake"
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/cfw
)

if(CFW_BUILD_EXAMPLES)
    add_executable(cfw_example_minimal_server examples/minimal_server.c)
    target_link_libraries(cfw_example_minimal_server PRIVATE cfw)
    cfw_apply_strict_flags(cfw_example_minimal_server)
    cfw_apply_hardening_flags(cfw_example_minimal_server)
    cfw_apply_sanitizer_flags(cfw_example_minimal_server)

    add_executable(cfw_example_ws_echo examples/ws_echo.c)
    target_link_libraries(cfw_example_ws_echo PRIVATE cfw)
    cfw_apply_strict_flags(cfw_example_ws_echo)
    cfw_apply_hardening_flags(cfw_example_ws_echo)
    cfw_apply_sanitizer_flags(cfw_example_ws_echo)

    add_executable(cfw_example_ws_client examples/ws_client.c)
    target_link_libraries(cfw_example_ws_client PRIVATE cfw)
    cfw_apply_strict_flags(cfw_example_ws_client)
    cfw_apply_hardening_flags(cfw_example_ws_client)
    cfw_apply_sanitizer_flags(cfw_example_ws_client)

    add_executable(cfw_example_signed_cookie examples/signed_cookie.c)
    target_link_libraries(cfw_example_signed_cookie PRIVATE cfw)
    cfw_apply_strict_flags(cfw_example_signed_cookie)
    cfw_apply_hardening_flags(cfw_example_signed_cookie)
    cfw_apply_sanitizer_flags(cfw_example_signed_cookie)

    add_executable(cfw_example_threaded_server examples/threaded_server.c)
    target_link_libraries(cfw_example_threaded_server PRIVATE cfw)
    cfw_apply_strict_flags(cfw_example_threaded_server)
    cfw_apply_hardening_flags(cfw_example_threaded_server)
    cfw_apply_sanitizer_flags(cfw_example_threaded_server)

    add_executable(cfw_example_access_log examples/access_log.c)
    target_link_libraries(cfw_example_access_log PRIVATE cfw)
    cfw_apply_strict_flags(cfw_example_access_log)
    cfw_apply_hardening_flags(cfw_example_access_log)
    cfw_apply_sanitizer_flags(cfw_example_access_log)

    add_executable(cfw_example_tls_server examples/tls_server.c)
    target_link_libraries(cfw_example_tls_server PRIVATE cfw)
    cfw_apply_strict_flags(cfw_example_tls_server)
    cfw_apply_hardening_flags(cfw_example_tls_server)
    cfw_apply_sanitizer_flags(cfw_example_tls_server)

    add_executable(cfw_example_mtls_authz examples/mtls_authz.c)
    target_link_libraries(cfw_example_mtls_authz PRIVATE cfw)
    cfw_apply_strict_flags(cfw_example_mtls_authz)
    cfw_apply_hardening_flags(cfw_example_mtls_authz)
    cfw_apply_sanitizer_flags(cfw_example_mtls_authz)

    add_executable(cfw_example_static_files examples/static_files.c)
    target_link_libraries(cfw_example_static_files PRIVATE cfw)
    cfw_apply_strict_flags(cfw_example_static_files)
    cfw_apply_hardening_flags(cfw_example_static_files)
    cfw_apply_sanitizer_flags(cfw_example_static_files)

    add_executable(cfw_example_multipart_upload examples/multipart_upload.c)
    target_link_libraries(cfw_example_multipart_upload PRIVATE cfw)
    cfw_apply_strict_flags(cfw_example_multipart_upload)
    cfw_apply_hardening_flags(cfw_example_multipart_upload)
    cfw_apply_sanitizer_flags(cfw_example_multipart_upload)

    add_executable(cfw_example_http_client examples/http_client.c)
    target_link_libraries(cfw_example_http_client PRIVATE cfw)
    cfw_apply_strict_flags(cfw_example_http_client)
    cfw_apply_hardening_flags(cfw_example_http_client)
    cfw_apply_sanitizer_flags(cfw_example_http_client)

    add_executable(cfw_example_tcp_echo examples/tcp_echo.c)
    target_link_libraries(cfw_example_tcp_echo PRIVATE cfw)
    cfw_apply_strict_flags(cfw_example_tcp_echo)
    cfw_apply_hardening_flags(cfw_example_tcp_echo)
    cfw_apply_sanitizer_flags(cfw_example_tcp_echo)

    add_executable(cfw_example_http_proxy examples/http_proxy.c)
    target_link_libraries(cfw_example_http_proxy PRIVATE cfw)
    cfw_apply_strict_flags(cfw_example_http_proxy)
    cfw_apply_hardening_flags(cfw_example_http_proxy)
    cfw_apply_sanitizer_flags(cfw_example_http_proxy)

    add_executable(cfw_example_catch_all_server examples/catch_all_server.c)
    target_link_libraries(cfw_example_catch_all_server PRIVATE cfw)
    cfw_apply_strict_flags(cfw_example_catch_all_server)
    cfw_apply_hardening_flags(cfw_example_catch_all_server)
    cfw_apply_sanitizer_flags(cfw_example_catch_all_server)
endif()

if(CFW_BUILD_TESTING)
    add_subdirectory(tests)
endif()
