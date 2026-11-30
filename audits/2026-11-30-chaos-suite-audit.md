# Audit: deterministic chaos/fault-injection suite (ADR 0106)

- Date: 2026-11-30
- Auditor: Devin (agent)
- Commit: working tree on `main` (pre-commit)
- Category: memory safety and undefined behavior, denial-of-service
  resistance, platform-specific behavior, API misuse/lifetime
- Scope: `tests/integration/test_chaos.c`,
  `tests/integration/main.c`, `tests/CMakeLists.txt`

## Goals

- Verify the new fault-injection scenarios cannot hang the suite,
  leak file descriptors, or produce false failures under
  sanitizer/TSan builds.
- Verify client-side socket handling (raw `setsockopt`/`shutdown`,
  nonblocking connect/send/recv retry loops) is bounds-safe and
  portable.

## Method

- Manual review of every buffer use: `big[9000]` head construction
  bounds-checked (`i + 4 <= sizeof(big)` before the `\r\n\r\n`
  memcpy — an early draft wrote one byte past the end);
  `response[8192]` reads are capped and NUL-terminated only after a
  positive length check.
- `cfw_chaos_recv` accumulates into `buffer + got` with
  `cap - got` remaining; `got >= cap` short-circuits before the
  next recv, so no overflow is possible.
- All `cfw_fd_t` wrappers are closed exactly once; `cfw_chaos_rst`
  closes via `cfw_fd_close` after the optional linger setsockopt on
  the raw handle (POSIX-only, guarded).
- Windows path uses `shutdown(SOCKET, SD_SEND)`; `SO_LINGER` abort
  is POSIX-only and compiled out on Windows.

## Findings

- **Fixed during development:** `cfw_chaos_recv` originally waited
  for the buffer to fill and returned -1 on timeout even after
  receiving a complete response — every scenario failed. Now
  returns once ~100 consecutive empty polls follow the first byte.
- **Fixed during development:** nonblocking `connect()` left the
  handshake in flight; sends raced it. Switched to the unit-test
  pattern (blocking connect, restore nonblocking) for determinism.
- **Fixed during development (slowloris):** a mid-dribble send
  fails with EPIPE once the server enforces `request_timeout` —
  treated as the desired cut-off signal rather than a test failure.
- **Resource oracles added:** `cfw_chaos_fd_count` reads
  `/proc/self/fd` (Linux-only, `#if CFW_PLATFORM_LINUX`);
  `cfw_chaos_peak_rss_kb` uses `getrusage(RUSAGE_SELF)`
  (POSIX-only). Both return -1 on failure and are asserted before
  use; the corresponding tests are compiled out on unsupported
  platforms via matching `#if` guards in the cases table.
- **fd_reclaim bounds:** baseline + 4 slack tolerates the listen
  socket and arena slack while catching any per-connection leak.
- **chunked_flood bound:** 64 MiB RSS growth allowance vs ~16 MiB of
  payload — catches unbounded buffering without allocator noise.
- **Oversized-head semantics verified:** the incremental head
  reader returns `CFW_ERROR_INVALID_ARGUMENT` at `max_head_size`
  with no terminator, so the server closes without a response —
  the test accepts orderly EOF or a 4xx/5xx, and asserts liveness.

## Results

- `cmake --preset debug` + `ctest --preset debug`: all 6 tests pass
  (27 integration cases including 7 new chaos scenarios).
- `cmake --preset sanitizers` + `ctest -R "cfw_unit|cfw_integration"`:
  clean under ASan/UBSan.
