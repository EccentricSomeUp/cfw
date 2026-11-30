# Audit: listener-fd adoption (ADR 0108)

- Date: 2026-11-30
- Auditor: Devin (agent)
- Commit: working tree on `main` (pre-commit)
- Category: API misuse and ownership/lifetime, concurrency,
  platform-specific behavior, denial-of-service
- Scope: `src/cfw/server.c` (`cfw_server_init_impl` refactor,
  `cfw_server_init_fd`), `include/cfw/server.h`,
  `tests/unit/test_server.c` (`server_init_fd`,
  `server_init_fd_handoff`)

## Goals

- Verify descriptor ownership transfer is exactly-once: the
  caller's wrapper is released, the server owns and closes the fd,
  and failure paths cannot double-close or leak.
- Verify the adopted listener is indistinguishable from a
  self-created one for accept/pollset/drain behavior.

## Method

- Ownership trace: `cfw_fd_release(adopted_listener)` moves the
  raw handle into `server->listener` before `set_nonblocking`; if
  that fails, the shared `fail:` path closes `server->listener`
  (now owning the fd) — the caller's wrapper was already invalidated
  by release, so exactly one close occurs. On success
  `cfw_server_free` closes it via the normal listener teardown.
- `cfw_server_init` is now a thin wrapper passing NULL — the
  existing bind/listen path is byte-for-byte the previous code,
  just re-indented inside the `else` branch; full unit suite
  (461 tests) confirms no regression.
- Adopt-mode ignores host/port/ipv6/backlog/reuse_port — documented
  in the header; `cfw_server_port` uses `cfw_net_local_addr`
  (getsockname) so adopted sockets report their real bound port.
- Test `server_init_fd_handoff` exercises the complete ADR 0107 +
  0108 chain: socketpair(AF_UNIX) → `cfw_fd_pass_send/recv` →
  `cfw_server_init_fd` → live request/response on the original
  port, then closes the parent's duplicate to prove independent
  ownership.

## Findings

- No defects found. One design note recorded: adopted fds that are
  not listening TCP sockets are not validated beyond
  `set_nonblocking` — pollset registration of a bad fd surfaces as
  an init/step error rather than silent acceptance; documented
  contract requires a listening TCP socket.

## Results

- `cmake --preset debug` + unit suite: 461 tests, 0 failures.
- `cmake --preset sanitizers` + `ctest -R cfw_unit`: clean under
  ASan/UBSan.
