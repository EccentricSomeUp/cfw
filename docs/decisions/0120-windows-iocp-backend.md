<!-- SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 -->

# ADR 0120: Windows IOCP pollset backend

- Status: accepted — implemented; verified by the `windows-iocp`
  CI leg (Phase 14 gate satisfied by real Windows execution on
  `windows-latest`, per the "Windows CI leg" option below)
- Date: 2026-11-30

## Context

Phase 2 shipped a socket/pollset abstraction with epoll (Linux),
kqueue (BSD/macOS), and WSAPoll (Windows, ADR 0072). Phase 13 added
`io_uring` on Linux (ADR 0091). Phase 14 lists an IOCP pollset
backend — the idiomatic Windows high-concurrency completion port —
as the remaining platform-parity item, alongside the Windows
listener-FD transfer path deferred from ADR 0086.

WSAPoll is correct and CI-verified on `windows-latest`, but it is a
polling API: one thread must wake and dispatch every event, which
caps per-worker throughput well below what IOCP's completion model
delivers on Windows servers.

## Decision

Add an IOCP pollset backend behind the existing platform seam,
following the epoll/kqueue/WSAPoll/io_uring precedent:

- `CFW_ENABLE_IOCP=ON` (CMake option) selects the backend on Windows
  builds via `CFW_HAVE_IOCP`; `CFW_POLLF_BACKEND=iocp` forces it in
  backend fixtures/tests. WSAPoll remains the default fallback and
  CI-verified path.
- Readiness is delivered by a single outstanding overlapped
  `IOCTL_AFD_POLL` request on `\Device\Afd` associated with a
  per-pollset completion port — the same private AFD mechanism
  WSAPoll wraps synchronously (the contract libuv/wepoll/libevent
  rely on), submitted through `NtDeviceIoControlFile` so
  `cfw_pollset_wait` blocks in `GetQueuedCompletionStatusEx`.
  Registration changes cancel the outstanding request and the next
  wait re-arms a fresh snapshot; ntdll entry points are resolved
  via `GetProcAddress` (no import library dependency), and
  `SIO_BASE_HANDLE`/`SIO_BSP_HANDLE_POLL` unwrap LSP sockets.
- Verified on real Windows: the `windows-iocp` CI job configures
  with `CFW_ENABLE_IOCP=ON`, making IOCP the default backend for
  the entire unit/integration/security suite, plus a dedicated
  `cfw_pollset_iocp` variant target. Caveat accepted: the matrix
  covers MSVC on `windows-latest` only; MinGW and down-level
  Windows versions are not separately exercised.

## Alternatives considered

- **Keep WSAPoll permanently.** Viable: correctness is proven and
  Windows deployments that need more scale can run multiple worker
  processes (the REUSEPORT-equivalent story does not exist on
  Windows, but multi-instance binding via SO_REUSEADDR patterns is
  an application concern). IOCP is a performance upgrade, not a
  correctness gap.
- **We Poll / libuv-style external backend.** Rejected: adds a
  third-party dependency for one platform.

## Consequences

- Implemented in `src/cfw/pollset.c` (single-file backend section,
  matching the other backends); `CFW_ENABLE_IOCP` CMake option,
  `CFW_HAVE_IOCP` platform macro, `cfw_pollset_iocp` test variant,
  and the `windows-iocp` CI leg. docs/platform-matrix.md updated.
- WSAPoll remains the default Windows backend; IOCP is opt-in until
  a benchmark comparison on identical hardware justifies flipping
  the default (a follow-up, not a blocker).
- The Windows listener-FD transfer path (deferred from ADR 0086) is a
  separate, smaller item that can proceed independently.
