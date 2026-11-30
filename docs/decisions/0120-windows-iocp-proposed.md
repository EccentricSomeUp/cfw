<!-- SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 -->

# ADR 0120: Windows IOCP pollset backend — proposed

- Status: proposed (awaiting Windows verification access; Phase 14 gate)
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

## Decision (proposed)

Add an IOCP pollset backend behind the existing platform seam,
following the epoll/kqueue/WSAPoll/io_uring precedent:

- `CFW_POLLF_BACKEND=iocp` (name TBD at implementation) on Windows
  builds; WSAPoll remains the default fallback and CI-verified path.
- Completion-based read/write readiness replaces pollable readiness;
  the backend owns overlapped operation submission internally so the
  pollset API contract (`cfw_pollset_*`) does not change.
- Requires real Windows verification: the backend cannot be
  validated on Linux CI, and the repo's verification rules forbid
  shipping untested platform code. Implementation is gated on access
  to a Windows machine or a Windows CI leg that exercises it
  (the existing `windows` ctest job is the natural host).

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

- If accepted and implemented: new `platform/windows/iocp*` sources,
  `CFW_POLLF_BACKEND` selection, Windows ctest legs exercising the
  backend, docs/platform-matrix.md update, benchmark comparison
  against WSAPoll on identical hardware.
- The Windows listener-FD transfer path (deferred from ADR 0086) is a
  separate, smaller item that can proceed independently once Windows
  verification access exists.
- If Windows access never materializes, WSAPoll stands as the
  supported Windows backend and this ADR records why IOCP was not
  pursued — Phase 14 then closes by decision.
