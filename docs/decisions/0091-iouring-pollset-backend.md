# ADR 0091: io_uring pollset backend (opt-in)

- Status: Accepted
- Date: 2026-12-01

## Context

Phase 13 calls for an `io_uring` pollset backend "behind the existing
platform seam, following the epoll/kqueue/WSAPoll precedent". The
`cfw_pollset_t` contract (ADR 0069) is level-triggered readiness over
`add`/`modify`/`remove`/`wait`; it exposes no opcode submission, so the
backend's job is readiness notification only — not the throughput wins
io_uring offers for read/write itself.

## Decision

Add a fifth backend, selected only when the build opts in:

- `option(CFW_ENABLE_IOURING ... OFF)` in the top-level CMakeLists.
  When enabled on Linux, a compile probe verifies `io_uring_setup`,
  ring `mmap`, and `io_uring_enter` are usable; success sets
  `CFW_HAVE_IOURING 1` in the generated platform header. Any other
  configuration leaves the macro 0 and the backend is not compiled.
- Backend selection order puts io_uring first among POSIX backends, so
  an opted-in build uses it instead of epoll. Platforms or kernels
  without the probe keep epoll/poll/kqueue/WSAPoll unchanged.
- No liburing dependency: the backend uses raw syscalls
  (`__NR_io_uring_setup`, ring `mmap`s, `__NR_io_uring_enter`) against
  `<linux/io_uring.h>`, keeping the "no third-party runtime
dependencies" rule.

### Mechanics

- One multishot `IORING_OP_POLL_ADD` (`IORING_POLL_ADD_MULTI`) per
  registered fd, armed with `POLLIN`/`POLLOUT` per the interest mask.
  Each completion carries the current readiness mask; the kernel
  re-arms automatically, which reproduces level-triggered semantics —
  a still-ready fd produces another completion on the next `wait`.
- `modify`/`remove` issue `IORING_OP_ASYNC_CANCEL` targeting the poll's
  `user_data`, then (for modify) arm a fresh poll.
- SQEs are prepared eagerly in add/modify/remove but submission is
  deferred: `wait()` flushes the SQ via `io_uring_enter`, then blocks
  in `IORING_ENTER_GETEVENTS | IORING_ENTER_EXT_ARG` with
  `io_uring_getevents_arg.ts` pointing at a relative
  `__kernel_timespec` computed from the caller's deadline (the
  syscall's 5th argument is a `sigset_t *`; timeouts must go through
  EXT_ARG). `-ETIME` is treated as a wakeup that re-checks the
  deadline, matching epoll's timeout granularity. If the SQ ring
  fills mid-operation the backend flushes early, bounding memory
  without changing semantics.
- Completions are reaped in `wait`; each `io_uring_enter` blocks for at
  least one completion up to the caller's deadline (converted to the
  relative `__kernel_timespec` the syscall expects).

### Stale-completion safety

A cancelled poll and its replacement can complete out of order, and a
removed fd's poll may still deliver completions after the slot is
reused. Pointer `user_data` would make those UAF-prone, so instead:

- Slots live in a fixed array allocated at create; the fd cap scales
  with the ring size the kernel grants (half the entries, capped at
  2048). `io_uring_setup` is attempted at 4096/2048/1024/512 entries
  because ring memory is charged against `RLIMIT_MEMLOCK` and large
  rings can fail with `ENOMEM` on constrained hosts; `add` fails
  `CFW_ERROR_NOMEM` beyond the granted cap.
- `user_data` packs `(generation << 32) | (slot_index + 1)`; the cancel
  request's own `user_data` flips the top bit so cancel results are
  distinguishable from poll completions.
- `remove`/`modify` bump the slot generation before recycling, so any
  completion carrying an older generation is dropped. No per-record
  heap allocation, no graveyard, no lifetime ambiguity.

### Error mapping

- `cqe->res < 0` on a poll completion maps to `CFW_POLL_ERR|CFW_POLL_HUP`
  (the fd is reported once; the caller's remove/close path handles it).
- `POLLERR`/`POLLHUP`/`POLLNVAL` map to the matching `CFW_POLL_*` bits;
  `POLLIN`/`POLLOUT` map to `CFW_POLL_IN`/`CFW_POLL_OUT`.
- `io_uring_setup`/`mmap`/`enter` failures surface as
  `CFW_ERROR_UNAVAILABLE`/`CFW_ERROR_IO` like the other backends.

## Consequences

- Opt-in only: default builds are byte-for-byte unchanged; CI presets
  do not enable it, so the backend is covered by a dedicated
  `CFW_POLLF_BACKEND=iouring` fixture test target on capable hosts.
- The fd cap is a documented limitation (up to 2048, fewer on
  constrained hosts); applications needing more must use epoll (the
  default) — `add` failure is explicit, never silent.
- Kernel requirement is io_uring with multishot poll (Linux 5.13+ for
  `IORING_POLL_ADD_MULTI`); the compile probe gates on the headers,
  and `wait` maps `EINVAL`-class setup failures to `UNAVAILABLE`.
- Readiness-only: no performance claim is made for the pollset itself;
  the value is a uniform backend for future opcode offload and for
  deployments standardizing on io_uring.
