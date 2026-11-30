# ADR 0107: File-descriptor passing transport (multi-worker groundwork)

- Status: accepted
- Date: 2026-11-30

## Context

Phase 13's last open item is multi-worker hardening: per-worker
arenas, connection migration between workers, and SCM_RIGHTS/PIDfd
listener handoff for zero-downtime reloads. `cfw_server_t` is
deliberately single-threaded ("one server per thread"), and
`reuse_port` already lets N independent servers share a port — but
there is no way to move a *live* descriptor (listener or
connection) between processes or threads. Every worker-coordination
scheme needs that primitive first.

POSIX provides it via `SCM_RIGHTS` ancillary data on
`sendmsg`/`recvmsg`. Windows has no equivalent; the API must degrade
to `CFW_ERROR_UNAVAILABLE` there rather than pretending.

## Decision

Add `include/cfw/fdpass.h` + `src/cfw/fdpass.c`:

```c
CFW_API cfw_status_t cfw_fd_pass_send(cfw_fd_t *sock,
                                      const cfw_fd_t *fd);
CFW_API cfw_status_t cfw_fd_pass_recv(cfw_fd_t *sock, cfw_fd_t *out);
```

- **fd-only messages.** Each pass carries exactly one descriptor
  framed with a single payload byte — Linux drops `SCM_RIGHTS`
  control messages on zero-length stream sends, so the byte is
  required for portability. Metadata (peer address, protocol
  hints) travels on the same socket via ordinary
  `cfw_net_send`/`cfw_net_recv`, which stream ordering keeps
  consistent with the fd messages.
- **Borrowed on send, owned on receive.** `send` duplicates the
  descriptor into the receiver's table — the sender keeps its
  `cfw_fd_t` and ownership is unchanged. `recv` produces a new
  owning `cfw_fd_t` (closed via `cfw_fd_close` like any other).
- **Honors socket blocking mode.** Nonblocking sockets yield
  `CFW_ERROR_WOULDBLOCK`; blocking sockets may block in the
  syscall, matching `cfw_net_*` conventions. Callers in event loops
  poll for readability/writability first.
- **New status `CFW_ERROR_PROTOCOL`** (appended to `cfw_status`,
  after `CFW_ERROR_NOT_FOUND`): returned by `recv` when a message
  arrives without an `SCM_RIGHTS` descriptor — the peer violated
  the fd-only contract. Reusable for future protocol checks.
- **Platform scope.** Implemented for `CFW_PLATFORM_POSIX`;
  `CFW_ERROR_UNAVAILABLE` on Windows. Intended transport is an
  `AF_UNIX` `socketpair`/`bind` pair, though any connected socket
  supporting `SCM_RIGHTS` works where the kernel allows it.
- **Descriptor hygiene.** Received fds get `FD_CLOEXEC`
  (`MSG_CMSG_CLOEXEC` where available, `fcntl` fallback) so they
  never leak across `exec`.

This is deliberately the *transport* layer only. It does not add
worker management, connection migration, or reload orchestration —
those build on this primitive in later ADRs.

## Consequences

- Zero-downtime reload becomes implementable: a supervisor can
  `fork`, pass the listen `cfw_fd_t` to the child over a Unix
  socketpair, and the child wraps it with existing `cfw_fd_*`
  helpers — no new server API required for the handoff itself.
- Connection migration (passing an idle `cfw_server_conn`'s
  descriptor) becomes possible for cleartext HTTP/1.1 keep-alive
  connections; in-flight request state still cannot migrate and
  remains drain-then-close.
- Per-worker arenas remain a separate refactor: `cfw_server_t`
  currently allocates conns with `malloc`, not an arena.
- Windows deployments keep the documented `reuse_port`
  alternative (multiple processes behind an external balancer).
