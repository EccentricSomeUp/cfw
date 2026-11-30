# ADR 0108: Listener-fd adoption for zero-downtime reload

- Status: accepted
- Date: 2026-11-30

## Context

ADR 0107 landed the SCM_RIGHTS transport (`cfw/fdpass.h`) that lets
one process hand a descriptor to another. The concrete consumer is
the roadmap's "SCM_RIGHTS/PIDfd listener handoff for zero-downtime
reloads": a new worker must serve the *same* listening socket the
old worker drains, without re-binding — essential on platforms
without `SO_REUSEPORT` (Windows) and for single-socket handoff even
where it exists.

`cfw_server_init` always creates, binds, and listens its own socket
from `options.host`/`port`, so there was no way to serve an
externally supplied listener.

## Decision

Add `cfw_server_init_fd(cfw_server_t *server,
const cfw_server_options_t *options, cfw_fd_t *listener)`:

- Adopts an already-bound, already-listening TCP socket. On
  success the server owns the descriptor (the caller's `cfw_fd_t`
  is released/invalidated and closed by `cfw_server_free`).
- The server sets the descriptor nonblocking and registers it with
  the pollset exactly like a self-created listener; accept,
  protocol sniffing (TLS detect, h2c preface), HTTP/2, upgrade
  hooks, and drain semantics are unchanged.
- `options.host`, `port`, `ipv6`, `backlog`, and `reuse_port` are
  ignored in adopt mode — the socket already embodies them.
  `cfw_server_port` reports the bound port via `getsockname`, so
  ephemeral ports (port 0 at bind time) report correctly.
- Implemented by refactoring `cfw_server_init` into a shared
  `cfw_server_init_impl(server, options, adopted_listener)`; the
  public `cfw_server_init` passes NULL. No behavior change for
  existing callers.

The reload orchestration itself (fork/exec, drain ordering, health
checks) remains an application concern; `docs/operations.md`
documents the pattern. Connection migration between workers is
still future work — only the listener handoff is enabled here.

## Consequences

- Zero-downtime reload is now implementable on every platform:
  parent passes its listener over `cfw_fd_pass_*`, child calls
  `cfw_server_init_fd`, old worker drains via existing
  `cfw_server_stop`/`drain_timeout`.
- A passed *connection* descriptor still cannot be adopted —
  `cfw_server_conn_t` state is private and mid-request migration
  is out of scope; idle-connection migration would need a separate
  ADR.
- Windows gains a reload path it previously lacked entirely
  (no `SO_REUSEPORT`), though `cfw_fd_pass_*` is POSIX-only —
  Windows deployments can still pass the listener through other
  means (inheritance, WSADuplicateSocket is out of scope).
