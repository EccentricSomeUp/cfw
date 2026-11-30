<!-- SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 -->

# ADR 0086: Graceful reload via SO_REUSEPORT orchestration

- Status: Accepted
- Date: 2026-11-30

## Context

Phase 12 lists "graceful reload: a documented drain + socket-handoff
pattern (the nginx-style `cfw_server_drain` + listener transfer across
worker processes) on top of ADR 0056's multi-instance model".

Two mechanisms could deliver zero-downtime reload:

1. **Listener handoff** — the classic nginx model: a new worker
   inherits the listening socket via `SCM_RIGHTS` (POSIX) or
   `WSADuplicateSocket` (Windows) over a Unix-domain/localhost control
   channel, then the old worker stops accepting and drains.
2. **SO_REUSEPORT orchestration** — ADR 0056 already lets multiple
   processes bind the same port; the kernel load-balances new
   connections across all bound sockets. A reload becomes: start the
   new binary's workers (they bind alongside the old), verify
   readiness, signal the old workers to stop, let them drain.

The primitives for option 2 already exist and are tested:
`cfw_server_stop` unregisters the listener and drains in-flight
connections until `drain_timeout`, `cfw_server_connection_count`
exposes drain progress, and `drain_timeout` bounds the drain. Option 1
requires a new platform abstraction (FD passing) that does not exist
today — `src/cfw` has no `sendmsg`/`SCM_RIGHTS`/`WSADuplicateSocket`
code — plus a control-channel protocol, certificate of listener
ownership, and per-platform edge cases. It is real work with real
risk, and it only matters on platforms lacking `SO_REUSEPORT`
(Windows; some BSDs).

## Decision

1. **v1 graceful reload is orchestration, not socket handoff.** On
   `SO_REUSEPORT` platforms the documented pattern is:
   - new workers `cfw_server_init` + `cfw_server_run` on the same
     port (the kernel shares new connections across old and new
     listeners);
   - once new workers pass their readiness checks, the orchestrator
     calls `cfw_server_stop` on each old worker;
   - old workers finish in-flight requests until `drain_timeout`
     (which must be nonzero for reload — zero skips the drain phase
     and `cfw_server_free` closes connections);
   - the orchestrator reaps old workers when
     `cfw_server_connection_count` reaches zero or the process exits.

   No new public API is required; `docs/operations.md` gains the
   runbook.

2. **Listener FD transfer is deferred**, not rejected. It remains the
   only zero-downtime path on platforms without `SO_REUSEPORT`
   (Windows) and the only way to hand a *specific* listener (rather
   than rely on kernel balancing) to a replacement. When implemented
   it belongs behind the platform seam (`src/cfw/private/`) with
   POSIX `SCM_RIGHTS` and Windows `WSADuplicateSocket` backends, and
   will get its own ADR.

3. **Health gating is the application's job**, consistent with the
   readiness guidance in `docs/operations.md`: the orchestrator must
   not stop old workers until new workers report ready, or the reload
   becomes a outage window.

## Consequences

- Zero-downtime reload is achievable today on Linux and the BSDs with
  `SO_REUSEPORT` using only existing, tested primitives plus
  documented orchestration.
- Windows deployments get stop-then-start reload (brief connection
  refusal is absorbed by client retry) until FD transfer lands.
- The kernel's connection distribution means old workers may accept a
  few new connections during the overlap window; those connections
  drain normally, so correctness is unaffected — only the *rate* of
  drain completion varies.
- `drain_timeout` becomes operationally significant: too small cuts
  long-lived connections (WebSocket upgrades, SSE); too large delays
  worker exit. The operations doc recommends sizing it to the
  longest acceptable request/stream lifetime.
