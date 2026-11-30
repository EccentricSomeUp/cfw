<!-- SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 -->

# ADR 0118: Per-worker arenas and connection migration — formal descope

- Status: accepted (descope)
- Date: 2026-11-30

## Context

Phase 13's multi-worker item asked for per-worker memory arenas and
connection migration between workers; the listener-FD handoff
prerequisite landed under ADRs 0107/0108. Phase 14 asks whether the
remaining two halves justify implementation.

## Decision

`cfw` will not implement per-worker arenas or live connection
migration. Both are descoped, for different reasons.

### Per-worker arenas — descoped

The premise was reducing allocator cost in the hot path. Inspection
and measurement show the premise does not hold:

- `cfw_server_t` is deliberately single-threaded ("one server per
  thread"); multi-instance deployments already isolate workers, and
  per-request allocations already come from the dispatch arena
  (`cfw_dispatch_init` takes a caller arena; route bindings, policies,
  and request-scoped allocations live there).
- Per-connection allocations are a fixed handful at accept time —
  the conn struct, header/param arrays, and optionally the h2 app —
  amortized over the connection's lifetime, not per request.
  `cfw_bench` measures ~28k req/s on a single keep-alive connection
  on commodity hardware; allocator cost is not the observed bottleneck.
- An arena cannot replace the growable `cfw_buffer_t` fields that
  dominate per-connection memory (pending input, output queue, body
  accumulation), so the change would add a second allocation regime
  for a marginal win.

If profiling on target hardware later shows accept-path allocator
cost mattering, the scoped fix is a per-connection arena for the
fixed-size allocations — tracked as a new ADR, not this one.

### Connection migration — descoped

Migrating a live connection between server instances would require
transferring the fd plus every piece of connection state (HTTP/1.x
reader, queued output, TLS session, HTTP/2 conn and streams, upgrade
tunnels, audit hooks). No deployment pattern in `docs/operations.md`
needs it:

- SO_REUSEPORT listener handoff (ADR 0107/0108) already gives
  zero-downtime reload: new workers bind, old workers drain.
- Load rebalancing across workers is the kernel's job at accept
  time; long-lived connections legitimately stay on their worker.
- The only theoretical consumer — draining a *single* overloaded
  worker without restart — is better served by connection limits and
  `max_connections` backpressure, which already exist.

## Consequences

- Phase 13/14 multi-worker item is fully resolved: FD handoff landed;
  arenas and migration are descoped by decision.
- The "secure core" story is unchanged; no API or ABI impact.
- Revisit triggers: a benchmark showing allocator cost on the accept
  path, or a demonstrated operational need for mid-connection worker
  migration. Either would start a fresh ADR.
