<!-- SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 -->

# Audit: keep-alive connection pooling for the async HTTP client (ADR 0095)

- Date: 2026-12-01
- Auditor: Devin (agent)
- Commit: working tree on `main` (pre-commit)
- Category: memory safety, API misuse/ownership/lifetime, concurrency,
  denial-of-service resistance, protocol state machine
- Scope: `include/cfw/http_async.h` (new options), `src/cfw/http_async.c`
  (idle pool, stale retry, expiry), `tests/unit/test_http_async.c`
  (keep-alive test server + pooling tests)

## Goals

- Verify pooled connections cannot leak request-scoped pointers
  (headers, body, host, remote) past the done callback.
- Verify the pool key (remote + host + tls_ctx) cannot alias across
  distinct upstreams or TLS contexts.
- Verify stale pooled connections are retried at most once and only
  when no response byte was seen.
- Verify idle expiry, slot accounting, and destroy paths stay bounded.

## Method

- Manual review of the idle transition, key snapshot ordering, ring
  eviction, and reconnect paths.
- New unit tests: connection reuse (1 conn / 2 requests),
  `Connection: close` response not pooled, stale pooled conn retried
  transparently, pool-key isolation by Host.
- debug, debug-tls, sanitizers, tsan preset runs.

## Findings

| ID | Severity | Location | Summary | Disposition |
|----|----------|----------|---------|-------------|
| A-001 | High | `src/cfw/http_async.c` `cfw_ha_conn_to_idle` | Pool key was snapshotted AFTER the done callback returned; request pointer fields are only valid until done fires — a use-after-free for callers that free request storage in the callback. Fixed by snapshotting before done (`cfw_ha_conn_snapshot_key`). | fixed |
| A-002 | High | `src/cfw/http_async.c` `cfw_http_async_step` | Deadline sweep finished ANY used conn with an expired deadline — including IDLE entries carrying the previous request's stale deadline, which would have re-invoked the old done callback. Fixed by excluding `CFW_HA_IDLE`; idle expiry is handled separately by `cfw_ha_expire_idle`. | fixed |
| A-003 | Medium | `src/cfw/http_async.c` `cfw_ha_conn_service` | An IDLE conn entering service would hit the stale-deadline check before the state switch; added an early `state == CFW_HA_IDLE` return as defense in depth (unreachable today — idle conns are unregistered). | fixed |
| A-004 | Low | `src/cfw/http_async.c` `cfw_ha_expire_pending`-style ring handling | `cfw_ha_pending_push_front` used when refill finds no slot; preserves FIFO without allocation. | accepted |
| A-005 | Info | `src/cfw/http_async.c` | Idle conns are not polled for readability; death is detected lazily at reuse via the single stale retry. A FIN arriving mid-request after reuse still surfaces as a normal IO error (response_seen gates the retry). | accepted |
| A-006 | Info | `src/cfw/http_async.c` | TLS session resumption across pool reconnects not implemented; pooled TLS conns reuse the live `cfw_tls_conn_t` so resumption is only relevant after a stale reconnect. Deferred. | deferred |
| A-007 | Info | `tests/unit/test_http_async.c` | Keep-alive test server spawns per-conn worker threads; counters are `cfw_atomic_int` to stay TSan-clean. | accepted |

## Verification

```text
cmake --preset debug && cmake --build --preset debug
ctest --preset debug --output-on-failure      # 6/6 passed
ctest --preset debug-tls --output-on-failure  # 6/6 passed
ctest --preset sanitizers --output-on-failure # 5/5 passed
ctest --preset tsan --output-on-failure       # 5/5 passed
cfw_unit_tests --filter http_async            # 11/11 passed
```

## Follow-up

- TLS session-ticket serialization for pooled reconnects (mirror the
  synchronous client's `tls_session` buffer) — own ADR if pursued.
- Pool metrics (idle count, reuse hits) could feed `cfw_metrics`.
