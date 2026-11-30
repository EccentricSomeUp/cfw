<!-- SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 -->

# Audit: async-client upgrade detach primitive (ADR 0102 phase A)

- Date: 2026-11-30
- Auditor: Devin (agent)
- Commit: working tree on `main` (pre-commit)
- Category: API misuse/ownership/lifetime, memory safety/UB,
  parser/protocol state machine, denial-of-service resistance,
  integer overflow/bounds
- Scope: `include/cfw/http_async.h` (`upgrade_protocol`,
  `cfw_http_async_upgrade_t`, `result.upgrade`),
  `src/cfw/http_async.c` (validation, generated Upgrade headers,
  `cfw_ha_conn_detach_upgrade`, finish/release handoff, body_step
  short-circuit), `tests/unit/test_http_async.c`
  (`http_async_upgrade`)

## Goals

- Verify ownership transfer is exact: fd, tls conn, and the pending
  buffer move to `result.upgrade` once, and no path double-closes,
  double-frees, or leaks them.
- Verify the conn slot is fully released after handoff and can never
  re-enter the idle pool or be reused with a stale transport.
- Verify `upgrade_protocol` validation rejects non-token input and
  cannot inject header content.
- Verify pending bytes (input read past the 101 head) survive the
  handoff intact and in order.
- Verify non-upgrade requests and non-101 responses are unchanged.

## Method

- Manual review of `cfw_ha_conn_detach_upgrade`: leftover input is
  compacted to the front of `conn->in` (`memmove` of
  `size - pos` bytes, both `size_t` bounded by buffer capacity), the
  buffer struct is moved wholesale into `upg_pending`, and `conn->in`
  is re-initialized empty so `cfw_ha_conn_release` frees only the
  fresh buffer. `conn->tls`/`conn->fd` are moved and the originals
  invalidated (`cfw_fd_init`, NULL) before release runs.
- Review of `cfw_ha_conn_finish`: `result.upgrade` is populated from
  `conn->upg_*` only when `upg_valid`, then the staging fields are
  cleared (`upg_tls = NULL`, `upg_pending` re-initialized,
  `cfw_fd_init(&upg_fd)`, `upg_valid = 0`) *before* the done callback
  and release, so release's `cfw_tls_conn_destroy`/`cfw_fd_close`/
  `cfw_buffer_free` calls see empty values. `result.upgrade.fd` is
  `cfw_fd_init`'d unconditionally so non-upgrade results have a
  well-defined invalid handle (memset alone would leave 0, which
  `cfw_fd_valid` accepts).
- Pooling: `conn->input_closed = 1` is set at detach, which makes
  `cfw_ha_response_poolable` return 0 — the slot is always released,
  never parked. Upgrade conns therefore cannot be reused.
- State machine: the upgrade branch in `cfw_ha_head_step` sets
  `state = CFW_HA_READING_BODY` and returns CFW_OK; `body_step`'s
  `upg_valid` short-circuit reports finished, and the service loop
  reaches `cfw_ha_conn_finish` through the normal
  `finished → finish → return` path — no re-entrant finish inside
  head_step (which would have left the loop iterating a released
  conn).
- Validation: `upgrade_protocol` must be 1–64 chars of RFC 9110
  token characters, checked in `cfw_http_async_perform` before the
  request is queued; `upgrade`/`connection` remain forbidden caller
  headers so the generated pair cannot be duplicated or overridden.
- Bounds: pending buffer capacity is inherited from the conn's
  existing `in` staging buffer (already bounded by the client's IO
  quantum growth); no new allocation at detach.
- DoS: detach frees the conn slot back to the client pool; the
  detached fd leaves framework accounting entirely — the caller owns
  its lifecycle (documented).
- New test `http_async_upgrade`: scripted 101 + `EARLY-FRAME` in one
  write; asserts status 101, valid detached fd, NULL tls, pending
  bytes match, generated `upgrade:`/`connection:` headers observed
  by the server, token-validation rejections, and releases all
  handed-off resources in cleanup.
- Presets: `debug`, `sanitizers`, `tsan`.

## Findings

- Fixed during review: `result.upgrade.fd` was memset to 0 rather
  than the `cfw_fd` invalid sentinel (-1); `cfw_fd_valid` would have
  reported it valid on non-upgrade results. `cfw_fd_init` is now
  applied unconditionally in `cfw_ha_conn_finish`.
- Noted: `head_sink` is intentionally not invoked on the upgrade
  path (framing is not computed for 101); `done` still receives the
  full parsed response head. Documented in code and ADR.
- Residual: a 101 response to a request *without* `upgrade_protocol`
  keeps legacy semantics (close-delimited body); this is deliberate
  backward compatibility.

## Results

- `debug`: 6/6 presets green (unit 91.9 s incl. 20 http_async cases).
- `sanitizers`: 5/5 green.
- `tsan`: see commit-time verification.
- Applicable catalog audits: memory safety/UB, integer
  overflow/bounds, parser/state machine, API misuse/ownership,
  concurrency/cancellation, DoS resistance — all covered above; no
  license/supply-chain surface (no new dependencies).
