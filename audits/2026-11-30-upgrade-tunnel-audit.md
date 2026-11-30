<!-- SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 -->

# Audit: L7 upgrade/WebSocket tunnel (ADR 0102 phase B)

- Date: 2026-11-30
- Auditor: Devin (agent)
- Commit: working tree on `main` (pre-commit)
- Category: memory safety/UB, parser/protocol state machine,
  API misuse/ownership/lifetime, concurrency/cancellation,
  denial-of-service resistance, integer overflow/bounds
- Scope: `src/cfw/http_proxy.c` (upgrade detection, 101 head
  serialization, `cfw_hp_tunnel_begin`/`_service_tunnel`/
  `_close_up`/`_up_interest`, conn lifecycle, pollset wiring,
  step dispatch), `tests/unit/test_http_proxy.c`
  (`http_proxy_upgrade_tunnel` + echo upstream)

## Goals

- Verify the detached upstream transport is owned exactly once and
  released on every exit path (EOF, error, destroy, orphan).
- Verify staged bytes on both legs are bounded and cannot spin the
  event loop on level-triggered readiness.
- Verify parser leftovers and async-client pending bytes are
  delivered upstream exactly once, in order.
- Verify non-upgrade requests and non-101 responses are unchanged.
- Verify the second pollset registration is always paired with a
  removal.

## Method

- Manual review of ownership: `cfw_hp_tunnel_begin` copies
  `res->upgrade.fd`/`tls` into conn fields and appends
  `res->upgrade.pending` into `tun_up` before freeing the result
  buffer (const cast is safe — the result is callback-scoped and
  ownership already transferred). `cfw_hp_conn_release` removes the
  upstream registration, destroys `up_tls`, closes `up_fd`
  (invalid-safe), clears `tun_up`, and frees `upgrade_proto`;
  `cfw_hp_free_conns` and the create-fail path mirror the teardown
  with `cfw_fd_valid` guards for partially-initialized slots.
- Review of buffer discipline: `tun_up` and `resp` (doubling as the
  up->down queue) compact consumed prefixes before each append, so
  capacity tracks unread bytes; reads are gated on
  `out_buffer_size` of unread data per direction — TCP backpressure
  bounds the rest. Interest masks mirror the read preconditions so
  a full queue disarms IN and cannot busy-spin.
- Review of EOF propagation: downstream EOF sets `tun_up_eof`; once
  `tun_up` drains, `cfw_hp_tunnel_close_up` closes the upstream leg
  (FIN/close_notify) and marks `tun_dn_eof`; the conn closes when
  `resp` and the http1 out-queue are empty. Upstream EOF/error sets
  `tun_dn_eof` and drains staged bytes downstream before close.
  Errors close immediately.
- Review of ordering: async `pending` bytes (read past the 101 head
  upstream) are queued before `http.server.pending` leftovers
  (read past the request head downstream); the serialized 101 head
  occupies `resp` ahead of tunneled data via `resp_pos`/`tun_head_
  pending`, and the http1 out-queue preserves FIFO order.
- Review of detection: `cfw_hp_request_upgrade` requires both an
  `Upgrade` header with a valid 1–64-byte token value and a
  `Connection` header listing the `upgrade` token; malformed
  requests take the normal path with hop-by-hop stripping. The
  generated `Connection: Upgrade`/`Upgrade:` pair comes from the
  async client's `upgrade_protocol`, so caller headers cannot
  duplicate or override it.
- Review of the 101 head serializer: preserves `connection`/`upgrade`
  explicitly, drops body-framing headers, and still applies
  Connection-token stripping to other header names.
- New test `http_proxy_upgrade_tunnel`: scripted echo upstream
  (101 + byte echo) verifies the forwarded 101 keeps upgrade
  headers, the upstream saw generated `upgrade:`/`connection:`
  headers, and a downstream frame round-trips through the splice.
- Presets: `debug`, `sanitizers`, `tsan`.

## Findings

- Fixed during review: `cfw_hp_free_conns` now destroys `up_tls`
  for tunnel conns at proxy destroy (the pollset is already gone,
  so only the TLS session needed explicit teardown); and
  `cfw_hp_tunnel_begin` now frees `res->upgrade.pending`
  unconditionally — LeakSanitizer caught the 16 KiB capacity leak
  when the upstream sent no post-head bytes (`pend->size == 0`
  skipped the free).
- Noted: `tun_head_pending` is advisory only — the resp/resp_pos
  mechanics already guarantee head-before-data ordering; the flag
  documents the boundary and clears once the head fully flushes.
- Noted: a downstream half-close after `tun_up` drains closes the
  upstream leg entirely rather than propagating a write-side
  shutdown — upgraded protocols treat close as session end, and
  TLS offers no half-close anyway.
- Residual: `head_sink` is not invoked on the async upgrade path
  (documented in ADR 0102); the proxy serializes the 101 itself in
  `cfw_hp_on_done`.

## Results

- `debug`: 6/6 green.
- `sanitizers`: 5/5 green (leak found and fixed, re-verified).
- `tsan`: 5/5 green.
- Applicable catalog audits: memory safety/UB, integer
  overflow/bounds, parser/state machine, API misuse/ownership,
  concurrency/cancellation, DoS resistance — covered above; no
  license/supply-chain surface (no new dependencies).
