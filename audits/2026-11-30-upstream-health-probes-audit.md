<!-- SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 -->

# Audit: active L7 upstream health probes (ADR 0101)

- Date: 2026-11-30
- Auditor: Devin (agent)
- Commit: working tree on `main` (pre-commit)
- Category: API misuse/ownership/lifetime, denial-of-service
  resistance, concurrency/cancellation, integer overflow/bounds
- Scope: `include/cfw/http_proxy.h` (`health_check_*` options,
  `cfw_http_proxy_upstream_count`/`_down`), `src/cfw/http_proxy.c`
  (probe scheduling, `cfw_hp_probe_done`, shared failure counters,
  create/destroy wiring), `tests/unit/test_http_proxy.c`

## Goals

- Verify probes cannot corrupt upstream health state: verdicts must
  feed the same ADR 0099 counters without double-counting or racing
  proxied requests.
- Verify probe scheduling is bounded: at most one in flight per
  upstream, deadlines paced from dispatch, `perform` failure retries
  without spinning.
- Verify the new option fields are validated/copied safely and the
  owned path string cannot leak or dangle.
- Verify probes do not perturb least-connections `active` counts or
  consume unbounded client resources.

## Method

- Manual review of `cfw_hp_probes_tick`: per-upstream `probe_inflight`
  + `probe_deadline` (paced by `cfw_timepoint_add(now, interval)` at
  dispatch); `perform` failure leaves the deadline expired so the
  next step retries — bounded work, no allocation.
- Review of `cfw_hp_probe_done`: recovers proxy via the upstream
  `owner` back-pointer (set at create, upstreams array is stable for
  the proxy lifetime), clears `probe_inflight` unconditionally, and
  maps verdicts onto `cfw_hp_upstream_note_success`/`_note_failure` —
  the same helpers `cfw_hp_on_done` now uses, so probe and request
  accounting cannot diverge.
- Review of lifetime: probe `user` points into `proxy->upstreams`,
  which outlives the async client (destroyed first, abandoning
  callbacks without invocation). `health_check_path` is an owned copy
  freed on both create-fail and destroy paths.
- Review of DoS surface: probes share the client's bounded
  connection/pending pools; `upstream_count <= 64` caps total probe
  concurrency; disabled by default.
- New test `http_proxy_health_probe`: dead upstream marked down by
  probes alone (threshold 1, 300 ms interval), query API states,
  and a proxied request landing on the surviving upstream.
- Presets: `debug`, `sanitizers`, `tsan`.

## Findings

| ID | Severity | Location | Summary | Disposition |
|----|----------|----------|---------|-------------|
| A-001 | low | src/cfw/http_proxy.c `cfw_hp_probe_done` | A 5xx probe response counts as unhealthy even though transport succeeded — deliberate (health endpoint semantics), documented in ADR 0101. | accepted |
| A-002 | low | src/cfw/http_proxy.c | Probe success clears `down_deadline` immediately rather than waiting out the cooldown — intentional for proactive recovery; a flapping upstream is tuned via `upstream_retry_cooldown`. | accepted |
| A-003 | info | include/cfw/http_proxy.h | New trailing option fields follow the established additive-options pattern; callers must memset the struct as documented. | accepted |
| A-004 | info | src/cfw/http_proxy.c | First probe is scheduled one interval after create; there is no jitter, so many proxies created simultaneously may synchronize probe bursts — harmless at this scale. | accepted |

## Verification

```text
cmake --preset debug && cmake --build --preset debug
ctest --preset debug --output-on-failure
cmake --preset sanitizers && ctest --preset sanitizers
cmake --preset tsan && ctest --preset tsan
```

## Follow-up

- WebSocket/Upgrade passthrough and the h2 client remain the large
  deferred proxy/protocol items.
