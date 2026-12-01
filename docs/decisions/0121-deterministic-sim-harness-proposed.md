<!-- SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 -->

# ADR 0121: Deterministic simulation harness — proposed

- Status: proposed — Phase A partially landed
- Date: 2026-12-01
- Update: 2026-12-01 — The harness now also drives
  `cfw_http2_conn` (suite `sim_h2`): scripted client preface,
  SETTINGS, and HPACK-encoded HEADERS frames, dribble-fed delivery,
  EOF/RST mid-stream, bounded-channel backpressure, and a seeded
  interleaving fuzz over two request corpora.
- Update: 2026-12-01 — VirtualNet channels and the seeded interleaving
  fuzz landed as `tests/sim/` (`cfw_sim_tests`, suite `sim_conn`)
  without kernel sockets carrying test traffic. VirtualClock was
  deferred: `cfw_http1_conn` never consults the clock, so Phase A is
  deterministic by construction; the clock seam becomes relevant in
  Phase B (`cfw_server_t` timeouts). The scheduler remains a Phase B
  concern — single-connection scenarios need none.

## Context

`docs/testing-roadmap.md` ("Simulation testing") and
`docs/long-term-vision.md` list a virtual-clock + virtual-network
harness as the biggest remaining testing investment: timeout races,
shutdown ordering, fd-leak paths, and cancellation logic are today
verified by real-socket tests that either sleep (slow, occasionally
flaky — see `scripts/cfw-flake-check.sh`) or inject faults at a single
seam (the `cfw_test_storm_*` transport in `test_http1_conn.c`).

The seams needed already exist:

- `cfw_time_set_now_hook` (`src/cfw/private/time_hook.h`) makes
  `cfw_time_now` deterministic in test builds.
- `cfw_http1_transport_t` (`include/cfw/http1_conn.h`) abstracts
  read/write/close for `cfw_http1_conn`, proven by the storm tests.
- `cfw_pollset_t` abstracts readiness notification across epoll,
  kqueue, WSAPoll, and io_uring.

What is missing is a *composition*: a scheduler that owns virtual
time, a virtual network that delivers bytes between endpoints with
scripted delay/loss/EOF/RST, and a seedable PRNG that picks among
ready events so one harness can enumerate interleavings rather than
sample them.

## Decision (proposed)

Add a test-only simulation harness under `tests/sim/` (unit-test
binary `cfw_sim_tests`, debug preset only — never shipped):

- **VirtualClock.** Monotonic + wall clocks driven by the sim epoch;
  `cfw_time_set_now_hook` installs it. Timers are scheduler events,
  not sleeps.
- **VirtualNet.** In-memory byte channels between endpoints. Each
  channel supports per-direction delay, capacity limits (backpressure
  → WOULDBLOCK), scripted EOF (FIN), and RST. A `cfw_http1_transport_t`
  (and later a `cfw_pollset`-backed fd shim) routes through it, so
  `cfw_http1_conn` and eventually `cfw_server_t` run unmodified.
- **Scheduler.** Priority queue of (deadline, sequence) events:
  timers, channel deliveries, endpoint wakeups. A splitmix64 PRNG
  seeded per run selects among simultaneously-ready events; the seed
  is printed on failure for replay, matching the property-test
  convention in `tests/unit/test_prop.h`.
- **Oracles.** Invariants asserted every step: fd-count returns to
  baseline, no event delivered after close, pending-output bounded by
  configured caps, and identical replay for identical seeds.

### Phasing

1. **Phase A — `cfw_http1_conn` over VirtualNet + VirtualClock.**
   Port the existing socketpair scenarios (request/response,
   keep-alive, `Connection: close`, partial bodies, EOF mid-body,
   pipelined requests, max_out backpressure) to the harness, then add
   seeded interleaving fuzz: random peer actions (send fragments,
   half-close, RST, delay) × random scheduler choices. This alone
   covers the "shutdown ordering" space the chaos suite samples
   stochastically.
2. **Phase B — `cfw_server_t`.** Requires a virtual pollset/fd shim so
   accept/read/write readiness is schedulable; the server's worker
   model then runs deterministically. This is the phase that makes
   "we tested ~10⁶ shutdown orderings" true.
3. **Phase C — property linkage.** Feed sim seeds into the nightly
   flake/mutation infrastructure; a failing seed becomes a replay
   fixture under `tests/fuzz/corpus/` or a fixed vector.

## Non-goals

- No kernel TCP fidelity: no congestion control, no real Nagle/delayed
  ACK, no IP fragmentation. The model is message-granularity — it
  tests *our* state machines, not the network stack.
- No replacement for real-socket tests: loopback integration remains
  the merge gate for actual syscall behavior.
- Not shipped in libcfw: the harness lives entirely under `tests/`
  and uses only public APIs plus the existing private test seams.

## Alternatives considered

- **More chaos fixtures.** Cheaper per-test but samples interleavings
  randomly; cannot enumerate or replay a specific ordering. Kept as
  complementary coverage (ADR 0106).
- **Record/replay of real traffic.** Captures real timing but inherits
  its nondeterminism; cannot explore orderings that never occurred.
- **Deterministic thread scheduler (e.g. Erlang-style)** for
  `cfw_server_t` workers. Rejected for Phase A: `cfw_http1_conn` is
  already single-threaded and transport-pluggable; thread
  determinism is a Phase B concern and may not need a custom
  scheduler if the virtual pollset serializes wakeups.

## Consequences

- New `tests/sim/` directory, `cfw_sim_tests` target wired into the
  debug preset and `ctest`, a sim-seed convention documented in
  `docs/process/testing.md`, and roadmap status updates.
- Phase A is expected to be self-contained (one new test binary, no
  src/cfw changes beyond possibly widening a private seam visibility
  for tests — the `time_hook` precedent applies).
- If Phase B proves the server cannot be driven deterministically
  without invasive changes, the harness still stands alone for
  conn-level coverage and this ADR is amended rather than the work
  discarded.
