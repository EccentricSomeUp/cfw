<!-- SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 -->

# Testing roadmap

This document records aspirational directions for the test suite beyond the
current taxonomy in `docs/process/testing.md`. Nothing here is a commitment:
every item is a candidate that requires its own planning, audit, and ADR where
it changes build or CI policy. The purpose is to keep the ambition explicit —
the suite exists to make `cfw`'s security claims falsifiable, not merely
asserted.

Status anchors: the suite today has a custom C harness, unit/integration/
security binaries, ASan+UBSan and TSan presets, libFuzzer targets with a
replay corpus, backend compile fixtures, a FreeBSD QEMU CI job, Windows ctest,
install-smoke, and C++-consumer tests. Items below extend that foundation.

## Near-term — deepen what exists

### Fuzzing maturity

- **Dedicated CI job.** Move fuzzing from opt-in preset to a CI job that runs
  libFuzzer with a time budget on Clang, auto-merges new corpus entries back
  into `tests/fuzz/corpus/` with provenance notes, and reports coverage.
  Add a nightly long-run job on self-hosted or OSS-Fuzz-style infrastructure.
- **Dictionaries and structured mutators.** Raw byte mutation wastes budget
  re-discovering `\r\n`, chunked framing, and WebSocket opcodes. ~~Provide
  libFuzzer dictionaries per target~~ **Done:** `tests/fuzz/dicts/` ships
  per-family dictionaries (http, ws, uri, multipart, static) and
  `tests/fuzz/run.sh` and the `fuzz` CI matrix job wire them into
  `-dict=` runs under libFuzzer, with standalone-driver corpus replay
  on non-Clang toolchains.
  ~~Remaining: custom mutators that splice valid grammar fragments —
  valid prefixes with mutated tails reach deeper parser states faster.~~
  **Done (ADR 0104):** `tests/fuzz/fuzz_mutate.c` ships
  `LLVMFuzzerCustomMutator`/`CustomCrossOver` for every parser target
  (all but `crypto`), splicing per-family grammar fragments with
  parent slices and havoc ops under a deterministic per-seed PRNG.
- **Per-target coverage reporting.** *Landed:* `scripts/cfw-fuzz-coverage.sh`
  replays the corpus through every libFuzzer target with
  `-runs=0 -print_coverage=1` and reports per-target src/cfw
  function/edge coverage (`VERBOSE=1` lists uncovered functions);
  wired as the `fuzz-coverage` CI job with a text artifact. Remaining:
  triage the uncovered lists into targeted seeds.
- **Differential fuzzing — highest-value upgrade.** *Wire-level oracle
  landed:* `tests/differential/http1_diff.py` replays `tests/fuzz/corpus`
  byte streams against `cfw_example_catch_all_server` (200 for every
  parseable request) and a stdlib Python `http.server` reference,
  failing `--enforce` on accept/reject divergences not in
  `known-divergences.txt`; wired as the `diff-oracle` CI job. It caught
  cfw accepting non-1.x request versions (fixed). Known limit: Python
  never reads request bodies and ignores chunked TE, so body-level
  divergence needs an h11/llhttp reference — that in-process variant
  still requires a dependency ADR.
- **In-process smuggling oracle.** *Landed:* `tests/unit/test_http_oracle.c`
  pairs `cfw_http1_server` with an independent strict RFC 9112 reference
  parser over 4,000 seeded adversarial streams and fixed vectors,
  comparing accepted message boundaries, decoded bodies, and terminal
  keep-alive state under randomized incremental feeds. It caught a real
  chunked-decoder state bug where a pipelined request after a completed
  body was rejected (fixed in `src/cfw/http1.c`). This is the parser-level
  "two interpretations disagree ⇒ bug" oracle; h11/llhttp remains an
  optional stronger external reference if a future ADR approves the
  dependency.
- **Fuzz the transport seam.** TLS-adjacent state, ALPN negotiation results,
  SNI handling — currently TLS paths go through real OpenSSL, which caps
  fuzz throughput. Consider a deterministic fake-TLS transport backend for
  fuzzing the state machine above the crypto layer.
- **Fuzz-target coverage matrix and corpus tooling.** Assert every parser
  module (`uri`, `query`, `cookie`, `multipart`, `hpack`, `ws`,
  `proxy-protocol`, `config`) has at least one fuzz target and fail CI on
  gaps; minimize the corpus while preserving coverage; dedup and triage
  crash artifacts into the evidence manifest. Tooling-side details live in
  `docs/tools-roadmap.md` item 34.
- **Grammar-aware seed generation.** Custom mutators landed (ADR 0104)
  splice grammar fragments during mutation; the remaining piece is
  generating valid-ish protocol messages (HTTP requests, WS frames,
  multipart bodies, PROXY headers) as *seed corpora* — coverage-guided
  fuzzing alone struggles with checksums and magic bytes.

### Deterministic fault injection

- **Chaos integration suite.** *Landed (ADR 0106):* RST mid-request,
  dribble head, half-close, pipelined-then-abort, oversized heads,
  garbage bytes, connection-ceiling, dribble body, slowloris, and
  RST-during-response scenarios in `tests/integration/test_chaos.c`,
  each with a liveness probe. TLS-leg variants landed as `chaos_tls_*`
  cases: cleartext and binary garbage against a TLS listener, RST
  mid-handshake/mid-request/during-response, and orderly
  `close_notify` — they caught and now guard a real `SIGPIPE` crash
  in `cfw_tls` record I/O. Remaining: kernel-level packet drop/reorder
  (needs netem or a fault-injecting transport; the sim harness's
  byte channels cannot express it since TCP is a stream). EAGAIN
  storms landed at the transport seam: `http1_conn_wouldblock_storm`
  injects scripted WOULDBLOCK reads/writes through
  `cfw_http1_transport_t` and also verifies the `close` hook fires
  exactly once; kernel-level EAGAIN timing remains uncovered.
- **Resource-ceiling assertions as tests.** *Landed (ADR 0106):*
  `chaos_fd_reclaim` asserts the fd count returns to baseline after
  an RST storm at `max_connections`; `chaos_chunked_flood` asserts
  peak-RSS growth stays bounded under a ~16 MB chunked flood. Both
  are platform-guarded (Linux `/proc`, POSIX `getrusage`). Documented-
  bound regression tests for the head/body/pending caps landed as
  `http1_limit_boundaries` (exact-limit accept, cap+1 reject for
  Content-Length, chunked, and pending-buffer paths).
- **TLS battery.** *Partially landed:* in-process coverage already
  exercises ALPN negotiation/no-match/server-only, session resumption,
  client-cert requirements, and verify_peer paths; the external
  `openssl s_client` leg landed as `scripts/cfw-tls-interop.sh` (TLS
  1.2/1.3 GET, ALPN select + no-match fallback, TLS 1.2 resumption,
  CA + hostname verify positive/negative) wired as the `tls-interop`
  CI job. It caught and now guards the close_notify teardown fix.
  Remaining: kTLS engagement legs (kernel-dependent), `testssl.sh`
  deep scans, certificate-rotation-mid-connection scenarios, and
  weak-cipher fixtures (cfw_tls exposes no cipher-suite knob to
  restrict). On-the-fly negative fixtures landed: CMake mints a
  self-signed cert and a CA-signed cert expired since 2020
  (`openssl ca -startdate/-enddate`) into the build tree, and
  `tls_client_rejects_selfsigned`/`tls_client_rejects_expired` assert
  verification failure; wrong-SAN is covered by the
  `tls_server_name_*` cases.

### Test-strength measurement

- **Mutation testing.** *Tooling and scheduled sampling landed:*
  `tools/mutation/cfw_mutate.py` flips comparison/logical operators in
  `src/cfw/*.c`, rebuilds incrementally, and reports per-file kill rates
  against the unit suite — a stdlib-only stand-in for Mull/mutagen.
  The `mutation` CI job runs a bounded nightly/manual sample across the
  parser/dispatch core and uploads `mutation.json`. Manual batches have
  now triaged the parser/security tier (codec, strview, signed, validate,
  csrf, session, security_headers, ws, hpack, http2_frame, multipart,
  uri, cookie, query, route, static, buffer, arena, checked_arithmetic,
  time, fs, random, ratelimit, error_response, status) and the
  async/proxy/client tier (http_async, http_proxy, proxy, ws_client,
  http_client, http2_client, http2_client_async, http2_conn), with kill
  tests added for every real gap found. `FILE_ORACLES` routes files
  whose tests live outside the unit binary (e.g. `ws_client.c` →
  `cfw_integration_tests`) to the correct oracle, and `&&`/`||`
  mutants are auto-parenthesized so `-Werror=parentheses` no longer
  hides them as "invalid". The server/net/pollset/sync/thread/span/
  trace/tracer tier, `tls.c`/`http2_app.c`, and the utility tier
  (config, crypto, fd, fdpass, log, metrics, platform) have also been
  sampled and triaged; every src/cfw file now has either a sampled
  kill-rate or a documented reason it was excluded (`version.c` has
  no mutable operators). A 30-mutant-per-file deep pass over the
  HTTP/1.x parser/dispatch core (http1, dispatch, http, http1_conn)
  reached 91/117 detected; survivors were killed with boundary and
  argument-validation tests or classified equivalent (OOM paths,
  platform `#if` branches, OOB-read-only sites, unreachable bounds)
  and hard (WOULDBLOCK-direction transport races needing
  fault-injection fixtures). `FILE_FILTERS` now also maps the
  generative property suites (`prop_codec`, `prop_hpack`,
  `prop_parse`, `prop_view`, `prop_route`) as oracles. Remaining:
  longer trend runs and the small set of classified hard survivors
  (fault-injection fixtures).
- **Static memory-safety analysis.** `tools/analyzer/cfw_analyze` is a
  stdlib-only intraprocedural C analyzer (seven memory-safety rules,
  ~1027 functions scanned) that is not yet a CI gate; its triage,
  baseline-ratchet, CI-wiring, and longer-term roadmap live in
  `docs/tools-roadmap.md`.
- **Branch coverage gates.** *Landed:* the `coverage`
  configure preset (Clang `-fprofile-instr-generate`),
  `scripts/cfw-coverage.sh`, and the `coverage` CI job produce a
  per-file line/region/branch report plus a `coverage.json` artifact.
  The job also enforces total-coverage ratchet floors
  (`CFW_COV_MIN_REGION/LINE/BRANCH/FUNCTION`, ~3 points under the
  reviewed baseline) — coverage can only go up — plus per-file
  branch floors for the weakest modules via `CFW_COV_MIN_FILE`
  (`file.c:metric:floor` entries). Remaining: raise the per-file
  floors as module coverage improves (e.g. `http1_conn.c` at ~58%
  branch) once those modules get dedicated tests.
- **Audit-catalog coverage matrix.** *Landed:* `tests/audit-map.txt`
  maps every `docs/security/audit-catalog.md` section to concrete
  test-case names, files, presets, and CI jobs;
  `scripts/cfw-audit-check.sh` fails when an audit has zero links or a
  link stops resolving, wired as the `audit-map` CI job. The prose
  rationale stays in `docs/security/audit-test-matrix.md`.
- **Diff-coverage gate.** Global line/branch floors are landed; the
  stronger standard-practice gate is "new/changed lines must be covered"
  on PRs, computed from the existing coverage data.
- **Test-quality lint.** Flag tests with zero assertions, unjustified
  `skip`/`xfail`, tests that cannot fail (assertions on constants), and
  duplicate test bodies. Cheap stdlib check over `tests/`.
- **Golden-master tooling.** An `--update-golden` workflow for serialized
  outputs — hpack encodings, error responses, log formats, JSON — where
  output stability is a contract (`error_response.c`, `codec.c`).
- **Docs-as-tests.** Extract shell commands from `docs/` and
  `CONTRIBUTING.md` and verify they run (or at least parse), catching
  doc rot mechanically.

### Portability hardening

- **Cross-compile legs.** aarch64 Linux, possibly riscv64 or Android NDK —
  compile + unit-test under QEMU for at least one non-x86 target. Extend
  toward 32-bit, big-endian (network code!), musl, and mingw legs; even
  qemu-user CI legs for endianness would catch a bug class nothing else
  will.
- **Fork-safety suite.** Fork after init and exercise crypto/random/poll/
  session state in the child; assert no locks-held, deadlocks, or leaks.
  Server libraries live or die on this.
- **Locale torture run.** Run the suite under `LC_ALL` variants; parsers
  must not depend on locale (`strtod`, `ctype`, case folding are classic
  bug sources).
- **Compiler matrix.** GCC and Clang version spread, MSVC `/W4`-equivalent
  strictness. Werror is already on; extend the matrix so a warning on an
  older compiler does not silently rot.
- **ABI drift tests.** *Landed:* `scripts/cfw-abi-check.sh` builds the
  shared library at HEAD and the newest release tag and diffs exported
  dynamic symbols (removals and type changes fail; additions are
  reported), wired as an `abi` job in `ci.yml`. ~~Remaining: a release-
  time gate~~ **Done:** `cfw-release.sh` invokes `cfw-abi-check.sh`
  against the previous release tag before the preset matrix. Remaining:
  coverage on non-Linux hosts.

## Mid-term — the "incredibly thorough" layer

### Property-based and metamorphic testing

- **In-tree generative framework.** C has no Hypothesis; build a seeded RNG
  plus shrinker on top of `cfw_random`. Generate random spans, headers, URIs,
  and chunked bodies; assert invariants: encode→decode round-trips,
  canonicalization idempotence, and "two parsers disagree ⇒ bug" oracles.
  Deterministic seeds and recorded corpora per `docs/process/testing.md`.
  *Landed:* `tests/unit/test_prop_codec.c` implements the seeded
  splitmix64 core (test-side, since `cfw_random` is a CSPRNG) and
  hex/base64/base64url round-trip plus rejection properties;
  `test_prop_hpack.c` adds HPACK integer/Huffman round-trips and
  randomized header-block sequences through the dynamic table, and
  `test_prop_parse.c` adds URI percent-expansion/identity, query
  pair-splitting, Cookie-header pair (including DQUOTE-wrapped
  values), chunked-transfer round-trip under random feed
  fragmentation, and generated multipart bodies with randomized
  part metadata and binary payloads. The shared shrinker and PRNG
  now live in `tests/unit/test_prop.h`; Huffman and chunked
  round-trips shrink counterexamples to a minimal failing prefix,
  and `test_prop_view.c` covers span/strview geometry plus
  equality/affix invariants.
- **Request-smuggling oracle — landed for HTTP/1.x wire parsing.**
  `tests/unit/test_http_oracle.c` generates adversarial CL/TE,
  duplicate-length, chunked-framing, obs-fold, and pipelining streams;
  a strict reference parser and `cfw_http1_server` must agree on every
  accepted message boundary and terminal state. The broader vision of
  every internal interpretation layer (route matching, body readers,
  proxy paths) agreeing remains a useful extension point.
- **Stateful event-sequence fuzzing.** *Landed:*
  `tests/fuzz/fuzz_http1_seq.c` interprets fuzz input as a script of
  peer actions — length-prefixed SEND / EOF (`SHUT_WR`) / CLOSE /
  WAIT ops — over `cfw_http1_conn` on a socketpair, reaching
  interleavings a single byte stream cannot express (half-body then
  orderly EOF, pipelined requests, abrupt teardown). `fuzz_http2_seq`
  applies the same script format to `cfw_http2_conn` with raw HTTP/2
  payloads (preface, SETTINGS, HEADERS/DATA/RST_STREAM/WINDOW_UPDATE/
  GOAWAY frames) and answers requests with a flow-control-window-
  exceeding response, exercising window retries and stream teardown.
  Both are wired into `run.sh`, the CI fuzz matrix (with
  `dicts/h2.dict` for the h2 target), Windows corpus replay, and
  `cfw-fuzz-coverage.sh`.

### Simulation testing

Already listed in `docs/long-term-vision.md`; make it concrete.

- **Virtual clock + virtual network harness.** *Design proposed:*
  ADR 0121 specifies a test-only `tests/sim/` harness — VirtualClock
  on the existing `cfw_time_set_now_hook` seam, VirtualNet byte
  channels behind `cfw_http1_transport_t`, and a seedable scheduler
  that enumerates interleavings — phased from `cfw_http1_conn`
  (Phase A) through `cfw_server_t` (Phase B). *Partially landed:*
  `src/cfw/private/time_hook.h` provides a
  symbol-hidden `cfw_time_set_now_hook` seam and
  `tests/unit/test_vclock.c` exercises request-timeout,
  keep-alive-timeout, and repeated deadline advancement
  deterministically over real loopback sockets. *Phase A landed:*
  `tests/sim/` (`cfw_sim_tests`, suite `sim_conn`) drives
  `cfw_http1_conn` over in-memory VirtualNet channels — byte
  fragmentation, bounded-channel backpressure, EOF/RST injection,
  pipelining, protocol errors, and a 96-seed × 64-step interleaving
  fuzz asserting protocol invariants — with no kernel sockets and no
  scheduler (single-connection scenarios are deterministic by
  construction). VirtualClock lands with Phase B (`cfw_server_t`
  timeouts); the virtual pollset and multi-endpoint scheduler remain
  open pending ADR 0121 acceptance.
- This is how graceful-shutdown, fd-leak, and cancellation logic gets real
  confidence without flaky timing tests.
- **Deterministic seed injection.** *Partially landed:* VirtualClock
  pins time via `cfw_time_set_now_hook`; `cfw_random_set_bytes_hook`
  (`src/cfw/private/random_hook.h`, same hidden-symbol pattern) now
  pins `cfw_random_*` output for session-id, token, and nonce tests.
  Hook-safety audited 2026-12-04: every install site is single-threaded
  (no `cfw_thread_create`/`cfw_server_run` in hook-using suites), and
  `test_main.c` now resets both hooks between cases so a mid-test
  assert failure cannot leak deterministic time/entropy into later
  tests. Remaining: converting flaky-on-entropy tests where they
  appear.

### Conformance and differential oracles

- **HTTP/1.1 conformance battery** derived from RFC 9112 edge cases —
  essentially a written-down h1 spec. *Landed:*
  `tests/unit/test_http1_conformance.c` encodes ~40 MUST-level cases
  (request-target forms, version handling incl. the non-1.x rejection,
  request-line and header-field syntax, message-length determination,
  keep-alive semantics) as event-sequence assertions. Cross-check
  against `nghttp2`/h2spec-style tooling remains open.
- **Differential server testing.** *Partially landed:* the
  `diff-oracle` CI job replays identical malformed-input traffic
  against cfw and Python's `http.server` (see Fuzzing maturity). A
  fuller version comparing response bytes against nginx/h2o remains
  open.
- **HTTP/2 differential oracle — landed.** `tests/differential/
  h2_diff.py` drives `cfw_h2_probe` (raw client bytes →
  `cfw_http2_conn` event trace + outbound frame capture) and
  python-h2 over the same inputs, comparing canonical signatures.
  It caught real `cfw_http2_conn` conformance bugs (header-field
  validation, WINDOW_UPDATE reserved bit, stranded pending events,
  GOAWAY error codes); residual policy divergences live in
  `known-divergences-h2.txt`.
- **Real-traffic corpus.** Harvest anonymized HAR files / pcaps as fuzz
  seeds and replay fixtures. The gap between synthetic seeds and production
  traffic is where parser bugs live.
- **CVE regression corpus.** Keep reproducers for known CVEs in the
  relevant parsers (HTTP/2 rapid reset, CONTINUATION flood, request
  smuggling) as permanent differential/security tests, so a regression
  is caught by name rather than rediscovered by fuzzing.
- **CRLF/header-injection corpus.** Security tests for response and
  header construction paths — peer-controlled bytes must never reach a
  header value unescaped.

### Build and feature-combination testing

As feature-composed builds and the declarative feature manifest land
(`docs/long-term-vision.md`), the test matrix must grow a build
dimension — exhaustive flag-by-flag coverage is impossible, so the
strategy is evidence per advertised configuration, not per possible
one:

- **Full suite per named profile.** Every supported profile
  (`minimal`, `embedded`, `web-app`, `full`, …) runs the complete test
  suite in CI; a profile is a tested product, not a flag pile.
- **Module isolation legs.** Each module builds and tests alone and
  with only its manifest-declared dependencies.
- **Risk-based interaction coverage.** Pairwise or targeted combinations
  for modules that share parsers, memory allocators, threading, or
  network state — the interactions most likely to hide bugs.
- **Negative build tests.** Assert that disabled features are genuinely
  absent: symbols unresolved, options rejected, config keys unknown —
  a disabled feature must not linger as dead-but-reachable code.
- **Published per-profile status.** Each release advertises which
  profiles/configurations were tested and their results, extending the
  audit-ledger transparency to build shape.

### Soak and regression infrastructure

- **Long-running soak job** (hours, not seconds): *partially landed —*
  `scripts/cfw-soak.sh` runs the sanitizer suite once plus sustained
  `cfw_bench` keep-alive traffic under ASan/UBSan/LSan as a nightly
  CI job (`soak`, cron + `workflow_dispatch`). Connection churn with
  fd-leak counting across restart cycles landed as
  `chaos_churn_fd` (6 setup/teardown cycles mixing graceful and RST
  teardowns, asserting `/proc/self/fd` returns to baseline). Still
  open: TLS session-cache growth bounds and multi-hour durations.
- **Performance-budget tests.** *Partially landed:*
  `scripts/cfw-bench-check.sh` + `bench` CI job gate `cfw_bench`
  throughput against a conservative req/s floor
  (`CFW_BENCH_MIN_RPS`). Noise-tolerant by design — it catches
  order-of-magnitude regressions, not drift. Per-runner baselines or
  a nightly trend job remain open.
- **Flake management.** *Partially landed:* `scripts/cfw-flake-check.sh`
  re-runs the unit/security/integration binaries and tallies per-test
  failures into `build/flake-report.txt`; the nightly `flake` CI job
  uploads the report as an artifact so pass rates can be tracked over
  time. Statistical auto-quarantine remains open.
- **Shutdown-drain harness.** *Landed 2026-12-04:*
  `server_run_drain_under_load` in `tests/unit/test_server.c` stops
  the server mid-load with six connections in mixed states
  (completed keep-alive, mid-request dribble), asserts queued
  responses flush and closed peers reap during `drain_timeout`,
  and verifies survivors stay tracked. It runs under the
  sanitizers leg, so teardown UAF/leaks surface there; true
  SIGTERM-signal delivery remains covered indirectly by
  `cfw_server_stop` (the supported cross-thread path) plus
  `windows_smoke`/`bench` lifecycle usage. Extends `cfw-soak.sh`
  with a lifecycle dimension. (Slow-peer fixtures — trickled bytes
  asserting timeout enforcement — already landed as
  `chaos_slowloris`-style cases in `tests/integration/test_chaos.c`.)

## Far-future / differentiators

- **Formal verification.** The parsers are explicit state machines — nearly
  ideal for CBMC/KLEE bounded model checking. Machine-checked proofs that
  the HTTP/1.1 parser and chunked decoder cannot desynchronize is a claim
  no mainstream C framework makes. See `docs/long-term-vision.md`.
- **Emulated and exotic platforms.** QEMU for ARM/RISC-V, Valgrind as a
  second memory checker, Wine or real Windows VMs in a nightly matrix,
  illumos/NetBSD for `kqueue`/`poll` coverage beyond macOS/FreeBSD.
- **Distributed fuzzing at scale.** libFuzzer merge jobs across many cores,
  corpus federation, crash deduplication and triage feeding straight into
  `audits/`.
- **Continuous verification / canary testing.** Post-release, run the
  security and fuzz-replay suites continuously against released artifacts —
  extending the audit ledger so every release tag links to a green
  test-evidence hash.
- **Agent-era testing.** Structured machine-readable test/audit results
  (extending the status-code and audit-schema work) so automated reviewers
  and agents consume assurance evidence programmatically. LLM-assisted
  generation of adversarial test cases is promising but needs human review
  to avoid garbage-in tests.
- **Chaos-grade production-like harness.** Full virtual-network simulation
  with packet loss, jitter, and reordering as a first-class test dimension —
  "network condition fuzzing" for the whole server, not just parsers.

## Targeted test selection

Full-suite runs are correct for releases but wasteful for iterative agent or
human change loops. Support targeted runs at three levels:

1. **Per-binary filters.** *Landed:* `cfw_unit_tests`,
   `cfw_security_tests`, and `cfw_integration_tests` all accept
   `--filter TEXT` (substring match on suite/case names).
2. **Change→test mapping.** *Landed:* `scripts/cfw-test-map.sh` maps
   source paths to the tests that exercise them — e.g. edits under
   `src/cfw/http*` suggest the http*/oracle/property unit filters,
   `cfw_security_tests`, filtered integration legs (`chaos_*`,
   `client_*`, `integration_*`, `ws_client_*`), fuzz replay targets,
   and the differential oracle; `src/cfw/server.c` escalates to the
   whole integration binary. Agents and developers run only the
   mapped subset; CI runs everything.
3. **Preset tiers.** *Landed:* the `quick` configure/build/test
   presets build Debug without examples
   (`CFW_BUILD_EXAMPLES=OFF`); inner-loop verification is
   `ctest --preset quick -R 'cfw_(unit|security)'`. The full `debug`
   run remains the merge gate. Documented in
   `docs/process/testing.md`.

The goal is that a change to one subsystem can be verified in seconds-to-
minutes rather than a 10+ minute full-suite run, while release and audit
workflows still run everything.

## Suggested sequencing

1. **First:** fuzz CI job + corpus merge, differential parser oracle,
   chaos/fault-injection suite, resource-ceiling tests — highest
   bug-finding-per-effort.
2. **Then:** mutation testing + branch-coverage gates + audit-catalog test
   matrix — proves the suite's worth and prevents decay.
3. **Then:** deterministic simulation harness — biggest engineering lift,
   biggest payoff for concurrency/shutdown confidence.
4. **Ongoing:** CBMC on the wire parsers and real-traffic corpus harvesting
   as the differentiating long game.
