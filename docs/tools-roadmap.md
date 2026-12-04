<!-- SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 -->

# Tools roadmap

This document records aspirational directions for the developer tooling
under `tools/` — currently the static analyzer (`tools/analyzer/cfw_analyze`)
and the mutation tester (`tools/mutation/cfw_mutate.py`). Like
`docs/testing-roadmap.md`, nothing here is a commitment: every item is a
candidate that requires its own planning, audit, and ADR where it changes
build, CI, or public-tooling policy. The purpose is to keep the ambition
explicit — the tools exist to make `cfw`'s security claims falsifiable,
not merely asserted.

Status anchors: `cfw_analyze` is ~4.7k lines of stdlib-only Python — a
bounded C parser plus intraprocedural CFG/dataflow analysis, seven
memory-safety rules, currently analyzing ~1027 functions with 13 open
findings and 44 partially-analyzed functions — and it is **not yet wired
into CI or the audit catalog**. Its own unittest suite
(`tests/analyzer/test_cfw_analyze.py`) is likewise not gated in CI.
`cfw_mutate.py` is landed and scheduled (see "Test-strength measurement"
in `docs/testing-roadmap.md` and "Mutation testing" in
`docs/process/testing.md`); items below that touch it assume that
foundation.

## Scope: what belongs in `tests/` vs `tools/`

The repo keeps two kinds of verification machinery in two different
places, and the boundary is deliberate. Deciding where new work goes is
a one-question test: **does executing it assert the product's behavior,
or does it produce evidence *about* the codebase?**

### `tests/` — test cases and test-only harnesses

Everything whose execution *is* a test: it runs the library or a built
test/example binary and asserts on observable behavior, and its result
is a per-case pass/fail consumed by CTest. This includes:

- The C harness binaries (`cfw_unit_tests`, `cfw_integration_tests`,
  `cfw_security_tests`, `cfw_sim_tests`, `cfw_cpp_consumer`) and their
  suites under `tests/unit`, `tests/integration`, `tests/security`,
  `tests/sim`.
- Fuzz targets, dictionaries, and corpora (`tests/fuzz/`).
- Differential oracles and their drivers (`tests/differential/*.py`) —
  even though they are Python, they are *cases* that assert the product
  agrees with a reference, not general-purpose programs.
- Property/generative suites, the benchmark binary (`tests/bench/`),
  install-smoke, and any future model-based testers, backend
  conformance suites, or fault-injection *scenarios* — anything that
  executes `src/cfw` code and checks its behavior.

### `tools/` — tooling that inspects, measures, or orchestrates

Programs that analyze source or build artifacts, measure test strength,
or drive verification workflows *without being test cases themselves*.
They never link into `libcfw`, ship nothing, and are stdlib-only Python
or POSIX shell run directly — no CMake target, no CTest registration.
Their output is findings, reports, coverage/finding baselines, and JSON
artifacts consumed by humans, CI jobs, or ratchet gates — not per-case
pass/fail. `scripts/` is the thin operational layer that wires them
(and the CMake presets) into CI and developer workflows; a `scripts/`
entry point may *invoke* a `tools/` program, but the program's logic
lives under `tools/`.

A tool's *own* correctness is still verified from `tests/`: the
implementation lives in `tools/<name>/`, its unit tests live in
`tests/<name>/` (the `tests/analyzer/test_cfw_analyze.py` pattern).

### Current contents, mapped

| Path | Kind | How it runs | How results are used |
| --- | --- | --- | --- |
| `tests/unit`, `tests/integration`, `tests/security`, `tests/sim`, `tests/cpp_consumer`, `tests/install_smoke` | test cases | `cmake --build` + `ctest --preset <preset>`; `cfw-test-map.sh` targeted filters | per-case pass/fail; gates every CI leg and the merge |
| `tests/fuzz/` | fuzz cases + corpora | `tests/fuzz/run.sh`, fuzz CI matrix jobs, corpus replay under ctest | crashes/corpus merged back; ASan/UBSan failures gate |
| `tests/differential/` | oracle cases | dedicated CI jobs (`diff-oracle`, `tls-interop`) | divergences vs. `known-divergences*.txt` gate |
| `tests/bench/` (`cfw_bench`) | benchmark case | manual + `bench` CI job via `scripts/cfw-bench-check.sh` | req/s floor (`CFW_BENCH_MIN_RPS`) gate |
| `tools/analyzer/cfw_analyze` | source analyzer | manual / `python3 -m cfw_analyze`; CI wiring planned (items 2–3) | findings list → baseline ratchet; `--json` evidence |
| `tools/mutation/cfw_mutate.py` | mutation tester | manual + nightly `mutation` CI job | kill-rate report/JSON artifact; triage input, not a per-commit gate |
| `tests/analyzer/` | the analyzer's own tests | `python3 -m unittest`; CI gating planned (item 3) | pass/fail for the tool itself |
| `scripts/cfw-*.sh` | CI/dev entry points | invoked by CI jobs and contributors | thin wrappers producing gates or artifacts |

### Integration model

- **`tests/`** integrate through CMake/CTest: built by
  `cmake --build --preset <preset>`, executed by
  `ctest --preset <preset>` in every CI leg, narrowed locally via
  `cfw_unit_tests --filter` and `scripts/cfw-test-map.sh`. Results are
  pass/fail and gate merges directly. Long-running or expensive legs
  (fuzz, soak, mutation, benches) run as scheduled or dedicated CI
  jobs rather than per-commit gates.
- **`tools/`** integrate *around* CTest: run manually as inner-loop
  checks, or in dedicated CI jobs that invoke them directly
  (`mutation`, `fuzz-coverage`, `diff-oracle`, `coverage`, `abi`,
  `audit-map` — several entered via `scripts/`). Results are consumed
  as reports, artifacts, and baselines. Where a tool becomes a gate it
  uses the ratchet pattern — a checked-in baseline or floor
  (`CFW_COV_MIN_*`, analyzer findings baseline, mutation kill-rate)
  that fails on *new* problems and never on historical noise.
- **Both** are held to the same bar: every tool gets its own test suite
  under `tests/` and a row in `docs/security/audit-test-matrix.md`
  where security-relevant; anything needing a dependency or changing
  build/CI policy needs an ADR (AGENTS.md).

### Boundary cases

- A program that *generates* test cases or harnesses is a tool
  (`tools/`); the generated artifacts are tests (`tests/`). Item 23's
  differential-harness generator is a tool; its output lands in
  `tests/differential/`.
- A runner that *parameterizes* fault injection is tooling; the
  scenarios that assert error paths are tests. Item 25's `cfw fault`
  subcommand is a tool; its assertions belong in `tests/integration`.
- Analyzers, linters, coverage-gap rankers, evidence aggregators, and
  repo-policy checkers are always tools — they inspect without
  executing the product.
- When in doubt, ask whether `ctest` should be able to express the
  result as pass/fail. If yes, it is a test; if the result is a
  report, finding, or measurement, it is a tool.

## Near-term — make the analyzer a real gate

Highest ROI: convert a noisy-but-promising tool into a merge gate people
will accept. Until the existing findings list is zero-or-baselined, the
tool cannot gate anything.

1. **Triage the 13 existing findings — landed 2026-12-04.** All were
   `possible` `NULL_DEREF`; 12 are false positives from analyzer gaps
   (`&&` short-circuit, guard correlation, cross-function validation)
   and 1 was a real robustness gap: `cfw_http2_app_adopt_upgrade`
   accepted a body span with `size != 0` and `data == NULL`, now
   rejected at the boundary (test `h2a_adopt_upgrade_args`).
   Classifications live as per-entry comments in
   `tools/analyzer/baseline.txt`.
2. **Findings baseline with a ratchet — landed 2026-12-04.** The tool
   gained `--baseline FILE` (suppress `path:line[:RULE]` entries,
   `#` comments, path-normalized matching) and `--update-baseline
   FILE`; exit status reflects only *new* findings. The checked-in
   `tools/analyzer/baseline.txt` carries the 13 triaged entries, and
   `scripts/cfw-analyze.sh` wraps the gate for repo-root use.
3. **Wire it into CI.** It is stdlib-only Python — a job costs seconds
   to a minute or two, cheaper than most existing legs. It needs a
   configured build dir for `--include-generated`, so either run it
   after a configure-only step or accept the slightly weaker macro set
   in CI. Also add `python3 -m unittest
   tests.analyzer.test_cfw_analyze` to CI — right now the tool's own
   tests are not gated either.
4. **Extend the modeled API surface for cfw conventions — partially
   landed 2026-12-04.** Two cheap wins first: `scripts/cfw-analyze.sh`
   now scans `include/cfw` alongside `src/cfw`, which auto-discovers
   project typedefs and `#define` constants (array sizes, limits) and
   cut partial functions from 15 to 2; and `BUILTIN_TYPE_NAMES` gained
   the zlib typedefs `compress.c` casts through, fixing the only parse
   error. `SSL_*` summaries for `tls.c` landed 2026-12-04 as
   `tools/analyzer/cfw-analyze.json` + `--config` (`alloc_any`,
   `out_borrow`, OpenSSL ownership pairs — gate stays clean,
   confirming the `SSL_get1_*`/`X509_free` and `d2i`/`SSL_SESSION_free`
   pairings); the `--config` mechanism also covers the
   `cfw_buffer_*`/`CFW_OK` out-param idiom (largely moot —
   `cfw_arena_alloc*` is a built-in out-handler and the
   checked-arithmetic/`cfw_buffer_*` writers produce scalars/structs,
   not tracked pointers). Remaining: `CMSG_SPACE`-style
   function-like libc macros (the two
   remaining partials in `fdpass.c` — modeling their values is
   platform-dependent, so partial may be the right answer there).
5. **Integrate with targeted test selection — landed 2026-12-04.**
   `scripts/cfw-test-map.sh` now suggests `scripts/cfw-analyze.sh`
   for any change under `src/cfw/` or `include/cfw/` — the fastest
   inner-loop memory-safety signal, ahead of every ctest filter.
6. **Documentation/audit wiring — mostly landed 2026-12-04.** The
   analyzer is listed in `docs/security/audit-test-matrix.md` §1 and
   `docs/process/testing.md`; `scripts/cfw-test-map.sh` suggests it
   for `src/cfw`/`include/cfw` changes. The ratchet decision is
   recorded as ADR 0123. Remaining: the CI job itself (needs a
   workflow-file change — `ci.yml` job running
   `scripts/cfw-analyze.sh` plus `python3 -m unittest
   tests.analyzer.test_cfw_analyze`).

## Mid-term — make it smarter where it counts

7. **Interprocedural summaries — landed 2026-12-04 (fixpoint).**
   `driver.scan` parses every file once, then iterates a throwaway
   analysis per *uniquely-named* function to a fixpoint collecting
   "may release arg N" (bare param var reaching a modeled
   deallocator, propagated transitively through forwarding calls)
   and pointer-return facts — split into cannot-be-NULL vs
   may-be-NULL so `return &x`/casts don't false-positive — plus
   returns-fresh-allocation facts (every pointer return carries
   live, unescaped alloc objects) so callers get leak/UAF/deref
   tracking on the returned object — then re-analyzes with
   `config["summaries"]` models. First run surfaced
   exactly one new finding (`dispatch.c` `Allow`-header method-name
   deref, an enum-range false positive now suppressed inline).
   Remaining: single-level `q = p` param aliases are tracked for
   may-free facts, but member-access frees (`free(s->f)`), indirect
   calls, and deeper alias chains are not; linkage-aware statics and
   points-to precision for the cross-function UAF/leak payoff also
   remain open.
8. **cfw-semantic rules.** Generic memory rules are table stakes; the
   differentiator is rules that encode *this project's* documented
   invariants. Examples:
   - Flag heap allocations in request-dispatch paths that bypass the
     arena discipline the vision doc calls "per-request arena
     discipline" (`docs/long-term-vision.md`).
   - Check the documented ownership/lifetime contracts in public
     headers (e.g., who frees `cfw_request_t` fields).
   - `cfw_metrics`/`cfw_tracer` bounded-registry rules: flag unbounded
     growth patterns the API contract forbids.
   - *Reentrancy map:* which public APIs are reentrant/thread-safe is
     presumably documented somewhere; generate a table from code
     annotations and lint usages that violate it.
   - *Assert/invariant inventory:* collect every `assert`/`CFW_ASSERT`/
     documented invariant into a machine-readable catalog,
     cross-referenced with the tests that exercise it — "verified by
     construction" evidence.
   - *Outbound-request guard audit:* `http_proxy.c`/`proxy.c` — enforce
     that peer-supplied URLs pass the documented validation. SSRF-shaped
     bug class, cheap to check once the contract is written down.
     **Audited 2026-12-04 — no surface:** both modules are *reverse*
     proxies whose upstream tables are operator configuration resolved
     once at create (`cfw_proxy_upstream_t`/`cfw_http_proxy` upstreams);
     peer input only selects the request-target path forwarded to the
     already-chosen upstream (`req.target = conn->target` →
     `up->addr`/`up->host`), never the connection destination. There is
     no forward-proxy/absolute-URI path for a guard rule to check.

   These turn the analyzer from "generic C checker" into "cfw contract
   checker" — directly serving the "verification is a feature"
   principle.
9. **Differential oracle against compiler analyzers — landed
   2026-12-04 (advisory).** `scripts/cfw-analyze-compare.sh` runs
   `gcc -fanalyzer -O1` over every `src/cfw` translation unit and
   diffs `file:line` findings against raw `cfw_analyze` JSON.
   First-run data point: gcc reports 3 candidates — all triaged
   false positives (caller-owned fd in `cfw_net_listen`,
   callback-lifetime `conn->h2` callocs gcc cannot trace through
   the event loop) — while cfw_analyze reports its 13 known
   baselined findings; intersection 0, as expected for disjoint
   bug classes. `clang --analyze` and CI wiring remain open (the
   gcc pass takes minutes; it is an advisory inner-loop/periodic
   tool until a cheap subset exists).
10. **JSON schema + suppression comments — landed 2026-12-04.**
    `--json` output carries `schema: "cfw-analyze/1"` (version constant
    in `cli.py`) plus `suppressed` and `suppression_warnings` arrays.
    Inline `/* cfw_analyze: ignore RULE — reason */` directives
    (same-line or preceding-line, `all`/`*` wildcard, reason
    mandatory) suppress findings at the source site; suppressed
    findings stay visible in JSON for audit. Documented in
    `tools/analyzer/README.md`.
11. **Expand coverage to `tests/` and `examples/` — partially landed
    2026-12-04.** `scripts/cfw-analyze.sh` now gates `examples/` too
    (user-facing documentation of correct usage). The first examples
    scan found one real leak — `catch_all_server` created its arena
    before argument validation, so the usage-error `return 2` leaked
    it — fixed by moving creation after parsing, plus one justified
    inline suppression (`strtoul` always sets `endptr`). `tests/`
    stays advisory, not gated: property/fuzz tests intentionally
    contain adversarial patterns (167 mostly-noise findings on first
    scan) that would drown the ratchet; scan it ad hoc when triaging
    test-code bugs.

## Long-term / wild

12. **Feed the CBMC story.** The testing roadmap's flagship item is
    machine-checking the wire parsers. The analyzer is a natural
    *front end* for that: its CFG construction and abstract
    interpretation are ~80% of what a bounded-model-checking harness
    needs. Long-term, functions the analyzer flags (or cannot resolve)
    are exactly the ones worth extracting into CBMC harnesses. The
    analyzer becomes the triage layer that decides where formal
    verification effort pays off.
13. **Agent-era assurance evidence.** `docs/testing-roadmap.md`
    explicitly wants "structured machine-readable test/audit results so
    automated reviewers and agents consume assurance evidence
    programmatically." A versioned JSON findings schema, plus an
    audit-ledger entry per analyzer run (or per release), slots
    directly into that. `cfw_analyze --json` → evidence artifact is a
    small step with outsized alignment.
14. **Mutation synergy.** `cfw_mutate.py` measures whether tests kill
    mutants. The analyzer offers a second oracle: do mutants that
    *should* be memory-unsafe get flagged by the analyzer? Measure
    "analyzer kill rate" per file — a cheap proxy for which files have
    analyzable memory-safety properties worth defending. Also:
    run the analyzer on surviving mutants to see if any hide real
    memory bugs the tests missed.
15. **Ownership/lifetime inference → generated docs or headers.** With
    interprocedural summaries working, the analyzer knows who
    allocates, frees, and escapes every pointer. That knowledge could
    (a) lint header doc-comments that claim ownership the code does
    not honor, or (b) generate an ownership appendix for
    `docs/api-stability.md`. Speculative, but it is the kind of
    "auditable by construction" story the vision doc loves.
16. **Property-directed rule packs.** As rules stabilize, package them
    as named packs (`--rules memory`, `--rules cfw-contract`,
    `--rules performance-hint`) so embedded-profile or plugin
    consumers can run subsets. Only worth doing if external
    consumption ever becomes real — do not build it speculatively.

## The wider tools/ portfolio

The items above are all `cfw_analyze`. But `tools/` plus `scripts/` already
contain a second, mostly shell-based toolchain — `cfw-sbom.sh`,
`cfw-abi-check.sh`, `cfw-bench-check.sh`, `cfw-flake-check.sh`,
`cfw-coverage.sh`, `cfw-fuzz-coverage.sh`, `cfw-soak.sh`,
`cfw-tls-interop.sh`, `cfw-test-map.sh`, `cfw-release.sh` — plus
`cfw_mutate.py`. These share a common shape: stdlib-or-bash, deterministic,
JSON-when-it-matters, honest about what they cannot prove. The ambitious
move is not more tools; it is making them *cohere*. The ideas below are
ordered by horizon like the analyzer items, but numbered continuously.

### Near-term — unify and evidence-ify

17. **One task runner: `tools/cfw.py`.** A stdlib-Python entrypoint with
    subcommands (`verify`, `check`, `bench`, `fuzz`, `analyze`,
    `mutate`) that wraps the CMake presets and the existing `scripts/`
    rather than replacing them. `cfw verify` = configure + build + ctest +
    analyzer + coverage floor — the exact AGENTS.md sequence, as one
    command contributors and agents can both run. `cfw check` = the
    fast inner loop (analyzer on changed files + targeted ctest via
    `cfw-test-map.sh`). This is the highest-leverage integration item in
    the whole document: every other tool becomes a subcommand, and CI
    becomes "run `cfw` with flags" instead of a hand-maintained job list.
18. **`--json` everywhere, then an evidence manifest.** The testing
    roadmap asks for "structured machine-readable test/audit results so
    automated reviewers and agents consume assurance evidence
    programmatically." Generalize the analyzer's `--json`: coverage
    floor pass/fail, ABI diff, bench deltas, flake history, SBOM, and
    mutation kill-rate each emit a small versioned schema. Then
    `tools/evidence/` (or a `cfw evidence` subcommand) aggregates them
    into one per-commit assurance manifest. This is the connective tissue
    — it makes items 13, 19, and the release pipeline compose instead of
    each inventing a format.
19. **Repo-policy linters the project currently lacks.** Cheap, high
    signal, all enforce rules already written down:
    - *Header/API lint*: `cfw_`/`CFW_` prefix enforcement, public
      signature stability vs. `docs/api-stability.md`, and
      doc-comment completeness for exported symbols.
    - *ADR lint*: `docs/decisions/` numbering and format consistency
      (the repo mandates the numbered format; nothing checks it).
    - *Changelog lint*: every user-visible change under
      `## [Unreleased]`; version/tag consistency is already enforced by
      `cfw-release.sh` — extend that check earlier in the loop.
    - *License-header lint*: SPDX presence on new files (the audit
      matrix already checks this for `tests/analyzer`; generalize).
    - *Doc link/symbol lint*: internal markdown links resolve, and
      `cfw_*` identifiers mentioned in docs actually exist in headers.
      Cheap stdlib Python.
    - *Platform-matrix generator*: generate `docs/platform-matrix.md`
      support claims *from* CI results rather than hand-maintaining
      them; flag docs claiming platforms CI doesn't test.
20. **Bench-regression detector.** `cfw-bench-check.sh` exists; what is
    missing is history and statistics. Store bench results as JSONL,
    compare against a rolling baseline with a noise-aware threshold
    (e.g. median-of-N, warn at >5%, fail at >15%), and emit deltas in
    the evidence manifest. Perf regressions are currently caught only
    if someone remembers to run benches.
21. **Dev-doctor.** `cfw doctor` checks the environment the toolchain
    assumes: preset build dirs present, Python version, clang for the
    tsan preset, ctest labels, disk space for soak/fuzz artifacts.
    Turns "works on my machine" into a one-command diagnosis —
    especially valuable for agent-driven sessions.

### Mid-term — deeper verification, still dep-free

22. **Model-based testers for stateful surfaces.** The connection FSM,
    server lifecycle, and HTTP/2 stream state are exactly the kind of
    state machines property-based testing handles well — generate
    operation sequences (connect/send/close/timeout/shutdown), assert
    invariants (no leaked conns, monotonic states, no UAF under ASan).
    Stdlib Python driving the existing unit-test binary or a small C
    harness. This complements `cfw_mutate.py`'s operator-level mutation
    with *sequence-level* mutation.
23. **Differential-harness generator.** `tests/differential/` already
    encodes oracle pairs (e.g. HTTP parser vs. reference). A tool that
    *generates* new corpus cases and harness boilerplate from a declared
    pair spec would make adding a differential test a config file, not a
    day of C. Natural companion to the fuzzing-maturity items in
    `docs/testing-roadmap.md`.
24. **Coverage-gap analyzer.** `cfw-coverage.sh` measures coverage;
    nothing points at *what to test next*. A tool that joins coverage
    data with `cfw-test-map.sh` output and ranks uncovered branches by
    risk (parser paths, security headers, auth) turns coverage from a
    floor into a worklist. Could feed the analyzer's partial-function
    list too — partially-analyzed functions are a proxy for
    "complexity the tools can't see," worth human test attention.
25. **Fault-injection driver tooling.** The testing roadmap's
    deterministic fault-injection item needs a runner: inject ENOMEM/
    EAGAIN/short-write at the platform-abstraction boundary, assert the
    documented error paths. A `cfw fault` subcommand that parameterizes
    the injection points (already isolated behind internal abstraction
    boundaries per AGENTS.md) would make that roadmap item a tool
    instead of a project.
26. **Bounded path exploration on the analyzer CFG.** Item 7 gives
    `cfw_analyze` interprocedural summaries; a further step is bounded
    symbolic-ish exploration — pick a flagged function, enumerate paths
    up to depth N with interval constraints, and emit a minimized
    reproducer sketch or a concrete input for the fuzzer. This is
    symbolic execution lite: no solver, just the CFG + interval domain
    the analyzer already has. It is also the natural triage layer for
    item 12 (CBMC extraction).
27. **CI matrix generation.** Once tools emit `--json`, CI jobs become
    generated: the preset list (`debug`, `sanitizers`, `tsan`, coverage,
    fuzz smoke) plus tool subcommands map to a job matrix emitted by
    `cfw ci-matrix --json`. Keeps "which checks gate a merge" defined in
    one file instead of drifting across workflow YAML.

### Mid-term — cheap pattern lints and artifact verification

These are deliberately dumber than `cfw_analyze`: grep-shaped checks
that encode rules already written down somewhere (crypto hygiene,
platform isolation, hardening flags). They could live as a second lint
pass inside `cfw_analyze`, as rules in a `tools/lint/` stdlib tool, or
as `cfw check` sub-lints — the right home is an implementation detail,
but they should share the baseline-ratchet and `--json` conventions.

28. **Crypto-hygiene lint pack.** Small, high-signal rules:
    - *Constant-time comparisons:* flag `memcmp`/`strcmp`/early-exit
      comparisons on secret material in `signed.c`, `csrf.c`,
      `session.c` and friends where the contract requires
      constant-time comparison. Classic crypto-adjacent bug class,
      trivially grep-able.
    - *RNG routing:* flag `rand()`/`random()`/`getrandom` calls outside
      `random.c` so all entropy flows through the project RNG and tests
      stay deterministic.
    - *Key zeroization:* flag buffers holding key material that are
      freed without explicit zeroization, cross-checked against
      `crypto.c`/`tls.c` usage.
    - *Runtime variants:* in debug builds, canary values in secret
      buffers and RNG-call counters in tests turn the same rules into
      assertions rather than lints.
29. **Platform/concurrency/file-safety lint pack.** Rules AGENTS.md
    already implies but nothing enforces:
    - *Monotonic clock:* flag `CLOCK_REALTIME`/`time()` where monotonic
      deadlines are required (session expiry, timeouts) — wall-clock
      jumps are a classic session bug.
    - *Condition-variable misuse:* flag `pthread_cond_wait` outside a
      predicate loop, unlock-without-lock, and double-lock patterns in
      `sync.c`/`thread.c`. Static complement to TSan, which needs a
      reproducer.
    - *Lock ordering:* extract lock acquisition order across files and
      flag inconsistent ordering that invites deadlock.
    - *TOCTOU/symlink:* stat-then-open, missing `O_NOFOLLOW`, and path
      canonicalization gaps in `fs.c`/`static.c`.
    - *Log-flood DoS:* flag unthrottled error logging on
      peer-triggerable paths — a remote client should not fill your
      disk via log spam.
    - *Signal/`atexit` safety:* non-async-signal-safe calls in signal
      handlers and blocking calls on shutdown paths.
    - *Macro hygiene:* function-like macros in public headers,
      double-evaluating macro arguments, `sizeof(ptr)` vs
      `sizeof(*ptr)` traps.
    - *Opaque boundary:* public headers must expose only opaque structs
      plus functions; flag leaked struct fields. Directly serves ABI
      stability (`docs/api-stability.md`).
    - *Portability pack:* one tool, several rules — reliance on `long`
      size (LP64 vs LLP64), plain-`char` signedness, bitfields in
      public structs, `PATH_MAX` hardcoding. AGENTS.md claims platform
      portability; nothing enforces it. Whether the codebase
      deliberately avoids floating point is worth checking first — if
      it is a stated invariant, add a no-float rule.
    - *Include-graph/layering:* `src/cfw/private/` headers must not be
      reachable from public headers; platform-specific includes stay
      inside the platform abstraction boundary. Enforces "platform
      code isolated behind abstraction boundaries."
    - *TODO/FIXME tracker:* scan for stale `TODO`/`FIXME`/`XXX`/`HACK`;
      require issue links or expiry; report age in the evidence
      manifest.
30. **Hardening verifier.** After a release-style build, run
    `readelf`/`nm` checks: PIE enabled, full RELRO, NX, stack canaries,
    FORTIFY, no unexpected exported symbols, debug info present where
    expected. Verifies hardening claims are actually in the artifact,
    not just in the flags. Pairs naturally with `cfw-abi-check.sh`.
31. **Build-artifact and determinism checks.** Several cheap additions
    around the artifact:
    - *Binary size tracker:* `.a`/`.so` size and section sizes as JSONL
      history; alert on growth. Item 20 tracks bench history; this
      tracks footprint.
    - *Reproducible-build check:* build twice in clean dirs and compare
      hashes; catches `__DATE__`, timestamps, or unordered iteration
      leaking into output.
    - *Debuggability check:* deliberately crash a test binary in CI and
      verify the backtrace symbolicates, so sanitizer/crash reports are
      actionable when they matter.
    - *`compile_commands.json` maintainer:* emit/verify it so external
      tools (CodeQL, clang-tidy — each needing an ADR per AGENTS.md)
      can consume the build.
32. **Sanitizer matrix runner.** The presets cover ASan/UBSan and TSan;
    extend to MSan (uninitialized reads — needs care with OpenSSL), LSan
    leak checks on soak runs, and UBSan with different check subsets.
    A `cfw sanitize --matrix` subcommand reporting per-sanitizer
    results into the evidence manifest.
33. **Backend conformance suite.** The architecture's core claim —
    `pollset.c` epoll/kqueue backends, `sync.c`/`thread.c`
    pthread/Win32 backends, `time.c`/`random.c`/`platform.c` — is only
    real if every backend honors the same contract. Write *one*
    behavioral test suite per abstraction boundary and run it against
    every backend, asserting identical semantics. This is the only item
    that actually tests the platform-abstraction claim rather than
    asserting it.
34. **Fuzz-corpus and crash tooling.** Extends the fuzzing-maturity
    items in `docs/testing-roadmap.md`:
    - *Crash dedup/triage:* fuzz artifacts pile up; a tool that hashes
      and minimizes crashes, dedupes by top frames, and emits triage
      JSON into the evidence manifest.
    - *Corpus minimization:* shrink the fuzz corpus while preserving
      coverage (feeds `cfw-fuzz-coverage.sh`).
    - *Fuzz-target coverage matrix:* assert every parser module
      (`uri`, `query`, `cookie`, `multipart`, `hpack`, `ws`,
      `proxy-protocol`, `config`) has at least one fuzz target; fail CI
      on gaps. Turns "do we fuzz everything?" into a checkable fact.
    - *Grammar-aware seed generation:* generate valid-ish protocol
      messages (HTTP requests, WS frames, multipart bodies, PROXY
      headers) as seeds and differential inputs. Complements
      coverage-guided fuzzing, which struggles with checksums and magic
      bytes.

### Long-term / wild

35. **Release provenance.** `cfw-sbom.sh` produces the SBOM; extend the
    release pipeline toward signed provenance attestations (in-toto /
    SLSA-style: commit → build → test → SBOM → tag, each step hashed and
    chained). For a security-claims-heavy C library this is the
    supply-chain story that matches the audit-catalog culture. Stays
    stdlib if signing uses `openssl`/` signify`-style external calls
    already on dev machines.
36. **Contract extraction.** Items 8 and 15 point the same direction:
    the analyzer learns who allocates/frees/escapes pointers and which
    `CFW_OK`-status contracts hold. Long-term that knowledge could be
    *extracted into executable checks* — header doc-comments claiming
    ownership get linted against inferred reality, and `docs/api-stability.md`
    gets a generated appendix. "Auditable by construction" applied to
    the API contract itself.
37. **Verified-parser certificates.** The flagship testing-roadmap item
    is CBMC-checking wire parsers. The endgame: `cfw_analyze` triages →
    harness extractor emits CBMC stubs → verified functions get a
    machine-readable certificate recorded in the evidence manifest →
    releases cite "N parser functions machine-checked" as a generated
    fact, not a claim. The analyzer becomes the front end of the formal
    verification pipeline.
38. **Cross-version differential replay.** Keep the fuzz corpus and the
    analyzer findings from each release; on a new release, replay the
    old corpus and re-run the analyzer, diffing findings. Catches
    regressions *and* newly-exposed latent bugs in one step. Cheap once
    the evidence manifest exists.
39. **Agent-native assurance.** Beyond item 13's JSON schema: package
    the verification workflow itself as a repo skill
    (`.devin/skills/cfw-verify` or equivalent) so any agent session can
    run the same gates a human would. The toolchain becomes part of the
    repo's agent-facing documentation — consistent with the roadmap's
    "agents consume assurance evidence" ambition, taken literally.
40. **Perf observability tooling.** Phase 13 of the roadmap is
    performance depth; tools lag there. Beyond item 20's regression
    detector: continuous bench history, flamegraph-adjacent counters
    (the metrics/tracer modules exist — a `cfw bench --profile` mode
    that correlates bench deltas with internal counters), and
    alloc-count benchmarks to enforce the arena discipline the vision
    doc calls for.

### Long-term / wild — interop, process, and agent tooling

41. **Interop and differential testing against real
    implementations.** `tests/differential/` uses reference oracles;
    extend to *actual* libraries: nghttp2 for hpack/http2 framing, a
    reference WebSocket implementation, curl as an HTTP/1.1 client
    oracle. This catches "both sides share the same misreading of the
    RFC" bugs that self-oracles cannot. An interop harness generalizing
    `cfw-tls-interop.sh` — real clients (curl, h2load, a raw WS client)
    against `examples/` servers asserting wire-level behavior — is the
    same idea at the server level.
42. **Request-smuggling/desync corpus generator.** Ambiguous-request
    batteries run through both the `http1.c` and `http2` paths looking
    for interpretation divergence — extends the HTTP/1.x oracle's
    CL/TE cases into a cross-protocol desync hunt.
43. **Process/meta tooling.** Pure composition of data the repo
    already produces:
    - *Audit prioritizer:* rank `src/cfw/*.c` by churn × inverse
      coverage × analyzer findings × security sensitivity; output a
      suggested audit order. Fits the audit-catalog culture.
    - *Assurance dashboard:* once item 18's evidence manifest exists,
      roll it up into a per-release HTML/Markdown dashboard —
      coverage trend, findings trend, mutation kill-rate, bench deltas,
      fuzz crashes found. Turns scattered JSON into the "auditable by
      construction" story.
    - *PR risk classifier:* given changed paths, emit required-
      verification suggestions (which presets, which test-map entries,
      whether security review triggers per AGENTS.md). Could be a
      `cfw check --explain` mode.
    - *`cfw install-hooks`:* one-command git pre-commit hook running
      the fast inner loop; today contributors must know the sequence.
    - *Deprecation scanner:* once any `cfw_*` API is deprecated, track
      remaining usages across `examples/`, `tests/`, `docs/` so removal
      is safe.
    - *API usage analytics:* which public symbols are exercised by
      tests/examples/docs; finds undocumented or untested API surface.
      Feeds docs coverage.
    - *Release notes generator:* `CHANGELOG.md` `[Unreleased]` →
      formatted release notes; removes a manual step
      `cfw-release.sh` currently implies.
    - *Symbol index / knowledge graph:* ctags-like JSON index of
      functions, callers, tests, docs, and audit entries per symbol.
      Useful for humans *and* directly serves item 39's agent-native
      ambition — an agent asking "what tests cover
      `cfw_hpack_decode`?" gets an answer, not a grep.
44. **`cfw-mcp` server.** Expose the analyzer, coverage, test-map, and
    evidence manifest as MCP tools so agent sessions query assurance
    state natively. Item 39 gestures at this; an MCP server is the
    literal version.
45. **Sandbox profile generator.** Emit seccomp/pledge-style or
    systemd hardening snippets for deployments of the server example —
    ops tooling matching the security posture.
46. **Mutation testing for the tools themselves.** `cfw_mutate.py`
    mutates C; a lighter version mutating analyzer rules or test
    expectations checks that the *toolchain's* tests actually bite.
47. **WASM build experiment.** Compile the `src/cfw` core (minus
    tls/net) to WASM for browser-side parsing demos. Probably conflicts
    with the vision; listed for completeness.

### Integration principles for the portfolio

Whatever gets built, the existing conventions should hold:

- **Stdlib-only Python or POSIX shell.** No third-party runtime/build/
  test deps without an ADR (AGENTS.md). Every tool here is already
  compliant; keep it that way.
- **Never execute C code to analyze it.** The analyzer's "parses source
  text, never compiles" rule is a good template: tools may build and
  run *test binaries*, but analysis tools stay source-level and
  deterministic.
- **Every tool gets tests** under `tests/` (the analyzer's
  `tests/analyzer/` pattern) and a row in
  `docs/security/audit-test-matrix.md` where security-relevant.
- **`--json` is a contract, not a convenience.** Once item 18 lands,
  schema changes are versioned and breaking changes need the same
  migration discipline as public API (AGENTS.md ABI rules applied to
  tool schemas).
- **Gates ratchet, they do not demand perfection.** The
  baseline-file pattern (analyzer findings, coverage floors, mutation
  kill-rate) applies to every new gate: fail on *new* problems, never
  make historical noise unblockable.
- **Docs stay honest.** Each tool README states what it cannot prove,
  like the analyzer's "findings are hypotheses" banner.

## Suggested sequencing

| Horizon | Items | Why first |
| --- | --- | --- |
| Now | 1–3 (triage, baseline, CI) | Unblocks everything; cheapest |
| Next | 4–6 (API modeling, partials, test-map, docs) | Turns noise into signal |
| Then | 7–9 (interprocedural, cfw rules, differential) | The actual differentiator |
| Parallel | 17–21, 28–34 (task runner, JSON/evidence, linters, bench, doctor; pattern lints, hardening/artifact checks, sanitizer matrix, backend conformance, fuzz tooling) | Cheap checks that encode written-down rules; 33 is the only real test of the platform claim |
| Later | 10–16, 22–27 (schema, CBMC bridge, state machines, harness gen, coverage gaps, CI matrix) | Depth and composition |
| Vision | 35–47 (provenance, contracts, certificates, agent skills, perf tooling, interop, process meta, MCP) | Only after the evidence pipeline exists |
