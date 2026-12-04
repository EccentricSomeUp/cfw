<!-- SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 -->

# Testing strategy

`cfw` uses a custom C test suite rather than an external test framework. CTest is
used only as a portable test runner and does not provide test semantics.

## Test taxonomy

### Unit tests

Purpose: verify individual functions, state machines, parsers, encoders, and
utility logic in isolation.

Location: `tests/unit`

Requirements:

- Deterministic and fast
- No network or filesystem dependence unless explicitly mocked internally
- Cover success, invalid input, boundary values, and error paths

### Integration tests

Purpose: verify interactions between modules such as server lifecycle, router,
request handling, and response generation.

Location: `tests/integration`

Requirements:

- Use loopback or in-process transports where possible
- Avoid flaky timing assumptions
- Clean up sockets, threads, timers, and temporary files reliably

### Security tests

Purpose: verify resistance to malformed input, resource exhaustion, parser
differentials, API misuse, and unsafe edge cases.

Location: `tests/security`

Requirements:

- Treat test inputs as attacker-controlled
- Include malformed, truncated, oversized, and ambiguous inputs
- Verify fail-closed behavior and bounded resource usage

### Regression tests

Purpose: preserve fixes for previously discovered bugs and audit findings.

Requirements:

- Name tests after the defect or audit finding where practical
- Include enough context to understand the original failure mode
- Must fail on the pre-fix implementation when practical

### Fuzz tests

Purpose: explore parser and protocol state spaces with generated inputs.

Requirements:

- Deterministic seeds and reproducible corpus handling
- Sanitizer-compatible builds
- Bounded runtime and resource usage
- Crash artifacts minimized before committing regression cases

### Property tests

Purpose: verify invariants across generated inputs, such as parser/serializer
round trips or bounds preservation.

Requirements:

- Document the property being tested
- Use deterministic generation or recorded seeds
- Avoid assertions that only test the implementation against itself

### Tools vs. tests

`tests/` holds test cases and test-only harnesses whose result is a
per-case pass/fail under CTest. Developer tooling that inspects,
measures, or orchestrates verification without being a test case —
the analyzer, mutation tester, linters, evidence aggregation — lives
under `tools/` (with thin CI entry points in `scripts/`), and a tool's
own unit tests live under `tests/<toolname>/`. The full boundary rule,
current-contents map, and integration model are defined in
`docs/tools-roadmap.md` ("Scope: what belongs in `tests/` vs
`tools/`").

## Current harness

The harness lives in `tests/unit/test_harness.h` and is shared by four
test binaries: `cfw_unit_tests` (unit suites, registered in
`tests/unit/test_main.c`), `cfw_integration_tests` (end-to-end pipeline
over real loopback TCP), `cfw_security_tests` (request-smuggling and
framing-abuse regressions), and `cfw_sim_tests` (deterministic
virtual-network scenarios under `tests/sim/`, ADR 0121 Phase A). A
fifth binary, `cfw_cpp_consumer`, is a standalone C++ header/link
smoke test built when a C++ compiler is available.

Useful commands:

```sh
./build/debug/tests/cfw_unit_tests --list
./build/debug/tests/cfw_unit_tests --filter status
./build/debug/tests/cfw_integration_tests
./build/debug/tests/cfw_security_tests
ctest --preset debug --output-on-failure
ctest --preset sanitizers --output-on-failure
```

### Quick inner-loop tier

The `quick` preset builds the same Debug configuration minus the
examples (`CFW_BUILD_EXAMPLES=OFF`), which is the bulk of link time:

```sh
cmake --preset quick && cmake --build --preset quick
ctest --preset quick -R 'cfw_(unit|security)' --output-on-failure
```

`ctest -R` narrows to the unit and security binaries (~30s) and skips
the integration, pollset-variant, and install-smoke legs; the full
`debug` preset run remains the merge gate.

`cfw_unit_tests` also replays the adversarial corpus in `tests/fuzz/corpus`
(see `tests/fuzz/README.md`) and, when a C++ compiler is available, builds a
`cfw_cpp_consumer` test proving the public headers compile as C++. The
`cfw_install_smoke` CTest case installs into a scratch prefix and builds a
`find_package(cfw)` consumer against it. `cfw_pollset_poll_tests` runs the
pollset suite against the `poll()` fallback backend on every non-Windows
build via the test-only `CFW_POLLF_BACKEND=poll` override, so the non-epoll
path is verified even on Linux. Object-only compile fixtures additionally
force the `epoll`, `kqueue` (against a stub `<sys/event.h>` on hosts
without one), `poll`, and `none` backend selections so every `#if` branch
in `pollset.c` is compiled on every host (ADR 0053).

## Targeted test selection

`cfw_unit_tests --filter TEXT` is a case-sensitive substring match
against both the suite name and the case name (`tests/unit/test_main.c`),
so a single token usually selects a whole suite:

```sh
./build/debug/tests/cfw_unit_tests --filter http2        # all http2_* suites
./build/debug/tests/cfw_unit_tests --filter http_proxy   # one suite
./build/debug/tests/cfw_security_tests --filter smuggling
./build/debug/tests/cfw_integration_tests --filter chaos  # case-name substring
./build/debug/tests/cfw_sim_tests --filter sim_conn       # virtual-network scenarios
```

Use the change→test map below for quick local iteration; the full
`ctest --preset <preset>` run remains the merge gate. Filters compose
with the suite prefix shown in `--list` output.

`scripts/cfw-test-map.sh [file ...]` automates this table: given changed
paths (or the working-tree diff with no args) it prints the narrowest
suggested commands — unit filters, `cfw_security_tests`, filtered
`cfw_integration_tests` legs (`chaos_*`, `client_*`, `integration_*`,
`ws_client_*` case-name prefixes), `cfw_sim_tests` for HTTP/1.x
connection-layer changes, fuzz corpus replay targets, and the
differential oracle for HTTP/1.x parser changes. Build files and public
headers (`CMakeLists.txt`, `include/cfw/cfw.h`, presets) escalate to
the full suite automatically.

Quick inner-loop tier (unit + security only, no TLS, no fuzz replay):

```sh
cmake --preset debug && cmake --build --preset debug
./build/debug/tests/cfw_unit_tests --filter <area>
./build/debug/tests/cfw_security_tests
```

| Changed area | Quick filter(s) | Also run |
| --- | --- | --- |
| `src/cfw/http*.c`, `include/cfw/http*.h` | `http`, `http1`, `http2`, `hpack` | `cfw_security_tests`, `cfw_integration_tests` |
| `src/cfw/http_proxy.c`, `http_async.c`, `http2_client*` | `http_proxy`, `http_async`, `http2_client` | `cfw_integration_tests` |
| `src/cfw/server.c`, `dispatch.c`, `route.c`, `static.c` | `server`, `dispatch`, `route`, `static` | `cfw_integration_tests` |
| `src/cfw/tls.c`, `ws*.c` | `tls`, `ws` | `debug-tls` preset, `cfw_integration_tests` |
| `src/cfw/net.c`, `pollset.c`, `fd.c`, `thread.c`, `sync.c` | `net`, `pollset`, `fd`, `thread`, `sync` | `tsan` preset for concurrency changes |
| `src/cfw/{buffer,span,strview,codec,checked_arithmetic}.c` | same-named suites | `sanitizers` preset |
| Public headers / ABI | `version`, `cpp_consumer`, `install_smoke` | `shared` preset |
| `tests/` harness only | affected suite filter | full `cfw_unit` once |

A manual benchmark binary, `cfw_bench` (POSIX builds only, not a CTest
case), measures single-connection keep-alive throughput against a live
`cfw_server_t`: `./build/release/tests/cfw_bench [requests] [warmup]`.
Use it for relative comparisons between builds on the same machine.
`scripts/cfw-bench-check.sh [bench-binary]` turns it into a budget
gate: it runs the benchmark and fails when req/s drops below
`CFW_BENCH_MIN_RPS` (default 8000 — a catastrophe tripwire, not a
precision benchmark). The `bench` CI job runs it with a conservative
5000 req/s floor tuned for shared runners.

`scripts/cfw-abi-check.sh [baseline-ref]` enforces the additive-only
ABI rule from `docs/api-stability.md`: it builds `libcfw` as a shared
library at HEAD and at the newest release tag (default baseline), then
fails if any baseline-exported dynamic symbol was removed or changed
type. Run it before merging anything that touches public headers or
visibility; it is also a CI job on Ubuntu.

The Python static analyzer under `tools/analyzer/` has its own
stdlib-only unittest suite (it analyzes fixture strings and never
compiles or executes C code):

```sh
python3 -m unittest tests.analyzer.test_cfw_analyze -v
```

Its roadmap — findings triage, baseline ratcheting, CI gating, and
longer-term interprocedural/cfw-contract rules — is recorded in
`docs/tools-roadmap.md`.

`scripts/cfw-analyze.sh` is the ratchet gate: it scans `src/cfw` and
`include/cfw` against `tools/analyzer/baseline.txt` (triaged findings
with
per-entry justification) and fails only on *new* findings. It runs in
seconds and is the suggested inner-loop check for any `src/cfw`
change via `scripts/cfw-test-map.sh`. The baseline may only shrink —
regenerate it with `scripts/cfw-analyze.sh --update-baseline
tools/analyzer/baseline.txt` after intentional triage, then delete
stale entries.

## Continuous integration

`.github/workflows/ci.yml` runs every configure preset (debug, release,
sanitizers, tsan, shared, debug-tls) on Ubuntu; macOS runs the same set
except `tsan` (Clang-only, Ubuntu-verified) and `debug-tls` (needs
OpenSSL 3). The macOS leg exercises the
native `kqueue` backend that Linux's `epoll` selection never touches;
the `poll()` fallback is covered on every POSIX host by
`cfw_pollset_poll_tests`. A dedicated `abi` job diffs the shared
library's exported symbols against the latest release tag via
`scripts/cfw-abi-check.sh`, and `tls-interop` runs
`scripts/cfw-tls-interop.sh` — an `openssl s_client` battery against a
live TLS server covering version negotiation, ALPN, resumption, and
certificate verification. A `coverage` job builds the `coverage`
preset (Clang source-based coverage), runs ctest under
`-fprofile-instr-generate`, and emits an llvm-cov line/region/branch
report; reproduce locally with `scripts/cfw-coverage.sh`. The same
job enforces ratchet floors via `CFW_COV_MIN_REGION`,
`CFW_COV_MIN_LINE`, `CFW_COV_MIN_BRANCH`, and
`CFW_COV_MIN_FUNCTION` — set ~3 points below the reviewed baseline so
test churn passes but real coverage regressions fail. Raise floors as
coverage improves; never lower them to make a change pass.

Aspirational directions for deepening the suite — fuzzing maturity,
chaos/fault-injection testing, property-based and metamorphic oracles,
deterministic simulation, mutation testing, and targeted test selection —
are recorded in `docs/testing-roadmap.md`.

### Soak

`scripts/cfw-soak.sh [build-dir] [bench-requests] [rounds]` runs the
sanitizer-instrumented ctest suite once, then drives `cfw_bench`
through sustained keep-alive traffic under ASan/UBSan/LSan so
allocator behavior the short suites miss surfaces (LSan runs at every
process exit). It is a nightly/manual CI job (`soak`, cron +
`workflow_dispatch`), not a per-commit gate — locally:

```sh
cmake --preset sanitizers && cmake --build --preset sanitizers
scripts/cfw-soak.sh build/sanitizers 500000 3
```

## Mutation testing

`tools/mutation/cfw_mutate.py` is a stdlib-only source mutator: it
flips comparison and logical operators in `src/cfw/*.c` one site at
a time, rebuilds `cfw_unit_tests` incrementally, and runs the unit
suite (or a per-file filter subset) as the kill oracle. It reports
killed / survived / invalid / timeout per file plus a total kill
rate — a direct measure of whether the suite actually exercises the
mutated logic, complementing line coverage.

```sh
python3 tools/mutation/cfw_mutate.py                     # default file set
python3 tools/mutation/cfw_mutate.py --list --files src/cfw/http1.c
python3 tools/mutation/cfw_mutate.py --files src/cfw/http.c \
    --max-per-file 20 --json /tmp/mutants.json
```

It is not a per-commit CI gate — expect ~30-60s per mutant. The
nightly/manual `mutation` CI job runs a bounded sample
(`--max-per-file 8`) across the parser/dispatch core and uploads the
JSON report as an artifact. The mutator edits `src/cfw` files in
place while running: do not run it concurrently with other builds or
test runs, and never while you have uncommitted work you haven't
reviewed (it restores each file after every mutant, but a killed run
could leave one applied — `git diff` will show it). Run it before
releases or after changing parser- and security-critical code, and
investigate SURVIVED mutants: each one is either an untested path or
a test asserting the wrong thing. TIMEOUT counts as detected (a hang
is a found bug); INVALID means the mutant did not compile and is
excluded from the rate.

## Coverage and sanitizer expectations

- Debug builds are the default correctness configuration.
- Sanitizer builds enable ASan and UBSan where supported; the `tsan`
  preset (Clang only) enables ThreadSanitizer for data-race detection
  and cannot be combined with `CFW_ENABLE_SANITIZERS`.
- Coverage measurement may be added later without external test dependencies.
- Every memory-safety-sensitive module should have sanitizer and fuzz coverage
  proportional to parser complexity and exposure.
