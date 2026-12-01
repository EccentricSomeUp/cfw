<!-- SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 -->

# Roadmap

This roadmap is intentionally staged. Each phase requires planning, tests,
security review, and audit evidence before proceeding.

## Phase 0: Repository bootstrap

- [x] Establish license, C11 target, `cfw_` API prefix, and dependency policy
- [x] Add CMake build, presets, install rules, and package config
- [x] Add custom test harness and initial unit tests
- [x] Add development, testing, security, and audit documentation

## Phase 1: Core primitives

- [x] Status codes and error propagation conventions
- [x] Version and ABI policy enforcement
- [x] Allocation policy and checked arithmetic helpers
- [x] Buffer, string, span, and memory-region abstractions
- [x] Time, duration, and timeout primitives
- [x] Logging facade with rate limiting and redaction rules

Exit criteria: memory-safe core utilities with unit, sanitizer, and misuse
tests.

## Phase 2: Platform abstraction

- [x] Platform capability detection
- [x] Socket, poll/epoll/kqueue/IOCP abstraction design (epoll, kqueue,
  and poll implemented internally — ADR 0052; Windows Winsock + WSAPoll
  socket/pollset layer implemented — ADR 0072; IOCP deferred, server
  port pending)
- [x] File descriptor/handle ownership rules
- [x] Threading, mutex, and condition-variable primitives — met
  (`cfw/sync.h` mutex/condvar, ADR 0050; `cfw/thread.h` spawn/join/
  detach, ADR 0051)
- [x] Clock, random source, and filesystem boundaries

Exit criteria: documented platform matrix and portable internal APIs.

## Phase 3: Transport and HTTP

- [x] Socket lifecycle and connection management
- [x] HTTP/1.1 request parser and serializer
- [x] Header normalization and validation rules
- [x] Request smuggling resistance
- [x] Body framing, limits, and streaming strategy
- [x] Keep-alive, pipelining, and graceful shutdown behavior

Exit criteria: fuzzed parser (deterministic mutation suite under
sanitizers), protocol security tests (smuggling/framing/limit cases), and
bounded resource behavior (head/body/pending caps) — met.

## Phase 4: Routing and middleware

- Route table design and matching semantics — met (ADR 0026)
- Path parameter extraction — met
- Middleware ordering and cancellation — met (ADR 0027)
- Error handling and response pipeline — met (ADR 0027)
- Extensibility hooks for applications and plugins — met (ADR 0028)

Exit criteria met: API stability review (match.ex binding contract
documented; response-head NULL-header edge fixed) and end-to-end
integration tests over real loopback TCP
(tests/integration/test_http_pipeline.c).

## Phase 5: Server lifecycle

- Configuration model — met (ADR 0029)
- Listener management — met (ADR 0029; getaddrinfo listen hosts)
- Connection limits and timeouts — met (ADR 0029)
- Graceful start/stop/reload behavior — start/stop met; hot reload
  deferred (rebuild server instance; SIGHUP is app policy)
- Operational logging and diagnostics — met (counters, optional
  logger events, and per-request completion audit hook; ADR 0055)

Exit criteria met: bounded soak test (server_soak) and DoS
audit (audits/2026-11-26-http-server-dos-audit.md) with three fixes.

## Phase 6: Optional TLS boundary

- Decide whether TLS is in scope — decided: optional module, not core
  (ADR 0030); cleartext transport by default
- Dependency approval — met: OpenSSL 3.x approved as the optional TLS
  backend (ADR 0057)
- Boundary preserved: `cfw_http1_conn_t`/`cfw_server_t` consume an
  established byte stream; `cfw_tls` (`cfw/tls.h`) provides the
  nonblocking TLS transport below them
- `cfw_tls` transport module — met (context + nonblocking conn,
  handshake/read/write/shutdown, want-direction hints, peer
  verification; unit-tested over socketpairs)
- `cfw_server_t` TLS listener integration — met (ADR 0058): optional
  `cfw_http1_transport_t` seam in `cfw_http1_conn_t` plus
  `cfw_server_options_t.tls_ctx`, which handshakes each accepted
  connection before HTTP parsing. Unit-tested end-to-end
- TLS follow-ups — ALPN met (ADR 0060), peer-cert DER access met,
  mixed cleartext/TLS listeners met (ADR 0061), session resumption
  met (ADR 0062), authZ plumbing met (ADR 0063: `req->tls_conn`
  exposes the session to handlers/middleware)

Exit criteria: scope decision recorded (ADR 0030), dependency
approved (ADR 0057), transport module implemented and tested;
server integration met (ADR 0058) and the cryptographic/transport
audit of the integration path is met
(audits/2026-11-27-openssl-tls-audit.md,
audits/2026-11-28-transport-seam-tls-server-audit.md,
audits/2026-11-28-mixed-tls-listener-audit.md,
audits/2026-11-27-tls-error-queue-isolation-audit.md).

## Phase 7: Hardening and 1.0 readiness

- Full audit catalog pass — met (audits/2026-11-26-1.0-readiness-audit.md)
- ABI/API freeze review — met (docs/api-stability.md; API/ABI frozen at
  the `1.0.0` tag; earlier `0.x` tags remain unfrozen)
- Platform matrix verification — met (docs/platform-matrix.md updated to
  implemented state)
- Fuzz corpus stabilization — met (adversarial seeds added:
  framing conflicts, bare LF, obs-fold, chunked extensions,
  upgrade smuggling)
- Documentation and migration completeness — met (README quickstart and
  minimal-server example; no migration guide was needed for the `1.0.0`
  transition)

## Post-1.0 direction

The phases below are candidates, not commitments. Each requires a planning
decision record recording scope before implementation, consistent with
ADR 0030 (TLS shipped as an optional module rather than core). The guiding
rule is "secure core, optional breadth": the core stays small and
dependency-free; anything carrying application policy, persistence, or a
large API surface ships only as an opt-in module or remains an application
concern.

### Phase 8: Request pipeline and validation helpers

- Request-ID/correlation hooks in the dispatch pipeline so applications
  can propagate context across handlers and logs — met (ADR 0079:
  `cfw_request_t.request_id`, adopt/generate/echo options, transport
  copy-out, and `cfw_request_record_t.request_id` on the audit hook)
- Declarative, bounds-checked request validation helpers (parameters,
  headers, body fields) as an opt-in module; validation stays
  syntax-level — business rules remain application code — met (ADR
  0080: `cfw/validate.h` rule lists, bounded integer validators, and
  query/form-field extraction over explicit caller scratch)
- Standard error-response helpers so applications emit consistent,
  non-leaking failures instead of ad-hoc error bodies — met (ADR 0079:
  `cfw/error_response.h`, `cfw_error_respond`/`_json` plus ready-made
  `cfw_dispatch_error_fn` implementations)
- Security-headers middleware module (CSP, frame, nosniff, referrer)
  with per-route opt-out and clear guidance that browser headers do not
  apply indiscriminately to non-browser API responses — met (ADR 0079:
  `cfw/security_headers.h`, `cfw_sec_headers_middleware`)

### Phase 9: Application-facing security primitives — met (ADR 0081)

- Session/token issuance helpers built on `cfw_signed` + `cfw_cookie`
  (rotation, expiry, fixation-resistant issuance) as an opt-in module —
  met (`cfw/session.h`: canonical `{expires, subject}` signed payloads,
  `cfw_session_id_generate`, Set-Cookie render/extract helpers)
- CSRF helper pairing the signed-token primitive with documented cookie
  policies for cookie-authenticated state changes — met (`cfw/csrf.h`:
  context-bound signed tokens with nonce+expiry, double-submit verify,
  readable-cookie helpers)
- Rate-limiting primitives with documented per-instance vs. shared-store
  semantics; the framework must not label per-instance limits as global —
  met (`cfw/ratelimit.h`: fixed-size token-bucket table, LRU eviction,
  documented per-instance/SO_REUSEPORT semantics)

### Phase 10: Observability and operations — met (ADR 0082)

- Structured request/trace context hooks for correlating logs, metrics,
  and audit events across a request lifecycle — met (ADR 0079 request
  IDs + `cfw/trace.h` W3C traceparent helpers + `docs/operations.md`
  correlation pattern)
- Metrics interface with stable naming guidance and defaults that avoid
  high-cardinality labels (no raw IDs, tokens, or arbitrary paths) — met
  (`cfw/metrics.h` bounded registry, no label API, `cfw_metrics_http_*`
  fixed series)
- Liveness/readiness guidance in deployment docs: readiness may depend on
  subsystems; liveness must not restart-loop on dependency outages — met
  (`docs/operations.md`)
- Audit-event schema extension building on the ADR 0055 completion hook —
  met (`cfw_request_record_t.route_pattern` via `cfw_route_pattern()` +
  `cfw_dispatch_request_ex2`)

### Phase 11: Supply chain and verification — met (ADR 0083)

- SBOM generation and build-provenance documentation for releases — met
  (`scripts/cfw-sbom.sh` emits deterministic CycloneDX 1.5; the release
  workflow attaches `sbom.cdx.json` to each GitHub release)
- Published vulnerability-reporting channel and supported-version policy —
  met (`SECURITY.md`: GitHub Security Advisories channel, 7-day ack /
  30-day assessment targets, latest-minor + 6-month previous-minor
  support window)
- Optional mapping of `docs/security/audit-catalog.md` entries to a named
  external standard (for example a pinned OWASP ASVS version) with an
  explicit selected requirement subset, so verification claims cite a
  standard rather than an informal checklist — met
  (`docs/security/standards-mapping.md` pins OWASP ASVS 5.0.0, maps all
  ten catalog audits to `v5.0.0-N.N.N` references, and marks
  application-side chapters explicitly)

### Phase 12: Protocol breadth

Candidates, each gated on its own ADR and audit pass:

- Declarative per-route body-size and content-type policy extending the
  phase-8 validation helpers — met (ADR 0084:
  `cfw_dispatch_add_route_policy` + `cfw_route_policy_t`, 413/415 via
  the dispatch error handler, `cfw_content_type_essence` shared with
  `CFW_VALIDATE_CONTENT_TYPE`)
- HTTP/2 server support (h2c and TLS ALPN) as an opt-in module —
  met (ADR 0089, all phases landed): HPACK + frame codec, connection
  state machine with flow control, `cfw_http2_app` dispatch adapter
  sharing the existing pipeline, and `cfw_server_options_t.http2`
  server wiring (ALPN "h2" for TLS, prior-knowledge preface sniff
  and RFC 7540 §3.2 `Upgrade: h2c` for cleartext — ADR 0109).
  Remaining deferred items are closed: server push descoped
  (ADR 0114) and stream priority descoped (ADR 0115). HTTP/2 proxy
  upstreams are met under ADR 0112; client response trailers are
  met under ADR 0113; the connection-level `cfw_http2_client_conn_t`
  and multiplexed event client `cfw_http2_client_t` landed under
  ADR 0111 phases A and B.
- Response compression: start with precompressed static assets
  (`.br`/`.gz` variants negotiated via `Accept-Encoding`) as the cheap,
  safe path; a dynamic-compression backend (zlib or equivalent) is a
  separate optional dependency decision — met for the precompressed
  path (ADR 0085: `cfw_static_options_t.precompressed`, br/gzip
  negotiation with q=0 and wildcard handling, Content-Encoding + Vary);
  dynamic compression met under ADR 0119 (optional zlib module,
  gzip-only, server opt-in)
- HTTP/1.1 polish: HEAD/ETag consistency audit — audited and
  consistent (HEAD mirrors GET framing and Content-Length decisions
  in `cfw_dispatch_response_head_format`; static ETag is
  per-representation including precompressed variants; covered by
  existing tests). Resumable/ranged uploads — met for the framework
  layer (ADR 0087: `cfw_http_content_range_parse` + operations-doc
  pattern; upload-state storage stays application-side). The
  connection-coalescing groundwork shared with HTTP/2 is closed —
  the shipped h2 stack provides coalescing natively (ADR 0117).
- Graceful reload — met for SO_REUSEPORT platforms (ADR 0086:
  documented drain + new-worker-first orchestration in
  `docs/operations.md`; in-process drain already provided by
  `cfw_server_stop`/`drain_timeout`/`connection_count`). Listener FD
  transfer for non-REUSEPORT platforms (Windows) is explicitly
  deferred to its own ADR.
- Reverse proxy / upstream module — met at L4 (ADR 0088:
  `cfw/proxy.h`, protocol-agnostic TCP splice with round-robin
  upstreams, connect-failover, bounded arena memory, and
  `connect_timeout`/`idle_timeout`). The prerequisite landed as
  `cfw/http_async.h` (ADR 0094, `cfw_http_async_client_t`). L7 reverse proxy landed as
  `cfw/http_proxy.h` (ADR 0096, `cfw_http_proxy_t`: round-robin
  upstreams, header rewriting, XFF, bounded buffering). Response
  streaming landed on top (ADR 0097: head/body sink callbacks with
  backpressure on the async client, incremental relay with framing
  translation in the proxy). Upstream scheduling landed too:
  least-connections (ADR 0098) and reactive failure-based health
  with cooldown (ADR 0099). Request-body streaming landed too
  (ADR 0100: pull-style `body_source` on the async client and
  head-time dispatch with a bounded decoded-body queue in the
  proxy). Active L7 health probes landed too (ADR 0101: opt-in
  `health_check_path` probing through the shared async client,
  feeding the ADR 0099 cooldown with proactive recovery).
  Upgrade/WebSocket passthrough landed too (ADR 0102:
  `upgrade_protocol` detach on the async client plus a bidirectional
  splice tunnel in the proxy, cleartext or TLS on either leg).
  HTTP/2 upstreams landed too (ADR 0112: per-upstream `use_http2`
  multiplexing through the shared h2 client while retaining h1
  upgrade support where required).
- Declarative per-route body-size and content-type policy extending the
  phase-8 validation helpers.

### Phase 13: Performance and operational depth

- `io_uring` pollset backend (Linux-only, opt-in build) behind the
  existing platform seam, following the epoll/kqueue/WSAPoll precedent
  — met (ADR 0091: `CFW_POLLF_BACKEND=iouring` readiness-only backend
  with `IORING_SETUP_SQPOLL`-free submission, tested by
  `cfw_pollset_iouring_tests`).
- kTLS offload behind the `cfw_tls` boundary where the kernel supports
  it, reducing per-byte TLS cost for high-throughput deployments —
  met for the record-crypto path (ADR 0093: opt-in
  `cfw_tls_ctx_options_t.ktls`, best-effort engagement reported via
  `cfw_tls_conn_ktls_offload`) and for zero-copy file bodies
  (ADR 0105: `cfw_tls_sendfile`/`SSL_sendfile` under
  `CFW_TLS_KTLS_TX`).
- Zero-copy static-file paths (sendfile/splice on Linux, equivalent
  platform calls elsewhere) inside the existing stream-slot model —
  met for sendfile (ADR 0090 cleartext, ADR 0105 kTLS-offloaded TLS);
  kernel splice descoped (ADR 0116) — sendfile covers the goal.
- Multi-worker hardening: per-worker memory arenas, connection
  migration between workers, and SCM_RIGHTS/PIDfd listener handoff for
  zero-downtime reloads — listener handoff landed (ADR 0107 fd-pass
  transport + ADR 0108 `cfw_server_init_fd` adoption, documented in
  `docs/operations.md`); per-worker arenas and connection migration
  descoped (ADR 0118).
- Structured tracing export compatible with OTLP/HTTP semantics —
  met by design (ADR 0092: `cfw/tracer.h` bounded span tracer with
  OTLP-aligned kinds/status/timestamps/attributes; the exporter
  itself remains an application concern per the roadmap wording).
- Predeclared metrics registry with fixed label sets, extending the
  phase-10 interface so exposition helpers cannot introduce
  cardinality bombs — met (ADR 0082: bounded integer-id registry,
  `cfw_metrics_http_t` predeclared instruments, no label strings).
- Bounds-checked configuration parsing helper so applications do not
  hand-roll argv/env parsing per deployment — met (ADR 0103:
  `cfw_config_argv_*`/`cfw_config_env_*` helpers composing with the
  existing scalar parsers).
- Reproducible in-repo benchmark suite (`wrk`-style) with published
  numbers against comparable servers on identical hardware — met
  (`tests/bench/bench_server.c` + `docs/benchmarks.md` published
  baseline numbers; comparable-server runs remain a per-hardware
  exercise).

## The 2.0.0 line

`v2.0.0` is planned as a MAJOR release per `docs/api-stability.md`: it
permits breaking API/ABI changes (`CFW_ABI_VERSION` → 2,
`SOVERSION` → 2) provided each break is justified by ADR and ships with
changelog migration notes. The phases below close the remaining `1.x`
tail, build the assurance infrastructure from `docs/testing-roadmap.md`,
add verification depth, and select `2.0.0` feature scope from
`docs/long-term-vision.md`. As with every phase, each item requires its
own ADR and audit pass before implementation.

### Phase 14: Close the 1.x tail

Resolve every open Phase 12/13 item with an explicit ADR each — either
implement or formally descope with rationale:

- HTTP/2 server push — descoped (ADR 0114: RFC 9113 deprecates push;
  `103 Early Hints` is the supported replacement path if needed).
- HTTP/2 stream priority — descoped (ADR 0115: RFC 9113 deprecates
  RFC 7540 priorities; RFC 9218 scheduling hints may be revisited by
  a future ADR if profiling demands them).
- Dynamic response compression backend — implemented (ADR 0119:
  optional `CFW_ENABLE_ZLIB` module mirroring the TLS dependency
  pattern; gzip-only, server-level opt-in, 1 KiB default threshold).
  The precompressed path (ADR 0085) stays regardless.
- Per-worker memory arenas and connection migration between workers —
  descoped (ADR 0118: per-request allocations already use the dispatch
  arena and per-connection allocations are accept-time amortized;
  migration has no consumer now that listener FD handoff landed).
- Kernel splice (`splice(2)`/`sendfile` family) — descoped (ADR 0116:
  sendfile already provides file-to-socket zero-copy on all supported
  platforms, including the kTLS path; splice adds a pipe and a second
  flow-control domain for no measured gain).
- Windows parity — IOCP pollset backend implemented (ADR 0120:
  opt-in via `CFW_ENABLE_IOCP=ON`, verified by the `windows-iocp`
  CI leg; WSAPoll remains the default pending a benchmark-driven
  default flip). Windows listener-FD transfer landed (ADR 0122:
  `cfw_fd_pass_send_to`/`WSADuplicateSocket` + `WSAPROTOCOL_INFO`
  framing, closing the deferred ADR 0086 reload gap).
- Connection-coalescing groundwork shared with HTTP/2, deferred from
  Phase 12 — closed by decision (ADR 0117: the h2 server multiplexes
  streams per connection and the h2 client pools upstream connections,
  so coalescing is inherent; no HTTP/1.1-side groundwork was needed).

### Phase 15: Assurance infrastructure

The "first" and "then" items from `docs/testing-roadmap.md`:

- Fuzz CI job — met for the smoke tier (ADR 0077: per-target libFuzzer
  jobs on Ubuntu plus a Windows corpus-replay leg under ASan). Corpus
  merge across sanitizer presets and coverage reporting remain open.
- Differential parser oracle comparing `cfw` HTTP/1.x/2 framing and
  chunked decoding against a reference implementation (h11/llhttp or
  equivalent) — HTTP/1.x landed (`tests/differential/http1_diff.py`),
  HTTP/2 landed (`tests/differential/h2_diff.py` against python-h2).
- Deterministic fake-TLS transport so the full HTTP+TLS path is
  fuzzable without live OpenSSL dependencies.
- Chaos suite extensions: packet drop/reorder, EAGAIN injection, and
  TLS handshake/read/write failure legs.
- TLS interop battery covering ALPN, resumption, kTLS engagement, and
  error-path behavior across supported OpenSSL versions.
- Mutation testing and branch-coverage gates.
- Audit-catalog→test matrix mapping every
  `docs/security/audit-catalog.md` entry to covering tests — met
  (`docs/security/audit-test-matrix.md`).
- Targeted test selection — met at the documentation level
  (`docs/process/testing.md` "Targeted test selection": `--filter`
  usage plus a change→test map so local runs scale with the diff;
  preset tiers already exist as debug/release/sanitizers/tsan/
  shared/debug-tls). Finer-grained per-module binaries remain a
  possible future optimization.

### Phase 16: Verification depth

The "mid-term" and differentiator items from `docs/testing-roadmap.md`:

- Virtual clock + virtual network simulation harness making
  concurrency, timeout, and shutdown logic deterministically testable
  (long-term vision: "deterministic simulation testing").
- Stateful event-sequence fuzzing of connection and server state
  machines.
- CBMC bounded model checking of the HTTP/1.1 parser, chunked decoder,
  request-smuggling invariants, and WebSocket frame state machine —
  the flagship "machine-checked wire parser" differentiator.
- HTTP/1.1 conformance battery and differential server testing against
  a reference server.
- Real-traffic corpus harvested from recorded (anonymized) production
  captures.
- Soak/performance-budget gates wired into CI, flake management policy,
  and cross-compile legs in the platform matrix. ABI-drift testing is
  met (`scripts/cfw-abi-check.sh` + `abi` CI job: shared-library symbol
  diff against the latest release tag).

### Phase 17: 2.0.0 scope selection

ADR-gated picks from `docs/long-term-vision.md`. Likely candidates:

- RFC 9111 HTTP caching module (ETag/Last-Modified, `Vary`, `Age`,
  validation/invalidation).
- ACME client module (HTTPS + JSON issuance and renewal).
- Capability tokens built on `cfw_signed` for request-scoped authority.
- Opt-in memory-safety build modes (Clang `-fbounds-safety` /
  Checked-C-compatible headers).
- Agent-facing interfaces: machine-readable error catalog and
  OpenAPI/AsyncAPI generation from the route table.
- Safe language bindings (generated Rust/Go/Python thin bindings).
- Supply-chain transparency extension: reproducible builds, signed
  release artifacts, public audit ledger.
- Embedded profile (`CFW_PROFILE=embedded`: no threads, static arena,
  polling-only) and pluggable persistence contracts — evaluate against
  the "secure core" boundary before committing.
- Protocol breadth spikes from the extended vision doc: Server-Sent
  Events, a gRPC feasibility study on the existing HTTP/2 stack, and
  non-HTTP protocol modules (MQTT/RESP-class) on the pollset core.
- Developer-experience candidates: `cfw` CLI (`init`/`dev`/`bench`/
  `doctor`), `cfw-gen` codegen, and single-file amalgamation — evaluate
  maintenance cost against adoption benefit.
- Modularity candidates: feature-composed CMake object libraries,
  pluggable TLS/crypto/session-store backends, a composition-root mount
  API, and a versioned plugin ABI — each gated on its own ADR.
- Security-surface candidates: declarative WAF-style request filtering,
  authN primitives (JWT/mTLS identity), request signing/cert pinning,
  and the "paranoid mode" preset — primitives only, no policy engines.
- QUIC/HTTP3, WASM middleware hosting, and eBPF hooks remain research
  spikes unless an ADR commits them; each carries dependency and
  sandboxing review obligations.

### Phase 18: 2.0.0 release

- Deprecation cleanup: removals permitted only in a major release, each
  with a changelog migration note per `docs/api-stability.md`.
- Full audit-catalog pass plus security review of every breaking change.
- ABI review: bump `CFW_ABI_VERSION` to 2 and `SOVERSION` to 2, update
  `docs/api-stability.md`, `docs/platform-matrix.md`, and all module
  docs for changed contracts.
- Release via `scripts/cfw-release.sh` only; changelog `## [2.0.0]`
  section with migration guide for every removed or changed API.

### Long-horizon directions

Test-suite depth beyond the current harness — differential fuzzing,
chaos injection, deterministic simulation, mutation testing, and formal
verification of the wire parsers — is tracked in
`docs/testing-roadmap.md`. Beyond the staged phases above,
`docs/long-term-vision.md` records
exploratory directions — formal verification of the wire parser,
capability-based request security, opt-in memory-safety build modes,
WASM middleware hosting, embedded profiles, and agent-facing interfaces.
These are research candidates, not commitments; each would require the
same ADR + audit discipline before any code lands.

### Explicitly out of framework scope

The following are application-layer concerns. `cfw` provides primitives
(signed tokens, crypto, sockets, parsers, static-file confinement) but
will not grow built-in: authentication/authorization policy engines,
multi-tenancy enforcement, database/ORM tooling, templating, GraphQL/RPC
adapters, admin UIs, durable job queues, internationalization, and
payment/CMS/search integrations. If a demonstrated need arises, an ADR
may propose an opt-in module; it must remain dependency-free C11 or
justify a newly approved dependency.
