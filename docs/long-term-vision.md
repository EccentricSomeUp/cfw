<!-- SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 -->

# Long-term vision

This document records exploratory directions for `cfw` beyond the staged
phases in `docs/roadmap.md`. Nothing here is a commitment: every item is a
research candidate that would require its own ADR, threat-model review, and
audit pass before implementation. The purpose of this document is to keep
the ambition explicit and to filter future proposals against the same
boundaries that govern the roadmap.

The goal is a framework that competes with — and where possible surpasses —
mainstream web frameworks in other languages on functionality, usability,
security, stability, and performance, while remaining dependency-free C11 at
its core. `docs/prior-art.md` surveys the existing C HTTP libraries and web
frameworks this ambition is measured against.

## Guiding principles

- **Secure core, optional breadth.** The core stays small, auditable, and
  dependency-free. Anything carrying application policy, persistence, or a
  large API surface ships only as an opt-in module or remains an
  application concern.
- **Pluggable backends.** Where a capability needs an external
  implementation (TLS, compression, QUIC, tracing, …), `cfw` defines a
  stable internal contract and ships exactly one best-fit backend first.
  Over time the contract should admit interchangeable backends so
  deployments can choose per environment. Where feasible and responsible,
  an independent in-tree implementation may be offered as an additional,
  explicitly riskier option.
- **Flexibility on the inside, simplicity on the outside.** Implementation
  complexity may grow substantially; the user-facing surface must not.
  Optionality is expressed through modules and build options, never through
  configuration the average user must understand.
- **Verification is a feature.** Assurance claims (audits, fuzzing,
  formal methods, reproducible builds) are part of the product, not
  internal hygiene.

## Assurance and security

- **Formal verification of the wire parser.** Apply bounded model checking
  (for example CBMC) to the HTTP/1.1 parser, chunked decoder, request
  smuggling invariants, and the WebSocket frame state machine. No mainstream
  web framework can credibly claim its wire parser is machine-checked; this
  would be a durable differentiator and a real security gain. The
  explicit-state-machine style already used in `src/cfw/http*` is close to
  verification-friendly.
- **Capability-based request security.** Ship unforgeable, request-scoped
  capability tokens built on `cfw_signed` envelopes so applications can
  pass authority between middleware and handlers without ambient globals.
  Distinct from an authz engine (which stays out of scope): this is a
  primitive, not a policy.
- **Memory-safety-enforced build modes.** Offer optional Clang
  `-fbounds-safety` or Checked-C-compatible build modes, ideally also as a
  supported way for applications to compile against `cfw` headers. Span and
  checked-arithmetic primitives already align with this philosophy; `cfw`
  could become the C framework that makes memory safety opt-in for
  embedders.
- **Deterministic simulation testing.** A virtual-clock + virtual-network
  harness so concurrency, timeout, and shutdown logic is testable
  deterministically. This makes "stability" claims falsifiable rather than
  aspirational.
- **Supply-chain transparency.** Reproducible builds, signed release
  artifacts, published SBOMs, and a public audit ledger linking every
  `audits/` entry to release tags — extending phase 11 from documentation
  into verifiable artifacts.
- **Declarative request-filtering policies.** WAF-style rules — method
  allowlists, header policies, payload-size caps, pattern blocks,
  per-IP/subnet connection budgets, and configurable slowloris defenses —
  expressed as data and enforced in the dispatch pipeline rather than as
  application code. Composes with, but does not replace, the existing
  rate-limit and security-headers modules.
- **Authentication primitives, not policy.** JWT validation, bearer-token
  backends, and mTLS-identity-to-role mapping as opt-in modules built on
  `cfw_signed`/`cfw_crypto`. The authorization-*engine* non-goal stands;
  these are validation primitives applications compose into their own
  policy.
- **Request signing and certificate pinning.** mTLS client-cert pinning,
  request-signing helpers, and a bundled "paranoid mode" preset composing
  security headers, CSRF, size limits, timeouts, and rate limits into one
  opt-in profile.
- **Constant-time toolkit.** Extend `cfw_crypto`/`cfw_codec` into an
  audited constant-time surface (compare, select, decode) and evaluate
  AES-NI/AVX-accelerated paths behind runtime dispatch where the added
  complexity is reviewable.
- **Spec conformance suite.** Auto-generated RFC 9110/9112/7540/6455/9113
  test vectors plus a published conformance badge per release — evidence
  for the assurance claims rather than claims themselves. Overlaps the
  HTTP/1.1 conformance battery in `docs/testing-roadmap.md`; scope it to
  cover HTTP/2, WebSocket, and HPACK too.
- **Spec-as-code parser generation.** llhttp (Node.js's parser) demonstrates
  that describing the HTTP state machine in a higher-level DSL and
  compiling to C via llparse can beat hand-tuned parsers while keeping the
  graph machine-checkable at generation time. Evaluate whether `cfw`'s wire
  parsers should adopt a spec-as-code front end feeding the same frozen-C
  output — a complement or alternative to CBMC harnesses for the parser.
- **Capability sandboxing.** An optional seccomp/pledge-style restriction
  profile for handler processes or plugins (Linux-first), extending the
  "secure core" story to deployments running untrusted code.
- **Crash reporting.** Opt-in minimal backtrace on fatal signals with
  symbolization hints; disabled by default and zero-cost on the hot path.
- **Build attestation manifest.** A machine-readable manifest shipped with
  each binary and release artifact: compiler/toolchain, enabled modules,
  dependency versions, test suites run, supported platforms. Extends
  supply-chain transparency into per-artifact proof so a deployment
  system can reject a binary that does not meet its policy.
- **Verified subset profile.** One small, tightly constrained build
  configuration exercised far more exhaustively than the general build —
  the credible high-assurance profile for security-critical or
  resource-constrained deployments.

## Performance and operations

- **QUIC / HTTP/3.** The modern answer to TCP head-of-line blocking and
  0-RTT. QUIC is a full userspace transport (crypto, loss recovery,
  migration), so this likely means hosting an approved QUIC library behind
  a `cfw` transport contract rather than implementing it in-tree. An ADR
  should decide whether `cfw` hosts QUIC at all versus recommending
  termination upstream.
- **WASM component hosting.** `cfw` as the host runtime for sandboxed
  middleware/plugins (Wasmtime-style). Hot-pluggable middleware without ABI
  risk. Ambitious and genuinely novel for a C framework; the dependency and
  sandboxing implications need careful review.
- **eBPF observability hooks.** An optional Linux module exposing
  connection lifecycle events to eBPF for zero-overhead external monitoring.
- **Embedded/RTOS profile.** `CFW_PROFILE=embedded`: no threads, static
  arena only, no malloc, polling-only — a freestanding-ish build for IoT
  gateways and constrained deployments. Nobody serves this niche well.
- **Pluggable persistence contracts.** Not an ORM or job queue (out of
  scope), but minimal key-value/session-store interfaces so opt-in modules
  (sessions, rate-limit stores, cache) can share one contract.
- **SIMD parsing paths.** SSE4.2/AVX2 with runtime dispatch and a pure-C
  fallback for header parsing, URL decoding, and other measured hot loops.
  Gated on benchmarks proving the win; never required for correctness.
- **Prefork / multi-process workers.** Extend the SO_REUSEPORT +
  fd-passing groundwork (ADRs 0056, 0107, 0108) to true prefork with
  shared-nothing workers for vertical scaling without threads. Per-worker
  arenas and connection migration remain the open tail from phase 13.
- **Per-request arena discipline.** Formalize arena-reset-per-request
  semantics so handlers never free individually — Go-style lifetimes
  without a GC, auditable by construction.
- **Adaptive tuning.** Auto-tune worker count, buffer sizes, and timeouts
  from observed load, with every knob remaining explicitly overridable.
- **Kernel-bypass research.** AF_XDP/DPDK-style raw paths as a bounded
  `cfw_net_raw` moonshot spike only — likely never a supported backend,
  but cheap to evaluate behind the existing net seam.
- **TLS hardening track.** TLS 1.3-only profiles, post-quantum key
  exchange (ML-KEM hybrids), OCSP stapling, certificate-transparency
  integration, and mTLS workload identity (SPIFFE/SPIRE-style ID parsing,
  certificate rotation without listener restart). "Post-quantum-ready by
  default" is a headline claim if it lands.

## Ecosystem and reach

- **Agent-facing interfaces.** Structured machine-readable error catalogs
  (extending the status-code and audit schema work), OpenAPI/AsyncAPI spec
  generation from the route table, and possibly a small agent-tool protocol
  endpoint. Frameworks are increasingly competing on agent ergonomics.
- **Safe language bindings.** Generated headers plus thin Rust/Go/Python
  bindings so the security-critical core is adoptable by ecosystems that
  cannot write C. Bindings must preserve the ownership and lifetime
  contracts exactly; they are generated, never hand-maintained forks.
- **ACME automation.** An ACME client module (HTTPS + JSON — largely
  covered by the existing TLS transport and HTTP client) for
  Let's Encrypt-style certificate issuance and renewal. Large operational
  win, small protocol surface.
- **HTTP caching semantics.** A cache middleware implementing RFC 9111
  correctly the first time: ETag/Last-Modified interplay, `Vary`, `Age`,
  validation and invalidation. Incumbents bolted caching on; `cfw` can make
  it a first-class, correct module.
- **Reverse proxy as a showcase.** The phase-12 proxy module doubles as the
  canonical example of composing client, router, middleware, and TLS —
  documentation value beyond the feature itself.
- **Public interoperability lab.** A place where users submit
  configurations or module combinations and receive reproducible
  compatibility and test results — evidence for the composability
  promise, not just a claim. Pairs naturally with the declarative
  feature manifest and per-profile conformance evidence.
- **Build explorer.** A `cfw` CLI subcommand or web tool that previews a
  capability selection — resulting size, dependencies, permissions,
  platform support, and test coverage — before building. Extends the
  developer CLI idea into the feature-manifest world.

## Protocol and application breadth

- **gRPC server and client.** The HTTP/2 stack already provides framing,
  HPACK, trailers, and bidirectional streams; the open work is proto-file
  loading plus codegen or reflection-based service descriptors. No C
  framework does this well today.
- **Non-HTTP protocol modules.** MQTT, NATS, AMQP, and Redis RESP on the
  same pollset/event-loop core — proof that the framework is not
  HTTP-only. Each is its own ADR with its own audit surface.
- **Server-Sent Events.** Nearly free given pull-style bodies and
  streaming responses; large payoff for dashboards and streaming
  endpoints that few C frameworks bother to support.
- **WebTransport.** A natural pair with QUIC; revisit only after a QUIC
  ADR commits to a transport.
- **Multi-protocol listeners.** Generalize `tls_detect`-style first-byte
  sniffing into pluggable protocol roles on one port — libwebsockets'
  "fallback role" pattern lets a listener serve HTTP plus a second
  protocol when the first bytes match neither. `cfw` already does this
  for cleartext/TLS; extending it to application protocols is a cheap
  capability incumbents ship.
- **WebSocket extension negotiation.** `permessage-deflate` first, behind
  the existing frame codec as an opt-in module — most surveyed incumbents
  treat compression as standard; `cfw` can make it explicit opt-in with
  bounded decompression. Any extension must preserve the codec's
  reassembly bounds.
- **FastCGI / uwsgi / SCGI client mode.** Lets `cfw` sit in front of
  PHP/Python applications as a fast reverse-proxy backend without owning
  their runtimes.
- **Router parity.** Path-pattern matching beyond the current route
  table, host-based virtual hosting, and method+version negotiation —
  decide whether `cfw_route_t` extends or a layer sits above it.
- **Route DSL / configuration-as-code.** A declarative route schema
  compiled at startup into the existing route table; the runtime API
  stays canonical and the DSL is a convenience, never a second router.
- **Reverse-proxy depth.** The ADR 0088–0112 stack already covers pools,
  health checks, retries, load balancing, and HTTP/2 upstreams; remaining
  candidates are consistent-hashing and circuit-breaker policies as
  opt-in schedulers.
- **Long-polling and resumable-upload helpers.** Complements the ADR 0087
  range parsing; protocol state (for example tus) stays application-side
  unless demonstrated demand justifies a module.
- **GraphQL / typed-RPC adapters.** Surfaced by the brainstorm but
  currently explicit non-goals; adopting either requires an intentional
  boundary revision, not a quiet addition.

## Modularity, distribution, and developer experience

- **Feature-composed builds.** CMake object libraries per subsystem
  (`cfw_http2`, `cfw_tls`, `cfw_ws`, `cfw_proxy`) so consumers link only
  what they need; separately versioned satellite components must be
  weighed against the single-ABI policy before any commitment.
- **Declarative feature manifest.** A single manifest per capability —
  dependencies, conflicts, platform requirements, security implications,
  and owning tests — used to *generate* CMake options, documentation,
  and a machine-readable "what this binary contains" capability report.
  Named profiles (`minimal`, `embedded`, `web-app`, `full`) become
  documented, individually tested products rather than piles of flags;
  opaque switch combinations that no test run covers are not supported
  configurations.
- **Capability budgets.** User-declared build constraints — maximum
  binary size, maximum per-connection memory, or forbidden capabilities
  ("no scripting, no filesystem writes") — enforced at configure/build
  time so a selected feature set cannot silently exceed a deployment's
  envelope.
- **Module capability cards.** Every module states what it accesses
  (listeners, filesystem paths, credentials, outbound connections) and
  what it exposes, feeding generated docs and the future sandboxing
  story; "full" must mean "many capabilities available," never "every
  capability enabled insecurely."
- **Module test kit.** A harness third-party module authors can use to
  test lifecycle behavior, malformed input handling, resource cleanup,
  and compatibility against supported core versions — paired with the
  plugin/module ABI work above.
- **Pluggable backend contracts.** TLS providers beyond OpenSSL
  (mbedTLS, wolfSSL, BearSSL), a crypto-provider vtable, and
  session-store backends (cookie/file/SQLite/Redis) behind stable
  internal contracts — one approved backend first, interchangeability as
  the growth path, per the existing policy.
- **Composition root API.** A `cfw_app_t`-style mount surface
  (`cfw_mount_http2(app)`, `cfw_mount_static(app, ".")`) expressing
  opt-in features declaratively, with dead-code elimination for unused
  modules.
- **Single-file distribution.** A `tools/` amalgamation script producing
  `cfw.c`/`cfw.h` for non-CMake embedders, with generated output verified
  against the real build in CI.
- **Plugin/module ABI.** A versioned third-party module interface for
  handlers, middleware, log sinks, and stores. Must respect the frozen
  ABI rules; needs its own ADR before any commitment.
- **Developer CLI.** A `cfw` tool with `init`, `new`, `dev`
  (watch+rebuild+reload), `bench`, `tls cert`, and `doctor` (compiler,
  TLS, and kernel capability checks). Ergonomics is the top adoption
  barrier for C frameworks.
- **Code generation.** A `cfw-gen` tool turning route annotations or an
  IDL into dispatch boilerplate — optional, never required.
- **Language bindings.** Extend the Rust/Go/Python candidate set with
  C++ and possibly Python-via-CFFI or Node-via-N-API; bindings must
  preserve ownership and lifetime contracts exactly and stay generated,
  never hand-maintained forks.
- **Packaging and developer experience.** pkg-config, vcpkg/conan
  recipes, distro packaging, a compile_commands-friendly layout, and an
  examples gallery that CI builds and smoke-tests end to end.
- **Operational surface.** Structured logging sinks (JSON/syslog/file
  rotation), a Prometheus exposition endpoint (histograms and labels
  must respect the no-cardinality-bomb rule), built-in
  health/readiness/liveness middleware, TOML configuration with env
  overrides validated by `cfw doctor`, and opt-in crash backtraces.
- **Explainable decisions.** First-class "why" queries on top of the
  request audit hook: which route matched and why, which policy rejected
  a request, which modules are loaded under what limits. The goal is
  that operators and agents interrogate a running configuration rather
  than guess at it.
- **On-demand diagnostic bundle.** An opt-in, privacy-conscious
  operator artifact — enabled capabilities, route map, resource limits,
  recent configuration changes, health indicators — generated only when
  requested and never exfiltrated by default.
- **Compatibility adapters.** Migration shims for common middleware or
  application conventions so existing services adopt `cfw` incrementally
  instead of all-at-once; adapters are opt-in modules, not core API.
- **Interop proof.** The Autobahn test suite for WebSocket plus
  h2load/wrk/vegeta legs in the benchmark harness, run in CI.
- **Platform expansion.** *BSD, illumos, and macOS kqueue paths behind
  `platform.h`, evaluated per the platform-matrix process.
- **Moonshots.** Capability-secured multi-tenant hosting (per-app
  resource budgets, filesystem jails, syscall filtering), a CDN-style
  cache with surrogate keys (distinct from the RFC 9111 module), and
  rr-compatible time-travel debugging build modes.

## Explicit non-goals

The boundary in `docs/roadmap.md` still applies: no authentication/
authorization policy engines, ORM or persistence policy, templating,
GraphQL/RPC adapters, admin UIs, durable job queues, internationalization,
or CMS/payment/search integrations. Wild ideas that fit are the ones that
extend primitives, transports, assurance, and operability; ideas that embed
application policy do not. Brainstorm items that collide with this list —
templating, GraphQL, typed-RPC, authorization engines — are recorded above
for completeness but require an explicit boundary-revision ADR before any
work begins.

## Evaluation criteria

Any proposal drawing from this document should be assessed on:

1. Does it preserve the "secure core, optional breadth" rule?
2. Does it fit behind an existing or cleanly definable internal contract?
3. Can it be added without breaking the frozen `1.x` ABI (additive only)?
4. Is the dependency story consistent with the pluggable-backend policy —
   one approved backend first, interchangeability as the growth path?
5. Does it have a credible audit and verification plan before merge?
6. If it adds or changes a build option, is it expressed through the
   feature manifest so every advertised configuration has test evidence?
