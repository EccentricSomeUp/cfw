<!-- SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 -->

# Prior art: C/C++ HTTP servers, libraries, and web frameworks

This document records a survey of the other projects in `cfw`'s space —
embeddable C HTTP servers/libraries, standalone C web servers,
C++ application frameworks, and parser/tooling references — and
aggregates the union of their capabilities. It exists so that feature
proposals can be checked against what incumbents already do, and so that
`cfw`'s differentiators (assurance, verification, composability) are argued
against real alternatives rather than imagined ones.

This is descriptive research, not a commitment: nothing here implies `cfw`
should implement every listed capability. Items that touch the explicit
non-goals in `docs/long-term-vision.md` (authz engines, templating,
GraphQL/RPC, admin UIs, CMS/payment/search) remain out of scope regardless
of what these projects offer.

Claims below were verified against project sources in December 2026;
feature maturity varies by release and should be re-checked before citing
in external material.

## Landscape

The projects split into four categories: **embeddable HTTP libraries** that
provide a server core for an application to host, **standalone production
servers** written in C, **C++ application frameworks** that bundle routing,
sessions, ORMs, and templating, and **performance/parser references** that
inform design rather than feature selection.

### Embeddable C HTTP libraries

#### GNU libmicrohttpd

A compact, embeddable C library focused on HTTP/1.x serving. Documented
scope includes HTTP/1.0 and HTTP/1.1, multiple listening ports, IPv4/IPv6,
several threading modes (internal thread, thread pool, thread-per-
connection, external select loop) and three socket-polling modes
(select/poll/epoll), incremental POST processing, Basic and Digest
authentication (reworked for RFC 7617 in 1.0, with SHA-512/256 and
userhash support), and optional TLS via GnuTLS. The 1.0 release (Feb 2024)
rewrote request parsing to align with RFC 9110/9112 and added explicit
strict-or-lenient parsing control. HTTP/2 and HTTP/3 are post-1.0 goals,
not current features. The unversioned binary is roughly 32 kB without TLS.

Sources: GNU libmicrohttpd NEWS/1.0 release notes, project README.

#### CivetWeb

An embeddable C server that can also be built as a standalone executable.
Feature set includes HTTPS/TLS (OpenSSL), WebSockets (server and client),
CGI, server-side scripting (Lua, JavaScript, SQLite-backed), WebDAV,
virtual hosting, URL rewriting, IP/subnet ACLs, resumable downloads,
download rate limiting, X.509 client-cert auth, Windows service / systemd
support, and an HTTP client. Features can be toggled at compile time via
`USE_*`/`NO_*` defines with a reasonable default set. Its security policy
distinguishes the core (`civetweb.c`, `civetweb.h`) from the standalone
`main.c` and examples; released versions get manual testing, static
analysis, and fuzz testing, while experimental features ship disabled.

Sources: civetweb/civetweb README, security policy, embedding docs.

#### Mongoose

An event-driven, single-threaded C networking library aimed at embedded
devices, usable as a two-file amalgamation (`mongoose.c`/`mongoose.h`).
Beyond HTTP server/client and WebSockets it bundles TCP/UDP, MQTT
(client and server), DNS/mDNS/DNS-SD, SNTP, and Modbus-TCP; it can run on
its own TCP/IP stack with drivers for common MCUs or on a host BSD-socket
stack. Web features include static files, uploads, JSON utilities, JWT,
and OTA firmware updates. TLS can be built-in TLS 1.3 or OpenSSL/mbedTLS/
wolfSSL. Runs on bare metal, RTOS, and desktop platforms.

Sources: mongoose.ws feature and TCP/IP stack documentation.

#### Kore

Closest to a complete C web-application platform rather than a minimal
HTTP library. Documented features: HTTP/1.1, TLS enabled by default with
PFS cipher preferences, WebSockets, SNI, built-in route-parameter
validation, optional background tasks and asynchronous PostgreSQL, module
hot-reload, ACME certificate issuance (tls-alpn-01) with automatic
renewal, and private keys isolated in a separate process. Its
distinguishing design is privilege separation by default: per-CPU worker
processes sandboxed with pledge/unveil (OpenBSD) or seccomp (Linux), with
chroot support. Apps build as precompiled modules or single binaries.

Sources: kore.io, jorisvink/kore README, Kore documentation.

#### libwebsockets

A mature pure-C networking library (MIT) built around a small core —
socket lifecycle, TLS, vhosts, service threads, timers — plus pluggable
protocol "roles" isolated behind ops structs: HTTP/1.x, HTTP/2, HTTP/3,
WebSockets (including WS-over-H2/H3), WebTransport, raw TCP/UDP/file, and
an MQTT client. Notable design points: multiple vhosts share a listener
with SNI-based TLS selection and per-vhost certificates; a
"fallback role" lets one port serve a second protocol (for example SSH)
when the first bytes are not HTTP/TLS — the same sniffing problem `cfw`'s
`tls_detect` solves for HTTP/HTTPS only; nine TLS backends are supported
(OpenSSL, GnuTLS, mbedTLS, wolfSSL, BoringSSL, AWS-LC, LibreSSL, BearSSL,
Schannel); and event-loop sharing lets it run on libuv, libevent, libev,
glib, or its own poll loop. Ships minimal examples per role and runs from
ESP32-class targets to cloud servers.

Sources: libwebsockets.org, warmcat/libwebsockets README, lws API docs.

#### facil.io (fio-stl)

A C micro-framework (usable from C++) for evented network services. The
0.8.x line reorganized it as "fio-stl": a single-header C standard-library
core (dynamic strings, arrays, hash maps, soft dynamic types) plus an IO
reactor, HTTP/1.x server/client, Pub/Sub, and TLS 1.3 — with its own TLS
1.3 implementation selectable over OpenSSL 3.x at build time. Ships
wire-format parsers for HTTP/1.x, JSON, RESP3, WebSocket, and MIME
multipart as independent single-file libraries, Mustache templating and
Markdown rendering (application-policy features outside `cfw`'s scope),
and a crypto toolkit covering AES, ChaCha, SHA-2/3, Ed25519, RSA, Argon2,
TOTP, and post-quantum ML-KEM-768 key encapsulation — the only surveyed
project advertising PQC today. Optional Redis connectivity; powers the
Ruby Iodine server.

Sources: facil.io documentation (0.8.x), boazsegev/facil.io repository.

#### GoAhead

One of the classic embeddable C web servers, aimed at embedded products
(hundreds of millions of deployed devices per its vendor). Single-threaded
event-driven HTTP/1.1 with routing/rewriting, Basic/Digest/form auth,
session state, CGI, sandbox resource limits, and "GoActions" — C functions
bound directly to URIs as a fast CGI alternative — plus a server-side
JavaScript templating engine (JST). Actively maintained for security
fixes only; no new features. Useful primarily as a longevity and
embedded-footprint reference.

Sources: embedthis.com/goahead documentation, embedthis/goahead repo.

#### Monkey HTTP server

A Linux-focused C server with a plugin-oriented architecture: a small
`mk_core` runtime (strings, memory, events, config) plus `mk_server`
(HTTP/1.1, scheduler, request lifecycle) and optional plugins for TLS
(OpenSSL or mbedTLS), CGI, FastCGI, auth, logging, directory listing, and
a shell. Event-driven workers with `SO_REUSEPORT` balancing, virtual
hosts, range requests, and in-development HTTP/2 paths. Ships fuzzing
entrypoints and native tests; binary footprints quoted around 100–300 KB.
Also usable as an embeddable runtime.

Sources: github.com/monkey/monkey README, monkeywebserver.com docs.

### Standalone production servers in C

#### nginx (and OpenResty)

The reference high-performance HTTP server and reverse proxy. Core
features: HTTP/1.x with keep-alive/pipelining, HTTP/2 with weighted and
dependency-based prioritization, HTTP/3, name/IP-based virtual servers,
SSL/TLS SNI, reverse proxying with caching and load balancing for
FastCGI/uwsgi/SCGI/memcached, IP/password/subrequest access control,
per-address connection and request-rate limiting, rewrite rules,
byte-range responses, SSI (parallel includes against proxied backends),
FLV/MP4 streaming, an image-transformation filter, and njs/Perl
scripting. OpenResty — the most-deployed nginx derivative — bundles
`ngx_lua`: LuaJIT embedded at every HTTP request phase with non-blocking
"cosocket" APIs and a `lua-resty-*` library ecosystem (Redis, MySQL,
Memcached, DNS, WebSocket, locks, rate limiting). OpenResty's model is
the canonical example of "core server + opt-in scripting module" done at
production scale; its per-phase execution and shared-LuaVM memory model
are worth studying for any future `cfw` plugin/sandbox design.

Sources: nginx.org feature list, openresty.org, lua-nginx-module README.

#### Apache httpd

The other production anchor, organized around dynamically loaded modules
and multi-processing models (event, worker, prefork, winnt). Feature
breadth comes from a 100+ module ecosystem: `mod_ssl` (TLS), `mod_proxy`
with `mod_proxy_balancer` and per-protocol modules (HTTP/1.x, HTTP/2
upstream, FastCGI, uwsgi, SCGI, AJP, CONNECT, WebSocket tunneling),
`mod_rewrite`, authentication/authorization frameworks, `mod_deflate`,
CGI, and third-party modules like ModSecurity. HTTP/1.1, HTTP/2, and
HTTP/3 are supported. Its distinguishing trait is configuration-driven
deployment — `.htaccess` per-directory overrides and declarative config
rather than an embedding API — which is the opposite embedding philosophy
from `cfw` but the source of most of its operational mindshare.

Sources: httpd.apache.org docs, module index, mod_proxy documentation.

#### lighttpd

A single-process, evented C server aimed at lower-resource deployments.
Ships a compact module set: `mod_deflate` (gzip, deflate, brotli, bzip2,
zstd response compression with min/max size and load-average cutoffs and
a compressed-file cache), `mod_webdav` (RFC 4918 including PROPFIND depth,
locks, and unsafe-partial-PUT opt-in), `mod_auth`/`mod_authn_*`
(Basic and Digest auth with pluggable file/LDAP/DB backends), FastCGI,
`mod_rewrite`, output compression, and access controls. A useful
mid-point reference: more feature-complete than `cfw` today, far smaller
than Apache, still actively maintained.

Sources: lighttpd.net / redmine.lighttpd.net module documentation.

#### OpenBSD httpd / relayd

OpenBSD's ~10k-line `httpd`, descended from the `relayd` load balancer.
Deliberately anti-featuritis: static files, TLS via libtls, chroot, and
little else — maintained by subtraction. Its significance is the
isolation model: privilege-separated master/worker processes where every
process `pledge()`s a named subset of POSIX (and `unveil()`s a filesystem
view), with the kernel enforcing the boundary. Combined with Kore's
seccomp/pledge sandboxing, this is the strongest prior art for `cfw`'s
capability-sandboxing direction — kernel-enforced syscall subsets are
proven, cheap, and auditable.

Sources: OpenBSD httpd/relayd manuals, Reyk Flöter's ASIABSdCon 2015
paper, pledge(2)/unveil(2) manuals.

### C++ application frameworks (adjacent space)

These are not `cfw` competitors in language, but they define the
application-platform capability ceiling that `cfw`'s "secure core,
optional breadth" strategy must decide how much of to approach.

#### uWebSockets / µSockets

The performance reference point. C++17, built on the layered µSockets
foundation (event-loop integrations for epoll/kqueue/libuv/ASIO/GCD and
raw sockets; TLS via wolfSSL/OpenSSL/BoringSSL). URL router with
wildcards/parameters, WebSocket pub/sub, and a Node.js addon
(µWebSockets.js) whose fork powers Bun's HTTP/WS/QUIC stack. The project
practices explicit benchmark-driven development — every prototype
measured against a kernel-level performance budget and discarded if it
missed — and reports ~98% of theoretical user-space maximum on cleartext
HTTP. Ships with OSS-Fuzz coverage (~95% daily), zero CodeQL alerts, and
pedantic warnings. Its benchmarking methodology and "budget per line of
code" discipline are the model for honest performance claims; its
feature set (pub/sub, permessage-deflate, topic routing) is broader than
`cfw`'s by design.

Sources: github.com/uNetworking/uWebSockets, benchmarks/README.md.

#### Drogon

A C++17/20 asynchronous web application framework: non-blocking
epoll/kqueue core, HTTP/1.x server and client (HTTP/2 client in beta),
filter chains, built-in sessions, an ORM with code generation
(`drogon_ctl`), CSP-style server-side templating with runtime view
compilation, WebSockets (including a coroutine API), JSON-first
request/response, gzip/brotli compression, file upload/download, database
clients (MySQL/PostgreSQL/SQLite), and its own test framework. The
closest analog to "full-stack C web framework" in spirit, in C++ — and
every capability beyond HTTP plumbing (ORM, views, sessions) maps onto
`cfw`'s explicit non-goals, which is itself informative.

Sources: github.com/drogonframework/drogon, drogonframework.github.io docs.

#### Oat++

A zero-dependency C++17 framework organized around compile-time
descriptors: API controllers with annotated endpoints, a DTO object
mapping layer, an ORM with database adapters and schema migrations, an
async API claiming 5M concurrent connections on one server, WebSocket
support, and automatic Swagger-UI/OpenAPI 3.0 documentation generated
from endpoint annotations. Relevant to `cfw`'s agent-facing/interfaces
ambition — OpenAPI generation from the route table is the incumbent
answer, and `cfw`'s declarative route metadata could support the same —
but its ORM and Swagger surface are squarely outside `cfw`'s boundary.

Sources: oatpp.io documentation and repository.

#### Crow

A C++ microframework "inspired by Flask": type-safe routing with URL
parameter conversion, composable middleware (cookie parser, file store /
in-memory / JSON-file sessions, CORS with per-route policies), Mustache
templating, static files, multipart, gzip/deflate, HTTPS, and WebSocket
routes with lifecycle handlers. Two details worth noting for `cfw`
contrast: Crow accepts *unmasked* WebSocket client frames by default for
debugging (requiring `CROW_ENFORCE_WS_SPEC` for RFC compliance — `cfw`'s
codec should be checked for the same strictness), and its middleware
stack is compile-time (`App<m1, m2, ...>`) rather than runtime-registered.

Sources: crowcpp.org documentation, github.com/CrowCpp/Crow.

#### cpp-httplib

A single-header, C++11, blocking-socket HTTP/1.1 server and client — the
minimal-API-surface extreme. Includes SSE, WebSocket, multipart, range
requests, Basic/Digest/Bearer auth, gzip/brotli/zstd compression, a thread
pool, and TLS via OpenSSL/mbedTLS/wolfSSL abstraction. Explicitly no
HTTP/2 or HTTP/3, and its README now warns that 32-bit platforms are
unsupported and unreviewed — a useful cautionary tale about what "simple"
embedding costs in security review. Serves as the amalgamation precedent:
`httplib.h` is the entire library, validating the single-file
distribution candidate in `docs/long-term-vision.md`.

Sources: github.com/yhirose/cpp-httplib, yhirose.github.io docs.

#### Wt (Web Toolkit)

A C++ web GUI library rather than an HTTP framework: applications are
widget trees, the server keeps session state in memory, and rendering is
automatically incremental (WebSocket with Ajax long-polling fallback) or
plain HTML for SEO/no-JS clients. Ships a widget library, built-in XSS/
CSRF/session defenses, an authentication framework, the Dbo ORM, PDF and
2D/3D painting, and i18n. Different paradigm entirely — it owns the whole
page lifecycle — but its "secure by construction" widget/session model
and its willingness to serve non-JS clients are capability references
for any future `cfw` UI-facing ambitions.

Sources: webtoolkit.eu/wt features and documentation.

#### Pistache and userver (brief)

Pistache is a pre-1.0 pure-C++17 REST toolkit (router, REST description
DSL, HTTP client) whose HTTP client is documented as buggy — evidence
that shipping an unverified client is a real risk `cfw` already mitigates
with its own audited `cfw/http_client.h`. userver is a production-grade
C++ async microservice framework (3k+ stars) with PostgreSQL storage,
metrics, and config management — representative of the "batteries
included" end of the C++ spectrum.

Sources: github.com/pistacheio/pistache, github.com/userver-framework/userver.

### Parser and tooling references

#### llhttp (Node.js HTTP parser)

Node.js's HTTP/1.1 parser, and the strongest existence proof for `cfw`'s
machine-checkable-parser ambition. The grammar is written in
TypeScript (~1,400 lines), compiled by llparse into C (~450 lines of
hand-written support code), and the generated state machine is explicitly
encoded so llparse can verify graph properties — no unintended loops,
correct input-span reporting for header names/values — at generation
time. It is ~2.5× faster than the hand-tuned `http_parser` it replaced
while being dramatically more maintainable. Two lessons: a spec-as-code
front end can produce faster *and* more verifiable parsers, and parser
correctness tooling is a solved-shape problem — llhttp is a candidate
external oracle alongside h11 for the differential-testing roadmap.

Sources: github.com/nodejs/llhttp, llhttp.org, F. Indutny JSConf EU 2019.

## Aggregated functionality overview

The union of capabilities across these projects — **not** a recommendation
to implement all of them:

- **HTTP core:** HTTP/1.x parsing and response generation; methods,
  headers, query parameters, cookies, request bodies, streaming or
  incremental body handling, multipart uploads, keep-alive, and
  configurable parsing strictness (libmicrohttpd's strict/lenient modes,
  Crow's opt-in WebSocket spec enforcement).
- **Connection and concurrency:** blocking or async/non-blocking I/O;
  event loops; worker threads or processes; selectable polling backends
  (including io_uring in uWebSockets-era designs); connection limits;
  timeouts; graceful shutdown; privilege separation and OS sandboxing
  (Kore, OpenBSD httpd's pledge/unveil).
- **Protocol options:** WebSockets (client and server, sometimes
  permessage-deflate); HTTP/2 and HTTP/3/QUIC (H2O, nginx, libwebsockets,
  uWebSockets via Bun); TLS/HTTPS; optional outbound HTTP client APIs;
  non-HTTP roles on the same core (MQTT, WebTransport, raw TCP/UDP in
  libwebsockets/Mongoose).
- **Application layer:** route handlers with parameter validation,
  middleware/filter chains, sessions and session stores, REST APIs, JSON
  utilities, static-file serving, MIME types, virtual hosts with
  SNI-based TLS selection, URL rewriting, custom error pages,
  request/response hooks, CORS middleware.
- **Content and integration:** file upload/download, resumable/ranged
  downloads, WebDAV (lighttpd, CivetWeb, Drogon methods), CGI/FastCGI,
  server-side scripting (Lua/JS/mruby/mustache — all application-policy
  features outside `cfw`'s scope), compression across gzip/brotli/zstd/
  deflate/bzip2, image transformation and FLV/MP4 streaming (nginx),
  database integration and ORMs (Kore, Drogon, oatpp, Wt).
- **Networking beyond HTTP:** TCP/UDP, MQTT, DNS/mDNS/DNS-SD, SNTP,
  Modbus-TCP, RESP/Redis pub-sub — relevant if `cfw` targets embedded or
  IoT deployments.
- **Security and operations:** TLS configuration and cipher control,
  multiple TLS backends, Basic/Digest auth, X.509 client-cert auth,
  access controls/ACLs, ACME certificate automation, certificate
  hot-reload, request logging, configurable resource limits,
  privilege separation/sandboxing (pledge/unveil/seccomp), download
  rate limiting, post-quantum key exchange (facil.io's ML-KEM).
- **Development and deployment:** embeddable library and/or standalone
  executable; compile-time feature selection; single-file/amalgamated
  distribution (Mongoose, cpp-httplib, fio-stl); configuration files and
  CLI options; code-generation tools (`drogon_ctl`, `cfw-gen` analogs);
  API documentation generation (oatpp-swagger); cross-platform support;
  examples; build-system integration.
- **Listener flexibility:** mixed cleartext/TLS ports (`cfw`'s
  `tls_detect`, nginx stream, libwebsockets fallback roles) and
  SNI-driven virtual-host routing — cheap capability extensions already
  partially present.

## Implications for `cfw`

With the project's priority order — security, stability, performance,
functionality, usability — the survey suggests:

1. **Security and correctness are release gates, not tradeable features.**
   Treat them as non-negotiable; throughput work comes after measurable
   correctness.
2. **The HTTP core should stay small and precisely specified first.**
   Bound request-line, header, body, and connection resources; define
   malformed/incomplete-input behavior; make timeouts and shutdown
   explicit. libmicrohttpd's deliberate strict-vs-lenient parsing modes
   show that compatibility behavior should be an explicit, documented
   choice — not accidental. Crow's default-allow unmasked WebSocket
   frames are the counter-example: spec strictness must be the default,
   with laxity opt-in.
3. **Verification is table stakes for credibility — and `cfw` can still
   lead it.** CivetWeb documents static analysis and fuzzing; H2O ships
   fuzzing infrastructure; llhttp proves a generated, graph-checked
   parser can beat hand-tuned C on speed *and* verifiability; uWebSockets
   pairs fuzzing with pedantic warnings and a measured performance
   budget. `cfw`'s audit ledger, sanitizer/fuzz/chaos presets, and
   differential oracles already exceed most of this — keep publishing the
   evidence, and treat llhttp-style spec-as-code generation as a
   candidate direction for the wire parser.
4. **Safe defaults and isolation beat feature count.** Keep optional,
   higher-risk components (CGI, scripting) off unless enabled. Kore's
   seccomp/pledge sandboxing and OpenBSD httpd's pledge/unveil model are
   the reference designs for deployments running untrusted code; `cfw`'s
   capability sandboxing direction (`docs/long-term-vision.md`) is the
   analogous long-term answer, now with two working precedents to study.
5. **Benchmark honestly.** Track throughput alongside tail latency,
   memory per connection, and behavior under slow/idle clients; compare
   equivalent workloads and configurations. uWebSockets' budget-driven
   methodology is the model to emulate; marketing numbers from any of
   these projects prove nothing about `cfw`'s design.
6. **Grow breadth in layers.** HTTP/1.x + static/API handlers → TLS,
   routing, body handling → WebSockets/HTTP/2 → server integrations
   (scripting, CGI, databases) → HTTP/3/QUIC last. Each layer adds
   dependencies, configuration surface, and audit burden. The C++
   frameworks show what the far end of "application platform" looks like
   (ORM, templating, Swagger, sessions) — all current `cfw` non-goals —
   which confirms the boundary is doing real work.
7. **Cheap capability wins exist in listener flexibility.** SNI-based
   virtual-host selection, first-byte protocol fallback beyond
   HTTP/HTTPS, and WebSocket extension negotiation (permessage-deflate)
   are capabilities incumbents ship that `cfw` could add behind existing
   seams without violating the core's smallness.
8. **The durable differentiator is composability with evidence.** None of
   these projects offers build-time feature composition with per-profile
   conformance evidence, a machine-checked wire parser, or a public audit
   ledger. That is the space `cfw` should own rather than out-feature
   nginx/h2o at serving.

## Reference points by design question

- Compact embeddable core: libmicrohttpd, Mongoose.
- Compile-time feature selection done well: CivetWeb (`USE_*`/`NO_*`),
  Mongoose (`MG_ENABLE_*`), µSockets layered flags.
- App-platform security model: Kore (privilege separation, ACME,
  parameter validation), OpenBSD httpd (pledge/unveil, anti-featuritis).
- Modern-HTTP serving performance: H2O (HTTP/2 push/priorities, HTTP/3),
  uWebSockets (benchmark-budget discipline, io_uring-class backends).
- Broad protocol coverage for embedded/IoT: Mongoose, libwebsockets,
  GoAhead, Monkey.
- Production-server operability: nginx/OpenResty (modules + Lua phases),
  Apache httpd (MPMs + module ecosystem), lighttpd (compact modules).
- Verifiable/generateable parser: llhttp (spec-as-code → checked C).
- Full-stack application breadth to *not* absorb: Drogon, oatpp, Wt,
  userver (ORM, templating, Swagger — all `cfw` non-goals).
- Minimal embeddable API: cpp-httplib, GoAhead.
- Single-file/amalgamated distribution: Mongoose, cpp-httplib, fio-stl.
