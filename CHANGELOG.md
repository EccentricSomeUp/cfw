<!-- SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 -->

# Changelog

All notable changes to this project will be documented here. The format is based
on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
semantic versioning. Releases before `1.0` (`0.x`) carried no API/ABI stability
guarantees; starting with `1.0`, the public API and ABI are frozen under
`docs/api-stability.md`.

## [Unreleased]

### Added

- `tools/analyzer` findings baseline and ratchet gate:
  `--baseline`/`--update-baseline` options, a checked-in
  `tools/analyzer/baseline.txt` with per-entry triage justifications,
  and `scripts/cfw-analyze.sh` — the fastest inner-loop
  memory-safety check, now suggested by `cfw-test-map.sh` for any
  `src/cfw`/`include/cfw` change. The 13 pre-existing `NULL_DEREF`
  findings were triaged: 12 analyzer false positives (recorded in the
  baseline) and 1 real gap fixed below.
- `tools/analyzer` inline suppressions and versioned JSON output:
  `/* cfw_analyze: ignore RULE — reason */` directives (same-line or
  preceding-line, `all`/`*` wildcard, reason mandatory — reason-less
  directives warn and do not suppress) plus `schema: "cfw-analyze/1"`
  and a `suppressed` findings array in `--json` output for audit.
  Ratchet decision recorded as ADR 0123.
- `cfw_fuzz_cookie` coverage-guided fuzz target: `cfw_cookie_parse`
  on adversarial Cookie header values plus a `cfw_cookie_serialize`
  round-trip for every stored pair, with a grammar-fragment custom
  mutator (`CFW_FUZZ_FAMILY_COOKIE`), `cookie.dict`, six corpus
  seeds, and wiring through `run.sh`, the fuzz-coverage report, and
  the CI fuzz matrix — closing a named parser-module gap in the
  fuzz-target coverage matrix.
- `docs/prior-art.md`: expanded survey of projects in `cfw`'s space —
  now covering embeddable C libraries (libmicrohttpd, CivetWeb,
  Mongoose, Kore, libwebsockets, facil.io/fio-stl, GoAhead, Monkey),
  standalone C servers (nginx/OpenResty, Apache httpd, lighttpd,
  OpenBSD httpd/relayd), C++ application frameworks (uWebSockets,
  Drogon, oatpp, Crow, cpp-httplib, Wt, Pistache/userver), and the
  llhttp parser — with an aggregated functionality overview,
  implications for `cfw`'s priorities, and per-design-question
  reference points.
- `docs/long-term-vision.md`: new research candidates grounded in the
  expanded survey — spec-as-code parser generation (llhttp precedent),
  multi-protocol listeners generalizing `tls_detect`, and WebSocket
  `permessage-deflate` extension negotiation as an opt-in module.
- `docs/benchmarks.md`: "External comparisons" section recording how
  third-party benchmark claims should (and should not) be used when
  comparing `cfw` against surveyed servers.
- `docs/long-term-vision.md`: new research candidates — declarative
  feature manifest with named build profiles and capability budgets,
  module capability cards and test kit, build attestation manifests,
  verified-subset profile, explainable request/policy decisions,
  compatibility adapters, public interoperability lab, build explorer.
- `docs/testing-roadmap.md`: build and feature-combination testing
  strategy (per-profile full suites, module isolation legs,
  risk-based interaction coverage, negative build tests, published
  per-profile status).
- TLS chaos legs in `cfw_integration_tests` (`chaos_tls_*`, gated on
  `CFW_HAVE_TLS`): cleartext and binary garbage against a TLS
  listener, RST mid-handshake and mid-request, RST during response,
  and orderly `close_notify` — each verified by a follow-up TLS
  request proving server survival.
- HTTP/2 differential oracle (`tests/differential/h2_diff.py` +
  `cfw_h2_probe`): replays raw client→server HTTP/2 byte streams —
  ~50 hand-written edge cases plus deterministic mutations — against
  `cfw_http2_conn` and python-h2, comparing canonical event traces
  and outbound protocol frames (SETTINGS/ACKs, RST_STREAM, GOAWAY,
  WINDOW_UPDATE). Known policy divergences are recorded in
  `tests/differential/known-divergences-h2.txt`.
- Opt-in IOCP pollset backend for Windows (`CFW_ENABLE_IOCP=ON`,
  ADR 0120): readiness events are delivered through a single
  overlapped `AFD_POLL` ioctl on `\Device\Afd` associated with a
  per-pollset completion port — the same private mechanism WSAPoll
  wraps synchronously, used overlapped here so `cfw_pollset_wait`
  blocks in `GetQueuedCompletionStatusEx`. Registration changes
  cancel and re-arm the outstanding request; `SIO_BASE_HANDLE`
  unwrapping keeps layered-service-provider sockets working.
  WSAPoll remains the default Windows backend; a dedicated
  `windows-iocp` CI leg runs the full suite against IOCP.
- Windows socket passing for listener handoff (ADR 0122):
  `cfw_fd_pass_send_to(sock, fd, target_pid)` duplicates a
  descriptor via `WSADuplicateSocket` and frames the
  `WSAPROTOCOL_INFO` blob over the control channel; the peer's
  `cfw_fd_pass_recv` materializes it with `WSASocket`. Per-channel
  send/receive buffering handles fragmented frames on nonblocking
  sockets, and stray bytes are rejected as `CFW_ERROR_PROTOCOL`.
  This closes the Windows gap deferred from ADR 0086 —
  `cfw_server_init_fd` adoption now works on Windows too.
  `cfw_fd_pass_send` is unchanged on POSIX and returns
  `CFW_ERROR_INVALID_ARGUMENT` on Windows (use `send_to` with the
  receiver's PID).
- Test-only `cfw_random_set_bytes_hook`
  (`src/cfw/private/random_hook.h`) mirrors
  `cfw_time_set_now_hook`: static-linked tests can pin `cfw_random_*`
  output for deterministic session-id, token, and nonce scenarios.
  The symbol is hidden in shared builds and the public API remains
  OS-entropy only.

### Fixed

- `cfw_http2_app_adopt_upgrade` now rejects a body span with
  `size != 0` and `data == NULL` (`CFW_ERROR_INVALID_ARGUMENT`)
  instead of dereferencing it — found by `cfw_analyze` NULL_DEREF
  triage; every public entry point validates span/strview
  consistency this way.
- `cfw_tls` no longer lets a peer reset kill the process: OpenSSL's
  socket BIO performs bare `send()`/`recv()`, so a client RST during
  a TLS write raised `SIGPIPE` on POSIX (the new `chaos_tls_*` legs
  reproduced the crash). `cfw_tls_ctx_create` now ignores `SIGPIPE`
  once per process when the application has not installed its own
  disposition; custom handlers and Windows (no `SIGPIPE`) are
  unaffected.
- `cfw_http2_conn` RFC 9113 conformance, found by the new oracle:
  - request header blocks now enforce the mandatory pseudo-header
    set (`:method` always; `:scheme`/`:path` unless CONNECT, which
    forbids them; `:authority` or `Host` required), trailers must
    carry END_STREAM, and header-field rules (lowercase names,
    pseudo-header ordering/uniqueness, connection-specific fields,
    `te`, `content-length`) apply to received blocks as well as
    locally emitted ones.
  - `WINDOW_UPDATE` increments with the reserved high bit set are
    rejected as PROTOCOL_ERROR instead of silently masked.
  - Malformed SETTINGS payload lengths and short GOAWAY payloads now
    report FRAME_SIZE_ERROR rather than PROTOCOL_ERROR.
  - GOAWAY `last_stream_id` reports the highest stream actually seen
    instead of the 2^31-1 sentinel, and no GOAWAY is emitted when the
    connection preface itself fails.
  - A SETTINGS ACK is accepted as the client's first frame — the
    server's SETTINGS always precedes it on the wire, so the ACK is
    legitimate (previously rejected as a protocol error).
  - `cfw_http2_conn_next_event` no longer strands pending events
    (e.g. connection-level `SEND_WINDOW`) queued during the final
    pump — they are surfaced before WOULDBLOCK is returned.
- `cfw_net_sendfile` honors its documented `count == 0` contract on
  every platform: POSIX non-Linux targets and Windows previously
  returned `CFW_ERROR_UNAVAILABLE` even for a no-op transfer, and the
  Windows stub skipped argument validation entirely.
- `cfw_net_send`, `cfw_net_recv`, `cfw_net_accept`, and Linux
  `sendfile` now retry on `EINTR` instead of surfacing
  `CFW_ERROR_IO`: a caught signal (profilers, `SIGCHLD` handlers,
  monitoring agents) could previously kill an otherwise healthy
  nonblocking connection.
- `cfw_fd_pass_send` is now defined on Windows (returning
  `CFW_ERROR_INVALID_ARGUMENT`, matching the documented contract that
  callers must use `cfw_fd_pass_send_to` with the peer PID) — the
  missing symbol broke Windows test builds at link time.
- The IOCP `cfw_pollset` backend (Windows, `CFW_ENABLE_IOCP`) now
  honors the documented argument contract: `cfw_pollset_modify` and
  `cfw_pollset_remove` return `CFW_ERROR_INVALID_ARGUMENT` for
  unregistered handles (previously `CFW_ERROR_NOT_FOUND`), and all
  entry points reject a NULL pollset instead of dereferencing it.
- Nonblocking connect completion is now verified with `getpeername`
  in addition to `SO_ERROR` across the async HTTP/1.1 client, HTTP/2
  client, WebSocket client, and forward proxy. kqueue (macOS/BSD)
  can report socket writability before `connect()` resolves while
  `SO_ERROR` is still 0 — the same trap the Go runtime hit — so the
  clients could previously activate a connection that was still
  handshaking and fail it with `CFW_ERROR_IO`.

## [1.7.0] - 2026-12-01

### Added

- ADR 0121 (proposed): deterministic simulation harness — a
  test-only virtual clock, virtual network, and seeded scheduler
  under `tests/sim/`, phased from `cfw_http1_conn` to `cfw_server_t`.
- Phase A of the simulation harness landed: `cfw_sim_tests`
  (`tests/sim/`, suite `sim_conn`) drives `cfw_http1_conn` over
  in-memory virtual-network channels — byte fragmentation,
  backpressure, EOF/RST injection, pipelining, and a seeded
  interleaving fuzz — with no kernel sockets or sleeps. The same
  harness now also covers `cfw_http2_conn` (suite `sim_h2`):
  scripted client preface/SETTINGS/HEADERS frames, dribble-fed
  delivery, EOF/RST mid-stream, bounded-channel backpressure, and
  a seeded interleaving fuzz.
- `cfw_fuzz_http2_seq` fuzz target: the `fuzz_http1_seq` action-script
  format applied to `cfw_http2_conn` — SEND payloads are raw HTTP/2
  bytes (preface, SETTINGS, HEADERS/DATA/RST_STREAM/WINDOW_UPDATE/
  GOAWAY/PING/CONTINUATION frames) over a socketpair, with a canned
  flow-control-window-exceeding response per request to exercise
  window retries and stream teardown. Adds a `CFW_FUZZ_FAMILY_H2`
  grammar-fragment mutator table and `dicts/h2.dict`; wired into
  `run.sh`, the CI fuzz matrix, Windows corpus replay, and
  `cfw-fuzz-coverage.sh`; seeded by `h2seq-NN-*.bin` corpus entries.
- ADR 0119 implemented: dynamic response compression as an optional
  `CFW_ENABLE_ZLIB` module (new `debug-zlib` preset). Server-level
  opt-in via `cfw_server_options_t.compress_gzip` /
  `compress_min_size` (default 1 KiB threshold) and the matching
  `cfw_http2_app_options_t` fields for standalone use; gzip-only per
  RFC 9110 §8.4.1.3, `Accept-Encoding` negotiation with
  `Vary: Accept-Encoding`, and exclusions for streaming bodies,
  file/sendfile bodies, upgrades, and already-encoded responses.
  Applies to HTTP/1.x and HTTP/2; the default build stays
  dependency-free and `cfw_server_init` returns
  `CFW_ERROR_UNAVAILABLE` when compression is requested without
  zlib. Exported CMake config now `find_dependency(ZLIB)` for
  zlib-enabled installs.
- `cfw_fuzz_compress` fuzz target for the ADR 0119 negotiation and
  response-rewrite path (`[flags][Accept-Encoding value]` script
  format, gzip-magic post-condition); the `fuzz` preset now enables
  `CFW_ENABLE_ZLIB` so the full path is exercised. Wired into
  `run.sh`, the CI fuzz matrix, Windows corpus replay, and
  `cfw-fuzz-coverage.sh`; seeded by `compress-NN-*.bin` corpus
  entries.

### Fixed

- HTTP/2 header names are now lowercased on the wire: dispatch
  handlers and the async client supply canonical HTTP/1.x casing
  (e.g. `Content-Type`), which RFC 9113 §8.2.1 requires to be
  lowercase — strict peers (nghttp2-based clients) treated such
  responses/requests as malformed. `cfw_h2as_filter_headers` now
  lowercases response field names into per-stream scratch, and
  `cfw_h2cl_build_headers` lowercases client request header names
  into the stream's header allocation.
- `cfw_http_version_parse` no longer reads past the token when the
  version digits run to the end of the span without a `.` separator
  (dead `digits_major == 0` clause removed; the bound is now checked
  before `token->data[i]`).

### Added

- Soak coverage: `chaos_churn_fd` integration case hammers server
  restart cycles with mixed graceful/RST client teardowns and asserts
  the process fd count returns to baseline (Linux `/proc/self/fd`).
- Mutation runner supports multiple kill oracles per source file;
  `cfw_sim_tests` now acts as a second oracle alongside the unit
  suite for `http1.c`, `http1_conn.c`, and `http.c`.
- `--filter TEXT` support for `cfw_security_tests` and
  `cfw_integration_tests` (substring match on case names), matching
  the unit harness. `scripts/cfw-test-map.sh` now emits filtered
  integration legs (`chaos_*`, `client_*`, `integration_*`,
  `ws_client_*`) per changed area instead of always suggesting the
  whole binary, and `src/cfw/http1_conn.c`/HTTP/2 client paths map to
  their proper suites.
- Mutation-survivor regression tests: chunked size lines missing CR
  are now rejected when the LF arrives as the first byte of a later
  input span; `cfw_http1_conn_next_event` covers invalid-fd
  WOULDBLOCK, raw-socket EOF, and EOF mid-body on a non-keep-alive
  connection (close-after-write must arm only at MESSAGE_DONE).

## [1.6.3] - 2026-12-01

### Added

- Deep-core mutation triage round 2: chunked-extension printable-ASCII boundary cases (space/`~` accepted; CTL/DEL rejected), request-ID `~` (0x7E) adoption boundary, and fully-valid argument fixtures so missed argument checks reach the buffer write.
- Flake management: `scripts/cfw-flake-check.sh` re-runs the test binaries and reports per-test failure counts; wired as a nightly CI job that uploads the report artifact.
- Mutation-testing hardening: deep batch over the HTTP/1.x parser/dispatch core (117 mutants) plus targeted kills for surviving boundary and argument-validation mutants — version-token separator junk, single-position IMF-date corruption, `cfw_http1_server` init/feed argument checks, Connection-header OWS token trimming, `cfw_http1_conn` init/`next_event` argument and closed-fd paths, and dispatch header/format argument guards. The mutation tool now also runs the generative property suites (`prop_codec`, `prop_hpack`, `prop_parse`, `prop_view`, `prop_route`) as oracles for their respective sources.
- Property-test framework: shared splitmix64 PRNG and predicate-based prefix shrinker in `tests/unit/test_prop.h`; Huffman and chunked round-trips now shrink counterexamples; new `prop_view` suite covers span/strview geometry and equality/affix invariants.
- Property-based HPACK and URI/query tests
  (`tests/unit/test_prop_hpack.c`, `tests/unit/test_prop_parse.c`):
  the seeded generator now covers HPACK integer prefix round-trips
  (edge-weighted values through every continuation tier), Huffman
  string round-trips, random header-block sequences through the
  HPACK dynamic table, URI percent-expansion, escape-free decode
  identity, query pair splitting, and Cookie-header pair parsing
  (including DQUOTE-wrapped values), and `prop_chunked_roundtrip`
  feeding randomly-chunked bodies through `cfw_http_chunked_decode`
  in random-sized pieces, and `prop_multipart_parts` generating
  RFC 2046 multipart bodies with randomized names, filenames,
  content types, and binary part bodies — all with deterministic
  seed/iteration counterexample reporting.
- HTTP head format/parse round-trip properties
  (`tests/unit/test_prop_httpfmt.c`): random request and response
  heads (methods, versions, statuses, generated header names and
  field-content values) are formatted through
  `cfw_http_request_head_format`/`cfw_http_response_head_format`
  and parsed back, asserting the request/status line and every
  header survive byte-for-byte.

## [1.6.2] - 2026-12-01

### Added

- Property-based codec tests (`tests/unit/test_prop_codec.c`): a
  seeded splitmix64 generator drives randomized inputs through
  `cfw_hex`/`cfw_base64`/`cfw_base64url` encode→decode round-trips
  (8 seeds × 256 cases each) plus an odd-length hex rejection
  property. Deterministic seeds print seed/iteration on mismatch for
  reproduction — the first step of the generative-testing roadmap
  item.
- `fuzz_static` input grammar upgrade: inputs are now
  `"[METHOD ]path\nName: value\n..."` — the first line carries an
  optional method token (GET/HEAD honored, anything else maps to POST)
  and later lines become request headers, reaching the static
  conditional-request surface (`Range`, `If-Match`,
  `If-None-Match`, `If-Modified-Since`, `If-Unmodified-Since`,
  `If-Range`, `Accept-Encoding`). The harness now drains installed
  body streams to EOF (releasing mount slots) and enables the
  precompressed and sendfile mount options; `static.dict` gained
  method/header tokens, `fuzz_mutate.c` splices full request-line
  fragments, and `static-NN-*.seed` corpus entries document the
  grammar. src/cfw/static.c function coverage under corpus replay went
  from ~15 uncovered functions to 1 (`cfw_static_trim`).
- `scripts/cfw-release.sh` now runs `scripts/cfw-abi-check.sh` as a
  release gate: exported dynamic symbols are diffed against the
  previous release tag before the preset matrix runs, so ABI drift is
  caught at release time rather than in the nightly `abi` CI job.
- `scripts/cfw-coverage.sh` supports per-file ratchet floors via
  `CFW_COV_MIN_FILE` (`file.c:metric:floor` entries); the `coverage`
  CI job now floors branch coverage for the weakest modules
  (`http1_conn.c`, `http2_app.c`, `server.c`, `http2_conn.c`, `net.c`,
  `thread.c`, `time.c`, `pollset.c`) ~3 points under the reviewed
  baseline.
- Mutation-testing coverage extended to `ws.c`, `hpack.c`,
  `http2_frame.c`, `multipart.c`, `uri.c`, and `cookie.c` with
  per-file unit-filter maps in `tools/mutation/cfw_mutate.py`; the
  nightly `mutation` CI job now samples all ten parser/dispatch files.
- `tools/mutation/cfw_mutate.py` now repairs `&&`/`||` mutants that
  would trip `-Werror=parentheses` by parenthesizing the tighter
  `&&` runs exactly as GCC suggests, converting former "invalid"
  build failures into real kill/survive verdicts. `FILE_ORACLES` now
  routes files whose tests live outside the unit binary (e.g.
  `ws_client.c` → `cfw_integration_tests`) to the correct oracle.
- Mutation batch over the async/proxy/client tier
  (`http_async.c`, `http_proxy.c`, `proxy.c`, `ws_client.c`,
  `http_client.c`, `http2_client.c`, `http2_client_async.c`,
  `http2_conn.c`): 36/64 killed, 0 invalid after the repair pass.
  New kill tests cover the `http_async` custom-header argument
  check, `http_proxy` `CFW_HP_MAX_UPSTREAMS` boundary (64 accepted /
  65 rejected), HTTP/2 client `destroy(NULL)`, and the HTTP/2
  `stream_id == 0x80000000` frame boundary.
- Mutation batch over the server/net/pollset/sync/thread/span/trace/
  tracer tier plus `http2_app.c` (53/100 killed, 0 invalid), `tls.c`
  re-run against `build/debug-tls` via the new `FILE_BUILD_DIRS`
  mapping (the default `debug` preset sets `CFW_HAVE_TLS=0` and had
  silently excluded `tls.c` from every prior sample), and a
  `ws_client.c` re-run through the `FILE_ORACLES` integration oracle
  (real kill rate 6/10 vs. the previous 0/8 false survivors). New
  kill tests cover the HTTP/2 client transport seam roundtrip
  (`h2_client_transport_roundtrip`), absolute-form `https://`
  request targets (`h2cl_absolute_form_target`), TLS server ctx
  creation with a mismatched certificate/key pair, TLS session blobs
  with trailing bytes, TLS WANT_READ/WANT_WRITE flag exclusivity
  during handshake stalls, span-kind upper bound
  (`CFW_SPAN_KIND_CONSUMER` accepted, 6 rejected), and the WebSocket
  client `max_message_size` exact-boundary echo. The remaining
  survivors are classified: platform-dead `#if` branches
  (Windows/iouring/kqueue/poll backends), `_Static_assert` bounds,
  defensive OOM checks, OOB-read-only loop bounds, and a small set
  of hard survivors needing fault-injection fixtures (TLS
  sendfile WOULDBLOCK direction flags, `server` TLS-sniff preface
  decision). The `http2_app` pipelined head-buffer survivor was
  subsequently killed by asserting that regular headers reach the
  handler when `:authority` is present, and the `ws_client.c`
  survivors were fully classified: the `max_message_size` boundary
  mutant is killed by `ws_client_max_message_boundary`, while the
  forbidden-header loop bound, masked-write early return, and
  `snprintf` length check are provably equivalent (single-iteration
  loop, redundant inner guard, and unreachable `n == 0`).
- Mutation batch over the remaining unsampled utility tier
  (`config.c`, `crypto.c`, `fd.c`, `fdpass.c`, `log.c`, `metrics.c`,
  `platform.c`; 38/65 killed, 0 invalid). New kill tests cover the
  `cfw_config_argv_find` single-dash positional case, SHA-256/HMAC
  single-NULL argument guards, the log TRACE-level boundary, the
  rate-limit window reset across the one-second boundary (via the
  private virtual-clock hook), and single-NULL `metrics` register /
  visit arguments. Survivors are classified as equivalent
  (masked/OOB-only/constant-folded `#if` branches) or hard
  (crafted `SCM_RIGHTS` ancillary data, OOM-injection paths,
  `fd == 0` wrapping).
- New `debug-clang` configure/build/test preset and a matching
  `presets` CI matrix leg, so the suite is verified under both GCC
  and Clang (compiler-matrix roadmap item).

### Fixed

- Property-test harness: assertion failures inside the codec
  round-trip helper were swallowed by `== 0` test wrappers, leaving
  the suite vacuous; helpers now return fail counts directly. A
  minimal-prefix shrinker dumps the smallest failing input as hex
  on mismatch.
- Test leak: `test_ratelimit_arguments` overwrote the live
  `cfw_ratelimit_t *` when asserting the exact `CFW_RL_MAX_RATE`
  boundary, leaking the earlier instance (caught by LSan in the
  sanitizers preset during the v1.6.2 release run).
- Surviving-mutant regressions: WS message of exactly
  `max_message_size` (single-frame and fragmented) is now asserted
  accepted (`ws_message_at_max_size`); `cfw_ws_send` NULL-data
  argument validation pinned (`ws_send_null_data`); URI percent-decoding
  hex-digit boundary (`'a'`/`'9'`) and the truncated `%`-at-end-of-input
  read-past-`len` case covered; cookie-octet boundary bytes (`#`, `]`,
  `:`) covered; HPACK decoder NULL-options creation, explicit
  `max_decoded_bytes = 0` defaulting, and oversized-entry dynamic-table
  eviction covered. Four sampled mutants were proven equivalent
  (redundant/unreachable guards) and two are result-equivalent
  one-byte over-reads visible only to sanitizers.
- Second surviving-mutant batch (`query.c`, `codec.c`, `strview.c`,
  `signed.c`, `validate.c`, `csrf.c`, `session.c`,
  `security_headers.c`): base64/base64url alphabet boundary sextets
  (`'A'`/`'a'`), `cfw_strview_from_span` bad-span rejection, ASCII
  fold `'Z'`→`'z'` boundary, `cfw_signed_encode` NULL-empty-payload
  validity and sub-overhead capacity rejection, `cfw_validate_u64`
  `"0"` acceptance, exact-fit validate scratch sizing, and
  `CFW_VALIDATE_ROUTE_PARAM` rule matching are now pinned; session
  cookie set/clear `written` out-params asserted nonzero. Three
  sampled mutants proved result-equivalent (masked `put_u64` loop
  bound, one-byte OOB read in the Content-Type essence scan).
- Third surviving-mutant batch (`route.c`, `static.c`, `buffer.c`,
  `arena.c`, `checked_arithmetic.c`, `time.c`, `ratelimit.c`,
  `error_response.c`, `status.c`, `fs.c`, `random.c`): GET→HEAD
  `allowed_methods` fallback, `bytes=1x2` malformed-Range rejection,
  exact `INT64_MAX/2 * 2` and `INT64_MIN/2 * 2` multiply boundaries,
  `CFW_RL_MAX_RATE` acceptance, single-NULL `cfw_duration_sub` /
  `cfw_timepoint_compare` / `cfw_file_fstat` rejection are now
  pinned. Nineteen sampled mutants proved result-equivalent
  (platform `#if` branches, defensive stat/clock checks, loop-bound
  one-byte over-reads, unobservable capacity choices).

## [1.6.1] - 2026-12-01

### Added

- Differential HTTP/1.x parser oracle
  (`tests/differential/http1_diff.py` + `diff-oracle` CI job): replays
  `tests/fuzz/corpus` byte streams against the new
  `cfw_example_catch_all_server` and a stdlib Python `http.server`
  reference, failing on accept/reject divergences not allowlisted in
  `tests/differential/known-divergences.txt`.
- `examples/catch_all_server.c`: serves 200 "ok" to every parseable
  request regardless of method or path; doubles as the cfw endpoint
  for the differential oracle.
- `scripts/cfw-fuzz-coverage.sh` + `fuzz-coverage` CI job: replays the
  seed corpus through every libFuzzer target with
  `-print_coverage=1` and reports per-target src/cfw function/edge
  coverage, identifying parser states the corpus does not reach.
- `scripts/cfw-test-map.sh`: maps changed paths to the narrowest
  suggested test commands (unit filters, security/integration
  binaries, fuzz replay, differential oracle) for inner-loop
  verification.
- Audit-catalog coverage map (`tests/audit-map.txt` +
  `scripts/cfw-audit-check.sh` + `audit-map` CI job): every numbered
  audit in `docs/security/audit-catalog.md` must map to at least one
  resolving test-case, file, preset, or job reference, so "covered by"
  claims are mechanically enforced rather than asserted.
- Virtual-clock test hook (`src/cfw/private/time_hook.h`,
  `cfw_time_set_now_hook`): private, symbol-hidden test seam that
  replaces the monotonic clock so `tests/unit/test_vclock.c` can drive
  request-timeout, keep-alive-timeout, and deadline arithmetic
  deterministically over real loopback sockets. Not public API; the
  symbol is not exported from shared builds.
- `scripts/cfw-bench-check.sh` + `bench` CI job: runs `cfw_bench`
  and fails when req/s drops below `CFW_BENCH_MIN_RPS` (default 8000;
  5000 in CI for shared-runner headroom) — a catastrophe tripwire for
  order-of-magnitude throughput regressions.
- HTTP/1.x conformance battery (`tests/unit/test_http1_conformance.c`):
  ~40 table-driven RFC 9112 MUST-level cases asserting parser
  event sequences — request-target forms, version handling
  (including rejection of non-1.x request versions), request-line and
  header-field syntax, message-length determination, and
  keep-alive semantics.
- `cfw_fuzz_http1_seq` fuzz target: stateful event-sequence fuzzing
  of `cfw_http1_conn` — input is a script of SEND / EOF / CLOSE /
  WAIT peer actions over a socketpair, covering mid-message EOF,
  pipelining, and abrupt teardown interleavings. Wired into
  `run.sh`, the CI fuzz matrix, Windows corpus replay, and
  `cfw-fuzz-coverage.sh`; seeded by `seq-NN-*.bin` corpus entries.
- Coverage ratchet gate: `scripts/cfw-coverage.sh` now fails when
  total region/line/branch/function coverage drops below
  `CFW_COV_MIN_*` floors; the `coverage` CI job sets floors ~3 points
  under the reviewed baseline (87.9/84.4/73.3/94.0) so coverage can
  only ratchet up.
- `quick` CMake preset: Debug build without examples
  (`CFW_BUILD_EXAMPLES=OFF`) for inner-loop iteration;
  `ctest --preset quick -R 'cfw_(unit|security)'` runs the fast tier
  in ~30s.
- `tools/mutation/cfw_mutate.py`: stdlib-only source mutator that
  flips comparison/logical operators in `src/cfw/*.c`, rebuilds
  `cfw_unit_tests` incrementally, and reports per-file kill rates —
  first baseline on `http1.c`/`http1_conn.c` detected 15/20 mutants
  (75%), with 5 survivors queued for test triage.
- `scripts/cfw-soak.sh` + nightly `soak` CI job: runs the
  sanitizer-instrumented ctest suite once, then drives `cfw_bench`
  through sustained keep-alive traffic under ASan/UBSan/LSan so
  allocator behavior the short suites miss surfaces. Triggered by
  cron and `workflow_dispatch`, not per-commit.
- In-process HTTP/1.x request-smuggling oracle
  (`tests/unit/test_http_oracle.c`): a deterministic strict RFC 9112
  reference parser compares accepted message boundaries, decoded
  bodies, and connection termination against `cfw_http1_server` over
  4,000 generated adversarial streams plus fixed smuggling vectors,
  with randomized incremental feeds.
- Nightly/manual mutation-testing CI job: runs a bounded
  `tools/mutation/cfw_mutate.py` sample across the parser/dispatch
  core and uploads the JSON kill-rate report. The runner now includes
  the `http_oracle` suite for `src/cfw/http1.c` mutations.
- `http1_pending_compaction` regression test: feeds keep-alive input
  one byte at a time past `max_pending_size` and asserts consumed
  bytes are compacted out of the pending buffer, covering a surviving
  `cfw_http1_pending_reserve` mutant.
- `http_date_format`/`http_date_parse` boundary regressions: cover the
  maximum formattable HTTP-date instant and the RFC 850 two-digit-year
  pivot exactly 50 years after the reference time, killing two
  surviving `src/cfw/http.c` mutants.
- `dispatch_request_id_echo_with_other_header` regression test: proves
  request-ID echo is appended when the handler already emitted an
  unrelated response header, killing a surviving `cfw_dispatch` mutant.

### Fixed

- HTTP/1.x server no longer rejects a pipelined request following a
  chunked body when the decoder finishes on the same call that emits
  the final body span: `cfw_http1_server_next_event` now checks the
  completed decoder before attempting another decode. Found by the
  new oracle.
- HTTP/1.x server now rejects request versions outside the 1.x
  family: `cfw_http_version_parse` accepted any `HTTP/DIGIT+.DIGIT+`
  token, so `HTTP/2.0`, `HTTP/5.1`, etc. previously received a normal
  200 response. Non-1.x majors now fail with a protocol error (400);
  1.x minor bumps are still treated as HTTP/1.1 per RFC 9110 §2.5.
  Found by the differential oracle.
- Fixed the `test_http_oracle` stream emitter, which tripped Clang
  `-Wformat-nonliteral` in the fuzz preset and GCC `-O2`
  `-Wstringop-overread` in the release preset; emission now uses
  literal `snprintf` formats and direct byte writes.
- Fixed the shared-preset link failure for the private virtual-clock
  suite: `test_vclock` now builds only when `cfw` is static, matching
  the hidden `cfw_time_set_now_hook` contract.

## [1.6.0] - 2026-11-30

### Added

- ABI drift check (`scripts/cfw-abi-check.sh` + `abi` CI job): builds
  `libcfw` as a shared library at HEAD and the newest release tag, then
  fails on any removed or retyped exported symbol, enforcing the
  additive-only ABI rule from `docs/api-stability.md`.
- TLS interop battery (`scripts/cfw-tls-interop.sh` + `tls-interop` CI
  job): drives the real `openssl s_client` against a live
  `cfw_example_tls_server`, covering TLS 1.2/1.3 exchanges, ALPN
  selection and no-match fallback, TLS 1.2 session resumption, and
  CA + hostname verification in both directions.
- `cfw_http1_transport_t` gains an optional `close` hook invoked
  before the connection closes its descriptor, letting session-layer
  transports (TLS) emit `close_notify` on graceful teardown. The TLS
  example server accepts optional ALPN and port arguments.
- Source-based coverage reporting: new `coverage` configure preset
  (Clang `-fprofile-instr-generate`), `scripts/cfw-coverage.sh`, and a
  `coverage` CI job emitting per-file line/region/branch reports and a
  `coverage.json` artifact.

### Fixed

- TLS connections now send `close_notify` on teardown: previously the
  HTTP/1.x, HTTP/2, proxy, and client close paths destroyed the TLS
  session after (or without) the socket was already closed, so peers
  observed an abrupt TCP EOF instead of an orderly TLS shutdown
  (`openssl s_client` reported "unexpected eof"). All `cfw_tls_conn_t`
  teardown paths now attempt a best-effort `cfw_tls_shutdown` while
  the borrowed descriptor is still open.

## [1.5.0] - 2026-11-30

### Added

- HTTP/2 client response trailers (ADR 0113):
  `cfw_http2_client_result_t` now exposes bounded decoded trailer
  fields after the response head, with protocol-error handling for
  malformed or repeated trailer blocks.
- HTTP/2 upstreams for `cfw_http_proxy_t` (ADR 0112): per-upstream
  `use_http2` selects the multiplexed h2 client, with HTTP/1.1 fallback
  retained for existing upstreams. Proxies can now serve h2-only origins,
  multiplex requests over shared upstream connections, stream request and
  response bodies, and probe h2 upstream health; Upgrade tunnels continue
  to require HTTP/1.1 upstreams.
- TLS prior-knowledge HTTP/2 without ALPN (ADR 0110): with
  `cfw_server_options_t.http2` enabled, a TLS connection whose
  handshake completes with no ALPN result is no longer committed to
  HTTP/1.x — the server consumes up to the 24-byte client preface
  through the TLS session and replays it to whichever protocol wins,
  so prior-knowledge h2 over TLS now works when ALPN is unconfigured
  or unsupported. Explicit non-"h2" ALPN results still select HTTP/1.x.
- h2c HTTP/1.1 Upgrade support (ADR 0109): when `cfw_server_options_t.http2`
  is enabled, a valid `Upgrade: h2c` request now receives a
  `101 Switching Protocols` and continues as HTTP/2 stream 1, with the
  `HTTP2-Settings` payload applied as the peer's initial SETTINGS.
  Bodies fully buffered by the HTTP/1.1 reader (no `upload_*` hooks)
  are adopted as stream-1 DATA; prior-knowledge h2c and TLS ALPN are
  unchanged, and malformed candidates, upload-backed bodies, and
  requests with bytes already pipelined past them remain ordinary
  HTTP/1.1.
- `cfw_http2_conn_adopt_upgrade` / `cfw_http2_app_adopt_upgrade` adopt
  the HTTP/1.1 request that triggered an h2c upgrade as stream 1 and
  dispatch it through the same pipeline as HPACK-decoded requests;
  `cfw_http2_conn_options_t` gains `upgrade_settings` /
  `upgrade_settings_size` for the decoded `HTTP2-Settings` payload.
- HTTP/2 client connection (ADR 0111 phase A): new
  `cfw/http2_client.h` provides `cfw_http2_client_conn_t`, a
  transport-agnostic client-side connection state machine mirroring
  `cfw_http2_conn_t` — it sends the RFC 9113 connection preface and
  local SETTINGS at init, performs the server SETTINGS handshake,
  encodes request HEADERS (+CONTINUATION) via `cfw_hpack_encoder`,
  frames request DATA under connection+stream flow-control windows,
  and decodes response HEADERS/DATA into the same
  `cfw_http2_event_t` stream the server conn produces. Prior-knowledge
  only (cleartext h2c or TLS with ALPN/prior-knowledge h2); h2 proxy
  upstreams remain deferred to a later ADR 0111 phase.
- HTTP/2 multiplexed async client (ADR 0111 phase B): new
  `cfw_http2_client_t` in `cfw/http2_client.h` — the event-driven
  counterpart to `cfw_http_async_client_t` for HTTP/2. Requests are
  queued with `cfw_http2_client_perform` (method, target, extra
  headers, buffered or pull-style streaming request bodies,
  optional response `head_sink`/`body_sink`, per-request deadline)
  and driven by `cfw_http2_client_step`/`cfw_http2_client_run`,
  completing through a `done` callback. Requests multiplex over
  pooled `cfw_http2_client_conn_t` connections keyed by
  (remote address, host, tls_ctx) — cleartext prior-knowledge h2c
  or TLS via a client-role `cfw_tls_ctx_t`. Back-pressure is
  explicit: `CFW_ERROR_WOULDBLOCK` from a body sink pauses the
  connection until `cfw_http2_client_sink_resume`, and
  `cfw_http2_client_source_resume` resumes paused request bodies;
  `cfw_http2_client_stop` drains or fails pending work.

### Fixed

- `cfw_http2_conn_t` stream-slot reuse no longer leaks `local_end`:
  when a CLOSED stream slot was recycled for a new stream id, the
  stale flag caused the peer's END_STREAM to mark the new stream
  CLOSED immediately, so no response could ever be sent on a
  connection after its first closed stream. The slot now resets
  `local_end` on allocation.
- `cfw_http2_conn_t` now advertises the enforced
  SETTINGS_MAX_CONCURRENT_STREAMS value in its initial SETTINGS
  frame. Previously an unset `local_settings.max_concurrent_streams`
  serialized a literal 0, which RFC 9113 §6.5.2 defines as "no new
  streams" — compliant peers could refuse every request. The smaller
  of `options.max_streams` and `local_settings.max_concurrent_streams`
  now wins for both enforcement and advertisement, matching the
  documented contract.

## [1.4.0] - 2026-11-30

### Added

- Listener-fd adoption for zero-downtime reload (ADR 0108):
  `cfw_server_init_fd` serves an already-bound/listening socket
  received over `cfw_fd_pass_*`, enabling single-socket listener
  handoff on platforms without `SO_REUSEPORT` and precise
  drain-then-switch reloads everywhere else.
- File-descriptor passing transport (ADR 0107): new
  `cfw/fdpass.h` provides `cfw_fd_pass_send`/`cfw_fd_pass_recv`,
  SCM_RIGHTS descriptor passing over connected sockets (POSIX;
  `CFW_ERROR_UNAVAILABLE` on Windows). This is the groundwork for
  multi-worker listener handoff and idle-connection migration.
  Messages are framed as one payload byte plus one descriptor;
  descriptor-less messages report the new appended
  `CFW_ERROR_PROTOCOL` status.
- Deterministic chaos/fault-injection integration suite (ADR 0106):
  ten loopback scenarios against a real `cfw_server_t` — RST
  mid-request, byte-at-a-time head dribble, half-close, pipelined
  requests then abort, oversized heads, non-HTTP garbage,
  connection-ceiling pressure, chunked body dribble, slowloris past
  the request deadline, RST during response, fd-count reclaim after
  an RST storm, and bounded-RSS chunked flood — each verified by
  a liveness probe.
  Event-loop stepping is scheduler-driven, so the suite is
  deterministic under sanitizer builds.
- Zero-copy file bodies over kTLS-offloaded TLS (ADR 0105): new
  `cfw_tls_sendfile` transport API (requires `CFW_TLS_KTLS_TX`
  engagement, delegates to `SSL_sendfile`) lets `cfw_server` deliver
  `cfw_file_body_t` hints without userspace copies when the kernel
  encrypts records; userspace TLS is unchanged. First-attempt
  sendfile errors degrade once to the buffered stream, and the
  stream pump now keeps POLLOUT armed during file sends — fixing a
  latent stall for bodies larger than the socket buffer.
- Grammar-fragment custom mutators for the libFuzzer targets
  (ADR 0104): `tests/fuzz/fuzz_mutate.c` implements
  `LLVMFuzzerCustomMutator`/`LLVMFuzzerCustomCrossOver` for every
  parser target except `crypto`, splicing per-family grammar
  fragments (HTTP heads and chunked tokens, response heads, URI,
  query, multipart, WebSocket frame/UTF-8 forms, static paths) with
  parent slices and classic havoc ops under a deterministic
  per-seed PRNG. Deeper parser states are reachable in fuzzing
  wall-clock time; dictionaries and corpus replay are unchanged.
- Bounds-checked argv/env configuration helpers (ADR 0103):
  `cfw_config_argv_find` locates `--name value`, `--name=value`, and
  bare-flag forms with exact matching and `--` termination;
  `cfw_config_env_get` copies `getenv` results into caller buffers
  with `CFW_ERROR_NOT_FOUND`/`CFW_ERROR_OVERFLOW` reporting (new
  appended status value). Composes with the existing
  `cfw_config_u64`/`_i64`/`_bool` scalar parsers.
- Upgraded-connection passthrough (ADR 0102): WebSocket and other
  HTTP Upgrade protocols now proxy end-to-end. The async client
  gains `upgrade_protocol` on `cfw_http_async_request_t`; a 101
  response detaches the transport into
  `cfw_http_async_result_t.upgrade` (`fd`, optional `tls`, and
  `pending` bytes read past the head) instead of entering body
  delivery. `cfw_http_proxy_t` detects downstream
  `Connection: upgrade` + `Upgrade` requests, forwards the
  handshake, serializes the 101 downstream with hop-by-hop headers
  preserved, seeds parser-buffered early frames, and splices raw
  bytes bidirectionally — cleartext or TLS on either leg — until
  either side closes.
- Active upstream health probes for `cfw_http_proxy_t` (ADR 0101):
  opt-in `health_check_path`/`health_check_interval`/
  `health_check_timeout` options send periodic `GET` probes through
  the shared async client; a complete response below 500 clears the
  ADR 0099 failure cooldown immediately, while transport failures and
  5xx feed the same consecutive-failure counters. Probes never count
  toward least-connections `active`, run while an upstream is down so
  recovery is detected proactively, and are disabled by default.
  `cfw_http_proxy_upstream_count`/`cfw_http_proxy_upstream_down`
  expose the state.
- Streaming request-body delivery (ADR 0100):
  `cfw_http_async_request_t` gains `body_source`/`body_source_user`
  and `body_mode` for pull-style uploads — `Content-Length` when the
  total is known, `Transfer-Encoding: chunked` when it is not — with
  `CFW_ERROR_WOULDBLOCK` pause/resume via
  `cfw_http_async_source_resume` and the request deadline still
  enforced. `cfw_http_proxy_t` now dispatches upstream at request-head
  time for body-bearing requests and relays decoded downstream body
  events through a bounded 64 KiB high-water queue, so large and
  chunked uploads no longer wait for `MESSAGE_DONE` or allocate the
  full `max_request_body_size` per connection; trailing body bytes
  after a finished exchange are drained under the same cap so
  keep-alive framing and error responses stay intact.
- Streaming response delivery (ADR 0097): `cfw_http_async_request_t`
  gains `head_sink`/`head_sink_user` (invoked once when the final
  response head is parsed, before body delivery) and `body_sink` may
  now return `CFW_ERROR_WOULDBLOCK` to pause delivery without
  consuming bytes; `cfw_http_async_sink_resume` retries held chunks
  client-wide while request deadlines keep enforcing expiry.
  `cfw_http_proxy_t` relays upstream responses incrementally instead
  of buffering them whole: response heads are serialized on arrival,
  bodies stream through bounded staging with sink backpressure,
  framing is translated (Content-Length passthrough, chunked
  re-encode for HTTP/1.1 downstreams, close-delimited for HTTP/1.0),
  and mid-stream downstream death uses the orphan state so sink
  callbacks never touch freed staging. Per-connection memory is now
  bounded by `2 * out_buffer_size` regardless of body size.
- `cfw_http_proxy_options_t.least_connections` (ADR 0098): opt-in
  least-connections upstream scheduling — each request goes to the
  upstream with the fewest in-flight requests, ties rotating from
  the round-robin cursor. Default 0 keeps pure round-robin.
- `cfw_http_proxy_options_t.upstream_failure_threshold` /
  `upstream_retry_cooldown` (ADR 0099): reactive upstream health —
  an upstream that fails `upstream_failure_threshold` (default 3)
  consecutive transport-level exchanges is skipped by selection for
  `upstream_retry_cooldown` (default 30 s), refreshed by further
  failures. When every upstream is down the filter is bypassed so a
  fully degraded pool still serves.
- `cfw_example_http_proxy`: runnable L7 reverse-proxy example —
  cleartext downstream, `host:port` upstream arguments (TLS
  upstreams via `upstream.tls_ctx`), upstream keep-alive pooling,
  and a commented least-connections toggle.
- `cfw/http_proxy.h`: L7 HTTP/1.1 reverse proxy (ADR 0096) —
  `cfw_http_proxy_t` accepts downstream HTTP/1.1 connections via
  `cfw_http1_conn_t`, forwards requests through a shared
  `cfw_http_async_client_t` to a round-robin upstream table
  (cleartext or TLS per upstream), rewrites hop-by-hop headers both
  ways, injects `X-Forwarded-For`, optionally terminates TLS
  downstream (`options.tls_ctx`, ADR 0058 transport seam), and
  relays responses with backpressure-bounded writes. Request bodies
  stream through a bounded queue once the downstream head is parsed
  (`max_request_body_size` remains the total decoded-body cap, 413
  beyond); response bodies stream (ADR 0097/0100). Upstream failures
  yield 502. v1 scope: no Upgrade/WebSocket passthrough, HTTP/1.1
  only on both legs (TLS supported on each).
- Opt-in keep-alive pooling for `cfw_http_async_client_t` (ADR 0095):
  `options.keep_alive` sends `Connection: keep-alive` and returns
  cleanly completed connections to a bounded idle pool
  (`max_idle_connections`, `idle_timeout`), reused by requests with
  the same remote address, host string, and `tls_ctx`. Pooled
  connections that died while idle are retried transparently once.
  Disabled by default; ADR 0094 one-shot semantics are unchanged.
- `cfw/http_async.h`: event-driven asynchronous HTTP/1.1 client
  (ADR 0094) — `cfw_http_async_perform` enqueues requests driven by
  `cfw_http_async_step`/`cfw_http_async_run` on the caller's event
  loop, completing through a per-request done callback. Cleartext and
  TLS upstreams (client-role `cfw_tls_ctx_t` through the existing
  transport seam), streamed or buffered response bodies bounded by
  `max_body_size`, per-request and connect deadlines, bounded
  connection and pending-queue pools allocated at create, opt-in
  keep-alive pooling (ADR 0095), and pull-style request-body sources
  (ADR 0100). This is the missing piece behind L7 proxying and a
  future h2 client.
- Opt-in kTLS offload for `cfw_tls` (ADR 0093): the new
  `cfw_tls_ctx_options_t.ktls` flag asks OpenSSL to offload TLS
  record protection to the kernel where the platform supports it
  (Linux, FreeBSD). Offload is best-effort — unsupported kernels,
  OpenSSL builds, or cipher suites silently keep userspace crypto —
  and `cfw_tls_conn_ktls_offload` reports which directions the
  kernel actually offloads (`CFW_TLS_KTLS_TX`/`_RX`). Handshake,
  verification, and the nonblocking I/O contract are unchanged.
- `cfw/tracer.h`: bounded span tracer with an OTLP-compatible data
  model (ADR 0092) — `cfw_span_start`/`cfw_span_end` lifecycle,
  W3C `cfw_traceparent_t` contexts for propagation, attributes
  (string/bool/int/double) and status, all field values aligned with
  OTLP `Span`/`SpanKind`/`StatusCode` semantics. Completed spans are
  drained oldest-first via `cfw_tracer_drain` for the application to
  export; storage is fixed-capacity with no post-create allocation,
  and `cfw_span_start` failing `CFW_ERROR_NOMEM` is the sampling
  decision point. `cfw_time_wall_now_ns` added for OTLP
  unix-nano timestamps.
- Published benchmark numbers in `docs/benchmarks.md` (Phase 13):
  methodology, medians-of-3 tables for dynamic/static/TLS modes
  across epoll, io_uring, and TLS builds, and reproduction steps.
- `cfw_metrics_prometheus_render` (Phase 13): renders every registered
  instrument in the Prometheus text exposition format — TYPE lines,
  scalar samples, and cumulative histogram `le` buckets with
  `+Inf`/`_sum`/`_count` — appended into a caller `cfw_buffer_t`.
  Cardinality stays bounded by construction: no labels, names
  validated at registration.
- Zero-copy static-file bodies via `sendfile(2)` (ADR 0090):
  `cfw_net_sendfile` in `cfw/net.h` moves file pages directly to the
  socket on Linux (other platforms return `CFW_ERROR_UNAVAILABLE`);
  `cfw_response_t.file_body` lets handlers hint a file-backed body
  that cleartext HTTP/1.1 servers deliver without userspace copies —
  TLS, HTTP/2, and unsupported platforms transparently keep the
  buffered stream path; `cfw_static_options_t.sendfile` opts mounts
  in (default off).
- `cfw_bench` gains a `static` mode (Phase 13): generates a 256 KiB
  file under `/tmp`, serves it through `cfw_static` with sendfile
  enabled, and measures steady-state throughput of the zero-copy
  path; the client exchange was rewritten as head-then-counted-body
  so responses of any size fit fixed buffers. `mode:` is reported
  alongside `tls:` in the output.
- `cfw_bench` now gives each worker thread its own
  router/dispatch/arena set (and `cfw_static` mount in `static`
  mode). Sharing them was unsafe: `cfw_static` slot rings are
  single-threaded and `cfw_dispatch_request` allocates from
  `dispatch->arena` on error paths, so multi-worker `static` runs
  could close a file handle mid-`sendfile` (`EBADF`) and fail.
- Opt-in io_uring pollset backend (ADR 0091): `-DCFW_ENABLE_IOURING=ON`
  on Linux builds the `cfw_pollset_t` backend on raw
  `io_uring_setup`/ring-`mmap`/`io_uring_enter` syscalls (no liburing
  dependency), using multishot `IORING_OP_POLL_ADD` per fd and
  generation-tagged `user_data` so stale completions from
  cancelled/replaced polls are dropped safely. Default builds are
  unchanged; a `CFW_POLLF_BACKEND=iouring` fixture runs the full
  pollset suite against the backend when the probe succeeds.
- libFuzzer grammar dictionaries for the fuzz targets
  (`tests/fuzz/dicts/`): `http.dict` (methods, versions, framing
  headers, chunked tokens), `ws.dict` (frame opcodes, masking,
  length encodings), `uri.dict` (percent-encoding and query forms),
  `multipart.dict` (boundaries and part headers), and
  `static.dict` (traversal and encoding edge forms). The new
  `tests/fuzz/run.sh` runs every target against the shared corpus
  with its dictionary under libFuzzer (`CC=clang` fuzz preset), or
  replays the corpus through the standalone driver on other
  toolchains. Custom mutators and per-target coverage reporting
  remain on the testing roadmap.

## [1.3.0] - 2026-11-30

### Added

- `cfw/session.h`: stateless signed session tokens and cookie helpers
  (ADR 0081) — `cfw_session_encode`/`cfw_session_decode` wrap
  `cfw_signed` envelopes over a canonical `{expires, subject}` payload
  (subject capped at 1024 bytes to stay inside cookie limits),
  `cfw_session_id_generate` produces fixation-resistant 128-bit
  session ids, and `cfw_session_cookie_set`/`_clear`/`_read` render
  and extract Set-Cookie/Cookie values on top of `cfw_cookie`.
- `cfw/csrf.h`: synchronizer-pattern CSRF tokens (ADR 0081) —
  `cfw_csrf_issue` mints a `cfw_signed` envelope binding a caller
  context (e.g. session subject) with a random nonce and expiry;
  `cfw_csrf_verify` enforces the double-submit rule (byte-identical
  cookie/header tokens, valid, unexpired, context-matching);
  `cfw_csrf_cookie_set`/`_clear` render the readable Set-Cookie
  (SameSite recommended, HttpOnly off by default for JS delivery).
- `cfw/ratelimit.h`: in-memory token-bucket rate limiting (ADR 0081) —
  `cfw_ratelimit_create`/`_take` track per-key buckets in a fixed-size
  table (bounded memory under key spraying, LRU eviction), refill on
  the monotonic clock, and report `retry_after_ms` on denial.
  Per-instance semantics are documented: SO_REUSEPORT workers keep
  independent tables and no shared store is provided.
- `cfw/metrics.h`: bounded-cardinality metrics registry (ADR 0082) —
  `cfw_metrics_create`/`_register`/`_visit` manage counter, gauge,
  and histogram instruments with validated compile-time-constant
  names and a fixed capacity (no label API, no dynamic series);
  `cfw_metrics_http_init`/`_observe` record ~15 fixed-series HTTP
  instruments (per-method request counters, 4xx/5xx errors, duration
  histogram, byte totals) intended for the audit hook.
- `cfw_request_record_t.route_pattern` + `cfw_route_pattern()` +
  `cfw_dispatch_request_ex2` (ADR 0082): the audit record now carries
  the matched route's registered pattern — the bounded-cardinality
  dimension for metrics/log grouping — and `cfw_route_t` retains its
  pattern text in router storage. `cfw_dispatch_request_ex2` is the
  additive variant exposing `cfw_dispatch_request_out_t`.
- `docs/operations.md`: liveness/readiness guidance (readiness may
  depend on subsystems; liveness must not restart-loop on dependency
  outages), metrics exposition notes, and request-ID/traceparent
  correlation pattern.
- `cfw/trace.h`: W3C Trace Context `traceparent` helpers (ADR 0082) —
  `cfw_traceparent_parse`/`_format`/`_is_valid`/`_generate` validate,
  render, and mint version-00 trace context for application-layer
  propagation (pairs with `cfw_http_client` outbound headers and the
  ADR 0079 request ID).
- ADR 0082 scopes Phase 10 observability: metrics registry,
  W3C traceparent helpers, audit route-pattern field, ops docs.
- ADR 0081 scopes the Phase 9 application-facing security primitives
  (session tokens, CSRF helpers, in-memory rate limiting).
- `cfw/validate.h`: `cfw_content_type_essence()` extracts a
  Content-Type field value's media essence (parameters stripped, OWS
  trimmed) for case-insensitive comparison — shared by
  `CFW_VALIDATE_CONTENT_TYPE` and the new route policy.
- `cfw_dispatch_add_route_policy()` + `cfw_route_policy_t` (ADR 0084):
  declarative per-route request policy enforced after middleware and
  before the route handler — `max_body_bytes` rejects oversized
  decoded bodies with 413, and a `content_types` allowlist rejects
  mismatched or undeclared media types with 415 (bodyless,
  Content-Type-free requests pass). Policy strings are copied into
  dispatch storage at registration; violations flow through the
  dispatch error handler like any other response.
- `cfw_static_options_t.precompressed` (ADR 0085): opt-in serving of
  `.br`/`.gz` sibling files negotiated via `Accept-Encoding` — server
  preference order (br, then gzip), q=0 exclusions and `*` wildcard
  honored, `Content-Encoding` + `Vary: Accept-Encoding` emitted on
  validator-carrying responses, identity fallback when no variant
  exists. ETag/Last-Modified/Range operate on the variant file per
  RFC 9110 representation semantics.
- `cfw_http_content_range_parse` + `cfw_content_range_t` (ADR 0087):
  RFC 9110 Content-Range field parser for resumable/ranged uploads —
  byte-range and asterisk (unsatisfied) forms, `*` complete-length,
  canonical-decimal u64 with overflow rejection, case-insensitive
  unit. Syntax only; resume semantics remain application logic,
  documented in `docs/operations.md`.
- `cfw/proxy.h`: L4 TCP reverse proxy (ADR 0088) —
  `cfw_proxy_create`/`_step`/`_run`/`_stop`/`_destroy` accept client
  connections and splice each to a round-robin upstream without
  parsing payload bytes (protocol-agnostic: HTTP, WebSocket, TLS
  passthrough). Bounded memory (`max_connections` conn state + two
  `buffer_size` pending buffers carved from the caller's arena),
  connect-failure failover across the upstream table, optional
  `connect_timeout`/`idle_timeout`, and cross-thread
  `cfw_proxy_stop` mirroring `cfw_server`'s shutdown contract. An
  HTTP-aware (L7) proxy is deferred pending an asynchronous HTTP
  client — `cfw_http_client` is synchronous and cannot run inside
  the event loop.
- `cfw/hpack.h`: HPACK wire primitives (ADR 0089 Phase A) —
  `cfw_hpack_decode_integer`/`_encode_integer` implement the RFC
  7541 section 5.1 N-bit-prefix integer coding with uint64
  overflow rejection, and `cfw_hpack_huffman_decode`/`_encode`
  implement the Appendix B canonical Huffman string codec
  (EOS-prefix padding validation, EOS-in-data rejection, 30-bit
  code cap). The 257-symbol table is generated verbatim from the
  RFC and verified prefix-free/Kraft-complete; RFC 7541 Appendix C
  vectors pass. Header-block assembly (indexed/literal
  representations, dynamic table) is the next increment.
- `cfw/hpack.h` decoder: `cfw_hpack_decoder_create`/`_decode`/
  `_destroy` decode full header blocks per RFC 7541 sections 2.3/6.1
  — indexed fields, literal-with-indexing (dynamic table insert +
  eviction with a deferred-free graveyard so handed-out views stay
  valid), literal-without/never-indexed, dynamic-table size updates
  bounded by the advertised cap, and Huffman or raw string literals.
  Decoded name/value views are valid until the next decode on the
  same decoder; Huffman-decoded literals live in a per-decode arena
  (no realloc invalidation). Options bound the dynamic table and
  total decoded literal bytes (HPACK-bomb cap). Verified against
  the RFC 7541 Appendix C request sequences in both raw and Huffman
  forms, including dynamic-table carry-over across requests.
- `cfw/hpack.h` encoder: `cfw_hpack_encoder_create`/`_encode_header`/
  `_destroy` emit header fields per RFC 7541 — indexed fields on
  exact static/dynamic matches, literal-with-incremental-indexing
  when entries fit (dynamic table shared with the decoder via a
  common internal table type), Huffman strings only when strictly
  smaller, and an automatic dynamic-table size update when the
  peer's SETTINGS_HEADER_TABLE_SIZE is below 4096. Round-trip
  tested against the decoder including eviction-sync stress.
- `cfw/http2_conn.h`: HTTP/2 server connection (ADR 0089 Phase B1) —
  `cfw_http2_conn_init`/`_next_event`/`_flush`/`_free` bind an
  accepted nonblocking socket (or the shared transport override) to
  the RFC 9113 connection preface, SETTINGS handshake (our SETTINGS
  is queued at init; peer settings are parsed with RFC 6.9.2
  INITIAL_WINDOW_SIZE delta semantics), HEADERS/CONTINUATION header
  blocks decoded through `cfw_hpack_decode`, DATA body events with
  connection+stream flow-control windows and automatic
  WINDOW_UPDATE replenishment, PING/SETTINGS ACKs, RST_STREAM for
  refused streams (`max_streams` enforced), GOAWAY on
  `close_after_write`, and protocol-error GOAWAYs. Stream state
  machine covers open/half-closed-remote plus refused-block draining;
  header-block continuation exclusivity, odd/increasing stream-id
  rules, frame-size and header-block caps are enforced.
- `cfw/http2_conn.h` send path (ADR 0089 Phase B2):
  `cfw_http2_conn_send_response_headers` HPACK-encodes `:status` plus
  caller headers into HEADERS (+CONTINUATION frames when the block
  exceeds the peer's SETTINGS_MAX_FRAME_SIZE), and
  `cfw_http2_conn_send_data` frames DATA honoring both connection
  and stream outbound windows (WINDOW_UPDATE and peer
  INITIAL_WINDOW_SIZE deltas now correctly grow the *send* windows
  and raise `CFW_H2_EV_SEND_WINDOW` events for retry). Sends are
  atomic against a full output queue and reject closed/unknown
  streams.
- `cfw/http2_app.h`: HTTP/2 dispatch adapter (ADR 0089 Phase C) —
  `cfw_http2_app_init`/`_step`/`_flush`/`_free` bind a
  `cfw_http2_conn_t` to a `cfw_dispatch_t`, synthesizing
  `cfw_http_request_head_t` + header/param scratch per stream so the
  existing router/middleware/handler pipeline runs unchanged.
  Request bodies accumulate under `max_body_size` (413 on overflow),
  pseudo-headers map to the serialized request head, hop-by-hop
  response headers are stripped, Content-Length is re-emitted with
  the exact staged length, Date is appended when absent, HEAD
  suppresses the body while keeping Content-Length, `res.stream`
  bodies stream as DATA honoring flow control, and per-stream
  `done`/`stream_begin`/`stream_end` callbacks expose lifecycle
  events plus an audit-shaped result record (status, bytes, method,
  target, route pattern, request id).
- `cfw/server.h` HTTP/2 server support (ADR 0089 Phase D) —
  `cfw_server_options_t.http2` enables per-connection protocol
  negotiation: TLS connections select HTTP/2 when ALPN negotiates
  "h2" (configure `alpn_protos` on the TLS context), and cleartext
  connections are sniffed for the RFC 9113 client preface
  (prior-knowledge h2c; the HTTP/1.1 Upgrade mechanism is not
  supported). h2 requests run the same dispatch pipeline through
  `cfw_http2_app`; `cfw_http2_conn_options_t http2_conn` and
  `cfw_http2_app_options_t http2_app` carry the per-connection
  limits. Per-request audit records gain a `protocol` field
  ("http/1.1" or "h2"). The upload_*, upgrade, and Expect/100-continue
  hooks remain HTTP/1.x-only; request timeouts apply per connection
  for h2 (keep_alive_timeout is the idle deadline).
- `cfw/h2_app_result_t` gained a trailing `start` timepoint so the
  server audit hook can report per-stream request duration.
- `cfw/http2_frame.h`: HTTP/2 frame codec (ADR 0089 Phase A) —
  `cfw_h2_frame_parse_header`/`_encode_header` round-trip the 9-octet
  frame header (24-bit length, type, flags, 31-bit stream id with
  reserved-bit masking), frame-type/flag/SETTINGS constants per
  RFC 9113, and `cfw_h2_frame_settings_payload_valid` for
  SETTINGS/ACK payload-shape checks. Pure codec: no connection
  state, no HPACK (next increment).
- ADR 0089 scopes HTTP/2 server support: phased delivery (HPACK +
  frame codec, connection state machine, dispatch adapter sharing
  the existing pipeline, server wiring), h2c prior-knowledge and
  ALPN "h2" transport detection, and mandatory
  CONTINUATION/HPACK-bomb/rapid-reset defenses.
- ADR 0086 / Phase 12 graceful reload: documented the
  SO_REUSEPORT-based zero-downtime reload pattern in
  `docs/operations.md` (new-workers-first orchestration over
  `cfw_server_stop` + `drain_timeout`); listener FD transfer for
  non-REUSEPORT platforms is deferred to its own ADR.
- `cfw/config.h`: bounds-checked scalar parsing for argv/env-style
  configuration — `cfw_config_u64`/`cfw_config_i64` enforce
  whole-string decimal syntax with min/max range checks and
  distinguish `CFW_ERROR_OVERFLOW` from `CFW_ERROR_INVALID_ARGUMENT`;
  `cfw_config_bool` accepts 1/0/true/false/yes/no/on/off
  case-insensitively.
- ADR 0083 / Phase 11 supply-chain verification: `scripts/cfw-sbom.sh`
  generates a deterministic CycloneDX 1.5 SBOM attached to every GitHub
  release; `SECURITY.md` publishes the private vulnerability-reporting
  channel (GitHub Security Advisories) and the supported-version
  policy; `docs/security/standards-mapping.md` maps all ten audit
  catalog entries to pinned OWASP ASVS 5.0.0 requirements.

## [1.2.0] - 2026-11-30

### Added

- `cfw/security_headers.h`: an opt-in dispatch middleware
  (`cfw_sec_headers_t` + `cfw_sec_headers_middleware`, ADR 0079) that
  appends configured security response headers — Content-Security-
  Policy, Referrer-Policy, Permissions-Policy,
  Strict-Transport-Security, X-Content-Type-Options, and
  X-Frame-Options — after the middleware chain completes, so handler
  and error-mapped responses are covered uniformly. Every header is
  off unless configured, values are validated at init against the
  HTTP field grammar, handler-supplied headers always win, and a
  per-request skip callback provides per-route opt-out.
- ADR 0079 scopes the Phase 8 request-pipeline helpers (security
  headers, standard error responses, request-ID correlation) and
  defers declarative validation helpers to a follow-up design.
- `cfw/error_response.h`: standard error-response helpers (ADR
  0079). `cfw_error_respond` / `cfw_error_respond_json` fill a
  `cfw_response_t` with a status and a generic, non-leaking body
  (the standard reason phrase as `text/plain`, or
  `{"status":N,"reason":"..."}` as `application/json`) using only
  static storage, and `cfw_error_handler_text` /
  `cfw_error_handler_json` are ready-made `cfw_dispatch_error_fn`
  implementations for consistent 404/405/500 responses.
- Request-ID/correlation hooks in dispatch (ADR 0079): new
  `cfw_dispatch_options_t.request_id_*` flags resolve a per-request
  correlation ID — adopted from a configurable inbound header
  (validated to visible ASCII, `CFW_REQUEST_ID_MAX` bytes max) or
  generated as 128-bit random hex — exposed to handlers as
  `cfw_request_t.request_id`, optionally echoed as a response header,
  copied out to transports via
  `cfw_dispatch_request_info_t.request_id_buf`, and surfaced on the
  ADR 0055 audit record as `cfw_request_record_t.request_id`.
  `cfw_server_t` wires the copy-out automatically. All fields are
  appended per the struct-extension convention and default off.
- `cfw/validate.h`: declarative, bounds-checked request validation
  helpers (ADR 0080). `cfw_validate_request` evaluates an ordered
  `cfw_validate_rule_t` array — method masks, required/exact headers,
  Content-Type essence matching, body-size caps, and route/query
  parameter presence or bounded `u64` ranges — reporting the first
  failing rule by index; `cfw_validate_u64`/`_i64`/`_token` are pure
  scalar validators; `cfw_validate_query_get`/`_body_field_get`
  extract decoded values through explicit caller scratch
  (`cfw_validate_scratch_t`). Validation stays syntax-level;
  business rules remain application code.

## [1.1.0] - 2026-11-28

### Added

- `tools/analyzer/cfw_analyze`: a dependency-free Python static analyzer
  (standard library only) that scans C sources for use-after-free,
  double-free, memory leaks, null-pointer dereferences,
  out-of-bounds accesses, and allocation-size overflow/truncation. It
  reads source text only and never compiles, links, or executes project
  code. Includes a bounded C11 tokenizer/parser, a CFG-based
  flow-sensitive dataflow analysis with modeled allocator/release APIs
  (`malloc`/`calloc`/`realloc`/`free`, `cfw_arena_*`), human and JSON
  output, and unittest coverage under `tests/analyzer/`.
  Documentation: `tools/analyzer/README.md`.
- The analyzer's bounded C subset now resolves known preprocessor
  conditionals (including `#if 0`/`#else`, `#ifdef`/`#ifndef`, numeric
  object-like macros, standard integer limits, host platform macros, and
  generated CMake config headers via `--include-generated`), models
  function-pointer declarators as pointer-like values, expands object-like
  string macros in literals, and treats `break` inside `switch` correctly.
  It also handles block-scope `_Static_assert`/`_Alignas`, enum constants,
  C11 integer constant macros (`INT64_C`, `UINT32_C`, ...) and casts in
  constant expressions, encoding-prefixed literals, `va_arg` type-name
  operands with `va_start`/`va_end`/`va_copy`, block-scope typedefs and
  function prototype declarations, parenthesized/pointer-to-array
  declarators, block- and file-scope enum constants, and declaration
  attributes such as `__attribute__`/`__declspec`; `_Generic`, statement
  expressions, `asm`, and computed goto are reported as partial instead of
  opaque parse errors.
- `docs/long-term-vision.md` records exploratory long-horizon directions
  (formal verification, capability tokens, memory-safety build modes, WASM
  hosting, embedded profiles, agent-facing interfaces, and others) as
  research candidates, and `docs/roadmap.md` gains Phase 12 (protocol
  breadth), Phase 13 (performance and operational depth), and a pointer to
  the vision document.
- `docs/architecture.md` now documents the pluggable-backend policy for
  optional external implementations.
- The analyzer now evaluates `sizeof`/`_Alignof` precisely for builtin
  types, fixed-width typedefs (`uint8_t`, `size_t`, ...), and arrays with
  known element sizes; models common test-assert macros as checks; and
  bounds induction variables from loop conditions more precisely.

### Fixed

- `examples/ws_echo.c` no longer leaks the arena when argument validation
  fails before the server starts.
- NULL guards in `codec`, `dispatch`, `multipart`, `server`, `static`,
  `uri`, `ws`, and `ws_client` were restructured so pointer nullness is
  tracked precisely on every path; behavior is unchanged.

## [1.0.0] - 2026-11-28

### Changed

- The public API and ABI are frozen starting with `1.0` (see
  `docs/api-stability.md`); earlier `0.x` releases remain unfrozen.

### Fixed

- `cfw_server_step` now dispatches connection events in O(1) per event
  via the pollset token instead of an O(connections) handle lookup per
  event (audit `http-server-dos` S-004). Deadline-expired connections
  are marked dead before dispatch — without being freed — so their
  snapshotted events are skipped exactly as before and teardown still
  happens in the post-dispatch sweep.
- The HTTP client now tries every address returned by the resolver in
  each address family instead of only the first, so connect falls back
  across multiple A/AAAA records (audit `public-socket-api` A-003).
  Resolution is internal (`cfw_addr_resolve_all`); the public
  `cfw_addr_resolve` contract is unchanged.
- `test_server_stream_end_on_close` now bounds its post-disconnect wait
  by wall-clock time (5s) instead of an iteration count: the endless
  stream keeps the connection writable so `cfw_server_step` can return
  immediately, making the old 100-iteration bound effectively much
  shorter than intended on slow runners (observed flaking on FreeBSD
  14 CI).
- Every CTest-registered test now carries a 900s `TIMEOUT`, so a hung
  fixture fails the job instead of blocking a CI runner indefinitely.
- `cfw_http1_pending_span` no longer performs pointer arithmetic on a
  NULL `pending.data` when the buffer is empty (UBSan
  `type_mismatch` found by the extended libFuzzer campaign).
- The standalone fuzz driver (`fuzz_driver.c`, used by GCC/MSVC fuzz
  builds) now accepts corpus directories in addition to files, so CI
  corpus replay no longer splats hundreds of paths onto the command
  line — the Windows replay job failed once the corpus outgrew the
  command-line length limit.
- `cfw_fuzz_ws_server` bounds its post-input drain by idle polls
  (~40ms) instead of a fixed 2s window: the server intentionally keeps
  the connection open awaiting a client close frame, so corpus replay
  spent ~186s per target run waiting. Replay time dropped ~21x with no
  coverage loss.
- The unit-test target now compiles `src/cfw/net.c` directly (the same
  pattern as `pollset.c`) so the internal `cfw_addr_resolve_all`
  resolver is reachable; previously the `shared` preset failed to link
  `cfw_unit_tests` because internal symbols are not exported from
  `libcfw.so`.
- Clang fuzzing builds (`CFW_ENABLE_FUZZING=ON` with a Clang
  toolchain) now link the ASan/UBSan runtimes into every executable:
  `libcfw` is compiled with sanitizer coverage for libFuzzer, so
  non-fuzz targets (examples, unit/integration/security tests) failed
  to link with undefined sanitizer symbols when the whole preset was
  built. CI only ever built the fuzz targets, so this went unnoticed.

## [0.13.1] - 2026-11-27

### Added

- HTTP client hardening (ADR 0078): `cfw_http_client_session_t` for
  keep-alive connection reuse keyed by authority (with TLS session
  resumption and transparent stale-connection retry), redirect
  following via `max_redirects` (301/302/303/307/308, method rewriting,
  cross-origin `Authorization`/`Cookie` stripping, http/https boundary
  enforcement), bounded `max_retries` for idempotent requests, and
  streaming response bodies via `body_sink`. New status codes
  `CFW_HTTP_STATUS_SEE_OTHER` (303), `TEMPORARY_REDIRECT` (307), and
  `PERMANENT_REDIRECT` (308).
- `tsan` CMake preset and `CFW_ENABLE_TSAN` option running the suite
  under ThreadSanitizer (Clang only; mutually exclusive with
  `CFW_ENABLE_SANITIZERS`). The install-smoke packaging test is skipped
  under both sanitizer presets since an instrumented static library
  cannot be consumed without propagating sanitizer runtimes.
- `docs/roadmap.md` gains a post-1.0 direction section staging candidate
  work (request-pipeline/validation helpers, application-facing security
  primitives, observability, supply-chain verification) under a "secure
  core, optional breadth" rule, plus an explicit list of
  application-layer concerns the framework will not absorb.
- `docs/architecture.md` documents the framework/application
  responsibility boundary.
- `docs/security/process.md` requires audit records touching
  standard-covered areas to name the standard version and selected
  requirement subset.
- `docs/api-stability.md` now defines the `CFW_ABI_VERSION` semantics:
  value 1 is the ABI frozen at 1.0.0, incremented only on breaking ABI
  changes (always MAJOR releases), never decremented or reused.

### Changed

- Release workflow now publishes a single GitHub release after all preset
  checks and install smoke tests pass, uses the matching `CHANGELOG.md`
  section as release notes via `gh release create`, and no longer uploads
  redundant per-OS source archives. The release job is now gated on the
  full CI matrix — Ubuntu/macOS presets (including `tsan`), FreeBSD
  14/15, Windows cleartext and TLS, and the fuzz smoke jobs — so a tag
  only publishes when the complete verification suite is green on the
  tagged tree.
- `scripts/cfw-release.sh` gains `--wait`, which watches the `release.yml`
  run for the new tag and verifies the published GitHub release.

### Fixed

- `cfw_server_stop` is now genuinely safe to call from a thread other
  than the event-loop thread: the `stopping` flag is atomic, and all
  pollset/listener mutation is deferred to the loop thread (previously
  `cfw_server_update_listener` ran concurrently with `cfw_server_run`,
  racing on pollset internals — found by the new TSan preset).
- `cfw_addr_*` helpers no longer trip `-Wcast-align` on strict-alignment
  targets, unbreaking the release build on macOS.
- Windows portability: the WSAPoll backend no longer uses `ssize_t`
  (undefined under MSVC), `S_ISREG`/`S_ISDIR` compatibility macros in
  `cfw_fs` are only defined when the CRT lacks them (MinGW provides
  them), and `cfw_http_client` exchange locals are initialized for
  MSVC's `C4701` analysis.
- SO_REUSEPORT test helpers in `test_server.c` are now compiled only
  when `CFW_HAVE_SO_REUSEPORT` is set, fixing `-Werror=unused-function`
  builds on platforms without the feature (e.g. FreeBSD).
- `test_ws_client.c` fake-server port handoff is now atomic, fixing a
  ThreadSanitizer data race reported by CI.
- Windows/MSVC and MinGW hardening surfaced by the full release
  matrix: `tcp_echo` example includes Winsock2 on Windows, `%zu` log
  format replaced with a portable cast, `SSL_set1_host` OpenSSL 4.x
  deprecation suppressed at the include site, CRT-unsafe stdio calls
  in tests allowed via `_CRT_SECURE_NO_WARNINGS`, `symlink()` test
  helper stubbed on Windows, constant-truncation and uninitialized
  `static const` warnings fixed, and `SO_REUSEPORT` detection now
  compiles a real `setsockopt` probe instead of a symbol lookup.
- `test_server.c` `!CFW_HAVE_SO_REUSEPORT` variant was missing
  `max_middleware`, failing dispatch init on platforms without the
  feature (FreeBSD).
- Third round: MinGW fuzz-driver builds skip `-fsanitize` (the
  toolchain ships no ASan/UBSan runtimes; corpus replay still runs),
  test `strdup` calls go through a portable `cfw_test_strdup` helper
  (`_strdup` on the MSVC CRT), and the WS close-frame marker uses
  `unsigned char` to avoid MSVC `C4310` constant-truncation.
- CTest presets now declare the matching `configuration`, so
  multi-config generators (Visual Studio on Windows) can actually run
  the tests; and `cfw_test_socketpair` retries `accept` on
  `WOULDBLOCK`, fixing a rare FreeBSD flake where the server-side
  accept queue lagged the client's blocking `connect()` return.
- WSAPoll `cfw_pollset_wait` now handles a zero-registration pollset:
  `WSAPoll` rejects `nfds == 0`, so an empty pollset sleeps until the
  deadline and reports `CFW_ERROR_TIMEOUT` (matching `poll(2)`).
- The install/package smoke test now propagates the tested CTest
  configuration (`$<CONFIG>`) to `cmake --install`/`--build`, fixing
  the Debug preset on multi-config generators (Visual Studio).
- TLS test certificates now carry `subjectAltName=DNS:localhost`:
  OpenSSL 4.x no longer falls back to the CN for `X509_check_host`,
  which broke hostname verification in the TLS and client tests on
  Windows (choco ships OpenSSL 4.x).
- The `cfw` target now exports `c_std_11` as a public compile feature,
  so `find_package(cfw)` consumers automatically compile as C11 or
  later (required by the public headers' atomics).

## [0.12.0] - 2026-11-27

### Added

- Windows socket/address layer, `WSAPoll` pollset backend, and
  `closesocket` fd close (ADR 0072): `cfw_net_*`, `cfw_addr_*`,
  `cfw_pollset_*`, and `cfw_fd_close` are now functional on Windows via
  Winsock2, unblocking cleartext `cfw_http_client_request` and
  `cfw_ws_client_connect`.
- `cfw_http1_conn_t` now performs socket I/O through `cfw_net_*`
  (ADR 0073) and compiles on Windows.
- `cfw_server_t` now builds and runs on Windows for cleartext HTTP
  (ADR 0074): a loopback TCP pair replaces the `AF_UNIX` wake channel,
  and recv/send/errno call sites go through small platform wrappers.
- `tests/windows_smoke.c` (Windows CI only): a public-API-only
  end-to-end check that exercises address helpers, socket I/O,
  `WSAPoll`, fd close, and a full cleartext `cfw_server` request/
  response cycle over loopback, giving the Windows job runtime
  coverage instead of compile-only verification.
- Test suite ported to run on Windows (ADR 0076): the unit,
  integration, and security tests now use the public
  `cfw_net_*`/`cfw_pollset_*`/`cfw_thread_*` API via a shared
  TCP-loopback socketpair helper (`tests/unit/test_loopback.h`),
  replacing `socketpair`/`pipe`/raw `send`/`recv`/`fcntl`/`usleep`/
  `errno`/`memmem`/`sigaction`/`dirent` usage (the fuzz corpus file list
  is generated at configure time). `cfw_file_open_confined`
  on Windows now stats the resolved path before opening so
  directories surface `CFW_ERROR_INVALID_ARGUMENT`, matching POSIX. `test_tls.c` drives TLS over
  loopback TCP, and `test_server_run_and_drain` uses a `cfw_thread`
  stopper instead of `SIGALRM`. Windows CI now runs the full `ctest`
  suite in both `debug` and `debug-tls` presets.
- Coverage-guided fuzzing (ADR 0077): new opt-in `CFW_ENABLE_FUZZING`
  build option and `fuzz` CMake preset produce libFuzzer targets for
  the HTTP pipeline, URI/query decoding, query pairs, multipart
  parsing, the incremental head reader, WS protocol helpers, and the
  crypto/codec/cookie/signed-token surface, and the
  socket-level `cfw_http1_conn` transport path, and the
  both `cfw_ws_client` and server-side `cfw_ws`
  frame parsers via fake-peer handshakes, and the `cfw_http_client`
  response path via a fake-server response stream, and
  static-file path/traversal handling (`tests/fuzz/fuzz_*.c`). The fuzz pipeline is shared with
  the deterministic mutation fuzzer via `tests/fuzz/fuzz_support.[ch]`
  so both exercise identical code; non-Clang toolchains build a
  standalone corpus-replay driver instead. CI gains a `fuzz` job that
  runs each target for 120 s against `tests/fuzz/corpus`.
- TLS on Windows via OpenSSL 3 (ADR 0075): `CFW_ENABLE_TLS` is no
  longer refused on `WIN32`; `cfw_tls_*`, TLS listeners, TLS clients,
  and `wss://` work on Windows through the same OpenSSL backend as
  POSIX (Schannel rejected to avoid a second TLS implementation).
  `cfw_tls_conn_create` rejects descriptor values that would truncate
  in `SSL_set_fd`'s `int` parameter. The Windows smoke test gains a
  verified-TLS end-to-end case, and CI gains a `windows-tls` job.

### Fixed

- `cfw_fd_close` on Windows fell through without invalidating the
  handle or returning a status after a successful `closesocket`;
  the wrapper is now invalidated and `CFW_OK` returned on all
  platforms.

- Fixed a FreeBSD build failure in the mixed-listener protocol sniff:
  the TLS-detection `recv` used `MSG_DONTWAIT` unconditionally, but the
  flag does not exist on FreeBSD. It is now applied only when
  `CFW_HAVE_MSG_DONTWAIT` is set (the socket is already nonblocking);
  test client sockets use an equivalent portability shim.
- `cfw_ws_client_connect` now validates the request target and caller
  header grammar before emitting the Upgrade request: paths containing
  SP/CTL bytes and header names/values violating the HTTP field
  grammar are rejected with `CFW_ERROR_INVALID_ARGUMENT` instead of
  producing a malformed (or injectable) request line.
- `cfw_ws_client_send_close` now arms the per-call I/O deadline like
  every other send entry point; previously it inherited a stale or
  infinite pump deadline.
- `cfw_ws_client_send` with `CFW_WS_OPCODE_CLOSE` now validates the
  raw close payload (status code and UTF-8 reason) before writing,
  matching `cfw_ws_client_send_close` semantics.
- `cfw_ws_send_close` (server) now validates the status code, rejects
  a reason without a status, and no longer dereferences a NULL reason
  pointer when `reason_size` is nonzero.
- `cfw_ws_client_send*` and `cfw_ws_client_send_close` now reject all
  sends once a close frame has been sent, matching the server-side
  `closing` guard and RFC 6455 close semantics.

## [0.11.0] - 2026-11-27

### Added

- WebSocket client (`cfw/ws_client.h`, ADR 0071): synchronous-style
  RFC 6455 client over the public net/pollset/TLS surface —
  `cfw_ws_client_connect` performs resolve/connect/TLS/Upgrade with a
  deadline and validates `Sec-WebSocket-Accept`, `cfw_ws_client_pump`
  is the pull-style event driver with auto ping/pong and close
  handling, and `cfw_ws_client_send_*` writes masked frames. Cleartext
  `ws://` and `wss://` (client `tls_ctx` with SNI + hostname
  verification) are supported; `examples/ws_client.c` demonstrates
  both. Shared SHA-1/UTF-8/close-status helpers moved to
  `src/cfw/private/ws_proto.*`.
- `wss://` support verified and documented (ADR 0070): the WebSocket
  stack runs unchanged over TLS listeners via the transport seam.
  `examples/ws_echo.c` now accepts optional certificate/key arguments
  to serve `wss://`, and `server_tls_ws_echo` covers the full path —
  TLS handshake, masked client frames, echo, and ping/pong.
- `examples/tcp_echo.c`: nonblocking TCP echo server built entirely on
  the public socket, pollset, and fd APIs (`cfw/net.h`,
  `cfw/pollset.h`, `cfw/fd.h`) — a worked example of custom-protocol
  serving with per-connection pending queues and `CFW_POLL_OUT`
  interest management.

## [0.10.0] - 2026-11-27

### Added

- Public socket and address API (`cfw/net.h`, ADR 0067): the internal
  socket layer is now public. `cfw_addr_t` is a portable opaque
  128-byte address value with `cfw_addr_from_str`/`cfw_addr_resolve`
  (numeric literals and blocking getaddrinfo), `cfw_addr_to_str`,
  `cfw_addr_port`, `cfw_addr_is_ipv4`/`cfw_addr_is_ipv6`, and
  `cfw_addr_any`; `cfw_net_socket`/`bind`/`listen`/`accept`/
  `connect`/`local_addr` manage nonblocking close-on-exec sockets
  owned by `cfw_fd_t`; `cfw_net_send`/`cfw_net_recv` provide
  nonblocking I/O; `cfw_net_peer_addr` and `cfw_net_so_error`
  (SO_ERROR read-and-clear for connect completion) round out the
  surface. All functions return `CFW_ERROR_UNAVAILABLE` on Windows.

- Minimal HTTP/1.1 client (`cfw/http_client.h`, ADR 0068):
  `cfw_http_client_request` performs one request per call — resolve,
  nonblocking connect, optional TLS (client-role `cfw_tls_ctx_t` with
  SNI and hostname verification), send, and full response read under a
  single monotonic deadline. `cfw_http_client_response_t` owns the raw
  response head and decoded body; `cfw_http_client_response_head`
  re-parses the head for status/headers. Supports all methods, caller
  headers (framework-managed names rejected), request bodies,
  Content-Length/chunked/close-delimited response framing, interim 1xx
  skipping, and `max_head_size`/`max_body_size` caps. POSIX only;
  `CFW_ERROR_UNAVAILABLE` on Windows or without TLS support.

- Response-side HTTP primitives (`cfw/http.h`):
  `cfw_http_response_head_parse` parses status line + headers,
  `cfw_http_response_framing` applies RFC 9112 response framing rules
  including the new `CFW_HTTP_BODY_UNTIL_CLOSE`, and
  `cfw_http_request_head_format` serializes request heads.

- `examples/http_client.c`: CLI GET client demonstrating the minimal
  request/response path.

- Public pollset API (`cfw/pollset.h`, ADR 0069): the internal
  readiness event set is now public, completing the nonblocking I/O
  toolkit alongside `cfw/net.h`. `cfw_pollset_create`/`destroy`/
  `add`/`modify`/`remove`/`wait` provide level-triggered readiness
  with per-registration tokens and deadline-bounded waits (epoll on
  Linux, kqueue on macOS/BSD, poll fallback; `CFW_ERROR_UNAVAILABLE`
  on Windows). No behavior changes — promotion only.

## [0.9.0] - 2026-11-27

### Added

- `examples/static_files.c`: static file server example mounting
  `cfw_static_serve` (conditional requests, Range, ETag) alongside a
  dynamic route.
- `examples/multipart_upload.c`: multipart/form-data parsing example
  (`cfw_multipart_boundary` + `cfw_multipart_parse`) reporting part
  names, filenames, and sizes.
- TLS SNI query (ADR 0066): `cfw_tls_conn_get_server_name` returns
  the SNI hostname — the client's offered name on server connections
  (virtual-host routing) or the installed name on client connections.

### Fixed

- Dispatch middleware now runs for requests that match no route
  (ADR 0065): the 404/405 response moved to the end of the middleware
  chain, so prefix-intercepting middleware such as
  `cfw_static_serve` can actually serve unmatched paths — previously
  they 404'd before middleware ran, making static mounts inert.

## [0.8.0] - 2026-11-27

### Added

- `examples/mtls_authz.c`: mutual-TLS authorization example —
  mandatory client certificates plus a SHA-256 fingerprint
  allowlist checked through `req->tls_conn`.
- TLS session exposure to handlers (ADR 0063):
  `cfw_request_t.tls_conn` carries the connection's
  `cfw_tls_conn_t` (borrowed, valid for the dispatch call) when the
  request arrived over TLS — NULL on cleartext — enabling
  mutual-TLS authorization via `cfw_tls_conn_peer_cert_der`,
  ALPN-aware routing via `cfw_tls_conn_alpn`, and session-reuse
  telemetry. Supplied through
  `cfw_dispatch_request_info_t.tls_conn`.
- HTTPS benchmarking: `cfw_bench` accepts a `tls` mode
  (`cfw_bench [requests] [warmup] [workers] tls`) that runs the same
  keep-alive measurement over TLS. Requires a `CFW_ENABLE_TLS` build
  and `CFW_BENCH_TLS_CERT`/`CFW_BENCH_TLS_KEY` (default
  `server.crt`/`server.key`).
- TLS client server name (ADR 0064):
  `cfw_tls_conn_set_server_name` sends SNI in the ClientHello and,
  with `verify_peer`, pins hostname verification against the server
  certificate — previously `verify_peer` checked only the chain.

### Fixed

- TLS connections no longer die spuriously under multi-threaded
  serving: OpenSSL's error queue is per-thread, so errors left by one
  connection's teardown could make `SSL_get_error` report
  `SSL_ERROR_SSL` for unrelated transient results on the next
  connection serviced by the same thread. `cfw_tls_*` operations now
  drain the queue (`ERR_clear_error`) before each `SSL_*` call.
  Found via the new TLS benchmark mode; see
  `audits/2026-11-27-tls-error-queue-isolation-audit.md`.
- Accepted TCP connections now set `TCP_NODELAY` (feature-probed via
  `CFW_HAVE_TCP_NODELAY`), disabling Nagle's algorithm so small
  request/response exchanges are not delayed by delayed-ACK
  interaction.

## [0.7.0] - 2026-11-27

### Added

- Mixed cleartext/TLS listeners (ADR 0061):
  `cfw_server_options_t.tls_detect` sniffs the first byte of each
  accepted connection — a TLS handshake record gets TLS, anything
  else is served as cleartext HTTP on the same port. Requires
  `tls_ctx`; `cfw_server_init` rejects `tls_detect` without it.
- TLS session resumption API (ADR 0062):
  `cfw_tls_conn_get_session`/`cfw_tls_conn_set_session` serialize
  and install `SSL_SESSION` blobs so clients can cache and resume
  sessions across connections (server-side caching uses OpenSSL's
  built-in per-context cache), and `cfw_tls_conn_session_reused`
  reports whether a handshake resumed. Only available with TLS
  support (`CFW_HAVE_TLS`).

## [0.6.0] - 2026-11-27

### Added

- Optional TLS transport module `cfw/tls.h` backed by OpenSSL 3.x
  (ADR 0057, implementing the deferred Phase 6 boundary from ADR
  0030): `cfw_tls_ctx_t` for certificate/trust/verify configuration
  and `cfw_tls_conn_t` for nonblocking `SSL_accept`/`SSL_read`/
  `SSL_write`/`SSL_shutdown` over `cfw_fd_t` sockets with explicit
  want-read/want-write hints and `SSL_pending` reporting for
  pollset-driven event loops. Enabled with `-DCFW_ENABLE_TLS=ON`
  (CMake option `CFW_ENABLE_TLS`, default OFF — the default build
  remains dependency-free); `CFW_HAVE_TLS` in `cfw_config.h` reports
  availability and all entry points return `CFW_ERROR_UNAVAILABLE`
  when compiled out.
- `cfw_server_t` HTTPS listener support (ADR 0058): setting
  `cfw_server_options_t.tls_ctx` makes every accepted connection
  perform a TLS handshake before HTTP parsing, with poll interest
  driven by the TLS want-direction hints during the handshake and
  `close_notify` sent best-effort on teardown. `cfw_server_init`
  returns `CFW_ERROR_UNAVAILABLE` when `tls_ctx` is set in a
  non-TLS build.
- `cfw_http1_conn_options_t.transport`: optional
  `cfw_http1_transport_t` read/write override letting any byte-stream
  transform (TLS today) wrap a `cfw_http1_conn_t` while the conn
  retains fd ownership. Options structs must now be zero-initialized
  (`memset`) so optional fields default off — all in-tree callers
  updated. Cleartext behavior is unchanged when `transport` is NULL.
- `debug-tls` CMake preset exercising the TLS module; TLS unit tests
  generate their CA/server/client certificates into the build tree at
  configure time (no key material committed).
- Peer certificate access (ADR 0057 follow-up):
  `cfw_tls_conn_peer_cert_der` returns the DER encoding of the
  certificate the peer presented — the identity needed for
  mutual-TLS authorization — with a size-then-fetch contract
  (`CFW_ERROR_OVERFLOW` reports the required buffer size) and an
  empty result when no certificate was sent. TLS builds only.
- TLS ALPN negotiation (ADR 0060): `cfw_tls_ctx_options_t.alpn_protos`
  configures a protocol list — servers select by server preference
  with NOACK fallback when nothing matches, clients send their list
  in the ClientHello, and `cfw_tls_conn_alpn` reports the negotiated
  protocol. Available in `CFW_ENABLE_TLS` builds.
- Streaming HMAC-SHA256: `cfw_hmac_sha256_init`/`update`/`final`
  allow incremental MAC computation over large or arriving-in-pieces
  data; `cfw_hmac_sha256` is now implemented on top of the streaming
  API with identical output (all RFC 4231 vectors still pass).
- Base64url codec variant (ADR 0059): `cfw_base64url_encode`/
  `cfw_base64url_decode`/`cfw_base64url_encode_bound` implement RFC
  4648 section 5 for URL-safe tokens — unpadded canonical encoding,
  decoding that accepts unpadded or canonically padded input with
  the same strictness as the standard base64 decoder.
- `cfw_example_tls_server` example demonstrating `tls_ctx` HTTPS
  serving; compiles in all builds and reports a clear message when
  TLS support is not enabled.

### Fixed

- `cfw_upgraded_recv` now honors the connection transport, so
  protocol upgrades (WebSocket/`wss://` and the generic `upgrade`
  hook) work over TLS listeners instead of receiving ciphertext.

### Changed

- Reduced per-request event-loop overhead: connection interest changes
  are only pushed to the pollset when the mask actually changes (the
  listener is no longer re-`epoll_ctl`'d every step), queued responses
  are flushed opportunistically instead of always waiting for a
  `POLLOUT` wakeup, and the epoll/kqueue backends reuse their modify
  records and wait buffers instead of allocating per call. Loopback
  `cfw_bench` improved ~10% single-worker (~9.7k → ~10.8k req/s) and
  ~25% at four workers (~46k → ~58k req/s).

## [0.5.0] - 2026-11-27

### Added

- `SO_REUSEPORT` multi-instance serving (ADR 0056): new `reuse_port`
  option on `cfw_server_options_t` lets multiple `cfw_server_t`
  instances — typically one per `cfw_thread_t` worker — share a
  listen address with kernel-level connection distribution. Support
  is compile-probed (`CFW_HAVE_SO_REUSEPORT`); init fails loudly with
  `CFW_ERROR_UNAVAILABLE` on platforms without it. This delivers the
  deferred Phase 2/5 scaling path now that `cfw/thread.h` and
  `cfw/sync.h` exist.
- `examples/threaded_server.c`: reference multi-worker server — N
  `cfw_thread_t` workers each running a `cfw_server_t` with
  `reuse_port` on a shared dispatch, with a mutex/condvar startup
  rendezvous.
- `tests/bench/bench_server.c` (`cfw_bench`): manual loopback
  keep-alive benchmark reporting requests/second and response
  throughput for `cfw_server_t` (POSIX builds, not a CTest case).
- Per-request completion audit hook (ADR 0055): new optional
  `request_done`/`request_done_user` fields on `cfw_server_options_t`
  deliver a `cfw_request_record_t` exactly once per parsed request
  head — method, target, version, final status (0 when no response
  was produced), decoded request-body bytes, response bytes handed to
  the writer, monotonic duration, peer address, and an upgraded flag.
  Records cover dispatched responses, server-generated errors and
  rejections, finished or aborted streams, 101 upgrades, and
  connections killed mid-request. This closes the roadmap's deferred
  "structured audit logging" item; applications can build access logs
  and security monitoring on it without per-request allocation.

## [0.4.0] - 2026-11-26

### Added

- CI coverage for additional platforms: a FreeBSD job runs the `debug`
  preset inside a QEMU VM (`vmactions/freebsd-vm`, releases 14 and 15),
  exercising the kqueue pollset backend end-to-end, and a Windows job
  performs a compile-only check (configure + build, no tests) to catch
  POSIX-isms leaking into shared code while the Windows socket/pollset
  stubs remain `CFW_STATUS_UNAVAILABLE` (ADR 0011).
- Portable maximum-alignment type (ADR 0054): new public header
  `cfw/max_align.h` defining `cfw_max_align_t`, a C11-portable union
  that replaces `max_align_t` (a POSIX extension absent from MSVC) in
  the inline-storage alignment padding of `cfw_mutex_t`, `cfw_cond_t`,
  and `cfw_thread_t`. No layout or ABI change.

### Changed

- Internal platform and feature detection (ADR 0053): raw compiler/OS
  macros are no longer scattered through the sources. CMake now probes
  capabilities at configure time and generates an internal
  `CFW_PLATFORM_*`/`CFW_HAVE_*` header; a single private
  `platform_detect.h` owns feature-test macro defaults and normalized
  selection. Pollset backend selection is explicit and compile-fixture
  targets now exercise the epoll, kqueue (via a stub header on
  non-kqueue hosts), poll, and none paths on every build. No public API
  or behavioral change.

### Fixed

- macOS/BSD polling: kqueue readiness was gated on BSD `NOTE_*`
  fflags, but those flags describe vnode/user events rather than
  READ/WRITE readiness. Delivered `EVFILT_READ`/`EVFILT_WRITE` events
  now map directly to `CFW_POLL_IN`/`CFW_POLL_OUT`, with `EV_EOF`
  reported as `CFW_POLL_HUP` and `EV_ERROR` as `CFW_POLL_ERR`.
- macOS build: the kqueue pollset backend was nested inside the epoll
  `#ifdef` branch, so on macOS/BSD it never compiled — the pollset fell
  through to the unavailable-backend stubs and the shared helpers were
  unused, failing `-Werror` builds. The backend selection is now a flat
  `epoll / kqueue / poll / none` conditional chain, so kqueue actually
  builds on Apple/BSD targets.
- macOS build: `cfw_file_open_mode` was compiled whenever `O_NOFOLLOW`
  was visible, but macOS hides that BSD extension under
  `_POSIX_C_SOURCE 200809L`, leaving the helper unused and failing
  `-Werror` builds. The helper is now guarded on `defined(O_NOFOLLOW)`
  so it only exists where it is actually used.
- macOS build: `cfw_log` failed Clang's `-Wformat-nonliteral` (enabled
  by `-Wformat=2`) because the printf-style format is a runtime
  parameter. The pass-through `vsnprintf` call is now wrapped in a
  scoped diagnostic suppression, and `cfw_log` is annotated with a new
  portable `CFW_PRINTF_FORMAT` attribute so callers still get compile
  -time format checking.
- macOS build: `cfw_net_socket` passed `SOCK_CLOEXEC` to `socket()`
  unconditionally, but macOS and the BSDs do not define that flag.
  `SOCK_CLOEXEC` is now guarded like `SOCK_NONBLOCK`, with close-on-exec
  applied via `fcntl(F_SETFD, FD_CLOEXEC)` where the flag is unavailable;
  the non-Linux `accept` path now sets `FD_CLOEXEC` on accepted sockets
  as well, matching the `accept4` behavior on Linux.
- macOS/BSD portability audit: `_POSIX_C_SOURCE` hides several Darwin
  extensions, so affected translation units now also define
  `_DARWIN_C_SOURCE` on `__APPLE__`. This restores `SO_NOSIGPIPE` in
  the socket layer (previously SIGPIPE suppression silently no-oped,
  so a client disconnect could kill the server), `O_NOFOLLOW`/`openat`
  in the confined file open (previously returned
  `CFW_ERROR_UNAVAILABLE`, breaking static file serving and its tests
  on macOS), and the `arc4random_buf` declaration in the CSPRNG
  (previously an implicit-declaration build failure).
- macOS/BSD build: `cfw_server_init` passed `SOCK_NONBLOCK` to
  `socketpair()`, a flag only Linux defines. The wake channel is now
  created with plain `SOCK_STREAM` and configured nonblocking and
  close-on-exec via `fcntl`, with `SO_NOSIGPIPE` applied where
  available. The wakeup drain also no longer requires `MSG_DONTWAIT`,
  which some BSDs do not define.
- Pollset test coverage: `CFW_POLLF_FORCE_POLL` previously only
  overrode the epoll backend, so on macOS/BSD the "poll fallback" test
  binary still exercised kqueue and the `poll()` backend was never
  compiled there. The override now takes precedence on every POSIX
  platform.
- macOS build: the static-file mount's slot and scratch-pointer casts
  from `unsigned char *` tripped Clang `-Wcast-align`. The casts now
  go through `void *`; alignment is still guaranteed by the arena's
  `cfw_max_align_t` allocation alignment and the slot stride.
- Windows build: `max_align_t` is a POSIX extension, not ISO C11, and
  is absent from MSVC — it broke `cfw_mutex_t`, `cfw_cond_t`,
  `cfw_thread_t`, and the arena alignment constant. The new portable
  `cfw_max_align_t` (ADR 0054) replaces it everywhere.
- Windows build: MSVC only exposes C11 library features such as
  `<stdatomic.h>` in `/std:c11` mode. C sources in strict-flag targets
  now compile with `/std:c11`, scoped by a `COMPILE_LANGUAGE`
  generator expression so C++ consumers are unaffected.
- Windows build: `fs.c` used the POSIX-only `S_ISREG`/`S_ISDIR` mode
  tests (now defined over `_S_IFMT` for MSVC), referenced an
  undefined `CFW_FILE_FSTAT_FUNC` (typo for `CFW_FILE_STAT_FUNC`,
  `_fstat64`), and drew `_CRT_SECURE_NO_WARNINGS`-gated deprecation
  warnings for `_open`/`_read`/`_close`/`_lseeki64`.
- Windows build: the endianness runtime probe in `platform.c` was
  unreachable code on known little-endian targets (MSVC C4702 under
  `/W4`). It is now a macro expanded only where no compile-time
  answer exists.
- Windows build: `cfw_multipart_parse` could read `next`
  uninitialized when MSVC's flow analysis could not prove
  `cfw_mp_delim_trailer` had set it (C4701); it is now initialized,
  matching the first delimiter loop.
- FreeBSD build: the configure-time `accept4` probe compiled despite
  the function being undeclared (implicit declarations are only
  warnings in the probe's default dialect), so `CFW_HAVE_ACCEPT4` was
  wrongly enabled and the strict `-Werror` build failed. Feature probes
  now compile with `-Werror=implicit-function-declaration`, and the
  accept path falls back to `accept` + `fcntl` on the BSDs.
- macOS build: `cfw_sync_to_abstime` passed `&abstime->tv_sec` /
  `&abstime->tv_nsec` (`long *` on Darwin) to `cfw_checked_add_i64`
  (`int64_t *`), and every pthread mutex/cond cast from
  `unsigned char *` storage tripped Clang `-Wcast-align`. The deadline
  arithmetic now uses `int64_t` temporaries assigned to the `timespec`
  fields, and the primitive pointers are formed through the union's
  `cfw_max_align_t` member so no cast increases required alignment.
- Windows build: MSVC's `<stdatomic.h>` additionally requires
  `/experimental:c11atomics` on top of `/std:c11`; C sources in
  strict-flag targets now pass both. The SRWLOCK/condition-variable
  APIs require `_WIN32_WINNT >= 0x0600`, so `platform_detect.h` now
  pins a modern floor, and `sync.c` calls the correctly spelled
  `InitializeConditionVariable`. `_CRT_SECURE_NO_WARNINGS` in `fs.c`
  was defined after `<stdio.h>`/`<string.h>` had already pulled in the
  CRT headers, so it is now defined before any include.
- macOS/FreeBSD build: an adjacent string-literal pair in the malformed
  multipart fixture tripped Clang's `-Wstring-concatenation` under
  `-Werror`; the intended single literal is now explicitly
  parenthesized.

## [0.3.0] - 2026-11-26

### Added

- Synchronization primitives (ADR 0050): new `cfw/sync.h` module with
  `cfw_mutex_t` (`cfw_mutex_init`/`destroy`/`lock`/`try_lock`/`unlock`)
  and `cfw_cond_t` (`cfw_cond_init`/`destroy`/`wait`/`signal`/
  `broadcast`), backed by pthreads on POSIX and
  SRWLOCK/CONDITION_VARIABLE on Windows. Fixed inline storage — no
  allocation — non-recursive mutex semantics,
  `CFW_ERROR_WOULDBLOCK` from contended try-locks, and
  `cfw_cond_wait` with an optional monotonic `cfw_timepoint_t`
  deadline returning `CFW_ERROR_TIMEOUT`. Enables safe sharing of
  state between a server's event-loop thread and application-owned
  threads; thread creation itself remains deferred. `libcfw` now
  links the platform thread library (`Threads::Threads`, resolved
  automatically by `find_package(cfw)`).
- Thread spawn primitive (ADR 0051): new `cfw/thread.h` module with
  `cfw_thread_create`/`cfw_thread_join`/`cfw_thread_detach` —
  joinable thread creation with `int` exit statuses, fixed inline
  handle storage, pthreads on POSIX and `CreateThread` on Windows.
  Scoped to spawn/join/detach only; stack sizes, cancellation, TLS,
  and pools remain deferred. Completes the application-concurrency
  story begun by the sync primitives (ADR 0050).
- kqueue pollset backend (ADR 0052): the internal event-set
  abstraction now uses `kqueue`/`kevent` on macOS and the BSDs
  instead of the O(n) `poll()` fallback. Per-handle records map
  kevent `udata` for O(1) event lookup, READ/WRITE filter readiness
  merges into single level-triggered events, and timeouts keep
  nanosecond precision via relative `timespec` deadlines. The `poll()`
  fallback remains for other POSIX; abstraction contract unchanged.

## [0.2.0] - 2026-11-26

### Added

- Protocol upgrades (ADR 0034): handlers may return `101 Switching
  Protocols` for requests carrying an `Upgrade` header when the new
  `cfw_server_options_t.upgrade` hook is configured; the server then
  stops HTTP framing and delivers readiness events
  (`CFW_UPGRADE_EV_*`) for the application's protocol. Upgraded
  connections get `cfw_upgraded_recv`/`cfw_upgraded_send`/
  `cfw_upgraded_close` raw I/O with input bytes buffered past the
  request handed off intact, bounded output via `max_out_size`,
  `cfw_upgraded_out_free` send-queue headroom queries, a final
  `CFW_UPGRADE_EV_CLOSE` hook event for per-connection cleanup, and
  `keep_alive_timeout` as the idle deadline. Without the hook, 101 is
  sent as an ordinary response (previous behavior preserved).
- WebSocket module (ADR 0035, RFC 6455): new `cfw/ws.h` provides
  opening-handshake helpers (`cfw_ws_handshake_validate`,
  `cfw_ws_accept_key`, `cfw_ws_handshake_accept`) backed by in-tree
  SHA-1/base64, plus a connection object (`cfw_ws_create`,
  `cfw_ws_on_event`, `cfw_ws_send*`, `cfw_ws_send_close`,
  `cfw_ws_is_closed`) for the upgraded data path: incremental masked
  frame parsing, fragmentation reassembly bounded by
  `max_message_size` (default 1 MiB, close 1009), UTF-8 validation on
  text messages (close 1007), protocol-error closes (1002), automatic
  ping→pong, close-handshake echo, and transactional fragmented sends
  with `CFW_ERROR_WOULDBLOCK` backpressure. Cleartext `ws://` only;
  `wss://` remains deferred with TLS (ADR 0030). Includes a runnable
  echo example (`examples/ws_echo.c`, `cfw_example_ws_echo`).
- File-read primitives and response-stream adapter in `cfw/fs.h`:
  `cfw_file_t` owning read-only handle (`cfw_file_open`,
  `cfw_file_read`, `cfw_file_close`) plus `cfw_file_stream_t`, a
  pull-style body source assignable to `cfw_response_t.stream` for
  streaming files without buffering them whole. This is the foundation
  for a future static-file module; path validation and traversal
  protection remain the caller's responsibility.
- Response stream cleanup hook: `cfw_response_t.stream_end`
  (`cfw_response_stream_end_fn`) runs exactly once when a streaming
  response finishes or its connection dies mid-stream, letting apps
  release per-stream resources such as open files. Includes
  `cfw_file_stream_end`, a ready-made adapter for `cfw_file_stream_t`.
- Static file serving (ADR 0036): new `cfw/static.h` provides
  `cfw_static_mount_init` + `cfw_static_serve`, a dispatch middleware
  that streams GET/HEAD requests under a URL prefix from a document
  root. Percent-decodes and validates suffixes (rejects `..`,
  encoded traversal, NUL, backslash), resolves directories to
  `index.html`, maps extensions to Content-Type, and serves through a
  fixed arena slot pool (`max_concurrent` × `buffer_size`, 503 on
  exhaustion) with cleanup via `stream_end` on completion or abort.
  File access uses confined descriptor-relative opens (ADR 0037):
  symlink components are rejected on POSIX, the final descriptor is
  verified as a regular file, and HEAD applies the same confinement
  check as GET.
- HTTP-date parsing (ADR 0038): `cfw_http_date_parse` and
  `cfw_http_date_parse_at` accept IMF-fixdate, obsolete RFC 850, and
  ANSI C `asctime` timestamps, validate calendar fields, and resolve
  RFC 850 two-digit years against an explicit or wall-clock reference
  time per the RFC 9110 50-year rule.
- Static conditional requests and Range support (ADR 0039): the static
  middleware now emits `Last-Modified`/`Accept-Ranges`, returns 304
  for satisfied `If-Modified-Since`, 412 for failed
  `If-Unmodified-Since`, and honors single-range `Range` requests with
  206/`Content-Range` (416 when unsatisfiable). New fs primitives
  `cfw_file_fstat` and `cfw_file_seek` provide handle-relative
  metadata and positioned reads; new status codes 206, 412, 416.
- Signed tokens (ADR 0048): new `cfw/signed.h` module —
  `cfw_signed_encode`/`cfw_signed_decode` implement a
  versioned `v1.<base64(payload)>.<base64(HMAC-SHA256)>` envelope
  for signed cookies, CSRF tokens, and similar caller-bound values.
  Allocation-free encode (payload segment encoded in place, MAC over
  the contiguous encoded prefix), constant-time verification, strict
  canonical-base64 parsing, and `cfw_signed_encode_bound` for
  capacity planning. Integrity only — no confidentiality, expiry, or
  replay protection (callers embed those in the payload).
- Byte-to-text codecs (ADR 0047): new `cfw/codec.h` module with
  canonical RFC 4648 base64 (`cfw_base64_encode`/`decode` +
  `cfw_base64_encode_bound`) and hex (`cfw_hex_encode`/`decode` +
  `cfw_hex_encode_bound`). Decoders are strict — canonical padding
  and pad bits for base64, even-length digit-only for hex — for
  token/signature material. `ws.c` now uses the shared codec instead
  of private base64 copies, tightening key validation to canonical
  form.
- Cryptographic primitives (ADR 0046): new `cfw/crypto.h` module with
  SHA-256 (`cfw_sha256_init`/`update`/`final` streaming API and
  one-shot `cfw_sha256`), HMAC-SHA256 (`cfw_hmac_sha256`, RFC 2104),
  and `cfw_secure_equal` constant-time comparison. Intended for
  integrity tags, MACs (signed cookies, tokens, webhook signatures),
  and non-adversarial checksums — explicitly not a password-hashing
  function (memory-hard KDFs remain out of scope).
- Cookie parsing and serialization (ADR 0045): new `cfw/cookie.h`
  module — `cfw_cookie_parse` splits a Cookie header into zero-copy
  name/value pairs (token names, cookie-octet values, DQUOTE
  stripping, strict malformed-input rejection), and
  `cfw_cookie_serialize` renders Set-Cookie values with Path,
  Domain, Max-Age, Expires, Secure, HttpOnly, Partitioned, and
  SameSite attributes.
- URI percent-decoding primitive (ADR 0044): new `cfw/uri.h` module
  with `cfw_uri_decode` — strict `%XX` decoding, NUL-terminated
  output, and flags for `+`→SP (form components), NUL rejection, and
  backslash rejection (filesystem paths). `cfw_query_parse` and the
  static-file path decoder now share it; new
  `cfw_route_param_decode` helper decodes route parameter values on
  demand. Route matching still operates on the raw encoded path, so
  `%2F` cannot fabricate segments. `cfw_query_parse` scratch
  requirement is now `query->size + 1`.
- multipart/form-data parsing (ADR 0043): new `cfw/multipart.h`
  module — `cfw_multipart_boundary` extracts the boundary parameter
  from Content-Type, `cfw_multipart_parse` splits a buffered body
  into parts with Content-Disposition name/filename unescaping,
  per-part Content-Type, raw header blocks, and zero-copy body spans.
  Strict delimiter semantics (CRLF-anchored boundaries, trailer
  validation, boundary-prefix collision handling) and bounded
  capacity/drop accounting.
- Query-string parsing (ADR 0042): new `cfw/query.h` module with
  `cfw_query_parse` (form-urlencoded pairs, `+`/`%XX` decoding into
  caller scratch, capacity/drop accounting, strict malformed-escape
  rejection) and `cfw_http_target_query` in `cfw/http.h` for
  extracting the query component of any request-target.
- Known-length streaming responses (ADR 0041): `cfw_response_t` gains
  `stream_size`/`CFW_STREAM_SIZE_UNKNOWN`. A stream with a declared
  length is framed with `Content-Length` + identity bytes on every
  HTTP version (no chunked TE), keeps keep-alive (including HTTP/1.0),
  emits exactly the declared bytes (over-long sources truncated), and
  closes the connection if the stream ends early. HEAD responses now
  report the real `Content-Length`. The static middleware declares
  file/range sizes, so static downloads lose chunk framing entirely.
- Static entity-tag validators (ADR 0040): the static middleware now
  emits a strong `ETag` (`"<mtime>-<size>"`) and honors the full
  RFC 9110 conditional model — `If-Match` (strong), `If-None-Match`
  (weak, →304), `If-Range` entity-tags (strong → range gating) — with
  correct precedence over the date-based validators from ADR 0039.

## [0.1.0] - 2026-11-26

### Added

- Repository bootstrap for `cfw`, a C11 dependency-free web framework
- Public API conventions with the `cfw_` prefix
- Version and status primitives
- Checked arithmetic helpers for `u32`, `u64`, `i64`, and `size_t` addition,
  subtraction, and multiplication
- `CFW_ERROR_OVERFLOW` status for representability failures
- Immutable byte-span primitive with bounds-checked subspan extraction
- Owning byte-buffer primitive with checked growth and span views
- Monotonic duration, timepoint, and deadline primitives for timeout handling
- Non-owning string-view primitive with byte-exact and ASCII case-insensitive
  comparison plus prefix/suffix checks
- Logging facade with level filtering, bounded formatted messages, pluggable
  sinks, approximate rate limiting, and dropped-message accounting
- Bump-allocator memory regions (`cfw_arena_t`) with aligned allocation,
  oversized-request handling, zeroed allocation, and bulk reset
- Platform capability detection: OS/architecture/endianness enums,
  pointer width, diagnostic names, and OS page-size query
- Owning file-descriptor wrapper (`cfw_fd_t`) with unique-ownership close
  and release semantics per the Phase 2 design record
- Cryptographic random-source boundary: OS CSPRNG bytes, `u64` draws, and
  unbiased bounded generation via rejection sampling
- Filesystem boundary primitives for regular-file size and directory checks
- Documented platform support matrix covering Linux, macOS, BSD, and Windows
- Internal pollset abstraction: level-triggered event sets with epoll on
  Linux, poll() fallback on other POSIX, deadline-aware waits, and per-fd
  tokens
- Internal nonblocking socket primitives: numeric IPv4/IPv6 addresses,
  socket/bind/listen/accept/connect wrappers, and `CFW_ERROR_WOULDBLOCK`
  status for nonblocking I/O
- HTTP/1.x token primitives: method, version, and status enums with strict
  bounded parsers and canonical names
- Allocation-free HTTP header-block iterator with strict token grammar,
  OWS trimming, and obs-fold/bare-CRLF rejection
- Strict HTTP request-line parser producing method, target, and version
  with single-space grammar and control-character rejection
- Complete request-head parser validating request line, headers, and the
  empty-line terminator with nothing permitted after it
- Request body framing detection with request-smuggling-resistant rules:
  conflicting Content-Length rejected, TE+CL rejected, only sole
  "chunked" transfer coding accepted
- Incremental zero-copy chunked-transfer decoder with bounded line state,
  strict grammar, and pipelining-safe consumption
- HTTP response serialization: status line, validated header lines, full
  response head formatting, and body-allowance rules (HEAD/1xx/204/304)
- Incremental request-head reader with configurable size limit,
  boundary-spanning terminator detection, and pipelining-safe consumption
- HTTP/1.1 server message reader: per-connection state machine with
  keep-alive, pipelining, streaming zero-copy bodies, and configurable
  head/body/pending resource limits
- HTTP/1.1 connection binding: nonblocking socket ownership, integrated
  request reads, bounded response queue, and graceful close-after-write
- Route table with segment-exact matching, `:name` path parameters, static-segment
  priority, duplicate-parameter rejection, and arena-backed storage (ADR 0026)
- HTTP target path extraction supporting origin-form, absolute-form, and
  OPTIONS `*` targets
- Request dispatch pipeline: ordered onion-model middleware with
  short-circuit cancellation, terminal handler, configurable error
  mapping (400/404/500), and automatic Content-Length response heads
- Per-route handlers via `cfw_dispatch_add_route` and the router's opaque
  route extension pointer (`cfw_router_add_ex`, ADR 0028)
- End-to-end integration test binary exercising TCP, HTTP/1.1 framing,
  dispatch, middleware, and response serialization
- `cfw_server_t` lifecycle: listener management, single-threaded event
  loop (`cfw_server_run`/`cfw_server_step`), connection limits,
  keep-alive/request timeouts, graceful stop via wake pipe, and
  accept/error/request diagnostics counters (ADR 0029)
- `Connection: close` response header on non-keep-alive requests and
  correct deadline handling during response drain
- TLS scope decision: out of scope for the core library; boundary
  preserved for a future optional module (ADR 0030)
- API/ABI stability policy document (docs/api-stability.md)
- Platform matrix updated to reflect implemented capabilities
- Additional adversarial HTTP fuzz seeds
- Graceful drain on shutdown: `cfw_server_run` keeps serving existing
  connections after `cfw_server_stop` until `drain_timeout` expires
- `Expect: 100-continue` support: interim `100 Continue` response emitted
  at request-head time so waiting clients are not stalled
- DNS resolution for server listen hosts via getaddrinfo (init-time
  only; first address in the configured family)
- Response framing hardening: body-allowed responses now always emit a
  correct Content-Length ("0" for empty bodies, previously omitted —
  which broke keep-alive delimiting), and handler-supplied
  Content-Length is stripped whenever the server manages framing,
  preventing client hangs from mismatched values
- HEAD requests fall back to GET routes and emit Content-Length like
  GET; method mismatches now return `405 Method Not Allowed` with an
  `Allow` header instead of 404 (`allowed_methods` bitmask added to
  `cfw_route_match_t`)
- RFC 9110 Expect handling: unrecognized expectations now get
  `417 Expectation Failed` and connection close; `100-continue` token
  lists are supported; `CFW_HTTP_STATUS_EXPECTATION_FAILED` added
- RFC 9112 Host enforcement: HTTP/1.1 requests without a non-empty Host
  field are rejected with 400 and the connection closed
- Audit hardening for streaming and dispatch: `cfw_dispatch_request`
  now resets `stream`/`stream_user` on reused responses; stream drain
  deadline measures inactivity rather than total stream duration;
  handler-supplied Transfer-Encoding is stripped and Content-Length
  removed when streaming so server framing cannot be corrupted;
  rejected connections get a drain deadline
- Fixed a pollset registration leak when a connection fd closed during
  response drain: the cached handle is now used for pollset operations,
  preventing fd-number reuse from starving new connections
- Automatic `Date` response header (IMF-fixdate) unless the handler
  supplies one; `cfw_time_wall_now` wall-clock primitive and
  `cfw_http_date_format` formatter added
- Response streaming: pull-style `cfw_response_stream_fn` body source
  with chunked transfer-encoding for HTTP/1.1 and close-delimited framing
  for older versions, bounded output backpressure, and keep-alive
  preservation (ADR 0031)
- Peer address exposure: `cfw_request_t.remote_addr` carries the
  formatted "ip:port" peer address ("[v6]:port" for IPv6) for IP-based
  middleware, logging, and rate limiting; supplied via the new
  `cfw_dispatch_request_ex` variant (ADR 0032)
- Request-body upload streaming: optional `upload_begin`/`upload_write`/
  `upload_end` server hooks deliver decoded body pieces incrementally
  to an application sink, removing the `max_body_size` memory bound for
  opted-in routes; the token reaches handlers via
  `cfw_request_t.upload`/`cfw_dispatch_request_info_t` (ADR 0033)
- End-to-end request-smuggling security suite (tests/security):
  CL/TE conflicts, duplicate Content-Length, non-chunked and
  multi-coding Transfer-Encoding, obs-fold, malformed request lines,
  invalid Content-Length, and bare-LF chunked bodies all yield 400
- CMake build, presets, sanitizer configuration, install rules, and CMake
  package config
- Custom unit-test harness with debug, release, and sanitizer verification
- Development, testing, security, audit, roadmap, and decision-record
  documentation
- C++ consumer smoke test compiling all public headers as C++ and linking
  against `libcfw` (built when a C++ compiler is available)
- Install/package smoke test: scratch-prefix install plus a
  `find_package(cfw)` consumer build and run
- Adversarial HTTP fuzz corpus (`tests/fuzz/corpus`, 26 inputs) replayed
  through the parser, chunked decoder, and server pipeline by the new
  `http_fuzz_corpus` test
- GitHub Actions CI running all presets on Ubuntu and macOS (the macOS
  leg covers the `poll()` backend)
- `examples/minimal_server.c`: compilable quickstart server built by
  default (`CFW_BUILD_EXAMPLES`), keeping the README example honest
- `cfw_pollset_poll_tests`: pollset suite compiled against the `poll()`
  fallback via a test-only `CFW_POLLF_FORCE_POLL` override, verifying the
  non-epoll backend on Linux
- Fuzz suite extended to the dispatch pipeline (routing, scratch arrays,
  error mapping) and mutation iterations raised to 100k; `server_soak`
  gained 200 connection-churn cycles
- API contract comments added to previously undocumented public headers
  (span, status, version, platform, checked arithmetic, buffer)
- Server regression tests for previously uncovered paths: upload abort
  on mid-body protocol errors, stream callback failure and empty-chunk
  contract violation, warn logging on rejected requests, the blocking
  `cfw_server_run` loop with `drain_timeout`, oversized response-head
  scratch growth, and exhaustive method/status enum round-trips
- Core-primitive edge-case tests: i64 checked arithmetic, strview
  affixes, time NULL outputs, log level/throttle paths, buffer/span
  invalid state, arena `SIZE_MAX` overflow, and `cfw_fd_init(NULL)`

### Fixed

- `cfw_logger_t` in `cfw/log.h` now compiles for C++ consumers: the
  rate-limiting counter fields map to `std::atomic` under `__cplusplus`
  with size `static_assert`s preserving layout parity with the C
  `_Atomic` types; C-only warnings are no longer applied to C++ targets
