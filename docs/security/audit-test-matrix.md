<!-- SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 -->

# Audit-to-test matrix

This matrix maps every `docs/security/audit-catalog.md` entry to the
test suites and files that provide recurring coverage. It exists so an
audit can verify "covered by" claims mechanically instead of by
memory, and so new tests can be placed against the audit they serve.
Update it in the same change that adds or removes coverage.

The machine-checked form of this mapping is `tests/audit-map.txt`,
verified by `scripts/cfw-audit-check.sh` (CI job `audit-map`): every
catalog section must list at least one resolving test-case, file,
preset, or job reference there. Keep the two in sync — the manifest is
the enforcement, this document is the rationale.

Coverage legend: **unit** = `ctest` `cfw_unit`, **security** =
`cfw_security`, **integration** = `cfw_integration`, **fuzz** =
`tests/fuzz` corpus runs, **sanitizers** = ASan/UBSan preset runs of
the same suites, **tsan** = ThreadSanitizer preset runs.

## 1. Memory safety audit

| Coverage | Where |
| --- | --- |
| Allocation/deallocation paths | unit `arena/*`, `buffer/*`, `span/*`; sanitizers preset over all suites |
| Parser buffers and cursor arithmetic | fuzz `fuzz_http*`, `fuzz_head_reader`, `fuzz_multipart`, `fuzz_query`, `fuzz_uri`; unit `http1*`, `http2_*`, `hpack`, `codec`, `multipart`, `http_oracle` |
| Callback ownership transfers | unit `http_async/*`, `http2_client*/*`, `http_proxy/*`, `dispatch/*`; integration `client_*` |
| Error cleanup paths | unit misuse/argument tests across all modules; chaos `integration/chaos_*` |
| Platform handle ownership | unit `fd`, `fdpass`, `net`, `pollset`; integration `chaos_fd_reclaim` |
| Whole-codebase NULL/UAF/leak hypotheses | `tools/analyzer/cfw_analyze` via `scripts/cfw-analyze.sh` — ratchet gate against `tools/analyzer/baseline.txt` (triaged findings only); its own suite `tests/analyzer/test_cfw_analyze.py` |

## 2. Integer and bounds audit

| Coverage | Where |
| --- | --- |
| Header/body lengths, capacity math | unit `checked_arithmetic`, `buffer/*`, `http*` limit cases, `http_oracle/known_vectors`; security `smuggling_cl_garbage`, `smuggling_duplicate_cl` |
| Timeout/size-limit conversions | unit `time/*`, `config/*` boundary values |
| Index/slice operations | unit `span/*`, `strview/*`, `uri/*` |
| Allocation-size multiplication | unit `checked_arithmetic`, `arena/*` |

## 3. Parser and protocol audit

| Coverage | Where |
| --- | --- |
| HTTP/1.x request line, headers, chunked | security `smuggling_*` (10 cases); unit `http_oracle/*` strict-reference differential; fuzz `fuzz_http`, `fuzz_http1_conn`, `fuzz_head_reader`; unit `http`, `http1`, `http1_conn` |
| Content-length / TE conflicts | security `smuggling_cl_te_conflict`, `smuggling_te_*` |
| Connection reuse, pipelining, upgrades | unit `http1_conn`, `http2_conn`, `server`; integration `chaos_pipelined_then_rst`, `chaos_h2c_*` |
| WebSocket framing | unit `ws/*` (incl. `ws_fuzz_frames`); fuzz `fuzz_ws_*`; integration `ws_client_*` |
| HTTP/2 framing/HPACK/state machine | unit `http2_frame`, `hpack`, `http2_conn`, `http2_app`, `http2_client`, `http2_client_async` |

## 4. API misuse audit

| Coverage | Where |
| --- | --- |
| NULL/invalid args, double init/cleanup | `*_arguments`, `*_validation`, `*_rejects_*` cases in nearly every unit module |
| Callback reentrancy, lifetime | unit `http_async`, `http2_client_async`, `dispatch`, `proxy`; integration `client_session_*` |
| ABI-visible structures | `version/abi_version`, `cpp_consumer` build, `install_smoke` |

## 5. Concurrency and cancellation audit

| Coverage | Where |
| --- | --- |
| Data races, shutdown races | tsan preset over `cfw_unit` + `cfw_integration`; unit `sync`, `thread`, `server` drain tests |
| Cancellation, graceful shutdown | unit `server/*` shutdown/drain cases; integration `chaos_half_close`, `chaos_rst_*` |
| Cross-thread stop contracts | unit `http_async`, `http2_client_async`, `http_proxy`, `proxy` stop tests |

## 6. Denial-of-service audit

| Coverage | Where |
| --- | --- |
| Slowloris, dribble, oversized input | integration `chaos_slowloris`, `chaos_dribble_*`, `chaos_oversized_head`, `chaos_chunked_flood`, `chaos_connection_ceiling` |
| Header/body/queue caps | unit `http*` limit cases, `http1_pending_compaction`, `http_async` pending-overflow, `http2_client_async` bounds, `ratelimit` |
| FD exhaustion | integration `chaos_fd_reclaim`, `chaos_connection_ceiling` |
| Logging amplification | unit `log/*` rate-limit/redaction cases |

## 7. Platform portability audit

| Coverage | Where |
| --- | --- |
| Socket/poll API seams | unit `pollset` (epoll/kqueue/poll/none/iouring backends), `net`, `platform` |
| Endianness/alignment, path handling | unit `codec`, `fs`, `uri` |
| Compiler warnings/UB | `CFW_ENABLE_WERROR=ON` on every preset; sanitizers preset; `windows_smoke.c` compile check |
| Cross-platform verification | `docs/platform-matrix.md`; CI matrix; `install_smoke` |

## 8. Cryptography and transport audit

| Coverage | Where |
| --- | --- |
| TLS handshake/read/write, ALPN, resumption, kTLS | unit `tls/*`, `test_tls.c`; integration TLS legs in `debug-tls` preset; proxy TLS cases in `http_proxy` |
| Signed tokens, cookies, sessions, CSRF | unit `signed`, `cookie`, `session`, `csrf`, `crypto`, `random` |
| Constant-time compares, cert validation | unit `crypto`, `tls` peer-verification cases; `audits/` TLS entries |

## 9. Supply-chain and license audit

| Coverage | Where |
| --- | --- |
| Dependency inventory, SPDX headers | `scripts/cfw-sbom.sh`; `tests/analyzer` license checks; repo-wide SPDX convention |
| Release artifact contents | `install_smoke`, release workflow, `sbom.cdx.json` attachment |

## 10. Documentation and ABI audit

| Coverage | Where |
| --- | --- |
| API/ABI diffs, symbol inspection | `docs/api-stability.md` policy; `version/*`; `cpp_consumer`; ABI review per ADR |
| Doc/impl consistency | this matrix plus per-ADR audit notes; `docs/process/versioning.md` release checks |

## Gaps and follow-ups

- CBMC bounds checking remains planned under Phase 16 of
  `docs/roadmap.md`; until it lands, audits 3 and 2 rely on the
  in-repo corpus, boundary tests, wire-level differential oracle,
  and the in-process `http_oracle` reference parser listed above.
- Windows runtime verification is compile-level (`windows_smoke.c`)
  until the IOCP backend ADR lands; audit 7 records this limitation.
