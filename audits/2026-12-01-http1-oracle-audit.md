<!-- SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 -->

# Audit: HTTP/1.x in-process request-smuggling oracle

- Date: 2026-12-01
- Auditor: Devin (agent)
- Commit: working tree on `main` (pre-commit)
- Category: parser and protocol audit; memory safety and undefined
  behavior; integer and bounds audit
- Scope: `src/cfw/http1.c`, `tests/unit/test_http_oracle.c`,
  `tests/unit/test_http.c`, `tests/CMakeLists.txt`,
  `tests/unit/test_main.c`

## Goals

- Verify `cfw_http1_server` agrees with an independent strict RFC 9112
  reference parser on accepted message boundaries, decoded bodies, and
  connection termination for adversarial CL/TE, duplicate-length,
  chunked-framing, obs-fold, and pipelined inputs.
- Verify the oracle can detect request-smuggling/desynchronization
  defects rather than only exercising happy paths.
- Verify parser state fixes under incremental feeds and sanitizer
  instrumentation.

## Method

- Added `tests/unit/test_http_oracle.c`, a deterministic seeded
  generator plus strict reference parser. The cfw parser is fed in
  randomized-sized pieces so incremental head/body/chunked paths are
  covered. Terminal states must agree: protocol rejection maps to an
  ERROR event, clean end-of-input maps to NEEDMORE/END, and decoded
  bodies are compared only for messages reaching MESSAGE_DONE.
- Added fixed adversarial vectors for CL+TE conflicts, duplicate
  Content-Length, malformed chunked bodies, trailers, bare LF,
  obs-fold, non-1.x versions, connection-close pipelining, and
  completed-chunked-body-plus-pipelined-request cases.
- Added an exact-fit boundary assertion for HTTP status-line
  serialization in `tests/unit/test_http.c`.
- Manually reviewed the oracle for unbounded loops, unchecked cursor
  arithmetic, oversized copies, and stack/heap growth. Generated streams
  are capped at 16 KiB; reference/cfw bodies are capped at 8 KiB per
  message; header/message counts are bounded.
- Verified the new regression fails against the pre-fix `http1.c`
  implementation before restoring the fix.

## Findings

| ID | Severity | Location | Summary | Disposition |
|----|----------|----------|---------|-------------|
| A-001 | High | `src/cfw/http1.c` chunked-body state | When the chunked decoder finished on the same call that produced the final BODY span and pipelined bytes remained pending, the next event call invoked the decoder again; `cfw_http_chunked_decode` rejects a done decoder, turning a valid pipelined request into a protocol error. | Fixed by checking `server->chunked.done` before calling decode and emitting MESSAGE_DONE. |
| A-002 | Medium | `tests/unit/test_http_oracle.c` | Initial differential coverage existed only at the socket/example level and did not compare body boundaries or chunked completion state in-process. | Fixed by adding the deterministic in-process oracle and audit-map coverage. |

## Verification

```text
cmake --build --preset debug
ctest --preset debug --output-on-failure
100% tests passed, 0 tests failed out of 6

cmake --preset sanitizers && cmake --build --preset sanitizers
ctest --preset sanitizers --output-on-failure
100% tests passed, 0 tests failed out of 5

Pre-fix check: tests/unit/test_http_oracle.c known_vectors failed
against HEAD's src/cfw/http1.c with message-count/done/terminal-state
mismatches on the pipelined-after-chunked vector; passed after the fix.
```

## Follow-up

- Continue corpus and generator expansion toward the remaining
  testing-roadmap items: h11/llhttp reference comparison (requires a
  dependency ADR), CBMC bounds checking, and broader internal-layer
  interpretation agreement beyond `cfw_http1_server`.
