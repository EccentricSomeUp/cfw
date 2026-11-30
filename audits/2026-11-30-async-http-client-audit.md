<!-- SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 -->

# Audit: asynchronous HTTP/1.1 client (ADR 0094)

- Date: 2026-11-30
- Auditor: Devin (agent)
- Commit: working tree on `main` (pre-commit)
- Category: parser/protocol state machine, memory safety, concurrency,
  API misuse/ownership, denial-of-service resistance
- Scope: `include/cfw/http_async.h`, `src/cfw/http_async.c`,
  `tests/unit/test_http_async.c`, `src/cfw/metrics.c` (tsan warning
  fix only)

## Goals

- Verify the new event-driven client composes the existing wire
  primitives (`cfw_http_head_reader_t`, `cfw_http_chunked_decoder_t`,
  `cfw_http_response_framing`, `cfw_net_*`, `cfw_pollset_*`,
  `cfw_tls_conn_*`) without weakening their bounds or contracts.
- Confirm all buffers are allocated at create/activate time within
  configured caps, and that every failure path releases owned state.
- Confirm the single-threaded loop contract and the cross-thread
  `cfw_http_async_client_stop` path are race-free.

## Method

- Manual review of the full state machine (connect → optional TLS
  handshake → send → read head → read body → done), the pending ring
  buffer, deadline handling, and destroy/abandon paths.
- Unit tests with a scripted loopback HTTP server covering cleartext
  Content-Length and chunked responses, request bodies, streamed body
  sinks, per-request timeout, pending-queue overflow, managed-header
  rejection, and a full TLS round trip (debug-tls preset).
- `debug`, `debug-tls`, `sanitizers` (ASan/UBSan), and `tsan` preset
  builds and test runs.

## Findings

| ID | Severity | Location | Summary | Disposition |
|----|----------|----------|---------|-------------|
| A-001 | High | `src/cfw/http_async.c` `cfw_ha_in_reserve` | Inbound staging buffer was never allocated; every read failed `CFW_ERROR_OVERFLOW`. Caught by new unit tests before commit. | fixed |
| A-002 | Medium | `src/cfw/http_async.c` `cfw_ha_expire_pending` | Ring-buffer compaction wrote survivors at linear indices while reading at `(head+i) % max`; with `head != 0` it could overwrite entries not yet examined, losing or duplicating queued requests. Replaced with allocate-compact-copyback. | fixed |
| A-003 | Low | `src/cfw/http_async.c` `cfw_http_async_perform` | Missing parity checks vs the synchronous client: NULL header name data and `header_count` overflow of the generated-headers allocation. Added. | fixed |
| A-004 | Info | `src/cfw/http_async.c` | `Connection: close` is always sent and no keep-alive pooling exists in v1; each request owns one connection. Documented in the header and ADR as deliberate scope. | accepted |
| A-005 | Info | `src/cfw/http_async.c` | `destroy` abandons in-flight/pending requests without invoking `done`; documented contract, callers must drain via `active`/`pending` counts first. | accepted |
| A-006 | Info | `src/cfw/metrics.c` | Pre-existing Clang `-Wformat-nonliteral` failure blocked the tsan preset (unrelated to this change; introduced by the Phase 13 exposition commit). Applied the established `log.c` diagnostic-pragma pattern. | fixed |

## Verification

```text
cmake --preset debug && cmake --build --preset debug
ctest --preset debug --output-on-failure      # 6/6 passed
cmake --preset debug-tls && cmake --build --preset debug-tls
ctest --preset debug-tls --output-on-failure  # 6/6 passed (incl. TLS client test)
cmake --preset sanitizers && cmake --build --preset sanitizers
ctest --preset sanitizers --output-on-failure # 5/5 passed
cmake --preset tsan && cmake --build --preset tsan
ctest --preset tsan --output-on-failure       # 5/5 passed
```

`cfw_unit_tests --filter http_async`: 8/8 pass (cleartext GET/POST,
chunked, sink, timeout, pending overflow, header rejection, TLS GET).

## Follow-up

- Keep-alive connection pooling is the planned follow-up (own ADR);
  it unblocks the L7 proxy module tracked in `docs/roadmap.md`.
- h2 client support would reuse the same pollset/conn-pool skeleton.
