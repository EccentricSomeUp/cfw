<!-- SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 -->

# Audit: streaming request-body delivery — async client source and L7 proxy relay (ADR 0100)

- Date: 2026-11-30
- Auditor: Devin (agent)
- Commit: working tree on `main` (pre-commit)
- Category: memory safety, API misuse/ownership/lifetime, concurrency,
  denial-of-service resistance, parser/protocol state machine,
  integer overflow/bounds
- Scope: `include/cfw/http_async.h` (`body_source`/`body_mode`,
  `cfw_http_async_source_resume`), `src/cfw/http_async.c` (source
  staging, chunked encoding, pause/resume, stale-retry exclusion),
  `include/cfw/http_proxy.h`, `src/cfw/http_proxy.c` (head-time
  dispatch, decoded-body queue, high-water pause, bounded drain,
  `max_request_body_size` accounting), `tests/unit/test_httpd.h`,
  `tests/unit/test_http_async.c`, `tests/unit/test_http_proxy.c`

## Goals

- Verify a `body_source` returning `CFW_ERROR_WOULDBLOCK` cannot lose,
  duplicate, or reorder request-body bytes, and that a source which
  never resumes cannot hang a request past its deadline.
- Verify Content-Length sources that under/over-produce fail the
  request rather than emitting a malformed upstream message.
- Verify the proxy's unread upload queue stays bounded (64 KiB
  high-water) while `max_request_body_size` still caps total decoded
  bytes, and that downstream death mid-upload cannot UAF the source
  callback.
- Verify trailing downstream body bytes after a finished upstream
  exchange cannot corrupt keep-alive framing or RST the response.

## Method

- Manual review of the send state machine: head → buffered body →
  source loop; `body_pending` drains fully before the next source
  fetch, so at most `io_buffer_size` raw + encoded batch is staged per
  conn. `body_produced` is checked against `body_size` on every batch
  and again at `done`, so CL mismatch fails before any terminal chunk
  is emitted.
- Review of pollset interest: `body_source_paused` conns get
  want=0 and are retried only by `cfw_http_async_source_resume`;
  the step() deadline sweep still expires them (tested).
- Review of pooled-retry exclusion: `cfw_ha_conn_fail` skips the
  stale-connection retry for `body_source` requests because a
  stateful source cannot be rewound.
- Review of the proxy source: it pulls `CFW_HTTP1_EV_BODY` events
  into `req_body` with compaction, pauses downstream reads at
  `CFW_HP_REQ_STREAM_PAUSE_BYTES`, and fails the upstream request on
  EOF-before-MESSAGE_DONE, parser errors, or downstream death
  (`CFW_HP_ORPHAN` guard in the source).
- Review of the post-exchange drain (`req_body_drain`/`CFW_HP_DRAIN`):
  BODY events are discarded until MESSAGE_DONE, drained bytes count
  against `max_request_body_size` (reap_idle only covers READING
  conns, so the cap is the DoS bound), and parser errors/EOF close.
- Found and fixed during review: the streaming path originally did
  not enforce `max_request_body_size` (it was only an allocation
  bound in the buffered path); added `req_body_total` accounting.
  Also found and fixed: pipelined request heads buffered in the
  parser across the UPSTREAM→READING transition could stall forever
  (no new POLL_IN); the reuse path now kicks `cfw_hp_service_read`.
- New tests: `http_async_body_source_cl`, `_chunked`,
  `_pause_resume`, `_cl_mismatch`, `_timeout`, `_validation`,
  `http_proxy_request_chunked`, and the streamed-body extension of
  `http_proxy_body_too_large` (413 through the pull source).
- Presets: `debug`, `sanitizers`, `tsan` — all green.

## Findings

| ID | Severity | Location | Summary | Disposition |
|----|----------|----------|---------|-------------|
| A-001 | medium | src/cfw/http_proxy.c `cfw_hp_service_request_body` | Streaming relay initially had no `max_request_body_size` enforcement — the cap only existed in the buffered append path. Fixed with `req_body_total` decoded-byte accounting checked before every queue append. | fixed |
| A-002 | medium | src/cfw/http_proxy.c | Upstream completion while the downstream request body is still arriving (upstream failure paths; early responses are impossible because the async client is half-duplex) would leave body bytes to corrupt the next keep-alive request or RST the response on close. Fixed with bounded drain (`CFW_HP_DRAIN` / drain-during-write), capped at `max_request_body_size` of trailing bytes. | fixed |
| A-003 | low | src/cfw/http_proxy.c `cfw_hp_service_write` | A pipelined request head already buffered in the http1 parser when a conn returns to READING generates no new POLL_IN and could stall until idle timeout. Fixed by kicking `cfw_hp_service_read` on the reuse transition (pre-existing exposure, now covered). | fixed |
| A-004 | low | src/cfw/http_async.c | `body_source` is trusted loop-thread code: a source that never signals `done` is bounded only by the request deadline, and a source returning `CFW_OK`/`size==0`/`done==0` fails the request as invalid. Documented in the header contract. | accepted |
| A-005 | info | src/cfw/http_proxy.c | `max_request_body_size` now bounds pre-failure decoded bytes and post-failure drained bytes independently, so worst-case downstream body traffic is ~2x the cap per conn; still bounded and documented in ADR 0100. | accepted |
| A-006 | info | include/cfw/http_async.h | Streaming requests are excluded from the pooled stale-connection retry (stateful source cannot rewind); documented on the struct field. | accepted |

## Verification

```text
cmake --preset debug && cmake --build --preset debug
ctest --preset debug --output-on-failure    # 6/6 suites
cmake --preset sanitizers && ctest --preset sanitizers  # 5/5
cmake --preset tsan && ctest --preset tsan              # 5/5
```

## Follow-up

- Active L7 health probes remain the only open proxy item on the
  roadmap.
- Early upstream responses (server replies before the request body
  finishes) would require a duplex async client; out of scope.
