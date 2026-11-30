<!-- SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 -->

# Audit: streaming response delivery — async client sinks and L7 proxy relay (ADR 0097)

- Date: 2026-11-30
- Auditor: Devin (agent)
- Commit: working tree on `main` (pre-commit)
- Category: memory safety, API misuse/ownership/lifetime, concurrency,
  denial-of-service resistance, parser/protocol state machine,
  integer overflow/bounds
- Scope: `include/cfw/http_async.h` (head_sink fields,
  `cfw_http_async_sink_resume`), `src/cfw/http_async.c` (sink
  backpressure, held-chunk retention, paused interest),
  `src/cfw/http_proxy.c` (streaming relay, orphan state),
  `tests/unit/test_http_async.c`, `tests/unit/test_http_proxy.c`

## Goals

- Verify a body_sink returning CFW_ERROR_WOULDBLOCK cannot lose,
  duplicate, or reorder body bytes, and that a sink which never
  resumes cannot hang a request past its deadline.
- Verify head_sink sees exactly the final response head (interim 1xx
  skipped) and that its failure path reaches done with a status.
- Verify the proxy's staged-stream buffer stays bounded regardless of
  upstream body size, and that downstream death mid-stream cannot
  UAF the sink callbacks.
- Verify downstream framing translation (CL passthrough, chunked
  re-encode, HTTP/1.0 close-delimit) is correct for keep-alive and
  non-keep-alive downstreams.

## Method

- Manual review of the pause/resume state machine: bytes are consumed
  into `sink_hold` (bounded by the per-conn I/O buffer) only after the
  sink refuses them; `in_pos`/`body_remaining`/decoder state advance
  exactly once; resume retries the held chunk verbatim and re-pauses
  on continued WOULDBLOCK.
- Review of pollset interest for paused conns (want=0, deadline sweep
  in step() still applies) and of the proxy's per-step
  `sink_resume` + streaming `service_write` kicks.
- Review of the CFW_HP_ORPHAN path: fd closed and poll dropped while
  the slot and staging survive until done; sinks discard while
  orphaned; transition calls sink_resume so a held chunk cannot
  stall the upstream until its deadline.
- New tests: `http_async_head_sink`, `http_async_sink_pause_resume`,
  `http_proxy_stream_large_chunked` (320 KiB chunked upstream >
  256 KiB out buffer, exercises backpressure end-to-end),
  `http_proxy_stream_http10` (close-delimited fallback), updated
  `http_proxy_response_rewrite` for chunked downstream framing.
- Presets: `debug`, `sanitizers`, `tsan` — all green.

## Findings

| ID | Severity | Location | Summary | Disposition |
|----|----------|----------|---------|-------------|
| A-001 | medium | src/cfw/http_async.c `cfw_ha_deliver` | First implementation returned WOULDBLOCK before advancing `in_pos`/`body_remaining`, which would have re-delivered held bytes on resume for the Content-Length and UNTIL_CLOSE paths (chunked was already safe because the decoder consumes input first). Fixed by consuming bytes into the pipeline before the pause check. | fixed |
| A-002 | low | src/cfw/http_proxy.c `cfw_hp_on_body` | Staged-byte cap is checked before append with a 32-byte chunked-overhead bound, so `resp` can exceed `out_buffer_size` by at most one in-flight chunk (~io_buffer_size). Bounded and documented. | accepted |
| A-003 | low | src/cfw/http_proxy.c | Upstream `max_body_size` (async client option, default 4 MiB) still bounds streamed bodies; deployments proxying larger responses must raise `client_options.max_body_size`. Request deadline still bounds transfer time. | accepted, documented in ADR 0097 |
| A-004 | info | src/cfw/http_proxy.c | Mid-stream upstream failure after the response head was sent closes the downstream connection without a status — unavoidable once bytes flowed; standard proxy behaviour. | accepted |
| A-005 | info | include/cfw/http_async.h | `head_sink` has no pause semantics; a blocking callback would stall the loop. Documented "must not block". | accepted |

## Verification

```text
cmake --preset debug && cmake --build --preset debug
ctest --preset debug --output-on-failure   # 6/6, 439 unit tests
cmake --preset sanitizers && ctest --preset sanitizers   # 5/5
cmake --preset tsan && ctest --preset tsan               # 5/5
```

## Follow-up

- Streaming request bodies (upstream feed API on the async client)
  remain deferred to their own ADR.
- L7 health checks and least-connection scheduling remain open on
  the proxy roadmap.
