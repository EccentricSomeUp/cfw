# ADR 0097: Streaming response delivery for the async client and L7 proxy

Status: accepted
Date: 2026-12-01
Supersedes: none
Related: ADR 0094 (async HTTP client), ADR 0095 (keep-alive pooling),
ADR 0096 (L7 reverse proxy)

## Context

ADR 0096's `cfw_http_proxy_t` buffers each upstream response in full
inside the async client's `max_body_size` cap (default 4 MiB) and
serializes it into the downstream connection only when the request
completes. Two consequences:

- Latency: downstream clients see no response bytes until the
  upstream body has fully arrived.
- Memory: per-connection staging grows with response size, bounded
  only by `max_body_size` — a proxy for large/binary payloads is
  impractical.

The async client already invokes `body_sink` per decoded chunk, but
its contract is abort-on-error: a sink that cannot accept bytes right
now has no way to ask the client to wait. And the parsed response
head is only exposed in the final `done` result, so a streaming
consumer cannot emit response metadata before body bytes arrive.

## Decision

Add two opt-in streaming primitives to `cfw_http_async_client_t`
(additive fields appended to `cfw_http_async_request_t`, new
`cfw_http_async_sink_resume` entry point), then rebuild the proxy's
response path on them.

### Async client: head callback

`cfw_http_async_request_t` gains `head_sink` / `head_sink_user`:

```c
cfw_status_t (*head_sink)(void *user,
    const cfw_http_response_head_t *head,
    const cfw_http_message_framing_t *framing);
```

Invoked exactly once on the loop thread when the final response head
has been parsed and body framing determined (interim 1xx responses
are skipped, matching `done` semantics). `head` and `framing` point
into client-owned storage valid only for the call. Returning
`CFW_OK` proceeds to body delivery; any other status fails the
request and `done` fires with that status. There is no pause
semantics — the callback must not block.

### Async client: sink backpressure

`body_sink` may now return `CFW_ERROR_WOULDBLOCK` to pause delivery.
On that return the client MUST NOT consider any bytes consumed; the
client retains a private copy of the refused chunk (bounded by the
per-connection I/O buffer size) and stops reading the socket for that
connection until `cfw_http_async_sink_resume(client)` is called.
Resume retries the held chunk once per paused connection; sinks that
still return `CFW_ERROR_WOULDBLOCK` remain paused, any other non-OK
status fails the request. Paused connections keep their request
deadline — expiry still fires via the normal `step()` sweep, so a
sink that never resumes cannot hang a request past its timeout.
`body_bytes` counts bytes accepted into the delivery pipeline
(sink or hold buffer); `result.body_bytes` is unchanged in meaning.

`cfw_http_async_sink_resume` resumes ALL paused connections on the
client. Callers driving backpressure typically invoke it whenever
downstream capacity frees; per-connection resume handles were
rejected as unnecessary API surface — a resume attempt is a single
sink call and sinks that remain blocked re-pause cheaply.

### Proxy: streaming relay

`cfw_http_proxy_t` always streams upstream responses:

- `head_sink` serializes the response status line and headers into
  the connection's staging buffer as soon as the upstream head
  arrives, applying the existing hop-by-hop stripping and
  `X-Forwarded-*` conventions. Framing is translated, not passed
  through, based on the upstream framing and the downstream request
  version:
  - `Content-Length` upstreams keep their declared length (the async
    client enforces exact byte counts) on every downstream version.
  - Chunked and close-delimited upstream bodies are re-framed as
    `Transfer-Encoding: chunked` for HTTP/1.1 downstream requests.
  - For HTTP/1.0 downstream requests chunked is illegal, so the body
    is close-delimited instead: no framing header, `Connection:
    close`, raw decoded bytes, and the connection closes when the
    upstream body completes.
  - Bodyless responses (HEAD, 1xx, 204, 304) emit neither framing
    header.
- `body_sink` appends each decoded chunk to the staging buffer —
  raw for content-length framing, chunk-encoded for chunked
  downstream framing — returning `CFW_ERROR_WOULDBLOCK` when staged
  bytes reach `out_buffer_size`, which engages the new pause/resume
  machinery. `done` appends the terminal chunk and marks the
  response complete; the connection then drains and returns to
  keep-alive service exactly as before.
- Upstream failures before the head produce the existing 502. A
  failure after streaming has begun cannot be signalled downstream
  (status line already sent), so the connection is closed — the
  standard proxy behaviour for mid-stream upstream faults.

Downstream death mid-stream uses the previously latent
`CFW_HP_ORPHAN` state: the socket is closed and poll registration
dropped, but the connection slot is retained until the async `done`
callback fires so sink callbacks never touch freed staging. While
orphaned, sinks discard data; the transition calls
`cfw_http_async_sink_resume` so a held chunk cannot stall the
upstream request until its deadline.

## Consequences

- Response latency drops to first-byte time; per-connection memory
  is bounded by `2 * out_buffer_size` staged plus one held chunk
  (~`io_buffer_size`) per paused upstream, independent of body size.
- Streamed bodies remain bounded by the async client's
  `max_body_size` option — the proxy passes `client_options`
  through unchanged, so deployments proxying very large responses
  must raise it. The request deadline still bounds total transfer
  time.
- Request bodies are still fully buffered up to
  `max_request_body_size`; streaming the request direction needs a
  request-body feed API on the async client and is deferred to its
  own ADR.

## Alternatives considered

- **Splice/sendfile-style zero-copy relay**: rejected — TLS on either
  leg and differing upstream/downstream framing make byte-stream
  copying through userspace buffers the only portable path; the
  staging buffer already provides bounded batching.
- **Per-connection resume token**: rejected in favour of
  client-wide `cfw_http_async_sink_resume` — simpler API, and a
  resume attempt costs one sink invocation.
- **Keep buffered mode as an option**: rejected — two response paths
  double the test surface for no operational benefit; streaming
  subsumes buffering for correctness and latency.
