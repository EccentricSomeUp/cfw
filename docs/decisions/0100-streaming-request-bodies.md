# ADR 0100: Streaming request-body delivery

- Status: accepted
- Date: 2026-11-30
- Supersedes: none
- Related: ADR 0094 (async HTTP client), ADR 0095 (keep-alive pooling),
  ADR 0096 (L7 reverse proxy), ADR 0097 (streaming response relay)

## Context

ADR 0097 made upstream response bodies stream through the async client
and the L7 proxy, but request bodies still take the buffered path:

- `cfw_http_async_client_t` can only send a caller-owned contiguous
  buffer (`body`/`body_size`) with a generated `Content-Length`.
- `cfw_http_proxy_t` therefore waits for `CFW_HTTP1_EV_MESSAGE_DONE`
  before dispatching upstream and buffers the decoded body up to
  `max_request_body_size`.

That leaves the proxy's memory and latency profile asymmetric: large
uploads still stall at the downstream parser, consume the full body
cap per connection, and delay upstream dispatch until the last byte
arrives. ADR 0097 explicitly deferred the request direction to this
ADR.

## Decision

Add an opt-in pull-style request-body source to
`cfw_http_async_client_t`, then rebuild the proxy's request path on it.

### Async client: `body_source`

`cfw_http_async_request_t` gains three appended fields:

- `body_source` / `body_source_user`: a loop-thread callback that
  supplies request-body bytes on demand.
- `body_mode`: selects buffered delivery (default, unchanged),
  content-length streaming, or chunked streaming.

The source callback writes up to `capacity` bytes into caller-provided
scratch, sets `*size`, and sets `*done` when no more body bytes will
be produced. It must not block; `CFW_ERROR_WOULDBLOCK` means "no bytes
are available right now" and pauses production without consuming
bytes. Any other non-OK status fails the request. `CFW_OK` with
`size == 0` and `done == 0` is invalid.

For `CFW_HTTP_ASYNC_BODY_CONTENT_LENGTH`, `body_size` is the declared
total and the client sends `Content-Length`; the source must produce
exactly that many bytes before `done`. Early or excessive completion
fails the request rather than emitting a malformed upstream message.
For `CFW_HTTP_ASYNC_BODY_CHUNKED`, `body_size` must be zero and the
client emits `Transfer-Encoding: chunked`, framing each source batch
as one chunk and terminating with `0\r\n\r\n` after `done`. Buffered
`body`/`body_size` requests are unchanged.

The client stages at most two I/O-buffer-sized batches per streaming
connection: one raw source batch and one encoded/pending write batch.
A client-wide `cfw_http_async_source_resume` retries paused sources,
mirroring `cfw_http_async_sink_resume` for response sinks. Pauses do
not exempt the request deadline; the normal step sweep still expires
them.

Streaming requests are excluded from the pooled-connection stale
retry: a reused connection that fails before any response byte cannot
be transparently resent because the source is stateful and cannot be
rewound. Buffered requests keep the ADR 0095 retry.

### Proxy: request streaming

`cfw_http_proxy_t` dispatches upstream at request-head time whenever
the downstream framing has a body:

- `Content-Length` downstream bodies stream with the same declared
  length upstream.
- `Transfer-Encoding: chunked` downstream bodies stream as chunked
  upstream requests.
- Bodyless and `Content-Length: 0` requests keep the existing
  buffered/complete-message path.

The proxy's body source pulls `CFW_HTTP1_EV_BODY` events from the
downstream `cfw_http1_conn_t` into a per-connection queue and returns
`CFW_ERROR_WOULDBLOCK` when the upstream client is not currently
asking for bytes. Downstream reads pause at a fixed high-water mark
(64 KiB of unread decoded body) so upload staging stays bounded even
when the upstream is slower than the client; the mark is independent
of `max_request_body_size`, which the proxy enforces itself by
counting decoded body bytes (`req_body_total`) since the queue no
longer holds the whole body. Downstream EOF, protocol errors, or
downstream death mid-body fail the upstream request; the proxy never
converts a truncated downstream body into a complete upstream
message.

While the upstream request body is in flight the downstream connection
keeps `POLL_IN` interest only. Once `MESSAGE_DONE` is consumed the
connection transitions to the normal upstream-wait state, so pipelined
bytes remain bounded by `max_pending_size` and are handled after the
response completes. If the upstream exchange ends while the downstream
body is still arriving — upstream failure (502/413) or a downstream
body/protocol failure — the proxy enters a bounded drain mode
(`CFW_HP_DRAIN` or drain-during-write): remaining body events are
discarded until `MESSAGE_DONE` so keep-alive framing stays intact and
a closing socket does not RST the response just written. Drained bytes
count against `max_request_body_size` so a peer that keeps sending
after the exchange ended cannot pin the connection; parser errors or
EOF close immediately. Early upstream *responses* remain impossible
because the async client is half-duplex on the request write path —
the drain covers failure and truncation cases only.

`max_request_body_size` remains the downstream decoded-body cap; it is
no longer a per-connection allocation bound for the whole upload.

## Consequences

- Upstream dispatch starts at first request byte instead of last;
  per-connection unread upload staging is bounded by a 64 KiB
  high-water mark plus parser pending bytes, not
  `max_request_body_size`.
- Chunked downstream uploads no longer require knowing the total size
  before forwarding.
- The API is additive: existing buffered requests, pooling, response
  streaming, and all prior tests keep their semantics.
- Source callbacks are trusted loop-thread code; a source that never
  signals `done` is bounded only by the request timeout, matching the
  existing deadline contract.
- Early upstream responses before request-body completion remain
  unsupported because the async client is still half-duplex on the
  request write path; this ADR does not change that. Trailing
  downstream body bytes after a completed exchange are drained under
  `max_request_body_size` rather than allowed to corrupt keep-alive
  framing or truncate the response via RST.

## Alternatives considered

- **Buffer-then-send with a larger cap:** rejected; it preserves the
  latency and memory problems this ADR exists to remove.
- **Push/feed API with request handles:** rejected for v1 because
  pending requests do not yet have stable connection slots; a pull
  source composes cleanly with the existing connect/handshake/write
  state machine and needs no extra handle lifetime rules.
- **Always chunked upstream bodies:** rejected; preserving
  `Content-Length` when the downstream declares it avoids gratuitous
  framing changes and supports stricter upstreams.
- **Transparent retry for streaming pooled requests:** rejected; a
  stateful source cannot be rewound safely, so the stale-connection
  retry is disabled for `body_source` requests only.

## Verification

- Unit tests cover content-length and chunked source delivery,
  WOULDBLOCK pause/resume, malformed early/late completion, timeout
  while paused, pooled-request retry exclusion, and proxy relays for
  both downstream framings.
- Sanitizer and TSan presets cover the new callback and cross-thread
  shutdown paths.
