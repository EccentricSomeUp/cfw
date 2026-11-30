# ADR 0094: Asynchronous HTTP/1.1 client

- Status: accepted
- Date: 2026-11-30
- Phase: 12 follow-up / Phase 13 enabler (unblocks L7 proxy, h2 client,
  ACME, agent tooling)

## Context

`cfw_http_client` (ADRs 0068/0078) is synchronous: one request blocks
until the response completes. That is correct for application code but
cannot run inside `cfw`'s event loop, which is why the phase-12 proxy
shipped L4-only (ADR 0088) and the roadmap defers L7 load balancing,
health checks, an h2 client, ACME issuance, and agent-facing HTTP
tooling behind "an asynchronous HTTP client."

An async client must compose with the existing pieces rather than
re-implement them: `cfw_pollset_t` for readiness, `cfw_net_*`
nonblocking connect/send/recv, `cfw_tls_conn_t` + the
`cfw_http1_transport_t` read/write seam for TLS, and the public
incremental parsers (`cfw_http_head_reader_t`,
`cfw_http_response_head_parse`, `cfw_http_chunked_decoder`,
`cfw_http_response_framing`).

## Decision

Add `cfw/http_async.h` + `src/cfw/http_async.c`: an event-driven
HTTP/1.1 client owned by the application, structured like
`cfw_proxy`/`cfw_server`.

### Object model

- `cfw_http_async_client_t` owns one `cfw_pollset_t`, a fixed pool of
  `max_connections` connection slots, and a bounded FIFO of pending
  requests (`max_pending`). All per-connection I/O buffers are sized
  by `io_buffer_size`; memory is bounded by construction and
  documented in the header.
- `cfw_http_async_perform()` enqueues a request — nonblocking,
  failing `CFW_ERROR_OVERFLOW` when the pending queue is full.
- `cfw_http_async_step()` performs one pollset wait (capped ~100 ms
  so `cfw_http_async_stop` is observed) plus all ready work;
  `cfw_http_async_run()` loops until stop. `cfw_http_async_stop` is
  the cross-thread shutdown path, same contract as
  `cfw_proxy_stop`.

### Request

`cfw_http_async_request_t` mirrors the synchronous client's fields
(method, target, headers, buffered body) plus:

- `remote` — a resolved `cfw_addr_t` (the connect target, port
  included). DNS stays an init-time caller concern, consistent with
  `cfw_addr_resolve`'s documented blocking contract.
- `host` — optional authority string used for the generated `Host`
  header and TLS SNI; NULL derives the numeric address text.
- `tls_ctx` — optional client-role `cfw_tls_ctx_t`; NULL is
  cleartext.
- `timeout` — per-request monotonic deadline covering connect, TLS
  handshake, write, and read; 0 selects the client default.
- `body_sink`/`body_sink_user` — optional streaming response-body
  sink (same contract as the synchronous client). Without a sink the
  body accumulates into a client-owned buffer capped by
  `max_body_size` and is exposed on the result.

All pointer fields must remain valid until the request's `done`
callback fires — the client never copies caller request data except
the serialized head.

### Response

Each request carries a `done` callback invoked once with a
`cfw_http_async_result_t`: `status` (`CFW_OK` or the transport /
protocol error), the parsed `cfw_http_response_head_t`, total decoded
`body_bytes`, and (when no sink was given) the accumulated `body`
view. Result views point into connection-owned storage and are valid
only for the duration of the callback — the same snapshot/visit
contract as `cfw_metrics_visit`, so no lifetime bookkeeping leaks
into application code.

### Connection lifecycle

Per request: nonblocking `cfw_net_connect` → optional
`cfw_tls_conn_t` handshake (want-read/write hints drive pollset
interest) → serialized request head + streamed caller body →
`cfw_http_head_reader_t` accumulation → `cfw_http_response_head_parse`
→ `cfw_http_response_framing` → body delivery (content-length,
chunked via `cfw_http_chunked_decoder`, or until-close) → `done` →
close. Interim 1xx responses are consumed and the next head read
begins, matching synchronous-client behavior.

`Connection: close` is always sent and the socket always closes after
the response: **keep-alive pooling, redirects, and retries are
deliberately out of scope for v1** — pooling is the obvious follow-up
but adds idle-reaping and authority-keyed reuse complexity that
deserves its own increment; redirects/retries remain application
concerns (the synchronous client already demonstrates the semantics
applications want).

### Errors and bounds

- `max_head_size` (default 64 KiB) bounds the response head;
  `max_body_size` (default 4 MiB) bounds cumulative decoded body —
  exceeding either fails the request `CFW_ERROR_OVERFLOW`.
- Malformed response heads/framing fail `CFW_ERROR_INVALID_ARGUMENT`
  mapped into `result.status`; transport failures map to
  `CFW_ERROR_IO`; deadline expiry to `CFW_ERROR_TIMEOUT`.
- TLS uses the same `cfw_http1_transport_t` seam as the server
  (ADR 0058): the fd stays pollable and owned by the slot; TLS
  state lives in a `cfw_tls_conn_t` created per request.

## Consequences

- The L7 proxy, an h2 client, ACME, and agent tooling now have a
  nonblocking HTTP/1.1 substrate; each remains its own ADR.
- Per-request connect+handshake cost is paid every time until
  pooling lands — acceptable for correctness-first v1, documented.
- No new dependencies; everything composes existing public
  primitives. Memory and queue bounds are fixed at create.
- Threading mirrors `cfw_proxy`: `perform`/`step`/`run`/
  `connection_count`-style queries are single-threaded on the loop
  thread; `stop` is the only cross-thread call.
