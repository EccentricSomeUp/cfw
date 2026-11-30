# ADR 0096: L7 HTTP reverse proxy on the asynchronous client

- Status: Accepted
- Date: 2026-12-01
- Supersedes: none (complements ADR 0088 L4 proxy, ADR 0094/0095 async client)

## Context

ADR 0088 shipped `cfw_proxy`, a protocol-agnostic L4 TCP splice. It
explicitly deferred HTTP-aware proxying until an asynchronous client
existed; ADRs 0094 and 0095 delivered `cfw_http_async_client_t` with
keep-alive pooling, which is the missing upstream half. The server side
already exists as `cfw_http1_conn_t` (public, incremental, transport-
agnostic HTTP/1.1 connection handler).

## Decision

Add `cfw/http_proxy.h` / `src/cfw/http_proxy.c`: `cfw_http_proxy_t`, an
HTTP/1.1 reverse proxy that accepts downstream connections, parses
requests with `cfw_http1_conn_t`, forwards them through a single shared
`cfw_http_async_client_t`, and streams the response head back before
writing the buffered body.

### Architecture

Two pollsets cannot be waited on simultaneously, so the proxy loop
interleaves bounded waits: each `cfw_http_proxy_step` iteration calls
`cfw_http_async_step` with a short deadline (servicing upstream
readiness immediately when it fires) and then waits on the downstream
pollset for the same quantum. Worst-case added latency per direction
change is ~2 quanta (default 10 ms each, configurable via
`step_quantum`). Upstream events always wake the client step early;
downstream events always wake the proxy wait early.

### Upstreams and load balancing

Upstreams are `{host, port, tls_ctx}` triples resolved once at create
(same DNS-at-create rule as `cfw_proxy`). `host` doubles as the Host
authority and TLS SNI. Selection is round-robin over the table.
`tls_ctx == NULL` selects cleartext.

The downstream leg is cleartext HTTP/1.1 by default; setting
`options.tls_ctx` (server-role) terminates TLS on every accepted
connection through the `cfw_http1_transport_t` seam (ADR 0058), with
the handshake gated before any HTTP bytes are parsed — the same
pattern `cfw_server` uses.

### Header handling

Request direction: hop-by-hop headers (`connection`, `keep-alive`,
`proxy-authenticate`, `proxy-authorization`, `te`, `trailer`,
`transfer-encoding`, `upgrade`, `host`, `content-length`, `expect`)
are stripped, plus any header named by the `Connection` header's
nominated-token list. `X-Forwarded-For` is appended with the
downstream peer address (added when absent).

Response direction: the same hop-by-hop set is stripped from the
upstream response, `Content-Length` is synthesized from the decoded
body size (the async client already de-chunks), and the response is
emitted with the downstream request's HTTP version. Status line and
reason phrase come from the upstream response head.

### Body handling (v1 limitation)

Request bodies are buffered downstream up to
`max_request_body_size` and sent as one `Content-Length` body — the
async client has no streaming request-body API. Responses are likewise
buffered up to the client's `max_body_size`, then written to the
downstream connection in `out_buffer_size` slices with `POLL_OUT`
backpressure. True end-to-end streaming (sink → socket with
backpressure) is a documented follow-up; it requires a pause/resume
mechanism in `cfw_http_async_client_t`.

### Lifecycle and bounds

Mirrors `cfw_proxy`: `create` / `run` / `step` / `stop` / `destroy` /
`is_stopping` / `connection_count` / `port`. All state is heap-
allocated per connection (the `cfw_http1_conn_t` buffers cannot be
arena-carved); worst-case memory is bounded by
`max_connections * (request head + max_request_body_size +
max_response_body_size + out_buffer_size)`. Downstream conns idle in
any pre-response state are reaped after `idle_timeout`; in-flight
upstream work is bounded by the async client's own `request_timeout`.

On upstream failure the proxy synthesizes `502 Bad Gateway`; on
downstream protocol errors it emits `400`/`413` per the
`cfw_http1_event_t` error kind and closes. `destroy` abandons
in-flight upstream requests without their done callbacks (same
contract as the async client).

## Consequences

- HTTP/1.1 only on both legs (cleartext or TLS downstream via
  `tls_ctx`, cleartext or TLS upstream per entry); h2 on either leg
  is out of scope (h2 server exists; an h1→h2 or h2→h1 translation
  layer is a separate ADR).
- No WebSocket/`Upgrade` passthrough in v1 (the `upgrade` header is
  stripped); CONNECT and absolute-form targets pass through to the
  upstream unchanged.
- One upstream request per downstream connection at a time; pipelined
  requests wait in the `cfw_http1_server_t` pending buffer
  (`max_pending_size` bound).
- Adds no dependencies; composes only existing public APIs.

## Verification

Unit tests with the scripted `cfw_test_httpd_t` upstream and real
downstream clients (cleartext TCP and TLS via `cfw_http_async_client_t`
with a client-role ctx): header forwarding
and stripping, XFF injection, body relay, keep-alive reuse on both
legs, 502 on upstream failure, 413 on oversized request bodies,
round-robin upstream selection, idle reaping, and graceful stop.
Presets: debug, debug-tls, sanitizers, tsan.
