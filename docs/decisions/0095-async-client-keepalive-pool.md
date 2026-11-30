<!-- SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 -->

# ADR 0095: Keep-alive connection pooling for the asynchronous HTTP client

- Status: accepted
- Date: 2026-12-01
- Related: ADR 0094 (asynchronous HTTP client), ADR 0088 (L4 proxy)

## Context

`cfw_http_async_client_t` (ADR 0094) opens a fresh TCP connection —
and a fresh TLS handshake when `tls_ctx` is set — for every request.
That is correct for a general-purpose client but wasteful for the
primary consumer it was built for: an L7 reverse proxy, where every
frontend request would otherwise pay a full upstream connect (and
TLS handshake) round trip.

The synchronous client already offers keep-alive through its explicit
session object (`cfw_http_client_session_t`). The async client has no
equivalent: pooling must be transparent because requests complete
through callbacks and connections are driven by a shared pollset.

## Decision

Add opt-in pooling to `cfw_http_async_client_t`, disabled by default
so ADR 0094 semantics are unchanged:

- `cfw_http_async_options_t.keep_alive` (int, default 0): when set,
  requests send `Connection: keep-alive` instead of `close`, and
  connections whose response completes cleanly return to an idle pool
  instead of closing.
- `max_idle_connections` (size_t, 0 selects `max_connections`): bound
  on pooled idle sockets. Idle connections DO occupy connection
  slots; when every slot is held by an idle connection, refill evicts
  the oldest idle entry to make room — active work always wins over
  pooled idle capacity.
- `idle_timeout` (cfw_duration_t, 0 selects 30 s): idle connections
  older than this are closed during `step()`.

Pool key: a connection is reusable only for a request with the same
`remote` address bytes, the same `host` string (both NULL or equal),
and the same `tls_ctx` pointer. Any mismatch misses the pool. This is
deliberately conservative — pointer identity for `tls_ctx` is safe
because a destroyed ctx can never be resurrected into a live pooled
connection (the conn holds its own `cfw_tls_conn_t` created from that
ctx; reuse only skips re-creating it for the identical pointer).

Idle connections are NOT registered in the pollset. They are validated
lazily at checkout: the request is written and the response read
normally; if the peer had already closed (FIN/RST arriving between
idle and reuse), the first read returns EOF/error before any response
byte is seen. In that case — and only when the connection came from
the pool and has not already been retried — the client transparently
drops the dead connection, opens a fresh one, and resends the request
once. This mirrors the synchronous client's stale-connection retry.

A connection returns to the pool only when ALL of these hold:

- the request succeeded (`status == CFW_OK`),
- the response does not carry `Connection: close`,
- the response is not HTTP/1.0 without `Connection: keep-alive`,
- the response framing is not `CFW_HTTP_BODY_UNTIL_CLOSE` (the peer
  closed to delimit the body, so the socket is already dead),
- no `input_closed` was observed, and
- no unconsumed bytes remain in the inbound staging buffer (extra
  bytes imply pipelined/garbage data we did not ask for).

TLS session resumption across reconnects is NOT implemented (the
synchronous client serializes sessions per session object; the pool
has no per-key session store yet). Noted as follow-up.

## Consequences

- `Connection:` request header becomes `keep-alive` when pooling is
  enabled; everything else about request generation is unchanged.
- `active()`/`pending()` counts are unchanged; idle connections are
  invisible to callers except through socket/memory footprint, which
  remains bounded by `max_connections` + `max_idle_connections` worst
  case (idle entries live inside the same conn array, so the true
  bound stays `max_connections` total sockets).
- `destroy` releases pooled connections without callbacks, same as
  in-flight ones.
- Worst-case added complexity is one extra connect+send per stale
  reuse, bounded to a single retry.

## Verification

- Unit tests: reuse across sequential requests (server counts
  accepts), `Connection: close` response not pooled, stale pooled
  connection retried transparently, idle timeout expiry, pool key
  isolation (different host/tls_ctx misses), pending overflow
  unchanged.
- debug, debug-tls, sanitizers, tsan presets.
