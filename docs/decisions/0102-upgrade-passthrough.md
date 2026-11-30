# ADR 0102: Upgraded-connection passthrough (WebSocket et al.)

- Status: accepted
- Date: 2026-11-30
- Supersedes: none
- Related: ADR 0058 (transport seam), ADR 0094 (async HTTP client),
  ADR 0096 (L7 reverse proxy), ADR 0097/0100 (streaming relay)

## Context

`cfw_http_proxy_t` v1 explicitly excluded Upgrade/WebSocket
passthrough: hop-by-hop `Connection`/`Upgrade` headers are stripped
both ways, the async client forbids them as managed headers, and a
`101 Switching Protocols` response would be followed by an
unbounded close-delimited "body" the proxy cannot frame.

WebSocket is the dominant real-world use case for an L7 proxy, and the
framework already has every primitive needed: nonblocking sockets,
TLS transport callbacks, bounded buffers, and the L4 splice pattern
in `cfw/proxy.h` (ADR 0088).

## Decision

Two additive pieces:

### Async client: connection detach on 101

`cfw_http_async_request_t` gains `upgrade_protocol` (const char *).
When set, the client generates `Connection: Upgrade` and
`Upgrade: <value>` itself (both remain forbidden as caller headers);
other headers — including `Sec-WebSocket-*` — pass through normally.
The value must be a non-empty HTTP token of at most 64 bytes.

When the response head is `101` and `upgrade_protocol` was set, the
client detaches the connection instead of entering body delivery:
the done callback fires once with `result.status == CFW_OK`,
`result.head` populated, and `result.upgrade` carrying ownership of
the transport:

```c
typedef struct {
    cfw_fd_t fd;             /* owned; close with cfw_fd_close */
    cfw_tls_conn_t *tls;     /* owned or NULL (cleartext) */
    cfw_buffer_t pending;    /* bytes read past the 101 head */
} cfw_http_async_upgrade_t;
```

`pending` holds input already read from the socket but not consumed
by the head parser (early protocol frames); the caller must
`cfw_buffer_free` it. TLS upstreams hand over the live
`cfw_tls_conn_t` so record-layer I/O stays inside the framework —
callers splice with `cfw_tls_read`/`cfw_tls_write`, never raw fd I/O.

A 101 without `upgrade_protocol`, or any non-101 response, keeps
existing semantics. Upgrade requests are excluded from pooled
keep-alive reuse (the connection never returns to the pool) and from
the stale-retry path.

### Proxy: bidirectional tunnel

Downstream requests carrying both a `Connection: upgrade` token and
an `Upgrade` header are detected at head-staging time. The proxy
forwards the upgrade headers verbatim (they are no longer stripped
for these requests), dispatches with `upgrade_protocol` set to the
downstream `Upgrade` value, and on a 101 response:

1. Serializes the 101 head downstream through the normal response
   path, preserving `Connection`/`Upgrade` response headers.
2. Transfers the detached upstream transport plus any pending bytes
   into the conn as a tunnel endpoint.
3. Splices raw bytes both directions through the proxy pollset —
   the ADR 0088 dir-buffer pattern — until either side EOFs or
   errors, then closes both legs.

Each leg may independently be cleartext or TLS (`conn->tls` /
`conn->transport` downstream, `upgrade.tls` upstream), giving all
four combinations. Downstream bytes already buffered in
`http1_conn.server.pending` past the request head are seeded into
the tunnel (clients may send frames before the 101 arrives).

Tunnel conns bypass `idle_timeout` (long-lived by nature) but remain
bounded by `max_connections` and `out_buffer_size`-class staging per
direction.

Non-101 responses to upgrade requests (e.g. 400/426) flow through
the normal response path unchanged.

## Consequences

- WebSocket (and other Upgrade protocols) work end-to-end with
  bounded memory and full backpressure on both legs.
- The async client gains a genuine connection-handoff primitive,
  useful beyond the proxy (agent tooling, h2 CONNECT-style tunnels).
- API is additive: new request/result fields and internal proxy
  state; no existing behavior changes.
- Security notes: the proxy still strips hop-by-hop headers on
  non-upgrade requests; upgrade detection requires *both* the
  Connection token and Upgrade header, matching RFC 9110. Tunnel
  bytes are opaque — no inspection, no idle reaping.
- `Sec-WebSocket-Protocol` negotiation is passed through untouched;
  subprotocol policy remains the upstream's concern.

## Alternatives considered

- **Dedicated WS-aware framing:** rejected; the proxy would need
  frame parsing, masking, and ping/pong policy — application-layer
  concerns. Byte splice preserves generality for any Upgrade
  protocol.
- **Raw socket upstream connect in the proxy:** rejected; duplicates
  TLS/connect/timeout logic the async client already owns and loses
  keep-alive pooling for the handshake.
- **h2 extended CONNECT:** deferred; the async client is HTTP/1.1
  only. The detach primitive composes with a future h2 client.

## Verification

- Async client: scripted 101 + immediate post-head bytes; assert the
  upgrade handle carries fd/tls/pending and the conn slot frees.
- Proxy: end-to-end WebSocket-style exchange — downstream upgrade
  request, upstream 101, bidirectional framed bytes both ways,
  clean close; plus a non-101 rejection path.
- Sanitizer and TSan presets cover the handoff and splice paths.
