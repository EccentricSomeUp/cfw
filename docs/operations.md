<!-- SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 -->

# Operations guidance

Deployment and runtime guidance for `cfw` applications. For build,
testing, and release procedure see `docs/process/`; for the request
audit hook see ADR 0055 and `include/cfw/server.h`.

## Liveness vs readiness

The two probes answer different questions and MUST NOT be conflated:

- **Readiness** — "should this instance receive traffic?" May depend
  on subsystems: the listen socket must be bound, the TLS context
  (if used) initialized, and any application-level warmup (caches,
  schema checks) complete. A not-ready instance should be removed
  from rotation without being restarted.
- **Liveness** — "is the process wedged?" Must answer only whether
  the process can make progress. Do NOT gate liveness on dependency
  outages (database down, upstream unreachable, disk full): a
  dependency failure would then restart-loop every instance exactly
  when the dependency recovers least, amplifying the outage. If the
  event loop is alive — `cfw_server_step` is being called and
  returning — the process is live, full stop.

A common correct split for a `cfw_server_t` app: readiness = listen
fd valid + TLS ctx present when configured; liveness = a heartbeat
counter incremented inside the server loop (or simply "process
responds on a management socket").

## Metrics

`cfw/metrics.h` (ADR 0082) provides a bounded registry: instruments
are registered once and referenced by id, names are validated
(`[A-Za-z_][A-Za-z0-9_]*`, unique, compile-time constants), and
there is no label API — cardinality is bounded by construction.

- For HTTP services, `cfw_metrics_http_init` +
  `cfw_metrics_http_observe` record ~15 fixed instruments
  (`cfw_http_requests_{method}_total`, `cfw_http_errors_{4xx,5xx}_total`,
  `cfw_http_request_duration_ns`, byte totals). Call observe once per
  completed request from the `cfw_request_done_fn` audit hook — it
  already carries status, byte counts, and duration.
- Render metrics your own way: `cfw_metrics_visit` yields
  read-only snapshots; the framework intentionally defines no output
  format. Prometheus text exposition is a straightforward mapping
  (counter/gauge → single sample, histogram → `_bucket{le=...}` +
  `_sum`/`_count`).
- Never register instruments with request-derived names (paths,
  IDs, tokens) — that reintroduces the unbounded-cardinality problem
  the design prevents. Use the audit record's `route_pattern` for
  per-route analysis in logs/traces instead.

## Correlation: request IDs and traces

Every request can carry a correlation ID end-to-end:

- Enable `cfw_dispatch_options_t.request_id_generate` /
  `request_id_adopt` / `request_id_echo` (ADR 0079). Handlers read
  `cfw_request_t.request_id`; the audit record exposes it as
  `cfw_request_record_t.request_id`; transports copy it out via
  `cfw_dispatch_request_info_t.request_id_buf`.
- For W3C trace context, parse the inbound `traceparent` header with
  `cfw_traceparent_parse` (`cfw/trace.h`), carry the
  `cfw_traceparent_t` in your request context alongside the request
  ID, and format it into outbound `cfw_http_client` headers so a
  trace spans services. `cfw_traceparent_generate` mints ids at
  trust boundaries.
- Log both values on every audit/access record; they are the join
  keys across logs, metrics annotations, and downstream traces.

## Graceful reload and shutdown (ADR 0086)

`cfw_server_stop` unregisters the listener and `cfw_server_run`
continues serving in-flight connections until they finish or
`drain_timeout` expires. Set `drain_timeout` to a nonzero value for
any deployment that reloads or restarts — zero skips the drain
phase entirely and `cfw_server_free` closes live connections.

### Reload on SO_REUSEPORT platforms (Linux, BSD)

Zero-downtime reload needs no socket handoff: ADR 0056 lets the new
binary's workers bind the same port alongside the old ones, and the
kernel distributes new connections across all listeners.

1. Start the new workers (`cfw_server_init` + `cfw_server_run` on the
   same address/port). They share the port via `SO_REUSEPORT`.
2. Wait until every new worker passes its readiness checks — do not
   proceed early or the reload becomes an outage window.
3. Call `cfw_server_stop` on each old worker. Each drains until
   `drain_timeout`; `cfw_server_connection_count` reports progress.
4. Exit/reap old workers when their `run()` returns.

Connections accepted by old workers during the overlap window drain
normally — correctness does not depend on which worker accepted them.
Size `drain_timeout` to the longest connection you are willing to
keep alive across a reload (long-lived streams, WebSockets, SSE);
requests exceeding it are cut when the deadline passes.

### Platforms without SO_REUSEPORT (Windows)

Windows has no `SO_REUSEPORT`; listener handoff uses
`WSADuplicateSocket` instead (ADR 0122). Because the duplicated
`WSAPROTOCOL_INFO` blob is bound to a target process, the receiver's
PID must be exchanged during channel setup and the send side must
call `cfw_fd_pass_send_to(sock, fd, pid)` — `cfw_fd_pass_send` fails
with `CFW_ERROR_INVALID_ARGUMENT` on Windows. The control channel is
a connected stream socket (loopback TCP is the typical choice); it
carries fd-pass frames only — interleaved payload bytes are a
protocol violation. Where handoff is not used, reload remains
stop-then-start: `cfw_server_stop` with a generous `drain_timeout`,
start the new binary once old workers exit. Brief connection refusal
is expected and should be absorbed by client retries and
load-balancer health checks.

### Single-socket listener handoff (ADR 0107/0108/0122)

Where `SO_REUSEPORT` is unavailable — or a single-socket handoff is
desired even where it exists — the listener itself can be passed to
the new worker over a dedicated control channel:

1. The parent (old worker or supervisor) creates the listening
   socket as usual, then calls `cfw_fd_pass_send` (POSIX) or
   `cfw_fd_pass_send_to` with the child's PID (Windows) on a
   connected socket pair to duplicate the descriptor to the child.
2. The child calls `cfw_fd_pass_recv` to obtain an owning
   `cfw_fd_t`, then `cfw_server_init_fd(&server, &options,
   &listener_fd)` — which adopts the socket, sets it nonblocking,
   and serves it exactly like a self-created listener
   (`options.host`/`port`/`reuse_port` are ignored in this mode).
3. `cfw_server_port` reports the bound port via `getsockname`, so
   port-0 ephemeral binds report correctly.
4. The old worker then calls `cfw_server_stop` and drains as usual.

The child inherits *no* connection state — only the listen socket.
In-flight and idle connections stay with the old worker and drain
through `drain_timeout`; new connections go exclusively to the new
worker. On POSIX the transport is `SCM_RIGHTS` over an `AF_UNIX`
socketpair; on Windows it is `WSADuplicateSocket` +
`WSAPROTOCOL_INFO` framing over a stream socket (ADR 0122). The two
wire formats are not interoperable — a handoff channel must be
same-platform on both ends.

## Resumable uploads (ADR 0087)

RFC 9110 `Content-Range` lets a client resume an interrupted upload:
the request carries `Content-Range: bytes <first>-<last>/<total>` (or
`/*` when the total is unknown) alongside the chunk body, and the
server replies 308 (resume from an offset), 201/204 (chunk accepted),
or 416 (range not satisfiable).

`cfw_http_content_range_parse` (`cfw/http.h`) validates the field
value into `cfw_content_range_t` — syntax only; choosing the status
and managing partial state is application logic. Combined with the
ADR 0033 `upload_begin`/`upload_write`/`upload_end` streaming hooks,
an upload endpoint can spool chunks to durable storage keyed by a
client-supplied upload ID, reject overlaps with 409, and answer 308
with a `Location` when the client's `first` does not match the stored
offset. The framework deliberately ships no upload-state store —
durability and retention are deployment concerns.

## TLS record offload (kTLS, ADR 0093)

Setting `ktls` on `cfw_tls_ctx_options_t` asks OpenSSL to move TLS
record encryption/decryption into the kernel after the handshake —
less per-byte CPU on supported Linux/FreeBSD kernels. Offload is
best-effort: when the kernel TLS module is absent, the cipher suite
is unsupported, or the platform lacks kTLS, the connection silently
keeps userspace crypto and behaves identically.

- Verify engagement per connection with
  `cfw_tls_conn_ktls_offload()` (`CFW_TLS_KTLS_TX`/`_RX` bits);
  `NONE` means userspace — check that the kernel `tls` module is
  loaded (`CONFIG_TLS`) before assuming a deployment problem.
- Once a direction reports offloaded, the socket must only be used
  through `cfw_tls_*` — raw `send`/`recv` on the descriptor would
  bypass OpenSSL's record-layer bookkeeping, and raw `sendfile`
  bypasses `SSL_sendfile`'s engagement checks. The framework's
  zero-copy file bodies already route through `cfw_tls_sendfile`
  (ADR 0105) when `CFW_TLS_KTLS_TX` is engaged; do not hand the TLS
  connection's fd to other subsystems.

## L7 reverse proxy (ADRs 0096–0102)

`cfw_http_proxy_t` terminates downstream HTTP/1.1 and relays to a
configured upstream table through a shared `cfw_http_async_client_t`.
Deploy it with `examples/http_proxy.c` as the reference.

- **Upstream selection.** Requests are distributed per request (not
  per downstream connection) by round-robin; set
  `options.least_connections` for fewest-in-flight scheduling.
- **Health.** An upstream that fails
  `options.upstream_failure_threshold` (default 3) consecutive
  transport exchanges — connect, IO, timeout, protocol — is skipped
  for `options.upstream_retry_cooldown` (default 30 s, sliding). HTTP
  error statuses do not count: a live upstream returning 500s stays
  in rotation. When every upstream is down the filter is bypassed.
  Set `options.health_check_path` (e.g. `"/healthz"`) to probe each
  upstream with `GET` every `health_check_interval` (default 10 s,
  `health_check_timeout` overrides the probe deadline): a response
  below 500 clears the cooldown immediately, transport failures and
  5xx count toward the threshold, and probes keep running while an
  upstream is down so recovery is detected without waiting for real
  traffic.
- **Keep-alive.** `options.client_options.keep_alive` pools upstream
  connections keyed by (remote, host, TLS context); pooled
  connections get one stale-connection retry. Downstream
  keep-alive is honoured automatically.
- **Limits.** Request bodies relay incrementally through a bounded
  64 KiB staging queue per connection; `max_request_body_size`
  (default 1 MiB, 413 beyond) caps the *total decoded* body, not a
  per-connection allocation. Responses stream through
  `options.out_buffer_size` (default 256 KiB) of per-connection
  staging regardless of body size. `options.max_connections`,
  `options.idle_timeout`, and `options.step_quantum` bound the rest.
- **TLS.** Downstream TLS termination uses `options.tls_ctx`
  (server role); per-upstream TLS uses `upstream.tls_ctx` (client
  role) and engages kTLS where available (ADR 0093).
- **X-Forwarded-For** is injected/extended automatically; upstreams
  see the downstream client address, not the proxy's.
- **Upgrade/WebSocket (ADR 0102).** Downstream requests carrying both
  a `Connection: upgrade` token and an `Upgrade` header are tunneled:
  the handshake is proxied verbatim and, on `101 Switching
  Protocols`, raw bytes splice bidirectionally until either side
  closes — including bytes the client sent before the 101 arrived.
  Each leg may independently be cleartext or TLS. Tunnel conns are
  exempt from `idle_timeout` (long-lived by design) but still count
  against `max_connections`; each direction stages at most
  `out_buffer_size` of unread bytes, so a stalled peer applies TCP
  backpressure rather than growing memory. Non-101 responses to
  upgrade requests (e.g. 400/426) flow through the normal response
  path unchanged.
