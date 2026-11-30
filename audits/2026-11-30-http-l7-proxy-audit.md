<!-- SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 -->

# Audit: L7 HTTP/1.1 reverse proxy (ADR 0096)

- Date: 2026-11-30
- Auditor: Devin (agent)
- Commit: working tree on `main` (pre-commit)
- Category: memory safety, API misuse/ownership/lifetime, concurrency,
  denial-of-service resistance, parser/protocol state machine,
  integer overflow/bounds
- Scope: `include/cfw/http_proxy.h` (new), `src/cfw/http_proxy.c` (new),
  `tests/unit/test_httpd.h` (extracted shared fixture),
  `tests/unit/test_http_proxy.c` (new), `tests/unit/test_http_async.c`
  (fixture extraction only)

## Goals

- Verify downstream request staging (target, filtered headers, body)
  cannot leak or dangle across the async done callback.
- Verify hop-by-hop and Connection-nominated headers are stripped in
  both directions and X-Forwarded-For is synthesized safely.
- Verify the two-pollset interleaving cannot starve either leg or
  lose events (level-triggered re-arm).
- Verify error paths (413/400/502) always terminate the downstream
  response and cannot close the socket before bytes are written.
- Verify connection-slot accounting, idle reaping, and destroy
  ordering stay bounded with no UAF on in-flight upstream requests.

## Method

- Manual review of staging lifetimes, the `close_after_write`
  interaction with sliced writes, pollset registration transitions,
  and the per-request round-robin selection.
- New unit tests against the scripted upstream fixture and a real
  downstream TCP client: header forwarding/stripping, XFF injection,
  POST body relay, chunked-upstream re-encode to Content-Length,
  upstream keep-alive reuse (1 conn / 2 requests), 502 on refused
  upstream, 413 on oversized request body, round-robin distribution.
- Presets: `debug`, `debug-tls`, `sanitizers`, `tsan` — all green.
TLS downstream covered by `http_proxy_tls_downstream` (client-role
async client -> TLS proxy -> cleartext upstream).

## Findings

| ID | Severity | Location | Summary | Disposition |
|----|----------|----------|---------|-------------|
| P-001 | High | `src/cfw/http_proxy.c` `cfw_hp_build_head_only` | `cfw_http1_conn` auto-marks `close_after_write` on `EV_ERROR`/non-keep-alive `MESSAGE_DONE`; `flush()` on the still-empty queue closed the fd before the error response was queued — downstream got a reset, no 413/502 bytes. | Fixed: error/502 builders clear `close_after_write`; `req_keep_alive == 0` drives close after the response drains. |
| P-002 | Medium | `src/cfw/http_proxy.c` accept path | `cfw_http1_conn_init` failure leaked the accepted `client_fd` (ownership stays with caller on failure). | Fixed: `cfw_fd_close(&client_fd)` on init failure. |
| P-003 | Medium | `src/cfw/http_proxy.c` `cfw_hp_service_read` | 64-event service cap could return while `server.pending` still held body bytes; with the socket drained no `POLL_IN` re-fires → conn stalls until idle timeout. | Fixed: cap raised to 65536 (far above `max_pending_size` event yield); loop still exits on WOULDBLOCK. |
| P-004 | Low | `src/cfw/http_proxy.c` upstream selection | Round-robin index was bound per connection, so all requests on a keep-alive downstream conn pinned one upstream. | Fixed: selection moved into `cfw_hp_dispatch` (per request); verified by `http_proxy_round_robin` (2/2 split). |
| P-005 | Low | `tests/unit/test_http_proxy.c` fixture | Test helper memset the upstream struct after callers configured `responses`, silently emptying the script. | Fixed: caller-memsets contract; all tests zero-init before configuring. |

## Verification

```text
cmake --preset debug && cmake --build --preset debug
ctest --preset debug --output-on-failure        # 6/6 pass
cmake --preset debug-tls && ctest --preset debug-tls --output-on-failure  # 6/6 pass
cmake --preset sanitizers && ctest --preset sanitizers --output-on-failure # 5/5 pass
cmake --preset tsan && ctest --preset tsan --output-on-failure             # 5/5 pass
./build/debug/tests/cfw_unit_tests --filter http_proxy  # 7/7 pass
```

## Follow-up

- Streaming request/response bodies with backpressure (requires a
  pause/resume mechanism in `cfw_http_async_client_t`; ADR 0096 v1
  buffers both directions within configured caps).
- WebSocket/`Upgrade` passthrough and CONNECT tunneling.
- TLS on the downstream leg via the `cfw_http1_transport_t` seam.
- L7 health checks and least-connection scheduling (roadmap Phase 12
  remainder).
- ALPN/SNI-aware downstream TLS (currently a single server-role ctx
  for all conns; per-vhost ctx selection is a follow-up).
