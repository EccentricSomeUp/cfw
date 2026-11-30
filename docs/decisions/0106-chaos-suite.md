# ADR 0106: Deterministic chaos/fault-injection integration suite

- Status: accepted
- Date: 2026-11-30

## Context

The testing roadmap's "Deterministic fault injection" section calls
for a chaos integration suite: RST mid-request, partial writes,
half-close, pipelined-then-abort, oversized heads, and connection
floods exercised against a real `cfw_server_t`. Unit tests cover
individual parsers and connections; nothing exercised the *server*
under adversarial transport behavior end-to-end.

Constraints: no new dependencies, deterministic timing (no flaky
sleep-based assertions), portable across POSIX and Windows, and
compatible with the sanitizer presets.

## Decision

Add `tests/integration/test_chaos.c`, registered in the existing
`cfw_integration_tests` binary alongside the HTTP client/pipeline/WS
suites. Twelve scenarios, all driven over real loopback TCP:

- `chaos_rst_mid_request` — partial POST body then abortive close
  (`SO_LINGER {1,0}` on POSIX; plain close elsewhere). The server
  must reap the connection and keep serving.
- `chaos_dribble_head` — request head delivered one byte at a time
  with event-loop steps interleaved; exercises the incremental
  head reader's reassembly.
- `chaos_half_close` — `shutdown(SHUT_WR)` after a complete request;
  the response must still arrive before the server sees EOF.
- `chaos_pipelined_then_rst` — three pipelined requests then RST;
  verifies no corruption of subsequent connections.
- `chaos_oversized_head` — head larger than `max_head_size`; the
  server may close without a response (the head reader rejects the
  overflow before a status line can be parsed) or emit 4xx/5xx —
  never hang or crash.
- `chaos_garbage_bytes` — non-HTTP bytes; expects a 400-class
  response or orderly close, then liveness.
- `chaos_connection_ceiling` — 12 simultaneous connects against
  `max_connections = 4`; excess conns are refused/dropped and the
  server still answers afterwards.
- `chaos_dribble_body` — POST body delivered in 61-byte chunks with
  event-loop steps interleaved; verifies body reassembly across
  partial reads.
- `chaos_slowloris` — head trickled past a 300 ms
  `request_timeout`; the server must cut the conn (send-side EPIPE
  or EOF/error status) and never answer 200, then keep serving.
- `chaos_rst_during_response` — abortive close after the request is
  processed but before/while the response is read; verifies the
  write-side error path.
- `chaos_fd_reclaim` (Linux) — 16 clients at `max_connections = 8`
  send partial bodies then RST; `/proc/self/fd` count must return
  to baseline (+4 slack), proving no leaked server-side sockets.
- `chaos_chunked_flood` (POSIX) — ~16 MB of chunked body against
  `max_body_size`/`max_pending_size` caps; `getrusage` peak-RSS
  growth must stay under 64 MiB, proving bounded buffering.

Every scenario ends with a liveness probe (`cfw_chaos_expect_ok`):
a fresh well-formed request must receive `200 OK` + body. The pass
signal is uniform — survive, respond correctly to valid input,
reject malformed input sanely.

Determinism: the server is driven manually via `cfw_server_step`
with 2 ms deadline slices inside every client retry loop, so all
progress is scheduler-driven rather than wall-clock-dependent.
Retry budgets are generous (seconds) to absorb sanitizer/TSan
slowdown without becoming flaky.

## Consequences

- Fault-injection coverage now exists for the accept/read/dispatch/
  respond path on cleartext HTTP/1.1. TLS legs, packet loss, and
  EAGAIN storms remain future work (see testing roadmap).
- `cfw_chaos_recv` treats "data then silence" as end-of-response:
  it returns partial reads after ~100 empty polls rather than
  requiring a connection close — required because
  `keep_alive_timeout = 0` still permits in-flight responses.
- No public API changes; test-only addition.
