# ADR 0090: Zero-copy static-file bodies via sendfile

- Status: accepted; implemented (Linux sendfile(2); other platforms
  fall back to the buffered stream path)
- Date: 2026-11-30
- Related: ADR 0036/0037 (static file serving), ADR 0085
  (precompressed variants), ADR 0089 (HTTP/2)

## Context

`cfw_static_serve` delivers file bodies through
`cfw_response_t.stream`: each pull copies up to `buffer_size` bytes
from the file into per-slot scratch, the server stream pump copies
that into the connection output queue, and the transport copies it
to the socket — three copies per byte plus two syscall-adjacent
memcpys per chunk. On Linux, `sendfile(2)` moves page-cache pages
directly to the socket with zero userspace copies; nginx-style
servers rely on it for static throughput.

## Decision

Add an opt-in zero-copy path for **cleartext HTTP/1.1 identity
responses only**, layered so nothing else changes:

1. `cfw_response_t` gains a trailing `cfw_file_body_t file_body`
   field (struct-extension convention): an owned-or-borrowed
   `cfw_file_t` plus `offset`/`size` describing the byte range to
   emit. Setting it is mutually exclusive with `body`/`stream`;
   dispatch ignores it (it is transport metadata, like `stream`).

2. `cfw_server` handles it only when ALL of these hold:
   - the connection is plain HTTP/1.1 cleartext (no TLS — sendfile
     cannot encrypt; no h2 — DATA frames need framed bytes);
   - the response framing is identity with a known length (the
     server emits Content-Length from `file_body.size`, same rule
     as known-length streams);
   - the request method permits a body.
   Otherwise the field is ignored and normal body/stream rules
   apply — `cfw_static_serve` keeps its stream fallback so TLS and
   h2 deployments are unaffected.

3. New platform seam `cfw_net_sendfile(cfw_fd_t *sock,
   intptr_t file_handle, uint64_t *offset, size_t count,
   size_t *written)` in `cfw/net.h`: Linux `sendfile(2)`, macOS
   `fcopyfile`/`sendfile` variant behind `#if`, other platforms
   return `CFW_ERROR_UNAVAILABLE` (callers fall back to the stream
   path at serve time — capability is probed once per process, not
   per request).

4. `cfw_server` gains a `file_send` conn state paralleling
   `stream_fn`: response head is queued normally, the output queue
   is flushed to empty, then `cfw_net_sendfile` pushes file bytes
   directly to the socket fd, advancing `offset`/`remaining` on
   partial writes and retrying on `CFW_ERROR_WOULDBLOCK` via
   POLL_OUT. Audit `response_bytes` counts bytes actually sent.

5. `cfw_static_serve` gains `cfw_static_options_t.sendfile`
   (default off): when set, POSIX file opens additionally expose
   their raw handle for `file_body`; Windows/other platforms keep
   the stream path regardless.

## Implementation notes (as built)

- `cfw_file_body_t` carries a **borrowed** `cfw_file_t` alias (fs.h
  copy semantics): the stream slot retains ownership and
  `stream_end` still runs exactly once, so cleanup and the buffered
  fallback are unchanged. "Unset" is `cfw_file_valid() == 0`.
- `cfw_net_sendfile(sock, file_handle, offset, count, written)` in
  net.h uses Linux `sendfile(2)` with an explicit offset (the file
  position is never modified, keeping the stream fallback correct);
  Windows and non-Linux POSIX return `CFW_ERROR_UNAVAILABLE`.
- The server enables the path only for cleartext HTTP/1.1 with a
  known-length identity response whose `file_body.size` equals
  `stream_size`; it flushes the output queue before each sendfile so
  headers can never be overtaken, resumes on `CFW_ERROR_WOULDBLOCK`
  via POLL_OUT, and falls back to the stream only when sendfile
  reports UNAVAILABLE before any byte was emitted.
- `cfw_static_options_t.sendfile` (default off) makes
  `cfw_static_serve` populate `res.file_body` for full and range
  bodies, including precompressed variants.

## Consequences

- Static file throughput on cleartext h1 improves measurably
  (benchmark suite will quantify); TLS and h2 traffic is
  byte-identical to today.
- Ordering is preserved by flushing the output queue before the
  first sendfile and never queueing during file send; partial
  sendfile/EAGAIN maps to the existing POLL_OUT interest machinery.
- Range requests compose naturally: `offset`/`size` already exist
  in the static layer's range logic.
- Deferred: sendfile over TLS is impossible by definition;
  `splice`/`copy_file_range` for proxy upstreams is a separate
  decision; h2 could use `sendfile`-into-pipe tricks but the
  framing cost dominates anyway.

## Audits

Memory safety (new fd/offset state machine), integer/bounds
handling on offset arithmetic, platform divergence (Linux/macOS/
other fallbacks), API misuse (file_body/stream mutual exclusion
documented and validated), DoS (sendfile starvation vs queued
responses — POLL_OUT fairness unchanged).
