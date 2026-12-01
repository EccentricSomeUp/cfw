# ADR 0122: Windows socket passing via WSADuplicateSocket

- Status: accepted
- Date: 2026-12-01

## Context

ADR 0107 added `cfw_fd_pass_send`/`cfw_fd_pass_recv` as the transport
primitive for multi-worker coordination (listener handoff for
zero-downtime reload per ADR 0108). It was implemented POSIX-only
(`SCM_RIGHTS`); on Windows both functions returned
`CFW_ERROR_UNAVAILABLE`, and ADR 0108 explicitly deferred the Windows
path ("WSADuplicateSocket is out of scope"). Windows therefore lacked
the reload primitive entirely — no `SO_REUSEPORT` equivalent exists.

Windows' mechanism is `WSADuplicateSocket`: the sender obtains a
process-targeted `WSAPROTOCOL_INFO` blob which the receiver feeds to
`WSASocket` to mint a second descriptor for the same underlying
socket. Two properties shape the design:

- **Target PID required.** `WSADuplicateSocket(s, dwProcessId, ...)`
  binds the blob to a specific receiving process, so the sender must
  know the peer's PID — the POSIX `send(sock, fd)` signature cannot
  express this.
- **Stream transport.** Windows has no `AF_UNIX` `socketpair` in cfw
  (the server wake channel is loopback TCP) and no `SCM_RIGHTS`.
  `WSAPROTOCOL_INFO` is ~400 bytes, so partial sends/receives on
  nonblocking sockets must be handled — unlike the 1-byte POSIX frame.

## Decision

### API

Add one function; keep the existing pair unchanged:

```c
CFW_API cfw_status_t cfw_fd_pass_send_to(cfw_fd_t *sock,
                                        const cfw_fd_t *fd,
                                        uint32_t target_pid);
```

- **POSIX**: `target_pid` is ignored; `cfw_fd_pass_send(sock, fd)`
  is exactly `cfw_fd_pass_send_to(sock, fd, 0)`. Portable
  orchestration code can always call `send_to`.
- **Windows**: `target_pid` must be the receiving process's PID
  (e.g. `GetCurrentProcessId()` in the child, exchanged over the
  control channel during handshake). `cfw_fd_pass_send` therefore
  fails with `CFW_ERROR_INVALID_ARGUMENT` on Windows — it is the
  `send_to(..., 0)` degenerate case.
- `cfw_fd_pass_recv` is unchanged on both platforms.

### Wire format (Windows only)

Each fd message is a self-describing stream frame:

```
uint32 magic ('CFWP') | uint32 len | WSAPROTOCOL_INFOA blob
```

`len` is `sizeof(WSAPROTOCOL_INFOA)`. Fields are native-endian
`uint32_t` — both peers are Windows. The magic+length header lets the
receiver detect a violated channel (payload bytes or garbage) and
reject oversized/truncated frames as `CFW_ERROR_PROTOCOL`, matching
POSIX semantics where a message without a descriptor yields
`CFW_ERROR_PROTOCOL`.

### Channel state

Windows fd-pass channels need per-socket buffering that POSIX gets
for free from `sendmsg`/`recvmsg` atomicity:

- **Send**: `WSADuplicateSocket` produces the blob once per call;
  the frame is appended to a per-channel pending buffer and flushed
  with `send()` until complete. `WSAEWOULDBLOCK` mid-flush returns
  `CFW_ERROR_WOULDBLOCK` with the remainder retained; the next
  `send_to` on the same channel resumes the pending bytes before
  accepting a new message (order is preserved — a new message is
  never interleaved into a partial frame).
- **Recv**: incoming bytes accumulate in a per-channel buffer until
  a complete frame is present, then `WSASocketA` mints the
  descriptor. `WSAEWOULDBLOCK` mid-frame keeps the partial bytes
  for the next call. A complete frame with bad magic/length or a
  failed `WSASocket` yields `CFW_ERROR_PROTOCOL`/`CFW_ERROR_IO`.

Channel state (two small buffers, ~420 bytes each direction) lives
in a process-local table keyed by `SOCKET`, guarded by a single
`cfw_mutex_t`. Entries are created lazily and dropped when the
channel reports orderly shutdown or a fatal error; the table is
capped to bound memory if callers abandon channels. This mirrors the
POSIX contract: callers must use `cfw_fd_pass_recv` for every
message on the channel — ordinary payload bytes are a protocol
violation (and are now *detectable* via the magic header, unlike
POSIX).

### Receiver socket flags

Per the `WSADuplicateSocket` contract, when the source created the
socket with `socket()` the receiver must pass `WSA_FLAG_OVERLAPPED`
to `WSASocket`. All cfw sockets are created via `socket()`/`accept()`,
so the receiver always passes `WSA_FLAG_OVERLAPPED`. Overlapped-
capable descriptors work identically for blocking-mode Winsock calls,
`WSAPoll`, the AFD_POLL IOCP backend (ADR 0120), and `ioctlsocket`
nonblocking control — and are in fact *required* for the IOCP
backend's overlapped-IRP model to be meaningful on transferred
listeners.

### Scope

- Only listening sockets and other `WSADuplicateSocket`-compatible
  descriptors transfer. QOS-enabled sockets cannot be duplicated;
  cfw does not use QOS.
- Sockets created by third-party LSPs may refuse duplication
  (`WSAENOTSOCK`/`WSAEOPNOTSUPP` → mapped to `CFW_ERROR_IO`/
  `CFW_ERROR_UNAVAILABLE`).
- Mixed-OS handoff (Windows↔POSIX) is not supported — the wire
  formats differ by design.
- Reload orchestration remains an application concern (ADR 0108).

## Consequences

- Windows gains the listener-handoff primitive ADR 0108 deferred:
  parent duplicates the listener for the child's PID, child adopts
  via the existing `cfw_server_init_fd` path unchanged.
- `include/cfw/fdpass.h` semantics updated: no longer "POSIX only";
  documents the PID handshake and the fd-only-channel rule on
  Windows.
- `tests/unit/test_fdpass.c` gains a Windows leg using a loopback
  TCP control pair (same technique as `cfw_server_wake_channel`)
  and `GetCurrentProcessId()` — exercises roundtrip in-process,
  which is sufficient because `WSADuplicateSocket` permits
  same-process targets.
- No public ABI break: one additive export; `cfw_fd_pass_send`'s
  Windows behavior changes from `CFW_ERROR_UNAVAILABLE` to
  `CFW_ERROR_INVALID_ARGUMENT` (a strict improvement — callers must
  migrate to `send_to` for Windows support anyway).
