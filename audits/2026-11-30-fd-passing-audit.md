# Audit: fd-passing transport primitives (ADR 0107)

- Date: 2026-11-30
- Auditor: Devin (agent)
- Commit: working tree on `main` (pre-commit)
- Category: memory safety and undefined behavior, API misuse and
  ownership/lifetime, platform-specific behavior, denial-of-service
- Scope: `include/cfw/fdpass.h`, `src/cfw/fdpass.c`,
  `include/cfw/status.h` (`CFW_ERROR_PROTOCOL` append),
  `src/cfw/status.c`, `tests/unit/test_fdpass.c`

## Goals

- Verify `sendmsg`/`recvmsg` control-buffer handling cannot read or
  write out of bounds and that received descriptors are always
  owned, cloexec, and closed on error paths.
- Verify ownership semantics: send borrows, recv produces an
  independent owning `cfw_fd_t`.

## Method

- Manual review: `control` buffer is `CMSG_SPACE(sizeof(int))` on
  both sides; send sets `msg_controllen = cmsg->cmsg_len` (the
  exact CMSG_LEN, not the padded space) which is the correct send
  length; recv iterates `CMSG_FIRSTHDR`/`CMSG_NXTHDR` bounded by
  `msg_controllen` as updated by the kernel.
- Received fd is only installed into `out` after validation
  (`received >= 0`); `out` is `cfw_fd_init`'d up front so every
  error path leaves it invalid and leak-free.
- `MSG_CMSG_CLOEXEC` used where defined; `fcntl(F_SETFD, FD_CLOEXEC)`
  fallback otherwise — no window where the fd could leak across
  exec.
- Error mapping covers EAGAIN/EWOULDBLOCK → WOULDBLOCK, ENOMEM,
  ETIMEDOUT, EINVAL, default → IO; no errno value can produce a
  success status.

## Findings

- **Fixed during development:** zero-payload `sendmsg` with
  `SCM_RIGHTS` returns success but the kernel drops the control
  message on Linux AF_UNIX stream sockets — `recv` saw
  WOULDBLOCK. Fixed by framing each pass as 1 payload byte + 1 fd;
  `recv` consumes both. Documented in header, ADR, and code
  comment.
- **recv EOF semantics:** with the 1-byte framing, `got == 0`
  unambiguously means orderly shutdown → `CFW_ERROR_IO`.
- **Protocol enforcement:** a peer sending payload without
  `SCM_RIGHTS` gets `CFW_ERROR_PROTOCOL`; tested.

## Results

- `cmake --preset debug` + unit suite: 459 tests, 0 failures
  (4 new fdpass cases).
- `cmake --preset sanitizers` + `ctest -R cfw_unit`: clean under
  ASan/UBSan.
