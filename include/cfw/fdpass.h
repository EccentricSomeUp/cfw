/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#ifndef CFW_FDPASS_H
#define CFW_FDPASS_H

#include <cfw/export.h>
#include <cfw/fd.h>
#include <cfw/status.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * File-descriptor passing over connected sockets (ADR 0107).
 *
 * Sends/receives exactly one descriptor per message using the
 * platform's descriptor-passing mechanism (POSIX SCM_RIGHTS). This is
 * the transport primitive for multi-worker coordination: listener
 * handoff for zero-downtime reload and migration of idle connection
 * descriptors between workers.
 *
 * Scope and semantics:
 * - POSIX uses SCM_RIGHTS; Windows uses WSADuplicateSocket +
 *   WSAPROTOCOL_INFO framing (ADR 0122). Mixed-OS handoff is not
 *   supported.
 * - `sock` must be a connected socket that supports descriptor
 *   passing — an AF_UNIX socketpair on POSIX, a connected stream
 *   socket (e.g. loopback TCP) on Windows; stream ordering on the
 *   same socket keeps ordinary cfw_net_send/cfw_net_recv payloads
 *   consistent with fd messages on POSIX. On Windows the channel
 *   is fd-pass-only: every message must be consumed by
 *   cfw_fd_pass_recv and stray bytes are a CFW_ERROR_PROTOCOL
 *   violation detected via the frame magic.
 * - Each pass carries exactly one descriptor. Peers must use
 *   cfw_fd_pass_recv for every message on the channel; a message
 *   without a descriptor yields CFW_ERROR_PROTOCOL.
 * - send borrows `fd`: the descriptor is duplicated into the peer's
 *   table and the caller keeps ownership. recv produces a new
 *   owning cfw_fd_t (close it with cfw_fd_close).
 * - Both functions honor the socket's blocking mode: nonblocking
 *   sockets return CFW_ERROR_WOULDBLOCK instead of blocking.
 *   Event-loop callers should wait for POLLOUT/POLLIN first.
 * - Windows requires the receiver's process ID up front
 *   (WSADuplicateSocket binds the blob to a target process): use
 *   cfw_fd_pass_send_to with the peer's PID. cfw_fd_pass_send is
 *   the POSIX-equivalent shorthand and fails with
 *   CFW_ERROR_INVALID_ARGUMENT on Windows.
 */
CFW_API cfw_status_t cfw_fd_pass_send(cfw_fd_t *sock, const cfw_fd_t *fd);
CFW_API cfw_status_t cfw_fd_pass_send_to(cfw_fd_t *sock, const cfw_fd_t *fd,
                                        uint32_t target_pid);
CFW_API cfw_status_t cfw_fd_pass_recv(cfw_fd_t *sock, cfw_fd_t *out);

#ifdef __cplusplus
}
#endif

#endif /* CFW_FDPASS_H */
