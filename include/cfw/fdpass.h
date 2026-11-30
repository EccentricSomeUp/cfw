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
 * - POSIX only. On Windows both functions return
 *   CFW_ERROR_UNAVAILABLE.
 * - `sock` must be a connected socket that supports descriptor
 *   passing — an AF_UNIX socketpair is the intended transport;
 *   stream ordering on the same socket keeps ordinary
 *   cfw_net_send/cfw_net_recv payloads consistent with fd messages.
 * - Each pass is framed as one payload byte plus one descriptor
 *   (stream sockets require payload for SCM_RIGHTS delivery). Peers
 *   must use cfw_fd_pass_recv for every message on the channel; a
 *   message without a descriptor yields CFW_ERROR_PROTOCOL.
 * - send borrows `fd`: the descriptor is duplicated into the peer's
 *   table and the caller keeps ownership. recv produces a new
 *   owning cfw_fd_t (close it with cfw_fd_close).
 * - Both functions honor the socket's blocking mode: nonblocking
 *   sockets return CFW_ERROR_WOULDBLOCK instead of blocking.
 *   Event-loop callers should wait for POLLOUT/POLLIN first.
 */
CFW_API cfw_status_t cfw_fd_pass_send(cfw_fd_t *sock, const cfw_fd_t *fd);
CFW_API cfw_status_t cfw_fd_pass_recv(cfw_fd_t *sock, cfw_fd_t *out);

#ifdef __cplusplus
}
#endif

#endif /* CFW_FDPASS_H */
