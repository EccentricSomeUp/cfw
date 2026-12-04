/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#ifndef CFW_PRIVATE_H2CL_DEBUG_H
#define CFW_PRIVATE_H2CL_DEBUG_H

#include <cfw/http2_client.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Test-only diagnostics for cfw_http2_client_t. When a connection
 * fails via cfw_h2cl_conn_fail_all, the client snapshots the failure
 * status plus the connection/h2 state that produced it; the snapshot
 * is read back through cfw_h2cl_debug_last_fail. The latest failure
 * overwrites earlier ones (clients with several dead conns report
 * only the most recent).
 *
 * NOT part of the public API: the symbol is hidden in shared builds
 * (C_VISIBILITY_PRESET hidden) and declared only here for tests that
 * link the static library. Single-threaded test use only.
 */
typedef struct cfw_h2cl_debug_fail {
    cfw_status_t status; /* status passed to conn_fail_all */
    int conn_state;      /* cfw_h2cl_conn_t state enum value */
    int h2_state;        /* conn->h2.state (cfw_http2_client_conn) */
    unsigned flags;      /* bit0: h2.failed, bit1: h2.input_closed,
                          * bit2: h2 is_closed, bit3: !h2_active,
                          * bit4: conn draining, bit5: sink_paused,
                          * bit6: h2 goaway_received */
} cfw_h2cl_debug_fail_t;

void cfw_h2cl_debug_last_fail(const cfw_http2_client_t *client,
                              cfw_h2cl_debug_fail_t *out);

#ifdef __cplusplus
}
#endif

#endif /* CFW_PRIVATE_H2CL_DEBUG_H */
