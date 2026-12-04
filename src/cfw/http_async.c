/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#include <cfw/http_async.h>

#include "private/platform_detect.h"

#include <cfw/buffer.h>
#include <cfw/fd.h>
#include <cfw/net.h>
#include <cfw/pollset.h>
#include <cfw/version.h>

#if CFW_PLATFORM_WINDOWS
    #include <winsock2.h>
#else
    #include <sys/socket.h>
#endif

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Same pattern as cfw_atomic_int in cfw/server.h / cfw_proxy_stop_flag_t
 * in cfw/proxy.c: std::atomic<int> is layout-compatible for C++
 * consumers. */
#ifdef __cplusplus
    #include <atomic>
    typedef std::atomic<int> cfw_hac_stop_flag_t;
#else
    #include <stdatomic.h>
    typedef atomic_int cfw_hac_stop_flag_t;
#endif

#define CFW_HA_DEFAULT_MAX_CONNECTIONS 32u
#define CFW_HA_DEFAULT_MAX_PENDING 256u
#define CFW_HA_DEFAULT_IO_BUFFER 16384u
#define CFW_HA_DEFAULT_MAX_HEAD 65536u
#define CFW_HA_DEFAULT_MAX_BODY (4ull * 1024ull * 1024ull)
#define CFW_HA_DEFAULT_CONNECT_TIMEOUT_MS 5000LL
#define CFW_HA_DEFAULT_REQUEST_TIMEOUT_MS 30000LL
#define CFW_HA_DEFAULT_IDLE_TIMEOUT_MS 30000LL
/* step() wakes at least this often so cfw_http_async_client_stop is
 * observed promptly without a dedicated wake channel. */
#define CFW_HA_POLL_SLICE_MS 100LL
/* Bound on service-loop iterations per connection per step; each
 * iteration either advances the state machine or exits, so this is a
 * defensive cap only. */
#define CFW_HA_SERVICE_GUARD 4096u

/* Framework-managed headers the caller may not override: duplicates
 * would corrupt framing or routing. Same list as the synchronous
 * client (src/cfw/http_client.c); compared case-insensitively. */
static const char *const cfw_ha_forbidden_headers[] = {
    "host",
    "user-agent",
    "content-length",
    "connection",
    "keep-alive",
    "proxy-connection",
    "transfer-encoding",
    "upgrade",
    "te",
    "trailer",
    "expect",
};

typedef enum cfw_ha_state {
    CFW_HA_CONNECTING = 0,
    CFW_HA_TLS_HANDSHAKE,
    CFW_HA_SENDING,
    CFW_HA_READING_HEAD,
    CFW_HA_READING_BODY,
    CFW_HA_IDLE
} cfw_ha_state_t;

typedef struct cfw_ha_conn cfw_ha_conn_t;

typedef struct cfw_ha_conn {
    int used;
    int registered;
    intptr_t handle;
    uint32_t interest;
    cfw_fd_t fd;
    cfw_tls_conn_t *tls;
    cfw_ha_state_t state;

    /* Request snapshot; every pointer borrows caller storage that
     * must outlive the done callback. */
    cfw_http_async_request_t req;
    cfw_timepoint_t deadline;
    cfw_timepoint_t connect_deadline;

    /* Outbound: serialized request head plus streamed caller body. */
    cfw_buffer_t out_head;
    size_t out_pos;
    size_t body_sent;

    /* Inbound: raw staging plus incremental parsers. */
    cfw_buffer_t in;
    size_t in_pos;
    int input_closed;
    cfw_http_head_reader_t reader;
    int reader_ready;
    cfw_http_response_head_t resp_head;
    cfw_http_message_framing_t framing;
    cfw_http_chunked_decoder_t decoder;
    int decoder_ready;
    uint64_t body_remaining;

    /* Body delivery bookkeeping. */
    uint64_t body_bytes;
    uint64_t max_body;
    cfw_buffer_t body_acc;
    /* Sink backpressure (ADR 0097): when body_sink returns
     * CFW_ERROR_WOULDBLOCK the refused chunk is retained here and the
     * conn stops reading until cfw_http_async_sink_resume retries it. */
    cfw_buffer_t sink_hold;
    int sink_paused;

    /* Request-body source staging (ADR 0100): body_src holds one raw
     * batch fetched from the source; body_pending holds the bytes
     * ready to write (raw for Content-Length, chunk-encoded for
     * chunked). Both are bounded by io_buffer_size plus framing
     * overhead. */
    cfw_buffer_t body_src;
    cfw_buffer_t body_pending;
    size_t body_pending_pos;
    uint64_t body_produced;
    int body_source_done;
    int body_source_paused;

    /* Upgrade detach staging (ADR 0102): populated when a 101 head
     * arrives on an upgrade_protocol request; cfw_ha_conn_finish
     * moves it into result.upgrade and clears it here so release
     * never double-frees. */
    cfw_fd_t upg_fd;
    cfw_tls_conn_t *upg_tls;
    cfw_buffer_t upg_pending;
    int upg_valid;

    /* Keep-alive pooling (ADR 0095). While IDLE the request snapshot
     * pointers may dangle, so the pool key is copied: remote address
     * value, owned host string, and the tls_ctx pointer identity. */
    cfw_addr_t idle_remote;
    char *idle_host;
    cfw_tls_ctx_t *idle_tls;
    cfw_ha_conn_t *idle_next;
    cfw_timepoint_t idle_deadline;
    /* Nonzero when this request reused a pooled connection; enables
     * the single stale-connection retry. */
    int reused;
    int retried;
    /* Nonzero once any response byte arrived this request; gates the
     * stale retry (only a completely silent connection may retry). */
    int response_seen;
    /* Connection header value for the next request on this conn. */
    int send_keep_alive;
} cfw_ha_conn_t;

typedef struct cfw_ha_pending {
    cfw_http_async_request_t req;
    cfw_timepoint_t deadline;
} cfw_ha_pending_t;

struct cfw_http_async_client {
    cfw_pollset_t *pollset;
    cfw_ha_conn_t *conns;
    size_t max_connections;
    cfw_ha_pending_t *pending;
    size_t pending_head;
    size_t pending_count;
    size_t max_pending;
    size_t io_buffer_size;
    size_t max_head_size;
    uint64_t max_body_size;
    cfw_duration_t connect_timeout;
    cfw_duration_t request_timeout;
    cfw_poll_event_t *events;
    cfw_hac_stop_flag_t stopping;

    /* Keep-alive pool (ADR 0095): singly-linked FIFO of IDLE conns
     * inside the same conns array; head is oldest. */
    int keep_alive;
    size_t max_idle_connections;
    cfw_duration_t idle_timeout;
    cfw_ha_conn_t *idle_head;
    cfw_ha_conn_t *idle_tail;
    size_t idle_count;
};

/* ------------------------------------------------------------------ */
/* Small helpers                                                       */
/* ------------------------------------------------------------------ */

static void cfw_ha_conn_fail(cfw_http_async_client_t *client,
                             cfw_ha_conn_t *conn, cfw_status_t status);

static int cfw_ha_name_is_forbidden(const cfw_strview_t *name)
{
    size_t i;
    for (i = 0; i < sizeof(cfw_ha_forbidden_headers) /
                        sizeof(cfw_ha_forbidden_headers[0]);
         i++) {
        cfw_strview_t forbidden;
        int equal = 0;
        if (cfw_strview_from_cstr(&forbidden,
                                  cfw_ha_forbidden_headers[i]) !=
                CFW_OK ||
            cfw_strview_equal_nocase(name, &forbidden, &equal) !=
                CFW_OK) {
            return 0;
        }
        if (equal) {
            return 1;
        }
    }
    return 0;
}

static cfw_status_t cfw_ha_transport_read(cfw_ha_conn_t *conn, void *buf,
                                          size_t size, size_t *done)
{
    if (conn->tls != NULL) {
        return cfw_tls_read(conn->tls, buf, size, done);
    }
    return cfw_net_recv(&conn->fd, buf, size, done);
}

static cfw_status_t cfw_ha_transport_write(cfw_ha_conn_t *conn,
                                           const void *data, size_t size,
                                           size_t *done)
{
    if (conn->tls != NULL) {
        return cfw_tls_write(conn->tls, data, size, done);
    }
    return cfw_net_send(&conn->fd, data, size, done);
}

static int cfw_ha_deadline_is_expired(const cfw_timepoint_t *deadline)
{
    int expired = 0;
    return cfw_deadline_expired(deadline, &expired) == CFW_OK &&
           expired != 0;
}

/* ------------------------------------------------------------------ */
/* Connection lifecycle                                                */
/* ------------------------------------------------------------------ */

/* Unlinks conn from the client's idle list when it is a member.
 * Must run before the conn storage is memset/reused. */
static void cfw_ha_idle_unlink(cfw_http_async_client_t *client,
                               cfw_ha_conn_t *conn)
{
    cfw_ha_conn_t **link = &client->idle_head;

    while (*link != NULL) {
        if (*link == conn) {
            *link = conn->idle_next;
            if (client->idle_tail == conn) {
                /* Tail is only correct when conn is last; recompute
                 * by walking (list is short and bounded). */
                cfw_ha_conn_t *prev = NULL;
                cfw_ha_conn_t *cur = client->idle_head;
                while (cur != NULL && cur != conn) {
                    prev = cur;
                    cur = cur->idle_next;
                }
                client->idle_tail = prev;
            }
            client->idle_count--;
            conn->idle_next = NULL;
            return;
        }
        link = &(*link)->idle_next;
    }
}

/* Releases all connection resources without invoking the done
 * callback (used by destroy for abandoned requests and for evicted
 * idle entries). */
static void cfw_ha_conn_release(cfw_http_async_client_t *client,
                                cfw_ha_conn_t *conn)
{
    if (conn->state == CFW_HA_IDLE) {
        cfw_ha_idle_unlink(client, conn);
    }
    if (conn->registered) {
        (void)cfw_pollset_remove(client->pollset, conn->handle);
        conn->registered = 0;
    }
    conn->interest = 0;
    if (conn->tls != NULL) {
        /* Best-effort close_notify while the fd is still open. */
        (void)cfw_tls_shutdown(conn->tls);
        cfw_tls_conn_destroy(conn->tls);
        conn->tls = NULL;
    }
    cfw_fd_close(&conn->fd);
    cfw_buffer_free(&conn->out_head);
    cfw_buffer_free(&conn->in);
    cfw_buffer_free(&conn->body_acc);
    cfw_buffer_free(&conn->sink_hold);
    cfw_buffer_free(&conn->body_src);
    cfw_buffer_free(&conn->body_pending);
    cfw_buffer_free(&conn->upg_pending);
    free(conn->idle_host);
    conn->idle_host = NULL;
    if (conn->reader_ready) {
        cfw_http_head_reader_free(&conn->reader);
        conn->reader_ready = 0;
    }
    memset(conn, 0, sizeof(*conn));
    cfw_fd_init(&conn->fd);
}

/* Scans a Connection header value (comma-separated tokens, optional
 * whitespace) for `token` case-insensitively. */
static int cfw_ha_connection_has_token(const cfw_strview_t *value,
                                       const char *token)
{
    cfw_strview_t want;
    size_t start = 0;
    size_t i;

    if (cfw_strview_from_cstr(&want, token) != CFW_OK) {
        return 0;
    }
    for (i = 0; i <= value->size; i++) {
        int is_sep = (i == value->size) || value->data[i] == ',' ||
                     value->data[i] == ' ' || value->data[i] == '\t';
        if (!is_sep) {
            continue;
        }
        /* Trim trailing OWS inside [start, i). */
        {
            size_t end = i;
            cfw_strview_t part;
            int equal = 0;
            while (end > start &&
                   (value->data[end - 1] == ' ' ||
                    value->data[end - 1] == '\t')) {
                end--;
            }
            while (start < end &&
                   (value->data[start] == ' ' ||
                    value->data[start] == '\t')) {
                start++;
            }
            part.data = value->data + start;
            part.size = end - start;
            if (part.size != 0 &&
                cfw_strview_equal_nocase(&part, &want, &equal) ==
                    CFW_OK &&
                equal) {
                return 1;
            }
        }
        start = i + 1;
    }
    return 0;
}

/* True when the completed exchange may return to the idle pool:
 * pooling enabled, clean EOF-free finish, HTTP/1.1 (or explicit
 * keep-alive on older), no Connection: close, non-close-delimited
 * framing, and no unread bytes trailing the body. */
static int cfw_ha_response_poolable(cfw_http_async_client_t *client,
                                    cfw_ha_conn_t *conn)
{
    int saw_close = 0;
    int saw_keepalive = 0;
    int http11_or_later;
    size_t cursor = 0;
    cfw_http_header_t header;
    int done = 0;
    cfw_strview_t conn_name;

    if (!client->keep_alive || conn->input_closed ||
        conn->framing.framing == CFW_HTTP_BODY_UNTIL_CLOSE ||
        conn->in_pos < conn->in.size) {
        return 0;
    }
    http11_or_later = conn->resp_head.version.major > 1 ||
                      (conn->resp_head.version.major == 1 &&
                       conn->resp_head.version.minor >= 1);
    (void)cfw_strview_from_cstr(&conn_name, "connection");
    while (cfw_http_headers_next(&conn->resp_head.headers, &cursor,
                                 &header, &done) == CFW_OK &&
           !done) {
        int equal = 0;
        if (cfw_strview_equal_nocase(&header.name, &conn_name,
                                     &equal) != CFW_OK ||
            !equal) {
            continue;
        }
        if (cfw_ha_connection_has_token(&header.value, "close")) {
            saw_close = 1;
        }
        if (cfw_ha_connection_has_token(&header.value, "keep-alive")) {
            saw_keepalive = 1;
        }
    }
    if (saw_close) {
        return 0;
    }
    if (!http11_or_later && !saw_keepalive) {
        return 0;
    }
    return 1;
}

/* Resets all per-request protocol state while preserving the
 * transport (fd + tls conn) and buffer capacities, for reuse either
 * as an idle pool entry or for a fresh request on a pooled conn. */
static void cfw_ha_conn_reset_io(cfw_ha_conn_t *conn)
{
    conn->out_pos = 0;
    conn->body_sent = 0;
    conn->out_head.size = 0;
    conn->in_pos = 0;
    conn->in.size = 0;
    conn->input_closed = 0;
    conn->body_bytes = 0;
    conn->body_remaining = 0;
    conn->decoder_ready = 0;
    conn->response_seen = 0;
    conn->reused = 0;
    conn->retried = 0;
    memset(&conn->resp_head, 0, sizeof(conn->resp_head));
    memset(&conn->framing, 0, sizeof(conn->framing));
    cfw_buffer_clear(&conn->body_acc);
    cfw_buffer_clear(&conn->sink_hold);
    conn->sink_paused = 0;
    cfw_buffer_clear(&conn->body_src);
    cfw_buffer_clear(&conn->body_pending);
    conn->body_pending_pos = 0;
    conn->body_produced = 0;
    conn->body_source_done = 0;
    conn->body_source_paused = 0;
    conn->upg_valid = 0;
    if (conn->reader_ready) {
        cfw_http_head_reader_reset(&conn->reader);
    }
}

/* Snapshots the pool key BEFORE the done callback: request pointer
 * fields are only guaranteed valid until done returns, so the idle
 * entry must own its copies by then. Returns 0 on allocation failure
 * (caller falls back to closing the connection). */
static int cfw_ha_conn_snapshot_key(cfw_ha_conn_t *conn)
{
    conn->idle_remote = *conn->req.remote;
    free(conn->idle_host);
    conn->idle_host = NULL;
    if (conn->req.host != NULL) {
        size_t hlen = strlen(conn->req.host) + 1;
        conn->idle_host = (char *)malloc(hlen);
        if (conn->idle_host == NULL) {
            return 0;
        }
        memcpy(conn->idle_host, conn->req.host, hlen);
    }
    conn->idle_tls = conn->req.tls_ctx;
    return 1;
}

/* Parks a successfully completed connection in the idle pool: drops
 * pollset registration, links FIFO, arms the idle deadline. The pool
 * key was already snapshotted by cfw_ha_conn_snapshot_key. */
static void cfw_ha_conn_to_idle(cfw_http_async_client_t *client,
                                cfw_ha_conn_t *conn)
{
    if (conn->registered) {
        (void)cfw_pollset_remove(client->pollset, conn->handle);
        conn->registered = 0;
    }
    conn->interest = 0;
    cfw_ha_conn_reset_io(conn);
    conn->state = CFW_HA_IDLE;

    if (client->idle_tail != NULL) {
        client->idle_tail->idle_next = conn;
    } else {
        client->idle_head = conn;
    }
    conn->idle_next = NULL;
    client->idle_tail = conn;
    client->idle_count++;
    (void)cfw_deadline_from_now(&conn->idle_deadline,
                                client->idle_timeout);
}

/* Completes the request: invokes done with the result record, then
 * releases the slot or parks it in the idle pool. Result views are
 * valid only during the callback because release frees the backing
 * buffers immediately after. */
static void cfw_ha_conn_finish(cfw_http_async_client_t *client,
                               cfw_ha_conn_t *conn, cfw_status_t status)
{
    cfw_http_async_result_t result;

    if (!conn->used) {
        return;
    }
    int pool = 0;

    if (!conn->used) {
        return;
    }
    memset(&result, 0, sizeof(result));
    cfw_fd_init(&result.upgrade.fd);
    result.status = status;
    result.body_bytes = conn->body_bytes;
    if (conn->upg_valid) {
        /* Hand the detached transport to the caller and clear the
         * staging copies so release cannot close/free them. */
        result.upgrade.fd = conn->upg_fd;
        result.upgrade.tls = conn->upg_tls;
        result.upgrade.pending = conn->upg_pending;
        conn->upg_tls = NULL;
        memset(&conn->upg_pending, 0, sizeof(conn->upg_pending));
        cfw_buffer_init(&conn->upg_pending);
        cfw_fd_init(&conn->upg_fd);
        conn->upg_valid = 0;
    }
    if (status == CFW_OK) {
        result.head = conn->resp_head;
        if (conn->req.body_sink == NULL && conn->body_acc.size != 0) {
            result.body.data = (const char *)conn->body_acc.data;
            result.body.size = conn->body_acc.size;
        }
        /* Decide pooling and snapshot the key while the request
         * pointers are still valid (done may invalidate them). */
        if (client->idle_count < client->max_idle_connections &&
            cfw_ha_response_poolable(client, conn)) {
            pool = cfw_ha_conn_snapshot_key(conn);
        }
    }
    if (conn->req.done != NULL) {
        conn->req.done(conn->req.user, &result);
    }
    if (pool) {
        cfw_ha_conn_to_idle(client, conn);
        return;
    }
    cfw_ha_conn_release(client, conn);
}

/* Recomputes pollset interest for the connection's current state and
 * TLS want-direction hints, modifying the registration only when the
 * mask actually changed (level-triggered sets make redundant
 * modifies harmless but noisy). */
static void cfw_ha_conn_update_interest(cfw_http_async_client_t *client,
                                        cfw_ha_conn_t *conn)
{
    uint32_t want = 0;

    switch (conn->state) {
    case CFW_HA_CONNECTING:
        want = CFW_POLL_OUT;
        break;
    case CFW_HA_TLS_HANDSHAKE:
        if (conn->tls != NULL) {
            if (cfw_tls_conn_want_read(conn->tls)) {
                want |= CFW_POLL_IN;
            }
            if (cfw_tls_conn_want_write(conn->tls)) {
                want |= CFW_POLL_OUT;
            }
        }
        if (want == 0) {
            want = CFW_POLL_IN | CFW_POLL_OUT;
        }
        break;
    case CFW_HA_SENDING:
        if (conn->body_source_paused) {
            /* Source backpressure (ADR 0100): wait for
             * cfw_http_async_source_resume; the request deadline is
             * still enforced by the step() sweep. */
            want = 0;
        } else {
            want = CFW_POLL_OUT;
            if (conn->tls != NULL && cfw_tls_conn_want_read(conn->tls)) {
                want |= CFW_POLL_IN;
            }
        }
        break;
    case CFW_HA_READING_HEAD:
        want = CFW_POLL_IN;
        if (conn->tls != NULL && cfw_tls_conn_want_write(conn->tls)) {
            want |= CFW_POLL_OUT;
        }
        break;
    case CFW_HA_READING_BODY:
        if (conn->sink_paused) {
            /* Sink backpressure (ADR 0097): stop reading until
             * cfw_http_async_sink_resume; the request deadline is
             * still enforced by the step() sweep. */
            want = 0;
            if (conn->tls != NULL &&
                cfw_tls_conn_want_write(conn->tls)) {
                want = CFW_POLL_OUT;
            }
        } else {
            want = CFW_POLL_IN;
            if (conn->tls != NULL &&
                cfw_tls_conn_want_write(conn->tls)) {
                want |= CFW_POLL_OUT;
            }
        }
        break;
    case CFW_HA_IDLE:
        /* Parked pool entries are unregistered; nothing to wait on. */
        want = 0;
        break;
    }
    if (want != conn->interest) {
        if (cfw_pollset_modify(client->pollset, conn->handle, want,
                               conn) == CFW_OK) {
            conn->interest = want;
        }
    }
}

/* ------------------------------------------------------------------ */
/* Request head construction                                           */
/* ------------------------------------------------------------------ */

/* Builds the authority ("host:port") for the Host header: the
 * request's host string when given, else the numeric remote address
 * (bracketed when IPv6). */
static cfw_status_t cfw_ha_authority(const cfw_ha_conn_t *conn,
                                     cfw_buffer_t *out)
{
    cfw_status_t st;
    uint16_t port = 0;
    char port_text[8];
    int plen;

    if (conn->req.host != NULL) {
        st = cfw_buffer_append(out, conn->req.host,
                               strlen(conn->req.host));
    } else {
        char addr_text[CFW_ADDR_STORAGE_CAPACITY + 2];
        size_t addr_len;
        int is_v6;

        st = cfw_addr_to_str(conn->req.remote, addr_text,
                             sizeof(addr_text));
        if (st != CFW_OK) {
            return st;
        }
        addr_len = strlen(addr_text);
        is_v6 = cfw_addr_is_ipv6(conn->req.remote) &&
                memchr(addr_text, ':', addr_len) != NULL;
        if (is_v6) {
            st = cfw_buffer_append(out, "[", 1);
            if (st == CFW_OK) {
                st = cfw_buffer_append(out, addr_text, addr_len);
            }
            if (st == CFW_OK) {
                st = cfw_buffer_append(out, "]", 1);
            }
        } else {
            st = cfw_buffer_append(out, addr_text, addr_len);
        }
        if (st != CFW_OK) {
            return st;
        }
    }
    if (st != CFW_OK) {
        return st;
    }

    st = cfw_addr_port(conn->req.remote, &port);
    if (st != CFW_OK) {
        return st;
    }
    plen = snprintf(port_text, sizeof(port_text), ":%u",
                    (unsigned)port);
    if (plen <= 0) {
        return CFW_ERROR_INTERNAL;
    }
    return cfw_buffer_append(out, port_text, (size_t)plen);
}

/* Serializes the request head into conn->out_head. Mirrors the
 * synchronous client's managed headers: Host, User-Agent,
 * Content-Length, Connection: close. */
static cfw_status_t cfw_ha_prepare_send(cfw_ha_conn_t *conn)
{
    cfw_buffer_t authority;
    cfw_http_header_t *headers_all = NULL;
    size_t total_headers = conn->req.header_count +
                           (conn->req.upgrade_protocol != NULL ? 5 : 4);
    cfw_strview_t host_value;
    cfw_strview_t ua_value;
    cfw_strview_t cl_value;
    cfw_strview_t upg_value = {0};
    cfw_strview_t framing_name;
    cfw_strview_t framing_value;
    cfw_strview_t conn_value;
    char ua_text[64];
    char cl_text[24];
    size_t need = 0;
    size_t off = 0;
    size_t i;
    cfw_status_t st;
    cfw_http_version_t version;

    memset(&authority, 0, sizeof(authority));
    st = cfw_ha_authority(conn, &authority);
    if (st != CFW_OK) {
        return st;
    }

    headers_all = (cfw_http_header_t *)malloc(
        total_headers * sizeof(*headers_all));
    if (headers_all == NULL) {
        cfw_buffer_free(&authority);
        return CFW_ERROR_NOMEM;
    }

    {
        int ua_len = snprintf(ua_text, sizeof(ua_text), "cfw/%s",
                              cfw_get_version_string());
        int cl_len = snprintf(cl_text, sizeof(cl_text), "%llu",
                              (unsigned long long)conn->req.body_size);
        if (ua_len <= 0 || cl_len <= 0) {
            st = CFW_ERROR_INTERNAL;
            goto fail;
        }
        ua_value.data = ua_text;
        ua_value.size = (size_t)ua_len;
        cl_value.data = cl_text;
        cl_value.size = (size_t)cl_len;
    }
    {
        cfw_strview_t hn, un, xn, upn;
        cfw_strview_from_cstr(&hn, "host");
        cfw_strview_from_cstr(&un, "user-agent");
        cfw_strview_from_cstr(&xn, "connection");
        cfw_strview_from_cstr(&upn, "upgrade");
        if (conn->req.upgrade_protocol != NULL) {
            upg_value.data = conn->req.upgrade_protocol;
            upg_value.size = strlen(conn->req.upgrade_protocol);
            cfw_strview_from_cstr(&conn_value, "Upgrade");
        } else {
            cfw_strview_from_cstr(&conn_value,
                                  conn->send_keep_alive ? "keep-alive"
                                                        : "close");
        }
        if (conn->req.body_source != NULL &&
            conn->req.body_mode == CFW_HTTP_ASYNC_BODY_CHUNKED) {
            cfw_strview_from_cstr(&framing_name, "transfer-encoding");
            cfw_strview_from_cstr(&framing_value, "chunked");
        } else {
            cfw_strview_from_cstr(&framing_name, "content-length");
            framing_value = cl_value;
        }
        host_value.data = (const char *)authority.data;
        host_value.size = authority.size;
        headers_all[0].name = hn;
        headers_all[0].value = host_value;
        headers_all[1].name = un;
        headers_all[1].value = ua_value;
        for (i = 0; i < conn->req.header_count; i++) {
            headers_all[2 + i] = conn->req.headers[i];
        }
        headers_all[2 + conn->req.header_count].name = framing_name;
        headers_all[2 + conn->req.header_count].value = framing_value;
        if (conn->req.upgrade_protocol != NULL) {
            headers_all[3 + conn->req.header_count].name = upn;
            headers_all[3 + conn->req.header_count].value = upg_value;
            headers_all[4 + conn->req.header_count].name = xn;
            headers_all[4 + conn->req.header_count].value = conn_value;
        } else {
            headers_all[3 + conn->req.header_count].name = xn;
            headers_all[3 + conn->req.header_count].value = conn_value;
        }
    }

    {
        cfw_strview_t target;
        const char *mname = cfw_http_method_name(conn->req.method);
        target.data = conn->req.target;
        target.size = strlen(conn->req.target);
        version.major = 1;
        version.minor = 1;
        /* "M target HTTP/1.1\r\n" + "\r\n" terminator + per-header
         * "name: value\r\n" (name + value + 4). */
        need = (mname != NULL ? strlen(mname) : 0) + 1 + target.size +
               1 + 8 + 2 + 2;
        for (i = 0; i < total_headers; i++) {
            if (headers_all[i].name.size >
                    SIZE_MAX - headers_all[i].value.size - 4 ||
                need > SIZE_MAX - headers_all[i].name.size -
                                      headers_all[i].value.size - 4) {
                st = CFW_ERROR_OVERFLOW;
                goto fail;
            }
            need += headers_all[i].name.size +
                    headers_all[i].value.size + 4;
        }
        st = cfw_buffer_reserve(&conn->out_head, need);
        if (st != CFW_OK) {
            goto fail;
        }
        st = cfw_http_request_head_format(
            conn->req.method, &target, &version, headers_all,
            total_headers, (char *)conn->out_head.data,
            conn->out_head.capacity, &off);
        if (st != CFW_OK) {
            goto fail;
        }
        conn->out_head.size = off;
    }

fail:
    free(headers_all);
    cfw_buffer_free(&authority);
    return st;
}

/* ------------------------------------------------------------------ */
/* Inbound staging                                                     */
/* ------------------------------------------------------------------ */

/* Ensures `want` bytes of spare capacity at the end of conn->in,
 * compacting consumed bytes first. */
static cfw_status_t cfw_ha_in_reserve(cfw_ha_conn_t *conn, size_t want)
{
    if (conn->in_pos == conn->in.size) {
        conn->in_pos = 0;
        conn->in.size = 0;
    } else if (conn->in_pos > 0 &&
               conn->in.size - conn->in_pos < want) {
        memmove(conn->in.data, conn->in.data + conn->in_pos,
                conn->in.size - conn->in_pos);
        conn->in.size -= conn->in_pos;
        conn->in_pos = 0;
    }
    if (conn->in.size + want > conn->in.capacity) {
        return cfw_buffer_reserve(&conn->in, conn->in.size + want);
    }
    return CFW_OK;
}

/* Reads up to io quantum into conn->in. Returns CFW_OK, sets *eof on
 * orderly peer close, CFW_ERROR_WOULDBLOCK, or an error. */
static cfw_status_t cfw_ha_conn_fill(cfw_http_async_client_t *client,
                                     cfw_ha_conn_t *conn, int *eof)
{
    size_t done = 0;
    cfw_status_t st;

    *eof = 0;
    if (conn->input_closed) {
        *eof = 1;
        return CFW_OK;
    }
    st = cfw_ha_in_reserve(conn, client->io_buffer_size);
    if (st != CFW_OK) {
        return st;
    }
    {
        size_t room = conn->in.capacity - conn->in.size;
        if (room == 0) {
            /* Buffer full of unconsumed bytes: parsers drain it
             * every service pass, so this indicates a logic bug. */
            return CFW_ERROR_INTERNAL;
        }
        if (room > client->io_buffer_size) {
            room = client->io_buffer_size;
        }
        st = cfw_ha_transport_read(conn, (char *)conn->in.data +
                                          conn->in.size,
                                   room, &done);
    }
    if (st == CFW_ERROR_WOULDBLOCK) {
        return st;
    }
    if (st != CFW_OK) {
        return st;
    }
    if (done == 0) {
        conn->input_closed = 1;
        *eof = 1;
        return CFW_OK;
    }
    conn->in.size += done;
    conn->response_seen = 1;
    return CFW_OK;
}

/* ------------------------------------------------------------------ */
/* Body delivery                                                       */
/* ------------------------------------------------------------------ */

static cfw_status_t cfw_ha_deliver(cfw_ha_conn_t *conn, const void *data,
                                   size_t size)
{
    cfw_status_t st;

    if (size == 0) {
        return CFW_OK;
    }
    if (conn->body_bytes > conn->max_body ||
        size > conn->max_body - conn->body_bytes) {
        return CFW_ERROR_OVERFLOW;
    }
    if (conn->req.body_sink != NULL) {
        st = conn->req.body_sink(conn->req.body_sink_user, data, size);
        if (st == CFW_ERROR_WOULDBLOCK) {
            /* Backpressure (ADR 0097): retain the refused chunk and
             * pause; the caller checks conn->sink_paused and stops
             * delivery until cfw_http_async_sink_resume retries it.
             * body_bytes counts pipeline-accepted bytes, so the held
             * chunk is accounted now. */
            st = cfw_buffer_append(&conn->sink_hold, data, size);
            if (st != CFW_OK) {
                return CFW_ERROR_NOMEM;
            }
            conn->sink_paused = 1;
            conn->body_bytes += size;
            return CFW_OK;
        }
        if (st != CFW_OK) {
            return st;
        }
    } else {
        st = cfw_buffer_append(&conn->body_acc, data, size);
        if (st != CFW_OK) {
            return CFW_ERROR_NOMEM;
        }
    }
    conn->body_bytes += size;
    return CFW_OK;
}

/* ------------------------------------------------------------------ */
/* Protocol state machine                                              */
/* ------------------------------------------------------------------ */

/* Moves the live transport out of the conn slot for an upgraded
 * connection (ADR 0102): unconsumed input bytes become
 * conn->upg_pending, fd and tls are detached so cfw_ha_conn_release
 * cannot close them, and conn->upg_valid marks the handoff for
 * cfw_ha_conn_finish. */
static void cfw_ha_conn_detach_upgrade(cfw_ha_conn_t *conn)
{
    size_t leftover = conn->in.size - conn->in_pos;

    if (conn->in_pos > 0 && leftover > 0) {
        memmove(conn->in.data, conn->in.data + conn->in_pos, leftover);
    }
    conn->in.size = leftover;
    conn->in_pos = 0;
    conn->upg_pending = conn->in;
    memset(&conn->in, 0, sizeof(conn->in));
    cfw_buffer_init(&conn->in);

    conn->upg_tls = conn->tls;
    conn->tls = NULL;
    conn->upg_fd = conn->fd;
    cfw_fd_init(&conn->fd);
    conn->upg_valid = 1;
}

/* Advances the response-head state. Returns CFW_OK when the head was
 * consumed (state moved to BODY or the request finished via
 * cfw_ha_conn_finish), CFW_ERROR_WOULDBLOCK when more socket data is
 * needed, or an error status. */
static cfw_status_t cfw_ha_head_step(cfw_http_async_client_t *client,
                                     cfw_ha_conn_t *conn)
{
    cfw_status_t st;

    if (!conn->reader_ready) {
        st = cfw_http_head_reader_init(&conn->reader,
                                       client->max_head_size);
        if (st != CFW_OK) {
            return st;
        }
        conn->reader_ready = 1;
    }
    for (;;) {
        while (!cfw_http_head_reader_is_complete(&conn->reader)) {
            cfw_span_t input;
            size_t consumed = 0;
            int eof = 0;

            if (conn->in_pos == conn->in.size) {
                st = cfw_ha_conn_fill(client, conn, &eof);
                if (st == CFW_ERROR_WOULDBLOCK) {
                    return CFW_ERROR_WOULDBLOCK;
                }
                if (st != CFW_OK) {
                    return st;
                }
                if (eof) {
                    return CFW_ERROR_IO;
                }
                continue;
            }
            input.data = conn->in.data + conn->in_pos;
            input.size = conn->in.size - conn->in_pos;
            st = cfw_http_head_reader_feed(&conn->reader, &input,
                                           &consumed);
            if (st != CFW_OK) {
                /* Oversized head input maps to OVERFLOW like the
                 * synchronous client. */
                return st == CFW_ERROR_INVALID_ARGUMENT
                           ? CFW_ERROR_OVERFLOW
                           : st;
            }
            conn->in_pos += consumed;
        }

        {
            cfw_strview_t head_view;
            st = cfw_http_head_reader_head(&conn->reader, &head_view);
            if (st != CFW_OK) {
                return st;
            }
            st = cfw_http_response_head_parse(&head_view,
                                              &conn->resp_head);
            if (st != CFW_OK) {
                return CFW_ERROR_INVALID_ARGUMENT;
            }
        }

        if (conn->resp_head.status_code >= 100 &&
            conn->resp_head.status_code <= 199 &&
            conn->resp_head.status_code != 101) {
            /* Interim 1xx (e.g. 100 Continue): discard and read the
             * next head. Bytes past the interim head stay buffered in
             * conn->in for the next iteration. */
            cfw_http_head_reader_reset(&conn->reader);
            continue;
        }

        if (conn->resp_head.status_code == 101 &&
            conn->req.upgrade_protocol != NULL) {
            /* Upgraded connection (ADR 0102): detach the transport;
             * body_step finishes the request immediately via the
             * upg_valid short-circuit. head_sink is skipped — done
             * receives the full response head. */
            cfw_ha_conn_detach_upgrade(conn);
            /* input_closed keeps cfw_ha_response_poolable from
             * parking the slot; finish releases it instead. */
            conn->input_closed = 1;
            conn->state = CFW_HA_READING_BODY;
            return CFW_OK;
        }

        st = cfw_http_response_framing(&conn->resp_head,
                                       conn->req.method,
                                       &conn->framing);
        if (st != CFW_OK) {
            return CFW_ERROR_INVALID_ARGUMENT;
        }
        conn->body_remaining =
            conn->framing.framing == CFW_HTTP_BODY_CONTENT_LENGTH
                ? conn->framing.content_length
                : 0;
        if (conn->req.head_sink != NULL) {
            st = conn->req.head_sink(conn->req.head_sink_user,
                                     &conn->resp_head, &conn->framing);
            if (st != CFW_OK) {
                return st;
            }
        }
        conn->state = CFW_HA_READING_BODY;
        return CFW_OK;
    }
}

/* Advances body delivery. Returns CFW_OK with *finished set when the
 * complete body was consumed, CFW_ERROR_WOULDBLOCK when more socket
 * data is needed, or an error status. */
static cfw_status_t cfw_ha_body_step(cfw_http_async_client_t *client,
                                     cfw_ha_conn_t *conn, int *finished)
{
    cfw_status_t st;

    *finished = 0;
    if (conn->upg_valid) {
        /* Detached upgrade transport (ADR 0102): no body to read;
         * finish hands result.upgrade to the caller. */
        *finished = 1;
        return CFW_OK;
    }
    if (conn->sink_paused) {
        /* Held chunk not yet accepted; only sink_resume clears this. */
        return CFW_ERROR_WOULDBLOCK;
    }
    switch (conn->framing.framing) {
    case CFW_HTTP_BODY_NONE:
        *finished = 1;
        return CFW_OK;

    case CFW_HTTP_BODY_CONTENT_LENGTH:
        while (conn->body_remaining > 0) {
            size_t avail;
            size_t take;
            int eof = 0;

            if (conn->in_pos == conn->in.size) {
                st = cfw_ha_conn_fill(client, conn, &eof);
                if (st == CFW_ERROR_WOULDBLOCK) {
                    return CFW_ERROR_WOULDBLOCK;
                }
                if (st != CFW_OK) {
                    return st;
                }
                if (eof) {
                    return CFW_ERROR_IO;
                }
                continue;
            }
            avail = conn->in.size - conn->in_pos;
            take = avail < conn->body_remaining ? avail
                                                : (size_t)conn->body_remaining;
            st = cfw_ha_deliver(conn, (const char *)conn->in.data +
                                         conn->in_pos,
                                take);
            if (st != CFW_OK) {
                return st;
            }
            /* Bytes are consumed into the sink pipeline (sink or
             * hold buffer) before the pause check so resume never
             * re-delivers them. */
            conn->in_pos += take;
            conn->body_remaining -= (uint64_t)take;
            if (conn->sink_paused) {
                return CFW_ERROR_WOULDBLOCK;
            }
        }
        *finished = 1;
        return CFW_OK;

    case CFW_HTTP_BODY_CHUNKED:
        if (!conn->decoder_ready) {
            cfw_http_chunked_decoder_init(&conn->decoder);
            conn->decoder_ready = 1;
        }
        for (;;) {
            cfw_span_t input;
            cfw_span_t output;
            size_t consumed = 0;
            int fin = 0;
            int eof = 0;

            if (conn->in_pos == conn->in.size) {
                st = cfw_ha_conn_fill(client, conn, &eof);
                if (st == CFW_ERROR_WOULDBLOCK) {
                    return CFW_ERROR_WOULDBLOCK;
                }
                if (st != CFW_OK) {
                    return st;
                }
                if (eof) {
                    return CFW_ERROR_IO;
                }
                continue;
            }
            input.data = conn->in.data + conn->in_pos;
            input.size = conn->in.size - conn->in_pos;
            output.data = NULL;
            output.size = 0;
            st = cfw_http_chunked_decode(&conn->decoder, &input,
                                         &output, &consumed, &fin);
            if (st != CFW_OK) {
                return CFW_ERROR_INVALID_ARGUMENT;
            }
            if (consumed > input.size) {
                return CFW_ERROR_INTERNAL;
            }
            conn->in_pos += consumed;
            if (output.size != 0) {
                st = cfw_ha_deliver(conn, output.data, output.size);
                if (st != CFW_OK) {
                    return st;
                }
                if (conn->sink_paused) {
                    return CFW_ERROR_WOULDBLOCK;
                }
            }
            if (fin) {
                *finished = 1;
                return CFW_OK;
            }
            if (consumed == 0 && output.size == 0) {
                /* Decoder refused input it could not use; with a
                 * bounded line buffer this indicates malformed
                 * framing rather than a need for more bytes. */
                return CFW_ERROR_INTERNAL;
            }
        }

    case CFW_HTTP_BODY_UNTIL_CLOSE:
        for (;;) {
            int eof = 0;

            if (conn->in_pos < conn->in.size) {
                size_t avail = conn->in.size - conn->in_pos;
                st = cfw_ha_deliver(conn, (const char *)conn->in.data +
                                             conn->in_pos,
                                    avail);
                if (st != CFW_OK) {
                    return st;
                }
                conn->in_pos = conn->in.size;
                if (conn->sink_paused) {
                    return CFW_ERROR_WOULDBLOCK;
                }
                continue;
            }
            st = cfw_ha_conn_fill(client, conn, &eof);
            if (st == CFW_ERROR_WOULDBLOCK) {
                return CFW_ERROR_WOULDBLOCK;
            }
            if (st != CFW_OK) {
                return st;
            }
            if (eof) {
                *finished = 1;
                return CFW_OK;
            }
        }
    }
    return CFW_ERROR_INTERNAL;
}

/* Writes the encoded request-body batch without blocking. Returns
 * CFW_OK with the batch fully consumed (the buffer is reset for the
 * next fetch), CFW_ERROR_WOULDBLOCK, or a transport error. */
static cfw_status_t cfw_ha_write_body_pending(cfw_ha_conn_t *conn)
{
    cfw_status_t st;
    size_t done = 0;

    while (conn->body_pending_pos < conn->body_pending.size) {
        st = cfw_ha_transport_write(
            conn,
            (const char *)conn->body_pending.data + conn->body_pending_pos,
            conn->body_pending.size - conn->body_pending_pos, &done);
        if (st == CFW_ERROR_WOULDBLOCK) {
            return CFW_ERROR_WOULDBLOCK;
        }
        if (st != CFW_OK) {
            return st;
        }
        if (done == 0) {
            return CFW_ERROR_IO;
        }
        conn->body_pending_pos += done;
    }
    conn->body_pending.size = 0;
    conn->body_pending_pos = 0;
    return CFW_OK;
}

/* Fetches one source batch and encodes it into body_pending. Returns
 * CFW_OK when a batch was staged or the source signalled done,
 * CFW_ERROR_WOULDBLOCK when the source paused, or an error. */
static cfw_status_t cfw_ha_fetch_body_source(
    cfw_http_async_client_t *client, cfw_ha_conn_t *conn)
{
    cfw_status_t st;
    size_t produced = 0;
    size_t capacity;
    int done = 0;

    if (conn->body_source_done) {
        return CFW_OK;
    }
    cfw_buffer_clear(&conn->body_src);
    st = cfw_buffer_reserve(&conn->body_src, client->io_buffer_size);
    if (st != CFW_OK) {
        return st;
    }
    capacity = conn->body_src.capacity;
    if (capacity == 0 || conn->body_src.data == NULL) {
        return CFW_ERROR_INTERNAL;
    }
    st = conn->req.body_source(conn->req.body_source_user,
                               conn->body_src.data, capacity,
                               &produced, &done);
    if (st == CFW_ERROR_WOULDBLOCK) {
        conn->body_source_paused = 1;
        return CFW_ERROR_WOULDBLOCK;
    }
    if (st != CFW_OK) {
        return st;
    }
    if (produced > capacity || (produced == 0 && !done)) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    if (conn->req.body_mode == CFW_HTTP_ASYNC_BODY_CONTENT_LENGTH) {
        if (conn->body_produced > conn->req.body_size ||
            produced > conn->req.body_size - conn->body_produced) {
            return CFW_ERROR_INVALID_ARGUMENT;
        }
        conn->body_produced += (uint64_t)produced;
    }

    cfw_buffer_clear(&conn->body_pending);
    conn->body_pending_pos = 0;
    if (produced != 0) {
        if (conn->req.body_mode == CFW_HTTP_ASYNC_BODY_CHUNKED) {
            char hdr[24];
            int n = snprintf(hdr, sizeof(hdr), "%zx\r\n", produced);
            if (n <= 0 || (size_t)n >= sizeof(hdr)) {
                return CFW_ERROR_INTERNAL;
            }
            st = cfw_buffer_reserve(&conn->body_pending,
                                    produced + 32u);
            if (st != CFW_OK) {
                return st;
            }
            if (cfw_buffer_append(&conn->body_pending, hdr,
                                  (size_t)n) != CFW_OK ||
                cfw_buffer_append(&conn->body_pending, conn->body_src.data,
                                  produced) != CFW_OK ||
                cfw_buffer_append(&conn->body_pending, "\r\n", 2u) !=
                    CFW_OK) {
                return CFW_ERROR_NOMEM;
            }
        } else {
            st = cfw_buffer_reserve(&conn->body_pending, produced);
            if (st != CFW_OK) {
                return st;
            }
            if (cfw_buffer_append(&conn->body_pending, conn->body_src.data,
                                  produced) != CFW_OK) {
                return CFW_ERROR_NOMEM;
            }
        }
    }
    if (done) {
        if (conn->req.body_mode == CFW_HTTP_ASYNC_BODY_CONTENT_LENGTH &&
            conn->body_produced != conn->req.body_size) {
            return CFW_ERROR_INVALID_ARGUMENT;
        }
        if (conn->req.body_mode == CFW_HTTP_ASYNC_BODY_CHUNKED) {
            static const char last[] = "0\r\n\r\n";
            if (cfw_buffer_append(&conn->body_pending, last,
                                  sizeof(last) - 1u) != CFW_OK) {
                return CFW_ERROR_NOMEM;
            }
        }
        conn->body_source_done = 1;
    }
    return CFW_OK;
}

/* Drives the request write: serialized head first, then either the
 * caller's buffered body or batches pulled from body_source. Returns
 * CFW_OK when everything was accepted, or CFW_ERROR_WOULDBLOCK / an
 * error. */
static cfw_status_t cfw_ha_send_step(cfw_http_async_client_t *client,
                                     cfw_ha_conn_t *conn)
{
    cfw_status_t st;
    size_t done = 0;

    while (conn->out_pos < conn->out_head.size) {
        st = cfw_ha_transport_write(
            conn, (const char *)conn->out_head.data + conn->out_pos,
            conn->out_head.size - conn->out_pos, &done);
        if (st == CFW_ERROR_WOULDBLOCK) {
            return CFW_ERROR_WOULDBLOCK;
        }
        if (st != CFW_OK) {
            return st;
        }
        if (done == 0) {
            return CFW_ERROR_IO;
        }
        conn->out_pos += done;
    }

    if (conn->req.body_source == NULL) {
        while (conn->body_sent < conn->req.body_size) {
            const char *p = (const char *)conn->req.body + conn->body_sent;
            size_t left = conn->req.body_size - conn->body_sent;

            st = cfw_ha_transport_write(conn, p, left, &done);
            if (st == CFW_ERROR_WOULDBLOCK) {
                return CFW_ERROR_WOULDBLOCK;
            }
            if (st != CFW_OK) {
                return st;
            }
            if (done == 0) {
                return CFW_ERROR_IO;
            }
            conn->body_sent += done;
        }
        return CFW_OK;
    }

    if (conn->req.body_mode == CFW_HTTP_ASYNC_BODY_CONTENT_LENGTH &&
        conn->req.body_size == 0) {
        return CFW_OK;
    }
    if (conn->body_source_paused) {
        return CFW_ERROR_WOULDBLOCK;
    }
    for (;;) {
        if (conn->body_pending_pos < conn->body_pending.size) {
            st = cfw_ha_write_body_pending(conn);
            if (st != CFW_OK) {
                return st;
            }
            continue;
        }
        if (conn->body_source_done) {
            return CFW_OK;
        }
        st = cfw_ha_fetch_body_source(client, conn);
        if (st != CFW_OK) {
            return st;
        }
    }
}

/* Services one connection until it blocks, finishes, or the guard
 * trips. Always safe to call; interest is refreshed on exit. */
static void cfw_ha_conn_service(cfw_http_async_client_t *client,
                                cfw_ha_conn_t *conn)
{
    unsigned guard;

    if (!conn->used || conn->state == CFW_HA_IDLE) {
        return;
    }
    for (guard = 0; guard < CFW_HA_SERVICE_GUARD; guard++) {
        cfw_status_t st = CFW_OK;
        int finished = 0;

        if (cfw_ha_deadline_is_expired(&conn->deadline) ||
            ((conn->state == CFW_HA_CONNECTING ||
              conn->state == CFW_HA_TLS_HANDSHAKE) &&
             cfw_ha_deadline_is_expired(&conn->connect_deadline))) {
            cfw_ha_conn_finish(client, conn, CFW_ERROR_TIMEOUT);
            return;
        }
        switch (conn->state) {
        case CFW_HA_CONNECTING: {
            int so_error = 0;
            st = cfw_net_so_error(&conn->fd, &so_error);
            if (st != CFW_OK) {
                cfw_ha_conn_finish(client, conn, st);
                return;
            }
            if (so_error != 0) {
                cfw_ha_conn_finish(client, conn, CFW_ERROR_IO);
                return;
            }
            /* kqueue reports POLL_OUT before a nonblocking connect()
             * resolves (SO_ERROR still 0); getpeername fails ENOTCONN
             * until established — the portable completion check. */
            {
                cfw_addr_t peer;
                if (cfw_net_peer_addr(&conn->fd, &peer) != CFW_OK) {
                    st = CFW_ERROR_WOULDBLOCK;
                    break; /* still connecting: wait for next POLL_OUT */
                }
            }
            if (conn->req.tls_ctx != NULL) {
                conn->state = CFW_HA_TLS_HANDSHAKE;
                st = cfw_tls_conn_create(conn->req.tls_ctx,
                                         cfw_fd_get(&conn->fd),
                                         &conn->tls);
                if (st != CFW_OK) {
                    cfw_ha_conn_finish(client, conn, st);
                    return;
                }
                if (conn->req.host != NULL) {
                    (void)cfw_tls_conn_set_server_name(
                        conn->tls, conn->req.host);
                }
                st = cfw_tls_handshake(conn->tls);
                if (st == CFW_ERROR_WOULDBLOCK) {
                    break;
                }
                if (st != CFW_OK) {
                    cfw_ha_conn_finish(client, conn, st);
                    return;
                }
                st = cfw_ha_prepare_send(conn);
                if (st != CFW_OK) {
                    cfw_ha_conn_finish(client, conn, st);
                    return;
                }
                conn->state = CFW_HA_SENDING;
                break;
            }
            st = cfw_ha_prepare_send(conn);
            if (st != CFW_OK) {
                cfw_ha_conn_finish(client, conn, st);
                return;
            }
            conn->state = CFW_HA_SENDING;
            break;
        }
        case CFW_HA_TLS_HANDSHAKE:
            st = cfw_tls_handshake(conn->tls);
            if (st == CFW_ERROR_WOULDBLOCK) {
                break;
            }
            if (st != CFW_OK) {
                cfw_ha_conn_finish(client, conn, st);
                return;
            }
            st = cfw_ha_prepare_send(conn);
            if (st != CFW_OK) {
                cfw_ha_conn_finish(client, conn, st);
                return;
            }
            conn->state = CFW_HA_SENDING;
            break;
        case CFW_HA_SENDING:
            st = cfw_ha_send_step(client, conn);
            if (st == CFW_ERROR_WOULDBLOCK) {
                break;
            }
            if (st != CFW_OK) {
                cfw_ha_conn_fail(client, conn, st);
                return;
            }
            conn->state = CFW_HA_READING_HEAD;
            break;
        case CFW_HA_READING_HEAD:
            st = cfw_ha_head_step(client, conn);
            if (st == CFW_ERROR_WOULDBLOCK) {
                break;
            }
            if (st != CFW_OK) {
                cfw_ha_conn_fail(client, conn, st);
                return;
            }
            break;
        case CFW_HA_READING_BODY:
            st = cfw_ha_body_step(client, conn, &finished);
            if (st == CFW_ERROR_WOULDBLOCK) {
                break;
            }
            if (st != CFW_OK) {
                cfw_ha_conn_fail(client, conn, st);
                return;
            }
            if (finished) {
                cfw_ha_conn_finish(client, conn, CFW_OK);
                return;
            }
            break;
        case CFW_HA_IDLE:
            /* Parked pool entries are never serviced: they are
             * unregistered and only touched by refill/destroy. */
            break;
        }
        /* Every case above either finishes the request, returns an
         * error, advances the state machine, or breaks with
         * CFW_ERROR_WOULDBLOCK — the only way to keep looping. */
        if (st == CFW_ERROR_WOULDBLOCK) {
            break;
        }
    }
    cfw_ha_conn_update_interest(client, conn);
}

/* ------------------------------------------------------------------ */
/* Activation                                                          */
/* ------------------------------------------------------------------ */

/* Computes the per-request deadline: the request's own timeout when
 * nonzero, else the client default. */
static cfw_status_t cfw_ha_deadline_for(
    cfw_http_async_client_t *client, const cfw_http_async_request_t *req,
    cfw_timepoint_t *deadline)
{
    cfw_duration_t timeout = req->timeout;
    cfw_duration_t zero = cfw_duration_zero();
    int cmp = 0;

    if (cfw_duration_compare(&timeout, &zero, &cmp) != CFW_OK ||
        cmp < 0) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    if (cmp == 0) {
        timeout = client->request_timeout;
    }
    return cfw_deadline_from_now(deadline, timeout);
}

/* Creates the socket and starts the nonblocking connect, registering
 * POLL_OUT — or IN|OUT when connect completes synchronously. Returns
 * 1 only for the synchronous-connect case (caller may drive one
 * service pass immediately); 0 for WOULDBLOCK and for failures, where
 * the slot was already released via done. */
static int cfw_ha_conn_connect(cfw_http_async_client_t *client,
                               cfw_ha_conn_t *conn)
{
    cfw_status_t st;
    int domain;

    domain = cfw_addr_is_ipv6(conn->req.remote) ? AF_INET6 : AF_INET;
    st = cfw_net_socket(domain, SOCK_STREAM, 0, &conn->fd);
    if (st != CFW_OK) {
        cfw_ha_conn_finish(client, conn, st);
        return 0;
    }
    st = cfw_net_connect(&conn->fd, conn->req.remote);
    if (st == CFW_ERROR_WOULDBLOCK) {
        conn->handle = cfw_fd_get(&conn->fd);
        st = cfw_pollset_add(client->pollset, conn->handle,
                             CFW_POLL_OUT, conn);
        if (st != CFW_OK) {
            cfw_ha_conn_finish(client, conn, st);
            return 0;
        }
        conn->registered = 1;
        conn->interest = CFW_POLL_OUT;
        return 0;
    }
    if (st != CFW_OK) {
        cfw_ha_conn_finish(client, conn, st);
        return 0;
    }

    /* Connected synchronously: register IN|OUT; the caller drives the
     * state machine so handshake/write progress happens without
     * waiting for an extra event. */
    conn->handle = cfw_fd_get(&conn->fd);
    st = cfw_pollset_add(client->pollset, conn->handle,
                         CFW_POLL_IN | CFW_POLL_OUT, conn);
    if (st != CFW_OK) {
        cfw_ha_conn_finish(client, conn, st);
        return 0;
    }
    conn->registered = 1;
    conn->interest = CFW_POLL_IN | CFW_POLL_OUT;
    return 1;
}

/* Moves a pending request onto a free connection slot and starts the
 * connect. The slot is released immediately (with done invoked) on
 * synchronous failure. */
static void cfw_ha_activate(cfw_http_async_client_t *client,
                            cfw_ha_conn_t *conn,
                            const cfw_ha_pending_t *pending)
{
    memset(conn, 0, sizeof(*conn));
    cfw_fd_init(&conn->fd);
    conn->used = 1;
    conn->state = CFW_HA_CONNECTING;
    conn->req = pending->req;
    conn->deadline = pending->deadline;
    conn->max_body = client->max_body_size;
    conn->send_keep_alive = client->keep_alive;
    (void)cfw_deadline_from_now(&conn->connect_deadline,
                                client->connect_timeout);

    if (cfw_ha_conn_connect(client, conn) != 0) {
        cfw_ha_conn_service(client, conn);
    }
}

/* True when the idle conn's pool key matches the request: identical
 * remote address bytes, equal host strings (NULL matches NULL), and
 * the same tls_ctx pointer. */
static int cfw_ha_addr_equal(const cfw_addr_t *a, const cfw_addr_t *b)
{
    return a->length == b->length &&
           memcmp(a->storage.opaque, b->storage.opaque, a->length) == 0;
}

static cfw_ha_conn_t *cfw_ha_idle_find(cfw_http_async_client_t *client,
                                       const cfw_http_async_request_t *req)
{
    cfw_ha_conn_t *cur;

    for (cur = client->idle_head; cur != NULL; cur = cur->idle_next) {
        const char *h1 = cur->idle_host;
        const char *h2 = req->host;
        int host_eq;
        if (!cfw_ha_addr_equal(&cur->idle_remote, req->remote) ||
            cur->idle_tls != req->tls_ctx) {
            continue;
        }
        if (h1 == NULL || h2 == NULL) {
            host_eq = (h1 == h2);
        } else {
            host_eq = strcmp(h1, h2) == 0;
        }
        if (host_eq) {
            return cur;
        }
    }
    return NULL;
}

/* Assigns a request to a pooled idle conn: drops it from the idle
 * list, snapshots fresh per-request state, rebuilds the request head,
 * re-registers the still-open socket, and drives one service pass. */
static void cfw_ha_activate_pooled(cfw_http_async_client_t *client,
                                   cfw_ha_conn_t *conn,
                                   const cfw_ha_pending_t *pending)
{
    cfw_status_t st;

    conn->req = pending->req;
    conn->deadline = pending->deadline;
    conn->max_body = client->max_body_size;
    conn->send_keep_alive = client->keep_alive;
    conn->reused = 1;
    conn->retried = 0;
    free(conn->idle_host);
    conn->idle_host = NULL;
    memset(&conn->idle_remote, 0, sizeof(conn->idle_remote));
    conn->idle_tls = NULL;

    st = cfw_ha_prepare_send(conn);
    if (st != CFW_OK) {
        cfw_ha_conn_finish(client, conn, st);
        return;
    }
    conn->state = CFW_HA_SENDING;

    conn->handle = cfw_fd_get(&conn->fd);
    st = cfw_pollset_add(client->pollset, conn->handle,
                         CFW_POLL_IN | CFW_POLL_OUT, conn);
    if (st != CFW_OK) {
        cfw_ha_conn_finish(client, conn, st);
        return;
    }
    conn->registered = 1;
    conn->interest = CFW_POLL_IN | CFW_POLL_OUT;
    cfw_ha_conn_service(client, conn);
}

/* Drops the (possibly dead) transport of a reused conn and starts a
 * fresh connect for the same request — the single stale-connection
 * retry. Per-request I/O state is reset first; the deadline and
 * request snapshot are preserved. */
static void cfw_ha_conn_reconnect(cfw_http_async_client_t *client,
                                  cfw_ha_conn_t *conn)
{
    if (conn->registered) {
        (void)cfw_pollset_remove(client->pollset, conn->handle);
        conn->registered = 0;
    }
    conn->interest = 0;
    if (conn->tls != NULL) {
        /* Best-effort close_notify while the fd is still open. */
        (void)cfw_tls_shutdown(conn->tls);
        cfw_tls_conn_destroy(conn->tls);
        conn->tls = NULL;
    }
    cfw_fd_close(&conn->fd);
    cfw_fd_init(&conn->fd);
    cfw_ha_conn_reset_io(conn);
    conn->retried = 1;
    conn->state = CFW_HA_CONNECTING;
    (void)cfw_deadline_from_now(&conn->connect_deadline,
                                client->connect_timeout);
    (void)cfw_ha_conn_connect(client, conn);
}

/* Failure path for SENDING/READING_* states: a pooled conn that died
 * before delivering any response byte gets exactly one transparent
 * reconnect+resend; everything else completes with the error. */
static void cfw_ha_conn_fail(cfw_http_async_client_t *client,
                             cfw_ha_conn_t *conn, cfw_status_t status)
{
    if (conn->reused && !conn->retried && !conn->response_seen &&
        conn->req.body_source == NULL && conn->used) {
        cfw_ha_conn_reconnect(client, conn);
        return;
    }
    cfw_ha_conn_finish(client, conn, status);
}

/* ------------------------------------------------------------------ */
/* Queue operations                                                    */
/* ------------------------------------------------------------------ */

/* Returns a free conn slot. When every slot is occupied, the oldest
 * idle pool entry is evicted first — pooled capacity always yields
 * to active work (ADR 0095). */
static cfw_ha_conn_t *cfw_ha_free_slot(cfw_http_async_client_t *client)
{
    size_t i;
    for (i = 0; i < client->max_connections; i++) {
        if (!client->conns[i].used) {
            return &client->conns[i];
        }
    }
    if (client->idle_head != NULL) {
        cfw_ha_conn_t *victim = client->idle_head;
        cfw_ha_idle_unlink(client, victim);
        cfw_ha_conn_release(client, victim);
        return victim;
    }
    return NULL;
}

static void cfw_ha_pending_push(cfw_http_async_client_t *client,
                                const cfw_ha_pending_t *entry)
{
    size_t idx = (client->pending_head + client->pending_count) %
                 client->max_pending;
    client->pending[idx] = *entry;
    client->pending_count++;
}

/* Re-inserts at the head, preserving FIFO order — used when a popped
 * request finds no connection slot. */
static void cfw_ha_pending_push_front(cfw_http_async_client_t *client,
                                      const cfw_ha_pending_t *entry)
{
    client->pending_head =
        (client->pending_head + client->max_pending - 1) %
        client->max_pending;
    client->pending[client->pending_head] = *entry;
    client->pending_count++;
}

static cfw_ha_pending_t cfw_ha_pending_pop(cfw_http_async_client_t *client)
{
    cfw_ha_pending_t entry = client->pending[client->pending_head];
    client->pending_head =
        (client->pending_head + 1) % client->max_pending;
    client->pending_count--;
    if (client->pending_count == 0) {
        client->pending_head = 0;
    }
    return entry;
}

/* Fails queued requests whose deadline already passed, preserving
 * FIFO order of the survivors. */
static void cfw_ha_expire_pending(cfw_http_async_client_t *client)
{
    size_t i;
    size_t w = 0;

    if (client->pending_count == 0) {
        return;
    }
    /* Compact through a temporary array: the ring's head offset makes
     * in-place writes able to clobber entries not yet examined. */
    {
        cfw_ha_pending_t *survivors =
            (cfw_ha_pending_t *)malloc(client->pending_count *
                                       sizeof(*survivors));
        if (survivors == NULL) {
            return;
        }
        for (i = 0; i < client->pending_count; i++) {
            size_t idx =
                (client->pending_head + i) % client->max_pending;
            cfw_ha_pending_t entry = client->pending[idx];
            int expired = 0;

            if (cfw_deadline_expired(&entry.deadline, &expired) ==
                    CFW_OK &&
                expired != 0) {
                cfw_http_async_result_t result;
                memset(&result, 0, sizeof(result));
                result.status = CFW_ERROR_TIMEOUT;
                if (entry.req.done != NULL) {
                    entry.req.done(entry.req.user, &result);
                }
                continue;
            }
            survivors[w++] = entry;
        }
        memcpy(client->pending, survivors,
               w * sizeof(*survivors));
        free(survivors);
    }
    client->pending_head = 0;
    client->pending_count = w;
}

/* Closes idle pool entries past their deadline. The list is FIFO and
 * deadlines are non-decreasing along it, so only the head can be
 * expired. */
static void cfw_ha_expire_idle(cfw_http_async_client_t *client)
{
    while (client->idle_head != NULL &&
           cfw_ha_deadline_is_expired(&client->idle_head->idle_deadline)) {
        cfw_ha_conn_t *victim = client->idle_head;
        cfw_ha_idle_unlink(client, victim);
        cfw_ha_conn_release(client, victim);
    }
}

/* Pulls queued requests onto pooled or fresh connection slots. */
static void cfw_ha_refill(cfw_http_async_client_t *client)
{
    while (client->pending_count != 0) {
        cfw_ha_pending_t entry = cfw_ha_pending_pop(client);
        cfw_ha_conn_t *idle = cfw_ha_idle_find(client, &entry.req);
        cfw_ha_conn_t *slot;

        if (idle != NULL) {
            cfw_ha_idle_unlink(client, idle);
            cfw_ha_activate_pooled(client, idle, &entry);
            continue;
        }
        slot = cfw_ha_free_slot(client);
        if (slot == NULL) {
            /* No slot even after idle eviction: restore FIFO order
             * and stop — the next completion will retry. */
            cfw_ha_pending_push_front(client, &entry);
            return;
        }
        cfw_ha_activate(client, slot, &entry);
    }
}

/* ------------------------------------------------------------------ */
/* Public API                                                          */
/* ------------------------------------------------------------------ */

cfw_status_t cfw_http_async_client_create(
    cfw_http_async_client_t **client, const cfw_http_async_options_t *options)
{
    cfw_http_async_client_t *created;
    cfw_http_async_options_t opts;
    cfw_status_t st;
    size_t i;

    if (client == NULL) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    *client = NULL;
    if (options != NULL) {
        opts = *options;
    } else {
        memset(&opts, 0, sizeof(opts));
    }
    if (opts.max_connections == 0) {
        opts.max_connections = CFW_HA_DEFAULT_MAX_CONNECTIONS;
    }
    if (opts.max_pending == 0) {
        opts.max_pending = CFW_HA_DEFAULT_MAX_PENDING;
    }
    if (opts.io_buffer_size == 0) {
        opts.io_buffer_size = CFW_HA_DEFAULT_IO_BUFFER;
    }
    if (opts.max_head_size == 0) {
        opts.max_head_size = CFW_HA_DEFAULT_MAX_HEAD;
    }
    if (opts.max_body_size == 0) {
        opts.max_body_size = CFW_HA_DEFAULT_MAX_BODY;
    }
    if (opts.connect_timeout.nanoseconds == 0) {
        if (cfw_duration_from_millis(CFW_HA_DEFAULT_CONNECT_TIMEOUT_MS,
                                     &opts.connect_timeout) != CFW_OK) {
            return CFW_ERROR_INTERNAL;
        }
    }
    if (opts.request_timeout.nanoseconds == 0) {
        if (cfw_duration_from_millis(CFW_HA_DEFAULT_REQUEST_TIMEOUT_MS,
                                     &opts.request_timeout) != CFW_OK) {
            return CFW_ERROR_INTERNAL;
        }
    }
    if (opts.max_idle_connections == 0) {
        opts.max_idle_connections = opts.max_connections;
    }
    if (opts.idle_timeout.nanoseconds == 0) {
        if (cfw_duration_from_millis(CFW_HA_DEFAULT_IDLE_TIMEOUT_MS,
                                     &opts.idle_timeout) != CFW_OK) {
            return CFW_ERROR_INTERNAL;
        }
    }

    created = (cfw_http_async_client_t *)calloc(1, sizeof(*created));
    if (created == NULL) {
        return CFW_ERROR_NOMEM;
    }
    st = cfw_pollset_create(&created->pollset);
    if (st != CFW_OK) {
        free(created);
        return st;
    }
    created->max_connections = opts.max_connections;
    created->max_pending = opts.max_pending;
    created->io_buffer_size = opts.io_buffer_size;
    created->max_head_size = opts.max_head_size;
    created->max_body_size = opts.max_body_size;
    created->connect_timeout = opts.connect_timeout;
    created->request_timeout = opts.request_timeout;
    created->keep_alive = opts.keep_alive;
    created->max_idle_connections = opts.max_idle_connections;
    created->idle_timeout = opts.idle_timeout;
    atomic_init(&created->stopping, 0);

    created->conns = (cfw_ha_conn_t *)calloc(opts.max_connections,
                                           sizeof(*created->conns));
    created->pending = (cfw_ha_pending_t *)calloc(
        opts.max_pending, sizeof(*created->pending));
    created->events = (cfw_poll_event_t *)calloc(
        opts.max_connections, sizeof(*created->events));
    if (created->conns == NULL || created->pending == NULL ||
        created->events == NULL) {
        cfw_http_async_client_destroy(created);
        return CFW_ERROR_NOMEM;
    }
    for (i = 0; i < opts.max_connections; i++) {
        cfw_fd_init(&created->conns[i].fd);
    }
    *client = created;
    return CFW_OK;
}

void cfw_http_async_client_destroy(cfw_http_async_client_t *client)
{
    size_t i;

    if (client == NULL) {
        return;
    }
    if (client->conns != NULL) {
        for (i = 0; i < client->max_connections; i++) {
            if (client->conns[i].used) {
                cfw_ha_conn_release(client, &client->conns[i]);
            }
        }
        free(client->conns);
    }
    free(client->pending);
    free(client->events);
    if (client->pollset != NULL) {
        cfw_pollset_destroy(client->pollset);
    }
    free(client);
}

cfw_status_t cfw_http_async_perform(
    cfw_http_async_client_t *client, const cfw_http_async_request_t *request)
{
    cfw_ha_pending_t entry;
    size_t i;

    if (client == NULL || request == NULL) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    if (atomic_load_explicit(&client->stopping,
                             memory_order_acquire) != 0) {
        return CFW_ERROR_UNAVAILABLE;
    }
    if (request->remote == NULL || request->done == NULL ||
        request->target == NULL || request->target[0] == '\0' ||
        cfw_http_method_name(request->method) == NULL) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    if (request->body_mode < CFW_HTTP_ASYNC_BODY_BUFFERED ||
        request->body_mode > CFW_HTTP_ASYNC_BODY_CHUNKED) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    if (request->body_mode == CFW_HTTP_ASYNC_BODY_BUFFERED) {
        if (request->body_source != NULL ||
            (request->body_size != 0 && request->body == NULL)) {
            return CFW_ERROR_INVALID_ARGUMENT;
        }
    } else {
        if (request->body_source == NULL || request->body != NULL ||
            (request->body_mode == CFW_HTTP_ASYNC_BODY_CHUNKED &&
             request->body_size != 0)) {
            return CFW_ERROR_INVALID_ARGUMENT;
        }
    }
    {
        cfw_duration_t zero = cfw_duration_zero();
        int cmp = 0;
        if (cfw_duration_compare(&request->timeout, &zero, &cmp) !=
                CFW_OK ||
            cmp < 0) {
            return CFW_ERROR_INVALID_ARGUMENT;
        }
    }
    if (request->header_count != 0 && request->headers == NULL) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    /* header_count + 4 generated headers must not overflow the
     * headers_all allocation in cfw_ha_prepare_send. */
    if (request->header_count >
        (SIZE_MAX / sizeof(cfw_http_header_t)) - 8) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    for (i = 0; i < request->header_count; i++) {
        if (request->headers[i].name.data == NULL ||
            cfw_ha_name_is_forbidden(&request->headers[i].name)) {
            return CFW_ERROR_INVALID_ARGUMENT;
        }
    }
    if (request->upgrade_protocol != NULL) {
        /* RFC 9110 token: 1-64 chars of ALPHA / DIGIT /
         * "!#$%&'*+-.^_`|~". */
        size_t ulen = strlen(request->upgrade_protocol);
        size_t u;
        if (ulen == 0 || ulen > 64) {
            return CFW_ERROR_INVALID_ARGUMENT;
        }
        for (u = 0; u < ulen; u++) {
            unsigned char c = (unsigned char)request->upgrade_protocol[u];
            int ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                     (c >= '0' && c <= '9') ||
                     c == '!' || c == '#' || c == '$' || c == '%' ||
                     c == '&' || c == '\'' || c == '*' || c == '+' ||
                     c == '-' || c == '.' || c == '^' || c == '_' ||
                     c == '`' || c == '|' || c == '~';
            if (!ok) {
                return CFW_ERROR_INVALID_ARGUMENT;
            }
        }
    }
    if (client->pending_count >= client->max_pending) {
        return CFW_ERROR_OVERFLOW;
    }

    memset(&entry, 0, sizeof(entry));
    entry.req = *request;
    if (cfw_ha_deadline_for(client, request, &entry.deadline) != CFW_OK) {
        return CFW_ERROR_INTERNAL;
    }
    cfw_ha_pending_push(client, &entry);
    return CFW_OK;
}

cfw_status_t cfw_http_async_step(cfw_http_async_client_t *client,
                                 const cfw_timepoint_t *wait_deadline)
{
    cfw_poll_event_t *events;
    size_t count = 0;
    size_t i;
    cfw_status_t st;
    cfw_timepoint_t effective;
    cfw_timepoint_t slice;
    int have_effective = 0;

    if (client == NULL) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }

    /* Expire in-flight requests first so their slots free before
     * refill. IDLE pool entries carry a stale request deadline and
     * are expired separately by cfw_ha_expire_idle. */
    for (i = 0; i < client->max_connections; i++) {
        cfw_ha_conn_t *conn = &client->conns[i];
        if (conn->used && conn->state != CFW_HA_IDLE &&
            cfw_ha_deadline_is_expired(&conn->deadline)) {
            cfw_ha_conn_finish(client, conn, CFW_ERROR_TIMEOUT);
        }
    }
    cfw_ha_expire_pending(client);
    cfw_ha_expire_idle(client);
    cfw_ha_refill(client);

    /* Wait deadline: caller's, the ~100 ms stop-observation slice,
     * and the earliest request deadline so expiries fire on time. */
    {
        cfw_duration_t slice_dur;
        cfw_timepoint_t now;
        if (cfw_duration_from_millis(CFW_HA_POLL_SLICE_MS,
                                     &slice_dur) == CFW_OK &&
            cfw_time_now(&now) == CFW_OK &&
            cfw_timepoint_add(&now, &slice_dur, &slice) == CFW_OK) {
            effective = slice;
            have_effective = 1;
        }
    }
    if (wait_deadline != NULL) {
        int cmp = 0;
        if (!have_effective ||
            (cfw_timepoint_compare(wait_deadline, &effective,
                                   &cmp) == CFW_OK &&
             cmp < 0)) {
            effective = *wait_deadline;
            have_effective = 1;
        }
    }
    /* Earliest active/pending deadline. */
    {
        int have_earliest = 0;
        cfw_timepoint_t earliest = {0};
        for (i = 0; i < client->max_connections; i++) {
            cfw_ha_conn_t *conn = &client->conns[i];
            int cmp = 0;
            if (!conn->used) {
                continue;
            }
            if (!have_earliest ||
                (cfw_timepoint_compare(&conn->deadline, &earliest,
                                       &cmp) == CFW_OK &&
                 cmp < 0)) {
                earliest = conn->deadline;
                have_earliest = 1;
            }
        }
        for (i = 0; i < client->pending_count; i++) {
            size_t idx =
                (client->pending_head + i) % client->max_pending;
            int cmp = 0;
            if (!have_earliest ||
                (cfw_timepoint_compare(&client->pending[idx].deadline,
                                       &earliest, &cmp) == CFW_OK &&
                 cmp < 0)) {
                earliest = client->pending[idx].deadline;
                have_earliest = 1;
            }
        }
        if (have_earliest) {
            int cmp = 0;
            if (!have_effective ||
                (cfw_timepoint_compare(&earliest, &effective,
                                       &cmp) == CFW_OK &&
                 cmp < 0)) {
                effective = earliest;
                have_effective = 1;
            }
        }
    }

    events = client->events;
    st = cfw_pollset_wait(client->pollset,
                          have_effective ? &effective : NULL, events,
                          client->max_connections, &count);
    if (st == CFW_ERROR_TIMEOUT) {
        st = CFW_OK;
    } else if (st != CFW_OK) {
        return st;
    }

    for (i = 0; i < count; i++) {
        size_t j;
        for (j = 0; j < client->max_connections; j++) {
            cfw_ha_conn_t *conn = &client->conns[j];
            if (conn->used && conn->handle == events[i].handle) {
                cfw_ha_conn_service(client, conn);
                break;
            }
        }
    }
    cfw_ha_refill(client);
    return CFW_OK;
}

void cfw_http_async_sink_resume(cfw_http_async_client_t *client)
{
    size_t i;

    if (client == NULL) {
        return;
    }
    for (i = 0; i < client->max_connections; i++) {
        cfw_ha_conn_t *conn = &client->conns[i];
        cfw_status_t st;

        if (!conn->used || !conn->sink_paused ||
            conn->state != CFW_HA_READING_BODY ||
            conn->req.body_sink == NULL || conn->sink_hold.size == 0) {
            continue;
        }
        /* Retry the held chunk verbatim; the sink contract requires
         * WOULDBLOCK to leave all bytes unconsumed. */
        st = conn->req.body_sink(conn->req.body_sink_user,
                                 conn->sink_hold.data,
                                 conn->sink_hold.size);
        if (st == CFW_ERROR_WOULDBLOCK) {
            continue;
        }
        if (st != CFW_OK) {
            cfw_ha_conn_fail(client, conn, st);
            continue;
        }
        cfw_buffer_clear(&conn->sink_hold);
        conn->sink_paused = 0;
        cfw_ha_conn_service(client, conn);
    }
}

void cfw_http_async_source_resume(cfw_http_async_client_t *client)
{
    size_t i;

    if (client == NULL) {
        return;
    }
    for (i = 0; i < client->max_connections; i++) {
        cfw_ha_conn_t *conn = &client->conns[i];

        if (!conn->used || !conn->body_source_paused ||
            conn->state != CFW_HA_SENDING ||
            conn->req.body_source == NULL) {
            continue;
        }
        conn->body_source_paused = 0;
        cfw_ha_conn_service(client, conn);
    }
}

cfw_status_t cfw_http_async_run(cfw_http_async_client_t *client)
{
    cfw_status_t st;

    if (client == NULL) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    while (atomic_load_explicit(&client->stopping,
                                memory_order_acquire) == 0) {
        st = cfw_http_async_step(client, NULL);
        if (st != CFW_OK) {
            return st;
        }
    }
    return CFW_OK;
}

void cfw_http_async_client_stop(cfw_http_async_client_t *client)
{
    if (client == NULL) {
        return;
    }
    atomic_store_explicit(&client->stopping, 1, memory_order_release);
}

int cfw_http_async_client_is_stopping(const cfw_http_async_client_t *client)
{
    return client != NULL &&
           atomic_load_explicit(&client->stopping,
                                memory_order_acquire) != 0;
}

size_t cfw_http_async_client_active(const cfw_http_async_client_t *client)
{
    size_t count = 0;
    size_t i;

    if (client == NULL) {
        return 0;
    }
    for (i = 0; i < client->max_connections; i++) {
        if (client->conns[i].used &&
            client->conns[i].state != CFW_HA_IDLE) {
            count++;
        }
    }
    return count;
}

size_t cfw_http_async_client_pending(const cfw_http_async_client_t *client)
{
    return client != NULL ? client->pending_count : 0;
}
