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
    CFW_HA_READING_BODY
} cfw_ha_state_t;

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
};

/* ------------------------------------------------------------------ */
/* Small helpers                                                       */
/* ------------------------------------------------------------------ */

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

/* Releases all connection resources without invoking the done
 * callback (used by destroy for abandoned requests). */
static void cfw_ha_conn_release(cfw_http_async_client_t *client,
                                cfw_ha_conn_t *conn)
{
    if (conn->registered) {
        (void)cfw_pollset_remove(client->pollset, conn->handle);
        conn->registered = 0;
    }
    conn->interest = 0;
    if (conn->tls != NULL) {
        cfw_tls_conn_destroy(conn->tls);
        conn->tls = NULL;
    }
    cfw_fd_close(&conn->fd);
    cfw_buffer_free(&conn->out_head);
    cfw_buffer_free(&conn->in);
    cfw_buffer_free(&conn->body_acc);
    if (conn->reader_ready) {
        cfw_http_head_reader_free(&conn->reader);
        conn->reader_ready = 0;
    }
    memset(conn, 0, sizeof(*conn));
    cfw_fd_init(&conn->fd);
}

/* Completes the request: invokes done with the result record, then
 * releases the slot. Result views are valid only during the callback
 * because release frees the backing buffers immediately after. */
static void cfw_ha_conn_finish(cfw_http_async_client_t *client,
                               cfw_ha_conn_t *conn, cfw_status_t status)
{
    cfw_http_async_result_t result;

    if (!conn->used) {
        return;
    }
    memset(&result, 0, sizeof(result));
    result.status = status;
    result.body_bytes = conn->body_bytes;
    if (status == CFW_OK) {
        result.head = conn->resp_head;
        if (conn->req.body_sink == NULL && conn->body_acc.size != 0) {
            result.body.data = (const char *)conn->body_acc.data;
            result.body.size = conn->body_acc.size;
        }
    }
    if (conn->req.done != NULL) {
        conn->req.done(conn->req.user, &result);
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
        want = CFW_POLL_OUT;
        if (conn->tls != NULL && cfw_tls_conn_want_read(conn->tls)) {
            want |= CFW_POLL_IN;
        }
        break;
    case CFW_HA_READING_HEAD:
    case CFW_HA_READING_BODY:
        want = CFW_POLL_IN;
        if (conn->tls != NULL && cfw_tls_conn_want_write(conn->tls)) {
            want |= CFW_POLL_OUT;
        }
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
    size_t total_headers = conn->req.header_count + 4;
    cfw_strview_t host_value;
    cfw_strview_t ua_value;
    cfw_strview_t cl_value;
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
        cfw_strview_t hn, un, cn, xn;
        cfw_strview_from_cstr(&hn, "host");
        cfw_strview_from_cstr(&un, "user-agent");
        cfw_strview_from_cstr(&cn, "content-length");
        cfw_strview_from_cstr(&xn, "connection");
        cfw_strview_from_cstr(&conn_value, "close");
        host_value.data = (const char *)authority.data;
        host_value.size = authority.size;
        headers_all[0].name = hn;
        headers_all[0].value = host_value;
        headers_all[1].name = un;
        headers_all[1].value = ua_value;
        for (i = 0; i < conn->req.header_count; i++) {
            headers_all[2 + i] = conn->req.headers[i];
        }
        headers_all[2 + conn->req.header_count].name = cn;
        headers_all[2 + conn->req.header_count].value = cl_value;
        headers_all[3 + conn->req.header_count].name = xn;
        headers_all[3 + conn->req.header_count].value = conn_value;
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
            conn->in_pos += take;
            conn->body_remaining -= (uint64_t)take;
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

/* Drives the request write: serialized head first, then the caller's
 * body buffer. Returns CFW_OK when everything was accepted, or
 * CFW_ERROR_WOULDBLOCK / an error. */
static cfw_status_t cfw_ha_send_step(cfw_ha_conn_t *conn)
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

/* Services one connection until it blocks, finishes, or the guard
 * trips. Always safe to call; interest is refreshed on exit. */
static void cfw_ha_conn_service(cfw_http_async_client_t *client,
                                cfw_ha_conn_t *conn)
{
    unsigned guard;

    if (!conn->used) {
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
            st = cfw_ha_send_step(conn);
            if (st == CFW_ERROR_WOULDBLOCK) {
                break;
            }
            if (st != CFW_OK) {
                cfw_ha_conn_finish(client, conn, st);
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
                cfw_ha_conn_finish(client, conn, st);
                return;
            }
            break;
        case CFW_HA_READING_BODY:
            st = cfw_ha_body_step(client, conn, &finished);
            if (st == CFW_ERROR_WOULDBLOCK) {
                break;
            }
            if (st != CFW_OK) {
                cfw_ha_conn_finish(client, conn, st);
                return;
            }
            if (finished) {
                cfw_ha_conn_finish(client, conn, CFW_OK);
                return;
            }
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

/* Moves a pending request onto a free connection slot and starts the
 * connect. The slot is released immediately (with done invoked) on
 * synchronous failure. */
static void cfw_ha_activate(cfw_http_async_client_t *client,
                            cfw_ha_conn_t *conn,
                            const cfw_ha_pending_t *pending)
{
    cfw_status_t st;
    int domain;

    memset(conn, 0, sizeof(*conn));
    cfw_fd_init(&conn->fd);
    conn->used = 1;
    conn->state = CFW_HA_CONNECTING;
    conn->req = pending->req;
    conn->deadline = pending->deadline;
    conn->max_body = client->max_body_size;
    (void)cfw_deadline_from_now(&conn->connect_deadline,
                                client->connect_timeout);

    domain = cfw_addr_is_ipv6(conn->req.remote) ? AF_INET6 : AF_INET;
    st = cfw_net_socket(domain, SOCK_STREAM, 0, &conn->fd);
    if (st != CFW_OK) {
        cfw_ha_conn_finish(client, conn, st);
        return;
    }
    st = cfw_net_connect(&conn->fd, conn->req.remote);
    if (st == CFW_ERROR_WOULDBLOCK) {
        conn->handle = cfw_fd_get(&conn->fd);
        st = cfw_pollset_add(client->pollset, conn->handle,
                             CFW_POLL_OUT, conn);
        if (st != CFW_OK) {
            cfw_ha_conn_finish(client, conn, st);
            return;
        }
        conn->registered = 1;
        conn->interest = CFW_POLL_OUT;
        return;
    }
    if (st != CFW_OK) {
        cfw_ha_conn_finish(client, conn, st);
        return;
    }

    /* Connected synchronously: register, then drive the state
     * machine once so handshake/write progress happens without
     * waiting for an extra event. */
    conn->handle = cfw_fd_get(&conn->fd);
    st = cfw_pollset_add(client->pollset, conn->handle,
                         CFW_POLL_IN | CFW_POLL_OUT, conn);
    if (st != CFW_OK) {
        cfw_ha_conn_finish(client, conn, st);
        return;
    }
    conn->registered = 1;
    conn->interest = CFW_POLL_IN | CFW_POLL_OUT;
    conn->state = CFW_HA_CONNECTING;
    cfw_ha_conn_service(client, conn);
}

/* ------------------------------------------------------------------ */
/* Queue operations                                                    */
/* ------------------------------------------------------------------ */

static cfw_ha_conn_t *cfw_ha_free_slot(cfw_http_async_client_t *client)
{
    size_t i;
    for (i = 0; i < client->max_connections; i++) {
        if (!client->conns[i].used) {
            return &client->conns[i];
        }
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

/* Pulls queued requests onto free connection slots. */
static void cfw_ha_refill(cfw_http_async_client_t *client)
{
    while (client->pending_count != 0) {
        cfw_ha_conn_t *slot = cfw_ha_free_slot(client);
        cfw_ha_pending_t entry;
        if (slot == NULL) {
            return;
        }
        entry = cfw_ha_pending_pop(client);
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
    if (request->body_size != 0 && request->body == NULL) {
        return CFW_ERROR_INVALID_ARGUMENT;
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
     * refill. */
    for (i = 0; i < client->max_connections; i++) {
        cfw_ha_conn_t *conn = &client->conns[i];
        if (conn->used && cfw_ha_deadline_is_expired(&conn->deadline)) {
            cfw_ha_conn_finish(client, conn, CFW_ERROR_TIMEOUT);
        }
    }
    cfw_ha_expire_pending(client);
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
        cfw_timepoint_t earliest;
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
        if (client->conns[i].used) {
            count++;
        }
    }
    return count;
}

size_t cfw_http_async_client_pending(const cfw_http_async_client_t *client)
{
    return client != NULL ? client->pending_count : 0;
}
