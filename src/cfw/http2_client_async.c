/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

/* Must precede every CRT header (including those pulled in by the
 * public headers below): the strcpy call site copies into a
 * malloc(strlen(src) + 1) destination. */
#if defined(_MSC_VER)
    #ifndef _CRT_SECURE_NO_WARNINGS
        #define _CRT_SECURE_NO_WARNINGS
    #endif
#endif

#include <cfw/http2_client.h>

#include "private/h2cl_debug.h"

#include "private/platform_detect.h"

#include <cfw/buffer.h>
#include <cfw/checked_arithmetic.h>
#include <cfw/fd.h>
#include <cfw/net.h>
#include <cfw/pollset.h>

#if CFW_PLATFORM_WINDOWS
    #include <winsock2.h>
#else
    #include <sys/socket.h>
#endif

#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Same pattern as cfw_atomic_int in cfw/server.h / cfw_http_async.c:
 * std::atomic<int> is layout-compatible for C++ consumers. */
#ifdef __cplusplus
    #include <atomic>
    typedef std::atomic<int> cfw_h2cl_stop_flag_t;
#else
    typedef atomic_int cfw_h2cl_stop_flag_t;
#endif

#define CFW_H2CL_DEFAULT_MAX_CONNECTIONS 8u
#define CFW_H2CL_DEFAULT_MAX_STREAMS_PER_CONN 32u
#define CFW_H2CL_DEFAULT_MAX_PENDING 256u
#define CFW_H2CL_DEFAULT_MAX_HEAD 65536u
#define CFW_H2CL_DEFAULT_MAX_BODY (4ull * 1024ull * 1024ull)
#define CFW_H2CL_DEFAULT_CONNECT_TIMEOUT_MS 5000LL
#define CFW_H2CL_DEFAULT_REQUEST_TIMEOUT_MS 30000LL
#define CFW_H2CL_DEFAULT_IDLE_TIMEOUT_MS 30000LL
#define CFW_H2CL_DEFAULT_MAX_OUT (1024u * 1024u)
/* step() wakes at least this often so cfw_http2_client_stop is
 * observed promptly without a dedicated wake channel. */
#define CFW_H2CL_POLL_SLICE_MS 100LL
/* Bound on service-loop iterations per connection per step. */
#define CFW_H2CL_SERVICE_GUARD 4096u
/* Staging size for pull-style request bodies. */
#define CFW_H2CL_BODY_SRC_SIZE 16384u

/* Framework-managed header names the caller may not override:
 * pseudo-headers are generated from dedicated request fields,
 * content-length is generated for buffered bodies, and the rest are
 * hop-by-hop/framing headers that are illegal or meaningless in
 * HTTP/2. Compared case-insensitively. */
static const char *const cfw_h2cl_forbidden_headers[] = {
    "host",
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

typedef enum cfw_h2cl_conn_state {
    CFW_H2CL_CONNECTING = 0,
    CFW_H2CL_TLS_HANDSHAKE,
    CFW_H2CL_ACTIVE
} cfw_h2cl_conn_state_t;

/* One in-flight request occupying an h2 stream slot on a conn. */
typedef struct cfw_h2cl_stream {
    int used;
    uint32_t stream_id; /* 0 until conn_open assigns one */
    cfw_http2_client_request_t req;
    cfw_timepoint_t deadline;

    /* Outbound: pseudo+caller header list, then body. */
    cfw_buffer_t pseudo_mem; /* backing store for :authority bytes */
    cfw_strview_t authority;
    cfw_strview_t path;
    cfw_hpack_header_t *req_headers;
    size_t req_header_count;
    size_t req_header_cap;
    int headers_sent;
    size_t body_sent;      /* buffered-body offset */
    cfw_buffer_t body_src; /* pull-source staging */
    size_t body_src_pos;
    int body_source_done;
    int body_source_paused;
    int request_end_sent;

    /* Inbound: decoded response head, then body. */
    int head_received;
    uint32_t status_code;
    cfw_buffer_t hdr_mem; /* backing store for header strviews */
    cfw_hpack_header_t *hdrs;
    size_t hdr_count;
    size_t hdr_cap;
    int head_sink_done;
    int trailer_received;
    cfw_buffer_t body_acc;
    uint64_t body_bytes;
    uint64_t max_body;
    /* Sink backpressure: refused chunk retained; the whole conn
     * pauses event delivery until sink_resume (head-of-line). */
    cfw_buffer_t sink_hold;
    int sink_hold_valid;
    int sink_paused;
} cfw_h2cl_stream_t;

/* Transport user block for the h2 conn's cfw_http1_transport_t
 * override; lives inside the conn slot so it outlives conn->h2. */
typedef struct cfw_h2cl_transport_user {
    cfw_tls_conn_t *tls;
} cfw_h2cl_transport_user_t;

typedef struct cfw_h2cl_conn {
    int used;
    cfw_http2_client_t *client;
    int registered;
    intptr_t handle;
    uint32_t interest;
    cfw_fd_t fd; /* owned until handed to h2 at activation */
    cfw_tls_conn_t *tls;
    cfw_h2cl_conn_state_t state;
    int h2_active;              /* conn->h2 initialized (owns fd) */
    cfw_http2_client_conn_t h2; /* valid once h2_active */
    cfw_h2cl_transport_user_t transport_user;
    cfw_http1_transport_t transport;
    int sink_paused; /* some stream's sink returned WOULDBLOCK */
    size_t max_streams_per_conn;

    /* Reuse key: copied from the first attached request. */
    cfw_addr_t key_remote;
    char *key_host;
    cfw_tls_ctx_t *key_tls;
    cfw_timepoint_t idle_deadline;
    cfw_timepoint_t connect_deadline;
    int draining; /* GOAWAY received: no new streams */

    cfw_h2cl_stream_t *streams;
    size_t stream_count;
    size_t stream_cap;
    size_t active_count; /* streams with a live request */
} cfw_h2cl_conn_t;

typedef struct cfw_h2cl_pending {
    cfw_http2_client_request_t req;
    cfw_timepoint_t deadline;
} cfw_h2cl_pending_t;

struct cfw_http2_client {
    cfw_pollset_t *pollset;
    cfw_h2cl_conn_t *conns;
    size_t max_connections;
    size_t max_streams_per_conn;
    cfw_h2cl_pending_t *pending;
    size_t pending_head;
    size_t pending_count;
    size_t max_pending;
    size_t max_head_size;
    uint64_t max_body_size;
    cfw_duration_t connect_timeout;
    cfw_duration_t request_timeout;
    cfw_duration_t idle_timeout;
    cfw_http2_settings_t settings;
    size_t max_out_size;
    cfw_poll_event_t *events;
    cfw_h2cl_stop_flag_t stopping;
    size_t active; /* requests on live conns or waiting for a slot */

    /* Test-only diagnostics: snapshot of the most recent
     * cfw_h2cl_conn_fail_all call, read via
     * cfw_h2cl_debug_last_fail (private/h2cl_debug.h). */
    int debug_have_fail;
    cfw_status_t debug_fail_status;
    int debug_conn_state;
    int debug_h2_state;
    unsigned debug_fail_flags;
};

/* ------------------------------------------------------------------ */
/* Small helpers                                                       */
/* ------------------------------------------------------------------ */

static void cfw_h2cl_stream_fail(cfw_h2cl_conn_t *conn,
                                 cfw_h2cl_stream_t *s,
                                 cfw_status_t status, uint32_t error_code);

static void cfw_h2cl_conn_service(cfw_http2_client_t *client,
                                  cfw_h2cl_conn_t *conn);
static void cfw_h2cl_conn_release(cfw_http2_client_t *client,
                                  cfw_h2cl_conn_t *conn);
static void cfw_h2cl_pending_fail(const cfw_h2cl_pending_t *pending,
                                  cfw_status_t status);
static void cfw_h2cl_pending_push(cfw_http2_client_t *client,
                                  const cfw_h2cl_pending_t *entry);
static void cfw_h2cl_pending_push_front(cfw_http2_client_t *client,
                                        const cfw_h2cl_pending_t *entry);
static cfw_h2cl_pending_t cfw_h2cl_pending_pop(cfw_http2_client_t *client);

static int cfw_h2cl_name_is_forbidden(const cfw_strview_t *name)
{
    size_t i;
    /* Pseudo-header-looking names are never legal caller headers. */
    if (name->size != 0 && name->data[0] == ':') {
        return 1;
    }
    for (i = 0; i < sizeof(cfw_h2cl_forbidden_headers) /
                        sizeof(cfw_h2cl_forbidden_headers[0]);
         i++) {
        cfw_strview_t forbidden;
        int equal = 0;
        if (cfw_strview_from_cstr(&forbidden,
                                  cfw_h2cl_forbidden_headers[i]) !=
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

static cfw_status_t cfw_h2cl_transport_read(void *user, void *buf,
                                            size_t size, size_t *done)
{
    cfw_h2cl_transport_user_t *tu = user;
    return cfw_tls_read(tu->tls, buf, size, done);
}

static cfw_status_t cfw_h2cl_transport_write(void *user, const void *data,
                                             size_t size, size_t *done)
{
    cfw_h2cl_transport_user_t *tu = user;
    return cfw_tls_write(tu->tls, data, size, done);
}

/* Graceful-close hook (cfw_http1_transport_t.close): best-effort
 * close_notify while the borrowed fd is still open. */
static void cfw_h2cl_transport_close(void *user)
{
    cfw_h2cl_transport_user_t *tu = user;
    (void)cfw_tls_shutdown(tu->tls);
}

static int cfw_h2cl_deadline_is_expired(const cfw_timepoint_t *deadline)
{
    int expired = 0;
    return cfw_deadline_expired(deadline, &expired) == CFW_OK &&
           expired != 0;
}

/* ------------------------------------------------------------------ */
/* Stream lifecycle                                                    */
/* ------------------------------------------------------------------ */

static void cfw_h2cl_stream_cleanup(cfw_h2cl_stream_t *s)
{
    cfw_buffer_free(&s->pseudo_mem);
    free(s->req_headers);
    s->req_headers = NULL;
    cfw_buffer_free(&s->hdr_mem);
    free(s->hdrs);
    s->hdrs = NULL;
    cfw_buffer_free(&s->body_acc);
    cfw_buffer_free(&s->body_src);
    cfw_buffer_free(&s->sink_hold);
    memset(s, 0, sizeof(*s));
}

/* Invokes the request's done callback with the assembled result and
 * releases the stream slot. */
static void cfw_h2cl_stream_finish(cfw_h2cl_conn_t *conn,
                                   cfw_h2cl_stream_t *s,
                                   cfw_status_t status,
                                   uint32_t error_code)
{
    cfw_http2_client_result_t result;
    cfw_http2_client_request_t req;

    memset(&result, 0, sizeof(result));
    result.status = status;
    result.error_code = error_code;
    if (status == CFW_OK) {
        result.status_code = s->status_code;
        result.headers = s->hdrs;
        result.header_count = s->hdr_count;
        if (s->trailer_received) {
            /* Trailer storage replaced the response-head storage. */
            result.header_count = 0;
            result.trailers = s->hdrs;
            result.trailer_count = s->hdr_count;
        }
        if (s->req.body_sink == NULL) {
            result.body.data = (const char *)s->body_acc.data;
            result.body.size = s->body_acc.size;
        }
        result.body_bytes = s->body_bytes;
    }
    /* The done callback runs BEFORE cleanup: result views point into
     * the stream's hdr_mem/body_acc storage. */
    req = s->req;
    if (req.done != NULL) {
        req.done(req.user, &result);
    }
    cfw_h2cl_stream_cleanup(s);
    s->used = 0;
    conn->active_count--;
    if (conn->client != NULL) {
        conn->client->active--;
    }
}

/* Fails a stream: resets it on the wire when a stream id was
 * assigned, then completes the request. */
static void cfw_h2cl_stream_fail(cfw_h2cl_conn_t *conn,
                                 cfw_h2cl_stream_t *s,
                                 cfw_status_t status, uint32_t error_code)
{
    if (s->stream_id != 0 && conn->h2_active &&
        !cfw_http2_client_conn_is_closed(&conn->h2)) {
        (void)cfw_http2_client_conn_reset_stream(
            &conn->h2, s->stream_id, error_code != 0 ? error_code : 1);
    }
    cfw_h2cl_stream_finish(conn, s, status, error_code);
}

static cfw_h2cl_stream_t *cfw_h2cl_stream_alloc(cfw_h2cl_conn_t *conn)
{
    size_t i;

    /* Reuse a completed stream's slot first. */
    for (i = 0; i < conn->stream_count; i++) {
        if (!conn->streams[i].used) {
            return &conn->streams[i];
        }
    }
    if (conn->stream_count < conn->stream_cap) {
        return &conn->streams[conn->stream_count++];
    }
    /* Table full: grow up to the per-conn stream cap. */
    {
        size_t ncap = conn->stream_cap == 0 ? 8 : conn->stream_cap * 2;
        cfw_h2cl_stream_t *n;
        if (ncap > conn->max_streams_per_conn) {
            ncap = conn->max_streams_per_conn;
        }
        if (conn->stream_count >= ncap) {
            return NULL;
        }
        n = (cfw_h2cl_stream_t *)realloc(conn->streams,
                                         ncap * sizeof(*n));
        if (n == NULL) {
            return NULL;
        }
        memset(n + conn->stream_cap, 0,
               (ncap - conn->stream_cap) * sizeof(*n));
        conn->streams = n;
        conn->stream_cap = ncap;
        return &conn->streams[conn->stream_count++];
    }
}

static cfw_h2cl_stream_t *cfw_h2cl_stream_find(cfw_h2cl_conn_t *conn,
                                               uint32_t stream_id)
{
    size_t i;
    for (i = 0; i < conn->stream_count; i++) {
        if (conn->streams[i].used && conn->streams[i].stream_id == stream_id) {
            return &conn->streams[i];
        }
    }
    return NULL;
}

/* ------------------------------------------------------------------ */
/* Request-head construction                                           */
/* ------------------------------------------------------------------ */

/* Builds the :authority value ("host:port" or "[v6]:port") into
 * pseudo_mem; returns a view into it. */
static cfw_status_t cfw_h2cl_authority(const cfw_http2_client_request_t *req,
                                       cfw_buffer_t *pseudo_mem,
                                       cfw_strview_t *out)
{
    cfw_status_t st;
    uint16_t port = 0;
    char port_text[8];
    int plen;

    cfw_buffer_clear(pseudo_mem);
    if (req->host != NULL) {
        st = cfw_buffer_append(pseudo_mem, req->host,
                               strlen(req->host));
    } else {
        char addr_text[CFW_ADDR_STORAGE_CAPACITY + 2];
        size_t addr_len;
        int is_v6;

        st = cfw_addr_to_str(req->remote, addr_text,
                             sizeof(addr_text));
        if (st != CFW_OK) {
            return st;
        }
        addr_len = strlen(addr_text);
        is_v6 = cfw_addr_is_ipv6(req->remote) &&
                memchr(addr_text, ':', addr_len) != NULL;
        if (is_v6) {
            st = cfw_buffer_append(pseudo_mem, "[", 1);
            if (st == CFW_OK) {
                st = cfw_buffer_append(pseudo_mem, addr_text, addr_len);
            }
            if (st == CFW_OK) {
                st = cfw_buffer_append(pseudo_mem, "]", 1);
            }
        } else {
            st = cfw_buffer_append(pseudo_mem, addr_text, addr_len);
        }
        if (st != CFW_OK) {
            return st;
        }
    }
    if (st != CFW_OK) {
        return st;
    }

    st = cfw_addr_port(req->remote, &port);
    if (st != CFW_OK) {
        return st;
    }
    plen = snprintf(port_text, sizeof(port_text), ":%u",
                    (unsigned)port);
    if (plen <= 0) {
        return CFW_ERROR_INTERNAL;
    }
    st = cfw_buffer_append(pseudo_mem, port_text, (size_t)plen);
    if (st != CFW_OK) {
        return st;
    }
    out->data = (const char *)pseudo_mem->data;
    out->size = pseudo_mem->size;
    return CFW_OK;
}

/* Derives the :path value from the request target. Origin-form and
 * asterisk-form pass through; absolute-form is reduced to its
 * path-and-query component. The result is a view into the caller's
 * target string (or a string literal for the implicit "/"). */
static cfw_status_t cfw_h2cl_path_for(const cfw_http2_client_request_t *req,
                                      cfw_strview_t *path)
{
    const char *t = req->target;
    size_t len = strlen(t);
    static const char slash[] = "/";

    if (len == 1 && t[0] == '*') {
        path->data = t;
        path->size = 1;
        return CFW_OK;
    }
    if ((len > 8 && memcmp(t, "https://", 8) == 0) ||
        (len > 7 && memcmp(t, "http://", 7) == 0)) {
        /* Skip "scheme://" then scan the authority for the first
         * '/', which begins the path-and-query component. */
        const char *p = t + (memcmp(t, "https://", 8) == 0 ? 8 : 7);
        while (*p != '\0' && *p != '/') {
            p++;
        }
        if (*p == '/') {
            path->data = p;
            path->size = len - (size_t)(p - t);
        } else {
            path->data = slash;
            path->size = 1;
        }
        return CFW_OK;
    }
    if (t[0] == '/') {
        path->data = t;
        path->size = len;
        return CFW_OK;
    }
    return CFW_ERROR_INVALID_ARGUMENT;
}

/* Builds the stream's outbound header array: caller fields plus a
 * generated content-length for buffered bodies. Pseudo-headers are
 * supplied separately to send_request_headers. The content-length
 * digits and the lowercased field-name copies live in the tail of
 * the same allocation as req_headers so the strviews stay valid for
 * the stream's lifetime. Names are lowercased because HTTP/2
 * requires lowercase field names on the wire (RFC 9113 section
 * 8.2.1) while callers supply canonical HTTP/1.x casing. */
static cfw_status_t cfw_h2cl_build_headers(cfw_h2cl_stream_t *s)
{
    const cfw_http2_client_request_t *req = &s->req;
    size_t extra = (req->body != NULL && req->body_size != 0) ? 1 : 0;
    size_t i;
    size_t n = 0;
    size_t lname_need = 0;
    static const char cl_name[] = "content-length";
    char *cl_digits;
    char *lname;
    int clen;

    free(s->req_headers);
    s->req_headers = NULL;
    s->req_header_count = 0;
    s->req_header_cap = 0;
    if (req->header_count + extra == 0) {
        return CFW_OK;
    }
    for (i = 0; i < req->header_count; i++) {
        lname_need += req->headers[i].name.size;
    }
    /* 24 bytes of tail room hold the decimal content-length; the
     * remaining tail holds the lowercased name bytes. */
    s->req_headers = (cfw_hpack_header_t *)malloc(
        (req->header_count + extra) * sizeof(*s->req_headers) + 24 +
        lname_need);
    if (s->req_headers == NULL) {
        return CFW_ERROR_NOMEM;
    }
    s->req_header_cap = req->header_count + extra;
    cl_digits = (char *)(s->req_headers + s->req_header_cap);
    lname = cl_digits + 24;
    if (extra != 0) {
        cfw_strview_t nv;
        cfw_strview_t vv;
        clen = snprintf(cl_digits, 24, "%zu", req->body_size);
        if (clen <= 0) {
            free(s->req_headers);
            s->req_headers = NULL;
            return CFW_ERROR_INTERNAL;
        }
        (void)cfw_strview_from_cstr(&nv, cl_name);
        vv.data = cl_digits;
        vv.size = (size_t)clen;
        s->req_headers[n].name = nv;
        s->req_headers[n].value = vv;
        n++;
    }
    for (i = 0; i < req->header_count; i++) {
        cfw_strview_t name = req->headers[i].name;
        char *name_start = lname;
        size_t k;
        const unsigned char *nm = (const unsigned char *)name.data;
        for (k = 0; k < name.size; k++) {
            unsigned char c = nm[k];
            *lname++ = (char)(c >= 'A' && c <= 'Z' ? c + 32 : c);
        }
        cfw_strview_init(&s->req_headers[n].name, name_start,
                         name.size);
        s->req_headers[n].value = req->headers[i].value;
        n++;
    }
    s->req_header_count = n;
    return CFW_OK;
}

/* Attaches a pending request to a conn stream slot, building the
 * pseudo-header values and header array. On failure the request's
 * done callback fires immediately with the error. */
static void cfw_h2cl_stream_attach(cfw_http2_client_t *client,
                                   cfw_h2cl_conn_t *conn,
                                   const cfw_h2cl_pending_t *pending)
{
    cfw_h2cl_stream_t *s;
    cfw_status_t st;

    s = cfw_h2cl_stream_alloc(conn);
    if (s == NULL) {
        cfw_h2cl_pending_fail(pending, CFW_ERROR_NOMEM);
        return;
    }
    memset(s, 0, sizeof(*s));
    s->used = 1;
    s->req = pending->req;
    s->deadline = pending->deadline;
    s->max_body = client->max_body_size;

    st = cfw_h2cl_authority(&s->req, &s->pseudo_mem, &s->authority);
    if (st != CFW_OK) {
        goto fail;
    }
    st = cfw_h2cl_path_for(&s->req, &s->path);
    if (st != CFW_OK) {
        goto fail;
    }
    st = cfw_h2cl_build_headers(s);
    if (st != CFW_OK) {
        goto fail;
    }
    conn->active_count++;
    client->active++;
    return;

fail:
    cfw_h2cl_stream_cleanup(s);
    cfw_h2cl_pending_fail(pending, st);
}

/* ------------------------------------------------------------------ */
/* Outbound progress                                                   */
/* ------------------------------------------------------------------ */

/* Sends whatever a stream can currently emit: stream open + request
 * HEADERS, then buffered or sourced body DATA. Returns 1 when the
 * stream made progress this pass, 0 when blocked (flow-control
 * window, full outbound queue, paused source), -1 after failing the
 * stream. */
static int cfw_h2cl_stream_send(cfw_h2cl_conn_t *conn,
                                cfw_h2cl_stream_t *s)
{
    cfw_status_t st;
    int progress = 0;
    static const char scheme_https[] = "https";
    static const char scheme_http[] = "http";
    cfw_strview_t scheme;

    if (s->stream_id == 0) {
        st = cfw_http2_client_conn_open(&conn->h2, &s->stream_id);
        if (st == CFW_ERROR_OVERFLOW) {
            return 0; /* peer/local stream cap: retry next pass */
        }
        if (st != CFW_OK) {
            cfw_h2cl_stream_fail(conn, s, st, 0);
            return -1;
        }
        progress = 1;
    }
    if (!s->headers_sent) {
        int end = (s->req.body == NULL || s->req.body_size == 0) &&
                  s->req.body_source == NULL;
        scheme.data = s->req.tls_ctx != NULL ? scheme_https : scheme_http;
        scheme.size = s->req.tls_ctx != NULL
                          ? sizeof(scheme_https) - 1
                          : sizeof(scheme_http) - 1;
        st = cfw_http2_client_conn_send_request_headers(
            &conn->h2, s->stream_id, s->req.method, scheme, s->authority,
            s->path, s->req_headers, s->req_header_count, end);
        if (st == CFW_ERROR_OVERFLOW) {
            return progress; /* outbound queue full: retry after flush */
        }
        if (st != CFW_OK) {
            cfw_h2cl_stream_fail(conn, s, st, 0);
            return -1;
        }
        s->headers_sent = 1;
        progress = 1;
        if (end) {
            s->request_end_sent = 1;
            return progress;
        }
    }
    if (s->request_end_sent ||
        (s->req.body_source == NULL &&
         (s->req.body == NULL || s->req.body_size == 0))) {
        return progress;
    }

    if (s->req.body != NULL) {
        size_t remaining = s->req.body_size - s->body_sent;
        size_t accepted = 0;
        int last;
        if (remaining == 0) {
            st = cfw_http2_client_conn_send_data(
                &conn->h2, s->stream_id, NULL, 0, 1, &accepted);
            if (st == CFW_ERROR_OVERFLOW) {
                return progress;
            }
            if (st != CFW_OK) {
                cfw_h2cl_stream_fail(conn, s, st, 0);
                return -1;
            }
            s->request_end_sent = 1;
            return 1;
        }
        last = (s->body_sent + remaining == s->req.body_size);
        st = cfw_http2_client_conn_send_data(
            &conn->h2, s->stream_id,
            (const unsigned char *)s->req.body + s->body_sent,
            remaining, last, &accepted);
        if (st == CFW_ERROR_OVERFLOW) {
            return progress;
        }
        if (st != CFW_OK) {
            cfw_h2cl_stream_fail(conn, s, st, 0);
            return -1;
        }
        s->body_sent += accepted;
        if (accepted != 0) {
            progress = 1;
        }
        if (last && s->body_sent == s->req.body_size) {
            s->request_end_sent = 1;
        }
        return progress;
    }

    /* Pull-style body source. */
    if (s->body_source_paused) {
        return progress;
    }
    for (;;) {
        size_t pending_bytes;
        size_t accepted = 0;
        int want_end;
        if (s->body_src_pos < s->body_src.size) {
            pending_bytes = s->body_src.size - s->body_src_pos;
            want_end = s->body_source_done;
            st = cfw_http2_client_conn_send_data(
                &conn->h2, s->stream_id,
                s->body_src.data + s->body_src_pos, pending_bytes,
                want_end, &accepted);
            if (st == CFW_ERROR_OVERFLOW) {
                return progress;
            }
            if (st != CFW_OK) {
                cfw_h2cl_stream_fail(conn, s, st, 0);
                return -1;
            }
            s->body_src_pos += accepted;
            if (accepted != 0) {
                progress = 1;
            }
            if (want_end && s->body_src_pos == s->body_src.size) {
                s->request_end_sent = 1;
                return progress;
            }
            if (accepted == 0) {
                return progress; /* window exhausted */
            }
            if (s->body_src_pos < s->body_src.size) {
                continue; /* more staged bytes to push */
            }
            cfw_buffer_clear(&s->body_src);
            s->body_src_pos = 0;
        }
        if (s->body_source_done) {
            /* Source drained with an empty stage: end the stream. */
            st = cfw_http2_client_conn_send_data(
                &conn->h2, s->stream_id, NULL, 0, 1, &accepted);
            if (st == CFW_ERROR_OVERFLOW) {
                return progress;
            }
            if (st != CFW_OK) {
                cfw_h2cl_stream_fail(conn, s, st, 0);
                return -1;
            }
            s->request_end_sent = 1;
            return 1;
        }
        /* Fetch the next chunk from the source. */
        {
            size_t got = 0;
            int done = 0;
            if (s->body_src.capacity < CFW_H2CL_BODY_SRC_SIZE) {
                st = cfw_buffer_reserve(&s->body_src,
                                        CFW_H2CL_BODY_SRC_SIZE);
                if (st != CFW_OK) {
                    cfw_h2cl_stream_fail(conn, s, st, 0);
                    return -1;
                }
            }
            st = s->req.body_source(s->req.body_source_user,
                                    s->body_src.data + s->body_src.size,
                                    s->body_src.capacity -
                                        s->body_src.size,
                                    &got, &done);
            if (st == CFW_ERROR_WOULDBLOCK) {
                s->body_source_paused = 1;
                return progress;
            }
            if (st != CFW_OK) {
                cfw_h2cl_stream_fail(conn, s, st, 0);
                return -1;
            }
            if (got == 0 && !done) {
                cfw_h2cl_stream_fail(conn, s,
                                     CFW_ERROR_INVALID_ARGUMENT, 0);
                return -1;
            }
            s->body_src.size += got;
            if (done) {
                s->body_source_done = 1;
            }
            /* Loop: push what was just fetched (or end if empty). */
        }
    }
}

/* Drives outbound progress for every stream on the conn; returns
 * nonzero when any stream advanced. */
static int cfw_h2cl_conn_send_all(cfw_h2cl_conn_t *conn)
{
    size_t i;
    int progress = 0;

    for (i = 0; i < conn->stream_count; i++) {
        cfw_h2cl_stream_t *s = &conn->streams[i];
        int r;
        if (!s->used || s->request_end_sent) {
            continue;
        }
        r = cfw_h2cl_stream_send(conn, s);
        if (r > 0) {
            progress = 1;
        }
    }
    return progress;
}

/* ------------------------------------------------------------------ */
/* Inbound events                                                      */
/* ------------------------------------------------------------------ */

/* Copies a decoded header block into the stream's hdr_mem/hdrs,
 * skipping pseudo-header (":"-prefixed) fields, enforcing the
 * client's max_head_size byte cap. When replace is nonzero, prior
 * stored fields are discarded first (trailers replace the response
 * head storage because the head was already delivered or copied). */
static cfw_status_t cfw_h2cl_stream_store_headers(
    cfw_http2_client_t *client, cfw_h2cl_stream_t *s,
    const cfw_hpack_header_t *headers, size_t header_count, int replace)
{
    size_t i;
    size_t head_bytes = 0;
    size_t copy_bytes = 0;
    size_t needed;
    size_t base_size;
    cfw_status_t st;

    if (replace) {
        cfw_buffer_clear(&s->hdr_mem);
        free(s->hdrs);
        s->hdrs = NULL;
        s->hdr_count = 0;
        s->hdr_cap = 0;
    }
    base_size = s->hdr_mem.size;

    for (i = 0; i < header_count; i++) {
        size_t field_bytes;
        if (headers[i].name.size != 0 && headers[i].name.data[0] == ':') {
            continue;
        }
        st = cfw_checked_add_size(headers[i].name.size,
                                  headers[i].value.size, &field_bytes);
        if (st != CFW_OK) {
            return st;
        }
        st = cfw_checked_add_size(field_bytes, 2u, &field_bytes);
        if (st != CFW_OK) {
            return st;
        }
        st = cfw_checked_add_size(head_bytes, field_bytes, &head_bytes);
        if (st != CFW_OK) {
            return st;
        }
        st = cfw_checked_add_size(copy_bytes, headers[i].name.size,
                                  &copy_bytes);
        if (st != CFW_OK) {
            return st;
        }
        st = cfw_checked_add_size(copy_bytes, headers[i].value.size,
                                  &copy_bytes);
        if (st != CFW_OK) {
            return st;
        }
    }
    if (head_bytes > client->max_head_size) {
        return CFW_ERROR_OVERFLOW;
    }
    st = cfw_checked_add_size(base_size, copy_bytes, &needed);
    if (st != CFW_OK) {
        return st;
    }
    st = cfw_buffer_reserve(&s->hdr_mem, needed);
    if (st != CFW_OK) {
        return st;
    }
    for (i = 0; i < header_count; i++) {
        cfw_hpack_header_t *dst;
        size_t name_off;
        size_t value_off;
        if (headers[i].name.size != 0 && headers[i].name.data[0] == ':') {
            continue;
        }
        if (s->hdr_count == s->hdr_cap) {
            size_t ncap = s->hdr_cap == 0 ? 8 : s->hdr_cap * 2;
            cfw_hpack_header_t *n = (cfw_hpack_header_t *)realloc(
                s->hdrs, ncap * sizeof(*n));
            if (n == NULL) {
                return CFW_ERROR_NOMEM;
            }
            s->hdrs = n;
            s->hdr_cap = ncap;
        }
        name_off = s->hdr_mem.size;
        if (cfw_buffer_append(&s->hdr_mem, headers[i].name.data,
                              headers[i].name.size) != CFW_OK) {
            return CFW_ERROR_NOMEM;
        }
        value_off = s->hdr_mem.size;
        if (cfw_buffer_append(&s->hdr_mem, headers[i].value.data,
                              headers[i].value.size) != CFW_OK) {
            return CFW_ERROR_NOMEM;
        }
        dst = &s->hdrs[s->hdr_count++];
        dst->name.data = (const char *)s->hdr_mem.data + name_off;
        dst->name.size = headers[i].name.size;
        dst->value.data = (const char *)s->hdr_mem.data + value_off;
        dst->value.size = headers[i].value.size;
    }
    return CFW_OK;
}

/* Finds the ":status" pseudo-header value and parses it as a
 * three-digit status code. */
static int cfw_h2cl_status_code(const cfw_hpack_header_t *headers,
                                size_t header_count, uint32_t *out)
{
    static const char pseudo[] = ":status";
    size_t i;
    for (i = 0; i < header_count; i++) {
        const cfw_strview_t *n = &headers[i].name;
        const cfw_strview_t *v = &headers[i].value;
        uint32_t code = 0;
        size_t j;
        if (n->size != sizeof(pseudo) - 1 ||
            memcmp(n->data, pseudo, n->size) != 0) {
            continue;
        }
        if (v->size != 3) {
            return 0;
        }
        for (j = 0; j < 3; j++) {
            unsigned char c = (unsigned char)v->data[j];
            if (c < '0' || c > '9') {
                return 0;
            }
            code = code * 10 + (uint32_t)(c - '0');
        }
        *out = code;
        return 1;
    }
    return 0;
}

/* Handles one decoded response HEADERS block on `s`. A second block
 * is a trailer set: it replaces the already-delivered head storage,
 * is validated against the same cap, and is exposed through the done
 * result. */
static void cfw_h2cl_on_headers(cfw_http2_client_t *client,
                                cfw_h2cl_conn_t *conn,
                                cfw_h2cl_stream_t *s,
                                const cfw_http2_event_t *event)
{
    cfw_status_t st;
    int is_trailer = s->head_received != 0;

    if (is_trailer && s->trailer_received) {
        cfw_h2cl_stream_fail(conn, s, CFW_ERROR_INVALID_ARGUMENT, 0);
        return;
    }
    if (!is_trailer &&
        !cfw_h2cl_status_code(event->headers, event->header_count,
                              &s->status_code)) {
        cfw_h2cl_stream_fail(conn, s, CFW_ERROR_INVALID_ARGUMENT, 0);
        return;
    }
    st = cfw_h2cl_stream_store_headers(client, s, event->headers,
                                       event->header_count, is_trailer);
    if (st != CFW_OK) {
        cfw_h2cl_stream_fail(conn, s, st, 0);
        return;
    }
    if (is_trailer) {
        s->trailer_received = 1;
        return;
    }
    s->head_received = 1;
    if (s->req.head_sink != NULL) {
        st = s->req.head_sink(s->req.head_sink_user, s->status_code,
                              s->hdrs, s->hdr_count);
        if (st != CFW_OK) {
            cfw_h2cl_stream_fail(conn, s, st, 0);
            return;
        }
    }
}

/* Delivers one DATA payload to the stream's sink or accumulator.
 * Returns 1 on delivery, 0 when the sink paused (conn-level
 * head-of-line), -1 after failing the stream. */
static int cfw_h2cl_on_data(cfw_h2cl_conn_t *conn,
                            cfw_h2cl_stream_t *s,
                            const cfw_http2_event_t *event)
{
    cfw_status_t st;

    if (!s->head_received) {
        cfw_h2cl_stream_fail(conn, s, CFW_ERROR_INVALID_ARGUMENT, 0);
        return -1;
    }
    if (s->req.body_sink != NULL) {
        if (s->sink_hold_valid) {
            /* A held chunk is still awaiting sink_resume; further
             * DATA cannot be delivered (the conn paused pumping). */
            return 0;
        }
        st = s->req.body_sink(s->req.body_sink_user, event->data,
                              event->data_size);
        if (st == CFW_ERROR_WOULDBLOCK) {
            /* Retain the refused chunk privately; the conn pauses
             * event delivery until sink_resume. */
            if (cfw_buffer_append(&s->sink_hold, event->data,
                                  event->data_size) != CFW_OK) {
                cfw_h2cl_stream_fail(conn, s, CFW_ERROR_NOMEM, 0);
                return -1;
            }
            s->sink_hold_valid = 1;
            s->sink_paused = 1;
            conn->sink_paused = 1;
            return 0;
        }
        if (st != CFW_OK) {
            cfw_h2cl_stream_fail(conn, s, st, 0);
            return -1;
        }
        s->body_bytes += event->data_size;
        return 1;
    }
    if (s->body_bytes + event->data_size > s->max_body) {
        cfw_h2cl_stream_fail(conn, s, CFW_ERROR_OVERFLOW, 0);
        return -1;
    }
    st = (cfw_status_t)cfw_buffer_append(&s->body_acc, event->data,
                                         event->data_size);
    if (st != CFW_OK) {
        cfw_h2cl_stream_fail(conn, s, st, 0);
        return -1;
    }
    s->body_bytes += event->data_size;
    return 1;
}

/* Pumps queued/decoded conn events into stream state. Returns the
 * number of events handled, -1 when the connection failed (all
 * streams already failed and the conn is being torn down). */
static int cfw_h2cl_conn_pump_events(cfw_http2_client_t *client,
                                     cfw_h2cl_conn_t *conn)
{
    int handled = 0;

    for (;;) {
        cfw_http2_event_t event;
        cfw_status_t st;
        cfw_h2cl_stream_t *s;

        if (conn->sink_paused) {
            break; /* head-of-line: wait for sink_resume */
        }
        memset(&event, 0, sizeof(event));
        st = cfw_http2_client_conn_next_event(&conn->h2, &event);
        if (st == CFW_ERROR_WOULDBLOCK) {
            break;
        }
        if (st != CFW_OK) {
            return -1;
        }
        handled++;
        switch (event.kind) {
        case CFW_H2_EV_HEADERS:
            s = cfw_h2cl_stream_find(conn, event.stream_id);
            if (s != NULL) {
                cfw_h2cl_on_headers(client, conn, s, &event);
            }
            break;
        case CFW_H2_EV_DATA:
            s = cfw_h2cl_stream_find(conn, event.stream_id);
            if (s != NULL) {
                (void)cfw_h2cl_on_data(conn, s, &event);
            }
            break;
        case CFW_H2_EV_STREAM_END:
            s = cfw_h2cl_stream_find(conn, event.stream_id);
            if (s != NULL) {
                cfw_h2cl_stream_finish(conn, s, CFW_OK, 0);
            }
            break;
        case CFW_H2_EV_STREAM_RESET:
            s = cfw_h2cl_stream_find(conn, event.stream_id);
            if (s != NULL) {
                cfw_h2cl_stream_fail(conn, s, CFW_ERROR_IO,
                                     event.error_code);
            }
            break;
        case CFW_H2_EV_GOAWAY:
            conn->draining = 1;
            {
                size_t i;
                for (i = 0; i < conn->stream_count; i++) {
                    cfw_h2cl_stream_t *t = &conn->streams[i];
                    if (!t->used) {
                        continue;
                    }
                    if (t->stream_id == 0 ||
                        t->stream_id > event.last_stream_id) {
                        cfw_h2cl_stream_fail(conn, t,
                                             CFW_ERROR_UNAVAILABLE, 0);
                    }
                }
            }
            break;
        case CFW_H2_EV_SEND_WINDOW:
            break; /* send progress retries every service pass */
        case CFW_H2_EV_ERROR:
        default:
            return -1;
        }
    }
    return handled;
}

/* ------------------------------------------------------------------ */
/* Connection lifecycle                                                */
/* ------------------------------------------------------------------ */

/* Releases all conn resources without invoking done callbacks —
 * used by destroy for abandoned requests and for conn teardown after
 * its streams have already been failed. */
static void cfw_h2cl_conn_release(cfw_http2_client_t *client,
                                  cfw_h2cl_conn_t *conn)
{
    size_t i;

    if (conn->registered) {
        (void)cfw_pollset_remove(client->pollset, conn->handle);
        conn->registered = 0;
    }
    conn->interest = 0;
    if (conn->tls != NULL) {
        /* Best-effort close_notify; the h2 conn below still owns the
         * borrowed fd until cfw_http2_client_conn_free runs. */
        (void)cfw_tls_shutdown(conn->tls);
        cfw_tls_conn_destroy(conn->tls);
        conn->tls = NULL;
    }
    if (conn->h2_active) {
        cfw_http2_client_conn_free(&conn->h2);
        conn->h2_active = 0;
    } else {
        cfw_fd_close(&conn->fd);
    }
    cfw_fd_init(&conn->fd);
    if (conn->streams != NULL) {
        for (i = 0; i < conn->stream_count; i++) {
            cfw_h2cl_stream_cleanup(&conn->streams[i]);
        }
        free(conn->streams);
    }
    free(conn->key_host);
    memset(conn, 0, sizeof(*conn));
    conn->client = client;
    cfw_fd_init(&conn->fd);
}

/* Tears down a conn that can no longer complete work: fails every
 * live stream, then releases the slot. */
static void cfw_h2cl_conn_fail_all(cfw_http2_client_t *client,
                                   cfw_h2cl_conn_t *conn,
                                   cfw_status_t status)
{
    size_t i;

    /* Snapshot the failure context for tests before the conn (and
     * its h2 state) is released. */
    client->debug_have_fail = 1;
    client->debug_fail_status = status;
    client->debug_conn_state = (int)conn->state;
    client->debug_h2_state = conn->h2.state;
    client->debug_fail_flags = 0u;
    if (conn->h2.failed) {
        client->debug_fail_flags |= 1u;
    }
    if (conn->h2.input_closed) {
        client->debug_fail_flags |= 2u;
    }
    if (cfw_http2_client_conn_is_closed(&conn->h2)) {
        client->debug_fail_flags |= 4u;
    }
    if (!conn->h2_active) {
        client->debug_fail_flags |= 8u;
    }
    if (conn->draining) {
        client->debug_fail_flags |= 16u;
    }
    if (conn->sink_paused) {
        client->debug_fail_flags |= 32u;
    }
    if (conn->h2.goaway_received) {
        client->debug_fail_flags |= 64u;
    }

    for (i = 0; i < conn->stream_count; i++) {
        cfw_h2cl_stream_t *s = &conn->streams[i];
        if (s->used) {
            cfw_h2cl_stream_finish(conn, s, status, 0);
        }
    }
    cfw_h2cl_conn_release(client, conn);
}

/* Recomputes pollset interest for the conn's current state. */
static void cfw_h2cl_conn_update_interest(cfw_http2_client_t *client,
                                          cfw_h2cl_conn_t *conn)
{
    uint32_t want = 0;

    switch (conn->state) {
    case CFW_H2CL_CONNECTING:
        want = CFW_POLL_OUT;
        break;
    case CFW_H2CL_TLS_HANDSHAKE:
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
    case CFW_H2CL_ACTIVE:
        if (conn->sink_paused) {
            /* Head-of-line sink backpressure: stop reading until
             * sink_resume; queued outbound still flushes. */
            want = 0;
        } else {
            want = CFW_POLL_IN;
        }
        if (cfw_http2_client_conn_pending_out(&conn->h2) != 0) {
            want |= CFW_POLL_OUT;
        } else {
            /* Outbound work may exist without queued bytes yet:
             * unopened streams, unsent bodies, stalled sources. */
            size_t i;
            for (i = 0; i < conn->stream_count; i++) {
                cfw_h2cl_stream_t *s = &conn->streams[i];
                if (s->used && !s->request_end_sent &&
                    !s->body_source_paused) {
                    want |= CFW_POLL_OUT;
                    break;
                }
            }
        }
        if (conn->tls != NULL) {
            if (cfw_tls_conn_want_read(conn->tls)) {
                want |= CFW_POLL_IN;
            }
            if (cfw_tls_conn_want_write(conn->tls)) {
                want |= CFW_POLL_OUT;
            }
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

static int cfw_h2cl_addr_equal(const cfw_addr_t *a, const cfw_addr_t *b)
{
    return a->length == b->length &&
           memcmp(a->storage.opaque, b->storage.opaque, a->length) == 0;
}

static int cfw_h2cl_key_matches(const cfw_h2cl_conn_t *conn,
                                const cfw_http2_client_request_t *req)
{
    const char *h1 = conn->key_host;
    const char *h2 = req->host;
    int host_eq;

    /* Any live conn with stream capacity matches — streams attached
     * to a CONNECTING/TLS conn simply wait for activation. */
    if (!cfw_h2cl_addr_equal(&conn->key_remote, req->remote) ||
        conn->key_tls != req->tls_ctx || conn->draining ||
        conn->active_count >= conn->max_streams_per_conn) {
        return 0;
    }
    if (h1 == NULL || h2 == NULL) {
        host_eq = (h1 == h2);
    } else {
        host_eq = strcmp(h1, h2) == 0;
    }
    return host_eq;
}

/* Finds a live conn that can take another stream for `req`. */
static cfw_h2cl_conn_t *cfw_h2cl_conn_find(cfw_http2_client_t *client,
                                           const cfw_http2_client_request_t *req)
{
    size_t i;
    for (i = 0; i < client->max_connections; i++) {
        cfw_h2cl_conn_t *conn = &client->conns[i];
        if (conn->used && cfw_h2cl_key_matches(conn, req) &&
            conn->active_count < conn->max_streams_per_conn) {
            return conn;
        }
    }
    return NULL;
}

/* Creates the socket and starts the nonblocking connect.
 * *connected is set only when connect() completed synchronously —
 * the caller then drives one service pass immediately; the
 * WOULDBLOCK case waits for POLLOUT. */
static cfw_status_t cfw_h2cl_conn_connect(cfw_http2_client_t *client,
                                          cfw_h2cl_conn_t *conn,
                                          int *connected)
{
    cfw_status_t st;
    int domain;

    *connected = 0;
    domain = cfw_addr_is_ipv6(&conn->key_remote) ? AF_INET6 : AF_INET;
    st = cfw_net_socket(domain, SOCK_STREAM, 0, &conn->fd);
    if (st != CFW_OK) {
        return st;
    }
    st = cfw_net_connect(&conn->fd, &conn->key_remote);
    conn->handle = cfw_fd_get(&conn->fd);
    if (st == CFW_ERROR_WOULDBLOCK) {
        st = cfw_pollset_add(client->pollset, conn->handle,
                             CFW_POLL_OUT, conn);
        if (st != CFW_OK) {
            return st;
        }
        conn->registered = 1;
        conn->interest = CFW_POLL_OUT;
        return CFW_OK;
    }
    if (st != CFW_OK) {
        return st;
    }
    st = cfw_pollset_add(client->pollset, conn->handle,
                         CFW_POLL_IN | CFW_POLL_OUT, conn);
    if (st != CFW_OK) {
        return st;
    }
    conn->registered = 1;
    conn->interest = CFW_POLL_IN | CFW_POLL_OUT;
    *connected = 1;
    return CFW_OK;
}

/* Initializes the h2 conn over the (now-connected) socket or TLS
 * conn, queueing the client preface + SETTINGS. */
static cfw_status_t cfw_h2cl_conn_activate_h2(cfw_http2_client_t *client,
                                              cfw_h2cl_conn_t *conn)
{
    cfw_http2_client_conn_options_t h2opts;
    cfw_status_t st;

    memset(&h2opts, 0, sizeof(h2opts));
    h2opts.local_settings = client->settings;
    h2opts.max_streams = (uint32_t)client->max_streams_per_conn;
    h2opts.max_out_size = client->max_out_size;
    if (conn->tls != NULL) {
        conn->transport_user.tls = conn->tls;
        conn->transport.user = &conn->transport_user;
        conn->transport.read = cfw_h2cl_transport_read;
        conn->transport.write = cfw_h2cl_transport_write;
        conn->transport.close = cfw_h2cl_transport_close;
        h2opts.transport = &conn->transport;
    }
    /* The h2 conn takes ownership of conn->fd. */
    st = cfw_http2_client_conn_init(&conn->h2, &conn->fd, &h2opts);
    if (st != CFW_OK) {
        return st;
    }
    conn->h2_active = 1;
    conn->state = CFW_H2CL_ACTIVE;
    return CFW_OK;
}

/* Returns a free conn slot for a new connection. */
static cfw_h2cl_conn_t *cfw_h2cl_free_slot(cfw_http2_client_t *client)
{
    size_t i;
    for (i = 0; i < client->max_connections; i++) {
        if (!client->conns[i].used) {
            return &client->conns[i];
        }
    }
    return NULL;
}

/* Starts a fresh connection for a pending request: copies the reuse
 * key, connects, and attaches the request as the first stream. */
static void cfw_h2cl_conn_start(cfw_http2_client_t *client,
                                cfw_h2cl_conn_t *conn,
                                const cfw_h2cl_pending_t *pending)
{
    memset(conn, 0, sizeof(*conn));
    conn->client = client;
    conn->used = 1;
    conn->state = CFW_H2CL_CONNECTING;
    conn->key_remote = *pending->req.remote;
    conn->key_tls = pending->req.tls_ctx;
    conn->max_streams_per_conn = client->max_streams_per_conn;
    if (pending->req.host != NULL) {
        conn->key_host = (char *)malloc(strlen(pending->req.host) + 1);
        if (conn->key_host == NULL) {
            cfw_h2cl_pending_fail(pending, CFW_ERROR_NOMEM);
            return;
        }
        strcpy(conn->key_host, pending->req.host);
    }
    (void)cfw_deadline_from_now(&conn->connect_deadline,
                                client->connect_timeout);
    (void)cfw_deadline_from_now(&conn->idle_deadline,
                                client->idle_timeout);

    {
        int connected = 0;
        cfw_status_t st =
            cfw_h2cl_conn_connect(client, conn, &connected);
        if (st != CFW_OK) {
            cfw_h2cl_pending_fail(pending, st);
            cfw_h2cl_conn_release(client, conn);
            return;
        }
        cfw_h2cl_stream_attach(client, conn, pending);
        if (connected) {
            cfw_h2cl_conn_service(client, conn);
        }
    }
}

/* Assigns queued requests to stream slots: existing conns first
 * (multiplexing), then fresh connections while slots remain. */
static void cfw_h2cl_refill(cfw_http2_client_t *client)
{
    while (client->pending_count != 0) {
        cfw_h2cl_pending_t entry = cfw_h2cl_pending_pop(client);
        cfw_h2cl_conn_t *conn = cfw_h2cl_conn_find(client, &entry.req);
        cfw_h2cl_conn_t *slot;

        if (conn != NULL) {
            cfw_h2cl_stream_attach(client, conn, &entry);
            cfw_h2cl_conn_service(client, conn);
            continue;
        }
        slot = cfw_h2cl_free_slot(client);
        if (slot == NULL) {
            cfw_h2cl_pending_push_front(client, &entry);
            return;
        }
        cfw_h2cl_conn_start(client, slot, &entry);
    }
}

/* ------------------------------------------------------------------ */
/* Connection service                                                  */
/* ------------------------------------------------------------------ */

/* Fails every live stream on the conn and releases the slot — used
 * when the transport or h2 layer reports a connection-level failure
 * or the peer closed. */
static void cfw_h2cl_conn_service(cfw_http2_client_t *client,
                                  cfw_h2cl_conn_t *conn)
{
    unsigned guard;

    if (!conn->used) {
        return;
    }
    for (guard = 0; guard < CFW_H2CL_SERVICE_GUARD; guard++) {
        int progress = 0;
        size_t i;

        /* Per-stream request deadlines (queueing through final byte). */
        for (i = 0; i < conn->stream_count; i++) {
            cfw_h2cl_stream_t *s = &conn->streams[i];
            if (s->used && cfw_h2cl_deadline_is_expired(&s->deadline)) {
                cfw_h2cl_stream_fail(conn, s, CFW_ERROR_TIMEOUT, 0);
            }
        }

        if (conn->state == CFW_H2CL_CONNECTING ||
            conn->state == CFW_H2CL_TLS_HANDSHAKE) {
            if (cfw_h2cl_deadline_is_expired(&conn->connect_deadline)) {
                cfw_h2cl_conn_fail_all(client, conn, CFW_ERROR_TIMEOUT);
                return;
            }
        }

        switch (conn->state) {
        case CFW_H2CL_CONNECTING: {
            int so_error = 0;
            cfw_status_t st = cfw_net_so_error(&conn->fd, &so_error);
            if (st != CFW_OK) {
                cfw_h2cl_conn_fail_all(client, conn, st);
                return;
            }
            if (so_error != 0) {
                cfw_h2cl_conn_fail_all(client, conn, CFW_ERROR_IO);
                return;
            }
            /* kqueue reports POLL_OUT as soon as the send buffer has
             * space — possibly before a nonblocking connect() resolves,
             * with SO_ERROR still 0. getpeername fails ENOTCONN until
             * the connection is established, so it is the portable
             * completion check (epoll only signals at completion, so
             * this is a no-op there). */
            {
                cfw_addr_t peer;
                if (cfw_net_peer_addr(&conn->fd, &peer) != CFW_OK) {
                    break; /* still connecting: wait for next POLL_OUT */
                }
            }
            if (conn->key_tls != NULL) {
                conn->state = CFW_H2CL_TLS_HANDSHAKE;
                st = cfw_tls_conn_create(conn->key_tls,
                                         cfw_fd_get(&conn->fd),
                                         &conn->tls);
                if (st != CFW_OK) {
                    cfw_h2cl_conn_fail_all(client, conn, st);
                    return;
                }
                if (conn->key_host != NULL) {
                    (void)cfw_tls_conn_set_server_name(conn->tls,
                                                       conn->key_host);
                }
                st = cfw_tls_handshake(conn->tls);
                if (st == CFW_ERROR_WOULDBLOCK) {
                    break;
                }
                if (st != CFW_OK) {
                    cfw_h2cl_conn_fail_all(client, conn, st);
                    return;
                }
                /* ALPN must be "h2" or absent (prior knowledge). */
                {
                    cfw_strview_t proto;
                    st = cfw_tls_conn_alpn(conn->tls, &proto);
                    if (st == CFW_OK && proto.size != 0 &&
                        !(proto.size == 2 &&
                          memcmp(proto.data, "h2", 2) == 0)) {
                        cfw_h2cl_conn_fail_all(client, conn,
                                               CFW_ERROR_PROTOCOL);
                        return;
                    }
                }
                st = cfw_h2cl_conn_activate_h2(client, conn);
                if (st != CFW_OK) {
                    cfw_h2cl_conn_fail_all(client, conn, st);
                    return;
                }
                progress = 1;
                break;
            }
            {
                cfw_status_t st2 = cfw_h2cl_conn_activate_h2(client, conn);
                if (st2 != CFW_OK) {
                    cfw_h2cl_conn_fail_all(client, conn, st2);
                    return;
                }
                progress = 1;
            }
            break;
        }
        case CFW_H2CL_TLS_HANDSHAKE: {
            cfw_status_t st = cfw_tls_handshake(conn->tls);
            if (st == CFW_ERROR_WOULDBLOCK) {
                break;
            }
            if (st != CFW_OK) {
                cfw_h2cl_conn_fail_all(client, conn, st);
                return;
            }
            {
                cfw_strview_t proto;
                st = cfw_tls_conn_alpn(conn->tls, &proto);
                if (st == CFW_OK && proto.size != 0 &&
                    !(proto.size == 2 && memcmp(proto.data, "h2", 2) == 0)) {
                    cfw_h2cl_conn_fail_all(client, conn,
                                           CFW_ERROR_PROTOCOL);
                    return;
                }
            }
            st = cfw_h2cl_conn_activate_h2(client, conn);
            if (st != CFW_OK) {
                cfw_h2cl_conn_fail_all(client, conn, st);
                return;
            }
            progress = 1;
            break;
        }
        case CFW_H2CL_ACTIVE: {
            size_t pending_before;
            size_t pending_after;
            int events;
            cfw_status_t fst;

            if (!conn->h2_active ||
                cfw_http2_client_conn_is_closed(&conn->h2)) {
                cfw_h2cl_conn_fail_all(client, conn, CFW_ERROR_IO);
                return;
            }
            pending_before =
                cfw_http2_client_conn_pending_out(&conn->h2);
            events = cfw_h2cl_conn_pump_events(client, conn);
            if (events < 0 ||
                conn->h2.input_closed || conn->h2.failed ||
                cfw_http2_client_conn_is_closed(&conn->h2)) {
                cfw_h2cl_conn_fail_all(client, conn, CFW_ERROR_IO);
                return;
            }
            if (events > 0) {
                progress = 1;
            }
            /* GOAWAY + drained streams: no new work will arrive. */
            if (conn->draining && conn->active_count == 0 &&
                !conn->h2.close_after_write) {
                cfw_http2_client_conn_close_after_write(&conn->h2);
            }
            if (cfw_h2cl_conn_send_all(conn)) {
                progress = 1;
            }
            fst = cfw_http2_client_conn_flush(&conn->h2);
            if (fst != CFW_OK && fst != CFW_ERROR_WOULDBLOCK) {
                cfw_h2cl_conn_fail_all(client, conn, fst);
                return;
            }
            pending_after = cfw_http2_client_conn_pending_out(&conn->h2);
            if (pending_after < pending_before) {
                progress = 1;
            }
            if (conn->h2.close_after_write &&
                cfw_http2_client_conn_is_closed(&conn->h2)) {
                cfw_h2cl_conn_release(client, conn);
                return;
            }
            if (!progress) {
                break;
            }
            continue;
        }
        }
        if (!progress) {
            break;
        }
    }
    cfw_h2cl_conn_update_interest(client, conn);
}

/* ------------------------------------------------------------------ */
/* Pending queue                                                       */
/* ------------------------------------------------------------------ */

static void cfw_h2cl_pending_push(cfw_http2_client_t *client,
                                  const cfw_h2cl_pending_t *entry)
{
    size_t idx = (client->pending_head + client->pending_count) %
                 client->max_pending;
    client->pending[idx] = *entry;
    client->pending_count++;
}

static void cfw_h2cl_pending_push_front(cfw_http2_client_t *client,
                                        const cfw_h2cl_pending_t *entry)
{
    client->pending_head =
        (client->pending_head + client->max_pending - 1) %
        client->max_pending;
    client->pending[client->pending_head] = *entry;
    client->pending_count++;
}

static cfw_h2cl_pending_t cfw_h2cl_pending_pop(cfw_http2_client_t *client)
{
    cfw_h2cl_pending_t entry = client->pending[client->pending_head];
    client->pending_head =
        (client->pending_head + 1) % client->max_pending;
    client->pending_count--;
    if (client->pending_count == 0) {
        client->pending_head = 0;
    }
    return entry;
}

static void cfw_h2cl_pending_fail(const cfw_h2cl_pending_t *pending,
                                  cfw_status_t status)
{
    cfw_http2_client_result_t result;

    memset(&result, 0, sizeof(result));
    result.status = status;
    if (pending->req.done != NULL) {
        pending->req.done(pending->req.user, &result);
    }
}

/* Fails queued requests whose deadline already passed. */
static void cfw_h2cl_expire_pending(cfw_http2_client_t *client)
{
    size_t i;
    size_t w = 0;

    if (client->pending_count == 0) {
        return;
    }
    {
        cfw_h2cl_pending_t *survivors = (cfw_h2cl_pending_t *)malloc(
            client->pending_count * sizeof(*survivors));
        if (survivors == NULL) {
            return; /* cannot compact; deadlines re-checked next step */
        }
        for (i = 0; i < client->pending_count; i++) {
            size_t idx =
                (client->pending_head + i) % client->max_pending;
            if (cfw_h2cl_deadline_is_expired(&client->pending[idx].deadline)) {
                cfw_h2cl_pending_fail(&client->pending[idx],
                                      CFW_ERROR_TIMEOUT);
            } else {
                survivors[w++] = client->pending[idx];
            }
        }
        client->pending_count = w;
        client->pending_head = 0;
        for (i = 0; i < w; i++) {
            client->pending[i] = survivors[i];
        }
        free(survivors);
    }
}

/* Releases ACTIVE conns whose idle deadline expired and that carry
 * no live streams. */
static void cfw_h2cl_expire_idle(cfw_http2_client_t *client)
{
    size_t i;
    for (i = 0; i < client->max_connections; i++) {
        cfw_h2cl_conn_t *conn = &client->conns[i];
        if (conn->used && conn->state == CFW_H2CL_ACTIVE &&
            conn->active_count == 0 &&
            (conn->draining ||
             cfw_h2cl_deadline_is_expired(&conn->idle_deadline))) {
            if (conn->h2_active && !conn->h2.close_after_write) {
                cfw_http2_client_conn_close_after_write(&conn->h2);
                (void)cfw_http2_client_conn_flush(&conn->h2);
            }
            if (!conn->h2_active ||
                cfw_http2_client_conn_is_closed(&conn->h2)) {
                cfw_h2cl_conn_release(client, conn);
            }
        }
    }
}

/* Expires in-flight streams and stalled connects. Runs in step()
 * before polling so deadlines are enforced even when a conn sees no
 * readiness events. */
static void cfw_h2cl_expire_active(cfw_http2_client_t *client)
{
    size_t i;
    size_t j;

    for (i = 0; i < client->max_connections; i++) {
        cfw_h2cl_conn_t *conn = &client->conns[i];
        int conn_expired = 0;
        if (!conn->used) {
            continue;
        }
        if ((conn->state == CFW_H2CL_CONNECTING ||
             conn->state == CFW_H2CL_TLS_HANDSHAKE) &&
            cfw_h2cl_deadline_is_expired(&conn->connect_deadline)) {
            conn_expired = 1;
        }
        for (j = 0; j < conn->stream_count; j++) {
            cfw_h2cl_stream_t *s = &conn->streams[j];
            if (s->used &&
                cfw_h2cl_deadline_is_expired(&s->deadline)) {
                cfw_h2cl_stream_fail(conn, s, CFW_ERROR_TIMEOUT, 0);
            }
        }
        if (conn_expired) {
            cfw_h2cl_conn_fail_all(client, conn, CFW_ERROR_TIMEOUT);
        } else if (conn->active_count == 0 &&
                   conn->state != CFW_H2CL_ACTIVE) {
            /* Every stream failed before the conn came up. */
            cfw_h2cl_conn_release(client, conn);
        }
    }
}

/* Computes the per-request deadline from the request override or
 * the client default. */
static cfw_status_t cfw_h2cl_deadline_for(
    cfw_http2_client_t *client,
    const cfw_http2_client_request_t *req, cfw_timepoint_t *deadline)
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

/* ------------------------------------------------------------------ */
/* Public API                                                          */
/* ------------------------------------------------------------------ */

cfw_status_t cfw_http2_client_create(
    cfw_http2_client_t **client, const cfw_http2_client_options_t *options)
{
    cfw_http2_client_t *created;
    cfw_http2_client_options_t opts;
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
        opts.max_connections = CFW_H2CL_DEFAULT_MAX_CONNECTIONS;
    }
    if (opts.max_streams_per_conn == 0) {
        opts.max_streams_per_conn = CFW_H2CL_DEFAULT_MAX_STREAMS_PER_CONN;
    }
    if (opts.max_pending == 0) {
        opts.max_pending = CFW_H2CL_DEFAULT_MAX_PENDING;
    }
    if (opts.max_head_size == 0) {
        opts.max_head_size = CFW_H2CL_DEFAULT_MAX_HEAD;
    }
    if (opts.max_body_size == 0) {
        opts.max_body_size = CFW_H2CL_DEFAULT_MAX_BODY;
    }
    if (opts.connect_timeout.nanoseconds == 0) {
        if (cfw_duration_from_millis(CFW_H2CL_DEFAULT_CONNECT_TIMEOUT_MS,
                                     &opts.connect_timeout) != CFW_OK) {
            return CFW_ERROR_INTERNAL;
        }
    }
    if (opts.request_timeout.nanoseconds == 0) {
        if (cfw_duration_from_millis(CFW_H2CL_DEFAULT_REQUEST_TIMEOUT_MS,
                                     &opts.request_timeout) != CFW_OK) {
            return CFW_ERROR_INTERNAL;
        }
    }
    if (opts.idle_timeout.nanoseconds == 0) {
        if (cfw_duration_from_millis(CFW_H2CL_DEFAULT_IDLE_TIMEOUT_MS,
                                     &opts.idle_timeout) != CFW_OK) {
            return CFW_ERROR_INTERNAL;
        }
    }
    if (opts.max_out_size == 0) {
        opts.max_out_size = CFW_H2CL_DEFAULT_MAX_OUT;
    }

    created = (cfw_http2_client_t *)calloc(1, sizeof(*created));
    if (created == NULL) {
        return CFW_ERROR_NOMEM;
    }
    st = cfw_pollset_create(&created->pollset);
    if (st != CFW_OK) {
        free(created);
        return st;
    }
    created->max_connections = opts.max_connections;
    created->max_streams_per_conn = opts.max_streams_per_conn;
    created->max_pending = opts.max_pending;
    created->max_head_size = opts.max_head_size;
    created->max_body_size = opts.max_body_size;
    created->connect_timeout = opts.connect_timeout;
    created->request_timeout = opts.request_timeout;
    created->idle_timeout = opts.idle_timeout;
    created->settings = opts.settings;
    /* Clients never accept pushed streams. */
    created->settings.enable_push = 0;
    created->max_out_size = opts.max_out_size;
    atomic_init(&created->stopping, 0);

    created->conns = (cfw_h2cl_conn_t *)calloc(opts.max_connections,
                                               sizeof(*created->conns));
    created->pending = (cfw_h2cl_pending_t *)calloc(
        opts.max_pending, sizeof(*created->pending));
    created->events = (cfw_poll_event_t *)calloc(
        opts.max_connections, sizeof(*created->events));
    if (created->conns == NULL || created->pending == NULL ||
        created->events == NULL) {
        cfw_http2_client_destroy(created);
        return CFW_ERROR_NOMEM;
    }
    for (i = 0; i < opts.max_connections; i++) {
        cfw_fd_init(&created->conns[i].fd);
        created->conns[i].client = created;
    }
    *client = created;
    return CFW_OK;
}

void cfw_http2_client_destroy(cfw_http2_client_t *client)
{
    size_t i;

    if (client == NULL) {
        return;
    }
    if (client->conns != NULL) {
        for (i = 0; i < client->max_connections; i++) {
            if (client->conns[i].used) {
                cfw_h2cl_conn_release(client, &client->conns[i]);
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

/* Validates the :path-bearing target: non-empty, no CTL/whitespace,
 * and a form cfw_h2cl_path_for accepts. */
static int cfw_h2cl_target_valid(const char *target)
{
    const unsigned char *p = (const unsigned char *)target;
    cfw_strview_t path;
    cfw_http2_client_request_t req;

    if (target == NULL || target[0] == '\0') {
        return 0;
    }
    while (*p != '\0') {
        if (*p <= 0x20 || *p == 0x7f) {
            return 0;
        }
        p++;
    }
    memset(&req, 0, sizeof(req));
    req.target = target;
    return cfw_h2cl_path_for(&req, &path) == CFW_OK;
}

cfw_status_t cfw_http2_client_perform(
    cfw_http2_client_t *client, const cfw_http2_client_request_t *request)
{
    cfw_h2cl_pending_t entry;
    size_t i;

    if (client == NULL || request == NULL) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    if (atomic_load_explicit(&client->stopping, memory_order_acquire) !=
        0) {
        return CFW_ERROR_UNAVAILABLE;
    }
    if (request->remote == NULL || request->done == NULL ||
        request->target == NULL ||
        cfw_http_method_name(request->method) == NULL ||
        !cfw_h2cl_target_valid(request->target)) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    if ((request->body != NULL && request->body_size == 0) ||
        (request->body == NULL && request->body_size != 0) ||
        (request->body != NULL && request->body_source != NULL)) {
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
    if (request->header_count >
        (SIZE_MAX / sizeof(cfw_hpack_header_t)) - 8) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    for (i = 0; i < request->header_count; i++) {
        if (request->headers[i].name.data == NULL ||
            request->headers[i].name.size == 0 ||
            cfw_h2cl_name_is_forbidden(&request->headers[i].name)) {
            return CFW_ERROR_INVALID_ARGUMENT;
        }
    }
    if (client->pending_count >= client->max_pending) {
        return CFW_ERROR_OVERFLOW;
    }

    memset(&entry, 0, sizeof(entry));
    entry.req = *request;
    if (cfw_h2cl_deadline_for(client, request, &entry.deadline) !=
        CFW_OK) {
        return CFW_ERROR_INTERNAL;
    }
    cfw_h2cl_pending_push(client, &entry);
    return CFW_OK;
}

cfw_status_t cfw_http2_client_step(cfw_http2_client_t *client,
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

    cfw_h2cl_expire_pending(client);
    cfw_h2cl_expire_active(client);
    cfw_h2cl_expire_idle(client);
    cfw_h2cl_refill(client);

    /* Wait deadline: caller's, the ~100 ms stop-observation slice,
     * and the earliest live deadline so expiries fire on time. */
    {
        cfw_duration_t slice_dur;
        cfw_timepoint_t now;
        if (cfw_duration_from_millis(CFW_H2CL_POLL_SLICE_MS,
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
    {
        int have_earliest = 0;
        cfw_timepoint_t earliest = {0};
        for (i = 0; i < client->max_connections; i++) {
            cfw_h2cl_conn_t *conn = &client->conns[i];
            size_t j;
            int cmp = 0;
            if (!conn->used) {
                continue;
            }
            for (j = 0; j < conn->stream_count; j++) {
                cfw_h2cl_stream_t *s = &conn->streams[j];
                if (!s->used) {
                    continue;
                }
                if (!have_earliest ||
                    (cfw_timepoint_compare(&s->deadline, &earliest,
                                           &cmp) == CFW_OK &&
                     cmp < 0)) {
                    earliest = s->deadline;
                    have_earliest = 1;
                }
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
            cfw_h2cl_conn_t *conn = &client->conns[j];
            if (conn->used && conn->handle == events[i].handle) {
                cfw_h2cl_conn_service(client, conn);
                break;
            }
        }
    }
    cfw_h2cl_refill(client);
    return CFW_OK;
}

cfw_status_t cfw_http2_client_run(cfw_http2_client_t *client)
{
    cfw_status_t st;

    if (client == NULL) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    while (atomic_load_explicit(&client->stopping,
                                memory_order_acquire) == 0) {
        st = cfw_http2_client_step(client, NULL);
        if (st != CFW_OK) {
            return st;
        }
    }
    return CFW_OK;
}

void cfw_http2_client_sink_resume(cfw_http2_client_t *client)
{
    size_t i;
    size_t j;

    if (client == NULL) {
        return;
    }
    for (i = 0; i < client->max_connections; i++) {
        cfw_h2cl_conn_t *conn = &client->conns[i];
        if (!conn->used || !conn->sink_paused) {
            continue;
        }
        for (j = 0; j < conn->stream_count; j++) {
            cfw_h2cl_stream_t *s = &conn->streams[j];
            cfw_status_t st;
            if (!s->used || !s->sink_hold_valid) {
                continue;
            }
            /* Retry the held chunk verbatim; the sink contract
             * requires WOULDBLOCK to leave all bytes unconsumed. */
            st = s->req.body_sink(s->req.body_sink_user,
                                  s->sink_hold.data,
                                  s->sink_hold.size);
            if (st == CFW_ERROR_WOULDBLOCK) {
                continue;
            }
            if (st != CFW_OK) {
                cfw_h2cl_stream_fail(conn, s, st, 0);
                continue;
            }
            s->body_bytes += s->sink_hold.size;
            cfw_buffer_clear(&s->sink_hold);
            s->sink_hold_valid = 0;
            s->sink_paused = 0;
        }
        /* Clear the conn pause once no stream still holds a chunk. */
        conn->sink_paused = 0;
        for (j = 0; j < conn->stream_count; j++) {
            if (conn->streams[j].used &&
                conn->streams[j].sink_hold_valid) {
                conn->sink_paused = 1;
                break;
            }
        }
        cfw_h2cl_conn_service(client, conn);
    }
}

void cfw_http2_client_source_resume(cfw_http2_client_t *client)
{
    size_t i;
    size_t j;

    if (client == NULL) {
        return;
    }
    for (i = 0; i < client->max_connections; i++) {
        cfw_h2cl_conn_t *conn = &client->conns[i];
        int any = 0;
        if (!conn->used) {
            continue;
        }
        for (j = 0; j < conn->stream_count; j++) {
            cfw_h2cl_stream_t *s = &conn->streams[j];
            if (s->used && s->body_source_paused) {
                s->body_source_paused = 0;
                any = 1;
            }
        }
        if (any) {
            cfw_h2cl_conn_service(client, conn);
        }
    }
}

void cfw_http2_client_stop(cfw_http2_client_t *client)
{
    if (client == NULL) {
        return;
    }
    atomic_store_explicit(&client->stopping, 1, memory_order_release);
}

int cfw_http2_client_is_stopping(const cfw_http2_client_t *client)
{
    return client != NULL &&
           atomic_load_explicit(&client->stopping,
                                memory_order_acquire) != 0;
}

size_t cfw_http2_client_active(const cfw_http2_client_t *client)
{
    return client != NULL ? client->active : 0;
}

size_t cfw_http2_client_pending(const cfw_http2_client_t *client)
{
    return client != NULL ? client->pending_count : 0;
}

void cfw_h2cl_debug_last_fail(const cfw_http2_client_t *client,
                              cfw_h2cl_debug_fail_t *out)
{
    if (out == NULL) {
        return;
    }
    memset(out, 0, sizeof(*out));
    if (client == NULL || !client->debug_have_fail) {
        return;
    }
    out->status = client->debug_fail_status;
    out->conn_state = client->debug_conn_state;
    out->h2_state = client->debug_h2_state;
    out->flags = client->debug_fail_flags;
}
