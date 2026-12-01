/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#include "private/platform_detect.h"

#if CFW_PLATFORM_WINDOWS
    /* Must precede every CRT header: the strcpy call sites below copy
     * into malloc(strlen(src) + 1) destinations, so the "safe" CRT
     * variants would only fork the call sites for no safety gain. */
    #ifndef _CRT_SECURE_NO_WARNINGS
        #define _CRT_SECURE_NO_WARNINGS
    #endif
#endif

#include <cfw/http_proxy.h>

#include "private/http_fields.h"

#include <cfw/buffer.h>
#include <cfw/fd.h>
#include <cfw/http1_conn.h>
#include <cfw/http2_client.h>
#include <cfw/net.h>
#include <cfw/pollset.h>
#include <cfw/strview.h>
#include <cfw/time.h>

#if CFW_PLATFORM_WINDOWS
    #include <winsock2.h>
#else
    #include <sys/socket.h>
#endif
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Same pattern as cfw_atomic_int in cfw/server.h: std::atomic<int> is
 * layout-compatible for C++ consumers. */
#ifdef __cplusplus
    #include <atomic>
    typedef std::atomic<int> cfw_hp_stop_flag_t;
#else
    #include <stdatomic.h>
    typedef atomic_int cfw_hp_stop_flag_t;
#endif

#define CFW_HP_MAX_EVENTS 128u
#define CFW_HP_DEFAULT_MAX_CONNECTIONS 128u
#define CFW_HP_DEFAULT_MAX_REQUEST_BODY (1024u * 1024u)
#define CFW_HP_DEFAULT_OUT_BUFFER (256u * 1024u)
#define CFW_HP_DEFAULT_HEAD_SIZE 16384u
#define CFW_HP_DEFAULT_PENDING_SIZE (256u * 1024u)
#define CFW_HP_DEFAULT_IDLE_TIMEOUT_MS 30000LL
#define CFW_HP_DEFAULT_STEP_QUANTUM_MS 10LL
#define CFW_HP_MAX_UPSTREAMS 64u
#define CFW_HP_REQ_STREAM_PAUSE_BYTES (64u * 1024u)
#define CFW_HP_LISTENER_TOKEN ((void *)(intptr_t)1)
#define CFW_HP_CONN_TOKEN ((void *)(intptr_t)2)
#define CFW_HP_TUNNEL_TOKEN ((void *)(intptr_t)3)

typedef enum {
    CFW_HP_FREE = 0,
    /* Waiting for / consuming request events; no upstream request. */
    CFW_HP_READING,
    /* Request forwarded; waiting for the async done callback. */
    CFW_HP_UPSTREAM,
    /* Downstream conn died while upstream was in flight; the slot is
     * retained only so the done callback can release staging. */
    CFW_HP_ORPHAN,
    /* Response buffered; draining the output queue. */
    CFW_HP_WRITING,
    /* Response fully accepted for write; close after drain. */
    CFW_HP_DONE_CLOSE,
    /* Upstream response head sent downstream; body chunks stream
     * through resp staging until stream_done (ADR 0097). */
    CFW_HP_STREAMING,
    /* Upgraded-connection tunnel (ADR 0102): a downstream Upgrade
     * request received a 101; raw bidirectional splice until either
     * leg closes. Long-lived: exempt from idle_timeout. */
    CFW_HP_TUNNEL,
    /* Response fully written but the downstream request body is
     * still arriving (early upstream response, ADR 0100): discard
     * body events until MESSAGE_DONE so keep-alive framing stays
     * intact, then reuse or close through the normal path. */
    CFW_HP_DRAIN
} cfw_hp_state_t;

typedef struct cfw_hp_conn {
    cfw_http_proxy_t *proxy;
    cfw_http1_conn_t http;
    cfw_hp_state_t state;
    int used;
    intptr_t poll_handle;
    int poll_registered;
    /* Downstream TLS (ADR 0058): tls borrows http.fd; transport
     * routes http1_conn I/O through cfw_tls_read/write. Both live
     * for the conn's life so http.transport stays valid. */
    cfw_tls_conn_t *tls;
    cfw_http1_transport_t transport;
    cfw_addr_t peer;
    char peer_text[48];
    int have_peer_text;
    int req_keep_alive;
    cfw_timepoint_t last_active;
    /* Request staging, valid from HEAD until the done callback. */
    cfw_http_method_t method;
    cfw_http_version_t req_version;
    int head_staged;
    char *target;
    cfw_http_header_t *headers;
    size_t header_count;
    char *hdr_mem;
    size_t hdr_mem_size;
    cfw_buffer_t req_body;
    /* Streaming request relay (ADR 0100): req_body is the decoded
     * downstream body queue not yet consumed by the async client's
     * body_source; req_body_pos is the read offset. req_streaming
     * marks an upstream request dispatched at HEAD with a pull body;
     * req_body_done is set at downstream MESSAGE_DONE or body failure
     * (source-side "no more data"); req_body_eof records that
     * MESSAGE_DONE was actually observed; req_body_total counts all
     * decoded downstream body bytes against max_request_body_size;
     * req_body_drain marks the post-response discard mode for an
     * incompletely received request body; req_body_failed records a
     * downstream body/protocol failure that must fail the upstream
     * request. */
    size_t req_body_pos;
    uint64_t req_body_total;
    int req_streaming;
    int req_body_done;
    int req_body_eof;
    int req_body_drain;
    int req_body_failed;
    int req_body_paused;
    uint32_t req_body_error;
    cfw_http_message_framing_t req_framing;
    /* Response: serialized head + body/staged stream bytes, drained
     * from resp_pos. */
    cfw_buffer_t resp;
    size_t resp_pos;
    /* Streaming relay state (ADR 0097): set when the upstream head
     * was serialized; stream_done when the upstream body completed
     * and terminal framing was appended. stream_chunked selects
     * downstream TE: chunked re-encoding; stream_close_delimit is
     * the HTTP/1.0 downstream fallback (raw body + connection:
     * close). */
    int stream_active;
    int stream_done;
    int stream_chunked;
    int stream_close_delimit;
    /* h2 upstreams can legally emit DATA on responses that forbid a
     * body (HEAD, 1xx, 204, 304); discard it instead of serializing
     * framing-less bytes downstream (ADR 0112). */
    int stream_discard_body;
    size_t upstream_idx;
    /* Upgrade tunnel (ADR 0102): upgrade_proto is the owned copy of
     * the downstream Upgrade header value, kept alive until the
     * upstream request completes (the async client reads it while
     * sending). On a 101 the detached upstream transport moves here:
     * up_fd/up_tls are the write/read leg, tun_up queues
     * downstream->upstream bytes (seeded with the async client's
     * pending buffer plus parser leftovers), and conn->resp/resp_pos
     * double as the upstream->downstream staging queue after the
     * serialized 101 head drains. tun_up_eof/tun_dn_eof mark each
     * read side closed; tun_head_pending keeps the 101 head in resp
     * ahead of tunneled data. up_registered/up_poll_handle track the
     * second pollset registration for the upstream fd. */
    char *upgrade_proto;
    cfw_fd_t up_fd;
    cfw_tls_conn_t *up_tls;
    int up_registered;
    intptr_t up_poll_handle;
    cfw_buffer_t tun_up;
    size_t tun_up_pos;
    int tun_up_eof;
    int tun_dn_eof;
    int tun_head_pending;
} cfw_hp_conn_t;

struct cfw_hp_upstream {
    cfw_addr_t addr;
    char *host;
    cfw_tls_ctx_t *tls_ctx;
    /* In-flight requests on this upstream (least-connections
     * scheduling, ADR 0098); loop-thread only. */
    size_t active;
    /* Reactive health (ADR 0099): consecutive transport failures
     * and the deadline until which the upstream is skipped. */
    size_t consecutive_failures;
    cfw_timepoint_t down_deadline;
    /* Active probes (ADR 0101): owner back-pointer so the async done
     * callback can recover the proxy, next eligible dispatch, and
     * in-flight marker (at most one probe per upstream). */
    struct cfw_http_proxy *owner;
    cfw_timepoint_t probe_deadline;
    int probe_inflight;
    /* ADR 0112: nonzero routes this upstream's requests through the
     * shared cfw_http2_client_t instead of the h1 async client. */
    int use_h2;
};

struct cfw_http_proxy {
    cfw_pollset_t *pollset;
    cfw_fd_t listener;
    int listening;
    int listener_registered;
    cfw_hp_conn_t *conns;
    size_t max_connections;
    size_t conn_count;
    struct cfw_hp_upstream *upstreams;
    size_t upstream_count;
    size_t next_upstream;
    int least_connections;
    size_t upstream_failure_threshold;
    cfw_duration_t upstream_retry_cooldown;
    cfw_tls_ctx_t *tls_ctx;
    cfw_http_async_client_t *client;
    /* Shared HTTP/2 upstream client (ADR 0112); NULL when no
     * upstream sets use_http2. */
    cfw_http2_client_t *client_h2;
    cfw_http_async_options_t client_options;
    uint64_t max_request_body_size;
    size_t out_buffer_size;
    /* Active health probes (ADR 0101); health_check_path NULL
     * disables. Owned copy of options.health_check_path. */
    char *health_check_path;
    cfw_duration_t health_check_interval;
    cfw_duration_t health_check_timeout;
    cfw_http1_server_options_t http_opts;
    cfw_duration_t idle_timeout;
    cfw_duration_t step_quantum;
    uint16_t port;
    cfw_hp_stop_flag_t stopping;
};

/* Wakes every paused upstream body source across both client
 * protocols (ADR 0112): the h1 async client always exists; the h2
 * client only when an upstream opted in. */
static void cfw_hp_source_resume_all(cfw_http_proxy_t *proxy)
{
    if (proxy->client != NULL) {
        cfw_http_async_source_resume(proxy->client);
    }
    if (proxy->client_h2 != NULL) {
        cfw_http2_client_source_resume(proxy->client_h2);
    }
}

/* Same for response-body sinks paused on downstream backpressure. */
static void cfw_hp_sink_resume_all(cfw_http_proxy_t *proxy)
{
    if (proxy->client != NULL) {
        cfw_http_async_sink_resume(proxy->client);
    }
    if (proxy->client_h2 != NULL) {
        cfw_http2_client_sink_resume(proxy->client_h2);
    }
}

/* ------------------------------------------------------------------ */
/* Small helpers                                                       */
/* ------------------------------------------------------------------ */

/* Case-insensitive strview == C-string compare. */
static int cfw_hp_name_is(const cfw_strview_t *sv, const char *lit)
{
    size_t i;
    size_t n = strlen(lit);
    if (sv->size != n || sv->data == NULL) {
        return 0;
    }
    for (i = 0; i < n; i++) {
        unsigned char a = (unsigned char)sv->data[i];
        unsigned char b = (unsigned char)lit[i];
        if (a >= 'A' && a <= 'Z') {
            a = (unsigned char)(a - 'A' + 'a');
        }
        if (a != b) {
            return 0;
        }
    }
    return 1;
}

/* Case-insensitive strview == strview compare. */
static int cfw_hp_sv_eq_nocase(const cfw_strview_t *a,
                               const cfw_strview_t *b)
{
    size_t i;
    if (a->size != b->size) {
        return 0;
    }
    if (a->size == 0) {
        return 1;
    }
    if (a->data == NULL || b->data == NULL) {
        return 0;
    }
    for (i = 0; i < a->size; i++) {
        unsigned char x = (unsigned char)a->data[i];
        unsigned char y = (unsigned char)b->data[i];
        if (x >= 'A' && x <= 'Z') {
            x = (unsigned char)(x - 'A' + 'a');
        }
        if (y >= 'A' && y <= 'Z') {
            y = (unsigned char)(y - 'A' + 'a');
        }
        if (x != y) {
            return 0;
        }
    }
    return 1;
}

/* Hop-by-hop + framework-managed headers stripped from forwarded
 * requests (same managed set the async client enforces, plus
 * X-Forwarded-For which is synthesized). */
static int cfw_hp_strip_request_header(const cfw_strview_t *name)
{
    static const char *const names[] = {
        "host", "user-agent", "content-length", "connection",
        "keep-alive", "proxy-connection", "proxy-authenticate",
        "proxy-authorization", "transfer-encoding", "upgrade",
        "te", "trailer", "expect", "x-forwarded-for",
    };
    size_t i;
    for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        if (cfw_hp_name_is(name, names[i])) {
            return 1;
        }
    }
    return 0;
}

/* Hop-by-hop headers stripped from proxied responses.
 * content-length and host are handled separately. */
static int cfw_hp_strip_response_header(const cfw_strview_t *name)
{
    static const char *const names[] = {
        "connection", "keep-alive", "proxy-authenticate",
        "proxy-authorization", "transfer-encoding", "upgrade",
        "te", "trailer",
    };
    size_t i;
    for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        if (cfw_hp_name_is(name, names[i])) {
            return 1;
        }
    }
    return 0;
}

/* True when `name` appears as a comma-separated token in the header
 * `value` (shared by the h1 block scan and the h2 HPACK scan). */
static int cfw_hp_value_has_token(const cfw_strview_t *value,
                                  const cfw_strview_t *name)
{
    size_t i = 0;
    while (i < value->size) {
        size_t start;
        size_t end;
        cfw_strview_t tok;
        while (i < value->size &&
               (value->data[i] == ' ' || value->data[i] == '\t')) {
            i++;
        }
        start = i;
        while (i < value->size && value->data[i] != ',') {
            i++;
        }
        end = i;
        while (end > start &&
               (value->data[end - 1] == ' ' ||
                value->data[end - 1] == '\t')) {
            end--;
        }
        if (i < value->size) {
            i++; /* consume comma */
        }
        if (end <= start) {
            continue;
        }
        tok.data = value->data + start;
        tok.size = end - start;
        if (cfw_hp_sv_eq_nocase(&tok, name)) {
            return 1;
        }
    }
    return 0;
}

/* True when `name` appears as a comma-separated token in any
 * Connection header value within the header `block`. */
static int cfw_hp_is_connection_token(const cfw_strview_t *block,
                                      const cfw_strview_t *name)
{
    size_t cursor = 0;
    int done = 0;
    cfw_http_header_t h;
    while (cfw_http_headers_next(block, &cursor, &h, &done) == CFW_OK &&
           !done) {
        if (!cfw_hp_name_is(&h.name, "connection")) {
            continue;
        }
        if (cfw_hp_value_has_token(&h.value, name)) {
            return 1;
        }
    }
    return 0;
}

/* h2 counterpart of cfw_hp_is_connection_token: scans the decoded
 * HPACK field list for Connection tokens. RFC 9113 forbids
 * connection-specific fields, but a nonconforming upstream could
 * still emit them — the downstream head must not forward them. */
static int cfw_hp_h2_is_connection_token(
    const cfw_hpack_header_t *headers, size_t header_count,
    const cfw_strview_t *name)
{
    size_t i;
    for (i = 0; i < header_count; i++) {
        if (!cfw_hp_name_is(&headers[i].name, "connection")) {
            continue;
        }
        if (cfw_hp_value_has_token(&headers[i].value, name)) {
            return 1;
        }
    }
    return 0;
}

/* RFC 9110 token character check (same set the async client
 * enforces for upgrade_protocol, ADR 0102). */
static int cfw_hp_token_char(unsigned char c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
           (c >= '0' && c <= '9') || c == '!' || c == '#' ||
           c == '$' || c == '%' || c == '&' || c == '\'' ||
           c == '*' || c == '+' || c == '-' || c == '.' || c == '^' ||
           c == '_' || c == '`' || c == '|' || c == '~';
}

/* Detects an Upgrade request (ADR 0102): an Upgrade header whose
 * value is a valid token AND a Connection header listing the
 * "upgrade" token (RFC 9110 §7.8). Returns an owned NUL-terminated
 * copy of the Upgrade value, or NULL when the request is not a
 * well-formed upgrade — such requests take the normal path with the
 * hop-by-hop headers stripped as usual. */
static char *cfw_hp_request_upgrade(const cfw_http_request_head_t *head)
{
    cfw_strview_t up_name;
    cfw_strview_t up_value = {0};
    int have_upgrade = 0;
    size_t cursor = 0;
    int done = 0;
    cfw_http_header_t h;
    char *out;
    size_t i;

    if (cfw_strview_from_cstr(&up_name, "upgrade") != CFW_OK) {
        return NULL;
    }
    while (cfw_http_headers_next(&head->headers, &cursor, &h,
                                 &done) == CFW_OK &&
           !done) {
        if (cfw_hp_name_is(&h.name, "upgrade") && !have_upgrade) {
            up_value = h.value;
            have_upgrade = 1;
        }
    }
    if (!have_upgrade || up_value.size == 0 || up_value.size > 64 ||
        !cfw_hp_is_connection_token(&head->headers, &up_name)) {
        return NULL;
    }
    for (i = 0; i < up_value.size; i++) {
        if (!cfw_hp_token_char((unsigned char)up_value.data[i])) {
            return NULL;
        }
    }
    out = malloc(up_value.size + 1u);
    if (out == NULL) {
        return NULL;
    }
    memcpy(out, up_value.data, up_value.size);
    out[up_value.size] = '\0';
    return out;
}

/* ------------------------------------------------------------------ */
/* Connection staging lifecycle                                         */
/* ------------------------------------------------------------------ */

static void cfw_hp_conn_clear_request(cfw_hp_conn_t *conn)
{
    free(conn->upgrade_proto);
    conn->upgrade_proto = NULL;
    free(conn->target);
    conn->target = NULL;
    free(conn->headers);
    conn->headers = NULL;
    conn->header_count = 0;
    free(conn->hdr_mem);
    conn->hdr_mem = NULL;
    conn->hdr_mem_size = 0;
    conn->head_staged = 0;
    cfw_buffer_clear(&conn->req_body);
    conn->req_body_pos = 0;
    conn->req_body_total = 0;
    conn->req_streaming = 0;
    conn->req_body_done = 0;
    conn->req_body_eof = 0;
    conn->req_body_drain = 0;
    conn->req_body_failed = 0;
    conn->req_body_paused = 0;
    conn->req_body_error = 0;
    memset(&conn->req_framing, 0, sizeof(conn->req_framing));
}

static void cfw_hp_conn_clear_response(cfw_hp_conn_t *conn)
{
    cfw_buffer_clear(&conn->resp);
    conn->resp_pos = 0;
    conn->stream_active = 0;
    conn->stream_done = 0;
    conn->stream_chunked = 0;
    conn->stream_close_delimit = 0;
    conn->stream_discard_body = 0;
}

/* Frees everything a used connection owns, drops its pollset
 * registration, and returns the slot to the free list. Per-slot
 * buffers stay allocated for reuse; they are freed at destroy. */
static void cfw_hp_conn_release(cfw_hp_conn_t *conn)
{
    if (conn->proxy != NULL && conn->poll_registered) {
        (void)cfw_pollset_remove(conn->proxy->pollset,
                                 conn->poll_handle);
        conn->poll_registered = 0;
    }
    if (conn->tls != NULL) {
        /* Best-effort close_notify; the borrowed fd is still owned by
         * conn->http and closes in cfw_http1_conn_free below. */
        (void)cfw_tls_shutdown(conn->tls);
        cfw_tls_conn_destroy(conn->tls);
        conn->tls = NULL;
    }
    cfw_http1_conn_free(&conn->http);
    free(conn->target);
    conn->target = NULL;
    free(conn->headers);
    conn->headers = NULL;
    conn->header_count = 0;
    free(conn->hdr_mem);
    conn->hdr_mem = NULL;
    conn->hdr_mem_size = 0;
    conn->head_staged = 0;
    conn->req_keep_alive = 0;
    conn->have_peer_text = 0;
    cfw_buffer_clear(&conn->req_body);
    conn->req_body_pos = 0;
    conn->req_body_total = 0;
    conn->req_streaming = 0;
    conn->req_body_done = 0;
    conn->req_body_eof = 0;
    conn->req_body_drain = 0;
    conn->req_body_failed = 0;
    conn->req_body_paused = 0;
    conn->req_body_error = 0;
    memset(&conn->req_framing, 0, sizeof(conn->req_framing));
    cfw_buffer_clear(&conn->resp);
    conn->resp_pos = 0;
    conn->stream_active = 0;
    conn->stream_done = 0;
    conn->stream_chunked = 0;
    conn->stream_close_delimit = 0;
    conn->stream_discard_body = 0;
    if (conn->used && conn->proxy != NULL) {
        conn->proxy->conn_count--;
    }
    /* Upgrade tunnel teardown (ADR 0102): drop the upstream poll
     * registration and both legs; staged bytes are discarded with
     * the conn. */
    if (conn->up_registered) {
        (void)cfw_pollset_remove(conn->proxy->pollset,
                                 conn->up_poll_handle);
        conn->up_registered = 0;
    }
    if (conn->up_tls != NULL) {
        /* Best-effort close_notify while up_fd is still open. */
        (void)cfw_tls_shutdown(conn->up_tls);
        cfw_tls_conn_destroy(conn->up_tls);
        conn->up_tls = NULL;
    }
    cfw_fd_close(&conn->up_fd);
    free(conn->upgrade_proto);
    conn->upgrade_proto = NULL;
    cfw_buffer_clear(&conn->tun_up);
    conn->tun_up_pos = 0;
    conn->tun_up_eof = 0;
    conn->tun_dn_eof = 0;
    conn->tun_head_pending = 0;
    conn->state = CFW_HP_FREE;
    conn->used = 0;
}

static void cfw_hp_conn_close(cfw_hp_conn_t *conn)
{
    cfw_hp_conn_release(conn);
}

static cfw_hp_conn_t *cfw_hp_conn_alloc(cfw_http_proxy_t *proxy)
{
    size_t i;
    for (i = 0; i < proxy->max_connections; i++) {
        if (!proxy->conns[i].used) {
            return &proxy->conns[i];
        }
    }
    return NULL;
}

/* TLS transport callbacks (ADR 0058): cfw_tls_read/cfw_tls_write
 * match the cfw_http1_transport_t signature modulo the leading conn
 * pointer — thin adapters, same as cfw_server's. */
#if CFW_HAVE_TLS
static cfw_status_t cfw_hp_tls_read(void *user, void *buf, size_t size,
                                    size_t *done)
{
    return cfw_tls_read((cfw_tls_conn_t *)user, buf, size, done);
}

static cfw_status_t cfw_hp_tls_write(void *user, const void *data,
                                     size_t size, size_t *done)
{
    return cfw_tls_write((cfw_tls_conn_t *)user, data, size, done);
}

/* Graceful-close hook (cfw_http1_transport_t.close): best-effort
 * close_notify while the borrowed fd is still open; transport.user is
 * the cfw_tls_conn_t itself here. */
static void cfw_hp_tls_close(void *user)
{
    (void)cfw_tls_shutdown((cfw_tls_conn_t *)user);
}
#endif

/* Drives the downstream TLS handshake once per service call. Returns
 * CFW_OK when the handshake is done (or absent), CFW_ERROR_WOULDBLOCK
 * while more socket I/O is needed, CFW_ERROR_IO on failure. */
static cfw_status_t cfw_hp_tls_gate(cfw_hp_conn_t *conn)
{
    cfw_status_t st;
    if (conn->tls == NULL || cfw_tls_handshake_done(conn->tls)) {
        return CFW_OK;
    }
    st = cfw_tls_handshake(conn->tls);
    if (st == CFW_OK) {
        return CFW_OK;
    }
    if (st == CFW_ERROR_WOULDBLOCK) {
        return CFW_ERROR_WOULDBLOCK;
    }
    return CFW_ERROR_IO;
}

/* ------------------------------------------------------------------ */
/* Request staging: copy + filter the downstream request head           */
/* ------------------------------------------------------------------ */

static cfw_status_t cfw_hp_stage_request(cfw_hp_conn_t *conn,
                                         const cfw_http1_event_t *event)
{
    const cfw_http_request_head_t *head = &event->head;
    const cfw_http_request_line_t *line = &head->request_line;
    size_t cursor = 0;
    int done = 0;
    cfw_http_header_t h;
    size_t count = 0;
    size_t mem_size = 0;
    cfw_strview_t xff_value = {0};
    int have_xff = 0;
    size_t pos;
    size_t idx;

    conn->method = line->method;
    conn->req_version = line->version;

    conn->target = malloc(line->target.size + 1u);
    if (conn->target == NULL) {
        return CFW_ERROR_NOMEM;
    }
    memcpy(conn->target, line->target.data, line->target.size);
    conn->target[line->target.size] = '\0';

    /* Pass 1: count kept headers, measure backing storage, capture
     * any existing X-Forwarded-For value. */
    while (cfw_http_headers_next(&head->headers, &cursor, &h, &done) ==
               CFW_OK &&
           !done) {
        if (cfw_hp_name_is(&h.name, "x-forwarded-for")) {
            xff_value = h.value;
            have_xff = 1;
            continue;
        }
        if (cfw_hp_strip_request_header(&h.name) ||
            cfw_hp_is_connection_token(&head->headers, &h.name)) {
            continue;
        }
        if (h.name.size > SIZE_MAX - h.value.size - 2u ||
            mem_size > SIZE_MAX - h.name.size - h.value.size - 2u) {
            return CFW_ERROR_OVERFLOW;
        }
        count++;
        mem_size += h.name.size + h.value.size + 2u;
    }

    /* Synthesized X-Forwarded-For appended last: existing value +
     * ", " + peer, or the peer address alone. */
    {
        const char *peer = conn->have_peer_text ? conn->peer_text : "";
        size_t peer_len = strlen(peer);
        size_t xff_len = peer_len + (have_xff ? xff_value.size + 2u : 0u);
        if (15u > SIZE_MAX - xff_len ||
            mem_size > SIZE_MAX - 15u - xff_len - 1u) {
            return CFW_ERROR_OVERFLOW;
        }
        mem_size += 15u + xff_len + 1u;
        count++;
    }

    conn->header_count = count;
    conn->hdr_mem_size = mem_size;
    if (count != 0) {
        conn->headers = calloc(count, sizeof(*conn->headers));
        conn->hdr_mem = malloc(mem_size);
        if (conn->headers == NULL || conn->hdr_mem == NULL) {
            return CFW_ERROR_NOMEM;
        }
    }

    /* Pass 2: copy kept headers, then the synthesized XFF. */
    pos = 0;
    idx = 0;
    cursor = 0;
    done = 0;
    while (cfw_http_headers_next(&head->headers, &cursor, &h, &done) ==
               CFW_OK &&
           !done) {
        char *name_dst;
        char *val_dst;
        if (cfw_hp_name_is(&h.name, "x-forwarded-for") ||
            cfw_hp_strip_request_header(&h.name) ||
            cfw_hp_is_connection_token(&head->headers, &h.name)) {
            continue;
        }
        name_dst = conn->hdr_mem + pos;
        memcpy(name_dst, h.name.data, h.name.size);
        pos += h.name.size;
        val_dst = conn->hdr_mem + pos;
        memcpy(val_dst, h.value.data, h.value.size);
        pos += h.value.size;
        conn->headers[idx].name.data = name_dst;
        conn->headers[idx].name.size = h.name.size;
        conn->headers[idx].value.data = val_dst;
        conn->headers[idx].value.size = h.value.size;
        idx++;
    }
    {
        static const char xff_name[] = "x-forwarded-for";
        const char *peer = conn->have_peer_text ? conn->peer_text : "";
        char *name_dst = conn->hdr_mem + pos;
        char *val_dst;
        memcpy(name_dst, xff_name, sizeof(xff_name) - 1u);
        pos += sizeof(xff_name) - 1u;
        val_dst = conn->hdr_mem + pos;
        if (have_xff) {
            memcpy(val_dst, xff_value.data, xff_value.size);
            pos += xff_value.size;
            memcpy(conn->hdr_mem + pos, ", ", 2u);
            pos += 2u;
        }
        memcpy(conn->hdr_mem + pos, peer, strlen(peer));
        pos += strlen(peer);
        conn->headers[idx].name.data = name_dst;
        conn->headers[idx].name.size = sizeof(xff_name) - 1u;
        conn->headers[idx].value.data = val_dst;
        conn->headers[idx].value.size = pos - (size_t)(val_dst -
                                                    conn->hdr_mem);
        idx++;
    }
    /* Upgrade passthrough detection (ADR 0102): the owned protocol
     * string feeds req.upgrade_protocol at dispatch; NULL keeps the
     * normal hop-by-hop stripping path. */
    conn->upgrade_proto = cfw_hp_request_upgrade(head);
    conn->head_staged = 1;
    return CFW_OK;
}

static void cfw_hp_update_interest(cfw_http_proxy_t *proxy,
                                   cfw_hp_conn_t *conn);

/* ------------------------------------------------------------------ */
/* Response serialization                                               */
/* ------------------------------------------------------------------ */

static cfw_status_t cfw_hp_buf_append_sv(cfw_buffer_t *buf,
                                         const cfw_strview_t *sv)
{
    if (sv->size == 0) {
        return CFW_OK;
    }
    return cfw_buffer_append(buf, sv->data, sv->size);
}

/* Writes "HTTP/x.y NNN reason\r\n" for an arbitrary status code. */
static cfw_status_t cfw_hp_status_line(cfw_buffer_t *buf,
                                       const cfw_http_version_t *ver,
                                       uint32_t code,
                                       const cfw_strview_t *reason)
{
    char line[64];
    int n = snprintf(line, sizeof(line), "HTTP/%u.%u %03u ",
                     (unsigned)ver->major, (unsigned)ver->minor,
                     (unsigned)code);
    if (n < 0 || (size_t)n >= sizeof(line)) {
        return CFW_ERROR_OVERFLOW;
    }
    if (cfw_buffer_append(buf, line, (size_t)n) != CFW_OK) {
        return CFW_ERROR_NOMEM;
    }
    if (reason != NULL &&
        cfw_buffer_append(buf, reason->data, reason->size) != CFW_OK) {
        return CFW_ERROR_NOMEM;
    }
    return cfw_buffer_append(buf, "\r\n", 2u);
}

static cfw_status_t cfw_hp_build_head_only(cfw_hp_conn_t *conn,
                                           uint32_t code,
                                           const cfw_http_version_t *ver)
{
    static const char tail[] =
        "content-length: 0\r\nconnection: close\r\n\r\n";
    cfw_buffer_clear(&conn->resp);
    conn->resp_pos = 0;
    conn->stream_active = 0;
    conn->stream_done = 0;
    conn->stream_chunked = 0;
    conn->stream_close_delimit = 0;
    conn->stream_discard_body = 0;
    /* The conn may have auto-marked close_after_write (EV_ERROR or
     * non-keep-alive MESSAGE_DONE); flush() would close the fd as
     * soon as the queue drains — including while it is still empty
     * before the first slice is queued. Clearing it here is safe:
     * req_keep_alive == 0 makes service_write close after the
     * response is fully written. */
    conn->http.close_after_write = 0;
    if (cfw_hp_status_line(&conn->resp, ver, code, NULL) != CFW_OK ||
        cfw_buffer_append(&conn->resp, tail, sizeof(tail) - 1u) !=
            CFW_OK) {
        return CFW_ERROR_NOMEM;
    }
    conn->req_keep_alive = 0;
    return CFW_OK;
}

static void cfw_hp_service_write(cfw_hp_conn_t *conn);
static void cfw_hp_conn_orphan(cfw_hp_conn_t *conn);
static void cfw_hp_tunnel_begin(cfw_hp_conn_t *conn,
                                const cfw_http_async_result_t *res);
static void cfw_hp_service_tunnel(cfw_http_proxy_t *proxy,
                                  cfw_hp_conn_t *conn);
static void cfw_hp_upstream_note_failure(cfw_http_proxy_t *proxy,
                                         struct cfw_hp_upstream *up);
static void cfw_hp_upstream_note_success(struct cfw_hp_upstream *up);

/* Serializes the downstream response head as soon as the upstream
 * head arrives (async head_sink; ADR 0097). Framing is translated,
 * not passed through: CONTENT_LENGTH upstreams get a synthesized
 * content-length; chunked/close-delimited upstreams become
 * transfer-encoding: chunked for HTTP/1.1+ downstreams, or a
 * close-delimited body (connection: close) for HTTP/1.0. */
static cfw_status_t cfw_hp_on_head(void *user,
                                   const cfw_http_response_head_t *head,
                                   const cfw_http_message_framing_t *framing)
{
    cfw_hp_conn_t *conn = user;
    cfw_http_version_t ver = conn->req_version;
    size_t cursor = 0;
    int done = 0;
    cfw_http_header_t h;
    int has_body = framing->framing != CFW_HTTP_BODY_NONE;

    if (conn->state == CFW_HP_ORPHAN) {
        return CFW_OK; /* downstream gone; discard */
    }
    cfw_buffer_clear(&conn->resp);
    conn->resp_pos = 0;
    conn->stream_active = 0;
    conn->stream_done = 0;
    conn->stream_chunked = 0;
    conn->stream_close_delimit = 0;
    conn->stream_discard_body = 0;

    if (cfw_hp_status_line(&conn->resp, &ver, head->status_code,
                           head->reason.size != 0
                               ? &head->reason
                               : NULL) != CFW_OK) {
        return CFW_ERROR_NOMEM;
    }
    while (cfw_http_headers_next(&head->headers, &cursor, &h,
                                 &done) == CFW_OK &&
           !done) {
        int strip;
        if (cfw_hp_name_is(&h.name, "content-length")) {
            /* Re-synthesized below when a body streams; preserved
             * as metadata for bodyless responses. */
            strip = has_body ? 1 : 0;
        } else if (cfw_hp_name_is(&h.name, "transfer-encoding")) {
            /* Re-framed below. */
            strip = 1;
        } else {
            strip = cfw_hp_strip_response_header(&h.name) ||
                    cfw_hp_is_connection_token(&head->headers,
                                               &h.name);
        }
        if (strip) {
            continue;
        }
        if (cfw_hp_buf_append_sv(&conn->resp, &h.name) != CFW_OK ||
            cfw_buffer_append(&conn->resp, ": ", 2u) != CFW_OK ||
            cfw_hp_buf_append_sv(&conn->resp, &h.value) != CFW_OK ||
            cfw_buffer_append(&conn->resp, "\r\n", 2u) != CFW_OK) {
            return CFW_ERROR_NOMEM;
        }
    }
    if (has_body) {
        if (framing->framing == CFW_HTTP_BODY_CONTENT_LENGTH) {
            char cl[48];
            int n = snprintf(cl, sizeof(cl),
                             "content-length: %llu\r\n",
                             (unsigned long long)
                                 framing->content_length);
            if (n < 0 || (size_t)n >= sizeof(cl) ||
                cfw_buffer_append(&conn->resp, cl, (size_t)n) !=
                    CFW_OK) {
                return CFW_ERROR_NOMEM;
            }
        } else {
            int http11 = ver.major > 1 ||
                         (ver.major == 1 && ver.minor >= 1);
            if (http11) {
                static const char te[] =
                    "transfer-encoding: chunked\r\n";
                if (cfw_buffer_append(&conn->resp, te,
                                      sizeof(te) - 1u) != CFW_OK) {
                    return CFW_ERROR_NOMEM;
                }
                conn->stream_chunked = 1;
            } else {
                static const char cc[] = "connection: close\r\n";
                if (cfw_buffer_append(&conn->resp, cc,
                                      sizeof(cc) - 1u) != CFW_OK) {
                    return CFW_ERROR_NOMEM;
                }
                conn->stream_close_delimit = 1;
                conn->req_keep_alive = 0;
            }
        }
    }
    if (cfw_buffer_append(&conn->resp, "\r\n", 2u) != CFW_OK) {
        return CFW_ERROR_NOMEM;
    }
    conn->stream_active = 1;
    conn->state = CFW_HP_STREAMING;
    cfw_hp_update_interest(conn->proxy, conn);
    cfw_hp_service_write(conn);
    return CFW_OK;
}

/* Appends one decoded upstream body chunk to the downstream staging
 * buffer, chunk-encoding when the downstream framing requires it.
 * Returns CFW_ERROR_WOULDBLOCK when staged bytes reach
 * out_buffer_size — the async client pauses the upstream conn until
 * cfw_http_async_sink_resume (ADR 0097). */
static cfw_status_t cfw_hp_on_body(void *user, const void *data,
                                   size_t size)
{
    cfw_hp_conn_t *conn = user;
    cfw_status_t st;
    size_t need;

    if (conn->state == CFW_HP_ORPHAN || !conn->stream_active ||
        conn->stream_discard_body || size == 0) {
        return CFW_OK; /* discard */
    }
    /* Overhead bound for chunked framing: hex length + CRLF around
     * the data plus the terminating CRLF (well under 32 bytes). */
    need = size + (conn->stream_chunked ? 32u : 0u);
    if (conn->resp.size - conn->resp_pos + need >
        conn->proxy->out_buffer_size) {
        return CFW_ERROR_WOULDBLOCK;
    }
    if (conn->stream_chunked) {
        char hdr[24];
        int n = snprintf(hdr, sizeof(hdr), "%zx\r\n", size);
        if (n <= 0 || (size_t)n >= sizeof(hdr)) {
            return CFW_ERROR_INTERNAL;
        }
        st = cfw_buffer_append(&conn->resp, hdr, (size_t)n);
        if (st != CFW_OK) {
            return CFW_ERROR_NOMEM;
        }
    }
    st = cfw_buffer_append(&conn->resp, data, size);
    if (st != CFW_OK) {
        return CFW_ERROR_NOMEM;
    }
    if (conn->stream_chunked &&
        cfw_buffer_append(&conn->resp, "\r\n", 2u) != CFW_OK) {
        return CFW_ERROR_NOMEM;
    }
    return CFW_OK;
}

/* Completion callback: upstream exchange finished (or failed).
 * With streaming, the head and body already flowed downstream;
 * here we only append terminal framing and mark the response
 * complete for service_write. */
static void cfw_hp_on_done(void *user,
                           const cfw_http_async_result_t *res)
{
    cfw_hp_conn_t *conn = user;
    uint32_t req_error = 0;
    int req_drain = 0;
    int upgrade_accepted = 0;

    /* The done callback fires exactly once per accepted upstream
     * request — including the orphan path — so the in-flight count
     * always balances the dispatch-time increment (ADR 0098). */
    if (conn->proxy != NULL &&
        conn->upstream_idx < conn->proxy->upstream_count &&
        conn->proxy->upstreams[conn->upstream_idx].active > 0) {
        conn->proxy->upstreams[conn->upstream_idx].active--;
    }

    /* Reactive upstream health (ADR 0099): count transport-level
     * failures, mark the upstream down for the cooldown once the
     * threshold is crossed, reset on any successful exchange. */
    if (conn->proxy != NULL &&
        conn->upstream_idx < conn->proxy->upstream_count) {
        struct cfw_hp_upstream *up =
            &conn->proxy->upstreams[conn->upstream_idx];
        if (res->status == CFW_OK) {
            cfw_hp_upstream_note_success(up);
        } else {
            cfw_hp_upstream_note_failure(conn->proxy, up);
        }
    }

    if (conn->state == CFW_HP_ORPHAN) {
        /* Downstream conn already gone; just release the slot. */
        cfw_hp_conn_release(conn);
        return;
    }

    req_error = conn->req_body_error;
    /* The upstream exchange finished while the downstream request
     * body may still be arriving (early response or failed request):
     * keep draining body events after the response so keep-alive
     * framing stays intact (ADR 0100). */
    req_drain = conn->req_streaming && !conn->req_body_eof;
    /* A 101 on an upgrade request detaches the upstream transport
     * (ADR 0102); capture before clear_request frees upgrade_proto. */
    upgrade_accepted = conn->upgrade_proto != NULL &&
                       res->status == CFW_OK &&
                       res->head.status_code == 101 &&
                       cfw_fd_valid(&res->upgrade.fd);
    cfw_hp_conn_clear_request(conn);
    conn->req_body_drain = req_drain;

    if (res->status != CFW_OK) {
        if (conn->stream_active) {
            /* Response head already sent: an error status can no
             * longer be signalled — close the downstream conn. */
            cfw_hp_conn_close(conn);
            return;
        }
        if (cfw_hp_build_head_only(conn, req_error != 0 ? req_error : 502u,
                                   &conn->req_version) == CFW_OK) {
            conn->state = CFW_HP_WRITING;
            cfw_hp_update_interest(conn->proxy, conn);
        } else {
            cfw_hp_conn_close(conn);
        }
        return;
    }

    if (upgrade_accepted) {
        /* head_sink never ran on the detach path; the 101 head is
         * serialized here and the conn becomes a raw tunnel. */
        cfw_hp_tunnel_begin(conn, res);
        return;
    }
    if (!conn->stream_active) {
        /* head_sink runs before done on every successful exchange;
         * reaching here means the callback path was bypassed. */
        cfw_hp_conn_close(conn);
        return;
    }
    if (conn->stream_chunked) {
        static const char last[] = "0\r\n\r\n";
        if (cfw_buffer_append(&conn->resp, last,
                              sizeof(last) - 1u) != CFW_OK) {
            cfw_hp_conn_close(conn);
            return;
        }
    }
    conn->stream_done = 1;
    cfw_hp_update_interest(conn->proxy, conn);
    cfw_hp_service_write(conn);
}

/* ------------------------------------------------------------------ */
/* HTTP/2 upstream adapters (ADR 0112)                                  */
/* ------------------------------------------------------------------ */

/* h2 counterpart of cfw_hp_on_head: serializes the downstream
 * response head from :status plus the decoded HPACK field list.
 * h2 carries no reason phrase and no trustworthy content-length —
 * upstream content-length is stripped whenever a body is possible
 * and the downstream body is always chunked (HTTP/1.1) or
 * close-delimited (HTTP/1.0), exactly like an unknown-length h1
 * upstream response. */
static cfw_status_t cfw_hp_on_head_h2(void *user, uint32_t status_code,
                                      const cfw_hpack_header_t *headers,
                                      size_t header_count)
{
    cfw_hp_conn_t *conn = user;
    cfw_http_version_t ver = conn->req_version;
    cfw_http_status_t status = (cfw_http_status_t)status_code;
    int has_body;
    int http11;
    size_t i;

    if (conn->state == CFW_HP_ORPHAN) {
        return CFW_OK; /* downstream gone; discard */
    }
    cfw_buffer_clear(&conn->resp);
    conn->resp_pos = 0;
    conn->stream_active = 0;
    conn->stream_done = 0;
    conn->stream_chunked = 0;
    conn->stream_close_delimit = 0;
    conn->stream_discard_body = 0;

    has_body = cfw_http_response_has_body(conn->method, status);
    http11 = ver.major > 1 || (ver.major == 1 && ver.minor >= 1);
    conn->stream_discard_body = !has_body;

    if (cfw_hp_status_line(&conn->resp, &ver, status, NULL) !=
        CFW_OK) {
        return CFW_ERROR_NOMEM;
    }
    for (i = 0; i < header_count; i++) {
        const cfw_strview_t *name = &headers[i].name;
        const cfw_strview_t *value = &headers[i].value;
        int strip;
        /* HPACK can carry octets HTTP/1.1 field syntax forbids; fail
         * the exchange rather than emit an ambiguous response head. */
        if (!cfw_http_field_name_valid(name) ||
            !cfw_http_field_value_valid(value->data, value->size)) {
            return CFW_ERROR_INVALID_ARGUMENT;
        }
        if (cfw_hp_name_is(name, "content-length")) {
            /* Re-synthesized below when a body streams; preserved
             * as metadata for bodyless responses. */
            strip = has_body ? 1 : 0;
        } else if (cfw_hp_name_is(name, "transfer-encoding")) {
            strip = 1;
        } else {
            strip = cfw_hp_strip_response_header(name) ||
                    cfw_hp_h2_is_connection_token(headers, header_count,
                                                  name);
        }
        if (strip) {
            continue;
        }
        if (cfw_hp_buf_append_sv(&conn->resp, name) != CFW_OK ||
            cfw_buffer_append(&conn->resp, ": ", 2u) != CFW_OK ||
            cfw_hp_buf_append_sv(&conn->resp, value) != CFW_OK ||
            cfw_buffer_append(&conn->resp, "\r\n", 2u) != CFW_OK) {
            return CFW_ERROR_NOMEM;
        }
    }
    if (has_body) {
        if (http11) {
            static const char te[] =
                "transfer-encoding: chunked\r\n";
            if (cfw_buffer_append(&conn->resp, te,
                                  sizeof(te) - 1u) != CFW_OK) {
                return CFW_ERROR_NOMEM;
            }
            conn->stream_chunked = 1;
        } else {
            static const char cc[] = "connection: close\r\n";
            if (cfw_buffer_append(&conn->resp, cc,
                                  sizeof(cc) - 1u) != CFW_OK) {
                return CFW_ERROR_NOMEM;
            }
            conn->stream_close_delimit = 1;
            conn->req_keep_alive = 0;
        }
    }
    if (cfw_buffer_append(&conn->resp, "\r\n", 2u) != CFW_OK) {
        return CFW_ERROR_NOMEM;
    }
    conn->stream_active = 1;
    conn->state = CFW_HP_STREAMING;
    cfw_hp_update_interest(conn->proxy, conn);
    cfw_hp_service_write(conn);
    return CFW_OK;
}

/* h2 counterpart of cfw_hp_on_done: identical completion semantics
 * (in-flight accounting, ADR 0099 health, orphan release, 502 on
 * transport failure, terminal framing) minus the ADR 0102 upgrade
 * detach — h2 has no Upgrade mechanism, so conn->upgrade_proto was
 * never forwarded and simply frees with the request staging. */
static void cfw_hp_on_done_h2(void *user,
                              const cfw_http2_client_result_t *res)
{
    cfw_hp_conn_t *conn = user;
    uint32_t req_error = 0;
    int req_drain = 0;

    /* Same done-once accounting as the h1 path (ADR 0098). */
    if (conn->proxy != NULL &&
        conn->upstream_idx < conn->proxy->upstream_count &&
        conn->proxy->upstreams[conn->upstream_idx].active > 0) {
        conn->proxy->upstreams[conn->upstream_idx].active--;
    }
    if (conn->proxy != NULL &&
        conn->upstream_idx < conn->proxy->upstream_count) {
        struct cfw_hp_upstream *up =
            &conn->proxy->upstreams[conn->upstream_idx];
        if (res->status == CFW_OK) {
            cfw_hp_upstream_note_success(up);
        } else {
            cfw_hp_upstream_note_failure(conn->proxy, up);
        }
    }

    if (conn->state == CFW_HP_ORPHAN) {
        cfw_hp_conn_release(conn);
        return;
    }

    req_error = conn->req_body_error;
    req_drain = conn->req_streaming && !conn->req_body_eof;
    cfw_hp_conn_clear_request(conn);
    conn->req_body_drain = req_drain;

    if (res->status != CFW_OK) {
        if (conn->stream_active) {
            /* Response head already sent: an error status can no
             * longer be signalled — close the downstream conn. */
            cfw_hp_conn_close(conn);
            return;
        }
        if (cfw_hp_build_head_only(conn, req_error != 0 ? req_error : 502u,
                                   &conn->req_version) == CFW_OK) {
            conn->state = CFW_HP_WRITING;
            cfw_hp_update_interest(conn->proxy, conn);
        } else {
            cfw_hp_conn_close(conn);
        }
        return;
    }

    if (!conn->stream_active) {
        /* head_sink runs before done on every successful exchange;
         * reaching here means the callback path was bypassed. */
        cfw_hp_conn_close(conn);
        return;
    }
    if (conn->stream_chunked) {
        static const char last[] = "0\r\n\r\n";
        if (cfw_buffer_append(&conn->resp, last,
                              sizeof(last) - 1u) != CFW_OK) {
            cfw_hp_conn_close(conn);
            return;
        }
    }
    conn->stream_done = 1;
    cfw_hp_update_interest(conn->proxy, conn);
    cfw_hp_service_write(conn);
}

/* Discards probe response bodies so they never accumulate toward
 * max_body_size (same as a sink that always accepts). */
static cfw_status_t cfw_hp_probe_sink(void *user, const void *data,
                                      size_t size)
{
    (void)user;
    (void)data;
    (void)size;
    return CFW_OK;
}

/* ------------------------------------------------------------------ */
/* Streaming request-body relay (ADR 0100)                              */
/* ------------------------------------------------------------------ */

/* Appends decoded downstream body bytes to the relay queue, compacting
 * consumed bytes first so capacity tracks unread data only. */
static cfw_status_t cfw_hp_req_body_append(cfw_hp_conn_t *conn,
                                           const void *data, size_t size)
{
    if (conn->req_body_pos != 0) {
        size_t kept = conn->req_body.size - conn->req_body_pos;
        memmove(conn->req_body.data, conn->req_body.data + conn->req_body_pos,
                kept);
        conn->req_body.size = kept;
        conn->req_body_pos = 0;
    }
    return cfw_buffer_append(&conn->req_body, data, size);
}

/* Marks the downstream body stream failed and wakes a paused upstream
 * source so the in-flight request fails instead of stalling. */
static void cfw_hp_req_body_fail(cfw_hp_conn_t *conn, uint32_t code)
{
    conn->req_body_failed = 1;
    conn->req_body_done = 1;
    conn->req_body_error = code;
    if (conn->proxy != NULL && conn->proxy->client != NULL) {
        cfw_hp_source_resume_all(conn->proxy);
    }
}

/* Async-client body_source: copies queued decoded downstream bytes into
 * the upstream request. Returns WOULDBLOCK while more downstream body
 * is expected, done once MESSAGE_DONE drained the queue, and an error
 * when the downstream body failed. */
static cfw_status_t cfw_hp_req_source(void *user, void *buf,
                                      size_t capacity, size_t *size,
                                      int *done)
{
    cfw_hp_conn_t *conn = (cfw_hp_conn_t *)user;
    size_t avail;
    size_t n;

    *size = 0;
    *done = 0;
    if (conn == NULL || !conn->used || conn->state == CFW_HP_ORPHAN ||
        conn->req_body_failed) {
        return CFW_ERROR_IO;
    }
    avail = conn->req_body.size - conn->req_body_pos;
    if (avail == 0) {
        if (conn->req_body_done) {
            *done = 1;
            return CFW_OK;
        }
        return CFW_ERROR_WOULDBLOCK;
    }
    n = avail < capacity ? avail : capacity;
    memcpy(buf, conn->req_body.data + conn->req_body_pos, n);
    conn->req_body_pos += n;
    if (conn->req_body_pos == conn->req_body.size) {
        conn->req_body.size = 0;
        conn->req_body_pos = 0;
    }
    *size = n;
    *done = conn->req_body_done && conn->req_body.size == 0;
    return CFW_OK;
}

/* ------------------------------------------------------------------ */
/* Upstream request dispatch                                            */
/* ------------------------------------------------------------------ */

/* Records a transport-level upstream failure against the ADR 0099
 * counters: consecutive failures past the threshold mark the
 * upstream down for the cooldown. Shared by proxied requests and
 * health probes (ADR 0101). */
static void cfw_hp_upstream_note_failure(cfw_http_proxy_t *proxy,
                                         struct cfw_hp_upstream *up)
{
    cfw_timepoint_t now;
    up->consecutive_failures++;
    if (up->consecutive_failures >= proxy->upstream_failure_threshold &&
        cfw_time_now(&now) == CFW_OK &&
        cfw_timepoint_add(&now, &proxy->upstream_retry_cooldown,
                          &up->down_deadline) != CFW_OK) {
        memset(&up->down_deadline, 0, sizeof(up->down_deadline));
    }
}

/* Clears the failure state after a healthy exchange or probe. */
static void cfw_hp_upstream_note_success(struct cfw_hp_upstream *up)
{
    up->consecutive_failures = 0;
    memset(&up->down_deadline, 0, sizeof(up->down_deadline));
}

/* True while the upstream is inside its failure cooldown (ADR 0099).
 * A zero deadline (never failed) is always eligible. */
static int cfw_hp_upstream_down(const struct cfw_hp_upstream *up)
{
    int expired = 1;

    if (up->consecutive_failures == 0) {
        return 0;
    }
    if (cfw_deadline_expired(&up->down_deadline, &expired) != CFW_OK) {
        return 0;
    }
    return !expired;
}

/* ------------------------------------------------------------------ */
/* Active upstream health probes (ADR 0101)                             */
/* ------------------------------------------------------------------ */

/* Probe completion: a full response below 500 marks the upstream
 * healthy (clears the ADR 0099 cooldown immediately); a transport
 * failure or 5xx feeds the same failure counters as proxied
 * requests. */
static void cfw_hp_probe_done(void *user,
                              const cfw_http_async_result_t *res)
{
    struct cfw_hp_upstream *up = (struct cfw_hp_upstream *)user;
    cfw_http_proxy_t *proxy = up->owner;

    up->probe_inflight = 0;
    if (proxy == NULL) {
        return;
    }
    if (res->status == CFW_OK && res->head.status_code < 500) {
        cfw_hp_upstream_note_success(up);
    } else {
        cfw_hp_upstream_note_failure(proxy, up);
    }
}

/* h2 counterpart of cfw_hp_probe_done (ADR 0112): same health
 * accounting, reading the status from the h2 result instead of the
 * h1 response head. */
static void cfw_hp_probe_done_h2(void *user,
                                 const cfw_http2_client_result_t *res)
{
    struct cfw_hp_upstream *up = (struct cfw_hp_upstream *)user;
    cfw_http_proxy_t *proxy = up->owner;

    up->probe_inflight = 0;
    if (proxy == NULL) {
        return;
    }
    if (res->status == CFW_OK && res->status_code < 500) {
        cfw_hp_upstream_note_success(up);
    } else {
        cfw_hp_upstream_note_failure(proxy, up);
    }
}

/* Dispatches due probes through the shared async client. Called once
 * per step before the client pump so accepted probes start promptly;
 * deadlines are paced from dispatch so a hung probe cannot compress
 * the schedule, and a full pending queue simply retries next step. */
static void cfw_hp_probes_tick(cfw_http_proxy_t *proxy)
{
    cfw_timepoint_t now;
    size_t i;

    if (proxy->health_check_path == NULL ||
        cfw_time_now(&now) != CFW_OK) {
        return;
    }
    for (i = 0; i < proxy->upstream_count; i++) {
        struct cfw_hp_upstream *up = &proxy->upstreams[i];
        cfw_http_async_request_t req;
        cfw_status_t st;
        int expired = 0;

        if (up->probe_inflight ||
            cfw_deadline_expired(&up->probe_deadline, &expired) !=
                CFW_OK ||
            !expired) {
            continue;
        }
        memset(&req, 0, sizeof(req));
        req.remote = &up->addr;
        req.host = up->host;
        req.tls_ctx = up->tls_ctx;
        req.method = CFW_HTTP_METHOD_GET;
        req.target = proxy->health_check_path;
        req.timeout = proxy->health_check_timeout;
        req.user = up;
        if (up->use_h2) {
            cfw_http2_client_request_t h2req;
            memset(&h2req, 0, sizeof(h2req));
            h2req.remote = &up->addr;
            h2req.host = up->host;
            h2req.tls_ctx = up->tls_ctx;
            h2req.method = CFW_HTTP_METHOD_GET;
            h2req.target = proxy->health_check_path;
            h2req.timeout = proxy->health_check_timeout;
            h2req.body_sink = cfw_hp_probe_sink;
            h2req.user = up;
            h2req.done = cfw_hp_probe_done_h2;
            st = cfw_http2_client_perform(proxy->client_h2, &h2req);
        } else {
            req.done = cfw_hp_probe_done;
            st = cfw_http_async_perform(proxy->client, &req);
        }
        if (st != CFW_OK) {
            continue; /* deadline stays expired: retry next step */
        }
        up->probe_inflight = 1;
        if (cfw_timepoint_add(&now, &proxy->health_check_interval,
                              &up->probe_deadline) != CFW_OK) {
            memset(&up->probe_deadline, 0,
                   sizeof(up->probe_deadline));
        }
    }
}

/* Picks an upstream index honouring the health filter when
 * healthy_only is set; returns (size_t)-1 when no candidate
 * qualifies. Round-robin scans from the cursor; least-connections
 * takes the minimum active count (ties keep cursor order). */
static size_t cfw_hp_select_upstream(cfw_http_proxy_t *proxy,
                                     int healthy_only)
{
    size_t idx = (size_t)-1;
    size_t i;

    if (!proxy->least_connections) {
        for (i = 0; i < proxy->upstream_count; i++) {
            size_t cand =
                (proxy->next_upstream + i) % proxy->upstream_count;
            if (healthy_only &&
                cfw_hp_upstream_down(&proxy->upstreams[cand])) {
                continue;
            }
            idx = cand;
            break;
        }
        if (idx != (size_t)-1) {
            proxy->next_upstream = (idx + 1u) % proxy->upstream_count;
        }
        return idx;
    }
    for (i = 0; i < proxy->upstream_count; i++) {
        size_t cand =
            (proxy->next_upstream + i) % proxy->upstream_count;
        if (healthy_only &&
            cfw_hp_upstream_down(&proxy->upstreams[cand])) {
            continue;
        }
        if (idx == (size_t)-1 ||
            proxy->upstreams[cand].active <
                proxy->upstreams[idx].active) {
            idx = cand;
        }
    }
    if (idx != (size_t)-1) {
        proxy->next_upstream = (idx + 1u) % proxy->upstream_count;
    }
    return idx;
}

/* Selects the upstream for the next request. Round-robin advances
 * the shared cursor; least-connections (ADR 0098) picks the lowest
 * in-flight count scanning from the cursor so ties rotate fairly.
 * Upstreams inside their failure cooldown are skipped (ADR 0099);
 * when every upstream is down the filter is bypassed. Selection is
 * per request: a keep-alive downstream conn may see its requests
 * land on different upstreams. */
static size_t cfw_hp_pick_upstream(cfw_http_proxy_t *proxy)
{
    size_t idx = cfw_hp_select_upstream(proxy, 1);

    if (idx == (size_t)-1) {
        idx = cfw_hp_select_upstream(proxy, 0);
    }
    return idx;
}

static void cfw_hp_dispatch(cfw_http_proxy_t *proxy, cfw_hp_conn_t *conn)
{
    conn->upstream_idx = cfw_hp_pick_upstream(proxy);
    {
    cfw_status_t st;
    struct cfw_hp_upstream *up = &proxy->upstreams[conn->upstream_idx];
    cfw_span_t body_span;

    if (up->use_h2) {
        /* ADR 0112: same staged request through the multiplexed h2
         * client. Staged headers are already free of every name the
         * h2 client forbids; body framing needs no mode — h2 DATA
         * frames carry no content-length/transfer-encoding. */
        cfw_http2_client_request_t h2req;
        memset(&h2req, 0, sizeof(h2req));
        h2req.remote = &up->addr;
        h2req.host = up->host;
        h2req.tls_ctx = up->tls_ctx;
        h2req.method = conn->method;
        h2req.target = conn->target;
        h2req.headers = conn->headers;
        h2req.header_count = conn->header_count;
        if (conn->req_streaming) {
            h2req.body_source = cfw_hp_req_source;
            h2req.body_source_user = conn;
        } else if (conn->req_body.size != 0) {
            st = cfw_buffer_span(&conn->req_body, &body_span);
            if (st != CFW_OK) {
                (void)cfw_hp_build_head_only(conn, 500,
                                             &conn->req_version);
                conn->state = CFW_HP_WRITING;
                return;
            }
            h2req.body = body_span.data;
            h2req.body_size = body_span.size;
        }
        h2req.user = conn;
        h2req.done = cfw_hp_on_done_h2;
        h2req.head_sink = cfw_hp_on_head_h2;
        h2req.head_sink_user = conn;
        h2req.body_sink = cfw_hp_on_body;
        h2req.body_sink_user = conn;

        st = cfw_http2_client_perform(proxy->client_h2, &h2req);
        if (st != CFW_OK) {
            (void)cfw_hp_build_head_only(conn, 502, &conn->req_version);
            conn->state = CFW_HP_WRITING;
            cfw_hp_conn_clear_request(conn);
            return;
        }
        up->active++;
        conn->state = CFW_HP_UPSTREAM;
        return;
    }

    {
    cfw_http_async_request_t req;

    memset(&req, 0, sizeof(req));
    req.remote = &up->addr;
    req.host = up->host;
    req.tls_ctx = up->tls_ctx;
    req.method = conn->method;
    req.target = conn->target;
    req.headers = conn->headers;
    req.header_count = conn->header_count;
    if (conn->req_streaming) {
        if (conn->req_framing.framing ==
            CFW_HTTP_BODY_CONTENT_LENGTH) {
            req.body_mode = CFW_HTTP_ASYNC_BODY_CONTENT_LENGTH;
            req.body_size = (size_t)conn->req_framing.content_length;
        } else if (conn->req_framing.framing ==
                   CFW_HTTP_BODY_CHUNKED) {
            req.body_mode = CFW_HTTP_ASYNC_BODY_CHUNKED;
        } else {
            (void)cfw_hp_build_head_only(conn, 500, &conn->req_version);
            conn->state = CFW_HP_WRITING;
            return;
        }
        req.body_source = cfw_hp_req_source;
        req.body_source_user = conn;
    } else if (conn->req_body.size != 0) {
        st = cfw_buffer_span(&conn->req_body, &body_span);
        if (st != CFW_OK) {
            (void)cfw_hp_build_head_only(conn, 500, &conn->req_version);
            conn->state = CFW_HP_WRITING;
            return;
        }
        req.body = body_span.data;
        req.body_size = body_span.size;
    }
    req.user = conn;
    req.done = cfw_hp_on_done;
    req.head_sink = cfw_hp_on_head;
    req.head_sink_user = conn;
    req.body_sink = cfw_hp_on_body;
    req.body_sink_user = conn;
    req.upgrade_protocol = conn->upgrade_proto;

    st = cfw_http_async_perform(proxy->client, &req);
    if (st != CFW_OK) {
        /* Queue full or rejected: treat as upstream failure. */
        (void)cfw_hp_build_head_only(conn, 502, &conn->req_version);
        conn->state = CFW_HP_WRITING;
        cfw_hp_conn_clear_request(conn);
        return;
    }
    proxy->upstreams[conn->upstream_idx].active++;
    conn->state = CFW_HP_UPSTREAM;
    }
    }
}

/* True while the unread downstream body queue is at the relay
 * high-water mark; the conn stops reading until the upstream source
 * drains it (bounds per-conn upload staging independently of
 * max_request_body_size). */
static int cfw_hp_req_body_should_pause(const cfw_hp_conn_t *conn)
{
    return conn->req_body.size - conn->req_body_pos >=
           CFW_HP_REQ_STREAM_PAUSE_BYTES;
}

/* Services decoded downstream request-body events while the upstream
 * request is in flight (ADR 0100). Unlike cfw_hp_service_read this
 * never stages a new request head: pipelined bytes remain buffered in
 * the http1 reader until the response completes and the conn returns
 * to CFW_HP_READING. */
static void cfw_hp_service_request_body(cfw_hp_conn_t *conn)
{
    cfw_http1_event_t event;
    cfw_status_t st;
    int guard = 0;

    if (cfw_hp_req_body_should_pause(conn)) {
        conn->req_body_paused = 1;
        return;
    }
    conn->req_body_paused = 0;
    {
        cfw_status_t gate = cfw_hp_tls_gate(conn);
        if (gate == CFW_ERROR_IO) {
            cfw_hp_req_body_fail(conn, 400u);
            cfw_hp_conn_orphan(conn);
            return;
        }
        if (gate == CFW_ERROR_WOULDBLOCK) {
            return;
        }
    }
    while (conn->used && conn->state == CFW_HP_UPSTREAM &&
           conn->req_streaming && !conn->req_body_done &&
           guard++ < 65536) {
        st = cfw_http1_conn_next_event(&conn->http, &event);
        if (st == CFW_ERROR_WOULDBLOCK) {
            if (conn->http.input_closed) {
                /* Orderly EOF before MESSAGE_DONE: the body is
                 * incomplete, so fail the upstream request and drop
                 * the downstream conn. */
                cfw_hp_req_body_fail(conn, 400u);
                cfw_hp_conn_orphan(conn);
            }
            return;
        }
        if (st != CFW_OK) {
            cfw_hp_req_body_fail(conn, 400u);
            cfw_hp_conn_orphan(conn);
            return;
        }
        switch (event.kind) {
        case CFW_HTTP1_EV_BODY:
            /* max_request_body_size caps total decoded bytes, not
             * the bounded unread queue. */
            if (event.body.size >
                conn->proxy->max_request_body_size - conn->req_body_total) {
                cfw_hp_req_body_fail(conn, 413u);
                return;
            }
            if (cfw_hp_req_body_append(conn, event.body.data,
                                       event.body.size) != CFW_OK) {
                cfw_hp_req_body_fail(conn, 500u);
                return;
            }
            conn->req_body_total += event.body.size;
            if (conn->proxy != NULL && conn->proxy->client != NULL) {
                cfw_hp_source_resume_all(conn->proxy);
            }
            break;
        case CFW_HTTP1_EV_MESSAGE_DONE:
            conn->req_keep_alive = conn->http.server.keep_alive;
            /* Same as the buffered path: the conn auto-marked
             * close_after_write for non-keep-alive; clear it so the
             * response controls the close. */
            conn->http.close_after_write = 0;
            conn->req_body_done = 1;
            conn->req_body_eof = 1;
            if (conn->proxy != NULL && conn->proxy->client != NULL) {
                cfw_hp_source_resume_all(conn->proxy);
            }
            return;
        case CFW_HTTP1_EV_ERROR:
            /* The parser terminated the message; nothing left to
             * drain once the upstream request fails. */
            conn->req_body_eof = 1;
            cfw_hp_req_body_fail(
                conn, event.error_kind == CFW_HTTP1_ERR_BODY_TOO_LARGE
                          ? 413u
                          : 400u);
            return;
        case CFW_HTTP1_EV_HEAD:
        default:
            /* A new head cannot precede MESSAGE_DONE; treat it as a
             * protocol failure rather than staging over the active
             * upstream request. */
            cfw_hp_req_body_fail(conn, 400u);
            return;
        }
    }
}

/* Discards the remainder of a downstream request body after the
 * upstream exchange already completed (early response or failed
 * request, ADR 0100): BODY events are dropped until MESSAGE_DONE so
 * the next keep-alive request parses cleanly, then the conn is
 * finalized through the normal write path. */
static void cfw_hp_service_request_drain(cfw_hp_conn_t *conn)
{
    cfw_http1_event_t event;
    cfw_status_t st;
    int guard = 0;

    if (!conn->used || !conn->req_body_drain) {
        return;
    }
    {
        cfw_status_t gate = cfw_hp_tls_gate(conn);
        if (gate == CFW_ERROR_IO) {
            cfw_hp_conn_close(conn);
            return;
        }
        if (gate == CFW_ERROR_WOULDBLOCK) {
            return;
        }
    }
    while (conn->used && conn->req_body_drain && guard++ < 65536) {
        st = cfw_http1_conn_next_event(&conn->http, &event);
        if (st == CFW_ERROR_WOULDBLOCK) {
            if (conn->http.input_closed) {
                cfw_hp_conn_close(conn);
            }
            return;
        }
        if (st != CFW_OK) {
            cfw_hp_conn_close(conn);
            return;
        }
        switch (event.kind) {
        case CFW_HTTP1_EV_BODY:
            /* Bound the discard: req_body_total was reset when the
             * request staging cleared, so this caps trailing body
             * bytes at max_request_body_size — a peer that keeps
             * sending after the exchange ended cannot pin the conn
             * (reap_idle only covers READING conns). */
            conn->req_body_total += event.body.size;
            if (conn->req_body_total >
                conn->proxy->max_request_body_size) {
                cfw_hp_conn_close(conn);
                return;
            }
            break;
        case CFW_HTTP1_EV_MESSAGE_DONE:
            conn->req_keep_alive = conn->http.server.keep_alive;
            conn->http.close_after_write = 0;
            conn->req_body_eof = 1;
            conn->req_body_drain = 0;
            /* Response already flushed (or flushing): run the normal
             * completion path to reuse or close the conn. */
            cfw_hp_service_write(conn);
            return;
        default:
            /* A new head cannot precede MESSAGE_DONE and an error
             * event means the parser terminated the message. */
            cfw_hp_conn_close(conn);
            return;
        }
    }
}

/* ------------------------------------------------------------------ */
/* Upgrade tunnel (ADR 0102)                                            */
/* ------------------------------------------------------------------ */

/* Serializes the 101 response head for the downstream conn,
 * preserving Connection/Upgrade (and other end-to-end headers) that
 * the normal response path strips as hop-by-hop. Content-Length and
 * Transfer-Encoding are dropped — an upgraded stream has no HTTP
 * body framing. */
static cfw_status_t cfw_hp_build_upgrade_head(
    cfw_hp_conn_t *conn, const cfw_http_response_head_t *head)
{
    cfw_http_version_t ver = conn->req_version;
    size_t cursor = 0;
    int done = 0;
    cfw_http_header_t h;

    if (cfw_hp_status_line(&conn->resp, &ver, head->status_code,
                           head->reason.size != 0 ? &head->reason
                                                   : NULL) != CFW_OK) {
        return CFW_ERROR_NOMEM;
    }
    while (cfw_http_headers_next(&head->headers, &cursor, &h,
                                 &done) == CFW_OK &&
           !done) {
        int strip;
        if (cfw_hp_name_is(&h.name, "content-length") ||
            cfw_hp_name_is(&h.name, "transfer-encoding") ||
            cfw_hp_name_is(&h.name, "keep-alive") ||
            cfw_hp_name_is(&h.name, "te") ||
            cfw_hp_name_is(&h.name, "trailer") ||
            cfw_hp_name_is(&h.name, "proxy-authenticate") ||
            cfw_hp_name_is(&h.name, "proxy-authorization")) {
            strip = 1;
        } else if (cfw_hp_name_is(&h.name, "connection") ||
                   cfw_hp_name_is(&h.name, "upgrade")) {
            strip = 0; /* required for the upgrade to succeed */
        } else {
            strip = cfw_hp_is_connection_token(&head->headers,
                                               &h.name);
        }
        if (strip) {
            continue;
        }
        if (cfw_hp_buf_append_sv(&conn->resp, &h.name) != CFW_OK ||
            cfw_buffer_append(&conn->resp, ": ", 2u) != CFW_OK ||
            cfw_hp_buf_append_sv(&conn->resp, &h.value) != CFW_OK ||
            cfw_buffer_append(&conn->resp, "\r\n", 2u) != CFW_OK) {
            return CFW_ERROR_NOMEM;
        }
    }
    return cfw_buffer_append(&conn->resp, "\r\n", 2u);
}

/* Upstream-leg teardown shared by EOF propagation and error paths:
 * drops the poll registration, destroys TLS, closes the socket. */
static void cfw_hp_tunnel_close_up(cfw_hp_conn_t *conn)
{
    if (conn->up_registered) {
        (void)cfw_pollset_remove(conn->proxy->pollset,
                                 conn->up_poll_handle);
        conn->up_registered = 0;
    }
    if (conn->up_tls != NULL) {
        /* Best-effort close_notify while up_fd is still open. */
        (void)cfw_tls_shutdown(conn->up_tls);
        cfw_tls_conn_destroy(conn->up_tls);
        conn->up_tls = NULL;
    }
    cfw_fd_close(&conn->up_fd);
    conn->tun_dn_eof = 1;
}

/* Entered from cfw_hp_on_done when the upstream answered 101 to an
 * upgrade request: adopts the detached transport, seeds already-
 * buffered downstream bytes, serializes the 101 head, and starts
 * the splice. */
static void cfw_hp_tunnel_begin(cfw_hp_conn_t *conn,
                                const cfw_http_async_result_t *res)
{
    cfw_status_t st;
    const cfw_buffer_t *pend = &res->upgrade.pending;

    conn->up_fd = res->upgrade.fd;
    conn->up_tls = res->upgrade.tls;
    conn->tun_up_pos = 0;
    conn->tun_up_eof = 0;
    conn->tun_dn_eof = 0;
    conn->tun_head_pending = 1;
    conn->req_body_drain = 0;

    /* Bytes the async client read past the 101 head (early protocol
     * frames) lead the upstream queue. The pending buffer is freed
     * unconditionally — an empty one still owns capacity. */
    st = pend->size != 0
             ? cfw_buffer_append(&conn->tun_up, pend->data,
                                 pend->size)
             : CFW_OK;
    cfw_buffer_free((cfw_buffer_t *)pend);
    if (st != CFW_OK) {
        cfw_hp_conn_close(conn);
        return;
    }
    /* Bytes the downstream parser already consumed past the request
     * head (clients may send frames before the 101 arrives) follow. */
    {
        cfw_buffer_t *sp = &conn->http.server.pending;
        size_t avail = sp->size - conn->http.server.pending_pos;
        if (avail != 0) {
            if (cfw_buffer_append(&conn->tun_up,
                                  (const char *)sp->data +
                                      conn->http.server.pending_pos,
                                  avail) != CFW_OK) {
                cfw_hp_conn_close(conn);
                return;
            }
            conn->http.server.pending_pos = sp->size;
        }
    }

    /* The 101 head occupies resp ahead of upstream->downstream data;
     * tun_head_pending marks the boundary. */
    cfw_buffer_clear(&conn->resp);
    conn->resp_pos = 0;
    if (cfw_hp_build_upgrade_head(conn, &res->head) != CFW_OK) {
        cfw_hp_conn_close(conn);
        return;
    }
    conn->state = CFW_HP_TUNNEL;
    cfw_hp_update_interest(conn->proxy, conn);
    cfw_hp_service_tunnel(conn->proxy, conn);
}

/* Reads the upstream leg: TLS record I/O when the upstream is TLS,
 * raw recv otherwise. Same contract as cfw_http1_transport_t. */
static cfw_status_t cfw_hp_up_read(cfw_hp_conn_t *conn, void *buf,
                                   size_t size, size_t *done)
{
    if (conn->up_tls != NULL) {
        return cfw_tls_read(conn->up_tls, buf, size, done);
    }
    return cfw_net_recv(&conn->up_fd, buf, size, done);
}

static cfw_status_t cfw_hp_up_write(cfw_hp_conn_t *conn, const void *data,
                                    size_t size, size_t *done)
{
    if (conn->up_tls != NULL) {
        return cfw_tls_write(conn->up_tls, data, size, done);
    }
    return cfw_net_send(&conn->up_fd, data, size, done);
}

/* Reads the downstream leg bypassing the HTTP parser: transport
 * override (TLS) or raw recv on the conn fd. */
static cfw_status_t cfw_hp_down_read(cfw_hp_conn_t *conn, void *buf,
                                     size_t size, size_t *done)
{
    if (conn->http.transport != NULL) {
        return conn->http.transport->read(conn->http.transport->user,
                                          buf, size, done);
    }
    return cfw_net_recv(&conn->http.fd, buf, size, done);
}

/* Compacts a pos-tracked staging buffer so capacity tracks unread
 * bytes only (same discipline as cfw_ha_in_reserve). */
static void cfw_hp_buf_compact(cfw_buffer_t *buf, size_t *pos)
{
    if (*pos == buf->size) {
        buf->size = 0;
        *pos = 0;
    } else if (*pos > 0) {
        memmove(buf->data, buf->data + *pos, buf->size - *pos);
        buf->size -= *pos;
        *pos = 0;
    }
}

/* Drives the splice until every leg would block, an EOF propagates,
 * or the conn closes. Bounded per call; interest is refreshed by the
 * caller. */
static void cfw_hp_service_tunnel(cfw_http_proxy_t *proxy,
                                  cfw_hp_conn_t *conn)
{
    int guard = 0;

    if (!conn->used || conn->state != CFW_HP_TUNNEL) {
        return;
    }
    while (conn->used && conn->state == CFW_HP_TUNNEL &&
           guard++ < 256) {
        cfw_status_t st;
        int progress = 0;

        /* 1. Flush the downstream output queue, then stage the next
         *    resp slice (101 head first, then up->down data). */
        st = cfw_http1_conn_flush(&conn->http);
        if (st == CFW_ERROR_IO) {
            cfw_hp_conn_close(conn);
            return;
        }
        if (conn->resp_pos < conn->resp.size) {
            size_t pending = cfw_http1_conn_pending_out(&conn->http);
            size_t free_bytes;
            size_t n;
            if (pending >= conn->http.max_out_size) {
                goto blocked;
            }
            free_bytes = conn->http.max_out_size - pending;
            n = conn->resp.size - conn->resp_pos;
            if (n > free_bytes) {
                n = free_bytes;
            }
            if (n != 0 &&
                cfw_http1_conn_queue(&conn->http,
                                     conn->resp.data + conn->resp_pos,
                                     n) == CFW_OK) {
                conn->resp_pos += n;
                progress = 1;
            }
        }
        if (conn->resp_pos == conn->resp.size) {
            /* Slice fully staged: reclaim the buffer for the next
             * upstream->downstream chunk. */
            cfw_buffer_clear(&conn->resp);
            conn->resp_pos = 0;
        }
        if (conn->tun_head_pending && conn->resp.size == 0 &&
            conn->resp_pos == 0 &&
            cfw_http1_conn_pending_out(&conn->http) == 0) {
            conn->tun_head_pending = 0;
        }
        st = cfw_http1_conn_flush(&conn->http);
        if (st == CFW_ERROR_IO) {
            cfw_hp_conn_close(conn);
            return;
        }

        /* 2. tun_up -> upstream (bounded partial writes). */
        while (conn->tun_up_pos < conn->tun_up.size &&
               cfw_fd_valid(&conn->up_fd)) {
            size_t done = 0;
            st = cfw_hp_up_write(
                conn,
                (const char *)conn->tun_up.data + conn->tun_up_pos,
                conn->tun_up.size - conn->tun_up_pos, &done);
            if (st == CFW_ERROR_WOULDBLOCK) {
                break;
            }
            if (st != CFW_OK || done == 0) {
                cfw_hp_conn_close(conn);
                return;
            }
            conn->tun_up_pos += done;
            progress = 1;
        }
        if (conn->tun_up_pos == conn->tun_up.size) {
            cfw_buffer_clear(&conn->tun_up);
            conn->tun_up_pos = 0;
        }

        /* 3. downstream -> tun_up, bounded by out_buffer_size of
         *    unread bytes (TCP backpressure does the rest). */
        if (!conn->tun_up_eof && cfw_fd_valid(&conn->up_fd) &&
            conn->tun_up.size - conn->tun_up_pos <
                proxy->out_buffer_size) {
            size_t room = proxy->out_buffer_size -
                          (conn->tun_up.size - conn->tun_up_pos);
            size_t chunk = room < 65536u ? room : 65536u;
            size_t done = 0;
            cfw_hp_buf_compact(&conn->tun_up, &conn->tun_up_pos);
            st = cfw_buffer_reserve(&conn->tun_up,
                                    conn->tun_up.size + chunk);
            if (st != CFW_OK) {
                cfw_hp_conn_close(conn);
                return;
            }
            st = cfw_hp_down_read(
                conn, (char *)conn->tun_up.data + conn->tun_up.size,
                chunk, &done);
            if (st == CFW_ERROR_WOULDBLOCK) {
                /* nothing */
            } else if (st != CFW_OK || done == 0) {
                if (st == CFW_OK) {
                    conn->tun_up_eof = 1;
                } else {
                    cfw_hp_conn_close(conn);
                    return;
                }
            } else {
                conn->tun_up.size += done;
                progress = 1;
            }
        }

        /* 4. upstream -> resp staging, same bound. */
        if (!conn->tun_dn_eof && cfw_fd_valid(&conn->up_fd) &&
            conn->resp.size - conn->resp_pos <
                proxy->out_buffer_size) {
            size_t room = proxy->out_buffer_size -
                          (conn->resp.size - conn->resp_pos);
            size_t chunk = room < 65536u ? room : 65536u;
            size_t done = 0;
            cfw_hp_buf_compact(&conn->resp, &conn->resp_pos);
            st = cfw_buffer_reserve(&conn->resp,
                                    conn->resp.size + chunk);
            if (st != CFW_OK) {
                cfw_hp_conn_close(conn);
                return;
            }
            st = cfw_hp_up_read(
                conn, (char *)conn->resp.data + conn->resp.size,
                chunk, &done);
            if (st == CFW_ERROR_WOULDBLOCK) {
                /* nothing */
            } else if (st != CFW_OK || done == 0) {
                if (st == CFW_OK) {
                    conn->tun_dn_eof = 1;
                } else {
                    cfw_hp_conn_close(conn);
                    return;
                }
            } else {
                conn->resp.size += done;
                progress = 1;
            }
        }

        /* 5. EOF propagation: once the downstream finished sending
         *    and tun_up drained, close the upstream leg (FIN /
         *    close_notify) — no more up->down data can arrive. */
        if (conn->tun_up_eof &&
            conn->tun_up_pos >= conn->tun_up.size &&
            cfw_fd_valid(&conn->up_fd)) {
            cfw_hp_tunnel_close_up(conn);
        }
        /* Whole conn done when the up leg is gone and everything
         * staged downstream has flushed. */
        if (conn->tun_dn_eof && conn->resp_pos >= conn->resp.size &&
            cfw_http1_conn_pending_out(&conn->http) == 0) {
            cfw_hp_conn_close(conn);
            return;
        }
        if (!progress) {
            break;
        }
    }
blocked:
    return;
}

/* Recomputes pollset interest for both tunnel legs. The downstream
 * registration is the shared conn->poll_handle path; the upstream
 * fd gets its own registration under CFW_HP_TUNNEL_TOKEN. Interest
 * mirrors the service preconditions so a full staging buffer cannot
 * spin on level-triggered readiness. */
static void cfw_hp_tunnel_up_interest(cfw_http_proxy_t *proxy,
                                      cfw_hp_conn_t *conn,
                                      uint32_t events)
{
    cfw_status_t st;

    if (conn->up_registered) {
        if (events == 0) {
            (void)cfw_pollset_remove(proxy->pollset,
                                     conn->up_poll_handle);
            conn->up_registered = 0;
            return;
        }
        st = cfw_pollset_modify(proxy->pollset, conn->up_poll_handle,
                                events, CFW_HP_TUNNEL_TOKEN);
        if (st != CFW_OK) {
            (void)cfw_pollset_remove(proxy->pollset,
                                     conn->up_poll_handle);
            conn->up_registered = 0;
        }
        return;
    }
    if (events == 0 || !cfw_fd_valid(&conn->up_fd)) {
        return;
    }
    conn->up_poll_handle = cfw_fd_get(&conn->up_fd);
    st = cfw_pollset_add(proxy->pollset, conn->up_poll_handle, events,
                         CFW_HP_TUNNEL_TOKEN);
    if (st == CFW_OK) {
        conn->up_registered = 1;
    }
}

/* ------------------------------------------------------------------ */
/* Downstream event servicing                                           */
/* ------------------------------------------------------------------ */

/* Services request events until WOULDBLOCK, message completion (which
 * dispatches upstream), or a terminal state. */
static void cfw_hp_service_read(cfw_http_proxy_t *proxy,
                                cfw_hp_conn_t *conn)
{
    cfw_http1_event_t event;
    cfw_status_t st;
    /* Must drain every event the parser can produce from buffered
     * input: stopping early while server.pending still holds bytes
     * would stall the conn — the socket is drained so no POLL_IN
     * fires again until the peer sends more. The cap is far above
     * what max_pending_size can produce. */
    int guard = 0;

    {
        cfw_status_t gate = cfw_hp_tls_gate(conn);
        if (gate == CFW_ERROR_IO) {
            cfw_hp_conn_close(conn);
            return;
        }
        if (gate == CFW_ERROR_WOULDBLOCK) {
            return;
        }
    }
    while (conn->state == CFW_HP_READING && guard++ < 65536) {
        st = cfw_http1_conn_next_event(&conn->http, &event);
        if (st == CFW_ERROR_WOULDBLOCK) {
            return;
        }
        if (st != CFW_OK) {
            /* CFW_ERROR_IO or protocol failure: drop the conn. If an
             * upstream request were in flight we would be in
             * CFW_HP_UPSTREAM and never get here. */
            cfw_hp_conn_close(conn);
            return;
        }
        switch (event.kind) {
        case CFW_HTTP1_EV_HEAD: {
            cfw_http_message_framing_t framing;
            /* A pipelined HEAD while a previous request is still
             * open cannot happen: MESSAGE_DONE precedes the next
             * HEAD. Stage the new request. */
            cfw_hp_conn_clear_request(conn);
            if (cfw_hp_stage_request(conn, &event) != CFW_OK ||
                cfw_http_request_framing(&event.head, &framing) !=
                    CFW_OK) {
                (void)cfw_hp_build_head_only(conn, 400,
                                             &conn->req_version);
                conn->state = CFW_HP_WRITING;
                return;
            }
            conn->req_framing = framing;
            conn->req_streaming =
                framing.framing == CFW_HTTP_BODY_CHUNKED ||
                (framing.framing == CFW_HTTP_BODY_CONTENT_LENGTH &&
                 framing.content_length != 0);
            if (conn->req_streaming) {
                /* Dispatch at HEAD so the upstream request starts
                 * while downstream body bytes are still arriving;
                 * BODY/MESSAGE_DONE events feed the pull source. */
                cfw_hp_dispatch(proxy, conn);
                cfw_hp_service_request_body(conn);
                return;
            }
            break;
        }
        case CFW_HTTP1_EV_BODY:
            if ((uint64_t)conn->req_body.size + event.body.size >
                proxy->max_request_body_size) {
                (void)cfw_hp_build_head_only(conn, 413,
                                             &conn->req_version);
                conn->state = CFW_HP_WRITING;
                return;
            }
            if (cfw_buffer_append(&conn->req_body, event.body.data,
                                  event.body.size) != CFW_OK) {
                (void)cfw_hp_build_head_only(conn, 413,
                                             &conn->req_version);
                conn->state = CFW_HP_WRITING;
                return;
            }
            break;
        case CFW_HTTP1_EV_MESSAGE_DONE:
            conn->req_keep_alive = conn->http.server.keep_alive;
            /* The conn auto-marks close_after_write on non-keep-alive;
             * clear it so sliced writes cannot close early — we close
             * ourselves when the response finishes. */
            conn->http.close_after_write = 0;
            cfw_hp_dispatch(proxy, conn);
            return;
        case CFW_HTTP1_EV_ERROR: {
            uint32_t code = event.error_kind ==
                                    CFW_HTTP1_ERR_BODY_TOO_LARGE
                                ? 413u
                                : 400u;
            conn->req_version.major = 1;
            conn->req_version.minor = 1;
            (void)cfw_hp_build_head_only(conn, code, &conn->req_version);
            conn->state = CFW_HP_WRITING;
            /* The conn marked close_after_write on EV_ERROR; the
             * small response drains in one flush and closes. */
            return;
        }
        }
    }
}

/* Drains the response buffer through the conn output queue. */
static void cfw_hp_service_write(cfw_hp_conn_t *conn)
{
    cfw_status_t st;
    for (;;) {
        st = cfw_http1_conn_flush(&conn->http);
        if (st == CFW_ERROR_IO) {
            if (conn->state == CFW_HP_STREAMING &&
                !conn->stream_done) {
                /* Upstream still in flight: orphan so the done
                 * callback can release staging safely. */
                cfw_hp_conn_orphan(conn);
            } else {
                cfw_hp_conn_close(conn);
            }
            return;
        }
        if (conn->state == CFW_HP_STREAMING && !conn->stream_done) {
            /* Body still arriving; fall through to stage whatever
             * is buffered — completion is only possible once
             * stream_done is set by the done callback. */
        } else if (conn->resp_pos >= conn->resp.size &&
                   cfw_http1_conn_pending_out(&conn->http) == 0) {
            /* Response fully written. */
            if (conn->req_body_drain) {
                /* Downstream request body still arriving (ADR 0100):
                 * defer reuse/close until MESSAGE_DONE so leftover
                 * body bytes cannot corrupt the next request or
                 * RST the response we just wrote. */
                conn->state = CFW_HP_DRAIN;
                cfw_hp_service_request_drain(conn);
                cfw_hp_update_interest(conn->proxy, conn);
                return;
            }
            if (!conn->req_keep_alive ||
                cfw_http1_conn_is_closed(&conn->http)) {
                cfw_hp_conn_close(conn);
            } else {
                cfw_hp_conn_clear_request(conn);
                cfw_hp_conn_clear_response(conn);
                conn->state = CFW_HP_READING;
                /* A pipelined next request may already sit in the
                 * parser buffer with no new socket readiness; kick
                 * the read service once (ADR 0100 drain path). */
                cfw_hp_service_read(conn->proxy, conn);
            }
            return;
        }
        if (st == CFW_ERROR_WOULDBLOCK) {
            return; /* wait for POLL_OUT */
        }
        /* Queue is empty; stage the next slice. */
        {
            size_t pending = cfw_http1_conn_pending_out(&conn->http);
            size_t free_bytes;
            size_t n;
            if (pending >= conn->http.max_out_size) {
                return;
            }
            free_bytes = conn->http.max_out_size - pending;
            n = conn->resp.size - conn->resp_pos;
            if (n > free_bytes) {
                n = free_bytes;
            }
            if (n == 0) {
                return;
            }
            if (cfw_http1_conn_queue(&conn->http,
                                     conn->resp.data + conn->resp_pos,
                                     n) != CFW_OK) {
                if (conn->state == CFW_HP_STREAMING &&
                    !conn->stream_done) {
                    cfw_hp_conn_orphan(conn);
                } else {
                    cfw_hp_conn_close(conn);
                }
                return;
            }
            conn->resp_pos += n;
            if (conn->resp_pos == conn->resp.size) {
                /* Fully staged into the conn queue: reclaim the
                 * staging buffer so streaming bodies do not grow it
                 * without bound. */
                cfw_buffer_clear(&conn->resp);
                conn->resp_pos = 0;
            }
        }
    }
}

/* Downstream died while an upstream exchange is in flight: close
 * the socket and drop poll interest but keep the slot — and its
 * request/response staging — until the async done callback releases
 * it, so head/body sink callbacks never touch freed state
 * (ADR 0097). */
static void cfw_hp_conn_orphan(cfw_hp_conn_t *conn)
{
    if (conn->proxy != NULL && conn->poll_registered) {
        (void)cfw_pollset_remove(conn->proxy->pollset,
                                 conn->poll_handle);
        conn->poll_registered = 0;
    }
    cfw_http1_conn_close(&conn->http);
    conn->state = CFW_HP_ORPHAN;
    /* A sink-paused upstream holds a chunk that only resume retries;
     * nudge so the orphaned conn's discarding sink can accept it and
     * the request is not stalled until its deadline. */
    if (conn->proxy != NULL && conn->proxy->client != NULL) {
        cfw_hp_sink_resume_all(conn->proxy);
        cfw_hp_source_resume_all(conn->proxy);
    }
}

/* Recomputes and applies the pollset interest for a connection. */
static void cfw_hp_update_interest(cfw_http_proxy_t *proxy,
                                   cfw_hp_conn_t *conn)
{
    uint32_t events = 0;
    cfw_status_t st;

    if (!conn->used || conn->proxy == NULL) {
        return;
    }
    if (conn->tls != NULL && !cfw_tls_handshake_done(conn->tls) &&
        cfw_fd_valid(&conn->http.fd)) {
        /* Handshake gate: reads always possible, writes only when
         * the session asked — arming POLLOUT unconditionally would
         * spin on a writable socket while the peer stalls. */
        events = CFW_POLL_IN;
        if (cfw_tls_conn_want_write(conn->tls)) {
            events |= CFW_POLL_OUT;
        }
    } else if (conn->state == CFW_HP_READING &&
               cfw_fd_valid(&conn->http.fd)) {
        events = CFW_POLL_IN;
    } else if (conn->state == CFW_HP_WRITING ||
               conn->state == CFW_HP_DONE_CLOSE) {
        if (cfw_fd_valid(&conn->http.fd)) {
            events = CFW_POLL_OUT;
            if (conn->req_body_drain) {
                events |= CFW_POLL_IN;
            }
        }
    } else if (conn->state == CFW_HP_UPSTREAM && conn->req_streaming &&
               !conn->req_body_done && !conn->req_body_paused &&
               cfw_fd_valid(&conn->http.fd)) {
        /* Upload still open downstream: keep reading body events
         * while the upstream request is in flight. */
        events = CFW_POLL_IN;
    } else if (conn->state == CFW_HP_STREAMING &&
               cfw_fd_valid(&conn->http.fd)) {
        /* Stream only needs the socket when bytes are staged or
         * queued; body_sink appends are kicked by the step loop, so
         * an empty pipeline must not arm POLL_OUT (level-triggered
         * writability would spin). */
        if (conn->req_body_drain) {
            events = CFW_POLL_IN;
        }
        if (conn->resp_pos < conn->resp.size ||
            cfw_http1_conn_pending_out(&conn->http) != 0) {
            events |= CFW_POLL_OUT;
        }
    } else if (conn->state == CFW_HP_DRAIN &&
               cfw_fd_valid(&conn->http.fd)) {
        events = CFW_POLL_IN;
    } else if (conn->state == CFW_HP_TUNNEL) {
        /* Splice (ADR 0102): arm IN only while the corresponding
         * staging queue has room so a full buffer cannot spin on
         * level-triggered readiness; OUT only while bytes are
         * pending downstream. */
        if (cfw_fd_valid(&conn->http.fd)) {
            if (!conn->tun_up_eof &&
                conn->tun_up.size - conn->tun_up_pos <
                    proxy->out_buffer_size) {
                events |= CFW_POLL_IN;
            }
            if (conn->resp_pos < conn->resp.size ||
                cfw_http1_conn_pending_out(&conn->http) != 0) {
                events |= CFW_POLL_OUT;
            }
        }
        {
            uint32_t up_events = 0;
            if (cfw_fd_valid(&conn->up_fd)) {
                if (!conn->tun_dn_eof &&
                    conn->resp.size - conn->resp_pos <
                        proxy->out_buffer_size) {
                    up_events |= CFW_POLL_IN;
                }
                if (conn->tun_up_pos < conn->tun_up.size ||
                    (conn->up_tls != NULL &&
                     cfw_tls_conn_want_write(conn->up_tls))) {
                    up_events |= CFW_POLL_OUT;
                }
            }
            cfw_hp_tunnel_up_interest(proxy, conn, up_events);
        }
    } else {
        events = 0;
    }
    if (conn->poll_registered) {
        st = cfw_pollset_modify(proxy->pollset, conn->poll_handle,
                                events, CFW_HP_CONN_TOKEN);
        if (st != CFW_OK && events == 0) {
            (void)cfw_pollset_remove(proxy->pollset,
                                     conn->poll_handle);
            conn->poll_registered = 0;
        }
        return;
    }
    if (events == 0 || !cfw_fd_valid(&conn->http.fd)) {
        return;
    }
    conn->poll_handle = cfw_fd_get(&conn->http.fd);
    st = cfw_pollset_add(proxy->pollset, conn->poll_handle, events,
                         CFW_HP_CONN_TOKEN);
    if (st == CFW_OK) {
        conn->poll_registered = 1;
    }
}

/* ------------------------------------------------------------------ */
/* Accept                                                                */
/* ------------------------------------------------------------------ */

static void cfw_hp_accept(cfw_http_proxy_t *proxy)
{
    int guard = 0;
    while (guard++ < 64) {
        cfw_fd_t client_fd;
        cfw_addr_t peer;
        cfw_hp_conn_t *conn;
        cfw_http1_conn_options_t copts;
        cfw_status_t st;

        cfw_fd_init(&client_fd);
        st = cfw_net_accept(&proxy->listener, &peer, &client_fd);
        if (st == CFW_ERROR_WOULDBLOCK) {
            return;
        }
        if (st != CFW_OK) {
            return;
        }
        conn = cfw_hp_conn_alloc(proxy);
        if (conn == NULL) {
            cfw_fd_close(&client_fd);
            return;
        }
        memset(&conn->http, 0, sizeof(conn->http));
        cfw_fd_init(&conn->http.fd);
        memset(&copts, 0, sizeof(copts));
        copts.http = proxy->http_opts;
        copts.http.max_body_size = proxy->max_request_body_size;
        copts.max_out_size = proxy->out_buffer_size;
#if CFW_HAVE_TLS
        if (proxy->tls_ctx != NULL) {
            cfw_status_t tst = cfw_tls_conn_create(
                proxy->tls_ctx, cfw_fd_get(&client_fd), &conn->tls);
            if (tst != CFW_OK) {
                cfw_fd_close(&client_fd);
                continue;
            }
            conn->transport.user = conn->tls;
            conn->transport.read = cfw_hp_tls_read;
            conn->transport.write = cfw_hp_tls_write;
            conn->transport.close = cfw_hp_tls_close;
            copts.transport = &conn->transport;
        }
#endif
        st = cfw_http1_conn_init(&conn->http, &client_fd, &copts);
        if (st != CFW_OK) {
#if CFW_HAVE_TLS
            if (conn->tls != NULL) {
                cfw_tls_conn_destroy(conn->tls);
                conn->tls = NULL;
            }
#endif
            /* Ownership of client_fd stays with the caller on
             * failure — close it. */
            cfw_fd_close(&client_fd);
            cfw_hp_conn_clear_request(conn);
            conn->used = 0;
            continue;
        }
        conn->used = 1;
        conn->state = CFW_HP_READING;
        conn->peer = peer;
        if (cfw_addr_to_str(&peer, conn->peer_text,
                            sizeof(conn->peer_text)) == CFW_OK) {
            conn->have_peer_text = 1;
            if (cfw_addr_is_ipv6(&peer)) {
                /* Bracket IPv6 literals for XFF readability. */
                size_t l = strlen(conn->peer_text);
                if (l + 3u < sizeof(conn->peer_text)) {
                    memmove(conn->peer_text + 1, conn->peer_text, l + 1u);
                    conn->peer_text[0] = '[';
                    conn->peer_text[l + 1] = ']';
                    conn->peer_text[l + 2] = '\0';
                }
            }
        }
        if (cfw_time_now(&conn->last_active) != CFW_OK) {
            conn->last_active = (cfw_timepoint_t){0};
        }
        proxy->conn_count++;
        conn->proxy = proxy;
        cfw_hp_service_read(proxy, conn);
        cfw_hp_update_interest(proxy, conn);
    }
}

/* ------------------------------------------------------------------ */
/* Lifecycle                                                            */
/* ------------------------------------------------------------------ */

static void cfw_hp_free_conns(cfw_http_proxy_t *proxy)
{
    size_t i;
    if (proxy->conns == NULL) {
        return;
    }
    for (i = 0; i < proxy->max_connections; i++) {
        cfw_hp_conn_t *conn = &proxy->conns[i];
        if (conn->used) {
            cfw_http1_conn_free(&conn->http);
        }
#if CFW_HAVE_TLS
        if (conn->up_tls != NULL) {
            cfw_tls_conn_destroy(conn->up_tls);
            conn->up_tls = NULL;
        }
#endif
        free(conn->target);
        free(conn->headers);
        free(conn->hdr_mem);
        cfw_buffer_free(&conn->req_body);
        cfw_buffer_free(&conn->resp);
        cfw_buffer_free(&conn->tun_up);
        if (cfw_fd_valid(&conn->up_fd)) {
            cfw_fd_close(&conn->up_fd);
        }
        free(conn->upgrade_proto);
    }
    free(proxy->conns);
    proxy->conns = NULL;
}

cfw_status_t cfw_http_proxy_create(cfw_http_proxy_t **out,
                                    const cfw_http_proxy_options_t *options)
{
    cfw_http_proxy_t *proxy;
    cfw_addr_t addr;
    cfw_addr_family_t fam;
    cfw_status_t st;
    size_t i;

    if (out == NULL || options == NULL ||
        options->upstreams == NULL || options->upstream_count == 0 ||
        options->upstream_count > CFW_HP_MAX_UPSTREAMS ||
        (options->ipv6 != 0 && options->ipv6 != 1) ||
        (options->health_check_path != NULL &&
         options->health_check_path[0] != '\0' &&
         (options->health_check_path[0] != '/' ||
          strlen(options->health_check_path) > 512u))) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }

    proxy = calloc(1, sizeof(*proxy));
    if (proxy == NULL) {
        return CFW_ERROR_NOMEM;
    }
    atomic_init(&proxy->stopping, 0);
    proxy->max_connections = options->max_connections != 0
                                 ? options->max_connections
                                 : CFW_HP_DEFAULT_MAX_CONNECTIONS;
    if (proxy->max_connections > 65536) {
        free(proxy);
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    proxy->upstream_count = options->upstream_count;
    proxy->max_request_body_size =
        options->max_request_body_size != 0
            ? options->max_request_body_size
            : CFW_HP_DEFAULT_MAX_REQUEST_BODY;
    proxy->out_buffer_size = options->out_buffer_size != 0
                                 ? options->out_buffer_size
                                 : CFW_HP_DEFAULT_OUT_BUFFER;
    proxy->http_opts = options->http;
    if (proxy->http_opts.max_head_size == 0) {
        proxy->http_opts.max_head_size = CFW_HP_DEFAULT_HEAD_SIZE;
    }
    if (proxy->http_opts.max_pending_size == 0) {
        proxy->http_opts.max_pending_size =
            CFW_HP_DEFAULT_PENDING_SIZE;
    }
    proxy->idle_timeout = options->idle_timeout;
    if (proxy->idle_timeout.nanoseconds == 0 &&
        cfw_duration_from_millis(CFW_HP_DEFAULT_IDLE_TIMEOUT_MS,
                                 &proxy->idle_timeout) != CFW_OK) {
        free(proxy);
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    proxy->step_quantum = options->step_quantum;
    proxy->least_connections = options->least_connections;
    proxy->upstream_failure_threshold =
        options->upstream_failure_threshold != 0
            ? options->upstream_failure_threshold
            : 3;
    proxy->upstream_retry_cooldown = options->upstream_retry_cooldown;
    if (proxy->upstream_retry_cooldown.nanoseconds == 0 &&
        cfw_duration_from_millis(30000,
                                 &proxy->upstream_retry_cooldown) !=
            CFW_OK) {
        free(proxy);
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    if (proxy->step_quantum.nanoseconds == 0 &&
        cfw_duration_from_millis(CFW_HP_DEFAULT_STEP_QUANTUM_MS,
                                 &proxy->step_quantum) != CFW_OK) {
        free(proxy);
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    proxy->client_options = options->client_options;
    proxy->health_check_interval = options->health_check_interval;
    if (proxy->health_check_interval.nanoseconds == 0 &&
        cfw_duration_from_millis(10000,
                                 &proxy->health_check_interval) !=
            CFW_OK) {
        free(proxy);
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    proxy->health_check_timeout = options->health_check_timeout;
    if (options->health_check_path != NULL &&
        options->health_check_path[0] != '\0') {
        proxy->health_check_path =
            malloc(strlen(options->health_check_path) + 1u);
        if (proxy->health_check_path == NULL) {
            free(proxy);
            return CFW_ERROR_NOMEM;
        }
        strcpy(proxy->health_check_path, options->health_check_path);
    }
    if (options->tls_ctx != NULL && !CFW_HAVE_TLS) {
        free(proxy);
        return CFW_ERROR_UNAVAILABLE;
    }
    proxy->tls_ctx = options->tls_ctx;

    st = cfw_pollset_create(&proxy->pollset);
    if (st != CFW_OK) {
        free(proxy);
        return st;
    }

    /* Upstreams: resolve once, keep an owned copy of the authority
     * string (the async client requires it to outlive each request). */
    proxy->upstreams = calloc(proxy->upstream_count,
                              sizeof(*proxy->upstreams));
    if (proxy->upstreams == NULL) {
        st = CFW_ERROR_NOMEM;
        goto fail;
    }
    for (i = 0; i < proxy->upstream_count; i++) {
        const cfw_http_proxy_upstream_t *u = &options->upstreams[i];
        struct cfw_hp_upstream *dst = &proxy->upstreams[i];
        if (u->host == NULL || u->host[0] == '\0' || u->port == 0) {
            st = CFW_ERROR_INVALID_ARGUMENT;
            goto fail;
        }
        st = cfw_addr_resolve(&dst->addr, u->host, u->port,
                              CFW_ADDR_FAMILY_IPV4);
        if (st != CFW_OK) {
            st = cfw_addr_resolve(&dst->addr, u->host, u->port,
                                  CFW_ADDR_FAMILY_IPV6);
        }
        if (st != CFW_OK) {
            goto fail;
        }
        dst->host = malloc(strlen(u->host) + 1u);
        if (dst->host == NULL) {
            st = CFW_ERROR_NOMEM;
            goto fail;
        }
        strcpy(dst->host, u->host);
        dst->tls_ctx = u->tls_ctx;
        dst->use_h2 = u->use_http2 != 0;
        dst->owner = proxy;
    }

    /* First probe per upstream lands one interval after create
     * (ADR 0101); probing disabled leaves the deadlines zeroed and
     * the tick returns early. */
    if (proxy->health_check_path != NULL) {
        cfw_timepoint_t probe0;
        if (cfw_time_now(&probe0) == CFW_OK &&
            cfw_timepoint_add(&probe0, &proxy->health_check_interval,
                              &probe0) == CFW_OK) {
            for (i = 0; i < proxy->upstream_count; i++) {
                proxy->upstreams[i].probe_deadline = probe0;
            }
        }
    }

    /* Downstream connection slots with per-conn buffers. */
    proxy->conns = calloc(proxy->max_connections, sizeof(*proxy->conns));
    if (proxy->conns == NULL) {
        st = CFW_ERROR_NOMEM;
        goto fail;
    }
    for (i = 0; i < proxy->max_connections; i++) {
        cfw_hp_conn_t *conn = &proxy->conns[i];
        cfw_fd_init(&conn->http.fd);
        cfw_fd_init(&conn->up_fd);
        if (cfw_buffer_init(&conn->req_body) != CFW_OK ||
            cfw_buffer_init(&conn->resp) != CFW_OK ||
            cfw_buffer_init(&conn->tun_up) != CFW_OK) {
            st = CFW_ERROR_NOMEM;
            goto fail;
        }
    }
    proxy->conn_count = 0;

    /* Shared upstream client. */
    st = cfw_http_async_client_create(&proxy->client,
                                      &proxy->client_options);
    if (st != CFW_OK) {
        goto fail;
    }

    /* Shared h2 upstream client (ADR 0112), created only when an
     * upstream opted in; options derive from client_options where
     * the semantics match. */
    for (i = 0; i < proxy->upstream_count; i++) {
        if (proxy->upstreams[i].use_h2) {
            cfw_http2_client_options_t h2opts;
            memset(&h2opts, 0, sizeof(h2opts));
            h2opts.max_connections = proxy->client_options.max_connections;
            h2opts.max_pending = proxy->client_options.max_pending;
            h2opts.max_head_size = proxy->client_options.max_head_size;
            h2opts.max_body_size = proxy->client_options.max_body_size;
            h2opts.connect_timeout =
                proxy->client_options.connect_timeout;
            h2opts.request_timeout =
                proxy->client_options.request_timeout;
            h2opts.idle_timeout = proxy->client_options.idle_timeout;
            st = cfw_http2_client_create(&proxy->client_h2, &h2opts);
            break;
        }
    }
    if (st != CFW_OK) {
        goto fail;
    }

    /* Listener. */
    st = cfw_net_socket(options->ipv6 ? AF_INET6 : AF_INET, SOCK_STREAM,
                        0, &proxy->listener);
    if (st != CFW_OK) {
        goto fail;
    }
    if (options->host != NULL && options->host[0] != '\0') {
        fam = options->ipv6 ? CFW_ADDR_FAMILY_IPV6
                           : CFW_ADDR_FAMILY_IPV4;
        st = cfw_addr_resolve(&addr, options->host, options->port,
                              fam);
    } else {
        st = cfw_addr_any(options->port, options->ipv6, &addr);
    }
    if (st != CFW_OK ||
        cfw_net_bind(&proxy->listener, &addr) != CFW_OK ||
        cfw_net_listen(&proxy->listener, 128) != CFW_OK) {
        st = CFW_ERROR_IO;
        goto fail;
    }
    {
        cfw_addr_t bound;
        if (cfw_net_local_addr(&proxy->listener, &bound) == CFW_OK) {
            uint16_t p = 0;
            if (cfw_addr_port(&bound, &p) == CFW_OK) {
                proxy->port = p;
            }
        }
    }
    proxy->listening = 1;
    if (cfw_pollset_add(proxy->pollset, cfw_fd_get(&proxy->listener),
                        CFW_POLL_IN, CFW_HP_LISTENER_TOKEN) == CFW_OK) {
        proxy->listener_registered = 1;
    }

    *out = proxy;
    return CFW_OK;

fail:
    if (proxy->client_h2 != NULL) {
        cfw_http2_client_destroy(proxy->client_h2);
    }
    if (proxy->client != NULL) {
        cfw_http_async_client_destroy(proxy->client);
    }
    if (proxy->conns != NULL) {
        for (i = 0; i < proxy->max_connections; i++) {
            cfw_buffer_free(&proxy->conns[i].req_body);
            cfw_buffer_free(&proxy->conns[i].resp);
            cfw_buffer_free(&proxy->conns[i].tun_up);
            if (cfw_fd_valid(&proxy->conns[i].up_fd)) {
                cfw_fd_close(&proxy->conns[i].up_fd);
            }
            free(proxy->conns[i].upgrade_proto);
        }
        free(proxy->conns);
    }
    if (proxy->upstreams != NULL) {
        for (i = 0; i < proxy->upstream_count; i++) {
            free(proxy->upstreams[i].host);
        }
        free(proxy->upstreams);
    }
    if (proxy->pollset != NULL) {
        cfw_pollset_destroy(proxy->pollset);
    }
    free(proxy->health_check_path);
    cfw_fd_close(&proxy->listener);
    free(proxy);
    return st;
}

void cfw_http_proxy_destroy(cfw_http_proxy_t *proxy)
{
    size_t i;
    if (proxy == NULL) {
        return;
    }
    /* Destroy the clients first: they abandon in-flight requests
     * without invoking done callbacks, so no conn staging is
     * touched afterwards. */
    if (proxy->client_h2 != NULL) {
        cfw_http2_client_destroy(proxy->client_h2);
    }
    if (proxy->client != NULL) {
        cfw_http_async_client_destroy(proxy->client);
    }
    cfw_fd_close(&proxy->listener);
    if (proxy->pollset != NULL) {
        cfw_pollset_destroy(proxy->pollset);
    }
    cfw_hp_free_conns(proxy);
    if (proxy->upstreams != NULL) {
        for (i = 0; i < proxy->upstream_count; i++) {
            free(proxy->upstreams[i].host);
        }
        free(proxy->upstreams);
    }
    free(proxy->health_check_path);
    free(proxy);
}

/* Sweeps downstream connections idle past idle_timeout. Only
 * pre-dispatch states are eligible; in-flight upstream work is
 * bounded by the client's own request_timeout. */
static void cfw_hp_reap_idle(cfw_http_proxy_t *proxy)
{
    cfw_timepoint_t now;
    size_t i;
    if (cfw_time_now(&now) != CFW_OK) {
        return;
    }
    for (i = 0; i < proxy->max_connections; i++) {
        cfw_hp_conn_t *conn = &proxy->conns[i];
        cfw_timepoint_t deadline;
        int expired = 0;
        if (!conn->used ||
            (conn->state != CFW_HP_READING)) {
            continue;
        }
        if (cfw_timepoint_add(&conn->last_active, &proxy->idle_timeout,
                              &deadline) != CFW_OK ||
            cfw_deadline_expired(&deadline, &expired) != CFW_OK ||
            !expired) {
            continue;
        }
        cfw_hp_conn_close(conn);
    }
}

cfw_status_t cfw_http_proxy_step(cfw_http_proxy_t *proxy,
                                 const cfw_timepoint_t *wait_deadline)
{
    cfw_timepoint_t now;
    cfw_timepoint_t qend;
    cfw_timepoint_t client_dl;
    cfw_timepoint_t downstream_dl;
    cfw_poll_event_t events[CFW_HP_MAX_EVENTS];
    size_t count = 0;
    size_t i;
    cfw_status_t st;

    if (proxy == NULL) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    if (cfw_time_now(&now) != CFW_OK) {
        return CFW_ERROR_IO;
    }
    if (cfw_timepoint_add(&now, &proxy->step_quantum, &qend) !=
        CFW_OK) {
        return CFW_ERROR_IO;
    }

    /* Dispatch due health probes (ADR 0101) so accepted ones start
     * on this iteration's client pump. */
    cfw_hp_probes_tick(proxy);

    /* Pump upstream for up to one quantum; upstream readiness wakes
     * this wait early. */
    client_dl = qend;
    if (wait_deadline != NULL) {
        cfw_duration_t diff;
        if (cfw_timepoint_diff(wait_deadline, &client_dl, &diff) ==
                CFW_OK &&
            diff.nanoseconds < 0) {
            client_dl = *wait_deadline;
        }
    }
    (void)cfw_http_async_step(proxy->client, &client_dl);
    if (proxy->client_h2 != NULL) {
        (void)cfw_http2_client_step(proxy->client_h2, &client_dl);
    }

    /* Streaming relay (ADR 0097): upstream callbacks may have staged
     * response bytes, completed exchanges, or paused on sink
     * backpressure. Retry paused sinks first (capacity may have
     * freed), then drain every streaming conn's staged output. */
    cfw_hp_sink_resume_all(proxy);
    cfw_hp_source_resume_all(proxy);
    /* Upstream consumption may have drained a paused request-body
     * queue; resume downstream reads for those conns. */
    for (i = 0; i < proxy->max_connections; i++) {
        cfw_hp_conn_t *uconn = &proxy->conns[i];
        if (uconn->used && uconn->state == CFW_HP_UPSTREAM &&
            uconn->req_streaming && !uconn->req_body_done &&
            uconn->req_body_paused) {
            cfw_hp_service_request_body(uconn);
            cfw_hp_update_interest(proxy, uconn);
        }
    }
    /* Conns draining a late request body (ADR 0100) may hold parser-
     * buffered events with no new socket readiness; service them
     * every step so the drain cannot stall. */
    for (i = 0; i < proxy->max_connections; i++) {
        cfw_hp_conn_t *dconn = &proxy->conns[i];
        if (dconn->used && dconn->req_body_drain) {
            cfw_hp_service_request_drain(dconn);
            cfw_hp_update_interest(proxy, dconn);
        }
    }
    for (i = 0; i < proxy->max_connections; i++) {
        cfw_hp_conn_t *sconn = &proxy->conns[i];
        if (sconn->used && sconn->state == CFW_HP_STREAMING) {
            cfw_hp_service_write(sconn);
        }
    }

    cfw_hp_reap_idle(proxy);

    /* Wait on downstream readiness for up to one quantum (or the
     * caller's earlier deadline). */
    downstream_dl = qend;
    if (wait_deadline != NULL) {
        cfw_duration_t diff;
        if (cfw_timepoint_diff(wait_deadline, &downstream_dl, &diff) ==
                CFW_OK &&
            diff.nanoseconds < 0) {
            downstream_dl = *wait_deadline;
        }
    }
    st = cfw_pollset_wait(proxy->pollset, &downstream_dl, events,
                          CFW_HP_MAX_EVENTS, &count);
    if (st != CFW_OK && st != CFW_ERROR_TIMEOUT) {
        return st;
    }

    /* Listener first so accepts are prompt. */
    for (i = 0; i < count; i++) {
        if (events[i].token == CFW_HP_LISTENER_TOKEN) {
            if (!atomic_load_explicit(&proxy->stopping,
                                      memory_order_acquire)) {
                cfw_hp_accept(proxy);
            }
        }
    }
    /* Upstream tunnel legs (ADR 0102): second registration per
     * upgraded conn, matched by poll handle. */
    for (i = 0; i < count; i++) {
        cfw_hp_conn_t *tconn = NULL;
        intptr_t handle;
        size_t j;
        if (events[i].token != CFW_HP_TUNNEL_TOKEN) {
            continue;
        }
        handle = events[i].handle;
        for (j = 0; j < proxy->max_connections; j++) {
            if (proxy->conns[j].used && proxy->conns[j].up_registered &&
                proxy->conns[j].up_poll_handle == handle &&
                proxy->conns[j].state == CFW_HP_TUNNEL) {
                tconn = &proxy->conns[j];
                break;
            }
        }
        if (tconn == NULL) {
            continue;
        }
        (void)cfw_time_now(&tconn->last_active);
        cfw_hp_service_tunnel(proxy, tconn);
        cfw_hp_update_interest(proxy, tconn);
    }
    for (i = 0; i < count; i++) {
        cfw_hp_conn_t *conn;
        if (events[i].token != CFW_HP_CONN_TOKEN) {
            continue;
        }
        /* Recover the conn from its poll handle: conns are a fixed
         * array; find by stored handle. */
        intptr_t handle = events[i].handle;
        size_t j;
        conn = NULL;
        for (j = 0; j < proxy->max_connections; j++) {
            if (proxy->conns[j].used && proxy->conns[j].poll_registered &&
                proxy->conns[j].poll_handle == handle) {
                conn = &proxy->conns[j];
                break;
            }
        }
        if (conn == NULL) {
            continue;
        }
        if (events[i].events & (CFW_POLL_ERR | CFW_POLL_HUP)) {
            /* ERR/HUP are implicit readiness; the service functions
             * surface the real error via recv/send. */
        }
        if (conn->state == CFW_HP_UPSTREAM && conn->req_streaming &&
            !conn->req_body_done) {
            /* Request body still arriving downstream while the
             * upstream exchange is in flight (ADR 0100). */
            if (events[i].events &
                (CFW_POLL_IN | CFW_POLL_ERR | CFW_POLL_HUP)) {
                (void)cfw_time_now(&conn->last_active);
                cfw_hp_service_request_body(conn);
            }
            cfw_hp_update_interest(proxy, conn);
            continue;
        }
        if ((conn->state == CFW_HP_UPSTREAM ||
             conn->state == CFW_HP_STREAMING) &&
            (events[i].events & (CFW_POLL_ERR | CFW_POLL_HUP))) {
            /* Downstream died mid-exchange: orphan so the async
             * done callback can release staging safely. */
            cfw_hp_conn_orphan(conn);
            continue;
        }
        if (conn->req_body_drain &&
            (events[i].events &
             (CFW_POLL_IN | CFW_POLL_ERR | CFW_POLL_HUP))) {
            /* Late request-body drain (ADR 0100): runs alongside
             * response writes in WRITING/STREAMING/DRAIN states. */
            (void)cfw_time_now(&conn->last_active);
            cfw_hp_service_request_drain(conn);
        }
        if (conn->state == CFW_HP_READING) {
            if (events[i].events &
                (CFW_POLL_IN | CFW_POLL_ERR | CFW_POLL_HUP)) {
                (void)cfw_time_now(&conn->last_active);
                cfw_hp_service_read(proxy, conn);
            }
        } else if (conn->state == CFW_HP_TUNNEL) {
            if (events[i].events &
                (CFW_POLL_IN | CFW_POLL_OUT | CFW_POLL_ERR |
                 CFW_POLL_HUP)) {
                (void)cfw_time_now(&conn->last_active);
                cfw_hp_service_tunnel(proxy, conn);
            }
        } else if (conn->state == CFW_HP_WRITING ||
                   conn->state == CFW_HP_DONE_CLOSE ||
                   conn->state == CFW_HP_STREAMING) {
            if (events[i].events &
                (CFW_POLL_OUT | CFW_POLL_ERR | CFW_POLL_HUP)) {
                (void)cfw_time_now(&conn->last_active);
                cfw_hp_service_write(conn);
            }
        }
        cfw_hp_update_interest(proxy, conn);
    }
    /* Downstream body events may have fed or completed a paused
     * upstream request source during this step. */
    cfw_hp_source_resume_all(proxy);
    cfw_hp_reap_idle(proxy);
    return CFW_OK;
}

cfw_status_t cfw_http_proxy_run(cfw_http_proxy_t *proxy)
{
    cfw_timepoint_t deadline;
    cfw_status_t st;
    if (proxy == NULL) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    for (;;) {
        if (cfw_time_now(&deadline) != CFW_OK) {
            return CFW_ERROR_IO;
        }
        if (cfw_timepoint_add(&deadline,
                              &(cfw_duration_t){100000000LL},
                              &deadline) != CFW_OK) {
            return CFW_ERROR_IO;
        }
        st = cfw_http_proxy_step(proxy, &deadline);
        if (st != CFW_OK) {
            return st;
        }
        if (atomic_load_explicit(&proxy->stopping,
                                 memory_order_acquire)) {
            return CFW_OK;
        }
    }
}

void cfw_http_proxy_stop(cfw_http_proxy_t *proxy)
{
    if (proxy == NULL) {
        return;
    }
    atomic_store_explicit(&proxy->stopping, 1, memory_order_release);
    /* The pollset wait is bounded by step_quantum, so no explicit
     * wake channel is needed (same trade-off as cfw_proxy). */
}

int cfw_http_proxy_is_stopping(const cfw_http_proxy_t *proxy)
{
    return proxy != NULL &&
           atomic_load_explicit(&proxy->stopping,
                                memory_order_acquire) != 0;
}

size_t cfw_http_proxy_connection_count(const cfw_http_proxy_t *proxy)
{
    return proxy != NULL ? proxy->conn_count : 0;
}

uint16_t cfw_http_proxy_port(const cfw_http_proxy_t *proxy)
{
    return proxy != NULL ? proxy->port : 0;
}

size_t cfw_http_proxy_upstream_count(const cfw_http_proxy_t *proxy)
{
    return proxy != NULL ? proxy->upstream_count : 0;
}

int cfw_http_proxy_upstream_down(const cfw_http_proxy_t *proxy,
                                 size_t index)
{
    if (proxy == NULL || index >= proxy->upstream_count) {
        return -1;
    }
    return cfw_hp_upstream_down(&proxy->upstreams[index]);
}
