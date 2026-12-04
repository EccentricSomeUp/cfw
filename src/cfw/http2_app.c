/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#include "private/platform_detect.h"
#include "private/compress.h"

#include <cfw/cfw_config.h>
#include <cfw/http2_app.h>

#include <cfw/error_response.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CFW_H2AS_DEFAULT_MAX_HEADERS 32u
#define CFW_H2AS_DEFAULT_MAX_PARAMS 16u
#define CFW_H2AS_DEFAULT_MAX_STAGE (1024u * 1024u)

enum {
    CFW_H2AS_COLLECT = 0, /* request head built; body accumulating */
    CFW_H2AS_RESP_HEADERS, /* response HEADERS queued or retry pending */
    CFW_H2AS_RESP_BODY,    /* draining staged response body */
    CFW_H2AS_RESP_STREAM   /* pulling cfw_response_t.stream chunks */
};

typedef struct cfw_h2as_stream {
    uint32_t id;
    int phase;
    int discard;        /* rejected early: ignore inbound DATA */
    int req_ended;      /* STREAM_END seen */
    int resp_done;      /* END_STREAM queued on the response */
    int end_armed;      /* final response bytes known (eof or body) */
    int end_sent;       /* END_STREAM actually emitted */
    int stream_eof;     /* res.stream signalled eof */
    int stream_end_called;
    int cl_seen;        /* peer supplied Content-Length */
    int head_built;     /* request head synthesized (vs trailers) */
    cfw_http_method_t method;

    cfw_buffer_t path_buf;  /* :path copy (request target) */
    cfw_buffer_t head_buf;  /* serialized header lines, no terminator */
    cfw_buffer_t body_buf;  /* accumulated request body */
    cfw_buffer_t pend;      /* staged unsent response bytes */
    cfw_buffer_t comp;      /* gzip-compressed body scratch (ADR 0119) */
    cfw_buffer_t lname;     /* lowercased response field names (RFC 9113) */

    cfw_http_header_t *req_scratch; /* dispatch request-header parse */
    cfw_http_header_t *res_headers; /* response header scratch */
    cfw_route_param_t *params;
    cfw_hpack_header_t *out_hdrs; /* filtered response header array */
    cfw_response_t res;

    char request_id[CFW_REQUEST_ID_MAX + 1];
    char cl_buf[24];   /* synthesized Content-Length value */
    char date_buf[30]; /* synthesized Date value */
    cfw_timepoint_t start; /* first-HEADERS receipt time */
    cfw_strview_t route_pattern;
    uint64_t request_bytes;
    uint64_t response_bytes;
} cfw_h2as_stream_t;

/* --- small helpers --- */

static int cfw_h2as_ieq(const cfw_strview_t *a, const char *b)
{
    cfw_strview_t bs;
    int eq = 0;
    cfw_strview_from_cstr(&bs, b);
    if (a->size != bs.size) {
        return 0;
    }
    return cfw_strview_equal_nocase(a, &bs, &eq) == CFW_OK && eq;
}

static int cfw_h2as_has_ctl(const cfw_strview_t *v)
{
    size_t i;
    for (i = 0; i < v->size; i++) {
        unsigned char c = (unsigned char)v->data[i];
        if (c == '\r' || c == '\n' || c == '\0') {
            return 1;
        }
    }
    return 0;
}

static int cfw_h2as_hop_by_hop(const cfw_strview_t *name)
{
    return cfw_h2as_ieq(name, "connection") ||
           cfw_h2as_ieq(name, "keep-alive") ||
           cfw_h2as_ieq(name, "proxy-connection") ||
           cfw_h2as_ieq(name, "transfer-encoding") ||
           cfw_h2as_ieq(name, "upgrade") || cfw_h2as_ieq(name, "te") ||
           cfw_h2as_ieq(name, "http2-settings");
}

/* --- stream table --- */

static cfw_h2as_stream_t **cfw_h2as_streams(cfw_http2_app_t *app)
{
    return (cfw_h2as_stream_t **)app->streams;
}

static cfw_h2as_stream_t *cfw_h2as_find(cfw_http2_app_t *app,
                                      uint32_t stream_id)
{
    cfw_h2as_stream_t **t = cfw_h2as_streams(app);
    size_t i;
    for (i = 0; i < app->stream_count; i++) {
        if (t[i]->id == stream_id) {
            return t[i];
        }
    }
    return NULL;
}

static void cfw_h2as_stream_cleanup(cfw_h2as_stream_t *s)
{
    if (s == NULL) {
        return;
    }
    cfw_buffer_free(&s->path_buf);
    cfw_buffer_free(&s->head_buf);
    cfw_buffer_free(&s->body_buf);
    cfw_buffer_free(&s->pend);
    cfw_buffer_free(&s->comp);
    cfw_buffer_free(&s->lname);
    free(s->req_scratch);
    free(s->res_headers);
    free(s->params);
    free(s->out_hdrs);
    free(s);
}

/* Fires the done callback and releases the stream. */
static void cfw_h2as_finish(cfw_http2_app_t *app, cfw_h2as_stream_t *s)
{
    cfw_h2_app_result_t r;
    cfw_h2as_stream_t **t;
    size_t i;

    if (s->res.stream_end != NULL && s->res.stream != NULL &&
        !s->stream_end_called &&
        (s->phase == CFW_H2AS_RESP_BODY ||
         s->phase == CFW_H2AS_RESP_STREAM)) {
        s->stream_end_called = 1;
        s->res.stream_end(s->res.stream_user);
    }

    if (app->opts.done != NULL) {
        memset(&r, 0, sizeof(r));
        r.stream_id = s->id;
        r.method = s->method;
        r.target.data = (const char *)s->path_buf.data;
        r.target.size = s->path_buf.size;
        r.route_pattern = s->route_pattern;
        r.request_id.data = s->request_id;
        r.request_id.size = strlen(s->request_id);
        r.status = s->resp_done ? (int)s->res.status : 0;
        r.completed = s->resp_done;
        r.request_bytes = s->request_bytes;
        r.response_bytes = s->response_bytes;
        r.start = s->start;
        app->opts.done(app->opts.done_user, &r);
    }

    /* Unlink from the table (swap-with-last). */
    t = cfw_h2as_streams(app);
    for (i = 0; i < app->stream_count; i++) {
        if (t[i] == s) {
            t[i] = t[app->stream_count - 1];
            app->stream_count--;
            break;
        }
    }
    cfw_h2as_stream_cleanup(s);
}

static cfw_status_t cfw_h2as_alloc(cfw_http2_app_t *app, uint32_t stream_id,
                                   const cfw_http2_event_t *ev,
                                   cfw_h2as_stream_t **out)
{
    cfw_h2as_stream_t *s;
    cfw_h2as_stream_t **t;
    size_t mh = app->opts.max_headers != 0 ? app->opts.max_headers
                                           : CFW_H2AS_DEFAULT_MAX_HEADERS;
    size_t mp = app->opts.max_params != 0 ? app->opts.max_params
                                          : CFW_H2AS_DEFAULT_MAX_PARAMS;
    size_t mr = app->opts.max_response_headers != 0
                    ? app->opts.max_response_headers
                    : mh;
    cfw_status_t st;

    s = (cfw_h2as_stream_t *)calloc(1, sizeof(*s));
    if (s == NULL) {
        return CFW_ERROR_NOMEM;
    }
    s->id = stream_id;
    s->phase = CFW_H2AS_COLLECT;
    s->method = CFW_HTTP_METHOD_UNKNOWN;
    s->route_pattern.data = NULL;
    s->route_pattern.size = 0;
    s->request_id[0] = '\0';

    st = cfw_buffer_init(&s->path_buf);
    if (st == CFW_OK) {
        st = cfw_buffer_init(&s->head_buf);
    }
    if (st == CFW_OK) {
        st = cfw_buffer_init(&s->body_buf);
    }
    if (st == CFW_OK) {
        st = cfw_buffer_init(&s->pend);
    }
    if (st == CFW_OK) {
        st = cfw_buffer_init(&s->comp);
    }
    if (st == CFW_OK) {
        st = cfw_buffer_init(&s->lname);
    }
    if (st == CFW_OK) {
        s->req_scratch = (cfw_http_header_t *)calloc(mh, sizeof(*s->req_scratch));
        s->res_headers = (cfw_http_header_t *)calloc(mr + 2, sizeof(*s->res_headers));
        s->params = (cfw_route_param_t *)calloc(mp, sizeof(*s->params));
        s->out_hdrs = (cfw_hpack_header_t *)calloc(mr + 2, sizeof(*s->out_hdrs));
        if (s->req_scratch == NULL || s->res_headers == NULL ||
            s->params == NULL || s->out_hdrs == NULL) {
            st = CFW_ERROR_NOMEM;
        }
    }
    if (st != CFW_OK) {
        cfw_h2as_stream_cleanup(s);
        return st;
    }

    if (app->stream_count == app->stream_cap) {
        size_t ncap = app->stream_cap == 0 ? 8 : app->stream_cap * 2;
        void *nt = realloc(app->streams, ncap * sizeof(*t));
        if (nt == NULL) {
            cfw_h2as_stream_cleanup(s);
            return CFW_ERROR_NOMEM;
        }
        app->streams = nt;
        app->stream_cap = ncap;
    }
    t = cfw_h2as_streams(app);
    t[app->stream_count++] = s;
    (void)ev;
    *out = s;
    return CFW_OK;
}

/* --- request head synthesis --- */

static cfw_status_t cfw_h2as_head_put(cfw_buffer_t *buf,
                                      const void *data, size_t size)
{
    return cfw_buffer_append(buf, data, size);
}

static cfw_status_t cfw_h2as_head_line(cfw_buffer_t *buf,
                                       const cfw_strview_t *name,
                                       const cfw_strview_t *value)
{
    cfw_status_t st = cfw_buffer_append(buf, name->data, name->size);
    static const char sep[] = ": ";
    static const char eol[] = "\r\n";
    if (st == CFW_OK) {
        st = cfw_buffer_append(buf, sep, sizeof(sep) - 1);
    }
    if (st == CFW_OK) {
        st = cfw_buffer_append(buf, value->data, value->size);
    }
    if (st == CFW_OK) {
        st = cfw_buffer_append(buf, eol, sizeof(eol) - 1);
    }
    return st;
}

/* Parses the decoded HEADERS block into the synthesized request head.
 * Returns CFW_OK, or CFW_ERROR_INVALID_ARGUMENT when the block is
 * malformed for dispatch (caller maps to a 400 response). */
static cfw_status_t cfw_h2as_build_request(cfw_http2_app_t *app,
                                           cfw_h2as_stream_t *s,
                                           const cfw_http2_event_t *ev)
{
    size_t i;
    int seen_method = 0, seen_path = 0, seen_regular = 0;
    cfw_strview_t authority;
    int have_authority = 0;
    cfw_status_t st;

    authority.data = NULL;
    authority.size = 0;

    for (i = 0; i < ev->header_count; i++) {
        const cfw_hpack_header_t *h = &ev->headers[i];
        cfw_strview_t name = h->name;
        cfw_strview_t value = h->value;

        if (name.size == 0 || cfw_h2as_has_ctl(&name) ||
            cfw_h2as_has_ctl(&value)) {
            return CFW_ERROR_INVALID_ARGUMENT;
        }

        if (!seen_regular && name.size != 0 && name.data[0] == ':') {
            /* Pseudo-header. */
            if (cfw_h2as_ieq(&name, ":method")) {
                cfw_http_method_t m = CFW_HTTP_METHOD_UNKNOWN;
                (void)cfw_http_method_parse(&value, &m);
                s->method = m;
                seen_method = 1;
            } else if (cfw_h2as_ieq(&name, ":path")) {
                cfw_buffer_clear(&s->path_buf);
                st = cfw_h2as_head_put(&s->path_buf, value.data,
                                       value.size);
                if (st != CFW_OK) {
                    return st;
                }
                seen_path = 1;
            } else if (cfw_h2as_ieq(&name, ":authority")) {
                authority = value;
                have_authority = 1;
            }
            /* :scheme and unknown pseudo-headers are ignored in v1. */
            continue;
        }

        seen_regular = 1;
        if (cfw_h2as_ieq(&name, "content-length")) {
            s->cl_seen = 1;
        }
        st = cfw_h2as_head_line(&s->head_buf, &name, &value);
        if (st != CFW_OK) {
            return st;
        }
    }

    if (!seen_method || !seen_path) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }

    /* :authority becomes the Host header, ahead of any literal Host
     * the peer also sent (first match wins downstream). */
    if (have_authority) {
        cfw_strview_t hn;
        cfw_strview_from_cstr(&hn, "host");
        /* Prepend by rebuilding: authority line must precede the
         * already-serialized regular headers. */
        cfw_buffer_t tmp;
        st = cfw_buffer_init(&tmp);
        if (st != CFW_OK) {
            return st;
        }
        st = cfw_h2as_head_line(&tmp, &hn, &authority);
        if (st == CFW_OK && s->head_buf.size != 0) {
            st = cfw_buffer_append(&tmp, s->head_buf.data,
                                   s->head_buf.size);
        }
        if (st == CFW_OK) {
            cfw_buffer_t swap = s->head_buf;
            s->head_buf = tmp;
            cfw_buffer_free(&swap);
        } else {
            cfw_buffer_free(&tmp);
        }
        if (st != CFW_OK) {
            return st;
        }
    }
    (void)app;
    return CFW_OK;
}

/* --- response emission --- */

/* Fills s->out_hdrs with the filtered response header list and
 * returns the count via out_n. Connection-specific fields are
 * stripped; Content-Length is re-emitted with the exact staged
 * length when the response may carry a body. A Date header is
 * appended when absent. Caller-supplied field names are lowercased
 * into s->lname: HTTP/2 requires lowercase field names on the wire
 * (RFC 9113 section 8.2.1) while dispatch handlers emit canonical
 * HTTP/1.x casing. */
static cfw_status_t cfw_h2as_filter_headers(cfw_h2as_stream_t *s,
                                            int emit_cl, int cl_known,
                                            uint64_t cl_value,
                                            size_t *out_n)
{
    size_t i, n = 0;
    int have_date = 0;
    size_t lname_need = 0;
    cfw_strview_t cl_name, cl_val, date_name, date_val;
    cfw_status_t st;

    /* The sum of all candidate name sizes bounds what will actually
     * be emitted (skipped fields only shrink it), so one reserve
     * guarantees the direct writes below never reallocate and
     * invalidate earlier strviews. */
    for (i = 0; i < s->res.header_count; i++) {
        lname_need += s->res.headers[i].name.size;
    }
    cfw_buffer_clear(&s->lname);
    st = cfw_buffer_reserve(&s->lname, lname_need);
    if (st != CFW_OK) {
        return st;
    }

    for (i = 0; i < s->res.header_count; i++) {
        cfw_strview_t name = s->res.headers[i].name;
        if (cfw_h2as_hop_by_hop(&name)) {
            continue;
        }
        if (cfw_h2as_ieq(&name, "content-length") && emit_cl) {
            continue; /* re-added with the exact length below */
        }
        if (cfw_h2as_ieq(&name, "date")) {
            have_date = 1;
        }
        if (name.size == 0) {
            continue;
        }
        {
            size_t off = s->lname.size;
            const unsigned char *nm =
                (const unsigned char *)name.data;
            size_t k;
            for (k = 0; k < name.size; k++) {
                unsigned char c = nm[k];
                s->lname.data[s->lname.size++] =
                    (char)(c >= 'A' && c <= 'Z' ? c + 32 : c);
            }
            cfw_strview_init(&s->out_hdrs[n].name,
                             s->lname.data + off, name.size);
        }
        s->out_hdrs[n].value = s->res.headers[i].value;
        n++;
    }

    if (emit_cl && cl_known) {
        int len = snprintf(s->cl_buf, sizeof(s->cl_buf), "%llu",
                           (unsigned long long)cl_value);
        if (len > 0 && (size_t)len < sizeof(s->cl_buf)) {
            cfw_strview_from_cstr(&cl_name, "content-length");
            cfw_strview_init(&cl_val, s->cl_buf, (size_t)len);
            s->out_hdrs[n].name = cl_name;
            s->out_hdrs[n].value = cl_val;
            n++;
        }
    }

    if (!have_date) {
        int64_t sec = 0;
        if (cfw_time_wall_now(&sec) == CFW_OK &&
            cfw_http_date_format(sec, s->date_buf,
                                sizeof(s->date_buf)) == CFW_OK) {
            cfw_strview_from_cstr(&date_name, "date");
            cfw_strview_init(&date_val, s->date_buf,
                             strlen(s->date_buf));
            s->out_hdrs[n].name = date_name;
            s->out_hdrs[n].value = date_val;
            n++;
        }
    }
    *out_n = n;
    return CFW_OK;
}

/* Queues the response HEADERS block. Returns CFW_OK when queued (or
 * legitimately pending retry on OVERFLOW), an error status on fatal
 * failure. */
static cfw_status_t cfw_h2as_send_headers(cfw_http2_app_t *app,
                                          cfw_h2as_stream_t *s)
{
    char status_buf[8];
    cfw_strview_t status_sv;
    cfw_http_method_t method = s->method;
    cfw_http_status_t status = s->res.status;
    int has_body = cfw_http_response_has_body(method, status);
    int head_body = method == CFW_HTTP_METHOD_HEAD &&
                    cfw_http_response_has_body(CFW_HTTP_METHOD_GET,
                                               status);
    int emit_cl = has_body || head_body;
    int cl_known;
    uint64_t cl_value = 0;
    int expect_data;
    size_t n;
    int slen;
    cfw_status_t st;

    if (s->res.stream != NULL && has_body) {
        cl_known = s->res.stream_size != CFW_STREAM_SIZE_UNKNOWN;
        cl_value = s->res.stream_size;
    } else {
        cl_known = 1;
        cl_value = s->res.body.size;
    }
    expect_data = has_body &&
                  (s->res.stream != NULL || s->res.body.size != 0);

    slen = snprintf(status_buf, sizeof(status_buf), "%d", (int)status);
    if (slen <= 0 || (size_t)slen >= sizeof(status_buf)) {
        return CFW_ERROR_INTERNAL;
    }
    cfw_strview_init(&status_sv, status_buf, (size_t)slen);

    st = cfw_h2as_filter_headers(s, emit_cl, cl_known, cl_value, &n);
    if (st != CFW_OK) {
        return st;
    }
    st = cfw_http2_conn_send_response_headers(&app->conn, s->id, status_sv,
                                              s->out_hdrs, n,
                                              !expect_data);
    if (st != CFW_OK) {
        return st;
    }

    if (!expect_data) {
        /* END_STREAM rode on the HEADERS frame. */
        s->end_sent = 1;
        s->resp_done = 1;
        return CFW_OK;
    }

    if (s->res.stream != NULL) {
        s->phase = CFW_H2AS_RESP_STREAM;
        return CFW_OK;
    }

    /* Stage the buffered body; it must fit the per-stream cap. */
    if (s->res.body.size != 0) {
        size_t cap = app->opts.max_response_stage != 0
                         ? app->opts.max_response_stage
                         : CFW_H2AS_DEFAULT_MAX_STAGE;
        if (s->res.body.size > cap) {
            return CFW_ERROR_OVERFLOW;
        }
        st = cfw_buffer_append(&s->pend, s->res.body.data,
                               s->res.body.size);
        if (st != CFW_OK) {
            return st;
        }
        s->end_armed = 1;
    }
    s->phase = CFW_H2AS_RESP_BODY;
    return CFW_OK;
}

/* Runs dispatch for a completed request and queues the response. */
static cfw_status_t cfw_h2as_dispatch(cfw_http2_app_t *app,
                                      cfw_h2as_stream_t *s)
{
    cfw_http_request_head_t head;
    cfw_span_t body;
    cfw_dispatch_request_info_t info;
    cfw_dispatch_request_out_t dout;
    size_t mh = app->opts.max_headers != 0 ? app->opts.max_headers
                                           : CFW_H2AS_DEFAULT_MAX_HEADERS;
    size_t mp = app->opts.max_params != 0 ? app->opts.max_params
                                          : CFW_H2AS_DEFAULT_MAX_PARAMS;
    cfw_status_t st;
    char cl_line[40];

    /* Finalize the synthesized header block: inject an accurate
     * Content-Length when the peer did not supply one (h2 framing is
     * authoritative, but dispatch's transport-independent consistency
     * check needs a declared length), then terminate. */
    if (!s->cl_seen && s->body_buf.size != 0) {
        int len = snprintf(cl_line, sizeof(cl_line),
                           "content-length: %llu\r\n",
                           (unsigned long long)s->body_buf.size);
        if (len > 0 && (size_t)len < sizeof(cl_line)) {
            st = cfw_buffer_append(&s->head_buf, cl_line, (size_t)len);
            if (st != CFW_OK) {
                return st;
            }
        }
    }
    {
        static const char eol[] = "\r\n";
        st = cfw_buffer_append(&s->head_buf, eol, sizeof(eol) - 1);
        if (st != CFW_OK) {
            return st;
        }
    }

    memset(&head, 0, sizeof(head));
    head.request_line.method = s->method;
    head.request_line.target.data = (const char *)s->path_buf.data;
    head.request_line.target.size = s->path_buf.size;
    head.request_line.version.major = 2;
    head.request_line.version.minor = 0;
    head.headers.data = (const char *)s->head_buf.data;
    head.headers.size = s->head_buf.size;

    memset(&body, 0, sizeof(body));
    body.data = s->body_buf.data;
    body.size = s->body_buf.size;

    memset(&s->res, 0, sizeof(s->res));
    s->res.headers = s->res_headers;
    s->res.header_capacity = app->opts.max_response_headers != 0
                                 ? app->opts.max_response_headers
                                 : mh;

    memset(&info, 0, sizeof(info));
    info.remote_addr = app->opts.remote_addr;
    info.tls_conn = app->opts.tls_conn;
    info.request_id_buf = s->request_id;
    info.request_id_size = sizeof(s->request_id);
    s->request_id[0] = '\0'; /* dispatch fills it only when produced */

    memset(&dout, 0, sizeof(dout));
    st = cfw_dispatch_request_ex2(app->opts.dispatch, &head, &body,
                                  s->req_scratch, mh, s->params, mp,
                                  &s->res, &info, &dout);
    if (st != CFW_OK) {
        return st;
    }
    s->route_pattern = dout.route_pattern;
    /* Dynamic response compression (ADR 0119): rewrites s->res body
     * and headers before send_headers derives Content-Length and
     * stages the body; the compressed bytes live in s->comp until
     * stream cleanup (send_headers may retry after out drains). */
    if (app->opts.compress_gzip) {
        cfw_compress_response(&head, &s->res, &s->comp,
                              app->opts.compress_min_size);
        cfw_buffer_clear(&s->comp);
    }
    st = cfw_h2as_send_headers(app, s);
    if (st == CFW_ERROR_OVERFLOW) {
        s->phase = CFW_H2AS_RESP_HEADERS; /* retry after out drains */
        return CFW_OK;
    }
    return st;
}

/* Fabricates an error response for adapter-generated rejections. */
static cfw_status_t cfw_h2as_reject(cfw_http2_app_t *app,
                                    cfw_h2as_stream_t *s,
                                    cfw_http_status_t status)
{
    cfw_status_t st;
    s->discard = 1;
    memset(&s->res, 0, sizeof(s->res));
    s->res.headers = s->res_headers;
    s->res.header_capacity = app->opts.max_response_headers != 0
                                 ? app->opts.max_response_headers
                                 : (app->opts.max_headers != 0
                                        ? app->opts.max_headers
                                        : CFW_H2AS_DEFAULT_MAX_HEADERS);
    cfw_error_respond(&s->res, status);
    st = cfw_h2as_send_headers(app, s);
    if (st == CFW_ERROR_OVERFLOW) {
        s->phase = CFW_H2AS_RESP_HEADERS;
        return CFW_OK;
    }
    return st;
}

/* Synthesizes the same internal request view for an adopted h2c
 * upgrade request: method/target come from the HTTP/1.1 request line,
 * regular header fields are re-serialized (hop-by-hop fields and the
 * consumed HTTP2-Settings are dropped), and the already-complete body
 * is buffered. */
static cfw_status_t cfw_h2as_adopt_request(cfw_http2_app_t *app,
                                           cfw_h2as_stream_t *s,
                                           const cfw_http_request_head_t *head,
                                           const cfw_span_t *body)
{
    cfw_strview_t block = head->headers;
    size_t cursor = 0;
    int done = 0;
    cfw_status_t st;

    s->method = head->request_line.method;
    st = cfw_buffer_append(&s->path_buf, head->request_line.target.data,
                           head->request_line.target.size);
    if (st != CFW_OK) {
        return st;
    }
    for (;;) {
        cfw_http_header_t field;
        if (cfw_http_headers_next(&block, &cursor, &field, &done) != CFW_OK ||
            done) {
            break;
        }
        if (cfw_h2as_hop_by_hop(&field.name)) {
            continue;
        }
        if (cfw_h2as_ieq(&field.name, "content-length")) {
            s->cl_seen = 1;
        }
        st = cfw_h2as_head_line(&s->head_buf, &field.name, &field.value);
        if (st != CFW_OK) {
            return st;
        }
    }
    if (body != NULL && body->size != 0) {
        uint64_t cap = app->opts.max_body_size;
        if (cap != 0 && (uint64_t)body->size > cap) {
            s->req_ended = 1;
            s->head_built = 1;
            (void)cfw_time_now(&s->start);
            return cfw_h2as_reject(app, s, CFW_HTTP_STATUS_PAYLOAD_TOO_LARGE);
        }
        st = cfw_buffer_append(&s->body_buf, body->data, body->size);
        if (st != CFW_OK) {
            return st;
        }
    }
    s->request_bytes = body != NULL ? (uint64_t)body->size : 0;
    s->req_ended = 1;
    s->head_built = 1;
    (void)cfw_time_now(&s->start);
    return cfw_h2as_dispatch(app, s);
}

/* --- event feed --- */

static void cfw_h2as_on_headers(cfw_http2_app_t *app,
                                cfw_h2as_stream_t *s,
                                const cfw_http2_event_t *ev)
{
    cfw_status_t st;
    if (s->phase != CFW_H2AS_COLLECT || s->head_built) {
        return; /* trailer block: ignored in v1 */
    }
    st = cfw_h2as_build_request(app, s, ev);
    if (st != CFW_OK) {
        (void)cfw_h2as_reject(app, s, CFW_HTTP_STATUS_BAD_REQUEST);
        return;
    }
    s->head_built = 1;
    (void)cfw_time_now(&s->start);
}

static void cfw_h2as_on_data(cfw_http2_app_t *app, cfw_h2as_stream_t *s,
                             const cfw_http2_event_t *ev)
{
    uint64_t cap = app->opts.max_body_size;
    cfw_status_t st;

    if (s->discard || s->phase != CFW_H2AS_COLLECT) {
        s->request_bytes += ev->data_size; /* still counted */
        return;
    }
    if (cap != 0 &&
        (uint64_t)s->body_buf.size + ev->data_size > cap) {
        (void)cfw_h2as_reject(app, s, CFW_HTTP_STATUS_PAYLOAD_TOO_LARGE);
        s->request_bytes += ev->data_size;
        return;
    }
    st = cfw_buffer_append(&s->body_buf, ev->data, ev->data_size);
    if (st != CFW_OK) {
        app->dead = 1;
        cfw_http2_conn_close(&app->conn);
        return;
    }
    s->request_bytes += ev->data_size;
}

static void cfw_h2as_on_stream_end(cfw_http2_app_t *app,
                                   cfw_h2as_stream_t *s)
{
    cfw_status_t st;
    s->req_ended = 1;
    if (s->phase == CFW_H2AS_COLLECT && !s->discard && s->head_built) {
        st = cfw_h2as_dispatch(app, s);
        if (st != CFW_OK) {
            app->dead = 1;
            cfw_http2_conn_close(&app->conn);
            return;
        }
    }
    if (s->phase == CFW_H2AS_COLLECT && s->discard) {
        /* Rejected before any response could be staged (should not
         * happen — reject always emits a response). */
        cfw_h2as_finish(app, s);
    } else if (s->phase == CFW_H2AS_COLLECT && !s->head_built) {
        /* STREAM_END without a request head (defensive; the conn
         * layer only emits it after HEADERS). */
        cfw_h2as_finish(app, s);
    }
}

static void cfw_h2as_feed(cfw_http2_app_t *app, cfw_h2as_stream_t *s,
                          const cfw_http2_event_t *ev)
{
    switch (ev->kind) {
    case CFW_H2_EV_HEADERS:
        cfw_h2as_on_headers(app, s, ev);
        break;
    case CFW_H2_EV_DATA:
        cfw_h2as_on_data(app, s, ev);
        break;
    case CFW_H2_EV_STREAM_END:
        cfw_h2as_on_stream_end(app, s);
        break;
    case CFW_H2_EV_STREAM_RESET:
        cfw_h2as_finish(app, s);
        break;
    default:
        break;
    }
}

/* --- response pump --- */

/* Drains one stream's staged response as far as windows allow.
 * Returns CFW_OK, or an error status for fatal conditions. */
static cfw_status_t cfw_h2as_pump(cfw_http2_app_t *app,
                                  cfw_h2as_stream_t *s)
{
    cfw_status_t st;
    size_t cap = app->opts.max_response_stage != 0
                     ? app->opts.max_response_stage
                     : CFW_H2AS_DEFAULT_MAX_STAGE;

    for (;;) {
        if (s->pend.size != 0) {
            size_t offered = s->pend.size;
            size_t accepted = 0;
            st = cfw_http2_conn_send_data(&app->conn, s->id, s->pend.data,
                                          offered, s->end_armed,
                                          &accepted);
            if (st == CFW_ERROR_INVALID_ARGUMENT) {
                /* Stream went away underneath us; drop quietly. */
                return CFW_ERROR_INVALID_ARGUMENT;
            }
            if (st != CFW_OK) {
                return st;
            }
            if (accepted == 0) {
                return CFW_OK; /* window or output queue exhausted */
            }
            memmove(s->pend.data, s->pend.data + accepted,
                    s->pend.size - accepted);
            s->pend.size -= accepted;
            s->response_bytes += accepted;
            if (s->end_armed && accepted == offered &&
                s->pend.size == 0) {
                s->end_sent = 1;
            }
            continue;
        }

        if (s->phase == CFW_H2AS_RESP_BODY) {
            /* end_armed was set when the body was staged; the final
             * chunk carried END_STREAM. */
            if (s->end_armed && !s->end_sent) {
                size_t accepted = 0;
                st = cfw_http2_conn_send_data(&app->conn, s->id, NULL, 0,
                                              1, &accepted);
                if (st == CFW_OK) {
                    s->end_sent = 1;
                } else if (st != CFW_ERROR_INVALID_ARGUMENT) {
                    return st;
                }
            }
            if (s->end_sent) {
                s->resp_done = 1;
                return CFW_OK;
            }
            return CFW_OK;
        }

        if (s->phase == CFW_H2AS_RESP_STREAM) {
            if (!s->stream_eof) {
                cfw_span_t chunk;
                int eof = 0;
                memset(&chunk, 0, sizeof(chunk));
                st = s->res.stream(s->res.stream_user, &chunk, &eof);
                if (st != CFW_OK) {
                    return CFW_ERROR_IO; /* mirror http1: close conn */
                }
                if (chunk.size == 0 && !eof) {
                    return CFW_ERROR_INTERNAL;
                }
                if (chunk.size != 0) {
                    if ((uint64_t)s->pend.size + chunk.size > cap) {
                        return CFW_ERROR_OVERFLOW;
                    }
                    st = cfw_buffer_append(&s->pend, chunk.data,
                                           chunk.size);
                    if (st != CFW_OK) {
                        return st;
                    }
                }
                if (eof) {
                    s->stream_eof = 1;
                    s->end_armed = 1;
                }
                continue;
            }
            /* eof: flush any remainder, then END_STREAM. */
            if (s->pend.size == 0 && s->end_armed && !s->end_sent) {
                size_t accepted = 0;
                st = cfw_http2_conn_send_data(&app->conn, s->id, NULL, 0,
                                              1, &accepted);
                if (st == CFW_OK) {
                    s->end_sent = 1;
                } else if (st != CFW_ERROR_INVALID_ARGUMENT) {
                    return st;
                }
            }
            if (s->end_sent) {
                s->resp_done = 1;
            }
            return CFW_OK;
        }

        /* RESP_HEADERS pending retry is handled by the caller. */
        return CFW_OK;
    }
}

/* Services all streams once: retries pending HEADERS and pumps
 * bodies/streams. */
static cfw_status_t cfw_h2as_service(cfw_http2_app_t *app)
{
    cfw_h2as_stream_t **t = cfw_h2as_streams(app);
    size_t i = 0;
    cfw_status_t st;

    while (i < app->stream_count) {
        cfw_h2as_stream_t *s = t[i];
        if (s->phase == CFW_H2AS_RESP_HEADERS) {
            /* Retry only when the output queue has drained enough;
             * send_response_headers is atomic so a retry is safe.
             * If the queue is fully flushed and it still does not
             * fit, the block can never fit: fail the connection. */
            if (cfw_http2_app_pending_out(app) == 0) {
                /* The queue is fully drained: if the atomic header
                 * block still does not fit it can never fit. */
                st = cfw_h2as_send_headers(app, s);
                if (st != CFW_OK) {
                    app->dead = 1;
                    cfw_http2_conn_close(&app->conn);
                    return st;
                }
            }
            i++;
            continue;
        }
        if (s->phase == CFW_H2AS_RESP_BODY ||
            s->phase == CFW_H2AS_RESP_STREAM) {
            st = cfw_h2as_pump(app, s);
            if (st == CFW_ERROR_INVALID_ARGUMENT) {
                /* Stream reset underneath; drop it. */
                cfw_h2as_finish(app, s);
                continue; /* table swapped; recheck index i */
            }
            if (st != CFW_OK) {
                app->dead = 1;
                cfw_http2_conn_close(&app->conn);
                return st;
            }
            if (s->resp_done && s->req_ended) {
                cfw_h2as_finish(app, s);
                continue;
            }
            i++;
            continue;
        }
        /* COLLECT streams need nothing until events arrive; an
         * adopted h2c request is already req_ended, so a headers-only
         * response completes here. */
        if (s->resp_done && s->req_ended) {
            cfw_h2as_finish(app, s);
            continue;
        }
        i++;
    }
    return CFW_OK;
}

/* --- public API --- */

cfw_status_t cfw_http2_app_init(cfw_http2_app_t *app, cfw_fd_t *fd,
                                const cfw_http2_conn_options_t *conn_options,
                                const cfw_http2_app_options_t *options)
{
    cfw_status_t st;
    if (app == NULL || fd == NULL || conn_options == NULL ||
        options == NULL || options->dispatch == NULL ||
        conn_options->max_out_size == 0) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    /* ADR 0119: compression requires the optional zlib backend. */
    if (options->compress_gzip && !CFW_HAVE_ZLIB) {
        return CFW_ERROR_UNAVAILABLE;
    }
    memset(app, 0, sizeof(*app));
    st = cfw_http2_conn_init(&app->conn, fd, conn_options);
    if (st != CFW_OK) {
        return st;
    }
    app->opts = *options;
    return CFW_OK;
}

cfw_status_t cfw_http2_app_adopt_upgrade(cfw_http2_app_t *app,
                                         const cfw_http_request_head_t *head,
                                         const cfw_span_t *body)
{
    cfw_h2as_stream_t *s;
    cfw_status_t st;

    if (app == NULL || head == NULL ||
        (body != NULL && body->size != 0 && body->data == NULL)) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    st = cfw_http2_conn_adopt_upgrade(&app->conn);
    if (st != CFW_OK) {
        return st;
    }
    st = cfw_h2as_alloc(app, 1, NULL, &s);
    if (st != CFW_OK) {
        return st;
    }
    return cfw_h2as_adopt_request(app, s, head, body);
}

void cfw_http2_app_free(cfw_http2_app_t *app)
{
    cfw_h2as_stream_t **t;
    if (app == NULL) {
        return;
    }
    t = cfw_h2as_streams(app);
    while (app->stream_count != 0) {
        cfw_h2as_stream_t *s = t[app->stream_count - 1];
        /* Fire stream_end for abandoned streams, then done callback
         * with completed=0 via finish. */
        cfw_h2as_finish(app, s);
    }
    free(app->streams);
    app->streams = NULL;
    app->stream_count = 0;
    app->stream_cap = 0;
    cfw_http2_conn_free(&app->conn);
    memset(app, 0, sizeof(*app));
}

cfw_status_t cfw_http2_app_step(cfw_http2_app_t *app)
{
    cfw_http2_event_t ev;
    cfw_status_t st;
    int progress = 0;

    if (app == NULL) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    if (app->dead) {
        return CFW_ERROR_INTERNAL;
    }

    for (;;) {
        st = cfw_http2_conn_next_event(&app->conn, &ev);
        if (st == CFW_ERROR_WOULDBLOCK) {
            break;
        }
        if (st != CFW_OK) {
            return st;
        }
        progress = 1;
        switch (ev.kind) {
        case CFW_H2_EV_HEADERS:
        case CFW_H2_EV_DATA:
        case CFW_H2_EV_STREAM_END:
        case CFW_H2_EV_STREAM_RESET: {
            cfw_h2as_stream_t *s;
            if (ev.kind == CFW_H2_EV_HEADERS) {
                s = cfw_h2as_find(app, ev.stream_id);
                if (s == NULL) {
                    st = cfw_h2as_alloc(app, ev.stream_id, &ev, &s);
                    if (st != CFW_OK) {
                        app->dead = 1;
                        cfw_http2_conn_close(&app->conn);
                        return st;
                    }
                }
            } else {
                s = cfw_h2as_find(app, ev.stream_id);
                if (s == NULL) {
                    break; /* unknown stream: ignore */
                }
            }
            if (app->dead) {
                return CFW_ERROR_INTERNAL;
            }
            cfw_h2as_feed(app, s, &ev);
            break;
        }
        case CFW_H2_EV_SEND_WINDOW:
            break; /* service below retries pending sends */
        case CFW_H2_EV_GOAWAY:
            app->peer_goaway = 1;
            break;
        case CFW_H2_EV_ERROR:
            return CFW_ERROR_IO;
        default:
            break;
        }
        if (app->dead) {
            return CFW_ERROR_INTERNAL;
        }
        st = cfw_h2as_service(app);
        if (st != CFW_OK) {
            return st;
        }
    }

    st = cfw_h2as_service(app);
    if (st != CFW_OK) {
        return st;
    }
    if (progress || cfw_http2_app_pending_out(app) != 0) {
        return CFW_OK;
    }
    return CFW_ERROR_WOULDBLOCK;
}

cfw_status_t cfw_http2_app_flush(cfw_http2_app_t *app)
{
    if (app == NULL) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    return cfw_http2_conn_flush(&app->conn);
}

size_t cfw_http2_app_pending_out(const cfw_http2_app_t *app)
{
    if (app == NULL) {
        return 0;
    }
    return cfw_http2_conn_pending_out(&app->conn);
}

int cfw_http2_app_is_closed(const cfw_http2_app_t *app)
{
    if (app == NULL) {
        return 1;
    }
    return cfw_http2_conn_is_closed(&app->conn) || app->dead;
}

void cfw_http2_app_close_after_write(cfw_http2_app_t *app)
{
    if (app != NULL) {
        cfw_http2_conn_close_after_write(&app->conn);
    }
}

void cfw_http2_app_close(cfw_http2_app_t *app)
{
    if (app != NULL) {
        cfw_http2_conn_close(&app->conn);
    }
}

const cfw_http2_conn_t *cfw_http2_app_conn(const cfw_http2_app_t *app)
{
    return app != NULL ? &app->conn : NULL;
}
