/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#ifndef CFW_TEST_HTTPD_H
#define CFW_TEST_HTTPD_H

/*
 * Shared scripted HTTP/1.1 test server used by the http_async and
 * http_proxy unit tests. Included only by translation units that use
 * it; everything is static (same pattern as test_loopback.h).
 *
 * cfw_test_httpd_t accepts connections, reads one request (head +
 * Content-Length body), then writes the next canned response from
 * `responses` and closes. `hold` accepts but never responds, for
 * deadline tests. keep_alive mode serves multiple requests per conn
 * via per-connection worker threads.
 */

#include <cfw/cfw.h>

#include "test_loopback.h"

#include <stdlib.h>
#include <string.h>

/* Scripted HTTP/1.1 test server: accepts connections, reads one
 * request (head + Content-Length body), then writes the next canned
 * response from `responses` and closes. `hold` accepts but never
 * responds, for deadline tests. */

typedef struct {
    cfw_fd_t listener;
    cfw_atomic_int done;
    const char *responses[8];
    size_t response_count;
    cfw_atomic_int response_idx;
    int hold;
    /* Keep-alive mode: serve multiple requests per accepted conn and
     * count connections separately from requests. close_after_response
     * shuts each conn after one response even when the client asked
     * for keep-alive (simulates an idle-timeout close for stale-pool
     * tests). */
    int keep_alive;
    int close_after_response;
    cfw_atomic_int conn_count;
    cfw_atomic_int request_count;
    cfw_thread_t workers[16];
    int worker_count;
    /* Last request received (sequential mode only), NUL-terminated
     * within capture[]. */
    char capture[16384];
    size_t capture_len;
    uint16_t port;
} cfw_test_httpd_t;

static int cfw_test_httpd_write_all(cfw_fd_t *conn, const char *data,
                                    size_t len)
{
    size_t off = 0;

    while (off < len) {
        size_t sent = 0;
        cfw_status_t st =
            cfw_net_send(conn, data + off, len - off, &sent);
        if (st == CFW_ERROR_WOULDBLOCK) {
            cfw_test_sleep_us(1000);
            continue;
        }
        if (st != CFW_OK || sent == 0) {
            return -1;
        }
        off += sent;
    }
    return 0;
}

/* Finds "content-length:" (case-insensitive) in [buf, buf+len) and
 * returns the parsed value, or (size_t)-1 when absent. */
static size_t cfw_test_httpd_content_length(const char *buf, size_t len)
{
    static const char needle[] = "content-length:";
    size_t i;

    for (i = 0; i + sizeof(needle) - 1 <= len; i++) {
        size_t j;
        int match = 1;
        for (j = 0; j < sizeof(needle) - 1; j++) {
            char c = buf[i + j];
            if (c >= 'A' && c <= 'Z') {
                c = (char)(c - 'A' + 'a');
            }
            if (c != needle[j]) {
                match = 0;
                break;
            }
        }
        if (match) {
            size_t k = i + sizeof(needle) - 1;
            size_t value = 0;
            int any = 0;
            while (k < len && buf[k] == ' ') {
                k++;
            }
            while (k < len && buf[k] >= '0' && buf[k] <= '9') {
                value = value * 10 + (size_t)(buf[k] - '0');
                any = 1;
                k++;
            }
            if (any) {
                return value;
            }
        }
    }
    return (size_t)-1;
}

/* Case-insensitive ASCII compare of buf[0,len) with lit. */
static int cfw_test_httpd_ci_eq(const char *buf, size_t len,
                                const char *lit)
{
    size_t i;
    size_t n = strlen(lit);
    if (len != n) {
        return 0;
    }
    for (i = 0; i < n; i++) {
        unsigned char a = (unsigned char)buf[i];
        unsigned char b = (unsigned char)lit[i];
        if (a >= 'A' && a <= 'Z') {
            a = (unsigned char)(a - 'A' + 'a');
        }
        if (b >= 'A' && b <= 'Z') {
            b = (unsigned char)(b - 'A' + 'a');
        }
        if (a != b) {
            return 0;
        }
    }
    return 1;
}

/* True when the request head in [buf, len) declares
 * Transfer-Encoding: chunked. */
static int cfw_test_httpd_request_chunked(const char *buf, size_t len)
{
    static const char needle[] = "transfer-encoding:";
    size_t i;

    for (i = 0; i + sizeof(needle) - 1 <= len; i++) {
        size_t j;
        int match = 1;
        for (j = 0; j < sizeof(needle) - 1; j++) {
            unsigned char c = (unsigned char)buf[i + j];
            if (c >= 'A' && c <= 'Z') {
                c = (unsigned char)(c - 'A' + 'a');
            }
            if (c != (unsigned char)needle[j]) {
                match = 0;
                break;
            }
        }
        if (!match) {
            continue;
        }
        {
            size_t v = i + sizeof(needle) - 1;
            size_t eol = v;
            while (eol < len && buf[eol] != '\r' && buf[eol] != '\n') {
                eol++;
            }
            while (v < eol &&
                   (buf[v] == ' ' || buf[v] == '\t')) {
                v++;
            }
            if (v + 7 <= eol &&
                cfw_test_httpd_ci_eq(buf + v, 7, "chunked")) {
                return 1;
            }
        }
    }
    return 0;
}

/* Returns 1 once the chunked body starting at `pos` (just after the
 * head terminator) is complete through the terminal CRLF. Test
 * requests use simple chunk-size lines without extensions and at most
 * simple trailer lines. */
static int cfw_test_httpd_chunked_done(const char *buf, size_t len,
                                       size_t pos)
{
    for (;;) {
        size_t eol = pos;
        size_t p;
        size_t chunk;
        size_t body;
        int any = 0;

        while (eol + 1 < len &&
               !(buf[eol] == '\r' && buf[eol + 1] == '\n')) {
            eol++;
        }
        if (eol + 1 >= len) {
            return 0;
        }
        p = pos;
        chunk = 0;
        while (p < eol) {
            unsigned char c = (unsigned char)buf[p];
            unsigned v;
            if (c >= '0' && c <= '9') {
                v = (unsigned)(c - '0');
            } else if (c >= 'a' && c <= 'f') {
                v = (unsigned)(c - 'a' + 10);
            } else if (c >= 'A' && c <= 'F') {
                v = (unsigned)(c - 'A' + 10);
            } else {
                break;
            }
            if (chunk > (SIZE_MAX - v) / 16u) {
                return 0;
            }
            chunk = chunk * 16u + v;
            any = 1;
            p++;
        }
        if (!any) {
            return 0;
        }
        /* Skip an optional chunk extension to end of line. */
        if (p < eol && buf[p] == ';') {
            p = eol;
        } else if (p != eol) {
            return 0;
        }
        body = eol + 2u;
        if (chunk == 0) {
            /* Terminal chunk: optional trailer lines then an empty
             * line. Tests use no trailers, but accept the general
             * shape. */
            size_t q = body;
            for (;;) {
                size_t te = q;
                while (te + 1 < len &&
                       !(buf[te] == '\r' && buf[te + 1] == '\n')) {
                    te++;
                }
                if (te + 1 >= len) {
                    return 0;
                }
                if (te == q) {
                    return 1;
                }
                q = te + 2u;
            }
        }
        if (chunk > len || body > len - chunk ||
            body + chunk + 2u > len ||
            buf[body + chunk] != '\r' ||
            buf[body + chunk + 1u] != '\n') {
            return 0;
        }
        pos = body + chunk + 2u;
    }
}

/* Serves requests on one accepted conn until the peer closes, the
 * response script is exhausted, keep-alive mode ends, or `done`.
 * Returns 1 when the caller should exit its thread (hold mode). */
static int cfw_test_httpd_serve_conn(cfw_test_httpd_t *h, cfw_fd_t *conn)
{
    for (;;) {
        char buf[16384];
        size_t len = 0;
        size_t need = (size_t)-1;
        size_t body_pos = 0;
        int head_done = 0;
        int chunked = 0;
        int req_keep_alive = 0;
        int serve_next;

        /* Read one request: head terminator plus any Content-Length
         * body bytes. */
        while (atomic_load_explicit(&h->done, memory_order_acquire) ==
               0) {
            size_t got = 0;
            cfw_status_t st = cfw_net_recv(
                conn, buf + len,
                sizeof(buf) - len > 0 ? sizeof(buf) - len : 0, &got);
            if (st == CFW_ERROR_WOULDBLOCK) {
                cfw_test_sleep_us(1000);
                continue;
            }
            if (st != CFW_OK || got == 0) {
                break;
            }
            len += got;
            if (!head_done) {
                const char *end =
                    cfw_test_memmem(buf, len, "\r\n\r\n", 4);
                if (end != NULL) {
                    size_t head_len = (size_t)(end - buf) + 4;
                    size_t cl =
                        cfw_test_httpd_content_length(buf, head_len);
                    body_pos = head_len;
                    chunked = cfw_test_httpd_request_chunked(buf,
                                                             head_len);
                    need = head_len + (cl == (size_t)-1 ? 0 : cl);
                    head_done = 1;
                }
            }
            if (head_done &&
                (chunked ? cfw_test_httpd_chunked_done(buf, len,
                                                       body_pos)
                         : len >= need)) {
                break;
            }
            if (len >= sizeof(buf)) {
                break;
            }
        }

        if (len > 0) {
            if (!h->keep_alive) {
                /* Sequential mode: safe to publish the capture. */
                size_t keep = len < sizeof(h->capture) - 1
                                  ? len
                                  : sizeof(h->capture) - 1;
                memcpy(h->capture, buf, keep);
                h->capture[keep] = '\0';
                h->capture_len = keep;
            }
            (void)atomic_fetch_add_explicit(&h->request_count, 1,
                                            memory_order_relaxed);
            req_keep_alive =
                cfw_test_memmem(buf, len, "connection: keep-alive",
                                22) != NULL;
        }

        if (h->hold) {
            while (atomic_load_explicit(&h->done,
                                        memory_order_acquire) == 0) {
                cfw_test_sleep_us(5000);
            }
            return 1;
        }
        if (!head_done) {
            break;
        }
        {
            int idx = atomic_fetch_add_explicit(&h->response_idx, 1,
                                                memory_order_relaxed);
            if ((size_t)idx >= h->response_count) {
                break;
            }
            (void)cfw_test_httpd_write_all(
                conn, h->responses[idx], strlen(h->responses[idx]));
        }
        serve_next = h->keep_alive && req_keep_alive &&
                     !h->close_after_response;
        if (!serve_next) {
            break;
        }
    }
    return 0;
}

typedef struct {
    cfw_test_httpd_t *h;
    cfw_fd_t conn;
} cfw_test_httpd_arg_t;

/* Per-connection worker for keep-alive mode: lets the listener keep
 * accepting while pooled conns stay open. */
static int cfw_test_httpd_worker(void *arg)
{
    cfw_test_httpd_arg_t *a = (cfw_test_httpd_arg_t *)arg;
    cfw_fd_t conn = a->conn;
    cfw_test_httpd_t *h = a->h;

    cfw_fd_init(&a->conn);
    free(a);
    (void)cfw_test_httpd_serve_conn(h, &conn);
    cfw_fd_close(&conn);
    return 0;
}

static int cfw_test_httpd_run(void *arg)
{
    cfw_test_httpd_t *h = (cfw_test_httpd_t *)arg;

    for (;;) {
        cfw_fd_t conn;
        cfw_addr_t peer;
        cfw_status_t st;

        cfw_fd_init(&conn);
        st = cfw_net_accept(&h->listener, &peer, &conn);
        if (st == CFW_ERROR_WOULDBLOCK || st != CFW_OK) {
            if (atomic_load_explicit(&h->done, memory_order_acquire) !=
                0) {
                return 0;
            }
            cfw_test_sleep_us(1000);
            continue;
        }
        (void)atomic_fetch_add_explicit(&h->conn_count, 1,
                                        memory_order_relaxed);

        if (h->keep_alive && h->worker_count < 16) {
            cfw_test_httpd_arg_t *a =
                (cfw_test_httpd_arg_t *)malloc(sizeof(*a));
            if (a != NULL) {
                a->h = h;
                a->conn = conn;
                cfw_fd_init(&conn);
                if (cfw_thread_create(
                        &h->workers[h->worker_count],
                        cfw_test_httpd_worker, a) == CFW_OK) {
                    h->worker_count++;
                    continue;
                }
                cfw_fd_close(&a->conn);
                free(a);
            }
        }
        (void)cfw_test_httpd_serve_conn(h, &conn);
        cfw_fd_close(&conn);
    }
}


static cfw_status_t cfw_test_httpd_start(cfw_test_httpd_t *h)
{
    cfw_addr_t addr;
    cfw_addr_t local;
    cfw_status_t st;

    cfw_fd_init(&h->listener);
    atomic_init(&h->done, 0);
    atomic_init(&h->response_idx, 0);
    atomic_init(&h->conn_count, 0);
    atomic_init(&h->request_count, 0);
    h->worker_count = 0;
    /* Script fields (responses, response_count, hold, capture) are
     * configured by the caller before start and left untouched. */

    st = cfw_addr_any(0, 0, &addr);
    if (st != CFW_OK) {
        return st;
    }
    st = cfw_addr_resolve(&addr, "127.0.0.1", 0, CFW_ADDR_FAMILY_IPV4);
    if (st != CFW_OK) {
        return st;
    }
    st = cfw_net_socket(AF_INET, SOCK_STREAM, 0, &h->listener);
    if (st != CFW_OK) {
        return st;
    }
    st = cfw_net_bind(&h->listener, &addr);
    if (st != CFW_OK) {
        return st;
    }
    st = cfw_net_listen(&h->listener, 8);
    if (st != CFW_OK) {
        return st;
    }
    st = cfw_net_local_addr(&h->listener, &local);
    if (st != CFW_OK) {
        return st;
    }
    return cfw_addr_port(&local, &h->port);
}

static void cfw_test_httpd_stop(cfw_test_httpd_t *h, cfw_thread_t *thread)
{
    int code = 0;
    int i;

    atomic_store_explicit(&h->done, 1, memory_order_release);
    if (thread != NULL) {
        (void)cfw_thread_join(thread, &code);
    }
    for (i = 0; i < h->worker_count; i++) {
        (void)cfw_thread_join(&h->workers[i], &code);
    }
    cfw_fd_close(&h->listener);
}

#endif /* CFW_TEST_HTTPD_H */
