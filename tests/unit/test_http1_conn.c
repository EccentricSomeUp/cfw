/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#include <cfw/cfw.h>

#include <cfw/net.h>

#include "test_harness.h"
#include "test_loopback.h"

#include <stdlib.h>
#include <string.h>

/* Creates a connected loopback TCP pair; *server_out receives the accepted
 * side. Both ends are nonblocking cfw_fd_t owners (shared helper). */
static int cfw_test_tcp_pair(cfw_fd_t *server_out, cfw_fd_t *client_out)
{
    cfw_fd_t pair[2];

    if (cfw_test_socketpair(pair) != CFW_OK) {
        return 1;
    }
    /* pair[0] is the connecting (client) end, pair[1] the accepted end. */
    *client_out = pair[0];
    *server_out = pair[1];
    cfw_fd_init(&pair[0]);
    cfw_fd_init(&pair[1]);
    return 0;
}

static int cfw_test_client_send(cfw_fd_t *client, const char *data)
{
    size_t total = strlen(data);
    size_t sent = 0;
    int attempts;

    for (attempts = 0; attempts < 200 && sent < total; attempts++) {
        size_t chunk = 0;
        cfw_status_t st =
            cfw_net_send(client, data + sent, total - sent, &chunk);
        if (st == CFW_OK) {
            sent += chunk;
            continue;
        }
        if (st != CFW_ERROR_WOULDBLOCK) {
            return 1;
        }
        cfw_test_sleep_us(1000);
    }
    return sent == total ? 0 : 1;
}

static cfw_status_t cfw_test_conn_next_event(cfw_http1_conn_t *conn,
                                             cfw_http1_event_t *event)
{
    int attempts;
    cfw_status_t status;

    for (attempts = 0; attempts < 1000; attempts++) {
        status = cfw_http1_conn_next_event(conn, event);
        if (status != CFW_ERROR_WOULDBLOCK) {
            return status;
        }
        cfw_test_sleep_us(1000);
    }
    return status;
}

/* Reads up to `capacity` bytes from the client with a short retry loop for
 * nonblocking delivery. Returns bytes read, 0 on EOF, -1 on timeout/error. */
static intptr_t cfw_test_client_recv(cfw_fd_t *client, char *buffer,
                                     size_t capacity)
{
    int attempts;
    for (attempts = 0; attempts < 200; attempts++) {
        size_t got = 0;
        cfw_status_t st = cfw_net_recv(client, buffer, capacity, &got);
        if (st == CFW_OK) {
            return (intptr_t)got;
        }
        if (st != CFW_ERROR_WOULDBLOCK) {
            return -1;
        }
        cfw_test_sleep_us(1000);
    }
    return -1;
}

static cfw_http1_conn_options_t cfw_test_conn_options(void)
{
    cfw_http1_conn_options_t options;
    memset(&options, 0, sizeof(options));
    options.http.max_head_size = 4096;
    options.http.max_body_size = 0;
    options.http.max_pending_size = 65536;
    options.max_out_size = 4096;
    return options;
}

static int test_http1_conn_request_response(void)
{
    cfw_fd_t server_fd;
    cfw_fd_t client_fd;
    cfw_http1_conn_t conn;
    cfw_http1_conn_options_t options = cfw_test_conn_options();
    cfw_http1_event_t event;
    static const char response[] =
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi";
    char buffer[256];
    intptr_t n;

    CFW_TEST_ASSERT_EQ(cfw_test_tcp_pair(&server_fd, &client_fd), 0);
    CFW_TEST_ASSERT_EQ(cfw_http1_conn_init(&conn, &server_fd, &options),
                       CFW_OK);
    CFW_TEST_ASSERT_FALSE(cfw_fd_valid(&server_fd));

    /* No data yet: WOULDBLOCK. */
    CFW_TEST_ASSERT_EQ(cfw_http1_conn_next_event(&conn, &event),
                       CFW_ERROR_WOULDBLOCK);

    CFW_TEST_ASSERT_EQ(cfw_test_client_send(&client_fd,
                                            "GET / HTTP/1.1\r\n\r\n"), 0);
    CFW_TEST_ASSERT_EQ(cfw_test_conn_next_event(&conn, &event), CFW_OK);
    CFW_TEST_ASSERT_EQ(event.kind, CFW_HTTP1_EV_HEAD);
    CFW_TEST_ASSERT_EQ(cfw_test_conn_next_event(&conn, &event), CFW_OK);
    CFW_TEST_ASSERT_EQ(event.kind, CFW_HTTP1_EV_MESSAGE_DONE);
    CFW_TEST_ASSERT_FALSE(cfw_http1_conn_is_closed(&conn));

    /* Queue and flush a response; the client receives it. */
    CFW_TEST_ASSERT_EQ(cfw_http1_conn_queue(&conn, response,
                                             sizeof(response) - 1),
                       CFW_OK);
    CFW_TEST_ASSERT_TRUE(cfw_http1_conn_pending_out(&conn) > 0);
    CFW_TEST_ASSERT_EQ(cfw_http1_conn_flush(&conn), CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_http1_conn_pending_out(&conn), 0);
    CFW_TEST_ASSERT_FALSE(cfw_http1_conn_is_closed(&conn));

    n = cfw_test_client_recv(&client_fd, buffer, sizeof(buffer));
    CFW_TEST_ASSERT_TRUE(n == (intptr_t)(sizeof(response) - 1));
    CFW_TEST_ASSERT_EQ(memcmp(buffer, response, (size_t)n), 0);

    cfw_http1_conn_free(&conn);
    cfw_fd_close(&client_fd);
    return 0;
}

static int test_http1_conn_close_after_response(void)
{
    cfw_fd_t server_fd;
    cfw_fd_t client_fd;
    cfw_http1_conn_t conn;
    cfw_http1_conn_options_t options = cfw_test_conn_options();
    cfw_http1_event_t event;
    static const char response[] = "HTTP/1.1 200 OK\r\n\r\n";
    char buffer[256];
    intptr_t n;

    CFW_TEST_ASSERT_EQ(cfw_test_tcp_pair(&server_fd, &client_fd), 0);
    CFW_TEST_ASSERT_EQ(cfw_http1_conn_init(&conn, &server_fd, &options),
                       CFW_OK);

    CFW_TEST_ASSERT_EQ(cfw_test_client_send(
                           &client_fd,
                           "GET / HTTP/1.1\r\nConnection: close\r\n\r\n"),
                       0);
    CFW_TEST_ASSERT_EQ(cfw_test_conn_next_event(&conn, &event), CFW_OK);
    CFW_TEST_ASSERT_EQ(event.kind, CFW_HTTP1_EV_HEAD);
    CFW_TEST_ASSERT_EQ(cfw_test_conn_next_event(&conn, &event), CFW_OK);
    CFW_TEST_ASSERT_EQ(event.kind, CFW_HTTP1_EV_MESSAGE_DONE);

    CFW_TEST_ASSERT_EQ(cfw_http1_conn_queue(&conn, response,
                                             sizeof(response) - 1),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_http1_conn_flush(&conn), CFW_OK);
    /* close-after-write drained the queue: socket is closed. */
    CFW_TEST_ASSERT_TRUE(cfw_http1_conn_is_closed(&conn));

    n = cfw_test_client_recv(&client_fd, buffer, sizeof(buffer));
    CFW_TEST_ASSERT_TRUE(n == (intptr_t)(sizeof(response) - 1));
    CFW_TEST_ASSERT_EQ(memcmp(buffer, response, (size_t)n), 0);
    /* Subsequent recv sees EOF. */
    n = cfw_test_client_recv(&client_fd, buffer, sizeof(buffer));
    CFW_TEST_ASSERT_EQ(n, 0);

    cfw_http1_conn_free(&conn);
    cfw_fd_close(&client_fd);
    return 0;
}

static int test_http1_conn_protocol_error(void)
{
    cfw_fd_t server_fd;
    cfw_fd_t client_fd;
    cfw_http1_conn_t conn;
    cfw_http1_conn_options_t options = cfw_test_conn_options();
    cfw_http1_event_t event;
    static const char response[] = "HTTP/1.1 400 Bad Request\r\n\r\n";
    char buffer[256];
    intptr_t n;

    CFW_TEST_ASSERT_EQ(cfw_test_tcp_pair(&server_fd, &client_fd), 0);
    CFW_TEST_ASSERT_EQ(cfw_http1_conn_init(&conn, &server_fd, &options),
                       CFW_OK);

    CFW_TEST_ASSERT_EQ(cfw_test_client_send(&client_fd, "GARBAGE\r\n\r\n"),
                       0);
    CFW_TEST_ASSERT_EQ(cfw_test_conn_next_event(&conn, &event), CFW_OK);
    CFW_TEST_ASSERT_EQ(event.kind, CFW_HTTP1_EV_ERROR);
    CFW_TEST_ASSERT_EQ(event.error_kind, CFW_HTTP1_ERR_PROTOCOL);

    /* Error latches close-after-write; respond then flush closes. */
    CFW_TEST_ASSERT_EQ(cfw_http1_conn_queue(&conn, response,
                                             sizeof(response) - 1),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_http1_conn_flush(&conn), CFW_OK);
    CFW_TEST_ASSERT_TRUE(cfw_http1_conn_is_closed(&conn));

    n = cfw_test_client_recv(&client_fd, buffer, sizeof(buffer));
    CFW_TEST_ASSERT_TRUE(n == (intptr_t)(sizeof(response) - 1));
    CFW_TEST_ASSERT_EQ(memcmp(buffer, response, (size_t)n), 0);

    cfw_http1_conn_free(&conn);
    cfw_fd_close(&client_fd);
    return 0;
}

static int test_http1_conn_queue_limits(void)
{
    cfw_fd_t server_fd;
    cfw_fd_t client_fd;
    cfw_http1_conn_t conn;
    cfw_http1_conn_options_t options = cfw_test_conn_options();
    char blob[8192];

    memset(blob, 'x', sizeof(blob));
    options.max_out_size = 1024;

    CFW_TEST_ASSERT_EQ(cfw_test_tcp_pair(&server_fd, &client_fd), 0);
    CFW_TEST_ASSERT_EQ(cfw_http1_conn_init(&conn, &server_fd, &options),
                       CFW_OK);

    CFW_TEST_ASSERT_EQ(cfw_http1_conn_queue(&conn, blob, 512), CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_http1_conn_pending_out(&conn), 512);
    /* Exceeding the cap is rejected without consuming. */
    CFW_TEST_ASSERT_EQ(cfw_http1_conn_queue(&conn, blob, 1024),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_http1_conn_pending_out(&conn), 512);
    CFW_TEST_ASSERT_EQ(cfw_http1_conn_queue(&conn, blob, 512), CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_http1_conn_pending_out(&conn), 1024);

    cfw_http1_conn_free(&conn);
    cfw_fd_close(&client_fd);
    return 0;
}

static int test_http1_conn_init_validation(void)
{
    cfw_fd_t server_fd;
    cfw_fd_t client_fd;
    cfw_http1_conn_t conn;
    cfw_http1_conn_options_t options = cfw_test_conn_options();

    CFW_TEST_ASSERT_EQ(cfw_test_tcp_pair(&server_fd, &client_fd), 0);
    CFW_TEST_ASSERT_EQ(cfw_http1_conn_init(NULL, &server_fd, &options),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_http1_conn_init(&conn, NULL, &options),
                       CFW_ERROR_INVALID_ARGUMENT);
    options.max_out_size = 0;
    CFW_TEST_ASSERT_EQ(cfw_http1_conn_init(&conn, &server_fd, &options),
                       CFW_ERROR_INVALID_ARGUMENT);
    options = cfw_test_conn_options();
    CFW_TEST_ASSERT_EQ(cfw_http1_conn_init(&conn, &server_fd, &options),
                       CFW_OK);
    cfw_http1_conn_free(&conn);

    cfw_fd_close(&client_fd);

    /* NULL options must be rejected without consuming server_fd. */
    CFW_TEST_ASSERT_EQ(cfw_test_tcp_pair(&server_fd, &client_fd), 0);
    CFW_TEST_ASSERT_EQ(cfw_http1_conn_init(&conn, &server_fd, NULL),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_http1_conn_init(&conn, &server_fd, &options),
                       CFW_OK);
    cfw_http1_conn_free(&conn);
    cfw_fd_close(&client_fd);
    return 0;
}

static int test_http1_conn_next_event_args(void)
{
    cfw_fd_t server_fd;
    cfw_fd_t client_fd;
    cfw_http1_conn_t conn;
    cfw_http1_conn_options_t options = cfw_test_conn_options();
    cfw_http1_event_t event;

    CFW_TEST_ASSERT_EQ(cfw_test_tcp_pair(&server_fd, &client_fd), 0);
    CFW_TEST_ASSERT_EQ(cfw_http1_conn_init(&conn, &server_fd, &options),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_http1_conn_next_event(NULL, &event),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_http1_conn_next_event(&conn, NULL),
                       CFW_ERROR_INVALID_ARGUMENT);

    /* A closed connection must report WOULDBLOCK, never read. */
    cfw_http1_conn_close(&conn);
    CFW_TEST_ASSERT_EQ(cfw_http1_conn_next_event(&conn, &event),
                       CFW_ERROR_WOULDBLOCK);

    cfw_http1_conn_free(&conn);
    cfw_fd_close(&client_fd);
    return 0;
}

/* Fault-injection transport: returns CFW_ERROR_WOULDBLOCK for a
 * scripted number of read/write calls, then delegates to the real
 * socket. Counts close-hook invocations. */
typedef struct cfw_test_storm {
    cfw_fd_t *fd;
    int read_block;
    int write_block;
    int close_calls;
} cfw_test_storm_t;

static cfw_status_t cfw_test_storm_read(void *user, void *buf,
                                        size_t size, size_t *done)
{
    cfw_test_storm_t *storm = user;
    if (storm->read_block > 0) {
        storm->read_block--;
        *done = 0;
        return CFW_ERROR_WOULDBLOCK;
    }
    return cfw_net_recv(storm->fd, buf, size, done);
}

static cfw_status_t cfw_test_storm_write(void *user, const void *data,
                                         size_t size, size_t *done)
{
    cfw_test_storm_t *storm = user;
    if (storm->write_block > 0) {
        storm->write_block--;
        *done = 0;
        return CFW_ERROR_WOULDBLOCK;
    }
    return cfw_net_send(storm->fd, data, size, done);
}

static void cfw_test_storm_close(void *user)
{
    cfw_test_storm_t *storm = user;
    storm->close_calls++;
}

static int test_http1_conn_wouldblock_storm(void)
{
    cfw_fd_t server_fd;
    cfw_fd_t client_fd;
    cfw_http1_conn_t conn;
    cfw_http1_conn_options_t options = cfw_test_conn_options();
    cfw_http1_transport_t transport;
    cfw_test_storm_t storm;
    cfw_http1_event_t event;
    static const char response[] =
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    char buffer[256];
    intptr_t n;
    int i;

    CFW_TEST_ASSERT_EQ(cfw_test_tcp_pair(&server_fd, &client_fd), 0);

    memset(&storm, 0, sizeof(storm));
    storm.read_block = 4;
    storm.write_block = 3;
    memset(&transport, 0, sizeof(transport));
    transport.user = &storm;
    transport.read = cfw_test_storm_read;
    transport.write = cfw_test_storm_write;
    transport.close = cfw_test_storm_close;
    options.transport = &transport;

    CFW_TEST_ASSERT_EQ(cfw_http1_conn_init(&conn, &server_fd, &options),
                       CFW_OK);
    /* conn_init releases server_fd into conn->fd; the storm delegates
     * socket I/O through the conn-owned descriptor. */
    storm.fd = &conn.fd;

    /* Injected read EAGAINs surface as WOULDBLOCK without consuming
     * state; call next_event directly so each call consumes exactly
     * one injected block. */
    for (i = 0; i < 4; i++) {
        CFW_TEST_ASSERT_EQ(cfw_http1_conn_next_event(&conn, &event),
                           CFW_ERROR_WOULDBLOCK);
    }
    CFW_TEST_ASSERT_EQ(storm.read_block, 0);

    CFW_TEST_ASSERT_EQ(cfw_test_client_send(
                           &client_fd,
                           "GET / HTTP/1.1\r\nConnection: close\r\n\r\n"),
                       0);
    CFW_TEST_ASSERT_EQ(cfw_test_conn_next_event(&conn, &event), CFW_OK);
    CFW_TEST_ASSERT_EQ(event.kind, CFW_HTTP1_EV_HEAD);
    CFW_TEST_ASSERT_EQ(cfw_test_conn_next_event(&conn, &event), CFW_OK);
    CFW_TEST_ASSERT_EQ(event.kind, CFW_HTTP1_EV_MESSAGE_DONE);

    /* Injected write EAGAINs leave the queue intact; retries drain it. */
    CFW_TEST_ASSERT_EQ(cfw_http1_conn_queue(&conn, response,
                                             sizeof(response) - 1),
                       CFW_OK);
    for (i = 0; i < 3; i++) {
        CFW_TEST_ASSERT_EQ(cfw_http1_conn_flush(&conn),
                           CFW_ERROR_WOULDBLOCK);
        CFW_TEST_ASSERT_TRUE(cfw_http1_conn_pending_out(&conn) > 0);
    }
    CFW_TEST_ASSERT_EQ(storm.write_block, 0);
    CFW_TEST_ASSERT_EQ(cfw_http1_conn_flush(&conn), CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_http1_conn_pending_out(&conn), 0);
    CFW_TEST_ASSERT_TRUE(cfw_http1_conn_is_closed(&conn));
    /* The transport close hook fired exactly once on graceful close. */
    CFW_TEST_ASSERT_EQ(storm.close_calls, 1);

    n = cfw_test_client_recv(&client_fd, buffer, sizeof(buffer));
    CFW_TEST_ASSERT_TRUE(n == (intptr_t)(sizeof(response) - 1));
    CFW_TEST_ASSERT_EQ(memcmp(buffer, response, (size_t)n), 0);

    cfw_http1_conn_free(&conn);
    cfw_fd_close(&client_fd);
    return 0;
}

/* API-misuse guards: NULL/invalid arguments must be rejected before
 * any dereference. A `||` -> `&&` mutation in the guard clause would
 * turn these into NULL dereferences. */
static int test_http1_conn_queue_arg_validation(void)
{
    cfw_fd_t server_fd;
    cfw_fd_t client_fd;
    cfw_http1_conn_t conn;
    cfw_http1_conn_options_t options = cfw_test_conn_options();
    static const char blob[] = "x";

    CFW_TEST_ASSERT_EQ(cfw_test_tcp_pair(&server_fd, &client_fd), 0);
    CFW_TEST_ASSERT_EQ(cfw_http1_conn_init(&conn, &server_fd, &options),
                       CFW_OK);

    CFW_TEST_ASSERT_EQ(cfw_http1_conn_queue(NULL, blob, 1),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_http1_conn_queue(&conn, NULL, 4),
                       CFW_ERROR_INVALID_ARGUMENT);
    /* Zero-size queues are legal no-ops even with NULL data. */
    CFW_TEST_ASSERT_EQ(cfw_http1_conn_queue(&conn, NULL, 0), CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_http1_conn_queue(&conn, blob, 0), CFW_OK);

    cfw_http1_conn_free(&conn);
    cfw_fd_close(&client_fd);
    return 0;
}

/* Transport EOF semantics: an orderly peer close surfaces through
 * transport->read as CFW_OK + done == 0 and must mark input_closed
 * (subsequent reads yield WOULDBLOCK), not a fatal IO error. A
 * `got == 0` -> `got != 0` mutation routes EOF into the
 * "unreachable" fatal branch. */
static int test_http1_conn_transport_eof(void)
{
    cfw_fd_t server_fd;
    cfw_fd_t client_fd;
    cfw_http1_conn_t conn;
    cfw_http1_conn_options_t options = cfw_test_conn_options();
    cfw_http1_transport_t transport;
    cfw_test_storm_t storm;
    cfw_http1_event_t event;
    static const char response[] =
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    int i;

    CFW_TEST_ASSERT_EQ(cfw_test_tcp_pair(&server_fd, &client_fd), 0);

    memset(&storm, 0, sizeof(storm));
    memset(&transport, 0, sizeof(transport));
    transport.user = &storm;
    transport.read = cfw_test_storm_read;
    transport.write = cfw_test_storm_write;
    transport.close = cfw_test_storm_close;
    options.transport = &transport;

    CFW_TEST_ASSERT_EQ(cfw_http1_conn_init(&conn, &server_fd, &options),
                       CFW_OK);
    storm.fd = &conn.fd;

    CFW_TEST_ASSERT_EQ(cfw_test_client_send(
                           &client_fd, "GET / HTTP/1.1\r\n\r\n"),
                       0);
    CFW_TEST_ASSERT_EQ(cfw_test_conn_next_event(&conn, &event), CFW_OK);
    CFW_TEST_ASSERT_EQ(event.kind, CFW_HTTP1_EV_HEAD);
    CFW_TEST_ASSERT_EQ(cfw_test_conn_next_event(&conn, &event), CFW_OK);
    CFW_TEST_ASSERT_EQ(event.kind, CFW_HTTP1_EV_MESSAGE_DONE);

    CFW_TEST_ASSERT_EQ(cfw_http1_conn_queue(&conn, response,
                                             sizeof(response) - 1),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_http1_conn_flush(&conn), CFW_OK);

    /* Drain the response before closing: closing with unread data
     * would RST the connection instead of delivering a clean FIN. */
    {
        char buffer[256];
        intptr_t n = cfw_test_client_recv(&client_fd, buffer,
                                          sizeof(buffer));
        CFW_TEST_ASSERT_TRUE(n > 0);
    }

    /* Orderly peer close: the transport read reports CFW_OK + 0 once
     * the FIN lands. Poll briefly — every call must stay WOULDBLOCK;
     * the EOF mutant surfaces CFW_ERROR_IO as soon as FIN arrives. */
    cfw_fd_close(&client_fd);
    for (i = 0; i < 200; i++) {
        CFW_TEST_ASSERT_EQ(cfw_http1_conn_next_event(&conn, &event),
                           CFW_ERROR_WOULDBLOCK);
        cfw_test_sleep_us(1000);
    }
    CFW_TEST_ASSERT_EQ(cfw_http1_conn_pending_out(&conn), 0);

    cfw_http1_conn_free(&conn);
    return 0;
}

/* Raw-socket send backpressure: when the peer stops reading and the
 * kernel buffers fill, flush must report CFW_ERROR_WOULDBLOCK (retry
 * later), not the fatal CFW_ERROR_IO. A `==` -> `!=` mutation on the
 * WOULDBLOCK check turns transient backpressure into a dropped
 * connection. The oversized queue guarantees the buffers fill on any
 * platform. */
static int test_http1_conn_flush_wouldblock_raw(void)
{
    cfw_fd_t server_fd;
    cfw_fd_t client_fd;
    cfw_http1_conn_t conn;
    cfw_http1_conn_options_t options = cfw_test_conn_options();
    unsigned char *blob;
    size_t blob_size = 32u * 1024u * 1024u;
    cfw_status_t st;

    blob = malloc(blob_size);
    CFW_TEST_ASSERT_TRUE(blob != NULL);
    memset(blob, 'x', blob_size);

    options.max_out_size = 64u * 1024u * 1024u;

    CFW_TEST_ASSERT_EQ(cfw_test_tcp_pair(&server_fd, &client_fd), 0);
    CFW_TEST_ASSERT_EQ(cfw_http1_conn_init(&conn, &server_fd, &options),
                       CFW_OK);

    /* The client never reads, so the queue cannot drain forever. Kernel
     * buffering varies widely across platforms — Windows loopback
     * autotuning can absorb tens of MiB — so keep offering rounds until
     * WOULDBLOCK surfaces; each fully-flushed round means the kernel
     * accepted another blob_size, and the buffers are finite. */
    {
        int rounds;
        st = CFW_OK;
        for (rounds = 0; rounds < 32 && st == CFW_OK; rounds++) {
            CFW_TEST_ASSERT_EQ(
                cfw_http1_conn_queue(&conn, blob, blob_size), CFW_OK);
            st = cfw_http1_conn_flush(&conn);
        }
        CFW_TEST_ASSERT_EQ(st, CFW_ERROR_WOULDBLOCK);
        CFW_TEST_ASSERT_TRUE(cfw_http1_conn_pending_out(&conn) > 0);
    }

    free(blob);
    cfw_http1_conn_free(&conn);
    cfw_fd_close(&client_fd);
    return 0;
}

/* An invalid fd with no failure flag must surface WOULDBLOCK, not fall
 * through to a transport read that fails with IO. A `||` -> `&&`
 * mutation on the fd/failed guard lets the read path run on a dead
 * descriptor. */
static int test_http1_conn_invalid_fd_wouldblock(void)
{
    cfw_fd_t server_fd;
    cfw_fd_t client_fd;
    cfw_http1_conn_t conn;
    cfw_http1_conn_options_t options = cfw_test_conn_options();
    cfw_http1_event_t event;

    CFW_TEST_ASSERT_EQ(cfw_test_tcp_pair(&server_fd, &client_fd), 0);
    CFW_TEST_ASSERT_EQ(cfw_http1_conn_init(&conn, &server_fd, &options),
                       CFW_OK);

    /* Invalidate the conn-owned descriptor without tripping `failed`. */
    cfw_fd_close(&conn.fd);
    cfw_fd_init(&conn.fd);

    CFW_TEST_ASSERT_EQ(cfw_http1_conn_next_event(&conn, &event),
                       CFW_ERROR_WOULDBLOCK);

    cfw_http1_conn_free(&conn);
    cfw_fd_close(&client_fd);
    return 0;
}

/* Raw-socket EOF (no custom transport): an orderly peer close must mark
 * input_closed and keep reporting WOULDBLOCK. A `got == 0` -> `got != 0`
 * mutation on the raw recv branch leaves all flags clear, dropping into
 * the fatal "unreachable" IO path. */
static int test_http1_conn_raw_eof_wouldblock(void)
{
    cfw_fd_t server_fd;
    cfw_fd_t client_fd;
    cfw_http1_conn_t conn;
    cfw_http1_conn_options_t options = cfw_test_conn_options();
    cfw_http1_event_t event;
    static const char response[] =
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    char buffer[256];
    intptr_t n;
    int i;

    CFW_TEST_ASSERT_EQ(cfw_test_tcp_pair(&server_fd, &client_fd), 0);
    CFW_TEST_ASSERT_EQ(cfw_http1_conn_init(&conn, &server_fd, &options),
                       CFW_OK);

    CFW_TEST_ASSERT_EQ(cfw_test_client_send(&client_fd,
                                            "GET / HTTP/1.1\r\n\r\n"), 0);
    CFW_TEST_ASSERT_EQ(cfw_test_conn_next_event(&conn, &event), CFW_OK);
    CFW_TEST_ASSERT_EQ(event.kind, CFW_HTTP1_EV_HEAD);
    CFW_TEST_ASSERT_EQ(cfw_test_conn_next_event(&conn, &event), CFW_OK);
    CFW_TEST_ASSERT_EQ(event.kind, CFW_HTTP1_EV_MESSAGE_DONE);

    CFW_TEST_ASSERT_EQ(cfw_http1_conn_queue(&conn, response,
                                             sizeof(response) - 1),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_http1_conn_flush(&conn), CFW_OK);

    /* Drain the response before closing so the FIN is not lost to RST. */
    n = cfw_test_client_recv(&client_fd, buffer, sizeof(buffer));
    CFW_TEST_ASSERT_TRUE(n > 0);

    cfw_fd_close(&client_fd);
    for (i = 0; i < 200; i++) {
        CFW_TEST_ASSERT_EQ(cfw_http1_conn_next_event(&conn, &event),
                           CFW_ERROR_WOULDBLOCK);
        cfw_test_sleep_us(1000);
    }
    CFW_TEST_ASSERT_EQ(cfw_http1_conn_pending_out(&conn), 0);

    cfw_http1_conn_free(&conn);
    return 0;
}

/* close_after_write must be armed only at MESSAGE_DONE for a
 * non-keep-alive connection. Arming it at the HEAD event closes the
 * socket when the peer half-closes mid-body, before the error response
 * can be written. A `==` -> `!=` mutation on the event-kind check sets
 * the flag on every non-DONE event. */
static int test_http1_conn_eof_mid_body_stays_open(void)
{
    cfw_fd_t server_fd;
    cfw_fd_t client_fd;
    cfw_http1_conn_t conn;
    cfw_http1_conn_options_t options = cfw_test_conn_options();
    cfw_http1_event_t event;
    static const char partial[] =
        "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n"
        "Connection: close\r\n\r\n12345";
    int i;

    CFW_TEST_ASSERT_EQ(cfw_test_tcp_pair(&server_fd, &client_fd), 0);
    CFW_TEST_ASSERT_EQ(cfw_http1_conn_init(&conn, &server_fd, &options),
                       CFW_OK);

    CFW_TEST_ASSERT_EQ(cfw_test_client_send(&client_fd, partial), 0);
    CFW_TEST_ASSERT_EQ(cfw_test_conn_next_event(&conn, &event), CFW_OK);
    CFW_TEST_ASSERT_EQ(event.kind, CFW_HTTP1_EV_HEAD);

    /* Peer half-closes with the body incomplete. The conn must mark the
     * input closed but stay open so an error response can still be
     * queued and flushed. */
    cfw_fd_close(&client_fd);
    for (i = 0; i < 200; i++) {
        cfw_status_t st = cfw_http1_conn_next_event(&conn, &event);
        CFW_TEST_ASSERT_TRUE(st == CFW_OK || st == CFW_ERROR_WOULDBLOCK);
        if (st == CFW_ERROR_WOULDBLOCK) {
            break;
        }
        cfw_test_sleep_us(1000);
    }
    CFW_TEST_ASSERT_FALSE(cfw_http1_conn_is_closed(&conn));

    cfw_http1_conn_free(&conn);
    return 0;
}

const cfw_test_case cfw_test_http1_conn_cases[] = {
    {"http1_conn_request_response", test_http1_conn_request_response},
    {"http1_conn_close_after_response", test_http1_conn_close_after_response},
    {"http1_conn_protocol_error", test_http1_conn_protocol_error},
    {"http1_conn_queue_limits", test_http1_conn_queue_limits},
    {"http1_conn_init_validation", test_http1_conn_init_validation},
    {"http1_conn_next_event_args", test_http1_conn_next_event_args},
    {"http1_conn_wouldblock_storm", test_http1_conn_wouldblock_storm},
    {"http1_conn_queue_arg_validation",
     test_http1_conn_queue_arg_validation},
    {"http1_conn_transport_eof", test_http1_conn_transport_eof},
    {"http1_conn_flush_wouldblock_raw",
     test_http1_conn_flush_wouldblock_raw},
    {"http1_conn_invalid_fd_wouldblock",
     test_http1_conn_invalid_fd_wouldblock},
    {"http1_conn_raw_eof_wouldblock", test_http1_conn_raw_eof_wouldblock},
    {"http1_conn_eof_mid_body_stays_open",
     test_http1_conn_eof_mid_body_stays_open},
    {NULL, NULL},
};
