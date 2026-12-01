/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

/*
 * cfw_fd_pass_send/cfw_fd_pass_recv (ADR 0107): SCM_RIGHTS
 * descriptor passing over AF_UNIX socketpairs. POSIX-only — the
 * cases array is empty on Windows where the API reports
 * CFW_ERROR_UNAVAILABLE.
 */

#include "test_harness.h"

#include <cfw/cfw.h>

#include <string.h>

#if CFW_PLATFORM_WINDOWS
    #include <winsock2.h>
    #include <windows.h>
#endif

#if !CFW_PLATFORM_WINDOWS
    #include <fcntl.h>
    #include <sys/socket.h>
    #include <unistd.h>
#endif

#if !CFW_PLATFORM_WINDOWS

/* Creates a connected AF_UNIX socketpair as two owning cfw_fd_t
 * wrappers (nonblocking, close-on-exec like cfw_net_socket). */
static int cfw_test_unix_pair(cfw_fd_t pair[2])
{
    int sv[2];
    int i;

    cfw_fd_init(&pair[0]);
    cfw_fd_init(&pair[1]);
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
        return 1;
    }
    for (i = 0; i < 2; i++) {
        int fl = fcntl(sv[i], F_GETFL, 0);
        int fdfl = fcntl(sv[i], F_GETFD, 0);
        if (fl < 0 || fdfl < 0 ||
            fcntl(sv[i], F_SETFL, fl | O_NONBLOCK) != 0 ||
            fcntl(sv[i], F_SETFD, fdfl | FD_CLOEXEC) != 0) {
            close(sv[0]);
            close(sv[1]);
            return 1;
        }
        pair[i].handle = (intptr_t)sv[i];
    }
    return 0;
}

static int test_fdpass_roundtrip(void)
{
    cfw_fd_t ctrl[2];
    cfw_fd_t data[2];
    cfw_fd_t received;
    char buf[16];
    size_t n;
    int rc = 1;

    CFW_TEST_ASSERT_EQ(cfw_test_unix_pair(ctrl), 0);
    CFW_TEST_ASSERT_EQ(cfw_test_unix_pair(data), 0);
    cfw_fd_init(&received);

    CFW_TEST_ASSERT_EQ(cfw_fd_pass_send(&ctrl[0], &data[1]), CFW_OK);
    /* The sender keeps ownership: data[1] is still usable. */
    CFW_TEST_ASSERT_EQ(cfw_net_send(&data[0], "ping", 4, &n), CFW_OK);
    CFW_TEST_ASSERT_EQ(n, 4);

    CFW_TEST_ASSERT_EQ(cfw_fd_pass_recv(&ctrl[1], &received), CFW_OK);
    CFW_TEST_ASSERT_TRUE(cfw_fd_valid(&received));
    /* The received descriptor is the peer of data[0]: bytes sent on
     * data[0] must arrive on it. */
    memset(buf, 0, sizeof(buf));
    CFW_TEST_ASSERT_EQ(cfw_net_recv(&received, buf, sizeof(buf), &n),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(n, 4);
    if (memcmp(buf, "ping", 4) == 0) {
        rc = 0;
    }

    cfw_fd_close(&received);
    cfw_fd_close(&ctrl[0]);
    cfw_fd_close(&ctrl[1]);
    cfw_fd_close(&data[0]);
    cfw_fd_close(&data[1]);
    return rc;
}

static int test_fdpass_multiple_and_eof(void)
{
    cfw_fd_t ctrl[2];
    cfw_fd_t payload[2];
    cfw_fd_t received;
    int i;

    CFW_TEST_ASSERT_EQ(cfw_test_unix_pair(ctrl), 0);
    CFW_TEST_ASSERT_EQ(cfw_test_unix_pair(payload), 0);
    cfw_fd_init(&received);

    /* Three sequential passes must arrive in order. */
    for (i = 0; i < 3; i++) {
        CFW_TEST_ASSERT_EQ(cfw_fd_pass_send(&ctrl[0], &payload[1]),
                           CFW_OK);
        CFW_TEST_ASSERT_EQ(cfw_fd_pass_recv(&ctrl[1], &received),
                           CFW_OK);
        cfw_fd_close(&received);
        cfw_fd_init(&received);
    }
    cfw_fd_close(&received);

    /* Orderly close on the channel reports IO, not a hang. */
    cfw_fd_close(&ctrl[0]);
    CFW_TEST_ASSERT_EQ(cfw_fd_pass_recv(&ctrl[1], &received),
                       CFW_ERROR_IO);

    cfw_fd_close(&ctrl[1]);
    cfw_fd_close(&payload[0]);
    cfw_fd_close(&payload[1]);
    return 0;
}

static int test_fdpass_wouldblock_and_protocol(void)
{
    cfw_fd_t ctrl[2];
    cfw_fd_t payload[2];
    cfw_fd_t received;
    char x = 'z';
    size_t n;

    CFW_TEST_ASSERT_EQ(cfw_test_unix_pair(ctrl), 0);
    CFW_TEST_ASSERT_EQ(cfw_test_unix_pair(payload), 0);
    cfw_fd_init(&received);

    /* Empty nonblocking channel: WOULDBLOCK, out stays invalid. */
    CFW_TEST_ASSERT_EQ(cfw_fd_pass_recv(&ctrl[1], &received),
                       CFW_ERROR_WOULDBLOCK);
    CFW_TEST_ASSERT_TRUE(!cfw_fd_valid(&received));

    /* A payload byte without a descriptor violates the fd-only
     * contract. */
    CFW_TEST_ASSERT_EQ(cfw_net_send(&ctrl[0], &x, 1, &n), CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_fd_pass_recv(&ctrl[1], &received),
                       CFW_ERROR_PROTOCOL);

    /* The channel still works afterwards for a real pass. */
    CFW_TEST_ASSERT_EQ(cfw_fd_pass_send(&ctrl[0], &payload[1]), CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_fd_pass_recv(&ctrl[1], &received), CFW_OK);
    cfw_fd_close(&received);

    cfw_fd_close(&ctrl[0]);
    cfw_fd_close(&ctrl[1]);
    cfw_fd_close(&payload[0]);
    cfw_fd_close(&payload[1]);
    return 0;
}

static int test_fdpass_bad_args(void)
{
    cfw_fd_t ctrl[2];
    cfw_fd_t payload[2];
    cfw_fd_t empty;
    cfw_fd_t received;

    CFW_TEST_ASSERT_EQ(cfw_test_unix_pair(ctrl), 0);
    CFW_TEST_ASSERT_EQ(cfw_test_unix_pair(payload), 0);
    cfw_fd_init(&empty);
    cfw_fd_init(&received);

    CFW_TEST_ASSERT_EQ(cfw_fd_pass_send(NULL, &payload[1]),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_fd_pass_send(&ctrl[0], NULL),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_fd_pass_send(&ctrl[0], &empty),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_fd_pass_recv(NULL, &received),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_fd_pass_recv(&ctrl[1], NULL),
                       CFW_ERROR_INVALID_ARGUMENT);
    /* Invalid sock wrapper. */
    CFW_TEST_ASSERT_EQ(cfw_fd_pass_recv(&empty, &received),
                       CFW_ERROR_INVALID_ARGUMENT);

    cfw_fd_close(&ctrl[0]);
    cfw_fd_close(&ctrl[1]);
    cfw_fd_close(&payload[0]);
    cfw_fd_close(&payload[1]);
    return 0;
}

#endif /* !CFW_PLATFORM_WINDOWS */

#if CFW_PLATFORM_WINDOWS

/* Connected loopback TCP pair as two owning cfw_fd_t wrappers —
 * the Windows fd-pass transport (ADR 0122). The client end is
 * briefly flipped to blocking for connect(), matching
 * cfw_server_wake_channel. */
static int cfw_test_tcp_pair(cfw_fd_t pair[2])
{
    cfw_fd_t listen;
    cfw_addr_t addr;
    cfw_status_t st;

    cfw_fd_init(&pair[0]);
    cfw_fd_init(&pair[1]);
    cfw_fd_init(&listen);

    st = cfw_addr_from_str(&addr, "127.0.0.1", 0);
    if (st == CFW_OK) {
        st = cfw_net_socket(AF_INET, SOCK_STREAM, 0, &listen);
    }
    if (st == CFW_OK) {
        st = cfw_net_bind(&listen, &addr);
    }
    if (st == CFW_OK) {
        st = cfw_net_listen(&listen, 1);
    }
    if (st == CFW_OK) {
        st = cfw_net_local_addr(&listen, &addr);
    }
    if (st == CFW_OK) {
        st = cfw_net_socket(AF_INET, SOCK_STREAM, 0, &pair[1]);
    }
    if (st == CFW_OK) {
        st = cfw_net_set_nonblocking(&pair[1], 0);
    }
    if (st == CFW_OK) {
        st = cfw_net_connect(&pair[1], &addr);
    }
    if (st == CFW_OK) {
        st = cfw_net_set_nonblocking(&pair[1], 1);
    }
    if (st == CFW_OK) {
        st = cfw_net_accept(&listen, NULL, &pair[0]);
    }
    cfw_fd_close(&listen);
    if (st != CFW_OK) {
        cfw_fd_close(&pair[0]);
        cfw_fd_close(&pair[1]);
        cfw_fd_init(&pair[0]);
        cfw_fd_init(&pair[1]);
        return 1;
    }
    return 0;
}

static int test_fdpass_roundtrip(void)
{
    cfw_fd_t ctrl[2];
    cfw_fd_t payload[2];
    cfw_fd_t received;
    char buf[16];
    size_t n;
    int rc = 1;
    DWORD pid = GetCurrentProcessId();

    CFW_TEST_ASSERT_EQ(cfw_test_tcp_pair(ctrl), 0);
    CFW_TEST_ASSERT_EQ(cfw_test_tcp_pair(payload), 0);
    cfw_fd_init(&received);

    /* cfw_fd_pass_send cannot know the target PID on Windows. */
    CFW_TEST_ASSERT_EQ(cfw_fd_pass_send(&ctrl[0], &payload[1]),
                       CFW_ERROR_INVALID_ARGUMENT);

    CFW_TEST_ASSERT_EQ(cfw_fd_pass_send_to(&ctrl[0], &payload[1], pid),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_net_send(&payload[0], "ping", 4, &n), CFW_OK);
    CFW_TEST_ASSERT_EQ(n, 4);

    CFW_TEST_ASSERT_EQ(cfw_fd_pass_recv(&ctrl[1], &received), CFW_OK);
    CFW_TEST_ASSERT_TRUE(cfw_fd_valid(&received));
    memset(buf, 0, sizeof(buf));
    CFW_TEST_ASSERT_EQ(cfw_net_recv(&received, buf, sizeof(buf), &n),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(n, 4);
    if (memcmp(buf, "ping", 4) == 0) {
        rc = 0;
    }

    cfw_fd_close(&received);
    cfw_fd_close(&ctrl[0]);
    cfw_fd_close(&ctrl[1]);
    cfw_fd_close(&payload[0]);
    cfw_fd_close(&payload[1]);
    return rc;
}

static int test_fdpass_multiple_and_eof(void)
{
    cfw_fd_t ctrl[2];
    cfw_fd_t payload[2];
    cfw_fd_t received;
    DWORD pid = GetCurrentProcessId();
    int i;

    CFW_TEST_ASSERT_EQ(cfw_test_tcp_pair(ctrl), 0);
    CFW_TEST_ASSERT_EQ(cfw_test_tcp_pair(payload), 0);
    cfw_fd_init(&received);

    for (i = 0; i < 3; i++) {
        CFW_TEST_ASSERT_EQ(
            cfw_fd_pass_send_to(&ctrl[0], &payload[1], pid), CFW_OK);
        CFW_TEST_ASSERT_EQ(cfw_fd_pass_recv(&ctrl[1], &received),
                           CFW_OK);
        cfw_fd_close(&received);
        cfw_fd_init(&received);
    }
    cfw_fd_close(&received);

    cfw_fd_close(&ctrl[0]);
    CFW_TEST_ASSERT_EQ(cfw_fd_pass_recv(&ctrl[1], &received),
                       CFW_ERROR_IO);

    cfw_fd_close(&ctrl[1]);
    cfw_fd_close(&payload[0]);
    cfw_fd_close(&payload[1]);
    return 0;
}

static int test_fdpass_wouldblock_and_protocol(void)
{
    cfw_fd_t ctrl[2];
    cfw_fd_t payload[2];
    cfw_fd_t received;
    char junk[16];
    size_t n;
    DWORD pid = GetCurrentProcessId();

    CFW_TEST_ASSERT_EQ(cfw_test_tcp_pair(ctrl), 0);
    CFW_TEST_ASSERT_EQ(cfw_test_tcp_pair(payload), 0);
    cfw_fd_init(&received);

    CFW_TEST_ASSERT_EQ(cfw_fd_pass_recv(&ctrl[1], &received),
                       CFW_ERROR_WOULDBLOCK);
    CFW_TEST_ASSERT_TRUE(!cfw_fd_valid(&received));

    /* Non-frame bytes on the channel are a protocol violation. */
    memset(junk, 0xA5, sizeof(junk));
    CFW_TEST_ASSERT_EQ(cfw_net_send(&ctrl[0], junk, sizeof(junk), &n),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(n, sizeof(junk));
    CFW_TEST_ASSERT_EQ(cfw_fd_pass_recv(&ctrl[1], &received),
                       CFW_ERROR_PROTOCOL);

    /* The channel still works afterwards for a real pass. */
    CFW_TEST_ASSERT_EQ(cfw_fd_pass_send_to(&ctrl[0], &payload[1], pid),
                       CFW_OK);
    CFW_TEST_ASSERT_EQ(cfw_fd_pass_recv(&ctrl[1], &received), CFW_OK);
    cfw_fd_close(&received);

    cfw_fd_close(&ctrl[0]);
    cfw_fd_close(&ctrl[1]);
    cfw_fd_close(&payload[0]);
    cfw_fd_close(&payload[1]);
    return 0;
}

static int test_fdpass_bad_args(void)
{
    cfw_fd_t ctrl[2];
    cfw_fd_t payload[2];
    cfw_fd_t empty;
    cfw_fd_t received;
    DWORD pid = GetCurrentProcessId();

    CFW_TEST_ASSERT_EQ(cfw_test_tcp_pair(ctrl), 0);
    CFW_TEST_ASSERT_EQ(cfw_test_tcp_pair(payload), 0);
    cfw_fd_init(&empty);
    cfw_fd_init(&received);

    CFW_TEST_ASSERT_EQ(cfw_fd_pass_send_to(NULL, &payload[1], pid),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_fd_pass_send_to(&ctrl[0], NULL, pid),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_fd_pass_send_to(&ctrl[0], &empty, pid),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_fd_pass_send_to(&ctrl[0], &payload[1], 0),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_fd_pass_recv(NULL, &received),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_fd_pass_recv(&ctrl[1], NULL),
                       CFW_ERROR_INVALID_ARGUMENT);
    CFW_TEST_ASSERT_EQ(cfw_fd_pass_recv(&empty, &received),
                       CFW_ERROR_INVALID_ARGUMENT);

    cfw_fd_close(&ctrl[0]);
    cfw_fd_close(&ctrl[1]);
    cfw_fd_close(&payload[0]);
    cfw_fd_close(&payload[1]);
    return 0;
}

#endif /* CFW_PLATFORM_WINDOWS */

const cfw_test_case cfw_test_fdpass_cases[] = {
#if !CFW_PLATFORM_WINDOWS
    {"fdpass_roundtrip", test_fdpass_roundtrip},
    {"fdpass_multiple_and_eof", test_fdpass_multiple_and_eof},
    {"fdpass_wouldblock_and_protocol", test_fdpass_wouldblock_and_protocol},
    {"fdpass_bad_args", test_fdpass_bad_args},
#elif CFW_PLATFORM_WINDOWS
    {"fdpass_roundtrip", test_fdpass_roundtrip},
    {"fdpass_multiple_and_eof", test_fdpass_multiple_and_eof},
    {"fdpass_wouldblock_and_protocol", test_fdpass_wouldblock_and_protocol},
    {"fdpass_bad_args", test_fdpass_bad_args},
#endif
    {NULL, NULL},
};
