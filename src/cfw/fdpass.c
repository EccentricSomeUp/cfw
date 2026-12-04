/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#include "private/platform_detect.h"
#if CFW_PLATFORM_WINDOWS
    #include "private/winsock.h"
#endif

#include <cfw/fdpass.h>

#if CFW_PLATFORM_WINDOWS
    #include <stdlib.h>
    #include <string.h>

    #include <cfw/sync.h>

    #ifndef WIN32_LEAN_AND_MEAN
        #define WIN32_LEAN_AND_MEAN
    #endif
    #include <windows.h>
#elif CFW_PLATFORM_POSIX
    #include <errno.h>
    #include <fcntl.h>
    #include <string.h>
    #include <sys/socket.h>
    #include <unistd.h>
#endif

#if CFW_PLATFORM_POSIX

static cfw_status_t cfw_fdpass_errno(int error)
{
    switch (error) {
    case 0:
        return CFW_OK;
    case EAGAIN:
#if EWOULDBLOCK != EAGAIN
    case EWOULDBLOCK:
#endif
        return CFW_ERROR_WOULDBLOCK;
    case ENOMEM:
        return CFW_ERROR_NOMEM;
    case ETIMEDOUT:
        return CFW_ERROR_TIMEOUT;
    case EINVAL:
        return CFW_ERROR_INVALID_ARGUMENT;
    case EPIPE:
        return CFW_ERROR_IO;
    default:
        return CFW_ERROR_IO;
    }
}

cfw_status_t cfw_fd_pass_send(cfw_fd_t *sock, const cfw_fd_t *fd)
{
    return cfw_fd_pass_send_to(sock, fd, 0);
}

cfw_status_t cfw_fd_pass_send_to(cfw_fd_t *sock, const cfw_fd_t *fd,
                                 uint32_t target_pid)
{
    struct msghdr msg;
    struct cmsghdr *cmsg;
    struct iovec iov;
    char control[CMSG_SPACE(sizeof(int))];
    char payload = 0;
    int raw_fd;
    int flags = 0;
    ssize_t sent;

    (void)target_pid; /* SCM_RIGHTS needs no target process id. */

    if (sock == NULL || fd == NULL || !cfw_fd_valid(sock) ||
        !cfw_fd_valid(fd)) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }

    raw_fd = (int)cfw_fd_get(fd);

    memset(&msg, 0, sizeof(msg));
    /* Stream sockets require at least one payload byte for the
     * control message to be delivered (Linux drops SCM_RIGHTS on
     * zero-length sends); each pass is framed as 1 byte + 1 fd and
     * cfw_fd_pass_recv consumes both. */
    iov.iov_base = &payload;
    iov.iov_len = 1;
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control;
    msg.msg_controllen = sizeof(control);
#if defined(MSG_NOSIGNAL)
    flags |= MSG_NOSIGNAL;
#endif

    cmsg = CMSG_FIRSTHDR(&msg);
    if (cmsg == NULL) {
        return CFW_ERROR_INTERNAL;
    }
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cmsg), &raw_fd, sizeof(raw_fd));
    msg.msg_controllen = cmsg->cmsg_len;

    sent = sendmsg((int)cfw_fd_get(sock), &msg, flags);
    if (sent < 0) {
        return cfw_fdpass_errno(errno);
    }
    if (sent != 1) {
        /* Partial sends cannot happen for a 1-byte message unless
         * the socket is pathological; treat as IO failure. */
        return CFW_ERROR_IO;
    }
    return CFW_OK;
}

cfw_status_t cfw_fd_pass_recv(cfw_fd_t *sock, cfw_fd_t *out)
{
    struct msghdr msg;
    struct cmsghdr *cmsg;
    char control[CMSG_SPACE(sizeof(int))];
    char scratch;
    struct iovec iov;
    int flags = 0;
    ssize_t got;
    int received = -1;

    if (sock == NULL || out == NULL || !cfw_fd_valid(sock)) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    cfw_fd_init(out);

    memset(&msg, 0, sizeof(msg));
    iov.iov_base = &scratch;
    iov.iov_len = sizeof(scratch);
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control;
    msg.msg_controllen = sizeof(control);
#if defined(MSG_CMSG_CLOEXEC)
    flags |= MSG_CMSG_CLOEXEC;
#endif

    got = recvmsg((int)cfw_fd_get(sock), &msg, flags);
    if (got < 0) {
        return cfw_fdpass_errno(errno);
    }
    if (got == 0) {
        /* Orderly shutdown (each pass carries 1 payload byte, so a
         * zero-length read cannot be a valid fd message). */
        return CFW_ERROR_IO;
    }

    for (cmsg = CMSG_FIRSTHDR(&msg); cmsg != NULL;
         cmsg = CMSG_NXTHDR(&msg, cmsg)) {
        if (cmsg->cmsg_level == SOL_SOCKET &&
            cmsg->cmsg_type == SCM_RIGHTS &&
            cmsg->cmsg_len >= (socklen_t)CMSG_LEN(sizeof(int))) {
            memcpy(&received, CMSG_DATA(cmsg), sizeof(received));
            break;
        }
    }
    if (received < 0) {
        return CFW_ERROR_PROTOCOL;
    }

#if !defined(MSG_CMSG_CLOEXEC)
    {
        int fl = fcntl(received, F_GETFD, 0);
        if (fl >= 0) {
            (void)fcntl(received, F_SETFD, fl | FD_CLOEXEC);
        }
    }
#endif

    out->handle = (intptr_t)received;
    return CFW_OK;
}

#elif CFW_PLATFORM_WINDOWS

/*
 * Windows socket passing (ADR 0122): WSADuplicateSocket produces a
 * process-targeted WSAPROTOCOL_INFO blob that the peer feeds to
 * WSASocket. Stream channels can fragment the ~400-byte frame, so
 * each direction keeps a small pending buffer per SOCKET.
 */

#define CFW_FDP_MAGIC 0x50574643u /* 'CFWP' on the wire, byte order fixed below */
#define CFW_FDP_HDR_LEN 8u
#define CFW_FDP_MAX_CHANS 256u

/* Frame = magic(4) | len(4) | WSAPROTOCOL_INFOW, all LE. */
#define CFW_FDP_MSG_LEN \
    (CFW_FDP_HDR_LEN + (uint32_t)sizeof(WSAPROTOCOL_INFOW))

typedef struct cfw_fdp_chan {
    SOCKET sock;
    uint8_t tx[CFW_FDP_MSG_LEN];
    size_t tx_len;
    size_t tx_pos;
    uint8_t rx[CFW_FDP_MSG_LEN];
    size_t rx_len;
    struct cfw_fdp_chan *next;
} cfw_fdp_chan_t;

static cfw_fdp_chan_t *cfw_fdp_chans;
static size_t cfw_fdp_chan_count;
static cfw_mutex_t cfw_fdp_mu;
static INIT_ONCE cfw_fdp_once = INIT_ONCE_STATIC_INIT;

static BOOL CALLBACK cfw_fdp_init_cb(PINIT_ONCE once, PVOID param,
                                     PVOID *context)
{
    (void)once;
    (void)param;
    (void)context;
    return cfw_mutex_init(&cfw_fdp_mu) == CFW_OK;
}

static int cfw_fdp_ready(void)
{
    return InitOnceExecuteOnce(&cfw_fdp_once, cfw_fdp_init_cb, NULL,
                               NULL) != 0;
}

static void cfw_fdp_put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v & 0xffu);
    p[1] = (uint8_t)((v >> 8) & 0xffu);
    p[2] = (uint8_t)((v >> 16) & 0xffu);
    p[3] = (uint8_t)((v >> 24) & 0xffu);
}

static uint32_t cfw_fdp_get32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void cfw_fdp_chan_free(cfw_fdp_chan_t *chan)
{
    cfw_fdp_chan_t **link = &cfw_fdp_chans;
    while (*link != NULL && *link != chan) {
        link = &(*link)->next;
    }
    if (*link == chan) {
        *link = chan->next;
        cfw_fdp_chan_count--;
        free(chan);
    }
}

static cfw_fdp_chan_t *cfw_fdp_chan_get(SOCKET sock, int create)
{
    cfw_fdp_chan_t *chan;

    for (chan = cfw_fdp_chans; chan != NULL; chan = chan->next) {
        if (chan->sock == sock) {
            return chan;
        }
    }
    if (!create) {
        return NULL;
    }
    if (cfw_fdp_chan_count >= CFW_FDP_MAX_CHANS) {
        return NULL;
    }
    chan = calloc(1, sizeof(*chan));
    if (chan == NULL) {
        return NULL;
    }
    chan->sock = sock;
    chan->next = cfw_fdp_chans;
    cfw_fdp_chans = chan;
    cfw_fdp_chan_count++;
    return chan;
}

static cfw_status_t cfw_fdpass_wsa_error(void)
{
    switch (WSAGetLastError()) {
    case WSAEWOULDBLOCK:
        return CFW_ERROR_WOULDBLOCK;
    case WSAEMFILE:
    case WSAENOBUFS:
        return CFW_ERROR_NOMEM;
    case WSAEINVAL:
        return CFW_ERROR_INVALID_ARGUMENT;
    case WSAEOPNOTSUPP:
        return CFW_ERROR_UNAVAILABLE;
    default:
        return CFW_ERROR_IO;
    }
}

/* Flush pending tx bytes; returns CFW_OK when the buffer drained,
 * CFW_ERROR_WOULDBLOCK when more remains, or a fatal status (chan
 * dropped). Caller holds cfw_fdp_mu. */
static cfw_status_t cfw_fdp_tx_flush(cfw_fdp_chan_t *chan)
{
    while (chan->tx_pos < chan->tx_len) {
        int n = send(chan->sock,
                     (const char *)chan->tx + chan->tx_pos,
                     (int)(chan->tx_len - chan->tx_pos), 0);
        if (n > 0) {
            chan->tx_pos += (size_t)n;
            continue;
        }
        if (n == 0) {
            cfw_fdp_chan_free(chan);
            return CFW_ERROR_IO;
        }
        if (WSAGetLastError() != WSAEWOULDBLOCK &&
            WSAGetLastError() != WSAEINTR) {
            cfw_fdp_chan_free(chan);
            return cfw_fdpass_wsa_error();
        }
        return CFW_ERROR_WOULDBLOCK;
    }
    chan->tx_len = 0;
    chan->tx_pos = 0;
    return CFW_OK;
}

cfw_status_t cfw_fd_pass_send(cfw_fd_t *sock, const cfw_fd_t *fd)
{
    /* WSADuplicateSocket binds the duplicated socket to a target
     * process, so the shorthand cannot pick one; callers must use
     * cfw_fd_pass_send_to with the peer PID (documented in
     * cfw/fdpass.h). */
    (void)sock;
    (void)fd;
    return CFW_ERROR_INVALID_ARGUMENT;
}

cfw_status_t cfw_fd_pass_send_to(cfw_fd_t *sock, const cfw_fd_t *fd,
                                 uint32_t target_pid)
{
    cfw_fdp_chan_t *chan;
    cfw_status_t st;
    uint8_t frame[CFW_FDP_MSG_LEN];

    if (sock == NULL || fd == NULL || !cfw_fd_valid(sock) ||
        !cfw_fd_valid(fd) || target_pid == 0) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    st = cfw_wsa_ensure();
    if (st != CFW_OK) {
        return st;
    }
    if (!cfw_fdp_ready()) {
        return CFW_ERROR_UNAVAILABLE;
    }

    if (cfw_mutex_lock(&cfw_fdp_mu) != CFW_OK) {
        return CFW_ERROR_INTERNAL;
    }
    chan = cfw_fdp_chan_get((SOCKET)cfw_fd_get(sock), 1);
    if (chan == NULL) {
        (void)cfw_mutex_unlock(&cfw_fdp_mu);
        return CFW_ERROR_NOMEM;
    }
    if (chan->tx_pos < chan->tx_len) {
        /* A previous frame is still in flight; do not interleave. */
        st = cfw_fdp_tx_flush(chan);
        if (st != CFW_OK) {
            goto out;
        }
    }

    {
        WSAPROTOCOL_INFOW info;
        if (WSADuplicateSocketW((SOCKET)fd->handle, target_pid,
                                &info) == SOCKET_ERROR) {
            st = cfw_fdpass_wsa_error();
            goto out;
        }
        memset(frame, 0, sizeof(frame));
        cfw_fdp_put32(frame, CFW_FDP_MAGIC);
        cfw_fdp_put32(frame + 4, (uint32_t)sizeof(info));
        memcpy(frame + CFW_FDP_HDR_LEN, &info, sizeof(info));
    }
    memcpy(chan->tx, frame, sizeof(frame));
    chan->tx_len = sizeof(frame);
    chan->tx_pos = 0;
    st = cfw_fdp_tx_flush(chan);
out:
    (void)cfw_mutex_unlock(&cfw_fdp_mu);
    return st;
}

cfw_status_t cfw_fd_pass_recv(cfw_fd_t *sock, cfw_fd_t *out)
{
    cfw_fdp_chan_t *chan;
    cfw_status_t st = CFW_OK;
    size_t need;
    SOCKET dup;

    if (sock == NULL || out == NULL || !cfw_fd_valid(sock)) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    cfw_fd_init(out);
    st = cfw_wsa_ensure();
    if (st != CFW_OK) {
        return st;
    }
    if (!cfw_fdp_ready()) {
        return CFW_ERROR_UNAVAILABLE;
    }

    if (cfw_mutex_lock(&cfw_fdp_mu) != CFW_OK) {
        return CFW_ERROR_INTERNAL;
    }
    chan = cfw_fdp_chan_get((SOCKET)cfw_fd_get(sock), 1);
    if (chan == NULL) {
        (void)cfw_mutex_unlock(&cfw_fdp_mu);
        return CFW_ERROR_NOMEM;
    }

    for (;;) {
        if (chan->rx_len >= CFW_FDP_HDR_LEN) {
            uint32_t len = cfw_fdp_get32(chan->rx + 4);
            if (cfw_fdp_get32(chan->rx) != CFW_FDP_MAGIC ||
                len != (uint32_t)sizeof(WSAPROTOCOL_INFOW)) {
                cfw_fdp_chan_free(chan);
                st = CFW_ERROR_PROTOCOL;
                break;
            }
            need = CFW_FDP_MSG_LEN;
        } else {
            need = CFW_FDP_HDR_LEN;
        }
        if (chan->rx_len < need) {
            int n = recv(chan->sock,
                         (char *)chan->rx + chan->rx_len,
                         (int)(CFW_FDP_MSG_LEN - chan->rx_len), 0);
            if (n > 0) {
                chan->rx_len += (size_t)n;
                continue;
            }
            if (n == 0) {
                cfw_fdp_chan_free(chan);
                st = CFW_ERROR_IO;
                break;
            }
            if (WSAGetLastError() == WSAEWOULDBLOCK ||
                WSAGetLastError() == WSAEINTR) {
                st = CFW_ERROR_WOULDBLOCK;
            } else {
                cfw_fdp_chan_free(chan);
                st = cfw_fdpass_wsa_error();
            }
            break;
        }

        /* Complete frame: materialize the duplicated descriptor.
         * recv() is capped at the frame size, so no pipelined bytes
         * can sit in the buffer — reset for the next message. */
        {
            WSAPROTOCOL_INFOW info;
            memcpy(&info, chan->rx + CFW_FDP_HDR_LEN, sizeof(info));
            dup = WSASocketW(info.iAddressFamily, info.iSocketType,
                             info.iProtocol, &info, 0,
                             WSA_FLAG_OVERLAPPED);
        }
        chan->rx_len = 0;
        if (dup == INVALID_SOCKET) {
            st = cfw_fdpass_wsa_error();
            break;
        }
        out->handle = (intptr_t)dup;
        st = CFW_OK;
        break;
    }

    (void)cfw_mutex_unlock(&cfw_fdp_mu);
    return st;
}

#else /* neither POSIX nor Windows */

cfw_status_t cfw_fd_pass_send(cfw_fd_t *sock, const cfw_fd_t *fd)
{
    (void)sock;
    (void)fd;
    return CFW_ERROR_UNAVAILABLE;
}

cfw_status_t cfw_fd_pass_send_to(cfw_fd_t *sock, const cfw_fd_t *fd,
                                 uint32_t target_pid)
{
    (void)sock;
    (void)fd;
    (void)target_pid;
    return CFW_ERROR_UNAVAILABLE;
}

cfw_status_t cfw_fd_pass_recv(cfw_fd_t *sock, cfw_fd_t *out)
{
    (void)sock;
    if (out != NULL) {
        cfw_fd_init(out);
    }
    return CFW_ERROR_UNAVAILABLE;
}

#endif /* CFW_PLATFORM_POSIX */
