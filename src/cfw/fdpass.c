/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#include "private/platform_detect.h"

#include <cfw/fdpass.h>

#if CFW_PLATFORM_POSIX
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
    struct msghdr msg;
    struct cmsghdr *cmsg;
    struct iovec iov;
    char control[CMSG_SPACE(sizeof(int))];
    char payload = 0;
    int raw_fd;
    int flags = 0;
    ssize_t sent;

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

#else /* !CFW_PLATFORM_POSIX */

cfw_status_t cfw_fd_pass_send(cfw_fd_t *sock, const cfw_fd_t *fd)
{
    (void)sock;
    (void)fd;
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
