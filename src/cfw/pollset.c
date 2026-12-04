/* SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0 */

#include "private/platform_detect.h"
#if CFW_PLATFORM_WINDOWS
    #include "private/winsock.h"
#endif

#include <cfw/pollset.h>

#include <cfw/checked_arithmetic.h>
#include <cfw/time.h>

#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>

/* CFW_POLLF_BACKEND is a test-only override accepting epoll, kqueue, poll,
 * or none. It is never defined by the build; backend fixtures use it to
 * compile paths that are not selected by capability detection on the host. */
#if defined(CFW_POLLF_BACKEND)
    #define CFW_POLLF_BACKEND_epoll 1
    #define CFW_POLLF_BACKEND_kqueue 2
    #define CFW_POLLF_BACKEND_poll 3
    #define CFW_POLLF_BACKEND_iouring 4
    #define CFW_POLLF_BACKEND_none 5
    #define CFW_POLLF_BACKEND_iocp 6
    #define CFW_POLLF_BACKEND_CAT_I(a, b) a##b
    #define CFW_POLLF_BACKEND_CAT(a, b) CFW_POLLF_BACKEND_CAT_I(a, b)
    #define CFW_POLLF_BACKEND_VALUE \
        CFW_POLLF_BACKEND_CAT(CFW_POLLF_BACKEND_, CFW_POLLF_BACKEND)
    #if CFW_POLLF_BACKEND_VALUE != CFW_POLLF_BACKEND_epoll && \
        CFW_POLLF_BACKEND_VALUE != CFW_POLLF_BACKEND_kqueue && \
        CFW_POLLF_BACKEND_VALUE != CFW_POLLF_BACKEND_poll && \
        CFW_POLLF_BACKEND_VALUE != CFW_POLLF_BACKEND_iouring && \
        CFW_POLLF_BACKEND_VALUE != CFW_POLLF_BACKEND_none && \
        CFW_POLLF_BACKEND_VALUE != CFW_POLLF_BACKEND_iocp
        #error "CFW_POLLF_BACKEND must be one of: epoll, kqueue, poll, " \
               "iouring, none, iocp"
    #endif
#endif

#if defined(CFW_POLLF_BACKEND)
    #if CFW_POLLF_BACKEND_VALUE == CFW_POLLF_BACKEND_epoll
        #include <sys/epoll.h>
        #include <unistd.h>
        #define CFW_POLLF_HAVE_EPOLL 1
    #elif CFW_POLLF_BACKEND_VALUE == CFW_POLLF_BACKEND_kqueue
        #include <fcntl.h>
        #include <sys/event.h>
        #include <sys/time.h>
        #include <time.h>
        #include <unistd.h>
        #define CFW_POLLF_HAVE_KQUEUE 1
    #elif CFW_POLLF_BACKEND_VALUE == CFW_POLLF_BACKEND_poll
        #include <poll.h>
        #include <unistd.h>
        #define CFW_POLLF_HAVE_POLL 1
    #elif CFW_POLLF_BACKEND_VALUE == CFW_POLLF_BACKEND_iouring
        #include <poll.h>
        #include <linux/io_uring.h>
        #include <sys/mman.h>
        #include <sys/syscall.h>
        #include <unistd.h>
        #define CFW_POLLF_HAVE_IOURING 1
    #elif CFW_POLLF_BACKEND_VALUE == CFW_POLLF_BACKEND_iocp
        #if !CFW_PLATFORM_WINDOWS
            #error "CFW_POLLF_BACKEND=iocp requires Windows"
        #endif
        /* IOCP backend (ADR 0120); windows.h must follow winsock2.h. */
        #ifndef WIN32_LEAN_AND_MEAN
            #define WIN32_LEAN_AND_MEAN
        #endif
        #include <windows.h>
        #define CFW_POLLF_HAVE_IOCP 1
    #else
        #define CFW_POLLF_HAVE_NONE 1
    #endif
#elif CFW_HAVE_IOURING
    /* Opt-in io_uring backend (ADR 0091); preferred over epoll when the
     * build enables it. */
    #include <poll.h>
    #include <linux/io_uring.h>
    #include <sys/mman.h>
    #include <sys/syscall.h>
    #include <unistd.h>
    #define CFW_POLLF_HAVE_IOURING 1
#elif CFW_HAVE_EPOLL
    #include <sys/epoll.h>
    #include <unistd.h>
    #define CFW_POLLF_HAVE_EPOLL 1
#elif CFW_HAVE_KQUEUE
    #include <fcntl.h>
    #include <sys/event.h>
    #include <sys/time.h>
    #include <time.h>
    #include <unistd.h>
    #define CFW_POLLF_HAVE_KQUEUE 1
#elif CFW_HAVE_POLL
    #include <poll.h>
    #include <unistd.h>
    #define CFW_POLLF_HAVE_POLL 1
#elif CFW_HAVE_IOCP
    /* Opt-in IOCP backend (ADR 0120); preferred over WSAPoll when the
     * build enables it. */
    #ifndef WIN32_LEAN_AND_MEAN
        #define WIN32_LEAN_AND_MEAN
    #endif
    #include <windows.h>
    #define CFW_POLLF_HAVE_IOCP 1
#elif CFW_PLATFORM_WINDOWS
    /* WSAPoll readiness backend (ADR 0072); ws2tcpip.h declares
     * WSAPOLLFD and the POLL* event flags. */
    #include <ws2tcpip.h>
    #define CFW_POLLF_HAVE_WSAPOLL 1
#else
    /* No usable backend on this platform. */
    #define CFW_POLLF_HAVE_NONE 1
#endif

#if defined(CFW_POLLF_BACKEND)
    #undef CFW_POLLF_BACKEND_epoll
    #undef CFW_POLLF_BACKEND_kqueue
    #undef CFW_POLLF_BACKEND_poll
    #undef CFW_POLLF_BACKEND_iouring
    #undef CFW_POLLF_BACKEND_none
    #undef CFW_POLLF_BACKEND_iocp
    #undef CFW_POLLF_BACKEND_CAT_I
    #undef CFW_POLLF_BACKEND_CAT
    #undef CFW_POLLF_BACKEND_VALUE
#endif

/* ------------------------------------------------------------------ */
/* Shared helpers                                                      */
/* ------------------------------------------------------------------ */

/* The none backend validates nothing; these helpers serve the real
 * backends only. */
#if defined(CFW_POLLF_HAVE_EPOLL) || defined(CFW_POLLF_HAVE_KQUEUE) || \
    defined(CFW_POLLF_HAVE_POLL) || defined(CFW_POLLF_HAVE_WSAPOLL) || \
    defined(CFW_POLLF_HAVE_IOURING) || defined(CFW_POLLF_HAVE_IOCP)
static int cfw_pollset_level_is_valid(uint32_t events)
{
    const uint32_t known = CFW_POLL_IN | CFW_POLL_OUT | CFW_POLL_ERR |
                           CFW_POLL_HUP;
    return (events & ~known) == 0;
}

static int cfw_pollset_handle_is_valid(intptr_t handle)
{
    return handle >= 0 && handle <= INT32_MAX;
}
#endif /* real backends */

/* epoll and poll()/WSAPoll wait on millisecond timeouts; kqueue computes
 * its own relative timespec and the none backend never waits. */
#if defined(CFW_POLLF_HAVE_EPOLL) || defined(CFW_POLLF_HAVE_POLL) || \
    defined(CFW_POLLF_HAVE_WSAPOLL) || defined(CFW_POLLF_HAVE_IOCP)
static cfw_status_t cfw_pollset_timeout_ms(const cfw_timepoint_t *deadline,
                                           int *timeout_ms)
{
    cfw_timepoint_t now;
    cfw_duration_t remaining;
    cfw_status_t status;
    int64_t millis;

    if (deadline == NULL) {
        *timeout_ms = -1;
        return CFW_OK;
    }

    status = cfw_time_now(&now);
    if (status != CFW_OK) {
        return status;
    }

    status = cfw_timepoint_diff(deadline, &now, &remaining);
    if (status != CFW_OK || remaining.nanoseconds <= 0) {
        *timeout_ms = 0;
        return CFW_OK;
    }

    /* Round up to milliseconds so a sub-ms remainder cannot expire early. */
    millis = (remaining.nanoseconds + INT64_C(999999)) / INT64_C(1000000);
    if (millis > INT32_MAX) {
        millis = INT32_MAX;
    }
    if (millis < 0) {
        millis = 0;
    }
    *timeout_ms = (int)millis;
    return CFW_OK;
}
#endif /* epoll || poll */

/* ------------------------------------------------------------------ */
/* epoll backend (Linux/Android)                                       */
/* ------------------------------------------------------------------ */

#ifdef CFW_POLLF_HAVE_EPOLL

typedef struct cfw_epoll_record {
    intptr_t handle;
    void *token;
} cfw_epoll_record_t;

typedef struct cfw_epoll_slot {
    int fd;
    cfw_epoll_record_t *record;
} cfw_epoll_slot_t;

struct cfw_pollset {
    int epfd;
    cfw_epoll_slot_t *slots;
    size_t count;
    size_t capacity;
    struct epoll_event *ready;
    size_t ready_cap;
};

static uint32_t cfw_epoll_to_cfw(uint32_t epoll_events)
{
    uint32_t events = 0;

    if ((epoll_events & EPOLLIN) != 0) {
        events |= CFW_POLL_IN;
    }
    if ((epoll_events & EPOLLOUT) != 0) {
        events |= CFW_POLL_OUT;
    }
    if ((epoll_events & EPOLLERR) != 0) {
        events |= CFW_POLL_ERR;
    }
    if ((epoll_events & EPOLLHUP) != 0) {
        events |= CFW_POLL_HUP;
    }
    return events;
}

static uint32_t cfw_cfw_to_epoll(uint32_t events)
{
    uint32_t epoll_events = 0;

    if ((events & CFW_POLL_IN) != 0) {
        epoll_events |= EPOLLIN;
    }
    if ((events & CFW_POLL_OUT) != 0) {
        epoll_events |= EPOLLOUT;
    }
    return epoll_events;
}

static ssize_t cfw_epoll_find(const cfw_pollset_t *pollset, int fd)
{
    size_t i;

    for (i = 0; i < pollset->count; i++) {
        if (pollset->slots[i].fd == fd) {
            return (ssize_t)i;
        }
    }
    return -1;
}

static cfw_status_t cfw_epoll_reserve(cfw_pollset_t *pollset, size_t needed)
{
    size_t new_capacity;
    cfw_epoll_slot_t *new_slots;

    if (needed <= pollset->capacity) {
        return CFW_OK;
    }

    new_capacity = pollset->capacity == 0 ? 8 : pollset->capacity;
    while (new_capacity < needed) {
        if (new_capacity > SIZE_MAX / 2) {
            new_capacity = needed;
            break;
        }
        new_capacity *= 2;
    }

    new_slots = (cfw_epoll_slot_t *)realloc(
        pollset->slots, new_capacity * sizeof(*new_slots));
    if (new_slots == NULL) {
        return CFW_ERROR_NOMEM;
    }
    pollset->slots = new_slots;
    pollset->capacity = new_capacity;
    return CFW_OK;
}

cfw_status_t cfw_pollset_create(cfw_pollset_t **pollset)
{
    int epfd;
    cfw_pollset_t *set;

    if (pollset == NULL) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }

    epfd = epoll_create1(EPOLL_CLOEXEC);
    if (epfd < 0) {
        return CFW_ERROR_UNAVAILABLE;
    }

    set = (cfw_pollset_t *)calloc(1, sizeof(*set));
    if (set == NULL) {
        close(epfd);
        return CFW_ERROR_NOMEM;
    }
    set->epfd = epfd;
    *pollset = set;
    return CFW_OK;
}

void cfw_pollset_destroy(cfw_pollset_t *pollset)
{
    size_t i;

    if (pollset == NULL) {
        return;
    }
    for (i = 0; i < pollset->count; i++) {
        free(pollset->slots[i].record);
    }
    free(pollset->slots);
    free(pollset->ready);
    close(pollset->epfd);
    free(pollset);
}

cfw_status_t cfw_pollset_add(cfw_pollset_t *pollset, intptr_t handle,
                             uint32_t events, void *token)
{
    cfw_epoll_record_t *record;
    struct epoll_event ev;
    cfw_status_t status;

    if (pollset == NULL || !cfw_pollset_handle_is_valid(handle) ||
        !cfw_pollset_level_is_valid(events) ||
        cfw_epoll_find(pollset, (int)handle) >= 0) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }

    status = cfw_epoll_reserve(pollset, pollset->count + 1);
    if (status != CFW_OK) {
        return status;
    }

    record = (cfw_epoll_record_t *)malloc(sizeof(*record));
    if (record == NULL) {
        return CFW_ERROR_NOMEM;
    }
    record->handle = handle;
    record->token = token;

    memset(&ev, 0, sizeof(ev));
    ev.events = cfw_cfw_to_epoll(events);
    ev.data.ptr = record;

    if (epoll_ctl(pollset->epfd, EPOLL_CTL_ADD, (int)handle, &ev) != 0) {
        free(record);
        if (errno == EEXIST) {
            return CFW_ERROR_INVALID_ARGUMENT;
        }
        return CFW_ERROR_IO;
    }

    pollset->slots[pollset->count].fd = (int)handle;
    pollset->slots[pollset->count].record = record;
    pollset->count++;
    return CFW_OK;
}

cfw_status_t cfw_pollset_modify(cfw_pollset_t *pollset, intptr_t handle,
                                uint32_t events, void *token)
{
    ssize_t index;
    cfw_epoll_record_t *record;
    struct epoll_event ev;

    if (pollset == NULL || !cfw_pollset_handle_is_valid(handle) ||
        !cfw_pollset_level_is_valid(events)) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }

    index = cfw_epoll_find(pollset, (int)handle);
    if (index < 0) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }

    record = pollset->slots[index].record;

    memset(&ev, 0, sizeof(ev));
    ev.events = cfw_cfw_to_epoll(events);
    ev.data.ptr = record;

    if (epoll_ctl(pollset->epfd, EPOLL_CTL_MOD, (int)handle, &ev) != 0) {
        return CFW_ERROR_IO;
    }

    record->token = token;
    return CFW_OK;
}

cfw_status_t cfw_pollset_remove(cfw_pollset_t *pollset, intptr_t handle)
{
    ssize_t index;
    size_t i;
    struct epoll_event ev;

    if (pollset == NULL || !cfw_pollset_handle_is_valid(handle)) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }

    index = cfw_epoll_find(pollset, (int)handle);
    if (index < 0) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }

    memset(&ev, 0, sizeof(ev));
    if (epoll_ctl(pollset->epfd, EPOLL_CTL_DEL, (int)handle, &ev) != 0) {
        if (errno == ENOENT || errno == EBADF) {
            /* Kernel already dropped it (e.g. fd closed); still clean up. */
        } else {
            return CFW_ERROR_IO;
        }
    }

    free(pollset->slots[index].record);
    for (i = (size_t)index; i + 1 < pollset->count; i++) {
        pollset->slots[i] = pollset->slots[i + 1];
    }
    pollset->count--;
    return CFW_OK;
}

cfw_status_t cfw_pollset_wait(cfw_pollset_t *pollset,
                              const cfw_timepoint_t *deadline,
                              cfw_poll_event_t *events, size_t max_events,
                              size_t *count)
{
    struct epoll_event *ready;
    int timeout_ms;
    int result;
    size_t i;
    cfw_status_t status;

    if (pollset == NULL || events == NULL || count == NULL ||
        max_events == 0 || max_events > INT32_MAX ||
        max_events > SIZE_MAX / sizeof(*ready)) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }

    status = cfw_pollset_timeout_ms(deadline, &timeout_ms);
    if (status != CFW_OK) {
        return status;
    }

    if (pollset->ready_cap < max_events) {
        struct epoll_event *grown =
            (struct epoll_event *)realloc(pollset->ready,
                                          max_events * sizeof(*grown));
        if (grown == NULL) {
            return CFW_ERROR_NOMEM;
        }
        pollset->ready = grown;
        pollset->ready_cap = max_events;
    }
    ready = pollset->ready;

    for (;;) {
        result = epoll_wait(pollset->epfd, ready, (int)max_events,
                            timeout_ms);
        if (result >= 0) {
            break;
        }
        if (errno == EINTR) {
            status = cfw_pollset_timeout_ms(deadline, &timeout_ms);
            if (status != CFW_OK) {
                return status;
            }
            continue;
        }
        return CFW_ERROR_IO;
    }

    if (result == 0) {
        *count = 0;
        return CFW_ERROR_TIMEOUT;
    }

    {
        size_t produced = 0;
        for (i = 0; i < (size_t)result && produced < max_events; i++) {
            cfw_epoll_record_t *record =
                (cfw_epoll_record_t *)ready[i].data.ptr;
            if (record == NULL) {
                continue;
            }
            events[produced].handle = record->handle;
            events[produced].events = cfw_epoll_to_cfw(ready[i].events);
            events[produced].token = record->token;
            produced++;
        }
        *count = produced;
    }
    return CFW_OK;
}

/* ------------------------------------------------------------------ */
/* kqueue backend (macOS/BSD, ADR 0052)                                */
/* ------------------------------------------------------------------ */

#elif defined(CFW_POLLF_HAVE_KQUEUE)

typedef struct cfw_kqueue_record {
    intptr_t handle;
    void *token;
    int want_read;
    int want_write;
    uint32_t ready;
} cfw_kqueue_record_t;

struct cfw_pollset {
    int kqfd;
    cfw_kqueue_record_t **records;
    size_t count;
    size_t capacity;
    struct kevent *ready;
    size_t ready_cap;
};

static void cfw_kqueue_evset(struct kevent *kev, intptr_t handle,
                             int16_t filter, uint16_t flags, void *udata)
{
    EV_SET(kev, handle, filter, flags, 0, 0, udata);
}

static ssize_t cfw_kqueue_find(const cfw_pollset_t *pollset,
                               intptr_t handle)
{
    size_t i;

    for (i = 0; i < pollset->count; i++) {
        if (pollset->records[i]->handle == handle) {
            return (ssize_t)i;
        }
    }
    return -1;
}

static cfw_status_t cfw_kqueue_reserve(cfw_pollset_t *pollset,
                                       size_t needed)
{
    size_t new_capacity;
    cfw_kqueue_record_t **new_records;

    if (needed <= pollset->capacity) {
        return CFW_OK;
    }

    new_capacity = pollset->capacity == 0 ? 8 : pollset->capacity;
    while (new_capacity < needed) {
        if (new_capacity > SIZE_MAX / 2) {
            new_capacity = needed;
            break;
        }
        new_capacity *= 2;
    }

    new_records = (cfw_kqueue_record_t **)realloc(
        pollset->records, new_capacity * sizeof(*new_records));
    if (new_records == NULL) {
        return CFW_ERROR_NOMEM;
    }
    pollset->records = new_records;
    pollset->capacity = new_capacity;
    return CFW_OK;
}

/* Apply a changelist synchronously (nevents == 0 returns after the
 * kernel has processed every change). */
static cfw_status_t cfw_kqueue_apply(cfw_pollset_t *pollset,
                                     struct kevent *changes, int nchanges)
{
    if (kevent(pollset->kqfd, changes, nchanges, NULL, 0, NULL) != 0) {
        if (errno == ENOMEM || errno == EAGAIN) {
            return CFW_ERROR_NOMEM;
        }
        return CFW_ERROR_IO;
    }
    return CFW_OK;
}

static cfw_status_t cfw_kqueue_register(cfw_pollset_t *pollset,
                                        cfw_kqueue_record_t *record,
                                        int want_read, int want_write)
{
    struct kevent changes[2];
    int nchanges = 0;
    cfw_status_t status;

    if (want_read) {
        cfw_kqueue_evset(&changes[nchanges++], record->handle,
                         EVFILT_READ, EV_ADD | EV_ENABLE,
                         record);
    }
    if (want_write) {
        cfw_kqueue_evset(&changes[nchanges++], record->handle,
                         EVFILT_WRITE, EV_ADD | EV_ENABLE,
                         record);
    }

    status = cfw_kqueue_apply(pollset, changes, nchanges);
    if (status != CFW_OK) {
        /* Roll back any filter that may have been applied. */
        for (int i = 0; i < nchanges; i++) {
            changes[i].flags = EV_DELETE;
        }
        (void)cfw_kqueue_apply(pollset, changes, nchanges);
        return status;
    }
    return CFW_OK;
}

static void cfw_kqueue_unregister(cfw_pollset_t *pollset,
                                  cfw_kqueue_record_t *record)
{
    struct kevent changes[2];
    int nchanges = 0;

    if (record->want_read) {
        cfw_kqueue_evset(&changes[nchanges++], record->handle,
                         EVFILT_READ, EV_DELETE, record);
    }
    if (record->want_write) {
        cfw_kqueue_evset(&changes[nchanges++], record->handle,
                         EVFILT_WRITE, EV_DELETE, record);
    }
    if (nchanges > 0) {
        (void)cfw_kqueue_apply(pollset, changes, nchanges);
    }
}

static cfw_status_t cfw_kqueue_change_filters(cfw_pollset_t *pollset,
                                              cfw_kqueue_record_t *record,
                                              int want_read,
                                              int want_write)
{
    struct kevent changes[4];
    int nchanges = 0;

    if (record->want_read && !want_read) {
        cfw_kqueue_evset(&changes[nchanges++], record->handle,
                         EVFILT_READ, EV_DELETE, record);
    }
    if (record->want_write && !want_write) {
        cfw_kqueue_evset(&changes[nchanges++], record->handle,
                         EVFILT_WRITE, EV_DELETE, record);
    }
    if (!record->want_read && want_read) {
        cfw_kqueue_evset(&changes[nchanges++], record->handle,
                         EVFILT_READ, EV_ADD | EV_ENABLE,
                         record);
    }
    if (!record->want_write && want_write) {
        cfw_kqueue_evset(&changes[nchanges++], record->handle,
                         EVFILT_WRITE, EV_ADD | EV_ENABLE,
                         record);
    }
    if (nchanges == 0) {
        return CFW_OK;
    }
    return cfw_kqueue_apply(pollset, changes, nchanges);
}

cfw_status_t cfw_pollset_create(cfw_pollset_t **pollset)
{
    int kqfd;
    cfw_pollset_t *set;

    if (pollset == NULL) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }

    kqfd = kqueue();
    if (kqfd < 0) {
        return CFW_ERROR_UNAVAILABLE;
    }
    (void)fcntl(kqfd, F_SETFD, FD_CLOEXEC);

    set = (cfw_pollset_t *)calloc(1, sizeof(*set));
    if (set == NULL) {
        close(kqfd);
        return CFW_ERROR_NOMEM;
    }
    set->kqfd = kqfd;
    *pollset = set;
    return CFW_OK;
}

void cfw_pollset_destroy(cfw_pollset_t *pollset)
{
    size_t i;

    if (pollset == NULL) {
        return;
    }
    for (i = 0; i < pollset->count; i++) {
        free(pollset->records[i]);
    }
    free(pollset->records);
    free(pollset->ready);
    close(pollset->kqfd);
    free(pollset);
}

cfw_status_t cfw_pollset_add(cfw_pollset_t *pollset, intptr_t handle,
                             uint32_t events, void *token)
{
    cfw_kqueue_record_t *record;
    cfw_status_t status;

    if (pollset == NULL || !cfw_pollset_handle_is_valid(handle) ||
        !cfw_pollset_level_is_valid(events) ||
        cfw_kqueue_find(pollset, handle) >= 0) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }

    status = cfw_kqueue_reserve(pollset, pollset->count + 1);
    if (status != CFW_OK) {
        return status;
    }

    record = (cfw_kqueue_record_t *)calloc(1, sizeof(*record));
    if (record == NULL) {
        return CFW_ERROR_NOMEM;
    }
    record->handle = handle;
    record->token = token;
    record->want_read = (events & CFW_POLL_IN) != 0;
    record->want_write = (events & CFW_POLL_OUT) != 0;
    record->ready = 0;

    status = cfw_kqueue_register(pollset, record, record->want_read,
                                 record->want_write);
    if (status != CFW_OK) {
        free(record);
        return status;
    }

    pollset->records[pollset->count++] = record;
    return CFW_OK;
}

cfw_status_t cfw_pollset_modify(cfw_pollset_t *pollset, intptr_t handle,
                                uint32_t events, void *token)
{
    ssize_t index;
    cfw_kqueue_record_t *record;
    int want_read;
    int want_write;
    cfw_status_t status;

    if (pollset == NULL || !cfw_pollset_handle_is_valid(handle) ||
        !cfw_pollset_level_is_valid(events)) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }

    index = cfw_kqueue_find(pollset, handle);
    if (index < 0) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }

    record = pollset->records[index];
    want_read = (events & CFW_POLL_IN) != 0;
    want_write = (events & CFW_POLL_OUT) != 0;

    status = cfw_kqueue_change_filters(pollset, record, want_read,
                                       want_write);
    if (status != CFW_OK) {
        return status;
    }

    record->want_read = want_read;
    record->want_write = want_write;
    record->token = token;
    return CFW_OK;
}

cfw_status_t cfw_pollset_remove(cfw_pollset_t *pollset, intptr_t handle)
{
    ssize_t index;

    if (pollset == NULL || !cfw_pollset_handle_is_valid(handle)) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }

    index = cfw_kqueue_find(pollset, handle);
    if (index < 0) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }

    cfw_kqueue_unregister(pollset, pollset->records[index]);
    free(pollset->records[index]);
    pollset->records[index] = pollset->records[pollset->count - 1];
    pollset->count--;
    return CFW_OK;
}

static uint32_t cfw_kqueue_to_cfw(int16_t filter, uint32_t kev_flags)
{
    uint32_t events = 0;

    if ((kev_flags & EV_ERROR) != 0) {
        events |= CFW_POLL_ERR;
    }
    /* READ/WRITE readiness is the delivery of the matching filter
     * event; NOTE_* fflags are filter-specific hints, not readiness bits. */
    if (filter == EVFILT_READ) {
        events |= CFW_POLL_IN;
    } else if (filter == EVFILT_WRITE) {
        events |= CFW_POLL_OUT;
    }
    if ((kev_flags & EV_EOF) != 0) {
        events |= CFW_POLL_HUP;
    }
    return events;
}

cfw_status_t cfw_pollset_wait(cfw_pollset_t *pollset,
                              const cfw_timepoint_t *deadline,
                              cfw_poll_event_t *events, size_t max_events,
                              size_t *count)
{
    struct kevent *ready;
    struct timespec ts;
    struct timespec *timeout;
    int nready;
    size_t i;
    size_t produced;
    cfw_status_t status;

    if (pollset == NULL || events == NULL || count == NULL ||
        max_events == 0 || max_events > INT32_MAX ||
        max_events > SIZE_MAX / sizeof(*ready)) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }

    if (pollset->ready_cap < max_events) {
        struct kevent *grown =
            (struct kevent *)realloc(pollset->ready,
                                     max_events * sizeof(*grown));
        if (grown == NULL) {
            return CFW_ERROR_NOMEM;
        }
        pollset->ready = grown;
        pollset->ready_cap = max_events;
    }
    ready = pollset->ready;

    /* kqueue timeouts are relative; recompute on EINTR like the other
     * backends. */
    timeout = NULL;
    memset(&ts, 0, sizeof(ts));
    if (deadline != NULL) {
        cfw_timepoint_t now;
        cfw_duration_t remaining;
        int64_t rem_ns;

        status = cfw_time_now(&now);
        if (status != CFW_OK) {
            return status;
        }
        status = cfw_timepoint_diff(deadline, &now, &remaining);
        if (status != CFW_OK) {
            return status;
        }
        rem_ns = remaining.nanoseconds;
        if (rem_ns < 0) {
            rem_ns = 0;
        }
        ts.tv_sec = (time_t)(rem_ns / INT64_C(1000000000));
        ts.tv_nsec = (long)(rem_ns % INT64_C(1000000000));
        timeout = &ts;
    }

    for (;;) {
        nready = kevent(pollset->kqfd, NULL, 0, ready, (int)max_events,
                        timeout);
        if (nready >= 0) {
            break;
        }
        if (errno == EINTR) {
            if (deadline != NULL) {
                cfw_timepoint_t now;
                cfw_duration_t remaining;
                int64_t rem_ns;

                status = cfw_time_now(&now);
                if (status != CFW_OK) {
                    return status;
                }
                status = cfw_timepoint_diff(deadline, &now, &remaining);
                if (status != CFW_OK) {
                    return status;
                }
                rem_ns = remaining.nanoseconds;
                if (rem_ns < 0) {
                    rem_ns = 0;
                }
                ts.tv_sec = (time_t)(rem_ns / INT64_C(1000000000));
                ts.tv_nsec = (long)(rem_ns % INT64_C(1000000000));
            }
            continue;
        }
        return CFW_ERROR_IO;
    }

    /* Merge per-filter readiness into per-handle records, then emit one
     * event per ready handle. Merged events cannot exceed nready. */
    for (i = 0; i < (size_t)nready; i++) {
        cfw_kqueue_record_t *record =
            (cfw_kqueue_record_t *)ready[i].udata;
        if (record == NULL) {
            continue;
        }
        record->ready |= cfw_kqueue_to_cfw(ready[i].filter, ready[i].flags);
    }

    if (nready == 0) {
        *count = 0;
        return CFW_ERROR_TIMEOUT;
    }

    produced = 0;
    for (i = 0; i < pollset->count && produced < max_events; i++) {
        cfw_kqueue_record_t *record = pollset->records[i];
        if (record->ready == 0) {
            continue;
        }
        events[produced].handle = record->handle;
        events[produced].events = record->ready;
        events[produced].token = record->token;
        record->ready = 0;
        produced++;
    }
    *count = produced;
    return CFW_OK;
}

/* ------------------------------------------------------------------ */
/* poll() fallback backend (other POSIX)                               */
/* ------------------------------------------------------------------ */

#elif defined(CFW_POLLF_HAVE_POLL)

typedef struct cfw_poll_entry {
    intptr_t handle;
    short poll_events;
    void *token;
} cfw_poll_entry_t;

struct cfw_pollset {
    struct pollfd *pfds;
    cfw_poll_entry_t *entries;
    size_t count;
    size_t capacity;
};

static short cfw_events_to_poll(uint32_t events)
{
    short mask = 0;
    if ((events & CFW_POLL_IN) != 0) {
        mask |= POLLIN;
    }
    if ((events & CFW_POLL_OUT) != 0) {
        mask |= POLLOUT;
    }
    return mask;
}

static uint32_t cfw_poll_to_events(short revents)
{
    uint32_t events = 0;
    if ((revents & POLLIN) != 0) {
        events |= CFW_POLL_IN;
    }
    if ((revents & POLLOUT) != 0) {
        events |= CFW_POLL_OUT;
    }
    if ((revents & (POLLERR | POLLNVAL)) != 0) {
        events |= CFW_POLL_ERR;
    }
    if ((revents & POLLHUP) != 0) {
        events |= CFW_POLL_HUP;
    }
    return events;
}

static cfw_status_t cfw_poll_reserve(cfw_pollset_t *pollset, size_t needed)
{
    size_t new_capacity;
    struct pollfd *new_pfds;
    cfw_poll_entry_t *new_entries;

    if (needed <= pollset->capacity) {
        return CFW_OK;
    }

    new_capacity = pollset->capacity == 0 ? 8 : pollset->capacity;
    while (new_capacity < needed) {
        if (new_capacity > SIZE_MAX / 2) {
            new_capacity = needed;
            break;
        }
        new_capacity *= 2;
    }

    new_entries = (cfw_poll_entry_t *)realloc(
        pollset->entries, new_capacity * sizeof(*new_entries));
    if (new_entries == NULL) {
        return CFW_ERROR_NOMEM;
    }
    pollset->entries = new_entries;

    new_pfds = (struct pollfd *)realloc(pollset->pfds,
                                        new_capacity * sizeof(*new_pfds));
    if (new_pfds == NULL) {
        return CFW_ERROR_NOMEM;
    }
    pollset->pfds = new_pfds;
    pollset->capacity = new_capacity;
    return CFW_OK;
}

static ssize_t cfw_poll_index_of(const cfw_pollset_t *pollset,
                                 intptr_t handle)
{
    size_t i;
    for (i = 0; i < pollset->count; i++) {
        if (pollset->entries[i].handle == handle) {
            return (ssize_t)i;
        }
    }
    return -1;
}

static cfw_status_t cfw_poll_register(cfw_pollset_t *pollset,
                                      intptr_t handle, uint32_t events,
                                      void *token, int must_exist)
{
    ssize_t index;
    cfw_poll_entry_t *entry;
    cfw_status_t status;

    if (pollset == NULL || !cfw_pollset_handle_is_valid(handle) ||
        !cfw_pollset_level_is_valid(events)) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }

    index = cfw_poll_index_of(pollset, handle);
    if (must_exist && index < 0) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    if (!must_exist && index >= 0) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }

    if (index < 0) {
        status = cfw_poll_reserve(pollset, pollset->count + 1);
        if (status != CFW_OK) {
            return status;
        }
        index = (ssize_t)pollset->count++;
    }

    entry = &pollset->entries[index];
    entry->handle = handle;
    entry->poll_events = cfw_events_to_poll(events);
    entry->token = token;

    pollset->pfds[index].fd = (int)handle;
    pollset->pfds[index].events = entry->poll_events;
    pollset->pfds[index].revents = 0;
    return CFW_OK;
}

cfw_status_t cfw_pollset_create(cfw_pollset_t **pollset)
{
    cfw_pollset_t *set;

    if (pollset == NULL) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }

    set = (cfw_pollset_t *)calloc(1, sizeof(*set));
    if (set == NULL) {
        return CFW_ERROR_NOMEM;
    }
    *pollset = set;
    return CFW_OK;
}

void cfw_pollset_destroy(cfw_pollset_t *pollset)
{
    if (pollset == NULL) {
        return;
    }
    free(pollset->pfds);
    free(pollset->entries);
    free(pollset);
}

cfw_status_t cfw_pollset_add(cfw_pollset_t *pollset, intptr_t handle,
                             uint32_t events, void *token)
{
    return cfw_poll_register(pollset, handle, events, token, 0);
}

cfw_status_t cfw_pollset_modify(cfw_pollset_t *pollset, intptr_t handle,
                                uint32_t events, void *token)
{
    return cfw_poll_register(pollset, handle, events, token, 1);
}

cfw_status_t cfw_pollset_remove(cfw_pollset_t *pollset, intptr_t handle)
{
    ssize_t index;
    size_t i;

    if (pollset == NULL || !cfw_pollset_handle_is_valid(handle)) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }

    index = cfw_poll_index_of(pollset, handle);
    if (index < 0) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }

    for (i = (size_t)index; i + 1 < pollset->count; i++) {
        pollset->entries[i] = pollset->entries[i + 1];
        pollset->pfds[i] = pollset->pfds[i + 1];
    }
    pollset->count--;
    return CFW_OK;
}

cfw_status_t cfw_pollset_wait(cfw_pollset_t *pollset,
                              const cfw_timepoint_t *deadline,
                              cfw_poll_event_t *events, size_t max_events,
                              size_t *count)
{
    int timeout_ms;
    nfds_t nfds;
    int ready;
    size_t i;
    size_t produced;
    cfw_status_t status;

    if (pollset == NULL || events == NULL || count == NULL ||
        max_events == 0 || max_events > INT32_MAX) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }

    status = cfw_pollset_timeout_ms(deadline, &timeout_ms);
    if (status != CFW_OK) {
        return status;
    }

    for (;;) {
        nfds = (nfds_t)pollset->count;
        ready = poll(pollset->pfds, nfds, timeout_ms);
        if (ready >= 0) {
            break;
        }
        if (errno == EINTR) {
            status = cfw_pollset_timeout_ms(deadline, &timeout_ms);
            if (status != CFW_OK) {
                return status;
            }
            continue;
        }
        return CFW_ERROR_IO;
    }

    if (ready == 0) {
        *count = 0;
        return CFW_ERROR_TIMEOUT;
    }

    produced = 0;
    for (i = 0; i < pollset->count && produced < max_events; i++) {
        short revents = pollset->pfds[i].revents;
        if (revents == 0) {
            continue;
        }
        events[produced].handle = pollset->entries[i].handle;
        events[produced].events = cfw_poll_to_events(revents);
        events[produced].token = pollset->entries[i].token;
        produced++;
    }
    *count = produced;
    return CFW_OK;
}

/* ------------------------------------------------------------------ */
/* WSAPoll backend (Windows, ADR 0072)                                */
/* ------------------------------------------------------------------ */

#elif defined(CFW_POLLF_HAVE_WSAPOLL)

typedef struct cfw_wsast_entry {
    intptr_t handle;
    SHORT poll_events;
    void *token;
} cfw_wsast_entry_t;

struct cfw_pollset {
    WSAPOLLFD *pfds;
    cfw_wsast_entry_t *entries;
    size_t count;
    size_t capacity;
};

static SHORT cfw_events_to_wsapoll(uint32_t events)
{
    SHORT mask = 0;
    if ((events & CFW_POLL_IN) != 0) {
        mask |= (SHORT)(POLLRDNORM | POLLRDBAND);
    }
    if ((events & CFW_POLL_OUT) != 0) {
        mask |= POLLWRNORM;
    }
    return mask;
}

static uint32_t cfw_wsapoll_to_events(SHORT revents)
{
    uint32_t events = 0;
    if ((revents & (POLLRDNORM | POLLRDBAND)) != 0) {
        events |= CFW_POLL_IN;
    }
    if ((revents & POLLWRNORM) != 0) {
        events |= CFW_POLL_OUT;
    }
    if ((revents & (POLLERR | POLLNVAL)) != 0) {
        events |= CFW_POLL_ERR;
    }
    if ((revents & POLLHUP) != 0) {
        events |= CFW_POLL_HUP;
    }
    return events;
}

static cfw_status_t cfw_wsapoll_reserve(cfw_pollset_t *pollset,
                                        size_t needed)
{
    size_t new_capacity;
    WSAPOLLFD *new_pfds;
    cfw_wsast_entry_t *new_entries;

    if (needed <= pollset->capacity) {
        return CFW_OK;
    }

    new_capacity = pollset->capacity == 0 ? 8 : pollset->capacity;
    while (new_capacity < needed) {
        if (new_capacity > SIZE_MAX / 2) {
            new_capacity = needed;
            break;
        }
        new_capacity *= 2;
    }

    new_entries = (cfw_wsast_entry_t *)realloc(
        pollset->entries, new_capacity * sizeof(*new_entries));
    if (new_entries == NULL) {
        return CFW_ERROR_NOMEM;
    }
    pollset->entries = new_entries;

    new_pfds = (WSAPOLLFD *)realloc(pollset->pfds,
                                    new_capacity * sizeof(*new_pfds));
    if (new_pfds == NULL) {
        return CFW_ERROR_NOMEM;
    }
    pollset->pfds = new_pfds;
    pollset->capacity = new_capacity;
    return CFW_OK;
}

static ptrdiff_t cfw_wsapoll_index_of(const cfw_pollset_t *pollset,
                                      intptr_t handle)
{
    size_t i;
    for (i = 0; i < pollset->count; i++) {
        if (pollset->entries[i].handle == handle) {
            return (ptrdiff_t)i;
        }
    }
    return -1;
}

static cfw_status_t cfw_wsapoll_register(cfw_pollset_t *pollset,
                                         intptr_t handle, uint32_t events,
                                         void *token, int must_exist)
{
    ptrdiff_t index;
    cfw_wsast_entry_t *entry;
    cfw_status_t status;

    if (pollset == NULL || !cfw_pollset_handle_is_valid(handle) ||
        !cfw_pollset_level_is_valid(events)) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }

    index = cfw_wsapoll_index_of(pollset, handle);
    if (must_exist && index < 0) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    if (!must_exist && index >= 0) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }

    if (index < 0) {
        status = cfw_wsapoll_reserve(pollset, pollset->count + 1);
        if (status != CFW_OK) {
            return status;
        }
        index = (ptrdiff_t)pollset->count++;
    }

    entry = &pollset->entries[index];
    entry->handle = handle;
    entry->poll_events = cfw_events_to_wsapoll(events);
    entry->token = token;

    pollset->pfds[index].fd = (SOCKET)handle;
    pollset->pfds[index].events = entry->poll_events;
    pollset->pfds[index].revents = 0;
    return CFW_OK;
}

cfw_status_t cfw_pollset_create(cfw_pollset_t **pollset)
{
    cfw_pollset_t *set;
    cfw_status_t status;

    if (pollset == NULL) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }

    status = cfw_wsa_ensure();
    if (status != CFW_OK) {
        return status;
    }

    set = (cfw_pollset_t *)calloc(1, sizeof(*set));
    if (set == NULL) {
        return CFW_ERROR_NOMEM;
    }
    *pollset = set;
    return CFW_OK;
}

void cfw_pollset_destroy(cfw_pollset_t *pollset)
{
    if (pollset == NULL) {
        return;
    }
    free(pollset->pfds);
    free(pollset->entries);
    free(pollset);
}

cfw_status_t cfw_pollset_add(cfw_pollset_t *pollset, intptr_t handle,
                             uint32_t events, void *token)
{
    return cfw_wsapoll_register(pollset, handle, events, token, 0);
}

cfw_status_t cfw_pollset_modify(cfw_pollset_t *pollset, intptr_t handle,
                                uint32_t events, void *token)
{
    return cfw_wsapoll_register(pollset, handle, events, token, 1);
}

cfw_status_t cfw_pollset_remove(cfw_pollset_t *pollset, intptr_t handle)
{
    ptrdiff_t index;
    size_t i;

    if (pollset == NULL || !cfw_pollset_handle_is_valid(handle)) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }

    index = cfw_wsapoll_index_of(pollset, handle);
    if (index < 0) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }

    for (i = (size_t)index; i + 1 < pollset->count; i++) {
        pollset->entries[i] = pollset->entries[i + 1];
        pollset->pfds[i] = pollset->pfds[i + 1];
    }
    pollset->count--;
    return CFW_OK;
}

cfw_status_t cfw_pollset_wait(cfw_pollset_t *pollset,
                              const cfw_timepoint_t *deadline,
                              cfw_poll_event_t *events, size_t max_events,
                              size_t *count)
{
    int timeout_ms;
    int ready;
    size_t i;
    size_t produced;
    cfw_status_t status;

    if (pollset == NULL || events == NULL || count == NULL ||
        max_events == 0 || max_events > INT32_MAX ||
        max_events > SIZE_MAX / sizeof(WSAPOLLFD)) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }

    status = cfw_pollset_timeout_ms(deadline, &timeout_ms);
    if (status != CFW_OK) {
        return status;
    }

    /* WSAPoll rejects nfds == 0; with no registrations the only
     * possible outcome is a timeout (or an infinite wait). */
    if (pollset->count == 0) {
        if (timeout_ms < 0) {
            Sleep(INFINITE);
        } else if (timeout_ms > 0) {
            Sleep((DWORD)timeout_ms);
        }
        *count = 0;
        return CFW_ERROR_TIMEOUT;
    }

    for (;;) {
        ready = WSAPoll(pollset->pfds, (ULONG)pollset->count,
                        timeout_ms);
        if (ready >= 0) {
            break;
        }
        if (WSAGetLastError() == WSAEINTR) {
            status = cfw_pollset_timeout_ms(deadline, &timeout_ms);
            if (status != CFW_OK) {
                return status;
            }
            continue;
        }
        return CFW_ERROR_IO;
    }

    if (ready == 0) {
        *count = 0;
        return CFW_ERROR_TIMEOUT;
    }

    produced = 0;
    for (i = 0; i < pollset->count && produced < max_events; i++) {
        SHORT revents = pollset->pfds[i].revents;
        if (revents == 0) {
            continue;
        }
        events[produced].handle = pollset->entries[i].handle;
        events[produced].events = cfw_wsapoll_to_events(revents);
        events[produced].token = pollset->entries[i].token;
        produced++;
    }
    *count = produced;
    return CFW_OK;
}

/* ------------------------------------------------------------------ */
/* IOCP backend (Windows, ADR 0120)                                   */
/* ------------------------------------------------------------------ */

#elif defined(CFW_POLLF_HAVE_IOCP)

/*
 * Readiness events over an I/O completion port using the AFD driver's
 * poll ioctl — the same mechanism WSAPoll wraps synchronously, issued
 * here as an overlapped request so cfw_pollset_wait blocks in
 * GetQueuedCompletionStatusEx instead of WSAPoll (ADR 0120).
 *
 * The AFD ioctl interface is undocumented but is exactly what WSAPoll
 * itself issues internally; libuv, wepoll, and libevent rely on the
 * same contract, so Microsoft's compatibility policy protects it.
 *
 * One outstanding AFD_POLL request covers every registered socket.
 * Registration changes cancel the outstanding request; the next wait
 * re-arms with a fresh snapshot of the registration table. Because the
 * request is owned by the pollset rather than per-socket records,
 * destroy only needs one cancel plus a bounded drain of the single
 * completion packet before freeing.
 */

typedef LONG cfw_ntstatus_t;

typedef struct cfw_io_status_block {
    cfw_ntstatus_t Status;
    ULONG_PTR Information;
} cfw_io_status_block_t;

typedef struct cfw_unicode_string {
    USHORT Length;
    USHORT MaximumLength;
    PWCHAR Buffer;
} cfw_unicode_string_t;

typedef struct cfw_object_attributes {
    ULONG Length;
    HANDLE RootDirectory;
    cfw_unicode_string_t *ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} cfw_object_attributes_t;

typedef VOID(NTAPI *cfw_io_apc_routine_t)(PVOID ApcContext,
                                        cfw_io_status_block_t *IoStatusBlock,
                                        ULONG Reserved);

typedef cfw_ntstatus_t(NTAPI *cfw_nt_create_file_t)(
    PHANDLE FileHandle, ACCESS_MASK DesiredAccess,
    cfw_object_attributes_t *ObjectAttributes,
    cfw_io_status_block_t *IoStatusBlock, PLARGE_INTEGER AllocationSize,
    ULONG FileAttributes, ULONG ShareAccess, ULONG CreateDisposition,
    ULONG CreateOptions, PVOID EaBuffer, ULONG EaLength);

typedef cfw_ntstatus_t(NTAPI *cfw_nt_device_io_control_t)(
    HANDLE FileHandle, HANDLE Event, cfw_io_apc_routine_t ApcRoutine,
    PVOID ApcContext, cfw_io_status_block_t *IoStatusBlock,
    ULONG IoControlCode, PVOID InputBuffer, ULONG InputBufferLength,
    PVOID OutputBuffer, ULONG OutputBufferLength);

typedef cfw_ntstatus_t(NTAPI *cfw_nt_cancel_io_file_ex_t)(
    HANDLE FileHandle, cfw_io_status_block_t *IoRequestToCancel,
    cfw_io_status_block_t *IoStatusBlock);

static cfw_nt_create_file_t cfw_nt_create_file;
static cfw_nt_device_io_control_t cfw_nt_device_io_control;
static cfw_nt_cancel_io_file_ex_t cfw_nt_cancel_io_file_ex;

/* NTSTATUS values used below (winternl.h is not assumed). */
#define CFW_NT_SUCCESS(s) ((s) >= 0)
#define CFW_NT_PENDING ((cfw_ntstatus_t)0x00000103L)
#define CFW_NT_CANCELLED ((cfw_ntstatus_t)0xC0000120L)

#define CFW_IOCTL_AFD_POLL 0x00012024UL

#define CFW_AFD_POLL_RECEIVE 0x0001UL
#define CFW_AFD_POLL_RECEIVE_EXPEDITED 0x0002UL
#define CFW_AFD_POLL_SEND 0x0004UL
#define CFW_AFD_POLL_DISCONNECT 0x0008UL
#define CFW_AFD_POLL_ABORT 0x0010UL
#define CFW_AFD_POLL_LOCAL_CLOSE 0x0020UL
#define CFW_AFD_POLL_ACCEPT 0x0080UL
#define CFW_AFD_POLL_CONNECT_FAIL 0x0100UL

typedef struct cfw_afd_poll_handle_info {
    HANDLE Handle;
    ULONG Events;
    cfw_ntstatus_t Status;
} cfw_afd_poll_handle_info_t;

typedef struct cfw_afd_poll_info {
    LARGE_INTEGER Timeout;
    ULONG NumberOfHandles;
    ULONG Exclusive;
    cfw_afd_poll_handle_info_t Handles[1];
} cfw_afd_poll_info_t;

/* Copies a function pointer returned by GetProcAddress into a typed
 * function-pointer slot. A direct function<->object pointer cast is
 * forbidden by ISO C and rejected by -Wpedantic on GCC/MinGW, so the
 * pointer bits are copied through memcpy instead. */
static void cfw_iocp_set_fn(void *dst, size_t dst_size, FARPROC src)
{
    memcpy(dst, &src, dst_size < sizeof(src) ? dst_size : sizeof(src));
}

static INIT_ONCE cfw_iocp_nt_once = INIT_ONCE_STATIC_INIT;

static BOOL CALLBACK cfw_iocp_nt_init(PINIT_ONCE once, PVOID param,
                                      PVOID *context)
{
    HMODULE ntdll;

    (void)once;
    (void)param;
    (void)context;

    ntdll = GetModuleHandleW(L"ntdll.dll");
    if (ntdll == NULL) {
        return FALSE;
    }
    cfw_iocp_set_fn(&cfw_nt_create_file, sizeof(cfw_nt_create_file),
                    GetProcAddress(ntdll, "NtCreateFile"));
    cfw_iocp_set_fn(&cfw_nt_device_io_control,
                    sizeof(cfw_nt_device_io_control),
                    GetProcAddress(ntdll, "NtDeviceIoControlFile"));
    cfw_iocp_set_fn(&cfw_nt_cancel_io_file_ex,
                    sizeof(cfw_nt_cancel_io_file_ex),
                    GetProcAddress(ntdll, "NtCancelIoFileEx"));
    return cfw_nt_create_file != NULL && cfw_nt_device_io_control != NULL &&
           cfw_nt_cancel_io_file_ex != NULL;
}

static cfw_status_t cfw_iocp_nt_ensure(void)
{
    if (!InitOnceExecuteOnce(&cfw_iocp_nt_once, cfw_iocp_nt_init, NULL,
                             NULL)) {
        return CFW_ERROR_UNAVAILABLE;
    }
    return CFW_OK;
}

#ifndef SIO_BASE_HANDLE
    #define SIO_BASE_HANDLE 0x48000022
#endif
#ifndef SIO_BSP_HANDLE_POLL
    #define SIO_BSP_HANDLE_POLL 0x4800001D
#endif
/* NtCreateFile CreateDisposition value (NT namespace constant; the
 * Win32 FILE_OPEN name is not declared by windows.h). */
#define CFW_NT_FILE_OPEN 0x00000001UL

static SOCKET cfw_iocp_ioctl_socket(SOCKET socket, DWORD code)
{
    SOCKET result = INVALID_SOCKET;
    DWORD bytes = 0;

    if (WSAIoctl(socket, code, NULL, 0, &result, sizeof(result), &bytes,
                 NULL, NULL) == 0) {
        return result;
    }
    return INVALID_SOCKET;
}

/* Unwraps layered-service-provider sockets to the underlying AFD
 * socket that IOCTL_AFD_POLL requires (same approach as wepoll). */
static SOCKET cfw_iocp_base_socket(SOCKET socket)
{
    SOCKET base;

    for (;;) {
        DWORD error;

        base = cfw_iocp_ioctl_socket(socket, SIO_BASE_HANDLE);
        if (base != INVALID_SOCKET) {
            return base;
        }
        error = (DWORD)WSAGetLastError();
        if (error == WSAENOTSOCK) {
            return INVALID_SOCKET;
        }
        /* Some LSPs intercept SIO_BASE_HANDLE; SIO_BSP_HANDLE_POLL
         * reaches the next provider down the chain. */
        base = cfw_iocp_ioctl_socket(socket, SIO_BSP_HANDLE_POLL);
        if (base != INVALID_SOCKET && base != socket) {
            socket = base;
        } else {
            return INVALID_SOCKET;
        }
    }
}

/* Pollset state machine for the outstanding AFD_POLL request. */
#define CFW_IOCP_IDLE 0
#define CFW_IOCP_PENDING 1

typedef struct cfw_iocp_entry {
    intptr_t handle;       /* registered handle as passed to add() */
    HANDLE afd_handle;     /* unwrapped AFD socket used by the poll */
    uint32_t want_in;
    uint32_t want_out;
    void *token;
    int dead;              /* locally closed; dropped at next arm */
} cfw_iocp_entry_t;

struct cfw_pollset {
    HANDLE iocp;
    HANDLE afd;
    cfw_io_status_block_t osb;
    cfw_afd_poll_info_t *poll_info;
    size_t poll_cap;          /* allocated AFD_POLL_HANDLE_INFO slots */
    int poll_state;           /* CFW_IOCP_IDLE / CFW_IOCP_PENDING */
    cfw_iocp_entry_t *entries;
    size_t count;
    size_t capacity;
};

static ULONG cfw_iocp_events_to_afd(uint32_t events)
{
    ULONG afd_events = 0;

    if (events & CFW_POLL_IN) {
        afd_events |= CFW_AFD_POLL_RECEIVE | CFW_AFD_POLL_ACCEPT |
                      CFW_AFD_POLL_RECEIVE_EXPEDITED;
    }
    if (events & CFW_POLL_OUT) {
        afd_events |= CFW_AFD_POLL_SEND;
    }
    /* Hangup and error conditions are always reported. */
    afd_events |= CFW_AFD_POLL_DISCONNECT | CFW_AFD_POLL_ABORT |
                  CFW_AFD_POLL_LOCAL_CLOSE | CFW_AFD_POLL_CONNECT_FAIL;
    return afd_events;
}

static uint32_t cfw_iocp_afd_to_events(ULONG afd_events, int want_in,
                                       int want_out, int *closed)
{
    uint32_t events = 0;

    if (afd_events & CFW_AFD_POLL_LOCAL_CLOSE) {
        *closed = 1;
        return 0;
    }
    if (afd_events & (CFW_AFD_POLL_RECEIVE | CFW_AFD_POLL_ACCEPT |
                      CFW_AFD_POLL_RECEIVE_EXPEDITED)) {
        events |= CFW_POLL_IN;
    }
    if (afd_events & CFW_AFD_POLL_SEND) {
        events |= CFW_POLL_OUT;
    }
    if (afd_events & CFW_AFD_POLL_DISCONNECT) {
        /* Peer closed: the socket is readable (recv returns 0) and
         * reports a hangup, matching WSAPoll POLLIN|POLLHUP. */
        events |= CFW_POLL_IN | CFW_POLL_HUP;
    }
    if (afd_events & CFW_AFD_POLL_ABORT) {
        events |= CFW_POLL_ERR | CFW_POLL_HUP;
    }
    if (afd_events & CFW_AFD_POLL_CONNECT_FAIL) {
        events |= CFW_POLL_ERR;
    }
    return events &
           ((want_in ? CFW_POLL_IN : 0) | (want_out ? CFW_POLL_OUT : 0) |
            CFW_POLL_ERR | CFW_POLL_HUP);
}

static long cfw_iocp_find(const cfw_pollset_t *pollset, intptr_t handle)
{
    size_t i;

    for (i = 0; i < pollset->count; i++) {
        if (pollset->entries[i].handle == handle) {
            return (long)i;
        }
    }
    return -1;
}

static long cfw_iocp_find_afd(const cfw_pollset_t *pollset,
                                 HANDLE afd_handle)
{
    size_t i;

    for (i = 0; i < pollset->count; i++) {
        if (pollset->entries[i].afd_handle == afd_handle) {
            return (long)i;
        }
    }
    return -1;
}

/* Drops entries flagged dead by LOCAL_CLOSE completions. Only called
 * from arm(), when no request is outstanding, so mutation is safe. */
static void cfw_iocp_compact_dead(cfw_pollset_t *pollset)
{
    size_t i = 0;

    while (i < pollset->count) {
        if (pollset->entries[i].dead) {
            pollset->entries[i] = pollset->entries[pollset->count - 1];
            pollset->count--;
        } else {
            i++;
        }
    }
}

/* Cancels the outstanding AFD_POLL request so a fresh snapshot can be
 * armed. Best-effort: a failure means the request already completed and
 * its packet is queued for the next wait(). */
static void cfw_iocp_cancel(cfw_pollset_t *pollset)
{
    cfw_io_status_block_t cancel_iosb;
    cfw_ntstatus_t status;

    if (pollset->poll_state != CFW_IOCP_PENDING ||
        pollset->osb.Status != CFW_NT_PENDING) {
        return;
    }
    memset(&cancel_iosb, 0, sizeof(cancel_iosb));
    status = cfw_nt_cancel_io_file_ex(pollset->afd, &pollset->osb,
                                      &cancel_iosb);
    (void)status;
}

static size_t cfw_iocp_poll_info_bytes(size_t handles)
{
    return sizeof(cfw_afd_poll_info_t) +
           (handles - 1) * sizeof(cfw_afd_poll_handle_info_t);
}

/* Builds a fresh AFD_POLL snapshot from the registration table and
 * submits it. Only valid when poll_state == CFW_IOCP_IDLE; leaves the
 * state IDLE when there is nothing to poll. */
static cfw_status_t cfw_iocp_arm(cfw_pollset_t *pollset)
{
    cfw_ntstatus_t status;
    size_t i;

    cfw_iocp_compact_dead(pollset);
    if (pollset->count == 0) {
        return CFW_OK;
    }
    if (pollset->count > pollset->poll_cap) {
        size_t new_cap = pollset->poll_cap == 0 ? 8 : pollset->poll_cap;
        cfw_afd_poll_info_t *grown;

        while (new_cap < pollset->count) {
            new_cap *= 2;
        }
        grown = realloc(pollset->poll_info,
                        cfw_iocp_poll_info_bytes(new_cap));
        if (grown == NULL) {
            return CFW_ERROR_NOMEM;
        }
        pollset->poll_info = grown;
        pollset->poll_cap = new_cap;
    }
    pollset->poll_info->Timeout.QuadPart = INT64_MAX;
    pollset->poll_info->NumberOfHandles = (ULONG)pollset->count;
    pollset->poll_info->Exclusive = 0;
    for (i = 0; i < pollset->count; i++) {
        pollset->poll_info->Handles[i].Handle = pollset->entries[i].afd_handle;
        pollset->poll_info->Handles[i].Events = cfw_iocp_events_to_afd(
            (pollset->entries[i].want_in ? CFW_POLL_IN : 0) |
            (pollset->entries[i].want_out ? CFW_POLL_OUT : 0));
        pollset->poll_info->Handles[i].Status = 0;
    }
    pollset->osb.Status = CFW_NT_PENDING;
    status = cfw_nt_device_io_control(
        pollset->afd, NULL, NULL, &pollset->osb, &pollset->osb,
        CFW_IOCTL_AFD_POLL, pollset->poll_info,
        (ULONG)cfw_iocp_poll_info_bytes(pollset->count), pollset->poll_info,
        (ULONG)cfw_iocp_poll_info_bytes(pollset->count));
    if (status == CFW_NT_PENDING || CFW_NT_SUCCESS(status)) {
        /* Both asynchronous and synchronous completions are delivered
         * through the IOCP because the AFD handle is associated. */
        pollset->poll_state = CFW_IOCP_PENDING;
        return CFW_OK;
    }
    return CFW_ERROR_IO;
}

/* Marks the outstanding request for re-arming after any registration
 * change. */
static void cfw_iocp_note_change(cfw_pollset_t *pollset)
{
    if (pollset->poll_state == CFW_IOCP_PENDING) {
        cfw_iocp_cancel(pollset);
    }
}

cfw_status_t cfw_pollset_create(cfw_pollset_t **pollset)
{
    cfw_pollset_t *set;
    cfw_status_t status;
    HANDLE iocp;
    HANDLE afd = NULL;

    if (pollset == NULL) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    status = cfw_wsa_ensure();
    if (status != CFW_OK) {
        return status;
    }
    status = cfw_iocp_nt_ensure();
    if (status != CFW_OK) {
        return status;
    }
    iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    if (iocp == NULL) {
        return CFW_ERROR_UNAVAILABLE;
    }
    /* \Device\Afd\Cfw: a named AFD endpoint used only as the poll ioctl
     * target; the name is arbitrary (wepoll uses \Device\Afd\Wepoll). */
    {
        static const wchar_t afd_name[] = L"\\Device\\Afd\\Cfw";
        cfw_unicode_string_t name;
        cfw_object_attributes_t attrs;
        cfw_io_status_block_t iosb;
        cfw_ntstatus_t nt_status;

        name.Length = (USHORT)(sizeof(afd_name) - sizeof(wchar_t));
        name.MaximumLength = (USHORT)sizeof(afd_name);
        name.Buffer = (PWCHAR)afd_name;
        memset(&attrs, 0, sizeof(attrs));
        attrs.Length = sizeof(attrs);
        attrs.ObjectName = &name;
        attrs.Attributes = 0;
        memset(&iosb, 0, sizeof(iosb));
        nt_status = cfw_nt_create_file(&afd, SYNCHRONIZE, &attrs, &iosb,
                                       NULL, 0,
                                       FILE_SHARE_READ | FILE_SHARE_WRITE,
                                       CFW_NT_FILE_OPEN, 0, NULL, 0);
        if (!CFW_NT_SUCCESS(nt_status) || afd == NULL) {
            CloseHandle(iocp);
            return CFW_ERROR_UNAVAILABLE;
        }
    }
    if (CreateIoCompletionPort(afd, iocp, 0, 0) == NULL) {
        CloseHandle(afd);
        CloseHandle(iocp);
        return CFW_ERROR_UNAVAILABLE;
    }
    (void)SetFileCompletionNotificationModes(afd,
                                             FILE_SKIP_SET_EVENT_ON_HANDLE);
    set = calloc(1, sizeof(*set));
    if (set == NULL) {
        CloseHandle(afd);
        CloseHandle(iocp);
        return CFW_ERROR_NOMEM;
    }
    set->iocp = iocp;
    set->afd = afd;
    set->poll_state = CFW_IOCP_IDLE;
    *pollset = set;
    return CFW_OK;
}

void cfw_pollset_destroy(cfw_pollset_t *pollset)
{
    int expect_packet;

    if (pollset == NULL) {
        return;
    }
    expect_packet = pollset->poll_state == CFW_IOCP_PENDING;
    cfw_iocp_cancel(pollset);
    if (expect_packet) {
        /* Wait for the single outstanding completion packet so the
         * kernel's final write into osb/poll_info lands before the
         * pollset is freed. On timeout, leak rather than risk a late
         * write into freed memory. */
        OVERLAPPED_ENTRY entry;
        DWORD got = 0;

        if (!GetQueuedCompletionStatusEx(pollset->iocp, &entry, 1, &got,
                                       1000, FALSE) ||
            got != 1 || entry.lpOverlapped != (OVERLAPPED *)&pollset->osb) {
            return;
        }
    }
    CloseHandle(pollset->afd);
    CloseHandle(pollset->iocp);
    free(pollset->entries);
    free(pollset->poll_info);
    free(pollset);
}

cfw_status_t cfw_pollset_add(cfw_pollset_t *pollset, intptr_t handle,
                             uint32_t events, void *token)
{
    cfw_iocp_entry_t *entry;
    SOCKET socket;
    SOCKET base;

    if (pollset == NULL || !cfw_pollset_handle_is_valid(handle) ||
        !cfw_pollset_level_is_valid(events)) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    if (cfw_iocp_find(pollset, handle) >= 0) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    if (pollset->count == pollset->capacity) {
        size_t new_capacity = pollset->capacity == 0 ? 8 : pollset->capacity * 2;
        cfw_iocp_entry_t *grown = realloc(pollset->entries,
                                          new_capacity * sizeof(*grown));
        if (grown == NULL) {
            return CFW_ERROR_NOMEM;
        }
        pollset->entries = grown;
        pollset->capacity = new_capacity;
    }
    socket = (SOCKET)(uintptr_t)handle;
    base = cfw_iocp_base_socket(socket);
    if (base == INVALID_SOCKET) {
        if (WSAGetLastError() == WSAENOTSOCK) {
            return CFW_ERROR_INVALID_ARGUMENT;
        }
        return CFW_ERROR_IO;
    }
    entry = &pollset->entries[pollset->count++];
    entry->handle = handle;
    entry->afd_handle = (HANDLE)(uintptr_t)base;
    entry->want_in = (events & CFW_POLL_IN) != 0;
    entry->want_out = (events & CFW_POLL_OUT) != 0;
    entry->token = token;
    entry->dead = 0;
    cfw_iocp_note_change(pollset);
    return CFW_OK;
}

cfw_status_t cfw_pollset_modify(cfw_pollset_t *pollset, intptr_t handle,
                                uint32_t events, void *token)
{
    long index;
    cfw_iocp_entry_t *entry;

    if (pollset == NULL || !cfw_pollset_handle_is_valid(handle) ||
        !cfw_pollset_level_is_valid(events)) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    index = cfw_iocp_find(pollset, handle);
    if (index < 0) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    entry = &pollset->entries[index];
    entry->want_in = (events & CFW_POLL_IN) != 0;
    entry->want_out = (events & CFW_POLL_OUT) != 0;
    entry->token = token;
    cfw_iocp_note_change(pollset);
    return CFW_OK;
}

cfw_status_t cfw_pollset_remove(cfw_pollset_t *pollset, intptr_t handle)
{
    long index;

    if (pollset == NULL || !cfw_pollset_handle_is_valid(handle)) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    index = cfw_iocp_find(pollset, handle);
    if (index < 0) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    pollset->entries[index] = pollset->entries[pollset->count - 1];
    pollset->count--;
    cfw_iocp_note_change(pollset);
    return CFW_OK;
}

/* Processes one batch of completion packets. Our AFD_POLL request is
 * the only I/O posted to this port, so lpOverlapped always points at
 * pollset->osb; the check is defensive. Returns CFW_ERROR_IO when the
 * request completed with a failure status. */
static cfw_status_t cfw_iocp_collect(cfw_pollset_t *pollset,
                                     const OVERLAPPED_ENTRY *completions,
                                     DWORD completion_count,
                                     cfw_poll_event_t *events,
                                     size_t max_events, size_t *produced)
{
    DWORD i;

    for (i = 0; i < completion_count; i++) {
        cfw_afd_poll_info_t *info;
        ULONG j;
        ULONG handle_count;

        if (completions[i].lpOverlapped != (OVERLAPPED *)&pollset->osb) {
            continue;
        }
        pollset->poll_state = CFW_IOCP_IDLE;
        if (pollset->osb.Status == CFW_NT_CANCELLED) {
            /* Re-armed by the caller's next loop iteration. */
            continue;
        }
        if (!CFW_NT_SUCCESS(pollset->osb.Status)) {
            return CFW_ERROR_IO;
        }
        info = pollset->poll_info;
        /* NumberOfHandles is kernel-written; clamp to the allocation
         * defensively. */
        handle_count = info->NumberOfHandles;
        if (handle_count > (ULONG)pollset->poll_cap) {
            handle_count = (ULONG)pollset->poll_cap;
        }
        for (j = 0; j < handle_count && *produced < max_events; j++) {
            cfw_afd_poll_handle_info_t *hi = &info->Handles[j];
            cfw_iocp_entry_t *entry;
            uint32_t decoded;
            int closed = 0;

            if (hi->Events == 0) {
                continue;
            }
            {
                long entry_index = cfw_iocp_find_afd(pollset, hi->Handle);

                if (entry_index < 0) {
                    continue;
                }
                entry = &pollset->entries[entry_index];
            }
            decoded = cfw_iocp_afd_to_events(hi->Events, (int)entry->want_in,
                                             (int)entry->want_out, &closed);
            if (closed) {
                entry->dead = 1;
                continue;
            }
            if (decoded == 0) {
                continue;
            }
            events[*produced].handle = entry->handle;
            events[*produced].events = decoded;
            events[*produced].token = entry->token;
            (*produced)++;
        }
    }
    return CFW_OK;
}

cfw_status_t cfw_pollset_wait(cfw_pollset_t *pollset,
                              const cfw_timepoint_t *deadline,
                              cfw_poll_event_t *events, size_t max_events,
                              size_t *count)
{
    OVERLAPPED_ENTRY completions[8];
    size_t produced = 0;
    int timeout_ms;
    cfw_status_t status;

    if (pollset == NULL || events == NULL || count == NULL ||
        max_events == 0 || max_events > INT32_MAX) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    status = cfw_pollset_timeout_ms(deadline, &timeout_ms);
    if (status != CFW_OK) {
        return status;
    }
    for (;;) {
        DWORD drained;

        /* Drain already-queued completions without blocking. This
         * keeps the one-outstanding-request invariant: a packet left
         * over from a failed arm is consumed before a new request is
         * submitted, so osb/poll_info are never shared by two
         * in-flight IRPs. */
        for (;;) {
            if (!GetQueuedCompletionStatusEx(pollset->iocp, completions, 8,
                                             &drained, 0, FALSE)) {
                break;
            }
            status = cfw_iocp_collect(pollset, completions, drained, events,
                                      max_events, &produced);
            if (status != CFW_OK) {
                return status;
            }
            if (produced >= max_events) {
                break;
            }
        }
        if (produced > 0) {
            *count = produced;
            return CFW_OK;
        }
        if (pollset->poll_state == CFW_IOCP_IDLE) {
            status = cfw_iocp_arm(pollset);
            if (status != CFW_OK) {
                return status;
            }
        }
        if (pollset->poll_state == CFW_IOCP_IDLE) {
            /* No live registrations: nothing can complete. */
            if (timeout_ms < 0) {
                Sleep(INFINITE);
            } else if (timeout_ms > 0) {
                Sleep((DWORD)timeout_ms);
            }
            *count = 0;
            return CFW_ERROR_TIMEOUT;
        }
        {
            DWORD gqcs_timeout = timeout_ms < 0 ? INFINITE : (DWORD)timeout_ms;
            DWORD completion_count = 0;
            BOOL ok;

            ok = GetQueuedCompletionStatusEx(
                pollset->iocp, completions, 8, &completion_count,
                gqcs_timeout, FALSE);
            if (!ok) {
                DWORD error = GetLastError();

                if (error == WAIT_TIMEOUT) {
                    *count = 0;
                    return CFW_ERROR_TIMEOUT;
                }
                return CFW_ERROR_IO;
            }
            status = cfw_iocp_collect(pollset, completions, completion_count,
                                      events, max_events, &produced);
            if (status != CFW_OK) {
                return status;
            }
        }
        if (produced > 0) {
            *count = produced;
            return CFW_OK;
        }
        /* Nothing usable came back (cancelled request or empty decode);
         * recompute the remaining budget and loop to re-arm/wait. */
        status = cfw_pollset_timeout_ms(deadline, &timeout_ms);
        if (status != CFW_OK) {
            return status;
        }
    }
}

/* ------------------------------------------------------------------ */
/* io_uring backend (Linux, opt-in ADR 0091)                           */
/* ------------------------------------------------------------------ */

#elif defined(CFW_POLLF_HAVE_IOURING)

#include <stdatomic.h>

/* Fixed slot table; user_data packs (gen << 32 | index + 1) and the
 * cancel request's own user_data flips the top bit, so completions
 * from cancelled or replaced polls are dropped by generation check
 * instead of dereferenced. See ADR 0091. */
/* Slot array is sized for the largest ring we attempt; the runtime
 * fd cap scales with the entries the kernel actually grants, since
 * ring memory is charged against RLIMIT_MEMLOCK and large rings can
 * fail with ENOMEM on constrained hosts. */
#define CFW_IORING_MAX_FDS 2048u
#define CFW_IORING_MAX_ENTRIES 4096u
static const unsigned cfw_iouring_entry_steps[] = {4096u, 2048u, 1024u,
                                                   512u};
#define CFW_IORING_UD_CANCEL UINT64_C(0x8000000000000000)
#define CFW_IORING_UD_INDEX_MASK UINT32_C(0xffffffff)
#define CFW_IORING_UD_GEN_MASK UINT32_C(0x7fffffff)

typedef _Atomic unsigned cfw_iouring_u32;

typedef struct cfw_iouring_slot {
    intptr_t handle;
    void *token;
    uint32_t gen;
    uint32_t mask; /* armed POLL* mask */
    int used;
} cfw_iouring_slot_t;

struct cfw_pollset {
    int ring_fd;
    void *sq_ring;
    size_t sq_ring_size;
    void *cq_ring;
    size_t cq_ring_size;
    void *sqes;
    size_t sqes_size;
    cfw_iouring_u32 *sq_head;
    cfw_iouring_u32 *sq_tail;
    unsigned *sq_ring_mask;
    unsigned *sq_entries_n;
    unsigned *sq_array;
    cfw_iouring_u32 *cq_head;
    cfw_iouring_u32 *cq_tail;
    unsigned *cq_ring_mask;
    struct io_uring_cqe *cqes;
    unsigned sq_tail_cached;
    unsigned sq_pending;
    uint32_t max_fds;
    cfw_iouring_slot_t slots[CFW_IORING_MAX_FDS];
    uint32_t free_stack[CFW_IORING_MAX_FDS];
    uint32_t free_count;
};

static uint64_t cfw_iouring_make_ud(const cfw_iouring_slot_t *slot,
                                    uint32_t index)
{
    return ((uint64_t)(slot->gen & CFW_IORING_UD_GEN_MASK) << 32) |
           (uint64_t)(index + 1u);
}

static int32_t cfw_iouring_find(const cfw_pollset_t *pollset,
                                intptr_t handle)
{
    uint32_t i;

    for (i = 0; i < pollset->max_fds; i++) {
        if (pollset->slots[i].used && pollset->slots[i].handle == handle) {
            return (int32_t)i;
        }
    }
    return -1;
}

static uint32_t cfw_cfw_to_pollmask(uint32_t events)
{
    uint32_t mask = 0;

    if ((events & CFW_POLL_IN) != 0) {
        mask |= POLLIN;
    }
    if ((events & CFW_POLL_OUT) != 0) {
        mask |= POLLOUT;
    }
    return mask;
}

static uint32_t cfw_pollmask_to_cfw(int res)
{
    uint32_t events = 0;

    if (res < 0) {
        return CFW_POLL_ERR | CFW_POLL_HUP;
    }
    if ((res & POLLIN) != 0) {
        events |= CFW_POLL_IN;
    }
    if ((res & POLLOUT) != 0) {
        events |= CFW_POLL_OUT;
    }
    if ((res & (POLLERR | POLLNVAL)) != 0) {
        events |= CFW_POLL_ERR;
    }
    if ((res & POLLHUP) != 0) {
        events |= CFW_POLL_HUP;
    }
    return events;
}

static cfw_status_t cfw_iouring_flush(cfw_pollset_t *pollset)
{
    unsigned pending = pollset->sq_pending;
    int ret;

    if (pending == 0) {
        return CFW_OK;
    }
    atomic_store_explicit(pollset->sq_tail, pollset->sq_tail_cached,
                          memory_order_release);
    for (;;) {
        ret = (int)syscall(__NR_io_uring_enter, pollset->ring_fd, pending, 0,
                           0, NULL, 0);
        if (ret >= 0) {
            break;
        }
        if (errno == EINTR) {
            continue;
        }
        return CFW_ERROR_IO;
    }
    pollset->sq_pending -= (unsigned)ret;
    return CFW_OK;
}

/* Ensures room for `needed` more SQEs, flushing the SQ if the ring is
 * (nearly) full. Returns CFW_OK when `needed` slots are guaranteed. */
static cfw_status_t cfw_iouring_sq_reserve(cfw_pollset_t *pollset,
                                           unsigned needed)
{
    unsigned head;

    for (;;) {
        head = atomic_load_explicit(pollset->sq_head,
                                    memory_order_acquire);
        if (pollset->sq_tail_cached - head + needed <=
            *pollset->sq_entries_n) {
            return CFW_OK;
        }
        if (cfw_iouring_flush(pollset) != CFW_OK) {
            return CFW_ERROR_IO;
        }
    }
}

static struct io_uring_sqe *cfw_iouring_sqe_get(cfw_pollset_t *pollset)
{
    unsigned idx;
    struct io_uring_sqe *sqe;

    if (cfw_iouring_sq_reserve(pollset, 1) != CFW_OK) {
        return NULL;
    }
    idx = pollset->sq_tail_cached & *pollset->sq_ring_mask;
    /* sq_array was identity-mapped at create: slot idx <-> sqes[idx]. */
    sqe = &((struct io_uring_sqe *)pollset->sqes)[idx];
    memset(sqe, 0, sizeof(*sqe));
    pollset->sq_tail_cached++;
    pollset->sq_pending++;
    return sqe;
}

static void cfw_iouring_prep_poll(struct io_uring_sqe *sqe, int fd,
                                  uint32_t mask, uint64_t ud)
{
    sqe->opcode = IORING_OP_POLL_ADD;
    sqe->fd = fd;
    sqe->poll32_events = mask;
    sqe->len = IORING_POLL_ADD_MULTI;
    sqe->user_data = ud;
}

static void cfw_iouring_prep_cancel(struct io_uring_sqe *sqe, uint64_t target)
{
    sqe->opcode = IORING_OP_ASYNC_CANCEL;
    sqe->fd = -1;
    sqe->addr = target;
    sqe->user_data = target | CFW_IORING_UD_CANCEL;
}

static cfw_status_t cfw_iouring_deadline_ts(
    const cfw_timepoint_t *deadline, struct __kernel_timespec *ts, int *expired)
{
    cfw_timepoint_t now;
    cfw_duration_t remaining;
    cfw_status_t status;

    *expired = 0;
    if (deadline == NULL) {
        return CFW_OK;
    }
    status = cfw_time_now(&now);
    if (status != CFW_OK) {
        return status;
    }
    status = cfw_timepoint_diff(deadline, &now, &remaining);
    if (status != CFW_OK) {
        return status;
    }
    if (remaining.nanoseconds <= 0) {
        *expired = 1;
        return CFW_OK;
    }
    ts->tv_sec = remaining.nanoseconds / INT64_C(1000000000);
    ts->tv_nsec = remaining.nanoseconds % INT64_C(1000000000);
    return CFW_OK;
}

cfw_status_t cfw_pollset_create(cfw_pollset_t **pollset)
{
    struct io_uring_params params;
    cfw_pollset_t *set;
    char *sq_ring;
    char *cq_ring;
    size_t sq_ring_size;
    size_t cq_ring_size;
    int fd;
    uint32_t i;

    if (pollset == NULL) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }

    fd = -1;
    for (i = 0; i < sizeof(cfw_iouring_entry_steps) /
                        sizeof(cfw_iouring_entry_steps[0]);
         i++) {
        memset(&params, 0, sizeof(params));
        fd = (int)syscall(__NR_io_uring_setup,
                          cfw_iouring_entry_steps[i], &params);
        if (fd >= 0) {
            break;
        }
        if (errno != ENOMEM) {
            return CFW_ERROR_UNAVAILABLE;
        }
    }
    if (fd < 0) {
        return CFW_ERROR_NOMEM;
    }

    sq_ring_size = (size_t)params.sq_off.array +
                   (size_t)params.sq_entries * sizeof(unsigned);
    cq_ring_size = (size_t)params.cq_off.cqes +
                   (size_t)params.cq_entries * sizeof(struct io_uring_cqe);
    if (cq_ring_size > sq_ring_size) {
        sq_ring_size = cq_ring_size;
    }

    set = (cfw_pollset_t *)calloc(1, sizeof(*set));
    if (set == NULL) {
        close(fd);
        return CFW_ERROR_NOMEM;
    }
    set->ring_fd = fd;
    /* Half the ring stays available for armed polls plus transient
     * cancel/poll SQEs; never exceed the fixed slot table. */
    set->max_fds = params.sq_entries / 2u;
    if (set->max_fds > CFW_IORING_MAX_FDS) {
        set->max_fds = CFW_IORING_MAX_FDS;
    }
    if (set->max_fds == 0) {
        set->max_fds = 1;
    }
    set->free_count = set->max_fds;
    for (i = 0; i < set->max_fds; i++) {
        set->free_stack[i] = set->max_fds - 1u - i;
        set->slots[i].gen = 0;
        set->slots[i].used = 0;
    }

    sq_ring = (char *)mmap(NULL, sq_ring_size, PROT_READ | PROT_WRITE,
                           MAP_SHARED | MAP_POPULATE, fd, IORING_OFF_SQ_RING);
    if (sq_ring == MAP_FAILED) {
        goto fail_set;
    }
    set->sq_ring = sq_ring;
    set->sq_ring_size = sq_ring_size;

    if ((params.features & IORING_FEAT_SINGLE_MMAP) != 0) {
        cq_ring = sq_ring;
        set->cq_ring = cq_ring;
    } else {
        cq_ring = (char *)mmap(NULL, cq_ring_size, PROT_READ | PROT_WRITE,
                               MAP_SHARED | MAP_POPULATE, fd,
                               IORING_OFF_CQ_RING);
        if (cq_ring == MAP_FAILED) {
            goto fail_set;
        }
        set->cq_ring = cq_ring;
        set->cq_ring_size = cq_ring_size;
    }

    set->sqes = mmap(NULL, (size_t)params.sq_entries * sizeof(struct io_uring_sqe),
                     PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, fd,
                     IORING_OFF_SQES);
    set->sqes_size = (size_t)params.sq_entries * sizeof(struct io_uring_sqe);
    if (set->sqes == MAP_FAILED) {
        goto fail_set;
    }

    set->sq_head = (cfw_iouring_u32 *)(sq_ring + params.sq_off.head);
    set->sq_tail = (cfw_iouring_u32 *)(sq_ring + params.sq_off.tail);
    set->sq_ring_mask = (unsigned *)(sq_ring + params.sq_off.ring_mask);
    set->sq_entries_n = (unsigned *)(sq_ring + params.sq_off.ring_entries);
    set->sq_array = (unsigned *)(sq_ring + params.sq_off.array);
    set->cq_head = (cfw_iouring_u32 *)(cq_ring + params.cq_off.head);
    set->cq_tail = (cfw_iouring_u32 *)(cq_ring + params.cq_off.tail);
    set->cq_ring_mask = (unsigned *)(cq_ring + params.cq_off.ring_mask);
    set->cqes = (struct io_uring_cqe *)(cq_ring + params.cq_off.cqes);

    /* Identity-map ring slots to SQE indices once; the kernel reads
     * sq_array[slot] to locate each submission. */
    {
        unsigned n = *set->sq_entries_n;
        if (n > params.sq_entries) {
            n = params.sq_entries;
        }
        for (i = 0; i < n; i++) {
            set->sq_array[i] = i;
        }
    }

    *pollset = set;
    return CFW_OK;

fail_set:
    if (set->sq_ring != NULL && set->sq_ring != MAP_FAILED) {
        munmap(set->sq_ring, set->sq_ring_size);
    }
    if (set->cq_ring != NULL && set->cq_ring != MAP_FAILED &&
        set->cq_ring != set->sq_ring) {
        munmap(set->cq_ring, set->cq_ring_size);
    }
    if (set->sqes != NULL && set->sqes != MAP_FAILED) {
        munmap(set->sqes, set->sqes_size);
    }
    close(fd);
    free(set);
    return CFW_ERROR_UNAVAILABLE;
}

void cfw_pollset_destroy(cfw_pollset_t *pollset)
{
    if (pollset == NULL) {
        return;
    }
    if (pollset->sq_ring != NULL && pollset->sq_ring != MAP_FAILED) {
        munmap(pollset->sq_ring, pollset->sq_ring_size);
    }
    if (pollset->cq_ring != NULL && pollset->cq_ring != MAP_FAILED &&
        pollset->cq_ring != pollset->sq_ring) {
        munmap(pollset->cq_ring, pollset->cq_ring_size);
    }
    if (pollset->sqes != NULL && pollset->sqes != MAP_FAILED) {
        munmap(pollset->sqes, pollset->sqes_size);
    }
    close(pollset->ring_fd);
    free(pollset);
}

cfw_status_t cfw_pollset_add(cfw_pollset_t *pollset, intptr_t handle,
                             uint32_t events, void *token)
{
    cfw_iouring_slot_t *slot;
    struct io_uring_sqe *sqe;
    uint32_t index;
    uint64_t ud;

    if (pollset == NULL || !cfw_pollset_handle_is_valid(handle) ||
        !cfw_pollset_level_is_valid(events) ||
        cfw_iouring_find(pollset, handle) >= 0) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    if (pollset->free_count == 0) {
        return CFW_ERROR_NOMEM;
    }

    index = pollset->free_stack[--pollset->free_count];
    slot = &pollset->slots[index];
    slot->used = 1;
    slot->handle = handle;
    slot->token = token;
    slot->mask = cfw_cfw_to_pollmask(events);

    sqe = cfw_iouring_sqe_get(pollset);
    if (sqe == NULL) {
        slot->used = 0;
        pollset->free_stack[pollset->free_count++] = index;
        return CFW_ERROR_IO;
    }
    ud = cfw_iouring_make_ud(slot, index);
    cfw_iouring_prep_poll(sqe, (int)handle, slot->mask, ud);
    return CFW_OK;
}

cfw_status_t cfw_pollset_modify(cfw_pollset_t *pollset, intptr_t handle,
                                uint32_t events, void *token)
{
    cfw_iouring_slot_t *slot;
    struct io_uring_sqe *sqe_cancel;
    struct io_uring_sqe *sqe_poll;
    int32_t index;
    uint64_t ud_old;
    uint64_t ud_new;

    if (pollset == NULL || !cfw_pollset_handle_is_valid(handle) ||
        !cfw_pollset_level_is_valid(events)) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    index = cfw_iouring_find(pollset, handle);
    if (index < 0) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    if (cfw_iouring_sq_reserve(pollset, 2) != CFW_OK) {
        return CFW_ERROR_IO;
    }

    slot = &pollset->slots[index];
    ud_old = cfw_iouring_make_ud(slot, (uint32_t)index);

    /* Bump the generation so completions from the old armed poll are
     * dropped as stale; the cancel targets the old user_data. */
    slot->gen = (slot->gen + 1u) & CFW_IORING_UD_GEN_MASK;
    slot->token = token;
    slot->mask = cfw_cfw_to_pollmask(events);
    ud_new = cfw_iouring_make_ud(slot, (uint32_t)index);

    sqe_cancel = cfw_iouring_sqe_get(pollset);
    sqe_poll = cfw_iouring_sqe_get(pollset);
    if (sqe_cancel == NULL || sqe_poll == NULL) {
        return CFW_ERROR_IO;
    }
    cfw_iouring_prep_cancel(sqe_cancel, ud_old);
    cfw_iouring_prep_poll(sqe_poll, (int)handle, slot->mask, ud_new);
    return CFW_OK;
}

cfw_status_t cfw_pollset_remove(cfw_pollset_t *pollset, intptr_t handle)
{
    cfw_iouring_slot_t *slot;
    struct io_uring_sqe *sqe;
    int32_t index;
    uint64_t ud_old;

    if (pollset == NULL || !cfw_pollset_handle_is_valid(handle)) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }
    index = cfw_iouring_find(pollset, handle);
    if (index < 0) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }

    sqe = cfw_iouring_sqe_get(pollset);
    if (sqe == NULL) {
        return CFW_ERROR_IO;
    }

    slot = &pollset->slots[index];
    ud_old = cfw_iouring_make_ud(slot, (uint32_t)index);
    slot->used = 0;
    slot->gen = (slot->gen + 1u) & CFW_IORING_UD_GEN_MASK;
    pollset->free_stack[pollset->free_count++] = (uint32_t)index;

    cfw_iouring_prep_cancel(sqe, ud_old);
    return CFW_OK;
}

cfw_status_t cfw_pollset_wait(cfw_pollset_t *pollset,
                              const cfw_timepoint_t *deadline,
                              cfw_poll_event_t *events, size_t max_events,
                              size_t *count)
{
    struct io_uring_getevents_arg ga;
    struct __kernel_timespec ts;
    size_t produced;
    int expired;
    int ret;
    cfw_status_t status;

    if (pollset == NULL || events == NULL || count == NULL ||
        max_events == 0 || max_events > INT32_MAX) {
        return CFW_ERROR_INVALID_ARGUMENT;
    }

    status = cfw_iouring_flush(pollset);
    if (status != CFW_OK) {
        return status;
    }

    for (;;) {
        status = cfw_iouring_deadline_ts(deadline, &ts, &expired);
        if (status != CFW_OK) {
            return status;
        }
        if (expired) {
            *count = 0;
            return CFW_ERROR_TIMEOUT;
        }

        /* The 5th enter() argument is a sigset_t pointer; timeouts go
         * through IORING_ENTER_EXT_ARG's getevents_arg.ts pointer. */
        memset(&ga, 0, sizeof(ga));
        ga.ts = deadline != NULL ? (uint64_t)(uintptr_t)&ts : 0;
        ret = (int)syscall(__NR_io_uring_enter, pollset->ring_fd, 0, 1,
                           IORING_ENTER_GETEVENTS | IORING_ENTER_EXT_ARG,
                           &ga, sizeof(ga));
        if (ret < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno != ETIME) {
                return CFW_ERROR_IO;
            }
            /* Kernel timeout fired; fall through to reap + recheck. */
        }

        /* Reap every posted completion; completions beyond max_events
         * are consumed and dropped — level-triggered semantics make
         * the kernel re-report still-ready descriptors. */
        produced = 0;
        {
            unsigned head = atomic_load_explicit(pollset->cq_head,
                                                 memory_order_relaxed);
            unsigned tail = atomic_load_explicit(pollset->cq_tail,
                                                 memory_order_acquire);
            unsigned mask = *pollset->cq_ring_mask;
            while (head != tail) {
                struct io_uring_cqe *cqe =
                    &pollset->cqes[head & mask];
                uint64_t ud = cqe->user_data;
                uint32_t idx;
                uint32_t gen;
                cfw_iouring_slot_t *slot;
                head++;
                if ((ud & CFW_IORING_UD_CANCEL) != 0) {
                    continue;
                }
                idx = (uint32_t)(ud & CFW_IORING_UD_INDEX_MASK);
                gen = (uint32_t)((ud >> 32) & CFW_IORING_UD_GEN_MASK);
                if (idx == 0 || idx > CFW_IORING_MAX_FDS) {
                    continue;
                }
                slot = &pollset->slots[idx - 1u];
                if (!slot->used || slot->gen != gen) {
                    continue;
                }
                if (produced < max_events) {
                    events[produced].handle = slot->handle;
                    events[produced].events =
                        cfw_pollmask_to_cfw(cqe->res);
                    events[produced].token = slot->token;
                    produced++;
                }
            }
            atomic_store_explicit(pollset->cq_head, head,
                                  memory_order_release);
        }

        if (produced > 0) {
            *count = produced;
            return CFW_OK;
        }
        /* Only stale/cancel completions arrived; keep waiting. */
    }
}

/* ------------------------------------------------------------------ */
/* No backend                                                          */
/* ------------------------------------------------------------------ */

#else /* CFW_POLLF_HAVE_NONE */

cfw_status_t cfw_pollset_create(cfw_pollset_t **pollset)
{
    (void)pollset;
    return CFW_ERROR_UNAVAILABLE;
}

void cfw_pollset_destroy(cfw_pollset_t *pollset)
{
    (void)pollset;
}

cfw_status_t cfw_pollset_add(cfw_pollset_t *pollset, intptr_t handle,
                             uint32_t events, void *token)
{
    (void)pollset;
    (void)handle;
    (void)events;
    (void)token;
    return CFW_ERROR_UNAVAILABLE;
}

cfw_status_t cfw_pollset_modify(cfw_pollset_t *pollset, intptr_t handle,
                                uint32_t events, void *token)
{
    (void)pollset;
    (void)handle;
    (void)events;
    (void)token;
    return CFW_ERROR_UNAVAILABLE;
}

cfw_status_t cfw_pollset_remove(cfw_pollset_t *pollset, intptr_t handle)
{
    (void)pollset;
    (void)handle;
    return CFW_ERROR_UNAVAILABLE;
}

cfw_status_t cfw_pollset_wait(cfw_pollset_t *pollset,
                              const cfw_timepoint_t *deadline,
                              cfw_poll_event_t *events, size_t max_events,
                              size_t *count)
{
    (void)pollset;
    (void)deadline;
    (void)events;
    (void)max_events;
    (void)count;
    return CFW_ERROR_UNAVAILABLE;
}

#endif
