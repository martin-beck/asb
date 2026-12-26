/* Private descriptor handoff. The sender must hold the original marker inode. */
#ifndef ASB_REPLAY_MARKER_FD_H
#define ASB_REPLAY_MARKER_FD_H

#include <errno.h>
#include <poll.h>
#include <stdbool.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#include <fcntl.h>

/* sudo preserves stdio but normally closes other inherited descriptors. */
static __attribute__((unused)) int replay_marker_stdin_channel(void)
{
    int channel = fcntl(STDIN_FILENO, F_DUPFD_CLOEXEC, 3);
    if (channel < 0) return -1;
    int null_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
    if (null_fd < 0 || (null_fd != STDIN_FILENO && dup2(null_fd, STDIN_FILENO) < 0)) {
        if (null_fd >= 0) close(null_fd);
        close(channel);
        return -1;
    }
    if (null_fd != STDIN_FILENO) close(null_fd);
    int type = 0;
    socklen_t len = sizeof(type);
    struct sockaddr_storage peer;
    socklen_t peer_len = sizeof(peer);
    struct stat status, stdio;
    if (getsockopt(channel, SOL_SOCKET, SO_TYPE, &type, &len) || type != SOCK_STREAM ||
        getpeername(channel, (struct sockaddr *)&peer, &peer_len) || peer.ss_family != AF_UNIX ||
        fstat(channel, &status)) {
        close(channel);
        return -1;
    }
    for (int fd = 0; fd <= 2; fd++)
        if (!fstat(fd, &stdio) && status.st_dev == stdio.st_dev && status.st_ino == stdio.st_ino) {
            close(channel);
            return -1;
        }
    int flags = fcntl(channel, F_GETFL);
    if (flags < 0 || fcntl(channel, F_SETFL, flags | O_NONBLOCK)) {
        close(channel);
        return -1;
    }
    return channel;
}

static __attribute__((unused)) int receive_replay_marker_fd(int socket_fd)
{
    char byte = 0;
    struct iovec iov = { .iov_base = &byte, .iov_len = 1 };
    union {
        struct cmsghdr alignment;
        unsigned char bytes[CMSG_SPACE(16 * sizeof(int))];
    } control = {};
    struct msghdr message = {
        .msg_iov = &iov, .msg_iovlen = 1,
        .msg_control = control.bytes, .msg_controllen = sizeof(control.bytes),
    };
    struct pollfd poller = { .fd = socket_fd, .events = POLLIN };
    int ready;
    do { ready = poll(&poller, 1, 15000); } while (ready < 0 && errno == EINTR);
    if (ready != 1 || !(poller.revents & POLLIN)) return -1;
    ssize_t count;
    do { count = recvmsg(socket_fd, &message, MSG_CMSG_CLOEXEC); } while (count < 0 && errno == EINTR);
    if (count < 0) return -1;
    int selected = -1, descriptors = 0;
    bool valid = count == 1 && byte == 'M' && !(message.msg_flags & (MSG_CTRUNC | MSG_TRUNC));
    for (struct cmsghdr *header = CMSG_FIRSTHDR(&message); header; header = CMSG_NXTHDR(&message, header)) {
        if (header->cmsg_level != SOL_SOCKET || header->cmsg_type != SCM_RIGHTS || header->cmsg_len < CMSG_LEN(0)) {
            valid = false;
            continue;
        }
        size_t bytes = header->cmsg_len - CMSG_LEN(0);
        if (bytes % sizeof(int)) valid = false;
        for (size_t index = 0; index < bytes / sizeof(int); index++) {
            int fd;
            memcpy(&fd, CMSG_DATA(header) + index * sizeof(fd), sizeof(fd));
            if (descriptors++ == 0) selected = fd;
            else close(fd);
        }
    }
    struct stat status;
    int flags = selected < 0 ? -1 : fcntl(selected, F_GETFL);
    if (!valid || descriptors != 1 || selected < 0 || flags < 0 || (flags & O_ACCMODE) != O_RDONLY ||
#ifdef O_PATH
        (flags & O_PATH) ||
#endif
        fstat(selected, &status) ||
        !S_ISREG(status.st_mode) || status.st_size <= 0 || status.st_size > 16 * 1024 * 1024) {
        if (selected >= 0) close(selected);
        return -1;
    }
    return selected;
}

/* Marker mode has no boundary requests. Peer data or disappearance makes
 * capture unavailable, not successfully complete. */
static __attribute__((unused)) int replay_marker_channel_health(int socket_fd)
{
    struct pollfd poller = { .fd = socket_fd, .events = POLLIN };
    int result = poll(&poller, 1, 0);
    if (result < 0 && errno == EINTR) return 0;
    return result == 0 ? 0 : -1;
}
#endif
