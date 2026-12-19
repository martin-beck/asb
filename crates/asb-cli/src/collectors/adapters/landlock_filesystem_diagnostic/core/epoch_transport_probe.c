/* Test-only same-ring ASBC peer. No production collector uses this file. */
#define _GNU_SOURCE
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <linux/bpf.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/socket.h>
#include <unistd.h>

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif
#define FRAME_SIZE 40
#define CLOSED (1ULL << 63)
struct marker { uint64_t kind, value; };
struct control { uint32_t command, unused; uint64_t value; };
struct failures { uint64_t reservation, contention, overflow, marker; };
struct reader { uint64_t expected, expected_epoch; unsigned seen, invalid, events; };

static uint64_t be64(const unsigned char *p) {
    uint64_t value = 0;
    for (unsigned i = 0; i < 8; i++) value = (value << 8) | p[i];
    return value;
}
static int receive(void *context, void *data, size_t size) {
    struct reader *reader = context;
    if (size != sizeof(struct marker)) { reader->invalid++; return 0; }
    struct marker record;
    memcpy(&record, data, sizeof(record));
    if (record.kind == 2 && record.value == reader->expected && !reader->seen) reader->seen++;
    else if (record.kind == 1 && record.value == reader->expected_epoch && !reader->seen) reader->events++;
    else reader->invalid++;
    return 0;
}
static int control(int fd, uint32_t command, uint64_t value) {
    struct control ctx = { .command = command, .value = value };
    LIBBPF_OPTS(bpf_test_run_opts, opts, .ctx_in = &ctx, .ctx_size_in = sizeof(ctx));
    int result = bpf_prog_test_run_opts(fd, &opts);
    return result ? result : (int)opts.retval;
}
static int read_exact(int fd, unsigned char *bytes, size_t size) {
    size_t read_bytes = 0;
    while (read_bytes < size) {
        ssize_t result = read(fd, bytes + read_bytes, size - read_bytes);
        if (result > 0) read_bytes += (size_t)result;
        else if (result < 0 && errno == EINTR) continue;
        else if (!result) return read_bytes ? -1 : 0;
        else return -1;
    }
    return 1;
}
static int write_exact(int fd, const unsigned char *bytes, size_t size) {
    size_t written = 0;
    while (written < size) {
        ssize_t result = send(fd, bytes + written, size - written, MSG_NOSIGNAL);
        if (result > 0) written += (size_t)result;
        else if (result < 0 && errno == EINTR) continue;
        else return -1;
    }
    return 0;
}
static int alive(int fd) {
    struct pollfd peer = { .fd = fd, .events = 0 };
    return poll(&peer, 1, 0) >= 0 && !(peer.revents & (POLLHUP | POLLERR | POLLNVAL));
}
static int no_pending_input(int fd) {
    struct pollfd peer = { .fd = fd, .events = POLLIN };
    return poll(&peer, 1, 0) == 0;
}
static int checkpoint(int fd, const char *name) {
    const char *stage = getenv("ASB_EPOCH_TEST_PAUSE_STAGE");
    const char *text = getenv("ASB_EPOCH_TEST_PAUSE_FD");
    if (!stage || strcmp(stage, name)) return 0;
    if (!text || !*text) return -1;
    char *end = NULL;
    long parsed = strtol(text, &end, 10);
    if (*end || parsed < 0 || parsed > 1048576) return -1;
    int pause_fd = (int)parsed;
    if (write_exact(pause_fd, (const unsigned char *)"PAUSED", 6)) return -1;
    struct pollfd waiters[] = { { .fd = pause_fd, .events = POLLIN }, { .fd = fd, .events = 0 } };
    for (;;) {
        int ready = poll(waiters, 2, -1);
        if (ready < 0 && errno == EINTR) continue;
        if (ready < 0 || waiters[1].revents & (POLLHUP | POLLERR | POLLNVAL)
            || waiters[0].revents & (POLLHUP | POLLERR | POLLNVAL)) return -1;
        if (waiters[0].revents & POLLIN) {
            unsigned char release;
            return read_exact(pause_fd, &release, 1) == 1 && release == 1 ? 0 : -1;
        }
    }
}

/* Blocking reads are externally cancellable by closing the control socket.
 * One request at a time: acknowledgement follows actual ring callback. */
int main(int argc, char **argv) {
    if (argc != 2) return 2;
    int data_fd = 0;
    const char *fd_text = getenv("ASB_EPOCH_TEST_FD");
    if (fd_text) {
        char *end = NULL;
        long parsed = strtol(fd_text, &end, 10);
        if (!*fd_text || *end || parsed < 0 || parsed > 1048576) return 2;
        data_fd = (int)parsed;
    }
    struct bpf_object *obj = bpf_object__open_file(argv[1], NULL);
    if (libbpf_get_error(obj) || bpf_object__load(obj)) return 3;
    struct bpf_program *probe = bpf_object__find_program_by_name(obj, "callback");
    struct bpf_program *controller = bpf_object__find_program_by_name(obj, "control_epoch");
    struct bpf_map *state_map = bpf_object__find_map_by_name(obj, "state");
    struct bpf_map *failure_map = bpf_object__find_map_by_name(obj, "failures");
    struct bpf_map *event_map = bpf_object__find_map_by_name(obj, "events");
    if (!probe || !controller || !state_map || !failure_map || !event_map) return 4;
    struct bpf_link *link = bpf_program__attach_trace(probe);
    if (libbpf_get_error(link)) return 5;
    struct reader reader = {0};
    struct ring_buffer *ring = ring_buffer__new(bpf_map__fd(event_map), receive, &reader, NULL);
    if (!ring) return 6;
    uint32_t key = 0;
    uint64_t state = CLOSED, next = 1, turn = 1;
    unsigned char nonce[16] = {0};
    int ctl = bpf_program__fd(controller), result = 0;
    if (bpf_map_update_elem(bpf_map__fd(state_map), &key, &state, BPF_ANY)) result = 7;
    if (!result && (checkpoint(data_fd, "before-ready")
        || write_exact(data_fd, (const unsigned char *)"READY", 5))) result = 7;
    while (!result) {
        unsigned char frame[FRAME_SIZE];
        int read_result = read_exact(data_fd, frame, sizeof(frame));
        if (read_result != 1) { if (read_result < 0 || !(next & 1)) result = 17; break; }
        uint64_t sequence = be64(frame + 24), incoming_turn = be64(frame + 32);
        unsigned kind = frame[6];
        int nonzero = 0;
        for (size_t i = 8; i < 24; i++) nonzero |= frame[i];
        if (memcmp(frame, "ASBC", 4) || frame[4] != 1 || frame[5] != 1 || frame[7]
            || !nonzero || sequence != next || incoming_turn != turn
            || kind != ((next & 1) ? 1U : 2U) || next > 8192) { result = 8; break; }
        if (next == 1) memcpy(nonce, frame + 8, 16);
        else if (memcmp(nonce, frame + 8, 16)) { result = 9; break; }
        /* Record an actual admitted callback before closing an open epoch. */
        if (kind == 2 && syscall(SYS_getpgid, 0) < 0) { result = 10; break; }
        if (control(ctl, 1, 0) || bpf_map_lookup_elem(bpf_map__fd(state_map), &key, &state)
            || !(state & CLOSED) || (state & 0xffffffffULL)) { result = 10; break; }
        reader.expected = sequence; reader.expected_epoch = turn;
        reader.seen = 0; reader.events = 0;
        if (control(ctl, 3, sequence)) { result = 11; break; }
        if (checkpoint(data_fd, "after-request")) { result = 13; break; }
        if (!no_pending_input(data_fd)) { result = 18; break; }
        if (checkpoint(data_fd, "before-consume")) { result = 13; break; }
        while (!reader.seen && !reader.invalid) {
            int polled = ring_buffer__poll(ring, 100);
            if (polled < 0 && polled != -EINTR) { result = 12; break; }
            struct pollfd peer = { .fd = data_fd, .events = 0 };
            if (poll(&peer, 1, 0) < 0 || (peer.revents & (POLLHUP | POLLERR | POLLNVAL))) {
                result = 13; break;
            }
        }
        struct failures lost;
        if (result || reader.invalid || (kind == 2 && !reader.events)
            || bpf_map_lookup_elem(bpf_map__fd(failure_map), &key, &lost)
            || lost.reservation || lost.contention || lost.overflow || lost.marker) { result = 14; break; }
        if (checkpoint(data_fd, "after-consume") || !alive(data_fd)) { result = 13; break; }
        if (kind == 1 && control(ctl, 2, turn)) { result = 15; break; }
        frame[5] = 2;
        if (write_exact(data_fd, frame, sizeof(frame))) { result = 16; break; }
        next++;
        if (kind == 2) turn++;
    }
    ring_buffer__free(ring);
    bpf_link__destroy(link);
    bpf_object__close(obj);
    return result;
}
