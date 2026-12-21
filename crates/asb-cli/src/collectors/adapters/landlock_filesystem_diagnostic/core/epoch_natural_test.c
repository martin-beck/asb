/* Disposable guest only. No agent, provider, policy, or wall-clock barrier. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#ifndef NATURAL_LIFECYCLE_SELF_TEST
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#endif
#include <errno.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

struct natural_probe_state { uint64_t entry, exit; uint32_t tid, entered, completed, exhausted, active; };
#define FAILSAFE_MS 5000

static int64_t monotonic_ms(void)
{
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now)) return -1;
    return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

/* Time is only a fail-safe; readiness and child exit determine progress. */
static int wait_ready(int fd, uint32_t *tid, int timeout_ms)
{
    int64_t begin = monotonic_ms();
    if (begin < 0) return -1;
    int64_t end = begin + timeout_ms;
    for (;;) {
        int64_t now = monotonic_ms();
        if (now < 0 || now >= end) return -1;
        struct pollfd p = { .fd = fd, .events = POLLIN };
        int rc = poll(&p, 1, (int)(end - now));
        if (rc < 0 && errno == EINTR) continue;
        if (rc <= 0 || !(p.revents & POLLIN)) return -1;
        return read(fd, tid, sizeof(*tid)) == sizeof(*tid) ? 0 : -1;
    }
}

typedef pid_t (*wait_child_fn)(pid_t, int *, int);

static int wait_child_with(pid_t child, int *status, int timeout_ms, wait_child_fn wait_fn)
{
    int64_t begin = monotonic_ms();
    if (begin < 0) return -1;
    int64_t end = begin + timeout_ms;
    for (;;) {
        pid_t rc = wait_fn(child, status, WNOHANG);
        if (rc == child) return 0;
        if (rc < 0 && errno != EINTR) return -1;
        int64_t now = monotonic_ms();
        if (now < 0 || now >= end) return -1;
        struct timespec pause = { .tv_nsec = 10000000 };
        while (nanosleep(&pause, &pause) && errno == EINTR) {}
    }
}

static int wait_child(pid_t child, int *status, int timeout_ms)
{
    return wait_child_with(child, status, timeout_ms, waitpid);
}

static int reap_stopped_child(pid_t child, int timeout_ms, wait_child_fn wait_fn)
{
    int status;
    if (!wait_child_with(child, &status, timeout_ms, wait_fn)) return 0;
    fprintf(stderr, "fixture cleanup: child %ld termination/reaping unconfirmed\n", (long)child);
    return -1;
}

static int stop_child(pid_t child)
{
    if (child <= 0) return 0;
    int status;
    pid_t observed = waitpid(child, &status, WNOHANG);
    if (observed == child) return 0;
    if (observed < 0 && errno != EINTR) {
        fprintf(stderr, "fixture cleanup: cannot observe child %ld: %s\n", (long)child, strerror(errno));
        return -1;
    }
    if (kill(child, SIGKILL) && errno != ESRCH) {
        fprintf(stderr, "fixture cleanup: cannot stop child %ld: %s\n", (long)child, strerror(errno));
        return -1;
    }
    return reap_stopped_child(child, FAILSAFE_MS, waitpid);
}

/* Unprivileged regression for an early exit and a child that never signals. */
static int self_test(bool stall)
{
    int ready[2];
    if (pipe(ready)) return 1;
    pid_t child = fork();
    if (child < 0) { close(ready[0]); close(ready[1]); return 1; }
    if (!child) {
        close(ready[0]);
        if (stall) for (;;) pause();
        _exit(20);
    }
    close(ready[1]);
    uint32_t tid;
    int rc = wait_ready(ready[0], &tid, 100);
    close(ready[0]);
    if (stop_child(child)) return 1;
    errno = 0;
    return rc == -1 && waitpid(child, NULL, WNOHANG) == -1 && errno == ECHILD ? 0 : 1;
}

static int self_test_child_wait(void)
{
    pid_t child = fork();
    if (child < 0) return 1;
    if (!child) for (;;) pause();
    int status;
    int rc = wait_child(child, &status, 100);
    if (stop_child(child)) return 1;
    errno = 0;
    return rc == -1 && waitpid(child, NULL, WNOHANG) == -1 && errno == ECHILD ? 0 : 1;
}

static pid_t unreaped_wait(pid_t child, int *status, int options)
{
    (void)child; (void)status; (void)options;
    return 0;
}

static int self_test_unconfirmed_reap(void)
{
    int64_t begin = monotonic_ms();
    if (begin < 0) return 1;
    int result = reap_stopped_child(42, 100, unreaped_wait);
    int64_t end = monotonic_ms();
    return result == -1 && end >= begin && end - begin < 2000 ? 0 : 1;
}

#ifndef NATURAL_LIFECYCLE_SELF_TEST
static unsigned notices;
static int notice(void *ctx, void *data, size_t size)
{
    (void)ctx; (void)data;
    if (size != sizeof(uint32_t)) return -1;
    notices++;
    return 0;
}
#endif
int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "--self-test-child-failure")) return self_test(false);
    if (argc == 2 && !strcmp(argv[1], "--self-test-child-stall")) return self_test(true);
    if (argc == 2 && !strcmp(argv[1], "--self-test-child-wait")) return self_test_child_wait();
    if (argc == 2 && !strcmp(argv[1], "--self-test-unconfirmed-reap")) return self_test_unconfirmed_reap();
#ifdef NATURAL_LIFECYCLE_SELF_TEST
    return 2;
#else
    if (argc < 2 || argc > 3 || (argc == 3 && strcmp(argv[2], "--exhaust"))) return 2;
    if (signal(SIGPIPE, SIG_IGN) == SIG_ERR) return 2;
    int exhaust = argc == 3;
    struct bpf_object *obj = bpf_object__open_file(argv[1], NULL);
    if (libbpf_get_error(obj) || bpf_object__load(obj)) return 3;
    struct bpf_program *enter = bpf_object__find_program_by_name(obj, "enter_hook");
    struct bpf_program *nested = bpf_object__find_program_by_name(obj, "nested_gate");
    struct bpf_program *exit = bpf_object__find_program_by_name(obj, "exit_hook");
    struct bpf_map *gate = bpf_object__find_map_by_name(obj, "gate");
    struct bpf_map *epoch = bpf_object__find_map_by_name(obj, "epoch");
    struct bpf_map *release = bpf_object__find_map_by_name(obj, "release");
    struct bpf_map *notifications = bpf_object__find_map_by_name(obj, "notifications");
    if (!enter || !nested || !exit || !gate || !epoch || !release || !notifications) return 4;
    struct bpf_link *a = bpf_program__attach_trace(enter);
    struct bpf_link *b = bpf_program__attach_trace(nested);
    struct bpf_link *c = bpf_program__attach_trace(exit);
    if (libbpf_get_error(a) || libbpf_get_error(b) || libbpf_get_error(c)) return 5;
    struct ring_buffer *ring = ring_buffer__new(bpf_map__fd(notifications), notice, NULL, NULL);
    if (!ring) return 6;
    int start[2], ready[2];
    if (pipe(start) || pipe(ready)) return 7;
    pid_t child = fork();
    if (child < 0) return 8;
    if (!child) {
        close(start[1]); close(ready[0]);
        int fd = socket(AF_INET, SOCK_DGRAM, 0);
        uint32_t tid = (uint32_t)syscall(SYS_gettid);
        char go;
        if (fd < 0 || write(ready[1], &tid, sizeof(tid)) != sizeof(tid) || read(start[0], &go, 1) != 1) _exit(20);
        struct sockaddr_in addr = { .sin_family = AF_INET, .sin_port = htons(9), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
        int rc = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
        close(fd);
        _exit(rc ? 21 : 0);
    }
    close(start[0]); close(ready[1]);
    uint32_t zero = 0, tid = 0, released = 0;
    uint64_t generation = 1;
    struct natural_probe_state s = {};
    int result = 0;
    if (wait_ready(ready[0], &tid, FAILSAFE_MS)) { result = 9; goto cleanup; }
    s.tid = tid;
    if (bpf_map_update_elem(bpf_map__fd(gate), &zero, &s, BPF_ANY) ||
        bpf_map_update_elem(bpf_map__fd(epoch), &zero, &generation, BPF_ANY) ||
        write(start[1], "x", 1) != 1 || ring_buffer__poll(ring, FAILSAFE_MS) < 0 || notices != 1) { result = 10; goto cleanup; }
    if (!exhaust) {
        if (bpf_map_lookup_elem(bpf_map__fd(gate), &zero, &s) || !s.entered || !s.active || s.exhausted || s.entry != 1) { result = 11; goto cleanup; }
        generation = 2;
        released = 1;
        if (bpf_map_update_elem(bpf_map__fd(epoch), &zero, &generation, BPF_ANY) ||
            bpf_map_update_elem(bpf_map__fd(release), &zero, &released, BPF_ANY)) { result = 12; goto cleanup; }
    }
    int status;
    if (wait_child(child, &status, FAILSAFE_MS)) { result = 13; goto cleanup; }
    child = -1;
    if (!WIFEXITED(status) || WEXITSTATUS(status)) { result = 13; goto cleanup; }
    if (bpf_map_lookup_elem(bpf_map__fd(gate), &zero, &s) || !s.entered || !s.completed || s.active ||
        s.exhausted != (unsigned)exhaust || s.entry != 1 || s.exit != (exhaust ? 1U : 2U)) { result = 14; goto cleanup; }
    printf("real_nested_hook crossing entry=%llu exit=%llu entered=%u completed=%u exhausted=%u\n",
           (unsigned long long)s.entry, (unsigned long long)s.exit, s.entered, s.completed, s.exhausted);
cleanup:
    released = 1;
    (void)bpf_map_update_elem(bpf_map__fd(release), &zero, &released, BPF_ANY);
    close(start[1]); close(ready[0]);
    if (stop_child(child)) result = 15;
    ring_buffer__free(ring);
    bpf_link__destroy(a); bpf_link__destroy(b); bpf_link__destroy(c); bpf_object__close(obj);
    return result;
#endif
}
