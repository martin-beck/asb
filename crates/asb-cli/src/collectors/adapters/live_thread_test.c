#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifdef ASB_LIVE_THREAD_KERNEL_TEST
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <linux/bpf.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <dirent.h>

#include "live_attach.h"

struct lifetime { uint32_t tgid, pad; uint64_t ticks; };
struct counts { uint64_t drops, correlation, unmatched, lifecycle, truncations, other; };
static atomic_int ready, phase, first_done, second_done;
static atomic_uint tid, child_pid;
static atomic_uint watch_tid;
static atomic_int watch_ready, watch_go;
static int child_pipe[2];
static uint64_t process_ticks(uint32_t pid);
struct observations { FILE *raw; uint32_t parent, thread, child; uint64_t parent_ticks, thread_ticks, child_ticks, hz; uint16_t hook; unsigned thread_events, child_events, forks; };
static uint64_t ns_ticks(uint64_t ns, uint64_t hz)
{
    return ns / 1000000000ULL * hz + ns % 1000000000ULL * hz / 1000000000ULL;
}
static int save_event(void *context, void *data, size_t size)
{
    struct observations *observations = context;
    uint32_t length = (uint32_t)size;
    if (size == 96) {
        uint16_t hook;
        uint32_t pid, tid;
        uint64_t task_start, process_start, start_ticks;
        memcpy(&hook, data, sizeof(hook));
        memcpy(&pid, (char *)data + 4, sizeof(pid));
        memcpy(&tid, (char *)data + 8, sizeof(tid));
        memcpy(&start_ticks, (char *)data + 16, sizeof(start_ticks));
        memcpy(&task_start, (char *)data + 80, sizeof(task_start));
        memcpy(&process_start, (char *)data + 88, sizeof(process_start));
        if (hook == observations->hook && task_start && process_start) {
            if (pid == observations->parent && tid == observations->thread &&
                start_ticks == observations->thread_ticks && ns_ticks(task_start, observations->hz) == observations->thread_ticks &&
                ns_ticks(process_start, observations->hz) == observations->parent_ticks) observations->thread_events++;
            if (pid == observations->child && tid == observations->child &&
                start_ticks == observations->child_ticks && ns_ticks(task_start, observations->hz) == observations->child_ticks &&
                ns_ticks(process_start, observations->hz) == observations->child_ticks) observations->child_events++;
        }
    } else if (size == 56) {
        uint32_t parent_tgid, parent_tid, child_tgid, child_tid;
        uint64_t parent_ticks, child_ticks, parent_ns, child_ns;
        memcpy(&parent_tgid, data, 4); memcpy(&parent_tid, (char *)data + 4, 4);
        memcpy(&child_tgid, (char *)data + 8, 4); memcpy(&child_tid, (char *)data + 12, 4);
        memcpy(&parent_ticks, (char *)data + 16, 8); memcpy(&child_ticks, (char *)data + 24, 8);
        memcpy(&parent_ns, (char *)data + 40, 8); memcpy(&child_ns, (char *)data + 48, 8);
        if (parent_tgid == observations->parent && parent_tid == observations->thread &&
            child_tgid == observations->child && child_tid == observations->child &&
            parent_ticks == observations->thread_ticks && child_ticks == observations->child_ticks &&
            ns_ticks(parent_ns, observations->hz) == parent_ticks && ns_ticks(child_ns, observations->hz) == child_ticks) observations->forks++;
    }
    return fwrite(&length, sizeof(length), 1, observations->raw) == 1 &&
        fwrite(data, size, 1, observations->raw) == 1 ? 0 : -1;
}
static int await(atomic_int *flag)
{
    for (unsigned i = 0; i < 10000; i++) {
        if (atomic_load(flag)) return 0;
        usleep(1000);
    }
    return -1;
}
static void *worker(void *unused)
{
    (void)unused;
    atomic_store(&tid, (unsigned)syscall(SYS_gettid));
    atomic_store(&ready, 1);
    while (atomic_load(&phase) != 1) usleep(1000);
    int fd = open("/etc/hostname", O_RDONLY);
    if (fd >= 0) close(fd);
    atomic_store(&first_done, 1);
    while (atomic_load(&phase) != 2) usleep(1000);
    pid_t child = fork();
    if (child == 0) {
        char byte;
        close(child_pipe[1]);
        struct pollfd release = { .fd = child_pipe[0], .events = POLLIN };
        if (poll(&release, 1, 15000) != 1) _exit(1);
        if (read(child_pipe[0], &byte, 1) != 1) _exit(1);
        _exit(0);
    }
    if (child > 0) {
        atomic_store(&child_pid, (unsigned)child);
    }
    atomic_store(&second_done, 1);
    return NULL;
}
static void *watch_worker(void *unused)
{
    (void)unused;
    atomic_store(&watch_tid, (unsigned)syscall(SYS_gettid));
    atomic_store(&watch_ready, 1);
    while (!atomic_load(&watch_go)) usleep(1000);
    return NULL;
}
static int watch_exit_test(struct bpf_object *obj, uint32_t pid, uint64_t ticks)
{
    struct bpf_map *admitted = bpf_object__find_map_by_name(obj, "admitted_tasks");
    struct bpf_map *watch = bpf_object__find_map_by_name(obj, "snapshot_watch");
    (void)seed_live_tasks;
    struct live_process process = { .pid = pid, .ticks = ticks };
    for (int scenario = 0; scenario < 2; scenario++) {
        atomic_store(&watch_ready, 0); atomic_store(&watch_go, 0); atomic_store(&watch_tid, 0);
        pthread_t thread;
        if (pthread_create(&thread, NULL, watch_worker, NULL) || await(&watch_ready)) { fprintf(stderr, "watch: create %d\n", scenario); return -1; }
        uint32_t tid = atomic_load(&watch_tid);
        uint64_t thread_ticks = process_ticks(tid), state = 0;
        struct lifetime identity = { .tgid = pid, .ticks = thread_ticks }, observed = {};
        if (!thread_ticks || bpf_map_update_elem(bpf_map__fd(watch), &tid, &state, BPF_NOEXIST)) { fprintf(stderr, "watch: insert %d: %s\n", scenario, strerror(errno)); return -1; }
        if (scenario && bpf_map_update_elem(bpf_map__fd(admitted), &tid, &identity, BPF_NOEXIST) &&
            (errno != EEXIST || bpf_map_lookup_elem(bpf_map__fd(admitted), &tid, &observed) ||
             observed.tgid != identity.tgid || observed.ticks != identity.ticks)) {
            fprintf(stderr, "watch: admit %d: %s\n", scenario, strerror(errno)); return -1;
        }
        atomic_store(&watch_go, 1);
        if (pthread_join(thread, NULL)) return -1;
        if (bpf_map_lookup_elem(bpf_map__fd(watch), &tid, &state) || state != 1) { fprintf(stderr, "watch: state %d=%llu\n", scenario, (unsigned long long)state); return -1; }
        if (!scenario && live_seed_candidate(admitted, watch, &process, tid, thread_ticks) != -1) return -1;
        if (scenario && (!bpf_map_lookup_elem(bpf_map__fd(admitted), &tid, &observed) || errno != ENOENT)) { fprintf(stderr, "watch: cleanup %d: %s\n", scenario, strerror(errno)); return -1; }
        if (!scenario && bpf_map_delete_elem(bpf_map__fd(admitted), &tid)) return -1;
        if (bpf_map_delete_elem(bpf_map__fd(watch), &tid)) return -1;
    }
    atomic_store(&watch_ready, 0); atomic_store(&watch_go, 0); atomic_store(&watch_tid, 0);
    pthread_t thread;
    if (pthread_create(&thread, NULL, watch_worker, NULL) || await(&watch_ready)) return -1;
    uint32_t tid = atomic_load(&watch_tid);
    uint64_t thread_ticks = process_ticks(tid), state = 0;
    if (!thread_ticks || bpf_map_update_elem(bpf_map__fd(watch), &tid, &state, BPF_NOEXIST)) return -1;
    if (live_seed_candidate(admitted, watch, &process, tid, thread_ticks) != 1) return -1;
    if (bpf_map_delete_elem(bpf_map__fd(admitted), &tid)) return -1;
    state = 1;
    if (bpf_map_update_elem(bpf_map__fd(watch), &tid, &state, BPF_EXIST)) return -1;
    if (live_seed_candidate(admitted, watch, &process, tid, thread_ticks) != -1) return -1;
    if (bpf_map_delete_elem(bpf_map__fd(admitted), &tid) || bpf_map_delete_elem(bpf_map__fd(watch), &tid)) return -1;
    int seeded = live_seed_thread(admitted, watch, &process, tid);
    if (seeded != 1) { fprintf(stderr, "watch: seed=%d: %s\n", seeded, strerror(errno)); return -1; }
    atomic_store(&watch_go, 1);
    if (pthread_join(thread, NULL)) return -1;
    struct lifetime observed;
    if (!bpf_map_lookup_elem(bpf_map__fd(admitted), &tid, &observed) || errno != ENOENT) return -1;
    return 0;
}
static int mapfd(struct bpf_object *obj, const char *name)
{
    struct bpf_map *map = bpf_object__find_map_by_name(obj, name);
    return map ? bpf_map__fd(map) : -1;
}
static int attach(struct bpf_object *obj, const char *name, struct bpf_link **link)
{
    struct bpf_program *program = bpf_object__find_program_by_name(obj, name);
    if (!program) return -1;
    *link = bpf_program__attach(program);
    return libbpf_get_error(*link) ? -1 : 0;
}
static bool elapsed(const struct timespec *start, const struct timespec *now, time_t seconds)
{
    time_t delta = now->tv_sec - start->tv_sec;
    return delta > seconds || (delta == seconds && now->tv_nsec >= start->tv_nsec);
}
static int wait_cleanup_child(pid_t child, int *status)
{
    struct timespec start, now, delay = { .tv_nsec = 10000000 };
    bool clock_ok = !clock_gettime(CLOCK_MONOTONIC, &start);
    while (clock_ok) {
        pid_t waited = waitpid(child, status, WNOHANG);
        if (waited == child) return 0;
        if (waited < 0 && errno != EINTR) break;
        if (clock_gettime(CLOCK_MONOTONIC, &now) || elapsed(&start, &now, 15)) break;
        nanosleep(&delay, NULL);
    }
    clock_ok = !clock_gettime(CLOCK_MONOTONIC, &start);
    for (unsigned attempt = 0; clock_ok || attempt < 1000; attempt++) {
        pid_t waited = waitpid(child, status, WNOHANG);
        if (waited == child || (waited < 0 && errno != EINTR)) break;
        /* An unreaped child cannot have its PID reused, including on EINTR. */
        if (kill(child, SIGKILL) && errno != ESRCH) break;
        if (clock_ok && (clock_gettime(CLOCK_MONOTONIC, &now) || elapsed(&start, &now, 5))) break;
        nanosleep(&delay, NULL);
    }
    fprintf(stderr, "exit cleanup: child %ld timed out or could not be reaped\n", (long)child);
    return -1;
}
static int child_exit_cleanup_test(int admitted, uint32_t parent, bool quiet)
{
    int channel[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, channel)) return -1;
    pid_t owner = getpid();
    pid_t child = fork();
    if (child < 0) { close(channel[0]); close(channel[1]); return -1; }
    if (!child) {
        if (prctl(PR_SET_PDEATHSIG, SIGKILL) || getppid() != owner) _exit(1);
        close(channel[1]);
        char byte;
        struct pollfd release = { .fd = channel[0], .events = POLLIN };
        if (poll(&release, 1, 15000) != 1) _exit(1);
        if (read(channel[0], &byte, 1) != 1) _exit(1);
        if (quiet) usleep(100000);
        _exit(0);
    }
    close(channel[0]);
    struct lifetime observed = {};
    uint32_t child_tid = (uint32_t)child;
    uint64_t ticks = process_ticks(child_tid);
    int result = 0;
    if (!ticks || bpf_map_lookup_elem(admitted, &child_tid, &observed) ||
        observed.tgid != child_tid || observed.ticks != ticks ||
        send(channel[1], "x", 1, MSG_NOSIGNAL) != 1) result = -1;
    close(channel[1]);
    int status;
    int waited = wait_cleanup_child(child, &status);
    if (waited || !WIFEXITED(status) || WEXITSTATUS(status)) result = -1;
    if (!waited && (!bpf_map_lookup_elem(admitted, &child_tid, &observed) || errno != ENOENT)) {
        fprintf(stderr, "exit cleanup: parent=%u child=%u quiet=%u admission remained\n", parent, child_tid, quiet);
        result = -1;
    }
    return result;
}
static uint64_t process_ticks(uint32_t pid)
{
    char path[64], line[4096], *save = NULL;
    snprintf(path, sizeof(path), "/proc/%u/stat", pid);
    FILE *stat = fopen(path, "re");
    if (!stat || !fgets(line, sizeof(line), stat)) { if (stat) fclose(stat); return 0; }
    fclose(stat);
    char *cursor = strrchr(line, ')');
    if (!cursor) return 0;
    for (unsigned field = 3; field <= 22; field++) {
        char *token = strtok_r(field == 3 ? cursor + 1 : NULL, " \t\n", &save);
        if (!token) return 0;
        if (field == 22) return strtoull(token, NULL, 10);
    }
    return 0;
}
int main(int argc, char **argv)
{
    if (argc != 3) return 2;
    umask(0077);
    FILE *raw = fopen("live-thread-events.bin", "wx");
    if (!raw) return 2;
    int app = !strcmp(argv[2], "apparmor");
    if (!app && strcmp(argv[2], "landlock")) return 2;
    if (pipe(child_pipe)) return 2;
    pthread_t thread;
    if (pthread_create(&thread, NULL, worker, NULL)) return 3;
    if (await(&ready)) return 3;
    struct bpf_object *obj = bpf_object__open_file(argv[1], NULL);
    if (libbpf_get_error(obj)) return 4;
    if (!app) {
        struct bpf_program *program;
        bpf_object__for_each_program(program, obj) {
            const char *name = bpf_program__name(program);
            if (strcmp(name, "landlock_admit_fork") &&
                strcmp(name, "landlock_hook_file_open_enter") &&
                strcmp(name, "landlock_hook_file_open_exit") && strcmp(name, "landlock_release_exit") &&
                bpf_program__set_autoload(program, false)) return 4;
        }
    }
    if (bpf_object__load(obj)) return 4;
    uint32_t zero = 0, pid = (uint32_t)getpid(), thread_id = atomic_load(&tid);
    uint64_t hz = (uint64_t)sysconf(_SC_CLK_TCK), live = 1;
    uint64_t ticks = process_ticks(pid), thread_ticks = process_ticks(thread_id);
    struct lifetime identity = { .tgid = pid, .ticks = ticks }, observed = {};
    int admitted = mapfd(obj, "admitted_tasks");
    if (!ticks || admitted < 0 || bpf_map_update_elem(mapfd(obj, "root_task"), &zero, &identity, BPF_ANY) ||
        bpf_map_update_elem(mapfd(obj, app ? "clock_hz" : "time_base"), &zero, &hz, BPF_ANY) ||
        bpf_map_update_elem(mapfd(obj, "live_attach"), &zero, &live, BPF_ANY) ||
        bpf_map_update_elem(admitted, &pid, &identity, BPF_NOEXIST)) return 8;
    struct bpf_link *fork_link = NULL, *enter_link = NULL, *exit_link = NULL;
    struct bpf_link *lifecycle_exit = NULL;
    if (attach(obj, app ? "apparmor_task_exit" : "landlock_release_exit", &lifecycle_exit) ||
        watch_exit_test(obj, pid, ticks)) return 9;
    if (attach(obj, app ? "apparmor_fork" : "landlock_admit_fork", &fork_link)) return 9;
    if (child_exit_cleanup_test(admitted, pid, false) || child_exit_cleanup_test(admitted, pid, true)) return 9;
    bpf_link__destroy(lifecycle_exit); lifecycle_exit = NULL;
    if (app) {
        struct bpf_program *enter = bpf_object__find_program_by_name(obj, "apparmor_enter");
        struct bpf_program *exit = bpf_object__find_program_by_name(obj, "apparmor_exit");
        if (!enter || !exit) return 10;
        __u64 cookies[] = { 20 };
        LIBBPF_OPTS(bpf_kprobe_multi_opts, opts, .cookies = cookies);
        const char *symbols[] = { "apparmor_file_open" };
        opts.syms = symbols; opts.cnt = 1;
        enter_link = bpf_program__attach_kprobe_multi_opts(enter, NULL, &opts);
        opts.retprobe = true;
        exit_link = bpf_program__attach_kprobe_multi_opts(exit, NULL, &opts);
        if (libbpf_get_error(enter_link) || libbpf_get_error(exit_link)) return 10;
    } else if (attach(obj, "landlock_hook_file_open_enter", &enter_link) ||
               attach(obj, "landlock_hook_file_open_exit", &exit_link)) return 10;
    struct observations observations = { .raw = raw, .parent = pid, .thread = thread_id, .hook = app ? 20 : 1,
        .parent_ticks = ticks, .thread_ticks = thread_ticks, .hz = hz };
    struct ring_buffer *ring = ring_buffer__new(mapfd(obj, "events"), save_event, &observations, NULL);
    if (!ring) return 10;
    atomic_store(&phase, 1);
    if (await(&first_done)) return 11;
    if (!thread_ticks || bpf_map_lookup_elem(admitted, &thread_id, &observed) || observed.tgid != pid || observed.ticks != thread_ticks) return 11;
    bpf_link__destroy(exit_link); bpf_link__destroy(enter_link);
    exit_link = enter_link = NULL;
    if (bpf_map_delete_elem(admitted, &thread_id)) return 12;
    atomic_store(&phase, 2);
    for (unsigned i = 0; i < 10000 && !atomic_load(&child_pid) && !atomic_load(&second_done); i++) usleep(1000);
    uint32_t child = atomic_load(&child_pid);
    uint64_t child_ticks = process_ticks(child);
    if (!child || !child_ticks || bpf_map_lookup_elem(admitted, &child, &observed) || observed.tgid != child || observed.ticks != child_ticks) return 13;
    if (bpf_map_lookup_elem(admitted, &thread_id, &observed) || observed.tgid != pid || observed.ticks != thread_ticks) return 13;
    observations.child = child;
    observations.child_ticks = child_ticks;
    if (write(child_pipe[1], "x", 1) != 1) return 13;
    pthread_join(thread, NULL);
    if (waitpid((pid_t)child, NULL, 0) != (pid_t)child) return 13;
    atomic_store(&child_pid, 0);
    for (unsigned i = 0; i < 10; i++) if (ring_buffer__poll(ring, 10) < 0) return 14;
    if (fflush(raw) || fclose(raw)) return 14;
    if (!observations.thread_events || (app && !observations.forks)) return 15;
    struct counts counts = {};
    if (bpf_map_lookup_elem(mapfd(obj, "integrity"), &zero, &counts) || counts.lifecycle || counts.drops ||
        counts.correlation || counts.unmatched || counts.truncations || counts.other) return 14;
    printf("%s: hook promoted thread %u (%u events); fork promoted thread and child %u (fork records=%u)\n",
           argv[2], thread_id, observations.thread_events, child, observations.forks);
    ring_buffer__free(ring);
    bpf_link__destroy(exit_link); bpf_link__destroy(enter_link); bpf_link__destroy(fork_link);
    bpf_object__close(obj);
    return 0;
}
#else

typedef uint32_t __u32;
typedef uint64_t __u64;
#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif
#define BPF_CORE_READ(task, field) ((task)->field)
#define BPF_CORE_READ_INTO(out, task, field) (fail_read ? -1 : (*(out) = (task)->field, 0))
#define BPF_NOEXIST 1
#define BPF_MAP_TYPE_HASH 1
#define SEC(name)
#define __uint(name, value) int name
#define __type(name, value) value *name
struct task_struct { __u32 pid, tgid; __u64 start_boottime; struct task_struct *group_leader; __u32 flags; };
struct lifetime { __u32 tgid, pad; __u64 start_ticks; };
static int live_attach, admitted_tasks, root_task;
static __u64 live = 1;
static struct lifetime root = { .tgid = 10, .start_ticks = 100 };
static struct lifetime slots[32];
static int failures, fail_update, simulate_race;
static int fail_read;
static int lose_leader_during_update;
static struct task_struct *current_task;
static struct task_struct *bpf_get_current_task_btf(void) { return current_task; }
static void *bpf_map_lookup_elem(const void *map, const void *key)
{
    __u32 id = *(const __u32 *)key;
    if (map == &live_attach) return &live;
    if (map == &root_task) return &root;
    if (map == &admitted_tasks && id < 32 && slots[id].tgid) return &slots[id];
    return 0;
}
static int bpf_map_update_elem(const void *map, const void *key, const void *value, int flags)
{
    __u32 id = *(const __u32 *)key;
    assert(map == &admitted_tasks && id < 32 && flags == BPF_NOEXIST);
    if (lose_leader_during_update) memset(&slots[10], 0, sizeof(slots[10]));
    if (simulate_race) { slots[id] = *(const struct lifetime *)value; return -1; }
    if (fail_update || slots[id].tgid) return -1;
    slots[id] = *(const struct lifetime *)value;
    return 0;
}
#define ASB_LIVE_IDENTITY lifetime
#define ASB_LIVE_TICKS(task) ((task)->start_boottime)
#define ASB_LIVE_FAILURE() (++failures)
#include "live_thread.bpf.h"

int main(void)
{
    struct task_struct leader = { .pid = 10, .tgid = 10, .start_boottime = 100 };
    struct task_struct thread = { .pid = 11, .tgid = 10, .start_boottime = 110, .group_leader = &leader };
    current_task = &thread;
    slots[10] = root;
    live = 0;
    assert(!promote_live_thread(&thread) && !slots[11].tgid && !failures);
    live = 1;
    current_task = &leader;
    assert(!promote_live_thread(&thread) && !slots[11].tgid && failures == 1);
    memset(&slots[10], 0, sizeof(slots[10]));
    assert(!promote_live_thread(&thread) && !slots[11].tgid && failures == 1);
    slots[10] = root;
    current_task = &thread;
    failures = 0;
    fail_read = 1;
    assert(!promote_live_thread(&thread) && !slots[11].tgid && !failures);
    fail_read = 0;
    thread.flags = 4;
    assert(!promote_live_thread(&thread) && !slots[11].tgid && !failures);
    thread.flags = 0;
    thread.group_leader = NULL;
    assert(!promote_live_thread(&thread) && !failures);
    thread.group_leader = &leader;
    assert(promote_live_thread(&thread) && slots[11].start_ticks == 110 && !failures);
    assert(promote_live_thread(&thread) && !failures);
    slots[11].start_ticks = 111;
    assert(!promote_live_thread(&thread) && failures == 1 && slots[11].start_ticks == 111);
    memset(&slots[11], 0, sizeof(slots[11]));
    thread.tgid = 12;
    assert(!promote_live_thread(&thread) && failures == 1);
    thread.tgid = 10;
    simulate_race = 1;
    assert(promote_live_thread(&thread) && failures == 1);
    simulate_race = 0;
    memset(&slots[11], 0, sizeof(slots[11]));
    fail_update = 1;
    assert(!promote_live_thread(&thread) && failures == 2);
    fail_update = 0;
    slots[10].start_ticks = 101;
    assert(!promote_live_thread(&thread) && failures == 3);
    slots[10] = root;
    root.start_ticks = 101;
    assert(!promote_live_thread(&thread) && failures == 4);
    root.start_ticks = 100;
    thread.start_boottime = 0;
    assert(!promote_live_thread(&thread) && failures == 5);
    thread.start_boottime = 110;
    leader.tgid = 12;
    assert(!promote_live_thread(&thread) && failures == 5);
    leader.tgid = 10;
    memset(&slots[10], 0, sizeof(slots[10]));
    assert(!promote_live_thread(&thread) && failures == 5);
    current_task = &leader;
    assert(!promote_live_thread(&leader) && failures == 5);
    current_task = &thread;
    slots[10] = root;
    lose_leader_during_update = 1;
    assert(promote_live_thread(&thread) && slots[11].tgid == 10);
    struct task_struct sibling = { .pid = 12, .tgid = 10, .start_boottime = 120, .group_leader = &leader };
    current_task = &sibling;
    assert(!promote_live_thread(&sibling) && !slots[12].tgid);
    return 0;
}
#endif
