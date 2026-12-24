/* Test the actual AppArmor pre-exec program on a disposable BPF-capable host. */
#define _GNU_SOURCE
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

struct lifetime { uint32_t tgid, pad; uint64_t start_ticks; };
struct integrity { uint64_t ring_drops, correlation_overflows, unmatched_entries, lifecycle_gaps, reader_truncations, reserved; };
static int ready_fd, resume_fd;
static const char *self_path;

static int map_fd(struct bpf_object *obj, const char *name)
{
    struct bpf_map *map = bpf_object__find_map_by_name(obj, name);
    return map ? bpf_map__fd(map) : -1;
}

static void *execute(void *unused)
{
    (void)unused;
    uint32_t tid = (uint32_t)syscall(SYS_gettid);
    char value, ready[32], resume[32];
    if (write(ready_fd, &tid, sizeof(tid)) != sizeof(tid) || read(resume_fd, &value, 1) != 1) _exit(10);
    snprintf(ready, sizeof(ready), "%d", ready_fd);
    snprintf(resume, sizeof(resume), "%d", resume_fd);
    execl(self_path, self_path, "--after-exec", ready, resume, (char *)NULL);
    _exit(11);
}

static int check_exec(struct bpf_object *obj, const char *self, bool threaded, bool seed)
{
    int from_child[2], to_child[2], status, failed = 0;
    if (pipe(from_child) || pipe(to_child)) return 1;
    pid_t child = fork();
    if (child < 0) return 1;
    if (!child) {
        close(from_child[0]); close(to_child[1]);
        ready_fd = from_child[1]; resume_fd = to_child[0]; self_path = self;
        if (!threaded) { execute(NULL); _exit(12); }
        pthread_t thread;
        if (pthread_create(&thread, NULL, execute, NULL)) _exit(13);
        for (;;) pause();
    }
    close(from_child[1]); close(to_child[0]);
    uint32_t tid = 0, zero = 0;
    struct lifetime identity = { .tgid = (uint32_t)child, .start_ticks = 1 }, observed = {};
    struct integrity receipt = {};
    if (read(from_child[0], &tid, sizeof(tid)) != sizeof(tid) || ((tid != (uint32_t)child) != threaded)) failed = 1;
    if (!failed && seed && bpf_map_update_elem(map_fd(obj, "admitted_tasks"), &tid, &identity, BPF_NOEXIST)) failed = 1;
    if (!failed && write(to_child[1], "x", 1) != 1) failed = 1;
    char marker = 0;
    if (!failed && (read(from_child[0], &marker, 1) != 1 || marker != 'e')) failed = 1;
    if (!failed && bpf_map_lookup_elem(map_fd(obj, "integrity"), &zero, &receipt)) failed = 1;
    if (!failed && receipt.lifecycle_gaps != (uint64_t)(threaded && seed)) failed = 1;
    if (!failed && (receipt.ring_drops || receipt.correlation_overflows || receipt.unmatched_entries || receipt.reader_truncations)) failed = 1;
    if (!failed && seed && (bpf_map_lookup_elem(map_fd(obj, "admitted_tasks"), &tid, &observed) ||
                            observed.tgid != identity.tgid || observed.start_ticks != identity.start_ticks)) failed = 1;
    fprintf(stderr, "%s exec seeded=%d: gaps=%llu %s\n", threaded ? "nonleader" : "leader", seed,
            (unsigned long long)receipt.lifecycle_gaps, failed ? "FAIL" : "PASS");
    if (failed) kill(child, SIGKILL);
    else if (write(to_child[1], "x", 1) != 1) failed = 1;
    close(from_child[0]); close(to_child[1]);
    if (waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status)) failed = 1;
    if (seed && bpf_map_delete_elem(map_fd(obj, "admitted_tasks"), &tid)) failed = 1;
    memset(&receipt, 0, sizeof(receipt));
    if (bpf_map_update_elem(map_fd(obj, "integrity"), &zero, &receipt, BPF_ANY)) failed = 1;
    return failed;
}

int main(int argc, char **argv)
{
    if (argc == 4 && !strcmp(argv[1], "--after-exec")) {
        char value;
        return write(atoi(argv[2]), "e", 1) != 1 || read(atoi(argv[3]), &value, 1) != 1;
    }
    if ((argc != 2 && argc != 3) || (argc == 3 && strcmp(argv[2], "tracepoint") && strcmp(argv[2], "fallback"))) {
        fprintf(stderr, "usage: %s APPARMOR_BPF_OBJECT [tracepoint|fallback]\n", argv[0]); return 2;
    }
    bool fallback = argc == 3 && !strcmp(argv[2], "fallback");
    const char *selected = fallback ? "apparmor_prepare_exec_fallback" : "apparmor_prepare_exec";
    signal(SIGPIPE, SIG_IGN);
    char self[4096];
    ssize_t n = readlink("/proc/self/exe", self, sizeof(self) - 1);
    if (n < 0 || (size_t)n == sizeof(self) - 1) return 1;
    self[n] = '\0';
    struct bpf_object *obj = bpf_object__open_file(argv[1], NULL);
    if (!obj || libbpf_get_error(obj)) return 1;
    struct bpf_program *program;
    bpf_object__for_each_program(program, obj)
        if (bpf_program__set_autoload(program, !strcmp(bpf_program__name(program), selected))) return 1;
    if (bpf_object__load(obj)) return 1;
    program = bpf_object__find_program_by_name(obj, selected);
    struct bpf_link *link = program ? (fallback ? bpf_program__attach_kprobe(program, false, "begin_new_exec")
                                                : bpf_program__attach(program)) : NULL;
    if (!link || libbpf_get_error(link)) return 1;
    int failed = check_exec(obj, self, false, true) || check_exec(obj, self, true, true)
              || check_exec(obj, self, true, false);
    bpf_link__destroy(link);
    bpf_object__close(obj);
    return failed;
}
