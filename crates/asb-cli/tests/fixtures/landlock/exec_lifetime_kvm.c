/* Exercise real leader and nonleader exec transitions in a disposable VM. */
#define _GNU_SOURCE
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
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

struct lifetime { uint32_t tgid; uint64_t start_ticks; };
struct integrity {
    uint64_t ring_drops, correlation_overflows, unmatched_entries, lifecycle_gaps;
    uint64_t reader_truncations, exit_identity_mismatch, fork_parent_mismatch;
    uint64_t fork_admission_failure, ambiguous_exec;
};

static int map_fd(struct bpf_object *obj, const char *name)
{
    struct bpf_map *map = bpf_object__find_map_by_name(obj, name);
    if (!map) { fprintf(stderr, "missing map %s\n", name); exit(1); }
    return bpf_map__fd(map);
}

static uint64_t start_ticks(pid_t pid)
{
    char name[64], line[4096], *save = NULL;
    snprintf(name, sizeof(name), "/proc/%ld/stat", (long)pid);
    FILE *stream = fopen(name, "r");
    if (!stream || !fgets(line, sizeof(line), stream)) { perror("read task identity"); exit(1); }
    fclose(stream);
    char *cursor = strrchr(line, ')');
    if (!cursor) exit(1);
    for (int field = 3; field <= 22; field++) {
        char *token = strtok_r(field == 3 ? cursor + 1 : NULL, " ", &save);
        if (!token) exit(1);
        if (field == 22) return strtoull(token, NULL, 10);
    }
    exit(1);
}

static int ready_fd, resume_fd;
static const char *self_path;

static void *nonleader_exec(void *unused)
{
    (void)unused;
    uint32_t tid = (uint32_t)syscall(SYS_gettid);
    char release;
    if (write(ready_fd, &tid, sizeof(tid)) != sizeof(tid) || read(resume_fd, &release, 1) != 1)
        _exit(10);
    char ready[32], resume[32];
    snprintf(ready, sizeof(ready), "%d", ready_fd);
    snprintf(resume, sizeof(resume), "%d", resume_fd);
    execl(self_path, self_path, "--after-exec", ready, resume, (char *)NULL);
    _exit(11);
}

static void child_process(bool nonleader, int ready, int resume, const char *self)
{
    ready_fd = ready; resume_fd = resume; self_path = self;
    if (!nonleader) { nonleader_exec(NULL); _exit(12); }
    pthread_t thread;
    if (pthread_create(&thread, NULL, nonleader_exec, NULL)) _exit(13);
    for (;;) pause();
}

enum seed_mode { SEED_EXECUTOR, SEED_LEADER, SEED_NONE };

static int check_exec(struct bpf_object *obj, const char *self, bool nonleader, enum seed_mode seed)
{
    int from_child[2], to_child[2], status;
    if (pipe(from_child) || pipe(to_child)) { perror("pipe"); return 1; }
    pid_t child = fork();
    if (child < 0) { perror("fork"); return 1; }
    if (!child) {
        close(from_child[0]); close(to_child[1]);
        child_process(nonleader, from_child[1], to_child[0], self);
    }
    close(from_child[1]); close(to_child[0]);
    uint32_t old_tid = 0, leader = (uint32_t)child, slot = 0;
    int failed = 0;
    if (read(from_child[0], &old_tid, sizeof(old_tid)) != sizeof(old_tid)) failed = 1;
    if (!failed && ((old_tid != leader) != nonleader)) failed = 1;
    uint32_t seeded_tid = seed == SEED_LEADER ? leader : old_tid;
    struct lifetime identity = { .tgid = leader, .start_ticks = failed ? 0 : start_ticks(seeded_tid) };
    struct integrity receipt = {};
    if (!failed && seed != SEED_NONE && bpf_map_update_elem(map_fd(obj, "admitted_tasks"), &seeded_tid, &identity, BPF_ANY)) failed = 1;
    if (!failed && write(to_child[1], "x", 1) != 1) failed = 1;
    char marker = 0;
    if (!failed && (read(from_child[0], &marker, 1) != 1 || marker != 'e')) failed = 1;
    if (!failed && bpf_map_lookup_elem(map_fd(obj, "integrity"), &slot, &receipt)) failed = 1;
    struct lifetime observed = {};
    if (!failed && seed != SEED_NONE && bpf_map_lookup_elem(map_fd(obj, "admitted_tasks"), &seeded_tid, &observed)) failed = 1;
    if (!failed && seed != SEED_NONE && (observed.tgid != identity.tgid || observed.start_ticks != identity.start_ticks)) failed = 1;
    if (!failed && seed == SEED_NONE && !bpf_map_lookup_elem(map_fd(obj, "admitted_tasks"), &old_tid, &observed)) failed = 1;
    uint64_t expected = nonleader && seed != SEED_NONE ? 1 : 0;
    if (!failed && (receipt.lifecycle_gaps != expected || receipt.ambiguous_exec != expected ||
                    receipt.ring_drops || receipt.correlation_overflows || receipt.unmatched_entries ||
                    receipt.reader_truncations || receipt.exit_identity_mismatch ||
                    receipt.fork_parent_mismatch || receipt.fork_admission_failure)) failed = 1;
    fprintf(stderr, "%s exec (seed=%d): leader=%u old_tid=%u lifecycle=%llu ambiguous=%llu %s\n",
            nonleader ? "nonleader" : "leader", seed, leader, old_tid,
            (unsigned long long)receipt.lifecycle_gaps, (unsigned long long)receipt.ambiguous_exec,
            failed ? "FAIL" : "PASS");
    if (failed) kill(child, SIGKILL);
    else if (write(to_child[1], "x", 1) != 1) failed = 1;
    close(to_child[1]); close(from_child[0]);
    if (waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status)) failed = 1;
    if (seed != SEED_NONE) bpf_map_delete_elem(map_fd(obj, "admitted_tasks"), &seeded_tid);
    memset(&receipt, 0, sizeof(receipt));
    if (bpf_map_update_elem(map_fd(obj, "integrity"), &slot, &receipt, BPF_ANY)) failed = 1;
    return failed;
}

int main(int argc, char **argv)
{
    if (argc == 4 && !strcmp(argv[1], "--after-exec")) {
        int ready = atoi(argv[2]), resume = atoi(argv[3]);
        char value;
        return write(ready, "e", 1) != 1 || read(resume, &value, 1) != 1;
    }
    if (argc != 2) { fprintf(stderr, "usage: %s BPF_OBJECT\n", argv[0]); return 2; }
    signal(SIGPIPE, SIG_IGN);
    char self[4096];
    ssize_t n = readlink("/proc/self/exe", self, sizeof(self) - 1);
    if (n < 0 || (size_t)n == sizeof(self) - 1) return 1;
    self[n] = '\0';
    struct bpf_object *obj = bpf_object__open_file(argv[1], NULL);
    if (!obj || libbpf_get_error(obj)) return 1;
    struct bpf_program *program;
    bpf_object__for_each_program(program, obj)
        if (bpf_program__set_autoload(program, !strcmp(bpf_program__name(program), "landlock_admit_exec"))) return 1;
    if (bpf_object__load(obj)) return 1;
    program = bpf_object__find_program_by_name(obj, "landlock_admit_exec");
    struct bpf_link *link = bpf_program__attach(program);
    if (!link || libbpf_get_error(link)) return 1;
    uint32_t slot = 0;
    uint64_t hz = (uint64_t)sysconf(_SC_CLK_TCK);
    if (!hz || bpf_map_update_elem(map_fd(obj, "time_base"), &slot, &hz, BPF_ANY)) return 1;
    int failed = check_exec(obj, self, false, SEED_EXECUTOR)
        || check_exec(obj, self, true, SEED_EXECUTOR)
        || check_exec(obj, self, true, SEED_LEADER)
        || check_exec(obj, self, true, SEED_NONE);
    bpf_link__destroy(link);
    bpf_object__close(obj);
    return failed;
}
