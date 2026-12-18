/* Real BPF fork admission check; run only inside a disposable tracing VM. */
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

struct lifetime { uint32_t tgid; uint64_t start_ticks; };
struct integrity { uint64_t ring_drops, correlation_overflows, unmatched_entries, lifecycle_gaps, reader_truncations, exit_identity_mismatch, fork_parent_mismatch, fork_admission_failure, ambiguous_exec; };

static uint64_t start_ticks(pid_t pid)
{
    char name[64], line[4096], *cursor, *save = NULL;
    snprintf(name, sizeof(name), "/proc/%ld/stat", (long)pid);
    FILE *stream = fopen(name, "r");
    if (!stream || !fgets(line, sizeof(line), stream)) { perror("read identity"); exit(1); }
    fclose(stream);
    cursor = strrchr(line, ')');
    if (!cursor) exit(1);
    for (int field = 3; field <= 22; field++) {
        char *token = strtok_r(field == 3 ? cursor + 1 : NULL, " ", &save);
        if (!token) exit(1);
        if (field == 22) return strtoull(token, NULL, 10);
    }
    return 0;
}

static int map_fd(struct bpf_object *obj, const char *name)
{
    struct bpf_map *map = bpf_object__find_map_by_name(obj, name);
    if (!map) { fprintf(stderr, "missing map %s\n", name); exit(1); }
    return bpf_map__fd(map);
}

static int check_fork(struct bpf_object *obj, bool stale)
{
    uint32_t parent = (uint32_t)getpid(), slot = 0;
    struct lifetime identity = { .tgid = parent, .start_ticks = start_ticks(parent) };
    if (stale) identity.start_ticks++;
    if (bpf_map_update_elem(map_fd(obj, "admitted_tasks"), &parent, &identity, BPF_ANY)) return 1;
    int channel[2];
    if (pipe(channel)) return 1;
    pid_t child = fork();
    if (child < 0) return 1;
    if (!child) { char value; close(channel[1]); _exit(read(channel[0], &value, 1) == 1 ? 0 : 1); }
    close(channel[0]);
    uint32_t child_tid = (uint32_t)child;
    struct lifetime observed = {};
    int lookup = bpf_map_lookup_elem(map_fd(obj, "admitted_tasks"), &child_tid, &observed);
    bool admitted = lookup == 0 && observed.tgid == child_tid && observed.start_ticks == start_ticks(child);
    int missing = lookup != 0 && errno == ENOENT;
    if (write(channel[1], "x", 1) != 1) return 1;
    close(channel[1]);
    int status;
    if (waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status)) return 1;
    struct integrity receipt = {};
    if (bpf_map_lookup_elem(map_fd(obj, "integrity"), &slot, &receipt)) return 1;
    if (stale ? (!missing || receipt.lifecycle_gaps != 1 || receipt.fork_parent_mismatch != 1)
              : (!admitted || receipt.lifecycle_gaps != 0)) {
        fprintf(stderr, "fork check stale=%d admitted=%d missing=%d lifecycle=%llu parent_mismatch=%llu\n",
                stale, admitted, missing, (unsigned long long)receipt.lifecycle_gaps,
                (unsigned long long)receipt.fork_parent_mismatch);
        return 1;
    }
    return 0;
}

int main(int argc, char **argv)
{
    if (argc != 2) { fprintf(stderr, "usage: %s OBJECT\n", argv[0]); return 2; }
    struct bpf_object *obj = bpf_object__open_file(argv[1], NULL);
    if (!obj || libbpf_get_error(obj)) return 1;
    struct bpf_program *program;
    bpf_object__for_each_program(program, obj) {
        bool selected = !strcmp(bpf_program__name(program), "landlock_admit_fork");
        if (bpf_program__set_autoload(program, selected)) return 1;
    }
    if (bpf_object__load(obj)) return 1;
    program = bpf_object__find_program_by_name(obj, "landlock_admit_fork");
    struct bpf_link *link = bpf_program__attach(program);
    if (!link || libbpf_get_error(link)) return 1;
    uint32_t slot = 0;
    uint64_t hz = (uint64_t)sysconf(_SC_CLK_TCK);
    if (!hz || bpf_map_update_elem(map_fd(obj, "time_base"), &slot, &hz, BPF_ANY)) return 1;
    int failed = check_fork(obj, false) || check_fork(obj, true);
    bpf_link__destroy(link);
    bpf_object__close(obj);
    if (failed) return 1;
    puts("normal fork admitted; stale parent rejected with lifecycle gap");
    return 0;
}
