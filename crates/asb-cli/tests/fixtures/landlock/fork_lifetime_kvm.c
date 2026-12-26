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
struct integrity { uint64_t ring_drops, correlation_overflows, unmatched_entries, lifecycle_gaps, reader_truncations, lifecycle_causes; };
struct lifecycle_event {
    uint32_t kind, parent_tgid, parent_tid, child_tgid, child_tid, reserved;
    uint64_t parent_start_ticks, child_start_ticks, parent_generation, child_generation;
    uint64_t parent_process_generation, child_process_generation, timestamp_ns;
};
struct observed_lifecycle {
    uint32_t child;
    unsigned forks, exits;
    uint64_t generation, parent_generation, parent_ticks, child_ticks, fork_time, hz;
    bool malformed;
};

static uint64_t generation_ticks(uint64_t ns, uint64_t hz)
{
    return (ns / 1000000000ULL) * hz + ((ns % 1000000000ULL) * hz) / 1000000000ULL;
}

static int observe_lifecycle(void *ctx, void *data, size_t size)
{
    struct observed_lifecycle *observed = ctx;
    const struct lifecycle_event *event = data;
    if (size != sizeof(*event) || event->reserved || !event->timestamp_ns ||
        !event->child_tgid || !event->child_tid || !event->child_start_ticks ||
        !event->child_generation || !event->child_process_generation) {
        observed->malformed = true;
        return 0;
    }
    if (event->child_tid != observed->child || event->child_tgid != observed->child ||
        event->child_start_ticks != observed->child_ticks ||
        event->child_process_generation != event->child_generation ||
        generation_ticks(event->child_generation, observed->hz) != observed->child_ticks) {
        observed->malformed = true;
        return 0;
    }
    if (event->kind == 1 && event->parent_tid == (uint32_t)getpid() &&
        event->parent_tgid == (uint32_t)getpid() && event->parent_start_ticks == observed->parent_ticks &&
        event->parent_generation && event->parent_process_generation == event->parent_generation &&
        generation_ticks(event->parent_generation, observed->hz) == observed->parent_ticks &&
        (!observed->parent_generation || observed->parent_generation == event->parent_generation) &&
        !observed->forks && !observed->exits) {
        observed->forks++;
        observed->generation = event->child_generation;
        observed->parent_generation = event->parent_generation;
        observed->fork_time = event->timestamp_ns;
    } else if (event->kind == 2 && !event->parent_tid && !event->parent_tgid &&
               !event->parent_start_ticks && !event->parent_generation &&
               !event->parent_process_generation && event->child_generation == observed->generation &&
               observed->forks == 1 && !observed->exits && event->timestamp_ns >= observed->fork_time) {
        observed->exits++;
    } else observed->malformed = true;
    return 0;
}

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

static int check_fork(struct bpf_object *obj, struct ring_buffer *ring,
                      struct observed_lifecycle *events, bool stale)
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
    events->child = child_tid;
    events->forks = events->exits = 0;
    events->generation = 0;
    events->parent_ticks = start_ticks(parent);
    events->child_ticks = start_ticks(child);
    events->malformed = false;
    struct lifetime observed = {};
    int lookup = bpf_map_lookup_elem(map_fd(obj, "admitted_tasks"), &child_tid, &observed);
    bool admitted = lookup == 0 && observed.tgid == child_tid && observed.start_ticks == start_ticks(child);
    int missing = lookup != 0 && errno == ENOENT;
    if (write(channel[1], "x", 1) != 1) return 1;
    close(channel[1]);
    int status;
    if (waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status)) return 1;
    if (ring_buffer__poll(ring, 100) < 0 || events->malformed ||
        (stale ? (events->forks || events->exits) : (events->forks != 1 || events->exits != 1))) {
        fprintf(stderr, "invalid lifecycle stream stale=%d forks=%u exits=%u malformed=%d\n",
                stale, events->forks, events->exits, events->malformed);
        return 1;
    }
    struct integrity receipt = {};
    if (bpf_map_lookup_elem(map_fd(obj, "integrity"), &slot, &receipt)) return 1;
    if (receipt.ring_drops || receipt.correlation_overflows || receipt.unmatched_entries || receipt.reader_truncations ||
        (stale ? (!missing || receipt.lifecycle_gaps != 1 || receipt.lifecycle_causes != (1ULL << 5))
              : (!admitted || receipt.lifecycle_gaps != 0 || receipt.lifecycle_causes != 0))) {
        fprintf(stderr, "fork check stale=%d admitted=%d missing=%d lifecycle=%llu parent_mismatch=%llu\n",
                stale, admitted, missing, (unsigned long long)receipt.lifecycle_gaps,
                (unsigned long long)receipt.lifecycle_causes);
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
        bool selected = !strcmp(bpf_program__name(program), "landlock_admit_fork") ||
                        !strcmp(bpf_program__name(program), "landlock_release_exit");
        if (bpf_program__set_autoload(program, selected)) return 1;
    }
    if (bpf_object__load(obj)) return 1;
    program = bpf_object__find_program_by_name(obj, "landlock_admit_fork");
    struct bpf_link *link = bpf_program__attach(program);
    if (!link || libbpf_get_error(link)) return 1;
    program = bpf_object__find_program_by_name(obj, "landlock_release_exit");
    struct bpf_link *exit_link = bpf_program__attach(program);
    if (!exit_link || libbpf_get_error(exit_link)) return 1;
    struct observed_lifecycle observed = {};
    struct ring_buffer *ring = ring_buffer__new(map_fd(obj, "events"), observe_lifecycle, &observed, NULL);
    if (!ring || libbpf_get_error(ring)) return 1;
    uint32_t slot = 0;
    uint64_t hz = (uint64_t)sysconf(_SC_CLK_TCK);
    if (!hz || bpf_map_update_elem(map_fd(obj, "time_base"), &slot, &hz, BPF_ANY)) return 1;
    observed.hz = hz;
    int outsider_channel[2];
    if (pipe(outsider_channel)) return 1;
    pid_t outsider = fork();
    if (outsider < 0) return 1;
    if (!outsider) {
        char value;
        close(outsider_channel[1]);
        _exit(read(outsider_channel[0], &value, 1) == 1 ? 0 : 1);
    }
    close(outsider_channel[0]);
    int failed = check_fork(obj, ring, &observed, false) || check_fork(obj, ring, &observed, false);
    uint32_t outsider_tid = (uint32_t)outsider;
    struct lifetime unexpected = {};
    if (bpf_map_lookup_elem(map_fd(obj, "admitted_tasks"), &outsider_tid, &unexpected) == 0 || errno != ENOENT) {
        fprintf(stderr, "unrelated live child was admitted\n");
        failed = 1;
    }
    if (write(outsider_channel[1], "x", 1) != 1) failed = 1;
    close(outsider_channel[1]);
    int outsider_status;
    if (waitpid(outsider, &outsider_status, 0) != outsider || !WIFEXITED(outsider_status) || WEXITSTATUS(outsider_status)) failed = 1;
    if (ring_buffer__poll(ring, 100) < 0 || observed.malformed) failed = 1;
    if (!failed) failed = check_fork(obj, ring, &observed, true);
    ring_buffer__free(ring);
    bpf_link__destroy(exit_link);
    bpf_link__destroy(link);
    bpf_object__close(obj);
    if (failed) return 1;
    puts("generation-qualified fork and exit observed; stale parent rejected with lifecycle gap");
    return 0;
}
