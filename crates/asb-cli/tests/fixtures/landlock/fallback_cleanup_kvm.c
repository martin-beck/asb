/* Exercise real sched_process_exit cleanup with synthetic pending hook state. */
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

struct lifetime { uint32_t tgid; uint64_t start_ticks; };
struct depth_key { uint32_t tid; uint64_t start_ticks; uint16_t hook_id; };
struct pending_key { uint32_t tid; uint64_t start_ticks; uint16_t hook_id; uint8_t depth; };
struct pending { uint64_t entry_ns; uint32_t pid, tid; uint16_t operation, flags; uint32_t reserved; uint64_t actor_start_ticks, values[4], actor_start_boottime_ns, actor_process_start_boottime_ns, delivery_start_boottime_ns, owner_file_key, owner_sequence; };
struct integrity { uint64_t ring_drops, correlation_overflows, unmatched_entries, lifecycle_gaps, reader_truncations, lifecycle_causes[9]; };

static uint64_t start_ticks(pid_t pid)
{
    char name[64], line[4096], *cursor, *save = NULL;
    snprintf(name, sizeof(name), "/proc/%ld/stat", (long)pid);
    FILE *stream = fopen(name, "r");
    if (!stream || !fgets(line, sizeof(line), stream)) { perror("read child identity"); exit(1); }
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

int main(int argc, char **argv)
{
    if (argc != 2) { fprintf(stderr, "usage: %s OBJECT\n", argv[0]); return 2; }
    int channel[2];
    if (pipe(channel)) { perror("pipe"); return 1; }
    pid_t child = fork();
    if (child < 0) { perror("fork"); return 1; }
    if (!child) { char value; close(channel[1]); _exit(read(channel[0], &value, 1) == 1 ? 0 : 1); }
    close(channel[0]);
    struct bpf_object *obj = bpf_object__open_file(argv[1], NULL);
    if (!obj || libbpf_get_error(obj)) { fprintf(stderr, "cannot open object\n"); return 1; }
    struct bpf_map *pending_map = bpf_object__find_map_by_name(obj, "inflight");
    struct bpf_map *integrity_map = bpf_object__find_map_by_name(obj, "integrity");
    if (!pending_map || bpf_map__value_size(pending_map) != sizeof(struct pending) ||
        !integrity_map || bpf_map__value_size(integrity_map) != sizeof(struct integrity)) {
        fprintf(stderr, "fixture map value layouts do not match object\n"); return 1;
    }
    struct bpf_program *program;
    bpf_object__for_each_program(program, obj) {
        bool selected = !strcmp(bpf_program__name(program), "landlock_release_exit");
        if (bpf_program__set_autoload(program, selected)) return 1;
    }
    if (bpf_object__load(obj)) { fprintf(stderr, "cannot load object\n"); return 1; }
    program = bpf_object__find_program_by_name(obj, "landlock_release_exit");
    struct bpf_link *link = bpf_program__attach(program);
    if (!link || libbpf_get_error(link)) { fprintf(stderr, "cannot attach exit probe\n"); return 1; }
    uint32_t slot = 0, tid = (uint32_t)child;
    uint64_t hz = (uint64_t)sysconf(_SC_CLK_TCK);
    struct lifetime identity = { .tgid = tid, .start_ticks = start_ticks(child) };
    if (!hz || !identity.start_ticks || bpf_map_update_elem(map_fd(obj, "time_base"), &slot, &hz, BPF_ANY)
        || bpf_map_update_elem(map_fd(obj, "admitted_tasks"), &tid, &identity, BPF_ANY)) {
        perror("seed identity"); return 1;
    }
    const uint16_t hooks[] = {1, 33, 34, 35, 36, 37, 38};
    struct pending pending = { .pid = tid, .tid = tid, .actor_start_ticks = identity.start_ticks };
    uint8_t depth = 1;
    for (size_t i = 0; i < sizeof(hooks) / sizeof(hooks[0]); i++) {
        struct depth_key dk;
        struct pending_key pk;
        memset(&dk, 0, sizeof(dk));
        memset(&pk, 0, sizeof(pk));
        dk.tid = pk.tid = tid;
        dk.start_ticks = pk.start_ticks = identity.start_ticks;
        dk.hook_id = pk.hook_id = hooks[i];
        pk.depth = 1;
        if (bpf_map_update_elem(map_fd(obj, "depths"), &dk, &depth, BPF_ANY)
            || bpf_map_update_elem(map_fd(obj, "inflight"), &pk, &pending, BPF_ANY)) {
            perror("seed pending hook"); return 1;
        }
    }
    struct depth_key max_depth_state;
    struct pending_key max_depth_key;
    memset(&max_depth_state, 0, sizeof(max_depth_state));
    memset(&max_depth_key, 0, sizeof(max_depth_key));
    max_depth_state.tid = max_depth_key.tid = tid;
    max_depth_state.start_ticks = max_depth_key.start_ticks = identity.start_ticks;
    max_depth_state.hook_id = max_depth_key.hook_id = 38;
    max_depth_key.depth = depth = 8;
    if (bpf_map_update_elem(map_fd(obj, "depths"), &max_depth_state, &depth, BPF_ANY)) {
        perror("seed maximum-depth state"); return 1;
    }
    if (bpf_map_update_elem(map_fd(obj, "inflight"), &max_depth_key, &pending, BPF_ANY)) {
        perror("seed maximum-depth hook"); return 1;
    }
    fprintf(stderr, "seeded child=%u start_ticks=%llu\n", tid, (unsigned long long)identity.start_ticks);
    if (write(channel[1], "x", 1) != 1) { perror("release child"); return 1; }
    close(channel[1]);
    int status;
    if (waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status)) return 1;
    struct integrity receipt = {};
    for (unsigned attempt = 0; attempt < 1000; attempt++) {
        if (bpf_map_lookup_elem(map_fd(obj, "admitted_tasks"), &tid, &identity) && errno == ENOENT) break;
        usleep(1000);
    }
    int admitted = bpf_map_lookup_elem(map_fd(obj, "admitted_tasks"), &tid, &identity);
    fprintf(stderr, "admitted after exit: %s\n", admitted ? strerror(errno) : "present");
    if (bpf_map_lookup_elem(map_fd(obj, "integrity"), &slot, &receipt)) return 1;
    printf("exit receipt: unmatched=%llu lifecycle=%llu\n",
           (unsigned long long)receipt.unmatched_entries, (unsigned long long)receipt.lifecycle_gaps);
    for (size_t i = 0; i < sizeof(hooks) / sizeof(hooks[0]); i++) {
        struct depth_key dk;
        struct pending_key pk;
        memset(&dk, 0, sizeof(dk));
        memset(&pk, 0, sizeof(pk));
        dk.tid = pk.tid = tid;
        dk.start_ticks = pk.start_ticks = identity.start_ticks;
        dk.hook_id = pk.hook_id = hooks[i];
        pk.depth = 1;
        errno = 0;
        int depth_result = bpf_map_lookup_elem(map_fd(obj, "depths"), &dk, &depth);
        int depth_errno = errno;
        errno = 0;
        int pending_result = bpf_map_lookup_elem(map_fd(obj, "inflight"), &pk, &pending);
        int pending_errno = errno;
        if (depth_result != -ENOENT || depth_errno != ENOENT || pending_result != -ENOENT || pending_errno != ENOENT) {
            fprintf(stderr, "lookup results depth=%d/%d pending=%d/%d\n", depth_result, depth_errno, pending_result, pending_errno);
            fprintf(stderr, "pending state remains for hook %u\n", hooks[i]); return 1;
        }
    }
    errno = 0;
    if (bpf_map_lookup_elem(map_fd(obj, "inflight"), &max_depth_key, &pending) != -ENOENT || errno != ENOENT) {
        fprintf(stderr, "maximum-depth hook 38 remains pending\n"); return 1;
    }
    if (!bpf_map_lookup_elem(map_fd(obj, "admitted_tasks"), &tid, &identity) || errno != ENOENT
        || bpf_map_lookup_elem(map_fd(obj, "integrity"), &slot, &receipt)
        || receipt.unmatched_entries != sizeof(hooks) / sizeof(hooks[0]) + 1 || receipt.lifecycle_gaps
        || receipt.ring_drops || receipt.correlation_overflows || receipt.reader_truncations) {
        fprintf(stderr, "bad cleanup integrity: unmatched=%llu lifecycle=%llu\n",
                (unsigned long long)receipt.unmatched_entries, (unsigned long long)receipt.lifecycle_gaps);
        return 1;
    }
    for (size_t i = 0; i < sizeof(receipt.lifecycle_causes) / sizeof(receipt.lifecycle_causes[0]); i++)
        if (receipt.lifecycle_causes[i]) { fprintf(stderr, "unexpected lifecycle cause %zu\n", i); return 1; }
    for (uint32_t key = 0; key < 3 * 39; key++) {
        uint64_t count = 0, expected = 0;
        if (key >= 2 * 39) {
            uint32_t hook = key - 2 * 39;
            for (size_t i = 0; i < sizeof(hooks) / sizeof(hooks[0]); i++)
                if (hook == hooks[i]) expected++;
            if (hook == 38) expected++;
        }
        if (bpf_map_lookup_elem(map_fd(obj, "unmatched_detail"), &key, &count) || count != expected) {
            fprintf(stderr, "unexpected unmatched detail key=%u count=%llu expected=%llu\n",
                    key, (unsigned long long)count, (unsigned long long)expected); return 1;
        }
    }
    printf("real exit cleaned %zu hooks plus maximum depth; unmatched=%llu lifecycle=0\n", sizeof(hooks) / sizeof(hooks[0]),
           (unsigned long long)receipt.unmatched_entries);
    bpf_link__destroy(link);
    bpf_object__close(obj);
    return 0;
}
