#ifndef ASB_LIVE_ATTACH_H
#define ASB_LIVE_ATTACH_H

/* A proc snapshot is inherently racy. Verify each generation and parent
 * relationship before admitting it, and reject map generation conflicts. */
struct live_process { uint32_t pid, parent; uint64_t ticks, parent_ticks; };

static int live_parse_stat(char *line, uint32_t *parent, uint64_t *ticks)
{
    char *save = NULL;
    char *cursor = strrchr(line, ')');
    if (!cursor) return -1;
    for (unsigned field = 3; field <= 22; field++) {
        char *token = strtok_r(field == 3 ? cursor + 1 : NULL, " \t\n", &save);
        if (!token || (field == 3 && strchr("ZxX", *token))) return -1;
        if (field == 4 || field == 9 || field == 22) {
            char *end = NULL;
            unsigned long long value = strtoull(token, &end, 10);
            if (!end || *end || (field == 4 && value > UINT32_MAX)) return -1;
            if (field == 9 && (value & 0x00000004)) return -1; /* PF_EXITING */
            if (field == 4) *parent = (uint32_t)value;
            else if (field == 22) *ticks = value;
        }
    }
    return *ticks ? 0 : -1;
}

static int live_stat(uint32_t pid, uint32_t *parent, uint64_t *ticks)
{
    char path[64], line[4096];
    snprintf(path, sizeof(path), "/proc/%u/stat", pid);
    FILE *f = fopen(path, "re");
    if (!f) return -1;
    size_t length = fread(line, 1, sizeof(line) - 1, f);
    bool complete = !ferror(f) && feof(f);
    fclose(f);
    if (!complete) return -1;
    line[length] = '\0';
    return live_parse_stat(line, parent, ticks);
}

static bool live_same(const struct live_process *process)
{
    uint32_t parent = 0, ignored = 0;
    uint64_t ticks = 0, parent_ticks = 0;
    if (live_stat(process->pid, &parent, &ticks) || ticks != process->ticks) return false;
    if (!process->parent) return true;
    return parent == process->parent && !live_stat(parent, &ignored, &parent_ticks)
        && parent_ticks == process->parent_ticks;
}

static bool live_thread_member(uint32_t tgid, uint32_t tid, uint64_t ticks)
{
    char path[96], line[256];
    uint32_t ignored = 0, observed = 0;
    uint64_t before = 0, after = 0;
    if (live_stat(tid, &ignored, &before) || before != ticks) return false;
    snprintf(path, sizeof(path), "/proc/%u/task/%u/status", tgid, tid);
    FILE *f = fopen(path, "re");
    if (!f) return false;
    while (fgets(line, sizeof(line), f)) {
        if (sscanf(line, "Tgid: %u", &observed) == 1) break;
    }
    fclose(f);
    return observed == tgid && !live_stat(tid, &ignored, &after) && after == ticks;
}

static int live_seed_candidate(struct bpf_map *map, struct bpf_map *watch,
                               const struct live_process *process, uint32_t tid,
                               uint64_t ticks)
{
    uint64_t exited = 0;
    struct { uint32_t tgid, pad; uint64_t start_ticks; } task = { process->pid, 0, ticks }, old = {};
    if (bpf_map_update_elem(bpf_map__fd(map), &tid, &task, BPF_NOEXIST)
        && (errno != EEXIST || bpf_map_lookup_elem(bpf_map__fd(map), &tid, &old)
            || old.tgid != task.tgid || old.start_ticks != task.start_ticks)) return -1;
    if (!live_same(process) || !live_thread_member(process->pid, tid, ticks)
        || bpf_map_lookup_elem(bpf_map__fd(watch), &tid, &exited) || exited) return -1;
    return 1;
}

/* Watch before validation; the exit probe marks it before admission cleanup.
 * A failed post-check aborts startup without deleting an ambiguous map slot. */
static int live_seed_thread(struct bpf_map *map, struct bpf_map *watch,
                            const struct live_process *process, uint32_t tid)
{
    uint64_t exited = 0, ticks = 0;
    uint32_t ignored = 0;
    int watch_fd = bpf_map__fd(watch), result = 0;
    if (bpf_map_update_elem(watch_fd, &tid, &exited, BPF_NOEXIST)) return -1;
    if (live_stat(tid, &ignored, &ticks) || !live_same(process)
        || !live_thread_member(process->pid, tid, ticks)) goto done;
    result = live_seed_candidate(map, watch, process, tid, ticks);
done:
    if (bpf_map_delete_elem(watch_fd, &tid)) return -1;
    return result;
}

static int seed_live_tasks(struct bpf_object *object, uint32_t root_pid, uint64_t root_ticks)
{
    struct bpf_map *map = bpf_object__find_map_by_name(object, "admitted_tasks");
    struct bpf_map *watch = bpf_object__find_map_by_name(object, "snapshot_watch");
    struct live_process queue[8192] = { { .pid = root_pid, .ticks = root_ticks } };
    size_t count = 1;
    if (!map || !watch || bpf_map__value_size(map) != 16 || bpf_map__value_size(watch) != 8) return -1;
    for (size_t i = 0; i < count; i++) {
        struct live_process *process = &queue[i];
        if (!live_same(process)) { if (!i) return -1; continue; }
        char task_path[64];
        snprintf(task_path, sizeof(task_path), "/proc/%u/task", process->pid);
        DIR *tasks = opendir(task_path);
        if (!tasks) { if (!i) return -1; continue; }
        struct dirent *entry;
        int result = 0;
        while ((entry = readdir(tasks))) {
            char *end = NULL;
            unsigned long parsed = strtoul(entry->d_name, &end, 10);
            if (!*entry->d_name || !end || *end || !parsed || parsed > UINT32_MAX) continue;
            uint32_t tid = (uint32_t)parsed;
            int seeded = live_seed_thread(map, watch, process, tid);
            if (seeded < 0) { result = -1; break; }
            if (!seeded) continue;
            char children_path[96];
            snprintf(children_path, sizeof(children_path), "/proc/%u/task/%u/children", process->pid, tid);
            FILE *children = fopen(children_path, "re");
            if (!children) continue;
            unsigned child;
            while (fscanf(children, "%u", &child) == 1) {
                uint32_t parent = 0;
                uint64_t child_ticks = 0;
                if (live_stat(child, &parent, &child_ticks) || parent != process->pid || !live_same(process)) continue;
                bool found = false;
                for (size_t j = 0; j < count; j++) if (queue[j].pid == child) found = true;
                if (!found) {
                    if (count == sizeof(queue) / sizeof(queue[0])) { result = -1; break; }
                    queue[count++] = (struct live_process){ child, process->pid, child_ticks, process->ticks };
                }
            }
            fclose(children);
            if (result) break;
        }
        closedir(tasks);
        if (result || (!i && !live_same(process))) return -1;
    }
    return 0;
}
#endif
