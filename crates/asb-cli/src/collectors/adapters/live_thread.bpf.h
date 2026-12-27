#ifndef ASB_LIVE_THREAD_BPF_H
#define ASB_LIVE_THREAD_BPF_H

struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 1); __type(key, __u32); __type(value, __u64); } snapshot_watch SEC(".maps");

static __always_inline void mark_snapshot_exit(__u32 tid)
{
    __u64 *exited = bpf_map_lookup_elem(&snapshot_watch, &tid);
    if (exited) __sync_fetch_and_add(exited, 1);
}

/* Caller supplies ASB_LIVE_IDENTITY, ASB_LIVE_TICKS and ASB_LIVE_FAILURE. */
static __always_inline int promote_live_thread(struct task_struct *task)
{
    __u32 zero = 0;
    __u64 *live = bpf_map_lookup_elem(&live_attach, &zero);
    if (!live || !*live || !task) return 0;
    /* PF_EXITING is set before sched_process_exit removes admission. */
    __u32 flags = 0;
    if (BPF_CORE_READ_INTO(&flags, task, flags) || (flags & 0x00000004)) return 0;
    __u32 tid = BPF_CORE_READ(task, pid), tgid = BPF_CORE_READ(task, tgid);
    if (!tid || !tgid || tid == tgid) return 0;
    struct task_struct *leader = BPF_CORE_READ(task, group_leader);
    if (!leader || BPF_CORE_READ(leader, pid) != tgid || BPF_CORE_READ(leader, tgid) != tgid) return 0;
    struct ASB_LIVE_IDENTITY *known = bpf_map_lookup_elem(&admitted_tasks, &tgid);
    if (!known) return 0;
    /* A remote task could exit between validation and insertion. */
    if (task != (struct task_struct *)bpf_get_current_task_btf()) {
        ASB_LIVE_FAILURE(); return 0;
    }
    __u64 leader_ticks = ASB_LIVE_TICKS(leader), task_ticks = ASB_LIVE_TICKS(task);
    struct ASB_LIVE_IDENTITY *root = bpf_map_lookup_elem(&root_task, &zero);
    if (!leader_ticks || !task_ticks || !root || known->tgid != tgid || known->start_ticks != leader_ticks ||
        (root->tgid == tgid && root->start_ticks != leader_ticks)) {
        ASB_LIVE_FAILURE(); return 0;
    }
    struct ASB_LIVE_IDENTITY identity = { .tgid = tgid, .pad = 0, .start_ticks = task_ticks };
    if (bpf_map_update_elem(&admitted_tasks, &tid, &identity, BPF_NOEXIST)) {
        struct ASB_LIVE_IDENTITY *existing = bpf_map_lookup_elem(&admitted_tasks, &tid);
        if (!existing || existing->tgid != tgid || existing->start_ticks != task_ticks) {
            ASB_LIVE_FAILURE(); return 0;
        }
    }
    return 1;
}
#endif
