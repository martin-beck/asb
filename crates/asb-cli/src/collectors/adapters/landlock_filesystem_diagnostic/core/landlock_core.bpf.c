/* CO-RE transport seed: paired Landlock hook evidence, no paths or argv. */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

struct pending { __u64 entry_ns; __u32 pid; __u32 tid; };
struct event { __u16 hook_id; __s16 outcome; __u32 pid; __u32 tid; __u32 pad; __u64 start_ticks; __u64 entry_ns; __u64 exit_ns; __u64 reserved; };
struct integrity { __u64 ring_drops; __u64 correlation_overflows; __u64 unmatched_entries; __u64 lifecycle_gaps; __u64 reader_truncations; };

struct { __uint(type, BPF_MAP_TYPE_RINGBUF); __uint(max_entries, 1 << 24); } events SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, __u32); } root_tgid SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 8192); __type(key, __u32); __type(value, __u8); } admitted_tgids SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 8192); __type(key, __u64); __type(value, struct pending); } inflight SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, struct integrity); } integrity SEC(".maps");

static __always_inline struct integrity *receipt(void) { __u32 index = 0; return bpf_map_lookup_elem(&integrity, &index); }

SEC("tp_btf/sched_process_fork")
int BPF_PROG(landlock_admit_fork, struct task_struct *parent, struct task_struct *child)
{
    __u32 parent_tgid = BPF_CORE_READ(parent, tgid);
    __u32 child_tgid = BPF_CORE_READ(child, tgid);
    __u8 *admitted = bpf_map_lookup_elem(&admitted_tgids, &parent_tgid);
    if (admitted && child_tgid) {
        __u8 one = 1;
        bpf_map_update_elem(&admitted_tgids, &child_tgid, &one, BPF_ANY);
    }
    return 0;
}

SEC("tp_btf/sched_process_exit")
int BPF_PROG(landlock_release_exit, struct task_struct *task)
{
    __u32 tgid = BPF_CORE_READ(task, tgid);
    __u32 pid = BPF_CORE_READ(task, pid);
    if (tgid == pid) bpf_map_delete_elem(&admitted_tgids, &tgid);
    return 0;
}

SEC("fentry/hook_file_open")
int BPF_PROG(landlock_file_open_enter, void *file)
{
    __u64 key = bpf_get_current_pid_tgid();
    __u32 index = 0, *root = bpf_map_lookup_elem(&root_tgid, &index);
    __u32 tgid = key >> 32;
    if (!root || (tgid != *root && !bpf_map_lookup_elem(&admitted_tgids, &tgid))) return 0;
    struct pending value = { .entry_ns = bpf_ktime_get_ns(), .pid = key >> 32, .tid = (__u32)key };
    if (bpf_map_update_elem(&inflight, &key, &value, BPF_ANY)) {
        struct integrity *stats = receipt(); if (stats) __sync_fetch_and_add(&stats->correlation_overflows, 1);
    }
    return 0;
}

SEC("fexit/hook_file_open")
int BPF_PROG(landlock_file_open_exit, void *file, int result)
{
    __u64 key = bpf_get_current_pid_tgid();
    __u32 index = 0, *root = bpf_map_lookup_elem(&root_tgid, &index);
    __u32 tgid = key >> 32;
    if (!root || (tgid != *root && !bpf_map_lookup_elem(&admitted_tgids, &tgid))) return 0;
    struct pending *pending = bpf_map_lookup_elem(&inflight, &key);
    if (!pending) { struct integrity *stats = receipt(); if (stats) __sync_fetch_and_add(&stats->unmatched_entries, 1); return 0; }
    struct event *event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (event) {
        event->hook_id = 5; /* inventory-stable file_open slot */
        event->outcome = result;
        event->pid = pending->pid;
        event->tid = pending->tid;
        event->start_ticks = 0; /* loader supplies task-lifetime qualification in the completed object */
        event->entry_ns = pending->entry_ns;
        event->exit_ns = bpf_ktime_get_ns();
        event->reserved = 0;
        bpf_ringbuf_submit(event, 0);
    } else { struct integrity *stats = receipt(); if (stats) __sync_fetch_and_add(&stats->ring_drops, 1); }
    bpf_map_delete_elem(&inflight, &key);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
