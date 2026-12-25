/* Test-only producer: kernel-observed caller, not authenticated operation ownership. */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

struct marker { __u64 attempt, operation, phase, generation, leader_generation, monotonic_ns; __u32 pid, tid; };
struct { __uint(type, BPF_MAP_TYPE_RINGBUF); __uint(max_entries, 4096); } events SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, __u64); } drops SEC(".maps");

SEC("uprobe") int BPF_KPROBE(replay_marker, __u64 attempt, __u64 operation, __u64 phase)
{
    struct task_struct *task = (void *)bpf_get_current_task_btf();
    struct marker *event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) {
        __u32 key = 0; __u64 *count = bpf_map_lookup_elem(&drops, &key);
        if (count) __sync_fetch_and_add(count, 1);
        return 0;
    }
    __u64 id = bpf_get_current_pid_tgid();
    event->attempt = attempt; event->operation = operation; event->phase = phase;
    event->generation = BPF_CORE_READ(task, start_boottime);
    event->leader_generation = BPF_CORE_READ(task, group_leader, start_boottime);
    event->monotonic_ns = bpf_ktime_get_ns();
    event->pid = id >> 32; event->tid = (__u32)id;
    bpf_ringbuf_submit(event, 0);
    return 0;
}
char LICENSE[] SEC("license") = "GPL";
