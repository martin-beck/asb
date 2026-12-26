/* Test-only producer: kernel-observed caller, not authenticated operation ownership. */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

struct marker { __u64 attempt_hi, attempt_lo, ordinal, operation, phase, generation, leader_generation, monotonic_ns; __u32 pid, tid; };
struct lifetime { __u64 generation, operation; };
struct lifecycle { __u64 kind, parent_generation, generation, operation, monotonic_ns; __u32 parent_tid, tid; };
struct { __uint(type, BPF_MAP_TYPE_RINGBUF); __uint(max_entries, 4096); } events SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, __u64); } drops SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 128); __type(key, __u32); __type(value, struct lifetime); } tasks SEC(".maps");
static __always_inline void lost(void) { __u32 key=0; __u64 *v=bpf_map_lookup_elem(&drops,&key);if(v)__sync_fetch_and_add(v,1); }

SEC("uprobe") int BPF_KPROBE(replay_marker, __u64 attempt_hi, __u64 attempt_lo, __u64 ordinal, __u64 operation, __u64 phase)
{
    struct task_struct *task = (void *)bpf_get_current_task_btf();
    struct marker *event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) {
        __u32 key = 0; __u64 *count = bpf_map_lookup_elem(&drops, &key);
        if (count) __sync_fetch_and_add(count, 1);
        return 0;
    }
    __u64 id = bpf_get_current_pid_tgid();
    __u32 tid=(__u32)id;
    struct lifetime *known=bpf_map_lookup_elem(&tasks,&tid);
    if (known && known->generation==BPF_CORE_READ(task,start_boottime)) {
        if (phase==1) known->operation=operation;
        else if (phase==2 && known->operation==operation) known->operation=0;
    }
    event->attempt_hi = attempt_hi; event->attempt_lo = attempt_lo; event->ordinal = ordinal;
    event->operation = operation; event->phase = phase;
    event->generation = BPF_CORE_READ(task, start_boottime);
    event->leader_generation = BPF_CORE_READ(task, group_leader, start_boottime);
    event->monotonic_ns = bpf_ktime_get_ns();
    event->pid = id >> 32; event->tid = (__u32)id;
    bpf_ringbuf_submit(event, 0);
    return 0;
}
SEC("tp_btf/sched_process_fork") int BPF_PROG(replay_fork,struct task_struct *parent,struct task_struct *child)
{
    __u32 p=BPF_CORE_READ(parent,pid),c=BPF_CORE_READ(child,pid);
    struct lifetime *known=bpf_map_lookup_elem(&tasks,&p);
    __u64 pg=BPF_CORE_READ(parent,start_boottime),cg=BPF_CORE_READ(child,start_boottime);
    if(!known)return 0;
    if(!pg || !cg || known->generation!=pg){lost();return 0;}
    struct lifecycle *event=bpf_ringbuf_reserve(&events,sizeof(*event),0);
    if(!event){lost();return 0;}
    struct lifetime next={.generation=cg,.operation=known->operation};
    if(bpf_map_update_elem(&tasks,&c,&next,BPF_NOEXIST)){lost();bpf_ringbuf_discard(event,0);return 0;}
    event->kind=1;event->parent_generation=pg;event->generation=cg;event->operation=next.operation;
    event->monotonic_ns=bpf_ktime_get_ns();event->parent_tid=p;event->tid=c;
    bpf_ringbuf_submit(event,0);return 0;
}
SEC("tp_btf/sched_process_exit") int BPF_PROG(replay_exit,struct task_struct *task)
{
    __u32 tid=BPF_CORE_READ(task,pid);struct lifetime *known=bpf_map_lookup_elem(&tasks,&tid);
    if(!known)return 0;
    __u64 generation=BPF_CORE_READ(task,start_boottime);
    if(!generation || known->generation!=generation){lost();return 0;}
    struct lifecycle *event=bpf_ringbuf_reserve(&events,sizeof(*event),0);
    if(!event){lost();return 0;}
    event->kind=2;event->parent_generation=0;event->generation=generation;event->operation=known->operation;
    event->monotonic_ns=bpf_ktime_get_ns();event->parent_tid=0;event->tid=tid;
    if(bpf_map_delete_elem(&tasks,&tid))lost();
    bpf_ringbuf_submit(event,0);return 0;
}
char LICENSE[] SEC("license") = "GPL";
