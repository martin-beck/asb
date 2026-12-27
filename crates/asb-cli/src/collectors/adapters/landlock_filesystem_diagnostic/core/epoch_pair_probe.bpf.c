/* Opt-in guest fixture only: logical observations, not causal ownership. */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

struct epoch_pair_key { __u32 tid, pad; };
struct record { __u64 entry, exit; __s32 result; __u32 pad; };
struct counts { __u64 map_loss, unmatched, ring_loss; };
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, __u32); } target SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, __u64); } generation SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 64); __type(key, struct epoch_pair_key); __type(value, __u64); } inflight SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, struct counts); } failures SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_RINGBUF); __uint(max_entries, 4096); } events SEC(".maps");

#ifdef EPOCH_PAIR_KPROBE
SEC("kprobe/hook_file_open")
int BPF_KPROBE(pair_enter, struct file *file)
#else
SEC("fentry/hook_file_open")
int BPF_PROG(pair_enter, struct file *file)
#endif
{
    __u32 zero = 0, tid = (__u32)bpf_get_current_pid_tgid();
    __u32 *selected = bpf_map_lookup_elem(&target, &zero);
    __u64 *current = bpf_map_lookup_elem(&generation, &zero);
    struct counts *lost = bpf_map_lookup_elem(&failures, &zero);
    struct epoch_pair_key key = { .tid = tid };
    (void)file;
    if (!selected || *selected != tid || !current || !lost) return 0;
    __u64 epoch = *current;
    if (bpf_map_update_elem(&inflight, &key, &epoch, BPF_NOEXIST))
        __sync_fetch_and_add(&lost->map_loss, 1);
    return 0;
}

#ifdef EPOCH_PAIR_KPROBE
SEC("kretprobe/hook_file_open")
int BPF_KRETPROBE(pair_exit, int result)
#else
SEC("fexit/hook_file_open")
int BPF_PROG(pair_exit, struct file *file, int result)
#endif
{
    __u32 zero = 0, tid = (__u32)bpf_get_current_pid_tgid();
    __u32 *selected = bpf_map_lookup_elem(&target, &zero);
    __u64 *current = bpf_map_lookup_elem(&generation, &zero);
    struct counts *lost = bpf_map_lookup_elem(&failures, &zero);
    struct epoch_pair_key key = { .tid = tid };
#ifndef EPOCH_PAIR_KPROBE
    (void)file;
#endif
    if (!selected || *selected != tid || !current || !lost) return 0;
    __u64 *entry = bpf_map_lookup_elem(&inflight, &key);
    if (!entry) { __sync_fetch_and_add(&lost->unmatched, 1); return 0; }
    struct record *event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (event) {
        event->entry = *entry;
        event->exit = *current;
        event->result = result;
        event->pad = 0;
        bpf_ringbuf_submit(event, 0);
    } else __sync_fetch_and_add(&lost->ring_loss, 1);
    bpf_map_delete_elem(&inflight, &key);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
