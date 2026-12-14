/* AppArmor CO-RE transport; wire layout is specified in apparmor_core.c. */
#include "vmlinux.h"
#include "apparmor_hooks.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#define MAX_DEPTH 8
struct lifetime { __u32 tgid, pad; __u64 start_ticks; };
struct depth_key { __u32 tid, pad; __u64 start_ticks; __u16 id, reserved; __u32 zero; };
struct pending_key { struct depth_key task; __u32 depth, pad; };
struct pending {
    __u64 entry_ns; __u32 pid, tid; __u64 start_ticks;
    __u16 operation, flags; __u32 pad; __u64 values[4];
};
struct event {
    __u16 hook_id; __s16 outcome; __u32 pid, tid, pad;
    __u64 start_ticks, entry_ns, exit_ns;
    __u16 operation, flags; __u32 reserved; __u64 values[4];
};
struct integrity { __u64 ring_drops, correlation_overflows, unmatched_entries, lifecycle_gaps, reader_truncations, reserved; };
struct { __uint(type, BPF_MAP_TYPE_RINGBUF); __uint(max_entries, 1 << 20); } events SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, struct lifetime); } root_task SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, __u64); } clock_hz SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 8192); __type(key, __u32); __type(value, struct lifetime); } admitted_tasks SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 32768); __type(key, struct depth_key); __type(value, __u32); } depths SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 65536); __type(key, struct pending_key); __type(value, struct pending); } inflight SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, struct integrity); } integrity SEC(".maps");
static __always_inline struct integrity *stats(void) { __u32 zero = 0; return bpf_map_lookup_elem(&integrity, &zero); }
#define LOSS(field) do { struct integrity *s = stats(); if (s) __sync_fetch_and_add(&s->field, 1); } while (0)
static __always_inline __u64 ticks(struct task_struct *task)
{
    __u32 zero = 0; __u64 *hz = bpf_map_lookup_elem(&clock_hz, &zero);
    if (!hz || !*hz || !task) return 0;
    __u64 ns = BPF_CORE_READ(task, start_boottime);
    return ns / 1000000000ULL * *hz + ns % 1000000000ULL * *hz / 1000000000ULL;
}
static __always_inline int custody(struct lifetime *actor)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tid = (__u32)pid_tgid, zero = 0;
    struct lifetime *root = bpf_map_lookup_elem(&root_task, &zero);
    struct lifetime *known = bpf_map_lookup_elem(&admitted_tasks, &tid);
    if (!root || !known) return 0;
    actor->tgid = pid_tgid >> 32;
    actor->start_ticks = ticks((void *)bpf_get_current_task_btf());
    return actor->start_ticks && known->tgid == actor->tgid && known->start_ticks == actor->start_ticks
        && (tid != root->tgid || (root->tgid == actor->tgid && root->start_ticks == actor->start_ticks));
}
static __always_inline int enter(__u16 id)
{
    struct lifetime actor = {};
    if (!custody(&actor)) return 0;
    struct depth_key key = { .tid = (__u32)bpf_get_current_pid_tgid(), .start_ticks = actor.start_ticks, .id = id };
    __u32 *old = bpf_map_lookup_elem(&depths, &key);
    __u32 next = old ? *old + 1 : 1;
    if (!next || bpf_map_update_elem(&depths, &key, &next, BPF_ANY)) { LOSS(correlation_overflows); return 0; }
    if (next > MAX_DEPTH) { LOSS(correlation_overflows); return 0; }
    struct pending_key pair = { .task = key, .depth = next };
    struct pending value = { .entry_ns = bpf_ktime_get_ns(), .pid = actor.tgid,
                             .tid = key.tid, .start_ticks = actor.start_ticks };
    if (bpf_map_update_elem(&inflight, &pair, &value, BPF_NOEXIST)) LOSS(correlation_overflows);
    return 0;
}
static __always_inline int leave(__u16 id, __s64 result, __u16 flags)
{
    struct lifetime actor = {};
    if (!custody(&actor)) return 0;
    struct depth_key key = { .tid = (__u32)bpf_get_current_pid_tgid(), .start_ticks = actor.start_ticks, .id = id };
    __u32 *depth = bpf_map_lookup_elem(&depths, &key);
    if (!depth || !*depth) { LOSS(unmatched_entries); return 0; }
    __u32 current = *depth;
    if (current <= MAX_DEPTH) {
        struct pending_key pair = { .task = key, .depth = current };
        struct pending *value = bpf_map_lookup_elem(&inflight, &pair);
        if (!value) LOSS(unmatched_entries);
        else {
            struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
            if (!e) LOSS(ring_drops);
            else {
                __builtin_memset(e, 0, sizeof(*e));
                e->hook_id = id; e->operation = value->operation;
                e->flags = flags | value->flags;
                e->pid = value->pid; e->tid = value->tid; e->start_ticks = value->start_ticks;
                e->entry_ns = value->entry_ns; e->exit_ns = bpf_ktime_get_ns();
                if (id) {
                    e->values[0] = result;
                    if (result < -32768 || result > 32767) e->flags |= 8;
                    else e->outcome = result;
                } else {
                    __builtin_memcpy(e->values, value->values, sizeof(e->values));
                }
                bpf_ringbuf_submit(e, 0);
            }
            bpf_map_delete_elem(&inflight, &pair);
        }
    }
    if (current == 1) bpf_map_delete_elem(&depths, &key);
    else { __u32 previous = current - 1; if (bpf_map_update_elem(&depths, &key, &previous, BPF_EXIST)) LOSS(correlation_overflows); }
    return 0;
}
SEC("kprobe.multi") int apparmor_enter(struct pt_regs *ctx)
{
    __u64 cookie = bpf_get_attach_cookie(ctx);
    if (cookie && cookie <= APPARMOR_HOOK_COUNT) return enter(cookie);
    return 0;
}
/* void functions have no return value: the generated bitmap marks them. */
SEC("kretprobe.multi") int apparmor_exit(struct pt_regs *ctx)
{
    __u64 cookie = bpf_get_attach_cookie(ctx);
    if (!cookie || cookie > APPARMOR_HOOK_COUNT) return 0;
    __u32 index = cookie - 1;
    __u16 is_void = (apparmor_void_bits[index / 8] >> (index % 8)) & 1;
    __s64 result = (__s32)PT_REGS_RC(ctx);
    return leave(cookie, is_void ? 0 : result, is_void ? 4 : 0);
}
/* FNV-1a over a complete, bounded kernel string; never emit a partial hash. */
static __noinline __u64 hash_kernel(const char *text)
{
    if (!text) return 0;
    __u64 hash = 14695981039346656037ULL;
    for (int i = 0; i < 128; i++) {
        char byte = 0;
        if (bpf_probe_read_kernel(&byte, 1, text + i)) return 0;
        if (!byte) return hash;
        hash = (hash ^ (__u8)byte) * 1099511628211ULL;
    }
    return 0;
}
SEC("kprobe.multi") int apparmor_audit(struct pt_regs *ctx)
{
    struct lifetime actor = {};
    if (!custody(&actor)) return 0;
    enter(0);
    struct depth_key key = { .tid = (__u32)bpf_get_current_pid_tgid(), .start_ticks = actor.start_ticks };
    __u32 *depth = bpf_map_lookup_elem(&depths, &key);
    if (!depth || !*depth || *depth > MAX_DEPTH) return 0;
    struct pending_key pair = { .task = key, .depth = *depth };
    struct pending *value = bpf_map_lookup_elem(&inflight, &pair);
    if (!value) return 0;
    struct apparmor_audit_data *ad = (void *)PT_REGS_PARM2(ctx);
    value->operation = 1;
    value->values[0] = (__u32)PT_REGS_PARM1(ctx);
    if (ad) {
        value->values[0] |= (__u64)BPF_CORE_READ(ad, class) << 32;
        value->values[1] = (__u64)BPF_CORE_READ(ad, request) | ((__u64)BPF_CORE_READ(ad, denied) << 32);
        value->values[2] = hash_kernel(BPF_CORE_READ(ad, op));
        value->values[3] = hash_kernel(BPF_CORE_READ(ad, name));
    }
    if (!value->values[2]) value->flags |= 1;
    if (!value->values[3]) value->flags |= 2;
    return 0;
}
SEC("kretprobe.multi") int apparmor_audit_exit(struct pt_regs *ctx)
{
    (void)ctx;
    return leave(0, 0, 0);
}
SEC("tp_btf/sched_process_fork") int BPF_PROG(apparmor_fork, struct task_struct *parent, struct task_struct *child)
{
    __u32 parent_tid = BPF_CORE_READ(parent, pid), child_tid = BPF_CORE_READ(child, pid);
    struct lifetime *known = bpf_map_lookup_elem(&admitted_tasks, &parent_tid);
    if (!known || !child_tid) return 0;
    if (known->tgid != BPF_CORE_READ(parent, tgid) || known->start_ticks != ticks(parent)) { LOSS(lifecycle_gaps); return 0; }
    struct lifetime next = { .tgid = BPF_CORE_READ(child, tgid), .start_ticks = ticks(child) };
    if (!next.start_ticks || bpf_map_update_elem(&admitted_tasks, &child_tid, &next, BPF_ANY)) LOSS(lifecycle_gaps);
    return 0;
}
SEC("tp_btf/sched_process_exit") int BPF_PROG(apparmor_task_exit, struct task_struct *task)
{
    __u32 tid = BPF_CORE_READ(task, pid);
    struct lifetime *known = bpf_map_lookup_elem(&admitted_tasks, &tid);
    if (known) {
        if (known->tgid != BPF_CORE_READ(task, tgid) || known->start_ticks != ticks(task)) LOSS(lifecycle_gaps);
        bpf_map_delete_elem(&admitted_tasks, &tid);
    }
    return 0;
}
char LICENSE[] SEC("license") = "GPL";
