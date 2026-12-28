/* AppArmor CO-RE transport; wire layout is specified in apparmor_core.c. */
#include "vmlinux.h"
#include "apparmor_hooks.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#define MAX_DEPTH 8
_Static_assert(APPARMOR_HOOK_COUNT <= 128, "AppArmor hook cookie mask is too small");
struct lifetime { __u32 tgid, pad; __u64 start_ticks; };
struct depth_key { __u32 tid, pad; __u64 start_ticks; __u16 id, reserved; __u32 zero; };
struct pending_key { struct depth_key task; __u32 depth, pad; };
struct pending {
    __u64 entry_ns; __u32 pid, tid; __u64 start_ticks, start_boottime_ns, process_start_boottime_ns;
    __u16 operation, flags; __u32 pad; __u64 values[4];
    char audit_op[32], audit_name[256];
    __u32 profile_status, profile_mode;
    char profile_name[128], profile_namespace[128];
};
struct event {
    __u16 hook_id; __s16 outcome; __u32 pid, tid, pad;
    __u64 start_ticks, entry_ns, exit_ns;
    __u16 operation, flags; __u32 reserved; __u64 values[4];
    char audit_op[32], audit_name[256];
    __u32 profile_status, profile_mode;
    char profile_name[128], profile_namespace[128];
    __u64 start_boottime_ns;
    __u64 process_start_boottime_ns;
};
struct compact_event {
    __u16 hook_id; __s16 outcome; __u32 pid, tid, pad;
    __u64 start_ticks, entry_ns, exit_ns;
    __u16 operation, flags; __u32 reserved; __u64 values[4];
    __u64 start_boottime_ns, process_start_boottime_ns;
};
struct fork_event {
    __u32 parent_tgid, parent_tid, child_tgid, child_tid;
    __u64 parent_start_ticks, child_start_ticks, fork_ns;
    __u64 parent_start_boottime_ns, child_start_boottime_ns;
};
struct exit_event {
    __u32 tgid, tid;
    __u64 start_ticks, start_boottime_ns, process_start_boottime_ns, exit_ns;
};
struct integrity { __u64 ring_drops, correlation_overflows, unmatched_entries, lifecycle_gaps, reader_truncations, reserved; };
struct correlation_causes { __u64 depth_update, depth_limit, pending_insert, pending_lookup, depth_decrement; };
struct boundary_control { __u64 sequence; };
struct boundary_marker { __u64 kind, sequence; };
/* A bounded burst reserve; loss remains fatal even when this fills. */
struct { __uint(type, BPF_MAP_TYPE_RINGBUF); __uint(max_entries, 1 << 25); } events SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, struct lifetime); } root_task SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, __u64); } clock_hz SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, __u64); } apparmor_audit_pre SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, __u64); } unqualified_returns SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, __u64); } live_attach SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, __u64); } root_seen SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 8192); __type(key, __u32); __type(value, struct lifetime); } admitted_tasks SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 32768); __type(key, struct depth_key); __type(value, __u32); } depths SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 65536); __type(key, struct pending_key); __type(value, struct pending); } inflight SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, struct pending); } empty_pending SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, struct integrity); } integrity SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, struct correlation_causes); } correlation_causes SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, APPARMOR_HOOK_COUNT + 1); __type(key, __u32); __type(value, __u64); } depth_limit_hooks SEC(".maps");

/* Loaded only for the experimental opt-in boundary channel; no hook is attached. */
SEC("syscall") int apparmor_boundary_marker(struct boundary_control *ctx)
{
    if (!ctx->sequence) return 1;
    struct boundary_marker *marker = bpf_ringbuf_reserve(&events, sizeof(*marker), 0);
    if (!marker) return 2;
    marker->kind = 0x4153424dULL;
    marker->sequence = ctx->sequence;
    bpf_ringbuf_submit(marker, 0);
    return 0;
}
static __always_inline struct integrity *stats(void) { __u32 zero = 0; return bpf_map_lookup_elem(&integrity, &zero); }
#define LOSS(field) do { struct integrity *s = stats(); if (s) __sync_fetch_and_add(&s->field, 1); } while (0)
#define CORRELATION_LOSS(field) do { __u32 key = 0; struct correlation_causes *c = bpf_map_lookup_elem(&correlation_causes, &key); LOSS(correlation_overflows); if (c) __sync_fetch_and_add(&c->field, 1); } while (0)
static __always_inline __u64 ticks(struct task_struct *task)
{
    __u32 zero = 0; __u64 *hz = bpf_map_lookup_elem(&clock_hz, &zero);
    if (!hz || !*hz || !task) return 0;
    __u64 ns = BPF_CORE_READ(task, start_boottime);
    return ns / 1000000000ULL * *hz + ns % 1000000000ULL * *hz / 1000000000ULL;
}
#define ASB_LIVE_IDENTITY lifetime
#define ASB_LIVE_TICKS(task) ticks(task)
#define ASB_LIVE_FAILURE() LOSS(lifecycle_gaps)
#include "live_thread.bpf.h"
static __always_inline int custody(struct lifetime *actor)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tid = (__u32)pid_tgid, zero = 0;
    struct lifetime *root = bpf_map_lookup_elem(&root_task, &zero);
    struct lifetime *known = bpf_map_lookup_elem(&admitted_tasks, &tid);
    if (!known && promote_live_thread((void *)bpf_get_current_task_btf()))
        known = bpf_map_lookup_elem(&admitted_tasks, &tid);
    if (!root || !known) return 0;
    actor->tgid = pid_tgid >> 32;
    actor->start_ticks = ticks((void *)bpf_get_current_task_btf());
    if (!actor->start_ticks || known->tgid != actor->tgid || known->start_ticks != actor->start_ticks
        || (tid == root->tgid && (root->tgid != actor->tgid || root->start_ticks != actor->start_ticks))) {
        LOSS(lifecycle_gaps);
        return 0;
    }
    if (tid == root->tgid) {
        __u64 *seen = bpf_map_lookup_elem(&root_seen, &zero);
        if (!seen) { LOSS(lifecycle_gaps); return 0; }
        __sync_fetch_and_add(seen, 1);
    }
    return 1;
}
struct replay_marker {
    __u64 tag, attempt_hi, attempt_lo, ordinal, operation, phase;
    __u64 generation, leader_generation, monotonic_ns;
    __u32 pid, tid;
};
struct replay_launch {
    __u64 tag, version, attempt_hi, attempt_lo, ordinal, operation;
    __u64 child_namespace_pid, child_start_ticks, parent_generation, parent_leader_generation, monotonic_ns;
    __u32 pid, tid;
};
struct replay_child {
    __u64 tag, version, attempt_hi, attempt_lo, ordinal, operation;
    __u64 generation, leader_generation, monotonic_ns;
    __u32 pid, tid;
};
struct replay_nonce { __u64 tag, version, attempt_hi, attempt_lo, ordinal, operation, nonce; __u64 generation, leader_generation, monotonic_ns; __u32 pid, tid; };
SEC("uprobe") int BPF_KPROBE(apparmor_replay_parent_nonce, __u64 hi, __u64 lo,
                             __u64 ordinal, __u64 operation, __u64 nonce)
{
    struct lifetime actor = {};
    if (!custody(&actor) || !nonce) return 0;
    struct task_struct *task = (void *)bpf_get_current_task_btf();
    __u64 generation = BPF_CORE_READ(task, start_boottime);
    __u64 leader = BPF_CORE_READ(task, group_leader, start_boottime);
    if (!generation || !leader) { LOSS(lifecycle_gaps); return 0; }
    struct replay_nonce *proof = bpf_ringbuf_reserve(&events, sizeof(*proof), 0);
    if (!proof) { LOSS(ring_drops); return 0; }
    proof->tag=0x41534250ULL; proof->version=1; proof->attempt_hi=hi; proof->attempt_lo=lo;
    proof->ordinal=ordinal; proof->operation=operation; proof->nonce=nonce;
    proof->generation=generation; proof->leader_generation=leader;
    proof->monotonic_ns=bpf_ktime_get_ns(); proof->pid=actor.tgid; proof->tid=(__u32)bpf_get_current_pid_tgid();
    bpf_ringbuf_submit(proof, 0); return 0;
}
SEC("uprobe") int BPF_KPROBE(apparmor_replay_child, __u64 hi, __u64 lo,
                             __u64 ordinal, __u64 operation, __u64 nonce)
{
    struct lifetime actor = {};
    if (!custody(&actor)) return 0;
    struct task_struct *task = (void *)bpf_get_current_task_btf();
    __u64 generation = BPF_CORE_READ(task, start_boottime);
    __u64 leader = BPF_CORE_READ(task, group_leader, start_boottime);
    if (!generation || !leader) { LOSS(lifecycle_gaps); return 0; }
    struct replay_child *event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) { LOSS(ring_drops); return 0; }
    event->tag=0x41534243ULL; event->version=1; event->attempt_hi=hi; event->attempt_lo=lo;
    event->ordinal=ordinal; event->operation=operation; event->generation=generation;
    event->leader_generation=leader; event->monotonic_ns=bpf_ktime_get_ns();
    event->pid=actor.tgid; event->tid=(__u32)bpf_get_current_pid_tgid();
    bpf_ringbuf_submit(event, 0);
    if (nonce) {
        struct replay_nonce *proof = bpf_ringbuf_reserve(&events, sizeof(*proof), 0);
        if (!proof) { LOSS(ring_drops); return 0; }
        proof->tag=0x4153424eULL; proof->version=1; proof->attempt_hi=hi; proof->attempt_lo=lo;
        proof->ordinal=ordinal; proof->operation=operation; proof->nonce=nonce;
        proof->generation=generation; proof->leader_generation=leader;
        proof->monotonic_ns=bpf_ktime_get_ns(); proof->pid=actor.tgid; proof->tid=(__u32)bpf_get_current_pid_tgid();
        bpf_ringbuf_submit(proof, 0);
    }
    return 0;
}
SEC("uprobe") int BPF_KPROBE(apparmor_replay_launch, __u64 attempt_hi, __u64 attempt_lo,
                             __u64 ordinal, __u64 operation, __u64 child_pid, __u64 child_ticks)
{
    struct lifetime actor = {};
    if (!custody(&actor)) return 0;
    struct task_struct *task = (void *)bpf_get_current_task_btf();
    __u64 generation = BPF_CORE_READ(task, start_boottime);
    __u64 leader = BPF_CORE_READ(task, group_leader, start_boottime);
    if (!generation || !leader) { LOSS(lifecycle_gaps); return 0; }
    struct replay_launch *event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) { LOSS(ring_drops); return 0; }
    event->tag=0x4153424cULL; event->version=1; event->attempt_hi=attempt_hi; event->attempt_lo=attempt_lo;
    event->ordinal=ordinal; event->operation=operation; event->child_namespace_pid=child_pid;
    event->child_start_ticks=child_ticks; event->parent_generation=generation;
    event->parent_leader_generation=leader; event->monotonic_ns=bpf_ktime_get_ns();
    event->pid=actor.tgid; event->tid=(__u32)bpf_get_current_pid_tgid();
    bpf_ringbuf_submit(event, 0); return 0;
}
SEC("uprobe") int BPF_KPROBE(apparmor_replay_marker, __u64 attempt_hi, __u64 attempt_lo,
                             __u64 ordinal, __u64 operation, __u64 phase)
{
    struct lifetime actor = {};
    if (!custody(&actor)) return 0;
    struct task_struct *task = (void *)bpf_get_current_task_btf();
    __u64 generation = BPF_CORE_READ(task, start_boottime);
    __u64 leader = BPF_CORE_READ(task, group_leader, start_boottime);
    if (!generation || !leader) { LOSS(lifecycle_gaps); return 0; }
    struct replay_marker *event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) { LOSS(ring_drops); return 0; }
    event->tag = 0x41534252ULL; event->attempt_hi = attempt_hi; event->attempt_lo = attempt_lo;
    event->ordinal = ordinal; event->operation = operation; event->phase = phase;
    event->generation = generation; event->leader_generation = leader;
    event->monotonic_ns = bpf_ktime_get_ns(); event->pid = actor.tgid;
    event->tid = (__u32)bpf_get_current_pid_tgid();
    bpf_ringbuf_submit(event, 0);
    return 0;
}
static __always_inline int enter(__u16 id)
{
    struct lifetime actor = {};
    if (!custody(&actor)) return 0;
    struct depth_key key = { .tid = (__u32)bpf_get_current_pid_tgid(), .start_ticks = actor.start_ticks, .id = id };
    __u32 *old = bpf_map_lookup_elem(&depths, &key);
    __u32 next = old ? *old + 1 : 1;
    if (!next || bpf_map_update_elem(&depths, &key, &next, BPF_ANY)) { CORRELATION_LOSS(depth_update); return 0; }
    if (next > MAX_DEPTH) {
        __u32 hook = id;
        __u64 *count = bpf_map_lookup_elem(&depth_limit_hooks, &hook);
        CORRELATION_LOSS(depth_limit);
        if (count) __sync_fetch_and_add(count, 1);
        return 0;
    }
    struct pending_key pair = { .task = key, .depth = next };
    __u32 zero = 0;
    struct pending *empty = bpf_map_lookup_elem(&empty_pending, &zero);
    if (!empty || bpf_map_update_elem(&inflight, &pair, empty, BPF_NOEXIST)) { CORRELATION_LOSS(pending_insert); return 0; }
    struct pending *value = bpf_map_lookup_elem(&inflight, &pair);
    if (!value) { CORRELATION_LOSS(pending_lookup); return 0; }
    value->entry_ns = bpf_ktime_get_ns();
    value->pid = actor.tgid;
    value->tid = key.tid;
    value->start_ticks = actor.start_ticks;
    value->start_boottime_ns = BPF_CORE_READ((struct task_struct *)bpf_get_current_task_btf(), start_boottime);
    value->process_start_boottime_ns = BPF_CORE_READ((struct task_struct *)bpf_get_current_task_btf(), group_leader, start_boottime);
    if (!value->start_boottime_ns || !value->process_start_boottime_ns) { LOSS(lifecycle_gaps); bpf_map_delete_elem(&inflight, &pair); return 0; }
    return 0;
}
static __always_inline int leave(__u16 id, __s64 result, __u16 flags)
{
    struct lifetime actor = {};
    if (!custody(&actor)) return 0;
    struct depth_key key = { .tid = (__u32)bpf_get_current_pid_tgid(), .start_ticks = actor.start_ticks, .id = id };
    __u32 *depth = bpf_map_lookup_elem(&depths, &key);
    if (!depth || !*depth) {
        __u32 zero = 0;
        __u64 *live = bpf_map_lookup_elem(&live_attach, &zero);
        if (!live || !*live) LOSS(unmatched_entries);
        return 0;
    }
    __u32 current = *depth;
    if (current <= MAX_DEPTH) {
        struct pending_key pair = { .task = key, .depth = current };
        struct pending *value = bpf_map_lookup_elem(&inflight, &pair);
        if (!value) LOSS(unmatched_entries);
        else if (value->start_boottime_ns != BPF_CORE_READ((struct task_struct *)bpf_get_current_task_btf(), start_boottime)) LOSS(lifecycle_gaps);
        else if (value->operation != 2 && id) {
            struct compact_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
            if (!e) LOSS(ring_drops);
            else {
                __builtin_memset(e, 0, sizeof(*e));
                e->hook_id = id; e->operation = value->operation;
                e->flags = flags | value->flags;
                e->pid = value->pid; e->tid = value->tid; e->start_ticks = value->start_ticks;
                e->start_boottime_ns = value->start_boottime_ns;
                e->process_start_boottime_ns = value->process_start_boottime_ns;
                e->entry_ns = value->entry_ns; e->exit_ns = bpf_ktime_get_ns();
                e->values[0] = result;
                if (result < -32768 || result > 32767) e->flags |= 8;
                else e->outcome = result;
                bpf_ringbuf_submit(e, 0);
            }
        } else if (value->operation != 2) {
            struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
            if (!e) LOSS(ring_drops);
            else {
                __builtin_memset(e, 0, sizeof(*e));
                e->hook_id = id; e->operation = value->operation;
                e->flags = flags | value->flags;
                e->pid = value->pid; e->tid = value->tid; e->start_ticks = value->start_ticks;
                e->start_boottime_ns = value->start_boottime_ns;
                e->process_start_boottime_ns = value->process_start_boottime_ns;
                e->entry_ns = value->entry_ns; e->exit_ns = bpf_ktime_get_ns();
                if (id) {
                    e->values[0] = result;
                    if (result < -32768 || result > 32767) e->flags |= 8;
                    else e->outcome = result;
                } else {
                    __builtin_memcpy(e->values, value->values, sizeof(e->values));
                    __builtin_memcpy(e->audit_op, value->audit_op, sizeof(e->audit_op));
                    __builtin_memcpy(e->audit_name, value->audit_name, sizeof(e->audit_name));
                    e->profile_status = value->profile_status;
                    e->profile_mode = value->profile_mode;
                    __builtin_memcpy(e->profile_name, value->profile_name, sizeof(e->profile_name));
                    __builtin_memcpy(e->profile_namespace, value->profile_namespace, sizeof(e->profile_namespace));
                }
                bpf_ringbuf_submit(e, 0);
            }
        }
        bpf_map_delete_elem(&inflight, &pair);
    }
    if (current == 1) bpf_map_delete_elem(&depths, &key);
    else { __u32 previous = current - 1; if (bpf_map_update_elem(&depths, &key, &previous, BPF_EXIST)) CORRELATION_LOSS(depth_decrement); }
    return 0;
}
static __always_inline int apparmor_hook_enter(struct pt_regs *ctx)
{
    __u64 cookie = bpf_get_attach_cookie(ctx);
    if (cookie && cookie <= APPARMOR_HOOK_COUNT) return enter(cookie);
    return 0;
}
/* void functions have no return value: the generated bitmap marks them. */
static __always_inline int apparmor_hook_exit(struct pt_regs *ctx)
{
    __u64 cookie = bpf_get_attach_cookie(ctx);
    if (!cookie || cookie > APPARMOR_HOOK_COUNT) return 0;
    /* Mask after the bounds check for older verifiers that lose 32-bit bounds
     * when subtracting one from a checked 64-bit cookie. */
    __u32 index = (cookie - 1) & 127;
    __u32 byte = index >> 3;
    if (byte >= sizeof(apparmor_void_bits)) return 0;
    __u16 is_void = (apparmor_void_bits[byte] >> (index & 7)) & 1;
    __u32 zero = 0;
    __u64 *unqualified = bpf_map_lookup_elem(&unqualified_returns, &zero);
    if (unqualified && *unqualified) is_void = 1;
    __s64 result = (__s32)PT_REGS_RC(ctx);
    return leave(cookie, is_void ? 0 : result, is_void ? 4 : 0);
}
SEC("kprobe.multi") int apparmor_enter(struct pt_regs *ctx)
{
    return apparmor_hook_enter(ctx);
}
SEC("kretprobe.multi") int apparmor_exit(struct pt_regs *ctx)
{
    return apparmor_hook_exit(ctx);
}
SEC("kprobe") int apparmor_enter_single(struct pt_regs *ctx) { return apparmor_hook_enter(ctx); }
SEC("kretprobe") int apparmor_exit_single(struct pt_regs *ctx) { return apparmor_hook_exit(ctx); }
#ifndef ASB_NO_AUDIT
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
    /* Track unrelated nested calls to pair their returns correctly. */
    value->operation = 2;
    __u32 zero = 0;
    __u64 *expected = bpf_map_lookup_elem(&apparmor_audit_pre, &zero);
    if (!expected || !*expected || (__u64)PT_REGS_PARM2(ctx) != *expected) return 0;
    struct apparmor_audit_data *ad = (void *)((char *)PT_REGS_PARM1(ctx) - __builtin_offsetof(struct apparmor_audit_data, common));
    value->operation = 1;
    if (ad) {
        value->values[0] = (__u32)BPF_CORE_READ(ad, type);
        value->values[0] |= (__u64)BPF_CORE_READ(ad, class) << 32;
        value->values[1] = (__u64)BPF_CORE_READ(ad, request) | ((__u64)BPF_CORE_READ(ad, denied) << 32);
        value->values[2] = hash_kernel(BPF_CORE_READ(ad, op));
        value->values[3] = hash_kernel(BPF_CORE_READ(ad, name));
        const char *op = BPF_CORE_READ(ad, op);
        const char *name = BPF_CORE_READ(ad, name);
        long op_size = op ? bpf_probe_read_kernel_str(value->audit_op, sizeof(value->audit_op), op) : 0;
        long name_size = name ? bpf_probe_read_kernel_str(value->audit_name, sizeof(value->audit_name), name) : 0;
        if (op && (op_size <= 0 || op_size >= sizeof(value->audit_op))) value->flags |= 16;
        if (name && (name_size <= 0 || name_size >= sizeof(value->audit_name))) value->flags |= 32;
        /* Compound or unreadable labels are explicitly unknown. */
        struct aa_label *label = BPF_CORE_READ(ad, subj_label);
        struct aa_profile *profile = NULL;
        int size = 0;
        long label_flags = 0;
        if (label && !BPF_CORE_READ_INTO(&size, label, size) && size == 1 &&
            !BPF_CORE_READ_INTO(&label_flags, label, flags) && (label_flags & 0x200) && !(label_flags & (0x800 | 0x2000)) &&
            !bpf_core_read(&profile, sizeof(profile), &label->profile[0]) && profile &&
            label == (void *)((char *)profile + bpf_core_field_offset(struct aa_profile, label))) {
            const char *profile_name = BPF_CORE_READ(profile, base.hname);
            struct aa_ns *ns = BPF_CORE_READ(profile, ns);
            const char *ns_name = ns ? BPF_CORE_READ(ns, base.hname) : NULL;
            long mode = 0;
            long name_len = profile_name ? bpf_probe_read_kernel_str(value->profile_name, sizeof(value->profile_name), profile_name) : 0;
            long ns_len = ns_name ? bpf_probe_read_kernel_str(value->profile_namespace, sizeof(value->profile_namespace), ns_name) : 0;
            if (name_len > 1 && name_len < sizeof(value->profile_name) && ns_len > 1 && ns_len < sizeof(value->profile_namespace) &&
                !BPF_CORE_READ_INTO(&mode, profile, mode) && mode >= 0 && mode <= 0xffffffffL) {
                value->profile_status = 1;
                value->profile_mode = mode;
            }
        }
    }
    if (!value->values[2]) value->flags |= 1;
    if (!value->values[3]) value->flags |= 2;
    return 0;
}
SEC("kretprobe.multi") int apparmor_audit_exit(struct pt_regs *ctx)
{
    (void)ctx;
    struct lifetime actor = {};
    if (!custody(&actor)) return 0;
    struct depth_key key = { .tid = (__u32)bpf_get_current_pid_tgid(), .start_ticks = actor.start_ticks };
    if (!bpf_map_lookup_elem(&depths, &key)) return 0;
    return leave(0, 0, 0);
}
#endif
SEC("tp_btf/sched_process_fork") int BPF_PROG(apparmor_fork, struct task_struct *parent, struct task_struct *child)
{
    __u32 parent_tid = BPF_CORE_READ(parent, pid), child_tid = BPF_CORE_READ(child, pid);
    struct lifetime *known = bpf_map_lookup_elem(&admitted_tasks, &parent_tid);
    if (!known && promote_live_thread(parent)) known = bpf_map_lookup_elem(&admitted_tasks, &parent_tid);
    if (!known || !child_tid) return 0;
    if (known->tgid != BPF_CORE_READ(parent, tgid) || known->start_ticks != ticks(parent)) { LOSS(lifecycle_gaps); return 0; }
    struct lifetime previous = *known;
    struct lifetime next = { .tgid = BPF_CORE_READ(child, tgid), .start_ticks = ticks(child) };
    __u64 parent_start = BPF_CORE_READ(parent, start_boottime);
    __u64 child_start = BPF_CORE_READ(child, start_boottime);
    if (!next.start_ticks || !parent_start || !child_start) { LOSS(lifecycle_gaps); return 0; }
    /* Reserve before admission so later child records cannot precede this fork. */
    struct fork_event *event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) { LOSS(ring_drops); return 0; }
    __u64 fork_ns = bpf_ktime_get_ns();
    if (bpf_map_update_elem(&admitted_tasks, &child_tid, &next, BPF_NOEXIST)) {
        __u32 zero = 0;
        __u64 *live = bpf_map_lookup_elem(&live_attach, &zero);
        struct lifetime *existing = bpf_map_lookup_elem(&admitted_tasks, &child_tid);
        if (!live || !*live || !existing || existing->tgid != next.tgid || existing->start_ticks != next.start_ticks) {
            LOSS(lifecycle_gaps); bpf_ringbuf_discard(event, 0); return 0;
        }
    }
    event->parent_tgid = previous.tgid;
    event->parent_tid = parent_tid;
    event->child_tgid = next.tgid;
    event->child_tid = child_tid;
    event->parent_start_ticks = previous.start_ticks;
    event->child_start_ticks = next.start_ticks;
    event->fork_ns = fork_ns;
    event->parent_start_boottime_ns = parent_start;
    event->child_start_boottime_ns = child_start;
    bpf_ringbuf_submit(event, 0);
    return 0;
}
static __always_inline void check_prepare_exec(struct task_struct *task)
{
    __u32 tid = BPF_CORE_READ(task, pid), tgid = BPF_CORE_READ(task, tgid);
    /* Observe before de_thread changes identity; leave admission untouched. */
    if (tid != tgid && (bpf_map_lookup_elem(&admitted_tasks, &tid) || promote_live_thread(task)))
        LOSS(lifecycle_gaps);
}
SEC("tp_btf/sched_prepare_exec") int BPF_PROG(apparmor_prepare_exec, struct task_struct *task, struct linux_binprm *bprm)
{
    (void)bprm;
    check_prepare_exec(task);
    return 0;
}
SEC("kprobe/begin_new_exec") int BPF_KPROBE(apparmor_prepare_exec_fallback)
{
    check_prepare_exec((struct task_struct *)bpf_get_current_task_btf());
    return 0;
}
static __noinline void settle_task_hooks(__u32 tid, __u64 start_ticks)
{
    for (__u16 hook = 0; hook <= APPARMOR_HOOK_COUNT; hook++) {
        struct depth_key key = { .tid = tid, .start_ticks = start_ticks, .id = hook };
        __u32 *depth = bpf_map_lookup_elem(&depths, &key);
        if (!depth) continue;
        /* Avoid nested bounded-loop verifier explosion on older kernels. */
#pragma clang loop unroll(full)
        for (__u32 level = 1; level <= MAX_DEPTH; level++) {
            struct pending_key pair = { .task = key, .depth = level };
            if (!bpf_map_delete_elem(&inflight, &pair)) LOSS(unmatched_entries);
        }
        bpf_map_delete_elem(&depths, &key);
    }
}
/* Ordinary tracepoint dispatch disables preemption around this callback;
 * tp_btf can suppress overlapping callbacks for the same program and CPU. */
SEC("tracepoint/sched/sched_process_exit") int apparmor_task_exit(void *ctx)
{
    (void)ctx;
    struct task_struct *task = (void *)bpf_get_current_task_btf();
    __u32 tid = BPF_CORE_READ(task, pid);
    mark_snapshot_exit(tid);
    struct lifetime *known = bpf_map_lookup_elem(&admitted_tasks, &tid);
    __u32 zero = 0;
    struct lifetime *root = bpf_map_lookup_elem(&root_task, &zero);
    if (known) {
        if (known->tgid != BPF_CORE_READ(task, tgid) || known->start_ticks != ticks(task)) {
            /* The slot identity differs; leave it untouched and invalidate capture. */
            LOSS(lifecycle_gaps);
            return 0;
        }
        if (root && tid == root->tgid && known->tgid == root->tgid && known->start_ticks == root->start_ticks) {
            __u64 *seen = bpf_map_lookup_elem(&root_seen, &zero);
            if (seen) __sync_fetch_and_add(seen, 1); else LOSS(lifecycle_gaps);
        }
        __u64 task_start = BPF_CORE_READ(task, start_boottime);
        __u64 process_start = BPF_CORE_READ(task, group_leader, start_boottime);
        __u64 exit_ns = bpf_ktime_get_ns();
        if (!task_start || !process_start || !exit_ns) {
            LOSS(lifecycle_gaps);
        } else {
            struct exit_event *event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
            if (!event) LOSS(ring_drops);
            else {
                event->tgid = known->tgid;
                event->tid = tid;
                event->start_ticks = known->start_ticks;
                event->start_boottime_ns = task_start;
                event->process_start_boottime_ns = process_start;
                event->exit_ns = exit_ns;
                bpf_ringbuf_submit(event, 0);
            }
        }
        /* Task exit settles any correlations whose returns were not observed. */
        settle_task_hooks(tid, known->start_ticks);
        bpf_map_delete_elem(&admitted_tasks, &tid);
    }
    return 0;
}
char LICENSE[] SEC("license") = "GPL";
