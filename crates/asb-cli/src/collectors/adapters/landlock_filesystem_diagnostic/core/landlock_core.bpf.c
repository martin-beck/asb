/*
 * CO-RE transport for the reviewed Landlock ABI 12 implementation matrix.
 *
 * The program retains only numeric hook/task/clock data.  It never reads a
 * path, command line, prompt, or user memory.  A userspace reader owns the
 * fixed frame protocol and will reject any non-zero receipt counter.
 */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

struct fown_struct___asb { struct file *file; } __attribute__((preserve_access_index));
struct ns_common___asb { unsigned int ns_type; } __attribute__((preserve_access_index));

#define MAX_DEPTH 8
#define DIAGNOSTIC_HOOKS 39
#define UNMATCHED_NO_DEPTH 0
#define UNMATCHED_NO_PENDING 1
#define UNMATCHED_EXIT_CLEANUP 2
#define UNMATCHED_CAUSES 3
#define ROOT_SLOT 0
#define OPERATION_NONE 0
#define OPERATION_CAPABILITY 1
#define OPERATION_NAMESPACE 2
#define OPERATION_OPEN 3
#define OPERATION_IOCTL 4
#define OPERATION_TRUNCATE 5
#define OPERATION_NETWORK_BIND 6
#define OPERATION_NETWORK_CONNECT 7
#define OPERATION_NETWORK_SEND 8
#define OPERATION_MAKE 9
#define OPERATION_REMOVE 10
#define OPERATION_REFER 11
#define OPERATION_TOPOLOGY 12
#define OPERATION_RESOLVE_UNIX 13
#define OPERATION_CAPSET 14
#define OPERATION_MMAP_ADDRESS 15
#define OPERATION_MEMORY_RESERVE 16
#define OPERATION_PTRACE_ACCESS 17
#define OPERATION_PTRACE_TRACEME 18
#define OPERATION_SIGNAL 19
#define OPERATION_ABSTRACT_UNIX_STREAM 20
#define OPERATION_ABSTRACT_UNIX_DGRAM 21
#define OPERATION_ASYNC_SIGNAL 22
#define OPERATION_NAMESPACE_COPY 23
#define ASB_COPY_NAMESPACE_FLAGS 0x6e020080ULL
#define NETWORK_ADDRESS_PRESENT (1ULL << 0)
#define ASB_AF_INET 2
#define ASB_AF_INET6 10

struct task_lifetime {
    __u32 tgid, pad;
    __u64 start_ticks;
};
/* Versioned separately from hook records; identities use full kernel generations. */
struct lifecycle_event {
    __u32 kind, parent_tgid, parent_tid, child_tgid, child_tid, reserved;
    __u64 parent_start_ticks, child_start_ticks;
    __u64 parent_start_boottime_ns, child_start_boottime_ns;
    __u64 parent_process_start_boottime_ns, child_process_start_boottime_ns;
    __u64 timestamp_ns;
};
struct file_owner {
    struct bpf_spin_lock lock;
    __u32 active;
    __u32 pid;
    __u32 tid;
    __u64 start_ticks;
    __u64 registered_ns;
    __u64 start_boottime_ns;
    __u64 process_start_boottime_ns;
    __u64 sequence;
    __u64 delivery_high_water_ns;
};
struct time_base {
    __u64 ticks_per_second;
};
struct mmap_minimum {
    __u64 value;
    __u64 known;
};
struct depth_key {
    __u32 tid;
    __u32 reserved0;
    __u64 start_ticks;
    __u16 hook_id;
    __u16 reserved1;
    __u32 reserved2;
};
struct pending_key {
    __u32 tid;
    __u32 reserved0;
    __u64 start_ticks;
    __u16 hook_id;
    __u8 depth;
    __u8 reserved1;
    __u32 reserved2;
};
struct pending {
    __u64 entry_ns;
    __u32 pid;
    __u32 tid;
    __u16 operation;
    __u16 flags;
    __u32 reserved;
    __u64 actor_start_ticks;
    __u64 values[4];
    __u64 actor_start_boottime_ns;
    __u64 actor_process_start_boottime_ns;
    __u64 delivery_start_boottime_ns;
    __u64 owner_file_key;
    __u64 owner_sequence;
};
struct event {
    __u16 hook_id;
    __s16 outcome;
    __u32 pid;
    __u32 tid;
    __u32 pad;
    __u64 start_ticks;
    __u64 entry_ns;
    __u64 exit_ns;
    __u16 operation;
    __u16 flags;
    __u32 reserved;
    __u64 values[4];
    __u64 start_boottime_ns;
    __u64 process_start_boottime_ns;
};
struct integrity {
    __u64 ring_drops;
    __u64 correlation_overflows;
    __u64 unmatched_entries;
    __u64 lifecycle_gaps;
    __u64 reader_truncations;
    __u64 lifecycle_causes[9];
};

/* Optional userspace-invoked marker. It shares the event ring but does not
 * gate hooks or establish causal turn ownership. */
struct boundary_control { __u64 sequence; };
struct boundary_marker { __u64 kind; __u64 sequence; };

#define LIFECYCLE_IDENTITY_MISMATCH 0
#define LIFECYCLE_FORK_MISSING_START 1
#define LIFECYCLE_FORK_MAP_UPDATE 2
#define LIFECYCLE_FORK_PARENT_MISMATCH 5
#define LIFECYCLE_AMBIGUOUS_EXEC 6
#define LIFECYCLE_GENERATION_MISMATCH 7
#define LIFECYCLE_OWNER_RACE 8

struct { __uint(type, BPF_MAP_TYPE_RINGBUF); __uint(max_entries, 1 << 20); } events SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, struct task_lifetime); } root_task SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, struct time_base); } time_base SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, __u64); } live_attach SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, struct mmap_minimum); } mmap_minimum SEC(".maps");
/* Selected from the running kernel's BTF by the userspace loader. */
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, __u32); } capability_layout SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 8192); __type(key, __u32); __type(value, struct task_lifetime); } admitted_tasks SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 32768); __type(key, struct depth_key); __type(value, __u8); } depths SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 65536); __type(key, struct pending_key); __type(value, struct pending); } inflight SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 8192); __type(key, __u64); __type(value, struct file_owner); } file_owners SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, struct integrity); } integrity SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, DIAGNOSTIC_HOOKS * UNMATCHED_CAUSES); __type(key, __u32); __type(value, __u64); } unmatched_detail SEC(".maps");

SEC("syscall")
int landlock_boundary_marker(struct boundary_control *ctx)
{
    if (!ctx->sequence) return 1;
    struct boundary_marker *marker = bpf_ringbuf_reserve(&events, sizeof(*marker), 0);
    if (!marker) return 2;
    marker->kind = 0x4153424dULL;
    marker->sequence = ctx->sequence;
    bpf_ringbuf_submit(marker, 0);
    return 0;
}

static __always_inline struct integrity *receipt(void)
{
    __u32 index = ROOT_SLOT;
    return bpf_map_lookup_elem(&integrity, &index);
}

static __always_inline void unmatched(__u32 hook, __u32 cause)
{
    struct integrity *stats = receipt();
    if (stats) __sync_fetch_and_add(&stats->unmatched_entries, 1);
    if (hook >= DIAGNOSTIC_HOOKS || cause >= UNMATCHED_CAUSES) return;
    __u32 index = cause * DIAGNOSTIC_HOOKS + hook;
    __u64 *count = bpf_map_lookup_elem(&unmatched_detail, &index);
    if (count) __sync_fetch_and_add(count, 1);
}

static __always_inline void lifecycle_failure(__u32 cause)
{
    struct integrity *stats = receipt();
    if (stats) {
        __sync_fetch_and_add(&stats->lifecycle_gaps, 1);
        if (cause < 9) __sync_fetch_and_add(&stats->lifecycle_causes[cause], 1);
    }
}

static __always_inline __u64 task_start_ticks(struct task_struct *task)
{
    __u32 index = ROOT_SLOT;
    struct time_base *base = bpf_map_lookup_elem(&time_base, &index);
    if (!base || !base->ticks_per_second)
        return 0;
    /* Loader and BPF use the same integer conversion from boot ns to ticks. */
    return (BPF_CORE_READ(task, start_boottime) / 1000000000ULL) * base->ticks_per_second
        + (BPF_CORE_READ(task, start_boottime) % 1000000000ULL) * base->ticks_per_second / 1000000000ULL;
}

#define ASB_LIVE_IDENTITY task_lifetime
#define ASB_LIVE_TICKS(task) task_start_ticks(task)
#define ASB_LIVE_FAILURE() lifecycle_failure(LIFECYCLE_IDENTITY_MISMATCH)
#include "live_thread.bpf.h"

static __always_inline int current_identity(struct task_lifetime *identity)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tgid = pid_tgid >> 32;
    __u32 tid = (__u32)pid_tgid;
    struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
    if (!task)
        return 0;
    identity->tgid = tgid;
    identity->start_ticks = task_start_ticks(task);
    return identity->start_ticks != 0;
}

static __always_inline int admitted_current(struct task_lifetime *identity)
{
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tid = (__u32)pid_tgid;
    __u32 index = ROOT_SLOT;
    struct task_lifetime *root;
    struct task_lifetime *admitted;
    admitted = bpf_map_lookup_elem(&admitted_tasks, &tid);
    if (!admitted && promote_live_thread((void *)bpf_get_current_task_btf()))
        admitted = bpf_map_lookup_elem(&admitted_tasks, &tid);
    if (!admitted)
        return 0;
    if (!current_identity(identity)) {
        lifecycle_failure(LIFECYCLE_IDENTITY_MISMATCH);
        return 0;
    }
    root = bpf_map_lookup_elem(&root_task, &index);
    if (admitted->tgid != identity->tgid || admitted->start_ticks != identity->start_ticks
        || (root && tid == root->tgid && root->start_ticks != identity->start_ticks)) {
        lifecycle_failure(LIFECYCLE_IDENTITY_MISMATCH);
        return 0;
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
SEC("uprobe") int BPF_KPROBE(landlock_replay_parent_nonce, __u64 hi, __u64 lo,
                             __u64 ordinal, __u64 operation, __u64 nonce)
{
    struct task_lifetime actor = {};
    if (!admitted_current(&actor) || !nonce) return 0;
    struct task_struct *task = (void *)bpf_get_current_task_btf();
    __u64 generation = BPF_CORE_READ(task, start_boottime);
    __u64 leader = BPF_CORE_READ(task, group_leader, start_boottime);
    if (!generation || !leader) { lifecycle_failure(LIFECYCLE_IDENTITY_MISMATCH); return 0; }
    struct replay_nonce *proof = bpf_ringbuf_reserve(&events, sizeof(*proof), 0);
    if (!proof) { struct integrity *stats = receipt(); if (stats) __sync_fetch_and_add(&stats->ring_drops, 1); return 0; }
    proof->tag=0x41534250ULL; proof->version=1; proof->attempt_hi=hi; proof->attempt_lo=lo;
    proof->ordinal=ordinal; proof->operation=operation; proof->nonce=nonce;
    proof->generation=generation; proof->leader_generation=leader;
    proof->monotonic_ns=bpf_ktime_get_ns(); proof->pid=actor.tgid; proof->tid=(__u32)bpf_get_current_pid_tgid();
    bpf_ringbuf_submit(proof, 0); return 0;
}
SEC("uprobe") int BPF_KPROBE(landlock_replay_child, __u64 hi, __u64 lo,
                             __u64 ordinal, __u64 operation, __u64 nonce)
{
    struct task_lifetime actor = {};
    if (!admitted_current(&actor)) return 0;
    struct task_struct *task = (void *)bpf_get_current_task_btf();
    __u64 generation = BPF_CORE_READ(task, start_boottime);
    __u64 leader = BPF_CORE_READ(task, group_leader, start_boottime);
    if (!generation || !leader) { lifecycle_failure(LIFECYCLE_IDENTITY_MISMATCH); return 0; }
    struct replay_child *event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) { struct integrity *stats = receipt(); if (stats) __sync_fetch_and_add(&stats->ring_drops, 1); return 0; }
    event->tag=0x41534243ULL; event->version=1; event->attempt_hi=hi; event->attempt_lo=lo;
    event->ordinal=ordinal; event->operation=operation; event->generation=generation;
    event->leader_generation=leader; event->monotonic_ns=bpf_ktime_get_ns();
    event->pid=actor.tgid; event->tid=(__u32)bpf_get_current_pid_tgid();
    bpf_ringbuf_submit(event, 0);
    if (nonce) {
        struct replay_nonce *proof = bpf_ringbuf_reserve(&events, sizeof(*proof), 0);
        if (!proof) { struct integrity *stats = receipt(); if (stats) __sync_fetch_and_add(&stats->ring_drops, 1); return 0; }
        proof->tag=0x4153424eULL; proof->version=1; proof->attempt_hi=hi; proof->attempt_lo=lo;
        proof->ordinal=ordinal; proof->operation=operation; proof->nonce=nonce;
        proof->generation=generation; proof->leader_generation=leader;
        proof->monotonic_ns=bpf_ktime_get_ns(); proof->pid=actor.tgid; proof->tid=(__u32)bpf_get_current_pid_tgid();
        bpf_ringbuf_submit(proof, 0);
    }
    return 0;
}
SEC("uprobe") int BPF_KPROBE(landlock_replay_launch, __u64 attempt_hi, __u64 attempt_lo,
                             __u64 ordinal, __u64 operation, __u64 child_pid, __u64 child_ticks)
{
    struct task_lifetime actor = {};
    if (!admitted_current(&actor)) return 0;
    struct task_struct *task = (void *)bpf_get_current_task_btf();
    __u64 generation = BPF_CORE_READ(task, start_boottime);
    __u64 leader = BPF_CORE_READ(task, group_leader, start_boottime);
    if (!generation || !leader) { lifecycle_failure(LIFECYCLE_IDENTITY_MISMATCH); return 0; }
    struct replay_launch *event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) { struct integrity *stats = receipt(); if (stats) __sync_fetch_and_add(&stats->ring_drops, 1); return 0; }
    event->tag=0x4153424cULL; event->version=1; event->attempt_hi=attempt_hi; event->attempt_lo=attempt_lo;
    event->ordinal=ordinal; event->operation=operation; event->child_namespace_pid=child_pid;
    event->child_start_ticks=child_ticks; event->parent_generation=generation;
    event->parent_leader_generation=leader; event->monotonic_ns=bpf_ktime_get_ns();
    event->pid=actor.tgid; event->tid=(__u32)bpf_get_current_pid_tgid();
    bpf_ringbuf_submit(event, 0); return 0;
}
SEC("uprobe") int BPF_KPROBE(landlock_replay_marker, __u64 attempt_hi, __u64 attempt_lo,
                             __u64 ordinal, __u64 operation, __u64 phase)
{
    struct task_lifetime actor = {};
    if (!admitted_current(&actor)) return 0;
    struct task_struct *task = (void *)bpf_get_current_task_btf();
    __u64 generation = BPF_CORE_READ(task, start_boottime);
    __u64 leader = BPF_CORE_READ(task, group_leader, start_boottime);
    if (!generation || !leader) { lifecycle_failure(LIFECYCLE_IDENTITY_MISMATCH); return 0; }
    struct replay_marker *event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
    if (!event) { struct integrity *stats = receipt(); if (stats) __sync_fetch_and_add(&stats->ring_drops, 1); return 0; }
    event->tag = 0x41534252ULL; event->attempt_hi = attempt_hi; event->attempt_lo = attempt_lo;
    event->ordinal = ordinal; event->operation = operation; event->phase = phase;
    event->generation = generation; event->leader_generation = leader;
    event->monotonic_ns = bpf_ktime_get_ns(); event->pid = actor.tgid;
    event->tid = (__u32)bpf_get_current_pid_tgid();
    bpf_ringbuf_submit(event, 0);
    return 0;
}

static __always_inline int enter_hook(__u16 hook_id, __u16 operation, __u64 value0,
                                      __u64 value1, __u64 value2, __u64 value3)
{
    struct task_lifetime identity = {};
    struct depth_key depth_key = {};
    struct pending_key key = {};
    struct pending pending = {};
    __u8 *depth;
    __u8 next;
    __u64 pid_tgid;

    if (!admitted_current(&identity))
        return 0;
    pid_tgid = bpf_get_current_pid_tgid();
    depth_key.tid = (__u32)pid_tgid;
    depth_key.start_ticks = identity.start_ticks;
    depth_key.hook_id = hook_id;
    depth = bpf_map_lookup_elem(&depths, &depth_key);
    next = depth ? *depth + 1 : 1;
    if (!next || next > MAX_DEPTH) {
        struct integrity *stats = receipt();
        if (stats) __sync_fetch_and_add(&stats->correlation_overflows, 1);
        return 0;
    }
    if (bpf_map_update_elem(&depths, &depth_key, &next, BPF_ANY)) {
        struct integrity *stats = receipt();
        if (stats) __sync_fetch_and_add(&stats->correlation_overflows, 1);
        return 0;
    }
    key.tid = depth_key.tid;
    key.start_ticks = identity.start_ticks;
    key.hook_id = hook_id;
    key.depth = next;
    pending.entry_ns = bpf_ktime_get_ns();
    pending.pid = identity.tgid;
    pending.tid = key.tid;
    pending.operation = operation;
    pending.actor_start_ticks = identity.start_ticks;
    pending.actor_start_boottime_ns = BPF_CORE_READ((struct task_struct *)bpf_get_current_task_btf(), start_boottime);
    pending.actor_process_start_boottime_ns = BPF_CORE_READ((struct task_struct *)bpf_get_current_task_btf(), group_leader, start_boottime);
    pending.delivery_start_boottime_ns = pending.actor_start_boottime_ns;
    if (!pending.actor_start_boottime_ns || !pending.actor_process_start_boottime_ns) {
        lifecycle_failure(LIFECYCLE_GENERATION_MISMATCH);
        bpf_map_delete_elem(&depths, &depth_key);
        return 0;
    }
    pending.values[0] = value0;
    pending.values[1] = value1;
    pending.values[2] = value2;
    pending.values[3] = value3;
    if (bpf_map_update_elem(&inflight, &key, &pending, BPF_NOEXIST)) {
        struct integrity *stats = receipt();
        if (stats) __sync_fetch_and_add(&stats->correlation_overflows, 1);
        bpf_map_delete_elem(&depths, &depth_key);
    }
    return 0;
}

static __always_inline int exit_hook(__u16 hook_id, __s16 outcome)
{
    struct task_lifetime identity = {};
    struct depth_key depth_key = {};
    struct pending_key key = {};
    struct pending *pending;
    __u8 *depth;
    __u64 pid_tgid;

    if (!admitted_current(&identity))
        return 0;
    pid_tgid = bpf_get_current_pid_tgid();
    depth_key.tid = (__u32)pid_tgid;
    depth_key.start_ticks = identity.start_ticks;
    depth_key.hook_id = hook_id;
    depth = bpf_map_lookup_elem(&depths, &depth_key);
    if (!depth || !*depth) {
        __u32 zero = 0;
        __u64 *live = bpf_map_lookup_elem(&live_attach, &zero);
        if (!live || !*live) unmatched(hook_id, UNMATCHED_NO_DEPTH);
        return 0;
    }
    key.tid = depth_key.tid;
    key.start_ticks = identity.start_ticks;
    key.hook_id = hook_id;
    key.depth = *depth;
    pending = bpf_map_lookup_elem(&inflight, &key);
    if (!pending) {
        unmatched(hook_id, UNMATCHED_NO_PENDING);
    } else if (pending->delivery_start_boottime_ns != BPF_CORE_READ((struct task_struct *)bpf_get_current_task_btf(), start_boottime)) {
        lifecycle_failure(LIFECYCLE_GENERATION_MISMATCH);
        bpf_map_delete_elem(&inflight, &key);
    } else {
        struct event *record = bpf_ringbuf_reserve(&events, sizeof(*record), 0);
        if (!record) {
            struct integrity *stats = receipt();
            if (stats) __sync_fetch_and_add(&stats->ring_drops, 1);
        } else {
            record->hook_id = hook_id;
            record->outcome = outcome;
            record->pid = pending->pid;
            record->tid = pending->tid;
            record->pad = 0;
            record->start_ticks = pending->actor_start_ticks;
            record->start_boottime_ns = pending->actor_start_boottime_ns;
            record->process_start_boottime_ns = pending->actor_process_start_boottime_ns;
            record->entry_ns = pending->entry_ns;
            record->exit_ns = bpf_ktime_get_ns();
            record->operation = pending->operation;
            record->flags = pending->flags;
            record->reserved = 0;
            record->values[0] = pending->values[0];
            record->values[1] = pending->values[1];
            record->values[2] = pending->values[2];
            record->values[3] = pending->values[3];
            bpf_ringbuf_submit(record, 0);
        }
        bpf_map_delete_elem(&inflight, &key);
    }
    if (*depth == 1)
        bpf_map_delete_elem(&depths, &depth_key);
    else {
        __u8 previous = *depth - 1;
        bpf_map_update_elem(&depths, &depth_key, &previous, BPF_ANY);
    }
    return 0;
}

static __always_inline int enter_async_signal(struct task_struct *target,
                                              struct fown_struct *fown)
{
    struct task_lifetime delivery = {};
    struct depth_key depth_key = {};
    struct pending_key key = {};
    struct pending pending = {};
    struct file_owner *owner;
    __u32 active = 0, raced = 0;
    struct file *file = fown ? BPF_CORE_READ((struct fown_struct___asb *)fown, file) : NULL;
    __u64 file_key = (__u64)file;
    __u64 delivery_ns = bpf_ktime_get_ns();
    __u8 *depth;
    __u8 next;
    __u64 pid_tgid;

    if (!file || !current_identity(&delivery))
        return 0;
    owner = bpf_map_lookup_elem(&file_owners, &file_key);
    if (!owner) return 0;
    bpf_spin_lock(&owner->lock);
    active = owner->active;
    if (!active && owner->pid) {
        raced = delivery_ns <= owner->registered_ns;
        if (delivery_ns > owner->delivery_high_water_ns)
            owner->delivery_high_water_ns = delivery_ns;
        pending.pid = owner->pid;
        pending.tid = owner->tid;
        pending.actor_start_ticks = owner->start_ticks;
        pending.actor_start_boottime_ns = owner->start_boottime_ns;
        pending.actor_process_start_boottime_ns = owner->process_start_boottime_ns;
        pending.values[1] = owner->registered_ns;
        pending.owner_sequence = owner->sequence;
    }
    bpf_spin_unlock(&owner->lock);
    if (active) { lifecycle_failure(LIFECYCLE_OWNER_RACE); return 0; }
    if (raced) { lifecycle_failure(LIFECYCLE_OWNER_RACE); return 0; }
    if (!pending.pid) return 0;
    pending.delivery_start_boottime_ns = BPF_CORE_READ((struct task_struct *)bpf_get_current_task_btf(), start_boottime);
    if (!pending.delivery_start_boottime_ns || !pending.actor_start_boottime_ns || !pending.actor_process_start_boottime_ns) {
        lifecycle_failure(LIFECYCLE_GENERATION_MISMATCH); return 0;
    }
    pending.owner_file_key = file_key;
    pid_tgid = bpf_get_current_pid_tgid();
    depth_key.tid = (__u32)pid_tgid;
    depth_key.start_ticks = delivery.start_ticks;
    depth_key.hook_id = 22;
    depth = bpf_map_lookup_elem(&depths, &depth_key);
    next = depth ? *depth + 1 : 1;
    if (!next || next > MAX_DEPTH || bpf_map_update_elem(&depths, &depth_key, &next, BPF_ANY)) {
        struct integrity *stats = receipt();
        if (stats) __sync_fetch_and_add(&stats->correlation_overflows, 1);
        return 0;
    }
    key.tid = depth_key.tid;
    key.start_ticks = delivery.start_ticks;
    key.hook_id = 22;
    key.depth = next;
    pending.entry_ns = delivery_ns;
    pending.operation = OPERATION_ASYNC_SIGNAL;
    /* The admitted actor is the setter, not necessarily the selected owner. */
    pending.values[0] = target && BPF_CORE_READ(target, tgid) == pending.pid;
    if (bpf_map_update_elem(&inflight, &key, &pending, BPF_NOEXIST)) {
        struct integrity *stats = receipt();
        if (stats) __sync_fetch_and_add(&stats->correlation_overflows, 1);
        bpf_map_delete_elem(&depths, &depth_key);
    }
    return 0;
}

static __always_inline int exit_async_signal(__s16 outcome)
{
    struct task_lifetime delivery = {};
    struct depth_key depth_key = {};
    struct pending_key key = {};
    struct pending *pending;
    struct file_owner *owner;
    __u32 changed = 0;
    __u8 *depth;
    __u64 pid_tgid;

    if (!current_identity(&delivery))
        return 0;
    pid_tgid = bpf_get_current_pid_tgid();
    depth_key.tid = (__u32)pid_tgid;
    depth_key.start_ticks = delivery.start_ticks;
    depth_key.hook_id = 22;
    depth = bpf_map_lookup_elem(&depths, &depth_key);
    if (!depth || !*depth)
        return 0;
    key.tid = depth_key.tid;
    key.start_ticks = delivery.start_ticks;
    key.hook_id = 22;
    key.depth = *depth;
    pending = bpf_map_lookup_elem(&inflight, &key);
    if (!pending) {
        unmatched(22, UNMATCHED_NO_PENDING);
    } else if (pending->delivery_start_boottime_ns != BPF_CORE_READ((struct task_struct *)bpf_get_current_task_btf(), start_boottime)) {
        lifecycle_failure(LIFECYCLE_GENERATION_MISMATCH);
        bpf_map_delete_elem(&inflight, &key);
    } else {
        owner = bpf_map_lookup_elem(&file_owners, &pending->owner_file_key);
        if (!owner) changed = 1;
        else {
            bpf_spin_lock(&owner->lock);
            changed = owner->active || owner->sequence != pending->owner_sequence;
            bpf_spin_unlock(&owner->lock);
        }
        if (changed) {
            lifecycle_failure(LIFECYCLE_OWNER_RACE);
            bpf_map_delete_elem(&inflight, &key);
            goto async_done;
        }
        struct event *record = bpf_ringbuf_reserve(&events, sizeof(*record), 0);
        if (!record) {
            struct integrity *stats = receipt();
            if (stats) __sync_fetch_and_add(&stats->ring_drops, 1);
        } else {
            record->hook_id = 22;
            record->outcome = outcome;
            record->pid = pending->pid;
            record->tid = pending->tid;
            record->pad = 0;
            record->start_ticks = pending->actor_start_ticks;
            record->start_boottime_ns = pending->actor_start_boottime_ns;
            record->process_start_boottime_ns = pending->actor_process_start_boottime_ns;
            record->entry_ns = pending->entry_ns;
            record->exit_ns = bpf_ktime_get_ns();
            record->operation = pending->operation;
            record->flags = 0;
            record->reserved = 0;
            record->values[0] = pending->values[0];
            record->values[1] = pending->values[1];
            record->values[2] = pending->values[2];
            record->values[3] = pending->values[3];
            bpf_ringbuf_submit(record, 0);
        }
        bpf_map_delete_elem(&inflight, &key);
    }
async_done:
    if (*depth == 1)
        bpf_map_delete_elem(&depths, &depth_key);
    else {
        __u8 previous = *depth - 1;
        bpf_map_update_elem(&depths, &depth_key, &previous, BPF_ANY);
    }
    return 0;
}

static __always_inline void release_task(struct task_struct *task)
{
    __u32 tid = BPF_CORE_READ(task, pid);
    mark_snapshot_exit(tid);
    __u32 tgid = BPF_CORE_READ(task, tgid);
    struct task_lifetime *identity = bpf_map_lookup_elem(&admitted_tasks, &tid);
    struct integrity *stats;
    __u64 start_ticks;
    __u64 generation, process_generation;
    struct lifecycle_event *record = 0;
    __u16 hook;

    if (!identity)
        return;
    start_ticks = task_start_ticks(task);
    if (!start_ticks || identity->tgid != tgid || identity->start_ticks != start_ticks) {
        /* The slot identity differs; leave it untouched and invalidate capture. */
        stats = receipt();
        if (stats) {
            __sync_fetch_and_add(&stats->lifecycle_gaps, 1);
            __sync_fetch_and_add(&stats->lifecycle_causes[LIFECYCLE_IDENTITY_MISMATCH], 1);
        }
        return;
    }
    generation = BPF_CORE_READ(task, start_boottime);
    process_generation = BPF_CORE_READ(task, group_leader, start_boottime);
    if (!generation || !process_generation) {
        lifecycle_failure(LIFECYCLE_GENERATION_MISMATCH);
    } else {
        record = bpf_ringbuf_reserve(&events, sizeof(*record), 0);
        if (!record) {
            stats = receipt();
            if (stats) __sync_fetch_and_add(&stats->ring_drops, 1);
        } else {
            *record = (struct lifecycle_event){
                .kind = 2, .child_tgid = tgid, .child_tid = tid,
                .child_start_ticks = start_ticks,
                .child_start_boottime_ns = generation,
                .child_process_start_boottime_ns = process_generation,
                .timestamp_ns = bpf_ktime_get_ns(),
            };
            bpf_ringbuf_submit(record, 0);
        }
    }
    /* Bounded cleanup makes task exit a settlement boundary, not a map leak. */
#pragma unroll
    for (hook = 1; hook <= 38; hook++) {
        struct depth_key depth_key = { .tid = tid, .start_ticks = start_ticks, .hook_id = hook };
        __u8 depth;
#pragma unroll
        for (depth = 1; depth <= MAX_DEPTH; depth++) {
            struct pending_key key = {
                .tid = tid, .start_ticks = start_ticks, .hook_id = hook, .depth = depth,
            };
            if (bpf_map_delete_elem(&inflight, &key) == 0) {
                unmatched(hook, UNMATCHED_EXIT_CLEANUP);
            }
        }
        bpf_map_delete_elem(&depths, &depth_key);
    }
    bpf_map_delete_elem(&admitted_tasks, &tid);
}

SEC("tp_btf/sched_process_fork")
int BPF_PROG(landlock_admit_fork, struct task_struct *parent, struct task_struct *child)
{
    __u32 parent_tid = BPF_CORE_READ(parent, pid);
    __u32 child_tid = BPF_CORE_READ(child, pid);
    struct task_lifetime *identity = bpf_map_lookup_elem(&admitted_tasks, &parent_tid);
    if (!identity && promote_live_thread(parent)) identity = bpf_map_lookup_elem(&admitted_tasks, &parent_tid);
    if (identity && child_tid) {
        if (identity->tgid != BPF_CORE_READ(parent, tgid) ||
            identity->start_ticks != task_start_ticks(parent)) {
            struct integrity *stats = receipt();
            if (stats) {
                __sync_fetch_and_add(&stats->lifecycle_gaps, 1);
                __sync_fetch_and_add(&stats->lifecycle_causes[LIFECYCLE_FORK_PARENT_MISMATCH], 1);
            }
            return 0;
        }
        struct task_lifetime child_identity = {
            .tgid = BPF_CORE_READ(child, tgid),
            .pad = 0,
            .start_ticks = task_start_ticks(child),
        };
        __u64 parent_generation = BPF_CORE_READ(parent, start_boottime);
        __u64 child_generation = BPF_CORE_READ(child, start_boottime);
        __u64 parent_process_generation = BPF_CORE_READ(parent, group_leader, start_boottime);
        __u64 child_process_generation = BPF_CORE_READ(child, group_leader, start_boottime);
        if (!child_identity.start_ticks) {
            struct integrity *stats = receipt();
            if (stats) {
                __sync_fetch_and_add(&stats->lifecycle_gaps, 1);
                __sync_fetch_and_add(&stats->lifecycle_causes[LIFECYCLE_FORK_MISSING_START], 1);
            }
        } else {
            struct lifecycle_event *record = 0;
            if (!parent_generation || !child_generation || !parent_process_generation ||
                !child_process_generation) {
                lifecycle_failure(LIFECYCLE_GENERATION_MISMATCH);
            } else {
                record = bpf_ringbuf_reserve(&events, sizeof(*record), 0);
                if (!record) {
                    struct integrity *stats = receipt();
                    if (stats) __sync_fetch_and_add(&stats->ring_drops, 1);
                }
            }
            if (record) *record = (struct lifecycle_event){
                .kind = 1, .parent_tgid = BPF_CORE_READ(parent, tgid), .parent_tid = parent_tid,
                .child_tgid = child_identity.tgid, .child_tid = child_tid,
                .parent_start_ticks = task_start_ticks(parent), .child_start_ticks = child_identity.start_ticks,
                .parent_start_boottime_ns = parent_generation, .child_start_boottime_ns = child_generation,
                .parent_process_start_boottime_ns = parent_process_generation,
                .child_process_start_boottime_ns = child_process_generation,
                .timestamp_ns = bpf_ktime_get_ns(),
            };
            if (bpf_map_update_elem(&admitted_tasks, &child_tid, &child_identity, BPF_NOEXIST)) {
                __u32 zero = 0;
                __u64 *live = bpf_map_lookup_elem(&live_attach, &zero);
                struct task_lifetime *existing = bpf_map_lookup_elem(&admitted_tasks, &child_tid);
                if (live && *live && existing && existing->tgid == child_identity.tgid &&
                    existing->start_ticks == child_identity.start_ticks) {
                    if (record) bpf_ringbuf_submit(record, 0);
                    return 0;
                }
                struct integrity *stats = receipt();
                if (stats) {
                    __sync_fetch_and_add(&stats->lifecycle_gaps, 1);
                    __sync_fetch_and_add(&stats->lifecycle_causes[LIFECYCLE_FORK_MAP_UPDATE], 1);
                }
                if (record) bpf_ringbuf_discard(record, 0);
                return 0;
            }
            if (record) bpf_ringbuf_submit(record, 0);
        }
    }
    return 0;
}

SEC("tp_btf/sched_process_exec")
int BPF_PROG(landlock_admit_exec, struct task_struct *task, __u32 old_pid, struct linux_binprm *bprm)
{
    __u32 tid = BPF_CORE_READ(task, pid);
    if (old_pid != tid) {
        struct task_lifetime *previous = bpf_map_lookup_elem(&admitted_tasks, &old_pid);
        /* Any matching slot could have been reused during de_thread. Do not
         * mutate it or claim completeness when its provenance is ambiguous. */
        if (previous) goto ambiguous;
        if (bpf_map_lookup_elem(&admitted_tasks, &tid)) {
ambiguous:;
            struct integrity *stats = receipt();
            if (stats) {
                __sync_fetch_and_add(&stats->lifecycle_gaps, 1);
                __sync_fetch_and_add(&stats->lifecycle_causes[LIFECYCLE_AMBIGUOUS_EXEC], 1);
            }
        }
        return 0;
    }
    struct task_lifetime *identity = bpf_map_lookup_elem(&admitted_tasks, &tid);
    if (!identity)
        return 0;
    /* A leader exec preserves this task's pid and start-tick identity. */
    return 0;
}

/* Ordinary tracepoint dispatch disables preemption around this callback;
 * tp_btf can suppress overlapping callbacks for the same program and CPU. */
SEC("tracepoint/sched/sched_process_exit")
int landlock_release_exit(void *ctx)
{
    (void)ctx;
    release_task((struct task_struct *)bpf_get_current_task_btf());
    return 0;
}

#define LANDLOCK_HOOK(name, id, ...) \
SEC("fentry/" #name) int BPF_PROG(landlock_##name##_enter) { return enter_hook(id, OPERATION_NONE, 0, 0, 0, 0); } \
SEC("fexit/" #name) int BPF_PROG(landlock_##name##_exit, __VA_ARGS__, int result) { return exit_hook(id, result); }

/* IDs are stable, inventory-ordered ABI-12 implementation hooks. */

SEC("fentry/hook_capable")
int BPF_PROG(landlock_hook_capable_enter, const struct cred *cred,
             struct user_namespace *ns, int cap, unsigned int opts)
{
    return enter_hook(28, OPERATION_CAPABILITY, (__u64)(__s64)cap, 0, 0, 0);
}

SEC("fexit/hook_capable")
int BPF_PROG(landlock_hook_capable_exit, const struct cred *cred,
             struct user_namespace *ns, int cap, unsigned int opts, int result)
{
    return exit_hook(28, result);
}

static __always_inline int capability_set(const kernel_cap_t *set, __u64 *result)
{
    __u32 zero = 0;
    __u32 *layout = bpf_map_lookup_elem(&capability_layout, &zero);
    __u32 low = 0, high = 0;

    if (!set || !layout) return 0;
    if (*layout == 1)
        return bpf_probe_read_kernel(result, sizeof(*result), set) == 0;
    if (*layout == 2 &&
        bpf_probe_read_kernel(&low, sizeof(low), (const char *)set) == 0 &&
        bpf_probe_read_kernel(&high, sizeof(high), (const char *)set + sizeof(low)) == 0) {
        *result = (__u64)low | ((__u64)high << 32);
        return 1;
    }
    return 0;
}

static __always_inline int enter_capset(__u16 hook, const struct cred *old,
                                         const kernel_cap_t *inheritable)
{
    __u64 requested = 0, previous = 0, permitted = 0;
    int known = old && capability_set(inheritable, &requested) &&
                capability_set(&old->cap_inheritable, &previous) &&
                capability_set(&old->cap_permitted, &permitted);
    /* The helper drops unreadable records and marks the capture incomplete. */
    return enter_hook(hook, OPERATION_CAPSET, requested, previous, permitted, known ? 0 : 1);
}

SEC("fentry/hook_capset")
int BPF_PROG(landlock_hook_capset_enter, struct cred *new, const struct cred *old,
             const kernel_cap_t *effective, const kernel_cap_t *inheritable,
             const kernel_cap_t *permitted)
{
    return enter_capset(29, old, inheritable);
}
SEC("fexit/hook_capset")
int BPF_PROG(landlock_hook_capset_exit, struct cred *new, const struct cred *old,
             const kernel_cap_t *effective, const kernel_cap_t *inheritable,
             const kernel_cap_t *permitted, int result)
{ return exit_hook(29, result); }

SEC("fentry/hook_mmap_addr")
int BPF_PROG(landlock_hook_mmap_addr_enter, unsigned long addr)
{
    __u32 index = ROOT_SLOT;
    struct mmap_minimum *minimum = bpf_map_lookup_elem(&mmap_minimum, &index);
    return enter_hook(30, OPERATION_MMAP_ADDRESS, addr,
                      minimum ? minimum->value : 0,
                      minimum ? minimum->known : 0, 0);
}
SEC("fexit/hook_mmap_addr")
int BPF_PROG(landlock_hook_mmap_addr_exit, unsigned long addr, int result)
{ return exit_hook(30, result); }

SEC("fentry/hook_vm_enough_memory")
int BPF_PROG(landlock_hook_vm_enough_memory_enter, struct mm_struct *mm, long pages)
{ return enter_hook(31, OPERATION_MEMORY_RESERVE, pages, 0, 0, 0); }
SEC("fexit/hook_vm_enough_memory")
int BPF_PROG(landlock_hook_vm_enough_memory_exit, struct mm_struct *mm, long pages, int result)
{ return exit_hook(31, result); }

/* Generic security dispatchers are fallback observations, not individual LSM
 * hook verdicts. The distinct IDs retain the actual probe source on the wire. */
SEC("fentry/security_capable")
int BPF_PROG(landlock_security_capable_enter, const struct cred *cred,
             struct user_namespace *ns, int cap, unsigned int opts)
{ return enter_hook(34, OPERATION_CAPABILITY, (__u64)(__s64)cap, 0, 0, 0); }
SEC("fexit/security_capable")
int BPF_PROG(landlock_security_capable_exit, const struct cred *cred,
             struct user_namespace *ns, int cap, unsigned int opts, int result)
{ return exit_hook(34, result); }

SEC("fentry/security_capset")
int BPF_PROG(landlock_security_capset_enter, struct cred *new, const struct cred *old,
             const kernel_cap_t *effective, const kernel_cap_t *inheritable,
             const kernel_cap_t *permitted)
{
    return enter_capset(35, old, inheritable);
}
SEC("fexit/security_capset")
int BPF_PROG(landlock_security_capset_exit, struct cred *new, const struct cred *old,
             const kernel_cap_t *effective, const kernel_cap_t *inheritable,
             const kernel_cap_t *permitted, int result)
{ return exit_hook(35, result); }

SEC("fentry/security_mmap_addr")
int BPF_PROG(landlock_security_mmap_addr_enter, unsigned long addr)
{
    __u32 index = ROOT_SLOT;
    struct mmap_minimum *minimum = bpf_map_lookup_elem(&mmap_minimum, &index);
    return enter_hook(36, OPERATION_MMAP_ADDRESS, addr,
                      minimum ? minimum->value : 0,
                      minimum ? minimum->known : 0, 0);
}
SEC("fexit/security_mmap_addr")
int BPF_PROG(landlock_security_mmap_addr_exit, unsigned long addr, int result)
{ return exit_hook(36, result); }

SEC("fentry/security_vm_enough_memory_mm")
int BPF_PROG(landlock_security_vm_enough_memory_mm_enter, struct mm_struct *mm, long pages)
{ return enter_hook(37, OPERATION_MEMORY_RESERVE, pages, 0, 0, 0); }
SEC("fexit/security_vm_enough_memory_mm")
int BPF_PROG(landlock_security_vm_enough_memory_mm_exit, struct mm_struct *mm, long pages, int result)
{ return exit_hook(37, result); }

/* A copy_namespaces request is not a Landlock hook or a namespace verdict.
 * It excludes separate user-namespace creation and unshare/setns paths. */
SEC("fentry/copy_namespaces")
int BPF_PROG(landlock_copy_namespaces_enter, __u64 flags, struct task_struct *task)
{
    if (!(flags & ASB_COPY_NAMESPACE_FLAGS)) return 0;
    return enter_hook(38, OPERATION_NAMESPACE_COPY, flags & ASB_COPY_NAMESPACE_FLAGS, 0, 0, 0);
}
SEC("fexit/copy_namespaces")
int BPF_PROG(landlock_copy_namespaces_exit, __u64 flags, struct task_struct *task, int result)
{
    if (!(flags & ASB_COPY_NAMESPACE_FLAGS)) return 0;
    return exit_hook(38, result);
}

SEC("fentry/hook_ptrace_access_check")
int BPF_PROG(landlock_hook_ptrace_access_check_enter, struct task_struct *child, unsigned int mode)
{ return enter_hook(23, OPERATION_PTRACE_ACCESS, 0, 0, 0, 0); }
SEC("fexit/hook_ptrace_access_check")
int BPF_PROG(landlock_hook_ptrace_access_check_exit, struct task_struct *child, unsigned int mode, int result)
{ return exit_hook(23, result); }

SEC("fentry/hook_file_send_sigiotask")
int BPF_PROG(landlock_hook_file_send_sigiotask_enter, struct task_struct *target,
             struct fown_struct *fown, int signum)
{ return enter_async_signal(target, fown); }
SEC("fexit/hook_file_send_sigiotask")
int BPF_PROG(landlock_hook_file_send_sigiotask_exit, struct task_struct *target,
             struct fown_struct *fown, int signum, int result)
{ return exit_async_signal(result); }

SEC("fentry/hook_file_set_fowner")
int BPF_PROG(landlock_file_owner_register, struct file *file)
{
    struct task_lifetime identity = {};
    struct file_owner empty = {};
    struct file_owner *owner;
    __u64 key = (__u64)file;
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u64 generation = BPF_CORE_READ((struct task_struct *)bpf_get_current_task_btf(), start_boottime);
    __u64 process_generation = BPF_CORE_READ((struct task_struct *)bpf_get_current_task_btf(), group_leader, start_boottime);
    __u64 registered = bpf_ktime_get_ns();
    __u32 admitted = admitted_current(&identity), ambiguous;
    if (!file) return 0;
    owner = bpf_map_lookup_elem(&file_owners, &key);
    if (!owner && !admitted) return 0;
    if (!owner) {
        bpf_map_update_elem(&file_owners, &key, &empty, BPF_NOEXIST);
        owner = bpf_map_lookup_elem(&file_owners, &key);
        if (!owner) { lifecycle_failure(LIFECYCLE_OWNER_RACE); return 0; }
    }
    bpf_spin_lock(&owner->lock);
    ambiguous = owner->active || owner->sequence == ~0ULL
        || (owner->delivery_high_water_ns && registered <= owner->delivery_high_water_ns);
    owner->active++;
    owner->sequence++;
    owner->pid = admitted && generation && process_generation ? identity.tgid : 0;
    owner->tid = (__u32)pid_tgid;
    owner->start_ticks = identity.start_ticks;
    owner->start_boottime_ns = generation;
    owner->process_start_boottime_ns = process_generation;
    owner->registered_ns = registered;
    bpf_spin_unlock(&owner->lock);
    if (ambiguous) lifecycle_failure(LIFECYCLE_OWNER_RACE);
    if (admitted && (!generation || !process_generation)) lifecycle_failure(LIFECYCLE_GENERATION_MISMATCH);
    return 0;
}

SEC("fexit/hook_file_set_fowner")
int BPF_PROG(landlock_file_owner_registered, struct file *file)
{
    __u64 key = (__u64)file;
    struct file_owner *owner = file ? bpf_map_lookup_elem(&file_owners, &key) : NULL;
    __u32 missing = 0;
    if (!owner) return 0;
    bpf_spin_lock(&owner->lock);
    if (!owner->active) missing = 1;
    else owner->active--;
    bpf_spin_unlock(&owner->lock);
    if (missing) lifecycle_failure(LIFECYCLE_OWNER_RACE);
    return 0;
}

SEC("fentry/hook_file_free_security")
int BPF_PROG(landlock_file_owner_release, struct file *file)
{
    __u64 key = (__u64)file;
    if (file)
        bpf_map_delete_elem(&file_owners, &key);
    return 0;
}

SEC("fentry/hook_ptrace_traceme")
int BPF_PROG(landlock_hook_ptrace_traceme_enter, struct task_struct *parent)
{ return enter_hook(24, OPERATION_PTRACE_TRACEME, 1, 0, 0, 0); }
SEC("fexit/hook_ptrace_traceme")
int BPF_PROG(landlock_hook_ptrace_traceme_exit, struct task_struct *parent, int result)
{ return exit_hook(24, result); }

SEC("fentry/hook_task_kill")
int BPF_PROG(landlock_hook_task_kill_enter, struct task_struct *target,
             struct kernel_siginfo *info, int sig, const struct cred *cred)
{
    __u64 identity = bpf_get_current_pid_tgid();
    __u32 current_tgid = identity >> 32;
    return enter_hook(25, OPERATION_SIGNAL,
                      target && BPF_CORE_READ(target, tgid) == current_tgid,
                      cred != NULL, (__u64)(__s64)sig, 0);
}
SEC("fexit/hook_task_kill")
int BPF_PROG(landlock_hook_task_kill_exit, struct task_struct *target,
             struct kernel_siginfo *info, int sig, const struct cred *cred, int result)
{ return exit_hook(25, result); }

static __always_inline int abstract_unix_socket(const struct sock *sock)
{
    const struct unix_sock *unix = (const struct unix_sock *)sock;
    const struct unix_address *address = sock ? BPF_CORE_READ(unix, addr) : NULL;
    int length = address ? BPF_CORE_READ(address, len) : 0;
    char first = 1;
    if (!address || length < (int)(sizeof(struct sockaddr_un) + 1))
        return 0;
    if (bpf_probe_read_kernel(&first, sizeof(first), &address->name[0].sun_path[0]))
        return 0;
    return first == '\0';
}

SEC("fentry/hook_unix_stream_connect")
int BPF_PROG(landlock_hook_unix_stream_connect_enter, struct sock *sock,
             struct sock *other, struct sock *newsk)
{ return enter_hook(27, OPERATION_ABSTRACT_UNIX_STREAM, abstract_unix_socket(other), 0, 0, 0); }
SEC("fexit/hook_unix_stream_connect")
int BPF_PROG(landlock_hook_unix_stream_connect_exit, struct sock *sock,
             struct sock *other, struct sock *newsk, int result)
{ return exit_hook(27, result); }

SEC("fentry/hook_unix_may_send")
int BPF_PROG(landlock_hook_unix_may_send_enter, struct socket *sock, struct socket *other)
{
    const struct sock *source = sock ? BPF_CORE_READ(sock, sk) : NULL;
    const struct unix_sock *unix = (const struct unix_sock *)source;
    const struct sock *peer = source ? BPF_CORE_READ(unix, peer) : NULL;
    const struct sock *target = other ? BPF_CORE_READ(other, sk) : NULL;
    return enter_hook(26, OPERATION_ABSTRACT_UNIX_DGRAM, abstract_unix_socket(target),
                      peer == target, 0, 0);
}
SEC("fexit/hook_unix_may_send")
int BPF_PROG(landlock_hook_unix_may_send_exit, struct socket *sock, struct socket *other, int result)
{ return exit_hook(26, result); }

static __always_inline __u64 inode_mode(const struct inode *inode)
{
    return inode ? BPF_CORE_READ(inode, i_mode) : 0;
}

static __always_inline const struct inode *dentry_inode(const struct dentry *dentry)
{
    return dentry ? BPF_CORE_READ(dentry, d_inode) : NULL;
}

static __always_inline __u64 inode_device(const struct inode *inode)
{
    return inode ? BPF_CORE_READ(inode, i_rdev) : 0;
}

static __always_inline const struct dentry *path_dentry(const struct path *path)
{
    return path ? BPF_CORE_READ(path, dentry) : NULL;
}

static __always_inline int enter_make_hook(__u16 hook_id, const struct dentry *dentry,
                                           umode_t mode, __u64 device)
{
    const struct inode *inode = dentry_inode(dentry);
    return enter_hook(hook_id, OPERATION_MAKE, mode, device, inode_mode(inode), inode_device(inode));
}

static __always_inline int enter_remove_hook(__u16 hook_id, const struct dentry *dentry,
                                             int directory)
{
    const struct inode *inode = dentry_inode(dentry);
    return enter_hook(hook_id, OPERATION_REMOVE, directory, inode_mode(inode), inode_device(inode), 0);
}

static __always_inline int enter_refer_hook(__u16 hook_id, const struct dentry *source,
                                            const struct dentry *source_parent,
                                            const struct dentry *destination_parent,
                                            const struct dentry *destination,
                                            unsigned int flags, int rename)
{
    const struct inode *source_inode = dentry_inode(source);
    const struct inode *destination_inode = dentry_inode(destination);
    return enter_hook(hook_id, OPERATION_REFER,
                      inode_mode(source_inode) | (inode_device(source_inode) << 32),
                      inode_mode(destination_inode) | (inode_device(destination_inode) << 32),
                      flags, (source_parent == destination_parent ? 1ULL : 0ULL) |
                          (rename ? 2ULL : 0ULL) |
                          (destination_inode ? 4ULL : 0ULL));
}

SEC("fentry/hook_move_mount")
int BPF_PROG(landlock_hook_move_mount_enter, const struct path *from_path, const struct path *to_path)
{
    return enter_hook(5, OPERATION_TOPOLOGY, 0, 0, 0, 0);
}
SEC("fexit/hook_move_mount")
int BPF_PROG(landlock_hook_move_mount_exit, const struct path *from_path, const struct path *to_path, int result)
{ return exit_hook(5, result); }

SEC("fentry/hook_path_link")
int BPF_PROG(landlock_hook_path_link_enter, struct dentry *old_dentry, const struct path *new_dir, struct dentry *new_dentry)
{
    return enter_refer_hook(6, old_dentry, old_dentry ? BPF_CORE_READ(old_dentry, d_parent) : NULL,
                            path_dentry(new_dir), new_dentry, 0, 0);
}
SEC("fexit/hook_path_link")
int BPF_PROG(landlock_hook_path_link_exit, struct dentry *old_dentry, const struct path *new_dir, struct dentry *new_dentry, int result)
{ return exit_hook(6, result); }

SEC("fentry/hook_path_mkdir")
int BPF_PROG(landlock_hook_path_mkdir_enter, const struct path *dir, struct dentry *dentry, umode_t mode)
{ return enter_make_hook(7, dentry, mode | 0040000, 0); }
SEC("fexit/hook_path_mkdir")
int BPF_PROG(landlock_hook_path_mkdir_exit, const struct path *dir, struct dentry *dentry, umode_t mode, int result)
{ return exit_hook(7, result); }

SEC("fentry/hook_path_mknod")
int BPF_PROG(landlock_hook_path_mknod_enter, const struct path *dir, struct dentry *dentry, umode_t mode, unsigned int dev)
{ return enter_make_hook(8, dentry, mode, dev); }
SEC("fexit/hook_path_mknod")
int BPF_PROG(landlock_hook_path_mknod_exit, const struct path *dir, struct dentry *dentry, umode_t mode, unsigned int dev, int result)
{ return exit_hook(8, result); }

SEC("fentry/hook_path_rename")
int BPF_PROG(landlock_hook_path_rename_enter, const struct path *old_dir, struct dentry *old_dentry, const struct path *new_dir, struct dentry *new_dentry, unsigned int flags)
{ return enter_refer_hook(9, old_dentry, path_dentry(old_dir), path_dentry(new_dir), new_dentry, flags, 1); }
SEC("fexit/hook_path_rename")
int BPF_PROG(landlock_hook_path_rename_exit, const struct path *old_dir, struct dentry *old_dentry, const struct path *new_dir, struct dentry *new_dentry, unsigned int flags, int result)
{ return exit_hook(9, result); }

SEC("fentry/hook_path_rmdir")
int BPF_PROG(landlock_hook_path_rmdir_enter, const struct path *dir, struct dentry *dentry)
{ return enter_remove_hook(10, dentry, 1); }
SEC("fexit/hook_path_rmdir")
int BPF_PROG(landlock_hook_path_rmdir_exit, const struct path *dir, struct dentry *dentry, int result)
{ return exit_hook(10, result); }

SEC("fentry/hook_path_symlink")
int BPF_PROG(landlock_hook_path_symlink_enter, const struct path *dir, struct dentry *dentry, const char *old_name)
{ return enter_make_hook(11, dentry, 0120000, 0); }
SEC("fexit/hook_path_symlink")
int BPF_PROG(landlock_hook_path_symlink_exit, const struct path *dir, struct dentry *dentry, const char *old_name, int result)
{ return exit_hook(11, result); }

SEC("fentry/hook_path_truncate")
int BPF_PROG(landlock_hook_path_truncate_enter, const struct path *path)
{ return enter_hook(12, OPERATION_TRUNCATE, 0, 0, 0, 0); }
SEC("fexit/hook_path_truncate")
int BPF_PROG(landlock_hook_path_truncate_exit, const struct path *path, int result)
{ return exit_hook(12, result); }

SEC("fentry/hook_path_unlink")
int BPF_PROG(landlock_hook_path_unlink_enter, const struct path *dir, struct dentry *dentry)
{ return enter_remove_hook(13, dentry, 0); }
SEC("fexit/hook_path_unlink")
int BPF_PROG(landlock_hook_path_unlink_exit, const struct path *dir, struct dentry *dentry, int result)
{ return exit_hook(13, result); }

#define LANDLOCK_TOPOLOGY_HOOK(name, id, ...) \
SEC("fentry/" #name) int BPF_PROG(landlock_##name##_enter) { return enter_hook(id, OPERATION_TOPOLOGY, 0, 0, 0, 0); } \
SEC("fexit/" #name) int BPF_PROG(landlock_##name##_exit, __VA_ARGS__, int result) { return exit_hook(id, result); }

LANDLOCK_TOPOLOGY_HOOK(hook_sb_mount, 14, const char *dev_name, const struct path *path, const char *type, unsigned long flags, void *data)
LANDLOCK_TOPOLOGY_HOOK(hook_sb_pivotroot, 15, const struct path *old_path, const struct path *new_path)
LANDLOCK_TOPOLOGY_HOOK(hook_sb_remount, 16, struct super_block *sb, void *mnt_opts)
LANDLOCK_TOPOLOGY_HOOK(hook_sb_umount, 17, struct vfsmount *mnt, int flags)

SEC("fentry/hook_unix_find")
int BPF_PROG(landlock_hook_unix_find_enter, const struct path *path, struct sock *other, int flags)
{ return enter_hook(18, OPERATION_RESOLVE_UNIX, flags, 0, 0, 0); }
SEC("fexit/hook_unix_find")
int BPF_PROG(landlock_hook_unix_find_exit, const struct path *path, struct sock *other, int flags, int result)
{ return exit_hook(18, result); }

static __always_inline int enter_file_hook(__u16 hook_id, __u16 operation,
                                           const struct file *file, __u64 value0)
{
    const struct inode *inode = file ? BPF_CORE_READ(file, f_inode) : NULL;
    return enter_hook(hook_id, operation, value0,
                      file ? BPF_CORE_READ(file, f_mode) : 0,
                      file ? BPF_CORE_READ(file, f_flags) : 0,
                      inode_mode(inode));
}

SEC("fentry/hook_file_open")
int BPF_PROG(landlock_hook_file_open_enter, struct file *file)
{
    return enter_file_hook(1, OPERATION_OPEN, file, 0);
}

SEC("fexit/hook_file_open")
int BPF_PROG(landlock_hook_file_open_exit, struct file *file, int result)
{
    return exit_hook(1, result);
}

SEC("fentry/hook_file_truncate")
int BPF_PROG(landlock_hook_file_truncate_enter, struct file *file)
{
    return enter_file_hook(2, OPERATION_TRUNCATE, file, 0);
}

SEC("fexit/hook_file_truncate")
int BPF_PROG(landlock_hook_file_truncate_exit, struct file *file, int result)
{
    return exit_hook(2, result);
}

SEC("fentry/hook_file_ioctl")
int BPF_PROG(landlock_hook_file_ioctl_enter, struct file *file, unsigned int cmd,
             unsigned long arg)
{
    return enter_file_hook(3, OPERATION_IOCTL, file, cmd);
}

SEC("fexit/hook_file_ioctl")
int BPF_PROG(landlock_hook_file_ioctl_exit, struct file *file, unsigned int cmd,
             unsigned long arg, int result)
{
    return exit_hook(3, result);
}

SEC("fentry/hook_file_ioctl_compat")
int BPF_PROG(landlock_hook_file_ioctl_compat_enter, struct file *file,
             unsigned int cmd, unsigned long arg)
{
    return enter_file_hook(4, OPERATION_IOCTL, file, cmd);
}

SEC("fexit/hook_file_ioctl_compat")
int BPF_PROG(landlock_hook_file_ioctl_compat_exit, struct file *file,
             unsigned int cmd, unsigned long arg, int result)
{
    return exit_hook(4, result);
}

static __always_inline int enter_socket_hook(__u16 hook_id, __u16 operation,
                                             const struct socket *sock,
                                             const struct sockaddr *address,
                                             __u64 message_flags)
{
    const struct sock *sk = sock ? BPF_CORE_READ(sock, sk) : NULL;
    __u16 address_family = 0;
    __u16 address_port = 0;
    __u32 address_v4 = 0;
    __u64 flags = message_flags;
    if (address) {
        flags |= NETWORK_ADDRESS_PRESENT;
        if (bpf_probe_read_kernel(&address_family, sizeof(address_family), &address->sa_family))
            address_family = 0;
        if (address_family == ASB_AF_INET) {
            const struct sockaddr_in *v4 = (const struct sockaddr_in *)address;
            bpf_probe_read_kernel(&address_port, sizeof(address_port), &v4->sin_port);
            bpf_probe_read_kernel(&address_v4, sizeof(address_v4), &v4->sin_addr.s_addr);
        } else if (address_family == ASB_AF_INET6) {
            const struct sockaddr_in6 *v6 = (const struct sockaddr_in6 *)address;
            bpf_probe_read_kernel(&address_port, sizeof(address_port), &v6->sin6_port);
        }
    }
    return enter_hook(hook_id, operation,
                      sk ? ((__u64)BPF_CORE_READ(sk, __sk_common.skc_family) |
                            ((__u64)BPF_CORE_READ(sk, sk_protocol) << 16) |
                            ((__u64)BPF_CORE_READ(sk, sk_type) << 32)) : 0,
                      (__u64)address_family | ((__u64)__builtin_bswap16(address_port) << 16) |
                          ((__u64)address_v4 << 32),
                      sk ? BPF_CORE_READ(sk, __sk_common.skc_num) : 0, flags);
}

SEC("fentry/hook_socket_bind")
int BPF_PROG(landlock_hook_socket_bind_enter, struct socket *sock,
             struct sockaddr *address, int addrlen)
{
    return enter_socket_hook(19, OPERATION_NETWORK_BIND, sock, address, 0);
}

SEC("fexit/hook_socket_bind")
int BPF_PROG(landlock_hook_socket_bind_exit, struct socket *sock,
             struct sockaddr *address, int addrlen, int result)
{
    return exit_hook(19, result);
}

SEC("fentry/hook_socket_connect")
int BPF_PROG(landlock_hook_socket_connect_enter, struct socket *sock,
             struct sockaddr *address, int addrlen)
{
    return enter_socket_hook(20, OPERATION_NETWORK_CONNECT, sock, address, 0);
}

SEC("fexit/hook_socket_connect")
int BPF_PROG(landlock_hook_socket_connect_exit, struct socket *sock,
             struct sockaddr *address, int addrlen, int result)
{
    return exit_hook(20, result);
}

SEC("fentry/hook_socket_sendmsg")
int BPF_PROG(landlock_hook_socket_sendmsg_enter, struct socket *sock,
             struct msghdr *msg, int size)
{
    return enter_socket_hook(21, OPERATION_NETWORK_SEND, sock,
                             msg ? BPF_CORE_READ(msg, msg_name) : NULL,
                             msg ? BPF_CORE_READ(msg, msg_flags) : 0);
}

SEC("fexit/hook_socket_sendmsg")
int BPF_PROG(landlock_hook_socket_sendmsg_exit, struct socket *sock,
             struct msghdr *msg, int size, int result)
{
    return exit_hook(21, result);
}

static __always_inline int enter_namespace_hook(__u16 hook_id, const struct ns_common *ns)
{
    if (!ns)
        return enter_hook(hook_id, OPERATION_NAMESPACE, 0, 0, 0, 0);
    return enter_hook(hook_id, OPERATION_NAMESPACE,
                      BPF_CORE_READ((const struct ns_common___asb *)ns, ns_type), BPF_CORE_READ(ns, inum), 0, 0);
}

SEC("fentry/hook_namespace_init")
int BPF_PROG(landlock_hook_namespace_init_enter, const struct ns_common *ns)
{
    return enter_namespace_hook(32, ns);
}

SEC("fexit/hook_namespace_init")
int BPF_PROG(landlock_hook_namespace_init_exit, const struct ns_common *ns, int result)
{
    return exit_hook(32, result);
}

SEC("fentry/hook_namespace_install")
int BPF_PROG(landlock_hook_namespace_install_enter, const struct nsset *nsset,
             const struct ns_common *ns)
{
    return enter_namespace_hook(33, ns);
}

SEC("fexit/hook_namespace_install")
int BPF_PROG(landlock_hook_namespace_install_exit, const struct nsset *nsset,
             const struct ns_common *ns, int result)
{
    return exit_hook(33, result);
}

char LICENSE[] SEC("license") = "GPL";
