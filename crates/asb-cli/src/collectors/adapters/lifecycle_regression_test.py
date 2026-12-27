"""Exercise the production BPF lifecycle bodies with stubbed helpers.

This deterministic host fixture is not a BPF-verifier or kernel-ordering test.
It checks failure behavior and deliberately does not claim generation safety.
"""
import pathlib
import re
import subprocess
import tempfile

HERE = pathlib.Path(__file__).parent


def body(source, signature):
    start = source.index(signature)
    opening = source.index("{", start)
    depth = 1
    for pos in range(opening + 1, len(source)):
        depth += (source[pos] == "{") - (source[pos] == "}")
        if not depth:
            return source[opening + 1 : pos]
    raise ValueError(f"unterminated function: {signature}")


apparmor = (HERE / "apparmor/core/apparmor_core.bpf.c").read_text()
landlock = (HERE / "landlock_filesystem_diagnostic/core/landlock_core.bpf.c").read_text()
fork = body(apparmor, "int BPF_PROG(apparmor_fork,")
app_exit = body(apparmor, "int apparmor_task_exit(")
app_settle = body(apparmor, "static __noinline void settle_task_hooks(")
app_prepare = body(apparmor, "static __always_inline void check_prepare_exec(")
land_exit = body(landlock, "static __always_inline void release_task(")
land_fork = body(landlock, "int BPF_PROG(landlock_admit_fork,")
land_exec = body(landlock, "int BPF_PROG(landlock_admit_exec,")
land_current = body(landlock, "static __always_inline int admitted_current(")
land_capability = body(landlock, "static __always_inline int capability_set(")
land_unmatched = body(landlock, "static __always_inline void unmatched(")
land_hook_exit = body(landlock, "static __always_inline int exit_hook(")
land_async_exit = body(landlock, "static __always_inline int exit_async_signal(")
ambiguous_exec = re.search(r"^#define LIFECYCLE_AMBIGUOUS_EXEC (\d+)$", landlock, re.M)
assert ambiguous_exec and int(ambiguous_exec.group(1)) == 6

fixture = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
typedef uint32_t __u32;
typedef uint64_t __u64;
typedef uint16_t __u16;
typedef uint8_t __u8;
struct task_struct { __u32 pid, tgid; __u64 start_boottime; struct task_struct *group_leader; };
struct linux_binprm {};
struct lifetime { __u32 tgid, pad; __u64 start_ticks; };
struct task_lifetime { __u32 tgid, pad; __u64 start_ticks; };
struct depth_key { __u32 tid; __u64 start_ticks; __u16 hook_id; };
struct pending_key { __u32 tid; __u64 start_ticks; __u16 hook_id; __u8 depth; };
struct app_depth_key { __u32 tid, pad; __u64 start_ticks; __u16 id, reserved; __u32 zero; };
struct app_pending_key { struct app_depth_key task; __u32 depth, pad; };
struct fork_event {
    __u32 parent_tgid, parent_tid, child_tgid, child_tid;
    __u64 parent_start_ticks, child_start_ticks, fork_ns;
    __u64 parent_start_boottime_ns, child_start_boottime_ns;
};
struct exit_event { __u32 tgid, tid; __u64 start_ticks, start_boottime_ns, process_start_boottime_ns, exit_ns; };
struct lifecycle_event {
    __u32 kind, parent_tgid, parent_tid, child_tgid, child_tid, reserved;
    __u64 parent_start_ticks, child_start_ticks, parent_start_boottime_ns, child_start_boottime_ns;
    __u64 parent_process_start_boottime_ns, child_process_start_boottime_ns, timestamp_ns;
};
struct integrity { __u64 lifecycle_gaps, lifecycle_causes[9], unmatched_entries, ring_drops; };
static int admitted_tasks, root_task, depths, inflight, events, live_attach;
enum { BPF_NOEXIST = 1, MAX_DEPTH = 8, APPARMOR_HOOK_COUNT = 81, LIFECYCLE_IDENTITY_MISMATCH = 0,
       LIFECYCLE_FORK_MISSING_START = 1, LIFECYCLE_FORK_MAP_UPDATE = 2, LIFECYCLE_AMBIGUOUS_EXEC = @AMBIGUOUS_EXEC@,
       LIFECYCLE_FORK_PARENT_MISMATCH = 5, LIFECYCLE_GENERATION_MISMATCH = 7 };
static struct lifetime app_slot, app_root;
static struct task_lifetime land_slot;
static struct task_lifetime land_root, current;
static struct fork_event record;
static struct exit_event exit_record;
static struct lifecycle_event land_record;
static struct integrity integrity;
static __u64 root_seen, clock_value, drops, gaps, unmatched_entries, live_attach_value;
static __u32 app_depth[APPARMOR_HOOK_COUNT + 1];
static int app_pending[APPARMOR_HOOK_COUNT + 1], app_depth_deleted;
static int land_pending_38, land_depth_38;
static int slot_tid, deleted, reserve_failure, update_failure, reserved, submitted, discarded, promoted;
static bool for_landlock;
static bool identity_available = true, root_available = true;
#define ROOT_SLOT 0
#define BPF_CORE_READ(task, field, ...) ((task)->field __VA_OPT__(->__VA_ARGS__))
#define LOSS(field) (++field)
static __u64 ticks(struct task_struct *task) { return task->start_boottime; }
static __u64 task_start_ticks(struct task_struct *task) { return ticks(task); }
static struct integrity *receipt(void) { return &integrity; }
enum { UNMATCHED_EXIT_CLEANUP = 2 };
static void unmatched(__u32 hook, __u32 cause) {
    assert(hook == 38 && cause == UNMATCHED_EXIT_CLEANUP);
    integrity.unmatched_entries++;
}
static void *bpf_map_lookup_elem(const void *map, const void *key) {
    if (map == &live_attach) return &live_attach_value;
    if (map == &root_task) return for_landlock ? (root_available ? (void *)&land_root : 0) : (void *)&app_root;
    if (map == &depths && !for_landlock) {
        const struct app_depth_key *depth = key;
        if (depth->tid == 9 && depth->start_ticks == 10 && depth->id <= APPARMOR_HOOK_COUNT && app_depth[depth->id])
            return &app_depth[depth->id];
    }
    if (map == &admitted_tasks && *(__u32 *)key == (__u32)slot_tid)
        return for_landlock ? (void *)&land_slot : (void *)&app_slot;
    return 0;
}
static int bpf_map_delete_elem(const void *map, const void *key) {
    if (map == &inflight && for_landlock) {
        const struct pending_key *pending = key;
        if (pending->tid == 9 && pending->start_ticks == 10 && pending->hook_id == 38 &&
            pending->depth >= 1 && pending->depth <= MAX_DEPTH &&
            (land_pending_38 & (1 << (pending->depth - 1)))) {
            land_pending_38 &= ~(1 << (pending->depth - 1));
            return 0;
        }
    }
    if (map == &depths && for_landlock) {
        const struct depth_key *depth = key;
        if (depth->tid == 9 && depth->start_ticks == 10 && depth->hook_id == 38) {
            land_depth_38 = 0;
            return 0;
        }
    }
    if (map == &inflight && !for_landlock) {
        const struct app_pending_key *pending = key;
        int bit = 1 << (pending->depth - 1);
        if (pending->task.tid == 9 && pending->task.start_ticks == 10 &&
            pending->task.id <= APPARMOR_HOOK_COUNT && (app_pending[pending->task.id] & bit)) {
            app_pending[pending->task.id] &= ~bit;
            return 0;
        }
    }
    if (map == &depths && !for_landlock) {
        const struct app_depth_key *depth = key;
        assert(depth->tid == 9 && depth->start_ticks == 10 && depth->id <= APPARMOR_HOOK_COUNT);
        app_depth_deleted++; app_depth[depth->id] = 0; return 0;
    }
    if (map == &admitted_tasks) { deleted++; slot_tid = 0; return 0; }
    return -1;
}
static int bpf_map_update_elem(const void *map, const void *key, const void *value, int flags) {
    if (map != &admitted_tasks) return 0;
    assert(flags == BPF_NOEXIST);
    if (!reserve_failure) assert(reserved && !submitted && !discarded);
    if (update_failure || slot_tid == (int)*(__u32 *)key) return -1;
    slot_tid = *(__u32 *)key;
    if (for_landlock) land_slot = *(const struct task_lifetime *)value;
    else app_slot = *(const struct lifetime *)value;
    return 0;
}
static void *bpf_ringbuf_reserve(const void *map, unsigned long size, int flags) {
    assert(map == &events && flags == 0);
    if (for_landlock) assert(size == sizeof(land_record));
    else assert(size == sizeof(record) || size == sizeof(exit_record));
    if (reserve_failure) return 0;
    reserved++;
    return for_landlock ? (void *)&land_record : size == sizeof(record) ? (void *)&record : (void *)&exit_record;
}
static void bpf_ringbuf_submit(void *event, int flags) {
    assert(!flags && reserved);
    if (event == &land_record) assert(slot_tid == (int)land_record.child_tid);
    else if (event == &record) assert(slot_tid == (int)record.child_tid);
    else assert(event == &exit_record && slot_tid == (int)exit_record.tid);
    submitted++;
}
static void bpf_ringbuf_discard(void *event, int flags) {
    assert((event == &record || event == &land_record) && !flags && reserved && !submitted);
    discarded++;
}
static __u64 bpf_ktime_get_ns(void) { return ++clock_value; }
static __u64 bpf_get_current_pid_tgid(void) { return ((__u64)current.tgid << 32) | 9; }
static struct task_struct *current_task;
static void *bpf_get_current_task_btf(void) { return current_task; }
static int promote_live_thread(struct task_struct *task) { (void)task; return promoted; }
static void mark_snapshot_exit(__u32 tid) { (void)tid; }
static int current_identity(struct task_lifetime *identity) { *identity = current; return identity_available; }
static void lifecycle_failure(__u64 cause) { integrity.lifecycle_gaps++; integrity.lifecycle_causes[cause]++; }
#define lifecycle_gaps gaps
#define ring_drops drops
static int apparmor_fork(struct task_struct *parent, struct task_struct *child) { @APP_FORK@ }
#define depth_key app_depth_key
#define pending_key app_pending_key
static void settle_task_hooks(__u32 tid, __u64 start_ticks) { @APP_SETTLE@ }
static int apparmor_exit(struct task_struct *input) { current_task = input; void *ctx = 0; @APP_EXIT@ }
#undef depth_key
#undef pending_key
static void apparmor_prepare(struct task_struct *task) { @APP_PREPARE@ }
#undef lifecycle_gaps
#undef ring_drops
static void landlock_exit(struct task_struct *task) { @LAND_EXIT@ }
static int landlock_fork(struct task_struct *parent, struct task_struct *child) { @LAND_FORK@ }
static int landlock_exec(struct task_struct *task, __u32 old_pid) { @LAND_EXEC@ }
static int landlock_current(struct task_lifetime *identity) { @LAND_CURRENT@ }
int main(void) {
    struct task_struct old = { .pid = 9, .tgid = 9, .start_boottime = 10 };
    struct task_struct child = { .pid = 11, .tgid = 11, .start_boottime = 20 };
    old.group_leader = &old; child.group_leader = &child;
    slot_tid = 9; app_slot = (struct lifetime){ .tgid = 9, .start_ticks = 11 };
    app_root = (struct lifetime){ .tgid = 1, .start_ticks = 1 };
    assert(apparmor_exit(&old) == 0 && gaps == 1 && deleted == 0 && slot_tid == 9);
    assert(app_slot.start_ticks == 11);
    app_slot.start_ticks = 10;
    app_depth[2] = MAX_DEPTH; app_pending[2] = (1 << MAX_DEPTH) - 1;
    app_depth[APPARMOR_HOOK_COUNT] = MAX_DEPTH;
    app_pending[APPARMOR_HOOK_COUNT] = (1 << 1) | (1 << 7);
    assert(apparmor_exit(&old) == 0 && gaps == 1 && deleted == 1 && slot_tid == 0);
    assert(exit_record.tgid == 9 && exit_record.tid == 9 && exit_record.start_ticks == 10 &&
           exit_record.start_boottime_ns == 10 && exit_record.process_start_boottime_ns == 10 &&
           exit_record.exit_ns == 1 && submitted == 1);
    assert(!app_pending[2] && !app_pending[APPARMOR_HOOK_COUNT] && app_depth_deleted == 2 && unmatched_entries == MAX_DEPTH + 2);
    app_depth[2] = 1; app_pending[2] = 1;
    settle_task_hooks(9, 11);
    assert(app_depth[2] == 1 && app_pending[2] == 1 && app_depth_deleted == 2 && unmatched_entries == MAX_DEPTH + 2);
    app_depth[2] = 0; app_pending[2] = 0;
    slot_tid = 9; app_slot = (struct lifetime){ .tgid = 9, .start_ticks = 10 };
    reserve_failure = 1;
    assert(apparmor_exit(&old) == 0 && drops == 1 && slot_tid == 0);
    reserve_failure = 0; drops = 0; reserved = submitted = 0; clock_value = 0;
    struct task_struct exec = { .pid = 9, .tgid = 9, .start_boottime = 10 };
    slot_tid = 11; app_slot = (struct lifetime){ .tgid = 9, .start_ticks = 20 };
    struct task_struct thread = { .pid = 11, .tgid = 9, .start_boottime = 20 };
    apparmor_prepare(&thread); assert(gaps == 2 && slot_tid == 11);
    slot_tid = 9; app_slot = (struct lifetime){ .tgid = 9, .start_ticks = 10 };
    apparmor_prepare(&exec); assert(gaps == 2 && slot_tid == 9);
    slot_tid = 12;
    apparmor_prepare(&thread); assert(gaps == 2 && slot_tid == 12);
    promoted = 1; apparmor_prepare(&thread); assert(gaps == 3 && slot_tid == 12); promoted = 0; gaps--;
    for_landlock = true; slot_tid = 9; land_slot = (struct task_lifetime){.tgid = 9, .start_ticks = 11}; deleted = 0;
    landlock_exit(&old);
    assert(integrity.lifecycle_gaps == 1 && integrity.lifecycle_causes[LIFECYCLE_IDENTITY_MISMATCH] == 1 && deleted == 0);
    assert(slot_tid == 9 && land_slot.start_ticks == 11);
    land_pending_38 = 1 | (1 << (MAX_DEPTH - 1)); land_depth_38 = MAX_DEPTH;
    land_slot.start_ticks = 10; landlock_exit(&old);
    assert(integrity.lifecycle_gaps == 1 && deleted == 1 && slot_tid == 0);
    assert(!land_pending_38 && !land_depth_38 && integrity.unmatched_entries == 2);
    assert(land_record.kind == 2 && land_record.child_tid == 9 &&
           land_record.child_start_boottime_ns == 10 && submitted == 1);
    reserved = submitted = discarded = 0; clock_value = 0;
    for_landlock = false; slot_tid = 9; app_slot = (struct lifetime){ .tgid = 9, .start_ticks = 10 };
    reserve_failure = 1;
    assert(apparmor_fork(&old, &child) == 0 && drops == 1 && slot_tid == 9 && !reserved);
    reserve_failure = 0; update_failure = 1;
    assert(apparmor_fork(&old, &child) == 0 && gaps == 3 && slot_tid == 9 && discarded == 1 && !submitted);
    update_failure = 0; reserved = discarded = 0;
    assert(apparmor_fork(&old, &child) == 0 && submitted == 1 && slot_tid == 11);
    assert(record.parent_tid == 9 && record.child_tid == 11 && record.fork_ns == 2);
    assert(record.parent_start_boottime_ns == 10 && record.child_start_boottime_ns == 20);
    slot_tid = 11; app_slot = (struct lifetime){ .tgid = 11, .start_ticks = 21 };
    struct task_struct same = { .pid = 11, .tgid = 11, .start_boottime = 21 };
    same.group_leader = &same;
    reserved = submitted = discarded = 0;
    assert(apparmor_fork(&same, &child) == 0 && gaps == 4 && discarded == 1 && app_slot.start_ticks == 21);
    reserved = submitted = discarded = 0;
    for_landlock = true; slot_tid = 11; land_slot = (struct task_lifetime){.tgid = 11, .start_ticks = 21};
    assert(landlock_fork(&same, &child) == 0 && integrity.lifecycle_gaps == 2);
    assert(integrity.lifecycle_causes[LIFECYCLE_FORK_MAP_UPDATE] && land_slot.start_ticks == 21 && discarded == 1);
    reserved = submitted = discarded = 0; slot_tid = 9; land_slot = (struct task_lifetime){.tgid = 9, .start_ticks = 10};
    assert(landlock_fork(&old, &child) == 0 && slot_tid == 11 && submitted == 1);
    assert(land_record.kind == 1 && land_record.parent_tid == 9 && land_record.child_tid == 11 &&
           land_record.parent_start_boottime_ns == 10 && land_record.child_start_boottime_ns == 20);
    __u64 before_exec_gaps = integrity.lifecycle_gaps;
    assert(landlock_exec(&old, 11) == 0 && integrity.lifecycle_gaps == before_exec_gaps + 1 &&
           integrity.lifecycle_causes[6] == 1 && integrity.lifecycle_causes[4] == 0 && slot_tid == 11);
    reserved = submitted = discarded = 0; slot_tid = 9; land_slot = (struct task_lifetime){.tgid = 9, .start_ticks = 10};
    reserve_failure = 1;
    assert(landlock_fork(&old, &child) == 0 && slot_tid == 11 && integrity.ring_drops == 1 && !submitted);
    reserve_failure = 0; slot_tid = 9; land_slot = (struct task_lifetime){.tgid = 9, .start_ticks = 10};
    reserve_failure = 1;
    landlock_exit(&old);
    assert(slot_tid == 0 && integrity.ring_drops == 2 && !submitted);
    reserve_failure = 0;
    integrity = (struct integrity){}; deleted = 0; current = (struct task_lifetime){.tgid = 9, .start_ticks = 10};
    land_root = (struct task_lifetime){.tgid = 1, .start_ticks = 1}; slot_tid = 0;
    struct task_lifetime observed = {};
    assert(!landlock_current(&observed) && !integrity.lifecycle_gaps && !deleted);
    slot_tid = 9; land_slot = (struct task_lifetime){.tgid = 9, .start_ticks = 10};
    assert(landlock_current(&observed) && !integrity.lifecycle_gaps);
    land_slot.start_ticks = 11;
    assert(!landlock_current(&observed) && integrity.lifecycle_gaps == 1 && !deleted && land_slot.start_ticks == 11);
    land_slot = (struct task_lifetime){.tgid = 8, .start_ticks = 10};
    assert(!landlock_current(&observed) && integrity.lifecycle_gaps == 2 && !deleted && land_slot.tgid == 8);
    land_slot = current; land_root = (struct task_lifetime){.tgid = 9, .start_ticks = 11};
    assert(!landlock_current(&observed) && integrity.lifecycle_gaps == 3 && !deleted);
    land_root.start_ticks = 10; identity_available = false;
    assert(!landlock_current(&observed) && integrity.lifecycle_gaps == 4 && !deleted);
    assert(integrity.lifecycle_causes[LIFECYCLE_IDENTITY_MISMATCH]);
    slot_tid = 0;
    assert(!landlock_current(&observed) && integrity.lifecycle_gaps == 4 && !deleted);
    return 0;
}
""".replace("@AMBIGUOUS_EXEC@", ambiguous_exec.group(1)).replace("@LAND_CURRENT@", land_current).replace("@LAND_FORK@", land_fork).replace("@LAND_EXEC@", land_exec).replace("@APP_FORK@", fork).replace("@APP_EXIT@", app_exit).replace("@APP_SETTLE@", app_settle).replace("@APP_PREPARE@", app_prepare).replace("@LAND_EXIT@", land_exit)

with tempfile.TemporaryDirectory(prefix="asb-bpf-lifecycle-") as temporary:
    source = pathlib.Path(temporary) / "fixture.c"
    executable = pathlib.Path(temporary) / "fixture"
    source.write_text(fixture)
    subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wno-unknown-pragmas", str(source), "-o", str(executable)], check=True)
    subprocess.run([str(executable)], check=True)

unmatched_fixture = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
typedef uint64_t __u64;
typedef uint32_t __u32;
typedef uint16_t __u16;
typedef int16_t __s16;
typedef uint8_t __u8;
enum { DIAGNOSTIC_HOOKS = 39, UNMATCHED_CAUSES = 3, UNMATCHED_NO_DEPTH = 0,
       UNMATCHED_NO_PENDING = 1, UNMATCHED_EXIT_CLEANUP = 2, BPF_ANY = 0,
       LIFECYCLE_GENERATION_MISMATCH = 7, LIFECYCLE_OWNER_RACE = 8 };
struct task_struct { __u64 start_boottime; };
struct task_lifetime { __u32 tgid; __u64 start_ticks; };
struct depth_key { __u32 tid; __u64 start_ticks; __u16 hook_id; };
struct pending_key { __u32 tid; __u64 start_ticks; __u16 hook_id; __u8 depth; };
struct pending { __u64 delivery_start_boottime_ns, owner_file_key, owner_sequence;
    __u32 pid, tid; __u64 actor_start_ticks, actor_start_boottime_ns, actor_process_start_boottime_ns;
    __u64 entry_ns; __u16 operation, flags; __u64 values[4]; };
struct file_owner { int lock; __u32 active; __u64 sequence; };
struct event { __u16 hook_id; __s16 outcome; __u32 pid, tid, pad; __u64 start_ticks, start_boottime_ns;
    __u64 process_start_boottime_ns, entry_ns, exit_ns; __u16 operation, flags; __u32 reserved; __u64 values[4]; };
struct integrity { __u64 unmatched_entries, ring_drops; };
static struct integrity stats;
static int unmatched_detail, live_attach, depths, inflight, file_owners, events;
static __u64 detail[DIAGNOSTIC_HOOKS * UNMATCHED_CAUSES], live;
static __u8 depth;
static bool have_depth, have_detail = true, have_stats = true;
static struct task_struct task = { .start_boottime = 1 };
#define BPF_CORE_READ(task, field) ((task)->field)
static struct integrity *receipt(void) { return have_stats ? &stats : 0; }
static void *bpf_map_lookup_elem(void *map, const void *key) {
    if (map == &unmatched_detail) return have_detail ? &detail[*(__u32 *)key] : 0;
    if (map == &live_attach) return &live;
    if (map == &depths) return have_depth ? &depth : 0;
    if (map == &inflight || map == &file_owners) return 0;
    assert(0); return 0;
}
static int bpf_map_delete_elem(void *map, const void *key) { (void)map; (void)key; return 0; }
static int bpf_map_update_elem(void *map, const void *key, const void *value, int flags) {
    (void)map; (void)key; (void)value; (void)flags; return 0;
}
static int admitted_current(struct task_lifetime *identity) { identity->tgid = 1; identity->start_ticks = 2; return 1; }
static int current_identity(struct task_lifetime *identity) { return admitted_current(identity); }
static __u64 bpf_get_current_pid_tgid(void) { return ((__u64)1 << 32) | 3; }
static void *bpf_get_current_task_btf(void) { return &task; }
static void lifecycle_failure(__u32 cause) { (void)cause; assert(0); }
static void bpf_spin_lock(int *lock) { (void)lock; }
static void bpf_spin_unlock(int *lock) { (void)lock; }
static void *bpf_ringbuf_reserve(void *map, unsigned long size, int flags) { (void)map; (void)size; (void)flags; assert(0); return 0; }
static void bpf_ringbuf_submit(void *record, int flags) { (void)record; (void)flags; assert(0); }
static __u64 bpf_ktime_get_ns(void) { return 1; }
static void unmatched(__u32 hook, __u32 cause) { @UNMATCHED@ }
static int exit_hook(__u16 hook_id, __s16 outcome) { @EXIT_HOOK@ }
static int exit_async_signal(__s16 outcome) { @ASYNC_EXIT@ }
int main(void) {
    assert(exit_hook(1, 0) == 0 && stats.unmatched_entries == 1 && detail[1] == 1);
    live = 1; assert(exit_hook(1, 0) == 0 && stats.unmatched_entries == 1 && detail[1] == 1);
    have_depth = true; depth = 1;
    assert(exit_hook(7, 0) == 0 && stats.unmatched_entries == 2 && detail[DIAGNOSTIC_HOOKS + 7] == 1);
    assert(exit_async_signal(0) == 0 && stats.unmatched_entries == 3 && detail[DIAGNOSTIC_HOOKS + 22] == 1);
    have_detail = false; unmatched(38, UNMATCHED_EXIT_CLEANUP);
    assert(stats.unmatched_entries == 4 && detail[2 * DIAGNOSTIC_HOOKS + 38] == 0);
    have_detail = true; have_stats = false; unmatched(38, UNMATCHED_EXIT_CLEANUP);
    assert(stats.unmatched_entries == 4 && detail[2 * DIAGNOSTIC_HOOKS + 38] == 1);
    unmatched(DIAGNOSTIC_HOOKS, UNMATCHED_EXIT_CLEANUP);
    assert(stats.unmatched_entries == 4);
    return 0;
}
""".replace("@UNMATCHED@", land_unmatched).replace("@EXIT_HOOK@", land_hook_exit).replace("@ASYNC_EXIT@", land_async_exit)

with tempfile.TemporaryDirectory(prefix="asb-bpf-unmatched-") as temporary:
    source = pathlib.Path(temporary) / "fixture.c"
    executable = pathlib.Path(temporary) / "fixture"
    source.write_text(unmatched_fixture)
    subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", str(source), "-o", str(executable)], check=True)
    subprocess.run([str(executable)], check=True)

capability_fixture = r"""
#include <assert.h>
#include <stdint.h>
#include <string.h>
typedef uint32_t __u32;
typedef uint64_t __u64;
typedef struct { __u64 val; } kernel_cap_t;
static int capability_layout;
static __u32 layout;
static int map_missing, read_count, read_failure;
static void *bpf_map_lookup_elem(void *map, const void *key) {
    assert(map == &capability_layout && *(__u32 *)key == 0);
    return map_missing ? 0 : &layout;
}
static int bpf_probe_read_kernel(void *destination, unsigned size, const void *source) {
    if (++read_count == read_failure) return -1;
    memcpy(destination, source, size);
    return 0;
}
static int capability_set(const kernel_cap_t *set, __u64 *result) { @BODY@ }
int main(void) {
    __u64 result = 0;
    kernel_cap_t modern = { .val = 0x87654321fedcba98ULL };
    __u32 legacy[2] = { 0xfedcba98U, 0x87654321U };
    layout = 1;
    assert(capability_set(&modern, &result) && result == modern.val);
    layout = 2; read_count = 0; result = 0;
    assert(capability_set((const kernel_cap_t *)legacy, &result) && result == modern.val);
    read_count = 0; read_failure = 1;
    assert(!capability_set((const kernel_cap_t *)legacy, &result));
    read_count = 0; read_failure = 2;
    assert(!capability_set((const kernel_cap_t *)legacy, &result));
    read_count = 0; read_failure = 1; layout = 1;
    assert(!capability_set(&modern, &result));
    read_failure = 0; layout = 0;
    assert(!capability_set(&modern, &result));
    layout = 1; map_missing = 1;
    assert(!capability_set(&modern, &result));
    map_missing = 0;
    assert(!capability_set(0, &result));
    return 0;
}
""".replace("@BODY@", land_capability)

with tempfile.TemporaryDirectory(prefix="asb-bpf-capability-") as temporary:
    source = pathlib.Path(temporary) / "fixture.c"
    executable = pathlib.Path(temporary) / "fixture"
    source.write_text(capability_fixture)
    subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", str(source), "-o", str(executable)], check=True)
    subprocess.run([str(executable)], check=True)
