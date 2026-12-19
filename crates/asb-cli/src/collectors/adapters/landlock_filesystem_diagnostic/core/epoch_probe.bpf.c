/*
 * Opt-in kernel feasibility probe; not part of the production collector.
 * Exhausted CAS retries are counted as a dropped observation. This intentionally
 * does not model fentry/fexit pairs, async ownership, or adapter handshakes.
 */
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

#define CLOSED (1ULL << 63)
#define COUNT_MASK 0xffffffffULL

struct marker { __u64 kind; __u64 value; };
struct control { __u32 command; __u32 unused; __u64 value; };
struct failure_counts { __u64 reservation; __u64 contention; __u64 overflow; __u64 marker; };
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, __u64); } state SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, struct failure_counts); } failures SEC(".maps");
#ifndef EPOCH_PROBE_RING_BYTES
#define EPOCH_PROBE_RING_BYTES 4096
#endif
struct { __uint(type, BPF_MAP_TYPE_RINGBUF); __uint(max_entries, EPOCH_PROBE_RING_BYTES); } events SEC(".maps");

/* A callback's retry must not admit it to a generation other than the one
 * it originally observed, even if close and reopen occurred between CASes. */
static __always_inline __u64 admit(__u64 *word, struct failure_counts *lost, __u64 old)
{
    __u64 generation = old >> 32;
    for (int attempt = 0; attempt < 16; attempt++) {
        if ((old & CLOSED) || !generation || generation != (old >> 32)) return 0;
        if ((old & COUNT_MASK) == COUNT_MASK) {
            __sync_fetch_and_add(&lost->overflow, 1);
            return 0;
        }
        __u64 observed = __sync_val_compare_and_swap(word, old, old + 1);
        if (observed == old) return generation;
        old = observed;
    }
    __sync_fetch_and_add(&lost->contention, 1);
    return 0;
}

SEC("fentry/__arm64_sys_getpgid")
int callback(void *ctx)
{
    __u32 key = 0;
    __u64 *word = bpf_map_lookup_elem(&state, &key);
    struct failure_counts *lost = bpf_map_lookup_elem(&failures, &key);
    __u64 epoch;
    struct marker *record;
    (void)ctx;
    if (!word || !lost) return 0;
    epoch = admit(word, lost, __sync_fetch_and_add(word, 0));
    if (!epoch) return 0;
    record = bpf_ringbuf_reserve(&events, sizeof(*record), 0);
    if (record) {
        record->kind = 1;
        record->value = epoch;
        bpf_ringbuf_submit(record, 0);
    } else {
        __sync_fetch_and_add(&lost->reservation, 1);
    }
    __sync_fetch_and_add(word, -1);
    return 0;
}

SEC("syscall")
int control_epoch(struct control *ctx)
{
    __u32 key = 0;
    __u64 *word = bpf_map_lookup_elem(&state, &key);
    struct marker *record;
    if (!word || ctx->unused) return 1;
    if (ctx->command == 1) {
        __sync_fetch_and_or(word, CLOSED);
        return 0;
    }
    if (ctx->command == 2) {
        __u64 previous = __sync_fetch_and_add(word, 0);
        if (!(previous & CLOSED) || (previous & COUNT_MASK) || !ctx->value ||
            ctx->value > 0x7fffffff ||
            ctx->value <= ((previous >> 32) & 0x7fffffff)) return 2;
        if (__sync_val_compare_and_swap(word, previous, ctx->value << 32) != previous) return 2;
        return 0;
    }
    /* Test a callback delayed after loading an old open state. */
    if (ctx->command == 4) {
        return __sync_val_compare_and_swap(word, ctx->value, ctx->value + 1) == ctx->value ? 0 : 5;
    }
    /* Deterministically model a callback paused after admission. */
    if (ctx->command == 5) {
        return __sync_val_compare_and_swap(word, ctx->value, ctx->value + 1) == ctx->value ? 0 : 5;
    }
    if (ctx->command == 6) {
        __u64 previous = __sync_fetch_and_add(word, 0);
        if (!(previous & COUNT_MASK)) return 6;
        return __sync_val_compare_and_swap(word, previous, previous - 1) == previous ? 0 : 6;
    }
    /* Re-run the actual admission retry from a previously observed state. */
    if (ctx->command == 7) {
        struct failure_counts *lost = bpf_map_lookup_elem(&failures, &key);
        if (!lost) return 1;
        __u64 epoch = admit(word, lost, ctx->value);
        if (epoch) __sync_fetch_and_add(word, -1);
        return epoch ? 0 : 5;
    }
    if (ctx->command != 3 || !ctx->value) return 3;
    __u64 previous = __sync_fetch_and_add(word, 0);
    if (!(previous & CLOSED) || (previous & COUNT_MASK)) return 2;
    record = bpf_ringbuf_reserve(&events, sizeof(*record), 0);
    if (!record) {
        struct failure_counts *lost = bpf_map_lookup_elem(&failures, &key);
        if (lost) __sync_fetch_and_add(&lost->marker, 1);
        return 4;
    }
    record->kind = 2;
    record->value = ctx->value;
    bpf_ringbuf_submit(record, 0);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
