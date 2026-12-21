/* Isolated test gate only; not a production collector or causal proof. */
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

struct natural_probe_state { __u64 entry, exit; __u32 tid, entered, completed, exhausted, active; };
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, struct natural_probe_state); } gate SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, __u64); } epoch SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, __u32); } release SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_RINGBUF); __uint(max_entries, 4096); } notifications SEC(".maps");

SEC("fentry/hook_socket_connect")
int BPF_PROG(enter_hook, struct socket *sock, struct sockaddr *address, int len)
{
    __u32 zero = 0;
    struct natural_probe_state *s = bpf_map_lookup_elem(&gate, &zero);
    __u64 *current = bpf_map_lookup_elem(&epoch, &zero);
    (void)sock; (void)address; (void)len;
    if (s && current && s->tid == (__u32)bpf_get_current_pid_tgid()) {
        s->entry = *current;
        s->active = 1;
    }
    return 0;
}

static long wait_for_release(__u32 index, void *ctx)
{
    __u32 zero = 0;
    __u32 *released = bpf_map_lookup_elem(&release, &zero);
    (void)index; (void)ctx;
    return released && *(volatile __u32 *)released != 0;
}

SEC("fentry/current_check_access_socket")
int BPF_PROG(nested_gate, struct socket *sock, struct sockaddr *address, int len,
             unsigned short access, bool connecting)
{
    __u32 zero = 0;
    struct natural_probe_state *s = bpf_map_lookup_elem(&gate, &zero);
    (void)sock; (void)address; (void)len; (void)access; (void)connecting;
    if (!s || s->tid != (__u32)bpf_get_current_pid_tgid() || !s->active) return 0;
    s->entered = 1;
    __u32 *notice = bpf_ringbuf_reserve(&notifications, sizeof(*notice), 0);
    if (notice) { *notice = 1; bpf_ringbuf_submit(notice, 0); }
    /* A hard bound prevents an absent controller from wedging the fixture. */
    bpf_loop(8000000, wait_for_release, &zero, 0);
    __u32 *released = bpf_map_lookup_elem(&release, &zero);
    if (!released || !*(volatile __u32 *)released) s->exhausted = 1;
    return 0;
}

SEC("fexit/hook_socket_connect")
int BPF_PROG(exit_hook, struct socket *sock, struct sockaddr *address, int len, int result)
{
    __u32 zero = 0;
    struct natural_probe_state *s = bpf_map_lookup_elem(&gate, &zero);
    __u64 *current = bpf_map_lookup_elem(&epoch, &zero);
    (void)sock; (void)address; (void)len; (void)result;
    if (s && current && s->tid == (__u32)bpf_get_current_pid_tgid() && s->active) {
        s->exit = *current;
        s->completed = 1;
        s->active = 0;
    }
    return 0;
}
char LICENSE[] SEC("license") = "GPL";
