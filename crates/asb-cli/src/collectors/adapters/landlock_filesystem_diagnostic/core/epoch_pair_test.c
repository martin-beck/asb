/* Requires a disposable BPF-capable guest; never used by normal ASB. */
#define _GNU_SOURCE
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

struct key { uint32_t tid, pad; };
struct record { uint64_t entry, exit; int32_t result; uint32_t pad; };
struct counts { uint64_t map_loss, unmatched, ring_loss; };
static struct record seen;
static unsigned received;
static int receive(void *context, void *data, size_t size)
{
    (void)context;
    if (size != sizeof(seen)) return -1;
    seen = *(struct record *)data;
    received++;
    return 0;
}
static int open_once(void)
{
    int fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    return close(fd);
}
static int expect(struct ring_buffer *ring, uint64_t entry, uint64_t exit)
{
    unsigned before = received;
    if (open_once() || ring_buffer__poll(ring, 1000) < 0 || received != before + 1 ||
        seen.entry != entry || seen.exit != exit || seen.result != 0 || seen.pad != 0) return -1;
    return 0;
}
int main(int argc, char **argv)
{
    if (argc != 2 && (argc != 3 || strcmp(argv[2], "--kprobe"))) return 2;
    bool kprobe = argc == 3;
    struct bpf_object *obj = bpf_object__open_file(argv[1], NULL);
    if (libbpf_get_error(obj) || bpf_object__load(obj)) return 3;
    struct bpf_program *enter = bpf_object__find_program_by_name(obj, "pair_enter");
    struct bpf_program *exit = bpf_object__find_program_by_name(obj, "pair_exit");
    struct bpf_map *target = bpf_object__find_map_by_name(obj, "target");
    struct bpf_map *generation = bpf_object__find_map_by_name(obj, "generation");
    struct bpf_map *inflight = bpf_object__find_map_by_name(obj, "inflight");
    struct bpf_map *failures = bpf_object__find_map_by_name(obj, "failures");
    struct bpf_map *events = bpf_object__find_map_by_name(obj, "events");
    if (!enter || !exit || !target || !generation || !inflight || !failures || !events) return 4;
    struct bpf_link *b = kprobe ? bpf_program__attach_kprobe(exit, true, "hook_file_open")
                                : bpf_program__attach_trace(exit);
    if (!b || libbpf_get_error(b)) return 5;
    struct bpf_link *a = kprobe ? bpf_program__attach_kprobe(enter, false, "hook_file_open")
                                : bpf_program__attach_trace(enter);
    if (!a || libbpf_get_error(a)) return 5;
    struct ring_buffer *ring = ring_buffer__new(bpf_map__fd(events), receive, NULL, NULL);
    if (!ring) return 6;
    uint32_t zero = 0, tid = (uint32_t)syscall(SYS_gettid);
    struct key key = { .tid = tid };
    uint64_t epoch = 1;
    if (bpf_map_update_elem(bpf_map__fd(target), &zero, &tid, BPF_ANY) ||
        bpf_map_update_elem(bpf_map__fd(generation), &zero, &epoch, BPF_ANY) ||
        expect(ring, 1, 1)) return 7;
    epoch = 0;
    if (bpf_map_update_elem(bpf_map__fd(generation), &zero, &epoch, BPF_ANY) || expect(ring, 0, 0)) return 8;
    /* A synthetic in-flight entry makes the real hook's duplicate entry fail,
       then its real exit emits a crossing and exposes the injected loss. */
    epoch = 1;
    if (bpf_map_update_elem(bpf_map__fd(inflight), &key, &epoch, BPF_ANY)) return 9;
    epoch = 2;
    if (bpf_map_update_elem(bpf_map__fd(generation), &zero, &epoch, BPF_ANY) || expect(ring, 1, 2)) return 10;
    struct counts lost = {};
    if (bpf_map_lookup_elem(bpf_map__fd(failures), &zero, &lost) || lost.map_loss != 1 || lost.unmatched || lost.ring_loss) return 11;
    /* Overflow the undrained ring with actual hook pairs and require loss. */
    for (unsigned i = 0; i < 1000; i++) if (open_once()) return 12;
    if (bpf_map_lookup_elem(bpf_map__fd(failures), &zero, &lost) || !lost.ring_loss) return 13;
    printf("real hook same=1 unknown=1 return=0 synthetic_crossing=1 map_loss=%llu ring_loss=%llu\n",
           (unsigned long long)lost.map_loss, (unsigned long long)lost.ring_loss);
    ring_buffer__free(ring);
    bpf_link__destroy(a); bpf_link__destroy(b); bpf_object__close(obj);
    return 0;
}
