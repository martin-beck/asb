/* Run only in an isolated guest with BPF privileges. */
#define _GNU_SOURCE
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <linux/bpf.h>
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <unistd.h>

#define CLOSED (1ULL << 63)
struct marker { uint64_t kind, value; };
struct control { uint32_t command, unused; uint64_t value; };
struct failure_counts { uint64_t reservation, contention, overflow, marker; };
static unsigned events, markers, errors;
static int stress;
static pthread_barrier_t start_barrier;
static int receive(void *context, void *data, size_t size) {
    (void)context;
    if (size != sizeof(struct marker)) { errors++; return 0; }
    struct marker *record = data;
    if (stress) {
        if (record->kind == 1 && record->value == 3 && !markers) events++;
        else if (record->kind == 2 && record->value == 44 && !markers) markers++;
        else errors++;
        return 0;
    }
    if (record->kind == 1 && record->value == 1 && !markers) events++;
    else if (record->kind == 2 && record->value == 42 && !markers) markers++;
    else if (record->kind == 1 && record->value == 2 && markers == 1) events++;
    else if (record->kind == 2 && record->value == 43 && markers == 1) markers++;
    else errors++;
    return 0;
}
static void *worker(void *argument) {
    int cpu = *(int *)argument;
    cpu_set_t selected;
    CPU_ZERO(&selected);
    CPU_SET(cpu, &selected);
    if (pthread_setaffinity_np(pthread_self(), sizeof(selected), &selected)) return (void *)1;
    int barrier = pthread_barrier_wait(&start_barrier);
    if (barrier && barrier != PTHREAD_BARRIER_SERIAL_THREAD) return (void *)1;
    for (int i = 0; i < 200; i++) syscall(SYS_getpgid, 0);
    return NULL;
}
static int control(int fd, uint32_t command, uint64_t value) {
    struct control ctx = { .command = command, .value = value };
    LIBBPF_OPTS(bpf_test_run_opts, opts, .ctx_in = &ctx, .ctx_size_in = sizeof(ctx));
    int result = bpf_prog_test_run_opts(fd, &opts);
    return result ? result : (int)opts.retval;
}
int main(int argc, char **argv) {
    if (argc != 2) return 2;
    struct bpf_object *object = bpf_object__open_file(argv[1], NULL);
    if (libbpf_get_error(object) || bpf_object__load(object)) return 3;
    struct bpf_program *probe = bpf_object__find_program_by_name(object, "callback");
    struct bpf_program *control_prog = bpf_object__find_program_by_name(object, "control_epoch");
    struct bpf_map *state_map = bpf_object__find_map_by_name(object, "state");
    struct bpf_map *fail_map = bpf_object__find_map_by_name(object, "failures");
    struct bpf_map *event_map = bpf_object__find_map_by_name(object, "events");
    if (!probe || !control_prog || !state_map || !fail_map || !event_map) return 4;
    struct bpf_link *link = bpf_program__attach_trace(probe);
    if (libbpf_get_error(link)) return 5;
    struct ring_buffer *ring = ring_buffer__new(bpf_map__fd(event_map), receive, NULL, NULL);
    if (!ring) return 6;
    int fd = bpf_program__fd(control_prog), map = bpf_map__fd(state_map);
    uint32_t key = 0;
    uint64_t state = CLOSED;
    struct failure_counts failures = {0};
    if (bpf_map_update_elem(map, &key, &state, BPF_ANY)) return 7;
    if (control(fd, 2, 0) != 2 || control(fd, 2, 0x80000000ULL) != 2 || control(fd, 2, 1)) return 34;
    if (control(fd, 3, 42) != 2 || control(fd, 3, 0) != 3 || control(fd, 2, 2) != 2) return 35;
    syscall(SYS_getpgid, 0);
    /* Hold one admission across close; reopen must fail until it finishes. */
    if (control(fd, 5, 1ULL << 32) || control(fd, 1, 0) || bpf_map_lookup_elem(map, &key, &state)) return 8;
    if (state != (CLOSED | (1ULL << 32) | 1) || control(fd, 2, 2) != 2 || control(fd, 3, 42) != 2) return 9;
    /* A callback that loaded the old epoch before closure must fail its CAS. */
    if (control(fd, 4, 1ULL << 32) != 5) return 17;
    if (control(fd, 6, 0) || bpf_map_lookup_elem(map, &key, &state)) return 26;
    if (state != (CLOSED | (1ULL << 32)) || control(fd, 2, 0) != 2 || control(fd, 2, 1) != 2) return 27;
    if (control(fd, 6, 0) != 6 || bpf_map_lookup_elem(map, &key, &state)) return 28;
    if (state != (CLOSED | (1ULL << 32))) return 29;
    syscall(SYS_getpgid, 0);
    if (control(fd, 3, 42)) return 10;
    if (control(fd, 2, 2)) return 14;
    /* A delayed CAS must not retry into the newly opened generation. */
    if (control(fd, 7, 1ULL << 32) != 5) return 30;
    if (bpf_map_lookup_elem(map, &key, &state) || state != (2ULL << 32)) return 31;
    if (control(fd, 7, 2ULL << 32)) return 32;
    if (bpf_map_lookup_elem(map, &key, &state) || state != (2ULL << 32)) return 33;
    syscall(SYS_getpgid, 0);
    if (control(fd, 1, 0) || bpf_map_lookup_elem(map, &key, &state)) return 15;
    if (state != (CLOSED | (2ULL << 32)) || control(fd, 2, 1) != 2 ||
        control(fd, 2, 2) != 2 || control(fd, 3, 43)) return 16;
    for (int i = 0; i < 10 && markers != 2; i++) if (ring_buffer__poll(ring, 100) < 0) return 11;
    if (bpf_map_lookup_elem(bpf_map__fd(fail_map), &key, &failures)) return 12;
    printf("events=%u markers=%u errors=%u reservation=%llu contention=%llu overflow=%llu state=%llx\n", events, markers, errors,
           (unsigned long long)failures.reservation, (unsigned long long)failures.contention,
           (unsigned long long)failures.overflow, (unsigned long long)state);
    int result = events == 2 && markers == 2 && !errors && !failures.reservation && !failures.contention && !failures.overflow ? 0 : 13;
    if (result) return result;
    events = markers = errors = 0;
    stress = 1;
    if (control(fd, 2, 3)) return 18;
    pthread_t threads[4];
    int cpus[4], selected = 0;
    cpu_set_t allowed;
    if (sched_getaffinity(0, sizeof(allowed), &allowed)) return 19;
    for (int cpu = 0; cpu < CPU_SETSIZE && selected < 4; cpu++)
        if (CPU_ISSET(cpu, &allowed)) cpus[selected++] = cpu;
    if (selected != 4 || pthread_barrier_init(&start_barrier, NULL, 4)) return 19;
    for (int i = 0; i < 4; i++) if (pthread_create(&threads[i], NULL, worker, &cpus[i])) return 19;
    for (int i = 0; i < 4; i++) {
        void *status;
        if (pthread_join(threads[i], &status) || status) return 20;
    }
    if (pthread_barrier_destroy(&start_barrier)) return 20;
    if (control(fd, 1, 0) || bpf_map_lookup_elem(map, &key, &state)) return 21;
    if (state != (CLOSED | (3ULL << 32))) return 22;
    int marker_result = control(fd, 3, 44);
    int first_marker_result = marker_result;
    if (marker_result == 4) {
        /* Free capacity but do not infer a boundary from this drain. */
        if (ring_buffer__poll(ring, 100) < 0) return 23;
        marker_result = control(fd, 3, 44);
    }
    if (marker_result) return 22;
    for (int i = 0; i < 30 && !markers; i++) if (ring_buffer__poll(ring, 100) < 0) return 23;
    if (bpf_map_lookup_elem(bpf_map__fd(fail_map), &key, &failures)) return 24;
    printf("stress events=%u markers=%u errors=%u reservation=%llu contention=%llu overflow=%llu marker_failures=%llu\n",
           events, markers, errors, (unsigned long long)failures.reservation,
           (unsigned long long)failures.contention, (unsigned long long)failures.overflow,
           (unsigned long long)failures.marker);
    result = markers == 1 && !errors && !failures.overflow &&
             failures.marker == (uint64_t)(first_marker_result == 4) &&
             events + failures.reservation + failures.contention == 800 ? 0 : 25;
    ring_buffer__free(ring);
    bpf_link__destroy(link);
    bpf_object__close(object);
    return result;
}
