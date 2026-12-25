/* Test-only same-process uprobe fixture; does not qualify supervisor custody. */
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <dlfcn.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

struct marker { uint64_t attempt, operation, phase, generation, leader_generation, monotonic_ns; uint32_t pid, tid; };
static uint32_t expected_tid;
static unsigned seen;
static void (*invoke)(uint64_t, uint64_t, uint64_t);
static int receive(void *context, void *data, size_t size)
{
    (void)context;
    if (size != sizeof(struct marker)) return -1;
    struct marker *event = data;
    if (event->attempt != 42 || event->operation != 7 || event->phase != (seen ? 99U : 1U) ||
        event->pid != (uint32_t)getpid() || event->tid != expected_tid ||
        !event->generation || !event->leader_generation || !event->monotonic_ns) return -1;
    seen++;
    return 0;
}
static void *worker(void *unused)
{
    (void)unused;
    expected_tid = (uint32_t)syscall(SYS_gettid);
    invoke(42, 7, 1);
    return NULL;
}
int main(int argc, char **argv)
{
    if (argc != 3) return 2;
    void *library = dlopen(argv[2], RTLD_NOW | RTLD_LOCAL);
    if (!library || !(invoke = dlsym(library, "asb_replay_apply_marker"))) return 3;
    struct bpf_object *object = bpf_object__open_file(argv[1], NULL);
    if (!object || libbpf_get_error(object)) return 4;
    if (bpf_object__load(object)) { fprintf(stderr, "BPF load unavailable\n"); return 5; }
    struct bpf_program *program = bpf_object__find_program_by_name(object, "replay_marker");
    LIBBPF_OPTS(bpf_uprobe_opts, opts, .func_name = "asb_replay_apply_marker");
    struct bpf_link *link = bpf_program__attach_uprobe_opts(program, getpid(), argv[2], 0, &opts);
    if (!link || libbpf_get_error(link)) return 6;
    struct ring_buffer *ring = ring_buffer__new(bpf_object__find_map_fd_by_name(object, "events"), receive, NULL, NULL);
    if (!ring) return 7;
    pthread_t thread;
    if (pthread_create(&thread, NULL, worker, NULL) || pthread_join(thread, NULL)) return 8;
    if (ring_buffer__poll(ring, 1000) < 0 || seen != 1) return 9;
    pid_t child = fork();
    if (child < 0) return 11;
    if (!child) { invoke(42, 7, 1); _exit(0); }
    int status;
    if (waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status)) return 12;
    if (ring_buffer__poll(ring, 100) < 0 || seen != 1) return 13;
    expected_tid = (uint32_t)syscall(SYS_gettid);
    invoke(42, 7, 99);
    if (ring_buffer__poll(ring, 1000) < 0 || seen != 2) return 14;
    uint32_t zero = 0; uint64_t drops = 0;
    if (bpf_map_lookup_elem(bpf_object__find_map_fd_by_name(object, "drops"), &zero, &drops) || drops) return 10;
    ring_buffer__free(ring); bpf_link__destroy(link); bpf_object__close(object); dlclose(library);
    puts("kernel-observed marker matched calling thread; child excluded; malformed phase captured as untrusted input; custody unverified");
    return 0;
}
