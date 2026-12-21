/* Disposable guest only. No agent, provider, policy, or wall-clock barrier. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

struct natural_probe_state { uint64_t entry, exit; uint32_t tid, entered, completed, exhausted, active; };
static unsigned notices;
static int notice(void *ctx, void *data, size_t size)
{
    (void)ctx; (void)data;
    if (size != sizeof(uint32_t)) return -1;
    notices++;
    return 0;
}
int main(int argc, char **argv)
{
    if (argc < 2 || argc > 3 || (argc == 3 && strcmp(argv[2], "--exhaust"))) return 2;
    int exhaust = argc == 3;
    struct bpf_object *obj = bpf_object__open_file(argv[1], NULL);
    if (libbpf_get_error(obj) || bpf_object__load(obj)) return 3;
    struct bpf_program *enter = bpf_object__find_program_by_name(obj, "enter_hook");
    struct bpf_program *nested = bpf_object__find_program_by_name(obj, "nested_gate");
    struct bpf_program *exit = bpf_object__find_program_by_name(obj, "exit_hook");
    struct bpf_map *gate = bpf_object__find_map_by_name(obj, "gate");
    struct bpf_map *epoch = bpf_object__find_map_by_name(obj, "epoch");
    struct bpf_map *release = bpf_object__find_map_by_name(obj, "release");
    struct bpf_map *notifications = bpf_object__find_map_by_name(obj, "notifications");
    if (!enter || !nested || !exit || !gate || !epoch || !release || !notifications) return 4;
    struct bpf_link *a = bpf_program__attach_trace(enter);
    struct bpf_link *b = bpf_program__attach_trace(nested);
    struct bpf_link *c = bpf_program__attach_trace(exit);
    if (libbpf_get_error(a) || libbpf_get_error(b) || libbpf_get_error(c)) return 5;
    struct ring_buffer *ring = ring_buffer__new(bpf_map__fd(notifications), notice, NULL, NULL);
    if (!ring) return 6;
    int start[2], ready[2];
    if (pipe(start) || pipe(ready)) return 7;
    pid_t child = fork();
    if (child < 0) return 8;
    if (!child) {
        close(start[1]); close(ready[0]);
        int fd = socket(AF_INET, SOCK_DGRAM, 0);
        uint32_t tid = (uint32_t)syscall(SYS_gettid);
        char go;
        if (fd < 0 || write(ready[1], &tid, sizeof(tid)) != sizeof(tid) || read(start[0], &go, 1) != 1) _exit(20);
        struct sockaddr_in addr = { .sin_family = AF_INET, .sin_port = htons(9), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
        int rc = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
        close(fd);
        _exit(rc ? 21 : 0);
    }
    close(start[0]); close(ready[1]);
    uint32_t zero = 0, tid = 0, released = 0;
    uint64_t generation = 1;
    struct natural_probe_state s = {};
    if (read(ready[0], &tid, sizeof(tid)) != sizeof(tid)) return 9;
    s.tid = tid;
    if (bpf_map_update_elem(bpf_map__fd(gate), &zero, &s, BPF_ANY) ||
        bpf_map_update_elem(bpf_map__fd(epoch), &zero, &generation, BPF_ANY) ||
        write(start[1], "x", 1) != 1 || ring_buffer__poll(ring, 5000) < 0 || notices != 1) return 10;
    if (!exhaust) {
        if (bpf_map_lookup_elem(bpf_map__fd(gate), &zero, &s) || !s.entered || !s.active || s.exhausted || s.entry != 1) return 11;
        generation = 2;
        released = 1;
        if (bpf_map_update_elem(bpf_map__fd(epoch), &zero, &generation, BPF_ANY) ||
            bpf_map_update_elem(bpf_map__fd(release), &zero, &released, BPF_ANY)) return 12;
    }
    int status;
    if (waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status)) return 13;
    if (bpf_map_lookup_elem(bpf_map__fd(gate), &zero, &s) || !s.entered || !s.completed || s.active ||
        s.exhausted != (unsigned)exhaust || s.entry != 1 || s.exit != (exhaust ? 1U : 2U)) return 14;
    printf("real_nested_hook crossing entry=%llu exit=%llu entered=%u completed=%u exhausted=%u\n",
           (unsigned long long)s.entry, (unsigned long long)s.exit, s.entered, s.completed, s.exhausted);
    ring_buffer__free(ring);
    bpf_link__destroy(a); bpf_link__destroy(b); bpf_link__destroy(c); bpf_object__close(obj);
    return 0;
}
