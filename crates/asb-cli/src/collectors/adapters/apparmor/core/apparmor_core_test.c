/* Compile with the same libbpf headers/library as the helper. */
#define main collector_main
#define ASB_BOUNDARY_TEST
#include <time.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
static int test_clock_gettime(clockid_t, struct timespec *);
#define clock_gettime test_clock_gettime
static int test_ring_buffer__poll(struct ring_buffer *, int);
static struct bpf_map *test_find_map(const struct bpf_object *, const char *);
static int test_map_fd(const struct bpf_map *);
static __u32 test_key_size(const struct bpf_map *);
static int test_lookup(int, const void *, void *);
static int test_next_key(int, const void *, void *);
static int test_link_destroy(struct bpf_link *);
static struct bpf_program *test_find_program(const struct bpf_object *, const char *);
static struct bpf_link *test_program_attach(const struct bpf_program *);
static struct bpf_link *test_program_attach_kprobe(const struct bpf_program *, bool, const char *);
static FILE *test_fopen(const char *, const char *);
static int test_program_fd(const struct bpf_program *);
static int test_program_info(int, void *, __u32 *);
#define ring_buffer__poll test_ring_buffer__poll
#define bpf_object__find_map_by_name test_find_map
#define bpf_map__fd test_map_fd
#define bpf_map__key_size test_key_size
#define bpf_map_lookup_elem test_lookup
#define bpf_map_get_next_key test_next_key
#define bpf_link__destroy test_link_destroy
#define bpf_object__find_program_by_name test_find_program
#define bpf_program__attach test_program_attach
#define bpf_program__attach_kprobe test_program_attach_kprobe
#define fopen test_fopen
#define bpf_program__fd test_program_fd
#define bpf_obj_get_info_by_fd test_program_info
#include <stdint.h>
struct instance;
static int boundary_request_marker(struct instance *, uint64_t);
static int boundary_integrity_ok(struct instance *);
#include "apparmor_core.c"
#undef clock_gettime
#undef main
#undef ring_buffer__poll
#undef bpf_object__find_map_by_name
#undef bpf_map__fd
#undef bpf_map__key_size
#undef bpf_map_lookup_elem
#undef bpf_map_get_next_key
#undef bpf_link__destroy
#undef bpf_object__find_program_by_name
#undef bpf_program__attach
#undef bpf_program__attach_kprobe
#undef fopen
#undef bpf_program__fd
#undef bpf_obj_get_info_by_fd
#include <assert.h>
#include <sys/wait.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>

static uint64_t fake_program_misses;
static bool fake_program_info_failure;
static bool trace_attach;
static int attach_attempts, attach_failure;
static const char *attach_names[3];
static struct bpf_program *test_find_program(const struct bpf_object *obj, const char *name)
{
    (void)obj;
    if (!trace_attach) return (struct bpf_program *)(uintptr_t)1;
    assert(attach_attempts < 3);
    attach_names[attach_attempts] = name;
    return (struct bpf_program *)(uintptr_t)(attach_attempts + 1);
}
static struct bpf_link *test_program_attach(const struct bpf_program *program)
{
    assert(trace_attach && (uintptr_t)program == (uintptr_t)(attach_attempts + 1));
    attach_attempts++;
    if (attach_attempts == attach_failure) { errno = EIO; return NULL; }
    return (struct bpf_link *)(uintptr_t)attach_attempts;
}
static struct bpf_link *test_program_attach_kprobe(const struct bpf_program *program, bool retprobe, const char *symbol)
{
    assert(!retprobe && !strcmp(symbol, "begin_new_exec"));
    return test_program_attach(program);
}
static FILE *test_fopen(const char *path, const char *mode)
{
    if (!trace_attach || strcmp(path, "/proc/kallsyms")) return fopen(path, mode);
    FILE *symbols = tmpfile();
    assert(symbols && fputs("1 T begin_new_exec\n", symbols) >= 0);
    rewind(symbols);
    return symbols;
}
static int test_program_fd(const struct bpf_program *program) { (void)program; return 1; }
static int test_program_info(int fd, void *output, __u32 *length)
{
    (void)fd; (void)length;
    if (fake_program_info_failure) return -1;
    ((struct asb_bpf_prog_info_misses *)output)->recursion_misses = fake_program_misses;
    return 0;
}

static bool marker_fails, integrity_fails;
static struct bpf_link *destroyed[8], *failed_link;
static size_t destroyed_count;
static int test_link_destroy(struct bpf_link *link)
{
    assert(destroyed_count < sizeof(destroyed) / sizeof(destroyed[0]));
    destroyed[destroyed_count++] = link;
    return link == failed_link ? -EIO : 0;
}
static void check_lifecycle_attach_order(void)
{
    trace_attach = true;
    for (int fallback = 0; fallback <= 1; fallback++) for (int failure_at = 0; failure_at <= 3; failure_at++) {
        const char *expected[] = { "apparmor_task_exit", fallback ? "apparmor_prepare_exec_fallback" : "apparmor_prepare_exec", "apparmor_fork" };
        struct instance in = {};
        attach_attempts = 0; attach_failure = failure_at; destroyed_count = 0;
        failed_link = NULL; reader_errors = 0;
        assert((attach_lifecycle(&in, fallback) == 0) == (failure_at == 0));
        int attempts = failure_at ? failure_at : 3;
        assert(attach_attempts == attempts && in.count == (size_t)(failure_at ? failure_at - 1 : 3));
        for (int i = 0; i < attempts; i++) assert(!strcmp(attach_names[i], expected[i]));
        assert(in.exit_link == (in.count ? (struct bpf_link *)(uintptr_t)1 : NULL));
        detach(&in);
        assert(destroyed_count == (size_t)(failure_at ? failure_at - 1 : 3));
        if (destroyed_count) assert(destroyed[destroyed_count - 1] == (struct bpf_link *)(uintptr_t)1);
        assert(!in.count && !in.exit_link && !reader_errors);
    }
    trace_attach = false;
}
static void check_detach_order(void)
{
    struct bpf_link *fork = (struct bpf_link *)(uintptr_t)1;
    struct bpf_link *exec = (struct bpf_link *)(uintptr_t)2;
    struct bpf_link *exit = (struct bpf_link *)(uintptr_t)3;
    struct bpf_link *ret = (struct bpf_link *)(uintptr_t)4;
    struct bpf_link *entry = (struct bpf_link *)(uintptr_t)5;
    struct instance in = { .links = {fork, exec, exit, ret, entry}, .count = 5, .exit_link = exit };
    destroyed_count = 0; failed_link = fork; reader_errors = 0;
    detach(&in);
    assert(destroyed_count == 5 && destroyed[0] == entry && destroyed[1] == ret &&
           destroyed[2] == exec && destroyed[3] == fork && destroyed[4] == exit);
    assert(!in.count && !in.exit_link && reader_errors == 1);
    detach(&in);
    assert(destroyed_count == 5 && reader_errors == 1);
    in = (struct instance){ .links = {fork, exec}, .count = 2 };
    destroyed_count = 0; failed_link = NULL; reader_errors = 0;
    detach(&in);
    assert(destroyed_count == 2 && destroyed[0] == exec && destroyed[1] == fork && !reader_errors);
    in = (struct instance){ .links = {fork, exec}, .count = 2 };
    destroyed_count = 0; failed_link = exec;
    rollback_links(&in, 1);
    assert(destroyed_count == 1 && destroyed[0] == exec && in.count == 1 && reader_errors == 1);
    detach(&in);
    assert(destroyed_count == 2 && destroyed[1] == fork && reader_errors == 1);
    reader_errors = 0; failed_link = NULL;
}
static uint64_t requested_marker;
static void check_exit_frame(void)
{
    FILE *capture = tmpfile();
    assert(capture);
    int saved = dup(STDOUT_FILENO);
    assert(saved >= 0 && fflush(stdout) == 0 && dup2(fileno(capture), STDOUT_FILENO) >= 0);
    wire_version = 19; sequence = 0; reader_errors = 0;
    struct exit_event event = { .tgid = 41, .tid = 42, .start_ticks = 7,
        .start_boottime_ns = 101, .process_start_boottime_ns = 100, .exit_ns = 200 };
    assert(receive(NULL, &event, sizeof(event)) == 0 && fflush(stdout) == 0);
    assert(dup2(saved, STDOUT_FILENO) >= 0); close(saved);
    rewind(capture);
    struct header header = {};
    struct exit_event decoded = {};
    assert(fread(&header, sizeof(header), 1, capture) == 1);
    assert(fread(&decoded, sizeof(decoded), 1, capture) == 1);
    assert(header.kind == 6 && header.version == 19 && header.sequence == 1 &&
           header.length == sizeof(header) + sizeof(decoded));
    assert(!memcmp(&event, &decoded, sizeof(event)));
    fclose(capture);
    sequence = 0; wire_version = 7;
}
static int boundary_request_marker(struct instance *instance, uint64_t seq)
{
    (void)instance;
    requested_marker = seq;
    return marker_fails ? -1 : 0;
}
static int boundary_integrity_ok(struct instance *instance)
{
    (void)instance;
    return !integrity_fails && !reader_errors;
}
static void boundary_frame(unsigned char *out, unsigned seq, unsigned kind, unsigned turn)
{
    memset(out, 0, 40);
    memcpy(out, "ASBC", 4);
    out[4] = out[5] = 1; out[6] = kind;
    memset(out + 8, 7, 16);
    out[31] = seq; out[39] = turn;
}
static void check_boundary(void)
{
    pid_t stdin_test = fork();
    assert(stdin_test >= 0);
    if (!stdin_test) {
        int pair[2], pipefd[2];
        assert(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
        assert(dup2(pair[0], STDIN_FILENO) == STDIN_FILENO);
        close(pair[0]);
        int channel = replay_marker_stdin_channel();
        assert(channel >= 3 && (fcntl(channel, F_GETFD) & FD_CLOEXEC));
        char byte = 0;
        assert(read(STDIN_FILENO, &byte, 1) == 0);
        assert(write(pair[1], "X", 1) == 1 && read(channel, &byte, 1) == 1 && byte == 'X');
        close(channel); close(pair[1]);
        assert(pipe(pipefd) == 0 && dup2(pipefd[0], STDIN_FILENO) == STDIN_FILENO);
        close(pipefd[0]); close(pipefd[1]);
        assert(replay_marker_stdin_channel() < 0);
        _exit(0);
    }
    int status;
    assert(waitpid(stdin_test, &status, 0) == stdin_test && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    int sockets[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sockets) == 0);
    char descriptor[32];
    snprintf(descriptor, sizeof(descriptor), "%d", sockets[0]);
    assert(boundary_fd(descriptor) == sockets[0]);
    struct boundary_channel channel = { .fd = sockets[0], .next = 1, .turn = 1 };
    struct reader reader = {};
    struct instance instance = {};
    unsigned char request[40], reply[40];
    boundary_frame(request, 1, 1, 1);
    assert(send(sockets[1], request, 17, 0) == 17);
    /* A partial frame can be buffered but cannot be acknowledged. */
    assert(boundary_read(&channel, &instance, &reader) == 0 && channel.used == 17);
    assert(boundary_ack(&channel, &instance, &reader) == 0);
    assert(recv(sockets[1], reply, sizeof(reply), 0) < 0 && errno == EAGAIN);
    assert(shutdown(sockets[1], SHUT_WR) == 0);
    assert(boundary_read(&channel, &instance, &reader) < 0);
    assert(boundary_incomplete(&channel, true));
    close(sockets[0]); close(sockets[1]);

    assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sockets) == 0);
    channel = (struct boundary_channel){ .fd = sockets[0], .next = 1, .turn = 1 };
    reader = (struct reader){};
    boundary_frame(request, 2, 2, 1);
    assert(send(sockets[1], request, 40, 0) == 40);
    assert(boundary_read(&channel, &instance, &reader) < 0);
    close(sockets[0]); close(sockets[1]);

    assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sockets) == 0);
    channel = (struct boundary_channel){ .fd = sockets[0], .next = 1, .turn = 1 };
    reader = (struct reader){};
    boundary_frame(request, 1, 1, 1);
    assert(send(sockets[1], request, 40, 0) == 40);
    assert(boundary_read(&channel, &instance, &reader) == 0 && channel.pending && requested_marker == 1);
    struct boundary_marker begin = { .kind = 0x4153424dULL, .sequence = 1 };
    assert(receive(&reader, &begin, sizeof(begin)) == 0);
    integrity_fails = true;
    assert(boundary_ack(&channel, &instance, &reader) < 0);
    assert(recv(sockets[1], reply, sizeof(reply), 0) < 0 && errno == EAGAIN);
    integrity_fails = false;
    assert(boundary_ack(&channel, &instance, &reader) == 0);
    assert(recv(sockets[1], reply, sizeof(reply), 0) == 40 && reply[5] == 2);
    boundary_frame(request, 2, 2, 1);
    assert(send(sockets[1], request, 40, 0) == 40);
    assert(boundary_read(&channel, &instance, &reader) == 0);
    struct boundary_marker end = { .kind = 0x4153424dULL, .sequence = 2 };
    assert(receive(&reader, &end, sizeof(end)) == 0);
    assert(boundary_ack(&channel, &instance, &reader) == 0);
    assert(recv(sockets[1], reply, sizeof(reply), 0) == 40 && reply[5] == 2);
    assert(shutdown(sockets[1], SHUT_WR) == 0);
    assert(boundary_read(&channel, &instance, &reader) == 0 && channel.closed);
    assert(recv(sockets[1], reply, sizeof(reply), 0) == 0);
    assert(!boundary_incomplete(&channel, true));
    close(sockets[0]); close(sockets[1]);

    assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sockets) == 0);
    channel = (struct boundary_channel){ .fd = sockets[0], .next = 1, .turn = 1 };
    reader = (struct reader){};
    marker_fails = true;
    boundary_frame(request, 1, 1, 1);
    assert(send(sockets[1], request, 40, 0) == 40);
    assert(boundary_read(&channel, &instance, &reader) < 0 && !channel.pending);
    marker_fails = false;
    close(sockets[0]); close(sockets[1]);

    /* Marker observation is strictly ordered and never emitted as an event. */
    reader_errors = 0;
    reader = (struct reader){ .expected_marker = 1 };
    struct boundary_marker marker = { .kind = 0x4153424dULL, .sequence = 1 };
    assert(receive(&reader, &marker, sizeof(marker)) == 0 && reader.marker_seen);
    assert(receive(&reader, &marker, sizeof(marker)) < 0 && reader_errors == 1);
    reader_errors = 0;
    reader = (struct reader){ .expected_marker = 2 };
    assert(receive(&reader, &marker, sizeof(marker)) < 0 && reader_errors == 1);
    reader_errors = 0;
}
static int poll_results[8];
static size_t poll_count, poll_index;
static uint64_t clock_values[32];
static size_t clock_count, clock_index;
static bool fake_clock_enabled;
static uint64_t fake_clock(void)
{
    assert(clock_index < clock_count);
    return clock_values[clock_index++];
}
static int test_clock_gettime(clockid_t clock, struct timespec *value)
{
    if (!fake_clock_enabled) return clock_gettime(clock, value);
    uint64_t stamp = fake_clock();
    if (!stamp) { errno = EIO; return -1; }
    value->tv_sec = (time_t)(stamp / 1000000000ULL);
    value->tv_nsec = (long)(stamp % 1000000000ULL);
    return 0;
}
static int map_integrity, map_root, map_other, map_causes, map_hook_causes;
static bool fake_residual, fake_lookup_error;
static uint32_t fake_tid;
static unsigned fake_residual_count;
static struct lifetime fake_identity;
static struct bpf_map *test_find_map(const struct bpf_object *obj, const char *name)
{
    (void)obj;
    return (struct bpf_map *)(!strcmp(name, "integrity") ? &map_integrity :
        !strcmp(name, "root_seen") ? &map_root :
        !strcmp(name, "correlation_causes") ? &map_causes :
        !strcmp(name, "depth_limit_hooks") ? &map_hook_causes : &map_other);
}
static int test_map_fd(const struct bpf_map *map)
{
    return map == (struct bpf_map *)&map_integrity ? 1 :
        map == (struct bpf_map *)&map_root ? 2 :
        map == (struct bpf_map *)&map_causes ? 4 :
        map == (struct bpf_map *)&map_hook_causes ? 5 : 3;
}
static __u32 test_key_size(const struct bpf_map *map)
{
    (void)map;
    return sizeof(uint32_t);
}
static int test_lookup(int fd, const void *key, void *value)
{
    (void)key;
    if (fd == 3 && fake_residual) {
        if (fake_lookup_error) { errno = EIO; return -1; }
        *(struct lifetime *)value = fake_identity;
        return 0;
    }
    if (fd == 1) {
        struct final *receipt = value;
        *receipt = (struct final){ .ring_drops = 7, .reserved = 99 };
    } else if (fd == 4) {
        memset(value, 0, 5 * sizeof(uint64_t));
    } else if (fd == 5) {
        *(uint64_t *)value = 0;
    } else {
        assert(fd == 2);
        *(uint64_t *)value = 1;
    }
    return 0;
}
static int test_next_key(int fd, const void *key, void *next)
{
    if (fd == 3 && fake_residual) {
        uint32_t current = key ? *(const uint32_t *)key - fake_tid + 1 : 0;
        if (current < fake_residual_count) { *(uint32_t *)next = fake_tid + current; return 0; }
    }
    return -ENOENT;
}
static int fake_poll(struct ring_buffer *ring, int timeout)
{
    (void)ring;
    assert(timeout == 0 && poll_index < poll_count);
    return poll_results[poll_index++];
}
static int test_ring_buffer__poll(struct ring_buffer *ring, int timeout)
{
    return fake_poll(ring, timeout);
}
static void check_drain(const int *results, size_t count, int expected)
{
    assert(count <= sizeof(poll_results) / sizeof(poll_results[0]));
    memcpy(poll_results, results, count * sizeof(*results));
    poll_count = count;
    poll_index = 0;
    assert(drain_ring(NULL, fake_poll, now) == expected);
    assert(poll_index == count);
}
static void check_deadline(const int *results, size_t count, const uint64_t *times,
                           size_t time_count, int expected, size_t polls)
{
    assert(count <= sizeof(poll_results) / sizeof(poll_results[0]));
    assert(time_count <= sizeof(clock_values) / sizeof(clock_values[0]));
    memcpy(poll_results, results, count * sizeof(*results));
    memcpy(clock_values, times, time_count * sizeof(*times));
    poll_count = count; poll_index = 0;
    clock_count = time_count; clock_index = 0;
    assert(drain_ring(NULL, fake_poll, fake_clock) == expected);
    assert(poll_index == polls && clock_index == time_count);
}
static void check_settlement_timeout(void)
{
    struct instance instance = {
        .obj = (struct bpf_object *)&map_integrity,
        .ring = (struct ring_buffer *)&map_integrity,
    };
    const uint64_t times[] = {1, 2, DRAIN_BUDGET_NS + 1};
    memcpy(clock_values, times, sizeof(times));
    clock_count = 3; clock_index = 0;
    poll_results[0] = 4; poll_count = 1; poll_index = 0;
    reader_errors = 0; fake_clock_enabled = true;
    struct final_v11 settled = settle(&instance);
    struct final receipt = settled.integrity;
    fake_clock_enabled = false;
    assert(clock_index == 3 && poll_index == 1);
    assert(receipt.reserved == 2 && receipt.ring_drops == 7);
    assert(receipt.reader_truncations >= 1);
    FILE *stream = tmpfile();
    assert(stream && emit_to(stream, 3, &receipt, sizeof(receipt)) == 0);
    assert(fflush(stream) == 0 && fseek(stream, sizeof(struct header), SEEK_SET) == 0);
    struct final emitted;
    assert(fread(&emitted, sizeof(emitted), 1, stream) == 1);
    assert(emitted.reserved == 2 && emitted.ring_drops == 7 && emitted.reader_truncations >= 1);
    assert(fclose(stream) == 0);
    reader_errors = 0;
}
static void check_terminal_receipt(int result, bool has_ring, uint64_t expected)
{
    struct instance instance = {
        .obj = (struct bpf_object *)&map_integrity,
        .ring = has_ring ? (struct ring_buffer *)&map_integrity : NULL,
    };
    poll_results[0] = result;
    poll_count = has_ring ? 1 : 0;
    poll_index = 0;
    reader_errors = 0;
    struct final_v11 settled = settle(&instance);
    struct final receipt = settled.integrity;
    assert(poll_index == poll_count);
    assert(receipt.reserved == expected && receipt.ring_drops == 7);
    assert(receipt.reader_truncations >= (result < 0 && has_ring ? 1U : 0U));
    FILE *stream = tmpfile();
    assert(stream && emit_to(stream, 3, &receipt, sizeof(receipt)) == 0);
    assert(fflush(stream) == 0 && fseek(stream, sizeof(struct header), SEEK_SET) == 0);
    struct final emitted;
    assert(fread(&emitted, sizeof(emitted), 1, stream) == 1);
    assert(emitted.reserved == expected && emitted.ring_drops == 7);
    assert(fclose(stream) == 0);
    reader_errors = 0;
}
static void check_lifecycle_miss_receipt(void)
{
    struct instance instance = { .obj = (struct bpf_object *)&map_integrity };
    reader_errors = 0; fake_program_misses = 1;
    struct final_v11 result = settle(&instance);
    assert(result.integrity.lifecycle_gaps == 3 && !result.integrity.reader_truncations);
    fake_program_misses = 0; fake_program_info_failure = true;
    result = settle(&instance);
    assert(result.integrity.reader_truncations == 1);
    reader_errors = 0; fake_program_info_failure = false;
}
static void check_detach_failure_receipt(void)
{
    struct bpf_link *fork = (struct bpf_link *)(uintptr_t)1;
    struct bpf_link *exit = (struct bpf_link *)(uintptr_t)2;
    struct bpf_link *hook = (struct bpf_link *)(uintptr_t)3;
    struct bpf_link *links[] = {fork, exit, hook};
    for (size_t index = 0; index < 3; index++) {
        struct instance instance = { .obj = (struct bpf_object *)&map_integrity,
            .links = {fork, exit, hook}, .count = 3, .exit_link = exit };
        destroyed_count = 0; failed_link = links[index]; reader_errors = 0;
        struct final_v11 result = settle(&instance);
        assert(result.integrity.reader_truncations == 1 && destroyed_count == 3);
        detach(&instance);
        assert(destroyed_count == 3 && reader_errors == 1);
    }
    struct instance rollback = { .obj = (struct bpf_object *)&map_integrity,
        .ring = (struct ring_buffer *)&map_integrity,
        .links = {fork, hook}, .count = 2 };
    destroyed_count = 0; failed_link = hook; reader_errors = 0;
    poll_results[0] = 0; poll_count = 1; poll_index = 0;
    rollback_links(&rollback, 1);
    struct final_v11 result = settle(&rollback);
    assert(result.integrity.reader_truncations == 1 && destroyed_count == 2 && poll_index == 1);
    FILE *stream = tmpfile();
    assert(stream && emit_to(stream, 3, &result, sizeof(result)) == 0);
    assert(fflush(stream) == 0 && fseek(stream, sizeof(struct header), SEEK_SET) == 0);
    struct final_v11 emitted;
    assert(fread(&emitted, sizeof(emitted), 1, stream) == 1 && emitted.integrity.reader_truncations == 1);
    assert(fclose(stream) == 0);
    reader_errors = 0; failed_link = NULL;
}
static void check_diagnostic_pipe(bool closed)
{
    int channel[2];
    assert(pipe(channel) == 0);
    if (closed) assert(close(channel[0]) == 0);
    if (!closed) {
        int flags = fcntl(channel[1], F_GETFL);
        assert(flags >= 0 && fcntl(channel[1], F_SETFL, flags | O_NONBLOCK) == 0);
        char buffer[4096] = {};
        while (write(channel[1], buffer, sizeof(buffer)) > 0) {}
        assert(errno == EAGAIN);
        assert(fcntl(channel[1], F_SETFL, flags) == 0);
    }
    pid_t child = fork();
    assert(child >= 0);
    if (!child) {
        alarm(5);
        if (!closed) close(channel[0]);
        assert(dup2(channel[1], STDERR_FILENO) >= 0);
        close(channel[1]);
        settlement_diagnostic("apparmor-core: residual_task test=1\n");
        FILE *stream = tmpfile();
        struct final receipt = {};
        assert(stream && emit_to(stream, 3, &receipt, sizeof(receipt)) == 0);
        assert(fflush(stream) == 0 && fclose(stream) == 0);
        _exit(0);
    }
    close(channel[1]);
    int status;
    assert(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    if (!closed) close(channel[0]);
}
static void check_diagnostic_socket(void)
{
    int channel[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, channel) == 0);
    int saved = dup(STDERR_FILENO);
    assert(saved >= 0 && dup2(channel[1], STDERR_FILENO) >= 0);
    settlement_diagnostic("socket diagnostic\n");
    assert(dup2(saved, STDERR_FILENO) >= 0 && close(saved) == 0);
    char message[32] = {};
    assert(read(channel[0], message, sizeof(message)) == 18 && !strcmp(message, "socket diagnostic\n"));
    close(channel[0]); close(channel[1]);
}
static void check_diagnostic_pending_sigpipe(void)
{
    int channel[2];
    assert(pipe(channel) == 0 && close(channel[0]) == 0);
    pid_t child = fork();
    assert(child >= 0);
    if (!child) {
        assert(dup2(channel[1], STDERR_FILENO) >= 0 && close(channel[1]) == 0);
        sigset_t blocked, previous, pending;
        sigemptyset(&blocked); sigaddset(&blocked, SIGPIPE);
        assert(sigprocmask(SIG_BLOCK, &blocked, &previous) == 0);
        assert(raise(SIGPIPE) == 0 && sigpending(&pending) == 0 && sigismember(&pending, SIGPIPE) == 1);
        settlement_diagnostic("pending diagnostic\n");
        assert(sigpending(&pending) == 0 && sigismember(&pending, SIGPIPE) == 1);
        sigset_t current;
        assert(sigprocmask(SIG_SETMASK, NULL, &current) == 0 && sigismember(&current, SIGPIPE) == 1);
        struct timespec zero = {};
        assert(sigtimedwait(&blocked, NULL, &zero) == SIGPIPE);
        assert(sigprocmask(SIG_SETMASK, &previous, NULL) == 0);
        _exit(0);
    }
    close(channel[1]);
    int status;
    assert(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
}
static void check_diagnostic_file_limit(void)
{
    pid_t child = fork();
    assert(child >= 0);
    if (!child) {
        FILE *file = tmpfile();
        assert(file && dup2(fileno(file), STDERR_FILENO) >= 0);
        struct rlimit limit = { .rlim_cur = 0, .rlim_max = 0 };
        assert(setrlimit(RLIMIT_FSIZE, &limit) == 0);
        settlement_diagnostic("limited diagnostic\n");
        _exit(0);
    }
    int status;
    assert(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
}
static bool check_profile(const char *text)
{
    FILE *stream = fmemopen((void *)text, strlen(text), "r");
    assert(stream);
    bool result = complain_profile_stream(stream);
    fclose(stream);
    return result;
}
static bool check_offsets(const char *text)
{
    FILE *stream = fmemopen((void *)text, strlen(text), "r");
    assert(stream);
    bool result = zero_time_offsets(stream);
    fclose(stream);
    return result;
}
static void check_buffered_burst(void)
{
    FILE *capture = tmpfile();
    assert(capture);
    int saved = dup(STDOUT_FILENO);
    assert(saved >= 0 && dup2(fileno(capture), STDOUT_FILENO) >= 0);
    assert(setvbuf(stdout, (char *)output_buffer, _IOFBF, sizeof(output_buffer)) == 0);
    sequence = 0;
    assert(emit(1, NULL, 0) == 0);
    for (unsigned i = 0; i <= APPARMOR_HOOK_COUNT; i++) {
        struct receipt item = { .id = i, .status = 1 };
        assert(emit(4, &item, sizeof(item)) == 0);
    }
    assert(fflush(stdout) == 0);
    struct stat visible;
    assert(fstat(fileno(capture), &visible) == 0);
    assert(visible.st_size == 32 + 82 * 40);
    struct event hook = { .id = 1, .start_boottime_ns = 0x123456789ULL, .process_start_boottime_ns = 0x123456780ULL };
    struct compact_event compact = { .id = 1, .start_boottime_ns = 0x123456789ULL, .process_start_boottime_ns = 0x123456780ULL };
    struct event audit = { .id = 0, .start_boottime_ns = 0x123456789ULL, .process_start_boottime_ns = 0x123456780ULL };
    struct fork_event forked = { .parent_start_boottime_ns = 0x123456789ULL, .child_start_boottime_ns = 0x987654321ULL };
    for (unsigned i = 0; i < 100000; i++) {
        if (i % 2) assert(receive(NULL, &audit, sizeof(audit)) == 0);
        else if (i % 4) assert(receive(NULL, &compact, sizeof(compact)) == 0);
        else assert(receive(NULL, &hook, sizeof(hook)) == 0);
        if (i % 100 == 0) assert(receive(NULL, &forked, sizeof(forked)) == 0);
    }
    struct final final = { .reserved = 1 };
    assert(emit(3, &final, sizeof(final)) == 0 && fflush(stdout) == 0);
    assert(fseek(capture, 0, SEEK_END) == 0);
    long length = ftell(capture);
    assert(length > 0);
    const unsigned char *data = mmap(NULL, length, PROT_READ, MAP_PRIVATE, fileno(capture), 0);
    assert(data != MAP_FAILED);
    size_t pos = 0;
    uint64_t expected = 1;
    while (pos < (size_t)length) {
        assert((size_t)length - pos >= sizeof(struct header));
        struct header header;
        memcpy(&header, data + pos, sizeof(header));
        assert(header.magic == 0x41534c4cU && header.version == 7 && header.sequence == expected++);
        assert(header.length >= sizeof(header) && header.length <= (size_t)length - pos);
        if (header.kind == 2) {
            uint16_t id;
            uint64_t generation;
            memcpy(&id, data + pos + sizeof(header), sizeof(id));
            assert(header.length == sizeof(header) + (id ? 96 : sizeof(audit)));
            memcpy(&generation, data + pos + header.length - sizeof(generation), sizeof(generation));
            assert(generation == hook.process_start_boottime_ns);
            memcpy(&generation, data + pos + header.length - 2 * sizeof(generation), sizeof(generation));
            assert(generation == hook.start_boottime_ns);
        } else if (header.kind == 3) {
            struct final decoded;
            assert(header.length == sizeof(header) + sizeof(decoded));
            memcpy(&decoded, data + pos + sizeof(header), sizeof(decoded));
            assert(decoded.reserved == 1);
        } else if (header.kind == 5) {
            struct fork_event decoded;
            assert(header.length == sizeof(header) + sizeof(decoded));
            memcpy(&decoded, data + pos + sizeof(header), sizeof(decoded));
            assert(decoded.parent_start_boottime_ns == forked.parent_start_boottime_ns);
            assert(decoded.child_start_boottime_ns == forked.child_start_boottime_ns);
        }
        pos += header.length;
    }
    assert(pos == (size_t)length && expected == 101085);
    assert(munmap((void *)data, length) == 0);
    assert(dup2(saved, STDOUT_FILENO) >= 0 && close(saved) == 0);
    assert(fclose(capture) == 0);
}
static void check_flush_failure(void)
{
    FILE *full = fopen("/dev/full", "w");
    assert(full);
    int saved = dup(STDOUT_FILENO);
    assert(saved >= 0 && dup2(fileno(full), STDOUT_FILENO) >= 0);
    clearerr(stdout);
    assert(emit(1, NULL, 0) == 0);
    assert(fflush(stdout) != 0);
    clearerr(stdout);
    assert(dup2(saved, STDOUT_FILENO) >= 0 && close(saved) == 0);
    assert(fclose(full) == 0);
}
static ssize_t fail_write(void *cookie, const char *data, size_t size)
{
    (void)cookie; (void)data; (void)size;
    errno = EIO;
    return -1;
}
static void check_immediate_write_failure(void)
{
    cookie_io_functions_t callbacks = { .write = fail_write };
    FILE *stream = fopencookie(NULL, "w", callbacks);
    assert(stream && setvbuf(stream, NULL, _IONBF, 0) == 0);
    assert(emit_to(stream, 1, NULL, 0) != 0);
    fclose(stream);

    FILE *full = fopen("/dev/full", "w");
    assert(full && fflush(stdout) == 0);
    int saved = dup(STDOUT_FILENO);
    assert(saved >= 0 && dup2(fileno(full), STDOUT_FILENO) >= 0);
    assert(setvbuf(stdout, NULL, _IONBF, 0) == 0);
    struct exit_event event = { .tgid = 41, .tid = 42, .start_ticks = 7,
        .start_boottime_ns = 101, .process_start_boottime_ns = 100, .exit_ns = 200 };
    reader_errors = 0;
    assert(receive(NULL, &event, sizeof(event)) < 0 && reader_errors == 1);
    clearerr(stdout);
    assert(dup2(saved, STDOUT_FILENO) >= 0 && close(saved) == 0);
    assert(setvbuf(stdout, (char *)output_buffer, _IOFBF, sizeof(output_buffer)) == 0);
    assert(fclose(full) == 0);
    reader_errors = 0;
}
static void check_boundary_flush(void)
{
    int sockets[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sockets) == 0);
    struct instance instance = {};
    struct reader reader = { .expected_marker = 1, .marker_seen = true };
    struct boundary_channel channel = { .fd = sockets[0], .next = 1, .turn = 1, .pending = true };
    boundary_frame(channel.frame, 1, 1, 1);
    FILE *capture = tmpfile();
    assert(capture);
    int saved = dup(STDOUT_FILENO);
    assert(saved >= 0 && dup2(fileno(capture), STDOUT_FILENO) >= 0);
    assert(emit(1, NULL, 0) == 0);
    struct stat visible;
    assert(fstat(fileno(capture), &visible) == 0 && visible.st_size == 0);
    assert(boundary_ack(&channel, &instance, &reader) == 0);
    unsigned char reply[40];
    assert(recv(sockets[1], reply, sizeof(reply), 0) == sizeof(reply));
    assert(fstat(fileno(capture), &visible) == 0 && visible.st_size == 32);
    assert(reply[5] == 2 && !channel.pending && channel.next == 2);
    assert(dup2(saved, STDOUT_FILENO) >= 0 && close(saved) == 0);
    assert(fclose(capture) == 0);
    close(sockets[0]); close(sockets[1]);

    assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sockets) == 0);
    channel = (struct boundary_channel){ .fd = sockets[0], .next = 1, .turn = 1, .pending = true };
    reader = (struct reader){ .expected_marker = 1, .marker_seen = true };
    boundary_frame(channel.frame, 1, 1, 1);
    FILE *full = fopen("/dev/full", "w");
    assert(full);
    saved = dup(STDOUT_FILENO);
    assert(saved >= 0 && dup2(fileno(full), STDOUT_FILENO) >= 0);
    clearerr(stdout);
    assert(emit(1, NULL, 0) == 0);
    assert(boundary_ack(&channel, &instance, &reader) < 0);
    assert(recv(sockets[1], reply, sizeof(reply), 0) < 0 && errno == EAGAIN);
    clearerr(stdout);
    assert(dup2(saved, STDOUT_FILENO) >= 0 && close(saved) == 0);
    assert(fclose(full) == 0);
    close(sockets[0]); close(sockets[1]);
}
int main(void)
{
    check_lifecycle_attach_order();
    check_exit_frame();
    check_boundary();
    check_buffered_burst();
    check_flush_failure();
    check_immediate_write_failure();
    check_boundary_flush();
    assert(supported_release_name("7.3.8"));
    assert(supported_release_name("7.3.8-custom"));
    assert(supported_release_name("7.3.8+local"));
    assert(!supported_release_name("7.3.7"));
    assert(!supported_release_name("7.3.80"));
    assert(!supported_release_name("7.3.8rc1"));
    assert(!supported_release_name(""));
    struct stat initial = { .st_dev = 4, .st_ino = ASB_INIT_PID_NS_INO };
    struct stat same = initial;
    assert(initial_pid_namespace(&initial, &same));
    same.st_ino++;
    assert(!initial_pid_namespace(&initial, &same));
    initial.st_ino++;
    assert(!initial_pid_namespace(&initial, &same));
    initial.st_ino = same.st_ino = ASB_INIT_PID_NS_INO;
    same.st_dev++;
    assert(!initial_pid_namespace(&initial, &same));
    assert(check_offsets("monotonic 0 0\nboottime 0 0\n"));
    assert(!check_offsets("monotonic 1 0\nboottime 0 0\n"));
    assert(!check_offsets("monotonic 0 0\nboottime 0 1\n"));
    assert(!check_offsets("monotonic 0 0\n"));
    assert(!check_offsets("monotonic 0 0\nboottime 0 0\nboottime 0 0\n"));
    assert(check_profile("other (enforce)\nasb-observe-complain (complain)\n"));
    assert(!check_profile("asb-observe-complain (enforce)\n"));
    assert(!check_profile("asb-observe-complain-other (complain)\n"));
    assert(!check_profile("asb-observe-complain (complain)\nasb-observe-complain (complain)\n"));
    pid_t child = fork();
    assert(child >= 0);
    if (!child) { pause(); _exit(0); }
    char pid[16];
    snprintf(pid, sizeof(pid), "%u", (unsigned)child);
    struct lifetime admitted = { .tgid = (uint32_t)child };
    assert(start_ticks(pid, &admitted.start_ticks) == 0);
    char old_name[16];
    assert(prctl(PR_GET_NAME, old_name) == 0 && prctl(PR_SET_NAME, "asb\nfixture") == 0);
    char self_pid[16]; uint64_t self_ticks = 0;
    snprintf(self_pid, sizeof(self_pid), "%u", (unsigned)getpid());
    assert(start_ticks(self_pid, &self_ticks) == 0 && self_ticks);
    assert(prctl(PR_SET_NAME, old_name) == 0);
    struct admitted_observation detail;
    assert(live_admitted_task((uint32_t)child, &admitted, &detail));
    assert(detail.observed_tid == (uint32_t)child && detail.observed_tgid == (uint32_t)child &&
           detail.before_ticks == admitted.start_ticks && detail.after_ticks == admitted.start_ticks);
    struct lifetime stale = admitted;
    stale.start_ticks++;
    assert(!live_admitted_task((uint32_t)child, &stale, &detail) && !strcmp(detail.stage, "start-mismatch"));
    struct lifetime wrong_group = admitted;
    wrong_group.tgid = (uint32_t)getpid();
    assert(!live_admitted_task((uint32_t)child, &wrong_group, &detail) && !strcmp(detail.stage, "identity"));
    assert(kill(child, SIGTERM) == 0);
    siginfo_t info = {};
    assert(waitid(P_PID, (id_t)child, &info, WEXITED | WNOWAIT) == 0);
    assert(!live_admitted_task((uint32_t)child, &admitted, &detail) && !strcmp(detail.stage, "status-fields") && detail.state == 'Z');
    assert(waitpid(child, NULL, 0) == child);
    assert(!live_admitted_task((uint32_t)child, &admitted, &detail) && !strcmp(detail.stage, "stat-before") && detail.error == ENOENT);
    fake_residual = true; fake_tid = (uint32_t)child; fake_identity = admitted; fake_residual_count = 1;
    struct instance diagnostic_instance = { .obj = (struct bpf_object *)&map_integrity };
    FILE *diagnostic = tmpfile();
    assert(diagnostic);
    int saved_stderr = dup(STDERR_FILENO);
    assert(saved_stderr >= 0 && fflush(stderr) == 0 && dup2(fileno(diagnostic), STDERR_FILENO) >= 0);
    assert(admitted_remainder(&diagnostic_instance) == 1);
    assert(fflush(stderr) == 0 && dup2(saved_stderr, STDERR_FILENO) >= 0 && close(saved_stderr) == 0);
    assert(fseek(diagnostic, 0, SEEK_SET) == 0);
    char message[1024] = {};
    assert(fread(message, 1, sizeof(message) - 1, diagnostic) > 0);
    assert(strstr(message, "residual_task tid=") && strstr(message, "stage=stat-before errno=2"));
    assert(fclose(diagnostic) == 0);
    diagnostic = tmpfile();
    assert(diagnostic);
    saved_stderr = dup(STDERR_FILENO);
    assert(saved_stderr >= 0 && fflush(stderr) == 0 && dup2(fileno(diagnostic), STDERR_FILENO) >= 0);
    fake_residual_count = 33; fake_lookup_error = true;
    assert(admitted_remainder(&diagnostic_instance) == 33);
    assert(fflush(stderr) == 0 && dup2(saved_stderr, STDERR_FILENO) >= 0 && close(saved_stderr) == 0);
    assert(fseek(diagnostic, 0, SEEK_SET) == 0);
    unsigned records = 0;
    while (fgets(message, sizeof(message), diagnostic)) {
        if (strstr(message, "residual_task tid=")) { records++; assert(strstr(message, "stage=map-lookup errno=5")); }
        if (strstr(message, "diagnostics_suppressed=1")) break;
    }
    assert(records == 32 && strstr(message, "diagnostics_suppressed=1"));
    assert(fclose(diagnostic) == 0);
    fake_residual = false; fake_lookup_error = false;
    check_diagnostic_pipe(true);
    check_diagnostic_pipe(false);
    check_diagnostic_socket();
    check_diagnostic_pending_sigpipe();
    check_diagnostic_file_limit();
    const int interrupted[] = { -EINTR, 2, -EINTR, 0 };
    const int persistent[] = { -EINTR, -EINTR, -EINTR, -EINTR };
    const int failed[] = { 1, -EIO };
    check_drain(interrupted, 4, 0);
    check_drain(persistent, 4, -EINTR);
    check_drain(failed, 2, -EIO);
    const int busy[] = {1, -EINTR, 1};
    const uint64_t timeout[] = {1, 2, 3, 4, 5, 6, DRAIN_BUDGET_NS + 1};
    check_deadline(busy, 3, timeout, 7, -ETIMEDOUT, 3);
    const int empty[] = {0};
    const uint64_t just_in_time[] = {1, 2, DRAIN_BUDGET_NS};
    check_deadline(empty, 1, just_in_time, 3, 0, 1);
    const uint64_t late_zero[] = {1, 2, DRAIN_BUDGET_NS + 1};
    check_deadline(empty, 1, late_zero, 3, -ETIMEDOUT, 1);
    const uint64_t deadline_before_poll[] = {1, DRAIN_BUDGET_NS + 1};
    check_deadline(empty, 1, deadline_before_poll, 2, -ETIMEDOUT, 0);
    const uint64_t clock_start_failure[] = {0};
    check_deadline(empty, 1, clock_start_failure, 1, -EIO, 0);
    const uint64_t clock_failure[] = {1, 2, 0};
    check_deadline(empty, 1, clock_failure, 3, -EIO, 1);
    const uint64_t clock_reverse[] = {2, 1};
    check_deadline(empty, 1, clock_reverse, 2, -EIO, 0);
    check_settlement_timeout();
    check_detach_order();
    check_detach_failure_receipt();
    check_terminal_receipt(0, true, 1);
    check_terminal_receipt(-EIO, true, 2);
    check_terminal_receipt(0, false, 2);
    check_lifecycle_miss_receipt();
    return 0;
}
