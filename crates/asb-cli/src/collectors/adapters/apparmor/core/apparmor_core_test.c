/* Compile with the same libbpf headers/library as the helper. */
#define main collector_main
#include "apparmor_core.c"
#undef main
#include <assert.h>
#include <sys/wait.h>
#include <sys/mman.h>

static int poll_results[8];
static size_t poll_count, poll_index;
static int fake_poll(struct ring_buffer *ring, int timeout)
{
    (void)ring;
    assert(timeout == 0 && poll_index < poll_count);
    return poll_results[poll_index++];
}
static void check_drain(const int *results, size_t count, int expected)
{
    assert(count <= sizeof(poll_results) / sizeof(poll_results[0]));
    memcpy(poll_results, results, count * sizeof(*results));
    poll_count = count;
    poll_index = 0;
    assert(drain_ring(NULL, fake_poll) == expected);
    assert(poll_index == count);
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
    struct event hook = { .id = 1, .start_boottime_ns = 0x123456789ULL };
    struct event audit = { .id = 0, .start_boottime_ns = 0x123456789ULL };
    struct fork_event forked = { .parent_start_boottime_ns = 0x123456789ULL, .child_start_boottime_ns = 0x987654321ULL };
    for (unsigned i = 0; i < 100000; i++) {
        assert(receive(NULL, i % 2 ? &audit : &hook, sizeof(hook)) == 0);
        if (i % 100 == 0) assert(receive(NULL, &forked, sizeof(forked)) == 0);
    }
    struct final final = {};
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
        assert(header.magic == 0x41534c4cU && header.version == 5 && header.sequence == expected++);
        assert(header.length >= sizeof(header) && header.length <= (size_t)length - pos);
        if (header.kind == 2) {
            uint16_t id;
            uint64_t generation;
            memcpy(&id, data + pos + sizeof(header), sizeof(id));
            assert(header.length == sizeof(header) + (id ? 88 : sizeof(audit)));
            memcpy(&generation, data + pos + header.length - sizeof(generation), sizeof(generation));
            assert(generation == hook.start_boottime_ns);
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
}
int main(void)
{
    check_buffered_burst();
    check_flush_failure();
    check_immediate_write_failure();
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
    assert(live_admitted_task((uint32_t)child, &admitted));
    struct lifetime stale = admitted;
    stale.start_ticks++;
    assert(!live_admitted_task((uint32_t)child, &stale));
    struct lifetime wrong_group = admitted;
    wrong_group.tgid = (uint32_t)getpid();
    assert(!live_admitted_task((uint32_t)child, &wrong_group));
    assert(kill(child, SIGTERM) == 0);
    assert(waitpid(child, NULL, 0) == child);
    assert(!live_admitted_task((uint32_t)child, &admitted));
    const int interrupted[] = { -EINTR, 2, -EINTR, 0 };
    const int persistent[] = { -EINTR, -EINTR, -EINTR, -EINTR };
    const int failed[] = { 1, -EIO };
    check_drain(interrupted, 4, 0);
    check_drain(persistent, 4, -EINTR);
    check_drain(failed, 2, -EIO);
    return 0;
}
