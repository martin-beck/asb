/* Compile with the same libbpf headers/library as the helper. */
#define main collector_main
#include "apparmor_core.c"
#undef main
#include <assert.h>
#include <sys/wait.h>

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
int main(void)
{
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
