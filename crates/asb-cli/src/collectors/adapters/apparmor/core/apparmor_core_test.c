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
int main(void)
{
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
