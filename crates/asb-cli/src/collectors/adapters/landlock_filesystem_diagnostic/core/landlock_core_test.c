/* Compile with the same libbpf headers and library as the collector. */
#define main collector_main
#include "landlock_core.c"
#undef main
#include <assert.h>
#include <sys/wait.h>

static int results[8];
static size_t count, cursor;
static int fake_poll(struct ring_buffer *ring, int timeout) {
  (void)ring;
  assert(timeout == 0 && cursor < count);
  return results[cursor++];
}
static void check_drain(const int *values, size_t length, int expected) {
  assert(length <= sizeof(results) / sizeof(results[0]));
  memcpy(results, values, length * sizeof(*values));
  count = length;
  cursor = 0;
  assert(drain_ring(NULL, fake_poll) == expected && cursor == length);
}
int main(void) {
  const int success[] = {4, -EINTR, 2, 0};
  const int interrupted[] = {-EINTR, -EINTR, -EINTR, -EINTR};
  const int failed[] = {1, -EIO};
  check_drain(success, 4, 0);
  check_drain(interrupted, 4, -EINTR);
  check_drain(failed, 2, -EIO);
  struct final terminal = { .drain_outcome = 1 };
  assert(sizeof(terminal) == 56 && terminal.drain_outcome == 1);
  int channel[2];
  assert(pipe(channel) == 0);
  pid_t child = fork();
  assert(child >= 0);
  if (!child) {
    char value;
    close(channel[1]);
    _exit(read(channel[0], &value, 1) == 1 ? 0 : 1);
  }
  close(channel[0]);
  char pid[32];
  snprintf(pid, sizeof(pid), "%ld", (long)child);
  struct task_lifetime identity = {.tgid = (uint32_t)child};
  assert(read_start_ticks(pid, &identity.start_ticks) == 0);
  assert(observe_admitted_task((uint32_t)child, &identity) == TASK_OBSERVATION_MATCH);
  identity.start_ticks++;
  assert(observe_admitted_task((uint32_t)child, &identity) == TASK_OBSERVATION_IDENTITY_MISMATCH);
  identity.start_ticks--;
  identity.tgid++;
  assert(observe_admitted_task((uint32_t)child, &identity) == TASK_OBSERVATION_IDENTITY_MISMATCH);
  identity.tgid--;
  assert(write(channel[1], "x", 1) == 1 && close(channel[1]) == 0);
  siginfo_t info = {};
  assert(waitid(P_PID, (id_t)child, &info, WEXITED | WNOWAIT) == 0);
  assert(info.si_pid == child && info.si_code == CLD_EXITED);
  assert(observe_admitted_task((uint32_t)child, &identity) == TASK_OBSERVATION_EXITED);
  int status;
  assert(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
  assert(observe_admitted_task((uint32_t)child, &identity) == TASK_OBSERVATION_UNAVAILABLE);
  return 0;
}
