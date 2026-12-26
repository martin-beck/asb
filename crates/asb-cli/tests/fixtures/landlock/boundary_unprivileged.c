/* Exercise the actual helper parser and callback without a privileged BPF load. */
#define ASB_BOUNDARY_TEST
#include <stdint.h>
struct instance { int marker_error, integrity_error; unsigned long long marker; };
struct reader;
static int boundary_request_marker(struct instance *, uint64_t);
static int boundary_integrity_ok(struct instance *, struct reader *);
#include "landlock_core.c"
#include <assert.h>
#include <sys/wait.h>

static int raced_peer = -1;
static unsigned char raced_request[40];
static void boundary_test_after_peer_check(void) {
  if (raced_peer >= 0) {
    assert(send(raced_peer, raced_request, sizeof(raced_request), 0) == sizeof(raced_request));
    raced_peer = -1;
  }
}
static int boundary_request_marker(struct instance *instance, uint64_t sequence) {
  instance->marker = sequence;
  return instance->marker_error ? -1 : 0;
}
static int boundary_integrity_ok(struct instance *instance, struct reader *reader) {
  return !instance->integrity_error && !reader->truncations;
}

static void frame(unsigned char *out, unsigned seq, unsigned kind, unsigned turn) {
  memset(out, 0, 40);
  memcpy(out, "ASBC", 4);
  out[4] = out[5] = 1; out[6] = kind;
  memset(out + 8, 7, 16);
  out[31] = seq; out[39] = turn;
}
static void connect_channel(int sockets[2], struct boundary_channel *channel) {
  assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sockets) == 0);
  char descriptor[32];
  snprintf(descriptor, sizeof(descriptor), "%d", sockets[0]);
  assert(boundary_fd(descriptor) == sockets[0]);
  *channel = (struct boundary_channel){ .fd = sockets[0], .next = 1, .turn = 1 };
}
static void observe(struct reader *reader, unsigned sequence) {
  struct boundary_marker marker = { .kind = 0x4153424dULL, .sequence = sequence };
  assert(receive(reader, &marker, sizeof(marker)) == 0);
}
static void ack(int peer, struct boundary_channel *channel, struct instance *instance,
                struct reader *reader, const unsigned char *request) {
  unsigned char response[40], expected[40];
  assert(boundary_ack(channel, instance, reader) == 0);
  assert(recv(peer, response, sizeof(response), 0) == sizeof(response));
  memcpy(expected, request, sizeof(expected)); expected[5] = 2;
  assert(!memcmp(response, expected, sizeof(expected)));
}

int main(void) {
  pid_t stdin_test = fork();
  assert(stdin_test >= 0);
  if (!stdin_test) {
    int pair[2], pipefd[2]; char byte = 0;
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
    assert(dup2(pair[0], STDIN_FILENO) == STDIN_FILENO); close(pair[0]);
    int fd = replay_marker_stdin_channel();
    assert(fd >= 3 && (fcntl(fd, F_GETFD) & FD_CLOEXEC));
    assert(read(STDIN_FILENO, &byte, 1) == 0);
    assert(write(pair[1], "X", 1) == 1 && read(fd, &byte, 1) == 1 && byte == 'X');
    close(fd); close(pair[1]);
    assert(pipe(pipefd) == 0 && dup2(pipefd[0], STDIN_FILENO) == STDIN_FILENO);
    close(pipefd[0]); close(pipefd[1]);
    assert(replay_marker_stdin_channel() < 0);
    _exit(0);
  }
  int status;
  assert(waitpid(stdin_test, &status, 0) == stdin_test && WIFEXITED(status) && WEXITSTATUS(status) == 0);
  int sockets[2]; unsigned char request[40], byte;
  struct boundary_channel channel; struct reader reader = {0}; struct instance instance = {0};
  (void)fallback_next; (void)halt;
  connect_channel(sockets, &channel);
  frame(request, 1, 1, 1);
  /* Even input that arrives after the startup poll can have preceded readiness. */
  assert(boundary_peer_quiet(sockets[0]) == 0);
  assert(send(sockets[1], request, 17, 0) == 17);
  assert(boundary_peer_quiet(sockets[0]) < 0);
  assert(boundary_read(&channel, &instance, &reader) == 0 && channel.used == 17);
  assert(send(sockets[1], request + 17, 23, 0) == 23);
  assert(boundary_read(&channel, &instance, &reader) == 0 && channel.pending && instance.marker == 1);
  assert(boundary_ack(&channel, &instance, &reader) == 0);
  assert(recv(sockets[1], &byte, 1, 0) < 0 && errno == EAGAIN);
  observe(&reader, 1); ack(sockets[1], &channel, &instance, &reader, request);
  frame(request, 2, 2, 1);
  assert(send(sockets[1], request, 40, 0) == 40);
  assert(boundary_read(&channel, &instance, &reader) == 0);
  observe(&reader, 2); ack(sockets[1], &channel, &instance, &reader, request);
  frame(request, 3, 1, 2);
  assert(send(sockets[1], request, 40, 0) == 40);
  assert(boundary_read(&channel, &instance, &reader) == 0);
  observe(&reader, 3); ack(sockets[1], &channel, &instance, &reader, request);
  frame(request, 4, 2, 2);
  assert(send(sockets[1], request, 40, 0) == 40);
  assert(boundary_read(&channel, &instance, &reader) == 0);
  observe(&reader, 4); ack(sockets[1], &channel, &instance, &reader, request);
  assert(shutdown(sockets[1], SHUT_WR) == 0);
  assert(boundary_read(&channel, &instance, &reader) == 0 && channel.closed);
  assert(recv(sockets[1], &byte, 1, 0) == 0);
  assert(!boundary_incomplete(&channel, true));
  assert(boundary_incomplete(&channel, false));
  close(sockets[0]); close(sockets[1]);

  /* Input already queued while a marker is pending is rejected. */
  reader = (struct reader){0}; instance = (struct instance){0};
  connect_channel(sockets, &channel);
  frame(request, 1, 1, 1); assert(send(sockets[1], request, 40, 0) == 40);
  assert(boundary_read(&channel, &instance, &reader) == 0);
  frame(request, 2, 2, 1); assert(send(sockets[1], request, 40, 0) == 40);
  assert(boundary_read(&channel, &instance, &reader) < 0);
  close(sockets[0]); close(sockets[1]);

  /* Deterministically write after the best-effort poll and before ACK. */
  reader = (struct reader){0}; instance = (struct instance){0};
  connect_channel(sockets, &channel);
  frame(request, 1, 1, 1); assert(send(sockets[1], request, 40, 0) == 40);
  assert(boundary_read(&channel, &instance, &reader) == 0);
  observe(&reader, 1);
  frame(raced_request, 2, 2, 1); raced_peer = sockets[1];
  ack(sockets[1], &channel, &instance, &reader, request);
  assert(boundary_read(&channel, &instance, &reader) == 0 && channel.pending);
  assert(boundary_incomplete(&channel, true));
  close(sockets[0]); close(sockets[1]);

  reader = (struct reader){0}; instance = (struct instance){0};
  connect_channel(sockets, &channel);
  frame(request, 2, 2, 1); assert(send(sockets[1], request, 40, 0) == 40);
  assert(boundary_read(&channel, &instance, &reader) < 0);
  close(sockets[0]); close(sockets[1]);

  reader = (struct reader){0}; instance = (struct instance){ .marker_error = 1 };
  connect_channel(sockets, &channel);
  frame(request, 1, 1, 1); assert(send(sockets[1], request, 40, 0) == 40);
  assert(boundary_read(&channel, &instance, &reader) < 0 && !channel.pending);
  close(sockets[0]); close(sockets[1]);

  reader = (struct reader){0}; instance = (struct instance){0};
  connect_channel(sockets, &channel);
  frame(request, 1, 1, 1); assert(send(sockets[1], request, 40, 0) == 40);
  assert(boundary_read(&channel, &instance, &reader) == 0);
  observe(&reader, 1); instance.integrity_error = 1;
  assert(boundary_ack(&channel, &instance, &reader) < 0);
  assert(recv(sockets[1], &byte, 1, 0) < 0 && errno == EAGAIN);
  close(sockets[0]); close(sockets[1]);

  reader = (struct reader){0}; instance = (struct instance){0};
  connect_channel(sockets, &channel);
  frame(request, 1, 1, 1); assert(send(sockets[1], request, 17, 0) == 17);
  assert(boundary_read(&channel, &instance, &reader) == 0 && channel.used == 17);
  assert(shutdown(sockets[1], SHUT_WR) == 0);
  assert(boundary_read(&channel, &instance, &reader) < 0);
  assert(boundary_incomplete(&channel, true));
  close(sockets[0]); close(sockets[1]);

  reader = (struct reader){0}; instance = (struct instance){0};
  connect_channel(sockets, &channel);
  frame(request, 1, 1, 1); assert(send(sockets[1], request, 40, 0) == 40);
  assert(boundary_read(&channel, &instance, &reader) == 0);
  observe(&reader, 1); ack(sockets[1], &channel, &instance, &reader, request);
  assert(shutdown(sockets[1], SHUT_WR) == 0);
  assert(boundary_read(&channel, &instance, &reader) < 0);
  assert(boundary_incomplete(&channel, true));
  close(sockets[0]); close(sockets[1]);

  reader = (struct reader){0}; instance = (struct instance){0};
  connect_channel(sockets, &channel);
  frame(request, 1, 1, 1); assert(send(sockets[1], request, 40, 0) == 40);
  assert(boundary_read(&channel, &instance, &reader) == 0);
  observe(&reader, 1);
  struct boundary_marker duplicate = { .kind = 0x4153424dULL, .sequence = 1 };
  assert(receive(&reader, &duplicate, sizeof(duplicate)) < 0);
  assert(boundary_ack(&channel, &instance, &reader) < 0);
  close(sockets[0]); close(sockets[1]);
  return 0;
}
