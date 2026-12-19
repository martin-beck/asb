/* Opt-in guest fixture; compile with the same libbpf dependencies as the helper. */
#define main asb_landlock_real_main
#include "landlock_core.c"
#undef main
#include <assert.h>

int main(void) {
  int sockets[2];
  assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sockets) == 0);
  struct boundary_channel channel = { .fd = sockets[0], .next = 1, .turn = 1, .pending = true };
  struct reader reader = { .expected_marker = 1 };
  struct instance instance = {0};
  char byte;
  assert(boundary_ack(&channel, &instance, &reader) == 0);
  assert(recv(sockets[1], &byte, 1, 0) < 0 && errno == EAGAIN);
  assert(!reader.marker_seen && channel.pending);
  struct boundary_marker marker = { .kind = 0x4153424dULL, .sequence = 1 };
  assert(receive(&reader, &marker, sizeof(marker)) == 0);
  assert(reader.marker_seen && channel.pending);
  assert(receive(&reader, &marker, sizeof(marker)) < 0);
  assert(reader.truncations == 1);
  close(sockets[0]); close(sockets[1]);

  assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sockets) == 0);
  channel = (struct boundary_channel){ .fd = sockets[0], .next = 3, .turn = 2 };
  reader = (struct reader){0};
  assert(shutdown(sockets[1], SHUT_WR) == 0);
  assert(boundary_read(&channel, &instance, &reader) == 0 && channel.closed);
  assert(send(sockets[1], "x", 1, MSG_NOSIGNAL) < 0 && errno == EPIPE);
  close(sockets[0]); close(sockets[1]);

  assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sockets) == 0);
  channel = (struct boundary_channel){ .fd = sockets[0], .next = 2, .turn = 1 };
  assert(shutdown(sockets[1], SHUT_WR) == 0);
  assert(boundary_read(&channel, &instance, &reader) < 0 && !channel.closed);
  close(sockets[0]); close(sockets[1]);
  return 0;
}
