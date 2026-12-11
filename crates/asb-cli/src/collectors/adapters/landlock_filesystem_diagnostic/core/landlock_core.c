/* Project-local libbpf reader for ASB's bounded Landlock frame protocol. */
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#define MAGIC 0x41534c4cU
#define VERSION 1U
struct header { uint32_t magic; uint16_t version, kind; uint32_t length, cpu; uint64_t sequence, monotonic_ns; } __attribute__((packed));
struct event { uint16_t hook_id; int16_t outcome; uint32_t pid, tid, pad; uint64_t start_ticks, entry_ns, exit_ns, reserved; } __attribute__((packed));
struct final { uint64_t ring_drops, correlation_overflows, unmatched_entries, lifecycle_gaps, reader_truncations, reserved; } __attribute__((packed));
struct task_lifetime { uint32_t tgid; uint64_t start_ticks; };
struct time_base { uint64_t ticks_per_second; };
static volatile sig_atomic_t stop;
static uint64_t sequence;
static void halt(int ignored) { (void)ignored; stop = 1; }
static uint64_t monotonic_ns(void) {
  struct timespec value = {0};
  return clock_gettime(CLOCK_MONOTONIC, &value) ? 0 : (uint64_t)value.tv_sec * 1000000000ULL + value.tv_nsec;
}
static int emit(uint16_t kind, const void *body, uint32_t size) {
  uint64_t timestamp = monotonic_ns();
  if (!timestamp) return -1;
  struct header h = { MAGIC, VERSION, kind, sizeof(h) + size, 0, ++sequence, timestamp };
  return fwrite(&h, sizeof(h), 1, stdout) == 1 && (!size || fwrite(body, size, 1, stdout) == 1) ? 0 : -1;
}
static int receive(void *ctx, void *data, size_t size) {
  (void)ctx;
  return size == sizeof(struct event) ? emit(2, data, size) : -1;
}
static int read_start_ticks(const char *pid, uint64_t *value) {
  char path[64], line[4096], *cursor, *save = NULL;
  snprintf(path, sizeof(path), "/proc/%s/stat", pid);
  FILE *input = fopen(path, "re");
  if (!input || !fgets(line, sizeof(line), input)) { if (input) fclose(input); return -1; }
  fclose(input);
  cursor = strrchr(line, ')');
  if (!cursor || !*++cursor) return -1;
  for (unsigned field = 3; field <= 22; field++) {
    char *token = strtok_r(field == 3 ? cursor : NULL, " ", &save);
    if (!token) return -1;
    if (field == 22) {
      char *end = NULL;
      *value = strtoull(token, &end, 10);
      return *value && end && !*end ? 0 : -1;
    }
  }
  return -1;
}
int main(int argc, char **argv) {
  if (argc != 3) { fprintf(stderr, "usage: landlock-core OBJECT ROOT_TGID\n"); return 2; }
  struct bpf_object *object = bpf_object__open_file(argv[1], NULL);
  if (!object || libbpf_get_error(object)) { fprintf(stderr, "cannot open BPF object\n"); return 1; }
  if (bpf_object__load(object)) { fprintf(stderr, "cannot load BPF object\n"); bpf_object__close(object); return 1; }
  char *end = NULL; unsigned long parsed = strtoul(argv[2], &end, 10);
  if (!argv[2][0] || !end || *end || !parsed || parsed > UINT32_MAX) { fprintf(stderr, "invalid root TGID\n"); bpf_object__close(object); return 2; }
  struct bpf_map *target = bpf_object__find_map_by_name(object, "root_task");
  struct bpf_map *admitted = bpf_object__find_map_by_name(object, "admitted_tasks");
  struct bpf_map *clock = bpf_object__find_map_by_name(object, "time_base");
  uint32_t index = 0;
  struct task_lifetime root = { .tgid = parsed };
  struct time_base base = { .ticks_per_second = sysconf(_SC_CLK_TCK) };
  if (!target || !admitted || !clock || !base.ticks_per_second || read_start_ticks(argv[2], &root.start_ticks) || bpf_map_update_elem(bpf_map__fd(target), &index, &root, BPF_ANY) || bpf_map_update_elem(bpf_map__fd(admitted), &root.tgid, &root, BPF_ANY) || bpf_map_update_elem(bpf_map__fd(clock), &index, &base, BPF_ANY)) { fprintf(stderr, "cannot seed immutable root task lifetime\n"); bpf_object__close(object); return 1; }
  struct bpf_link *links[64] = {0}; size_t count = 0;
  struct bpf_program *program;
  bpf_object__for_each_program(program, object) {
    if (count == 64 || !(links[count] = bpf_program__attach_trace(program))) { fprintf(stderr, "cannot attach BPF program\n"); goto fail; }
    count++;
  }
  struct bpf_map *map = bpf_object__find_map_by_name(object, "events");
  struct ring_buffer *ring = map ? ring_buffer__new(bpf_map__fd(map), receive, NULL, NULL) : NULL;
  if (!ring || emit(1, NULL, 0)) goto fail;
  signal(SIGINT, halt); signal(SIGTERM, halt);
  while (!stop && ring_buffer__poll(ring, 100) >= 0) {}
  struct final receipt = {0};
  struct bpf_map *integrity = bpf_object__find_map_by_name(object, "integrity");
  if (!integrity || bpf_map_lookup_elem(bpf_map__fd(integrity), &index, &receipt)) { fprintf(stderr, "cannot read integrity receipt\n"); goto fail; }
  emit(3, &receipt, sizeof(receipt)); fflush(stdout);
  ring_buffer__free(ring); while (count) bpf_link__destroy(links[--count]); bpf_object__close(object); return 0;
fail:
  while (count) {
    bpf_link__destroy(links[--count]);
  }
  bpf_object__close(object);
  return 1;
}
