/* Project-local libbpf reader for ASB's bounded Landlock frame protocol. */
#include <errno.h>
#include <dirent.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#ifndef ASB_FALLBACK_SELECTION_TEST
#include <sys/stat.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <poll.h>
#include <fcntl.h>
#include <time.h>
#include <unistd.h>
#if __has_include("replay_marker_fd.h")
#include "replay_marker_fd.h"
#else
#include "../../replay_marker_fd.h"
#endif
#ifndef ASB_BOUNDARY_TEST
#include <bpf/bpf.h>
#include <bpf/btf.h>
#include <bpf/libbpf.h>
#if __has_include("lifecycle_misses.h")
#include "lifecycle_misses.h"
#else
#include "../../lifecycle_misses.h"
#endif
#endif
#endif

#define MAGIC 0x41534c4cU
#define VERSION 6U
#define OPERATION_CAPSET 14U
#define ROOT_SLOT 0U
#define HOOK_COUNT 33U
#define FALLBACK_COUNT 5U
#define MAX_LINKS (10U + (HOOK_COUNT + FALLBACK_COUNT) * 2U)
#define DRAIN_BUDGET_NS (120ULL * 1000000000ULL)
#define RING_MIN_BYTES (1U << 20)
#define RING_PREFERRED_BYTES (1U << 25)
#define DIAGNOSTIC_HOOKS 39U
#define UNMATCHED_CAUSES 3U

#if !defined(ASB_BOUNDARY_TEST) && !defined(ASB_FALLBACK_SELECTION_TEST)
static const char *const lifecycle_programs[] = {
  "landlock_release_exit", "landlock_admit_exec", "landlock_admit_fork"
};
#endif

/* Try every available subset in descending size, at most 32 object loads. */
static unsigned fallback_candidates(unsigned available, unsigned size, unsigned previous) {
  for (unsigned mask = previous; mask-- > 0;) {
    if ((mask & ~available) != 0) continue;
    unsigned count = 0;
    for (unsigned bits = mask; bits; bits >>= 1) count += bits & 1U;
    if (count == size) return mask;
  }
  return 1U << FALLBACK_COUNT;
}

static unsigned fallback_next(unsigned available, unsigned mask, unsigned *size) {
  unsigned next = fallback_candidates(available, *size, mask);
  if (next != (1U << FALLBACK_COUNT) || !*size) return next;
  return fallback_candidates(available, --*size, 1U << FALLBACK_COUNT);
}

#ifndef ASB_FALLBACK_SELECTION_TEST

struct header { uint32_t magic; uint16_t version, kind; uint32_t length, stream; uint64_t sequence, monotonic_ns; } __attribute__((packed));
struct event { uint16_t hook_id; int16_t outcome; uint32_t pid, tid, pad; uint64_t start_ticks, entry_ns, exit_ns; uint16_t operation, flags; uint32_t reserved; uint64_t values[4]; uint64_t start_boottime_ns, process_start_boottime_ns; } __attribute__((packed));
_Static_assert(sizeof(struct event) == 96, "Landlock v3 event ABI");
struct lifecycle_event {
  uint32_t kind, parent_tgid, parent_tid, child_tgid, child_tid, reserved;
  uint64_t parent_start_ticks, child_start_ticks, parent_start_boottime_ns, child_start_boottime_ns;
  uint64_t parent_process_start_boottime_ns, child_process_start_boottime_ns, timestamp_ns;
} __attribute__((packed));
_Static_assert(sizeof(struct lifecycle_event) == 80, "Landlock v6 lifecycle ABI");
/* Version 4 appends the nonblocking final poll outcome; it is not a proof of
 * callback quiescence. 1 means poll consumed no records, 2 means unavailable/error. */
struct final { uint64_t ring_drops, correlation_overflows, unmatched_entries, lifecycle_gaps, reader_truncations, reserved, drain_outcome; } __attribute__((packed));
struct bpf_integrity { uint64_t ring_drops, correlation_overflows, unmatched_entries, lifecycle_gaps, reader_truncations, lifecycle_causes[9]; };
#ifndef ASB_BOUNDARY_TEST
static uint64_t lifecycle_cause_bits(const struct bpf_integrity *receipt) {
  uint64_t bits = 0;
  for (unsigned int i = 0; i < 9; i++)
    if (receipt->lifecycle_causes[i]) bits |= 1ULL << i;
  return bits;
}
#endif
#define LIFECYCLE_DIAGNOSTIC_V1 (1ULL << 63)
#define LIFECYCLE_RESIDUAL_DEPTH (1ULL << 3)
#define LIFECYCLE_RESIDUAL_ADMITTED (1ULL << 4)
struct hook_receipt { uint16_t hook_id; uint8_t status; uint8_t reserved[5]; } __attribute__((packed));
struct task_lifetime { uint32_t tgid; uint64_t start_ticks; };
struct time_base { uint64_t ticks_per_second; };
struct target_receipt { uint32_t pid, mode; uint64_t start_ticks, ticks_per_second; };
struct mmap_minimum { uint64_t value, known; };
struct hook_spec { uint16_t id; const char *name; };
struct hook_state { struct hook_spec spec; uint8_t status; uint8_t fallback; };
struct reader { uint64_t truncations, expected_marker; bool marker_seen; };
struct boundary_marker { uint64_t kind, sequence; };
struct replay_marker { uint64_t tag, attempt_hi, attempt_lo, ordinal, operation, phase, generation, leader_generation, monotonic_ns; uint32_t pid, tid; };
_Static_assert(sizeof(struct replay_marker) == 80, "replay marker ABI");
static bool replay_marker_mode;
#ifndef ASB_BOUNDARY_TEST
struct instance {
  struct bpf_object *object;
  struct bpf_link *links[MAX_LINKS];
  size_t links_count;
  struct bpf_link *exit_link;
  uint64_t exit_detach_begin_ns, exit_detach_end_ns;
  int exit_destroy_result;
  bool exit_destroy_attempted;
  uint64_t detach_errors;
  struct ring_buffer *ring;
  struct bpf_integrity receipt;
};

enum hook_status { HOOK_ATTACHED = 1, HOOK_UNSUPPORTED = 2, HOOK_ATTACH_FAILED = 3, HOOK_VERIFIER_REJECTED = 4 };
enum fallback_status { FALLBACK_NONE = 0, FALLBACK_ATTACHED = 1, FALLBACK_LOAD_FAILED = 2, FALLBACK_ATTACH_FAILED = 3 };

static const struct hook_spec hooks[HOOK_COUNT] = {
  {1, "file_open"}, {2, "file_truncate"}, {3, "file_ioctl"}, {4, "file_ioctl_compat"},
  {5, "move_mount"}, {6, "path_link"}, {7, "path_mkdir"}, {8, "path_mknod"},
  {9, "path_rename"}, {10, "path_rmdir"}, {11, "path_symlink"}, {12, "path_truncate"},
  {13, "path_unlink"}, {14, "sb_mount"}, {15, "sb_pivotroot"}, {16, "sb_remount"},
  {17, "sb_umount"}, {18, "unix_find"}, {19, "socket_bind"}, {20, "socket_connect"},
  {21, "socket_sendmsg"}, {22, "file_send_sigiotask"}, {23, "ptrace_access_check"},
  {24, "ptrace_traceme"}, {25, "task_kill"}, {26, "unix_may_send"},
  {27, "unix_stream_connect"}, {28, "capable"}, {29, "capset"}, {30, "mmap_addr"},
  {31, "vm_enough_memory"}, {32, "namespace_init"}, {33, "namespace_install"},
};
static const char *fallbacks[FALLBACK_COUNT] = {
  "security_capable", "security_capset", "security_mmap_addr", "security_vm_enough_memory_mm",
  "copy_namespaces"
};
#endif

static volatile sig_atomic_t stop;
static uint64_t sequence;
#ifndef ASB_BOUNDARY_TEST
static unsigned char output_buffer[256 * 1024];
#endif

static void halt(int ignored) { (void)ignored; stop = 1; }
static uint64_t monotonic_ns(void) {
  struct timespec value = {0};
  return clock_gettime(CLOCK_MONOTONIC, &value) ? 0 : (uint64_t)value.tv_sec * 1000000000ULL + value.tv_nsec;
}
static int emit(uint16_t kind, const void *body, uint32_t size) {
  uint64_t timestamp = monotonic_ns();
  if (!timestamp) return -1;
  struct header h = { MAGIC, replay_marker_mode ? 10 : VERSION, kind, sizeof(h) + size, 0, ++sequence, timestamp };
  return fwrite(&h, sizeof(h), 1, stdout) == 1 &&
    (!size || fwrite(body, size, 1, stdout) == 1) && !ferror(stdout) ? 0 : -1;
}
static int receive(void *ctx, void *data, size_t size) {
  struct reader *reader = ctx;
  uint64_t tag = 0;
  if (size >= sizeof(tag)) memcpy(&tag, data, sizeof(tag));
  if (replay_marker_mode && size == 88 && (tag == 0x41534250ULL || tag == 0x4153424eULL))
    return emit(9, data, size);
  if (replay_marker_mode && size == 80 && tag == 0x41534243ULL)
    return emit(8, data, size);
  if (replay_marker_mode && size == 96 && tag == 0x4153424cULL)
    return emit(7, data, size);
  if (replay_marker_mode && size == sizeof(struct replay_marker)) {
    const struct replay_marker *marker = data;
    if (marker->tag == 0x41534252ULL) return emit(6, data, size);
  }
  if (size == sizeof(struct boundary_marker)) {
    struct boundary_marker marker;
    memcpy(&marker, data, sizeof(marker));
    if (marker.kind != 0x4153424dULL || !reader->expected_marker || reader->marker_seen ||
        marker.sequence != reader->expected_marker) { reader->truncations++; return -1; }
    reader->marker_seen = true;
    return 0;
  }
  if (size == sizeof(struct lifecycle_event)) return emit(5, data, size);
  if (size != sizeof(struct event)) { reader->truncations++; return -1; }
  const struct event *event = data;
  if (event->operation == OPERATION_CAPSET && event->values[3]) {
    if (!reader->truncations)
      fprintf(stderr, "landlock-core: unreadable capability-set inputs; event omitted\n");
    reader->truncations++;
    return 0;
  }
  return emit(2, data, size);
}
#ifndef ASB_BOUNDARY_TEST
static int parse_start_ticks_stream(FILE *input, uint64_t *value) {
  char line[4096], *cursor, *save = NULL;
  size_t length = fread(line, 1, sizeof(line) - 1, input);
  if (ferror(input)) { if (!errno) errno = EIO; return -1; }
  if (!feof(input)) { errno = EOVERFLOW; return -1; }
  line[length] = '\0';
  cursor = strrchr(line, ')');
  if (!cursor || !*++cursor) { errno = EINVAL; return -1; }
  for (unsigned field = 3; field <= 22; field++) {
    char *token = strtok_r(field == 3 ? cursor : NULL, " \t\n", &save);
    if (!token) { errno = EINVAL; return -1; }
    if (field == 22) {
      char *end = NULL;
      if (*token < '0' || *token > '9') { errno = EINVAL; return -1; }
      errno = 0;
      *value = strtoull(token, &end, 10);
      if (!errno && *value && end && !*end) return 0;
      if (!errno) errno = EINVAL;
      return -1;
    }
  }
  errno = EINVAL;
  return -1;
}
static int consume_start_ticks_stream(FILE *input, uint64_t *value) {
  errno = 0;
  int result = parse_start_ticks_stream(input, value), saved_error = errno;
  fclose(input);
  errno = saved_error;
  return result;
}
static int read_start_ticks(const char *pid, uint64_t *value) {
  char path[64];
  snprintf(path, sizeof(path), "/proc/%s/stat", pid);
  FILE *input = fopen(path, "re");
  if (!input) return -1;
  return consume_start_ticks_stream(input, value);
}

/* /proc and BPF task identities must refer to the same PID and time namespace. */
static bool initial_proc_context(void) {
  struct stat self_ns, init_ns;
  if (stat("/proc/self/ns/pid", &self_ns) || stat("/proc/1/ns/pid", &init_ns) ||
      self_ns.st_dev != init_ns.st_dev || self_ns.st_ino != init_ns.st_ino ||
      self_ns.st_ino != 0xEFFFFFFCU) return false;
  FILE *file = fopen("/proc/self/timens_offsets", "re");
  if (!file) return false;
  char *line = NULL, kind[32], extra;
  size_t size = 0;
  unsigned seen = 0;
  bool ok = true;
  while (getline(&line, &size, file) >= 0) {
    long long seconds, nanos;
    if (sscanf(line, "%31s %lld %lld %c", kind, &seconds, &nanos, &extra) != 3) { ok = false; break; }
    unsigned bit = !strcmp(kind, "monotonic") ? 1 : !strcmp(kind, "boottime") ? 2 : 0;
    if (!bit || (seen & bit) || seconds || nanos) { ok = false; break; }
    seen |= bit;
  }
  free(line);
  ok = ok && !ferror(file) && seen == 3;
  fclose(file);
  return ok;
}

enum task_observation { TASK_OBSERVATION_MATCH, TASK_OBSERVATION_UNAVAILABLE,
                        TASK_OBSERVATION_IDENTITY_MISMATCH, TASK_OBSERVATION_EXITED };
struct task_observation_detail {
  const char *stage;
  int error;
  uint32_t observed_tid, observed_tgid;
  uint64_t before_ticks, after_ticks;
};

static enum task_observation observe_admitted_task(uint32_t tid, const struct task_lifetime *admitted,
                                                    struct task_observation_detail *detail) {
  char pid[16], path[64], line[256];
  uint64_t before = 0, after = 0;
  unsigned observed_tid = 0, observed_tgid = 0;
  bool have_tid = false, have_tgid = false, have_state = false, live = false;
  snprintf(pid, sizeof(pid), "%u", tid);
  *detail = (struct task_observation_detail){ .stage = "stat-before" };
  errno = 0;
  if (read_start_ticks(pid, &before)) { detail->error = errno; return TASK_OBSERVATION_UNAVAILABLE; }
  detail->before_ticks = before;
  if (before != admitted->start_ticks) return TASK_OBSERVATION_IDENTITY_MISMATCH;
  detail->stage = "status-path";
  if (snprintf(path, sizeof(path), "/proc/%u/status", tid) >= (int)sizeof(path)) return TASK_OBSERVATION_UNAVAILABLE;
  detail->stage = "status-open";
  errno = 0;
  FILE *file = fopen(path, "re");
  if (!file) { detail->error = errno; return TASK_OBSERVATION_UNAVAILABLE; }
  while (fgets(line, sizeof(line), file)) {
    if (!strncmp(line, "Tgid:", 5)) have_tgid = sscanf(line + 5, "%u", &observed_tgid) == 1;
    else if (!strncmp(line, "Pid:", 4)) have_tid = sscanf(line + 4, "%u", &observed_tid) == 1;
    else if (!strncmp(line, "State:", 6)) {
      char state = 0;
      if (sscanf(line + 6, " %c", &state) == 1) { have_state = true; live = state != 'Z' && state != 'X' && state != 'x'; }
    }
  }
  bool complete = !ferror(file);
  int read_error = complete ? 0 : errno;
  fclose(file);
  detail->stage = "status-read"; detail->error = read_error;
  if (!complete) return TASK_OBSERVATION_UNAVAILABLE;
  detail->stage = "status-fields"; detail->error = 0;
  if (!have_tid || !have_tgid || !have_state) return TASK_OBSERVATION_UNAVAILABLE;
  detail->observed_tid = observed_tid; detail->observed_tgid = observed_tgid;
  detail->stage = "stat-after"; errno = 0;
  if (read_start_ticks(pid, &after)) { detail->error = errno; return TASK_OBSERVATION_UNAVAILABLE; }
  detail->after_ticks = after;
  detail->stage = "identity";
  if (observed_tid != tid || observed_tgid != admitted->tgid || after != before)
    return TASK_OBSERVATION_IDENTITY_MISMATCH;
  return live ? TASK_OBSERVATION_MATCH : TASK_OBSERVATION_EXITED;
}

static uint64_t admitted_remainder(struct bpf_map *map, uint64_t *live) {
  if (!map || bpf_map__key_size(map) != sizeof(uint32_t) ||
      bpf_map__value_size(map) != sizeof(struct task_lifetime)) return UINT64_MAX;
  uint32_t previous = 0, next = 0;
  bool has_previous = false;
  uint64_t gaps = 0;
  int error;
  uint64_t unavailable = 0, mismatch = 0, exited = 0, map_unavailable = 0;
  uint64_t diagnostic_count = 0;
  *live = 0;
  while ((error = bpf_map_get_next_key(bpf_map__fd(map), has_previous ? &previous : NULL, &next)) == 0) {
    struct task_lifetime identity = {};
    struct task_observation_detail detail = { .stage = "map-lookup" };
    errno = 0;
    int lookup = bpf_map_lookup_elem(bpf_map__fd(map), &next, &identity);
    if (lookup) detail.error = errno;
    enum task_observation observation = lookup ? TASK_OBSERVATION_UNAVAILABLE : observe_admitted_task(next, &identity, &detail);
    if (lookup || observation != TASK_OBSERVATION_MATCH) {
      gaps++;
      if (lookup) map_unavailable++;
      else if (observation == TASK_OBSERVATION_UNAVAILABLE) unavailable++;
      else if (observation == TASK_OBSERVATION_IDENTITY_MISMATCH) mismatch++;
      else if (observation == TASK_OBSERVATION_EXITED) exited++;
      if (diagnostic_count++ < 32) {
        uint64_t stamp = monotonic_ns();
        fprintf(stderr, "landlock-core: residual_task tid=%u tgid=%u start_ticks=%llu observation=%u stage=%s errno=%d observed_tid=%u observed_tgid=%u before_ticks=%llu after_ticks=%llu monotonic_ns=%llu\n",
          next, identity.tgid, (unsigned long long)identity.start_ticks, (unsigned)observation,
          detail.stage, detail.error, detail.observed_tid, detail.observed_tgid,
          (unsigned long long)detail.before_ticks, (unsigned long long)detail.after_ticks, (unsigned long long)stamp);
      }
    } else (*live)++;
    previous = next;
    has_previous = true;
  }
  if (gaps) fprintf(stderr, "landlock-core: residual task observations unavailable=%llu identity_mismatch=%llu exited=%llu map_unavailable=%llu\n",
    (unsigned long long)unavailable, (unsigned long long)mismatch,
    (unsigned long long)exited, (unsigned long long)map_unavailable);
  if (diagnostic_count > 32) fprintf(stderr, "landlock-core: residual_task diagnostics_suppressed=%llu\n", (unsigned long long)(diagnostic_count - 32));
  return error == -ENOENT ? gaps : UINT64_MAX;
}

static bool has_function(const struct btf *btf, const char *name) {
  return btf__find_by_name_kind(btf, name, BTF_KIND_FUNC) >= 0;
}
static bool has_struct_field(const struct btf *btf, const char *name, const char *field) {
  int id = btf__find_by_name_kind(btf, name, BTF_KIND_STRUCT);
  const struct btf_type *type = id < 0 ? NULL : btf__type_by_id(btf, (uint32_t)id);
  if (!type || !btf_is_struct(type)) return false;
  const struct btf_member *members = btf_members(type);
  for (unsigned index = 0; index < btf_vlen(type); index++) {
    const char *member_name = btf__name_by_offset(btf, members[index].name_off);
    if (member_name && !strcmp(member_name, field)) return true;
  }
  return false;
}
static int unique_named_type(const struct btf *btf, const char *name, uint32_t kind) {
  int found = -1;
  for (uint32_t id = 1; id < btf__type_cnt(btf); id++) {
    const struct btf_type *type = btf__type_by_id(btf, id);
    const char *type_name = type ? btf__name_by_offset(btf, type->name_off) : NULL;
    if (type && btf_kind(type) == kind && type_name && !strcmp(type_name, name)) {
      if (found >= 0) return -1;
      found = (int)id;
    }
  }
  return found;
}
static uint32_t capability_layout(const struct btf *btf, int *cap_type) {
  int id = unique_named_type(btf, "kernel_cap_t", BTF_KIND_TYPEDEF);
  int resolved = id < 0 ? -1 : btf__resolve_type(btf, (uint32_t)id);
  *cap_type = resolved;
  const struct btf_type *type = resolved < 0 ? NULL : btf__type_by_id(btf, (uint32_t)resolved);
  if (!type || !btf_is_struct(type) || type->size != 8 || btf_vlen(type) != 1) return 0;
  const struct btf_member *member = btf_members(type);
  const char *name = btf__name_by_offset(btf, member->name_off);
  if (!name || btf_member_bit_offset(type, 0) || btf_member_bitfield_size(type, 0)) return 0;
  resolved = btf__resolve_type(btf, member->type);
  const struct btf_type *field = resolved < 0 ? NULL : btf__type_by_id(btf, (uint32_t)resolved);
  if (!field) return 0;
  if (!strcmp(name, "val") && btf_is_int(field) && field->size == 8 &&
      !btf_int_offset(field) && btf_int_bits(field) == 64 && !btf_int_encoding(field)) return 1;
  if (!strcmp(name, "cap") && btf_is_array(field)) {
    const struct btf_array *array = btf_array(field);
    resolved = btf__resolve_type(btf, array->type);
    const struct btf_type *word = resolved < 0 ? NULL : btf__type_by_id(btf, (uint32_t)resolved);
    if (array->nelems == 2 && word && btf_is_int(word) && word->size == 4 &&
        !btf_int_offset(word) && btf_int_bits(word) == 32 && !btf_int_encoding(word)) return 2;
  }
  return 0;
}
static bool capability_cred_fields(const struct btf *btf, int cap_type, int *cred_type) {
  int id = unique_named_type(btf, "cred", BTF_KIND_STRUCT);
  const struct btf_type *type = id < 0 ? NULL : btf__type_by_id(btf, (uint32_t)id);
  bool inheritable = false, permitted = false;
  if (!type || cap_type < 0) return false;
  const struct btf_member *members = btf_members(type);
  for (unsigned index = 0; index < btf_vlen(type); index++) {
    const char *name = btf__name_by_offset(btf, members[index].name_off);
    if (!name || (strcmp(name, "cap_inheritable") && strcmp(name, "cap_permitted"))) continue;
    if (btf_member_bitfield_size(type, index) || btf_member_bit_offset(type, index) % 8 ||
        btf__resolve_type(btf, members[index].type) != cap_type) return false;
    if (!strcmp(name, "cap_inheritable")) { if (inheritable) return false; inheritable = true; }
    else { if (permitted) return false; permitted = true; }
  }
  *cred_type = id;
  return inheritable && permitted;
}
static bool capability_hook_signature(const struct btf *btf, const char *name, int cred_type, int cap_type) {
  int id = unique_named_type(btf, name, BTF_KIND_FUNC);
  const struct btf_type *fn = id < 0 ? NULL : btf__type_by_id(btf, (uint32_t)id);
  const struct btf_type *proto = fn ? btf__type_by_id(btf, fn->type) : NULL;
  if (!proto || !btf_is_func_proto(proto) || btf_vlen(proto) != 5) return false;
  int return_id = btf__resolve_type(btf, proto->type);
  const struct btf_type *ret = return_id < 0 ? NULL : btf__type_by_id(btf, (uint32_t)return_id);
  if (!ret || !btf_is_int(ret) || ret->size != 4 || btf_int_offset(ret) ||
      btf_int_bits(ret) != 32 || btf_int_encoding(ret) != BTF_INT_SIGNED) return false;
  const struct btf_param *args = btf_params(proto);
  for (unsigned index = 0; index < 5; index++) {
    int resolved = btf__resolve_type(btf, args[index].type);
    const struct btf_type *pointer = resolved < 0 ? NULL : btf__type_by_id(btf, (uint32_t)resolved);
    if (!pointer || !btf_is_ptr(pointer) ||
        btf__resolve_type(btf, pointer->type) != (index < 2 ? cred_type : cap_type)) return false;
  }
  return true;
}
static bool copy_namespaces_signature(const struct btf *btf) {
  int id = btf__find_by_name_kind(btf, "copy_namespaces", BTF_KIND_FUNC);
  const struct btf_type *fn = id < 0 ? NULL : btf__type_by_id(btf, (uint32_t)id);
  const struct btf_type *proto = fn ? btf__type_by_id(btf, fn->type) : NULL;
  if (!proto || !btf_is_func_proto(proto) || btf_vlen(proto) != 2) return false;
  const struct btf_type *ret = btf__type_by_id(btf, proto->type);
  const struct btf_param *args = btf_params(proto);
  const struct btf_type *flags = btf__type_by_id(btf, args[0].type);
  while (flags && (btf_is_typedef(flags) || btf_is_const(flags) || btf_is_volatile(flags) || btf_is_restrict(flags)))
    flags = btf__type_by_id(btf, flags->type);
  const struct btf_type *task = btf__type_by_id(btf, args[1].type);
  if (!ret || !btf_is_int(ret) || ret->size != 4 || !(btf_int_encoding(ret) & BTF_INT_SIGNED) ||
      !flags || !btf_is_int(flags) || flags->size != 8 || (btf_int_encoding(flags) & BTF_INT_SIGNED) ||
      !task || !btf_is_ptr(task)) return false;
  task = btf__type_by_id(btf, task->type);
  const char *name = task ? btf__name_by_offset(btf, task->name_off) : NULL;
  return task && btf_is_struct(task) && name && !strcmp(name, "task_struct");
}
static bool has_hook(const struct btf *btf, const char *name) {
  char target[128];
  snprintf(target, sizeof(target), "hook_%s", name);
  return has_function(btf, target);
}
static uint32_t select_capability_hooks(const struct btf *btf, struct hook_state states[HOOK_COUNT]) {
  int cap_type = -1, cred_type = -1;
  uint32_t layout = capability_layout(btf, &cap_type);
  bool fields = layout && capability_cred_fields(btf, cap_type, &cred_type);
  bool direct = states[28].status == HOOK_ATTACHED;
  bool fallback = states[28].fallback == FALLBACK_ATTACHED;
  if (direct && (!fields || !capability_hook_signature(btf, "hook_capset", cred_type, cap_type))) {
    fprintf(stderr, "landlock-core: hook_capset is present but its capability layout or signature is unsupported\n");
    states[28].status = HOOK_VERIFIER_REJECTED;
    states[28].fallback = FALLBACK_NONE;
    return 0;
  }
  if (fallback && (!fields || !capability_hook_signature(btf, "security_capset", cred_type, cap_type))) {
    fprintf(stderr, "landlock-core: security_capset is present but its capability layout or signature is unsupported\n");
    states[28].status = HOOK_VERIFIER_REJECTED;
    states[28].fallback = FALLBACK_NONE;
    return 0;
  }
  return direct || fallback ? layout : 0;
}
static bool select_hook_capabilities(const struct btf *btf, struct hook_state states[HOOK_COUNT]) {
  for (size_t index = 0; index < HOOK_COUNT; index++)
    states[index].status = has_hook(btf, hooks[index].name) ? HOOK_ATTACHED : HOOK_UNSUPPORTED;
  bool owner_tracking = has_hook(btf, "file_set_fowner") && has_hook(btf, "file_free_security") &&
    has_struct_field(btf, "fown_struct", "file");
  if (!owner_tracking) states[21].status = HOOK_UNSUPPORTED;
  if (!has_struct_field(btf, "ns_common", "ns_type")) {
    states[31].status = HOOK_UNSUPPORTED;
    states[32].status = HOOK_UNSUPPORTED;
  }
  for (size_t index = 0; index < FALLBACK_COUNT; index++)
    states[27 + index].fallback = states[27 + index].status == HOOK_UNSUPPORTED && has_function(btf, fallbacks[index]);
  if (states[31].fallback && !copy_namespaces_signature(btf)) states[31].fallback = FALLBACK_NONE;
  return owner_tracking;
}
static bool lifecycle_name(const char *name) {
  return !strcmp(name, "landlock_admit_fork") || !strcmp(name, "landlock_admit_exec") ||
    !strcmp(name, "landlock_release_exit");
}
static bool auxiliary_name(const char *name) {
  return !strcmp(name, "landlock_file_owner_register") || !strcmp(name, "landlock_file_owner_registered") || !strcmp(name, "landlock_file_owner_release");
}
static bool hook_name(const char *name, const char *hook) {
  char enter[128], exit[128];
  snprintf(enter, sizeof(enter), "landlock_hook_%s_enter", hook);
  snprintf(exit, sizeof(exit), "landlock_hook_%s_exit", hook);
  return !strcmp(name, enter) || !strcmp(name, exit);
}
static bool fallback_name(const char *name, const char *fallback) {
  char enter[128], exit[128];
  snprintf(enter, sizeof(enter), "landlock_%s_enter", fallback);
  snprintf(exit, sizeof(exit), "landlock_%s_exit", fallback);
  return !strcmp(name, enter) || !strcmp(name, exit);
}
static int configure_autoload(struct bpf_object *object, const struct hook_state states[HOOK_COUNT], bool owner_tracking, bool boundary) {
  struct bpf_program *program;
  bpf_object__for_each_program(program, object) {
    const char *name = bpf_program__name(program);
    bool enabled = lifecycle_name(name) || (owner_tracking && auxiliary_name(name)) ||
      (replay_marker_mode && (!strcmp(name, "landlock_replay_marker") || !strcmp(name, "landlock_replay_launch") || !strcmp(name, "landlock_replay_child") || !strcmp(name, "landlock_replay_parent_nonce"))) ||
      (boundary && !strcmp(name, "landlock_boundary_marker"));
    for (size_t index = 0; !enabled && index < HOOK_COUNT; index++)
      enabled = states[index].status == HOOK_ATTACHED && hook_name(name, states[index].spec.name);
    for (size_t index = 0; !enabled && index < FALLBACK_COUNT; index++)
      enabled = states[27 + index].fallback == FALLBACK_ATTACHED && fallback_name(name, fallbacks[index]);
    if (bpf_program__set_autoload(program, enabled)) return -1;
  }
  return 0;
}
static bool live_attach_mode;
#include "live_attach.h"
static int seed(struct bpf_object *object, const struct task_lifetime *root, const struct time_base *base,
  const struct mmap_minimum *minimum, uint32_t cap_layout) {
  struct bpf_map *target = bpf_object__find_map_by_name(object, "root_task");
  struct bpf_map *admitted = bpf_object__find_map_by_name(object, "admitted_tasks");
  struct bpf_map *clock = bpf_object__find_map_by_name(object, "time_base");
  struct bpf_map *mmap = bpf_object__find_map_by_name(object, "mmap_minimum");
  struct bpf_map *live = bpf_object__find_map_by_name(object, "live_attach");
  struct bpf_map *caps = bpf_object__find_map_by_name(object, "capability_layout");
  uint64_t live_value = live_attach_mode;
  uint32_t index = ROOT_SLOT;
  return !target || !admitted || !clock || !mmap || !live || !caps ||
    bpf_map_update_elem(bpf_map__fd(target), &index, root, BPF_ANY) ||
    bpf_map_update_elem(bpf_map__fd(admitted), &root->tgid, root, BPF_ANY) ||
    bpf_map_update_elem(bpf_map__fd(clock), &index, base, BPF_ANY) ||
    bpf_map_update_elem(bpf_map__fd(live), &index, &live_value, BPF_ANY) ||
    bpf_map_update_elem(bpf_map__fd(mmap), &index, minimum, BPF_ANY) ||
    bpf_map_update_elem(bpf_map__fd(caps), &index, &cap_layout, BPF_ANY);
}
static void rollback_links(struct instance *instance, size_t before) {
  while (instance->links_count > before)
    if (bpf_link__destroy(instance->links[--instance->links_count])) instance->detach_errors++;
}
static void release_links(struct instance *instance) {
  struct bpf_link *exit_link = instance->exit_link;
  instance->exit_link = NULL;
  while (instance->links_count) {
    struct bpf_link *link = instance->links[--instance->links_count];
    if (link == exit_link) continue;
    if (bpf_link__destroy(link)) instance->detach_errors++;
  }
  if (exit_link) {
    instance->exit_destroy_attempted = true;
    instance->exit_detach_begin_ns = monotonic_ns();
    instance->exit_destroy_result = bpf_link__destroy(exit_link);
    instance->exit_detach_end_ns = monotonic_ns();
    if (instance->exit_destroy_result) instance->detach_errors++;
  }
}
static void close_instance(struct instance *instance) {
  release_links(instance);
  if (instance->ring) ring_buffer__free(instance->ring);
  if (instance->object) bpf_object__close(instance->object);
  memset(instance, 0, sizeof(*instance));
}
static uint64_t count_entries(struct bpf_map *map) {
  unsigned char previous[128], next[128];
  size_t key_size;
  uint64_t count = 0;
  int has_previous = 0;
  int error;
  if (!map || (key_size = bpf_map__key_size(map)) > sizeof(previous)) return UINT64_MAX;
  while (!(error = bpf_map_get_next_key(bpf_map__fd(map), has_previous ? previous : NULL, next))) {
    if (++count == UINT64_MAX) return UINT64_MAX;
    memcpy(previous, next, key_size);
    has_previous = 1;
  }
  return error == -ENOENT ? count : UINT64_MAX;
}
static int attach_program(struct instance *instance, struct bpf_program *program) {
  if (!program || instance->links_count == MAX_LINKS) return -1;
  instance->links[instance->links_count] = bpf_program__attach(program);
  if (!instance->links[instance->links_count] || libbpf_get_error(instance->links[instance->links_count])) {
    instance->links[instance->links_count] = NULL;
    return -1;
  }
  instance->links_count++;
  return 0;
}
static int attach_lifecycle(struct instance *instance) {
  /* Observe exit and exec before fork can admit a short-lived child. */
  for (size_t index = 0; index < sizeof(lifecycle_programs) / sizeof(lifecycle_programs[0]); index++) {
    if (attach_program(instance, bpf_object__find_program_by_name(instance->object, lifecycle_programs[index]))) return -1;
    if (index == 0) instance->exit_link = instance->links[instance->links_count - 1];
  }
  return 0;
}
static void mark_loaded_hooks(struct hook_state states[HOOK_COUNT], uint8_t status) {
  for (size_t index = 0; index < HOOK_COUNT; index++)
    if (states[index].status == HOOK_ATTACHED) states[index].status = status;
}
static void mark_unattached_fallbacks(struct hook_state states[HOOK_COUNT]) {
  for (size_t index = 0; index < FALLBACK_COUNT; index++)
    if (states[27 + index].fallback == FALLBACK_ATTACHED) states[27 + index].fallback = FALLBACK_ATTACH_FAILED;
}
static int create_event_ring(uint32_t bytes) {
  union bpf_attr attr = {};
  attr.map_type = BPF_MAP_TYPE_RINGBUF;
  attr.max_entries = bytes;
  memcpy(attr.map_name, "events", sizeof("events"));
  return syscall(__NR_bpf, BPF_MAP_CREATE, &attr, sizeof(attr));
}
static void raise_memlock_soft_limit(void) {
  struct rlimit limit;
  struct rlimit unlimited = {RLIM_INFINITY, RLIM_INFINITY};
  if (!setrlimit(RLIMIT_MEMLOCK, &unlimited)) return;
  if (!getrlimit(RLIMIT_MEMLOCK, &limit) && limit.rlim_cur < limit.rlim_max) {
    limit.rlim_cur = limit.rlim_max;
    (void)setrlimit(RLIMIT_MEMLOCK, &limit);
  }
}
static int prepare_event_ring(struct bpf_object *object, uint32_t bytes) {
  struct bpf_map *map = bpf_object__find_map_by_name(object, "events");
  if (!map || bpf_map__type(map) != BPF_MAP_TYPE_RINGBUF) return -1;
  int fd = create_event_ring(bytes);
  if (fd < 0) return -errno;
  int result = bpf_map__reuse_fd(map, fd);
  close(fd);
  if (result) {
    fprintf(stderr, "landlock-core: cannot adopt event ring: %s\n", strerror(-result));
    return result;
  }
  return 0;
}
static bool ring_resource_error(int error, bool allocating) {
  return error == -ENOMEM || error == -ENOSPC ||
    (allocating && (error == -EPERM || error == -E2BIG));
}
static bool consume_reclamation_wait(unsigned *allocation_waits, unsigned *load_waits,
                                     int error, bool allocating) {
  unsigned *waits = allocating ? allocation_waits : load_waits;
  if (!ring_resource_error(error, allocating) || *waits >= 3) return false;
  ++*waits;
  return true;
}
static bool advance_load_retry(unsigned available, unsigned *mask, unsigned *size,
                               uint32_t *ring_bytes, int error, bool allocating) {
  if (*ring_bytes > RING_MIN_BYTES && ring_resource_error(error, allocating)) {
    *ring_bytes >>= 1;
    return true;
  }
  unsigned next = fallback_next(available, *mask, size);
  if (next == (1U << FALLBACK_COUNT)) return false;
  *mask = next;
  *ring_bytes = RING_PREFERRED_BYTES;
  return true;
}
static int load(const char *path, const struct task_lifetime *root, const struct time_base *base,
  const struct mmap_minimum *minimum,
  struct reader *reader, struct hook_state states[HOOK_COUNT], struct instance *instance, bool boundary) {
  for (size_t index = 0; index < HOOK_COUNT; index++) {
    states[index].spec = hooks[index];
    states[index].status = HOOK_VERIFIER_REJECTED;
    states[index].fallback = 0;
  }
  struct btf *btf = btf__parse("/sys/kernel/btf/vmlinux", NULL);
  if (!btf || libbpf_get_error(btf)) return -1;
  /* SIGIO evidence requires owner lifecycle hooks and a recoverable file. */
  bool owner_tracking = select_hook_capabilities(btf, states);
  uint32_t cap_layout = select_capability_hooks(btf, states);
  btf__free(btf);
  unsigned available = 0;
  for (size_t index = 0; index < FALLBACK_COUNT; index++)
    if (states[27 + index].fallback == FALLBACK_ATTACHED) available |= 1U << index;
  unsigned mask = available;
  uint32_t ring_bytes = RING_PREFERRED_BYTES;
  raise_memlock_soft_limit();
  unsigned allocation_waits = 0, load_waits = 0;
  unsigned subset_waits = 0;
  bool object_load_was_attempted = false;
  unsigned size = 0;
  for (unsigned bits = available; bits; bits >>= 1) size += bits & 1U;
  for (;;) {
    for (size_t index = 0; index < FALLBACK_COUNT; index++)
      if (available & (1U << index))
        states[27 + index].fallback = mask & (1U << index) ? FALLBACK_ATTACHED : FALLBACK_LOAD_FAILED;
    instance->object = bpf_object__open_file(path, NULL);
    if (!instance->object || libbpf_get_error(instance->object)) { instance->object = NULL; mark_loaded_hooks(states, HOOK_VERIFIER_REJECTED); mark_unattached_fallbacks(states); return -1; }
    struct bpf_map *integrity = bpf_object__find_map_by_name(instance->object, "integrity");
    if (!integrity || bpf_map__value_size(integrity) != sizeof(instance->receipt)) {
      fprintf(stderr, "landlock-core: incompatible integrity map; reinstall landlock-core\n");
      mark_loaded_hooks(states, HOOK_VERIFIER_REJECTED);
      mark_unattached_fallbacks(states);
      return -1;
    }
    int result = prepare_event_ring(instance->object, ring_bytes);
    bool allocating = result != 0;
    bool loaded = false;
    if (!result) result = configure_autoload(instance->object, states, owner_tracking, boundary);
    if (!result) {
      object_load_was_attempted = true;
      loaded = true;
      result = bpf_object__load(instance->object);
    }
    if (!result) {
      fprintf(stderr, "landlock-core: event ring capacity %u bytes\n", ring_bytes);
      break;
    }
    bpf_object__close(instance->object);
    instance->object = NULL;
    /* BPF object destruction can be deferred after close. Give reclamation a
     * bounded opportunity before treating repeated allocation pressure as a
     * reason to reduce capacity or reject the collector. */
    if (consume_reclamation_wait(&allocation_waits, &load_waits, result, allocating)) {
      usleep(100000);
      continue;
    }
    if (allocating && ring_bytes == RING_MIN_BYTES && !object_load_was_attempted) {
      fprintf(stderr, "landlock-core: event ring allocation failed at minimum capacity: %s\n", strerror(-result));
      mark_loaded_hooks(states, HOOK_VERIFIER_REJECTED); mark_unattached_fallbacks(states); return -1;
    }
    unsigned previous_mask = mask;
    uint32_t previous_ring_bytes = ring_bytes;
    if (!advance_load_retry(available, &mask, &size, &ring_bytes, result, allocating)) {
      mark_loaded_hooks(states, HOOK_VERIFIER_REJECTED); mark_unattached_fallbacks(states); return -1;
    }
    if (mask != previous_mask && subset_waits < (1U << FALLBACK_COUNT)) {
      ++subset_waits;
      usleep(100000);
    }
    if (loaded && mask == previous_mask && ring_bytes < previous_ring_bytes) usleep(100000);
    if (ring_bytes == RING_PREFERRED_BYTES) object_load_was_attempted = false;
  }
  if (seed(instance->object, root, base, minimum, cap_layout)) { mark_loaded_hooks(states, HOOK_ATTACH_FAILED); mark_unattached_fallbacks(states); return -1; }
  if (attach_lifecycle(instance)) {
    mark_loaded_hooks(states, HOOK_ATTACH_FAILED); mark_unattached_fallbacks(states); return -1;
  }
  if (live_attach_mode && seed_live_tasks(instance->object, root->tgid, root->start_ticks)) { mark_loaded_hooks(states, HOOK_ATTACH_FAILED); mark_unattached_fallbacks(states); return -1; }
  if (owner_tracking) {
    size_t before = instance->links_count;
    if (attach_program(instance, bpf_object__find_program_by_name(instance->object, "landlock_file_owner_register")) ||
        attach_program(instance, bpf_object__find_program_by_name(instance->object, "landlock_file_owner_registered")) ||
        attach_program(instance, bpf_object__find_program_by_name(instance->object, "landlock_file_owner_release"))) {
      rollback_links(instance, before);
      /* Some kernels expose these symbols in BTF but cannot fentry-attach
       * them. SIGIO evidence requires both provenance hooks; omit that one
       * interface rather than rejecting otherwise complete core evidence. */
      owner_tracking = false;
      states[21].status = HOOK_UNSUPPORTED;
    }
  }
  for (size_t index = 0; index < HOOK_COUNT; index++) {
    if (states[index].status != HOOK_ATTACHED) continue;
    char enter[128], exit[128];
    snprintf(enter, sizeof(enter), "landlock_hook_%s_enter", states[index].spec.name);
    snprintf(exit, sizeof(exit), "landlock_hook_%s_exit", states[index].spec.name);
    size_t before = instance->links_count;
    if (attach_program(instance, bpf_object__find_program_by_name(instance->object, exit)) ||
        attach_program(instance, bpf_object__find_program_by_name(instance->object, enter))) {
      rollback_links(instance, before);
      states[index].status = HOOK_ATTACH_FAILED;
    }
  }
  for (size_t index = 0; index < FALLBACK_COUNT; index++) {
    if (states[27 + index].fallback != FALLBACK_ATTACHED) continue;
    char enter[128], exit[128];
    snprintf(enter, sizeof(enter), "landlock_%s_enter", fallbacks[index]);
    snprintf(exit, sizeof(exit), "landlock_%s_exit", fallbacks[index]);
    size_t before = instance->links_count;
    if (attach_program(instance, bpf_object__find_program_by_name(instance->object, exit)) ||
        attach_program(instance, bpf_object__find_program_by_name(instance->object, enter))) {
      rollback_links(instance, before);
      states[27 + index].fallback = FALLBACK_ATTACH_FAILED;
    }
  }
  struct bpf_map *map = bpf_object__find_map_by_name(instance->object, "events");
  instance->ring = map ? ring_buffer__new(bpf_map__fd(map), receive, reader, NULL) : NULL;
  if (!instance->ring) { mark_loaded_hooks(states, HOOK_ATTACH_FAILED); return -1; }
  return 0;
}
static int drain_ring(struct ring_buffer *ring, int (*poll_ring)(struct ring_buffer *, int),
                      uint64_t (*clock_ns)(void)) {
  unsigned interruptions = 0;
  uint64_t start = clock_ns(), previous = start;
  if (!start) return -EIO;
  for (;;) {
    uint64_t current = clock_ns();
    if (!current || current < previous) return -EIO;
    if (current - start >= DRAIN_BUDGET_NS) return -ETIMEDOUT;
    previous = current;
    int result = poll_ring(ring, 0);
    current = clock_ns();
    if (!current || current < previous) return -EIO;
    if (current - start >= DRAIN_BUDGET_NS) return -ETIMEDOUT;
    previous = current;
    if (result > 0) { interruptions = 0; continue; }
    if (result == -EINTR && ++interruptions <= 3) continue;
    return result;
  }
}
static void unmatched_diagnostics(struct bpf_object *object, uint64_t expected, uint64_t residual) {
  static const char *const names[UNMATCHED_CAUSES] = {"no_depth", "no_pending", "exit_cleanup"};
  struct bpf_map *map = bpf_object__find_map_by_name(object, "unmatched_detail");
  uint64_t counts[UNMATCHED_CAUSES * DIAGNOSTIC_HOOKS], sum = 0;
  if (!map || bpf_map__key_size(map) != sizeof(uint32_t) ||
      bpf_map__value_size(map) != sizeof(uint64_t) ||
      bpf_map__max_entries(map) != UNMATCHED_CAUSES * DIAGNOSTIC_HOOKS) {
    fprintf(stderr, "landlock-core: unmatched diagnostic snapshot unavailable; aggregate remains authoritative\n");
    return;
  }
  for (uint32_t key = 0; key < UNMATCHED_CAUSES * DIAGNOSTIC_HOOKS; key++) {
    if (bpf_map_lookup_elem(bpf_map__fd(map), &key, &counts[key]) || UINT64_MAX - sum < counts[key]) {
      fprintf(stderr, "landlock-core: unmatched diagnostic snapshot unavailable; aggregate remains authoritative\n");
      return;
    }
    sum += counts[key];
  }
  if (residual == UINT64_MAX)
    fprintf(stderr, "landlock-core: unmatched diagnostic snapshot consistency=unconfirmed aggregate=%llu detailed=%llu residual_inflight=unavailable%s\n",
      (unsigned long long)expected, (unsigned long long)sum, sum == expected ? "" : " detail_mismatch");
  else
    fprintf(stderr, "landlock-core: unmatched diagnostic snapshot consistency=unconfirmed aggregate=%llu detailed=%llu residual_inflight=%llu%s\n",
      (unsigned long long)expected, (unsigned long long)sum, (unsigned long long)residual,
      sum == expected ? "" : " detail_mismatch");
  for (uint32_t key = 0; key < UNMATCHED_CAUSES * DIAGNOSTIC_HOOKS; key++)
    if (counts[key]) fprintf(stderr, "landlock-core: unmatched detail cause=%s hook=%u count=%llu\n",
      names[key / DIAGNOSTIC_HOOKS], key % DIAGNOSTIC_HOOKS, (unsigned long long)counts[key]);
}
static void drain_and_receipt(struct instance *instance, struct final *total, struct reader *reader) {
  uint32_t index = ROOT_SLOT;
  total->drain_outcome = 2;
  release_links(instance);
  reader->truncations += instance->detach_errors;
  if (!instance->ring) {
    reader->truncations++;
    return;
  }
  int drained = drain_ring(instance->ring, ring_buffer__poll, monotonic_ns);
  if (drained < 0) {
    fprintf(stderr, "landlock-core: final ring drain failed: %s\n", strerror(-drained));
    reader->truncations++;
  } else if (drained == 0) total->drain_outcome = 1;
  struct bpf_map *integrity = bpf_object__find_map_by_name(instance->object, "integrity");
  struct bpf_map *inflight = bpf_object__find_map_by_name(instance->object, "inflight");
  struct bpf_map *depths = bpf_object__find_map_by_name(instance->object, "depths");
  struct bpf_map *admitted = bpf_object__find_map_by_name(instance->object, "admitted_tasks");
  uint64_t inflight_left = count_entries(inflight);
  uint64_t depths_left = count_entries(depths);
  uint64_t live_admitted = 0;
  uint64_t admitted_left = admitted_remainder(admitted, &live_admitted);
  uint64_t misses = 0;
  if (lifecycle_misses(instance->object, lifecycle_programs, 3, &misses)) {
    fprintf(stderr, "landlock-core: lifecycle probe miss counts are unavailable\n");
    reader->truncations++;
  } else if (misses) {
    fprintf(stderr, "landlock-core: lifecycle probe recursion misses=%llu\n", (unsigned long long)misses);
    /* A nonzero sentinel avoids counter overflow when other gaps are added. */
    total->lifecycle_gaps = 1;
  }
  if (!integrity || bpf_map__value_size(integrity) != sizeof(instance->receipt) ||
      bpf_map_lookup_elem(bpf_map__fd(integrity), &index, &instance->receipt)) reader->truncations++;
  if (instance->receipt.unmatched_entries || inflight_left)
    unmatched_diagnostics(instance->object, instance->receipt.unmatched_entries, inflight_left);
  if (instance->receipt.lifecycle_gaps || depths_left || admitted_left ||
      (instance->exit_destroy_attempted && instance->exit_destroy_result)) {
    fprintf(stderr, "landlock-core: lifecycle diagnostics causes=0x%llx remaining_depths=%llu remaining_admitted=%llu\n",
      (unsigned long long)lifecycle_cause_bits(&instance->receipt),
      (unsigned long long)depths_left, (unsigned long long)admitted_left);
    fprintf(stderr, "landlock-core: exit_link_destroy_call attempted=%u begin_monotonic_ns=%llu end_monotonic_ns=%llu result=%d\n",
      instance->exit_destroy_attempted,
      (unsigned long long)instance->exit_detach_begin_ns, (unsigned long long)instance->exit_detach_end_ns,
      instance->exit_destroy_result);
  }

  if (live_admitted)
    fprintf(stderr, "landlock-core: capture ended with %llu live admitted tasks; later activity is outside capture\n", (unsigned long long)live_admitted);
  total->ring_drops += instance->receipt.ring_drops;
  total->correlation_overflows += instance->receipt.correlation_overflows;
  total->unmatched_entries += instance->receipt.unmatched_entries;
  total->lifecycle_gaps += instance->receipt.lifecycle_gaps;
  total->reader_truncations += instance->receipt.reader_truncations;
  total->reserved = LIFECYCLE_DIAGNOSTIC_V1 | lifecycle_cause_bits(&instance->receipt);
  if (inflight_left == UINT64_MAX || depths_left == UINT64_MAX || admitted_left == UINT64_MAX) {
    reader->truncations++;
  } else {
    total->unmatched_entries += inflight_left;
    total->lifecycle_gaps += depths_left + admitted_left;
    if (depths_left) total->reserved |= LIFECYCLE_RESIDUAL_DEPTH;
    if (admitted_left) total->reserved |= LIFECYCLE_RESIDUAL_ADMITTED;
  }
}
#endif

/* Incomplete opt-in boundary channel. Observed means this reader consumed a
 * same-ring marker, not that in-flight hooks or descendants have settled. */
struct boundary_channel {
  int fd;
  unsigned char frame[40], nonce[16];
  size_t used;
  uint64_t next, turn;
  bool pending, closed;
};
static uint64_t boundary_be64(const unsigned char *p) {
  uint64_t value = 0;
  for (size_t i = 0; i < 8; i++) value = (value << 8) | p[i];
  return value;
}
static int boundary_fd(const char *text) {
  char *end = NULL;
  errno = 0;
  long value = strtol(text, &end, 10);
  if (errno || !*text || *end || value < 3 || value > 1048576) return -1;
  int fd = (int)value, type = 0;
  socklen_t len = sizeof(type);
  struct sockaddr_storage peer;
  socklen_t peer_len = sizeof(peer);
  if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &len) || type != SOCK_STREAM ||
      getpeername(fd, (struct sockaddr *)&peer, &peer_len) || peer.ss_family != AF_UNIX) return -1;
  struct stat channel_stat, stdio_stat;
  if (fstat(fd, &channel_stat)) return -1;
  for (int stdio = 0; stdio <= 2; stdio++)
    if (!fstat(stdio, &stdio_stat) && channel_stat.st_dev == stdio_stat.st_dev &&
        channel_stat.st_ino == stdio_stat.st_ino) return -1;
  int flags = fcntl(fd, F_GETFL);
  if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) || fcntl(fd, F_SETFD, FD_CLOEXEC)) return -1;
  return fd;
}
#ifndef ASB_BOUNDARY_TEST
static int boundary_request_marker(struct instance *instance, uint64_t seq) {
  struct bpf_program *program = bpf_object__find_program_by_name(instance->object, "landlock_boundary_marker");
  struct { uint64_t sequence; } request = { seq };
  LIBBPF_OPTS(bpf_test_run_opts, opts, .ctx_in = &request, .ctx_size_in = sizeof(request));
  return !program || bpf_program__fd(program) < 0 ||
    bpf_prog_test_run_opts(bpf_program__fd(program), &opts) || opts.retval ? -1 : 0;
}
static int boundary_integrity_ok(struct instance *instance, struct reader *reader) {
  uint32_t zero = ROOT_SLOT;
  uint64_t misses = 0;
  struct bpf_integrity integrity = {0};
  struct bpf_map *map = bpf_object__find_map_by_name(instance->object, "integrity");
  return !reader->truncations && !instance->detach_errors &&
    !lifecycle_misses(instance->object, lifecycle_programs, 3, &misses) && !misses && map && !bpf_map_lookup_elem(bpf_map__fd(map), &zero, &integrity) &&
    !integrity.ring_drops && !integrity.correlation_overflows && !integrity.unmatched_entries &&
    !integrity.lifecycle_gaps && !integrity.reader_truncations;
}
#endif

static int boundary_read(struct boundary_channel *channel, struct instance *instance, struct reader *reader) {
  for (;;) {
    unsigned char extra;
    void *destination = channel->pending ? &extra : channel->frame + channel->used;
    size_t available = channel->pending ? 1 : sizeof(channel->frame) - channel->used;
    ssize_t n = recv(channel->fd, destination, available, 0);
    if (!n) {
      if (channel->pending || channel->used || !(channel->next & 1)) return -1;
      channel->closed = true;
      if (shutdown(channel->fd, SHUT_WR)) return -1;
      return 0;
    }
    if (n < 0) {
      if (errno == EINTR) continue;
      return errno == EAGAIN || errno == EWOULDBLOCK ? 0 : -1;
    }
    /* This detects buffered extra input, not all writes before an ACK. */
    if (channel->pending) return -1;
    channel->used += (size_t)n;
    if (channel->used != sizeof(channel->frame)) continue;
    unsigned char *f = channel->frame;
    uint64_t seq = boundary_be64(f + 24), turn = boundary_be64(f + 32);
    unsigned nonzero = 0;
    for (size_t i = 8; i < 24; i++) nonzero |= f[i];
    if (memcmp(f, "ASBC", 4) || f[4] != 1 || f[5] != 1 || f[7] || !nonzero ||
        seq != channel->next || turn != channel->turn || seq > 8192 ||
        f[6] != ((seq & 1) ? 1 : 2)) return -1;
    if (seq == 1) memcpy(channel->nonce, f + 8, 16);
    else if (memcmp(channel->nonce, f + 8, 16)) return -1;
    if (boundary_request_marker(instance, seq)) return -1;
    reader->expected_marker = seq;
    reader->marker_seen = false;
    channel->pending = true;
  }
}
static int boundary_peer_quiet(int fd) {
  struct pollfd peer = { .fd = fd, .events = POLLIN };
  return poll(&peer, 1, 0) == 0 ? 0 : -1;
}
#ifdef ASB_BOUNDARY_TEST
static void boundary_test_after_peer_check(void);
#endif
static int boundary_ack(struct boundary_channel *channel, struct instance *instance, struct reader *reader) {
  if (!channel->pending || !reader->marker_seen) return 0;
  /* The flush reaches the pipe, not necessarily the asynchronous capture file.
   * Best-effort rejection only; the peer can write after this poll. */
  if (boundary_peer_quiet(channel->fd)) return -1;
#ifdef ASB_BOUNDARY_TEST
  boundary_test_after_peer_check();
#endif
  if (!boundary_integrity_ok(instance, reader) || fflush(stdout)) return -1;
  channel->frame[5] = 2;
  ssize_t written = send(channel->fd, channel->frame, sizeof(channel->frame), MSG_NOSIGNAL);
  if (written != sizeof(channel->frame)) return -1;
  channel->next++;
  if (channel->frame[6] == 2) channel->turn++;
  channel->used = 0; channel->pending = false;
  reader->expected_marker = 0; reader->marker_seen = false;
  return 0;
}
static bool boundary_incomplete(const struct boundary_channel *channel, bool stopped) {
  return !stopped || channel->pending || !(channel->next & 1) || channel->used || !channel->closed;
}
#ifndef ASB_BOUNDARY_TEST
static void collect_events(struct instance *instance, struct reader *reader, struct boundary_channel *boundary) {
  while (!stop && instance->ring) {
    if (replay_marker_mode && replay_marker_channel_health(boundary->fd)) {
      fprintf(stderr, "landlock-core: replay marker control disconnected\n");
      reader->truncations++; break;
    }
    if (!replay_marker_mode && boundary->fd >= 0 && !boundary->closed && boundary_read(boundary, instance, reader)) {
      fprintf(stderr, "landlock-core: boundary channel failed; attribution unavailable\n");
      reader->truncations++; break;
    }
    int result = ring_buffer__poll(instance->ring, 100);
    if (result < 0 && result != -EINTR) {
      fprintf(stderr, "landlock-core: ring poll failed: %s\n", strerror(-result));
      reader->truncations++; break;
    }
    if (fflush(stdout)) { reader->truncations++; break; }
    if (!replay_marker_mode && boundary->fd >= 0 && (reader->truncations || (!boundary->closed && boundary_read(boundary, instance, reader)) ||
        boundary_ack(boundary, instance, reader))) {
      fprintf(stderr, "landlock-core: boundary observation failed; attribution unavailable\n");
      reader->truncations++; break;
    }
  }
}
int main(int argc, char **argv) {
  if (setvbuf(stdout, (char *)output_buffer, _IOFBF, sizeof(output_buffer))) {
    fprintf(stderr, "landlock-core: cannot buffer output\n"); return 1;
  }
  int boundary_at = 3;
  uint64_t expected_ticks = 0;
  if (argc > boundary_at && !strcmp(argv[boundary_at], "--attach-existing")) {
    live_attach_mode = true;
    if (argc <= boundary_at + 1) return 2;
    char *end = NULL;
    expected_ticks = strtoull(argv[boundary_at + 1], &end, 10);
    if (!expected_ticks || !end || *end) return 2;
    boundary_at += 2;
  }
  bool replay_marker = argc > boundary_at && !strcmp(argv[boundary_at], "--replay-marker-fd");
  if (replay_marker) boundary_at++;
  bool marker_stdin = replay_marker && argc == boundary_at + 1 && !strcmp(argv[boundary_at], "--boundary-stdin");
  if (!marker_stdin && argc != boundary_at && argc != boundary_at + 2) { fprintf(stderr, "usage: landlock-core OBJECT ROOT_TGID [--attach-existing] [--boundary-fd FD]\n"); return 2; }
  struct boundary_channel boundary = { .fd = -1, .next = 1, .turn = 1 };
  if (marker_stdin && (boundary.fd = replay_marker_stdin_channel()) < 0) {
    fprintf(stderr, "landlock-core: replay marker stdin must be a connected private Unix stream; check sudo I/O logging and policy\n"); return 2;
  }
  if (argc == boundary_at + 2 && (strcmp(argv[boundary_at], "--boundary-fd") || (boundary.fd = boundary_fd(argv[boundary_at + 1])) < 0)) {
    fprintf(stderr, "landlock-core: boundary channel must be a connected Unix stream descriptor\n"); return 2;
  }
  /* This catches prequeued input but cannot prove when later bytes were sent. */
  if (replay_marker && (boundary.fd < 0 || !live_attach_mode)) {
    fprintf(stderr, "landlock-core: replay marker requires a live-attach channel\n"); return 2;
  }
  int marker_fd = replay_marker ? receive_replay_marker_fd(boundary.fd) : -1;
  if (replay_marker && marker_fd < 0) {
    fprintf(stderr, "landlock-core: replay marker descriptor unavailable\n"); return 2;
  }
  replay_marker_mode = replay_marker;
  if (!replay_marker && boundary.fd >= 0 && boundary_peer_quiet(boundary.fd)) {
    fprintf(stderr, "landlock-core: premature boundary input\n"); return 2;
  }
  char *end = NULL; unsigned long parsed = strtoul(argv[2], &end, 10);
  struct task_lifetime root = { .tgid = parsed };
  struct time_base base = { .ticks_per_second = sysconf(_SC_CLK_TCK) };
  if (!initial_proc_context()) {
    fprintf(stderr, "landlock-core: collector needs the initial PID namespace and zero time offsets to verify process identities\n");
    return 2;
  }
  struct mmap_minimum minimum = {0};
  FILE *mmap_file = fopen("/proc/sys/vm/mmap_min_addr", "re");
  if (mmap_file) {
    unsigned long long configured = 0;
    if (fscanf(mmap_file, "%llu", &configured) == 1) {
      minimum.value = configured;
      minimum.known = 1;
    }
    fclose(mmap_file);
  }
  if (!argv[2][0] || !end || *end || !parsed || parsed > UINT32_MAX || !base.ticks_per_second || read_start_ticks(argv[2], &root.start_ticks) || (live_attach_mode && root.start_ticks != expected_ticks)) {
    fprintf(stderr, "cannot seed immutable root task lifetime\n"); return 2;
  }
  struct reader reader = {0};
  struct hook_state states[HOOK_COUNT] = {0};
  struct instance instance = {0};
  if (load(argv[1], &root, &base, &minimum, &reader, states, &instance, boundary.fd >= 0)) reader.truncations++;
  if (replay_marker && !reader.truncations && !instance.detach_errors) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/self/fd/%d", marker_fd);
    struct bpf_program *program = bpf_object__find_program_by_name(instance.object, "landlock_replay_marker");
    LIBBPF_OPTS(bpf_uprobe_opts, opts, .func_name = "asb_replay_apply_marker");
    struct bpf_link *link = program && instance.links_count < MAX_LINKS ? bpf_program__attach_uprobe_opts(program, root.tgid, path, 0, &opts) : NULL;
    if (!link || libbpf_get_error(link)) {
      reader.truncations++;
    } else instance.links[instance.links_count++] = link;
    program = bpf_object__find_program_by_name(instance.object, "landlock_replay_launch");
    opts.func_name = "asb_replay_launch_marker";
    link = program && instance.links_count < MAX_LINKS ? bpf_program__attach_uprobe_opts(program, root.tgid, path, 0, &opts) : NULL;
    if (!link || libbpf_get_error(link)) reader.truncations++;
    else instance.links[instance.links_count++] = link;
    program = bpf_object__find_program_by_name(instance.object, "landlock_replay_parent_nonce");
    opts.func_name = "asb_replay_parent_nonce";
    link = program && instance.links_count < MAX_LINKS ? bpf_program__attach_uprobe_opts(program, root.tgid, path, 0, &opts) : NULL;
    if (!link || libbpf_get_error(link)) reader.truncations++;
    else instance.links[instance.links_count++] = link;
    program = bpf_object__find_program_by_name(instance.object, "landlock_replay_child");
    opts.func_name = "asb_replay_child_marker";
    link = program && instance.links_count < MAX_LINKS ? bpf_program__attach_uprobe_opts(program, -1, path, 0, &opts) : NULL;
    if (!link || libbpf_get_error(link)) reader.truncations++;
    else instance.links[instance.links_count++] = link;
  }
  if (boundary.fd >= 0 && (reader.truncations || instance.detach_errors)) {
    fprintf(stderr, "landlock-core: boundary-capable collector failed to load\n");
    if (marker_fd >= 0) close(marker_fd);
    close_instance(&instance); close(boundary.fd); return 1;
  }
  struct target_receipt target = { root.tgid, live_attach_mode ? 1U : 0U, root.start_ticks, base.ticks_per_second };
  if (emit(1, &target, sizeof(target))) goto fail;
  for (size_t index = 0; index < HOOK_COUNT; index++) {
    struct hook_receipt receipt = { .hook_id = states[index].spec.id, .status = states[index].status,
                                    .reserved = { states[index].fallback } };
    if (emit(4, &receipt, sizeof(receipt))) goto fail;
  }
  /* The controller must see the ready frame and receipts before release. */
  if (fflush(stdout)) goto fail;
  signal(SIGINT, halt); signal(SIGTERM, halt);
  collect_events(&instance, &reader, &boundary);
  if (!replay_marker_mode && boundary.fd >= 0 && boundary_incomplete(&boundary, stop)) reader.truncations++;
  struct final total = {.drain_outcome = 2};
  if (instance.object) drain_and_receipt(&instance, &total, &reader);
  total.reader_truncations += reader.truncations;
  if (emit(3, &total, sizeof(total)) || fflush(stdout)) goto fail;
  close_instance(&instance);
  if (marker_fd >= 0) close(marker_fd);
  if (boundary.fd >= 0) close(boundary.fd);
  return replay_marker && (total.ring_drops || total.correlation_overflows || total.unmatched_entries ||
    total.lifecycle_gaps || total.reader_truncations || total.drain_outcome != 1) ? 1 : 0;
fail:
  close_instance(&instance);
  if (marker_fd >= 0) close(marker_fd);
  if (boundary.fd >= 0) close(boundary.fd);
  return 1;
}
#endif
#endif
