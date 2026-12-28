/* Compile with the same libbpf headers and library as the collector. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#define main collector_main
#include <time.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
static int test_clock_gettime(clockid_t, struct timespec *);
#define clock_gettime test_clock_gettime
static int test_ring_buffer__poll(struct ring_buffer *, int);
static struct bpf_map *test_find_map(const struct bpf_object *, const char *);
static int test_map_fd(const struct bpf_map *);
static __u32 test_key_size(const struct bpf_map *);
static __u32 test_value_size(const struct bpf_map *);
static __u32 test_max_entries(const struct bpf_map *);
static int test_lookup(int, const void *, void *);
static int test_next_key(int, const void *, void *);
static int test_link_destroy(struct bpf_link *);
static long test_syscall(long, ...);
static enum bpf_map_type test_map_type(const struct bpf_map *);
static int test_map_reuse(struct bpf_map *, int);
static struct bpf_program *test_find_program(const struct bpf_object *, const char *);
static struct bpf_link *test_program_attach(const struct bpf_program *);
static int test_program_fd(const struct bpf_program *);
static int test_program_info(int, void *, __u32 *);
#define ring_buffer__poll test_ring_buffer__poll
#define bpf_object__find_map_by_name test_find_map
#define bpf_map__fd test_map_fd
#define bpf_map__key_size test_key_size
#define bpf_map__value_size test_value_size
#define bpf_map__max_entries test_max_entries
#define bpf_map_lookup_elem test_lookup
#define bpf_map_get_next_key test_next_key
#define bpf_link__destroy test_link_destroy
#define syscall test_syscall
#define bpf_map__type test_map_type
#define bpf_map__reuse_fd test_map_reuse
#define bpf_object__find_program_by_name test_find_program
#define bpf_program__attach test_program_attach
#define bpf_program__fd test_program_fd
#define bpf_obj_get_info_by_fd test_program_info
#include "landlock_core.c"
#undef clock_gettime
#undef main
#undef ring_buffer__poll
#undef bpf_object__find_map_by_name
#undef bpf_map__fd
#undef bpf_map__key_size
#undef bpf_map__value_size
#undef bpf_map__max_entries
#undef bpf_map_lookup_elem
#undef bpf_map_get_next_key
#undef bpf_link__destroy
#undef syscall
#undef bpf_map__type
#undef bpf_map__reuse_fd
#undef bpf_object__find_program_by_name
#undef bpf_program__attach
#undef bpf_program__fd
#undef bpf_obj_get_info_by_fd
#include <assert.h>
#include <stdarg.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <sys/prctl.h>

static uint64_t fake_program_misses;
static bool fake_program_info_failure;
static bool trace_attach;
static int attach_attempts, attach_failure;
static const char *attach_names[3];
static struct bpf_program *test_find_program(const struct bpf_object *obj, const char *name) {
  (void)obj;
  if (!trace_attach) return (struct bpf_program *)(uintptr_t)1;
  assert(attach_attempts < 3);
  attach_names[attach_attempts] = name;
  return (struct bpf_program *)(uintptr_t)(attach_attempts + 1);
}
static struct bpf_link *test_program_attach(const struct bpf_program *program) {
  assert(trace_attach && (uintptr_t)program == (uintptr_t)(attach_attempts + 1));
  attach_attempts++;
  if (attach_attempts == attach_failure) { errno = EIO; return NULL; }
  return (struct bpf_link *)(uintptr_t)attach_attempts;
}
static int test_program_fd(const struct bpf_program *program) { (void)program; return 1; }
static int test_program_info(int fd, void *output, __u32 *length) {
  (void)fd; (void)length;
  if (fake_program_info_failure) return -1;
  ((struct asb_bpf_prog_info_misses *)output)->recursion_misses = fake_program_misses;
  return 0;
}

static void check_buffered_transport(void) {
  FILE *capture = tmpfile();
  assert(capture);
  int saved = dup(STDOUT_FILENO);
  assert(saved >= 0 && dup2(fileno(capture), STDOUT_FILENO) >= 0);
  assert(setvbuf(stdout, (char *)output_buffer, _IOFBF, sizeof(output_buffer)) == 0);
  sequence = 0;
  assert(emit(1, NULL, 0) == 0);
  for (unsigned i = 0; i < HOOK_COUNT; i++) {
    struct hook_receipt receipt = {.hook_id = i + 1, .status = 1};
    assert(emit(4, &receipt, sizeof(receipt)) == 0);
  }
  assert(fflush(stdout) == 0);
  struct stat visible;
  assert(fstat(fileno(capture), &visible) == 0 && visible.st_size == 32 + HOOK_COUNT * 40);
  struct event event = {.hook_id = 1, .process_start_boottime_ns = 123};
  struct reader reader = {};
  for (unsigned i = 0; i < 100000; i++) assert(receive(&reader, &event, sizeof(event)) == 0);
  struct lifecycle_event lifecycle = {.kind = 1, .child_tid = 123, .child_start_boottime_ns = 456};
  assert(receive(&reader, &lifecycle, sizeof(lifecycle)) == 0);
  assert(receive(&reader, &lifecycle, sizeof(lifecycle) - 1) == -1 && reader.truncations == 1);
  struct final terminal = {.drain_outcome = 1};
  assert(emit(3, &terminal, sizeof(terminal)) == 0 && fflush(stdout) == 0);
  assert(fseek(capture, 0, SEEK_END) == 0);
  long length = ftell(capture);
  assert(length > 0);
  const unsigned char *data = mmap(NULL, length, PROT_READ, MAP_PRIVATE, fileno(capture), 0);
  assert(data != MAP_FAILED);
  size_t position = 0;
  uint64_t expected = 1;
  while (position < (size_t)length) {
    assert((size_t)length - position >= sizeof(struct header));
    struct header header;
    memcpy(&header, data + position, sizeof(header));
    assert(header.magic == MAGIC && header.version == VERSION && header.sequence == expected++);
    assert(header.length >= sizeof(header) && header.length <= (size_t)length - position);
    if (header.kind == 2) {
      struct event decoded;
      assert(header.length == sizeof(header) + sizeof(decoded));
      memcpy(&decoded, data + position + sizeof(header), sizeof(decoded));
      assert(decoded.hook_id == 1 && decoded.process_start_boottime_ns == 123);
    } else if (header.kind == 5) {
      struct lifecycle_event decoded;
      assert(header.length == sizeof(header) + sizeof(decoded));
      memcpy(&decoded, data + position + sizeof(header), sizeof(decoded));
      assert(decoded.kind == 1 && decoded.child_tid == 123 && decoded.child_start_boottime_ns == 456);
    }
    position += header.length;
  }
  assert(position == (size_t)length && expected == 100037);
  assert(munmap((void *)data, length) == 0);
  assert(dup2(saved, STDOUT_FILENO) >= 0 && close(saved) == 0);
  assert(fclose(capture) == 0);

  capture = tmpfile();
  assert(capture);
  saved = dup(STDOUT_FILENO);
  assert(saved >= 0 && dup2(fileno(capture), STDOUT_FILENO) >= 0);
  struct reader unreadable_reader = {};
  struct event capset = {.operation = OPERATION_CAPSET, .values = {0, 0, 0, 1}};
  assert(receive(&unreadable_reader, &capset, sizeof(capset)) == 0);
  assert(unreadable_reader.truncations == 1 && fflush(stdout) == 0);
  assert(fstat(fileno(capture), &visible) == 0 && visible.st_size == 0);
  capset.values[3] = 0;
  assert(receive(&unreadable_reader, &capset, sizeof(capset)) == 0 && fflush(stdout) == 0);
  assert(fstat(fileno(capture), &visible) == 0 && visible.st_size == sizeof(struct header) + sizeof(capset));
  assert(dup2(saved, STDOUT_FILENO) >= 0 && close(saved) == 0 && fclose(capture) == 0);

  FILE *full = fopen("/dev/full", "w");
  assert(full);
  saved = dup(STDOUT_FILENO);
  assert(saved >= 0 && dup2(fileno(full), STDOUT_FILENO) >= 0);
  clearerr(stdout);
  assert(emit(1, NULL, 0) == 0 && fflush(stdout) != 0);
  clearerr(stdout);
  assert(dup2(saved, STDOUT_FILENO) >= 0 && close(saved) == 0);
  assert(fclose(full) == 0);
}

static ssize_t failing_read(void *cookie, char *buffer, size_t size) {
  (void)cookie; (void)buffer; (void)size;
  errno = EIO;
  return -1;
}
static int failing_close(void *cookie) {
  (void)cookie;
  errno = EBUSY;
  return -1;
}
static ssize_t valid_read(void *cookie, char *buffer, size_t size) {
  const char **remaining = cookie;
  size_t length = strlen(*remaining);
  if (length > size) length = size;
  memcpy(buffer, *remaining, length);
  *remaining += length;
  return (ssize_t)length;
}
static void check_start_ticks_parser(void) {
  char valid[] = "123 (task) S 42 1 1 1 1 8 0 0 0 0 0 0 0 0 0 0 0 0 12345";
  char incomplete[] = "123 (task) S";
  char overflow[] = "123 (task) S 42 1 1 1 1 8 0 0 0 0 0 0 0 0 0 0 0 0 18446744073709551616";
  char negative[] = "123 (task) S 42 1 1 1 1 8 0 0 0 0 0 0 0 0 0 0 0 0 -1";
  char too_long[4096];
  memset(too_long, 'x', sizeof(too_long));
  uint64_t ticks = 0;
  FILE *input = fmemopen(valid, strlen(valid), "r");
  assert(input && consume_start_ticks_stream(input, &ticks) == 0 && ticks == 12345);
  input = fmemopen(incomplete, strlen(incomplete), "r");
  assert(input && consume_start_ticks_stream(input, &ticks) == -1 && errno == EINVAL);
  input = fmemopen(overflow, strlen(overflow), "r");
  assert(input && consume_start_ticks_stream(input, &ticks) == -1 && errno == ERANGE);
  input = fmemopen(negative, strlen(negative), "r");
  assert(input && consume_start_ticks_stream(input, &ticks) == -1 && errno == EINVAL);
  input = fmemopen(too_long, sizeof(too_long), "r");
  assert(input && consume_start_ticks_stream(input, &ticks) == -1 && errno == EOVERFLOW);
  cookie_io_functions_t io = {.read = failing_read, .close = failing_close};
  input = fopencookie(NULL, "r", io);
  assert(input && consume_start_ticks_stream(input, &ticks) == -1 && errno == EIO);
  const char *remaining = valid;
  io.read = valid_read;
  input = fopencookie(&remaining, "r", io);
  assert(input && consume_start_ticks_stream(input, &ticks) == 0 && ticks == 12345);
}

static void check_kernel_field_capabilities(bool fields_present) {
  struct btf *btf = btf__new_empty();
  assert(btf && !libbpf_get_error(btf));
  int sint = btf__add_int(btf, "int", 4, BTF_INT_SIGNED);
  int ulong = btf__add_int(btf, "unsigned long", 8, 0);
  assert(sint > 0 && ulong > 0);
  int task = btf__add_struct(btf, "task_struct", 8);
  int task_ptr = btf__add_ptr(btf, task);
  int fown = btf__add_struct(btf, "fown_struct", 8);
  assert(task > 0 && task_ptr > 0 && fown > 0);
  if (fields_present) assert(btf__add_field(btf, "file", ulong, 0, 0) == 0);
  int ns = btf__add_struct(btf, "ns_common", 8);
  assert(ns > 0);
  if (fields_present) assert(btf__add_field(btf, "ns_type", sint, 0, 0) == 0);
  int proto = btf__add_func_proto(btf, sint);
  assert(proto > 0);
  const char *names[] = {"hook_file_set_fowner", "hook_file_free_security",
    "hook_file_send_sigiotask", "hook_namespace_init", "hook_namespace_install"};
  for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++)
    assert(btf__add_func(btf, names[i], BTF_FUNC_GLOBAL, proto) > 0);
  int copy_proto = btf__add_func_proto(btf, sint);
  assert(copy_proto > 0 && btf__add_func_param(btf, "flags", ulong) == 0 &&
    btf__add_func_param(btf, "task", task_ptr) == 0 &&
    btf__add_func(btf, "copy_namespaces", BTF_FUNC_GLOBAL, copy_proto) > 0);
  struct hook_state states[HOOK_COUNT] = {};
  assert(select_hook_capabilities(btf, states) == fields_present);
  assert(states[21].status == (fields_present ? HOOK_ATTACHED : HOOK_UNSUPPORTED));
  assert(states[31].status == (fields_present ? HOOK_ATTACHED : HOOK_UNSUPPORTED));
  assert(states[32].status == (fields_present ? HOOK_ATTACHED : HOOK_UNSUPPORTED));
  assert(states[31].fallback == (fields_present ? FALLBACK_NONE : FALLBACK_ATTACHED));
  btf__free(btf);
}

static void check_capability_layout(void) {
  for (unsigned layout = 0; layout <= 2; layout++) {
    struct btf *btf = btf__new_empty();
    assert(btf && !libbpf_get_error(btf));
    int word = btf__add_int(btf, "unsigned int", 4, 0);
    int value = btf__add_int(btf, "unsigned long", 8, 0);
    int array = btf__add_array(btf, word, word, 2);
    int record = btf__add_struct(btf, layout == 2 ? "kernel_cap_struct" : "", 8);
    assert(word > 0 && value > 0 && array > 0 && record > 0);
    assert(btf__add_field(btf, layout == 0 ? "unknown" : layout == 1 ? "val" : "cap",
                          layout == 2 ? array : value, 0, 0) == 0);
    assert(btf__add_typedef(btf, "kernel_cap_t", record) > 0);
    int cap_type = -1;
    assert(capability_layout(btf, &cap_type) == layout);
    assert(cap_type == record);
    btf__free(btf);
  }
}

static void check_capability_type_contract(void) {
  for (unsigned fixture = 0; fixture < 9; fixture++) {
    struct btf *btf = btf__new_empty();
    assert(btf && !libbpf_get_error(btf));
    int word = btf__add_int(btf, "unsigned int", 4, 0);
    int sint = btf__add_int(btf, "int", 4, BTF_INT_SIGNED);
    int value = btf__add_int(btf, "unsigned long", 8, 0);
    int cap = btf__add_struct(btf, "", 8);
    assert(cap > 0 && btf__add_field(btf, "val", value, 0, 0) == 0);
    int alias = btf__add_typedef(btf, "kernel_cap_t", cap);
    assert(alias > 0);
    if (fixture == 4) assert(btf__add_typedef(btf, "kernel_cap_t", cap) > 0);
    int other = btf__add_struct(btf, "other_cap", 8);
    assert(other > 0 && btf__add_field(btf, "val", value, 0, 0) == 0);
    int cred = btf__add_struct(btf, "cred", 16);
    assert(cred > 0 && btf__add_field(btf, "cap_inheritable", alias, 0, 0) == 0);
    if (fixture != 2)
      assert(btf__add_field(btf, "cap_permitted", fixture == 1 ? other : alias, 64, 0) == 0);
    int cred_ptr = btf__add_ptr(btf, cred);
    int cap_ptr = btf__add_ptr(btf, alias);
    int other_ptr = btf__add_ptr(btf, other);
    int proto = btf__add_func_proto(btf, fixture == 6 ? 0 : fixture == 7 ? word : fixture == 8 ? value : sint);
    assert(proto > 0 && btf__add_func_param(btf, "new", cred_ptr) == 0 &&
      btf__add_func_param(btf, "old", cred_ptr) == 0 &&
      btf__add_func_param(btf, "effective", cap_ptr) == 0 &&
      btf__add_func_param(btf, "inheritable", fixture == 3 ? other_ptr : cap_ptr) == 0 &&
      btf__add_func_param(btf, "permitted", cap_ptr) == 0);
    assert(btf__add_func(btf, "hook_capset", BTF_FUNC_GLOBAL, proto) > 0);
    if (fixture == 5) assert(btf__add_func(btf, "hook_capset", BTF_FUNC_GLOBAL, proto) > 0);
    int selected_cap = -1, selected_cred = -1;
    uint32_t layout = capability_layout(btf, &selected_cap);
    bool fields = layout && capability_cred_fields(btf, selected_cap, &selected_cred);
    bool signature = fields && capability_hook_signature(btf, "hook_capset", selected_cred, selected_cap);
    assert(signature == (fixture == 0));
    btf__free(btf);
  }
}

static void check_capability_hook_selection(void) {
  for (unsigned fixture = 0; fixture < 7; fixture++) {
    struct btf *btf = btf__new_empty();
    assert(btf && !libbpf_get_error(btf));
    int sint = btf__add_int(btf, "int", 4, BTF_INT_SIGNED);
    int value = btf__add_int(btf, "unsigned long", 8, 0);
    int cap = btf__add_struct(btf, "", 8);
    assert(cap > 0 && btf__add_field(btf, fixture == 5 ? "unknown" : "val", value, 0, 0) == 0);
    int alias = btf__add_typedef(btf, "kernel_cap_t", cap);
    int cred = btf__add_struct(btf, "cred", 16);
    assert(alias > 0 && cred > 0 && btf__add_field(btf, "cap_inheritable", alias, 0, 0) == 0 &&
      btf__add_field(btf, "cap_permitted", alias, 64, 0) == 0);
    int cred_ptr = btf__add_ptr(btf, cred), cap_ptr = btf__add_ptr(btf, alias);
    int good = btf__add_func_proto(btf, sint);
    assert(good > 0 && btf__add_func_param(btf, "new", cred_ptr) == 0 &&
      btf__add_func_param(btf, "old", cred_ptr) == 0 &&
      btf__add_func_param(btf, "effective", cap_ptr) == 0 &&
      btf__add_func_param(btf, "inheritable", cap_ptr) == 0 &&
      btf__add_func_param(btf, "permitted", cap_ptr) == 0);
    int bad = btf__add_func_proto(btf, 0);
    assert(bad > 0);
    if (fixture != 3 && fixture != 4 && fixture != 6)
      assert(btf__add_func(btf, "hook_capset", BTF_FUNC_GLOBAL, fixture == 1 || fixture == 2 ? bad : good) > 0);
    if (fixture != 0 && fixture != 2 && fixture != 6)
      assert(btf__add_func(btf, "security_capset", BTF_FUNC_GLOBAL, fixture == 4 ? bad : good) > 0);
    struct hook_state states[HOOK_COUNT] = {};
    select_hook_capabilities(btf, states);
    uint32_t layout = select_capability_hooks(btf, states);
    assert(layout == (fixture == 0 || fixture == 3 ? 1U : 0U));
    assert(states[28].status == (fixture == 0 ? HOOK_ATTACHED :
      fixture == 1 || fixture == 2 || fixture == 4 || fixture == 5 ? HOOK_VERIFIER_REJECTED : HOOK_UNSUPPORTED));
    assert(states[28].fallback == (fixture == 3 ? FALLBACK_ATTACHED : FALLBACK_NONE));
    btf__free(btf);
  }
}

static void check_running_capability_btf(void) {
  const char *expected = getenv("ASB_TEST_CAP_LAYOUT");
  if (!expected) return;
  struct btf *btf = btf__parse("/sys/kernel/btf/vmlinux", NULL);
  assert(btf && !libbpf_get_error(btf));
  int cap_type = -1, cred_type = -1;
  uint32_t layout = capability_layout(btf, &cap_type);
  assert(layout == strtoul(expected, NULL, 10));
  assert(capability_cred_fields(btf, cap_type, &cred_type));
  const char *names[] = {"hook_capset", "security_capset"};
  bool found = false;
  for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
    if (!has_function(btf, names[i])) continue;
    assert(capability_hook_signature(btf, names[i], cred_type, cap_type));
    found = true;
  }
  assert(found);
  btf__free(btf);
}

static int results[8];
static size_t count, cursor;
static uint64_t clock_values[32];
static size_t clock_count, clock_index;
static bool fake_clock_enabled;
static int destroyed_links;
static int detach_trace[8], detach_trace_count;
static bool trace_detach;
static struct bpf_link *expected_exit_link;
static struct bpf_link *failure_link;
static struct bpf_link *released_links[8];
static size_t released_count;
static int test_link_destroy(struct bpf_link *link) {
  if (released_count < sizeof(released_links) / sizeof(released_links[0])) released_links[released_count++] = link;
  if (link) destroyed_links++;
  if (trace_detach) detach_trace[detach_trace_count++] = link == expected_exit_link ? 2 : 4;
  return (link == expected_exit_link && trace_detach) || link == failure_link ? -EIO : 0;
}
static uint64_t fake_clock(void) {
  assert(clock_index < clock_count);
  return clock_values[clock_index++];
}
static int test_clock_gettime(clockid_t clock, struct timespec *value) {
  if (!fake_clock_enabled) return clock_gettime(clock, value);
  if (trace_detach) detach_trace[detach_trace_count++] = clock_index ? 3 : 1;
  uint64_t stamp = fake_clock();
  if (!stamp) { errno = EIO; return -1; }
  value->tv_sec = (time_t)(stamp / 1000000000ULL);
  value->tv_nsec = (long)(stamp % 1000000000ULL);
  return 0;
}
static bool stop_after_polls;
static int fake_map, fake_admitted, fake_detail, fake_inflight, fake_depth;
static bool fake_separate_maps, fake_inflight_error;
static unsigned fake_inflight_count;
static uint64_t fake_unmatched;
static bool fake_detail_missing, fake_detail_bad_layout, fake_detail_failure;
static uint64_t fake_detail_counts[UNMATCHED_CAUSES * DIAGNOSTIC_HOOKS];
static int fake_detail_mutation_key = -1;
static bool fake_residual;
static uint32_t fake_tid;
static unsigned fake_residual_count;
static bool fake_lookup_error;
static bool fake_integrity_clean;
static uint32_t ring_sizes[8], ring_accepted;
static size_t ring_attempts;
static int ring_error, ring_reuse_error;
static struct task_lifetime fake_identity;
static struct bpf_map *test_find_map(const struct bpf_object *obj, const char *name) {
  (void)obj;
  if (!strcmp(name, "unmatched_detail")) return fake_detail_missing ? NULL : (struct bpf_map *)&fake_detail;
  if (fake_separate_maps && !strcmp(name, "inflight")) return (struct bpf_map *)&fake_inflight;
  if (fake_separate_maps && !strcmp(name, "depths")) return (struct bpf_map *)&fake_depth;
  return (struct bpf_map *)(!strcmp(name, "admitted_tasks") ? &fake_admitted : &fake_map);
}
static int test_map_fd(const struct bpf_map *map) {
  if (map == (struct bpf_map *)&fake_detail) return 2;
  if (map == (struct bpf_map *)&fake_inflight) return 3;
  if (map == (struct bpf_map *)&fake_depth) return 4;
  if (fake_separate_maps && map == (struct bpf_map *)&fake_admitted) return 5;
  return 1;
}
static enum bpf_map_type test_map_type(const struct bpf_map *map) { (void)map; return BPF_MAP_TYPE_RINGBUF; }
static long test_syscall(long number, ...) {
  va_list args;
  va_start(args, number);
  int command = va_arg(args, int);
  union bpf_attr *attr = va_arg(args, union bpf_attr *);
  size_t size = va_arg(args, size_t);
  va_end(args);
  assert(number == __NR_bpf && command == BPF_MAP_CREATE && size == sizeof(*attr));
  assert(attr->map_type == BPF_MAP_TYPE_RINGBUF && !strcmp((char *)attr->map_name, "events") &&
    !attr->key_size && !attr->value_size);
  uint32_t bytes = attr->max_entries;
  assert(ring_attempts < sizeof(ring_sizes) / sizeof(ring_sizes[0]));
  ring_sizes[ring_attempts++] = bytes;
  if (bytes > ring_accepted || ring_error) { errno = ring_error ? ring_error : ENOMEM; return -1; }
  return open("/dev/null", O_RDONLY);
}
static int test_map_reuse(struct bpf_map *map, int fd) {
  assert(map == (struct bpf_map *)&fake_map && fcntl(fd, F_GETFD) >= 0);
  return ring_reuse_error;
}
static void check_ring_capacity_fallback(void) {
  struct bpf_object *object = (struct bpf_object *)&fake_map;
  ring_attempts = 0; ring_accepted = RING_PREFERRED_BYTES; ring_error = 0; ring_reuse_error = 0;
  assert(prepare_event_ring(object, RING_PREFERRED_BYTES) == 0 && ring_attempts == 1 && ring_sizes[0] == RING_PREFERRED_BYTES);
  ring_attempts = 0; ring_accepted = RING_MIN_BYTES;
  assert(prepare_event_ring(object, RING_PREFERRED_BYTES) == -ENOMEM && ring_attempts == 1);
  assert(prepare_event_ring(object, RING_MIN_BYTES) == 0 && ring_attempts == 2 && ring_sizes[1] == RING_MIN_BYTES);
  ring_attempts = 0; ring_error = EINVAL;
  assert(prepare_event_ring(object, RING_PREFERRED_BYTES) == -EINVAL && ring_attempts == 1);
  ring_attempts = 0; ring_error = 0; ring_accepted = RING_PREFERRED_BYTES; ring_reuse_error = -EINVAL;
  assert(prepare_event_ring(object, RING_PREFERRED_BYTES) == -EINVAL && ring_attempts == 1);
  assert(ring_resource_error(-ENOMEM, false) && ring_resource_error(-EPERM, true) &&
    ring_resource_error(-E2BIG, true) && ring_resource_error(-ENOSPC, false) &&
    !ring_resource_error(-EINVAL, true) && !ring_resource_error(-EPERM, false) &&
    !ring_resource_error(-E2BIG, false));
  unsigned mask = 1, size = 1;
  uint32_t capacity = RING_PREFERRED_BYTES;
  assert(advance_load_retry(1, &mask, &size, &capacity, -ENOMEM, false));
  assert(mask == 1 && capacity == RING_PREFERRED_BYTES / 2);
  for (unsigned i = 0; i < 4; i++) assert(advance_load_retry(1, &mask, &size, &capacity, -ENOMEM, false));
  assert(mask == 1 && capacity == RING_MIN_BYTES);
  assert(advance_load_retry(1, &mask, &size, &capacity, -E2BIG, false));
  assert(mask == 0 && capacity == RING_PREFERRED_BYTES);
  assert(!advance_load_retry(1, &mask, &size, &capacity, -EINVAL, false));
  unsigned allocation_waits = 0, load_waits = 0;
  for (unsigned i = 0; i < 3; i++)
    assert(consume_reclamation_wait(&allocation_waits, &load_waits, -ENOMEM, true));
  assert(!consume_reclamation_wait(&allocation_waits, &load_waits, -ENOMEM, true));
  for (unsigned i = 0; i < 3; i++)
    assert(consume_reclamation_wait(&allocation_waits, &load_waits, -ENOMEM, false));
  assert(!consume_reclamation_wait(&allocation_waits, &load_waits, -ENOMEM, false));
  assert(allocation_waits == 3 && load_waits == 3);
  ring_reuse_error = 0;
}
static __u32 test_key_size(const struct bpf_map *map) { (void)map; return sizeof(uint32_t); }
static __u32 test_value_size(const struct bpf_map *map) {
  if (map == (struct bpf_map *)&fake_detail) return fake_detail_bad_layout ? 4 : sizeof(uint64_t);
  return map == (struct bpf_map *)&fake_admitted ? sizeof(struct task_lifetime) : sizeof(struct bpf_integrity);
}
static __u32 test_max_entries(const struct bpf_map *map) {
  assert(map == (struct bpf_map *)&fake_detail);
  return UNMATCHED_CAUSES * DIAGNOSTIC_HOOKS;
}
static int test_lookup(int fd, const void *key, void *value) {
  if (fd == 2) {
    uint32_t index = *(const uint32_t *)key;
    assert(index < UNMATCHED_CAUSES * DIAGNOSTIC_HOOKS);
    if (fake_detail_failure) { errno = EIO; return -1; }
    if ((int)index == fake_detail_mutation_key) fake_detail_counts[2 * DIAGNOSTIC_HOOKS + 38]++;
    *(uint64_t *)value = fake_detail_counts[index];
    return 0;
  }
  if (fake_residual && (!fake_separate_maps || fd == 5)) {
    if (fake_lookup_error) { errno = EIO; return -1; }
    *(struct task_lifetime *)value = fake_identity; return 0;
  }
  *(struct bpf_integrity *)value = (struct bpf_integrity){.ring_drops = fake_integrity_clean ? 0 : 7,
    .unmatched_entries = fake_unmatched};
  return 0;
}
static int test_next_key(int fd, const void *key, void *next) {
  if (fd == 3) {
    if (fake_inflight_error) { errno = EIO; return -1; }
    uint32_t current = key ? *(const uint32_t *)key + 1 : 0;
    if (current < fake_inflight_count) { *(uint32_t *)next = current; return 0; }
    return -ENOENT;
  }
  if (fd == 4) return -ENOENT;
  if (fake_residual && (!fake_separate_maps || fd == 5)) {
    uint32_t current = key ? *(const uint32_t *)key - fake_tid + 1 : 0;
    if (current < fake_residual_count) { *(uint32_t *)next = fake_tid + current; return 0; }
  }
  return -ENOENT;
}
static void check_unmatched_diagnostics(void) {
  FILE *capture = tmpfile();
  assert(capture);
  int saved = dup(STDERR_FILENO);
  assert(saved >= 0 && fflush(stderr) == 0 && dup2(fileno(capture), STDERR_FILENO) >= 0);
  struct bpf_object *object = (struct bpf_object *)&fake_map;
  fake_detail_counts[1] = 2;
  fake_detail_counts[DIAGNOSTIC_HOOKS + 22] = 3;
  fake_detail_counts[2 * DIAGNOSTIC_HOOKS + 38] = 4;
  unmatched_diagnostics(object, 9, 2);
  fake_detail_mutation_key = 1;
  unmatched_diagnostics(object, 9, UINT64_MAX);
  fake_detail_mutation_key = -1;
  memset(fake_detail_counts, 0, sizeof(fake_detail_counts));
  /* The aggregate can be sampled before a matching detail update. */
  fake_detail_counts[2 * DIAGNOSTIC_HOOKS + 38] = 9;
  unmatched_diagnostics(object, 9, 0);
  memset(fake_detail_counts, 0, sizeof(fake_detail_counts));
  unmatched_diagnostics(object, 0, 3);
  fake_detail_counts[0] = UINT64_MAX; fake_detail_counts[1] = 1;
  unmatched_diagnostics(object, 1, 0);
  fake_detail_bad_layout = true; unmatched_diagnostics(object, 1, 0); fake_detail_bad_layout = false;
  fake_detail_missing = true; unmatched_diagnostics(object, 1, 0); fake_detail_missing = false;
  fake_detail_failure = true; unmatched_diagnostics(object, 1, 0); fake_detail_failure = false;
  memset(fake_detail_counts, 0, sizeof(fake_detail_counts));
  assert(fflush(stderr) == 0 && dup2(saved, STDERR_FILENO) >= 0 && close(saved) == 0);
  assert(fseek(capture, 0, SEEK_SET) == 0);
  char output[4096] = {};
  assert(fread(output, 1, sizeof(output) - 1, capture) > 0);
  assert(strstr(output, "snapshot consistency=unconfirmed aggregate=9 detailed=9 residual_inflight=2"));
  assert(strstr(output, "cause=no_depth hook=1 count=2"));
  assert(strstr(output, "cause=no_pending hook=22 count=3"));
  assert(strstr(output, "cause=exit_cleanup hook=38 count=4"));
  assert(strstr(output, "aggregate=9 detailed=10 residual_inflight=unavailable detail_mismatch"));
  assert(strstr(output, "snapshot consistency=unconfirmed aggregate=9 detailed=9 residual_inflight=0"));
  assert(strstr(output, "aggregate=0 detailed=0 residual_inflight=3"));
  assert(strstr(output, "snapshot unavailable; aggregate remains authoritative"));
  assert(fclose(capture) == 0);
}
static void check_unmatched_receipt(void) {
  FILE *capture = tmpfile();
  assert(capture);
  int saved = dup(STDERR_FILENO);
  assert(saved >= 0 && fflush(stderr) == 0 && dup2(fileno(capture), STDERR_FILENO) >= 0);
  fake_separate_maps = true; fake_integrity_clean = true;
  struct instance instance = {.object = (struct bpf_object *)&fake_map, .ring = (struct ring_buffer *)&fake_map};
  struct final receipt = {};
  struct reader reader = {};
  fake_inflight_count = 1;
  results[0] = 0; count = 1; cursor = 0;
  drain_and_receipt(&instance, &receipt, &reader);
  assert(receipt.unmatched_entries == 1 && reader.truncations == 0);
  fake_inflight_count = 0; fake_unmatched = 2;
  fake_detail_counts[2 * DIAGNOSTIC_HOOKS + 38] = 2;
  receipt = (struct final){}; reader = (struct reader){};
  results[0] = 0; count = 1; cursor = 0;
  drain_and_receipt(&instance, &receipt, &reader);
  assert(receipt.unmatched_entries == 2 && reader.truncations == 0);
  fake_inflight_count = 1;
  receipt = (struct final){}; reader = (struct reader){};
  results[0] = 0; count = 1; cursor = 0;
  drain_and_receipt(&instance, &receipt, &reader);
  assert(receipt.unmatched_entries == 3 && reader.truncations == 0);
  FILE *stream = tmpfile();
  assert(stream);
  int saved_stdout = dup(STDOUT_FILENO);
  assert(saved_stdout >= 0 && fflush(stdout) == 0 && dup2(fileno(stream), STDOUT_FILENO) >= 0);
  assert(emit(3, &receipt, sizeof(receipt)) == 0 && fflush(stdout) == 0);
  assert(dup2(saved_stdout, STDOUT_FILENO) >= 0 && close(saved_stdout) == 0);
  assert(fseek(stream, sizeof(struct header), SEEK_SET) == 0);
  struct final emitted;
  assert(fread(&emitted, sizeof(emitted), 1, stream) == 1 && emitted.unmatched_entries == 3);
  assert(fclose(stream) == 0);
  fake_unmatched = 0; fake_inflight_count = 0; fake_inflight_error = true;
  memset(fake_detail_counts, 0, sizeof(fake_detail_counts));
  receipt = (struct final){}; reader = (struct reader){};
  results[0] = 0; count = 1; cursor = 0;
  drain_and_receipt(&instance, &receipt, &reader);
  assert(reader.truncations > 0);
  fake_inflight_error = false; fake_separate_maps = false; fake_integrity_clean = false;
  assert(fflush(stderr) == 0 && dup2(saved, STDERR_FILENO) >= 0 && close(saved) == 0);
  assert(fseek(capture, 0, SEEK_SET) == 0);
  char output[2048] = {};
  assert(fread(output, 1, sizeof(output) - 1, capture) > 0);
  assert(strstr(output, "aggregate=0 detailed=0 residual_inflight=1"));
  assert(strstr(output, "aggregate=2 detailed=2 residual_inflight=0"));
  assert(strstr(output, "aggregate=2 detailed=2 residual_inflight=1"));
  assert(strstr(output, "aggregate=0 detailed=0 residual_inflight=unavailable"));
  assert(fclose(capture) == 0);
}
static int fake_poll(struct ring_buffer *ring, int timeout) {
  (void)ring;
  assert(timeout == 0 && cursor < count);
  return results[cursor++];
}
static int test_ring_buffer__poll(struct ring_buffer *ring, int timeout) {
  if (timeout == 100) {
    (void)ring;
    assert(cursor < count);
    int result = results[cursor++];
    if (stop_after_polls && cursor == count) stop = 1;
    return result;
  }
  return fake_poll(ring, timeout);
}
static void check_boundary_flush(void) {
  int sockets[2];
  assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sockets) == 0);
  struct instance instance = {.object = (struct bpf_object *)&fake_map};
  struct reader reader = {.expected_marker = 1, .marker_seen = true};
  struct boundary_channel channel = {.fd = sockets[0], .next = 1, .turn = 1, .pending = true};
  channel.frame[6] = 1;
  FILE *capture = tmpfile();
  assert(capture);
  int saved = dup(STDOUT_FILENO);
  assert(saved >= 0 && dup2(fileno(capture), STDOUT_FILENO) >= 0);
  fake_integrity_clean = true;
  assert(emit(2, NULL, 0) == 0);
  struct stat visible;
  assert(fstat(fileno(capture), &visible) == 0 && visible.st_size == 0);
  assert(boundary_ack(&channel, &instance, &reader) == 0);
  assert(fstat(fileno(capture), &visible) == 0 && visible.st_size == sizeof(struct header));
  unsigned char reply[40];
  assert(recv(sockets[1], reply, sizeof(reply), 0) == sizeof(reply) && reply[5] == 2);
  assert(dup2(saved, STDOUT_FILENO) >= 0 && close(saved) == 0 && fclose(capture) == 0);
  close(sockets[0]); close(sockets[1]);

  fake_program_misses = 1;
  assert(!boundary_integrity_ok(&instance, &reader));
  fake_program_misses = 0;
  fake_program_info_failure = true;
  assert(!boundary_integrity_ok(&instance, &reader));
  fake_program_info_failure = false;

  assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sockets) == 0);
  channel = (struct boundary_channel){.fd = sockets[0], .next = 1, .turn = 1, .pending = true};
  reader = (struct reader){.expected_marker = 1, .marker_seen = true};
  instance.detach_errors = 1;
  assert(boundary_ack(&channel, &instance, &reader) != 0 && channel.pending);
  assert(recv(sockets[1], reply, sizeof(reply), 0) < 0 && errno == EAGAIN);
  instance.detach_errors = 0;
  close(sockets[0]); close(sockets[1]);

  assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sockets) == 0);
  channel = (struct boundary_channel){.fd = sockets[0], .next = 1, .turn = 1, .pending = true};
  reader = (struct reader){.expected_marker = 1, .marker_seen = true};
  FILE *full = fopen("/dev/full", "w");
  assert(full);
  saved = dup(STDOUT_FILENO);
  assert(saved >= 0 && dup2(fileno(full), STDOUT_FILENO) >= 0);
  clearerr(stdout);
  assert(emit(2, NULL, 0) == 0);
  assert(boundary_ack(&channel, &instance, &reader) != 0 && channel.pending);
  assert(recv(sockets[1], reply, sizeof(reply), 0) < 0 && errno == EAGAIN);
  clearerr(stdout);
  assert(dup2(saved, STDOUT_FILENO) >= 0 && close(saved) == 0 && fclose(full) == 0);
  close(sockets[0]); close(sockets[1]);
  fake_integrity_clean = false;
}
static void check_poll_flush_failure(void) {
  FILE *full = fopen("/dev/full", "w");
  assert(full);
  int saved = dup(STDOUT_FILENO);
  assert(saved >= 0 && dup2(fileno(full), STDOUT_FILENO) >= 0);
  clearerr(stdout);
  assert(emit(2, NULL, 0) == 0);
  struct instance instance = {.ring = (struct ring_buffer *)&fake_map};
  struct reader reader = {};
  struct boundary_channel channel = {.fd = -1};
  results[0] = 0; count = 1; cursor = 0; stop = 0; stop_after_polls = false;
  collect_events(&instance, &reader, &channel);
  assert(cursor == 1 && reader.truncations == 1);
  clearerr(stdout);
  assert(dup2(saved, STDOUT_FILENO) >= 0 && close(saved) == 0 && fclose(full) == 0);
}
static void check_drain(const int *values, size_t length, int expected) {
  assert(length <= sizeof(results) / sizeof(results[0]));
  memcpy(results, values, length * sizeof(*values));
  count = length;
  cursor = 0;
  assert(drain_ring(NULL, fake_poll, monotonic_ns) == expected && cursor == length);
}
static void check_exit_detach_timing(void) {
  struct bpf_link *first = (struct bpf_link *)&fake_map;
  struct bpf_link *exit = (struct bpf_link *)&fake_admitted;
  struct instance instance = { .links = { first, exit }, .links_count = 2, .exit_link = exit };
  const uint64_t times[] = {100, 120};
  memcpy(clock_values, times, sizeof(times));
  clock_count = 2; clock_index = 0; destroyed_links = 0; fake_clock_enabled = true;
  trace_detach = true; detach_trace_count = 0; expected_exit_link = exit;
  release_links(&instance);
  fake_clock_enabled = false; trace_detach = false;
  assert(destroyed_links == 2 && !instance.links_count && !instance.exit_link && clock_index == 2);
  assert(instance.exit_detach_begin_ns == 100 && instance.exit_detach_end_ns == 120);
  assert(instance.exit_destroy_attempted && instance.exit_destroy_result == -EIO && detach_trace_count == 4);
  assert(detach_trace[0] == 4 && detach_trace[1] == 1 && detach_trace[2] == 2 && detach_trace[3] == 3);
  assert(instance.detach_errors == 1);
  release_links(&instance);
  assert(instance.detach_errors == 1 && destroyed_links == 2);
  instance = (struct instance){ .links = { first, exit }, .links_count = 2 };
  destroyed_links = 0; trace_detach = true; detach_trace_count = 0;
  rollback_links(&instance, 1);
  trace_detach = false;
  assert(instance.detach_errors == 1 && instance.links_count == 1 && destroyed_links == 1);
  release_links(&instance);
  assert(instance.detach_errors == 1 && !instance.links_count && destroyed_links == 2);
}
static void check_detach_failure_receipt(void) {
  struct bpf_link *fork = (struct bpf_link *)(uintptr_t)1;
  struct bpf_link *exit = (struct bpf_link *)(uintptr_t)2;
  struct bpf_link *hook = (struct bpf_link *)(uintptr_t)3;
  struct bpf_link *links[] = {fork, exit, hook};
  for (size_t index = 0; index < 3; index++) {
    struct instance instance = { .links = {fork, exit, hook}, .links_count = 3, .exit_link = exit };
    struct final total = {};
    struct reader reader = {};
    destroyed_links = 0; failure_link = links[index];
    drain_and_receipt(&instance, &total, &reader);
    assert(reader.truncations == 2 && destroyed_links == 3 && instance.detach_errors == 1);
    release_links(&instance);
    assert(destroyed_links == 3 && instance.detach_errors == 1);
  }
  struct instance instance = { .object = (struct bpf_object *)&fake_map,
    .ring = (struct ring_buffer *)&fake_map, .links = {fork, hook}, .links_count = 2 };
  struct final total = {};
  struct reader reader = {};
  destroyed_links = 0; failure_link = hook;
  results[0] = 0; count = 1; cursor = 0;
  rollback_links(&instance, 1);
  drain_and_receipt(&instance, &total, &reader);
  assert(reader.truncations == 1 && destroyed_links == 2 && instance.detach_errors == 1 && cursor == 1);
  total.reader_truncations += reader.truncations;
  FILE *stream = tmpfile();
  assert(stream);
  int saved = dup(STDOUT_FILENO);
  assert(saved >= 0 && fflush(stdout) == 0 && dup2(fileno(stream), STDOUT_FILENO) >= 0);
  assert(emit(3, &total, sizeof(total)) == 0 && fflush(stdout) == 0);
  assert(dup2(saved, STDOUT_FILENO) >= 0 && close(saved) == 0);
  assert(fseek(stream, sizeof(struct header), SEEK_SET) == 0);
  struct final emitted;
  assert(fread(&emitted, sizeof(emitted), 1, stream) == 1 && emitted.reader_truncations == 1);
  assert(fclose(stream) == 0);
  failure_link = NULL;
}
static void check_full_detach_order(void) {
  struct bpf_link *fork = (struct bpf_link *)(uintptr_t)1;
  struct bpf_link *exec = (struct bpf_link *)(uintptr_t)2;
  struct bpf_link *exit = (struct bpf_link *)(uintptr_t)3;
  struct bpf_link *ret = (struct bpf_link *)(uintptr_t)4;
  struct bpf_link *entry = (struct bpf_link *)(uintptr_t)5;
  struct instance instance = { .links = {fork, exec, exit, ret, entry}, .links_count = 5, .exit_link = exit };
  released_count = 0; failure_link = NULL;
  release_links(&instance);
  assert(released_count == 5 && released_links[0] == entry && released_links[1] == ret &&
    released_links[2] == exec && released_links[3] == fork && released_links[4] == exit);
  assert(!instance.detach_errors && !instance.links_count && !instance.exit_link);
  instance = (struct instance){ .links = {fork, exec}, .links_count = 2 };
  released_count = 0;
  release_links(&instance);
  assert(released_count == 2 && released_links[0] == exec && released_links[1] == fork);
}
static void check_lifecycle_attach_order(void) {
  const char *expected[] = { "landlock_release_exit", "landlock_admit_exec", "landlock_admit_fork" };
  trace_attach = true;
  for (int failure_at = 0; failure_at <= 3; failure_at++) {
    struct instance instance = {};
    attach_attempts = 0; attach_failure = failure_at; released_count = 0;
    failure_link = NULL; trace_detach = false; fake_clock_enabled = false;
    assert((attach_lifecycle(&instance) == 0) == (failure_at == 0));
    int attempts = failure_at ? failure_at : 3;
    assert(attach_attempts == attempts && instance.links_count == (size_t)(failure_at ? failure_at - 1 : 3));
    for (int i = 0; i < attempts; i++) assert(!strcmp(attach_names[i], expected[i]));
    assert(instance.exit_link == (instance.links_count ? (struct bpf_link *)(uintptr_t)1 : NULL));
    release_links(&instance);
    assert(released_count == (size_t)(failure_at ? failure_at - 1 : 3));
    if (released_count) assert(released_links[released_count - 1] == (struct bpf_link *)(uintptr_t)1);
    assert(!instance.links_count && !instance.exit_link && !instance.detach_errors);
  }
  trace_attach = false;
}
static void check_lifecycle_miss_receipt(void) {
  struct instance instance = { .object = (struct bpf_object *)&fake_map,
    .ring = (struct ring_buffer *)&fake_map };
  struct final total = {};
  struct reader reader = {};
  results[0] = 0; count = 1; cursor = 0; fake_integrity_clean = true;
  fake_program_misses = 1;
  drain_and_receipt(&instance, &total, &reader);
  assert(total.lifecycle_gaps == 1 && !reader.truncations);
  total = (struct final){}; reader = (struct reader){};
  results[0] = 0; count = 1; cursor = 0;
  fake_program_misses = 0; fake_program_info_failure = true;
  drain_and_receipt(&instance, &total, &reader);
  assert(reader.truncations == 1);
  fake_program_info_failure = false; fake_integrity_clean = false;
}
static void check_deadline(const int *values, size_t length, const uint64_t *times,
                           size_t time_count, int expected, size_t polls) {
  assert(length <= sizeof(results) / sizeof(results[0]));
  assert(time_count <= sizeof(clock_values) / sizeof(clock_values[0]));
  memcpy(results, values, length * sizeof(*values));
  memcpy(clock_values, times, time_count * sizeof(*times));
  count = length; cursor = 0;
  clock_count = time_count; clock_index = 0;
  assert(drain_ring(NULL, fake_poll, fake_clock) == expected);
  assert(cursor == polls && clock_index == time_count);
}
static void check_settlement_timeout(void) {
  struct instance instance = {
    .object = (struct bpf_object *)&fake_map,
    .ring = (struct ring_buffer *)&fake_map,
  };
  const uint64_t times[] = {1, 2, DRAIN_BUDGET_NS + 1};
  memcpy(clock_values, times, sizeof(times));
  clock_count = 3; clock_index = 0;
  results[0] = 4; count = 1; cursor = 0;
  struct final receipt = {};
  struct reader reader = {};
  fake_clock_enabled = true;
  drain_and_receipt(&instance, &receipt, &reader);
  fake_clock_enabled = false;
  receipt.reader_truncations += reader.truncations;
  assert(clock_index == 3 && cursor == 1);
  assert(receipt.drain_outcome == 2 && receipt.ring_drops == 7 && receipt.reader_truncations >= 1);
  FILE *stream = tmpfile();
  assert(stream);
  int saved = dup(STDOUT_FILENO);
  assert(saved >= 0 && fflush(stdout) == 0 && dup2(fileno(stream), STDOUT_FILENO) >= 0);
  assert(emit(3, &receipt, sizeof(receipt)) == 0 && fflush(stdout) == 0);
  assert(dup2(saved, STDOUT_FILENO) >= 0 && close(saved) == 0);
  assert(fseek(stream, sizeof(struct header), SEEK_SET) == 0);
  struct final emitted;
  assert(fread(&emitted, sizeof(emitted), 1, stream) == 1);
  assert(emitted.drain_outcome == 2 && emitted.ring_drops == 7 && emitted.reader_truncations >= 1);
  assert(fclose(stream) == 0);
}
static void check_terminal_receipt(int result, bool has_ring, uint64_t expected) {
  struct instance instance = {
    .object = (struct bpf_object *)&fake_map,
    .ring = has_ring ? (struct ring_buffer *)&fake_map : NULL,
  };
  struct final receipt = {};
  struct reader reader = {};
  results[0] = result;
  count = has_ring ? 1 : 0;
  cursor = 0;
  drain_and_receipt(&instance, &receipt, &reader);
  assert(cursor == count && receipt.drain_outcome == expected);
  assert(reader.truncations == (!has_ring || result < 0 ? 1U : 0U));
  if (has_ring) assert(receipt.ring_drops == 7);
  receipt.reader_truncations += reader.truncations;
  FILE *stream = tmpfile();
  assert(stream);
  int saved = dup(STDOUT_FILENO);
  assert(saved >= 0 && fflush(stdout) == 0 && dup2(fileno(stream), STDOUT_FILENO) >= 0);
  assert(emit(3, &receipt, sizeof(receipt)) == 0 && fflush(stdout) == 0);
  assert(dup2(saved, STDOUT_FILENO) >= 0 && close(saved) == 0);
  assert(fseek(stream, sizeof(struct header), SEEK_SET) == 0);
  struct final emitted;
  assert(fread(&emitted, sizeof(emitted), 1, stream) == 1);
  assert(emitted.drain_outcome == expected && emitted.reader_truncations == receipt.reader_truncations);
  assert(fclose(stream) == 0);
}
static void check_collection(const int *values, size_t length, bool stop_at_end, bool with_boundary, int final_poll, uint64_t truncations) {
  assert(length <= sizeof(results) / sizeof(results[0]));
  memcpy(results, values, length * sizeof(*values));
  count = length;
  cursor = 0;
  stop = 0;
  stop_after_polls = stop_at_end;
  struct instance instance = {
    .object = (struct bpf_object *)&fake_map,
    .ring = (struct ring_buffer *)&fake_map,
  };
  struct reader reader = {};
  struct boundary_channel boundary = {.fd = -1};
  int sockets[2] = {-1, -1};
  if (with_boundary) {
    assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sockets) == 0);
    boundary.fd = sockets[0];
  }
  collect_events(&instance, &reader, &boundary);
  assert(cursor == length && reader.truncations == truncations);
  if (with_boundary) {
    if (truncations) assert(boundary_incomplete(&boundary, stop));
    assert(close(sockets[0]) == 0 && close(sockets[1]) == 0);
  }

  /* The normal final drain still preserves its receipt and the earlier error. */
  results[0] = final_poll;
  count = 1;
  cursor = 0;
  struct final receipt = {};
  drain_and_receipt(&instance, &receipt, &reader);
  receipt.reader_truncations += reader.truncations;
  uint64_t expected_truncations = truncations + (final_poll < 0 ? 1U : 0U);
  assert(cursor == 1 && receipt.drain_outcome == (final_poll < 0 ? 2U : 1U) && receipt.ring_drops == 7);
  assert(receipt.reader_truncations == expected_truncations);
  FILE *stream = tmpfile();
  assert(stream);
  int saved = dup(STDOUT_FILENO);
  assert(saved >= 0 && fflush(stdout) == 0 && dup2(fileno(stream), STDOUT_FILENO) >= 0);
  assert(emit(3, &receipt, sizeof(receipt)) == 0 && fflush(stdout) == 0);
  assert(dup2(saved, STDOUT_FILENO) >= 0 && close(saved) == 0);
  assert(fseek(stream, sizeof(struct header), SEEK_SET) == 0);
  struct final emitted;
  assert(fread(&emitted, sizeof(emitted), 1, stream) == 1);
  assert(emitted.reader_truncations == expected_truncations && emitted.ring_drops == 7);
  assert(fclose(stream) == 0);
  stop = 0;
  stop_after_polls = false;
}
int main(void) {
  check_unmatched_diagnostics();
  check_unmatched_receipt();
  check_lifecycle_attach_order();
  struct bpf_integrity cause_receipt = {};
  assert(lifecycle_cause_bits(&cause_receipt) == 0);
  for (unsigned i = 0; i < 9; i++) {
    cause_receipt.lifecycle_causes[i] = i + 1;
    assert(lifecycle_cause_bits(&cause_receipt) == ((1ULL << (i + 1)) - 1));
  }
  check_buffered_transport();
  check_ring_capacity_fallback();
  check_boundary_flush();
  check_poll_flush_failure();
  check_start_ticks_parser();
  check_kernel_field_capabilities(false);
  check_kernel_field_capabilities(true);
  check_capability_layout();
  check_capability_type_contract();
  check_capability_hook_selection();
  check_running_capability_btf();
  check_exit_detach_timing();
  check_detach_failure_receipt();
  check_full_detach_order();
  check_lifecycle_miss_receipt();
  char stat_ok[] = "123 (task\nname) S 42 1 1 1 1 8 0 0 0 0 0 0 0 0 0 0 0 0 12345";
  char stat_exiting[] = "123 (task) S 42 1 1 1 1 12 0 0 0 0 0 0 0 0 0 0 0 0 12345";
  char stat_bad[] = "123 (task) S 42 1 1 1 1 invalid";
  uint32_t parent = 0;
  uint64_t ticks = 0;
  assert(live_parse_stat(stat_ok, &parent, &ticks) == 0 && parent == 42 && ticks == 12345);
  assert(live_parse_stat(stat_exiting, &parent, &ticks) < 0);
  assert(live_parse_stat(stat_bad, &parent, &ticks) < 0);
  struct hook_state states[HOOK_COUNT] = {};
  states[27].fallback = FALLBACK_ATTACHED;
  states[28].fallback = FALLBACK_LOAD_FAILED;
  mark_unattached_fallbacks(states);
  assert(states[27].fallback == FALLBACK_ATTACH_FAILED && states[28].fallback == FALLBACK_LOAD_FAILED);
  const int success[] = {4, -EINTR, 2, 0};
  const int interrupted[] = {-EINTR, -EINTR, -EINTR, -EINTR};
  const int failed[] = {1, -EIO};
  check_drain(success, 4, 0);
  check_drain(interrupted, 4, -EINTR);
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
  check_terminal_receipt(0, true, 1);
  check_terminal_receipt(-EIO, true, 2);
  check_terminal_receipt(0, false, 2);
  const int fatal_poll[] = {-EIO};
  const int interrupted_poll[] = {-EINTR, 2, 0};
  check_collection(fatal_poll, 1, false, false, 0, 1);
  check_collection(fatal_poll, 1, false, true, 0, 1);
  check_collection(fatal_poll, 1, false, false, -EIO, 1);
  check_collection(interrupted_poll, 3, true, false, 0, 0);
  check_collection(interrupted_poll, 3, true, true, 0, 0);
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
  struct task_observation_detail detail;
  assert(read_start_ticks(pid, &identity.start_ticks) == 0);
  char old_name[16];
  assert(prctl(PR_GET_NAME, old_name) == 0 && prctl(PR_SET_NAME, "asb\nfixture") == 0);
  char self_pid[16]; uint64_t self_ticks = 0;
  snprintf(self_pid, sizeof(self_pid), "%u", (unsigned)getpid());
  assert(read_start_ticks(self_pid, &self_ticks) == 0 && self_ticks);
  assert(prctl(PR_SET_NAME, old_name) == 0);
  assert(observe_admitted_task((uint32_t)child, &identity, &detail) == TASK_OBSERVATION_MATCH);
  assert(detail.observed_tid == (uint32_t)child && detail.observed_tgid == (uint32_t)child &&
         detail.before_ticks == identity.start_ticks && detail.after_ticks == identity.start_ticks);
  identity.start_ticks++;
  assert(observe_admitted_task((uint32_t)child, &identity, &detail) == TASK_OBSERVATION_IDENTITY_MISMATCH && !strcmp(detail.stage, "stat-before"));
  assert(detail.before_ticks + 1 == identity.start_ticks && detail.after_ticks == 0);
  identity.start_ticks--;
  identity.tgid++;
  assert(observe_admitted_task((uint32_t)child, &identity, &detail) == TASK_OBSERVATION_IDENTITY_MISMATCH && !strcmp(detail.stage, "identity"));
  assert(detail.observed_tgid == (uint32_t)child && detail.observed_tgid != identity.tgid);
  identity.tgid--;
  assert(write(channel[1], "x", 1) == 1 && close(channel[1]) == 0);
  siginfo_t info = {};
  assert(waitid(P_PID, (id_t)child, &info, WEXITED | WNOWAIT) == 0);
  assert(info.si_pid == child && info.si_code == CLD_EXITED);
  assert(observe_admitted_task((uint32_t)child, &identity, &detail) == TASK_OBSERVATION_EXITED);
  int status;
  assert(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
  assert(observe_admitted_task((uint32_t)child, &identity, &detail) == TASK_OBSERVATION_UNAVAILABLE && !strcmp(detail.stage, "stat-before") && detail.error == ENOENT);
  fake_residual = true; fake_tid = (uint32_t)child; fake_identity = identity; fake_residual_count = 1;
  FILE *diagnostic = tmpfile();
  assert(diagnostic);
  int saved_stderr = dup(STDERR_FILENO);
  assert(saved_stderr >= 0 && fflush(stderr) == 0 && dup2(fileno(diagnostic), STDERR_FILENO) >= 0);
  uint64_t live = 99;
  assert(admitted_remainder((struct bpf_map *)&fake_admitted, &live) == 1 && live == 0);
  assert(fflush(stderr) == 0 && dup2(saved_stderr, STDERR_FILENO) >= 0 && close(saved_stderr) == 0);
  assert(fseek(diagnostic, 0, SEEK_SET) == 0);
  char message[1024] = {};
  assert(fread(message, 1, sizeof(message) - 1, diagnostic) > 0);
  assert(strstr(message, "residual_task tid=") && strstr(message, "stage=stat-before errno=2") &&
         strstr(message, "unavailable=1"));
  assert(fclose(diagnostic) == 0);
  diagnostic = tmpfile();
  assert(diagnostic);
  saved_stderr = dup(STDERR_FILENO);
  assert(saved_stderr >= 0 && fflush(stderr) == 0 && dup2(fileno(diagnostic), STDERR_FILENO) >= 0);
  struct instance receipt_instance = { .object = (struct bpf_object *)&fake_map,
    .ring = (struct ring_buffer *)&fake_map, .exit_destroy_attempted = true,
    .exit_detach_begin_ns = 100, .exit_detach_end_ns = 120, .exit_destroy_result = -EIO };
  struct final diagnostic_receipt = {};
  struct reader diagnostic_reader = {};
  results[0] = 0; count = 1; cursor = 0;
  drain_and_receipt(&receipt_instance, &diagnostic_receipt, &diagnostic_reader);
  assert(diagnostic_receipt.lifecycle_gaps > 0);
  assert(fflush(stderr) == 0 && dup2(saved_stderr, STDERR_FILENO) >= 0 && close(saved_stderr) == 0);
  assert(fseek(diagnostic, 0, SEEK_SET) == 0);
  char receipt_log[4096] = {};
  assert(fread(receipt_log, 1, sizeof(receipt_log) - 1, diagnostic) > 0);
  assert(strstr(receipt_log, "exit_link_destroy_call attempted=1 begin_monotonic_ns=100 end_monotonic_ns=120 result=-5"));
  assert(fclose(diagnostic) == 0);
  /* A successful destroy call does not prove which callbacks it observed. */
  diagnostic = tmpfile();
  assert(diagnostic);
  saved_stderr = dup(STDERR_FILENO);
  assert(saved_stderr >= 0 && fflush(stderr) == 0 && dup2(fileno(diagnostic), STDERR_FILENO) >= 0);
  struct bpf_link *successful_exit = (struct bpf_link *)(uintptr_t)6;
  struct bpf_link *hook = (struct bpf_link *)(uintptr_t)7;
  receipt_instance.links[0] = successful_exit;
  receipt_instance.links[1] = hook;
  receipt_instance.links_count = 2;
  receipt_instance.exit_link = successful_exit;
  receipt_instance.exit_destroy_attempted = false;
  receipt_instance.exit_destroy_result = -EIO;
  destroyed_links = 0; released_count = 0; failure_link = NULL;
  diagnostic_receipt = (struct final){}; diagnostic_reader = (struct reader){};
  fake_integrity_clean = true; fake_separate_maps = true;
  results[0] = 0; count = 1; cursor = 0;
  drain_and_receipt(&receipt_instance, &diagnostic_receipt, &diagnostic_reader);
  assert(destroyed_links == 2 && released_count == 2 && released_links[0] == hook &&
         released_links[1] == successful_exit &&
         receipt_instance.exit_destroy_attempted && !receipt_instance.exit_destroy_result);
  assert(receipt_instance.exit_detach_begin_ns &&
         receipt_instance.exit_detach_end_ns >= receipt_instance.exit_detach_begin_ns);
  assert(diagnostic_receipt.lifecycle_gaps == 1 && !diagnostic_reader.truncations &&
         diagnostic_receipt.drain_outcome == 1 &&
         (diagnostic_receipt.reserved & LIFECYCLE_RESIDUAL_ADMITTED));
  assert(fflush(stderr) == 0 && dup2(saved_stderr, STDERR_FILENO) >= 0 && close(saved_stderr) == 0);
  assert(fseek(diagnostic, 0, SEEK_SET) == 0);
  memset(receipt_log, 0, sizeof(receipt_log));
  assert(fread(receipt_log, 1, sizeof(receipt_log) - 1, diagnostic) > 0);
  assert(strstr(receipt_log, "remaining_admitted=1") &&
         strstr(receipt_log, "exit_link_destroy_call attempted=1 begin_monotonic_ns=") &&
         strstr(receipt_log, " result=0"));
  assert(fclose(diagnostic) == 0);
  fake_integrity_clean = false; fake_separate_maps = false;
  receipt_instance.exit_destroy_result = -EIO;
  receipt_instance.exit_detach_begin_ns = 100; receipt_instance.exit_detach_end_ns = 120;
  diagnostic = tmpfile();
  assert(diagnostic);
  saved_stderr = dup(STDERR_FILENO);
  assert(saved_stderr >= 0 && fflush(stderr) == 0 && dup2(fileno(diagnostic), STDERR_FILENO) >= 0);
  fake_residual = false;
  diagnostic_receipt = (struct final){}; diagnostic_reader = (struct reader){};
  results[0] = 0; count = 1; cursor = 0;
  drain_and_receipt(&receipt_instance, &diagnostic_receipt, &diagnostic_reader);
  assert(diagnostic_receipt.lifecycle_gaps == 0);
  assert(fflush(stderr) == 0 && dup2(saved_stderr, STDERR_FILENO) >= 0 && close(saved_stderr) == 0);
  assert(fseek(diagnostic, 0, SEEK_SET) == 0);
  memset(receipt_log, 0, sizeof(receipt_log));
  assert(fread(receipt_log, 1, sizeof(receipt_log) - 1, diagnostic) > 0);
  assert(strstr(receipt_log, "exit_link_destroy_call attempted=1 begin_monotonic_ns=100 end_monotonic_ns=120 result=-5"));
  assert(fclose(diagnostic) == 0);
  fake_residual = true;
  diagnostic = tmpfile();
  assert(diagnostic);
  saved_stderr = dup(STDERR_FILENO);
  assert(saved_stderr >= 0 && fflush(stderr) == 0 && dup2(fileno(diagnostic), STDERR_FILENO) >= 0);
  fake_residual_count = 33; fake_lookup_error = true;
  assert(admitted_remainder((struct bpf_map *)&fake_admitted, &live) == 33 && live == 0);
  assert(fflush(stderr) == 0 && dup2(saved_stderr, STDERR_FILENO) >= 0 && close(saved_stderr) == 0);
  assert(fseek(diagnostic, 0, SEEK_SET) == 0);
  unsigned records = 0;
  while (fgets(message, sizeof(message), diagnostic)) {
    if (strstr(message, "residual_task tid=")) { records++; assert(strstr(message, "stage=map-lookup errno=5")); }
    if (strstr(message, "diagnostics_suppressed=1")) break;
  }
  assert(records == 32 && strstr(message, "diagnostics_suppressed=1"));
  assert(fclose(diagnostic) == 0);
  fake_lookup_error = false;
  fake_residual = false;
  return 0;
}
