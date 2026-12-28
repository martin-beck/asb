/*
 * AppArmor binary protocol v19-23, little-endian (Linux host endianness required).
 * Header, 32 bytes: magic u32=0x41534c4c, version u16, kind u16,
 * total length u32, stream u32=0, sequence u64, CLOCK_MONOTONIC ns u64.
 * Kinds: 1 READY (24), 2 EVENT (96 hook / 648 audit), 3 FINAL (104),
 * 4 RECEIPT (8), 5 FORK (56), 6 EXIT (40).
 * EXIT contains tgid, tid, start ticks, task start-boottime, leader
 * start-boottime and monotonic exit timestamp. It is an observation, not
 * proof of lifetime completeness or causal ownership.
 * Event bodies append task and process-leader start_boottime in nanoseconds after
 * the v4 payload; forks append parent and child start_boottime values after fork_ns.
 * Event offsets: 0 hook_id u16 (0=AppArmor common audit, 1..81=inventory order),
 * 2 outcome i16, 4 pid u32, 8 tid u32, 12 zero u32, 16 start_ticks u64,
 * 24 entry_ns u64, 32 exit_ns u64, 40 operation u16 (0=hook, 1=audit
 * attempt), 42 flags u16 (1=op hash unavailable, 2=name hash unavailable,
 * 4=void return, 8=outcome does not fit i16, 16=op text incomplete, 32=name text incomplete), 44 zero u32, 48 values[4]
 * u64. Hook: values[0]=full signed i64 int return, others zero; audit:
 * values[0]=low32 audit type/high32 class, values[1]=low32 request/high32
 * denied, values[2]=FNV-1a 64 of operation, values[3]=FNV-1a 64 of name.
 * Offsets 80 and 112 hold bounded NUL-terminated operation and name fields.
 * Offset 368 contains profile status (0 unknown, 1 readable simple label),
 * 372 configured mode, and 376/504 bounded profile/namespace names. The
 * configured mode is not proof of effective mode or continuous scope.
 * Hashes are only candidate identifiers, NOT literal rule text or proof of
 * complete rule generation. Audit attempts are NOT mediation verdicts.
 * FINAL: six u64 at offsets 0,8,16,24,32,40: ring drops, correlation
 * overflows, unmatched entries, lifecycle gaps, reader truncations, drain
 * outcome (1=final nonblocking ring poll consumed no records; 2=unavailable or
 * failed). This is not a callback-quiescence or capture-completeness proof.
 * RECEIPT: hook_id u16, status u8 (1 attached, 2 missing, 3 attach failed,
 * 4 load rejected), five zero bytes. Exactly 82 receipts follow READY.
 * Versions 20-23 permit partial observations. Version 21 records ordinary
 * hook probes, 22 records begin_new_exec, and 23 records both fallbacks.
 * Lifecycle recursion misses invalidate capture; other kernel probe misses
 * remain unaccounted.
 * nonzero first-five integrity counters invalidate evidence, and the drain
 * outcome is checked separately.
 * All events are monotonic entry/return pairs; no audit text timestamps.
 */
#include <errno.h>
#include <dirent.h>
#include <limits.h>
#include <fcntl.h>
#include <poll.h>
#include <stdarg.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>
#include <bpf/bpf.h>
#include <bpf/btf.h>
#include <bpf/libbpf.h>
#if __has_include("lifecycle_misses.h")
#include "lifecycle_misses.h"
#else
#include "../../lifecycle_misses.h"
#endif
#include "apparmor_hooks.h"
#if __has_include("replay_marker_fd.h")
#include "replay_marker_fd.h"
#else
#include "../../replay_marker_fd.h"
#endif
#define MAX_LINKS (APPARMOR_HOOK_COUNT * 2 + 9)
#define DRAIN_BUDGET_NS (120ULL * 1000000000ULL)
struct header { uint32_t magic; uint16_t version, kind; uint32_t length, stream; uint64_t sequence, monotonic_ns; } __attribute__((packed));
struct event { uint16_t id; int16_t outcome; uint32_t pid, tid, pad; uint64_t start_ticks, entry_ns, exit_ns; uint16_t operation, flags; uint32_t reserved; uint64_t values[4]; char audit_op[32], audit_name[256]; uint32_t profile_status, profile_mode; char profile_name[128], profile_namespace[128]; uint64_t start_boottime_ns, process_start_boottime_ns; };
struct compact_event { uint16_t id; int16_t outcome; uint32_t pid, tid, pad; uint64_t start_ticks, entry_ns, exit_ns; uint16_t operation, flags; uint32_t reserved; uint64_t values[4]; uint64_t start_boottime_ns, process_start_boottime_ns; };
struct fork_event { uint32_t parent_tgid, parent_tid, child_tgid, child_tid; uint64_t parent_start_ticks, child_start_ticks, fork_ns, parent_start_boottime_ns, child_start_boottime_ns; };
struct exit_event { uint32_t tgid, tid; uint64_t start_ticks, start_boottime_ns, process_start_boottime_ns, exit_ns; };
struct final { uint64_t ring_drops, correlation_overflows, unmatched_entries, lifecycle_gaps, reader_truncations, reserved; };
struct final_v11 { struct final integrity; uint64_t residual_inflight, residual_depths; uint64_t correlation_causes[5]; };
struct boundary_marker { uint64_t kind, sequence; };
struct replay_marker { uint64_t tag, attempt_hi, attempt_lo, ordinal, operation, phase, generation, leader_generation, monotonic_ns; uint32_t pid, tid; };
_Static_assert(sizeof(struct replay_marker) == 80, "replay marker ABI");
static bool replay_marker_mode;
struct reader { uint64_t expected_marker; bool marker_seen; };
struct receipt { uint16_t id; uint8_t status; uint8_t reserved[5]; } __attribute__((packed));
struct lifetime { uint32_t tgid, pad; uint64_t start_ticks; };
struct target_receipt { uint32_t pid, mode; uint64_t start_ticks, ticks_per_second; };
struct instance { struct bpf_object *obj; struct bpf_link *links[MAX_LINKS]; size_t count; struct bpf_link *exit_link; struct ring_buffer *ring; bool prepare_fallback; };
_Static_assert(sizeof(struct header) == 32 && sizeof(struct event) == 648, "wire event ABI");
_Static_assert(sizeof(struct compact_event) == 96, "compact event ABI");
_Static_assert(sizeof(struct fork_event) == 56, "wire fork ABI");
_Static_assert(sizeof(struct exit_event) == 40, "wire exit ABI");
_Static_assert(sizeof(struct final) == 48 && sizeof(struct receipt) == 8, "wire receipt ABI");
static volatile sig_atomic_t stopping;
static bool live_attach_mode;
static uint64_t sequence, reader_errors;
static unsigned libbpf_lines, attach_error_reports;
static uint16_t wire_version = 7;
static bool ordinary_hook_probes;
static int lifecycle_probe_misses(struct instance *in, uint64_t *misses)
{
    const char *names[] = { "apparmor_fork", in->prepare_fallback ? "apparmor_prepare_exec_fallback" : "apparmor_prepare_exec", "apparmor_task_exit" };
    return lifecycle_misses(in->obj, names, 3, misses);
}
/* Keep event framing buffered to avoid a write syscall per ring callback. */
static unsigned char output_buffer[256 * 1024];
static int libbpf_message(enum libbpf_print_level level, const char *format, va_list args)
{
    if (level > LIBBPF_WARN || libbpf_lines >= 12) return 0;
    char message[192];
    int written = vsnprintf(message, sizeof(message), format, args);
    if (written > 0) {
        fprintf(stderr, "apparmor-core: libbpf: %s", message);
        if (message[strlen(message) - 1] != '\n') fputc('\n', stderr);
        libbpf_lines++;
    }
    return written;
}
static void failure(const char *stage, int error)
{
    int code = error < 0 ? -error : error;
    fprintf(stderr, "apparmor-core: %s: %s (%d)\n", stage, code ? strerror(code) : "unknown error", error);
}
static void halt(int signum) { (void)signum; stopping = 1; }
static uint64_t now(void) { struct timespec ts; return clock_gettime(CLOCK_MONOTONIC, &ts) ? 0 : (uint64_t)ts.tv_sec * 1000000000ULL + ts.tv_nsec; }
static void settlement_diagnostic(const char *format, ...)
{
    char message[512];
    va_list args;
    va_start(args, format);
    int length = vsnprintf(message, sizeof(message), format, args);
    va_end(args);
    if (length <= 0) return;
    if ((size_t)length >= sizeof(message)) length = sizeof(message) - 1;
    struct stat status;
    if (fstat(STDERR_FILENO, &status)) return;
    if (S_ISSOCK(status.st_mode)) {
        (void)send(STDERR_FILENO, message, (size_t)length, MSG_DONTWAIT | MSG_NOSIGNAL);
        return;
    }
    if (S_ISREG(status.st_mode)) {
        /* Regular-file writes may block; SIGXFSZ must not replace the receipt. */
        sigset_t blocked, previous, pending;
        sigemptyset(&blocked); sigaddset(&blocked, SIGXFSZ);
        if (sigprocmask(SIG_BLOCK, &blocked, &previous)) return;
        bool was_pending = sigpending(&pending) == 0 && sigismember(&pending, SIGXFSZ) == 1;
        ssize_t result = write(STDERR_FILENO, message, (size_t)length);
        int write_error = errno;
        if (result < 0 && write_error == EFBIG && !was_pending) {
            struct timespec zero = {};
            (void)sigtimedwait(&blocked, NULL, &zero);
        }
        (void)sigprocmask(SIG_SETMASK, &previous, NULL);
        return;
    }
    /* Reopening arbitrary devices can create a different device instance. */
    if (!S_ISFIFO(status.st_mode)) return;
    char path[64];
    if (snprintf(path, sizeof(path), "/proc/self/fd/%d", STDERR_FILENO) >= (int)sizeof(path)) return;
    sigset_t blocked, previous, pending;
    sigemptyset(&blocked);
    sigaddset(&blocked, SIGPIPE);
    if (sigprocmask(SIG_BLOCK, &blocked, &previous)) return;
    int fd = open(path, O_WRONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) { (void)sigprocmask(SIG_SETMASK, &previous, NULL); return; }
    bool was_pending = sigpending(&pending) == 0 && sigismember(&pending, SIGPIPE) == 1;
    ssize_t result = write(fd, message, (size_t)length);
    int write_error = errno;
    if (result < 0 && write_error == EPIPE && !was_pending) {
        struct timespec zero = {};
        (void)sigtimedwait(&blocked, NULL, &zero);
    }
    (void)sigprocmask(SIG_SETMASK, &previous, NULL);
    close(fd);
}
static int emit_to(FILE *output, uint16_t kind, const void *body, uint32_t size)
{
    uint64_t stamp = now();
    if (!stamp) return -1;
    struct header h = { 0x41534c4cU, wire_version, kind, sizeof(h) + size, 0, ++sequence, stamp };
    return fwrite(&h, sizeof(h), 1, output) == 1 && (!size || fwrite(body, size, 1, output) == 1)
        && !ferror(output)
        ? 0 : -1;
}
static int emit(uint16_t kind, const void *body, uint32_t size)
{
    return emit_to(stdout, kind, body, size);
}
static int receive(void *context, void *data, size_t size)
{
    struct reader *reader = context;
    uint64_t tag = 0;
    if (size >= sizeof(tag)) memcpy(&tag, data, sizeof(tag));
    if (replay_marker_mode && size == 88 && (tag == 0x41534250ULL || tag == 0x4153424eULL)) {
        if (emit(10, data, size)) { reader_errors++; return -1; }
        return 0;
    }
    if (replay_marker_mode && size == 80 && tag == 0x41534243ULL) {
        if (emit(9, data, size)) { reader_errors++; return -1; }
        return 0;
    }
    if (replay_marker_mode && size == 96 && tag == 0x4153424cULL) {
        if (emit(8, data, size)) { reader_errors++; return -1; }
        return 0;
    }
    if (replay_marker_mode && size == sizeof(struct replay_marker)) {
        const struct replay_marker *marker = data;
        if (marker->tag == 0x41534252ULL) {
            if (emit(7, data, size)) { reader_errors++; return -1; }
            return 0;
        }
    }
    if (size == sizeof(struct boundary_marker)) {
        struct boundary_marker marker;
        memcpy(&marker, data, sizeof(marker));
        if (!reader || marker.kind != 0x4153424dULL || !reader->expected_marker ||
            reader->marker_seen || marker.sequence != reader->expected_marker) {
            reader_errors++; return -1;
        }
        reader->marker_seen = true;
        return 0;
    }
    if (size == sizeof(struct fork_event)) {
        if (emit(5, data, size)) { reader_errors++; return -1; }
        return 0;
    }
    if (size == sizeof(struct exit_event)) {
        if (emit(6, data, size)) { reader_errors++; return -1; }
        return 0;
    }
    if (size == sizeof(struct compact_event)) {
        const struct compact_event *event = data;
        if (!event->id || emit(2, data, size)) { reader_errors++; return -1; }
        return 0;
    }
    if (size != sizeof(struct event)) { reader_errors++; return -1; }
    const struct event *event = data;
    if (event->id == 0) {
        if (emit(2, data, sizeof(*event))) { reader_errors++; return -1; }
    } else {
        unsigned char wire[96];
        memcpy(wire, event, 80);
        memcpy(wire + 80, &event->start_boottime_ns, sizeof(event->start_boottime_ns));
        memcpy(wire + 88, &event->process_start_boottime_ns, sizeof(event->process_start_boottime_ns));
        if (emit(2, wire, sizeof(wire))) { reader_errors++; return -1; }
    }
    return 0;
}
static int start_ticks(const char *pid, uint64_t *value)
{
    char path[64], line[4096], *save = NULL;
    if (snprintf(path, sizeof(path), "/proc/%s/stat", pid) >= (int)sizeof(path)) { errno = ENAMETOOLONG; return -1; }
    FILE *f = fopen(path, "re");
    if (!f) return -1;
    errno = 0;
    size_t length = fread(line, 1, sizeof(line) - 1, f);
    bool complete = !ferror(f) && feof(f);
    int saved_error = ferror(f) ? (errno ? errno : EIO) : (complete ? 0 : EOVERFLOW);
    fclose(f);
    if (!complete) { errno = saved_error; return -1; }
    line[length] = '\0';
    char *cursor = strrchr(line, ')');
    if (!cursor) { errno = EINVAL; return -1; }
    for (unsigned field = 3; field <= 22; field++) {
        char *token = strtok_r(field == 3 ? cursor + 1 : NULL, " \t\n", &save);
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

/* /proc start ticks are relative to the reader's time namespace, whereas BPF
 * sees init-time-namespace start_boottime. Fail closed if they can differ. */
static bool zero_time_offsets(FILE *f)
{
    char *line = NULL, kind[32], extra;
    size_t size = 0;
    unsigned seen = 0;
    bool ok = true;
    while (getline(&line, &size, f) >= 0) {
        long long seconds, nanos;
        if (sscanf(line, "%31s %lld %lld %c", kind, &seconds, &nanos, &extra) != 3) { ok = false; break; }
        unsigned bit = !strcmp(kind, "monotonic") ? 1 : !strcmp(kind, "boottime") ? 2 : 0;
        if (!bit || (seen & bit) || seconds || nanos) { ok = false; break; }
        seen |= bit;
    }
    free(line);
    return ok && !ferror(f) && seen == 3;
}
/* Linux assigns this permanent nsfs inode to the initial PID namespace. */
#define ASB_INIT_PID_NS_INO 0xEFFFFFFCU
static bool initial_pid_namespace(const struct stat *self, const struct stat *one)
{
    return self->st_dev == one->st_dev && self->st_ino == one->st_ino
        && self->st_ino == ASB_INIT_PID_NS_INO;
}
static bool initial_proc_context(void)
{
    struct stat self_ns, init_ns;
    if (stat("/proc/self/ns/pid", &self_ns) || stat("/proc/1/ns/pid", &init_ns)
        || !initial_pid_namespace(&self_ns, &init_ns)) return false;
    FILE *f = fopen("/proc/self/timens_offsets", "re");
    if (!f) return false;
    bool ok = zero_time_offsets(f);
    fclose(f);
    return ok;
}
static bool apparmor_active(void)
{
    char line[1024], *save = NULL;
    FILE *f = fopen("/sys/kernel/security/lsm", "re");
    if (!f || !fgets(line, sizeof(line), f)) { if (f) fclose(f); return false; }
    fclose(f);
    for (char *token = strtok_r(line, ",\n", &save); token; token = strtok_r(NULL, ",\n", &save))
        if (!strcmp(token, "apparmor")) return true;
    return false;
}
static bool complain_profile_stream(FILE *f)
{
    char *line = NULL;
    size_t size = 0;
    unsigned matches = 0, complain = 0;
    while (getline(&line, &size, f) >= 0) {
        if (strncmp(line, "asb-observe-complain ", 21)) continue;
        matches++;
        if (!strcmp(line, "asb-observe-complain (complain)\n")) complain++;
    }
    free(line);
    return !ferror(f) && matches == 1 && complain == 1;
}
static bool complain_profile_loaded(void)
{
    FILE *f = fopen("/sys/kernel/security/apparmor/profiles", "re");
    if (!f) return false;
    bool ok = complain_profile_stream(f);
    fclose(f);
    return ok;
}
static bool supported_release_name(const char *release)
{
    if (strncmp(release, "7.3.8", strlen("7.3.8"))) return false;
    const char *suffix = release + strlen("7.3.8");
    return !*suffix || *suffix == '-' || *suffix == '+';
}
static bool supported_release(void)
{
    struct utsname host;
    return !uname(&host) && supported_release_name(host.release);
}
static int find_kernel_symbol(const char *path, const char *name, uint64_t *address);
static void rollback_links(struct instance *in, size_t before)
{
    while (in->count > before)
        if (bpf_link__destroy(in->links[--in->count])) reader_errors++;
}
static void detach(struct instance *in)
{
    struct bpf_link *exit_link = in->exit_link;
    in->exit_link = NULL;
    while (in->count) {
        struct bpf_link *link = in->links[--in->count];
        if (link == exit_link) continue;
        if (bpf_link__destroy(link)) reader_errors++;
    }
    if (exit_link && bpf_link__destroy(exit_link)) reader_errors++;
}
static void close_instance(struct instance *in)
{
    detach(in);
    if (in->ring) ring_buffer__free(in->ring);
    if (in->obj) bpf_object__close(in->obj);
}
static int attach_trace(struct instance *in, const char *name)
{
    struct bpf_program *prog = bpf_object__find_program_by_name(in->obj, name);
    if (!prog || in->count == MAX_LINKS) { fprintf(stderr, "apparmor-core: missing lifecycle program or link capacity: %s\n", name); return -1; }
    struct bpf_link *link = bpf_program__attach(prog);
    if (!link || libbpf_get_error(link)) {
        char stage[128];
        snprintf(stage, sizeof(stage), "lifecycle attach %s", name);
        failure(stage, link ? libbpf_get_error(link) : -errno);
        return -1;
    }
    in->links[in->count++] = link;
    return 0;
}
static int attach_pre_exec_fallback(struct instance *in)
{
    uint64_t address = 0;
    if (find_kernel_symbol("/proc/kallsyms", "begin_new_exec", &address)) {
        fprintf(stderr, "apparmor-core: begin_new_exec address unavailable or ambiguous\n");
        return -1;
    }
    struct bpf_program *prog = bpf_object__find_program_by_name(in->obj, "apparmor_prepare_exec_fallback");
    if (!prog || in->count == MAX_LINKS) return -1;
    struct bpf_link *link = bpf_program__attach_kprobe(prog, false, "begin_new_exec");
    if (!link || libbpf_get_error(link)) {
        failure("lifecycle attach begin_new_exec", link ? libbpf_get_error(link) : -errno);
        return -1;
    }
    in->links[in->count++] = link;
    return 0;
}
static int attach_lifecycle(struct instance *in, bool prepare_fallback)
{
    /* Observe exit and exec before fork can admit a short-lived child. */
    if (attach_trace(in, "apparmor_task_exit")) return -1;
    in->exit_link = in->links[in->count - 1];
    if (prepare_fallback ? attach_pre_exec_fallback(in)
                         : attach_trace(in, "apparmor_prepare_exec")) return -1;
    return attach_trace(in, "apparmor_fork");
}
static int attach_symbol(struct instance *in, const char *program, const char *symbol, uint64_t cookie, bool retprobe)
{
    bool ordinary = ordinary_hook_probes && (!strcmp(program, "apparmor_enter") || !strcmp(program, "apparmor_exit"));
    const char *selected = ordinary ? (retprobe ? "apparmor_exit_single" : "apparmor_enter_single") : program;
    struct bpf_program *prog = bpf_object__find_program_by_name(in->obj, selected);
    const char *syms[] = { symbol };
    __u64 cookies[] = { cookie };
    struct bpf_kprobe_multi_opts opts = { .sz = sizeof(opts), .syms = syms,
        .cookies = cookies, .cnt = 1, .retprobe = retprobe };
    if (!prog || in->count == MAX_LINKS) { fprintf(stderr, "apparmor-core: missing probe program or link capacity: %s\n", program); return -1; }
    struct bpf_link *link;
    if (ordinary) {
        struct bpf_kprobe_opts single_opts = { .sz = sizeof(single_opts), .bpf_cookie = cookie, .retprobe = retprobe };
        link = bpf_program__attach_kprobe_opts(prog, symbol, &single_opts);
    } else link = bpf_program__attach_kprobe_multi_opts(prog, NULL, &opts);
    if (!link || libbpf_get_error(link)) {
        if (attach_error_reports++ < 5) {
            char stage[192];
            snprintf(stage, sizeof(stage), "%s attach %s (%s)", retprobe ? "return" : "entry", symbol, program);
            failure(stage, link ? libbpf_get_error(link) : -errno);
        }
        return -1;
    }
    in->links[in->count++] = link;
    return 0;
}
static void mark(uint8_t status[APPARMOR_HOOK_COUNT + 1], uint8_t from, uint8_t to)
{
    for (size_t i = 0; i <= APPARMOR_HOOK_COUNT; i++) if (status[i] == from) status[i] = to;
}
static int find_kernel_symbol(const char *path, const char *name, uint64_t *address)
{
    FILE *f = fopen(path, "re");
    if (!f) return -1;
    char *line = NULL, symbol[256], type;
    size_t size = 0;
    unsigned long long value;
    unsigned matches = 0;
    while (getline(&line, &size, f) >= 0) {
        if (sscanf(line, "%llx %c %255s", &value, &type, symbol) != 3 || strcmp(symbol, name)) continue;
        if (!value) { matches = 2; break; }
        *address = value;
        matches++;
    }
    free(line);
    bool ok = !ferror(f) && matches == 1;
    fclose(f);
    return ok ? 0 : -1;
}
static int map_update(struct instance *in, const char *name, const void *key, const void *value)
{
    struct bpf_map *map = bpf_object__find_map_by_name(in->obj, name);
    if (!map) { fprintf(stderr, "apparmor-core: missing map %s\n", name); return -1; }
    if (bpf_map_update_elem(bpf_map__fd(map), key, value, BPF_ANY)) {
        char stage[128];
        snprintf(stage, sizeof(stage), "seed map %s", name);
        failure(stage, -errno);
        return -1;
    }
    return 0;
}
#include "live_attach.h"
static int load(const char *path, const char *pid, const struct lifetime *root, uint64_t hz,
                uint8_t status[APPARMOR_HOOK_COUNT + 1], struct instance *in,
                struct reader *reader, bool boundary_enabled)
{
    bool reviewed = supported_release();
    wire_version = reviewed ? 19 : 20;
    if (!apparmor_active()) { fprintf(stderr, "apparmor-core: AppArmor is not listed in active LSMs\n"); return -1; }
    struct btf *btf = btf__parse("/sys/kernel/btf/vmlinux", NULL);
    if (!btf || libbpf_get_error(btf)) {
        failure("parse kernel BTF", btf ? libbpf_get_error(btf) : -errno);
        return -1;
    }
    status[0] = reviewed && btf__find_by_name_kind(btf, "common_lsm_audit", BTF_KIND_FUNC) >= 0 ? 1 : 2;
    for (size_t i = 0; i < APPARMOR_HOOK_COUNT; i++)
        status[i + 1] = btf__find_by_name_kind(btf, apparmor_hooks[i].function, BTF_KIND_FUNC) >= 0 ? 1 : 2;
    int prepare_type = btf__find_by_name_kind(btf, "btf_trace_sched_prepare_exec", BTF_KIND_TYPEDEF);
    if (prepare_type < 0 && prepare_type != -ENOENT) {
        failure("lookup sched_prepare_exec BTF", prepare_type);
        btf__free(btf); return -1;
    }
    bool prepare_fallback = prepare_type == -ENOENT;
    in->prepare_fallback = prepare_fallback;
    btf__free(btf);
    /* Unreviewed kernels use ordinary probes; individual attach receipts
     * establish which hooks actually support the required cookies. */
    ordinary_hook_probes = !reviewed;
    if (!reviewed) {
        int cookie = libbpf_probe_bpf_helper(BPF_PROG_TYPE_KPROBE, BPF_FUNC_get_attach_cookie, NULL);
        if (cookie != 1) {
            fprintf(stderr, "apparmor-core: ordinary hook probes require BPF attach-cookie support (probe result %d)\n", cookie);
            return -1;
        }
    }
    /* Versions 16/18 are unqualified observations with the pre-exec fallback. */
    if (!reviewed && prepare_fallback) wire_version = 22;
    if (ordinary_hook_probes) wire_version = prepare_fallback ? 23 : 21;
    if (replay_marker_mode) wire_version = reviewed ? 33 : prepare_fallback ? 35 : 34;
    if (prepare_fallback && reviewed) {
        fprintf(stderr, "apparmor-core: reviewed-kernel pre-exec tracepoint is unavailable\n");
        return -1;
    }
    bool missing = false;
    for (size_t i = 0; i <= APPARMOR_HOOK_COUNT; i++) if (status[i] != 1) missing = true;
    if (missing && reviewed) {
        fprintf(stderr, "apparmor-core: required AppArmor BTF functions are absent; inspect missing-symbol receipts\n");
        mark(status, 1, 3); return -1;
    }
    in->obj = bpf_object__open_file(path, NULL);
    if (!in->obj || libbpf_get_error(in->obj)) {
        failure("open BPF object", in->obj ? libbpf_get_error(in->obj) : -errno);
        in->obj = NULL; mark(status, 1, 4); return -1;
    }
    struct bpf_program *boundary = bpf_object__find_program_by_name(in->obj, "apparmor_boundary_marker");
    struct bpf_program *replay = bpf_object__find_program_by_name(in->obj, "apparmor_replay_marker");
    struct bpf_program *launch = bpf_object__find_program_by_name(in->obj, "apparmor_replay_launch");
    struct bpf_program *child = bpf_object__find_program_by_name(in->obj, "apparmor_replay_child");
    struct bpf_program *parent_nonce = bpf_object__find_program_by_name(in->obj, "apparmor_replay_parent_nonce");
    struct bpf_program *prepare = bpf_object__find_program_by_name(in->obj, "apparmor_prepare_exec");
    struct bpf_program *fallback = bpf_object__find_program_by_name(in->obj, "apparmor_prepare_exec_fallback");
    const char *hook_programs[] = { "apparmor_enter", "apparmor_exit", "apparmor_enter_single", "apparmor_exit_single" };
    for (size_t i = 0; i < sizeof(hook_programs) / sizeof(hook_programs[0]); i++) {
        struct bpf_program *hook = bpf_object__find_program_by_name(in->obj, hook_programs[i]);
        bool selected = (i >= 2) == ordinary_hook_probes;
        if (!hook || bpf_program__set_autoload(hook, selected)) {
            fprintf(stderr, "apparmor-core: cannot select hook probe programs\n");
            mark(status, 1, 4); return -1;
        }
    }
    if (!prepare || !fallback || bpf_program__set_autoload(prepare, !prepare_fallback) ||
        bpf_program__set_autoload(fallback, prepare_fallback)) {
        fprintf(stderr, "apparmor-core: cannot select pre-exec lifecycle probe\n");
        mark(status, 1, 4); return -1;
    }
    if (!reviewed) {
        struct bpf_program *audit = bpf_object__find_program_by_name(in->obj, "apparmor_audit");
        struct bpf_program *audit_exit = bpf_object__find_program_by_name(in->obj, "apparmor_audit_exit");
        if ((audit && bpf_program__set_autoload(audit, false)) || (audit_exit && bpf_program__set_autoload(audit_exit, false))) {
            mark(status, 1, 4); return -1;
        }
    }
    if ((replay_marker_mode && (!replay || !launch || !child || !parent_nonce)) || (parent_nonce && bpf_program__set_autoload(parent_nonce, replay_marker_mode)) || (child && bpf_program__set_autoload(child, replay_marker_mode)) || (replay && bpf_program__set_autoload(replay, replay_marker_mode)) ||
        (launch && bpf_program__set_autoload(launch, replay_marker_mode)) ||
        (boundary_enabled && !boundary) ||
        (boundary && bpf_program__set_autoload(boundary, boundary_enabled))) {
        mark(status, 1, 4); return -1;
    }
    int error = bpf_object__load(in->obj);
    if (error) { failure("load BPF object", error); mark(status, 1, 4); return -1; }
    uint32_t zero = 0;
    uint64_t audit_pre = 0;
    if (reviewed && find_kernel_symbol("/proc/kallsyms", "audit_pre", &audit_pre)) {
        fprintf(stderr, "apparmor-core: AppArmor audit callback address unavailable or ambiguous\n");
        mark(status, 1, 3); return -1;
    }
    uint64_t unqualified = !reviewed;
    uint64_t live_attach = live_attach_mode;
    if (map_update(in, "root_task", &zero, root) || map_update(in, "clock_hz", &zero, &hz)
        || map_update(in, "apparmor_audit_pre", &zero, &audit_pre)
        || map_update(in, "unqualified_returns", &zero, &unqualified)
        || map_update(in, "live_attach", &zero, &live_attach)
        || map_update(in, "admitted_tasks", &root->tgid, root)) {
        mark(status, 1, 3); return -1;
    }
    if (attach_lifecycle(in, prepare_fallback)) {
        mark(status, 1, 3); return -1;
    }
    if (prepare_fallback) fprintf(stderr, "apparmor-core: lifecycle pre-exec probe: begin_new_exec (unreviewed kernel)\n");
    if (live_attach_mode && seed_live_tasks(in->obj, root->tgid, root->start_ticks)) { mark(status, 1, 3); return -1; }
    if (reviewed && (attach_symbol(in, "apparmor_audit_exit", "common_lsm_audit", 0, true)
        || attach_symbol(in, "apparmor_audit", "common_lsm_audit", 0, false))) status[0] = 3;
    for (size_t i = 0; i < APPARMOR_HOOK_COUNT; i++) {
        if (status[i + 1] != 1) continue;
        size_t before = in->count;
        if (attach_symbol(in, "apparmor_exit", apparmor_hooks[i].function, i + 1, true)
            || attach_symbol(in, "apparmor_enter", apparmor_hooks[i].function, i + 1, false)) {
            rollback_links(in, before);
            status[i + 1] = 3;
        }
    }
    uint64_t actual = 0;
    if (start_ticks(pid, &actual) || actual != root->start_ticks) {
        fprintf(stderr, "apparmor-core: root lifetime changed before ready (pid=%u expected=%llu observed=%llu)\n",
                root->tgid, (unsigned long long)root->start_ticks, (unsigned long long)actual);
        mark(status, 1, 3);
    }
    struct bpf_map *events = bpf_object__find_map_by_name(in->obj, "events");
    in->ring = events ? ring_buffer__new(bpf_map__fd(events), receive, reader, NULL) : NULL;
    if (!in->ring) {
        if (!events) fprintf(stderr, "apparmor-core: missing events ring map\n");
        else failure("open events ring", -errno);
        mark(status, 1, 3);
    }
    unsigned failed_hooks = 0;
    for (size_t i = 0; i <= APPARMOR_HOOK_COUNT; i++) failed_hooks += status[i] != 1;
    if (failed_hooks && reviewed) {
        fprintf(stderr, "apparmor-core: %u of %u hook/audit attach receipts failed\n",
                failed_hooks, APPARMOR_HOOK_COUNT + 1);
        return -1;
    }
    if (!reviewed && failed_hooks == APPARMOR_HOOK_COUNT + 1) {
        fprintf(stderr, "apparmor-core: no compatible AppArmor hooks could be attached\n");
        return -1;
    }
    return 0;
}
static uint64_t count_entries(struct bpf_map *map)
{
    unsigned char previous[64], next[64];
    if (!map || bpf_map__key_size(map) > sizeof(previous)) return UINT64_MAX;
    size_t size = bpf_map__key_size(map);
    bool has_previous = false;
    uint64_t count = 0;
    int error;
    while ((error = bpf_map_get_next_key(bpf_map__fd(map), has_previous ? previous : NULL, next)) == 0) {
        if (count++ == UINT64_MAX) return UINT64_MAX;
        memcpy(previous, next, size);
        has_previous = true;
    }
    return error == -ENOENT ? count : UINT64_MAX;
}
struct admitted_observation {
    const char *stage;
    int error;
    uint32_t observed_tid, observed_tgid;
    uint64_t before_ticks, after_ticks;
    char state;
};
static bool live_admitted_task(uint32_t tid, const struct lifetime *admitted,
                               struct admitted_observation *detail)
{
    char pid[16], path[64], line[256];
    uint64_t before = 0, after = 0;
    unsigned observed_tid = 0, observed_tgid = 0;
    bool have_tid = false, have_tgid = false, live = false;
    *detail = (struct admitted_observation){ .stage = "stat-before" };
    snprintf(pid, sizeof(pid), "%u", tid);
    if (start_ticks(pid, &before)) { detail->error = errno; return false; }
    detail->before_ticks = before;
    if (before != admitted->start_ticks) { detail->stage = "start-mismatch"; return false; }
    detail->stage = "status-path";
    if (snprintf(path, sizeof(path), "/proc/%u/status", tid) >= (int)sizeof(path)) { detail->error = ENAMETOOLONG; return false; }
    detail->stage = "status-open";
    FILE *f = fopen(path, "re");
    if (!f) { detail->error = errno; return false; }
    errno = 0;
    while (fgets(line, sizeof(line), f)) {
        if (!strncmp(line, "Tgid:", 5)) have_tgid = sscanf(line + 5, "%u", &observed_tgid) == 1;
        else if (!strncmp(line, "Pid:", 4)) have_tid = sscanf(line + 4, "%u", &observed_tid) == 1;
        else if (!strncmp(line, "State:", 6)) {
            char state = 0;
            if (sscanf(line + 6, " %c", &state) == 1) {
                detail->state = state;
                live = state != 'Z' && state != 'X' && state != 'x';
            }
        }
    }
    bool complete = !ferror(f);
    int read_error = complete ? 0 : (errno ? errno : EIO);
    fclose(f);
    detail->observed_tid = observed_tid; detail->observed_tgid = observed_tgid;
    detail->stage = "status-read";
    if (!complete) { detail->error = read_error; return false; }
    detail->stage = "status-fields";
    if (!have_tid || !have_tgid || !live) return false;
    detail->stage = "identity";
    if (observed_tid != tid || observed_tgid != admitted->tgid) return false;
    detail->stage = "stat-after";
    if (start_ticks(pid, &after)) { detail->error = errno; return false; }
    detail->after_ticks = after;
    detail->stage = "start-changed";
    return after == before;
}
static uint64_t admitted_remainder(struct instance *in)
{
    struct bpf_map *map = bpf_object__find_map_by_name(in->obj, "admitted_tasks");
    if (!map || bpf_map__key_size(map) != sizeof(uint32_t)) return UINT64_MAX;
    uint32_t previous = 0, next = 0;
    bool has_previous = false;
    uint64_t gaps = 0;
    uint64_t diagnostics = 0;
    int error;
    while ((error = bpf_map_get_next_key(bpf_map__fd(map), has_previous ? &previous : NULL, &next)) == 0) {
        struct lifetime admitted = {};
        struct admitted_observation detail = { .stage = "map-lookup" };
        int lookup = bpf_map_lookup_elem(bpf_map__fd(map), &next, &admitted);
        int lookup_error = lookup ? errno : 0;
        if (lookup || !live_admitted_task(next, &admitted, &detail)) {
            if (gaps == UINT64_MAX) return UINT64_MAX;
            gaps++;
            if (diagnostics++ < 32) settlement_diagnostic(
                "apparmor-core: residual_task tid=%u tgid=%u start_ticks=%llu stage=%s errno=%d observed_tid=%u observed_tgid=%u state=%u before_ticks=%llu after_ticks=%llu log_monotonic_ns=%llu\n",
                next, admitted.tgid, (unsigned long long)admitted.start_ticks, detail.stage, lookup ? lookup_error : detail.error,
                detail.observed_tid, detail.observed_tgid, (unsigned char)detail.state,
                (unsigned long long)detail.before_ticks, (unsigned long long)detail.after_ticks,
                (unsigned long long)now());
        }
        previous = next;
        has_previous = true;
    }
    if (diagnostics > 32) settlement_diagnostic("apparmor-core: residual_task diagnostics_suppressed=%llu\n", (unsigned long long)(diagnostics - 32));
    return error == -ENOENT ? gaps : UINT64_MAX;
}
static int drain_ring(struct ring_buffer *ring, int (*poll_ring)(struct ring_buffer *, int),
                      uint64_t (*clock_ns)(void))
{
    int polled;
    unsigned interruptions = 0;
    uint64_t start = clock_ns(), previous = start;
    if (!start) return -EIO;
    for (;;) {
        uint64_t current = clock_ns();
        if (!current || current < previous) return -EIO;
        if (current - start >= DRAIN_BUDGET_NS) return -ETIMEDOUT;
        previous = current;
        polled = poll_ring(ring, 0);
        current = clock_ns();
        if (!current || current < previous) return -EIO;
        if (current - start >= DRAIN_BUDGET_NS) return -ETIMEDOUT;
        previous = current;
        if (polled > 0) { interruptions = 0; continue; }
        if (polled == -EINTR && ++interruptions <= 3) continue;
        return polled;
    }
}
static struct final_v11 settle(struct instance *in)
{
    struct final total = {};
    struct final_v11 result = {};
    total.reserved = 2;
    detach(in);
    if (in->ring) {
        int polled = drain_ring(in->ring, ring_buffer__poll, now);
        if (polled < 0) { failure("final ring drain", polled); reader_errors++; }
        else if (polled == 0) total.reserved = 1;
    }
    if (in->obj) {
        uint32_t zero = 0;
        uint64_t misses = 0;
        if (lifecycle_probe_misses(in, &misses)) {
            fprintf(stderr, "apparmor-core: lifecycle probe miss counts are unavailable\n");
            reader_errors++;
        } else if (misses) {
            fprintf(stderr, "apparmor-core: lifecycle probe recursion misses=%llu\n", (unsigned long long)misses);
        }
        struct bpf_map *map = bpf_object__find_map_by_name(in->obj, "integrity");
        uint64_t drain_outcome = total.reserved;
        if (!map || bpf_map_lookup_elem(bpf_map__fd(map), &zero, &total)) reader_errors++;
        else if (total.lifecycle_gaps) settlement_diagnostic("apparmor-core: bpf_lifecycle_gaps=%llu\n", (unsigned long long)total.lifecycle_gaps);
        if (UINT64_MAX - total.lifecycle_gaps < misses) reader_errors++;
        else total.lifecycle_gaps += misses;
        map = bpf_object__find_map_by_name(in->obj, "correlation_causes");
        if (!map || bpf_map_lookup_elem(bpf_map__fd(map), &zero, &result.correlation_causes)) reader_errors++;
        map = bpf_object__find_map_by_name(in->obj, "depth_limit_hooks");
        if (!map) reader_errors++;
        else for (uint32_t hook = 0; hook <= APPARMOR_HOOK_COUNT; hook++) {
            uint64_t count = 0;
            if (bpf_map_lookup_elem(bpf_map__fd(map), &hook, &count)) { reader_errors++; break; }
            if (count) fprintf(stderr, "apparmor-core: depth-limit hook=%u count=%llu\n", hook, (unsigned long long)count);
        }
        total.reserved = drain_outcome;
        const char *names[] = { "inflight", "depths", "admitted_tasks" };
        for (size_t i = 0; i < 3; i++) {
            uint64_t remaining = i == 2 ? admitted_remainder(in)
                : count_entries(bpf_object__find_map_by_name(in->obj, names[i]));
            if (remaining == UINT64_MAX) reader_errors++;
            else if (i == 0) {
                result.residual_inflight = remaining;
                total.unmatched_entries += remaining;
            } else if (i == 1) {
                result.residual_depths = remaining;
                total.correlation_overflows += remaining;
            }
            else total.lifecycle_gaps += remaining;
        }
        uint64_t root_observations = 0;
        struct bpf_map *root_seen = bpf_object__find_map_by_name(in->obj, "root_seen");
        if (!root_seen || bpf_map_lookup_elem(bpf_map__fd(root_seen), &zero, &root_observations)) reader_errors++;
        else if (!root_observations && !live_attach_mode) {
            fprintf(stderr, "apparmor-core: admitted root was never observed with the expected kernel task identity\n");
            total.lifecycle_gaps++;
        }
    }
    total.reader_truncations += reader_errors;
    result.integrity = total;
    return result;
}

/* A marker proves only that this reader consumed earlier ring reservations;
 * it does not prove that in-flight hooks or descendants have settled. */
struct boundary_channel {
    int fd;
    unsigned char frame[40], nonce[16];
    size_t used;
    uint64_t next, turn;
    bool pending, closed;
};
static uint64_t boundary_be64(const unsigned char *p)
{
    uint64_t value = 0;
    for (size_t i = 0; i < 8; i++) value = (value << 8) | p[i];
    return value;
}
static int boundary_fd(const char *text)
{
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
static int boundary_request_marker(struct instance *instance, uint64_t seq)
{
    struct bpf_program *program = bpf_object__find_program_by_name(instance->obj, "apparmor_boundary_marker");
    struct { uint64_t sequence; } request = { seq };
    LIBBPF_OPTS(bpf_test_run_opts, opts, .ctx_in = &request, .ctx_size_in = sizeof(request));
    return !program || bpf_program__fd(program) < 0 ||
        bpf_prog_test_run_opts(bpf_program__fd(program), &opts) || opts.retval ? -1 : 0;
}
static int boundary_integrity_ok(struct instance *instance)
{
    uint32_t zero = 0;
    uint64_t misses = 0;
    struct final integrity = {};
    struct bpf_map *map = bpf_object__find_map_by_name(instance->obj, "integrity");
    return !reader_errors && !lifecycle_probe_misses(instance, &misses) && !misses && map && !bpf_map_lookup_elem(bpf_map__fd(map), &zero, &integrity) &&
        !integrity.ring_drops && !integrity.correlation_overflows && !integrity.unmatched_entries &&
        !integrity.lifecycle_gaps && !integrity.reader_truncations;
}
#endif
static int boundary_read(struct boundary_channel *channel, struct instance *instance, struct reader *reader)
{
    for (;;) {
        unsigned char extra;
        void *destination = channel->pending ? &extra : channel->frame + channel->used;
        size_t available = channel->pending ? 1 : sizeof(channel->frame) - channel->used;
        ssize_t n = recv(channel->fd, destination, available, 0);
        if (!n) {
            if (channel->pending || channel->used || !(channel->next & 1)) return -1;
            channel->closed = true;
            return shutdown(channel->fd, SHUT_WR) ? -1 : 0;
        }
        if (n < 0) {
            if (errno == EINTR) continue;
            return errno == EAGAIN || errno == EWOULDBLOCK ? 0 : -1;
        }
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
static int boundary_peer_quiet(int fd)
{
    struct pollfd peer = { .fd = fd, .events = POLLIN };
    return poll(&peer, 1, 0) == 0 ? 0 : -1;
}
static int boundary_ack(struct boundary_channel *channel, struct instance *instance, struct reader *reader)
{
    if (!channel->pending || !reader->marker_seen) return 0;
    /* A peer can still write after this best-effort poll. */
    if (boundary_peer_quiet(channel->fd) || !boundary_integrity_ok(instance) || fflush(stdout)) return -1;
    channel->frame[5] = 2;
    ssize_t written = send(channel->fd, channel->frame, sizeof(channel->frame), MSG_NOSIGNAL);
    if (written != sizeof(channel->frame)) return -1;
    channel->next++;
    if (channel->frame[6] == 2) channel->turn++;
    channel->used = 0; channel->pending = false;
    reader->expected_marker = 0; reader->marker_seen = false;
    return 0;
}
static bool boundary_incomplete(const struct boundary_channel *channel, bool stopped)
{
    return !stopped || channel->pending || !(channel->next & 1) || channel->used || !channel->closed;
}
int main(int argc, char **argv)
{
    if (setvbuf(stdout, (char *)output_buffer, _IOFBF, sizeof(output_buffer))) {
        fprintf(stderr, "apparmor-core: could not configure bounded output buffering\n");
        return 1;
    }
    libbpf_set_print(libbpf_message);
    if (argc == 2 && !strcmp(argv[1], "--check-profile")) {
        if (complain_profile_loaded()) return 0;
        fprintf(stderr, "apparmor-core: profile asb-observe-complain is missing or not in complain mode\n");
        return 1;
    }
    bool unchanged_profile = argc >= 4 && !strcmp(argv[3], "--unchanged-profile");
    int boundary_at = unchanged_profile ? 4 : 3;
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
    if (!marker_stdin && argc != boundary_at && argc != boundary_at + 2) { fprintf(stderr, "usage: apparmor-core OBJECT ROOT_TGID [--unchanged-profile] [--attach-existing] [--boundary-fd FD]\n"); return 2; }
    struct boundary_channel boundary = { .fd = -1, .next = 1, .turn = 1 };
    if (marker_stdin && (boundary.fd = replay_marker_stdin_channel()) < 0) {
        fprintf(stderr, "apparmor-core: replay marker stdin must be a connected private Unix stream; check sudo I/O logging and policy\n"); return 2;
    }
    if (argc == boundary_at + 2 && (strcmp(argv[boundary_at], "--boundary-fd") || (boundary.fd = boundary_fd(argv[boundary_at + 1])) < 0)) {
        fprintf(stderr, "apparmor-core: boundary channel must be a connected Unix stream descriptor\n"); return 2;
    }
    if (replay_marker && (boundary.fd < 0 || !live_attach_mode)) {
        fprintf(stderr, "apparmor-core: replay marker requires a live-attach channel\n"); return 2;
    }
    int marker_fd = replay_marker ? receive_replay_marker_fd(boundary.fd) : -1;
    if (replay_marker && marker_fd < 0) {
        fprintf(stderr, "apparmor-core: replay marker descriptor unavailable\n"); return 2;
    }
    replay_marker_mode = replay_marker;
    if (!replay_marker && boundary.fd >= 0 && boundary_peer_quiet(boundary.fd)) {
        fprintf(stderr, "apparmor-core: premature boundary input\n"); return 2;
    }
    if (!unchanged_profile && !complain_profile_loaded()) { fprintf(stderr, "apparmor-core: required complain profile missing\n"); return 1; }
    if (!initial_proc_context()) {
        fprintf(stderr, "apparmor-core: run the collector from the host PID namespace with zero reader time offsets; nested PID or nonzero time namespaces cannot establish root identity\n");
        return 1;
    }
    char *end = NULL;
    unsigned long parsed = strtoul(argv[2], &end, 10);
    long hz = sysconf(_SC_CLK_TCK);
    struct lifetime root = { .tgid = parsed };
    if (!argv[2][0] || !end || *end || !parsed || parsed > UINT32_MAX || hz <= 0
        || start_ticks(argv[2], &root.start_ticks) || (live_attach_mode && root.start_ticks != expected_ticks)) {
        fprintf(stderr, "cannot seed root PID/start-tick identity\n"); return 2;
    }
    uint8_t status[APPARMOR_HOOK_COUNT + 1];
    memset(status, 4, sizeof(status));
    struct instance in = {};
    struct reader reader = {};
    int failed = load(argv[1], argv[2], &root, hz, status, &in, &reader, boundary.fd >= 0);
    if (replay_marker && !failed && !reader_errors) {
        char path[64];
        snprintf(path, sizeof(path), "/proc/self/fd/%d", marker_fd);
        struct bpf_program *program = bpf_object__find_program_by_name(in.obj, "apparmor_replay_marker");
        LIBBPF_OPTS(bpf_uprobe_opts, opts, .func_name = "asb_replay_apply_marker");
        struct bpf_link *link = program && in.count < MAX_LINKS ? bpf_program__attach_uprobe_opts(program, root.tgid, path, 0, &opts) : NULL;
        if (!link || libbpf_get_error(link)) {
            failed = 1;
        } else in.links[in.count++] = link;
        program = bpf_object__find_program_by_name(in.obj, "apparmor_replay_launch");
        opts.func_name = "asb_replay_launch_marker";
        link = program && in.count < MAX_LINKS ? bpf_program__attach_uprobe_opts(program, root.tgid, path, 0, &opts) : NULL;
        if (!link || libbpf_get_error(link)) failed = 1;
        else in.links[in.count++] = link;
        program = bpf_object__find_program_by_name(in.obj, "apparmor_replay_parent_nonce");
        opts.func_name = "asb_replay_parent_nonce";
        link = program && in.count < MAX_LINKS ? bpf_program__attach_uprobe_opts(program, root.tgid, path, 0, &opts) : NULL;
        if (!link || libbpf_get_error(link)) failed = 1;
        else in.links[in.count++] = link;
        program = bpf_object__find_program_by_name(in.obj, "apparmor_replay_child");
        opts.func_name = "asb_replay_child_marker";
        link = program && in.count < MAX_LINKS ? bpf_program__attach_uprobe_opts(program, -1, path, 0, &opts) : NULL;
        if (!link || libbpf_get_error(link)) failed = 1;
        else in.links[in.count++] = link;
    }
    if (boundary.fd >= 0 && (failed || reader_errors)) {
        fprintf(stderr, "apparmor-core: boundary-capable collector failed to load\n");
        if (marker_fd >= 0) close(marker_fd);
        close_instance(&in); close(boundary.fd); return 1;
    }
    signal(SIGINT, halt); signal(SIGTERM, halt);
    struct target_receipt target = { root.tgid, live_attach_mode ? 1U : 0U, root.start_ticks, (uint64_t)hz };
    if (emit(1, &target, sizeof(target))) goto io_failure;
    for (size_t i = 0; i <= APPARMOR_HOOK_COUNT; i++) {
        struct receipt item = { .id = i, .status = status[i] };
        if (emit(4, &item, sizeof(item))) goto io_failure;
    }
    /* The controller must see all receipts before allowing the agent to run. */
    if (fflush(stdout)) goto io_failure;
    while (!failed && !stopping) {
        if (replay_marker && replay_marker_channel_health(boundary.fd)) {
            fprintf(stderr, "apparmor-core: replay marker control disconnected\n");
            reader_errors++; break;
        }
        if (!replay_marker && boundary.fd >= 0 && !boundary.closed && boundary_read(&boundary, &in, &reader)) {
            fprintf(stderr, "apparmor-core: boundary channel failed; attribution unavailable\n");
            reader_errors++; break;
        }
        int polled = ring_buffer__poll(in.ring, 100);
        if (polled < 0 && polled != -EINTR) { reader_errors++; break; }
        if (fflush(stdout)) { reader_errors++; break; }
        if (!replay_marker && boundary.fd >= 0 && (reader_errors ||
            (!boundary.closed && boundary_read(&boundary, &in, &reader)) ||
            boundary_ack(&boundary, &in, &reader))) {
            fprintf(stderr, "apparmor-core: boundary observation failed; attribution unavailable\n");
            reader_errors++; break;
        }
    }
    if (!replay_marker && boundary.fd >= 0 && boundary_incomplete(&boundary, stopping)) reader_errors++;
    struct final_v11 settled = settle(&in);
    struct final total = settled.integrity;
    if (failed) total.reader_truncations++;
    settled.integrity = total;
    if (emit(3, &settled, sizeof(settled)) || fflush(stdout)) goto io_failure;
    close_instance(&in);
    if (marker_fd >= 0) close(marker_fd);
    if (boundary.fd >= 0) close(boundary.fd);
    return failed || (boundary.fd >= 0 && (total.ring_drops || total.correlation_overflows ||
        total.unmatched_entries || total.lifecycle_gaps || total.reader_truncations)) ? 1 : 0;
io_failure:
    close_instance(&in);
    if (marker_fd >= 0) close(marker_fd);
    if (boundary.fd >= 0) close(boundary.fd);
    return 1;
}
