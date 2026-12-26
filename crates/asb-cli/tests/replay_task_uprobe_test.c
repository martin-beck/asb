/* Test-only same-process uprobe fixture; does not qualify supervisor custody. */
#define _GNU_SOURCE
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <dlfcn.h>
#include <pthread.h>
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <link.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

struct marker { uint64_t attempt_hi, attempt_lo, ordinal, operation, phase, generation, leader_generation, monotonic_ns; uint32_t pid, tid; };
static uint32_t expected_tid;
static unsigned seen;
static uint64_t expected_ticks, expected_leader_ticks;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t changed = PTHREAD_COND_INITIALIZER;
static int worker_ready, worker_release;
static void (*invoke)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
static uint64_t start_ticks(uint32_t tid)
{
    char path[80], data[4096];
    snprintf(path,sizeof(path),"/proc/%u/stat",tid);
    FILE *file=fopen(path,"r");
    if (!file) return 0;
    if (!fgets(data,sizeof(data),file)) { fclose(file); return 0; }
    fclose(file);
    char *tail=strrchr(data,')');
    if (!tail || tail[1]!=' ') return 0;
    char *save=NULL, *field=strtok_r(tail+2," ",&save);
    for (int index=3;field && index<22;index++) field=strtok_r(NULL," ",&save);
    if (!field) return 0;
    char *end=NULL; errno=0; unsigned long long value=strtoull(field,&end,10);
    return errno || end==field || (*end && *end!='\n') ? 0 : value;
}
static int receive(void *context, void *data, size_t size)
{
    (void)context;
    if (size != sizeof(struct marker)) return -1;
    struct marker *event = data;
    if (event->attempt_hi != 42 || event->attempt_lo != 43 || event->ordinal != 4 ||
        event->operation != 7 || event->phase != (seen ? 99U : 1U) ||
        event->pid != (uint32_t)getpid() || event->tid != expected_tid ||
        !event->generation || !event->leader_generation || !event->monotonic_ns) return -1;
    long hz=sysconf(_SC_CLK_TCK);
    if (hz <= 0 || event->generation / (1000000000ULL / (uint64_t)hz) != expected_ticks ||
        event->leader_generation / (1000000000ULL / (uint64_t)hz) != expected_leader_ticks) return -1;
    seen++;
    return 0;
}
static void *worker(void *unused)
{
    (void)unused;
    expected_tid = (uint32_t)syscall(SYS_gettid);
    invoke(42, 43, 4, 7, 1);
    pthread_mutex_lock(&lock);worker_ready=1;pthread_cond_signal(&changed);
    while (!worker_release) pthread_cond_wait(&changed,&lock);
    pthread_mutex_unlock(&lock);
    return NULL;
}
int main(int argc, char **argv)
{
    if (argc != 3) return 2;
    int result=0, marker_fd=open(argv[2],O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    struct stat expected, loaded;
    if (marker_fd<0 || fstat(marker_fd,&expected) || !S_ISREG(expected.st_mode)) return 3;
    char fdpath[64];snprintf(fdpath,sizeof(fdpath),"/proc/self/fd/%d",marker_fd);
    void *library = dlopen(fdpath, RTLD_NOW | RTLD_LOCAL);
    if (!library || !(invoke = dlsym(library, "asb_replay_apply_marker"))) { close(marker_fd);return 3; }
    Dl_info info;
    if (!dladdr((void *)invoke,&info) || stat(info.dli_fname,&loaded) ||
        expected.st_dev != loaded.st_dev || expected.st_ino != loaded.st_ino) { result=3;goto cleanup_library; }
    struct bpf_object *object = bpf_object__open_file(argv[1], NULL);
    if (!object || libbpf_get_error(object)) { result=4;goto cleanup_library; }
    if (bpf_object__load(object)) { fprintf(stderr, "BPF load unavailable\n");result=5;goto cleanup_object; }
    struct bpf_program *program = bpf_object__find_program_by_name(object, "replay_marker");
    LIBBPF_OPTS(bpf_uprobe_opts, opts, .func_name = "asb_replay_apply_marker");
    struct bpf_link *link = bpf_program__attach_uprobe_opts(program, getpid(), fdpath, 0, &opts);
    if (!link || libbpf_get_error(link)) { result=6;goto cleanup_object; }
    struct ring_buffer *ring = ring_buffer__new(bpf_object__find_map_fd_by_name(object, "events"), receive, NULL, NULL);
    if (!ring) { result=7;goto cleanup_link; }
    if (getenv("ASB_TEST_INTERRUPT")) raise(SIGTERM);
    pthread_t thread;
    if (pthread_create(&thread, NULL, worker, NULL)) { result=8;goto cleanup_ring; }
    pthread_mutex_lock(&lock);
    struct timespec deadline;clock_gettime(CLOCK_REALTIME,&deadline);deadline.tv_sec += 2;
    while (!worker_ready) {
        if (pthread_cond_timedwait(&changed,&lock,&deadline) == ETIMEDOUT) {
            worker_release=1;pthread_cond_signal(&changed);pthread_mutex_unlock(&lock);
            result=8;goto cleanup_ring;
        }
    }
    pthread_mutex_unlock(&lock);
    expected_ticks=start_ticks(expected_tid);expected_leader_ticks=start_ticks(getpid());
    int observed=ring_buffer__poll(ring,1000);
    pthread_mutex_lock(&lock);worker_release=1;pthread_cond_signal(&changed);pthread_mutex_unlock(&lock);
    clock_gettime(CLOCK_REALTIME,&deadline);deadline.tv_sec += 2;
    if (pthread_timedjoin_np(thread,NULL,&deadline)) { result=8;goto cleanup_ring; }
    if (!expected_ticks || !expected_leader_ticks || observed < 0 || seen != 1) { result=9;goto cleanup_ring; }
    pid_t child = fork();
    if (child < 0) { result=11;goto cleanup_ring; }
    if (!child) { invoke(42, 43, 4, 7, 1); _exit(0); }
    int status;
    pid_t waited=0;
    for (int i=0;i<100 && !waited;i++) { waited=waitpid(child,&status,WNOHANG); if (!waited) usleep(10000); }
    if (waited != child) {
        kill(child,SIGKILL);waited=0;
        for (int i=0;i<100 && !waited;i++) { waited=waitpid(child,&status,WNOHANG);if(!waited)usleep(10000); }
        if(waited!=child)fprintf(stderr,"child cleanup unconfirmed\n");
        result=12;goto cleanup_ring;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status)) { result=12;goto cleanup_ring; }
    if (ring_buffer__poll(ring, 100) < 0 || seen != 1) { result=13;goto cleanup_ring; }
    expected_tid = (uint32_t)syscall(SYS_gettid);
    expected_ticks=expected_leader_ticks=start_ticks(getpid());
    invoke(42, 43, 4, 7, 99);
    if (ring_buffer__poll(ring, 1000) < 0 || seen != 2) { result=14;goto cleanup_ring; }
    uint32_t zero = 0; uint64_t drops = 0;
    if (bpf_map_lookup_elem(bpf_object__find_map_fd_by_name(object, "drops"), &zero, &drops) || drops) { result=10;goto cleanup_ring; }
    for (unsigned i=0;i<1000;i++) invoke(42,43,4,7,99);
    if (bpf_map_lookup_elem(bpf_object__find_map_fd_by_name(object, "drops"), &zero, &drops) || !drops) { result=15;goto cleanup_ring; }
    puts("kernel-observed marker matched calling thread; child excluded; malformed phase captured as untrusted input; custody unverified");
cleanup_ring: ring_buffer__free(ring);
cleanup_link: bpf_link__destroy(link);
cleanup_object: bpf_object__close(object);
cleanup_library: dlclose(library);close(marker_fd);
    return result;
}
