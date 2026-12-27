#include <assert.h>
#include <errno.h>
#include <linux/bpf.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>

static struct bpf_program *find_program(const struct bpf_object *, const char *);
static int program_fd(const struct bpf_program *);
static int program_info(int, void *, __u32 *);
#define bpf_object__find_program_by_name find_program
#define bpf_program__fd program_fd
#define bpf_obj_get_info_by_fd program_info
#include "lifecycle_misses.h"
#undef bpf_object__find_program_by_name
#undef bpf_program__fd
#undef bpf_obj_get_info_by_fd

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 15, 0)
static unsigned scenario;
static struct bpf_program *find_program(const struct bpf_object *obj, const char *name)
{
    (void)obj;
    if (scenario == 1 && name[0] == 'b') return NULL;
    return (struct bpf_program *)(uintptr_t)(name[0] == 'a' ? 1 : 2);
}
static int program_fd(const struct bpf_program *program)
{
    return scenario == 2 ? -1 : (int)(uintptr_t)program;
}
static int program_info(int fd, void *output, __u32 *length)
{
    struct bpf_prog_info *info = output;
    if (scenario == 3) { errno = EIO; return -1; }
    if (scenario == 4) *length = offsetof(struct bpf_prog_info, recursion_misses);
    if (scenario == 5) info->recursion_misses = fd == 1 ? UINT64_MAX : 1;
    if (scenario == 6) info->recursion_misses = fd == 1 ? 2 : 3;
    return 0;
}
int main(void)
{
    struct bpf_object *object = (struct bpf_object *)(uintptr_t)1;
    const char *names[] = { "a", "b" };
    uint64_t count = 99;
    assert(!lifecycle_misses(object, names, 2, &count) && count == 0);
    for (scenario = 1; scenario <= 5; scenario++) {
        count = 99;
        assert(lifecycle_misses(object, names, 2, &count) && count == 99);
    }
    scenario = 6;
    assert(!lifecycle_misses(object, names, 2, &count) && count == 5);
    assert(lifecycle_misses(NULL, names, 2, &count));
    assert(lifecycle_misses(object, NULL, 2, &count));
    assert(lifecycle_misses(object, names, 2, NULL));
    return 0;
}
#else
static struct bpf_program *find_program(const struct bpf_object *obj, const char *name)
{ (void)obj; (void)name; return (struct bpf_program *)(uintptr_t)1; }
static int program_fd(const struct bpf_program *program) { (void)program; return 1; }
static int program_info(int fd, void *output, __u32 *length)
{ (void)fd; (void)output; (void)length; return 0; }
int main(void)
{
    uint64_t count = 0;
    const char *names[] = { "a" };
    assert(lifecycle_misses((struct bpf_object *)(uintptr_t)1, names, 1, &count));
    return 0;
}
#endif
