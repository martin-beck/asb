#ifndef ASB_LIFECYCLE_MISSES_H
#define ASB_LIFECYCLE_MISSES_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>

/* Linux 5.12 appended recursion_misses immediately after run_cnt.  Describe
 * that stable UAPI suffix independently of distribution header versions;
 * kernels predating it return a shorter info length and fail closed. */
struct asb_bpf_prog_info_misses {
    unsigned char prefix[offsetof(struct bpf_prog_info, run_cnt) + sizeof(uint64_t)];
    __u64 recursion_misses;
} __attribute__((aligned(8)));

/* A missing program, unsupported kernel ABI, or unreadable count cannot
 * establish lifecycle completeness. Read after detach for the final receipt. */
static int lifecycle_misses(struct bpf_object *object, const char *const *names,
                            size_t count, uint64_t *misses)
{
    uint64_t sum = 0;
    if (!object || !names || !misses) return -1;
    for (size_t i = 0; i < count; i++) {
        struct bpf_program *program = bpf_object__find_program_by_name(object, names[i]);
        struct asb_bpf_prog_info_misses info = {};
        uint32_t length = sizeof(info);
        if (!program || bpf_program__fd(program) < 0 ||
            bpf_obj_get_info_by_fd(bpf_program__fd(program), &info, &length)) return -1;
        if (length < offsetof(struct asb_bpf_prog_info_misses, recursion_misses) + sizeof(info.recursion_misses) ||
            UINT64_MAX - sum < info.recursion_misses) return -1;
        sum += info.recursion_misses;
    }
    *misses = sum;
    return 0;
}
#endif
