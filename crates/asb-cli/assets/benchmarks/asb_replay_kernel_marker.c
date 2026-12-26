/* Optional synchronous replay markers. The marker alone proves no ownership. */
#include <stdint.h>

__attribute__((visibility("default"), noinline))
void asb_replay_apply_marker(uint64_t attempt_hi, uint64_t attempt_lo,
                             uint64_t ordinal, uint64_t sequence, uint64_t phase)
{
    __asm__ volatile("" : : "r"(attempt_hi), "r"(attempt_lo), "r"(ordinal),
                     "r"(sequence), "r"(phase) : "memory");
}
