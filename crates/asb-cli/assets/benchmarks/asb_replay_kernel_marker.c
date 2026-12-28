/* Optional synchronous replay markers. The marker alone proves no ownership. */
#include <stdint.h>

__attribute__((visibility("default"), noinline))
void asb_replay_apply_marker(uint64_t attempt_hi, uint64_t attempt_lo,
                             uint64_t ordinal, uint64_t sequence, uint64_t phase)
{
    __asm__ volatile("" : : "r"(attempt_hi), "r"(attempt_lo), "r"(ordinal),
                     "r"(sequence), "r"(phase) : "memory");
}

/* A distinct symbol and payload keep launch observations separate from apply. */
__attribute__((visibility("default"), noinline))
void asb_replay_launch_marker(uint64_t attempt_hi, uint64_t attempt_lo,
                              uint64_t ordinal, uint64_t sequence,
                              uint64_t child_pid, uint64_t child_start_ticks)
{
    __asm__ volatile("" : : "r"(attempt_hi), "r"(attempt_lo), "r"(ordinal),
                     "r"(sequence), "r"(child_pid), "r"(child_start_ticks) : "memory");
}

__attribute__((visibility("default"), noinline))
void asb_replay_parent_nonce(uint64_t attempt_hi, uint64_t attempt_lo,
                             uint64_t ordinal, uint64_t sequence, uint64_t nonce)
{
    __asm__ volatile("" : : "r"(attempt_hi), "r"(attempt_lo), "r"(ordinal),
                     "r"(sequence), "r"(nonce) : "memory");
}

/* Emitted by the staged child immediately before its exec attempt. */
__attribute__((visibility("default"), noinline))
void asb_replay_child_marker(uint64_t attempt_hi, uint64_t attempt_lo,
                             uint64_t ordinal, uint64_t sequence, uint64_t nonce)
{
    __asm__ volatile("" : : "r"(attempt_hi), "r"(attempt_lo), "r"(ordinal),
                     "r"(sequence), "r"(nonce) : "memory");
}
