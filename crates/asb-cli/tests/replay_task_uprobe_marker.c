/* Test-only marker; a production deployment must bind the inode and custody. */
#include <stdint.h>

__attribute__((visibility("default"), noinline))
void asb_replay_apply_marker(uint64_t attempt, uint64_t operation, uint64_t phase)
{
    __asm__ volatile("" : : "r"(attempt), "r"(operation), "r"(phase) : "memory");
}
