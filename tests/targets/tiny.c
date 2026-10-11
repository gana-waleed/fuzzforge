/*
 * tiny.c - a minimal instrumented target for the fork-server round-trip
 * test. Three distinct, easy-to-reach behaviours so the test can assert
 * coverage changes, a crash, and a hang:
 *
 *   input starts with 'A'  -> takes an extra branch (new coverage)
 *   input starts with "BUG" -> NULL dereference (a crash)
 *   input starts with "HANG" -> infinite loop (a timeout)
 *
 * Everything else returns cleanly.
 */
#include <stddef.h>
#include <stdint.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size >= 3 && data[0] == 'B' && data[1] == 'U' && data[2] == 'G') {
        volatile int *p = NULL;
        return *p; /* deliberate NULL dereference */
    }
    if (size >= 4 && data[0] == 'H' && data[1] == 'A' && data[2] == 'N' && data[3] == 'G') {
        for (;;) {
            /* spin forever: the executor must time this out and kill it */
        }
    }
    if (size >= 1 && data[0] == 'A') {
        volatile int extra = 1; /* a branch only 'A' inputs reach */
        return extra;
    }
    return 0;
}
