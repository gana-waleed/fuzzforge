/*
 * maze.c - a deliberately buggy demo target with the bug hidden behind a
 * "maze" of checks, to show the difference coverage guidance makes.
 *
 * The input is a tiny container format:
 *
 *   offset  size  field     rule
 *   ------  ----  --------  ---------------------------------------------
 *        0     4  magic     must be "MAZE"
 *        4     1  version   must be 2
 *        5     1  type      0 = NOTE, 1 = PATH, 2 = COPY
 *        6     2  length    little-endian body length; must fit in the
 *                           bytes that follow (length <= size - 9)
 *        8     1  checksum  XOR of the 'length' body bytes, must match
 *        9   len  body      the firmware "payload", 'length' bytes
 *
 * Every check is written so that PASSING it reaches a new branch - a new
 * edge in the control-flow graph. That is deliberate and is the whole
 * lesson: the checks form a staircase of coverage. A coverage-guided
 * fuzzer is rewarded for getting the magic's first byte right, keeps that
 * input, then the second byte, and so on, climbing one branch at a time
 * (~256 tries per byte). A blind fuzzer gets no such signal: it must land
 * every field correct in one input at once - about 1 in 2^56 for the
 * header alone - so it never arrives. The magic is checked BYTE BY BYTE
 * for exactly this reason; a single memcmp would be one opaque branch that
 * only the auto-dictionary (or an input-to-state "cmplog" fuzzer, which
 * FuzzForge does not yet do) could crack.
 *
 * The length is a bounds field: NOTE and PATH check it against the bytes
 * actually present (length <= size - 9) before reading the body, the way a
 * careful parser must.
 *
 * The bug: the COPY path FORGETS that bounds check. It stages 'length'
 * bytes into a fixed 16-byte stack buffer, trusting the length field
 * completely - a classic stack buffer overflow, and a very common one:
 * one code path that skipped the validation its siblings do. It fires once
 * the header is valid and the record is a COPY with length > 16, so a tiny
 * 9-byte input (no body at all) with length = 255 is enough.
 *
 * This file is intentionally vulnerable. It is a fuzzing demo target, never
 * used in production.
 */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

enum {
    MAZE_HEADER_SIZE = 9,
    MAZE_TYPE_NOTE = 0,
    MAZE_TYPE_PATH = 1,
    MAZE_TYPE_COPY = 2
};

static uint8_t maze_checksum(const uint8_t *body, uint16_t len)
{
    uint8_t sum = 0;
    uint16_t i;

    for (i = 0; i < len; i++) {
        sum ^= body[i];
    }
    return sum;
}

/* COPY record: copy the whole body into a fixed scratch buffer (think
 * "stage the payload into a RAM window"). The bug is here: the body length
 * is trusted against a 16-byte buffer it may not fit. */
static volatile int maze_sink; /* keeps the copy from being optimised away */

/* Stage 'length' bytes of the record into a fixed scratch window (think
 * "copy the payload into a RAM staging area before applying it").
 *
 * BUG: unlike NOTE and PATH, this path never checks 'length' - neither
 * against the bytes present nor against sizeof scratch. For length > 16
 * the loop writes past scratch[] on the stack. A byte loop (not memcpy)
 * with an observable side effect means every store really happens, so ASan
 * reports the stack-buffer-overflow on the first out-of-bounds write. */
static int maze_handle_copy(uint16_t length, uint8_t fill)
{
    uint8_t scratch[16];
    uint16_t i;
    int sum = 0;

    for (i = 0; i < length; i++) {
        scratch[i] = fill;
        sum += scratch[i];
    }
    maze_sink = sum;
    return sum;
}

/* PATH record: a sequence of moves; a wrong move code is just ignored.
 * Present so there is more than one branch past the header. */
static int maze_handle_path(const uint8_t *body, uint16_t len)
{
    int x = 0;
    int y = 0;
    uint16_t i;

    for (i = 0; i < len; i++) {
        switch (body[i]) {
        case 'N': y++; break;
        case 'S': y--; break;
        case 'E': x++; break;
        case 'W': x--; break;
        default: break;
        }
    }
    return x * 31 + y;
}

/* The parser. Returns 0 on a well-formed record, negative on any rejection.
 * Every early return is one edge the fuzzer can discover and build on. */
static int maze_parse(const uint8_t *data, size_t size)
{
    static const uint8_t magic[4] = { 'M', 'A', 'Z', 'E' };
    uint16_t available;
    uint16_t length;
    uint8_t type;

    if (size < MAZE_HEADER_SIZE) {
        return -1;
    }
    /* Magic, one byte at a time: each correct byte is a new edge. */
    if (data[0] != magic[0]) {
        return -2;
    }
    if (data[1] != magic[1]) {
        return -3;
    }
    if (data[2] != magic[2]) {
        return -4;
    }
    if (data[3] != magic[3]) {
        return -5;
    }
    if (data[4] != 2u) {
        return -6; /* version */
    }
    type = data[5];
    if (type > MAZE_TYPE_COPY) {
        return -7;
    }
    /* Header checksum: XOR of the format-identifying prefix (magic +
     * version). Like an IPv4-style header checksum, it protects the header
     * fields, not the payload, so a corrupted "MAZE" identity is caught
     * before anything trusts the record. Once the prefix is correct this
     * is a fixed value, which is why a coverage-guided fuzzer can satisfy
     * it; a checksum or MAC over the whole body could not be satisfied
     * without input-to-state ("cmplog") reasoning - see FirmSeal's HMAC,
     * which this fuzzer therefore cannot forge. */
    if (data[8] != maze_checksum(data, 5)) {
        return -8; /* checksum */
    }
    available = (uint16_t)(size - MAZE_HEADER_SIZE);
    length = (uint16_t)(data[6] | (data[7] << 8));

    switch (type) {
    case MAZE_TYPE_NOTE:
        return 0;
    case MAZE_TYPE_PATH:
        /* Careful path: bounds-check length before reading the body. */
        if (length > available) {
            return -9; /* truncated: the length field lies about the body */
        }
        return maze_handle_path(data + MAZE_HEADER_SIZE, length);
    case MAZE_TYPE_COPY:
        /* BUGGY path: no bounds check at all (see maze_handle_copy). */
        return maze_handle_copy(length, data[5]);
    default:
        return -10;
    }
}

/* libFuzzer-compatible entry point: builds for both FuzzForge and libFuzzer. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    maze_parse(data, size);
    return 0;
}
