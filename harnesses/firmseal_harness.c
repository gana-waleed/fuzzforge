/*
 * firmseal_harness.c - fuzz FirmSeal's firmware-image parser and verifier.
 *
 * FirmSeal's attack surface is a firmware image: 64-byte header + payload +
 * HMAC tag, all attacker-controlled until the tag is checked. Two device
 * functions parse it:
 *
 *   fs_image_parse_header() - validates magic, version, reserved, flags and
 *                             the size-fits-the-slot rule (overflow-safe);
 *   fs_image_verify_buffer() - parse + exact-length check + HMAC compare.
 *
 * The harness feeds the fuzzer's bytes as a whole image to both, with a
 * fixed key (the key is a secret, not an input, so fuzzing it would be
 * meaningless) and a fixed slot size. These functions return a status code
 * for every rejection and must NEVER read out of bounds, overflow, or
 * invoke undefined behaviour - that is exactly what ASan/UBSan check.
 *
 * Builds for both FuzzForge and libFuzzer.
 */
#include <stddef.h>
#include <stdint.h>

#include "image.h"

/* A fixed, arbitrary 256-bit key. Its value does not matter: the harness
 * exercises parsing and the constant-time compare, not key recovery. */
static const uint8_t kKey[FS_IMAGE_KEY_SIZE] = {
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
    0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
    0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78,
    0x87, 0x96, 0xa5, 0xb4, 0xc3, 0xd2, 0xe1, 0xf0
};

/* A 16 KiB slot, matching the simulator; max_payload is slot minus header,
 * expressed so the parser's overflow-safe size check is exercised. */
#define HARNESS_SLOT_SIZE  (16u * 1024u)
#define HARNESS_MAX_PAYLOAD (HARNESS_SLOT_SIZE - FS_IMAGE_HEADER_SIZE)

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fs_image_header_t header;

    /* Path 1: header validation in isolation (needs 64 bytes). */
    if (size >= FS_IMAGE_HEADER_SIZE) {
        volatile fs_status_t header_status =
            fs_image_parse_header(data, HARNESS_MAX_PAYLOAD, &header);
        (void)header_status;
    }

    /* Path 2: full image verification (header + length + HMAC tag). */
    volatile fs_status_t status =
        fs_image_verify_buffer(kKey, data, size, HARNESS_MAX_PAYLOAD, &header);
    (void)status;
    return 0;
}
