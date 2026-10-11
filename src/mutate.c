/*
 * mutate.c - the mutation operators. See mutate.h.
 *
 * Bounds discipline used in every function below:
 *   - positions are drawn with ff_rng_below(len) only after checking len;
 *   - multi-byte values need len >= width, and the position is drawn from
 *     [0, len - width], so pos + width <= len;
 *   - growth is limited to cap - len bytes.
 */
#include "mutate.h"

#include <string.h>

/* Values that sit on common boundaries: sign changes, power-of-two sizes,
 * and the limits of each integer width. Off-by-one and overflow bugs live
 * exactly at these values, so they are tried far more often than chance. */
static const int8_t ff_interesting8[] = { -128, -1, 0, 1, 16, 32, 64, 100, 127 };
static const int16_t ff_interesting16[] = { -32768, -129, 128, 255, 256, 512,
                                            1000, 1024, 4096, 32767 };
static const int32_t ff_interesting32[] = { (-2147483647 - 1), -100663046, -32769,
                                            32768, 65535, 65536, 100663045,
                                            2147483647 };

#define FF_COUNT_OF(array) (sizeof(array) / sizeof((array)[0]))

static const char *const ff_op_names[FF_MUT_COUNT] = {
    "bitflip",         "random_byte",     "arith8",        "arith16",
    "arith32",         "interesting8",    "interesting16", "interesting32",
    "delete_block",    "insert_block",    "duplicate_block", "overwrite_block",
    "dict_insert",     "dict_overwrite",  "auto_insert",   "auto_overwrite",
    "splice",
};

const char *ff_mut_op_name(ff_mut_op_t op)
{
    return (op < FF_MUT_COUNT) ? ff_op_names[op] : "?";
}

void ff_mutator_init(ff_mutator_t *m, ff_rng_t *rng, const ff_dict_t *user_dict,
                     const ff_dict_t *auto_dict)
{
    m->rng = rng;
    m->user_dict = user_dict;
    m->auto_dict = auto_dict;
    memset(m->last_ops, 0, sizeof m->last_ops);
}

/* ---- Helpers ---------------------------------------------------------- */

static size_t ff_pick(ff_mutator_t *m, size_t limit)
{
    return (size_t)ff_rng_below(m->rng, limit);
}

/* Block length in [1, limit], biased toward small blocks: small edits keep
 * most of the input's structure intact, large ones are tried occasionally. */
static size_t ff_block_len(ff_mutator_t *m, size_t limit)
{
    size_t max;

    switch (ff_pick(m, 4)) {
    case 0:
    case 1:  max = 8;    break;
    case 2:  max = 32;   break;
    default: max = ff_rng_chance(m->rng, 10) ? 1024 : 128; break;
    }
    if (max > limit) {
        max = limit;
    }
    return 1u + ff_pick(m, max);
}

/* Little-endian load/store of 1, 2 or 4 bytes, optionally byte-swapped so
 * big-endian fields (network order, many file formats) get mutated too. */
static uint32_t ff_load(const uint8_t *p, size_t width, int swap)
{
    uint32_t value = 0;
    size_t i;

    for (i = 0; i < width; i++) {
        size_t byte = swap ? (width - 1u - i) : i;
        value |= (uint32_t)p[byte] << (8u * i);
    }
    return value;
}

static void ff_store(uint8_t *p, size_t width, int swap, uint32_t value)
{
    size_t i;

    for (i = 0; i < width; i++) {
        size_t byte = swap ? (width - 1u - i) : i;
        p[byte] = (uint8_t)(value >> (8u * i));
    }
}

/* Opens a gap of gap_len bytes at pos (shifting the tail right). Caller
 * guarantees len + gap_len <= cap and pos <= len. */
static void ff_open_gap(uint8_t *buf, size_t len, size_t pos, size_t gap_len)
{
    memmove(buf + pos + gap_len, buf + pos, len - pos);
}

/* ---- The operators ---------------------------------------------------- */

static size_t ff_op_bitflip(ff_mutator_t *m, uint8_t *buf, size_t len)
{
    size_t bit;

    if (len == 0u) {
        return len;
    }
    bit = ff_pick(m, len * 8u);
    buf[bit / 8u] ^= (uint8_t)(1u << (bit % 8u));
    return len;
}

static size_t ff_op_random_byte(ff_mutator_t *m, uint8_t *buf, size_t len)
{
    size_t pos;

    if (len == 0u) {
        return len;
    }
    pos = ff_pick(m, len);
    /* XOR with 1..255 guarantees the byte actually changes. */
    buf[pos] ^= (uint8_t)(1u + ff_pick(m, 255));
    return len;
}

static size_t ff_op_arith(ff_mutator_t *m, uint8_t *buf, size_t len, size_t width)
{
    size_t pos;
    int swap;
    uint32_t value;
    uint32_t delta;

    if (len < width) {
        return len;
    }
    pos = ff_pick(m, len - width + 1u);
    swap = (width > 1u) && ff_rng_chance(m->rng, 50);
    value = ff_load(buf + pos, width, swap);
    delta = 1u + (uint32_t)ff_pick(m, FF_ARITH_MAX);
    /* Unsigned wrap-around is well defined, so no overflow concerns. */
    value = ff_rng_chance(m->rng, 50) ? value + delta : value - delta;
    ff_store(buf + pos, width, swap, value);
    return len;
}

static size_t ff_op_interesting(ff_mutator_t *m, uint8_t *buf, size_t len, size_t width)
{
    size_t pos;
    uint32_t value;
    int swap;

    if (len < width) {
        return len;
    }
    pos = ff_pick(m, len - width + 1u);
    /* Wider fields also get the narrower lists (AFL does the same):
     * 0 or 255 are interesting in a 32-bit length field too. */
    if (width == 1u) {
        value = (uint32_t)(int32_t)ff_interesting8[ff_pick(m, FF_COUNT_OF(ff_interesting8))];
    } else if (width == 2u || ff_rng_chance(m->rng, 50)) {
        size_t n8 = FF_COUNT_OF(ff_interesting8);
        size_t pick = ff_pick(m, n8 + FF_COUNT_OF(ff_interesting16));
        value = pick < n8 ? (uint32_t)(int32_t)ff_interesting8[pick]
                          : (uint32_t)(int32_t)ff_interesting16[pick - n8];
    } else {
        value = (uint32_t)ff_interesting32[ff_pick(m, FF_COUNT_OF(ff_interesting32))];
    }
    swap = (width > 1u) && ff_rng_chance(m->rng, 50);
    ff_store(buf + pos, width, swap, value);
    return len;
}

static size_t ff_op_delete_block(ff_mutator_t *m, uint8_t *buf, size_t len)
{
    size_t del_len;
    size_t pos;

    if (len < 2u) {
        return len; /* never produce an empty input this way */
    }
    del_len = ff_block_len(m, len - 1u);
    pos = ff_pick(m, len - del_len + 1u);
    memmove(buf + pos, buf + pos + del_len, len - pos - del_len);
    return len - del_len;
}

/* Insert random bytes, or (half the time) one repeated byte: runs of the
 * same value are how many formats spell padding and fill. */
static size_t ff_op_insert_block(ff_mutator_t *m, uint8_t *buf, size_t len, size_t cap)
{
    size_t ins_len;
    size_t pos;
    size_t i;

    if (len >= cap) {
        return len;
    }
    ins_len = ff_block_len(m, cap - len);
    pos = ff_pick(m, len + 1u);
    ff_open_gap(buf, len, pos, ins_len);
    if (ff_rng_chance(m->rng, 50)) {
        memset(buf + pos, (int)ff_pick(m, 256), ins_len);
    } else {
        for (i = 0; i < ins_len; i++) {
            buf[pos + i] = (uint8_t)ff_pick(m, 256);
        }
    }
    return len + ins_len;
}

/* Copy an existing chunk of the input and insert the copy elsewhere:
 * repeating a record is a cheap way to exercise loops and counters. */
static size_t ff_op_duplicate_block(ff_mutator_t *m, uint8_t *buf, size_t len, size_t cap)
{
    size_t copy_len;
    size_t from;
    size_t to;

    if (len == 0u || len >= cap) {
        return len;
    }
    copy_len = ff_block_len(m, len < cap - len ? len : cap - len);
    from = ff_pick(m, len - copy_len + 1u);
    to = ff_pick(m, len + 1u);
    ff_open_gap(buf, len, to, copy_len);
    /* After opening the gap, the source may have moved right by copy_len
     * (if it started at or after the gap) or straddle it. Copy from the
     * shifted position byte by byte so overlap is handled correctly. */
    if (from >= to) {
        memmove(buf + to, buf + from + copy_len, copy_len);
    } else if (from + copy_len <= to) {
        memmove(buf + to, buf + from, copy_len);
    } else {
        /* Source straddles the gap: its first part is before 'to', the
         * rest was shifted to after the gap. */
        size_t head = to - from;
        memmove(buf + to, buf + from, head);
        memmove(buf + to + head, buf + to + copy_len, copy_len - head);
    }
    return len + copy_len;
}

/* Overwrite a chunk with another chunk of the same input, or fill it with
 * one byte value. Keeps the length, changes structure. */
static size_t ff_op_overwrite_block(ff_mutator_t *m, uint8_t *buf, size_t len)
{
    size_t copy_len;
    size_t from;
    size_t to;

    if (len < 2u) {
        return len;
    }
    copy_len = ff_block_len(m, len - 1u);
    from = ff_pick(m, len - copy_len + 1u);
    to = ff_pick(m, len - copy_len + 1u);
    if (ff_rng_chance(m->rng, 75)) {
        memmove(buf + to, buf + from, copy_len);
    } else {
        memset(buf + to, (int)ff_pick(m, 256), copy_len);
    }
    return len;
}

static const ff_token_t *ff_random_token(ff_mutator_t *m, const ff_dict_t *dict)
{
    if (dict == NULL || dict->count == 0u) {
        return NULL;
    }
    return &dict->items[ff_pick(m, dict->count)];
}

static size_t ff_op_token_insert(ff_mutator_t *m, const ff_dict_t *dict, uint8_t *buf,
                                 size_t len, size_t cap)
{
    const ff_token_t *token = ff_random_token(m, dict);
    size_t pos;

    if (token == NULL || token->len > cap - len) {
        return len;
    }
    pos = ff_pick(m, len + 1u);
    ff_open_gap(buf, len, pos, token->len);
    memcpy(buf + pos, token->data, token->len);
    return len + token->len;
}

static size_t ff_op_token_overwrite(ff_mutator_t *m, const ff_dict_t *dict, uint8_t *buf,
                                    size_t len)
{
    const ff_token_t *token = ff_random_token(m, dict);
    size_t pos;

    if (token == NULL || token->len > len) {
        return len;
    }
    pos = ff_pick(m, len - token->len + 1u);
    memcpy(buf + pos, token->data, token->len);
    return len;
}

size_t ff_mutate_one(ff_mutator_t *m, ff_mut_op_t op, uint8_t *buf, size_t len, size_t cap)
{
    if (len > cap) {
        len = cap; /* defensive: never trust a length beyond the buffer */
    }
    switch (op) {
    case FF_MUT_BITFLIP:         return ff_op_bitflip(m, buf, len);
    case FF_MUT_RANDOM_BYTE:     return ff_op_random_byte(m, buf, len);
    case FF_MUT_ARITH8:          return ff_op_arith(m, buf, len, 1);
    case FF_MUT_ARITH16:         return ff_op_arith(m, buf, len, 2);
    case FF_MUT_ARITH32:         return ff_op_arith(m, buf, len, 4);
    case FF_MUT_INTERESTING8:    return ff_op_interesting(m, buf, len, 1);
    case FF_MUT_INTERESTING16:   return ff_op_interesting(m, buf, len, 2);
    case FF_MUT_INTERESTING32:   return ff_op_interesting(m, buf, len, 4);
    case FF_MUT_DELETE_BLOCK:    return ff_op_delete_block(m, buf, len);
    case FF_MUT_INSERT_BLOCK:    return ff_op_insert_block(m, buf, len, cap);
    case FF_MUT_DUPLICATE_BLOCK: return ff_op_duplicate_block(m, buf, len, cap);
    case FF_MUT_OVERWRITE_BLOCK: return ff_op_overwrite_block(m, buf, len);
    case FF_MUT_DICT_INSERT:     return ff_op_token_insert(m, m->user_dict, buf, len, cap);
    case FF_MUT_DICT_OVERWRITE:  return ff_op_token_overwrite(m, m->user_dict, buf, len);
    case FF_MUT_AUTO_INSERT:     return ff_op_token_insert(m, m->auto_dict, buf, len, cap);
    case FF_MUT_AUTO_OVERWRITE:  return ff_op_token_overwrite(m, m->auto_dict, buf, len);
    case FF_MUT_SPLICE:
    case FF_MUT_COUNT:
        break;
    }
    return len;
}

/* Operators havoc may choose from. Dictionary operators are only listed
 * when their dictionary has tokens, so no draw is wasted on a no-op. */
static size_t ff_havoc_ops(const ff_mutator_t *m, ff_mut_op_t *ops)
{
    size_t n = 0;
    int op;

    for (op = FF_MUT_BITFLIP; op <= FF_MUT_OVERWRITE_BLOCK; op++) {
        ops[n++] = (ff_mut_op_t)op;
    }
    if (m->user_dict != NULL && m->user_dict->count != 0u) {
        /* Listed twice: when a user wrote a dictionary, use it a lot. */
        ops[n++] = FF_MUT_DICT_INSERT;
        ops[n++] = FF_MUT_DICT_OVERWRITE;
        ops[n++] = FF_MUT_DICT_INSERT;
        ops[n++] = FF_MUT_DICT_OVERWRITE;
    }
    if (m->auto_dict != NULL && m->auto_dict->count != 0u) {
        ops[n++] = FF_MUT_AUTO_INSERT;
        ops[n++] = FF_MUT_AUTO_OVERWRITE;
    }
    return n;
}

size_t ff_mutate_havoc(ff_mutator_t *m, uint8_t *buf, size_t len, size_t cap)
{
    ff_mut_op_t ops[FF_MUT_COUNT + 4];
    size_t op_count = ff_havoc_ops(m, ops);
    /* Stack depth 2, 4, ... 64 with equal probability per power of two:
     * mostly shallow edits, sometimes heavy ones. */
    size_t stack = (size_t)1u << (1u + ff_pick(m, 6));
    size_t i;

    memset(m->last_ops, 0, sizeof m->last_ops);
    for (i = 0; i < stack; i++) {
        ff_mut_op_t op = ops[ff_pick(m, op_count)];
        size_t new_len = ff_mutate_one(m, op, buf, len, cap);
        m->last_ops[op]++;
        len = new_len;
    }
    if (len == 0u && cap > 0u) {
        buf[0] = (uint8_t)ff_pick(m, 256); /* keep at least one byte */
        len = 1;
    }
    return len;
}

size_t ff_mutate_splice(ff_mutator_t *m, uint8_t *buf, size_t len, size_t cap,
                        const uint8_t *other, size_t other_len)
{
    size_t keep;
    size_t from;
    size_t tail;

    memset(m->last_ops, 0, sizeof m->last_ops);
    if (len > cap) {
        len = cap;
    }
    if (len < 2u || other_len < 2u) {
        return len;
    }
    keep = 1u + ff_pick(m, len - 1u);        /* prefix of buf: 1..len-1 */
    from = 1u + ff_pick(m, other_len - 1u);  /* tail of other starts here */
    tail = other_len - from;
    if (tail > cap - keep) {
        tail = cap - keep;
    }
    memcpy(buf + keep, other + from, tail);
    m->last_ops[FF_MUT_SPLICE] = 1;
    return keep + tail;
}
