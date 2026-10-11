/*
 * dict.h - dictionaries of "tokens": byte strings worth inserting into
 * inputs, such as keywords ("INPUT", "NAND"), magic numbers ("FSEL") or
 * separators ("->").
 *
 * Random bit flips almost never spell out a whole keyword, so a parser that
 * only accepts known keywords is nearly opaque to blind mutation. Inserting
 * whole tokens fixes that. Tokens come from two places:
 *   - a user file (-dict), in the AFL/libFuzzer format:
 *         # comment
 *         kw_input="INPUT"
 *         "\x46\x53\x45\x4c"
 *   - the target itself: constants it compares input against, recorded by
 *     the runtime's trace-cmp hooks (the "auto-dictionary").
 */
#ifndef FF_DICT_H
#define FF_DICT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define FF_DICT_TOKEN_MAX 128u /* longest token accepted from a file */

typedef struct {
    uint8_t *data;
    size_t len;
} ff_token_t;

typedef struct {
    ff_token_t *items;
    size_t count;
    size_t cap;
    size_t max_items; /* 0 = unlimited */
} ff_dict_t;

void ff_dict_init(ff_dict_t *dict, size_t max_items);
void ff_dict_free(ff_dict_t *dict);

/* Adds a copy of the token unless it is empty, too long, a duplicate or the
 * dictionary is full. Returns true if it was added. */
bool ff_dict_add(ff_dict_t *dict, const uint8_t *data, size_t len);
bool ff_dict_contains(const ff_dict_t *dict, const uint8_t *data, size_t len);

/*
 * Parses one dictionary line. Returns 1 and fills out/out_len for a token,
 * 0 for a blank or comment line, -1 for a malformed line. Supported escapes
 * inside the quotes: \\  \"  \xNN. out must hold FF_DICT_TOKEN_MAX bytes.
 */
int ff_dict_parse_line(const char *line, uint8_t *out, size_t *out_len);

/* Loads a whole file. Returns the number of tokens added, or -1 on error
 * (with a message in err, which includes the line number). */
int ff_dict_load_file(ff_dict_t *dict, const char *path, char *err, size_t err_len);

#endif /* FF_DICT_H */
