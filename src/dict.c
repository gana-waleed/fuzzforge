/*
 * dict.c - token dictionaries. See dict.h.
 */
#include "dict.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "util.h"

void ff_dict_init(ff_dict_t *dict, size_t max_items)
{
    dict->items = NULL;
    dict->count = 0;
    dict->cap = 0;
    dict->max_items = max_items;
}

void ff_dict_free(ff_dict_t *dict)
{
    size_t i;

    for (i = 0; i < dict->count; i++) {
        free(dict->items[i].data);
    }
    free(dict->items);
    dict->items = NULL;
    dict->count = dict->cap = 0;
}

bool ff_dict_contains(const ff_dict_t *dict, const uint8_t *data, size_t len)
{
    size_t i;

    /* Linear search: dictionaries hold at most a few hundred tokens and
     * this only runs when a token is added, never per execution. */
    for (i = 0; i < dict->count; i++) {
        if (dict->items[i].len == len && memcmp(dict->items[i].data, data, len) == 0) {
            return true;
        }
    }
    return false;
}

bool ff_dict_add(ff_dict_t *dict, const uint8_t *data, size_t len)
{
    ff_token_t *token;

    if (len == 0u || len > FF_DICT_TOKEN_MAX) {
        return false;
    }
    if (dict->max_items != 0u && dict->count >= dict->max_items) {
        return false;
    }
    if (ff_dict_contains(dict, data, len)) {
        return false;
    }
    if (dict->count == dict->cap) {
        dict->cap = dict->cap != 0u ? dict->cap * 2u : 32u;
        dict->items = ff_xrealloc(dict->items, dict->cap * sizeof *dict->items);
    }
    token = &dict->items[dict->count++];
    token->data = ff_xmalloc(len);
    memcpy(token->data, data, len);
    token->len = len;
    return true;
}

static int ff_hex_digit(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

static const char *ff_skip_spaces(const char *p)
{
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
        p++;
    }
    return p;
}

int ff_dict_parse_line(const char *line, uint8_t *out, size_t *out_len)
{
    const char *p = ff_skip_spaces(line);
    size_t len = 0;

    if (*p == '\0' || *p == '#') {
        return 0;
    }
    /* An optional name before '=' (kw_and="AND") is only a label. */
    if (*p != '"') {
        const char *equals = strchr(p, '=');
        if (equals == NULL) {
            return -1;
        }
        p = ff_skip_spaces(equals + 1);
        if (*p != '"') {
            return -1;
        }
    }
    p++; /* opening quote */
    while (*p != '"') {
        int byte;

        if (*p == '\0' || len >= FF_DICT_TOKEN_MAX) {
            return -1; /* unterminated or too long */
        }
        if (*p != '\\') {
            byte = (unsigned char)*p++;
        } else if (p[1] == '\\' || p[1] == '"') {
            byte = (unsigned char)p[1];
            p += 2;
        } else if (p[1] == 'x' && ff_hex_digit(p[2]) >= 0 && ff_hex_digit(p[3]) >= 0) {
            byte = ff_hex_digit(p[2]) * 16 + ff_hex_digit(p[3]);
            p += 4;
        } else {
            return -1; /* unknown escape */
        }
        out[len++] = (uint8_t)byte;
    }
    p = ff_skip_spaces(p + 1);
    if (*p != '\0' && *p != '#') {
        return -1; /* junk after the closing quote */
    }
    if (len == 0u) {
        return -1;
    }
    *out_len = len;
    return 1;
}

int ff_dict_load_file(ff_dict_t *dict, const char *path, char *err, size_t err_len)
{
    FILE *file = fopen(path, "r");
    char line[1024];
    uint8_t token[FF_DICT_TOKEN_MAX];
    size_t token_len = 0;
    int line_number = 0;
    int added = 0;

    if (file == NULL) {
        snprintf(err, err_len, "cannot open dictionary '%s'", path);
        return -1;
    }
    while (fgets(line, sizeof line, file) != NULL) {
        int result;

        line_number++;
        result = ff_dict_parse_line(line, token, &token_len);
        if (result < 0) {
            snprintf(err, err_len, "%s:%d: malformed dictionary line", path, line_number);
            fclose(file);
            return -1;
        }
        if (result == 1 && ff_dict_add(dict, token, token_len)) {
            added++;
        }
    }
    fclose(file);
    return added;
}
