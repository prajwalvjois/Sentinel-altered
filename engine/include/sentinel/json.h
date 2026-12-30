/* json.h - a deliberately small JSON value type, parser and serializer.
 *
 * AUXILIARY infrastructure: it lets the engine talk to the web UI. It is not
 * one of the graded data structures.
 *
 * Ownership: a Json tree owns its children. json_push and json_set take
 * ownership of the value passed in; json_get and json_at return borrowed
 * pointers. Free a tree once, at its root, with json_free. */
#ifndef SENTINEL_JSON_H
#define SENTINEL_JSON_H

#include "sentinel/util.h"

typedef enum { JSON_NULL, JSON_BOOL, JSON_NUMBER, JSON_STRING, JSON_ARRAY, JSON_OBJECT } JsonType;

typedef struct Json {
    JsonType type;
    bool boolean;
    double number;
    char *string;        /* strings, and parsed numbers as text */
    struct Json **items; /* array elements or object values */
    char **keys;         /* object keys, sorted, parallel to items */
    int len, cap;
} Json;

Json *json_null(void);
Json *json_bool(bool b);
Json *json_num(double n);
Json *json_str(const char *s);
Json *json_strf(const char *fmt, ...) PRINTF_LIKE(1, 2);
Json *json_array(void);
Json *json_object(void);
Json *json_clone(const Json *j);
void json_free(Json *j);

void json_push(Json *array, Json *value);
void json_set(Json *object, const char *key, Json *value); /* replaces */

/* Shorthand for the common cases. */
void json_set_num(Json *object, const char *key, double n);
void json_set_str(Json *object, const char *key, const char *s);
void json_set_bool(Json *object, const char *key, bool b);

/* Lookups never return NULL: a missing key, index or container (NULL) gives a
 * JSON null. */
const Json *json_get(const Json *object, const char *key);
const Json *json_at(const Json *array, int index);
bool json_has(const Json *object, const char *key);

/* Typed reads with defaults, convenient for command arguments. Numbers can be
 * read as text and numeric text as numbers, as query strings need that. */
const char *json_get_str(const Json *object, const char *key, const char *def);
double json_get_num(const Json *object, const char *key, double def);
int json_get_int(const Json *object, const char *key, int def);
bool json_get_bool(const Json *object, const char *key, bool def);

void json_write(const Json *j, StrBuf *out);
char *json_dump(const Json *j); /* caller frees with x_free */

/* Returns NULL and fills err on malformed input. */
Json *json_parse(const char *text, char *err, size_t err_size);

#endif
