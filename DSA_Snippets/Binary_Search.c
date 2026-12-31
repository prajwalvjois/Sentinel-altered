// ============================================================
// ALGORITHM: BINARY SEARCH (SORTED KEYS)
// ============================================================
// Original source: engine/src/json.c
// Functions: find_key, json_set, json_get
//
// Finds a key in a sorted array, or the position where it belongs. json_set
// uses that position to insert and keep the array sorted.
// In Sentinel: the keys of the JSON objects sent to the web page.
// Complexity: search O(log n) key comparisons; insert O(log n) + O(n) shift.
//
// The code below is copied unchanged from the project; only comments and
// the layout around it differ.

#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// ============================================================
// SUPPORTING CODE (needed to compile this file on its own)
// ============================================================
// ---- copied from engine/src/util.c
static long g_live_blocks = 0;

static void *check(void *p) {
    if (!p) {
        fprintf(stderr, "sentinel: out of memory\n");
        exit(70);
    }
    return p;
}

void *x_malloc(size_t bytes) {
    void *p = check(malloc(bytes ? bytes : 1));
    ++g_live_blocks;
    return p;
}

void *x_realloc(void *p, size_t bytes) {
    if (!p) return x_malloc(bytes);
    return check(realloc(p, bytes ? bytes : 1));
}

char *x_strdup(const char *s) {
    size_t n = strlen(s) + 1;
    return memcpy(x_malloc(n), s, n);
}

void x_free(void *p) {
    if (!p) return;
    --g_live_blocks;
    free(p);
}

// ---- copied from engine/include/sentinel/json.h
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

// ---- copied from engine/src/json.c
static const Json k_null = {.type = JSON_NULL};

// Function: json_free (Delete a Tree)
void json_free(Json *j) {
    if (!j) return;
    for (int i = 0; i < j->len; ++i) {
        json_free(j->items[i]);
        if (j->keys) x_free(j->keys[i]);
    }
    x_free(j->items);
    x_free(j->keys);
    x_free(j->string);
    x_free(j);
}

// Function: reserve_one (Grow the Child Array)
static void reserve_one(Json *j) {
    if (j->len < j->cap) return;
    j->cap = j->cap ? j->cap * 2 : 4;
    j->items = x_realloc(j->items, (size_t)j->cap * sizeof *j->items);
    if (j->type == JSON_OBJECT) j->keys = x_realloc(j->keys, (size_t)j->cap * sizeof *j->keys);
}

// ============================================================
// BINARY SEARCH (SORTED KEYS): THE IMPLEMENTATION
// ============================================================
// ---- copied from engine/src/json.c
// Function: find_key (Binary Search)
// Purpose: Position of key in an object, or where it should be inserted.
// Logic: The answer is always in [lo, hi). Each comparison with the middle
// key discards half of the range.
// Complexity: O(log n) key comparisons for n keys.
/* Binary search over the sorted keys. Returns the index, or where to insert. */
static int find_key(const Json *object, const char *key, bool *found) {
    int lo = 0, hi = object->len;
    while (lo < hi) {
        int mid = (lo + hi) / 2;
        int c = strcmp(object->keys[mid], key);
        if (c == 0) {
            *found = true;
            return mid;
        }
        if (c < 0) lo = mid + 1;
        else hi = mid;
    }
    *found = false;
    return lo;
}

// Function: json_set (Insert into a Sorted Array)
// Purpose: Sets key = value in an object, replacing an old value.
// Logic: Binary search finds the position; memmove shifts the later keys one
// place to the right, so keys[] stays sorted.
// Complexity: O(log n) to search + O(n) to shift.
void json_set(Json *object, const char *key, Json *value) {
    bool found;
    int i = find_key(object, key, &found);
    if (found) {
        json_free(object->items[i]);
        object->items[i] = value;
        return;
    }
    reserve_one(object);
    size_t tail = (size_t)(object->len - i);
    memmove(object->items + i + 1, object->items + i, tail * sizeof *object->items);
    memmove(object->keys + i + 1, object->keys + i, tail * sizeof *object->keys);
    object->items[i] = value;
    object->keys[i] = x_strdup(key);
    ++object->len;
}

// Function: json_get (Search)
// Purpose: Value stored under key, or a JSON null. Uses find_key.
// Complexity: O(log n) key comparisons.
const Json *json_get(const Json *object, const char *key) {
    if (!object || object->type != JSON_OBJECT) return &k_null;
    bool found;
    int i = find_key(object, key, &found);
    return found ? object->items[i] : &k_null;
}
