// ============================================================
// DATA STRUCTURE: DYNAMIC ARRAY
// ============================================================
// Original source: engine/src/util.c
// Structs from:    engine/include/sentinel/util.h
// Functions: iv_push, iv_contains, iv_reverse, iv_copy, iv_free
//
// An int array that doubles its capacity when it is full.
// In Sentinel: visit orders, paths and lists of ids.
// Complexity: push O(1) amortised; contains (linear search), reverse and copy
// O(n). Space O(n).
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

void x_free(void *p) {
    if (!p) return;
    --g_live_blocks;
    free(p);
}

// ============================================================
// DYNAMIC ARRAY: THE IMPLEMENTATION
// ============================================================
// ---- copied from engine/include/sentinel/util.h
typedef struct {
    int *data;
    int len, cap;
} IntVec;

// ---- copied from engine/src/util.c
// Function: iv_push (Append)
// Purpose: Adds x at the end.
// Logic: When full, the capacity doubles (8, 16, 32 ...). The copies then add
// up to less than 2n over n pushes, so one push is O(1) on average.
// Complexity: O(1) amortised, O(n) when it grows.
void iv_push(IntVec *v, int x) {
    if (v->len == v->cap) {
        v->cap = v->cap ? v->cap * 2 : 8;
        v->data = x_realloc(v->data, (size_t)v->cap * sizeof *v->data);
    }
    v->data[v->len++] = x;
}

// Function: iv_contains (Linear Search)
// Purpose: Is x in the array?
// Complexity: O(n).
bool iv_contains(const IntVec *v, int x) {
    for (int i = 0; i < v->len; ++i)
        if (v->data[i] == x) return true;
    return false;
}

// Function: iv_reverse (Reverse in Place)
// Purpose: Reverses the order, for example of a path built backwards.
// Logic: Two indices move towards the middle, swapping as they go.
// Complexity: O(n) time, O(1) extra space.
void iv_reverse(IntVec *v) {
    for (int i = 0, j = v->len - 1; i < j; ++i, --j) {
        int t = v->data[i];
        v->data[i] = v->data[j];
        v->data[j] = t;
    }
}

// Function: iv_copy (Deep Copy)
// Purpose: New array with the same elements and its own memory.
// Complexity: O(n).
IntVec iv_copy(const IntVec *v) {
    IntVec c = {0};
    if (v->len) {
        c.data = x_malloc((size_t)v->len * sizeof *c.data);
        memcpy(c.data, v->data, (size_t)v->len * sizeof *c.data);
        c.len = c.cap = v->len;
    }
    return c;
}

// Function: iv_free (Destroy)
// Purpose: Frees the memory and resets the array to empty.
void iv_free(IntVec *v) {
    x_free(v->data);
    *v = (IntVec){0};
}
