// ============================================================
// ALGORITHM: PATH RECONSTRUCTION
// ============================================================
// Original source: engine/src/graph.c
// Functions: graph_path_to
//
// Follows the parent pointers left by BFS or Dijkstra back to the source, then
// reverses the list.
// Complexity: O(length of the path).
//
// The code below is copied unchanged from the project; only comments and
// the layout around it differ.

#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>

// ============================================================
// SUPPORTING CODE (needed to compile this file on its own)
// ============================================================
// ---- copied from engine/include/sentinel/util.h
typedef struct {
    int *data;
    int len, cap;
} IntVec;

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

// Function: iv_push (Append)
void iv_push(IntVec *v, int x) {
    if (v->len == v->cap) {
        v->cap = v->cap ? v->cap * 2 : 8;
        v->data = x_realloc(v->data, (size_t)v->cap * sizeof *v->data);
    }
    v->data[v->len++] = x;
}

// Function: iv_reverse (Reverse in Place)
void iv_reverse(IntVec *v) {
    for (int i = 0, j = v->len - 1; i < j; ++i, --j) {
        int t = v->data[i];
        v->data[i] = v->data[j];
        v->data[j] = t;
    }
}

// ============================================================
// PATH RECONSTRUCTION: THE IMPLEMENTATION
// ============================================================
// ---- copied from engine/src/graph.c
// Function: graph_path_to (Follow Parent Pointers)
// Purpose: Turns the parent[] of BFS or Dijkstra into a source .. target path.
// Logic: Walks target -> parent -> ... -> source (-1), then reverses.
// Complexity: O(length of the path).
IntVec graph_path_to(const int *parent, int target) {
    IntVec p = {0};
    for (int v = target; v != -1; v = parent[v]) iv_push(&p, v);
    iv_reverse(&p);
    return p;
}
