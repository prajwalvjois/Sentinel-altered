// ============================================================
// ALGORITHM: BUILD HEAP (FLOYD'S HEAPIFY)
// ============================================================
// Original source: engine/src/min_heap.c
// Functions: heap_build
//
// Turns n unordered keys into a heap by sifting down from the last parent to
// the root.
// In Sentinel: the weakness priority queue (step_vuln_queue, investigate.c).
// Complexity: O(n), against O(n log n) for n separate pushes.
//
// The code below is copied unchanged from the project; only comments and
// the layout around it differ.

#include <stdbool.h>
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

// ---- copied from engine/include/sentinel/min_heap.h
typedef struct {
    int *heap;   /* heap-ordered handles */
    int *pos;    /* handle -> index in heap, or -1 */
    double *key; /* handle -> key */
    int size, heap_cap, handle_cap;
    long long comparisons, swaps;
    /* Optional: when set, every swap appends the two array indices, so the UI
     * can replay the operation. */
    IntVec *move_log;
} MinHeap;

// ---- copied from engine/src/min_heap.c
// Function: ensure_handle (Grow the Handle Arrays)
static void ensure_handle(MinHeap *h, int handle) {
    if (handle < h->handle_cap) return;
    int cap = h->handle_cap < 16 ? 16 : h->handle_cap;
    while (cap <= handle) cap *= 2;
    h->pos = x_realloc(h->pos, (size_t)cap * sizeof *h->pos);
    h->key = x_realloc(h->key, (size_t)cap * sizeof *h->key);
    for (int i = h->handle_cap; i < cap; ++i) {
        h->pos[i] = -1;
        h->key[i] = 0;
    }
    h->handle_cap = cap;
}

// Function: heap_clear (Delete All)
void heap_clear(MinHeap *h) {
    for (int i = 0; i < h->size; ++i) h->pos[h->heap[i]] = -1;
    h->size = 0;
}

// Function: append (Helper)
/* Append without restoring the heap order. */
static bool append(MinHeap *h, int handle, double key) {
    if (handle < 0) return false;
    ensure_handle(h, handle);
    if (h->pos[handle] >= 0) return false;
    if (h->size == h->heap_cap) {
        h->heap_cap = h->heap_cap ? h->heap_cap * 2 : 16;
        h->heap = x_realloc(h->heap, (size_t)h->heap_cap * sizeof *h->heap);
    }
    h->heap[h->size] = handle;
    h->pos[handle] = h->size;
    h->key[handle] = key;
    ++h->size;
    return true;
}

// Function: less (Compare Two Handles)
static bool less(MinHeap *h, int a, int b) {
    ++h->comparisons;
    if (h->key[a] != h->key[b]) return h->key[a] < h->key[b];
    return a < b; /* deterministic tie-break */
}

// Function: swap_at (Swap Two Positions)
static void swap_at(MinHeap *h, int i, int j) {
    if (i == j) return;
    ++h->swaps;
    if (h->move_log) {
        iv_push(h->move_log, i);
        iv_push(h->move_log, j);
    }
    int a = h->heap[i], b = h->heap[j];
    h->heap[i] = b;
    h->heap[j] = a;
    h->pos[b] = i;
    h->pos[a] = j;
}

// Function: sift_down (Restore Order Downwards)
static void sift_down(MinHeap *h, int i) {
    while (true) {
        int left = 2 * i + 1, right = left + 1, best = i;
        if (left < h->size && less(h, h->heap[left], h->heap[best])) best = left;
        if (right < h->size && less(h, h->heap[right], h->heap[best])) best = right;
        if (best == i) break;
        swap_at(h, i, best);
        i = best;
    }
}

// ============================================================
// BUILD HEAP (FLOYD'S HEAPIFY): THE IMPLEMENTATION
// ============================================================
// ---- copied from engine/src/min_heap.c
// Function: heap_build (Bottom-Up Heapify)
// Purpose: Builds a heap from n unordered keys at once.
// Logic: Places all elements, then sifts down every node that has a child,
// from the last parent (size/2 - 1) back to the root.
// Complexity: O(n), not O(n log n): most nodes are near the bottom and can
// only move a short way.
bool heap_build(MinHeap *h, const int *handles, const double *keys, int n) {
    heap_clear(h);
    for (int i = 0; i < n; ++i)
        if (!append(h, handles[i], keys[i])) return false;
    for (int i = h->size / 2 - 1; i >= 0; --i) sift_down(h, i);
    return true;
}
