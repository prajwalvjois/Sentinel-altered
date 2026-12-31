// ============================================================
// DATA STRUCTURE: INDEXED BINARY MIN-HEAP (PRIORITY QUEUE)
// ============================================================
// Original source: engine/src/min_heap.c
// Structs from:    engine/include/sentinel/min_heap.h
// Functions: ensure_handle, heap_init, heap_free, heap_clear, append,
//            less, swap_at, sift_up, sift_down, heap_contains, heap_push,
//            heap_top, heap_pop, heap_update_key, heap_remove
//
// A complete binary tree in an array, plus an index from handle to position so
// that a priority can be changed later (decrease-key).
// In Sentinel: Dijkstra, the investigation queue and choke-point ranking.
// Complexity: push, pop, update-key and remove O(log n); top and contains
// O(1). Space O(n + largest handle).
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

void x_free(void *p) {
    if (!p) return;
    --g_live_blocks;
    free(p);
}

// Function: iv_push (Append)
void iv_push(IntVec *v, int x) {
    if (v->len == v->cap) {
        v->cap = v->cap ? v->cap * 2 : 8;
        v->data = x_realloc(v->data, (size_t)v->cap * sizeof *v->data);
    }
    v->data[v->len++] = x;
}

// ============================================================
// INDEXED BINARY MIN-HEAP (PRIORITY QUEUE): THE IMPLEMENTATION
// ============================================================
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
// Purpose: Makes pos[] and key[] long enough to be indexed by handle.
// Logic: Doubles the capacity until it fits; new entries start as absent.
// Complexity: O(1) amortised.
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

// Function: heap_init (Create Heap)
// Purpose: Empty heap for handles 0 .. handle_capacity - 1.
// Complexity: O(handle_capacity).
void heap_init(MinHeap *h, int handle_capacity) {
    *h = (MinHeap){0};
    ensure_handle(h, handle_capacity - 1);
}

// Function: heap_free (Destroy Heap)
// Purpose: Frees the three arrays.
void heap_free(MinHeap *h) {
    x_free(h->heap);
    x_free(h->pos);
    x_free(h->key);
    *h = (MinHeap){0};
}

// Function: heap_clear (Delete All)
// Purpose: Empties the heap but keeps its memory for reuse.
// Complexity: O(n).
void heap_clear(MinHeap *h) {
    for (int i = 0; i < h->size; ++i) h->pos[h->heap[i]] = -1;
    h->size = 0;
}

// Function: append (Helper)
// Purpose: Puts a new handle in the last position, which keeps the tree
// complete but may break the heap property. Rejects duplicates.
// Complexity: O(1) amortised.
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
// Purpose: True if a must come out before b: smaller key, then smaller id.
static bool less(MinHeap *h, int a, int b) {
    ++h->comparisons;
    if (h->key[a] != h->key[b]) return h->key[a] < h->key[b];
    return a < b; /* deterministic tie-break */
}

// Function: swap_at (Swap Two Positions)
// Purpose: Swaps two heap entries and updates pos[] for both, so the
// handle -> index map never goes stale.
// Complexity: O(1).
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

// Function: sift_up (Restore Order Upwards)
// Purpose: Moves an element whose key may be too small for its position.
// Logic: While it is smaller than its parent, swap it with the parent.
// Complexity: O(log n), the height of the tree.
static void sift_up(MinHeap *h, int i) {
    while (i > 0) {
        int parent = (i - 1) / 2;
        if (!less(h, h->heap[i], h->heap[parent])) break;
        swap_at(h, i, parent);
        i = parent;
    }
}

// Function: sift_down (Restore Order Downwards)
// Purpose: Moves an element whose key may be too large for its position.
// Logic: Swaps it with the SMALLER child until both children are larger.
// Complexity: O(log n).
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

// Function: heap_contains (Search)
// Purpose: Is this handle in the heap? One look at pos[].
// Complexity: O(1).
bool heap_contains(const MinHeap *h, int handle) {
    return handle >= 0 && handle < h->handle_cap && h->pos[handle] >= 0;
}

// Function: heap_push (Insert)
// Purpose: Adds a handle with a key.
// Logic: Appends it at the end, then sifts it up.
// Complexity: O(log n).
bool heap_push(MinHeap *h, int handle, double key) {
    if (!append(h, handle, key)) return false;
    sift_up(h, h->size - 1);
    return true;
}

// Function: heap_top (Peek Minimum)
// Purpose: Handle with the smallest key, or -1 if the heap is empty.
// Complexity: O(1).
int heap_top(const MinHeap *h) { return h->size ? h->heap[0] : -1; }

// Function: heap_pop (Extract-Min)
// Purpose: Removes and returns the handle with the smallest key.
// Logic: Swaps the root with the last element, shrinks the heap by one, then
// sifts the new root down.
// Complexity: O(log n).
int heap_pop(MinHeap *h) {
    if (h->size == 0) return -1;
    int handle = h->heap[0];
    swap_at(h, 0, h->size - 1);
    --h->size;
    h->pos[handle] = -1;
    if (h->size > 0) sift_down(h, 0);
    return handle;
}

// Function: heap_update_key (Decrease-Key / Increase-Key)
// Purpose: Changes the priority of an element already in the heap.
// Logic: pos[] gives its index at once. Smaller key: sift up; else down.
// Complexity: O(log n).
bool heap_update_key(MinHeap *h, int handle, double key) {
    if (!heap_contains(h, handle)) return false;
    double old = h->key[handle];
    h->key[handle] = key;
    if (key < old) sift_up(h, h->pos[handle]);
    else sift_down(h, h->pos[handle]);
    return true;
}

// Function: heap_remove (Delete Any Element)
// Purpose: Removes a handle from any position.
// Complexity: O(log n).
/* Move the last element into the hole, then restore the order around it. */
bool heap_remove(MinHeap *h, int handle) {
    if (!heap_contains(h, handle)) return false;
    int i = h->pos[handle];
    swap_at(h, i, h->size - 1);
    --h->size;
    h->pos[handle] = -1;
    if (i < h->size) {
        int moved = h->heap[i];
        sift_up(h, i);
        sift_down(h, h->pos[moved]);
    }
    return true;
}
