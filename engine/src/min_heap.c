// ============================================================
// DSA IN THIS FILE (search for the names in capitals)
//   DATA STRUCTURE: INDEXED BINARY MIN-HEAP (PRIORITY QUEUE)
//   ALGORITHM: BUILD HEAP (FLOYD'S HEAPIFY)
// Struct definition: engine/include/sentinel/min_heap.h
// ============================================================

#include "sentinel/min_heap.h"

// ============================================================
// DATA STRUCTURE: INDEXED BINARY MIN-HEAP (PRIORITY QUEUE)
// ============================================================
// A complete binary tree stored level by level in an array:
//     parent(i) = (i - 1) / 2, left(i) = 2i + 1, right(i) = 2i + 2
// Heap property: a parent's key is never larger than its children's keys, so
// the minimum is always heap[0].
// Three arrays: heap[] holds handles (integer ids) in heap order, key[handle]
// is the priority, pos[handle] is the handle's index in heap[] (-1 = absent).
// pos[] finds any element in O(1), which makes decrease-key O(log n).
// Used by: Dijkstra, investigation queue, weakness queue, choke points.

/* ----------------------------------------------------------------- storage */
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

/* ---------------------------------------------------------- order and moves */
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

/* -------------------------------------------------------------- operations */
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

// ============================================================
// ALGORITHM: BUILD HEAP (FLOYD'S HEAPIFY)
// ============================================================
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
