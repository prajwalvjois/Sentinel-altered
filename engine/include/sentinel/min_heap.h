/* min_heap.h - an INDEXED binary min-heap.
 *
 * Each element is identified by an integer handle (a vertex id, a vulnerability
 * record id, ...) and carries a double key. Because pos[] tracks where every
 * handle currently sits in the heap array, a key can change in O(log n): this
 * is the "decrease-key" operation Dijkstra needs.
 *
 * Layout: heap[0..size-1] is a complete binary tree stored level by level.
 *   parent(i) = (i-1)/2, left(i) = 2i+1, right(i) = 2i+2.
 * Invariant: key(heap[i]) <= key(children). Ties are broken by the smaller
 * handle, so results are fully deterministic.
 *
 * Complexity:
 *   push, pop, update_key, remove ... O(log n)
 *   top, contains, key_of ........... O(1)
 *   build (Floyd's heapify) ......... O(n) */
#ifndef SENTINEL_MIN_HEAP_H
#define SENTINEL_MIN_HEAP_H

#include "sentinel/util.h"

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

void heap_init(MinHeap *h, int handle_capacity);
void heap_free(MinHeap *h);
void heap_clear(MinHeap *h);

bool heap_contains(const MinHeap *h, int handle);
bool heap_push(MinHeap *h, int handle, double key); /* false: negative or duplicate handle */
int heap_top(const MinHeap *h);                     /* -1 if empty */
int heap_pop(MinHeap *h);                           /* extract-min; -1 if empty */
bool heap_update_key(MinHeap *h, int handle, double key); /* decrease OR increase */
bool heap_remove(MinHeap *h, int handle);
/* Bottom-up heapify, O(n). Replaces the contents; false on a bad handle. */
bool heap_build(MinHeap *h, const int *handles, const double *keys, int n);

#endif
