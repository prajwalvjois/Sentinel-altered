// ============================================================
// DATA STRUCTURE: CIRCULAR QUEUE
// ============================================================
// Original source: engine/src/linear.c
// Structs from:    engine/include/sentinel/linear.h
// Functions: queue_init, queue_free, queue_grow, queue_enqueue,
//            queue_front, queue_dequeue
//
// FIFO queue in a ring-shaped array that doubles when it is full.
// In Sentinel: the BFS frontier.
// Complexity: enqueue O(1) amortised, dequeue and front O(1). Space O(n).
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

void x_free(void *p) {
    if (!p) return;
    --g_live_blocks;
    free(p);
}

// ============================================================
// CIRCULAR QUEUE: THE IMPLEMENTATION
// ============================================================
// ---- copied from engine/include/sentinel/linear.h
typedef struct {
    int *data;
    size_t cap, head, size;
} CircularQueue;

// ---- copied from engine/src/linear.c
// Function: queue_init (Create Queue)
// Purpose: Allocates the ring buffer; the capacity is at least 2.
// Complexity: O(1).
void queue_init(CircularQueue *q, size_t capacity) {
    *q = (CircularQueue){.cap = capacity < 2 ? 2 : capacity};
    q->data = x_malloc(q->cap * sizeof *q->data);
}

// Function: queue_free (Destroy Queue)
// Purpose: Frees the buffer and resets the queue to empty.
// Complexity: O(1).
void queue_free(CircularQueue *q) {
    x_free(q->data);
    *q = (CircularQueue){0};
}

// Function: queue_grow (Resize)
// Purpose: Doubles the capacity when the ring is full.
// Logic: Copies the elements in queue order, so the front lands at index 0.
// Complexity: O(n), but rare: O(1) amortised per enqueue.
/* Double the buffer, unwrapping the ring so the front moves to index 0. */
static void queue_grow(CircularQueue *q) {
    int *bigger = x_malloc(q->cap * 2 * sizeof *bigger);
    for (size_t i = 0; i < q->size; ++i) bigger[i] = q->data[(q->head + i) % q->cap];
    x_free(q->data);
    q->data = bigger;
    q->cap *= 2;
    q->head = 0;
}

// Function: queue_enqueue (Enqueue)
// Purpose: Adds v at the rear.
// Logic: Grows if full, then writes at (head + size) % cap.
// Complexity: O(1) amortised.
void queue_enqueue(CircularQueue *q, int v) {
    if (q->size == q->cap) queue_grow(q);
    q->data[(q->head + q->size) % q->cap] = v;
    ++q->size;
}

// Function: queue_front (Peek)
// Purpose: Copies the front element without removing it; false if empty.
// Complexity: O(1).
bool queue_front(const CircularQueue *q, int *out) {
    if (q->size == 0) return false;
    *out = q->data[q->head];
    return true;
}

// Function: queue_dequeue (Dequeue)
// Purpose: Removes the front element and returns it through out.
// Logic: Only moves head forward by one, wrapping at the end of the array.
// Complexity: O(1).
bool queue_dequeue(CircularQueue *q, int *out) {
    if (!queue_front(q, out)) return false;
    q->head = (q->head + 1) % q->cap;
    --q->size;
    return true;
}
