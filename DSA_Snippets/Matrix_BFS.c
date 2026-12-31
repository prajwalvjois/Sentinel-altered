// ============================================================
// ALGORITHM: BFS ON THE ADJACENCY MATRIX
// ============================================================
// Original source: engine/src/graph.c
// Functions: matrix_bfs
//
// The same BFS, but finding neighbours means scanning a whole row.
// In Sentinel: the DSA Lab compares its work with BFS on the adjacency list.
// Complexity: time O(V^2), space O(V).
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

void *x_calloc(size_t count, size_t size) {
    void *p = check(calloc(count ? count : 1, size ? size : 1));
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

// ---- copied from engine/include/sentinel/linear.h
typedef struct {
    int *data;
    size_t cap, head, size;
} CircularQueue;

// ---- copied from engine/src/linear.c
// Function: queue_init (Create Queue)
void queue_init(CircularQueue *q, size_t capacity) {
    *q = (CircularQueue){.cap = capacity < 2 ? 2 : capacity};
    q->data = x_malloc(q->cap * sizeof *q->data);
}

// Function: queue_free (Destroy Queue)
void queue_free(CircularQueue *q) {
    x_free(q->data);
    *q = (CircularQueue){0};
}

// Function: queue_grow (Resize)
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
void queue_enqueue(CircularQueue *q, int v) {
    if (q->size == q->cap) queue_grow(q);
    q->data[(q->head + q->size) % q->cap] = v;
    ++q->size;
}

// Function: queue_front (Peek)
bool queue_front(const CircularQueue *q, int *out) {
    if (q->size == 0) return false;
    *out = q->data[q->head];
    return true;
}

// Function: queue_dequeue (Dequeue)
bool queue_dequeue(CircularQueue *q, int *out) {
    if (!queue_front(q, out)) return false;
    q->head = (q->head + 1) % q->cap;
    --q->size;
    return true;
}

// ---- copied from engine/include/sentinel/graph.h
#define COST_INF 1e18 /* unreachable */

typedef struct {
    int n;
    double *w;     /* n * n weights, COST_INF if absent */
    int *vertex;   /* matrix index -> vertex id */
    int *index_of; /* vertex id -> matrix index, or -1 */
} AdjacencyMatrix;

// ============================================================
// BFS ON THE ADJACENCY MATRIX: THE IMPLEMENTATION
// ============================================================
// ---- copied from engine/src/graph.c
// Function: matrix_bfs
// Purpose: The same BFS as graph_bfs, on the matrix, to compare the work.
// Logic: To find the neighbours of u it must scan the whole row u, even if
// almost every cell is empty.
// Complexity: time O(V^2), space O(V).
IntVec matrix_bfs(const AdjacencyMatrix *m, int source, long long *cells_scanned) {
    IntVec order = {0};
    *cells_scanned = 0;
    if (source < 0 || source >= m->n) return order;
    bool *seen = x_calloc((size_t)m->n, sizeof *seen);
    CircularQueue q;
    queue_init(&q, (size_t)m->n);
    seen[source] = true;
    queue_enqueue(&q, source);
    int u;
    while (queue_dequeue(&q, &u)) {
        iv_push(&order, u);
        for (int v = 0; v < m->n; ++v) { /* must scan the whole row: O(V) */
            ++*cells_scanned;
            if (m->w[u * m->n + v] >= COST_INF || seen[v]) continue;
            seen[v] = true;
            queue_enqueue(&q, v);
        }
    }
    queue_free(&q);
    x_free(seen);
    return order;
}
