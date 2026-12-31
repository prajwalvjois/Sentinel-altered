// ============================================================
// ALGORITHM: BREADTH-FIRST SEARCH (BFS)
// ============================================================
// Original source: engine/src/graph.c
// Structs from:    engine/include/sentinel/graph.h
// Functions: graph_bfs, bfs_free
//
// Visits a graph layer by layer with a FIFO queue, from one or more sources.
// In Sentinel: the blast radius, i.e. what an attacker could reach and in how
// many hops.
// Complexity: time O(V + E), space O(V).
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

// Function: iv_free (Destroy)
void iv_free(IntVec *v) {
    x_free(v->data);
    *v = (IntVec){0};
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
typedef struct Edge {
    int to;
    double cost;  /* non-negative weight used by Dijkstra */
    int tag;      /* id of the engine's connection record */
    bool enabled; /* disabled edges stay in the list but are not traversable */
    struct Edge *next;
} Edge;

typedef struct {
    bool alive;
    Edge *head;
} VertexSlot;

typedef struct {
    VertexSlot *slots; /* valid ids are < bound */
    int bound, cap;
    int vertices, edges;
} Graph;

// ---- copied from engine/src/graph.c
// Function: graph_alive (Vertex Check)
bool graph_alive(const Graph *g, int v) { return v >= 0 && v < g->bound && g->slots[v].alive; }

// Function: filled (Helper)
/* An int array of length n with every element set to value. */
static int *filled(int n, int value) {
    int *a = x_malloc((size_t)n * sizeof *a);
    for (int i = 0; i < n; ++i) a[i] = value;
    return a;
}

// ============================================================
// BREADTH-FIRST SEARCH (BFS): THE IMPLEMENTATION
// ============================================================
// ---- copied from engine/include/sentinel/graph.h
typedef struct {
    IntVec order; /* visit order */
    int *hops;    /* hops from the nearest source, -1 = unreachable */
    int *parent;  /* BFS tree parent, -1 for sources / unreachable */
    int edges_examined;
} BfsResult;

// ---- copied from engine/src/graph.c
// Function: graph_bfs (Multi-Source BFS)
// Purpose: Fewest hops from the nearest of n sources to every vertex.
// Logic: 1. Enqueue every source with hops = 0.
//        2. Dequeue u and append it to the visit order.
//        3. For each enabled edge u -> w with w unseen: set
//           hops[w] = hops[u] + 1 and parent[w] = u, then enqueue w.
//        4. Repeat until the queue is empty.
// A vertex is marked when it is ENQUEUED, so it can never enter the queue
// twice. FIFO order makes the first visit the one with fewest hops.
// Complexity: time O(V + E), space O(V).
BfsResult graph_bfs(const Graph *g, const int *sources, int n) {
    BfsResult r = {.hops = filled(g->bound, -1), .parent = filled(g->bound, -1)};
    CircularQueue q;
    queue_init(&q, (size_t)g->bound);
    // Step 1: every source starts in the queue at distance 0.
    for (int i = 0; i < n; ++i) {
        int s = sources[i];
        if (!graph_alive(g, s) || r.hops[s] != -1) continue;
        r.hops[s] = 0;
        queue_enqueue(&q, s);
    }
    int u;
    // Steps 2-4: take the oldest vertex and discover its unseen neighbours.
    while (queue_dequeue(&q, &u)) {
        iv_push(&r.order, u);
        for (const Edge *e = g->slots[u].head; e; e = e->next) {
            ++r.edges_examined;
            if (!e->enabled || r.hops[e->to] != -1) continue;
            r.hops[e->to] = r.hops[u] + 1;
            r.parent[e->to] = u;
            queue_enqueue(&q, e->to);
        }
    }
    queue_free(&q);
    return r;
}

// Function: bfs_free
// Purpose: Frees the arrays owned by a BFS result.
void bfs_free(BfsResult *r) {
    iv_free(&r->order);
    x_free(r->hops);
    x_free(r->parent);
}
