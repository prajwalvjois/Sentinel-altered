// ============================================================
// ALGORITHM: CHOKE-POINT ANALYSIS (REMOVE AND RE-RUN BFS)
// ============================================================
// Original source: engine/src/analysis.c
// Functions: reach_without, benefit_key
//
// Pretends that one device or connection is gone, runs BFS again and counts
// what is still reachable. The bigger the drop, the better the fix.
// In Sentinel: choke_nodes and choke_edges call this for every candidate and
// rank the results with the min-heap (see Min_Heap.c). They are not copied
// here because they mostly build the reply for the web page.
// Complexity: O(V + E) per candidate, so O(V * (V + E)) for all devices and
// O(E * (V + E)) for all connections. Space O(V).
//
// The code below is copied unchanged from the project; only comments and
// the layout around it differ. One struct is shortened, as marked below.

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

void x_free(void *p) {
    if (!p) return;
    --g_live_blocks;
    free(p);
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

// Function: graph_first_edge (Start of Adjacency List)
const Edge *graph_first_edge(const Graph *g, int u) { return graph_alive(g, u) ? g->slots[u].head : NULL; }

// ---- shortened from engine/include/sentinel/engine.h
// The real Engine struct holds the whole application. This algorithm only
// reads its graph, so that is the only field kept here.
typedef struct {
    Graph graph;
} Engine;

// ============================================================
// CHOKE-POINT ANALYSIS (REMOVE AND RE-RUN BFS): THE IMPLEMENTATION
// ============================================================
// ---- copied from engine/src/analysis.c
typedef struct {
    int reached, crown;
} ReachCount;

typedef struct {
    const Engine *e;
    IntVec sources, crown; /* crown jewels that are not themselves sources */
    bool *is_source;
    ReachCount base;
} ChokeAnalysis;

// Function: reach_without (BFS With One Vertex or Edge Removed)
// Purpose: How many devices and crown jewels are still reachable?
// Logic: Normal multi-source BFS that refuses to enter vertex blocked or to
// use the edge edge_from -> edge_to; -1 means nothing is removed. The graph
// itself is not changed.
// Complexity: time O(V + E), space O(V).
/* BFS ignoring one vertex and/or one edge: what would remain after a fix? */
static ReachCount reach_without(const ChokeAnalysis *c, int blocked, int edge_from, int edge_to) {
    const Graph *g = &c->e->graph;
    ReachCount rc = {0};
    bool *seen = x_calloc((size_t)g->bound, sizeof *seen);
    CircularQueue q;
    queue_init(&q, (size_t)g->bound);
    for (int i = 0; i < c->sources.len; ++i) {
        seen[c->sources.data[i]] = true;
        queue_enqueue(&q, c->sources.data[i]);
    }
    int u;
    while (queue_dequeue(&q, &u)) {
        ++rc.reached;
        for (const Edge *e = graph_first_edge(g, u); e; e = e->next) {
            if (!e->enabled || seen[e->to] || e->to == blocked || (u == edge_from && e->to == edge_to)) continue;
            seen[e->to] = true;
            queue_enqueue(&q, e->to);
        }
    }
    for (int i = 0; i < c->crown.len; ++i) rc.crown += seen[c->crown.data[i]];
    queue_free(&q);
    x_free(seen);
    return rc;
}

// Function: benefit_key (Priority of a Fix)
// Purpose: Negative benefit, so the min-heap returns the BEST fix first. The
// factor 1000 makes one crown jewel outweigh any number of devices here.
/* Heap key of a fix: the most crown jewels cut first, then the most devices. */
static double benefit_key(const ChokeAnalysis *c, ReachCount rc) {
    return -((c->base.crown - rc.crown) * 1000.0 + (c->base.reached - rc.reached));
}
