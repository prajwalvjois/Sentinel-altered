// ============================================================
// ALGORITHM: DIJKSTRA'S SHORTEST PATH
// ============================================================
// Original source: engine/src/graph.c
// Structs from:    engine/include/sentinel/graph.h
// Functions: graph_dijkstra, dijkstra_free
//
// Cheapest path from one or more sources, using an indexed min-heap with
// decrease-key. Costs must not be negative.
// In Sentinel: cost = -ln(probability), so the cheapest path is the attack path
// most likely to succeed.
// Complexity: time O((V + E) log V), space O(V).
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

// Function: iv_free (Destroy)
void iv_free(IntVec *v) {
    x_free(v->data);
    *v = (IntVec){0};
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

// Function: heap_init (Create Heap)
void heap_init(MinHeap *h, int handle_capacity) {
    *h = (MinHeap){0};
    ensure_handle(h, handle_capacity - 1);
}

// Function: heap_free (Destroy Heap)
void heap_free(MinHeap *h) {
    x_free(h->heap);
    x_free(h->pos);
    x_free(h->key);
    *h = (MinHeap){0};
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

// Function: sift_up (Restore Order Upwards)
static void sift_up(MinHeap *h, int i) {
    while (i > 0) {
        int parent = (i - 1) / 2;
        if (!less(h, h->heap[i], h->heap[parent])) break;
        swap_at(h, i, parent);
        i = parent;
    }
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

// Function: heap_contains (Search)
bool heap_contains(const MinHeap *h, int handle) {
    return handle >= 0 && handle < h->handle_cap && h->pos[handle] >= 0;
}

// Function: heap_push (Insert)
bool heap_push(MinHeap *h, int handle, double key) {
    if (!append(h, handle, key)) return false;
    sift_up(h, h->size - 1);
    return true;
}

// Function: heap_pop (Extract-Min)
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
bool heap_update_key(MinHeap *h, int handle, double key) {
    if (!heap_contains(h, handle)) return false;
    double old = h->key[handle];
    h->key[handle] = key;
    if (key < old) sift_up(h, h->pos[handle]);
    else sift_down(h, h->pos[handle]);
    return true;
}

// ---- copied from engine/include/sentinel/graph.h
#define COST_INF 1e18 /* unreachable */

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
// DIJKSTRA'S SHORTEST PATH: THE IMPLEMENTATION
// ============================================================
// ---- copied from engine/include/sentinel/graph.h
typedef struct {
    double *dist; /* COST_INF = unreachable */
    int *parent;
    IntVec settled;
    long long relaxations; /* successful dist improvements */
    long long decrease_keys;
    long long heap_comparisons;
} DijkstraResult;

// ---- copied from engine/src/graph.c
// Function: graph_dijkstra (Multi-Source Dijkstra)
// Purpose: Cheapest cost from the nearest source to every vertex.
// Logic: 1. dist[] = infinity, except 0 for the sources, which are pushed.
//        2. Extract the minimum u; its distance is now final (settled).
//        3. Relax each enabled edge u -> w: if dist[u] + cost < dist[w],
//           store the better distance and parent[w] = u, then lower w's key
//           in the heap, or push w if it is not there yet.
//        4. Repeat until the heap is empty.
// Complexity: time O((V + E) log V), space O(V).
DijkstraResult graph_dijkstra(const Graph *g, const int *sources, int n) {
    DijkstraResult r = {.dist = x_malloc((size_t)g->bound * sizeof(double)), .parent = filled(g->bound, -1)};
    for (int v = 0; v < g->bound; ++v) r.dist[v] = COST_INF;
    bool *settled = x_calloc((size_t)g->bound, sizeof *settled);
    MinHeap frontier;
    heap_init(&frontier, g->bound);
    for (int i = 0; i < n; ++i) {
        if (!graph_alive(g, sources[i]) || r.dist[sources[i]] == 0) continue;
        r.dist[sources[i]] = 0;
        heap_push(&frontier, sources[i], 0);
    }
    while (frontier.size) {
        // Step 2: the closest unsettled vertex can no longer be improved.
        int u = heap_pop(&frontier);
        settled[u] = true;
        iv_push(&r.settled, u);
        for (const Edge *e = g->slots[u].head; e; e = e->next) {
            if (!e->enabled || settled[e->to]) continue;
            // Step 3: relaxation. The 1e-12 below ignores rounding noise.
            double candidate = r.dist[u] + e->cost;
            if (candidate >= r.dist[e->to] - 1e-12) continue;
            ++r.relaxations;
            r.dist[e->to] = candidate;
            r.parent[e->to] = u;
            // Decrease-key when w is already in the heap, otherwise insert it.
            if (heap_update_key(&frontier, e->to, candidate)) ++r.decrease_keys;
            else heap_push(&frontier, e->to, candidate);
        }
    }
    r.heap_comparisons = frontier.comparisons;
    heap_free(&frontier);
    x_free(settled);
    return r;
}

// Function: dijkstra_free
// Purpose: Frees the arrays owned by a Dijkstra result.
void dijkstra_free(DijkstraResult *r) {
    x_free(r->dist);
    x_free(r->parent);
    iv_free(&r->settled);
}
