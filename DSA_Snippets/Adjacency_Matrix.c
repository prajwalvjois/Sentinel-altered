// ============================================================
// DATA STRUCTURE: ADJACENCY MATRIX
// ============================================================
// Original source: engine/src/graph.c
// Structs from:    engine/include/sentinel/graph.h
// Functions: matrix_from_graph, matrix_free
//
// The graph as an n x n table of edge costs in one block of memory.
// In Sentinel: compared with the adjacency list in the DSA Lab.
// Complexity: edge test O(1), build O(V^2 + E), space O(V^2).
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

// Function: graph_first_edge (Start of Adjacency List)
const Edge *graph_first_edge(const Graph *g, int u) { return graph_alive(g, u) ? g->slots[u].head : NULL; }

// Function: filled (Helper)
/* An int array of length n with every element set to value. */
static int *filled(int n, int value) {
    int *a = x_malloc((size_t)n * sizeof *a);
    for (int i = 0; i < n; ++i) a[i] = value;
    return a;
}

// ============================================================
// ADJACENCY MATRIX: THE IMPLEMENTATION
// ============================================================
// ---- copied from engine/include/sentinel/graph.h
typedef struct {
    int n;
    double *w;     /* n * n weights, COST_INF if absent */
    int *vertex;   /* matrix index -> vertex id */
    int *index_of; /* vertex id -> matrix index, or -1 */
} AdjacencyMatrix;

// ---- copied from engine/src/graph.c
// Function: matrix_from_graph (Build Matrix)
// Purpose: Converts the adjacency list into a matrix.
// Logic: Numbers the live vertices, fills the table with infinity, then
// writes the cost of each enabled edge.
// Complexity: time O(V^2 + E), space O(V^2).
AdjacencyMatrix matrix_from_graph(const Graph *g) {
    AdjacencyMatrix m = {.vertex = filled(g->vertices, -1), .index_of = filled(g->bound, -1)};
    for (int v = 0; v < g->bound; ++v) {
        if (!graph_alive(g, v)) continue;
        m.vertex[m.n] = v;
        m.index_of[v] = m.n++;
    }
    size_t cells = (size_t)m.n * (size_t)m.n;
    m.w = x_malloc(cells * sizeof *m.w);
    for (size_t i = 0; i < cells; ++i) m.w[i] = COST_INF;
    for (int u = 0; u < g->bound; ++u)
        for (const Edge *e = graph_first_edge(g, u); e; e = e->next)
            if (e->enabled) m.w[m.index_of[u] * m.n + m.index_of[e->to]] = e->cost;
    return m;
}

// Function: matrix_free
// Purpose: Frees the table and both translation arrays.
void matrix_free(AdjacencyMatrix *m) {
    x_free(m->w);
    x_free(m->vertex);
    x_free(m->index_of);
    *m = (AdjacencyMatrix){0};
}
