// ============================================================
// ALGORITHM: GRAPH TRANSPOSE
// ============================================================
// Original source: engine/src/graph.c
// Functions: graph_transpose
//
// Reverses every edge. BFS on the result answers "who can reach this device?"
// In Sentinel: engine_reachers in engine/src/analysis.c.
// Complexity: O(V + sum of in-degree(v)^2), because graph_add_edge checks the
// list for duplicates; close to O(V + E) on a sparse graph. Space O(V + E).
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

void *x_realloc(void *p, size_t bytes) {
    if (!p) return x_malloc(bytes);
    return check(realloc(p, bytes ? bytes : 1));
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
// Function: graph_init (Create Graph)
void graph_init(Graph *g) { *g = (Graph){0}; }

// Function: graph_alive (Vertex Check)
bool graph_alive(const Graph *g, int v) { return v >= 0 && v < g->bound && g->slots[v].alive; }

// Function: graph_add_vertex (Insert Vertex)
int graph_add_vertex(Graph *g) {
    if (g->bound == g->cap) {
        g->cap = g->cap ? g->cap * 2 : 16;
        g->slots = x_realloc(g->slots, (size_t)g->cap * sizeof *g->slots);
    }
    g->slots[g->bound] = (VertexSlot){.alive = true};
    ++g->vertices;
    return g->bound++;
}

// Function: graph_first_edge (Start of Adjacency List)
const Edge *graph_first_edge(const Graph *g, int u) { return graph_alive(g, u) ? g->slots[u].head : NULL; }

// Function: graph_add_edge (Insert Edge)
bool graph_add_edge(Graph *g, int u, int v, double cost, int tag) {
    if (!graph_alive(g, u) || !graph_alive(g, v) || u == v || cost < 0) return false;
    /* Append at the tail, so neighbour order = declaration order. */
    Edge **link = &g->slots[u].head;
    for (; *link; link = &(*link)->next)
        if ((*link)->to == v) return false;
    Edge *e = x_malloc(sizeof *e);
    *e = (Edge){v, cost, tag, true, NULL};
    *link = e;
    ++g->edges;
    return true;
}

// ============================================================
// GRAPH TRANSPOSE: THE IMPLEMENTATION
// ============================================================
// ---- copied from engine/src/graph.c
// Function: graph_transpose (Reverse Every Edge)
// Purpose: Builds a new graph in which each enabled edge u -> v is v -> u.
// A BFS from t on the result finds everything that can REACH t.
// Logic: Copies the vertices first (dead ones too, so ids match), then adds
// every edge the other way round.
// Complexity: O(V + E) list steps plus the duplicate check inside
// graph_add_edge, so O(V + sum of in-degree(v)^2) in the worst case; close
// to O(V + E) for a sparse network. Space: O(V + E).
Graph graph_transpose(const Graph *g) {
    Graph out;
    graph_init(&out);
    for (int v = 0; v < g->bound; ++v) {
        graph_add_vertex(&out);
        if (!g->slots[v].alive) {
            out.slots[v].alive = false;
            --out.vertices;
        }
    }
    for (int u = 0; u < g->bound; ++u)
        for (const Edge *e = graph_first_edge(g, u); e; e = e->next)
            if (e->enabled) graph_add_edge(&out, e->to, u, e->cost, e->tag);
    return out;
}
