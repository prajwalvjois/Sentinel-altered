// ============================================================
// DATA STRUCTURE: GRAPH (ADJACENCY LIST)
// ============================================================
// Original source: engine/src/graph.c
// Structs from:    engine/include/sentinel/graph.h
// Functions: graph_init, free_edges, graph_free, graph_alive,
//            graph_add_vertex, graph_remove_edge, graph_remove_vertex,
//            graph_find_edge, graph_first_edge, graph_add_edge,
//            graph_out_degree
//
// A dynamic array of vertices; each vertex owns a singly linked list of its
// outgoing edges. Directed and weighted.
// In Sentinel: devices are vertices, possible attacker moves are edges.
// Complexity: add vertex O(1) amortised; add, find or remove edge
// O(out-degree); remove vertex O(V + E). Space O(V + E).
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

void x_free(void *p) {
    if (!p) return;
    --g_live_blocks;
    free(p);
}

// ============================================================
// GRAPH (ADJACENCY LIST): THE IMPLEMENTATION
// ============================================================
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
// Purpose: Starts an empty graph: no slots, no vertices, no edges.
// Complexity: O(1).
void graph_init(Graph *g) { *g = (Graph){0}; }

// Function: free_edges (Delete a Linked List)
// Purpose: Frees every edge node in one adjacency list; returns how many.
// Logic: Saves e->next before freeing e, because a freed node must not be
// read again.
// Complexity: O(length of the list).
static int free_edges(Edge *e) {
    int n = 0;
    while (e) {
        Edge *next = e->next;
        x_free(e);
        e = next;
        ++n;
    }
    return n;
}

// Function: graph_free (Destroy Graph)
// Purpose: Frees every adjacency list, then the slots array.
// Complexity: O(V + E).
void graph_free(Graph *g) {
    for (int v = 0; v < g->bound; ++v) free_edges(g->slots[v].head);
    x_free(g->slots);
    *g = (Graph){0};
}

// Function: graph_alive (Vertex Check)
// Purpose: True if v is a valid id whose vertex has not been removed.
// Complexity: O(1).
bool graph_alive(const Graph *g, int v) { return v >= 0 && v < g->bound && g->slots[v].alive; }

// Function: graph_add_vertex (Insert Vertex)
// Purpose: Appends a new vertex with an empty edge list; returns its id.
// Logic: Doubles slots[] when it is full, so growth is rare.
// Complexity: O(1) amortised.
int graph_add_vertex(Graph *g) {
    if (g->bound == g->cap) {
        g->cap = g->cap ? g->cap * 2 : 16;
        g->slots = x_realloc(g->slots, (size_t)g->cap * sizeof *g->slots);
    }
    g->slots[g->bound] = (VertexSlot){.alive = true};
    ++g->vertices;
    return g->bound++;
}

// Function: graph_remove_edge (Delete Edge)
// Purpose: Removes the edge u -> v from u's linked list.
// Logic: link is a pointer to a pointer: it holds the address of the field
// that points at the current node (the list head or a node's next). Setting
// *link = e->next unlinks the node, so the head needs no special case.
// Complexity: O(out-degree of u).
/* Unlink the edge u -> v by walking the list with a pointer to the link. */
bool graph_remove_edge(Graph *g, int u, int v) {
    if (!graph_alive(g, u)) return false;
    for (Edge **link = &g->slots[u].head; *link; link = &(*link)->next) {
        Edge *e = *link;
        if (e->to != v) continue;
        *link = e->next;
        x_free(e);
        --g->edges;
        return true;
    }
    return false;
}

// Function: graph_remove_vertex (Delete Vertex)
// Purpose: Removes v together with its outgoing and incoming edges.
// Logic: Frees v's own list, then searches every other list for an edge to
// v. The slot is only marked dead, so all other vertex ids stay valid.
// Complexity: O(V + E).
bool graph_remove_vertex(Graph *g, int v) {
    if (!graph_alive(g, v)) return false;
    g->edges -= free_edges(g->slots[v].head); /* outgoing */
    g->slots[v].head = NULL;
    for (int u = 0; u < g->bound; ++u) graph_remove_edge(g, u, v); /* incoming */
    g->slots[v].alive = false;
    --g->vertices;
    return true;
}

// Function: graph_find_edge (Search Edge)
// Purpose: Returns the edge u -> v, or NULL if there is none.
// Logic: Linear search along u's linked list.
// Complexity: O(out-degree of u).
Edge *graph_find_edge(const Graph *g, int u, int v) {
    if (!graph_alive(g, u)) return NULL;
    Edge *e = g->slots[u].head;
    while (e && e->to != v) e = e->next;
    return e;
}

// Function: graph_first_edge (Start of Adjacency List)
// Purpose: Head of u's edge list, for loops of the form e = e->next.
// Complexity: O(1).
const Edge *graph_first_edge(const Graph *g, int u) { return graph_alive(g, u) ? g->slots[u].head : NULL; }

// Function: graph_add_edge (Insert Edge)
// Purpose: Appends the edge u -> v with the given cost.
// Logic: Rejects dead endpoints, self loops and negative costs (Dijkstra
// needs costs >= 0). Walks to the end of the list, rejecting a duplicate on
// the way, and links the new node there.
// Complexity: O(out-degree of u).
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

// Function: graph_out_degree (Count Neighbours)
// Purpose: Number of edges leaving u, counted by walking the list.
// Complexity: O(out-degree of u).
int graph_out_degree(const Graph *g, int u) {
    int d = 0;
    for (const Edge *e = graph_first_edge(g, u); e; e = e->next) ++d;
    return d;
}
