// ============================================================
// ALGORITHM: DEPTH-FIRST SEARCH (DFS)
// ============================================================
// Original source: engine/src/graph.c
// Structs from:    engine/include/sentinel/graph.h
// Functions: next_enabled, graph_dfs, dfs_free
//
// Follows one branch to its end before backtracking. Uses an explicit stack
// instead of recursion.
// In Sentinel: exploration order and back edges of an investigation.
// Complexity: time O(V + E), space O(V) plus the recorded back edges.
//
// The code below is copied unchanged from the project; only comments and
// the layout around it differ.

#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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
typedef struct StackNode {
    struct StackNode *next;
    _Alignas(max_align_t) unsigned char value[];
} StackNode;

typedef struct {
    StackNode *top;
    size_t size, elem_size;
} LinkedStack;

// ---- copied from engine/src/linear.c
// Function: stack_init (Create Stack)
void stack_init(LinkedStack *s, size_t elem_size) { *s = (LinkedStack){.elem_size = elem_size}; }

// Function: stack_push (Push)
void stack_push(LinkedStack *s, const void *value) {
    StackNode *n = x_malloc(sizeof *n + s->elem_size);
    memcpy(n->value, value, s->elem_size);
    n->next = s->top;
    s->top = n;
    ++s->size;
}

// Function: stack_pop (Pop)
bool stack_pop(LinkedStack *s, void *out) {
    StackNode *n = s->top;
    if (!n) return false;
    if (out) memcpy(out, n->value, s->elem_size);
    s->top = n->next;
    x_free(n);
    --s->size;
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
// DEPTH-FIRST SEARCH (DFS): THE IMPLEMENTATION
// ============================================================
// ---- copied from engine/include/sentinel/graph.h
typedef struct {
    int from, to;
} VertexPair;

typedef struct {
    IntVec order; /* discovery (pre-)order */
    int *parent;
    int tree_edges;
    VertexPair *back_edges; /* edges closing a cycle */
    int back_count, back_cap;
    int edges_examined;
} DfsResult;

// ---- copied from engine/src/graph.c
enum { WHITE, GREY, BLACK }; /* unseen, on the stack, finished */

/* A stack frame = a vertex and the next edge to explore, so a vertex can be
 * resumed after returning from a child, exactly like the recursive version. */
typedef struct {
    int v;
    const Edge *next;
} Frame;

// Function: next_enabled (Helper)
// Purpose: Skips disabled edges in an adjacency list.
static const Edge *next_enabled(const Edge *e) {
    while (e && !e->enabled) e = e->next;
    return e;
}

// Function: graph_dfs (Iterative DFS)
// Purpose: Pre-order visit from one source, with tree and back edges.
// Logic: 1. Push the source as a frame (vertex, next edge to try).
//        2. Pop a frame. No edge left: colour the vertex BLACK.
//        3. Otherwise push the frame back, moved on by one edge, and look at
//           the neighbour w: WHITE -> tree edge, visit w and push it;
//           GREY -> back edge (w is an ancestor), so there is a cycle.
// Complexity: time O(V + E), space O(V) (plus the recorded back edges).
DfsResult graph_dfs(const Graph *g, int source) {
    DfsResult r = {.parent = filled(g->bound, -1)};
    if (!graph_alive(g, source)) return r;
    int *colour = filled(g->bound, WHITE);
    LinkedStack stack;
    stack_init(&stack, sizeof(Frame));
    colour[source] = GREY;
    iv_push(&r.order, source);
    stack_push(&stack, &(Frame){source, g->slots[source].head});
    Frame f;
    while (stack_pop(&stack, &f)) {
        const Edge *e = next_enabled(f.next);
        if (!e) {
            colour[f.v] = BLACK; /* all neighbours done */
            continue;
        }
        stack_push(&stack, &(Frame){f.v, e->next}); /* resume here later */
        ++r.edges_examined;
        int w = e->to;
        if (colour[w] == WHITE) {
            colour[w] = GREY;
            r.parent[w] = f.v;
            iv_push(&r.order, w);
            ++r.tree_edges;
            stack_push(&stack, &(Frame){w, g->slots[w].head});
        } else if (colour[w] == GREY) { /* an edge back to an ancestor: a cycle */
            if (r.back_count == r.back_cap) {
                r.back_cap = r.back_cap ? r.back_cap * 2 : 8;
                r.back_edges = x_realloc(r.back_edges, (size_t)r.back_cap * sizeof *r.back_edges);
            }
            r.back_edges[r.back_count++] = (VertexPair){f.v, w};
        }
    }
    x_free(colour);
    return r;
}

// Function: dfs_free
// Purpose: Frees the arrays owned by a DFS result.
void dfs_free(DfsResult *r) {
    iv_free(&r->order);
    x_free(r->parent);
    x_free(r->back_edges);
}
