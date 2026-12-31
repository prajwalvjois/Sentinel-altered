// ============================================================
// ALGORITHM: CYCLE DETECTION
// ============================================================
// Original source: engine/src/graph.c
// Functions: graph_find_cycle
//
// White / grey / black DFS on a directed graph: an edge to a GREY vertex (one
// still on the current path) closes a cycle.
// In Sentinel: finds loops of access, such as two servers that trust each other.
// Complexity: time O(V + E), space O(V).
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

// Function: iv_reverse (Reverse in Place)
void iv_reverse(IntVec *v) {
    for (int i = 0, j = v->len - 1; i < j; ++i, --j) {
        int t = v->data[i];
        v->data[i] = v->data[j];
        v->data[j] = t;
    }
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

// Function: stack_clear (Delete All)
void stack_clear(LinkedStack *s) {
    while (stack_pop(s, NULL)) {}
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

enum { WHITE, GREY, BLACK }; /* unseen, on the stack, finished */

/* A stack frame = a vertex and the next edge to explore, so a vertex can be
 * resumed after returning from a child, exactly like the recursive version. */
typedef struct {
    int v;
    const Edge *next;
} Frame;

// Function: next_enabled (Helper)
static const Edge *next_enabled(const Edge *e) {
    while (e && !e->enabled) e = e->next;
    return e;
}

// ============================================================
// CYCLE DETECTION: THE IMPLEMENTATION
// ============================================================
// ---- copied from engine/src/graph.c
// Function: graph_find_cycle (White / Grey / Black DFS)
// Purpose: Returns the vertices of one directed cycle, or an empty list.
// Logic: Runs the iterative DFS from every WHITE vertex, so disconnected
// parts are covered. An edge to a GREY vertex w closes a cycle; following
// parent[] from the current vertex back to w lists it (then reversed).
// Stops at the first cycle.
// Complexity: time O(V + E), space O(V).
IntVec graph_find_cycle(const Graph *g) {
    IntVec cycle = {0};
    int *colour = filled(g->bound, WHITE), *parent = filled(g->bound, -1);
    LinkedStack stack;
    stack_init(&stack, sizeof(Frame));
    for (int s = 0; s < g->bound && !cycle.len; ++s) {
        if (!graph_alive(g, s) || colour[s] != WHITE) continue;
        colour[s] = GREY;
        stack_push(&stack, &(Frame){s, g->slots[s].head});
        Frame f;
        while (!cycle.len && stack_pop(&stack, &f)) {
            const Edge *e = next_enabled(f.next);
            if (!e) {
                colour[f.v] = BLACK;
                continue;
            }
            stack_push(&stack, &(Frame){f.v, e->next});
            int w = e->to;
            if (colour[w] == WHITE) {
                colour[w] = GREY;
                parent[w] = f.v;
                stack_push(&stack, &(Frame){w, g->slots[w].head});
            } else if (colour[w] == GREY) {
                /* Back edge f.v -> w: the cycle is w ... f.v -> w. */
                for (int x = f.v; x != w && x != -1; x = parent[x]) iv_push(&cycle, x);
                iv_push(&cycle, w);
                iv_reverse(&cycle);
            }
        }
    }
    stack_clear(&stack);
    x_free(colour);
    x_free(parent);
    return cycle;
}
