// ============================================================
// ALGORITHM: SIMPLE-PATH ENUMERATION (BACKTRACKING)
// ============================================================
// Original source: engine/src/graph.c
// Structs from:    engine/include/sentinel/graph.h
// Functions: search_from, graph_paths, paths_free
//
// Recursive DFS that lists every path without a repeated vertex, up to a hop
// limit: choose a neighbour, explore it, then undo the choice.
// In Sentinel: counts the alternative routes to a critical device.
// Complexity: exponential, O(b^h) calls for branching factor b and h hops.
// Space O(V + h) plus the stored paths.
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

// Function: iv_copy (Deep Copy)
IntVec iv_copy(const IntVec *v) {
    IntVec c = {0};
    if (v->len) {
        c.data = x_malloc((size_t)v->len * sizeof *c.data);
        memcpy(c.data, v->data, (size_t)v->len * sizeof *c.data);
        c.len = c.cap = v->len;
    }
    return c;
}

// Function: iv_free (Destroy)
void iv_free(IntVec *v) {
    x_free(v->data);
    *v = (IntVec){0};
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

// ============================================================
// SIMPLE-PATH ENUMERATION (BACKTRACKING): THE IMPLEMENTATION
// ============================================================
// ---- copied from engine/include/sentinel/graph.h
typedef struct {
    IntVec *paths; /* stored paths, up to store_limit */
    int count, cap;
    long long total_found; /* all simple paths found, up to count_limit */
    long long nodes_expanded;
    bool truncated; /* count_limit was hit */
} PathEnumeration;

// ---- copied from engine/src/graph.c
typedef struct {
    const Graph *g;
    int target, max_hops, store_limit;
    long long count_limit;
    bool *on_path;
    IntVec path;
    PathEnumeration *out;
} PathSearch;

// Function: search_from (Recursive Backtracking Step)
// Purpose: Extends the current path from u in every possible way.
// Logic: Target reached: count the path and store a copy (up to the limit).
// Hop limit reached: stop. Otherwise, for each free neighbour:
// CHOOSE (mark, append) -> EXPLORE (recurse) -> UN-CHOOSE (remove, unmark).
// Complexity: exponential in the worst case, O(b^h) calls for branching
// factor b and at most h hops; the limits keep it practical.
static void search_from(PathSearch *s, int u) {
    PathEnumeration *out = s->out;
    ++out->nodes_expanded;
    if (u == s->target) {
        ++out->total_found;
        if (out->count < s->store_limit) {
            if (out->count == out->cap) {
                out->cap = out->cap ? out->cap * 2 : 16;
                out->paths = x_realloc(out->paths, (size_t)out->cap * sizeof *out->paths);
            }
            out->paths[out->count++] = iv_copy(&s->path);
        }
        if (out->total_found >= s->count_limit) out->truncated = true;
        return;
    }
    if (s->path.len - 1 >= s->max_hops) return;
    for (const Edge *e = s->g->slots[u].head; e && !out->truncated; e = e->next) {
        if (!e->enabled || s->on_path[e->to]) continue; /* simple paths only */
        s->on_path[e->to] = true;
        iv_push(&s->path, e->to);
        search_from(s, e->to);
        --s->path.len; /* backtrack */
        s->on_path[e->to] = false;
    }
}

// Function: graph_paths (All Simple Paths)
// Purpose: Paths s -> t of at most max_hops edges. Stores up to
// store_limit of them and stops counting at count_limit.
// Space: O(V + max_hops), plus the stored paths.
PathEnumeration graph_paths(const Graph *g, int s, int t, int max_hops, int store_limit, long long count_limit) {
    PathEnumeration out = {0};
    if (!graph_alive(g, s) || !graph_alive(g, t)) return out;
    PathSearch search = {.g = g, .target = t, .max_hops = max_hops, .store_limit = store_limit,
                         .count_limit = count_limit, .on_path = x_calloc((size_t)g->bound, sizeof(bool)), .out = &out};
    search.on_path[s] = true;
    iv_push(&search.path, s);
    search_from(&search, s);
    iv_free(&search.path);
    x_free(search.on_path);
    return out;
}

// Function: paths_free
// Purpose: Frees every stored path, then the array that holds them.
void paths_free(PathEnumeration *p) {
    for (int i = 0; i < p->count; ++i) iv_free(&p->paths[i]);
    x_free(p->paths);
}
