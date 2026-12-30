#include "sentinel/graph.h"

#include "sentinel/linear.h"
#include "sentinel/min_heap.h"

#include <string.h>

/* =================================================================== graph */
void graph_init(Graph *g) { *g = (Graph){0}; }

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

void graph_free(Graph *g) {
    for (int v = 0; v < g->bound; ++v) free_edges(g->slots[v].head);
    x_free(g->slots);
    *g = (Graph){0};
}

bool graph_alive(const Graph *g, int v) { return v >= 0 && v < g->bound && g->slots[v].alive; }

int graph_add_vertex(Graph *g) {
    if (g->bound == g->cap) {
        g->cap = g->cap ? g->cap * 2 : 16;
        g->slots = x_realloc(g->slots, (size_t)g->cap * sizeof *g->slots);
    }
    g->slots[g->bound] = (VertexSlot){.alive = true};
    ++g->vertices;
    return g->bound++;
}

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

bool graph_remove_vertex(Graph *g, int v) {
    if (!graph_alive(g, v)) return false;
    g->edges -= free_edges(g->slots[v].head); /* outgoing */
    g->slots[v].head = NULL;
    for (int u = 0; u < g->bound; ++u) graph_remove_edge(g, u, v); /* incoming */
    g->slots[v].alive = false;
    --g->vertices;
    return true;
}

Edge *graph_find_edge(const Graph *g, int u, int v) {
    if (!graph_alive(g, u)) return NULL;
    Edge *e = g->slots[u].head;
    while (e && e->to != v) e = e->next;
    return e;
}

const Edge *graph_first_edge(const Graph *g, int u) { return graph_alive(g, u) ? g->slots[u].head : NULL; }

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

int graph_out_degree(const Graph *g, int u) {
    int d = 0;
    for (const Edge *e = graph_first_edge(g, u); e; e = e->next) ++d;
    return d;
}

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

/* An int array of length n with every element set to value. */
static int *filled(int n, int value) {
    int *a = x_malloc((size_t)n * sizeof *a);
    for (int i = 0; i < n; ++i) a[i] = value;
    return a;
}

/* ===================================================================== BFS */
BfsResult graph_bfs(const Graph *g, const int *sources, int n) {
    BfsResult r = {.hops = filled(g->bound, -1), .parent = filled(g->bound, -1)};
    CircularQueue q;
    queue_init(&q, (size_t)g->bound);
    for (int i = 0; i < n; ++i) {
        int s = sources[i];
        if (!graph_alive(g, s) || r.hops[s] != -1) continue;
        r.hops[s] = 0;
        queue_enqueue(&q, s);
    }
    int u;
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

void bfs_free(BfsResult *r) {
    iv_free(&r->order);
    x_free(r->hops);
    x_free(r->parent);
}

/* ===================================================================== DFS */
enum { WHITE, GREY, BLACK }; /* unseen, on the stack, finished */

/* A stack frame = a vertex and the next edge to explore, so a vertex can be
 * resumed after returning from a child, exactly like the recursive version. */
typedef struct {
    int v;
    const Edge *next;
} Frame;

static const Edge *next_enabled(const Edge *e) {
    while (e && !e->enabled) e = e->next;
    return e;
}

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

void dfs_free(DfsResult *r) {
    iv_free(&r->order);
    x_free(r->parent);
    x_free(r->back_edges);
}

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

/* ================================================================ Dijkstra */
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
        int u = heap_pop(&frontier);
        settled[u] = true;
        iv_push(&r.settled, u);
        for (const Edge *e = g->slots[u].head; e; e = e->next) {
            if (!e->enabled || settled[e->to]) continue;
            double candidate = r.dist[u] + e->cost;
            if (candidate >= r.dist[e->to] - 1e-12) continue;
            ++r.relaxations;
            r.dist[e->to] = candidate;
            r.parent[e->to] = u;
            if (heap_update_key(&frontier, e->to, candidate)) ++r.decrease_keys;
            else heap_push(&frontier, e->to, candidate);
        }
    }
    r.heap_comparisons = frontier.comparisons;
    heap_free(&frontier);
    x_free(settled);
    return r;
}

void dijkstra_free(DijkstraResult *r) {
    x_free(r->dist);
    x_free(r->parent);
    iv_free(&r->settled);
}

/* ====================================================== simple-path search */
typedef struct {
    const Graph *g;
    int target, max_hops, store_limit;
    long long count_limit;
    bool *on_path;
    IntVec path;
    PathEnumeration *out;
} PathSearch;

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

void paths_free(PathEnumeration *p) {
    for (int i = 0; i < p->count; ++i) iv_free(&p->paths[i]);
    x_free(p->paths);
}

IntVec graph_path_to(const int *parent, int target) {
    IntVec p = {0};
    for (int v = target; v != -1; v = parent[v]) iv_push(&p, v);
    iv_reverse(&p);
    return p;
}

/* ======================================================== adjacency matrix */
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

void matrix_free(AdjacencyMatrix *m) {
    x_free(m->w);
    x_free(m->vertex);
    x_free(m->index_of);
    *m = (AdjacencyMatrix){0};
}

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

double *matrix_floyd_warshall(const AdjacencyMatrix *m) {
    int n = m->n;
    size_t bytes = (size_t)n * (size_t)n * sizeof(double);
    double *d = x_malloc(bytes);
    memcpy(d, m->w, bytes);
    for (int i = 0; i < n; ++i) d[i * n + i] = 0;
    for (int k = 0; k < n; ++k)
        for (int i = 0; i < n; ++i) {
            double ik = d[i * n + k];
            if (ik >= COST_INF) continue;
            for (int j = 0; j < n; ++j)
                if (ik + d[k * n + j] < d[i * n + j]) d[i * n + j] = ik + d[k * n + j];
        }
    return d;
}
