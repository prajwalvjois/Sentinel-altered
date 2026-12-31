// ============================================================
// DSA IN THIS FILE (search for the names in capitals)
//   DATA STRUCTURE: GRAPH (ADJACENCY LIST)
//   ALGORITHM: GRAPH TRANSPOSE
//   ALGORITHM: BREADTH-FIRST SEARCH (BFS)
//   ALGORITHM: DEPTH-FIRST SEARCH (DFS)
//   ALGORITHM: CYCLE DETECTION
//   ALGORITHM: DIJKSTRA'S SHORTEST PATH
//   ALGORITHM: SIMPLE-PATH ENUMERATION (BACKTRACKING)
//   ALGORITHM: PATH RECONSTRUCTION
//   DATA STRUCTURE: ADJACENCY MATRIX
//   ALGORITHM: BFS ON THE ADJACENCY MATRIX
//   ALGORITHM: FLOYD-WARSHALL
// Struct definitions: engine/include/sentinel/graph.h
// V = vertices, E = edges.
// ============================================================

#include "sentinel/graph.h"

#include "sentinel/linear.h"
#include "sentinel/min_heap.h"

#include <string.h>

// ============================================================
// DATA STRUCTURE: GRAPH (ADJACENCY LIST)
// ============================================================
// Directed, weighted graph. slots[] is a dynamic array indexed by vertex
// id; slots[v].head points to a singly linked list of the edges leaving v.
//     slots[0] -> [to 2] -> [to 5] -> NULL
//     slots[1] -> NULL
// Memory: slots[] grows by doubling (x_realloc); every Edge node is
// allocated separately (x_malloc). Space: O(V + E).
// In Sentinel: vertex = device, edge = connection an attacker could use.

/* =================================================================== graph */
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

// ============================================================
// ALGORITHM: GRAPH TRANSPOSE
// ============================================================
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

// Function: filled (Helper)
// Purpose: Allocates an int array and sets every element to value, for
// example parent[] = -1 or colour[] = WHITE.
// Complexity: O(n).
/* An int array of length n with every element set to value. */
static int *filled(int n, int value) {
    int *a = x_malloc((size_t)n * sizeof *a);
    for (int i = 0; i < n; ++i) a[i] = value;
    return a;
}

// ============================================================
// ALGORITHM: BREADTH-FIRST SEARCH (BFS)
// ============================================================
// Visits vertices in layers: all at 0 hops, then 1 hop, then 2 hops ...
// Structure used: CircularQueue (FIFO), see linear.c.
// hops[v] doubles as the visited mark: -1 means "not seen yet".

/* ===================================================================== BFS */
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

// ============================================================
// ALGORITHM: DEPTH-FIRST SEARCH (DFS)
// ============================================================
// Goes as deep as possible along one branch, then backtracks.
// Structure used: LinkedStack (LIFO), see linear.c. An explicit stack
// replaces recursion, so a deep graph cannot overflow the C call stack.
// Colours: WHITE = unseen, GREY = on the current path, BLACK = finished.

/* ===================================================================== DFS */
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

// ============================================================
// ALGORITHM: CYCLE DETECTION
// ============================================================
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

// ============================================================
// ALGORITHM: DIJKSTRA'S SHORTEST PATH
// ============================================================
// Greedy: always settle the unsettled vertex with the smallest distance.
// Structure used: indexed MinHeap with decrease-key, see min_heap.c.
// Edge cost = -ln(p), so the cheapest path is the MOST PROBABLE path and
// exp(-dist) is its probability. Costs are never negative, as required.

/* ================================================================ Dijkstra */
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

// ============================================================
// ALGORITHM: SIMPLE-PATH ENUMERATION (BACKTRACKING)
// ============================================================
// Recursive DFS that lists every path from s to t without repeating a
// vertex. on_path[] marks the vertices of the path being built; leaving a
// vertex clears its mark, so another path may use it.

/* ====================================================== simple-path search */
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

// ============================================================
// ALGORITHM: PATH RECONSTRUCTION
// ============================================================
// Function: graph_path_to (Follow Parent Pointers)
// Purpose: Turns the parent[] of BFS or Dijkstra into a source .. target path.
// Logic: Walks target -> parent -> ... -> source (-1), then reverses.
// Complexity: O(length of the path).
IntVec graph_path_to(const int *parent, int target) {
    IntVec p = {0};
    for (int v = target; v != -1; v = parent[v]) iv_push(&p, v);
    iv_reverse(&p);
    return p;
}

// ============================================================
// DATA STRUCTURE: ADJACENCY MATRIX
// ============================================================
// n x n table in one block: cell (i, j) is w[i * n + j], the cost of i -> j,
// or COST_INF if there is no edge. Live vertex ids are compacted to 0..n-1;
// vertex[] and index_of[] translate between the two numberings.
// Used by the DSA Lab to compare it with the adjacency list.
// Edge test O(1), space O(V^2).

/* ======================================================== adjacency matrix */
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

// ============================================================
// ALGORITHM: BFS ON THE ADJACENCY MATRIX
// ============================================================
// Function: matrix_bfs
// Purpose: The same BFS as graph_bfs, on the matrix, to compare the work.
// Logic: To find the neighbours of u it must scan the whole row u, even if
// almost every cell is empty.
// Complexity: time O(V^2), space O(V).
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

// ============================================================
// ALGORITHM: FLOYD-WARSHALL
// ============================================================
// Function: matrix_floyd_warshall (All-Pairs Shortest Paths)
// Purpose: Cheapest cost between every pair of vertices.
// Logic: Dynamic programming. After round k, d[i][j] is the cheapest path
// that uses only vertices 0..k in between:
//     d[i][j] = min(d[i][j], d[i][k] + d[k][j])
// k must be the OUTER loop. Rows with no path i -> k are skipped.
// Complexity: time O(V^3), space O(V^2).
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
