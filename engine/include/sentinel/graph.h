/* graph.h - weighted, directed graph stored as an ADJACENCY LIST.
 *
 * Vertex v owns a singly linked list of outgoing edges. A directed edge u -> v
 * means "an attacker who controls u could attempt to move to v" over some
 * protocol; the edge cost is -ln(p), where p is the estimated success
 * probability of that hop (see model.h), so lower cost = easier move.
 *
 * Vertex ids are stable: a removed vertex leaves a dead slot instead of
 * shifting every other id, because the hash indexes, trie payloads and AVL
 * records all refer to them.
 *
 * Space: O(V + E).
 *   add_vertex ....... O(1) amortised
 *   add_edge ......... O(out-degree(u))  (duplicate check)
 *   remove_edge ...... O(out-degree(u))
 *   remove_vertex .... O(V + E)          (incoming edges live in every list) */
#ifndef SENTINEL_GRAPH_H
#define SENTINEL_GRAPH_H

#include "sentinel/util.h"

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

void graph_init(Graph *g);
void graph_free(Graph *g); /* leaves an empty, reusable graph */
int graph_add_vertex(Graph *g);
bool graph_remove_vertex(Graph *g, int v);
bool graph_alive(const Graph *g, int v);
/* False for self loops, dead endpoints, negative costs or a duplicate u->v. */
bool graph_add_edge(Graph *g, int u, int v, double cost, int tag);
bool graph_remove_edge(Graph *g, int u, int v);
Edge *graph_find_edge(const Graph *g, int u, int v);
const Edge *graph_first_edge(const Graph *g, int u);
int graph_out_degree(const Graph *g, int u);
/* A new graph with every enabled edge reversed: "who can reach this asset?" */
Graph graph_transpose(const Graph *g);

/* -------------------------------------------------------------- algorithms
 * Result arrays are indexed by vertex id (length = graph bound). */
typedef struct {
    IntVec order; /* visit order */
    int *hops;    /* hops from the nearest source, -1 = unreachable */
    int *parent;  /* BFS tree parent, -1 for sources / unreachable */
    int edges_examined;
} BfsResult;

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

typedef struct {
    double *dist; /* COST_INF = unreachable */
    int *parent;
    IntVec settled;
    long long relaxations; /* successful dist improvements */
    long long decrease_keys;
    long long heap_comparisons;
} DijkstraResult;

typedef struct {
    IntVec *paths; /* stored paths, up to store_limit */
    int count, cap;
    long long total_found; /* all simple paths found, up to count_limit */
    long long nodes_expanded;
    bool truncated; /* count_limit was hit */
} PathEnumeration;

BfsResult graph_bfs(const Graph *g, const int *sources, int n); /* multi-source */
DfsResult graph_dfs(const Graph *g, int source);                /* explicit stack */
DijkstraResult graph_dijkstra(const Graph *g, const int *sources, int n);
/* All simple paths s -> t with at most max_hops edges (backtracking DFS). */
PathEnumeration graph_paths(const Graph *g, int s, int t, int max_hops, int store_limit, long long count_limit);
/* Directed cycle detection (white/grey/black DFS): one cycle, or empty. */
IntVec graph_find_cycle(const Graph *g);
/* Follows parent pointers back from target, giving source .. target. */
IntVec graph_path_to(const int *parent, int target);

void bfs_free(BfsResult *r);
void dfs_free(DfsResult *r);
void dijkstra_free(DijkstraResult *r);
void paths_free(PathEnumeration *p);

/* -------------------------------------------------------- adjacency matrix
 * For the DSA Lab comparison: O(V^2) space, O(1) edge test, O(V^2) BFS because
 * every row must be scanned. Live vertex ids are compacted to 0..n-1. */
typedef struct {
    int n;
    double *w;     /* n * n weights, COST_INF if absent */
    int *vertex;   /* matrix index -> vertex id */
    int *index_of; /* vertex id -> matrix index, or -1 */
} AdjacencyMatrix;

AdjacencyMatrix matrix_from_graph(const Graph *g);
void matrix_free(AdjacencyMatrix *m);
IntVec matrix_bfs(const AdjacencyMatrix *m, int source, long long *cells_scanned);
/* Floyd-Warshall all-pairs cheapest cost, O(V^3). Caller frees with x_free. */
double *matrix_floyd_warshall(const AdjacencyMatrix *m);

#endif
