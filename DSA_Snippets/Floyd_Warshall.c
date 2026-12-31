// ============================================================
// ALGORITHM: FLOYD-WARSHALL
// ============================================================
// Original source: engine/src/graph.c
// Functions: matrix_floyd_warshall
//
// Dynamic programming: cheapest cost between every pair of vertices.
// In Sentinel: entry points x critical devices table in the DSA Lab.
// Complexity: time O(V^3), space O(V^2).
//
// The code below is copied unchanged from the project; only comments and
// the layout around it differ.

#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

// ---- copied from engine/include/sentinel/graph.h
#define COST_INF 1e18 /* unreachable */

typedef struct {
    int n;
    double *w;     /* n * n weights, COST_INF if absent */
    int *vertex;   /* matrix index -> vertex id */
    int *index_of; /* vertex id -> matrix index, or -1 */
} AdjacencyMatrix;

// ============================================================
// FLOYD-WARSHALL: THE IMPLEMENTATION
// ============================================================
// ---- copied from engine/src/graph.c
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
