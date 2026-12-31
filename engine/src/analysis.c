// ============================================================
// ALGORITHMS IN THIS FILE (search for the names in capitals)
//   ROUTE COMPARISON ......... BFS vs Dijkstra vs backtracking DFS
//   REVERSE REACHABILITY ..... graph transpose + BFS + Dijkstra
//   AVL RANGE QUERY .......... cmd_vulnerabilities, cmd_risk_index
//   ALGORITHM: CHOKE-POINT ANALYSIS (REMOVE AND RE-RUN BFS)
// The implementations are in graph.c, linear.c, min_heap.c, avl_tree.c.
// Sorting uses the C library's qsort with the comparison functions here.
// ============================================================

/* analysis.c - traversals, path comparison, reverse reachability, vulnerability
 * and risk queries, choke points and per-device explanations. */
#include "sentinel/engine.h"

#include <math.h>
#include <stdlib.h>
#include <string.h>

/* =============================================================== traversal */
static Json *step_json(const Engine *e, int v, int parent) {
    Json *j = json_object();
    json_set_str(j, "id", e->devices[v].id);
    json_set(j, "from", parent >= 0 ? json_str(e->devices[parent].id) : json_null());
    return j;
}

// Runs BFS, DFS or Dijkstra from one device and lists the steps, so the UI
// can animate the traversal.
Json *cmd_traverse(Engine *e, const Json *a) {
    const char *algo = json_get_str(a, "algo", "bfs");
    int s = engine_require(e, json_get_str(a, "source", ""));
    if (s < 0) return NULL;
    Json *r = json_object(), *steps = json_array();
    json_set_str(r, "algorithm", algo);
    json_set_str(r, "source", e->devices[s].id);
    json_set(r, "steps", steps);
    if (strcmp(algo, "bfs") == 0) {
        BfsResult b = graph_bfs(&e->graph, &s, 1);
        for (int i = 0; i < b.order.len; ++i) {
            int v = b.order.data[i];
            Json *j = step_json(e, v, b.parent[v]);
            json_set_num(j, "depth", b.hops[v]);
            json_push(steps, j);
        }
        json_set_num(r, "edgesExamined", b.edges_examined);
        json_set_str(r, "structure", "circular queue (FIFO)");
        json_set_str(r, "complexity", "O(V + E)");
        bfs_free(&b);
    } else if (strcmp(algo, "dfs") == 0) {
        DfsResult d = graph_dfs(&e->graph, s);
        int *depth = x_calloc((size_t)e->graph.bound, sizeof *depth);
        Json *back = json_array();
        for (int i = 0; i < d.order.len; ++i) {
            int v = d.order.data[i];
            if (d.parent[v] >= 0) depth[v] = depth[d.parent[v]] + 1;
            Json *j = step_json(e, v, d.parent[v]);
            json_set_num(j, "depth", depth[v]);
            json_push(steps, j);
        }
        for (int i = 0; i < d.back_count; ++i) {
            Json *pair = json_array();
            json_push(pair, json_str(e->devices[d.back_edges[i].from].id));
            json_push(pair, json_str(e->devices[d.back_edges[i].to].id));
            json_push(back, pair);
        }
        json_set(r, "backEdges", back);
        json_set_num(r, "edgesExamined", d.edges_examined);
        json_set_str(r, "structure", "linked stack (LIFO)");
        json_set_str(r, "complexity", "O(V + E)");
        x_free(depth);
        dfs_free(&d);
    } else if (strcmp(algo, "dijkstra") == 0) {
        DijkstraResult dj = graph_dijkstra(&e->graph, &s, 1);
        for (int i = 0; i < dj.settled.len; ++i) {
            int v = dj.settled.data[i];
            Json *j = step_json(e, v, dj.parent[v]);
            json_set_num(j, "cost", dj.dist[v]);
            json_set_num(j, "probability", exp(-dj.dist[v]));
            json_push(steps, j);
        }
        json_set_num(r, "relaxations", (double)dj.relaxations);
        json_set_num(r, "decreaseKeys", (double)dj.decrease_keys);
        json_set_str(r, "structure", "indexed binary min-heap");
        json_set_str(r, "complexity", "O((V + E) log V)");
        dijkstra_free(&dj);
    } else {
        json_free(r);
        return engine_fail(e, "algo must be bfs, dfs or dijkstra");
    }
    return r;
}

// ============================================================
// ROUTE COMPARISON
// ============================================================

/* ========================================================= path comparison */
typedef struct {
    int index;
    double probability;
} Alternative;

// Function: compare_alternatives (Comparison Function for qsort)
// Purpose: Most probable route first; ties keep the order of discovery.
static int compare_alternatives(const void *a, const void *b) {
    const Alternative *x = a, *y = b;
    if (x->probability != y->probability) return x->probability > y->probability ? -1 : 1;
    return compare_ints(&x->index, &y->index);
}

/* Consumes the path. */
static Json *route_json(Engine *e, IntVec path, const char *label, const char *algorithm, const char *why) {
    Json *j = path_json(e, &path);
    json_set_str(j, "label", label);
    json_set_str(j, "algorithm", algorithm);
    json_set_str(j, "why", why);
    iv_free(&path);
    return j;
}

// Function: engine_compare_paths (Three Ideas of "Best" Route)
// Purpose: BFS = fewest hops, Dijkstra = most probable, backtracking DFS =
// highest total severity among all simple paths of up to 8 hops.
Json *engine_compare_paths(Engine *e, int s, int t) {
    if (s == t) return engine_fail(e, "source and target must be different devices");
    Json *r = json_object();
    json_set(r, "source", device_brief(e, s));
    json_set(r, "target", device_brief(e, t));
    BfsResult b = graph_bfs(&e->graph, &s, 1);
    json_set_bool(r, "reachable", b.hops[t] >= 0);
    if (b.hops[t] < 0) {
        json_set(r, "message", json_strf("%s is not reachable from %s with the current connections.", e->devices[t].id,
                                         e->devices[s].id));
        bfs_free(&b);
        return r;
    }
    DijkstraResult dj = graph_dijkstra(&e->graph, &s, 1);
    Json *routes = json_array();
    json_push(routes, route_json(e, graph_path_to(b.parent, t), "Fewest hops", "BFS",
                                 "Breadth-first search explores layer by layer, so the first time it reaches the target it "
                                 "has used the minimum number of hops. It ignores how hard each hop is."));
    json_push(routes, route_json(e, graph_path_to(dj.parent, t), "Most probable", "Dijkstra",
                                 "Dijkstra minimises the sum of -ln(p) over the hops, which is the same as maximising the "
                                 "product of hop success likelihoods. A longer path can win when each step is easier."));

    /* Highest-exposure route: greatest total severity of the open
     * vulnerabilities it touches; ties go to the more probable route. */
    PathEnumeration pe = graph_paths(&e->graph, s, t, 8, 4000, 20000);
    Alternative *alts = x_malloc((size_t)pe.count * sizeof *alts);
    int best = -1;
    double best_severity = -1, best_probability = -1;
    for (int i = 0; i < pe.count; ++i) {
        const IntVec *p = &pe.paths[i];
        double severity = 0, cost = 0;
        for (int k = 1; k < p->len; ++k) {
            severity += engine_max_cvss(e, p->data[k], NULL);
            cost += engine_connection(e, p->data[k - 1], p->data[k])->cost;
        }
        double probability = exp(-cost);
        alts[i] = (Alternative){i, probability};
        if (severity > best_severity + 1e-9 ||
            (fabs(severity - best_severity) < 1e-9 && probability > best_probability)) {
            best = i;
            best_severity = severity;
            best_probability = probability;
        }
    }
    if (best >= 0) {
        Json *exposure = route_json(e, iv_copy(&pe.paths[best]), "Highest exposure", "DFS enumeration",
                                    "Depth-first search enumerates every simple path (up to 8 hops). This route touches the "
                                    "most severe open vulnerabilities in total, so investigating along it covers the most "
                                    "exploitable systems, even if it is neither the shortest nor the most probable.");
        json_set_num(exposure, "severityTotal", best_severity);
        json_push(routes, exposure);
    }
    qsort(alts, (size_t)pe.count, sizeof *alts, compare_alternatives);
    Json *top = json_array();
    for (int i = 0; i < pe.count && i < 8; ++i) json_push(top, path_json(e, &pe.paths[alts[i].index]));
    json_set(r, "routes", routes);
    json_set(r, "alternatives", top);
    json_set_num(r, "pathsFound", (double)pe.total_found);
    json_set_bool(r, "truncated", pe.truncated);
    json_set_num(r, "nodesExpanded", (double)pe.nodes_expanded);
    json_set_str(r, "explanation",
                 "Path length counts hops. Path cost is the sum of -ln(p) for each hop, and lower cost means more likely. "
                 "Risk also weighs what the path touches. The three can disagree, so the shortest path is not "
                 "automatically the most dangerous.");
    x_free(alts);
    paths_free(&pe);
    dijkstra_free(&dj);
    bfs_free(&b);
    return r;
}

Json *cmd_compare_paths(Engine *e, const Json *a) {
    int s = engine_require(e, json_get_str(a, "source", ""));
    int t = s < 0 ? -1 : engine_require(e, json_get_str(a, "target", ""));
    return t < 0 ? NULL : engine_compare_paths(e, s, t);
}

// ============================================================
// REVERSE REACHABILITY
// ============================================================

/* ==================================================== reverse reachability */
typedef struct {
    int v;
    double cost;
} Reacher;

// Function: compare_reachers (Comparison Function for qsort)
// Purpose: Easiest starting point first; ties are ordered by vertex id.
static int compare_reachers(const void *a, const void *b) {
    const Reacher *x = a, *y = b;
    if (x->cost != y->cost) return x->cost < y->cost ? -1 : 1;
    return compare_ints(&x->v, &y->v);
}

// Function: engine_reachers (Who Can Reach the Target?)
// Purpose: Every device from which t can be attacked.
// Logic: One BFS and one Dijkstra from t on the TRANSPOSED graph, instead of
// a search from every device. Paths are reversed again before display.
Json *engine_reachers(Engine *e, int t) {
    Graph reversed = graph_transpose(&e->graph);
    BfsResult b = graph_bfs(&reversed, &t, 1);
    DijkstraResult dj = graph_dijkstra(&reversed, &t, 1); /* distance = cost from X to the target */
    Reacher *rows = x_malloc((size_t)b.order.len * sizeof *rows);
    int n = 0;
    for (int i = 0; i < b.order.len; ++i)
        if (b.order.data[i] != t) rows[n++] = (Reacher){b.order.data[i], dj.dist[b.order.data[i]]};
    qsort(rows, (size_t)n, sizeof *rows, compare_reachers);

    Json *list = json_array(), *entry_points = json_array(), *by_segment = n ? json_object() : json_null();
    for (int i = 0; i < n; ++i) {
        const Device *d = &e->devices[rows[i].v];
        IntVec path = graph_path_to(dj.parent, d->vid);
        iv_reverse(&path); /* parents lead to the target, so this is the real direction */
        Json *j = device_brief(e, d->vid);
        json_set_num(j, "hops", b.hops[d->vid]);
        json_set_num(j, "cost", rows[i].cost);
        json_set_num(j, "probability", exp(-rows[i].cost));
        json_set_num(j, "exposure", d->exposure);
        json_set(j, "path", path_json(e, &path));
        json_set_num(by_segment, d->segment, json_get_int(by_segment, d->segment, 0) + 1);
        if (d->exposure >= 0.9) json_push(entry_points, json_clone(j));
        json_push(list, j);
        iv_free(&path);
    }
    Json *r = json_object();
    json_set(r, "target", device_brief(e, t));
    json_set(r, "reachers", list);
    json_set(r, "entryPoints", entry_points);
    json_set(r, "bySegment", by_segment);
    json_set_num(r, "count", n);
    json_set_str(r, "method", "BFS and Dijkstra on the transposed graph (every edge reversed), O(V + E) to build.");
    x_free(rows);
    dijkstra_free(&dj);
    bfs_free(&b);
    graph_free(&reversed);
    return r;
}

Json *cmd_reachers(Engine *e, const Json *a) {
    int t = engine_require(e, json_get_str(a, "target", ""));
    return t < 0 ? NULL : engine_reachers(e, t);
}

/* ========================================================= vulnerabilities */
typedef struct {
    const Engine *e;
    const double *dist;
    Json *list;
    int visited;
} VulnQuery;

static void push_vulnerability(VulnQuery *q, int record) {
    const Engine *e = q->e;
    const VulnRecord *rec = &e->vulns[record];
    const VulnDef *def = &k_catalogue[rec->def];
    const Device *d = &e->devices[rec->device];
    bool reachable = q->dist[rec->device] < COST_INF;
    double reach = d->status == STATUS_COMPROMISED ? 1.0 : (reachable ? exp(-q->dist[rec->device]) : 0.0);
    Json *parts = json_object();
    json_set_num(parts, "cvss", 100 * V_CVSS * def->cvss / 10.0);
    json_set_num(parts, "criticality", 100 * V_CRITICALITY * d->criticality / 5.0);
    json_set_num(parts, "reach", 100 * V_REACH * reach);
    json_set_num(parts, "kev", 100 * V_KEV * (def->kev ? 1 : 0));
    json_set_num(parts, "exposure", 100 * V_EXPOSURE * d->exposure);
    Json *j = json_object();
    json_set_num(j, "record", rec->id);
    json_set_str(j, "id", def->id);
    json_set_str(j, "name", def->name);
    json_set_str(j, "product", def->product);
    json_set_str(j, "summary", def->summary);
    json_set_num(j, "cvss", def->cvss);
    json_set_str(j, "band", severity_band(def->cvss));
    json_set_bool(j, "kev", def->kev);
    json_set_num(j, "epss", def->epss);
    json_set_str(j, "service", def->service);
    json_set_str(j, "technique", def->technique);
    json_set_bool(j, "synthetic", def->synthetic);
    json_set_bool(j, "patched", rec->patched);
    json_set(j, "device", device_brief(e, rec->device));
    json_set_num(j, "exposure", d->exposure);
    json_set_num(j, "reach", reach);
    json_set_bool(j, "reachable", reachable);
    json_set_num(j, "priority",
                 rec->patched ? 0.0 : vuln_priority(def->cvss, d->criticality / 5.0, reach, def->kev, d->exposure));
    json_set(j, "contributions", parts);
    json_push(q->list, j);
}

static void visit_severity(const void *key, int record, void *ctx) {
    (void)key;
    VulnQuery *q = ctx;
    ++q->visited;
    push_vulnerability(q, record);
}

/* A filter value as an index key (x 10); absurd input is clamped. */
static int key_x10(double value) {
    if (!(value > -1000)) return -10000;
    return value > 1000 ? 10000 : (int)lround(value * 10);
}

// AVL RANGE QUERY
// Function: cmd_vulnerabilities (CVSS Filter)
// Purpose: Weaknesses between two scores, from the severity index.
// Logic: avl_range skips subtrees outside the band: O(log n + k).
Json *cmd_vulnerabilities(Engine *e, const Json *a) {
    double min = json_get_num(a, "minCvss", 0), max = json_get_num(a, "maxCvss", 10);
    IntVec src = engine_compromised(e);
    DijkstraResult dj = graph_dijkstra(&e->graph, src.data, src.len);
    VulnQuery q = {e, dj.dist, json_array(), 0};
    /* The index is ordered by CVSS descending, so the range [max .. min] in key
     * order runs from most to least severe. Patched records are not indexed. */
    avl_range(&e->severity_tree, &(SeverityKey){key_x10(max), INT_MIN}, &(SeverityKey){key_x10(min), INT_MAX},
              visit_severity, &q);
    if (json_get_bool(a, "includePatched", true))
        for (int i = 0; i < e->vuln_count; ++i) {
            const VulnRecord *rec = &e->vulns[i];
            double cvss = k_catalogue[rec->def].cvss;
            if (rec->alive && rec->patched && cvss >= min && cvss <= max) push_vulnerability(&q, i);
        }
    Json *weights = json_object();
    json_set_num(weights, "cvss", V_CVSS);
    json_set_num(weights, "criticality", V_CRITICALITY);
    json_set_num(weights, "reach", V_REACH);
    json_set_num(weights, "kev", V_KEV);
    json_set_num(weights, "exposure", V_EXPOSURE);
    Json *r = json_object();
    json_set(r, "records", q.list);
    json_set_str(r, "index", "AVL tree keyed by (CVSS desc, record id); range query visits only matching keys");
    json_set_num(r, "indexHeight", avl_height(&e->severity_tree));
    json_set_num(r, "indexSize", (double)e->severity_tree.size);
    json_set_num(r, "rangeVisited", q.visited);
    json_set(r, "weights", weights);
    dijkstra_free(&dj);
    iv_free(&src);
    return r;
}

// ============================================================
// ALGORITHM: CHOKE-POINT ANALYSIS (REMOVE AND RE-RUN BFS)
// ============================================================
// Finds the devices and connections whose removal protects the most.
// Method: brute force. Remove each candidate in turn, run BFS again, count
// what is still reachable, and rank the candidates with a min-heap.

/* ============================================================ choke points */
typedef struct {
    int reached, crown;
} ReachCount;

typedef struct {
    const Engine *e;
    IntVec sources, crown; /* crown jewels that are not themselves sources */
    bool *is_source;
    ReachCount base;
} ChokeAnalysis;

// Function: reach_without (BFS With One Vertex or Edge Removed)
// Purpose: How many devices and crown jewels are still reachable?
// Logic: Normal multi-source BFS that refuses to enter vertex blocked or to
// use the edge edge_from -> edge_to; -1 means nothing is removed. The graph
// itself is not changed.
// Complexity: time O(V + E), space O(V).
/* BFS ignoring one vertex and/or one edge: what would remain after a fix? */
static ReachCount reach_without(const ChokeAnalysis *c, int blocked, int edge_from, int edge_to) {
    const Graph *g = &c->e->graph;
    ReachCount rc = {0};
    bool *seen = x_calloc((size_t)g->bound, sizeof *seen);
    CircularQueue q;
    queue_init(&q, (size_t)g->bound);
    for (int i = 0; i < c->sources.len; ++i) {
        seen[c->sources.data[i]] = true;
        queue_enqueue(&q, c->sources.data[i]);
    }
    int u;
    while (queue_dequeue(&q, &u)) {
        ++rc.reached;
        for (const Edge *e = graph_first_edge(g, u); e; e = e->next) {
            if (!e->enabled || seen[e->to] || e->to == blocked || (u == edge_from && e->to == edge_to)) continue;
            seen[e->to] = true;
            queue_enqueue(&q, e->to);
        }
    }
    for (int i = 0; i < c->crown.len; ++i) rc.crown += seen[c->crown.data[i]];
    queue_free(&q);
    x_free(seen);
    return rc;
}

// Function: benefit_key (Priority of a Fix)
// Purpose: Negative benefit, so the min-heap returns the BEST fix first. The
// factor 1000 makes one crown jewel outweigh any number of devices here.
/* Heap key of a fix: the most crown jewels cut first, then the most devices. */
static double benefit_key(const ChokeAnalysis *c, ReachCount rc) {
    return -((c->base.crown - rc.crown) * 1000.0 + (c->base.reached - rc.reached));
}

// Function: choke_nodes (Best Devices to Isolate)
// Purpose: One BFS per candidate device, then the top 6 from the heap.
// Complexity: O(V * (V + E)).
static Json *choke_nodes(const ChokeAnalysis *c) {
    const Engine *e = c->e;
    ReachCount *after = x_calloc((size_t)e->graph.bound, sizeof *after);
    MinHeap heap;
    heap_init(&heap, e->graph.bound);
    for (int v = 0; v < e->graph.bound; ++v) {
        if (!graph_alive(&e->graph, v) || c->is_source[v] || e->devices[v].criticality >= 5) continue;
        after[v] = reach_without(c, v, -1, -1);
        if (after[v].crown < c->base.crown || c->base.reached - after[v].reached > 1)
            heap_push(&heap, v, benefit_key(c, after[v]));
    }
    Json *nodes = json_array();
    while (heap.size && nodes->len < 6) {
        int v = heap_pop(&heap);
        Json *j = device_brief(e, v);
        json_set_num(j, "crownCut", c->base.crown - after[v].crown);
        json_set_num(j, "reachCut", c->base.reached - after[v].reached - 1); /* besides the device itself */
        json_set(j, "action", json_strf("Isolate or segment %s", e->devices[v].id));
        json_push(nodes, j);
    }
    heap_free(&heap);
    x_free(after);
    return nodes;
}

// Function: choke_edges (Best Connections to Block)
// Purpose: One BFS per connection, then the top 6 from the heap.
// Complexity: O(E * (V + E)).
static Json *choke_edges(const ChokeAnalysis *c) {
    const Engine *e = c->e;
    ReachCount *after = x_calloc((size_t)e->connection_count, sizeof *after);
    MinHeap heap;
    heap_init(&heap, e->connection_count);
    for (int i = 0; i < e->connection_count; ++i) {
        const Connection *k = &e->connections[i];
        const Edge *edge = k->alive ? graph_find_edge(&e->graph, k->from, k->to) : NULL;
        if (!edge || !edge->enabled) continue;
        after[i] = reach_without(c, -1, k->from, k->to);
        if (after[i].crown < c->base.crown || after[i].reached < c->base.reached)
            heap_push(&heap, i, benefit_key(c, after[i]));
    }
    Json *edges = json_array();
    while (heap.size && edges->len < 6) {
        int i = heap_pop(&heap);
        const Connection *k = &e->connections[i];
        Json *j = connection_json(e, k);
        json_set_num(j, "crownCut", c->base.crown - after[i].crown);
        json_set_num(j, "reachCut", c->base.reached - after[i].reached);
        json_set(j, "action", json_strf("Block %s from %s to %s", k->protocol, e->devices[k->from].id, e->devices[k->to].id));
        json_push(edges, j);
    }
    heap_free(&heap);
    x_free(after);
    return edges;
}

/* Sum over crown jewels of the most-probable-path likelihood exp(-dist). */
static double expected_exposure(const ChokeAnalysis *c, const double *dist) {
    double sum = 0;
    for (int i = 0; i < c->crown.len; ++i)
        if (dist[c->crown.data[i]] < COST_INF) sum += exp(-dist[c->crown.data[i]]);
    return sum;
}

// Function: choke_patches (Best Weaknesses to Patch)
// Purpose: Same idea with Dijkstra: patch one weakness at a time, recompute
// the edge costs and measure how much attack probability disappears.
/* Try each patch in turn, re-run Dijkstra and rank by the exposure removed. */
static Json *choke_patches(Engine *e, const ChokeAnalysis *c, double *base_exposure) {
    DijkstraResult before = graph_dijkstra(&e->graph, c->sources.data, c->sources.len);
    double base = expected_exposure(c, before.dist);
    double *after = x_calloc((size_t)e->vuln_count, sizeof *after);
    MinHeap heap;
    heap_init(&heap, e->vuln_count);
    for (int i = 0; i < e->vuln_count; ++i) {
        VulnRecord *rec = &e->vulns[i];
        if (!rec->alive || rec->patched || before.dist[rec->device] >= COST_INF) continue;
        if (strcmp(k_catalogue[rec->def].service, "LOCAL") == 0 || c->is_source[rec->device]) continue;
        rec->patched = true;
        engine_recompute_edges(e);
        DijkstraResult dj = graph_dijkstra(&e->graph, c->sources.data, c->sources.len);
        rec->patched = false;
        after[i] = expected_exposure(c, dj.dist);
        dijkstra_free(&dj);
        if (base - after[i] > 1e-4) heap_push(&heap, i, -(base - after[i]));
    }
    engine_recompute_edges(e);
    Json *patches = json_array();
    while (heap.size && patches->len < 6) {
        int i = heap_pop(&heap);
        const VulnDef *def = &k_catalogue[e->vulns[i].def];
        const char *device = e->devices[e->vulns[i].device].id;
        Json *j = json_object();
        json_set_num(j, "record", i);
        json_set_str(j, "vuln", def->id);
        json_set_str(j, "name", def->name);
        json_set_str(j, "device", device);
        json_set_num(j, "exposureBefore", base);
        json_set_num(j, "exposureAfter", after[i]);
        json_set(j, "action", json_strf("Patch %s on %s", def->id, device));
        json_push(patches, j);
    }
    heap_free(&heap);
    x_free(after);
    dijkstra_free(&before);
    *base_exposure = base;
    return patches;
}

Json *cmd_choke_points(Engine *e, const Json *a) {
    (void)a;
    Json *r = json_object();
    ChokeAnalysis c = {.e = e, .sources = engine_compromised(e)};
    json_set_bool(r, "active", c.sources.len > 0);
    if (!c.sources.len) {
        json_set(r, "nodes", json_array());
        json_set(r, "edges", json_array());
        json_set(r, "patches", json_array());
        return r;
    }
    c.is_source = x_calloc((size_t)e->graph.bound, sizeof *c.is_source);
    for (int i = 0; i < c.sources.len; ++i) c.is_source[c.sources.data[i]] = true;
    IntVec crown = engine_crown_jewels(e);
    for (int i = 0; i < crown.len; ++i)
        if (!c.is_source[crown.data[i]]) iv_push(&c.crown, crown.data[i]);
    c.base = reach_without(&c, -1, -1, -1);
    double exposure;
    json_set_num(r, "baseReached", c.base.reached - c.sources.len);
    json_set_num(r, "baseCrown", c.base.crown);
    json_set(r, "nodes", choke_nodes(&c));
    json_set(r, "edges", choke_edges(&c));
    json_set(r, "patches", choke_patches(e, &c, &exposure));
    json_set_num(r, "expectedExposure", exposure);
    json_set_str(r, "method",
                 "Each candidate is removed virtually and BFS re-run (O(V+E) each); patch impact re-runs Dijkstra. "
                 "Candidates are ranked with a min-heap keyed by negative benefit. Expected exposure = sum over crown "
                 "jewels of exp(-cheapest path cost).");
    iv_free(&crown);
    iv_free(&c.crown);
    iv_free(&c.sources);
    x_free(c.is_source);
    return r;
}

/* ============================================================== risk index */
typedef struct {
    const Engine *e;
    Json *list;
} RiskQuery;

static void push_risk(const void *key, int vid, void *ctx) {
    RiskQuery *q = ctx;
    Json *j = device_brief(q->e, vid);
    json_set_num(j, "score", ((const RiskKey *)key)->score_x10 / 10.0);
    json_push(q->list, j);
}

// Function: risk_tree_json (Pre-Order Traversal of the AVL Tree)
// Purpose: Copies the tree's shape, heights and balance factors for the UI.
// Complexity: O(n).
static Json *risk_tree_json(const AvlNode *n) {
    if (!n) return json_null();
    const RiskKey *k = (const void *)n->key;
    Json *j = json_object();
    json_set_str(j, "key", k->id);
    json_set_num(j, "score", k->score_x10 / 10.0);
    json_set_num(j, "height", n->height);
    json_set_num(j, "balance", avl_balance(n));
    json_set(j, "left", risk_tree_json(n->left));
    json_set(j, "right", risk_tree_json(n->right));
    return j;
}

// AVL RANGE QUERY
// Function: cmd_risk_index (Devices in a Risk Band)
// Purpose: Devices between two scores, highest first: O(log n + k).
Json *cmd_risk_index(Engine *e, const Json *a) {
    RiskQuery q = {e, json_array()};
    /* "" sorts before every device id and "\x7f" after, so whole scores match. */
    avl_range(&e->risk_tree, &(RiskKey){key_x10(json_get_num(a, "maxScore", 100)), ""},
              &(RiskKey){key_x10(json_get_num(a, "minScore", 0)), "\x7f"}, push_risk, &q);
    Json *r = json_object();
    json_set(r, "devices", q.list);
    json_set_num(r, "height", avl_height(&e->risk_tree));
    json_set_num(r, "size", (double)e->risk_tree.size);
    json_set_num(r, "rotations", (double)e->risk_tree.rotations);
    json_set(r, "tree", risk_tree_json(e->risk_tree.root));
    return r;
}

/* ================================================================= explain */
Json *engine_explain(Engine *e, int v) {
    const Device *d = &e->devices[v];
    IntVec src = engine_compromised(e);
    DijkstraResult dj = graph_dijkstra(&e->graph, src.data, src.len);
    int *down = engine_downstream(e);
    RiskBreakdown risk = engine_risk(e, v, dj.dist, down);
    bool kev;
    double cvss = engine_max_cvss(e, v, &kev);

    Json *lines = json_array();
    json_push(lines, json_strf("%s (%s) scores %.1f/100, so the recommended action is \"%s\".", d->id, d->name, risk.score,
                               risk.action));
    json_push(lines, json_strf("Criticality %d/5 contributes %.1f points. Its role: %s.", d->criticality,
                               100 * W_CRITICALITY * risk.criticality, d->role));
    if (cvss > 0)
        json_push(lines, json_strf("Its most severe open weakness has CVSS %.1f (%s)%s.", cvss, severity_band(cvss),
                                   kev ? ", and at least one is on the CISA KEV list" : ""));
    else
        json_push(lines, json_str("It has no open vulnerabilities in the inventory."));
    if (d->status == STATUS_COMPROMISED) {
        json_push(lines, json_str("It is marked as compromised in this simulation."));
    } else if (dj.dist[v] < COST_INF) {
        IntVec path = graph_path_to(dj.parent, v);
        StrBuf route = {0};
        for (int i = 0; i < path.len; ++i) sb_printf(&route, "%s%s", i ? " -> " : "", e->devices[path.data[i]].id);
        double p = exp(-dj.dist[v]);
        json_push(lines, json_strf("It is reachable from the compromised set via %s with an estimated likelihood of %.*f%%.",
                                   route.data, p < 0.1 ? 1 : 0, p * 100.0));
        sb_free(&route);
        iv_free(&path);
    } else if (src.len) {
        json_push(lines, json_str("It is not reachable from the current compromised set."));
    }
    json_push(lines, json_strf("From this device an attacker could reach %d other devices (downstream factor %.2f).", down[v],
                               risk.downstream));
    Json *r = json_object();
    json_set(r, "device", device_brief(e, v));
    json_set(r, "risk", risk_json(&risk));
    json_set(r, "explanation", lines);
    x_free(down);
    dijkstra_free(&dj);
    iv_free(&src);
    return r;
}

Json *cmd_explain(Engine *e, const Json *a) {
    int v = engine_require(e, json_get_str(a, "id", ""));
    return v < 0 ? NULL : engine_explain(e, v);
}
