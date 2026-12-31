// ============================================================
// ALGORITHMS USED IN THIS FILE, in the order the pipeline runs them
//   1 hash lookup ........... step_lookup
//   2 BFS ................... step_bfs
//   3 DFS + cycle detection . step_dfs
//   4 Dijkstra, backtracking  step_paths, path_census
//   5 min-heap (push / pop) . step_device_queue
//   6 heapify in O(n) ....... step_vuln_queue
//   7 AVL re-key + top-k .... step_risk_index
// The implementations are in graph.c, min_heap.c, hash_table.c, avl_tree.c.
// Sorting uses the C library's qsort with the comparison functions here.
// ============================================================

/* investigate.c - the investigation pipeline: hash lookup, BFS, DFS, Dijkstra,
 * priority queues, AVL re-index, classification and the written explanation. */
#include "sentinel/engine.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* A bool per vertex, true for the members of set. Free with x_free. */
static bool *membership(const Engine *e, const IntVec *set) {
    bool *in = x_calloc((size_t)e->graph.bound, sizeof *in);
    for (int i = 0; i < set->len; ++i) in[set->data[i]] = true;
    return in;
}

/* ======================================================= path presentation */
Json *path_json(Engine *e, const IntVec *path) {
    Json *nodes = json_array(), *hops = json_array();
    StrBuf chain = {0};
    double cost = 0, max_cvss = 0;
    for (int i = 0; i < path->len; ++i) {
        int v = path->data[i];
        json_push(nodes, device_brief(e, v));
        if (i == 0) continue;
        double cvss = engine_max_cvss(e, v, NULL);
        if (cvss > max_cvss) max_cvss = cvss;
        const Connection *c = engine_connection(e, path->data[i - 1], v);
        if (!c) continue;
        cost += c->cost;
        json_push(hops, connection_json(e, c));
        sb_printf(&chain, "%s%s", chain.len ? " > " : "", c->technique);
    }
    Json *j = json_object();
    json_set(j, "nodes", nodes);
    json_set(j, "hops", hops);
    json_set_num(j, "hopCount", path->len ? path->len - 1 : 0);
    json_set_num(j, "cost", cost);
    json_set_num(j, "probability", exp(-cost));
    json_set_num(j, "maxCvss", max_cvss);
    json_set_str(j, "techniqueChain", chain.data ? chain.data : "");
    if (path->len) {
        json_set_str(j, "source", e->devices[path->data[0]].id);
        json_set_str(j, "target", e->devices[path->data[path->len - 1]].id);
    }
    sb_free(&chain);
    return j;
}

/* ================================================================= metrics */
// Function: path_census (Backtracking DFS)
// Purpose: Counts the simple paths from all sources to one target.
// Logic: Calls graph_paths with store_limit 0: count only, store nothing.
/* Simple paths of up to PATH_HOP_LIMIT hops from any source to target. */
static long long path_census(const Engine *e, const IntVec *sources, int target, bool *truncated) {
    long long total = 0;
    for (int i = 0; i < sources->len; ++i) {
        PathEnumeration pe = graph_paths(&e->graph, sources->data[i], target, PATH_HOP_LIMIT, 0, PATH_COUNT_CAP);
        total += pe.total_found;
        if (truncated && pe.truncated) *truncated = true;
        paths_free(&pe);
    }
    return total;
}

// Function: engine_metrics (BFS + Dijkstra Summary)
// Purpose: The headline numbers. BFS says what is reachable, Dijkstra how
// likely it is, and the path census how many routes lead to crown jewels.
Metrics engine_metrics(Engine *e) {
    Metrics m = {.best_cost = COST_INF};
    IntVec src = engine_compromised(e);
    if (src.len) {
        BfsResult b = graph_bfs(&e->graph, src.data, src.len);
        DijkstraResult dj = graph_dijkstra(&e->graph, src.data, src.len);
        bool *is_source = membership(e, &src);
        double weighted = 0, total = 0;
        for (int v = 0; v < e->device_count; ++v) {
            const Device *d = &e->devices[v];
            if (!d->alive) continue;
            total += d->criticality;
            if (dj.dist[v] < COST_INF) weighted += d->criticality * exp(-dj.dist[v]);
        }
        for (int i = 0; i < b.order.len; ++i) {
            int v = b.order.data[i];
            if (is_source[v]) continue;
            ++m.reachable;
            if (e->devices[v].criticality >= 5) {
                ++m.critical;
                if (dj.dist[v] < m.best_cost) m.best_cost = dj.dist[v];
            }
            if (engine_max_cvss(e, v, NULL) >= SEVERE_CVSS) ++m.vulnerable;
        }
        for (int s = 0; s < k_segment_count; ++s) {
            bool hit = false;
            for (int i = 0; i < b.order.len && !hit; ++i) {
                int v = b.order.data[i];
                hit = !is_source[v] && strcmp(e->devices[v].segment, k_segments[s].key) == 0;
            }
            m.segments += hit;
        }
        IntVec crown = engine_crown_jewels(e);
        for (int i = 0; i < crown.len; ++i) {
            int t = crown.data[i];
            if (!is_source[t] && b.hops[t] >= 0) m.paths += (int)path_census(e, &src, t, NULL);
        }
        m.exposure = total > 0 ? round(1000.0 * weighted / total) / 10.0 : 0;
        iv_free(&crown);
        x_free(is_source);
        dijkstra_free(&dj);
        bfs_free(&b);
    }
    iv_free(&src);
    return m;
}

Json *metrics_json(const Metrics *m) {
    bool reached = m->best_cost < COST_INF;
    Json *j = json_object();
    json_set_num(j, "reachable", m->reachable);
    json_set_num(j, "criticalExposed", m->critical);
    json_set_num(j, "vulnerableReachable", m->vulnerable);
    json_set_num(j, "segmentsAffected", m->segments);
    json_set_num(j, "pathsToCrownJewels", m->paths);
    json_set(j, "cheapestCost", number_or_null(reached, m->best_cost));
    json_set_num(j, "cheapestProbability", reached ? exp(-m->best_cost) : 0.0);
    json_set_num(j, "exposureIndex", m->exposure);
    return j;
}

/* ============================================================ blast radius */
static int deepest_hop(const BfsResult *b) {
    int deepest = 0;
    for (int i = 0; i < b->order.len; ++i)
        if (b->hops[b->order.data[i]] > deepest) deepest = b->hops[b->order.data[i]];
    return deepest;
}

Json *cmd_blast_radius(Engine *e, const Json *a) {
    (void)a;
    IntVec src = engine_compromised(e);
    Metrics m = engine_metrics(e);
    Json *r = json_object();
    json_set(r, "metrics", metrics_json(&m));
    json_set_bool(r, "active", src.len > 0);
    Json *layers = json_array();
    if (src.len) {
        BfsResult b = graph_bfs(&e->graph, src.data, src.len);
        DijkstraResult dj = graph_dijkstra(&e->graph, src.data, src.len);
        Json *segments = json_object(), *crown_list = json_array();
        for (int h = 0, deepest = deepest_hop(&b); h <= deepest; ++h) {
            Json *layer = json_array();
            for (int i = 0; i < b.order.len; ++i) {
                int v = b.order.data[i];
                if (b.hops[v] != h) continue;
                Json *j = device_brief(e, v);
                json_set_num(j, "probability", exp(-dj.dist[v]));
                json_push(layer, j);
            }
            json_push(layers, layer);
        }
        for (int i = 0; i < b.order.len; ++i) {
            const char *segment = e->devices[b.order.data[i]].segment;
            json_set_num(segments, segment, json_get_int(segments, segment, 0) + 1);
        }
        IntVec crown = engine_crown_jewels(e);
        for (int i = 0; i < crown.len; ++i) {
            int t = crown.data[i];
            bool reached = b.hops[t] >= 0;
            Json *j = device_brief(e, t);
            json_set_bool(j, "reachable", reached);
            json_set_num(j, "hops", b.hops[t]);
            json_set(j, "cost", number_or_null(reached, dj.dist[t]));
            json_set_num(j, "probability", reached ? exp(-dj.dist[t]) : 0.0);
            json_push(crown_list, j);
        }
        json_set(r, "segments", segments);
        json_set(r, "crownJewels", crown_list);
        iv_free(&crown);
        dijkstra_free(&dj);
        bfs_free(&b);
    }
    json_set(r, "layers", layers);
    iv_free(&src);
    return r;
}

/* ============================================================ the pipeline
 * Everything the steps share. */
typedef struct {
    Engine *e;
    IntVec sources;
    bool *is_source;
    BfsResult bfs;
    DijkstraResult dijkstra;
    Json *out;
} Investigation;

typedef struct {
    int v;
    double cost;
} Target;

// Function: compare_targets (Comparison Function for qsort)
// Purpose: Cheapest path first; equal costs are ordered by vertex id.
static int compare_targets(const void *a, const void *b) {
    const Target *x = a, *y = b;
    if (x->cost != y->cost) return x->cost < y->cost ? -1 : 1;
    return compare_ints(&x->v, &y->v);
}

/* Step 1: resolve the compromised devices through the hash index. */
static void step_lookup(Investigation *inv) {
    Engine *e = inv->e;
    Json *lookups = json_array(), *sources = json_array();
    for (int i = 0; i < inv->sources.len; ++i) {
        const char *id = e->devices[inv->sources.data[i]].id;
        ProbeTrace t = chained_trace(&e->id_index, id);
        Json *l = json_object();
        json_set_str(l, "key", id);
        json_set_num(l, "bucket", (double)t.home);
        json_set_num(l, "comparisons", t.visited.len);
        json_set_num(l, "capacity", (double)e->id_index.cap);
        json_set_num(l, "loadFactor", chained_load(&e->id_index));
        json_set_bool(l, "found", t.found);
        json_push(lookups, l);
        json_push(sources, device_brief(e, inv->sources.data[i]));
        iv_free(&t.visited);
    }
    json_set(inv->out, "lookup", lookups);
    json_set(inv->out, "sources", sources);
}

/* Step 2: BFS gives the blast radius in hop layers. */
static void step_bfs(Investigation *inv) {
    const Engine *e = inv->e;
    const BfsResult *b = &inv->bfs;
    Json *layers = json_array(), *parents = json_object();
    for (int h = 0, deepest = deepest_hop(b); h <= deepest; ++h) {
        Json *layer = json_array();
        for (int i = 0; i < b->order.len; ++i)
            if (b->hops[b->order.data[i]] == h) json_push(layer, json_str(e->devices[b->order.data[i]].id));
        json_push(layers, layer);
    }
    for (int i = 0; i < b->order.len; ++i) {
        int v = b->order.data[i];
        if (b->parent[v] >= 0) json_set_str(parents, e->devices[v].id, e->devices[b->parent[v]].id);
    }
    if (!parents->len) {
        json_free(parents);
        parents = json_null();
    }
    Json *j = json_object();
    json_set(j, "order", ids_json(e, &b->order));
    json_set(j, "layers", layers);
    json_set(j, "parent", parents);
    json_set_num(j, "edgesExamined", b->edges_examined);
    json_set(inv->out, "bfs", j);
}

/* Step 3: DFS from the first source, plus cycle detection. */
static void step_dfs(Investigation *inv) {
    const Engine *e = inv->e;
    DfsResult d = graph_dfs(&e->graph, inv->sources.data[0]);
    IntVec cycle = graph_find_cycle(&e->graph);
    Json *back = json_array();
    for (int i = 0; i < d.back_count; ++i) {
        Json *pair = json_array();
        json_push(pair, json_str(e->devices[d.back_edges[i].from].id));
        json_push(pair, json_str(e->devices[d.back_edges[i].to].id));
        json_push(back, pair);
    }
    Json *j = json_object();
    json_set(j, "order", ids_json(e, &d.order));
    json_set(j, "backEdges", back);
    json_set_num(j, "treeEdges", d.tree_edges);
    json_set_num(j, "edgesExamined", d.edges_examined);
    json_set(j, "cycleExample", ids_json(e, &cycle));
    json_set(inv->out, "dfs", j);
    iv_free(&cycle);
    dfs_free(&d);
}

// Uses Dijkstra's result: graph_path_to rebuilds each route from parent[],
// and qsort (C library) puts the most probable target first.
/* Step 4: Dijkstra gives the most probable path to every crown jewel, cheapest
 * first. Fills *best with the first one; returns false if none is reachable. */
static bool step_paths(Investigation *inv, Target *best) {
    Engine *e = inv->e;
    const DijkstraResult *dj = &inv->dijkstra;
    Json *dist = json_object();
    for (int i = 0; i < dj->settled.len; ++i)
        json_set_num(dist, e->devices[dj->settled.data[i]].id, dj->dist[dj->settled.data[i]]);
    Json *j = json_object();
    json_set_num(j, "relaxations", (double)dj->relaxations);
    json_set_num(j, "decreaseKeys", (double)dj->decrease_keys);
    json_set_num(j, "heapComparisons", (double)dj->heap_comparisons);
    json_set(j, "settledOrder", ids_json(e, &dj->settled));
    json_set(j, "dist", dist);
    json_set(inv->out, "dijkstra", j);

    IntVec crown = engine_crown_jewels(e);
    Target *targets = x_malloc((size_t)crown.len * sizeof *targets);
    int n = 0;
    for (int i = 0; i < crown.len; ++i) {
        int t = crown.data[i];
        if (!inv->is_source[t] && dj->dist[t] < COST_INF) targets[n++] = (Target){t, dj->dist[t]};
    }
    qsort(targets, (size_t)n, sizeof *targets, compare_targets);
    Json *paths = json_array();
    for (int i = 0; i < n; ++i) {
        IntVec path = graph_path_to(dj->parent, targets[i].v);
        bool truncated = false;
        long long count = path_census(e, &inv->sources, targets[i].v, &truncated);
        Json *p = path_json(e, &path);
        json_set_num(p, "alternativePaths", (double)count);
        json_set_bool(p, "censusTruncated", truncated);
        json_set_num(p, "bfsHops", inv->bfs.hops[targets[i].v]);
        json_push(paths, p);
        iv_free(&path);
    }
    json_set(inv->out, "paths", paths);
    if (n) *best = targets[0];
    x_free(targets);
    iv_free(&crown);
    return n > 0;
}

/* One recorded heap operation: the swaps it made and the array afterwards. */
static Json *heap_step(const Engine *e, MinHeap *h, const char *op, int v, double key) {
    Json *moves = json_array(), *array = json_array();
    for (int i = 0; i < h->move_log->len; i += 2) {
        Json *pair = json_array();
        json_push(pair, json_num(h->move_log->data[i]));
        json_push(pair, json_num(h->move_log->data[i + 1]));
        json_push(moves, pair);
    }
    h->move_log->len = 0;
    for (int i = 0; i < h->size; ++i) {
        Json *item = json_object();
        json_set_str(item, "id", e->devices[h->heap[i]].id);
        json_set_num(item, "key", h->key[h->heap[i]]);
        json_push(array, item);
    }
    Json *j = json_object();
    json_set_str(j, "op", op);
    json_set_str(j, "id", e->devices[v].id);
    json_set_num(j, "key", key);
    json_set(j, "moves", moves);
    json_set(j, "array", array);
    return j;
}

// Uses the indexed min-heap as a priority queue. The key is 100 - risk, so
// the smallest key is the highest risk and extract-min gives the next device
// to investigate. O(log n) per insert and per extraction.
/* Steps 5 and 6: rank reachable devices by risk with the min-heap. */
static void step_device_queue(Investigation *inv) {
    Engine *e = inv->e;
    int *down = engine_downstream(e);
    RiskBreakdown *risk = x_calloc((size_t)e->graph.bound, sizeof *risk);
    IntVec moves = {0};
    MinHeap heap;
    heap_init(&heap, e->graph.bound);
    heap.move_log = &moves;
    Json *trace = json_array(), *queue = json_array();
    for (int i = 0; i < inv->bfs.order.len; ++i) {
        int v = inv->bfs.order.data[i];
        if (inv->is_source[v]) continue;
        risk[v] = engine_risk(e, v, inv->dijkstra.dist, down);
        double key = round_tenth(100.0 - risk[v].score); /* min key = most urgent */
        heap_push(&heap, v, key);
        json_push(trace, heap_step(e, &heap, "insert", v, key));
    }
    for (int rank = 1; heap.size && rank <= 12; ++rank) {
        int v = heap_pop(&heap);
        json_push(trace, heap_step(e, &heap, "extract-min", v, heap.key[v]));
        Json *q = device_brief(e, v);
        json_set_num(q, "rank", rank);
        json_set(q, "risk", risk_json(&risk[v]));
        json_set_num(q, "cost", inv->dijkstra.dist[v]);
        json_set_num(q, "probability", exp(-inv->dijkstra.dist[v]));
        json_set_num(q, "hops", inv->bfs.hops[v]);
        json_push(queue, q);
    }
    Json *j = json_object();
    json_set(j, "trace", trace);
    json_set_num(j, "comparisons", (double)heap.comparisons);
    json_set_num(j, "swaps", (double)heap.swaps);
    json_set_num(j, "remaining", heap.size);
    json_set(inv->out, "queue", queue);
    json_set(inv->out, "heap", j);
    heap_free(&heap);
    iv_free(&moves);
    x_free(risk);
    x_free(down);
}

// Uses heap_build (O(n)) instead of n separate inserts (O(n log n)), because
// all keys are known in advance.
/* Weaknesses on reachable devices, all keys built at once with Floyd's O(n)
 * heapify, then the ten most urgent extracted. */
static void step_vuln_queue(Investigation *inv) {
    const Engine *e = inv->e;
    IntVec handles = {0};
    double *keys = x_malloc((size_t)e->vuln_count * sizeof *keys);
    for (int i = 0; i < e->vuln_count; ++i) {
        const VulnRecord *rec = &e->vulns[i];
        if (!rec->alive || rec->patched || inv->bfs.hops[rec->device] < 0 || inv->is_source[rec->device]) continue;
        const VulnDef *def = &k_catalogue[rec->def];
        const Device *d = &e->devices[rec->device];
        keys[handles.len] = 100.0 - vuln_priority(def->cvss, d->criticality / 5.0, exp(-inv->dijkstra.dist[rec->device]),
                                                  def->kev, d->exposure);
        iv_push(&handles, i);
    }
    MinHeap heap;
    heap_init(&heap, e->vuln_count + 1);
    heap_build(&heap, handles.data, keys, handles.len);
    Json *queue = json_array();
    while (heap.size && queue->len < 10) {
        int id = heap_pop(&heap);
        const VulnRecord *rec = &e->vulns[id];
        const VulnDef *def = &k_catalogue[rec->def];
        Json *j = json_object();
        json_set_num(j, "record", id);
        json_set_str(j, "vuln", def->id);
        json_set_str(j, "name", def->name);
        json_set_str(j, "device", e->devices[rec->device].id);
        json_set_num(j, "cvss", def->cvss);
        json_set_bool(j, "kev", def->kev);
        json_set_num(j, "priority", round_tenth(100.0 - heap.key[id]));
        json_push(queue, j);
    }
    Json *stats = json_object();
    json_set_num(stats, "built", handles.len);
    json_set_num(stats, "heapifyComparisons", (double)heap.comparisons);
    json_set_num(stats, "swaps", (double)heap.swaps);
    json_set(inv->out, "vulnQueue", queue);
    json_set(inv->out, "vulnHeap", stats);
    heap_free(&heap);
    x_free(keys);
    iv_free(&handles);
}

typedef struct {
    const Engine *e;
    Json *list;
} TopRisks;

static void push_top_risk(const void *key, int vid, void *ctx) {
    const RiskKey *k = key;
    TopRisks *top = ctx;
    Json *j = json_object();
    json_set_str(j, "id", k->id);
    json_set_num(j, "score", k->score_x10 / 10.0);
    json_set_str(j, "name", top->e->devices[vid].name);
    json_push(top->list, j);
}

// Uses the AVL tree: changed scores are re-keyed, with the rotations logged,
// and avl_first_k reads the 8 highest risks in O(log n + k).
/* Step 7: re-key the AVL risk index, recording its rotations. */
static void step_risk_index(Investigation *inv) {
    Engine *e = inv->e;
    RotationLog log = {0};
    long long before = e->risk_tree.rotations;
    engine_refresh_risk(e, &log);
    TopRisks top = {e, json_array()};
    avl_first_k(&e->risk_tree, 8, push_top_risk, &top);
    Json *j = json_object();
    json_set(j, "rotations", rotations_json(&log));
    json_set_num(j, "rotationCount", (double)(e->risk_tree.rotations - before));
    json_set_num(j, "height", avl_height(&e->risk_tree));
    json_set_num(j, "size", (double)e->risk_tree.size);
    json_set(j, "top", top.list);
    json_set(inv->out, "avl", j);
    rotation_log_free(&log);
}

/* Step 8: sort every device into the groups the map colours. */
static void step_classify(Investigation *inv) {
    const Engine *e = inv->e;
    Json *reachable = json_array(), *vulnerable = json_array(), *critical = json_array();
    for (int i = 0; i < inv->bfs.order.len; ++i) {
        int v = inv->bfs.order.data[i];
        if (inv->is_source[v]) continue;
        const char *id = e->devices[v].id;
        json_push(reachable, json_str(id));
        if (engine_max_cvss(e, v, NULL) >= SEVERE_CVSS) json_push(vulnerable, json_str(id));
        if (e->devices[v].criticality >= 5) json_push(critical, json_str(id));
    }
    Json *j = json_object();
    json_set(j, "compromised", ids_json(e, &inv->sources));
    json_set(j, "reachable", reachable);
    json_set(j, "vulnerable", vulnerable);
    json_set(j, "criticalExposed", critical);
    json_set(inv->out, "classification", j);
}

/* ============================================================= explanation */
/* The "id" of every item in list, joined by sep. Free with x_free. */
static char *join_ids(const Json *list, const char *sep) {
    StrBuf b = {0};
    sb_puts(&b, "");
    for (int i = 0; i < list->len; ++i) sb_printf(&b, "%s%s", i ? sep : "", json_get_str(list->items[i], "id", ""));
    return b.data;
}

/* "7.3%" below ten percent, "42%" above. */
static const char *percent(double p, char *buf, size_t size) {
    snprintf(buf, size, "%.*f%%", p < 0.1 ? 1 : 0, p * 100.0);
    return buf;
}

/* Step 9: the plain-language story, built only from the results above. */
static Json *narrative(const Json *inv) {
    Json *out = json_array();
    char pct[32];
    const Json *m = json_get(inv, "metrics");
    char *sources = join_ids(json_get(inv, "sources"), ", ");
    json_push(out, json_strf("Starting from the simulated compromise of %s, breadth-first search finds %d devices an "
                             "attacker could potentially reach, across %d network segments.",
                             sources, json_get_int(m, "reachable", 0), json_get_int(m, "segmentsAffected", 0)));
    x_free(sources);
    int critical = json_get_int(m, "criticalExposed", 0);
    if (critical == 0)
        json_push(out, json_str("No crown-jewel asset (criticality 5) is reachable with the current connections."));
    else
        json_push(out, json_strf("%d crown-jewel assets are potentially exposed. Across them, a depth-first census counts "
                                 "%d distinct simple paths of up to %d hops, so fixing a single route will not remove the "
                                 "exposure.",
                                 critical, json_get_int(m, "pathsToCrownJewels", 0), PATH_HOP_LIMIT));
    const Json *paths = json_get(inv, "paths");
    if (paths->len) {
        const Json *p = json_at(paths, 0), *hops = json_get(p, "hops");
        char *route = join_ids(json_get(p, "nodes"), " -> ");
        json_push(out, json_strf("The most probable route reaches %s: %s. Its estimated success likelihood is %s (path cost "
                                 "%.2f, techniques %s).",
                                 json_get_str(p, "target", ""), route,
                                 percent(json_get_num(p, "probability", 0), pct, sizeof pct), json_get_num(p, "cost", 0),
                                 json_get_str(p, "techniqueChain", "")));
        x_free(route);
        for (int i = 0; i < hops->len; ++i) {
            const Json *h = json_at(hops, i), *enabling = json_get(h, "enablingVulns");
            if (!enabling->len) continue;
            const char *to = json_get_str(h, "to", "");
            json_push(out, json_strf("The hop %s -> %s is made easier by %s on %s (success likelihood raised to %s).",
                                     json_get_str(h, "from", ""), to, json_at(enabling, 0)->string, to,
                                     percent(json_get_num(h, "p", 0), pct, sizeof pct)));
            break;
        }
    }
    const Json *queue = json_get(inv, "queue");
    if (queue->len) {
        const Json *t = json_at(queue, 0), *risk = json_get(t, "risk");
        json_push(out, json_strf("Investigate %s (%s) first: risk %.1f/100, recommended action \"%s\".",
                                 json_get_str(t, "id", ""), json_get_str(t, "name", ""), json_get_num(risk, "score", 0),
                                 json_get_str(risk, "action", "")));
    }
    const Json *vulns = json_get(inv, "vulnQueue");
    if (vulns->len) {
        const Json *v = json_at(vulns, 0);
        json_push(out, json_strf("The highest-priority weakness on a reachable system is %s (%s) on %s, priority %.1f/100.",
                                 json_get_str(v, "vuln", ""), json_get_str(v, "name", ""), json_get_str(v, "device", ""),
                                 json_get_num(v, "priority", 0)));
    }
    json_push(out, json_str("These are simulated possibilities derived from the modelled topology and published "
                            "vulnerability scores; they are not evidence that an attacker has moved."));
    return out;
}

static void log_investigation(Investigation *inv, const Metrics *m, const Target *best) {
    Engine *e = inv->e;
    char pct[32];
    char *sources = join_ids(json_get(inv->out, "sources"), ", ");
    Json *data = json_object();
    json_set_num(data, "reachable", m->reachable);
    json_set_num(data, "critical", m->critical);
    engine_record(e, "discovery", x_strf("BFS reached %d devices", m->reachable),
                  x_strf("Breadth-first search from %s over %d edges; %d segments affected.", sources,
                         inv->bfs.edges_examined, m->segments),
                  data);
    x_free(sources);
    if (best) {
        const char *target = e->devices[best->v].id;
        data = json_object();
        json_set_num(data, "paths", m->paths);
        json_set_str(data, "target", target);
        engine_record(e, "paths", x_strf("Most probable path to %s found", target),
                      x_strf("Dijkstra: cost %.2f, success likelihood %s. DFS census: %d simple paths (<= %d hops) to "
                             "crown jewels.",
                             best->cost, percent(exp(-best->cost), pct, sizeof pct), m->paths, PATH_HOP_LIMIT),
                      data);
    }
    const Json *queue = json_get(inv->out, "queue");
    if (queue->len) {
        const Json *first = json_at(queue, 0);
        const char *id = json_get_str(first, "id", "");
        data = json_object();
        json_set_str(data, "top", id);
        engine_record(e, "priority", x_strdup("Investigation queue ranked"),
                      x_strf("Min-heap extract-min order starts with %s (risk %.1f).", id,
                             json_get_num(json_get(first, "risk"), "score", 0)),
                      data);
    }
}

/* Runs the pipeline for the current compromised set and keeps the result in
 * last_investigation. False (with an error) if nothing is compromised. */
static bool run_investigation(Engine *e, bool log_events) {
    Investigation inv = {.e = e, .sources = engine_compromised(e)};
    if (!inv.sources.len) {
        engine_fail(e, "No device is marked as compromised. Select a device and mark it compromised first.");
        return false;
    }
    inv.is_source = membership(e, &inv.sources);
    inv.bfs = graph_bfs(&e->graph, inv.sources.data, inv.sources.len);
    inv.dijkstra = graph_dijkstra(&e->graph, inv.sources.data, inv.sources.len);
    inv.out = json_object();
    json_set_str(inv.out, "scenario", e->scenario);
    json_set_num(inv.out, "revision", e->revision);
    json_set_str(inv.out, "disclaimer",
                 "Simulated analysis of a synthetic network. Reachable systems are POTENTIAL attacker movement, "
                 "not observed intrusions.");
    Target best;
    step_lookup(&inv);
    step_bfs(&inv);
    step_dfs(&inv);
    bool has_path = step_paths(&inv, &best);
    step_device_queue(&inv);
    step_vuln_queue(&inv);
    step_risk_index(&inv);
    step_classify(&inv);
    Metrics m = engine_metrics(e);
    json_set(inv.out, "metrics", metrics_json(&m));
    json_set(inv.out, "blast", cmd_blast_radius(e, NULL));
    json_set(inv.out, "narrative", narrative(inv.out));
    if (log_events) log_investigation(&inv, &m, has_path ? &best : NULL);

    json_free(e->last_investigation);
    e->last_investigation = inv.out;
    e->investigated = true;
    dijkstra_free(&inv.dijkstra);
    bfs_free(&inv.bfs);
    x_free(inv.is_source);
    iv_free(&inv.sources);
    return true;
}

void engine_refresh_investigation(Engine *e) {
    if (!e->investigated || json_get_int(e->last_investigation, "revision", 0) == e->revision) return;
    IntVec src = engine_compromised(e);
    if (src.len) run_investigation(e, false);
    else e->investigated = false; /* e.g. the only source was isolated */
    iv_free(&src);
}

Json *cmd_investigate(Engine *e, const Json *a) {
    const char *source = json_get_str(a, "source", "");
    if (*source) {
        int v = engine_require(e, source);
        if (v < 0) return NULL;
        if (e->devices[v].status != STATUS_COMPROMISED && !engine_mark_compromised(e, v, true)) return NULL;
    }
    return run_investigation(e, true) ? json_clone(e->last_investigation) : NULL;
}
