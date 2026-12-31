// ============================================================
// DATA STRUCTURES DEMONSTRATED IN THIS FILE
//   hash tables ............. hash_operation (both strategies side by side)
//   AVL tree ................ avl_operation
//   indexed min-heap ........ heap_operation
//   trie .................... trie_operation
//   list vs matrix .......... cmd_lab_matrix (BFS on both, Floyd-Warshall)
//   benchmarks .............. bench_hash, bench_heap, bench_ordered,
//                             bench_prefix, bench_bfs
// The implementations are in the structure files; this file only calls them.
// qsort and bsearch are the C library's, used here for comparison.
// ============================================================

/* lab.c - the DSA Laboratory: isolated sandboxes for each structure, the
 * adjacency list vs matrix comparison, and benchmarks against plain
 * C-library approaches (qsort, bsearch, linear scan). */
#include "sentinel/engine.h"

#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Keeps the optimiser from deleting benchmark loops. */
static volatile long long g_sink = 0;

static int clamp_int(int x, int lo, int hi) { return x < lo ? lo : (x > hi ? hi : x); }
static bool is(const char *a, const char *b) { return strcmp(a, b) == 0; }

void lab_free(Engine *e) {
    if (e->lab_hash_ready) {
        chained_free(&e->lab_chain);
        open_free(&e->lab_open);
    }
    if (e->lab_avl_ready) avl_free(&e->lab_avl);
    if (e->lab_heap_ready) heap_free(&e->lab_heap);
    if (e->lab_trie_ready) trie_free(&e->lab_trie);
    e->lab_hash_ready = e->lab_avl_ready = e->lab_heap_ready = e->lab_trie_ready = false;
}

/* ================================================================= hashing */
static void reset_hash_lab(Engine *e, const Json *a) {
    if (e->lab_hash_ready) {
        chained_free(&e->lab_chain);
        open_free(&e->lab_open);
    }
    int cap = clamp_int(json_get_int(a, "capacity", 8), 2, 64);
    chained_init(&e->lab_chain, (size_t)cap, 0.75);
    open_init(&e->lab_open, (size_t)cap, 0.75);
    e->lab_chain.auto_resize = e->lab_open.auto_resize = json_get_bool(a, "autoResize", false);
    e->lab_hash_ready = true;
    if (!json_get_bool(a, "seed", true)) return;
    /* Chosen so that, at capacity 8, DC-02/JUMP-01 and WS-FIN-01/DB-CUST-01
     * collide. At least one slot of the open table is left free. */
    static const char *const seed[] = {"DC-01", "DC-02", "JUMP-01", "WS-FIN-01", "DB-CUST-01"};
    for (int i = 0; i < 5 && i < cap - 1; ++i) {
        chained_insert(&e->lab_chain, seed[i], i);
        open_insert(&e->lab_open, seed[i], i);
    }
}

/* Performs insert / find / erase on both tables and describes what happened. */
static Json *hash_operation(Engine *e, const char *op, const char *key) {
    ChainedTable *chain = &e->lab_chain;
    OpenTable *open = &e->lab_open;
    if (!*key) return engine_fail(e, "enter a key such as a device id or IP address");
    if (strlen(key) > 40) return engine_fail(e, "keys are limited to 40 characters in the lab");
    Json *last = json_object();
    json_set_str(last, "op", op);
    json_set_str(last, "key", key);
    json_set(last, "hash", json_strf("%" PRIu64, poly_hash(key)));
    if (is(op, "insert")) {
        long long chain_before = chain->stats.collisions, open_before = open->stats.collisions;
        int value = (int)chain->size;
        json_set_bool(last, "chainInserted", chained_insert(chain, key, value) == HASH_INSERTED);
        HashInsert result = open_insert(open, key, value);
        if (result == HASH_FULL) {
            json_free(last);
            return engine_fail(e, "The open-addressing table is full. Every slot is occupied, so linear probing cannot "
                                  "place another key. Turn on automatic resizing or erase a key.");
        }
        json_set_bool(last, "openInserted", result == HASH_INSERTED);
        json_set_bool(last, "chainCollision", chain->stats.collisions > chain_before);
        json_set_bool(last, "openCollision", open->stats.collisions > open_before);
    } else if (is(op, "erase")) {
        json_set_bool(last, "chainErased", chained_erase(chain, key));
        json_set_bool(last, "openErased", open_erase(open, key));
    }
    /* Traced after the operation, so it reflects any resize. */
    ProbeTrace in_chain = chained_trace(chain, key), in_open = open_trace(open, key);
    json_set_num(last, "chainBucket", (double)in_chain.home);
    json_set_num(last, "openHome", (double)in_open.home);
    json_set(last, "chainProbe", probes_json(&in_chain.visited));
    json_set(last, "openProbe", probes_json(&in_open.visited));
    json_set_bool(last, "found", in_chain.found);
    iv_free(&in_chain.visited);
    iv_free(&in_open.visited);
    return last;
}

static void hash_stats(Json *j, const HashStats *s, size_t size, size_t cap, double load) {
    json_set_num(j, "size", (double)size);
    json_set_num(j, "capacity", (double)cap);
    json_set_num(j, "loadFactor", load);
    json_set_num(j, "collisions", (double)s->collisions);
    json_set_num(j, "probes", (double)s->probes);
    json_set_num(j, "resizes", (double)s->resizes);
}

// Traversal of a ChainedTable: every bucket, then its linked list.
static Json *chained_view(const ChainedTable *t) {
    Json *buckets = json_array();
    for (size_t i = 0; i < t->cap; ++i) {
        Json *bucket = json_array();
        for (const ChainNode *n = t->buckets[i]; n; n = n->next) json_push(bucket, json_str(n->key));
        json_push(buckets, bucket);
    }
    Json *j = json_object();
    json_set(j, "buckets", buckets);
    json_set_num(j, "longestChain", (double)chained_longest(t));
    hash_stats(j, &t->stats, t->size, t->cap, chained_load(t));
    return j;
}

// Traversal of an OpenTable: every slot, including tombstones.
static Json *open_view(const OpenTable *t) {
    Json *slots = json_array();
    for (size_t i = 0; i < t->cap; ++i) {
        const OpenSlot *s = &t->slots[i];
        Json *slot = json_object();
        json_set_str(slot, "key", s->key ? s->key : "");
        json_set_num(slot, "state", s->state);
        json_set_num(slot, "home", (double)(s->key ? open_bucket(t, s->key) : i));
        json_push(slots, slot);
    }
    Json *j = json_object();
    json_set(j, "slots", slots);
    json_set_num(j, "tombstones", (double)t->tombstones);
    hash_stats(j, &t->stats, t->size, t->cap, open_load(t));
    return j;
}

Json *cmd_lab_hash(Engine *e, const Json *a) {
    const char *op = json_get_str(a, "op", "state");
    if (is(op, "reset") || !e->lab_hash_ready) reset_hash_lab(e, a);
    Json *last = NULL;
    if (is(op, "insert") || is(op, "find") || is(op, "erase")) {
        last = hash_operation(e, op, json_get_str(a, "key", ""));
        if (!last) return NULL;
    }
    Json *live = json_object();
    json_set_num(live, "idIndexCapacity", (double)e->id_index.cap);
    json_set_num(live, "idIndexLoad", chained_load(&e->id_index));
    json_set_num(live, "idIndexLongestChain", (double)chained_longest(&e->id_index));
    json_set_num(live, "idIndexResizes", (double)e->id_index.stats.resizes);
    json_set_num(live, "ipIndexCapacity", (double)e->ip_index.cap);
    json_set_num(live, "ipIndexLoad", open_load(&e->ip_index));
    json_set_num(live, "ipIndexResizes", (double)e->ip_index.stats.resizes);
    Json *r = json_object();
    if (last) json_set(r, "last", last);
    json_set(r, "chain", chained_view(&e->lab_chain));
    json_set(r, "open", open_view(&e->lab_open));
    json_set_bool(r, "autoResize", e->lab_chain.auto_resize);
    json_set_str(r, "hashFunction", "h(s) = sum s[i] * 31^(n-1-i) mod 2^64, bucket = h mod capacity");
    json_set(r, "liveIndexes", live);
    return r;
}

/* ===================================================================== AVL */
#define LAB_AVL_LIMIT 63
#define LAB_KEY_MIN (-999)
#define LAB_KEY_MAX 9999

static void int_key_text(const void *key, char *buf, size_t size) { snprintf(buf, size, "%d", *(const int *)key); }
static int int_key(const AvlNode *n) { return *(const int *)(const void *)n->key; }

static void push_int_key(const void *key, int value, void *ctx) {
    (void)value;
    json_push(ctx, json_num(*(const int *)key));
}

// Pre-order traversal of the AVL tree: node, left subtree, right subtree.
static Json *int_tree_json(const AvlNode *n) {
    if (!n) return json_null();
    Json *j = json_object();
    json_set_num(j, "key", int_key(n));
    json_set_num(j, "height", n->height);
    json_set_num(j, "balance", avl_balance(n));
    json_set(j, "left", int_tree_json(n->left));
    json_set(j, "right", int_tree_json(n->right));
    return j;
}

/* False, with an error, if the request is not valid. */
static bool avl_operation(Engine *e, const Json *a, const char *op, Json *last) {
    AvlTree *t = &e->lab_avl;
    if (is(op, "insert") || is(op, "erase") || is(op, "find")) {
        if (!json_has(a, "key")) return engine_fail(e, "enter an integer key");
        int key = json_get_int(a, "key", 0);
        if (key < LAB_KEY_MIN || key > LAB_KEY_MAX)
            return engine_fail(e, "lab keys must be between %d and %d", LAB_KEY_MIN, LAB_KEY_MAX);
        json_set_num(last, "key", key);
        if (is(op, "insert")) {
            if (t->size >= LAB_AVL_LIMIT)
                return engine_fail(e, "the lab tree is limited to %d keys so it stays readable", LAB_AVL_LIMIT);
            json_set_bool(last, "inserted", avl_insert(t, &key, key));
        } else if (is(op, "erase")) {
            json_set_bool(last, "erased", avl_erase(t, &key));
        }
        int depth = avl_search_depth(t, &key);
        json_set_bool(last, "found", depth > 0);
        json_set_num(last, "visited", abs(depth));
        Json *path = json_array();
        // Search path: smaller keys go left, larger keys go right.
        for (const AvlNode *n = t->root; n;) {
            json_push(path, json_num(int_key(n)));
            if (key == int_key(n)) break;
            n = key < int_key(n) ? n->left : n->right;
        }
        json_set(last, "path", path);
    } else if (is(op, "sequence")) {
        /* An ascending run forces repeated RR rotations; a plain binary search
         * tree would degenerate into a list. */
        int start = json_get_int(a, "start", 1);
        if (start < LAB_KEY_MIN || start > LAB_KEY_MAX)
            return engine_fail(e, "lab keys must be between %d and %d", LAB_KEY_MIN, LAB_KEY_MAX);
        for (int k = start; k < start + 7 && t->size < LAB_AVL_LIMIT; ++k) avl_insert(t, &k, k);
    }
    return true;
}

Json *cmd_lab_avl(Engine *e, const Json *a) {
    const char *op = json_get_str(a, "op", "state");
    AvlTree *t = &e->lab_avl;
    if (is(op, "reset") || !e->lab_avl_ready) {
        if (e->lab_avl_ready) avl_free(t);
        avl_init(t, sizeof(int), compare_ints, int_key_text);
        e->lab_avl_ready = true;
        static const int seed[] = {50, 30, 70, 20, 40, 60, 80};
        if (json_get_bool(a, "seed", true))
            for (int i = 0; i < 7; ++i) avl_insert(t, &seed[i], seed[i]);
        t->rotations = 0;
    }
    RotationLog log = {0};
    Json *last = json_object();
    json_set_str(last, "op", op);
    t->log = &log;
    bool ok = avl_operation(e, a, op, last);
    t->log = NULL;
    json_set(last, "rotations", rotations_json(&log));
    rotation_log_free(&log);
    if (!ok) {
        json_free(last);
        return NULL;
    }
    Json *inorder = json_array();
    avl_inorder(t, push_int_key, inorder);
    Json *r = json_object();
    json_set(r, "last", last);
    json_set(r, "tree", int_tree_json(t->root));
    json_set(r, "inorder", inorder);
    json_set_num(r, "height", avl_height(t));
    json_set_num(r, "size", (double)t->size);
    json_set_bool(r, "valid", avl_validate(t));
    json_set_num(r, "totalRotations", (double)t->rotations);
    return r;
}

/* ==================================================================== heap */
#define LAB_HEAP_LIMIT 31

static void reset_heap_counters(MinHeap *h) { h->comparisons = h->swaps = 0; }

static bool heap_operation(Engine *e, const Json *a, const char *op, Json *last) {
    MinHeap *h = &e->lab_heap;
    if (is(op, "push")) {
        if (h->size >= LAB_HEAP_LIMIT)
            return engine_fail(e, "the lab heap is limited to %d items so the tree stays readable", LAB_HEAP_LIMIT);
        if (e->lab_heap_next >= 63) return engine_fail(e, "reset the heap to reuse item labels");
        double key = json_get_num(a, "key", 50);
        json_set_num(last, "handle", e->lab_heap_next);
        json_set_num(last, "key", key);
        heap_push(h, e->lab_heap_next++, key);
    } else if (is(op, "pop")) {
        if (!h->size) return engine_fail(e, "the heap is empty: nothing to extract");
        int handle = heap_pop(h);
        json_set_num(last, "handle", handle);
        json_set_num(last, "key", h->key[handle]);
    } else if (is(op, "update") || is(op, "remove")) {
        int handle = json_get_int(a, "handle", -1);
        if (!heap_contains(h, handle)) return engine_fail(e, "item #%d is not in the heap", handle);
        double old = h->key[handle], key = old;
        if (is(op, "update")) {
            key = json_get_num(a, "key", old);
            heap_update_key(h, handle, key);
            json_set_num(last, "oldKey", old);
        } else {
            heap_remove(h, handle);
        }
        json_set_num(last, "handle", handle);
        json_set_num(last, "key", key);
    } else if (is(op, "build")) {
        const Json *input = json_get(a, "keys");
        int handles[LAB_HEAP_LIMIT];
        double keys[LAB_HEAP_LIMIT];
        if (input->type != JSON_ARRAY || !input->len) return engine_fail(e, "provide a list of keys to heapify");
        if (input->len > LAB_HEAP_LIMIT) return engine_fail(e, "heapify accepts at most %d keys in the lab", LAB_HEAP_LIMIT);
        for (int i = 0; i < input->len; ++i) {
            if (json_at(input, i)->type != JSON_NUMBER) return engine_fail(e, "heap keys must be numbers");
            handles[i] = i;
            keys[i] = json_at(input, i)->number;
        }
        reset_heap_counters(h);
        heap_build(h, handles, keys, input->len);
        e->lab_heap_next = input->len;
        json_set(last, "input", json_clone(input)); /* the unordered array the animation starts from */
    }
    return true;
}

Json *cmd_lab_heap(Engine *e, const Json *a) {
    const char *op = json_get_str(a, "op", "state");
    MinHeap *h = &e->lab_heap;
    if (is(op, "reset") || !e->lab_heap_ready) {
        if (e->lab_heap_ready) heap_free(h);
        heap_init(h, 64);
        e->lab_heap_ready = true;
        e->lab_heap_next = 0;
        static const double seed[] = {42, 17, 63, 8, 25, 51};
        if (json_get_bool(a, "seed", true))
            for (int i = 0; i < 6; ++i) heap_push(h, e->lab_heap_next++, seed[i]);
        reset_heap_counters(h);
    }
    IntVec moves = {0};
    Json *last = json_object();
    json_set_str(last, "op", op);
    long long before = is(op, "build") ? 0 : h->comparisons; /* a build restarts the counters */
    h->move_log = &moves;
    bool ok = heap_operation(e, a, op, last);
    h->move_log = NULL;
    Json *move_list = json_array();
    for (int i = 0; i < moves.len; i += 2) {
        Json *pair = json_array();
        json_push(pair, json_num(moves.data[i]));
        json_push(pair, json_num(moves.data[i + 1]));
        json_push(move_list, pair);
    }
    iv_free(&moves);
    json_set(last, "moves", move_list);
    json_set_num(last, "comparisons", (double)(h->comparisons - before));
    if (!ok) {
        json_free(last);
        return NULL;
    }
    Json *array = json_array();
    for (int i = 0; i < h->size; ++i) {
        Json *item = json_object();
        json_set_num(item, "handle", h->heap[i]);
        json_set_num(item, "key", h->key[h->heap[i]]);
        json_push(array, item);
    }
    Json *r = json_object();
    json_set(r, "last", last);
    json_set(r, "array", array);
    json_set_num(r, "size", h->size);
    json_set_num(r, "comparisons", (double)h->comparisons);
    json_set_num(r, "swaps", (double)h->swaps);
    return r;
}

/* ==================================================================== trie */
// Depth-first traversal of the trie, one recursive call per child.
static Json *trie_tree_json(const TrieNode *n, char ch) {
    Json *children = json_array();
    for (int i = 0; i < TRIE_ALPHABET; ++i)
        if (n->child[i]) json_push(children, trie_tree_json(n->child[i], trie_char(i)));
    Json *j = json_object();
    json_set(j, "ch", json_strf("%c", ch));
    json_set_bool(j, "end", n->payloads.len > 0);
    json_set_num(j, "count", n->pass_count);
    json_set(j, "children", children);
    return j;
}

/* word is already normalised. */
static bool trie_operation(Engine *e, const char *op, const char *word, Json *last) {
    Trie *t = &e->lab_trie;
    if (!*word) return engine_fail(e, "enter a word using letters, digits, '.', '-', '_' or ':'");
    if (strlen(word) > 24) return engine_fail(e, "lab words are limited to 24 characters");
    bool changed = false;
    if (is(op, "insert")) {
        if (t->words >= 40) return engine_fail(e, "the lab trie is limited to 40 words");
        changed = trie_insert(t, word, (int)t->words + 1000);
    } else { /* erase every payload attached to the word */
        TrieMatches m = trie_autocomplete(t, word, 100, NULL);
        for (int i = 0; i < m.len; ++i)
            if (is(m.data[i].word, word) && trie_erase(t, word, m.data[i].payload)) changed = true;
        trie_matches_free(&m);
    }
    json_set_bool(last, "changed", changed);
    json_set_str(last, "word", word);
    return true;
}

Json *cmd_lab_trie(Engine *e, const Json *a) {
    const char *op = json_get_str(a, "op", "state");
    Trie *t = &e->lab_trie;
    if (is(op, "reset") || !e->lab_trie_ready) {
        if (e->lab_trie_ready) trie_free(t);
        trie_init(t);
        e->lab_trie_ready = true;
        static const char *const seed[] = {"dc01", "dc02", "db-cust", "db-fin", "dev", "web", "ws-fin"};
        if (json_get_bool(a, "seed", true))
            for (int i = 0; i < 7; ++i) trie_insert(t, seed[i], i);
    }
    const char *word = json_get_str(a, "word", "");
    Json *last = json_object();
    json_set_str(last, "op", op);
    if (is(op, "insert") || is(op, "erase")) {
        char *normal = trie_normalise(word);
        bool ok = trie_operation(e, op, normal, last);
        x_free(normal);
        if (!ok) {
            json_free(last);
            return NULL;
        }
    }
    char *prefix = trie_normalise(json_get_str(a, "prefix", is(op, "search") ? word : ""));
    int visited;
    TrieMatches matches = trie_autocomplete(t, prefix, 20, &visited);
    Json *suggestions = json_array();
    for (int i = 0; i < matches.len; ++i) json_push(suggestions, json_str(matches.data[i].word));
    json_set_str(last, "prefix", prefix);
    json_set(last, "suggestions", suggestions);
    json_set_num(last, "nodesVisited", visited);
    json_set_num(last, "matchedLength", trie_matched_length(t, prefix));
    json_set_num(last, "countWithPrefix", trie_count_prefix(t, prefix));
    trie_matches_free(&matches);
    x_free(prefix);
    Json *r = json_object();
    json_set(r, "last", last);
    json_set(r, "tree", trie_tree_json(t->root, '*'));
    json_set_num(r, "nodes", (double)t->nodes);
    json_set_num(r, "words", (double)t->words);
    json_set_num(r, "bytesPerNode", (double)sizeof(TrieNode));
    json_set_num(r, "liveNodes", (double)e->trie.nodes);
    json_set_num(r, "liveWords", (double)e->trie.words);
    return r;
}

/* ========================================================== list vs matrix */
/* All-pairs likelihood from entry points and compromised devices (rows) to
 * crown jewels (columns), from Floyd-Warshall. */
static Json *entry_matrix(const Engine *e, const AdjacencyMatrix *m, const double *dist) {
    IntVec rows = {0}, cols = engine_crown_jewels(e);
    for (int v = 0; v < e->device_count; ++v) {
        const Device *d = &e->devices[v];
        if (d->alive && ((d->exposure >= 0.9 && !is(d->type, "internet")) || d->status == STATUS_COMPROMISED))
            iv_push(&rows, v);
    }
    Json *cells = json_array();
    for (int i = 0; i < rows.len; ++i) {
        Json *row = json_array();
        for (int k = 0; k < cols.len; ++k) {
            double cost = dist[m->index_of[rows.data[i]] * m->n + m->index_of[cols.data[k]]];
            json_push(row, json_num(cost < COST_INF ? exp(-cost) : 0.0));
        }
        json_push(cells, row);
    }
    Json *j = json_object();
    json_set(j, "rows", ids_json(e, &rows));
    json_set(j, "cols", ids_json(e, &cols));
    json_set(j, "probability", cells);
    iv_free(&rows);
    iv_free(&cols);
    return j;
}

// Adjacency list vs adjacency matrix: memory used, and the work and time of
// the same BFS on each. Then Floyd-Warshall for all pairs of devices.
Json *cmd_lab_matrix(Engine *e, const Json *a) {
    (void)a;
    const Graph *g = &e->graph;
    AdjacencyMatrix m = matrix_from_graph(g);
    int V = g->vertices, E = g->edges;
    Json *r = json_object();
    json_set_num(r, "vertices", V);
    json_set_num(r, "edges", E);
    json_set_num(r, "density", V > 1 ? (double)E / ((double)V * (V - 1)) : 0.0);
    json_set_num(r, "listBytes", (double)((size_t)g->bound * sizeof(VertexSlot) + (size_t)E * sizeof(Edge)));
    json_set_num(r, "matrixBytes", (double)((size_t)V * (size_t)V * sizeof(double)));

    /* Same BFS on both representations, from the first compromised device. */
    IntVec compromised = engine_compromised(e);
    int src = compromised.len ? compromised.data[0] : engine_resolve(e, "INTERNET");
    for (int v = 0; src < 0 && v < g->bound; ++v)
        if (graph_alive(g, v)) src = v;
    iv_free(&compromised);
    json_set(r, "source", src >= 0 ? json_str(e->devices[src].id) : json_null());
    if (src >= 0) {
        const int repeats = 300;
        int edges = 0;
        long long cells = 0;
        double start = now_micros();
        for (int i = 0; i < repeats; ++i) {
            BfsResult b = graph_bfs(g, &src, 1);
            edges = b.edges_examined;
            bfs_free(&b);
        }
        double list_us = (now_micros() - start) / repeats;
        start = now_micros();
        for (int i = 0; i < repeats; ++i) {
            IntVec order = matrix_bfs(&m, m.index_of[src], &cells);
            g_sink += order.len;
            iv_free(&order);
        }
        json_set_num(r, "matrixMicros", (now_micros() - start) / repeats);
        json_set_num(r, "listMicros", list_us);
        json_set_num(r, "listWork", edges);
        json_set_num(r, "matrixWork", (double)cells);
    }
    double start = now_micros();
    double *dist = matrix_floyd_warshall(&m);
    json_set_num(r, "floydMicros", now_micros() - start);
    json_set(r, "floyd", entry_matrix(e, &m, dist));
    x_free(dist);

    /* The top-left 14 x 14 corner of the matrix itself, for display. */
    int k = m.n < 14 ? m.n : 14;
    Json *ids = json_array(), *grid = json_array();
    for (int i = 0; i < k; ++i) {
        Json *row = json_array();
        for (int j = 0; j < k; ++j) json_push(row, json_num(m.w[i * m.n + j] < COST_INF));
        json_push(ids, json_str(e->devices[m.vertex[i]].id));
        json_push(grid, row);
    }
    json_set(r, "excerptIds", ids);
    json_set(r, "excerpt", grid);
    matrix_free(&m);
    return r;
}

/* =============================================================== benchmark */
typedef struct {
    Json *results;
    int n; /* elements per run, for the per-element time */
} Bench;

/* Takes ownership of ops. */
static void add_result(Bench *b, const char *group, const char *name, bool custom, double us, char *ops,
                       const char *complexity) {
    Json *j = json_object();
    json_set_str(j, "group", group);
    json_set_str(j, "name", name);
    json_set_bool(j, "custom", custom);
    json_set_num(j, "micros", us);
    json_set_num(j, "nsPerOp", us * 1000.0 / b->n);
    json_set_str(j, "ops", ops);
    json_set_str(j, "complexity", complexity);
    json_push(b->results, j);
    x_free(ops);
}

typedef struct {
    char text[32];
} BenchKey;

static int compare_strings(const void *a, const void *b) {
    return strcmp(*(const char *const *)a, *(const char *const *)b);
}

static int compare_doubles(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

// Benchmark: both hash tables against qsort + bsearch on a sorted array.
static void bench_hash(Bench *b, const BenchKey *keys) {
    const char *group = "Hash table";
    int n = b->n, out = 0;
    ChainedTable chained;
    double start = now_micros();
    chained_init(&chained, 16, CHAINED_MAX_LOAD);
    for (int i = 0; i < n; ++i) chained_insert(&chained, keys[i].text, i);
    for (int i = 0; i < n; ++i) {
        chained_find(&chained, keys[i].text, &out);
        g_sink += out;
    }
    double us = now_micros() - start;
    add_result(b, group, "ChainedTable (custom)", true, us,
               x_strf("%lld probes, %lld resizes", chained.stats.probes, chained.stats.resizes), "O(1) avg");
    chained_free(&chained);

    OpenTable open;
    start = now_micros();
    open_init(&open, 16, OPEN_MAX_LOAD);
    for (int i = 0; i < n; ++i) open_insert(&open, keys[i].text, i);
    for (int i = 0; i < n; ++i) {
        open_find(&open, keys[i].text, &out);
        g_sink += out;
    }
    us = now_micros() - start;
    add_result(b, group, "OpenTable (custom)", true, us,
               x_strf("%lld probes, %lld resizes", open.stats.probes, open.stats.resizes), "O(1) avg");
    open_free(&open);

    const char **sorted = x_malloc((size_t)n * sizeof *sorted);
    start = now_micros();
    for (int i = 0; i < n; ++i) sorted[i] = keys[i].text;
    qsort(sorted, (size_t)n, sizeof *sorted, compare_strings);
    for (int i = 0; i < n; ++i) {
        const char *key = keys[i].text;
        g_sink += bsearch(&key, sorted, (size_t)n, sizeof *sorted, compare_strings) != NULL;
    }
    add_result(b, group, "Sorted array: qsort + bsearch", false, now_micros() - start, x_strdup("C library"), "O(log n)");
    x_free(sorted);
}

// Benchmark: n pushes and n pops on the min-heap (which amounts to a heap
// sort) against qsort.
static void bench_heap(Bench *b, const double *nums) {
    const char *group = "Priority queue";
    MinHeap heap;
    double start = now_micros();
    heap_init(&heap, b->n);
    for (int i = 0; i < b->n; ++i) heap_push(&heap, i, nums[i]);
    while (heap.size) g_sink += heap_pop(&heap);
    double us = now_micros() - start;
    add_result(b, group, "Indexed MinHeap (custom)", true, us, x_strf("%lld comparisons", heap.comparisons),
               "O(log n) per op");
    heap_free(&heap);

    double *sorted = x_malloc((size_t)b->n * sizeof *sorted);
    start = now_micros();
    memcpy(sorted, nums, (size_t)b->n * sizeof *sorted);
    qsort(sorted, (size_t)b->n, sizeof *sorted, compare_doubles);
    for (int i = 0; i < b->n; ++i) g_sink += (long long)sorted[i];
    add_result(b, group, "qsort, then read in order", false, now_micros() - start,
               x_strdup("C library (no insert or decrease-key)"), "O(n log n) once");
    x_free(sorted);
}

// Benchmark: AVL tree against qsort + bsearch on a sorted array.
static void bench_ordered(Bench *b, const double *nums) {
    const char *group = "Ordered index";
    int n = b->n;
    AvlTree tree;
    double start = now_micros();
    avl_init(&tree, sizeof(int), compare_ints, NULL);
    for (int i = 0; i < n; ++i) avl_insert(&tree, &(int){(int)nums[i]}, i);
    for (int i = 0; i < n; ++i) g_sink += *avl_find(&tree, &(int){(int)nums[i]});
    double us = now_micros() - start;
    add_result(b, group, "AvlTree (custom)", true, us, x_strf("%lld rotations, height %d", tree.rotations, avl_height(&tree)),
               "O(log n)");
    avl_free(&tree);

    int *sorted = x_malloc((size_t)n * sizeof *sorted);
    start = now_micros();
    for (int i = 0; i < n; ++i) sorted[i] = (int)nums[i];
    qsort(sorted, (size_t)n, sizeof *sorted, compare_ints);
    for (int i = 0; i < n; ++i)
        g_sink += bsearch(&(int){(int)nums[i]}, sorted, (size_t)n, sizeof *sorted, compare_ints) != NULL;
    add_result(b, group, "Sorted array: qsort + bsearch", false, now_micros() - start,
               x_strdup("C library (each later insert is O(n))"), "O(log n) search");
    x_free(sorted);
}

// Benchmark: trie autocomplete against a linear scan of every key.
static void bench_prefix(Bench *b, const BenchKey *keys) {
    enum { QUERIES = 2000, PREFIX = 8 };
    const char *group = "Prefix search";
    int n = b->n;
    Trie trie;
    trie_init(&trie);
    for (int i = 0; i < n; ++i) trie_insert(&trie, keys[i].text, i);
    char prefix[PREFIX + 1] = {0};
    double start = now_micros();
    for (int q = 0; q < QUERIES; ++q) {
        memcpy(prefix, keys[(q * 7919) % n].text, PREFIX);
        TrieMatches m = trie_autocomplete(&trie, prefix, 10, NULL);
        g_sink += m.len;
        trie_matches_free(&m);
    }
    double us = now_micros() - start;
    add_result(b, group, "Trie autocomplete (custom), 2000 queries", true, us, x_strf("%zu nodes", trie.nodes), "O(L + k)");
    trie_free(&trie);

    start = now_micros();
    for (int q = 0; q < QUERIES; ++q) {
        memcpy(prefix, keys[(q * 7919) % n].text, PREFIX);
        int got = 0;
        for (int i = 0; i < n && got < 10; ++i) got += strncmp(keys[i].text, prefix, PREFIX) == 0;
        g_sink += got;
    }
    add_result(b, group, "Linear scan of an array, 2000 queries", false, now_micros() - start,
               x_strdup("C library (strncmp)"), "O(n * L)");
}

/* BFS over the same sparse random graph, stored both ways. */
static void bench_bfs(Bench *b) {
    int V = b->n < 3000 ? b->n : 3000, source = 0;
    Bench per_vertex = {b->results, V};
    SplitMix64 rng = {7};
    Graph g;
    graph_init(&g);
    for (int i = 0; i < V; ++i) graph_add_vertex(&g);
    for (int i = 0; i < V; ++i)
        for (int k = 0; k < 4; ++k) graph_add_edge(&g, i, (int)(rng_next(&rng) % (uint64_t)V), 1.0, 0);
    char name[64];
    double start = now_micros();
    BfsResult r = graph_bfs(&g, &source, 1);
    double us = now_micros() - start;
    snprintf(name, sizeof name, "Adjacency list (custom), V=%d", V);
    add_result(&per_vertex, "Graph BFS", name, true, us, x_strf("%d edges examined", r.edges_examined), "O(V + E)");
    bfs_free(&r);

    AdjacencyMatrix m = matrix_from_graph(&g);
    long long cells;
    start = now_micros();
    IntVec order = matrix_bfs(&m, 0, &cells);
    us = now_micros() - start;
    g_sink += order.len;
    snprintf(name, sizeof name, "Adjacency matrix (custom), V=%d", V);
    add_result(&per_vertex, "Graph BFS", name, true, us, x_strf("%lld cells scanned", cells), "O(V^2)");
    iv_free(&order);
    matrix_free(&m);
    graph_free(&g);
}

Json *cmd_benchmark(Engine *e, const Json *a) {
    (void)e;
    int n = clamp_int(json_get_int(a, "n", 20000), 1000, 200000);
    SplitMix64 rng = {42};
    BenchKey *keys = x_malloc((size_t)n * sizeof *keys);
    double *nums = x_malloc((size_t)n * sizeof *nums);
    for (int i = 0; i < n; ++i)
        snprintf(keys[i].text, sizeof keys[i].text, "host-%08" PRIx64 ".corp", rng_next(&rng) & 0xffffffffu);
    for (int i = 0; i < n; ++i) nums[i] = rng_unit(&rng) * 1e6;
    Bench b = {json_array(), n};
    bench_hash(&b, keys);
    bench_heap(&b, nums);
    bench_ordered(&b, nums);
    bench_prefix(&b, keys);
    bench_bfs(&b);
    x_free(nums);
    x_free(keys);
    Json *r = json_object();
    json_set_num(r, "n", n);
    json_set(r, "results", b.results);
    json_set_str(r, "note", "Single run on this machine, release build. Absolute times vary; compare ratios within a group.");
    return r;
}

/* ============================================================== complexity */
Json *cmd_complexity(Engine *e, const Json *a) {
    (void)e;
    (void)a;
    static const struct {
        const char *structure, *operation, *time, *space, *used_for;
    } rows[] = {
        {"Graph (adjacency list)", "add vertex / add edge", "O(1) amortised / O(out-degree)", "O(V + E)",
         "Topology editing, what-if changes"},
        {"Graph (adjacency list)", "remove vertex", "O(V + E)", "-", "Decommissioning a device"},
        {"BFS", "multi-source traversal", "O(V + E)", "O(V)", "Blast radius, hop layers, reachability"},
        {"DFS", "traversal / cycle detection", "O(V + E)", "O(V)", "Exploration order, trust cycles (DC replication)"},
        {"DFS (backtracking)", "enumerate simple paths <= k hops", "O(b^k) worst case, capped", "O(k)",
         "Path census, highest-exposure route"},
        {"Dijkstra + indexed heap", "single/multi-source shortest path", "O((V + E) log V)", "O(V)",
         "Most probable attack path"},
        {"Transposed graph + BFS", "reverse reachability", "O(V + E)", "O(V + E)", "Who can reach a database"},
        {"Adjacency matrix", "BFS / Floyd-Warshall", "O(V^2) / O(V^3)", "O(V^2)",
         "DSA Lab comparison, entry-point matrix"},
        {"Indexed min-heap", "push / extract-min / update-key", "O(log n)", "O(n)",
         "Investigation queue, Dijkstra, choke-point ranking"},
        {"Indexed min-heap", "build (Floyd heapify)", "O(n)", "O(n)", "Vulnerability priority queue"},
        {"Hash table (chaining)", "insert / find / erase", "O(1) average, O(n) worst", "O(n + m)",
         "Device-ID and hostname index"},
        {"Hash table (open addressing)", "insert / find / erase", "O(1) average at load <= 0.6", "O(m)",
         "IP-address index"},
        {"AVL tree", "insert / erase / find", "O(log n)", "O(n)", "Device risk index, CVSS severity index"},
        {"AVL tree", "range query / top-k", "O(log n + k)", "-", "Risk bands, vulnerability filters"},
        {"Trie", "insert / erase / prefix count", "O(L)", "O(total chars x 41 pointers)", "Indicator search"},
        {"Trie", "autocomplete", "O(L + explored subtree), stops at limit", "-", "Search box suggestions"},
        {"Circular queue", "enqueue / dequeue", "O(1) amortised", "O(n)", "BFS frontier"},
        {"Linked stack", "push / pop", "O(1)", "O(n)", "DFS, what-if undo history"},
        {"Doubly linked list", "append / step forward or back", "O(1)", "O(n)", "Investigation replay timeline"},
    };
    Json *list = json_array();
    for (size_t i = 0; i < sizeof rows / sizeof *rows; ++i) {
        Json *j = json_object();
        json_set_str(j, "structure", rows[i].structure);
        json_set_str(j, "operation", rows[i].operation);
        json_set_str(j, "time", rows[i].time);
        json_set_str(j, "space", rows[i].space);
        json_set_str(j, "usedFor", rows[i].used_for);
        json_push(list, j);
    }
    Json *r = json_object();
    json_set(r, "rows", list);
    return r;
}
