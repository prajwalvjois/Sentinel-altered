/* test_main.c - unit and integration tests for the data structures, the
 * algorithms and the investigation engine. Every test also checks for leaks. */
#include "check.h"

#include <math.h>
#include <stdlib.h>
#include <string.h>

int g_checks = 0, g_failures = 0;
const char *g_test = "";
static int g_tests = 0;

void run_test(const char *name, void (*fn)(void)) {
    int before = g_failures;
    long blocks = x_live_blocks();
    g_test = name;
    ++g_tests;
    fn();
    CHECK(x_live_blocks() == blocks);
    printf("%s %s\n", g_failures == before ? "[ ok ]" : "[FAIL]", name);
}

/* ================================================================== helpers */
static bool same_ints(const IntVec *v, const int *expected, int n) {
    if (v->len != n) return false;
    for (int i = 0; i < n; ++i)
        if (v->data[i] != expected[i]) return false;
    return true;
}
#define INTS(...) (const int[]){__VA_ARGS__}, (int)(sizeof((const int[]){__VA_ARGS__}) / sizeof(int))

/* Runs a command. args is JSON written with ' for ", or NULL. The result is
 * NULL if the command failed. */
static Json *call(Engine *e, const char *cmd, const char *args) {
    Json *parsed = NULL;
    if (args) {
        char *text = x_strdup(args), error[160];
        for (char *c = text; *c; ++c)
            if (*c == '\'') *c = '"';
        parsed = json_parse(text, error, sizeof error);
        CHECK(parsed != NULL);
        x_free(text);
    }
    Json *result = engine_handle(e, cmd, parsed);
    json_free(parsed);
    return result;
}

static bool ok(Engine *e, const char *cmd, const char *args) {
    Json *r = call(e, cmd, args);
    json_free(r);
    return r != NULL;
}

/* Fails with a message containing text. */
static bool fails(Engine *e, const char *cmd, const char *args, const char *text) {
    return !ok(e, cmd, args) && e->error && strstr(e->error, text);
}

/* The result as text; "" if the command failed. Free with x_free. */
static char *dump(Engine *e, const char *cmd, const char *args, const char *member) {
    Json *r = call(e, cmd, args);
    char *text = r ? json_dump(member ? json_get(r, member) : r) : x_strdup("");
    json_free(r);
    return text;
}

static bool take_equal(char *a, char *b) { /* frees both */
    bool same = strcmp(a, b) == 0;
    x_free(a);
    x_free(b);
    return same;
}

static bool same_json(const Json *a, const Json *b) { return take_equal(json_dump(a), json_dump(b)); }

static bool found(Engine *e, const char *key) {
    char *args = x_strf("{'key':'%s'}", key);
    Json *r = call(e, "lookup", args);
    bool result = json_get_bool(r, "found", false);
    json_free(r);
    x_free(args);
    return result;
}

static double number_of(Engine *e, const char *cmd, const char *args, const char *key) {
    Json *r = call(e, cmd, args);
    double n = json_get_num(r, key, -12345);
    json_free(r);
    return n;
}

/* ======================================================== linear structures */
static void queue_fifo_and_growth(void) {
    CircularQueue q;
    int v, errors = 0;
    queue_init(&q, 2);
    CHECK(q.size == 0);
    for (int i = 0; i < 100; ++i) queue_enqueue(&q, i);
    CHECK(q.size == 100);
    for (int i = 0; i < 50; ++i) errors += !queue_dequeue(&q, &v) || v != i;
    for (int i = 100; i < 130; ++i) queue_enqueue(&q, i); /* wraps around after growth */
    CHECK(queue_front(&q, &v) && v == 50);
    for (int i = 50; i < 130; ++i) errors += !queue_dequeue(&q, &v) || v != i;
    CHECK(errors == 0);
    CHECK(q.size == 0);
    CHECK(!queue_dequeue(&q, &v));
    CHECK(!queue_front(&q, &v));
    queue_free(&q);
}

static void stack_lifo(void) {
    LinkedStack s;
    char c;
    stack_init(&s, sizeof c);
    CHECK(!stack_pop(&s, &c) && !stack_top(&s));
    stack_push(&s, "a");
    stack_push(&s, "b");
    stack_push(&s, "c");
    CHECK(*(const char *)stack_top(&s) == 'c');
    CHECK(stack_pop(&s, &c) && c == 'c');
    CHECK(stack_pop(&s, &c) && c == 'b');
    CHECK(s.size == 1);
    stack_clear(&s);
    CHECK(s.size == 0);
}

static void doubly_linked_list(void) {
    DoublyLinkedList l;
    list_init(&l, sizeof(int));
    for (int i = 0; i < 10; ++i) list_push_back(&l, &i);
    CHECK(*(const int *)list_at(&l, 0) == 0 && *(const int *)list_at(&l, 9) == 9 && *(const int *)list_at(&l, 7) == 7);
    int v = -1;
    CHECK(list_pop_front(&l, &v) && v == 0);
    CHECK(l.size == 9 && *(const int *)list_at(&l, 0) == 1);
    int back = 9;
    for (ListNode *n = l.tail; n; n = n->prev) CHECK(*(int *)(void *)n->value == back--);
    CHECK(!list_at(&l, 99));
    list_clear(&l);
    CHECK(!list_pop_front(&l, NULL));
}

/* ==================================================================== heap */
static void heap_empty_behaviour(void) {
    MinHeap h;
    heap_init(&h, 0);
    CHECK(heap_pop(&h) == -1);
    CHECK(heap_top(&h) == -1);
    CHECK(!heap_update_key(&h, 3, 1.0));
    CHECK(!heap_remove(&h, 3));
    CHECK(!heap_push(&h, -1, 1.0));
    CHECK(!heap_contains(&h, -1) && !heap_contains(&h, 1000));
    heap_free(&h);
}

static void heap_sorts_and_updates(void) {
    static const double keys[] = {5, 3, 9, 1, 7, 3, 8, 2, 6, 4};
    MinHeap h;
    heap_init(&h, 4);
    for (int i = 0; i < 10; ++i) CHECK(heap_push(&h, i, keys[i]));
    CHECK(!heap_push(&h, 2, 1.0));        /* duplicate handle */
    CHECK(heap_update_key(&h, 2, 0.5));   /* decrease: 9 -> 0.5 */
    CHECK(heap_update_key(&h, 3, 10));    /* increase: 1 -> 10 */
    CHECK(heap_remove(&h, 0));            /* key 5 */
    double previous = -1, first = h.key[heap_top(&h)];
    int count = 0;
    for (; h.size; ++count) {
        double k = h.key[heap_top(&h)];
        CHECK(k >= previous);
        previous = k;
        heap_pop(&h);
    }
    CHECK(first == 0.5 && previous == 10 && count == 9);
    heap_free(&h);
}

static void heap_tie_break_deterministic(void) {
    MinHeap h;
    heap_init(&h, 8);
    heap_push(&h, 7, 1.0);
    heap_push(&h, 3, 1.0);
    heap_push(&h, 5, 1.0);
    CHECK(heap_pop(&h) == 3);
    CHECK(heap_pop(&h) == 5);
    CHECK(heap_pop(&h) == 7);
    heap_free(&h);
}

static void heap_build_floyd(void) {
    MinHeap h;
    int handles[31];
    double keys[31], previous = -1;
    for (int i = 0; i < 31; ++i) {
        handles[i] = i;
        keys[i] = (i * 17) % 31;
    }
    heap_init(&h, 0);
    CHECK(heap_build(&h, handles, keys, 31));
    while (h.size) {
        double k = h.key[heap_pop(&h)];
        CHECK(k == previous + 1); /* the keys are a permutation of 0..30 */
        previous = k;
    }
    CHECK(!heap_build(&h, (const int[]){1, 1}, keys, 2));
    CHECK(!heap_build(&h, (const int[]){-1}, keys, 1));
    heap_free(&h);
}

/* ================================================================= hashing */
static const char *numbered(const char *prefix, int i) {
    static char buf[32];
    snprintf(buf, sizeof buf, "%s%d", prefix, i);
    return buf;
}

static void chained_hash_basic_and_resize(void) {
    ChainedTable t;
    int v = -1;
    chained_init(&t, 2, 0.75);
    for (int i = 0; i < 200; ++i) CHECK(chained_insert(&t, numbered("dev-", i), i) == HASH_INSERTED);
    CHECK(t.size == 200 && chained_load(&t) <= 0.75 && t.stats.resizes > 0);
    CHECK(chained_find(&t, "dev-123", &v) && v == 123);
    CHECK(chained_insert(&t, "dev-5", 555) == HASH_UPDATED);
    CHECK(chained_find(&t, "dev-5", &v) && v == 555);
    CHECK(chained_erase(&t, "dev-5"));
    CHECK(!chained_find(&t, "dev-5", &v));
    CHECK(!chained_erase(&t, "dev-5"));
    CHECK(t.size == 199);
    chained_free(&t);
}

static void chained_hash_forced_collisions(void) {
    ChainedTable t;
    int v;
    chained_init(&t, 1, 100.0); /* one bucket: every insert collides */
    t.auto_resize = false;
    for (int i = 0; i < 10; ++i) chained_insert(&t, numbered("k", i), i);
    CHECK(chained_longest(&t) == 10 && t.stats.collisions == 9);
    for (int i = 0; i < 10; ++i) CHECK(chained_find(&t, numbered("k", i), &v) && v == i);
    CHECK(chained_erase(&t, "k4") && !chained_find(&t, "k4", &v) && chained_find(&t, "k9", &v));
    chained_free(&t);
}

static void open_addressing_probing_and_tombstones(void) {
    OpenTable t;
    char same[3][32];
    int v = -1;
    open_init(&t, 8, 0.75);
    t.auto_resize = false;
    for (int i = 0, n = 0; n < 3; ++i) /* keys that share home bucket 3 */
        if (open_bucket(&t, numbered("ip-", i)) == 3) snprintf(same[n++], sizeof same[0], "ip-%d", i);
    for (int i = 0; i < 3; ++i) CHECK(open_insert(&t, same[i], i) == HASH_INSERTED);
    CHECK(t.stats.collisions >= 2);
    ProbeTrace trace = open_trace(&t, same[2]);
    CHECK(trace.found && trace.visited.len == 3);
    iv_free(&trace.visited);
    CHECK(open_erase(&t, same[1]));
    CHECK(open_find(&t, same[2], &v) && v == 2); /* the tombstone keeps the probe chain */
    CHECK(t.tombstones == 1);
    CHECK(open_insert(&t, same[1], 9) == HASH_INSERTED); /* reuses it */
    CHECK(t.tombstones == 0);
    CHECK(open_find(&t, same[1], &v) && v == 9);
    open_free(&t);
}

static void open_addressing_full_and_resize(void) {
    OpenTable fixed, grow;
    int v;
    open_init(&fixed, 4, 0.99);
    fixed.auto_resize = false;
    for (int i = 0; i < 4; ++i) open_insert(&fixed, numbered("x", i), i);
    CHECK(open_insert(&fixed, "x9", 9) == HASH_FULL);
    CHECK(!open_find(&fixed, "x9", &v)); /* a full table must not probe forever */
    open_free(&fixed);
    open_init(&grow, 4, 0.6);
    for (int i = 0; i < 500; ++i) open_insert(&grow, numbered("x", i), i);
    CHECK(grow.size == 500 && open_load(&grow) <= 0.6);
    for (int i = 0; i < 500; i += 37) CHECK(open_find(&grow, numbered("x", i), &v) && v == i);
    open_free(&grow);
}

/* ===================================================================== AVL */
static void collect(const void *key, int value, void *ctx) {
    (void)value;
    iv_push(ctx, *(const int *)key);
}

static void check_rotation(int a, int b, int c, const char *kind) {
    AvlTree t;
    RotationLog log = {0};
    avl_init(&t, sizeof(int), compare_ints, NULL);
    t.log = &log;
    avl_insert(&t, &a, a);
    avl_insert(&t, &b, b);
    avl_insert(&t, &c, c);
    CHECK(avl_validate(&t));
    CHECK(*(int *)(void *)t.root->key == 20);
    CHECK(log.len == 1 && strcmp(log.data[0].kind, kind) == 0);
    rotation_log_free(&log);
    avl_free(&t);
}

static void avl_rotations_all_four_cases(void) {
    check_rotation(30, 20, 10, "LL");
    check_rotation(10, 20, 30, "RR");
    check_rotation(30, 10, 20, "LR");
    check_rotation(10, 30, 20, "RL");
}

static void avl_insert_erase_stays_balanced(void) {
    AvlTree t;
    SplitMix64 rng = {1};
    bool present[1000] = {false};
    int count = 0, wrong = 0;
    avl_init(&t, sizeof(int), compare_ints, NULL);
    for (int i = 0; i < 2000; ++i) {
        int k = rng_range(&rng, 0, 999);
        bool insert = rng_unit(&rng) < 0.6;
        if (insert) wrong += avl_insert(&t, &k, k) == present[k];
        else wrong += avl_erase(&t, &k) != present[k];
        if (i % 100 == 0) CHECK(avl_validate(&t));
        present[k] = insert;
    }
    CHECK(wrong == 0);
    CHECK(avl_validate(&t));
    IntVec inorder = {0};
    avl_inorder(&t, collect, &inorder);
    for (int k = 0; k < 1000; ++k)
        if (present[k]) wrong += count >= inorder.len || inorder.data[count++] != k;
    CHECK(wrong == 0 && count == inorder.len && t.size == (size_t)count);
    CHECK(avl_height(&t) <= (int)(1.45 * log2(count + 2)) + 1);
    CHECK(!avl_erase(&t, &(int){5000}) && !avl_find(&t, &(int){5000}));
    iv_free(&inorder);
    avl_free(&t);
}

static void avl_erase_with_two_children_and_range(void) {
    static const int keys[] = {50, 30, 70, 20, 40, 60, 80, 35, 45};
    AvlTree t;
    IntVec got = {0};
    avl_init(&t, sizeof(int), compare_ints, NULL);
    CHECK(!avl_erase(&t, &keys[0]) && avl_height(&t) == 0 && avl_validate(&t));
    for (int i = 0; i < 9; ++i) avl_insert(&t, &keys[i], keys[i] * 10);
    CHECK(avl_erase(&t, &(int){30})); /* two children */
    CHECK(avl_validate(&t));
    CHECK(!avl_find(&t, &(int){30}) && *avl_find(&t, &(int){35}) == 350);
    avl_range(&t, &(int){35}, &(int){60}, collect, &got);
    CHECK(same_ints(&got, INTS(35, 40, 45, 50, 60)));
    got.len = 0;
    avl_first_k(&t, 3, collect, &got);
    CHECK(same_ints(&got, INTS(20, 35, 40)));
    iv_free(&got);
    avl_free(&t);
}

/* ==================================================================== trie */
static void trie_autocomplete_and_erase(void) {
    Trie t;
    trie_init(&t);
    CHECK(trie_insert(&t, "DC-01", 1));
    CHECK(trie_insert(&t, "dc-02", 2));
    CHECK(trie_insert(&t, "db-cust-01", 3));
    CHECK(!trie_insert(&t, "dc-01", 1)); /* same pair, ignoring case */
    CHECK(trie_insert(&t, "dc-01", 9));  /* a second payload on the same word */
    CHECK(trie_count_prefix(&t, "dc") == 3);
    TrieMatches m = trie_autocomplete(&t, "d", 10, NULL);
    CHECK(m.len == 4 && strcmp(m.data[0].word, "db-cust-01") == 0); /* 'b' < 'c' */
    trie_matches_free(&m);
    m = trie_autocomplete(&t, "zzz", 10, NULL);
    CHECK(m.len == 0);
    trie_matches_free(&m);
    m = trie_autocomplete(&t, "", 2, NULL);
    CHECK(m.len == 2);
    trie_matches_free(&m);
    size_t nodes = t.nodes;
    CHECK(trie_erase(&t, "db-cust-01", 3));
    CHECK(!trie_erase(&t, "db-cust-01", 3));
    CHECK(t.nodes < nodes); /* the branch is pruned */
    CHECK(!trie_contains(&t, "db-cust-01") && trie_contains(&t, "DC-02"));
    CHECK(trie_matched_length(&t, "dc-9") == 3);
    CHECK(!trie_insert(&t, "!!!", 1)); /* nothing storable */
    trie_free(&t);
}

/* =================================================================== graph */
static Graph make_graph(int vertices, const int (*edges)[3], int n) {
    Graph g;
    graph_init(&g);
    for (int i = 0; i < vertices; ++i) graph_add_vertex(&g);
    for (int i = 0; i < n; ++i) CHECK(graph_add_edge(&g, edges[i][0], edges[i][1], edges[i][2], 0));
    return g;
}
#define GRAPH(vertices, ...) \
    make_graph(vertices, (const int[][3]){__VA_ARGS__}, (int)(sizeof((const int[][3]){__VA_ARGS__}) / sizeof(int[3])))

static int bfs_count(const Graph *g, int source) {
    BfsResult b = graph_bfs(g, &source, 1);
    int n = b.order.len;
    bfs_free(&b);
    return n;
}

static void graph_empty_and_invalid(void) {
    Graph g;
    graph_init(&g);
    CHECK(bfs_count(&g, 0) == 0);
    DijkstraResult dj = graph_dijkstra(&g, NULL, 0);
    CHECK(dj.settled.len == 0);
    dijkstra_free(&dj);
    IntVec cycle = graph_find_cycle(&g);
    CHECK(cycle.len == 0);
    iv_free(&cycle);
    int a = graph_add_vertex(&g);
    CHECK(!graph_add_edge(&g, a, a, 1, 0)); /* self loop */
    CHECK(!graph_add_edge(&g, a, 5, 1, 0)); /* missing vertex */
    int b = graph_add_vertex(&g);
    CHECK(!graph_add_edge(&g, a, b, -1, 0)); /* Dijkstra needs non-negative weights */
    CHECK(graph_add_edge(&g, a, b, 1, 0));
    CHECK(!graph_add_edge(&g, a, b, 2, 0)); /* duplicate */
    CHECK(g.edges == 1);
    graph_free(&g);
}

static void graph_bfs_dfs_disconnected(void) {
    Graph g = GRAPH(6, {0, 1, 1}, {1, 2, 1}, {0, 3, 1}, {4, 5, 1});
    BfsResult b = graph_bfs(&g, &(int){0}, 1);
    CHECK(b.order.len == 4);
    CHECK(b.hops[2] == 2 && b.hops[3] == 1 && b.hops[4] == -1);
    IntVec path = graph_path_to(b.parent, 2);
    CHECK(same_ints(&path, INTS(0, 1, 2)));
    iv_free(&path);
    bfs_free(&b);
    DfsResult d = graph_dfs(&g, 0);
    CHECK(same_ints(&d.order, INTS(0, 1, 2, 3)) && d.back_count == 0);
    dfs_free(&d);
    b = graph_bfs(&g, (const int[]){0, 4}, 2);
    CHECK(b.order.len == 6);
    bfs_free(&b);
    graph_free(&g);
}

static void graph_dijkstra_prefers_cheaper_longer_path(void) {
    Graph g = GRAPH(4, {0, 3, 10}, {0, 1, 1}, {1, 2, 1}, {2, 3, 1});
    DijkstraResult r = graph_dijkstra(&g, &(int){0}, 1);
    IntVec path = graph_path_to(r.parent, 3);
    CHECK(fabs(r.dist[3] - 3) < 1e-9);
    CHECK(same_ints(&path, INTS(0, 1, 2, 3)));
    CHECK(r.decrease_keys >= 1); /* 3 is first reached at cost 10, then improved */
    iv_free(&path);
    dijkstra_free(&r);
    BfsResult b = graph_bfs(&g, &(int){0}, 1);
    CHECK(b.hops[3] == 1); /* the fewest hops is the direct edge */
    bfs_free(&b);
    graph_free(&g);
}

static void graph_dijkstra_equal_costs_deterministic(void) {
    Graph g = GRAPH(4, {0, 1, 1}, {0, 2, 1}, {1, 3, 1}, {2, 3, 1});
    DijkstraResult r = graph_dijkstra(&g, &(int){0}, 1);
    CHECK(r.parent[3] == 1); /* the lower vertex id is settled first */
    CHECK(fabs(r.dist[3] - 2) < 1e-9);
    dijkstra_free(&r);
    graph_free(&g);
}

static void graph_unreachable_destination(void) {
    Graph g = GRAPH(3, {0, 1, 1});
    DijkstraResult r = graph_dijkstra(&g, &(int){0}, 1);
    CHECK(r.dist[2] >= COST_INF && r.parent[2] == -1);
    dijkstra_free(&r);
    PathEnumeration p = graph_paths(&g, 0, 2, 5, 10, 100);
    CHECK(p.total_found == 0);
    paths_free(&p);
    graph_free(&g);
}

static void graph_cycle_detection(void) {
    Graph g = GRAPH(4, {0, 1, 1}, {1, 2, 1}, {2, 3, 1});
    IntVec c = graph_find_cycle(&g);
    CHECK(c.len == 0);
    iv_free(&c);
    graph_add_edge(&g, 3, 1, 1, 0);
    c = graph_find_cycle(&g);
    CHECK(c.len == 3 && !iv_contains(&c, 0));
    iv_free(&c);
    DfsResult d = graph_dfs(&g, 0);
    CHECK(d.back_count == 1 && d.back_edges[0].from == 3 && d.back_edges[0].to == 1);
    dfs_free(&d);
    graph_free(&g);
}

static long long count_paths(const Graph *g, int max_hops, long long limit, bool *truncated) {
    PathEnumeration p = graph_paths(g, 0, 3, max_hops, 100, limit);
    long long n = p.total_found;
    CHECK(p.count == n);
    *truncated = p.truncated;
    paths_free(&p);
    return n;
}

static void graph_path_enumeration(void) {
    Graph g = GRAPH(4, {0, 1, 1}, {0, 2, 1}, {0, 3, 1}, {1, 3, 1}, {2, 3, 1}, {1, 2, 1});
    bool truncated;
    CHECK(count_paths(&g, 5, 1000, &truncated) == 4 && !truncated); /* 0-3, 0-1-3, 0-2-3, 0-1-2-3 */
    CHECK(count_paths(&g, 1, 1000, &truncated) == 1);               /* hop limit */
    CHECK(count_paths(&g, 5, 2, &truncated) == 2 && truncated);
    graph_free(&g);
}

static void graph_dynamic_updates(void) {
    Graph g = GRAPH(4, {0, 1, 1}, {1, 2, 1}, {2, 3, 1}, {3, 1, 1});
    CHECK(bfs_count(&g, 0) == 4);
    graph_find_edge(&g, 1, 2)->enabled = false;
    CHECK(bfs_count(&g, 0) == 2);
    graph_find_edge(&g, 1, 2)->enabled = true;
    CHECK(graph_remove_vertex(&g, 2));
    CHECK(!graph_alive(&g, 2) && g.edges == 2); /* 1->2 and 2->3 are gone */
    CHECK(bfs_count(&g, 0) == 2);
    CHECK(!graph_remove_vertex(&g, 2));
    CHECK(graph_remove_edge(&g, 0, 1) && !graph_remove_edge(&g, 0, 1));
    CHECK(graph_add_vertex(&g) == 4); /* ids are never reused */
    Graph t = graph_transpose(&g);
    CHECK(graph_find_edge(&t, 1, 3) && !graph_find_edge(&t, 3, 1));
    graph_free(&t);
    graph_free(&g);
}

static void adjacency_matrix_matches_list(void) {
    Graph g = GRAPH(5, {0, 1, 2}, {1, 2, 2}, {0, 2, 5}, {2, 4, 1});
    graph_remove_vertex(&g, 3);
    AdjacencyMatrix m = matrix_from_graph(&g);
    long long cells = 0;
    CHECK(m.n == 4);
    IntVec order = matrix_bfs(&m, m.index_of[0], &cells);
    CHECK(order.len == bfs_count(&g, 0));
    CHECK(cells == 4 * 4); /* every row is scanned */
    iv_free(&order);
    double *d = matrix_floyd_warshall(&m);
    CHECK(fabs(d[m.index_of[0] * m.n + m.index_of[4]] - 5) < 1e-9); /* 0-1-2-4 = 2+2+1 */
    x_free(d);
    matrix_free(&m);
    graph_free(&g);
}

/* ==================================================================== JSON */
static bool rejects(const char *text) {
    char error[160] = "";
    Json *j = json_parse(text, error, sizeof error);
    json_free(j);
    return !j && *error;
}

static void json_roundtrip(void) {
    char error[160];
    Json *j = json_parse("{\"a\":[1,2.5,\"x\\n\\u0041\\ud83d\\ude00\"],\"b\":true,\"c\":null}", error, sizeof error);
    CHECK(json_at(json_get(j, "a"), 1)->number == 2.5);
    CHECK(strcmp(json_at(json_get(j, "a"), 2)->string, "x\nA\xF0\x9F\x98\x80") == 0);
    char *text = json_dump(j);
    Json *again = json_parse(text, error, sizeof error);
    CHECK(again && same_json(j, again));
    json_free(again);
    x_free(text);
    json_free(j);
}

static void json_rejects_malformed_input(void) {
    static const char *const bad[] = {"", "{\"a\":}", "[1,2", "[1,]", "{\"a\" 1}", "{\"a\":1", "\"open", "\"\\x\"",
                                      "\"\\u00\"", "\"\\u0000\"", "\"\\ud83d\\u0041\"", "[1] 2", "tru", "{a:1}"};
    for (size_t i = 0; i < sizeof bad / sizeof *bad; ++i) CHECK(rejects(bad[i]));
    char deep[100001];
    memset(deep, '[', sizeof deep - 1);
    deep[sizeof deep - 1] = '\0';
    CHECK(rejects(deep)); /* must not overflow the call stack */
}

static void json_reads_have_defaults(void) {
    char error[160];
    Json *j = json_parse("{\"text\":\"42\",\"word\":\"x\",\"big\":1e300,\"list\":[1]}", error, sizeof error);
    CHECK(json_get_int(j, "text", 0) == 42); /* query strings send numbers as text */
    CHECK(json_get_int(j, "word", 7) == 7);
    CHECK(json_get_int(j, "big", 0) == INT_MAX);
    CHECK(json_get(j, "missing")->type == JSON_NULL && !json_has(j, "missing"));
    CHECK(json_at(json_get(j, "list"), 5)->type == JSON_NULL);
    CHECK(json_get_int(NULL, "any", 3) == 3 && !json_has(NULL, "any")); /* no arguments at all */
    json_free(j);
}

/* ================================================================== engine */
static void engine_deterministic_dataset(void) {
    Engine a, b;
    engine_init(&a);
    engine_init(&b);
    CHECK(take_equal(dump(&a, "topology", NULL, NULL), dump(&b, "topology", NULL, NULL)));
    CHECK(number_of(&a, "topology", NULL, "vertexCount") >= 40);
    CHECK(fails(&a, "addDevice", "{'id':'DC-01'}", "duplicate"));
    engine_free(&a);
    engine_free(&b);
}

static void engine_scenario_a_investigation(void) {
    Engine e, e2;
    engine_init(&e);
    CHECK(ok(&e, "loadScenario", "{'id':'A'}"));
    Json *inv = call(&e, "investigate", NULL);
    CHECK(json_get_bool(json_at(json_get(inv, "lookup"), 0), "found", false));
    CHECK(strcmp(json_get_str(json_at(json_get(inv, "sources"), 0), "id", ""), "WS-FIN-01") == 0);
    const Json *m = json_get(inv, "metrics"), *paths = json_get(inv, "paths"), *queue = json_get(inv, "queue");
    CHECK(json_get_int(m, "reachable", 0) >= 20 && json_get_int(m, "criticalExposed", 0) >= 5);
    CHECK(paths->len >= 4);
    double previous = -1;
    bool to_dc = false;
    for (int i = 0; i < paths->len; ++i) {
        const Json *p = json_at(paths, i);
        double cost = json_get_num(p, "cost", -1);
        CHECK(cost >= previous);
        CHECK(fabs(json_get_num(p, "probability", 0) - exp(-cost)) < 1e-6);
        to_dc = to_dc || strcmp(json_get_str(p, "target", ""), "DC-01") == 0;
        previous = cost;
    }
    CHECK(to_dc);
    previous = 1e9;
    for (int i = 0; i < queue->len; ++i) { /* the most urgent first */
        double score = json_get_num(json_get(json_at(queue, i), "risk"), "score", 1e9);
        CHECK(score <= previous + 1e-9 && json_get_int(json_at(queue, i), "rank", 0) == i + 1);
        previous = score;
    }
    CHECK(queue->len > 0);
    CHECK(json_get(json_get(inv, "dfs"), "cycleExample")->len >= 2); /* DC replication */
    CHECK(json_get(inv, "narrative")->len >= 4);
    engine_init(&e2);
    Json *inv2 = call(&e2, "investigate", NULL);
    CHECK(same_json(json_get(inv2, "paths"), paths)); /* reproducible */
    json_free(inv);
    json_free(inv2);
    engine_free(&e);
    engine_free(&e2);
}

static void engine_compare_paths_and_reachers(void) {
    Engine e;
    engine_init(&e);
    Json *c = call(&e, "comparePaths", "{'source':'WS-FIN-01','target':'DB-FIN-01'}");
    const Json *routes = json_get(c, "routes");
    CHECK(json_get_bool(c, "reachable", false) && routes->len == 3);
    const Json *bfs = json_at(routes, 0), *dijkstra = json_at(routes, 1);
    CHECK(json_get_int(bfs, "hopCount", 99) <= json_get_int(dijkstra, "hopCount", 0));
    CHECK(json_get_num(dijkstra, "cost", 99) <= json_get_num(bfs, "cost", 0) + 1e-9);
    json_free(c);
    CHECK(ok(&e, "loadScenario", "{'id':'B'}"));
    Json *r = call(&e, "reachers", "{'target':'DB-CUST-01'}");
    const Json *entries = json_get(r, "entryPoints");
    int portal_hops = -1;
    for (int i = 0; i < entries->len; ++i)
        if (strcmp(json_get_str(json_at(entries, i), "id", ""), "WEB-PORTAL-01") == 0)
            portal_hops = json_get_int(json_at(entries, i), "hops", -1);
    CHECK(json_get_int(r, "count", 0) > 10 && portal_hops == 1);
    json_free(r);
    CHECK(fails(&e, "comparePaths", "{'source':'WS-FIN-01','target':'WS-FIN-01'}", "different"));
    CHECK(fails(&e, "comparePaths", "{'source':'NOPE','target':'DB-FIN-01'}", "NOPE"));
    engine_free(&e);
}

static void engine_unreachable_target(void) {
    Engine e;
    engine_init(&e);
    /* Nothing connects to INTERNET. */
    Json *c = call(&e, "comparePaths", "{'source':'WS-FIN-01','target':'INTERNET'}");
    CHECK(c && !json_get_bool(c, "reachable", true));
    json_free(c);
    engine_free(&e);
}

static void engine_interventions_reduce_exposure_and_undo(void) {
    static const char *const changes[] = {
        "{'type':'patch','vuln':'CVE-2021-26855'}",
        "{'type':'patch','vuln':'CVE-2021-44228'}",
        "{'type':'blockProtocol','fromSegment':'CORP','toSegment':'SRV','protocol':'SMB'}",
        "{'type':'isolate','device':'JUMP-01'}",
    };
    Engine e;
    engine_init(&e);
    CHECK(ok(&e, "loadScenario", "{'id':'C'}") && ok(&e, "investigate", NULL));
    Json *before = call(&e, "simulator", NULL);
    for (int i = 0; i < 4; ++i) {
        Json *r = call(&e, "intervene", changes[i]);
        const Json *was = json_get(r, "before"), *is = json_get(r, "after");
        CHECK(json_get_num(is, "cheapestCost", 1e9) >= json_get_num(was, "cheapestCost", 1e9) - 1e-9);
        json_free(r);
    }
    Json *after = call(&e, "simulator", NULL);
    const Json *b = json_get(before, "current"), *a = json_get(after, "current");
    CHECK(json_get_int(b, "pathsToCrownJewels", 0) == 948 && json_get_int(a, "pathsToCrownJewels", 0) == 439);
    CHECK(json_get_num(b, "exposureIndex", 0) == 53 && json_get_num(a, "exposureIndex", 0) == 43.1);
    Json *report = call(&e, "report", NULL);
    CHECK(json_get(report, "interventions")->len == 4);
    for (int i = 0; i < 4; ++i) CHECK(ok(&e, "undo", NULL));
    Json *restored = call(&e, "simulator", NULL);
    CHECK(same_json(json_get(restored, "current"), b));
    CHECK(fails(&e, "undo", NULL, "no intervention"));
    json_free(before);
    json_free(after);
    json_free(report);
    json_free(restored);
    engine_free(&e);
}

static void engine_add_firewall_and_undo(void) {
    Engine e;
    engine_init(&e);
    CHECK(ok(&e, "investigate", NULL)); /* brings the risk index up to date */
    char *before = dump(&e, "topology", NULL, "devices");
    double count = number_of(&e, "topology", NULL, "vertexCount");
    CHECK(ok(&e, "intervene", "{'type':'addFirewall','segment':'DATA'}"));
    CHECK(number_of(&e, "topology", NULL, "vertexCount") == count + 1);
    CHECK(found(&e, "FW-DATA-01"));
    CHECK(ok(&e, "undo", NULL));
    CHECK(take_equal(before, dump(&e, "topology", NULL, "devices")));
    CHECK(!found(&e, "FW-DATA-01"));
    engine_free(&e);
}

static void engine_device_lifecycle_and_search(void) {
    Engine e;
    engine_init(&e);
    CHECK(ok(&e, "addDevice", "{'id':'APP-NEW-01','ip':'10.20.0.99','hostname':'appnew01.corp.northwind.local','segment':'SRV'}"));
    CHECK(found(&e, "10.20.0.99"));
    char *results = dump(&e, "search", "{'prefix':'app-new','limit':5}", "results");
    CHECK(strstr(results, "APP-NEW-01"));
    x_free(results);
    const char *link = "{'from':'APP-NEW-01','to':'DB-CUST-01','protocol':'SQL'}";
    CHECK(ok(&e, "addConnection", link));
    CHECK(!ok(&e, "addConnection", link)); /* duplicate */
    CHECK(ok(&e, "removeDevice", "{'id':'APP-NEW-01'}"));
    CHECK(!found(&e, "10.20.0.99"));
    CHECK(take_equal(dump(&e, "search", "{'prefix':'app-new','limit':5}", "results"), x_strdup("[]")));
    CHECK(fails(&e, "removeDevice", "{'id':'APP-NEW-01'}", "no device"));
    CHECK(!ok(&e, "addDevice", "{'id':'X','segment':'NOWHERE'}"));
    engine_free(&e);
}

static void engine_vulnerability_index_and_risk(void) {
    Engine e;
    engine_init(&e);
    Json *v = call(&e, "vulnerabilities", NULL);
    const Json *records = json_get(v, "records");
    double previous = 11;
    CHECK(records->len > 0);
    for (int i = 0; i < records->len; ++i) { /* AVL in-order = CVSS descending */
        const Json *r = json_at(records, i);
        if (json_get_bool(r, "patched", false)) continue;
        CHECK(json_get_num(r, "cvss", 99) <= previous + 1e-9);
        previous = json_get_num(r, "cvss", 99);
    }
    json_free(v);
    v = call(&e, "vulnerabilities", "{'minCvss':9.0,'includePatched':false}");
    records = json_get(v, "records");
    CHECK(records->len > 0);
    for (int i = 0; i < records->len; ++i) CHECK(json_get_num(json_at(records, i), "cvss", 0) >= 9.0);
    json_free(v);
    Json *x = call(&e, "explain", "{'id':'DC-01'}");
    const Json *risk = json_get(x, "risk"), *parts = json_get(risk, "contributions");
    double sum = 0;
    for (int i = 0; i < parts->len; ++i) sum += parts->items[i]->number;
    CHECK(parts->len == 6 && fabs(sum - json_get_num(risk, "score", 0)) < 0.11); /* the score is the sum of its parts */
    json_free(x);
    engine_free(&e);
}

static void engine_choke_points_and_report(void) {
    Engine e, fresh;
    engine_init(&e);
    engine_init(&fresh);
    CHECK(ok(&e, "investigate", NULL) && ok(&fresh, "investigate", NULL));
    Json *c = call(&e, "chokePoints", NULL);
    CHECK(json_get_bool(c, "active", false));
    CHECK(json_get(c, "edges")->len > 0 || json_get(c, "nodes")->len > 0);
    json_free(c);
    Json *r = call(&e, "report", NULL);
    CHECK(json_get(r, "recommendations")->len > 0 && json_get(r, "timeline")->len > 0);
    json_free(r);
    /* The virtual fixes must not change the network. */
    CHECK(take_equal(dump(&e, "simulator", NULL, "current"), dump(&fresh, "simulator", NULL, "current")));
    engine_free(&e);
    engine_free(&fresh);
}

/* An undo record must not touch a different device that reuses the removed id. */
static void engine_undo_ignores_removed_device(void) {
    Engine e;
    engine_init(&e);
    CHECK(ok(&e, "intervene", "{'type':'setCriticality','device':'WIKI-01','value':4}"));
    CHECK(ok(&e, "intervene", "{'type':'harden','device':'WIKI-01'}"));
    CHECK(ok(&e, "intervene", "{'type':'isolate','device':'WIKI-01'}"));
    CHECK(ok(&e, "removeDevice", "{'id':'WIKI-01'}"));
    CHECK(ok(&e, "addDevice", "{'id':'WIKI-01','ip':'10.20.0.41','segment':'SRV','criticality':3}"));
    CHECK(ok(&e, "setCompromised", "{'id':'WIKI-01','value':true}"));
    char *metrics = dump(&e, "simulator", NULL, "current");
    for (int i = 0; i < 3; ++i) CHECK(ok(&e, "undo", NULL));
    Json *d = call(&e, "device", "{'id':'WIKI-01'}");
    CHECK(strcmp(json_get_str(d, "status", ""), "compromised") == 0);
    CHECK(json_get_int(d, "criticality", 0) == 3);
    json_free(d);
    CHECK(take_equal(metrics, dump(&e, "simulator", NULL, "current")));
    /* Without a replacement, undo is a harmless no-op. */
    CHECK(ok(&e, "loadScenario", "{'id':'A'}"));
    CHECK(ok(&e, "intervene", "{'type':'isolate','device':'JUMP-01'}"));
    CHECK(ok(&e, "removeDevice", "{'id':'JUMP-01'}"));
    metrics = dump(&e, "simulator", NULL, "current");
    CHECK(ok(&e, "undo", NULL));
    CHECK(take_equal(metrics, dump(&e, "simulator", NULL, "current")));
    engine_free(&e);
}

static void engine_report_matches_network_after_change(void) {
    static const char *const sections[] = {"narrative", "paths", "queue", "vulnQueue", "classification"};
    Engine e;
    engine_init(&e);
    CHECK(ok(&e, "investigate", NULL));
    CHECK(ok(&e, "intervene", "{'type':'patch','vuln':'CVE-2017-0144'}"));
    Json *report = call(&e, "report", NULL), *log = call(&e, "events", NULL);
    const Json *events = json_get(log, "events");
    int discoveries = 0;
    for (int i = 0; i < events->len; ++i)
        discoveries += strcmp(json_get_str(json_at(events, i), "kind", ""), "discovery") == 0;
    CHECK(discoveries == 1); /* refreshing for a report is not a new event */
    Json *now = call(&e, "investigate", NULL);
    for (int i = 0; i < 5; ++i) CHECK(same_json(json_get(report, sections[i]), json_get(now, sections[i])));
    json_free(report);
    json_free(log);
    json_free(now);
    /* Isolating the only compromised device leaves nothing to investigate. */
    CHECK(ok(&e, "intervene", "{'type':'isolate','device':'WS-FIN-01'}"));
    report = call(&e, "report", NULL);
    CHECK(report && !json_get_bool(report, "investigated", true) && !json_has(report, "paths"));
    json_free(report);
    engine_free(&e);
}

static void engine_ask_does_not_recommend_applied_patch(void) {
    Engine e;
    engine_init(&e);
    Json *inv = call(&e, "investigate", NULL);
    char *vuln = x_strdup(json_get_str(json_at(json_get(inv, "vulnQueue"), 0), "vuln", "?"));
    char *patch = x_strf("{'type':'patch','vuln':'%s'}", vuln);
    char *before = dump(&e, "ask", "{'question':'what should I patch first'}", "answer");
    CHECK(strstr(before, vuln));
    CHECK(ok(&e, "intervene", patch));
    char *after = dump(&e, "ask", "{'question':'what should I patch first'}", "answer");
    CHECK(strlen(after) > 2 && !strstr(after, vuln));
    x_free(before);
    x_free(after);
    x_free(patch);
    x_free(vuln);
    json_free(inv);
    engine_free(&e);
}

static void engine_revision_marks_outdated_investigation(void) {
    static const char *const changes[][2] = {
        {"intervene", "{'type':'harden','device':'DC-01'}"},
        {"undo", NULL},
        {"setCompromised", "{'id':'DC-01','value':true}"},
        {"addDevice", "{'id':'APP-NEW-01'}"},
        {"addConnection", "{'from':'APP-NEW-01','to':'DB-CUST-01','protocol':'SQL'}"},
        {"removeConnection", "{'from':'APP-NEW-01','to':'DB-CUST-01'}"},
        {"removeDevice", "{'id':'APP-NEW-01'}"},
        {"loadScenario", "{'id':'A'}"},
    };
    Engine e;
    engine_init(&e);
    double last = number_of(&e, "investigate", NULL, "revision");
    CHECK(last >= 0 && number_of(&e, "overview", NULL, "networkRevision") == last);
    CHECK(ok(&e, "updateDevice", "{'id':'DC-01','x':5}") && ok(&e, "report", NULL));
    CHECK(number_of(&e, "overview", NULL, "networkRevision") == last); /* layout does not change the analysis */
    for (int i = 0; i < 8; ++i) {
        CHECK(ok(&e, changes[i][0], changes[i][1]));
        double now = number_of(&e, "overview", NULL, "networkRevision");
        CHECK(now > last);
        last = now;
    }
    engine_free(&e);
}

static void engine_guidance_matches_behaviour(void) {
    Engine e;
    engine_init(&e);
    char *scenarios = dump(&e, "scenarios", NULL, NULL), *rows = dump(&e, "complexity", NULL, "rows");
    CHECK(strstr(scenarios, "ProxyLogon") && !strstr(scenarios, "Zerologon"));
    CHECK(strstr(rows, "load <= 0.6") && OPEN_MAX_LOAD == 0.6); /* the documented limit is the real one */
    x_free(scenarios);
    x_free(rows);
    engine_free(&e);
}

static void engine_protocol_errors(void) {
    Engine e;
    engine_init(&e);
    CHECK(fails(&e, "doesNotExist", NULL, "unknown command"));
    CHECK(!engine_has_command("doesNotExist") && engine_has_command("investigate"));
    CHECK(!ok(&e, "loadScenario", "{'id':'Z'}"));
    CHECK(fails(&e, "intervene", "{'type':'teleport'}", "unknown intervention"));
    CHECK(fails(&e, "device", "[1,2]", "is required")); /* arguments that are not an object */
    CHECK(ok(&e, "setCompromised", "{'id':'WS-FIN-01','value':false}"));
    CHECK(fails(&e, "investigate", NULL, "compromised"));
    CHECK(take_equal(dump(&e, "ask", "{'question':'who can reach DB-CUST-01'}", "intent"), x_strdup("\"reachers\"")));
    CHECK(take_equal(dump(&e, "ask", "{'question':'hello'}", "intent"), x_strdup("\"help\"")));
    engine_free(&e);
}

static void engine_labs(void) {
    Engine e;
    engine_init(&e);
    Json *r = call(&e, "labHash", "{'op':'reset','capacity':8}");
    CHECK(json_get_int(json_get(r, "chain"), "collisions", 0) == 2); /* the seed keys show two */
    json_free(r);
    CHECK(ok(&e, "labHash", "{'op':'reset','capacity':4}"));
    r = call(&e, "labHash", "{'op':'insert','key':'10.0.0.7'}");
    CHECK(json_get_int(json_get(r, "chain"), "size", 0) == 4); /* 3 seeded + 1 */
    json_free(r);
    CHECK(fails(&e, "labHash", "{'op':'insert','key':'10.0.0.8'}", "full"));
    r = call(&e, "labAvl", "{'op':'sequence','start':100}");
    CHECK(json_get_bool(r, "valid", false) && json_get_int(r, "size", 0) == 14);
    json_free(r);
    CHECK(fails(&e, "labAvl", "{'op':'sequence','start':2147483647}", "between")); /* would overflow */
    r = call(&e, "labHeap", "{'op':'pop'}");
    CHECK(json_get_num(json_get(r, "last"), "key", 0) == 8);
    json_free(r);
    r = call(&e, "labHeap", "{'op':'build','keys':[9,4.5,7,1]}");
    CHECK(json_get_int(json_get(r, "last"), "comparisons", -1) > 0); /* was negative once */
    CHECK(json_get_num(json_at(json_get(r, "array"), 0), "key", 0) == 1);
    json_free(r);
    CHECK(fails(&e, "labHeap", "{'op':'build','keys':[1,'x']}", "numbers"));
    CHECK(number_of(&e, "labHeap", "{'op':'state'}", "size") == 4); /* the rejected build changed nothing */
    r = call(&e, "labTrie", "{'op':'search','word':'dc'}");
    CHECK(json_get(json_get(r, "last"), "suggestions")->len == 2);
    json_free(r);
    r = call(&e, "benchmark", "{'n':2000}");
    CHECK(json_get(r, "results")->len >= 9);
    json_free(r);
    r = call(&e, "labMatrix", NULL);
    CHECK(json_get_int(r, "vertices", 0) > 0 && json_get(json_get(r, "floyd"), "rows")->len > 0);
    json_free(r);
    engine_free(&e);
}

int main(void) {
    RUN(queue_fifo_and_growth);
    RUN(stack_lifo);
    RUN(doubly_linked_list);
    RUN(heap_empty_behaviour);
    RUN(heap_sorts_and_updates);
    RUN(heap_tie_break_deterministic);
    RUN(heap_build_floyd);
    RUN(chained_hash_basic_and_resize);
    RUN(chained_hash_forced_collisions);
    RUN(open_addressing_probing_and_tombstones);
    RUN(open_addressing_full_and_resize);
    RUN(avl_rotations_all_four_cases);
    RUN(avl_insert_erase_stays_balanced);
    RUN(avl_erase_with_two_children_and_range);
    RUN(trie_autocomplete_and_erase);
    RUN(graph_empty_and_invalid);
    RUN(graph_bfs_dfs_disconnected);
    RUN(graph_dijkstra_prefers_cheaper_longer_path);
    RUN(graph_dijkstra_equal_costs_deterministic);
    RUN(graph_unreachable_destination);
    RUN(graph_cycle_detection);
    RUN(graph_path_enumeration);
    RUN(graph_dynamic_updates);
    RUN(adjacency_matrix_matches_list);
    RUN(json_roundtrip);
    RUN(json_rejects_malformed_input);
    RUN(json_reads_have_defaults);
    RUN(engine_deterministic_dataset);
    RUN(engine_scenario_a_investigation);
    RUN(engine_compare_paths_and_reachers);
    RUN(engine_unreachable_target);
    RUN(engine_interventions_reduce_exposure_and_undo);
    RUN(engine_add_firewall_and_undo);
    RUN(engine_device_lifecycle_and_search);
    RUN(engine_vulnerability_index_and_risk);
    RUN(engine_choke_points_and_report);
    RUN(engine_undo_ignores_removed_device);
    RUN(engine_report_matches_network_after_change);
    RUN(engine_ask_does_not_recommend_applied_patch);
    RUN(engine_revision_marks_outdated_investigation);
    RUN(engine_guidance_matches_behaviour);
    RUN(engine_protocol_errors);
    RUN(engine_labs);
    server_tests();
    printf("\n%d checks, %d failures, %d tests\n", g_checks, g_failures, g_tests);
    return g_failures ? 1 : 0;
}
