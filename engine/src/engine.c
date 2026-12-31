// ============================================================
// DATA STRUCTURES USED IN THIS FILE (search for the names in capitals)
//   AVL TREE KEYS ............ compare_risk, compare_severity
//   HASH TABLE + TRIE INDEXES  index_device, unindex_device, engine_resolve
//   GRAPH EDGE WEIGHTS ....... recompute_edge, engine_recompute_edges
//   REPEATED BFS ............. engine_downstream
//   AVL RE-KEYING ............ engine_refresh_risk
//   DOUBLY LINKED LIST ....... engine_record, cmd_events
//   TRIE AUTOCOMPLETE ........ cmd_search
// The structures themselves are implemented in graph.c, linear.c,
// min_heap.c, hash_table.c, avl_tree.c and trie.c.
// ============================================================

/* engine.c - state, indexes, topology editing, scoring and the command table. */
#include "sentinel/engine.h"

#include <ctype.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

/* ================================================================== errors */
void *engine_fail(Engine *e, const char *fmt, ...) {
    StrBuf b = {0};
    va_list ap;
    va_start(ap, fmt);
    sb_vprintf(&b, fmt, ap);
    va_end(ap);
    x_free(e->error);
    e->error = b.data;
    return NULL;
}

/* =============================================================== lifecycle */
// ============================================================
// AVL TREE KEYS
// ============================================================
// Function: compare_risk (AVL Ordering of Devices)
// Purpose: Higher score first, then device id. The in-order traversal of
// risk_tree therefore lists the most dangerous device first.
static int compare_risk(const void *a, const void *b) {
    const RiskKey *x = a, *y = b;
    if (x->score_x10 != y->score_x10) return x->score_x10 > y->score_x10 ? -1 : 1;
    return strcmp(x->id, y->id);
}

// Function: compare_severity (AVL Ordering of Weaknesses)
// Purpose: Higher CVSS first, then record id, so equal scores stay unique.
static int compare_severity(const void *a, const void *b) {
    const SeverityKey *x = a, *y = b;
    if (x->cvss_x10 != y->cvss_x10) return x->cvss_x10 > y->cvss_x10 ? -1 : 1;
    return compare_ints(&x->record, &y->record);
}

static void risk_key_text(const void *key, char *buf, size_t size) {
    const RiskKey *k = key;
    snprintf(buf, size, "%s (%.1f)", k->id, k->score_x10 / 10.0);
}

static void event_free(TimelineEvent *ev) {
    x_free(ev->title);
    x_free(ev->detail);
    json_free(ev->data);
}

void device_free_strings(Device *d) {
    char *owned[] = {d->id, d->name, d->hostname, d->ip, d->type, d->segment, d->os, d->owner, d->role};
    for (size_t i = 0; i < sizeof owned / sizeof *owned; ++i) x_free(owned[i]);
    iv_free(&d->vulns);
}

// Memory: empties the undo stack and the timeline list, then frees both AVL
// trees, the trie, the hash tables, the record arrays and the graph.
/* Frees the network and its indexes, but not the lab or the error message. */
static void state_free(Engine *e) {
    UndoRecord u;
    while (stack_pop(&e->undo, &u)) undo_record_free(&u);
    TimelineEvent ev;
    while (list_pop_front(&e->timeline, &ev)) event_free(&ev);
    avl_free(&e->risk_tree); /* its keys point at device ids, so before them */
    avl_free(&e->severity_tree);
    trie_free(&e->trie);
    chained_free(&e->id_index);
    chained_free(&e->host_index);
    chained_free(&e->vuln_index);
    open_free(&e->ip_index);
    for (int i = 0; i < e->device_count; ++i) device_free_strings(&e->devices[i]);
    for (int i = 0; i < e->connection_count; ++i) x_free(e->connections[i].technique);
    x_free(e->devices);
    x_free(e->connections);
    x_free(e->vulns);
    x_free(e->search);
    e->devices = NULL;
    e->connections = NULL;
    e->vulns = NULL;
    e->search = NULL;
    e->device_count = e->device_cap = e->connection_count = e->connection_cap = 0;
    e->vuln_count = e->vuln_cap = e->search_count = e->search_cap = 0;
    graph_free(&e->graph);
    json_free(e->baseline_cost);
    json_free(e->last_investigation);
    e->baseline_cost = e->last_investigation = NULL;
}

void engine_reset(Engine *e) {
    state_free(e);
    chained_init(&e->id_index, 16, CHAINED_MAX_LOAD);
    chained_init(&e->host_index, 16, CHAINED_MAX_LOAD);
    chained_init(&e->vuln_index, 16, CHAINED_MAX_LOAD);
    open_init(&e->ip_index, 16, OPEN_MAX_LOAD);
    trie_init(&e->trie);
    avl_init(&e->risk_tree, sizeof(RiskKey), compare_risk, risk_key_text);
    avl_init(&e->severity_tree, sizeof(SeverityKey), compare_severity, NULL);
    stack_init(&e->undo, sizeof(UndoRecord));
    list_init(&e->timeline, sizeof(TimelineEvent));
    e->event_seq = 0;
    e->started = now_micros();
    e->investigated = false;
    e->firewall_counter = 0;
    ++e->revision;
}

void engine_init(Engine *e) {
    *e = (Engine){0};
    Json *none = json_object();
    json_free(cmd_load_scenario(e, none)); /* defaults to scenario A */
    json_free(none);
}

void engine_free(Engine *e) {
    state_free(e);
    lab_free(e);
    x_free(e->error);
    *e = (Engine){0};
}

// ============================================================
// HASH TABLE + TRIE INDEXES
// ============================================================
// One device is stored under several keys:
//   id, hostname -> ChainedTable, IP address -> OpenTable, all -> Trie

/* ================================================================ indexing */
void engine_add_search(Engine *e, const char *kind, const char *label, int device, int vuln) {
    ENSURE_ROOM(e->search, e->search_count, e->search_cap);
    e->search[e->search_count] = (SearchEntry){kind, label, device, vuln, true};
    trie_insert(&e->trie, label, e->search_count++);
}

// Function: index_device (Insert into Every Index)
// Purpose: Makes a device findable by id, hostname, IP address and prefix.
static void index_device(Engine *e, const Device *d) {
    chained_insert(&e->id_index, d->id, d->vid);
    if (*d->hostname) chained_insert(&e->host_index, d->hostname, d->vid);
    if (*d->ip) open_insert(&e->ip_index, d->ip, d->vid);
    engine_add_search(e, "device", d->id, d->vid, -1);
    if (*d->hostname) engine_add_search(e, "hostname", d->hostname, d->vid, -1);
    if (*d->ip) engine_add_search(e, "ip", d->ip, d->vid, -1);
    if (*d->name) engine_add_search(e, "name", d->name, d->vid, -1);
}

// Function: unindex_device (Delete from Every Index)
// Purpose: Undoes index_device; the search array is scanned linearly for the
// trie entries of this device.
static void unindex_device(Engine *e, const Device *d) {
    chained_erase(&e->id_index, d->id);
    chained_erase(&e->host_index, d->hostname);
    open_erase(&e->ip_index, d->ip);
    for (int i = 0; i < e->search_count; ++i) {
        SearchEntry *s = &e->search[i];
        if (!s->alive || s->device != d->vid) continue;
        trie_erase(&e->trie, s->label, i);
        s->alive = false;
    }
}

// Function: engine_resolve (Hash Lookup)
// Purpose: Converts an id, IP address or hostname to a graph vertex.
// Logic: Tries the three hash tables in turn, then the id in upper case.
// Complexity: O(1) average.
int engine_resolve(Engine *e, const char *key) {
    int v = -1;
    if (chained_find(&e->id_index, key, &v) && graph_alive(&e->graph, v)) return v;
    if (open_find(&e->ip_index, key, &v) && graph_alive(&e->graph, v)) return v;
    if (chained_find(&e->host_index, key, &v) && graph_alive(&e->graph, v)) return v;
    /* Case-insensitive fallback on the id. */
    char *upper = x_strdup(key);
    for (char *c = upper; *c; ++c)
        if (*c >= 'a' && *c <= 'z') *c = (char)(*c - 'a' + 'A');
    bool found = chained_find(&e->id_index, upper, &v) && graph_alive(&e->graph, v);
    x_free(upper);
    return found ? v : -1;
}

int engine_require(Engine *e, const char *key) {
    if (!*key) {
        engine_fail(e, "a device id, hostname or IP address is required");
        return -1;
    }
    int v = engine_resolve(e, key);
    if (v < 0) engine_fail(e, "no device matches '%s'", key);
    return v;
}

int engine_put_device(Engine *e, Device d) {
    int existing;
    if (chained_find(&e->id_index, d.id, &existing)) {
        engine_fail(e, "duplicate device id %s", d.id);
    } else if (*d.ip && open_find(&e->ip_index, d.ip, &existing)) {
        engine_fail(e, "duplicate IP address %s", d.ip);
    } else {
        d.vid = graph_add_vertex(&e->graph); /* always == device_count */
        d.alive = true;
        d.risk_key = RISK_UNSET;
        ENSURE_ROOM(e->devices, e->device_count, e->device_cap);
        e->devices[e->device_count++] = d;
        index_device(e, &d);
        return d.vid;
    }
    device_free_strings(&d);
    return -1;
}

SeverityKey severity_key(const Engine *e, int record) {
    return (SeverityKey){(int)lround(k_catalogue[e->vulns[record].def].cvss * 10), record};
}

// ============================================================
// GRAPH EDGE WEIGHTS
// ============================================================

/* ============================================================ edge weights
 * p(u -> v) = base_p(protocol)
 *   raised by the worst open vulnerability on v reachable over that protocol:
 *       p' = 1 - (1 - p)(1 - 0.9 * cvss/10)
 *   halved if v is hardened (MFA / EDR), and x 0.6 behind an inspection firewall.
 * cost = -ln(p'), so the cheapest path is the most probable path. */
static void recompute_edge(const Engine *e, Connection *c) {
    const Device *target = &e->devices[c->to];
    double p = c->base_p, worst = 0;
    c->enabling_vuln = -1;
    for (int i = 0; i < target->vulns.len; ++i) {
        const VulnRecord *rec = &e->vulns[target->vulns.data[i]];
        if (!rec->alive || rec->patched) continue;
        const VulnDef *def = &k_catalogue[rec->def];
        if (strcmp(def->service, c->protocol) == 0 && def->cvss > worst) {
            worst = def->cvss;
            c->enabling_vuln = rec->id;
        }
    }
    if (c->enabling_vuln >= 0) p = 1.0 - (1.0 - p) * (1.0 - 0.9 * worst / 10.0);
    if (target->hardened) p *= 0.5;
    if (c->inspected) p *= 0.6;
    c->p = clamp_probability(p);
    c->cost = cost_of(c->p);
}

// Function: engine_recompute_edges (Refresh the Graph)
// Purpose: After a change, copies new costs and enabled flags to the edges.
// Logic: A blocked connection stays in the adjacency list but is disabled, so
// BFS, DFS and Dijkstra skip it and undo can enable it again.
void engine_recompute_edges(Engine *e) {
    for (int i = 0; i < e->connection_count; ++i) {
        Connection *c = &e->connections[i];
        if (!c->alive) continue;
        recompute_edge(e, c);
        Edge *edge = graph_find_edge(&e->graph, c->from, c->to);
        if (!edge) continue;
        edge->cost = c->cost;
        edge->enabled = !c->user_disabled && e->devices[c->from].status != STATUS_ISOLATED &&
                        e->devices[c->to].status != STATUS_ISOLATED;
    }
}

Connection *engine_connection(Engine *e, int u, int v) {
    const Edge *edge = graph_find_edge(&e->graph, u, v);
    return edge ? &e->connections[edge->tag] : NULL;
}

/* The control point traffic crosses between two segments. */
static const char *control_point(const Engine *e, int u, int v) {
    const char *a = e->devices[u].segment, *b = e->devices[v].segment;
    if (strcmp(a, b) == 0) return "";
    if (strcmp(a, "INET") == 0 || strcmp(b, "INET") == 0) return "FW-EDGE-01";
    if (strcmp(a, "CLOUD") == 0 || strcmp(b, "CLOUD") == 0) return "Site-to-site VPN";
    return "FW-INT-01";
}

int engine_connect(Engine *e, int u, int v, const char *protocol, const char *technique, double base_p) {
    const char *from = e->devices[u].id, *to = e->devices[v].id;
    const ProtocolInfo *info = protocol_info(protocol);
    if (!info) {
        engine_fail(e, "unknown protocol %s", protocol);
        return -1;
    }
    if (engine_connection(e, u, v)) {
        engine_fail(e, "connection %s -> %s already exists", from, to);
        return -1;
    }
    if (u == v) {
        engine_fail(e, "a device cannot connect to itself");
        return -1;
    }
    Connection c = {.id = e->connection_count,
                    .from = u,
                    .to = v,
                    .protocol = info->protocol,
                    .technique = x_strdup(*technique ? technique : info->technique),
                    .via = control_point(e, u, v),
                    .base_p = base_p > 0 ? base_p : info->base_p,
                    .alive = true};
    recompute_edge(e, &c);
    graph_add_edge(&e->graph, u, v, c.cost, c.id); /* cannot fail after the checks above */
    ENSURE_ROOM(e->connections, e->connection_count, e->connection_cap);
    e->connections[e->connection_count++] = c;
    return c.id;
}

void engine_restore_via(Engine *e, Connection *c) { c->via = control_point(e, c->from, c->to); }

/* ================================================================= scoring */
IntVec engine_compromised(const Engine *e) {
    IntVec s = {0};
    for (int v = 0; v < e->device_count; ++v)
        if (e->devices[v].alive && e->devices[v].status == STATUS_COMPROMISED) iv_push(&s, v);
    return s;
}

IntVec engine_crown_jewels(const Engine *e) {
    IntVec s = {0};
    for (int v = 0; v < e->device_count; ++v)
        if (e->devices[v].alive && e->devices[v].criticality >= 5) iv_push(&s, v);
    return s;
}

double engine_max_cvss(const Engine *e, int vid, bool *kev) {
    double worst = 0;
    if (kev) *kev = false;
    const IntVec *ids = &e->devices[vid].vulns;
    for (int i = 0; i < ids->len; ++i) {
        const VulnRecord *rec = &e->vulns[ids->data[i]];
        if (!rec->alive || rec->patched) continue;
        const VulnDef *d = &k_catalogue[rec->def];
        if (d->cvss > worst) worst = d->cvss;
        if (kev && d->kev) *kev = true;
    }
    return worst;
}

// ============================================================
// REPEATED BFS
// ============================================================
// Function: engine_downstream (Reachable Count for Every Vertex)
// Purpose: out[v] = how many other devices can be reached from v.
// Logic: Runs BFS from each vertex; the size of the visit order minus the
// vertex itself is the count.
// Complexity: O(V * (V + E)).
/* One BFS per device: O(V * (V + E)), about 50 * 200 steps here. */
int *engine_downstream(const Engine *e) {
    int *out = x_calloc((size_t)e->graph.bound, sizeof *out);
    for (int v = 0; v < e->graph.bound; ++v) {
        if (!graph_alive(&e->graph, v)) continue;
        BfsResult r = graph_bfs(&e->graph, &v, 1);
        out[v] = r.order.len - 1;
        bfs_free(&r);
    }
    return out;
}

RiskBreakdown engine_risk(const Engine *e, int vid, const double *dist, const int *downstream) {
    const Device *d = &e->devices[vid];
    RiskBreakdown r = {0};
    bool kev;
    r.severity = engine_max_cvss(e, vid, &kev) / 10.0;
    r.kev = kev ? 1.0 : 0.0;
    r.criticality = d->criticality / 5.0;
    r.exposure = d->exposure;
    int n = e->graph.vertices;
    r.downstream = n > 1 ? (double)downstream[vid] / (n - 1) : 0;
    if (d->status == STATUS_COMPROMISED) r.reach = 1.0;
    else if (dist[vid] < COST_INF) r.reach = exp(-dist[vid]);
    finish_risk(&r);
    return r;
}

// ============================================================
// AVL RE-KEYING
// ============================================================
// Function: engine_refresh_risk (Update Keys in the AVL Tree)
// Purpose: Keeps the risk index sorted after the network changed.
// Logic: A key must not be edited inside the tree, because that would break
// the BST order. A changed device is deleted and inserted with its new key.
// Complexity: O(log n) per changed device, plus one Dijkstra and one BFS per
// vertex for the new scores.
/* Recompute every risk score and move devices whose score changed: erase the
 * old key from the AVL index, insert the new one. */
void engine_refresh_risk(Engine *e, RotationLog *log) {
    IntVec sources = engine_compromised(e);
    DijkstraResult dj = graph_dijkstra(&e->graph, sources.data, sources.len);
    int *down = engine_downstream(e);
    e->risk_tree.log = log;
    for (int v = 0; v < e->device_count; ++v) {
        Device *d = &e->devices[v];
        if (!d->alive) continue;
        RiskBreakdown r = engine_risk(e, v, dj.dist, down);
        int key = (int)lround(r.score * 10);
        if (d->risk_key == key) continue;
        if (d->risk_key != RISK_UNSET) avl_erase(&e->risk_tree, &(RiskKey){d->risk_key, d->id});
        avl_insert(&e->risk_tree, &(RiskKey){key, d->id}, v);
        d->risk_key = key;
    }
    e->risk_tree.log = NULL;
    x_free(down);
    dijkstra_free(&dj);
    iv_free(&sources);
}

// ============================================================
// DOUBLY LINKED LIST: INVESTIGATION TIMELINE
// ============================================================

/* ================================================================ timeline */
// Function: engine_record (Append an Event)
// Purpose: Adds an event at the tail; once TIMELINE_LIMIT is passed, the
// oldest event is removed from the head.
// Complexity: O(1).
void engine_record(Engine *e, const char *kind, char *title, char *detail, Json *data) {
    TimelineEvent ev = {++e->event_seq, (long long)((now_micros() - e->started) / 1000), kind,
                        title, detail, data ? data : json_null()};
    list_push_back(&e->timeline, &ev);
    if (e->timeline.size > TIMELINE_LIMIT && list_pop_front(&e->timeline, &ev)) event_free(&ev);
}

// Function: cmd_events (Forward Traversal)
// Purpose: Lists the events from head to tail, following next.
// Complexity: O(n).
Json *cmd_events(Engine *e, const Json *a) {
    (void)a;
    Json *list = json_array();
    for (const ListNode *n = e->timeline.head; n; n = n->next) {
        const TimelineEvent *ev = (const void *)n->value;
        Json *j = json_object();
        json_set_num(j, "seq", ev->seq);
        json_set_num(j, "t", (double)ev->t_ms);
        json_set_str(j, "kind", ev->kind);
        json_set_str(j, "title", ev->title);
        json_set_str(j, "detail", ev->detail);
        json_set(j, "data", json_clone(ev->data));
        json_push(list, j);
    }
    Json *r = json_object();
    json_set(r, "events", list);
    json_set_str(r, "structure", "doubly linked list");
    json_set_num(r, "size", (double)e->timeline.size);
    return r;
}

/* ============================================================== JSON views */
Json *number_or_null(bool present, double n) { return present ? json_num(n) : json_null(); }

Json *probes_json(const IntVec *visited) {
    Json *a = json_array();
    for (int i = 0; i < visited->len; ++i) json_push(a, json_num(visited->data[i]));
    return a;
}

Json *ids_json(const Engine *e, const IntVec *vertices) {
    Json *a = json_array();
    for (int i = 0; i < vertices->len; ++i) json_push(a, json_str(e->devices[vertices->data[i]].id));
    return a;
}

Json *rotations_json(const RotationLog *log) {
    Json *a = json_array();
    for (int i = 0; i < log->len; ++i) {
        Json *j = json_object();
        json_set_str(j, "kind", log->data[i].kind);
        json_set_str(j, "pivot", log->data[i].pivot);
        json_set_str(j, "during", log->data[i].during);
        json_push(a, j);
    }
    return a;
}

/* One value per risk factor, keyed the way the UI expects. */
static Json *factors_json(double sev, double crit, double reach, double kev, double exposure, double down) {
    Json *j = json_object();
    json_set_num(j, "severity", sev);
    json_set_num(j, "criticality", crit);
    json_set_num(j, "reach", reach);
    json_set_num(j, "kev", kev);
    json_set_num(j, "exposure", exposure);
    json_set_num(j, "downstream", down);
    return j;
}

Json *risk_json(const RiskBreakdown *r) {
    Json *j = json_object();
    json_set_num(j, "score", r->score);
    json_set_str(j, "action", r->action);
    json_set(j, "factors", factors_json(r->severity, r->criticality, r->reach, r->kev, r->exposure, r->downstream));
    json_set(j, "weights", factors_json(W_SEVERITY, W_CRITICALITY, W_REACH, W_KEV, W_EXPOSURE, W_DOWNSTREAM));
    json_set(j, "contributions",
             factors_json(100 * W_SEVERITY * r->severity, 100 * W_CRITICALITY * r->criticality, 100 * W_REACH * r->reach,
                          100 * W_KEV * r->kev, 100 * W_EXPOSURE * r->exposure, 100 * W_DOWNSTREAM * r->downstream));
    return j;
}

Json *device_brief(const Engine *e, int vid) {
    const Device *d = &e->devices[vid];
    Json *j = json_object();
    json_set_str(j, "id", d->id);
    json_set_str(j, "name", d->name);
    json_set_str(j, "type", d->type);
    json_set_str(j, "segment", d->segment);
    json_set_str(j, "ip", d->ip);
    json_set_num(j, "criticality", d->criticality);
    json_set_str(j, "status", status_name(d->status));
    return j;
}

/* The brief plus the descriptive fields shared by topology and device. */
static Json *device_details(const Engine *e, int vid) {
    const Device *d = &e->devices[vid];
    Json *j = device_brief(e, vid);
    json_set_str(j, "hostname", d->hostname);
    json_set_str(j, "os", d->os);
    json_set_str(j, "owner", d->owner);
    json_set_str(j, "role", d->role);
    json_set_num(j, "exposure", d->exposure);
    json_set_bool(j, "hardened", d->hardened);
    return j;
}

Json *connection_json(const Engine *e, const Connection *c) {
    const Edge *edge = graph_find_edge(&e->graph, c->from, c->to);
    Json *j = json_object();
    json_set_num(j, "id", c->id);
    json_set_str(j, "from", e->devices[c->from].id);
    json_set_str(j, "to", e->devices[c->to].id);
    json_set_str(j, "protocol", c->protocol);
    json_set_str(j, "technique", c->technique);
    json_set_str(j, "via", c->via);
    json_set_num(j, "baseP", c->base_p);
    json_set_num(j, "p", c->p);
    json_set_num(j, "cost", c->cost);
    json_set_bool(j, "enabled", edge && edge->enabled);
    json_set_bool(j, "userDisabled", c->user_disabled);
    json_set_bool(j, "inspected", c->inspected);
    Json *enabling = json_array();
    if (c->enabling_vuln >= 0) json_push(enabling, json_str(k_catalogue[e->vulns[c->enabling_vuln].def].id));
    json_set(j, "enablingVulns", enabling);
    return j;
}

/* ================================================================ topology */
static Json *cmd_topology(Engine *e, const Json *a) {
    (void)a;
    Json *segments = json_array();
    for (int i = 0; i < k_segment_count; ++i) {
        const Segment *s = &k_segments[i];
        Json *j = json_object();
        json_set_str(j, "key", s->key);
        json_set_str(j, "name", s->name);
        json_set_str(j, "description", s->description);
        json_set_num(j, "x", s->x);
        json_set_num(j, "y", s->y);
        json_set_num(j, "w", s->w);
        json_set_num(j, "h", s->h);
        json_set_num(j, "trust", s->trust);
        json_push(segments, j);
    }
    Json *devices = json_array();
    for (int v = 0; v < e->device_count; ++v) {
        const Device *d = &e->devices[v];
        if (!d->alive) continue;
        bool kev;
        int open = 0;
        for (int i = 0; i < d->vulns.len; ++i) {
            const VulnRecord *rec = &e->vulns[d->vulns.data[i]];
            if (rec->alive && !rec->patched) ++open;
        }
        Json *j = device_details(e, v);
        json_set_num(j, "x", d->x);
        json_set_num(j, "y", d->y);
        json_set_num(j, "maxCvss", engine_max_cvss(e, v, &kev));
        json_set_bool(j, "kev", kev);
        json_set_num(j, "openVulns", open);
        json_set_num(j, "risk", d->risk_key != RISK_UNSET ? d->risk_key / 10.0 : 0.0);
        json_set_bool(j, "userAdded", d->user_added);
        json_push(devices, j);
    }
    Json *connections = json_array();
    for (int i = 0; i < e->connection_count; ++i)
        if (e->connections[i].alive) json_push(connections, connection_json(e, &e->connections[i]));
    Json *protocols = json_array();
    for (int i = 0; i < k_protocol_count; ++i) {
        Json *j = json_object();
        json_set_str(j, "protocol", k_protocols[i].protocol);
        json_set_num(j, "baseP", k_protocols[i].base_p);
        json_set_str(j, "technique", k_protocols[i].technique);
        json_set_str(j, "meaning", k_protocols[i].meaning);
        json_push(protocols, j);
    }
    Json *r = json_object();
    json_set(r, "segments", segments);
    json_set(r, "devices", devices);
    json_set(r, "connections", connections);
    json_set(r, "protocols", protocols);
    json_set_str(r, "scenario", e->scenario);
    json_set_num(r, "vertexCount", e->graph.vertices);
    json_set_num(r, "edgeCount", e->graph.edges);
    return r;
}

static Json *cmd_device(Engine *e, const Json *a) {
    int vid = engine_require(e, json_get_str(a, "id", ""));
    if (vid < 0) return NULL;
    const Device *d = &e->devices[vid];
    Json *j = device_details(e, vid);

    Json *vulns = json_array();
    for (int i = 0; i < d->vulns.len; ++i) {
        const VulnRecord *rec = &e->vulns[d->vulns.data[i]];
        if (!rec->alive) continue;
        const VulnDef *def = &k_catalogue[rec->def];
        Json *v = json_object();
        json_set_num(v, "record", rec->id);
        json_set_str(v, "id", def->id);
        json_set_str(v, "name", def->name);
        json_set_num(v, "cvss", def->cvss);
        json_set_str(v, "band", severity_band(def->cvss));
        json_set_bool(v, "kev", def->kev);
        json_set_str(v, "service", def->service);
        json_set_str(v, "technique", def->technique);
        json_set_str(v, "summary", def->summary);
        json_set_bool(v, "synthetic", def->synthetic);
        json_set_bool(v, "patched", rec->patched);
        json_push(vulns, v);
    }
    json_set(j, "vulnerabilities", vulns);

    Json *outgoing = json_array(), *incoming = json_array();
    for (const Edge *edge = graph_first_edge(&e->graph, vid); edge; edge = edge->next)
        json_push(outgoing, connection_json(e, &e->connections[edge->tag]));
    for (int i = 0; i < e->connection_count; ++i)
        if (e->connections[i].alive && e->connections[i].to == vid)
            json_push(incoming, connection_json(e, &e->connections[i]));
    json_set(j, "outgoing", outgoing);
    json_set(j, "incoming", incoming);

    /* Risk breakdown in the current investigation context. */
    IntVec src = engine_compromised(e);
    DijkstraResult dj = graph_dijkstra(&e->graph, src.data, src.len);
    int *down = engine_downstream(e);
    RiskBreakdown risk = engine_risk(e, vid, dj.dist, down);
    json_set(j, "risk", risk_json(&risk));
    x_free(down);
    dijkstra_free(&dj);
    iv_free(&src);

    /* How the hash index found it. */
    ProbeTrace t = chained_trace(&e->id_index, d->id);
    Json *h = json_object();
    json_set_str(h, "table", "separate chaining");
    json_set_num(h, "bucket", (double)t.home);
    json_set_num(h, "chainPosition", t.visited.len ? t.visited.data[t.visited.len - 1] : 0);
    json_set_num(h, "capacity", (double)e->id_index.cap);
    json_set(j, "hashLookup", h);
    iv_free(&t.visited);
    return j;
}

/* Consumes the trace. */
static Json *trace_json(ProbeTrace *t, const char *table, size_t cap, double load) {
    Json *j = json_object();
    json_set_str(j, "table", table);
    json_set_bool(j, "found", t->found);
    json_set_num(j, "bucket", (double)t->home);
    json_set(j, "probes", probes_json(&t->visited));
    json_set_num(j, "capacity", (double)cap);
    json_set_num(j, "loadFactor", load);
    iv_free(&t->visited);
    return j;
}

static Json *cmd_lookup(Engine *e, const Json *a) {
    const char *key = json_get_str(a, "key", "");
    ProbeTrace id = chained_trace(&e->id_index, key);
    ProbeTrace ip = open_trace(&e->ip_index, key);
    ProbeTrace host = chained_trace(&e->host_index, key);
    int vid = id.found ? id.value : (ip.found ? ip.value : (host.found ? host.value : -1));
    Json *traces = json_array();
    json_push(traces, trace_json(&id, "device-id index (separate chaining)", e->id_index.cap, chained_load(&e->id_index)));
    json_push(traces, trace_json(&ip, "IP index (open addressing, linear probing)", e->ip_index.cap, open_load(&e->ip_index)));
    json_push(traces, trace_json(&host, "hostname index (separate chaining)", e->host_index.cap, chained_load(&e->host_index)));
    bool found = graph_alive(&e->graph, vid);
    Json *r = json_object();
    json_set_str(r, "key", key);
    json_set(r, "traces", traces);
    json_set_bool(r, "found", found);
    if (found) json_set(r, "device", device_brief(e, vid));
    return r;
}

static bool already_listed(const Json *list, const SearchEntry *s) {
    for (int i = 0; i < list->len; ++i)
        if (strcmp(json_get_str(list->items[i], "kind", ""), s->kind) == 0 &&
            strcmp(json_get_str(list->items[i], "label", ""), s->label) == 0)
            return true;
    return false;
}

// TRIE AUTOCOMPLETE
// Function: cmd_search (Search Box)
// Purpose: Suggestions for a prefix from the trie, without repeats.
static Json *cmd_search(Engine *e, const Json *a) {
    const char *prefix = json_get_str(a, "prefix", "");
    int limit = json_get_int(a, "limit", 8), visited;
    if (limit > 1000) limit = 1000;
    TrieMatches matches = trie_autocomplete(&e->trie, prefix, limit > 0 ? limit * 3 : 30, &visited);
    Json *list = json_array();
    for (int i = 0; i < matches.len; ++i) {
        const SearchEntry *s = &e->search[matches.data[i].payload];
        if (already_listed(list, s)) continue;
        Json *j = json_object();
        json_set_str(j, "kind", s->kind);
        json_set_str(j, "label", s->label);
        if (s->device >= 0) {
            json_set_str(j, "device", e->devices[s->device].id);
            json_set_str(j, "deviceName", e->devices[s->device].name);
        }
        if (s->vuln >= 0) {
            int affected = 0;
            for (int k = 0; k < e->vuln_count; ++k)
                if (e->vulns[k].alive && !e->vulns[k].patched && e->vulns[k].def == s->vuln) ++affected;
            json_set_str(j, "vuln", k_catalogue[s->vuln].id);
            json_set_str(j, "vulnName", k_catalogue[s->vuln].name);
            json_set_num(j, "affected", affected);
        }
        json_push(list, j);
        if (list->len >= limit) break;
    }
    trie_matches_free(&matches);
    Json *r = json_object();
    json_set_str(r, "prefix", prefix);
    json_set(r, "results", list);
    json_set_num(r, "nodesVisited", visited);
    json_set_num(r, "totalWithPrefix", trie_count_prefix(&e->trie, prefix));
    json_set_num(r, "matchedLength", trie_matched_length(&e->trie, prefix));
    json_set_num(r, "trieNodes", (double)e->trie.nodes);
    json_set_num(r, "trieWords", (double)e->trie.words);
    return r;
}

/* ======================================================== topology editing */
static Json *cmd_add_device(Engine *e, const Json *a) {
    const char *id = json_get_str(a, "id", ""), *segment = json_get_str(a, "segment", "SRV");
    if (!*id) return engine_fail(e, "device id is required");
    for (const char *c = id; *c; ++c)
        if (!isalnum((unsigned char)*c) && *c != '-' && *c != '_')
            return engine_fail(e, "device id may only contain letters, digits, '-' and '_'");
    const Segment *s = segment_find(segment);
    if (!s) return engine_fail(e, "unknown segment %s", segment);
    int criticality = json_get_int(a, "criticality", 2);
    double exposure = json_get_num(a, "exposure", 0.3);
    Device d = {.id = x_strdup(id),
                .name = x_strdup(json_get_str(a, "name", id)),
                .hostname = x_strdup(json_get_str(a, "hostname", "")),
                .ip = x_strdup(json_get_str(a, "ip", "")),
                .type = x_strdup(json_get_str(a, "type", "server")),
                .segment = x_strdup(segment),
                .os = x_strdup(json_get_str(a, "os", "Unknown")),
                .owner = x_strdup(json_get_str(a, "owner", "Unassigned")),
                .role = x_strdup(json_get_str(a, "role", "Added during investigation")),
                .criticality = criticality < 1 ? 1 : (criticality > 5 ? 5 : criticality),
                .exposure = exposure < 0 ? 0 : (exposure < 1 ? exposure : 1),
                .user_added = true};
    int vid = engine_put_device(e, d);
    if (vid < 0) return NULL;
    /* Near the centre of its segment, offset so new devices do not stack. */
    Device *added = &e->devices[vid];
    added->x = s->x + s->w / 2 + (vid % 5) * 14 - 28;
    added->y = s->y + s->h - 40 - (vid % 3) * 14;
    ++e->revision;
    engine_refresh_risk(e, NULL);
    engine_record(e, "change", x_strf("Device added: %s", added->id),
                  x_strf("%s in segment %s", added->name, added->segment), NULL);
    return device_brief(e, vid);
}

Json *engine_remove_device(Engine *e, int vid) {
    Device *d = &e->devices[vid];
    unindex_device(e, d); /* the indexes refer to the vertex id, so first */
    if (d->risk_key != RISK_UNSET) avl_erase(&e->risk_tree, &(RiskKey){d->risk_key, d->id});
    d->risk_key = RISK_UNSET;
    for (int i = 0; i < d->vulns.len; ++i) {
        VulnRecord *rec = &e->vulns[d->vulns.data[i]];
        SeverityKey key = severity_key(e, rec->id);
        if (!rec->patched) avl_erase(&e->severity_tree, &key);
        rec->alive = false;
    }
    for (int i = 0; i < e->connection_count; ++i)
        if (e->connections[i].from == vid || e->connections[i].to == vid) e->connections[i].alive = false;
    int before = e->graph.edges;
    graph_remove_vertex(&e->graph, vid);
    int removed = before - e->graph.edges;
    d->alive = false; /* the record stays: ids and strings are still referenced */
    ++e->revision;
    engine_refresh_risk(e, NULL);
    engine_record(e, "change", x_strf("Device removed: %s", d->id),
                  x_strf("Vertex deleted with %d incident connections.", removed), NULL);
    Json *r = json_object();
    json_set_str(r, "removed", d->id);
    json_set_num(r, "connectionsRemoved", removed);
    return r;
}

static Json *cmd_remove_device(Engine *e, const Json *a) {
    int vid = engine_require(e, json_get_str(a, "id", ""));
    return vid < 0 ? NULL : engine_remove_device(e, vid);
}

static Json *cmd_add_connection(Engine *e, const Json *a) {
    int u = engine_require(e, json_get_str(a, "from", ""));
    int v = u < 0 ? -1 : engine_require(e, json_get_str(a, "to", ""));
    if (v < 0) return NULL;
    int cid = engine_connect(e, u, v, json_get_str(a, "protocol", "SMB"), json_get_str(a, "technique", ""),
                             json_get_num(a, "baseP", -1));
    if (cid < 0) return NULL;
    const Connection *c = &e->connections[cid];
    ++e->revision;
    engine_refresh_risk(e, NULL);
    engine_record(e, "change", x_strf("Connection added: %s -> %s", e->devices[u].id, e->devices[v].id),
                  x_strf("%s access now possible (p = %.2f)", c->protocol, c->p), NULL);
    return connection_json(e, c);
}

static Json *cmd_remove_connection(Engine *e, const Json *a) {
    const char *from = json_get_str(a, "from", ""), *to = json_get_str(a, "to", "");
    int u = engine_require(e, from);
    int v = u < 0 ? -1 : engine_require(e, to);
    if (v < 0) return NULL;
    Connection *c = engine_connection(e, u, v);
    if (!c) return engine_fail(e, "no connection %s -> %s", from, to);
    c->alive = false;
    graph_remove_edge(&e->graph, u, v);
    ++e->revision;
    engine_refresh_risk(e, NULL);
    engine_record(e, "change", x_strf("Connection removed: %s -> %s", e->devices[u].id, e->devices[v].id),
                  x_strdup("Edge deleted from adjacency list."), NULL);
    Json *r = json_object();
    json_set_bool(r, "removed", true);
    return r;
}

static Json *cmd_update_device(Engine *e, const Json *a) {
    int vid = engine_require(e, json_get_str(a, "id", ""));
    if (vid < 0) return NULL;
    Device *d = &e->devices[vid];
    if (json_has(a, "x")) d->x = json_get_num(a, "x", 0);
    if (json_has(a, "y")) d->y = json_get_num(a, "y", 0);
    Json *r = json_object();
    json_set_str(r, "id", d->id);
    return r;
}

/* ============================================================== compromise */
bool engine_mark_compromised(Engine *e, int vid, bool value) {
    Device *d = &e->devices[vid];
    if (d->status == STATUS_ISOLATED && value) {
        engine_fail(e, "%s is isolated; undo the isolation before marking it compromised", d->id);
        return false;
    }
    d->status = value ? STATUS_COMPROMISED : STATUS_NORMAL;
    engine_recompute_edges(e);
    /* The AVL risk index is deliberately NOT re-keyed here: running the
     * investigation performs that update so its rotations can be shown. */
    e->investigated = false;
    ++e->revision;
    Json *data = json_object();
    json_set_str(data, "device", d->id);
    engine_record(e, "compromise", x_strf("%s: %s", value ? "Simulated compromise" : "Compromise cleared", d->id),
                  x_strf(value ? "%s is now treated as attacker-controlled (simulation, not an observed intrusion)."
                               : "%s returned to normal state.",
                         d->name),
                  data);
    return true;
}

Json *cmd_set_compromised(Engine *e, const Json *a) {
    int vid = engine_require(e, json_get_str(a, "id", ""));
    if (vid < 0 || !engine_mark_compromised(e, vid, json_get_bool(a, "value", true))) return NULL;
    IntVec src = engine_compromised(e);
    Json *r = json_object();
    json_set_str(r, "device", e->devices[vid].id);
    json_set_str(r, "status", status_name(e->devices[vid].status));
    json_set(r, "compromised", ids_json(e, &src));
    iv_free(&src);
    return r;
}

/* =========================================================== command table */
static Json *cmd_ping(Engine *e, const Json *a) {
    (void)e;
    (void)a;
    Json *r = json_object();
    json_set_bool(r, "pong", true);
    return r;
}

typedef struct {
    const char *name;
    Json *(*run)(Engine *e, const Json *args);
} Command;

static const Command k_commands[] = {
    {"ping", cmd_ping},
    {"scenarios", cmd_scenarios},
    {"loadScenario", cmd_load_scenario},
    {"topology", cmd_topology},
    {"device", cmd_device},
    {"lookup", cmd_lookup},
    {"search", cmd_search},
    {"addDevice", cmd_add_device},
    {"removeDevice", cmd_remove_device},
    {"addConnection", cmd_add_connection},
    {"removeConnection", cmd_remove_connection},
    {"setConnectionEnabled", cmd_set_connection_enabled},
    {"updateDevice", cmd_update_device},
    {"setCompromised", cmd_set_compromised},
    {"investigate", cmd_investigate},
    {"traverse", cmd_traverse},
    {"comparePaths", cmd_compare_paths},
    {"reachers", cmd_reachers},
    {"blastRadius", cmd_blast_radius},
    {"vulnerabilities", cmd_vulnerabilities},
    {"chokePoints", cmd_choke_points},
    {"riskIndex", cmd_risk_index},
    {"explain", cmd_explain},
    {"ask", cmd_ask},
    {"intervene", cmd_intervene},
    {"undo", cmd_undo},
    {"simulator", cmd_simulator},
    {"setBaseline", cmd_set_baseline},
    {"events", cmd_events},
    {"report", cmd_report},
    {"overview", cmd_overview},
    {"labHash", cmd_lab_hash},
    {"labAvl", cmd_lab_avl},
    {"labHeap", cmd_lab_heap},
    {"labTrie", cmd_lab_trie},
    {"labMatrix", cmd_lab_matrix},
    {"benchmark", cmd_benchmark},
    {"complexity", cmd_complexity},
};

static const Command *find_command(const char *name) {
    for (size_t i = 0; i < sizeof k_commands / sizeof *k_commands; ++i)
        if (strcmp(k_commands[i].name, name) == 0) return &k_commands[i];
    return NULL;
}

bool engine_has_command(const char *cmd) { return find_command(cmd) != NULL; }

Json *engine_handle(Engine *e, const char *cmd, const Json *args) {
    const Command *c = find_command(cmd);
    return c ? c->run(e, args) : engine_fail(e, "unknown command '%s'", cmd);
}

Json *engine_reply(Engine *e, const char *cmd, const Json *args) {
    double start = now_micros();
    Json *reply = json_object(), *result = engine_handle(e, cmd, args);
    json_set_bool(reply, "ok", result != NULL);
    if (result) json_set(reply, "result", result);
    else json_set_str(reply, "error", e->error);
    json_set_num(reply, "micros", floor(now_micros() - start));
    return reply;
}
