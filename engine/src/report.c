// ============================================================
// DSA USED IN THIS FILE
//   hash lookup of every word of a question ...... find_devices
//   Dijkstra from the internet ................... external_exposure
//   BFS reachability per segment ................. segment_summary
//   AVL in-order traversal, most dangerous first . cmd_overview
//   doubly linked list walked backwards .......... cmd_overview
// ============================================================

/* report.c - the rule-based assistant, the incident report and the overview. */
#include "sentinel/engine.h"

#include <ctype.h>
#include <math.h>
#include <string.h>

/* ==================================================================== ask
 * A deterministic, rule-based assistant. It never invents facts: every answer
 * comes from the same engine functions the UI uses. */

/* Does text contain any of the words? The list ends with NULL. */
static bool mentions_any(const char *text, const char *const *words) {
    for (; *words; ++words)
        if (strstr(text, *words)) return true;
    return false;
}
#define ANY(...) ((const char *const[]){__VA_ARGS__, NULL})

/* Looks every token of the question up in the hash indexes. */
static IntVec find_devices(Engine *e, const char *question) {
    IntVec found = {0};
    char *copy = x_strdup(question);
    for (char *p = copy; *p;) {
        char *start = p;
        while (isalnum((unsigned char)*p) || *p == '-' || *p == '.' || *p == '_') ++p;
        char *end = p;
        if (*p) ++p;
        while (end > start && end[-1] == '.') --end; /* sentence punctuation */
        *end = '\0';
        int v = end > start ? engine_resolve(e, start) : -1;
        if (v >= 0 && !iv_contains(&found, v)) iv_push(&found, v);
    }
    x_free(copy);
    return found;
}

/* Decimals for a percentage: one below 10%, none above. */
static int percent_digits(double p) { return p < 0.1 ? 1 : 0; }

static Json *answer_paths(Engine *e, int from, int to, Json *lines) {
    Json *cmp = engine_compare_paths(e, from, to);
    if (!json_get_bool(cmp, "reachable", false)) {
        json_push(lines, json_str(json_get_str(cmp, "message", "")));
        return cmp;
    }
    const Json *routes = json_get(cmp, "routes");
    for (int i = 0; i < routes->len; ++i) {
        const Json *route = json_at(routes, i), *nodes = json_get(route, "nodes");
        StrBuf path = {0};
        for (int k = 0; k < nodes->len; ++k)
            sb_printf(&path, "%s%s", k ? " -> " : "", json_get_str(json_at(nodes, k), "id", ""));
        double p = json_get_num(route, "probability", 0);
        json_push(lines, json_strf("%s (%s): %s, %d hops, likelihood %.*f%%.", json_get_str(route, "label", ""),
                                   json_get_str(route, "algorithm", ""), path.data, json_get_int(route, "hopCount", 0),
                                   percent_digits(p), p * 100.0));
        sb_free(&path);
    }
    json_push(lines, json_strf("%d simple paths exist within 8 hops.", json_get_int(cmp, "pathsFound", 0)));
    return cmp;
}

static Json *answer_reachers(Engine *e, int target, Json *lines) {
    Json *r = engine_reachers(e, target);
    const Json *entries = json_get(r, "entryPoints");
    json_push(lines, json_strf("%d devices could reach %s.", json_get_int(r, "count", 0), e->devices[target].id));
    for (int i = 0; i < entries->len && i < 4; ++i) {
        const Json *x = json_at(entries, i);
        double p = json_get_num(x, "probability", 0);
        json_push(lines, json_strf("Entry point %s (%s): %d hops, likelihood %.*f%%.", json_get_str(x, "id", ""),
                                   json_get_str(x, "name", ""), json_get_int(x, "hops", 0), percent_digits(p), p * 100.0));
    }
    return r;
}

static Json *answer_blast(Engine *e, bool active, Json *lines) {
    Metrics m = engine_metrics(e);
    if (active) {
        json_push(lines, json_strf("Potential blast radius: %d reachable devices, %d crown jewels exposed, %d segments.",
                                   m.reachable, m.critical, m.segments));
        json_push(lines, json_strf("%d simple attack paths (<= %d hops) lead to crown jewels.", m.paths, PATH_HOP_LIMIT));
    } else {
        json_push(lines, json_str("No device is marked as compromised, so there is no blast radius yet."));
    }
    return metrics_json(&m);
}

static void answer_recommend(Engine *e, bool active, Json *lines) {
    engine_refresh_investigation(e);
    if (!active) {
        json_push(lines, json_str("Mark a device as compromised to get recommendations measured against attack paths."));
    } else if (!e->investigated) {
        json_push(lines, json_str("Run an investigation first; recommendations come from its ranked vulnerability queue."));
    } else {
        const Json *queue = json_get(e->last_investigation, "vulnQueue");
        for (int i = 0; i < queue->len && i < 4; ++i) {
            const Json *v = json_at(queue, i);
            json_push(lines, json_strf("Patch %s (%s) on %s, priority %.1f.", json_get_str(v, "vuln", ""),
                                       json_get_str(v, "name", ""), json_get_str(v, "device", ""),
                                       json_get_num(v, "priority", 0)));
        }
    }
}

static void answer_describe(const Engine *e, int v, Json *lines) {
    const Device *d = &e->devices[v];
    int incoming = 0;
    for (int i = 0; i < e->connection_count; ++i) incoming += e->connections[i].alive && e->connections[i].to == v;
    json_push(lines, json_strf("%s is the %s (%s) in segment %s, IP %s, OS %s.", d->id, d->name, d->type, d->segment, d->ip,
                               d->os));
    json_push(lines, json_strf("Role: %s. Owner: %s. Criticality %d/5.", d->role, d->owner, d->criticality));
    json_push(lines, json_strf("Status: %s. Outgoing connections: %d, incoming: %d.", status_name(d->status),
                               graph_out_degree(&e->graph, v), incoming));
}

Json *cmd_ask(Engine *e, const Json *a) {
    const char *question = json_get_str(a, "question", "");
    char *q = x_strdup(question);
    for (char *c = q; *c; ++c)
        if (*c >= 'A' && *c <= 'Z') *c = (char)(*c - 'A' + 'a');
    IntVec devices = find_devices(e, question), src = engine_compromised(e);
    int one = devices.len == 1 ? devices.data[0] : -1;
    Json *lines = json_array(), *data = NULL;
    const char *intent;
    if (devices.len >= 2 && mentions_any(q, ANY("path", "route", "get from", "reach"))) {
        intent = "paths";
        data = answer_paths(e, devices.data[0], devices.data[1], lines);
    } else if (one >= 0 && mentions_any(q, ANY("who can reach", "what can reach", "reach ", "exposed to", "access"))) {
        intent = "reachers";
        data = answer_reachers(e, one, lines);
    } else if (one >= 0 && mentions_any(q, ANY("why", "risk", "explain", "score"))) {
        intent = "explain";
        data = engine_explain(e, one);
        json_free(lines);
        lines = json_clone(json_get(data, "explanation"));
    } else if (mentions_any(q, ANY("blast", "affected", "impact", "how bad"))) {
        intent = "blast";
        data = answer_blast(e, src.len > 0, lines);
    } else if (mentions_any(q, ANY("patch", "fix", "first", "recommend", "should"))) {
        intent = "recommend";
        answer_recommend(e, src.len > 0, lines);
    } else if (one >= 0) {
        intent = "describe";
        answer_describe(e, one, lines);
    } else {
        intent = "help";
        json_push(lines, json_str("I answer from the engine's own graph analysis. Try:"));
        json_push(lines, json_str("\"path from WS-FIN-01 to DB-FIN-01\""));
        json_push(lines, json_str("\"who can reach DB-CUST-01\""));
        json_push(lines, json_str("\"why is DC-01 risky\""));
        json_push(lines, json_str("\"what is the blast radius\""));
        json_push(lines, json_str("\"what should I patch first\""));
    }
    Json *r = json_object();
    json_set_str(r, "question", question);
    json_set_str(r, "engine", "rule-based (deterministic)");
    json_set(r, "mentions", ids_json(e, &devices));
    json_set_str(r, "intent", intent);
    json_set(r, "answer", lines);
    if (data) json_set(r, "data", data);
    iv_free(&src);
    iv_free(&devices);
    x_free(q);
    return r;
}

/* ================================================================== report */
/* Takes ownership of effect. */
static void recommend(Json *list, const char *kind, const char *action, Json *effect) {
    Json *j = json_object();
    json_set_str(j, "action", action);
    json_set(j, "effect", effect);
    json_set_str(j, "kind", kind);
    json_push(list, j);
}

static Json *recommendations(const Engine *e, const Json *choke, const IntVec *src) {
    Json *list = json_array();
    const Json *patches = json_get(choke, "patches"), *edges = json_get(choke, "edges"), *nodes = json_get(choke, "nodes");
    for (int i = 0; i < patches->len && i < 3; ++i) {
        const Json *p = json_at(patches, i);
        recommend(list, "patch", json_get_str(p, "action", ""),
                  json_strf("Expected crown-jewel exposure falls from %.2f to %.2f (sum of most-probable-path likelihoods).",
                            json_get_num(p, "exposureBefore", 0), json_get_num(p, "exposureAfter", 0)));
    }
    for (int i = 0; i < edges->len && i < 2; ++i) {
        const Json *x = json_at(edges, i);
        recommend(list, "segment", json_get_str(x, "action", ""),
                  json_strf("Removes %d crown jewels and %d devices from the reachable set.",
                            json_get_int(x, "crownCut", 0), json_get_int(x, "reachCut", 0)));
    }
    for (int i = 0; i < nodes->len && i < 2; ++i) {
        const Json *n = json_at(nodes, i);
        recommend(list, "isolate", json_get_str(n, "action", ""),
                  json_strf("Removes %d crown jewels and %d other devices from the reachable set.",
                            json_get_int(n, "crownCut", 0), json_get_int(n, "reachCut", 0)));
    }
    for (int i = 0; i < src->len; ++i) {
        const Device *d = &e->devices[src->data[i]];
        if (strcmp(d->type, "internet") == 0) continue;
        char *action = x_strf("Contain %s: isolate it, reset credentials used on it and collect forensic evidence", d->id);
        recommend(list, "contain", action, json_str("Standard containment for a suspected compromised host."));
        x_free(action);
    }
    return list;
}

static Json *briefs_json(const Engine *e, const IntVec *vertices) {
    Json *list = json_array();
    for (int i = 0; i < vertices->len; ++i) json_push(list, device_brief(e, vertices->data[i]));
    return list;
}

Json *cmd_report(Engine *e, const Json *a) {
    (void)a;
    IntVec src = engine_compromised(e);
    Metrics m = engine_metrics(e);
    engine_refresh_investigation(e);
    Json *r = json_object();
    json_set_str(r, "title", "Sentinel investigation report");
    json_set_str(r, "organisation", "Northwind Logistics (synthetic)");
    json_set_str(r, "scenario", e->scenario);
    json_set_str(r, "disclaimer",
                 "This report describes SIMULATED attack paths on a synthetic network model. Reachable systems indicate "
                 "potential attacker movement under the modelled assumptions, not observed compromise.");
    json_set(r, "compromised", briefs_json(e, &src));
    json_set(r, "metrics", metrics_json(&m));
    json_set(r, "baseline", metrics_json(&e->baseline));
    json_set_bool(r, "investigated", e->investigated);
    if (e->investigated) {
        static const char *const sections[] = {"narrative", "paths", "queue", "vulnQueue", "classification"};
        for (size_t i = 0; i < sizeof sections / sizeof *sections; ++i)
            json_set(r, sections[i], json_clone(json_get(e->last_investigation, sections[i])));
    }
    Json *choke = cmd_choke_points(e, NULL), *advice = recommendations(e, choke, &src);
    int advice_count = advice->len;
    json_set(r, "chokePoints", choke);
    json_set(r, "recommendations", advice);
    Json *stack = json_array();
    for (const StackNode *n = e->undo.top; n; n = n->next)
        json_push(stack, json_str(((const UndoRecord *)(const void *)n->value)->label));
    json_set(r, "interventions", stack);
    Json *events = cmd_events(e, NULL);
    json_set(r, "timeline", json_clone(json_get(events, "events")));
    json_free(events);
    engine_record(e, "report", x_strdup("Report generated"), x_strf("%d recommendations.", advice_count), NULL);
    iv_free(&src);
    return r;
}

/* ================================================================ overview */
static Json *vulnerability_summary(const Engine *e, const Metrics *m) {
    int open = 0, critical = 0, high = 0, medium = 0, low = 0, kev = 0, patched = 0;
    for (int i = 0; i < e->vuln_count; ++i) {
        const VulnRecord *rec = &e->vulns[i];
        if (!rec->alive) continue;
        if (rec->patched) {
            ++patched;
            continue;
        }
        const VulnDef *d = &k_catalogue[rec->def];
        ++open;
        kev += d->kev;
        if (d->cvss >= 9) ++critical;
        else if (d->cvss >= 7) ++high;
        else if (d->cvss >= 4) ++medium;
        else ++low;
    }
    Json *j = json_object();
    json_set_num(j, "open", open);
    json_set_num(j, "critical", critical);
    json_set_num(j, "high", high);
    json_set_num(j, "medium", medium);
    json_set_num(j, "low", low);
    json_set_num(j, "kev", kev);
    json_set_num(j, "patched", patched);
    json_set_num(j, "requiringInvestigation", m->vulnerable);
    return j;
}

// Dijkstra from the INTERNET vertex: criticality weighted by the probability
// exp(-dist) of the best path to each device.
/* Probability-weighted criticality reachable from the internet, 0..100. */
static double external_exposure(Engine *e) {
    int internet = engine_resolve(e, "INTERNET");
    if (internet < 0) return 0;
    DijkstraResult dj = graph_dijkstra(&e->graph, &internet, 1);
    double weighted = 0, total = 0;
    for (int v = 0; v < e->device_count; ++v) {
        const Device *d = &e->devices[v];
        if (!d->alive || v == internet) continue;
        total += d->criticality;
        if (dj.dist[v] < COST_INF) weighted += d->criticality * exp(-dj.dist[v]);
    }
    dijkstra_free(&dj);
    return total > 0 ? round(1000.0 * weighted / total) / 10.0 : 0;
}

static Json *segment_summary(const Engine *e, const IntVec *src) {
    BfsResult b = graph_bfs(&e->graph, src->data, src->len);
    Json *list = json_array();
    for (int k = 0; k < k_segment_count; ++k) {
        int count = 0, reachable = 0;
        double sum = 0;
        for (int v = 0; v < e->device_count; ++v) {
            const Device *d = &e->devices[v];
            if (!d->alive || strcmp(d->segment, k_segments[k].key) != 0) continue;
            ++count;
            if (d->risk_key != RISK_UNSET) sum += d->risk_key / 10.0;
            if (b.hops[v] >= 0) ++reachable;
        }
        Json *j = json_object();
        json_set_str(j, "key", k_segments[k].key);
        json_set_str(j, "name", k_segments[k].name);
        json_set_num(j, "devices", count);
        json_set_num(j, "reachable", reachable);
        json_set_num(j, "avgRisk", count ? round(10 * sum / count) / 10 : 0.0);
        json_push(list, j);
    }
    bfs_free(&b);
    return list;
}

typedef struct {
    const Engine *e;
    Json *top;
    int act, attend, track;
} RiskSummary;

static void summarise_risk(const void *key, int vid, void *ctx) {
    RiskSummary *s = ctx;
    double score = ((const RiskKey *)key)->score_x10 / 10.0;
    if (score >= 65) ++s->act;
    else if (score >= 40) ++s->attend;
    else ++s->track;
    if (s->top->len >= 8) return;
    Json *j = device_brief(s->e, vid);
    json_set_num(j, "score", score);
    json_push(s->top, j);
}

Json *cmd_overview(Engine *e, const Json *a) {
    (void)a;
    IntVec src = engine_compromised(e);
    Metrics m = engine_metrics(e);
    int crown = 0, internet_facing = 0;
    Json *by_type = json_object();
    for (int v = 0; v < e->device_count; ++v) {
        const Device *d = &e->devices[v];
        if (!d->alive) continue;
        if (d->criticality >= 5) ++crown;
        if (d->exposure >= 0.9 && strcmp(d->type, "internet") != 0) ++internet_facing;
        json_set_num(by_type, d->type, json_get_int(by_type, d->type, 0) + 1);
    }
    RiskSummary risks = {.e = e, .top = json_array()};
    // In-order traversal: visits devices from highest to lowest risk.
    avl_inorder(&e->risk_tree, summarise_risk, &risks);
    Json *distribution = json_object();
    json_set_num(distribution, "Act", risks.act);
    json_set_num(distribution, "Attend", risks.attend);
    json_set_num(distribution, "Track", risks.track);
    Json *recent = json_array();
    // Backward traversal of the doubly linked list, from tail through prev.
    for (const ListNode *n = e->timeline.tail; n && recent->len < 6; n = n->prev) { /* newest first */
        const TimelineEvent *ev = (const void *)n->value;
        Json *j = json_object();
        json_set_num(j, "seq", ev->seq);
        json_set_str(j, "kind", ev->kind);
        json_set_str(j, "title", ev->title);
        json_set_num(j, "t", (double)ev->t_ms);
        json_push(recent, j);
    }
    double external = external_exposure(e);
    Json *r = json_object();
    json_set_str(r, "scenario", e->scenario);
    json_set_num(r, "devices", e->graph.vertices);
    json_set_num(r, "connections", e->graph.edges);
    json_set_num(r, "segments", k_segment_count);
    json_set_num(r, "crownJewels", crown);
    json_set_num(r, "internetFacing", internet_facing);
    json_set(r, "byType", by_type);
    json_set(r, "vulnerabilities", vulnerability_summary(e, &m));
    json_set(r, "compromised", briefs_json(e, &src));
    json_set(r, "metrics", metrics_json(&m));
    json_set_num(r, "externalExposure", external);
    json_set_num(r, "health", round_tenth(100.0 - (0.5 * external + 0.5 * m.exposure)));
    json_set_str(r, "healthFormula", "100 - (0.5 x external exposure index + 0.5 x compromise exposure index)");
    json_set(r, "segmentSummary", segment_summary(e, &src));
    json_set(r, "topRisks", risks.top);
    json_set(r, "riskDistribution", distribution);
    json_set_bool(r, "investigationActive", e->investigated);
    json_set_num(r, "networkRevision", e->revision);
    json_set_num(r, "interventions", (double)e->undo.size);
    json_set(r, "recentEvents", recent);
    json_set_num(r, "eventCount", (double)e->timeline.size);
    iv_free(&src);
    return r;
}
