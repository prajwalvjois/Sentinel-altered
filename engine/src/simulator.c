// ============================================================
// DATA STRUCTURES USED IN THIS FILE
//   STACK (LinkedStack, linear.c): what-if undo history.
//     intervene pushes an UndoRecord, cmd_undo pops it: last change first.
//   AVL TREE (avl_tree.c): patching a weakness deletes its key from the
//     severity index; undoing the patch inserts it again.
// ============================================================

/* simulator.c - the what-if simulator: apply an intervention, measure the
 * change, and undo it from a stack. */
#include "sentinel/engine.h"

#include <ctype.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static const char *const k_change_names[] = {
    [CHANGE_ISOLATE] = "isolate",
    [CHANGE_DISABLE_CONNECTION] = "disableConnection",
    [CHANGE_ENABLE_CONNECTION] = "enableConnection",
    [CHANGE_PATCH] = "patch",
    [CHANGE_BLOCK_PROTOCOL] = "blockProtocol",
    [CHANGE_ADD_FIREWALL] = "addFirewall",
    [CHANGE_HARDEN] = "harden",
    [CHANGE_SET_CRITICALITY] = "setCriticality",
};

const char *change_name(ChangeKind kind) { return k_change_names[kind]; }

void undo_record_free(UndoRecord *u) {
    x_free(u->label);
    iv_free(&u->connections);
    iv_free(&u->vulns);
    iv_free(&u->inspected);
}

/* ================================================================ baseline */
void engine_set_baseline(Engine *e) {
    e->baseline = engine_metrics(e);
    IntVec src = engine_compromised(e), crown = engine_crown_jewels(e);
    DijkstraResult dj = graph_dijkstra(&e->graph, src.data, src.len);
    json_free(e->baseline_cost);
    e->baseline_cost = json_object();
    for (int i = 0; i < crown.len; ++i) {
        double cost = dj.dist[crown.data[i]];
        json_set(e->baseline_cost, e->devices[crown.data[i]].id, number_or_null(cost < COST_INF, cost));
    }
    dijkstra_free(&dj);
    iv_free(&crown);
    iv_free(&src);
}

Json *cmd_set_baseline(Engine *e, const Json *a) {
    (void)a;
    engine_set_baseline(e);
    Json *r = json_object();
    json_set(r, "baseline", metrics_json(&e->baseline));
    return r;
}

/* =========================================================== interventions
 * Each function changes the network, notes in u how to reverse it, and sets
 * u->label. It returns false with an error, leaving the network unchanged, if
 * the request is not valid. */
static void disable_connection(Connection *c, UndoRecord *u) {
    if (!c->alive || c->user_disabled) return;
    c->user_disabled = true;
    iv_push(&u->connections, c->id);
}

static bool apply_isolate(Engine *e, const Json *a, UndoRecord *u) {
    int v = engine_require(e, json_get_str(a, "device", ""));
    if (v < 0) return false;
    Device *d = &e->devices[v];
    if (d->status == STATUS_ISOLATED) return engine_fail(e, "%s is already isolated", d->id);
    u->device = v;
    u->previous_status = d->status;
    d->status = STATUS_ISOLATED;
    u->label = x_strf("Isolate %s from the network", d->id);
    return true;
}

static bool apply_connection(Engine *e, const Json *a, UndoRecord *u) {
    const char *from = json_get_str(a, "from", ""), *to = json_get_str(a, "to", "");
    int f = engine_require(e, from);
    int t = f < 0 ? -1 : engine_require(e, to);
    if (t < 0) return false;
    Connection *c = engine_connection(e, f, t);
    if (!c) return engine_fail(e, "no connection %s -> %s", from, to);
    bool disable = u->kind == CHANGE_DISABLE_CONNECTION;
    if (c->user_disabled == disable)
        return engine_fail(e, "that connection is already %s", disable ? "disabled" : "enabled");
    c->user_disabled = disable;
    iv_push(&u->connections, c->id);
    u->label = x_strf("%s %s %s -> %s", disable ? "Disable" : "Re-enable", c->protocol, e->devices[f].id, e->devices[t].id);
    return true;
}

// Uses the AVL tree: a patched weakness leaves the severity index
// (avl_erase, O(log n)) and its record number is kept for the undo.
static bool apply_patch(Engine *e, const Json *a, UndoRecord *u) {
    const char *vuln = json_get_str(a, "vuln", ""), *device = json_get_str(a, "device", "");
    int def, only = -1;
    if (!chained_find(&e->vuln_index, vuln, &def)) return engine_fail(e, "unknown vulnerability %s", vuln);
    if (*device && (only = engine_require(e, device)) < 0) return false;
    for (int i = 0; i < e->vuln_count; ++i) {
        VulnRecord *rec = &e->vulns[i];
        if (!rec->alive || rec->patched || rec->def != def || (only >= 0 && rec->device != only)) continue;
        SeverityKey key = severity_key(e, i);
        avl_erase(&e->severity_tree, &key);
        rec->patched = true;
        iv_push(&u->vulns, i);
    }
    const char *id = only >= 0 ? e->devices[only].id : "";
    if (!u->vulns.len) return engine_fail(e, "no open instance of %s%s%s", vuln, only >= 0 ? " on " : "", id);
    u->label = only >= 0 ? x_strf("Patch %s on %s", vuln, id)
                         : x_strf("Patch %s fleet-wide (%d systems)", vuln, u->vulns.len);
    return true;
}

static bool apply_block_protocol(Engine *e, const Json *a, UndoRecord *u) {
    const char *from = json_get_str(a, "fromSegment", ""), *to = json_get_str(a, "toSegment", "");
    const char *protocol = json_get_str(a, "protocol", "");
    if (!protocol_info(protocol)) return engine_fail(e, "unknown protocol %s", protocol);
    for (int i = 0; i < e->connection_count; ++i) {
        Connection *c = &e->connections[i];
        if (strcmp(c->protocol, protocol) == 0 && (!*from || strcmp(e->devices[c->from].segment, from) == 0) &&
            (!*to || strcmp(e->devices[c->to].segment, to) == 0))
            disable_connection(c, u);
    }
    if (!u->connections.len) return engine_fail(e, "no active %s connections match that rule", protocol);
    u->label = x_strf("Firewall rule: block %s from %s to %s (%d connections)", protocol, *from ? from : "any",
                      *to ? to : "any", u->connections.len);
    return true;
}

/* A firewall in front of a segment: blocks remote-admin protocols entering it
 * and inspects everything else, which lowers those hops' likelihood. */
static bool apply_firewall(Engine *e, const Json *a, UndoRecord *u) {
    const Segment *s = segment_find(json_get_str(a, "segment", ""));
    if (!s || strcmp(s->key, "INET") == 0) return engine_fail(e, "choose an internal segment for the new firewall");
    int number = ++e->firewall_counter;
    char *id = x_strf("FW-%s-%02d", s->key, number);
    char *hostname = x_strf("%s.corp.northwind.local", id);
    for (char *c = hostname; *c; ++c) *c = (char)tolower((unsigned char)*c);
    int vid = engine_put_device(
        e, (Device){.id = id,
                    .name = x_strf("Segmentation firewall (%s)", s->name),
                    .hostname = hostname,
                    .ip = x_strf("10.0.9.%d", number),
                    .type = x_strdup("firewall"),
                    .segment = x_strdup(s->key),
                    .os = x_strdup("PAN-OS 11.1"),
                    .owner = x_strdup("Network Ops"),
                    .role = x_strf("Inspects traffic entering %s; blocks RDP/SMB/WinRM from other segments", s->name),
                    .criticality = 3,
                    .exposure = 0.2,
                    .hardened = true,
                    .user_added = true});
    if (vid < 0) return false;
    u->device = vid;
    e->devices[vid].x = s->x + s->w - 24;
    e->devices[vid].y = s->y + 24;
    for (int i = 0; i < e->connection_count; ++i) {
        Connection *c = &e->connections[i];
        if (!c->alive || strcmp(e->devices[c->to].segment, s->key) != 0 ||
            strcmp(e->devices[c->from].segment, s->key) == 0)
            continue;
        if (strcmp(c->protocol, "RDP") == 0 || strcmp(c->protocol, "SMB") == 0 || strcmp(c->protocol, "WinRM") == 0) {
            disable_connection(c, u);
        } else if (!c->inspected) {
            c->inspected = true;
            c->via = id;
            iv_push(&u->inspected, i);
        }
    }
    int jump = engine_resolve(e, "JUMP-01"); /* administrators manage it from the jump host */
    if (jump >= 0 && strcmp(s->key, "MGMT") != 0) engine_connect(e, jump, vid, "MGMT", "", 0);
    u->label = x_strf("Add firewall %s in front of %s", id, s->name);
    return true;
}

static bool apply_harden(Engine *e, const Json *a, UndoRecord *u) {
    int v = engine_require(e, json_get_str(a, "device", ""));
    if (v < 0) return false;
    Device *d = &e->devices[v];
    if (d->hardened) return engine_fail(e, "%s is already hardened", d->id);
    u->device = v;
    d->hardened = true;
    u->label = x_strf("Enforce MFA + EDR on %s", d->id);
    return true;
}

static bool apply_criticality(Engine *e, const Json *a, UndoRecord *u) {
    int v = engine_require(e, json_get_str(a, "device", ""));
    if (v < 0) return false;
    Device *d = &e->devices[v];
    int value = json_get_int(a, "value", d->criticality);
    if (value < 1 || value > 5) return engine_fail(e, "criticality must be between 1 and 5");
    u->device = v;
    u->previous_criticality = d->criticality;
    d->criticality = value;
    u->label = x_strf("Set criticality of %s to %d", d->id, value);
    return true;
}

static bool (*const k_apply[])(Engine *, const Json *, UndoRecord *) = {
    [CHANGE_ISOLATE] = apply_isolate,
    [CHANGE_DISABLE_CONNECTION] = apply_connection,
    [CHANGE_ENABLE_CONNECTION] = apply_connection,
    [CHANGE_PATCH] = apply_patch,
    [CHANGE_BLOCK_PROTOCOL] = apply_block_protocol,
    [CHANGE_ADD_FIREWALL] = apply_firewall,
    [CHANGE_HARDEN] = apply_harden,
    [CHANGE_SET_CRITICALITY] = apply_criticality,
};

// STACK: PUSH
// Function: intervene (Apply a Change)
// Purpose: Applies one change and measures its effect.
// Logic: u records how to reverse the change and is pushed on e->undo.
static Json *intervene(Engine *e, ChangeKind kind, const Json *a) {
    UndoRecord u = {.kind = kind, .device = -1};
    Metrics before = engine_metrics(e);
    if (!k_apply[kind](e, a, &u)) {
        undo_record_free(&u);
        return NULL;
    }
    ++e->revision;
    engine_recompute_edges(e);
    RotationLog log = {0};
    engine_refresh_risk(e, &log);
    Metrics after = engine_metrics(e);
    stack_push(&e->undo, &u); /* the stack now owns u's label and lists */

    Json *r = json_object();
    json_set_str(r, "label", u.label);
    json_set(r, "before", metrics_json(&before));
    json_set(r, "after", metrics_json(&after));
    json_set_num(r, "avlRotations", log.len);
    json_set_num(r, "undoDepth", (double)e->undo.size);
    Json *data = json_object();
    json_set(data, "before", metrics_json(&before));
    json_set(data, "after", metrics_json(&after));
    engine_record(e, "intervention", x_strdup(u.label),
                  x_strf("Reachable %d -> %d, crown jewels exposed %d -> %d, paths %d -> %d.", before.reachable,
                         after.reachable, before.critical, after.critical, before.paths, after.paths),
                  data);
    rotation_log_free(&log);
    return r;
}

Json *cmd_intervene(Engine *e, const Json *a) {
    const char *type = json_get_str(a, "type", "");
    for (size_t k = 0; k < sizeof k_change_names / sizeof *k_change_names; ++k)
        if (strcmp(type, k_change_names[k]) == 0) return intervene(e, (ChangeKind)k, a);
    return engine_fail(e, "unknown intervention type '%s'", type);
}

Json *cmd_set_connection_enabled(Engine *e, const Json *a) {
    return intervene(e, json_get_bool(a, "enabled", true) ? CHANGE_ENABLE_CONNECTION : CHANGE_DISABLE_CONNECTION, a);
}

// ============================================================
// STACK: POP (UNDO THE LAST CHANGE)
// ============================================================
// Function: cmd_undo
// Purpose: Reverses the most recent what-if change.
// Logic: Pops the newest UndoRecord and restores what it lists. LIFO order is
// essential: later changes may depend on earlier ones.
// Complexity: O(1) for the pop, plus restoring the listed items.

/* ==================================================================== undo */
Json *cmd_undo(Engine *e, const Json *a) {
    (void)a;
    UndoRecord u;
    if (!stack_pop(&e->undo, &u)) return engine_fail(e, "there is no intervention to undo");
    Metrics before = engine_metrics(e);
    for (int i = 0; i < u.connections.len; ++i)
        e->connections[u.connections.data[i]].user_disabled = u.kind == CHANGE_ENABLE_CONNECTION;
    for (int i = 0; i < u.vulns.len; ++i) {
        VulnRecord *rec = &e->vulns[u.vulns.data[i]];
        SeverityKey key = severity_key(e, rec->id);
        rec->patched = false;
        if (rec->alive) avl_insert(&e->severity_tree, &key, rec->id);
    }
    for (int i = 0; i < u.inspected.len; ++i) {
        Connection *c = &e->connections[u.inspected.data[i]];
        c->inspected = false;
        engine_restore_via(e, c);
    }
    if (graph_alive(&e->graph, u.device)) { /* it may have been removed since */
        Device *d = &e->devices[u.device];
        if (u.kind == CHANGE_ISOLATE) d->status = u.previous_status;
        if (u.kind == CHANGE_HARDEN) d->hardened = false;
        if (u.kind == CHANGE_SET_CRITICALITY) d->criticality = u.previous_criticality;
        if (u.kind == CHANGE_ADD_FIREWALL) {
            json_free(engine_remove_device(e, u.device));
            --e->firewall_counter;
        }
    }
    ++e->revision;
    engine_recompute_edges(e);
    engine_refresh_risk(e, NULL);
    Metrics after = engine_metrics(e);
    engine_record(e, "intervention", x_strf("Undo: %s", u.label),
                  x_strf("Reachable %d -> %d.", before.reachable, after.reachable), NULL);
    Json *r = json_object();
    json_set_str(r, "undone", u.label);
    json_set(r, "after", metrics_json(&after));
    json_set_num(r, "undoDepth", (double)e->undo.size);
    undo_record_free(&u);
    return r;
}

/* =================================================================== state */
Json *cmd_simulator(Engine *e, const Json *a) {
    (void)a;
    Metrics now = engine_metrics(e);
    IntVec src = engine_compromised(e), crown = engine_crown_jewels(e);
    DijkstraResult dj = graph_dijkstra(&e->graph, src.data, src.len);
    Json *crown_list = json_array(), *stack = json_array();
    for (int i = 0; i < crown.len; ++i) {
        int c = crown.data[i];
        bool reached = dj.dist[c] < COST_INF;
        const Json *baseline = json_get(e->baseline_cost, e->devices[c].id);
        Json *j = device_brief(e, c);
        json_set(j, "costNow", number_or_null(reached, dj.dist[c]));
        json_set_num(j, "probabilityNow", reached ? exp(-dj.dist[c]) : 0.0);
        json_set(j, "costBaseline", json_clone(baseline));
        json_set_num(j, "probabilityBaseline", baseline->type == JSON_NUMBER ? exp(-baseline->number) : 0.0);
        json_push(crown_list, j);
    }
    // Stack traversal from top to bottom, without popping.
    for (const StackNode *n = e->undo.top; n; n = n->next) { /* most recent first */
        const UndoRecord *u = (const void *)n->value;
        Json *j = json_object();
        json_set_str(j, "kind", change_name(u->kind));
        json_set_str(j, "label", u->label);
        json_push(stack, j);
    }
    Json *r = json_object();
    json_set(r, "current", metrics_json(&now));
    json_set(r, "baseline", metrics_json(&e->baseline));
    json_set(r, "crownJewels", crown_list);
    json_set(r, "interventions", stack);
    json_set(r, "compromised", ids_json(e, &src));
    dijkstra_free(&dj);
    iv_free(&crown);
    iv_free(&src);
    return r;
}
