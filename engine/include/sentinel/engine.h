/* engine.h - the Sentinel investigation engine.
 *
 * Owns every data structure and wires them to application features:
 *
 *   Graph (adjacency list) .... network topology, attack-path algorithms
 *   ChainedTable .............. device-id, hostname and vulnerability-id index
 *   OpenTable ................. IP-address index
 *   Trie ...................... search / autocomplete of indicators
 *   MinHeap ................... Dijkstra frontier, investigation queue,
 *                               vulnerability queue, choke-point ranking
 *   AvlTree ................... ordered device-risk and CVSS indexes
 *   CircularQueue ............. BFS frontier
 *   LinkedStack ............... DFS, what-if undo history
 *   DoublyLinkedList .......... investigation event timeline (replay)
 *   AdjacencyMatrix ........... DSA Lab comparison, Floyd-Warshall
 *
 * Use from outside: engine_init, engine_handle or engine_reply, engine_free,
 * engine_has_command. Everything else
 * is shared between the engine's own source files.
 *
 * Error handling: a function that can fail returns NULL (or -1) after storing
 * a message with engine_fail; the caller passes the failure up. */
#ifndef SENTINEL_ENGINE_H
#define SENTINEL_ENGINE_H

#include "sentinel/avl_tree.h"
#include "sentinel/graph.h"
#include "sentinel/hash_table.h"
#include "sentinel/json.h"
#include "sentinel/linear.h"
#include "sentinel/min_heap.h"
#include "sentinel/model.h"
#include "sentinel/trie.h"

#include <limits.h>

#define PATH_HOP_LIMIT 6     /* depth bound of the DFS path census */
#define PATH_COUNT_CAP 5000  /* per source/target pair */
#define TIMELINE_LIMIT 500   /* events kept */
#define SEVERE_CVSS 7.0      /* "vulnerable" from this score up */

/* AVL key of the device risk index: highest score first, then id. */
typedef struct {
    int score_x10;
    const char *id; /* borrowed from the device */
} RiskKey;

/* AVL key of the severity index: highest CVSS first, then record id. */
typedef struct {
    int cvss_x10;
    int record;
} SeverityKey;

typedef struct {
    int seq;
    long long t_ms;
    const char *kind; /* scenario, compromise, discovery, paths, priority, ... */
    char *title;
    char *detail;
    Json *data; /* structured payload for replay */
} TimelineEvent;

/* What a trie payload refers to. */
typedef struct {
    const char *kind; /* device | hostname | ip | name | vuln */
    const char *label; /* borrowed from the device or the catalogue */
    int device;       /* vertex id, or -1 */
    int vuln;         /* catalogue index, or -1 */
    bool alive;
} SearchEntry;

typedef enum {
    CHANGE_ISOLATE,
    CHANGE_DISABLE_CONNECTION,
    CHANGE_ENABLE_CONNECTION,
    CHANGE_PATCH,
    CHANGE_BLOCK_PROTOCOL,
    CHANGE_ADD_FIREWALL,
    CHANGE_HARDEN,
    CHANGE_SET_CRITICALITY
} ChangeKind;

/* Everything needed to reverse one intervention. */
typedef struct {
    ChangeKind kind;
    char *label;
    IntVec connections; /* connections whose user_disabled we flipped */
    IntVec vulns;       /* vulnerability records we patched */
    IntVec inspected;   /* connections marked as inspected */
    int device;         /* vertex id (never reused, unlike a device id), or -1 */
    DeviceStatus previous_status;
    int previous_criticality;
} UndoRecord;

typedef struct {
    int reachable, critical, vulnerable, segments, paths;
    double best_cost; /* cheapest path cost to any crown jewel */
    double exposure;  /* exposure index, 0..100 */
} Metrics;

typedef struct {
    Graph graph;
    Device *devices; /* indexed by vertex id */
    int device_count, device_cap;
    Connection *connections; /* indexed by connection id */
    int connection_count, connection_cap;
    VulnRecord *vulns;
    int vuln_count, vuln_cap;
    SearchEntry *search; /* indexed by trie payload */
    int search_count, search_cap;

    ChainedTable id_index, host_index, vuln_index;
    OpenTable ip_index;
    Trie trie;
    AvlTree risk_tree, severity_tree;

    LinkedStack undo;          /* of UndoRecord */
    DoublyLinkedList timeline; /* of TimelineEvent */
    int event_seq;
    double started; /* microseconds */

    const char *scenario;
    Metrics baseline;
    Json *baseline_cost; /* per crown jewel: cheapest cost at the baseline */
    bool investigated;
    Json *last_investigation;
    int revision; /* bumped by every change that can alter an analysis result */
    int firewall_counter;

    /* DSA lab sandboxes, independent of the live network. */
    bool lab_hash_ready, lab_avl_ready, lab_heap_ready, lab_trie_ready;
    ChainedTable lab_chain;
    OpenTable lab_open;
    AvlTree lab_avl;
    MinHeap lab_heap;
    int lab_heap_next;
    Trie lab_trie;

    char *error; /* message of the last failure */
} Engine;

/* -------------------------------------------------------------- public API */
void engine_init(Engine *e); /* loads scenario A */
void engine_free(Engine *e);
bool engine_has_command(const char *cmd);
/* Runs one command. Returns the result (free with json_free), or NULL with the
 * reason in e->error. */
Json *engine_handle(Engine *e, const char *cmd, const Json *args);
/* The same as a reply object: {"ok", "result" or "error", "micros"}. */
Json *engine_reply(Engine *e, const char *cmd, const Json *args);

/* ------------------------------------------------------- engine.c: indexes */
void *engine_fail(Engine *e, const char *fmt, ...) PRINTF_LIKE(2, 3); /* returns NULL */
void engine_reset(Engine *e);
int engine_resolve(Engine *e, const char *key); /* id / ip / hostname -> vertex, or -1 */
int engine_require(Engine *e, const char *key); /* same, but -1 is a failure */
/* Takes ownership of d's strings, also on failure. Returns the vertex, or -1. */
int engine_put_device(Engine *e, Device d);
int engine_connect(Engine *e, int u, int v, const char *protocol, const char *technique, double base_p);
void engine_add_search(Engine *e, const char *kind, const char *label, int device, int vuln);
Json *engine_remove_device(Engine *e, int vid);
void device_free_strings(Device *d);
SeverityKey severity_key(const Engine *e, int record);

/* -------------------------------------------- engine.c: weights and scores */
void engine_recompute_edges(Engine *e);
void engine_restore_via(Engine *e, Connection *c); /* undo a firewall insertion */
Connection *engine_connection(Engine *e, int u, int v); /* NULL if none */
IntVec engine_compromised(const Engine *e);
IntVec engine_crown_jewels(const Engine *e);
double engine_max_cvss(const Engine *e, int vid, bool *kev); /* open vulns; kev may be NULL */
int *engine_downstream(const Engine *e); /* devices reachable from each vertex; x_free */
RiskBreakdown engine_risk(const Engine *e, int vid, const double *dist, const int *downstream);
void engine_refresh_risk(Engine *e, RotationLog *log); /* update the AVL risk index */

/* ----------------------------------------------------- engine.c: JSON views */
Json *risk_json(const RiskBreakdown *r);
Json *device_brief(const Engine *e, int vid);
Json *connection_json(const Engine *e, const Connection *c);
Json *rotations_json(const RotationLog *log);
Json *probes_json(const IntVec *visited);
Json *ids_json(const Engine *e, const IntVec *vertices); /* list of device ids */
Json *number_or_null(bool present, double n);

/* Appends to the timeline. Takes ownership of title, detail and data. */
void engine_record(Engine *e, const char *kind, char *title, char *detail, Json *data);
Json *cmd_events(Engine *e, const Json *a);
Json *cmd_set_compromised(Engine *e, const Json *a);
bool engine_mark_compromised(Engine *e, int vid, bool value);

/* --------------------------------------------------------------- dataset.c */
void engine_build_enterprise(Engine *e);
Json *cmd_scenarios(Engine *e, const Json *a);
Json *cmd_load_scenario(Engine *e, const Json *a);

/* ----------------------------------------------------------- investigate.c */
Metrics engine_metrics(Engine *e);
Json *metrics_json(const Metrics *m);
Json *path_json(Engine *e, const IntVec *path);
void engine_refresh_investigation(Engine *e); /* re-run it silently if outdated */
Json *cmd_investigate(Engine *e, const Json *a);
Json *cmd_blast_radius(Engine *e, const Json *a);

/* -------------------------------------------------------------- analysis.c */
Json *engine_compare_paths(Engine *e, int source, int target);
Json *engine_reachers(Engine *e, int target);
Json *engine_explain(Engine *e, int vid);
Json *cmd_traverse(Engine *e, const Json *a);
Json *cmd_compare_paths(Engine *e, const Json *a);
Json *cmd_reachers(Engine *e, const Json *a);
Json *cmd_vulnerabilities(Engine *e, const Json *a);
Json *cmd_choke_points(Engine *e, const Json *a);
Json *cmd_risk_index(Engine *e, const Json *a);
Json *cmd_explain(Engine *e, const Json *a);

/* ------------------------------------------------------------- simulator.c */
void undo_record_free(UndoRecord *u);
const char *change_name(ChangeKind kind);
void engine_set_baseline(Engine *e);
Json *cmd_intervene(Engine *e, const Json *a);
Json *cmd_set_connection_enabled(Engine *e, const Json *a);
Json *cmd_undo(Engine *e, const Json *a);
Json *cmd_simulator(Engine *e, const Json *a);
Json *cmd_set_baseline(Engine *e, const Json *a);

/* ---------------------------------------------------------------- report.c */
Json *cmd_ask(Engine *e, const Json *a);
Json *cmd_report(Engine *e, const Json *a);
Json *cmd_overview(Engine *e, const Json *a);

/* ------------------------------------------------------------------- lab.c */
void lab_free(Engine *e);
Json *cmd_lab_hash(Engine *e, const Json *a);
Json *cmd_lab_avl(Engine *e, const Json *a);
Json *cmd_lab_heap(Engine *e, const Json *a);
Json *cmd_lab_trie(Engine *e, const Json *a);
Json *cmd_lab_matrix(Engine *e, const Json *a);
Json *cmd_benchmark(Engine *e, const Json *a);
Json *cmd_complexity(Engine *e, const Json *a);

#endif
