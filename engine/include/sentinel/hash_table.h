/* hash_table.h - two hash tables mapping string keys to int values.
 *
 *   ChainedTable   separate chaining (array of singly linked lists).
 *                  Device-ID and hostname index.
 *   OpenTable      open addressing: linear probing with tombstones.
 *                  IP-address index.
 *
 * Both use the same polynomial rolling hash, so the DSA Lab can show identical
 * keys colliding under the two strategies, and both double and rehash when the
 * load factor passes a threshold.
 *
 *   insert / find / erase ... O(1) average, O(n) worst case (all keys collide)
 *   resize .................. O(n), amortised O(1) per insert */
#ifndef SENTINEL_HASH_TABLE_H
#define SENTINEL_HASH_TABLE_H

#include "sentinel/util.h"

#define CHAINED_MAX_LOAD 0.75
#define OPEN_MAX_LOAD 0.6

/* h = sum s[i] * 31^(n-1-i)  (mod 2^64) */
uint64_t poly_hash(const char *s);

typedef struct {
    long long probes;     /* slots / chain nodes inspected */
    long long collisions; /* inserts that landed on an occupied home bucket */
    long long resizes;
} HashStats;

/* One lookup, returned to the UI so it can show the probe path. */
typedef struct {
    bool found;
    int value;
    size_t home;    /* home bucket */
    IntVec visited; /* slot indices (open) or chain positions (chained) */
} ProbeTrace;

typedef enum {
    HASH_FULL = -1,   /* open addressing only: no free slot */
    HASH_UPDATED = 0, /* the key existed, its value was replaced */
    HASH_INSERTED = 1
} HashInsert;

/* ------------------------------------------------------- separate chaining */
typedef struct ChainNode {
    char *key;
    int value;
    struct ChainNode *next;
} ChainNode;

typedef struct {
    ChainNode **buckets;
    size_t cap, size;
    double max_load;
    bool auto_resize;
    HashStats stats;
} ChainedTable;

void chained_init(ChainedTable *t, size_t capacity, double max_load);
void chained_free(ChainedTable *t);
HashInsert chained_insert(ChainedTable *t, const char *key, int value);
bool chained_find(ChainedTable *t, const char *key, int *out);
bool chained_erase(ChainedTable *t, const char *key);
ProbeTrace chained_trace(const ChainedTable *t, const char *key); /* free .visited */
size_t chained_bucket(const ChainedTable *t, const char *key);
size_t chained_longest(const ChainedTable *t);
double chained_load(const ChainedTable *t);

/* --------------------------------------------------------- open addressing */
typedef enum { SLOT_EMPTY, SLOT_OCCUPIED, SLOT_DELETED } SlotState;

typedef struct {
    char *key; /* NULL unless occupied */
    int value;
    SlotState state;
} OpenSlot;

typedef struct {
    OpenSlot *slots;
    size_t cap, size, tombstones;
    double max_load;
    bool auto_resize;
    HashStats stats;
} OpenTable;

void open_init(OpenTable *t, size_t capacity, double max_load);
void open_free(OpenTable *t);
HashInsert open_insert(OpenTable *t, const char *key, int value);
bool open_find(OpenTable *t, const char *key, int *out);
bool open_erase(OpenTable *t, const char *key);
ProbeTrace open_trace(const OpenTable *t, const char *key); /* free .visited */
size_t open_bucket(const OpenTable *t, const char *key);
double open_load(const OpenTable *t);

#endif
