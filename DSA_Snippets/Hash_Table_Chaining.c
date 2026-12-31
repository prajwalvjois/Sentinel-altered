// ============================================================
// DATA STRUCTURE: HASH TABLE (SEPARATE CHAINING)
// ============================================================
// Original source: engine/src/hash_table.c
// Structs from:    engine/include/sentinel/hash_table.h
// Functions: chained_init, chained_free, chained_bucket, chained_load,
//            chained_rehash, chained_insert, chained_find, chained_erase,
//            chained_trace, chained_longest
//
// An array of linked lists: colliding keys share a list. Doubles when the load
// factor passes max_load (Sentinel uses 0.75).
// In Sentinel: device-id, hostname and vulnerability-id indexes.
// Complexity: insert, find and erase O(1) average, O(n) worst case; rehash
// O(n + m). Space O(n + m). m = number of buckets.
//
// The code below is copied unchanged from the project; only comments and
// the layout around it differ.

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// ============================================================
// SUPPORTING CODE (needed to compile this file on its own)
// ============================================================
// ---- copied from engine/include/sentinel/util.h
typedef struct {
    int *data;
    int len, cap;
} IntVec;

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

void *x_calloc(size_t count, size_t size) {
    void *p = check(calloc(count ? count : 1, size ? size : 1));
    ++g_live_blocks;
    return p;
}

void *x_realloc(void *p, size_t bytes) {
    if (!p) return x_malloc(bytes);
    return check(realloc(p, bytes ? bytes : 1));
}

char *x_strdup(const char *s) {
    size_t n = strlen(s) + 1;
    return memcpy(x_malloc(n), s, n);
}

void x_free(void *p) {
    if (!p) return;
    --g_live_blocks;
    free(p);
}

// Function: iv_push (Append)
void iv_push(IntVec *v, int x) {
    if (v->len == v->cap) {
        v->cap = v->cap ? v->cap * 2 : 8;
        v->data = x_realloc(v->data, (size_t)v->cap * sizeof *v->data);
    }
    v->data[v->len++] = x;
}

// ---- copied from engine/src/hash_table.c
// Function: poly_hash (Hash Function)
uint64_t poly_hash(const char *s) {
    uint64_t h = 0;
    for (; *s; ++s) h = h * 31u + (unsigned char)*s;
    return h;
}

// ============================================================
// HASH TABLE (SEPARATE CHAINING): THE IMPLEMENTATION
// ============================================================
// ---- copied from engine/include/sentinel/hash_table.h
typedef struct {
    long long probes;     /* slots / chain nodes inspected */
    long long collisions; /* inserts that landed on an occupied home bucket */
    long long resizes;
} HashStats;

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

// ---- copied from engine/src/hash_table.c
// Function: chained_init (Create Table)
// Purpose: Allocates the bucket array, all NULL (calloc).
// Complexity: O(m).
void chained_init(ChainedTable *t, size_t capacity, double max_load) {
    *t = (ChainedTable){.cap = capacity < 1 ? 1 : capacity, .max_load = max_load, .auto_resize = true};
    t->buckets = x_calloc(t->cap, sizeof *t->buckets);
}

// Function: chained_free (Destroy Table)
// Purpose: Frees every key and node of every chain, then the array.
// Complexity: O(n + m).
void chained_free(ChainedTable *t) {
    for (size_t i = 0; i < t->cap; ++i) {
        ChainNode *n = t->buckets[i];
        while (n) {
            ChainNode *next = n->next;
            x_free(n->key);
            x_free(n);
            n = next;
        }
    }
    x_free(t->buckets);
    *t = (ChainedTable){0};
}

// Function: chained_bucket (Home Bucket)
// Purpose: Which bucket a key belongs to.
size_t chained_bucket(const ChainedTable *t, const char *key) { return (size_t)(poly_hash(key) % t->cap); }

// Function: chained_load (Load Factor)
// Purpose: Average chain length, size / capacity.
double chained_load(const ChainedTable *t) { return t->cap ? (double)t->size / (double)t->cap : 0; }

// Function: chained_rehash (Rehash)
// Purpose: Moves all entries to a larger array to keep the chains short.
// Logic: The bucket depends on the capacity, so each node's bucket is
// computed again and the node is linked at the head of its new chain.
// Complexity: O(n + m), O(1) amortised per insert because of doubling.
/* Relink the existing nodes into a larger bucket array; no node is copied. */
static void chained_rehash(ChainedTable *t, size_t new_cap) {
    ChainNode **old = t->buckets;
    size_t old_cap = t->cap;
    ++t->stats.resizes;
    t->buckets = x_calloc(new_cap, sizeof *t->buckets);
    t->cap = new_cap;
    for (size_t i = 0; i < old_cap; ++i) {
        ChainNode *n = old[i];
        while (n) {
            ChainNode *next = n->next;
            size_t b = chained_bucket(t, n->key);
            n->next = t->buckets[b];
            t->buckets[b] = n;
            n = next;
        }
    }
    x_free(old);
}

// Function: chained_insert (Insert or Update)
// Purpose: Stores key -> value; an existing key only gets a new value.
// Logic: Searches the chain first. If absent, links a new node at the chain
// head, then rehashes if the load factor passed its limit.
// Complexity: O(1) average, O(n) worst case (all keys in one bucket).
HashInsert chained_insert(ChainedTable *t, const char *key, int value) {
    size_t b = chained_bucket(t, key);
    for (ChainNode *n = t->buckets[b]; n; n = n->next) {
        ++t->stats.probes;
        if (strcmp(n->key, key) == 0) {
            n->value = value;
            return HASH_UPDATED;
        }
    }
    if (t->buckets[b]) ++t->stats.collisions;
    ChainNode *n = x_malloc(sizeof *n);
    *n = (ChainNode){x_strdup(key), value, t->buckets[b]}; /* at the chain head: O(1) */
    t->buckets[b] = n;
    ++t->size;
    if (t->auto_resize && chained_load(t) > t->max_load) chained_rehash(t, t->cap * 2);
    return HASH_INSERTED;
}

// Function: chained_find (Search)
// Purpose: Copies the value of key to out; false if it is not stored.
// Logic: Walks only the chain of the key's home bucket.
// Complexity: O(1) average, O(n) worst case.
bool chained_find(ChainedTable *t, const char *key, int *out) {
    for (ChainNode *n = t->buckets[chained_bucket(t, key)]; n; n = n->next) {
        ++t->stats.probes;
        if (strcmp(n->key, key) == 0) {
            *out = n->value;
            return true;
        }
    }
    return false;
}

// Function: chained_erase (Delete)
// Purpose: Unlinks and frees the node holding key.
// Logic: A pointer to the link (head or next field) makes removing the first
// node the same as removing any other.
// Complexity: O(1) average, O(n) worst case.
bool chained_erase(ChainedTable *t, const char *key) {
    for (ChainNode **link = &t->buckets[chained_bucket(t, key)]; *link; link = &(*link)->next) {
        ChainNode *n = *link;
        if (strcmp(n->key, key) != 0) continue;
        *link = n->next;
        x_free(n->key);
        x_free(n);
        --t->size;
        return true;
    }
    return false;
}

// Function: chained_trace (Search, Recording the Path)
// Purpose: Like chained_find, but lists the chain positions it inspected so
// the UI can show them.
// Complexity: O(1) average, O(n) worst case.
ProbeTrace chained_trace(const ChainedTable *t, const char *key) {
    ProbeTrace r = {.value = -1, .home = chained_bucket(t, key)};
    int position = 0;
    for (const ChainNode *n = t->buckets[r.home]; n; n = n->next) {
        iv_push(&r.visited, position++);
        if (strcmp(n->key, key) == 0) {
            r.found = true;
            r.value = n->value;
            break;
        }
    }
    return r;
}

// Function: chained_longest (Longest Chain)
// Purpose: Length of the longest chain: how uneven the hashing is.
// Complexity: O(n + m).
size_t chained_longest(const ChainedTable *t) {
    size_t best = 0;
    for (size_t i = 0; i < t->cap; ++i) {
        size_t len = 0;
        for (const ChainNode *n = t->buckets[i]; n; n = n->next) ++len;
        if (len > best) best = len;
    }
    return best;
}
