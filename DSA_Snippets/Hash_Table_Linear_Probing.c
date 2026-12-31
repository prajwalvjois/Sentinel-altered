// ============================================================
// DATA STRUCTURE: HASH TABLE (OPEN ADDRESSING, LINEAR PROBING)
// ============================================================
// Original source: engine/src/hash_table.c
// Structs from:    engine/include/sentinel/hash_table.h
// Functions: open_init, open_free, open_bucket, open_load, open_rehash,
//            open_insert, open_locate, open_find, open_trace, open_erase
//
// Entries live in the array itself; a collision moves on to the next slot, and
// a deleted entry leaves a tombstone. Grows when max_load would be passed
// (Sentinel uses 0.6).
// In Sentinel: the IP-address index.
// Complexity: insert, find and erase O(1) average, O(m) worst case; rehash
// O(n + m) average. Space O(m). m = number of slots.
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
// HASH TABLE (OPEN ADDRESSING, LINEAR PROBING): THE IMPLEMENTATION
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

// ---- copied from engine/src/hash_table.c
// Function: open_init (Create Table)
// Purpose: Allocates the slots, all SLOT_EMPTY.
// Complexity: O(m).
void open_init(OpenTable *t, size_t capacity, double max_load) {
    *t = (OpenTable){.cap = capacity < 2 ? 2 : capacity, .max_load = max_load, .auto_resize = true};
    t->slots = x_calloc(t->cap, sizeof *t->slots); /* all SLOT_EMPTY */
}

// Function: open_free (Destroy Table)
// Purpose: Frees every stored key, then the slot array.
// Complexity: O(m).
void open_free(OpenTable *t) {
    for (size_t i = 0; i < t->cap; ++i) x_free(t->slots[i].key);
    x_free(t->slots);
    *t = (OpenTable){0};
}

// Function: open_bucket (Home Slot)
// Purpose: The slot where probing for a key starts.
size_t open_bucket(const OpenTable *t, const char *key) { return (size_t)(poly_hash(key) % t->cap); }

// Function: open_load (Load Factor)
// Purpose: size / capacity, tombstones not included.
double open_load(const OpenTable *t) { return t->cap ? (double)t->size / (double)t->cap : 0; }

// Function: open_rehash (Rehash)
// Purpose: Re-inserts every live entry into a fresh slot array.
// Logic: Probes for an empty slot for each occupied one; tombstones are left
// behind, so this also cleans the table.
// Complexity: O(n + m) average.
static void open_rehash(OpenTable *t, size_t new_cap) {
    OpenSlot *old = t->slots;
    size_t old_cap = t->cap;
    ++t->stats.resizes;
    t->slots = x_calloc(new_cap, sizeof *t->slots);
    t->cap = new_cap;
    t->tombstones = 0; /* tombstones are not carried over */
    for (size_t i = 0; i < old_cap; ++i) {
        if (old[i].state != SLOT_OCCUPIED) continue;
        size_t j = open_bucket(t, old[i].key);
        while (t->slots[j].state != SLOT_EMPTY) j = (j + 1) % t->cap;
        t->slots[j] = old[i]; /* the key moves with the slot */
    }
    x_free(old);
}

// Function: open_insert (Insert or Update)
// Purpose: Stores key -> value; HASH_FULL if no slot is free.
// Logic: 1. Grow first if the table would become too full.
//        2. Probe from the home slot, remembering the first tombstone.
//        3. Key found: update it. EMPTY slot: the key is not in the table,
//           so store it in the remembered tombstone, or in this slot.
// Complexity: O(1) average, O(n) worst case (long clusters of used slots).
HashInsert open_insert(OpenTable *t, const char *key, int value) {
    /* Grow first, so the probe loop always finds a free slot. Tombstones count
     * toward the load because they lengthen probe sequences. */
    size_t used = t->size + t->tombstones + 1;
    if (t->auto_resize && (double)used / (double)t->cap > t->max_load) open_rehash(t, t->cap * 2);
    if (t->size + t->tombstones + 1 > t->cap) open_rehash(t, t->cap); /* clean out tombstones */

    size_t home = open_bucket(t, key);
    size_t target = t->cap; /* first tombstone seen, to be reused */
    bool collided = true;
    for (size_t k = 0; k < t->cap; ++k) {
        size_t i = (home + k) % t->cap; /* linear probing */
        OpenSlot *s = &t->slots[i];
        ++t->stats.probes;
        if (s->state == SLOT_EMPTY) {
            collided = k > 0;
            if (target == t->cap) target = i;
            break;
        }
        if (s->state == SLOT_DELETED) {
            if (target == t->cap) target = i;
        } else if (strcmp(s->key, key) == 0) {
            s->value = value;
            return HASH_UPDATED;
        }
    }
    if (target == t->cap) return HASH_FULL;
    if (collided) ++t->stats.collisions;
    if (t->slots[target].state == SLOT_DELETED) --t->tombstones;
    t->slots[target] = (OpenSlot){x_strdup(key), value, SLOT_OCCUPIED};
    ++t->size;
    return HASH_INSERTED;
}

// Function: open_locate (Linear Probe Search)
// Purpose: The probe loop shared by find, trace and erase.
// Complexity: O(1) average, O(m) worst case.
/* Index of the slot holding key, or cap. An empty slot ends the probe chain. */
static size_t open_locate(const OpenTable *t, const char *key, IntVec *visited, long long *probes) {
    size_t home = open_bucket(t, key);
    for (size_t k = 0; k < t->cap; ++k) {
        size_t i = (home + k) % t->cap;
        const OpenSlot *s = &t->slots[i];
        if (probes) ++*probes;
        if (visited) iv_push(visited, (int)i);
        if (s->state == SLOT_EMPTY) break;
        if (s->state == SLOT_OCCUPIED && strcmp(s->key, key) == 0) return i;
    }
    return t->cap;
}

// Function: open_find (Search)
// Purpose: Copies the value of key to out; false if it is not stored.
// Complexity: O(1) average.
bool open_find(OpenTable *t, const char *key, int *out) {
    size_t i = open_locate(t, key, NULL, &t->stats.probes);
    if (i == t->cap) return false;
    *out = t->slots[i].value;
    return true;
}

// Function: open_trace (Search, Recording the Path)
// Purpose: Like open_find, but lists the slots it inspected for the UI.
ProbeTrace open_trace(const OpenTable *t, const char *key) {
    ProbeTrace r = {.value = -1, .home = open_bucket(t, key)};
    size_t i = open_locate(t, key, &r.visited, NULL);
    if (i != t->cap) {
        r.found = true;
        r.value = t->slots[i].value;
    }
    return r;
}

// Function: open_erase (Delete)
// Purpose: Removes a key and leaves a tombstone in its slot.
// Complexity: O(1) average.
bool open_erase(OpenTable *t, const char *key) {
    size_t i = open_locate(t, key, NULL, NULL);
    if (i == t->cap) return false;
    /* Leave a tombstone: emptying the slot would break the probe chain of any
     * key that was displaced past this position. */
    x_free(t->slots[i].key);
    t->slots[i] = (OpenSlot){.state = SLOT_DELETED};
    --t->size;
    ++t->tombstones;
    return true;
}
