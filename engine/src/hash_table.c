#include "sentinel/hash_table.h"

#include <string.h>

uint64_t poly_hash(const char *s) {
    uint64_t h = 0;
    for (; *s; ++s) h = h * 31u + (unsigned char)*s;
    return h;
}

/* ======================================================= separate chaining */
void chained_init(ChainedTable *t, size_t capacity, double max_load) {
    *t = (ChainedTable){.cap = capacity < 1 ? 1 : capacity, .max_load = max_load, .auto_resize = true};
    t->buckets = x_calloc(t->cap, sizeof *t->buckets);
}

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

size_t chained_bucket(const ChainedTable *t, const char *key) { return (size_t)(poly_hash(key) % t->cap); }
double chained_load(const ChainedTable *t) { return t->cap ? (double)t->size / (double)t->cap : 0; }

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

size_t chained_longest(const ChainedTable *t) {
    size_t best = 0;
    for (size_t i = 0; i < t->cap; ++i) {
        size_t len = 0;
        for (const ChainNode *n = t->buckets[i]; n; n = n->next) ++len;
        if (len > best) best = len;
    }
    return best;
}

/* ========================================================= open addressing */
void open_init(OpenTable *t, size_t capacity, double max_load) {
    *t = (OpenTable){.cap = capacity < 2 ? 2 : capacity, .max_load = max_load, .auto_resize = true};
    t->slots = x_calloc(t->cap, sizeof *t->slots); /* all SLOT_EMPTY */
}

void open_free(OpenTable *t) {
    for (size_t i = 0; i < t->cap; ++i) x_free(t->slots[i].key);
    x_free(t->slots);
    *t = (OpenTable){0};
}

size_t open_bucket(const OpenTable *t, const char *key) { return (size_t)(poly_hash(key) % t->cap); }
double open_load(const OpenTable *t) { return t->cap ? (double)t->size / (double)t->cap : 0; }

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

bool open_find(OpenTable *t, const char *key, int *out) {
    size_t i = open_locate(t, key, NULL, &t->stats.probes);
    if (i == t->cap) return false;
    *out = t->slots[i].value;
    return true;
}

ProbeTrace open_trace(const OpenTable *t, const char *key) {
    ProbeTrace r = {.value = -1, .home = open_bucket(t, key)};
    size_t i = open_locate(t, key, &r.visited, NULL);
    if (i != t->cap) {
        r.found = true;
        r.value = t->slots[i].value;
    }
    return r;
}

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
