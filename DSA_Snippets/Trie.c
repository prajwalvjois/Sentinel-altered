// ============================================================
// DATA STRUCTURE: TRIE (PREFIX TREE)
// ============================================================
// Original source: engine/src/trie.c
// Structs from:    engine/include/sentinel/trie.h
// Functions: trie_index, trie_char, trie_normalise, destroy, trie_init,
//            trie_free, walk, trie_insert, erase_at, trie_erase,
//            trie_contains, trie_count_prefix, trie_matched_length,
//            collect, trie_autocomplete, trie_matches_free
//
// One node per character; words with a common beginning share nodes.
// In Sentinel: search-box suggestions for ids, hostnames and IP addresses.
// Complexity (L = word length): insert, erase, search and prefix count O(L);
// autocomplete O(L + nodes explored). Space O(nodes x 41 pointers).
//
// The code below is copied unchanged from the project; only comments and
// the layout around it differ.

#include <stdbool.h>
#include <stddef.h>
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

typedef struct {
    char *data;
    size_t len, cap;
} StrBuf;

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

// Function: iv_contains (Linear Search)
bool iv_contains(const IntVec *v, int x) {
    for (int i = 0; i < v->len; ++i)
        if (v->data[i] == x) return true;
    return false;
}

// Function: iv_free (Destroy)
void iv_free(IntVec *v) {
    x_free(v->data);
    *v = (IntVec){0};
}

// Function: sb_reserve (Grow)
static void sb_reserve(StrBuf *b, size_t extra) {
    size_t need = b->len + extra + 1;
    if (need <= b->cap) return;
    size_t cap = b->cap ? b->cap : 64;
    while (cap < need) cap *= 2;
    b->data = x_realloc(b->data, cap);
    b->cap = cap;
}

// Function: sb_write (Append Characters)
void sb_write(StrBuf *b, const char *s, size_t n) {
    sb_reserve(b, n);
    if (n) memcpy(b->data + b->len, s, n);
    b->len += n;
    b->data[b->len] = '\0';
}

void sb_putc(StrBuf *b, char c) { sb_write(b, &c, 1); }
void sb_puts(StrBuf *b, const char *s) { sb_write(b, s, strlen(s)); }

void sb_free(StrBuf *b) {
    x_free(b->data);
    *b = (StrBuf){0};
}

// ============================================================
// TRIE (PREFIX TREE): THE IMPLEMENTATION
// ============================================================
// ---- copied from engine/include/sentinel/trie.h
#define TRIE_ALPHABET 41

typedef struct TrieNode {
    struct TrieNode *child[TRIE_ALPHABET];
    int pass_count;  /* words in this subtree */
    IntVec payloads; /* ids attached to the word ending here */
} TrieNode;

typedef struct {
    TrieNode *root;
    size_t words; /* distinct (word, payload) pairs */
    size_t nodes;
} Trie;

typedef struct {
    char *word;
    int payload;
} TrieMatch;

typedef struct {
    TrieMatch *data;
    int len, cap;
} TrieMatches;

// ---- copied from engine/src/trie.c
static const char k_alphabet[TRIE_ALPHABET + 1] = "abcdefghijklmnopqrstuvwxyz0123456789.-_: ";

// Function: trie_index (Character -> Child Slot)
// Purpose: Maps a-z, 0-9 and . - _ : space to 0..40; upper case is treated
// as lower case. -1 means the character is not supported.
// Complexity: O(1).
int trie_index(char c) {
    if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
    if (c >= 'a' && c <= 'z') return c - 'a';        /* 0..25 */
    if (c >= '0' && c <= '9') return 26 + (c - '0'); /* 26..35 */
    switch (c) {
        case '.': return 36;
        case '-': return 37;
        case '_': return 38;
        case ':': return 39;
        case ' ': return 40;
        default: return -1;
    }
}

// Function: trie_char (Child Slot -> Character)
// Purpose: The inverse of trie_index.
// Complexity: O(1).
char trie_char(int index) { return k_alphabet[index]; }

// Function: trie_normalise (Clean a Word)
// Purpose: New lower-case copy with unsupported characters removed.
// Complexity: O(L).
char *trie_normalise(const char *s) {
    char *out = x_malloc(strlen(s) + 1), *w = out;
    for (; *s; ++s) {
        int i = trie_index(*s);
        if (i >= 0) *w++ = trie_char(i);
    }
    *w = '\0';
    return out;
}

// Function: destroy (Delete a Subtree)
// Purpose: Frees all children first, then the node (post-order).
// Complexity: O(41 x nodes freed).
static void destroy(Trie *t, TrieNode *n) {
    if (!n) return;
    for (int i = 0; i < TRIE_ALPHABET; ++i) destroy(t, n->child[i]);
    iv_free(&n->payloads);
    x_free(n);
    --t->nodes;
}

// Function: trie_init (Create Trie)
// Purpose: Allocates the root, which stands for the empty prefix.
// Complexity: O(1).
void trie_init(Trie *t) { *t = (Trie){.root = x_calloc(1, sizeof(TrieNode)), .nodes = 1}; }

// Function: trie_free (Destroy Trie)
// Purpose: Frees every node.
// Complexity: O(41 x nodes).
void trie_free(Trie *t) {
    destroy(t, t->root);
    *t = (Trie){0};
}

// Function: walk (Follow a Prefix)
// Purpose: The node reached by a word, or NULL. Every search starts here.
// Logic: One child pointer per character.
// Complexity: O(L), however many words are stored.
/* Follow an already normalised word. NULL if the path ends early; matched
 * receives how many characters were followed. */
static TrieNode *walk(const Trie *t, const char *word, int *matched) {
    TrieNode *n = t->root;
    int len = 0;
    for (; *word && n; ++word) {
        n = n->child[trie_index(*word)];
        if (n) ++len;
    }
    if (matched) *matched = len;
    return n;
}

// Function: trie_insert (Insert)
// Purpose: Adds a word with a payload id; false if that pair exists.
// Logic: Follows the word from the root, creating missing nodes and adding 1
// to pass_count on the way, then stores the id at the last node.
// Complexity: O(L), plus the ids already stored at that word.
bool trie_insert(Trie *t, const char *raw, int payload) {
    char *word = trie_normalise(raw);
    /* Check for the pair first, so pass_count stays exact. */
    const TrieNode *existing = walk(t, word, NULL);
    bool insert = *word && !(existing && iv_contains(&existing->payloads, payload));
    if (insert) {
        TrieNode *n = t->root;
        ++n->pass_count;
        for (const char *c = word; *c; ++c) {
            TrieNode **child = &n->child[trie_index(*c)];
            if (!*child) {
                *child = x_calloc(1, sizeof **child);
                ++t->nodes;
            }
            n = *child;
            ++n->pass_count;
        }
        iv_push(&n->payloads, payload);
        ++t->words;
    }
    x_free(word);
    return insert;
}

// Function: erase_at (Recursive Delete)
// Purpose: Removes the (word, payload) pair below node n.
// Logic: Goes down to the end of the word and removes the id there. On the
// way back pass_count drops by 1, and a child no word uses is freed.
// Complexity: O(L), plus the ids stored at that word.
static bool erase_at(Trie *t, TrieNode *n, const char *word, int payload) {
    bool removed = false;
    if (!*word) {
        IntVec *p = &n->payloads;
        for (int k = 0; k < p->len && !removed; ++k) {
            if (p->data[k] != payload) continue;
            memmove(p->data + k, p->data + k + 1, (size_t)(p->len - k - 1) * sizeof *p->data);
            --p->len;
            removed = true;
        }
    } else {
        TrieNode **child = &n->child[trie_index(*word)];
        if (!*child) return false;
        removed = erase_at(t, *child, word + 1, payload);
        if (removed && (*child)->pass_count == 0) { /* prune the now-empty branch */
            destroy(t, *child);
            *child = NULL;
        }
    }
    if (removed) --n->pass_count;
    return removed;
}

// Function: trie_erase (Delete)
// Purpose: Public delete; false if the pair was not stored.
// Complexity: O(L), plus the ids stored at that word.
bool trie_erase(Trie *t, const char *raw, int payload) {
    char *word = trie_normalise(raw);
    bool removed = *word && erase_at(t, t->root, word, payload);
    if (removed) --t->words;
    x_free(word);
    return removed;
}

// Function: trie_contains (Exact Search)
// Purpose: Is this whole word stored? The path must exist AND end a word.
// Complexity: O(L).
bool trie_contains(const Trie *t, const char *raw) {
    char *word = trie_normalise(raw);
    const TrieNode *n = walk(t, word, NULL);
    x_free(word);
    return n && n->payloads.len > 0;
}

// Function: trie_count_prefix (Count by Prefix)
// Purpose: How many entries start with the prefix: read from pass_count.
// Complexity: O(L).
int trie_count_prefix(const Trie *t, const char *raw) {
    char *prefix = trie_normalise(raw);
    const TrieNode *n = walk(t, prefix, NULL);
    x_free(prefix);
    return n ? n->pass_count : 0;
}

// Function: trie_matched_length
// Purpose: How many characters of the prefix exist as a path.
// Complexity: O(L).
int trie_matched_length(const Trie *t, const char *raw) {
    char *prefix = trie_normalise(raw);
    int matched;
    walk(t, prefix, &matched);
    x_free(prefix);
    return matched;
}

// Function: collect (Depth-First Collection)
// Purpose: Gathers the words below a node, in alphabet order.
// Logic: Pre-order DFS. Adds a character to word before going down and
// removes it afterwards (backtracking). Stops at the limit.
// Complexity: O(41 x nodes explored), plus copying the words found.
static void collect(const TrieNode *n, StrBuf *word, int limit, TrieMatches *out, int *visited) {
    if (out->len >= limit) return;
    ++*visited;
    for (int k = 0; k < n->payloads.len; ++k) {
        if (out->len >= limit) return;
        if (out->len == out->cap) {
            out->cap = out->cap ? out->cap * 2 : 8;
            out->data = x_realloc(out->data, (size_t)out->cap * sizeof *out->data);
        }
        out->data[out->len++] = (TrieMatch){x_strdup(word->data), n->payloads.data[k]};
    }
    for (int i = 0; i < TRIE_ALPHABET && out->len < limit; ++i) {
        if (!n->child[i]) continue;
        sb_putc(word, trie_char(i));
        collect(n->child[i], word, limit, out, visited);
        word->data[--word->len] = '\0';
    }
}

// Function: trie_autocomplete (Autocomplete)
// Purpose: Up to limit words that start with the prefix.
// Logic: walk() to the prefix node, then collect() the words below it.
// Complexity: O(L + nodes explored), stopping at the limit.
TrieMatches trie_autocomplete(const Trie *t, const char *raw, int limit, int *visited) {
    TrieMatches out = {0};
    char *prefix = trie_normalise(raw);
    int matched, seen;
    const TrieNode *n = walk(t, prefix, &matched);
    if (n) {
        seen = matched;
        StrBuf word = {0};
        sb_puts(&word, prefix);
        collect(n, &word, limit, &out, &seen);
        sb_free(&word);
    } else {
        seen = matched + 1; /* the missing child was looked at too */
    }
    if (visited) *visited = seen;
    x_free(prefix);
    return out;
}

// Function: trie_matches_free
// Purpose: Frees the words returned by trie_autocomplete.
void trie_matches_free(TrieMatches *m) {
    for (int i = 0; i < m->len; ++i) x_free(m->data[i].word);
    x_free(m->data);
    *m = (TrieMatches){0};
}
