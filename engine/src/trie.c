#include "sentinel/trie.h"

#include <string.h>

/* ---------------------------------------------------------------- alphabet */
static const char k_alphabet[TRIE_ALPHABET + 1] = "abcdefghijklmnopqrstuvwxyz0123456789.-_: ";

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

char trie_char(int index) { return k_alphabet[index]; }

char *trie_normalise(const char *s) {
    char *out = x_malloc(strlen(s) + 1), *w = out;
    for (; *s; ++s) {
        int i = trie_index(*s);
        if (i >= 0) *w++ = trie_char(i);
    }
    *w = '\0';
    return out;
}

/* ------------------------------------------------------------------- nodes */
static void destroy(Trie *t, TrieNode *n) {
    if (!n) return;
    for (int i = 0; i < TRIE_ALPHABET; ++i) destroy(t, n->child[i]);
    iv_free(&n->payloads);
    x_free(n);
    --t->nodes;
}

void trie_init(Trie *t) { *t = (Trie){.root = x_calloc(1, sizeof(TrieNode)), .nodes = 1}; }

void trie_free(Trie *t) {
    destroy(t, t->root);
    *t = (Trie){0};
}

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

bool trie_erase(Trie *t, const char *raw, int payload) {
    char *word = trie_normalise(raw);
    bool removed = *word && erase_at(t, t->root, word, payload);
    if (removed) --t->words;
    x_free(word);
    return removed;
}

/* ----------------------------------------------------------------- queries */
bool trie_contains(const Trie *t, const char *raw) {
    char *word = trie_normalise(raw);
    const TrieNode *n = walk(t, word, NULL);
    x_free(word);
    return n && n->payloads.len > 0;
}

int trie_count_prefix(const Trie *t, const char *raw) {
    char *prefix = trie_normalise(raw);
    const TrieNode *n = walk(t, prefix, NULL);
    x_free(prefix);
    return n ? n->pass_count : 0;
}

int trie_matched_length(const Trie *t, const char *raw) {
    char *prefix = trie_normalise(raw);
    int matched;
    walk(t, prefix, &matched);
    x_free(prefix);
    return matched;
}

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

void trie_matches_free(TrieMatches *m) {
    for (int i = 0; i < m->len; ++i) x_free(m->data[i].word);
    x_free(m->data);
    *m = (TrieMatches){0};
}
