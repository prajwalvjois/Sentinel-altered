/* trie.h - prefix tree for indicator / hostname autocomplete.
 *
 * Each node has one child slot per supported character (a-z, 0-9, '.', '-',
 * '_', ':', ' ' = 41 slots), so following one character is O(1) and finding
 * the node for a prefix of length L is O(L) however many words are stored.
 * Matching is case-insensitive.
 *
 * A word can carry several payload ids, stored at its terminal node. Every
 * node counts the words passing through it, so "how many indicators start with
 * 10.20." is O(L).
 *
 *   insert / erase ..... O(L)
 *   count_prefix ....... O(L)
 *   autocomplete ....... O(L + nodes explored), stops at the limit */
#ifndef SENTINEL_TRIE_H
#define SENTINEL_TRIE_H

#include "sentinel/util.h"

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

int trie_index(char c); /* -1 if unsupported */
char trie_char(int index);
char *trie_normalise(const char *s); /* lower-cased, unsupported dropped; x_free */

void trie_init(Trie *t);
void trie_free(Trie *t);
bool trie_insert(Trie *t, const char *word, int payload); /* false: pair exists */
bool trie_erase(Trie *t, const char *word, int payload);  /* prunes empty branches */
bool trie_contains(const Trie *t, const char *word);
int trie_count_prefix(const Trie *t, const char *prefix);
int trie_matched_length(const Trie *t, const char *prefix);
/* Up to limit matches in lexicographic order; visited may be NULL. */
TrieMatches trie_autocomplete(const Trie *t, const char *prefix, int limit, int *visited);
void trie_matches_free(TrieMatches *m);

#endif
