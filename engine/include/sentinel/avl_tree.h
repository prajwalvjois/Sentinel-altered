/* avl_tree.h - a self-balancing binary search tree (Adelson-Velsky & Landis).
 *
 * Sentinel keeps two AVL indexes:
 *   the device RISK index              key = (risk score descending, device id)
 *   the vulnerability SEVERITY index   key = (CVSS descending, record id)
 * An in-order walk lists "most dangerous first" in O(n), the top k in
 * O(log n + k), and a score band is a range query in O(log n + k).
 *
 * The balance factor bf(n) = height(left) - height(right) must stay in
 * {-1, 0, 1}. After every insert or erase we walk back up the path and repair
 * any node with |bf| = 2 using one of four cases:
 *   LL -> single right rotation
 *   RR -> single left rotation
 *   LR -> left rotation on the child, then right rotation
 *   RL -> right rotation on the child, then left rotation
 * so the height is O(log n) and insert / erase / find are O(log n).
 *
 * Generic over the key: keys are key_size bytes, copied into the node, and
 * ordered by a comparison function in the style of qsort. */
#ifndef SENTINEL_AVL_TREE_H
#define SENTINEL_AVL_TREE_H

#include "sentinel/util.h"

typedef int (*AvlCompare)(const void *a, const void *b);
typedef void (*AvlKeyText)(const void *key, char *buf, size_t size);
typedef void (*AvlVisit)(const void *key, int value, void *ctx);

typedef struct AvlNode {
    struct AvlNode *left, *right;
    int height;
    int value;
    _Alignas(max_align_t) unsigned char key[];
} AvlNode;

typedef struct {
    const char *kind;   /* "LL", "RR", "LR" or "RL" */
    const char *during; /* "insert" or "erase" */
    char pivot[96];     /* printable key of the node that was out of balance */
} AvlRotation;

typedef struct {
    AvlRotation *data;
    int len, cap;
} RotationLog;

void rotation_log_free(RotationLog *log);

typedef struct {
    AvlNode *root;
    size_t size, key_size;
    AvlCompare compare;
    AvlKeyText key_text; /* optional: readable keys for the rotation log */
    RotationLog *log;    /* optional */
    long long rotations; /* single rotations performed (a double = 2) */
    const char *op;
} AvlTree;

void avl_init(AvlTree *t, size_t key_size, AvlCompare compare, AvlKeyText key_text);
void avl_free(AvlTree *t);
bool avl_insert(AvlTree *t, const void *key, int value); /* false: value replaced */
bool avl_erase(AvlTree *t, const void *key);             /* false: not present */
const int *avl_find(const AvlTree *t, const void *key);  /* NULL: not present */
/* Nodes visited while searching; negative if the key is absent. */
int avl_search_depth(const AvlTree *t, const void *key);
int avl_height(const AvlTree *t);
int avl_balance(const AvlNode *n);

void avl_inorder(const AvlTree *t, AvlVisit fn, void *ctx);
/* Keys in [lo, hi] in order, skipping subtrees that cannot contain them. */
void avl_range(const AvlTree *t, const void *lo, const void *hi, AvlVisit fn, void *ctx);
void avl_first_k(const AvlTree *t, int k, AvlVisit fn, void *ctx);

/* Checks ordering, stored heights and |bf| <= 1. Used by the unit tests. */
bool avl_validate(const AvlTree *t);

int compare_ints(const void *a, const void *b);

#endif
