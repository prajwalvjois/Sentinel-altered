// ============================================================
// DATA STRUCTURE: AVL TREE (SELF-BALANCING BINARY SEARCH TREE)
// ============================================================
// Original source: engine/src/avl_tree.c
// Structs from:    engine/include/sentinel/avl_tree.h
// Functions: height, avl_balance, update, destroy, avl_init, avl_free,
//            avl_height, compare_ints, rotation_log_free, log_rotation,
//            rotate_right, rotate_left, rebalance, insert_at, avl_insert,
//            erase_at, avl_erase, locate, avl_find, avl_search_depth,
//            inorder_at, avl_inorder, range_at, avl_range, first_k_at,
//            avl_first_k, validate_at, avl_validate
//
// A binary search tree that keeps itself balanced with LL, RR, LR and RL
// rotations.
// In Sentinel: the device-risk index and the CVSS severity index.
// Complexity: insert, erase and find O(log n); in-order traversal O(n); range
// query and top-k O(log n + k). Space O(n).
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

void *x_realloc(void *p, size_t bytes) {
    if (!p) return x_malloc(bytes);
    return check(realloc(p, bytes ? bytes : 1));
}

void x_free(void *p) {
    if (!p) return;
    --g_live_blocks;
    free(p);
}

// ============================================================
// AVL TREE (SELF-BALANCING BINARY SEARCH TREE): THE IMPLEMENTATION
// ============================================================
// ---- copied from engine/include/sentinel/avl_tree.h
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

typedef struct {
    AvlNode *root;
    size_t size, key_size;
    AvlCompare compare;
    AvlKeyText key_text; /* optional: readable keys for the rotation log */
    RotationLog *log;    /* optional */
    long long rotations; /* single rotations performed (a double = 2) */
    const char *op;
} AvlTree;

// ---- copied from engine/src/avl_tree.c
// Function: height
// Purpose: Stored height of a node; an empty subtree has height 0.
// Complexity: O(1).
static int height(const AvlNode *n) { return n ? n->height : 0; }

// Function: avl_balance (Balance Factor)
// Purpose: height(left) - height(right). Above 1: too heavy on the left;
// below -1: too heavy on the right.
// Complexity: O(1).
int avl_balance(const AvlNode *n) { return n ? height(n->left) - height(n->right) : 0; }

// Function: update (Recompute Height)
// Purpose: height = 1 + the taller child. Called after a child changes.
// Complexity: O(1).
static void update(AvlNode *n) {
    int l = height(n->left), r = height(n->right);
    n->height = 1 + (l > r ? l : r);
}

// Function: destroy (Delete All Nodes)
// Purpose: Frees a subtree in post-order: both children before the node.
// Complexity: O(n).
static void destroy(AvlNode *n) {
    if (!n) return;
    destroy(n->left);
    destroy(n->right);
    x_free(n);
}

// Function: avl_init (Create Tree)
// Purpose: Empty tree with the given key size and comparison function.
// Complexity: O(1).
void avl_init(AvlTree *t, size_t key_size, AvlCompare compare, AvlKeyText key_text) {
    *t = (AvlTree){.key_size = key_size, .compare = compare, .key_text = key_text, .op = "insert"};
}

// Function: avl_free (Destroy Tree)
// Purpose: Frees all nodes; the tree can be used again afterwards.
// Complexity: O(n).
void avl_free(AvlTree *t) {
    destroy(t->root);
    t->root = NULL;
    t->size = 0;
}

// Function: avl_height
// Purpose: Height of the whole tree (0 if empty).
// Complexity: O(1).
int avl_height(const AvlTree *t) { return height(t->root); }

// Function: compare_ints (Comparison Function)
// Purpose: Orders ints as negative / 0 / positive. It subtracts two
// comparisons, not x - y, which could overflow.
int compare_ints(const void *a, const void *b) {
    int x = *(const int *)a, y = *(const int *)b;
    return (x > y) - (x < y);
}

// Function: rotation_log_free
// Purpose: Frees the list of recorded rotations.
void rotation_log_free(RotationLog *log) {
    x_free(log->data);
    *log = (RotationLog){0};
}

// Function: log_rotation
// Purpose: Records the case (LL, RR, LR, RL) and the unbalanced node, so the
// UI can explain it. It does not affect the tree.
static void log_rotation(AvlTree *t, const char *kind, const AvlNode *n) {
    if (!t->log) return;
    RotationLog *log = t->log;
    if (log->len == log->cap) {
        log->cap = log->cap ? log->cap * 2 : 8;
        log->data = x_realloc(log->data, (size_t)log->cap * sizeof *log->data);
    }
    AvlRotation *r = &log->data[log->len++];
    *r = (AvlRotation){.kind = kind, .during = t->op};
    if (t->key_text) t->key_text(n->key, r->pivot, sizeof r->pivot);
}

// Function: rotate_right (Right Rotation)
// Purpose: Repairs a left-heavy node y; its left child x becomes the root.
//       before:  y with children (x, C), x with children (A, B)
//       after:   x with children (A, y), y with children (B, C)
//       in-order before and after:  A  x  B  y  C
// Logic: B (keys between x and y) moves from x's right to y's left. The
// height of y is updated first, because y is now below x.
// Complexity: O(1).
static AvlNode *rotate_right(AvlTree *t, AvlNode *y) {
    AvlNode *x = y->left;
    ++t->rotations;
    y->left = x->right;
    x->right = y;
    update(y);
    update(x);
    return x;
}

// Function: rotate_left (Left Rotation)
// Purpose: Mirror image: repairs a right-heavy node x; its right child y
// becomes the root and y's left subtree moves to x's right.
// Complexity: O(1).
static AvlNode *rotate_left(AvlTree *t, AvlNode *x) {
    AvlNode *y = x->right;
    ++t->rotations;
    x->right = y->left;
    y->left = x;
    update(x);
    update(y);
    return y;
}

// Function: rebalance (Restore the AVL Rule at One Node)
// Purpose: Updates the height and rotates if the balance factor is +2 or -2.
// Logic: LL: left child is left-heavy or even    -> right rotation
//        LR: left child is right-heavy           -> left on child, then right
//        RR: right child is right-heavy or even  -> left rotation
//        RL: right child is left-heavy           -> right on child, then left
// Returns the new root of the subtree. Complexity: O(1).
static AvlNode *rebalance(AvlTree *t, AvlNode *n) {
    update(n);
    int b = avl_balance(n);
    if (b > 1) {
        bool single = avl_balance(n->left) >= 0;
        log_rotation(t, single ? "LL" : "LR", n);
        if (!single) n->left = rotate_left(t, n->left);
        return rotate_right(t, n);
    }
    if (b < -1) {
        bool single = avl_balance(n->right) <= 0;
        log_rotation(t, single ? "RR" : "RL", n);
        if (!single) n->right = rotate_right(t, n->right);
        return rotate_left(t, n);
    }
    return n;
}

// Function: insert_at (Recursive Insert)
// Purpose: Inserts key into the subtree n and returns its new root.
// Logic: Compares and goes left or right like a BST; at NULL it creates a
// leaf. An equal key only updates the value. While the recursion returns,
// every ancestor is rebalanced.
// Complexity: O(log n) time, O(log n) recursion depth.
static AvlNode *insert_at(AvlTree *t, AvlNode *n, const void *key, int value, bool *inserted) {
    if (!n) {
        AvlNode *leaf = x_malloc(sizeof *leaf + t->key_size);
        leaf->left = leaf->right = NULL;
        leaf->height = 1;
        leaf->value = value;
        memcpy(leaf->key, key, t->key_size);
        *inserted = true;
        return leaf;
    }
    int c = t->compare(key, n->key);
    if (c < 0) {
        n->left = insert_at(t, n->left, key, value, inserted);
    } else if (c > 0) {
        n->right = insert_at(t, n->right, key, value, inserted);
    } else {
        n->value = value;
        return n;
    }
    return rebalance(t, n);
}

// Function: avl_insert (Insert)
// Purpose: Public insert. True if a node was added, false if the key was
// already there and its value was replaced.
// Complexity: O(log n).
bool avl_insert(AvlTree *t, const void *key, int value) {
    bool inserted = false;
    t->op = "insert";
    t->root = insert_at(t, t->root, key, value, &inserted);
    if (inserted) ++t->size;
    return inserted;
}

// Function: erase_at (Recursive Delete)
// Purpose: Deletes key from the subtree n and returns its new root.
// Logic: Three cases once the node is found:
//          no child    -> remove the node
//          one child   -> the child takes its place
//          two children-> copy the in-order successor (smallest key of the
//                         right subtree) here, then delete the successor
// Every ancestor is rebalanced on the way back up.
// Complexity: O(log n).
static AvlNode *erase_at(AvlTree *t, AvlNode *n, const void *key, bool *erased) {
    if (!n) return NULL;
    int c = t->compare(key, n->key);
    if (c < 0) {
        n->left = erase_at(t, n->left, key, erased);
    } else if (c > 0) {
        n->right = erase_at(t, n->right, key, erased);
    } else {
        *erased = true;
        if (!n->left || !n->right) {
            AvlNode *child = n->left ? n->left : n->right;
            x_free(n);
            return child; /* may be NULL */
        }
        /* Two children: copy the in-order successor here, then delete it below. */
        const AvlNode *s = n->right;
        while (s->left) s = s->left;
        memcpy(n->key, s->key, t->key_size);
        n->value = s->value;
        bool dummy = false;
        n->right = erase_at(t, n->right, n->key, &dummy);
    }
    return rebalance(t, n);
}

// Function: avl_erase (Delete)
// Purpose: Public delete. False if the key was not present.
// Complexity: O(log n).
bool avl_erase(AvlTree *t, const void *key) {
    bool erased = false;
    t->op = "erase";
    t->root = erase_at(t, t->root, key, &erased);
    if (erased) --t->size;
    return erased;
}

// Function: locate (Iterative Search)
// Purpose: Finds the node with key, counting the nodes visited.
// Logic: One comparison per level: smaller goes left, larger goes right.
// Complexity: O(log n).
static const AvlNode *locate(const AvlTree *t, const void *key, int *visited) {
    const AvlNode *n = t->root;
    *visited = 0;
    while (n) {
        ++*visited;
        int c = t->compare(key, n->key);
        if (c == 0) break;
        n = c < 0 ? n->left : n->right;
    }
    return n;
}

// Function: avl_find (Search)
// Purpose: Pointer to the value stored with key, or NULL.
// Complexity: O(log n).
const int *avl_find(const AvlTree *t, const void *key) {
    int visited;
    const AvlNode *n = locate(t, key, &visited);
    return n ? &n->value : NULL;
}

// Function: avl_search_depth
// Purpose: Nodes visited by the search; negative if the key is absent.
// Complexity: O(log n).
int avl_search_depth(const AvlTree *t, const void *key) {
    int visited;
    return locate(t, key, &visited) ? visited : -visited;
}

// Function: inorder_at (Recursive In-Order Traversal)
// Purpose: Left subtree, node, right subtree: visits the keys in order.
// Complexity: O(n) time, O(log n) recursion depth.
static void inorder_at(const AvlNode *n, AvlVisit fn, void *ctx) {
    if (!n) return;
    inorder_at(n->left, fn, ctx);
    fn(n->key, n->value, ctx);
    inorder_at(n->right, fn, ctx);
}

// Function: avl_inorder (In-Order Traversal)
// Purpose: Calls fn for every key in sorted order.
// Complexity: O(n).
void avl_inorder(const AvlTree *t, AvlVisit fn, void *ctx) { inorder_at(t->root, fn, ctx); }

// Function: range_at (Recursive Range Search)
// Purpose: Visits, in order, only the keys between lo and hi.
// Logic: Goes left only if the node is above lo and right only if it is below
// hi, so subtrees outside the range are never entered.
// Complexity: O(log n + k) for k results.
static void range_at(const AvlTree *t, const AvlNode *n, const void *lo, const void *hi, AvlVisit fn, void *ctx) {
    if (!n) return;
    int from_lo = t->compare(n->key, lo), from_hi = t->compare(n->key, hi);
    if (from_lo > 0) range_at(t, n->left, lo, hi, fn, ctx);
    if (from_lo >= 0 && from_hi <= 0) fn(n->key, n->value, ctx);
    if (from_hi < 0) range_at(t, n->right, lo, hi, fn, ctx);
}

// Function: avl_range (Range Query)
// Purpose: Public range query, for example "CVSS from 7.0 to 10.0".
// Complexity: O(log n + k).
void avl_range(const AvlTree *t, const void *lo, const void *hi, AvlVisit fn, void *ctx) {
    range_at(t, t->root, lo, hi, fn, ctx);
}

// Function: first_k_at (Early-Stopping In-Order Traversal)
// Purpose: In-order walk that stops once *left reaches 0.
// Complexity: O(log n + k).
static void first_k_at(const AvlNode *n, int *left, AvlVisit fn, void *ctx) {
    if (!n || *left <= 0) return;
    first_k_at(n->left, left, fn, ctx);
    if (*left <= 0) return;
    fn(n->key, n->value, ctx);
    --*left;
    first_k_at(n->right, left, fn, ctx);
}

// Function: avl_first_k (Top-K Query)
// Purpose: The k smallest keys. The risk index sorts the highest score
// first, so this gives the k most dangerous devices.
// Complexity: O(log n + k).
void avl_first_k(const AvlTree *t, int k, AvlVisit fn, void *ctx) { first_k_at(t->root, &k, fn, ctx); }

// Function: validate_at (Recursive Check)
// Purpose: Checks BST order, stored heights and balance factors.
// Logic: lo and hi are the limits inherited from the ancestors; comparing a
// node with its parent alone would miss errors deeper down.
// Complexity: O(n).
static bool validate_at(const AvlTree *t, const AvlNode *n, const void *lo, const void *hi, int *h) {
    *h = 0;
    if (!n) return true;
    if (lo && t->compare(lo, n->key) >= 0) return false;
    if (hi && t->compare(n->key, hi) >= 0) return false;
    int l, r;
    if (!validate_at(t, n->left, lo, n->key, &l) || !validate_at(t, n->right, n->key, hi, &r)) return false;
    *h = 1 + (l > r ? l : r);
    return *h == n->height && l - r >= -1 && l - r <= 1;
}

// Function: avl_validate (Is This a Correct AVL Tree?)
// Purpose: Public check, used by the tests and the DSA Lab.
// Complexity: O(n).
bool avl_validate(const AvlTree *t) {
    int h;
    return validate_at(t, t->root, NULL, NULL, &h);
}
