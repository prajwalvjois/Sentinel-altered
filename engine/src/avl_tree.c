#include "sentinel/avl_tree.h"

#include <string.h>

/* ----------------------------------------------------------------- helpers */
static int height(const AvlNode *n) { return n ? n->height : 0; }
int avl_balance(const AvlNode *n) { return n ? height(n->left) - height(n->right) : 0; }

static void update(AvlNode *n) {
    int l = height(n->left), r = height(n->right);
    n->height = 1 + (l > r ? l : r);
}

static void destroy(AvlNode *n) {
    if (!n) return;
    destroy(n->left);
    destroy(n->right);
    x_free(n);
}

void avl_init(AvlTree *t, size_t key_size, AvlCompare compare, AvlKeyText key_text) {
    *t = (AvlTree){.key_size = key_size, .compare = compare, .key_text = key_text, .op = "insert"};
}

void avl_free(AvlTree *t) {
    destroy(t->root);
    t->root = NULL;
    t->size = 0;
}

int avl_height(const AvlTree *t) { return height(t->root); }

int compare_ints(const void *a, const void *b) {
    int x = *(const int *)a, y = *(const int *)b;
    return (x > y) - (x < y);
}

/* --------------------------------------------------------------- rotations */
void rotation_log_free(RotationLog *log) {
    x_free(log->data);
    *log = (RotationLog){0};
}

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

static AvlNode *rotate_right(AvlTree *t, AvlNode *y) {
    AvlNode *x = y->left;
    ++t->rotations;
    y->left = x->right;
    x->right = y;
    update(y);
    update(x);
    return x;
}

static AvlNode *rotate_left(AvlTree *t, AvlNode *x) {
    AvlNode *y = x->right;
    ++t->rotations;
    x->right = y->left;
    y->left = x;
    update(x);
    update(y);
    return y;
}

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

/* --------------------------------------------------------- insert and erase */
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

bool avl_insert(AvlTree *t, const void *key, int value) {
    bool inserted = false;
    t->op = "insert";
    t->root = insert_at(t, t->root, key, value, &inserted);
    if (inserted) ++t->size;
    return inserted;
}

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

bool avl_erase(AvlTree *t, const void *key) {
    bool erased = false;
    t->op = "erase";
    t->root = erase_at(t, t->root, key, &erased);
    if (erased) --t->size;
    return erased;
}

/* ----------------------------------------------------------------- queries */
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

const int *avl_find(const AvlTree *t, const void *key) {
    int visited;
    const AvlNode *n = locate(t, key, &visited);
    return n ? &n->value : NULL;
}

int avl_search_depth(const AvlTree *t, const void *key) {
    int visited;
    return locate(t, key, &visited) ? visited : -visited;
}

static void inorder_at(const AvlNode *n, AvlVisit fn, void *ctx) {
    if (!n) return;
    inorder_at(n->left, fn, ctx);
    fn(n->key, n->value, ctx);
    inorder_at(n->right, fn, ctx);
}

void avl_inorder(const AvlTree *t, AvlVisit fn, void *ctx) { inorder_at(t->root, fn, ctx); }

static void range_at(const AvlTree *t, const AvlNode *n, const void *lo, const void *hi, AvlVisit fn, void *ctx) {
    if (!n) return;
    int from_lo = t->compare(n->key, lo), from_hi = t->compare(n->key, hi);
    if (from_lo > 0) range_at(t, n->left, lo, hi, fn, ctx);
    if (from_lo >= 0 && from_hi <= 0) fn(n->key, n->value, ctx);
    if (from_hi < 0) range_at(t, n->right, lo, hi, fn, ctx);
}

void avl_range(const AvlTree *t, const void *lo, const void *hi, AvlVisit fn, void *ctx) {
    range_at(t, t->root, lo, hi, fn, ctx);
}

static void first_k_at(const AvlNode *n, int *left, AvlVisit fn, void *ctx) {
    if (!n || *left <= 0) return;
    first_k_at(n->left, left, fn, ctx);
    if (*left <= 0) return;
    fn(n->key, n->value, ctx);
    --*left;
    first_k_at(n->right, left, fn, ctx);
}

void avl_first_k(const AvlTree *t, int k, AvlVisit fn, void *ctx) { first_k_at(t->root, &k, fn, ctx); }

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

bool avl_validate(const AvlTree *t) {
    int h;
    return validate_at(t, t->root, NULL, NULL, &h);
}
