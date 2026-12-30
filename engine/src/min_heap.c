#include "sentinel/min_heap.h"

/* ----------------------------------------------------------------- storage */
static void ensure_handle(MinHeap *h, int handle) {
    if (handle < h->handle_cap) return;
    int cap = h->handle_cap < 16 ? 16 : h->handle_cap;
    while (cap <= handle) cap *= 2;
    h->pos = x_realloc(h->pos, (size_t)cap * sizeof *h->pos);
    h->key = x_realloc(h->key, (size_t)cap * sizeof *h->key);
    for (int i = h->handle_cap; i < cap; ++i) {
        h->pos[i] = -1;
        h->key[i] = 0;
    }
    h->handle_cap = cap;
}

void heap_init(MinHeap *h, int handle_capacity) {
    *h = (MinHeap){0};
    ensure_handle(h, handle_capacity - 1);
}

void heap_free(MinHeap *h) {
    x_free(h->heap);
    x_free(h->pos);
    x_free(h->key);
    *h = (MinHeap){0};
}

void heap_clear(MinHeap *h) {
    for (int i = 0; i < h->size; ++i) h->pos[h->heap[i]] = -1;
    h->size = 0;
}

/* Append without restoring the heap order. */
static bool append(MinHeap *h, int handle, double key) {
    if (handle < 0) return false;
    ensure_handle(h, handle);
    if (h->pos[handle] >= 0) return false;
    if (h->size == h->heap_cap) {
        h->heap_cap = h->heap_cap ? h->heap_cap * 2 : 16;
        h->heap = x_realloc(h->heap, (size_t)h->heap_cap * sizeof *h->heap);
    }
    h->heap[h->size] = handle;
    h->pos[handle] = h->size;
    h->key[handle] = key;
    ++h->size;
    return true;
}

/* ---------------------------------------------------------- order and moves */
static bool less(MinHeap *h, int a, int b) {
    ++h->comparisons;
    if (h->key[a] != h->key[b]) return h->key[a] < h->key[b];
    return a < b; /* deterministic tie-break */
}

static void swap_at(MinHeap *h, int i, int j) {
    if (i == j) return;
    ++h->swaps;
    if (h->move_log) {
        iv_push(h->move_log, i);
        iv_push(h->move_log, j);
    }
    int a = h->heap[i], b = h->heap[j];
    h->heap[i] = b;
    h->heap[j] = a;
    h->pos[b] = i;
    h->pos[a] = j;
}

static void sift_up(MinHeap *h, int i) {
    while (i > 0) {
        int parent = (i - 1) / 2;
        if (!less(h, h->heap[i], h->heap[parent])) break;
        swap_at(h, i, parent);
        i = parent;
    }
}

static void sift_down(MinHeap *h, int i) {
    while (true) {
        int left = 2 * i + 1, right = left + 1, best = i;
        if (left < h->size && less(h, h->heap[left], h->heap[best])) best = left;
        if (right < h->size && less(h, h->heap[right], h->heap[best])) best = right;
        if (best == i) break;
        swap_at(h, i, best);
        i = best;
    }
}

/* -------------------------------------------------------------- operations */
bool heap_contains(const MinHeap *h, int handle) {
    return handle >= 0 && handle < h->handle_cap && h->pos[handle] >= 0;
}

bool heap_push(MinHeap *h, int handle, double key) {
    if (!append(h, handle, key)) return false;
    sift_up(h, h->size - 1);
    return true;
}

int heap_top(const MinHeap *h) { return h->size ? h->heap[0] : -1; }

int heap_pop(MinHeap *h) {
    if (h->size == 0) return -1;
    int handle = h->heap[0];
    swap_at(h, 0, h->size - 1);
    --h->size;
    h->pos[handle] = -1;
    if (h->size > 0) sift_down(h, 0);
    return handle;
}

bool heap_update_key(MinHeap *h, int handle, double key) {
    if (!heap_contains(h, handle)) return false;
    double old = h->key[handle];
    h->key[handle] = key;
    if (key < old) sift_up(h, h->pos[handle]);
    else sift_down(h, h->pos[handle]);
    return true;
}

/* Move the last element into the hole, then restore the order around it. */
bool heap_remove(MinHeap *h, int handle) {
    if (!heap_contains(h, handle)) return false;
    int i = h->pos[handle];
    swap_at(h, i, h->size - 1);
    --h->size;
    h->pos[handle] = -1;
    if (i < h->size) {
        int moved = h->heap[i];
        sift_up(h, i);
        sift_down(h, h->pos[moved]);
    }
    return true;
}

bool heap_build(MinHeap *h, const int *handles, const double *keys, int n) {
    heap_clear(h);
    for (int i = 0; i < n; ++i)
        if (!append(h, handles[i], keys[i])) return false;
    for (int i = h->size / 2 - 1; i >= 0; --i) sift_down(h, i);
    return true;
}
