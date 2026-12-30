#include "sentinel/linear.h"

#include <string.h>

/* ----------------------------------------------------------- CircularQueue */
void queue_init(CircularQueue *q, size_t capacity) {
    *q = (CircularQueue){.cap = capacity < 2 ? 2 : capacity};
    q->data = x_malloc(q->cap * sizeof *q->data);
}

void queue_free(CircularQueue *q) {
    x_free(q->data);
    *q = (CircularQueue){0};
}

/* Double the buffer, unwrapping the ring so the front moves to index 0. */
static void queue_grow(CircularQueue *q) {
    int *bigger = x_malloc(q->cap * 2 * sizeof *bigger);
    for (size_t i = 0; i < q->size; ++i) bigger[i] = q->data[(q->head + i) % q->cap];
    x_free(q->data);
    q->data = bigger;
    q->cap *= 2;
    q->head = 0;
}

void queue_enqueue(CircularQueue *q, int v) {
    if (q->size == q->cap) queue_grow(q);
    q->data[(q->head + q->size) % q->cap] = v;
    ++q->size;
}

bool queue_front(const CircularQueue *q, int *out) {
    if (q->size == 0) return false;
    *out = q->data[q->head];
    return true;
}

bool queue_dequeue(CircularQueue *q, int *out) {
    if (!queue_front(q, out)) return false;
    q->head = (q->head + 1) % q->cap;
    --q->size;
    return true;
}

/* ------------------------------------------------------------- LinkedStack */
void stack_init(LinkedStack *s, size_t elem_size) { *s = (LinkedStack){.elem_size = elem_size}; }

void stack_push(LinkedStack *s, const void *value) {
    StackNode *n = x_malloc(sizeof *n + s->elem_size);
    memcpy(n->value, value, s->elem_size);
    n->next = s->top;
    s->top = n;
    ++s->size;
}

bool stack_pop(LinkedStack *s, void *out) {
    StackNode *n = s->top;
    if (!n) return false;
    if (out) memcpy(out, n->value, s->elem_size);
    s->top = n->next;
    x_free(n);
    --s->size;
    return true;
}

const void *stack_top(const LinkedStack *s) { return s->top ? s->top->value : NULL; }

void stack_clear(LinkedStack *s) {
    while (stack_pop(s, NULL)) {}
}

/* -------------------------------------------------------- DoublyLinkedList */
void list_init(DoublyLinkedList *l, size_t elem_size) { *l = (DoublyLinkedList){.elem_size = elem_size}; }

void list_push_back(DoublyLinkedList *l, const void *value) {
    ListNode *n = x_malloc(sizeof *n + l->elem_size);
    memcpy(n->value, value, l->elem_size);
    n->next = NULL;
    n->prev = l->tail;
    if (l->tail) l->tail->next = n;
    else l->head = n;
    l->tail = n;
    ++l->size;
}

bool list_pop_front(DoublyLinkedList *l, void *out) {
    ListNode *n = l->head;
    if (!n) return false;
    if (out) memcpy(out, n->value, l->elem_size);
    l->head = n->next;
    if (l->head) l->head->prev = NULL;
    else l->tail = NULL;
    x_free(n);
    --l->size;
    return true;
}

void list_clear(DoublyLinkedList *l) {
    while (list_pop_front(l, NULL)) {}
}

const void *list_at(const DoublyLinkedList *l, size_t i) {
    if (i >= l->size) return NULL;
    const ListNode *n;
    if (i < l->size / 2) {
        n = l->head;
        while (i--) n = n->next;
    } else {
        n = l->tail;
        for (size_t k = l->size - 1; k > i; --k) n = n->prev;
    }
    return n->value;
}
