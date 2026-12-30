/* linear.h - linear data structures used by the engine.
 *
 *   CircularQueue     array-backed ring buffer of ints. The BFS frontier.
 *   LinkedStack       singly linked stack. Iterative DFS and the What-If
 *                     "undo intervention" history.
 *   DoublyLinkedList  the investigation timeline, so the replay UI can walk
 *                     forwards and backwards in O(1).
 *
 * The stack and list are generic: they copy elem_size bytes per element, the
 * usual C way to write a container that works for any type. */
#ifndef SENTINEL_LINEAR_H
#define SENTINEL_LINEAR_H

#include "sentinel/util.h"

#include <stddef.h>

/* ----------------------------------------------------------- CircularQueue
 * enqueue / dequeue / front: O(1) amortised (O(n) only when it grows). */
typedef struct {
    int *data;
    size_t cap, head, size;
} CircularQueue;

void queue_init(CircularQueue *q, size_t capacity);
void queue_free(CircularQueue *q);
void queue_enqueue(CircularQueue *q, int v);
bool queue_dequeue(CircularQueue *q, int *out); /* false if empty */
bool queue_front(const CircularQueue *q, int *out);

/* ------------------------------------------------------------- LinkedStack
 * push / pop / top: O(1). */
typedef struct StackNode {
    struct StackNode *next;
    _Alignas(max_align_t) unsigned char value[];
} StackNode;

typedef struct {
    StackNode *top;
    size_t size, elem_size;
} LinkedStack;

void stack_init(LinkedStack *s, size_t elem_size);
void stack_clear(LinkedStack *s);
void stack_push(LinkedStack *s, const void *value);
bool stack_pop(LinkedStack *s, void *out); /* false if empty */
const void *stack_top(const LinkedStack *s); /* NULL if empty */

/* -------------------------------------------------------- DoublyLinkedList
 * push_back / pop_front: O(1). One step either way: O(1).
 * at(i) walks from the nearer end: O(min(i, n - i)). */
typedef struct ListNode {
    struct ListNode *prev, *next;
    _Alignas(max_align_t) unsigned char value[];
} ListNode;

typedef struct {
    ListNode *head, *tail;
    size_t size, elem_size;
} DoublyLinkedList;

void list_init(DoublyLinkedList *l, size_t elem_size);
void list_clear(DoublyLinkedList *l);
void list_push_back(DoublyLinkedList *l, const void *value);
bool list_pop_front(DoublyLinkedList *l, void *out); /* out may be NULL */
const void *list_at(const DoublyLinkedList *l, size_t i); /* NULL if out of range */

#endif
