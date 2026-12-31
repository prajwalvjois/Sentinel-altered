// ============================================================
// DSA IN THIS FILE (search for the names in capitals)
//   DATA STRUCTURE: CIRCULAR QUEUE
//   DATA STRUCTURE: STACK (SINGLY LINKED LIST)
//   DATA STRUCTURE: DOUBLY LINKED LIST
// Struct definitions: engine/include/sentinel/linear.h
// ============================================================

#include "sentinel/linear.h"

#include <string.h>

// ============================================================
// DATA STRUCTURE: CIRCULAR QUEUE
// ============================================================
// FIFO queue of ints in an array used as a ring. head is the index of the
// front; the rear is (head + size) % cap, so indices wrap around and
// dequeue never has to shift the elements.
// Used by: BFS (graph.c) and the choke-point search (analysis.c).

/* ----------------------------------------------------------- CircularQueue */
// Function: queue_init (Create Queue)
// Purpose: Allocates the ring buffer; the capacity is at least 2.
// Complexity: O(1).
void queue_init(CircularQueue *q, size_t capacity) {
    *q = (CircularQueue){.cap = capacity < 2 ? 2 : capacity};
    q->data = x_malloc(q->cap * sizeof *q->data);
}

// Function: queue_free (Destroy Queue)
// Purpose: Frees the buffer and resets the queue to empty.
// Complexity: O(1).
void queue_free(CircularQueue *q) {
    x_free(q->data);
    *q = (CircularQueue){0};
}

// Function: queue_grow (Resize)
// Purpose: Doubles the capacity when the ring is full.
// Logic: Copies the elements in queue order, so the front lands at index 0.
// Complexity: O(n), but rare: O(1) amortised per enqueue.
/* Double the buffer, unwrapping the ring so the front moves to index 0. */
static void queue_grow(CircularQueue *q) {
    int *bigger = x_malloc(q->cap * 2 * sizeof *bigger);
    for (size_t i = 0; i < q->size; ++i) bigger[i] = q->data[(q->head + i) % q->cap];
    x_free(q->data);
    q->data = bigger;
    q->cap *= 2;
    q->head = 0;
}

// Function: queue_enqueue (Enqueue)
// Purpose: Adds v at the rear.
// Logic: Grows if full, then writes at (head + size) % cap.
// Complexity: O(1) amortised.
void queue_enqueue(CircularQueue *q, int v) {
    if (q->size == q->cap) queue_grow(q);
    q->data[(q->head + q->size) % q->cap] = v;
    ++q->size;
}

// Function: queue_front (Peek)
// Purpose: Copies the front element without removing it; false if empty.
// Complexity: O(1).
bool queue_front(const CircularQueue *q, int *out) {
    if (q->size == 0) return false;
    *out = q->data[q->head];
    return true;
}

// Function: queue_dequeue (Dequeue)
// Purpose: Removes the front element and returns it through out.
// Logic: Only moves head forward by one, wrapping at the end of the array.
// Complexity: O(1).
bool queue_dequeue(CircularQueue *q, int *out) {
    if (!queue_front(q, out)) return false;
    q->head = (q->head + 1) % q->cap;
    --q->size;
    return true;
}

// ============================================================
// DATA STRUCTURE: STACK (SINGLY LINKED LIST)
// ============================================================
// LIFO stack: top points to the newest node, each next to the one below.
// Generic: a node stores elem_size bytes of any type after its header (a
// C11 flexible array member), so node and value need one allocation.
// Used by: iterative DFS (graph.c), what-if undo history (simulator.c).

/* ------------------------------------------------------------- LinkedStack */
// Function: stack_init (Create Stack)
// Purpose: Empty stack for elements of elem_size bytes.
// Complexity: O(1).
void stack_init(LinkedStack *s, size_t elem_size) { *s = (LinkedStack){.elem_size = elem_size}; }

// Function: stack_push (Push)
// Purpose: Copies value onto the top of the stack.
// Logic: New node -> next = old top; top = new node.
// Complexity: O(1).
void stack_push(LinkedStack *s, const void *value) {
    StackNode *n = x_malloc(sizeof *n + s->elem_size);
    memcpy(n->value, value, s->elem_size);
    n->next = s->top;
    s->top = n;
    ++s->size;
}

// Function: stack_pop (Pop)
// Purpose: Removes the top element, copying it to out unless out is NULL.
// Logic: top = top->next, then the old node is freed. False if empty.
// Complexity: O(1).
bool stack_pop(LinkedStack *s, void *out) {
    StackNode *n = s->top;
    if (!n) return false;
    if (out) memcpy(out, n->value, s->elem_size);
    s->top = n->next;
    x_free(n);
    --s->size;
    return true;
}

// Function: stack_top (Peek)
// Purpose: Pointer to the top value, or NULL if the stack is empty.
// Complexity: O(1).
const void *stack_top(const LinkedStack *s) { return s->top ? s->top->value : NULL; }

// Function: stack_clear (Delete All)
// Purpose: Pops until the stack is empty, which frees every node.
// Complexity: O(n).
void stack_clear(LinkedStack *s) {
    while (stack_pop(s, NULL)) {}
}

// ============================================================
// DATA STRUCTURE: DOUBLY LINKED LIST
// ============================================================
// Every node has prev and next; the list keeps both head and tail:
//     NULL <- [A] <-> [B] <-> [C] -> NULL
// Generic in the same way as the stack.
// Used by: the investigation timeline (engine.c), which is replayed forwards
// and read newest-first (report.c).

/* -------------------------------------------------------- DoublyLinkedList */
// Function: list_init (Create List)
// Purpose: Empty list for elements of elem_size bytes.
// Complexity: O(1).
void list_init(DoublyLinkedList *l, size_t elem_size) { *l = (DoublyLinkedList){.elem_size = elem_size}; }

// Function: list_push_back (Insert at End)
// Purpose: Appends a copy of value.
// Logic: Links the new node after tail. In an empty list it also becomes
// the head.
// Complexity: O(1), because tail is stored.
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

// Function: list_pop_front (Delete from Front)
// Purpose: Removes the first node, copying its value to out if given.
// Logic: head moves to the second node, whose prev becomes NULL. If the list
// is now empty, tail is reset too.
// Complexity: O(1).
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

// Function: list_clear (Delete All)
// Purpose: Removes nodes from the front until the list is empty.
// Complexity: O(n).
void list_clear(DoublyLinkedList *l) {
    while (list_pop_front(l, NULL)) {}
}

// Function: list_at (Traverse to Position)
// Purpose: Value at index i, or NULL if i is out of range.
// Logic: Starts from whichever end is nearer: head forwards through next, or
// tail backwards through prev.
// Complexity: O(min(i, n - i)).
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
