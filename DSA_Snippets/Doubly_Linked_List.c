// ============================================================
// DATA STRUCTURE: DOUBLY LINKED LIST
// ============================================================
// Original source: engine/src/linear.c
// Structs from:    engine/include/sentinel/linear.h
// Functions: list_init, list_push_back, list_pop_front, list_clear,
//            list_at
//
// Nodes linked in both directions, with head and tail pointers.
// In Sentinel: the investigation timeline.
// Complexity: append and remove-first O(1); access by position
// O(min(i, n - i)); clear O(n). Space O(n).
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

void x_free(void *p) {
    if (!p) return;
    --g_live_blocks;
    free(p);
}

// ============================================================
// DOUBLY LINKED LIST: THE IMPLEMENTATION
// ============================================================
// ---- copied from engine/include/sentinel/linear.h
typedef struct ListNode {
    struct ListNode *prev, *next;
    _Alignas(max_align_t) unsigned char value[];
} ListNode;

typedef struct {
    ListNode *head, *tail;
    size_t size, elem_size;
} DoublyLinkedList;

// ---- copied from engine/src/linear.c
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
