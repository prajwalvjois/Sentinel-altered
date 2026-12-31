// ============================================================
// DATA STRUCTURE: STACK (SINGLY LINKED LIST)
// ============================================================
// Original source: engine/src/linear.c
// Structs from:    engine/include/sentinel/linear.h
// Functions: stack_init, stack_push, stack_pop, stack_top, stack_clear
//
// LIFO stack made of linked nodes; stores elements of any type.
// In Sentinel: iterative DFS and the undo history of the what-if simulator.
// Complexity: push, pop and top O(1); clear O(n). Space O(n).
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
// STACK (SINGLY LINKED LIST): THE IMPLEMENTATION
// ============================================================
// ---- copied from engine/include/sentinel/linear.h
typedef struct StackNode {
    struct StackNode *next;
    _Alignas(max_align_t) unsigned char value[];
} StackNode;

typedef struct {
    StackNode *top;
    size_t size, elem_size;
} LinkedStack;

// ---- copied from engine/src/linear.c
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
