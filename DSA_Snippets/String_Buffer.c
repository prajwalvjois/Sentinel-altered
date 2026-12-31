// ============================================================
// DATA STRUCTURE: GROWABLE STRING BUFFER
// ============================================================
// Original source: engine/src/util.c
// Structs from:    engine/include/sentinel/util.h
// Functions: sb_reserve, sb_write, sb_putc, sb_puts, sb_vprintf,
//            sb_printf, sb_free
//
// A dynamic array of characters that always ends with '\0'.
// In Sentinel: builds JSON text and the words found by the trie.
// Complexity: appending n characters O(n) amortised. Space O(length).
//
// The code below is copied unchanged from the project; only comments and
// the layout around it differ.

#include <stdarg.h>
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
// GROWABLE STRING BUFFER: THE IMPLEMENTATION
// ============================================================
// ---- copied from engine/include/sentinel/util.h
typedef struct {
    char *data;
    size_t len, cap;
} StrBuf;

// ---- copied from engine/src/util.c
// Function: sb_reserve (Grow)
// Purpose: Makes room for extra more characters plus the '\0'.
// Complexity: O(1) amortised per character.
static void sb_reserve(StrBuf *b, size_t extra) {
    size_t need = b->len + extra + 1;
    if (need <= b->cap) return;
    size_t cap = b->cap ? b->cap : 64;
    while (cap < need) cap *= 2;
    b->data = x_realloc(b->data, cap);
    b->cap = cap;
}

// Function: sb_write (Append Characters)
// Purpose: Appends n characters and ends the string again.
// Complexity: O(n) amortised.
void sb_write(StrBuf *b, const char *s, size_t n) {
    sb_reserve(b, n);
    if (n) memcpy(b->data + b->len, s, n);
    b->len += n;
    b->data[b->len] = '\0';
}

void sb_putc(StrBuf *b, char c) { sb_write(b, &c, 1); }
void sb_puts(StrBuf *b, const char *s) { sb_write(b, s, strlen(s)); }

void sb_vprintf(StrBuf *b, const char *fmt, va_list ap) {
    va_list measure;
    va_copy(measure, ap);
    int n = vsnprintf(NULL, 0, fmt, measure);
    va_end(measure);
    if (n < 0) return;
    sb_reserve(b, (size_t)n);
    vsnprintf(b->data + b->len, (size_t)n + 1, fmt, ap);
    b->len += (size_t)n;
}

void sb_printf(StrBuf *b, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    sb_vprintf(b, fmt, ap);
    va_end(ap);
}

void sb_free(StrBuf *b) {
    x_free(b->data);
    *b = (StrBuf){0};
}
