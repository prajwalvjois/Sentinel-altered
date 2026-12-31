// ============================================================
// DSA IN THIS FILE (search for the names in capitals)
//   DATA STRUCTURE: DYNAMIC ARRAY (IntVec)
//   DATA STRUCTURE: GROWABLE STRING BUFFER (StrBuf)
//   ALGORITHM: SPLITMIX64 PSEUDO-RANDOM GENERATOR
// Also: checked memory allocation, used by every data structure.
// Struct definitions: engine/include/sentinel/util.h
// ============================================================

#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L /* clock_gettime */
#endif

#include "sentinel/util.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#endif

// ============================================================
// MEMORY ALLOCATION HELPERS
// ============================================================
// x_malloc / x_calloc / x_realloc never return NULL: running out of memory
// ends the program. g_live_blocks counts blocks not yet freed, which is how
// the tests prove that no data structure leaks memory.

/* ------------------------------------------------------------- allocation */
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

void *x_calloc(size_t count, size_t size) {
    void *p = check(calloc(count ? count : 1, size ? size : 1));
    ++g_live_blocks;
    return p;
}

void *x_realloc(void *p, size_t bytes) {
    if (!p) return x_malloc(bytes);
    return check(realloc(p, bytes ? bytes : 1));
}

char *x_strdup(const char *s) {
    size_t n = strlen(s) + 1;
    return memcpy(x_malloc(n), s, n);
}

void x_free(void *p) {
    if (!p) return;
    --g_live_blocks;
    free(p);
}

long x_live_blocks(void) { return g_live_blocks; }

// ============================================================
// DATA STRUCTURE: DYNAMIC ARRAY (IntVec)
// ============================================================
// Array that grows as needed: len elements used out of cap allocated.
// Used for visit orders, paths and id lists. Space: O(n).

/* ------------------------------------------------------------------ IntVec */
// Function: iv_push (Append)
// Purpose: Adds x at the end.
// Logic: When full, the capacity doubles (8, 16, 32 ...). The copies then add
// up to less than 2n over n pushes, so one push is O(1) on average.
// Complexity: O(1) amortised, O(n) when it grows.
void iv_push(IntVec *v, int x) {
    if (v->len == v->cap) {
        v->cap = v->cap ? v->cap * 2 : 8;
        v->data = x_realloc(v->data, (size_t)v->cap * sizeof *v->data);
    }
    v->data[v->len++] = x;
}

// Function: iv_contains (Linear Search)
// Purpose: Is x in the array?
// Complexity: O(n).
bool iv_contains(const IntVec *v, int x) {
    for (int i = 0; i < v->len; ++i)
        if (v->data[i] == x) return true;
    return false;
}

// Function: iv_reverse (Reverse in Place)
// Purpose: Reverses the order, for example of a path built backwards.
// Logic: Two indices move towards the middle, swapping as they go.
// Complexity: O(n) time, O(1) extra space.
void iv_reverse(IntVec *v) {
    for (int i = 0, j = v->len - 1; i < j; ++i, --j) {
        int t = v->data[i];
        v->data[i] = v->data[j];
        v->data[j] = t;
    }
}

// Function: iv_copy (Deep Copy)
// Purpose: New array with the same elements and its own memory.
// Complexity: O(n).
IntVec iv_copy(const IntVec *v) {
    IntVec c = {0};
    if (v->len) {
        c.data = x_malloc((size_t)v->len * sizeof *c.data);
        memcpy(c.data, v->data, (size_t)v->len * sizeof *c.data);
        c.len = c.cap = v->len;
    }
    return c;
}

// Function: iv_free (Destroy)
// Purpose: Frees the memory and resets the array to empty.
void iv_free(IntVec *v) {
    x_free(v->data);
    *v = (IntVec){0};
}

// ============================================================
// DATA STRUCTURE: GROWABLE STRING BUFFER (StrBuf)
// ============================================================
// The dynamic-array idea applied to text: capacity doubles and the data
// always ends with '\0', so it can be used as a normal C string.

/* ------------------------------------------------------------------ StrBuf */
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

// ============================================================
// ALGORITHM: SPLITMIX64 PSEUDO-RANDOM GENERATOR
// ============================================================

/* -------------------------------------------------------------- SplitMix64 */
// Function: rng_next (Next 64-Bit Number)
// Purpose: Repeatable random numbers: the same seed gives the same network
// on every computer.
// Logic: Adds a fixed odd constant to the state, then mixes the bits with
// shifts, XORs and multiplications.
// Complexity: O(1).
uint64_t rng_next(SplitMix64 *r) {
    uint64_t z = (r->state += 0x9E3779B97F4A7C15ull);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
    return z ^ (z >> 31);
}

// Function: rng_range (Random Integer)
// Purpose: Integer from lo to hi, both included.
int rng_range(SplitMix64 *r, int lo, int hi) { return lo + (int)(rng_next(r) % (uint64_t)(hi - lo + 1)); }

// Function: rng_unit (Random Fraction)
// Purpose: Number in [0, 1), made from the top 53 bits.
double rng_unit(SplitMix64 *r) { return (double)(rng_next(r) >> 11) / 9007199254740992.0; }

/* -------------------------------------------------------------------- misc */
double now_micros(void) {
#ifdef _WIN32
    LARGE_INTEGER freq, count;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&count);
    return (double)count.QuadPart * 1e6 / (double)freq.QuadPart;
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e6 + (double)ts.tv_nsec / 1e3;
#endif
}

double round_tenth(double x) { return round(x * 10) / 10; }

char *x_strf(const char *fmt, ...) {
    StrBuf b = {0};
    va_list ap;
    va_start(ap, fmt);
    sb_vprintf(&b, fmt, ap);
    va_end(ap);
    return b.data ? b.data : x_strdup("");
}
