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

/* ------------------------------------------------------------------ IntVec */
void iv_push(IntVec *v, int x) {
    if (v->len == v->cap) {
        v->cap = v->cap ? v->cap * 2 : 8;
        v->data = x_realloc(v->data, (size_t)v->cap * sizeof *v->data);
    }
    v->data[v->len++] = x;
}

bool iv_contains(const IntVec *v, int x) {
    for (int i = 0; i < v->len; ++i)
        if (v->data[i] == x) return true;
    return false;
}

void iv_reverse(IntVec *v) {
    for (int i = 0, j = v->len - 1; i < j; ++i, --j) {
        int t = v->data[i];
        v->data[i] = v->data[j];
        v->data[j] = t;
    }
}

IntVec iv_copy(const IntVec *v) {
    IntVec c = {0};
    if (v->len) {
        c.data = x_malloc((size_t)v->len * sizeof *c.data);
        memcpy(c.data, v->data, (size_t)v->len * sizeof *c.data);
        c.len = c.cap = v->len;
    }
    return c;
}

void iv_free(IntVec *v) {
    x_free(v->data);
    *v = (IntVec){0};
}

/* ------------------------------------------------------------------ StrBuf */
static void sb_reserve(StrBuf *b, size_t extra) {
    size_t need = b->len + extra + 1;
    if (need <= b->cap) return;
    size_t cap = b->cap ? b->cap : 64;
    while (cap < need) cap *= 2;
    b->data = x_realloc(b->data, cap);
    b->cap = cap;
}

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

/* -------------------------------------------------------------- SplitMix64 */
uint64_t rng_next(SplitMix64 *r) {
    uint64_t z = (r->state += 0x9E3779B97F4A7C15ull);
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
    return z ^ (z >> 31);
}

int rng_range(SplitMix64 *r, int lo, int hi) { return lo + (int)(rng_next(r) % (uint64_t)(hi - lo + 1)); }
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
