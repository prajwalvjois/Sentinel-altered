/* util.h - small shared helpers: checked allocation, growable int array and
 * string buffer, a deterministic PRNG and a microsecond clock.
 *
 * Every allocation in the engine goes through x_malloc / x_free, which keep a
 * count of live blocks. The unit tests use it to prove nothing leaks. */
#ifndef SENTINEL_UTIL_H
#define SENTINEL_UTIL_H

#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#if defined(__GNUC__) || defined(__clang__)
#define PRINTF_LIKE(f, a) __attribute__((format(printf, f, a)))
#else
#define PRINTF_LIKE(f, a)
#endif

/* ------------------------------------------------------------- allocation
 * These never return NULL: running out of memory ends the program. */
void *x_malloc(size_t bytes);
void *x_calloc(size_t count, size_t size);
void *x_realloc(void *p, size_t bytes);
char *x_strdup(const char *s);
void x_free(void *p);
long x_live_blocks(void);

/* printf into a new heap string; free with x_free. */
char *x_strf(const char *fmt, ...) PRINTF_LIKE(1, 2);

/* Make room for one more element in a (ptr, len, cap) dynamic array. */
#define ENSURE_ROOM(ptr, len, cap)                                   \
    do {                                                             \
        if ((len) == (cap)) {                                        \
            (cap) = (cap) ? (cap) * 2 : 16;                          \
            (ptr) = x_realloc((ptr), (size_t)(cap) * sizeof *(ptr)); \
        }                                                            \
    } while (0)

/* ----------------------------------------------------- growable int array */
typedef struct {
    int *data;
    int len, cap;
} IntVec;

void iv_push(IntVec *v, int x);
bool iv_contains(const IntVec *v, int x);
void iv_reverse(IntVec *v);
IntVec iv_copy(const IntVec *v);
void iv_free(IntVec *v); /* also resets to empty */

/* -------------------------------------------------- growable string buffer
 * data is always NUL terminated once anything has been appended. */
typedef struct {
    char *data;
    size_t len, cap;
} StrBuf;

void sb_putc(StrBuf *b, char c);
void sb_puts(StrBuf *b, const char *s);
void sb_write(StrBuf *b, const char *s, size_t n);
void sb_printf(StrBuf *b, const char *fmt, ...) PRINTF_LIKE(2, 3);
void sb_vprintf(StrBuf *b, const char *fmt, va_list ap);
void sb_free(StrBuf *b);

/* ------------------------------------------------------ deterministic PRNG
 * SplitMix64: tiny, fast and identical on every compiler and platform, unlike
 * rand(), so the generated network is reproducible. */
typedef struct {
    uint64_t state;
} SplitMix64;

uint64_t rng_next(SplitMix64 *r);
int rng_range(SplitMix64 *r, int lo, int hi); /* inclusive */
double rng_unit(SplitMix64 *r);               /* [0, 1) */

/* -------------------------------------------------------------------- misc */
double now_micros(void);      /* monotonic clock */
double round_tenth(double x); /* one decimal place */

#endif
