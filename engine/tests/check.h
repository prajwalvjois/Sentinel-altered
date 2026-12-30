/* check.h - a tiny test framework: CHECK records failures, and the exit code
 * reports the result. */
#ifndef SENTINEL_CHECK_H
#define SENTINEL_CHECK_H

#include "sentinel/engine.h"

#include <stdio.h>

extern int g_checks, g_failures;
extern const char *g_test;

#define CHECK(cond)                                                                \
    do {                                                                           \
        ++g_checks;                                                                \
        if (!(cond)) {                                                             \
            ++g_failures;                                                          \
            printf("  FAIL [%s] %s:%d  %s\n", g_test, __FILE__, __LINE__, #cond); \
        }                                                                          \
    } while (0)

/* Runs the test, then checks that it freed everything it allocated. */
void run_test(const char *name, void (*fn)(void));
#define RUN(fn) run_test(#fn, fn)

void server_tests(void); /* test_server.c */

#endif
