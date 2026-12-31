// ============================================================
// ALGORITHM: POLYNOMIAL STRING HASH
// ============================================================
// Original source: engine/src/hash_table.c
// Functions: poly_hash
//
// Base-31 polynomial hash of a string; both hash tables use it.
// Complexity: O(length of the string), space O(1).
//
// The code below is copied unchanged from the project; only comments and
// the layout around it differ.

#include <stdint.h>

// ============================================================
// POLYNOMIAL STRING HASH: THE IMPLEMENTATION
// ============================================================
// ---- copied from engine/src/hash_table.c
// Function: poly_hash (Hash Function)
// Purpose: Turns a string into a 64-bit number; bucket = hash % capacity.
// Logic: Horner's rule, h = h * 31 + character, so the ORDER of characters
// matters ("ab" and "ba" differ). Overflow wraps modulo 2^64.
// Complexity: O(length of the string).
uint64_t poly_hash(const char *s) {
    uint64_t h = 0;
    for (; *s; ++s) h = h * 31u + (unsigned char)*s;
    return h;
}
