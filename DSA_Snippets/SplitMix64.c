// ============================================================
// ALGORITHM: SPLITMIX64 PSEUDO-RANDOM GENERATOR
// ============================================================
// Original source: engine/src/util.c
// Structs from:    engine/include/sentinel/util.h
// Functions: rng_next, rng_range, rng_unit
//
// A small random generator that gives the same numbers for the same seed.
// In Sentinel: generates part of the example network and the benchmark data.
// Complexity: O(1) per number, space O(1).
//
// The code below is copied unchanged from the project; only comments and
// the layout around it differ.

#include <stdint.h>

// ============================================================
// SPLITMIX64 PSEUDO-RANDOM GENERATOR: THE IMPLEMENTATION
// ============================================================
// ---- copied from engine/include/sentinel/util.h
typedef struct {
    uint64_t state;
} SplitMix64;

// ---- copied from engine/src/util.c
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
