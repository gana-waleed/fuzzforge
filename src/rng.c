/*
 * rng.c - xoshiro256** seeded with splitmix64. See rng.h.
 */
#include "rng.h"

static uint64_t ff_rotl(uint64_t x, int k)
{
    return (x << k) | (x >> (64 - k));
}

/* splitmix64: turns any 64-bit seed (even 0) into well-mixed state words. */
static uint64_t ff_splitmix64(uint64_t *state)
{
    uint64_t z = (*state += 0x9e3779b97f4a7c15ull);

    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ull;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebull;
    return z ^ (z >> 31);
}

void ff_rng_seed(ff_rng_t *rng, uint64_t seed)
{
    int i;

    for (i = 0; i < 4; i++) {
        rng->s[i] = ff_splitmix64(&seed);
    }
}

uint64_t ff_rng_next(ff_rng_t *rng)
{
    uint64_t *s = rng->s;
    uint64_t result = ff_rotl(s[1] * 5u, 7) * 9u;
    uint64_t t = s[1] << 17;

    s[2] ^= s[0];
    s[3] ^= s[1];
    s[1] ^= s[2];
    s[0] ^= s[3];
    s[2] ^= t;
    s[3] = ff_rotl(s[3], 45);
    return result;
}

uint64_t ff_rng_below(ff_rng_t *rng, uint64_t limit)
{
    /* threshold = 2^64 mod limit, computed as (0 - limit) % limit with
     * unsigned wrap-around. Rejecting the values below it leaves a range
     * whose size is an exact multiple of limit, so the modulo is fair. */
    uint64_t threshold = (0u - limit) % limit;
    uint64_t value;

    do {
        value = ff_rng_next(rng);
    } while (value < threshold);
    return value % limit;
}

bool ff_rng_chance(ff_rng_t *rng, unsigned percent)
{
    return ff_rng_below(rng, 100) < percent;
}

double ff_rng_unit(ff_rng_t *rng)
{
    /* Top 53 bits -> exactly representable double in [0, 1). */
    return (double)(ff_rng_next(rng) >> 11) * (1.0 / 9007199254740992.0);
}
