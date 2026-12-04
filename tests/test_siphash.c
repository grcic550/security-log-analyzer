#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <assert.h>
#include <string.h>
#include <stdbool.h>

#include "siphash.h"

typedef struct {
    size_t len;
    uint64_t expected;
} TestVector;

static void test_official_vectors(void){

    SipHashKey key = {
        .k0 = 0x0706050403020100ULL,
        .k1 = 0x0f0e0d0c0b0a0908ULL
    };

    uint8_t msg[64];
    for (size_t i = 0; i < sizeof(msg); i++){
        msg[i] = (uint8_t)i;
    }

    TestVector vectors[] = {
        {0, 0x726fdb47dd0e0e31ULL},
        {1, 0x74f839c593dc67fdULL},
        {2, 0x0d6c8009d9a94f5aULL},
        {7, 0xab0200f58b01d137ULL},
        {8, 0x93f5f5799a932462ULL},
        {9, 0x9e0082df0ba9e4b0ULL},
        {15, 0xa129ca6149be45e5ULL},
        {16, 0x3f2acc7f57c29bdbULL},
        {63, 0x958a324ceb064572ULL}
    };

    size_t count = sizeof(vectors) / sizeof(vectors[0]);
    for (size_t i = 0; i < count; i++){
        uint64_t actual = siphash24(msg, vectors[i].len, key);
        assert(actual == vectors[i].expected);
    }

    assert(siphash24(NULL, 0, key) == 0x726fdb47dd0e0e31ULL);
}

static void test_unaligned_input(void){

    SipHashKey key = {
        .k0 = 0x0706050403020100ULL,
        .k1 = 0x0f0e0d0c0b0a0908ULL
    };

    uint8_t raw[32];
    uint8_t aligned[23];

    for (size_t i = 0; i < sizeof(aligned); i++){
        aligned[i] = (uint8_t)(0xA0 + i);
    }

    memcpy(raw + 1, aligned, sizeof(aligned));

    uint64_t h_unaligned = siphash24(raw + 1, sizeof(aligned), key);
    uint64_t h_aligned = siphash24(aligned, sizeof(aligned), key);

    assert(h_unaligned == h_aligned);
}

static void test_divergence_and_keys(void){

    SipHashKey key1 = {
        .k0 = 0x1111111111111111ULL,
        .k1 = 0x2222222222222222ULL
    };

    SipHashKey key2 = {
        .k0 = 0x3333333333333333ULL,
        .k1 = 0x4444444444444444ULL
    };

    uint64_t h_ab_k1 = siphash24_str("Ab", key1);
    uint64_t h_ba_k1 = siphash24_str("BA", key1);
    uint64_t h_ab_k2 = siphash24_str("Ab", key2);

    assert(h_ab_k1 != h_ba_k1);
    assert(h_ab_k1 != h_ab_k2);
}

static void test_csprng_sanity(void){

    assert(!siphash_random_key(NULL));

    SipHashKey k1 = {0}, k2 = {0};
    assert(siphash_random_key(&k1));
    assert(siphash_random_key(&k2));

    assert(!(k1.k0 == 0 && k1.k1 == 0));
    assert(!(k2.k0 == 0 && k2.k1 == 0));
    assert(k1.k0 != k2.k0 || k1.k1 != k2.k1);
}

int main(void){

    test_official_vectors();
    test_unaligned_input();
    test_divergence_and_keys();
    test_csprng_sanity();

    printf("All tests pass!!\n\n");
    return 0;
}