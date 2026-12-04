#ifndef SIPHASH_H
#define SIPHASH_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

typedef struct {
    uint64_t k0;
    uint64_t k1;
} SipHashKey;

uint64_t siphash24(const void *data, size_t len, SipHashKey key);
uint64_t siphash24_str(const char *str, SipHashKey key);
bool siphash_random_key(SipHashKey *out_key);

#endif