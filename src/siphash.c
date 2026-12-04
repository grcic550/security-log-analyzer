#define _POSIX_C_SOURCE 200809L

#include <stddef.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>

#include "siphash.h"

static inline uint64_t load_le64(const uint8_t *p){
    return ((uint64_t)p[0]) |
            ((uint64_t)p[1] << 8) |
            ((uint64_t)p[2] << 16) |
            ((uint64_t)p[3] << 24) |
            ((uint64_t)p[4] << 32) |
            ((uint64_t)p[5] << 40) |
            ((uint64_t)p[6] << 48) |
            ((uint64_t)p[7] << 56);
}

static inline uint64_t rotl64(uint64_t x, unsigned int b){
    return (x << b) | (x >> (64 - b));
}

#define SIPROUND() do { \
    v0 += v1; v1 = rotl64(v1, 13); v1 ^= v0; v0 = rotl64(v0, 32); \
    v2 += v3; v3 = rotl64(v3, 16); v3 ^= v2; \
    v0 += v3; v3 = rotl64(v3, 21); v3 ^= v0; \
    v2 += v1; v1 = rotl64(v1, 17); v1 ^= v2; v2 = rotl64(v2, 32); \
} while (0)

bool siphash_random_key(SipHashKey *out_key){

    if (out_key == NULL){
        errno = EINVAL;
        return false;
    }

    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0){
        return false;
    }

    uint8_t buf[16];
    size_t total = 0;

    while (total < sizeof(buf)){
        ssize_t n = read(fd, buf + total, sizeof(buf) - total);
        if (n < 0){
            if (errno == EINTR){
                continue;
            }
            close(fd);
            return false;
        }

        if (n == 0){
            close(fd);
            errno = EIO;
            return false;
        }

        total += (size_t)n;
    }

    close(fd);

    out_key->k0 = load_le64(buf);
    out_key->k1 = load_le64(buf + 8);

    return  true;
}

uint64_t siphash24(const void *data, size_t len, SipHashKey key){

    if (data == NULL && len > 0){
        return 0;
    }

    const uint8_t *bytes = (const uint8_t *)data;

    uint64_t v0 = key.k0 ^ 0x736f6d6570736575ULL;
    uint64_t v1 = key.k1 ^ 0x646f72616e646f6dULL;
    uint64_t v2 = key.k0 ^ 0x6c7967656e657261ULL;
    uint64_t v3 = key.k1 ^ 0x7465646279746573ULL;

    size_t full_end = len - (len % 8);

    for (size_t offset = 0; offset < full_end; offset += 8){
        uint64_t m = load_le64(bytes + offset);
        v3 ^= m;
        SIPROUND();
        SIPROUND();
        v0 ^= m;
    }

    uint64_t b = ((uint64_t)(len & 0xff)) << 56;
    for (size_t i = 0; i < (len % 8); i++){
        b |= ((uint64_t)bytes[full_end + i]) << (8 * i);
    }

    v3 ^= b;
    SIPROUND();
    SIPROUND();
    v0 ^= b;

    v2 ^= 0xff;
    SIPROUND();
    SIPROUND();
    SIPROUND();
    SIPROUND();

    return v0 ^ v1 ^ v2 ^ v3;
}

uint64_t siphash24_str(const char *str, SipHashKey key){

    if(str == NULL){
        return 0;
    }

    return siphash24(str, strlen(str), key);
}

