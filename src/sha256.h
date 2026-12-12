#ifndef ROOTCTL_SHA256_H
#define ROOTCTL_SHA256_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t  block[64];
    size_t   blocklen;
} sha256_ctx;

void sha256_init(sha256_ctx *c);
void sha256_update(sha256_ctx *c, const void *data, size_t len);
void sha256_final(sha256_ctx *c, uint8_t out[32]);
void sha256_hex(const void *data, size_t len, char out[65]);

/* PBKDF2-HMAC-SHA256(password, salt, iterations, 32) */
void pbkdf2_sha256(const char *pass, const char *salt_hex,
                   int iterations, uint8_t out[32]);

/* 常量时间比较 */
int constant_time_eq(const char *a, const char *b);

#endif
