/**
 * \file            sha256.h
 * \brief           Minimal self-contained SHA-256 implementation for microSH examples
 */

/*
 * This file contains a C99 adaptation of Brad Conte's public domain SHA-256
 * implementation (https://github.com/B-Con/crypto-algorithms), used here only to
 * demonstrate wiring a real cryptographic hash function into microsh_hash_fn. It is
 * unaudited and not constant-time, so it must not be treated as production-grade
 * crypto. Prefer a vetted implementation (mbedTLS, tinycrypt, a hardware crypto
 * peripheral, ...) in a real product.
 */

#ifndef MICROSH_EXAMPLE_SHA256_HDR_H
#define MICROSH_EXAMPLE_SHA256_HDR_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * \brief           Size of a SHA-256 digest in units of bytes
 */
#define SHA256_HASH_SIZE                      32

/**
 * \brief           SHA-256 computation context
 */
typedef struct {
    uint8_t data[64];                            /*!< Not yet processed input bytes */
    uint32_t datalen;                            /*!< Number of valid bytes in \ref data */
    uint64_t bitlen;                             /*!< Total processed input length in bits */
    uint32_t state[8];                           /*!< Current digest state */
} sha256_ctx_t;

void sha256_init(sha256_ctx_t* ctx);
void sha256_update(sha256_ctx_t* ctx, const uint8_t* data, size_t len);
void sha256_final(sha256_ctx_t* ctx, uint8_t out_hash[SHA256_HASH_SIZE]);

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif /* MICROSH_EXAMPLE_SHA256_HDR_H */
