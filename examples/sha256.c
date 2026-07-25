/**
 * \file            sha256.c
 * \brief           Minimal self-contained SHA-256 implementation for microSH examples
 */

/*
 * This file contains a C99 adaptation of Brad Conte's public domain SHA-256
 * implementation (https://github.com/B-Con/crypto-algorithms). See sha256.h for details.
 */

#include <string.h>
#include "sha256.h"

static const uint32_t prv_k[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

#define PRV_ROTRIGHT(a, b)                    (((a) >> (b)) | ((a) << (32 - (b))))

#define PRV_CH(x, y, z)                       (((x) & (y)) ^ (~(x) & (z)))
#define PRV_MAJ(x, y, z)                      (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define PRV_EP0(x)                            (PRV_ROTRIGHT(x, 2) ^ PRV_ROTRIGHT(x, 13) ^ PRV_ROTRIGHT(x, 22))
#define PRV_EP1(x)                            (PRV_ROTRIGHT(x, 6) ^ PRV_ROTRIGHT(x, 11) ^ PRV_ROTRIGHT(x, 25))
#define PRV_SIG0(x)                           (PRV_ROTRIGHT(x, 7) ^ PRV_ROTRIGHT(x, 18) ^ ((x) >> 3))
#define PRV_SIG1(x)                           (PRV_ROTRIGHT(x, 17) ^ PRV_ROTRIGHT(x, 19) ^ ((x) >> 10))

/**
 * \brief           Process one complete 64-byte block and fold it into the digest state
 * \param[in,out]   ctx: SHA-256 computation context
 * \param[in]       data: Pointer to a 64-byte block to process
 */
static void prv_sha256_transform(sha256_ctx_t* ctx, const uint8_t data[]) {
    uint32_t m[64];
    uint32_t a, b, c, d, e, f, g, h, t1, t2;

    for (size_t i = 0, j = 0; i < 16; ++i, j += 4) {
        m[i] = ((uint32_t)data[j] << 24) | ((uint32_t)data[j + 1] << 16)
                | ((uint32_t)data[j + 2] << 8) | ((uint32_t)data[j + 3]);
    }
    for (size_t i = 16; i < 64; ++i) {
        m[i] = PRV_SIG1(m[i - 2]) + m[i - 7] + PRV_SIG0(m[i - 15]) + m[i - 16];
    }

    a = ctx->state[0];
    b = ctx->state[1];
    c = ctx->state[2];
    d = ctx->state[3];
    e = ctx->state[4];
    f = ctx->state[5];
    g = ctx->state[6];
    h = ctx->state[7];

    for (size_t i = 0; i < 64; ++i) {
        t1 = h + PRV_EP1(e) + PRV_CH(e, f, g) + prv_k[i] + m[i];
        t2 = PRV_EP0(a) + PRV_MAJ(a, b, c);
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }

    ctx->state[0] += a;
    ctx->state[1] += b;
    ctx->state[2] += c;
    ctx->state[3] += d;
    ctx->state[4] += e;
    ctx->state[5] += f;
    ctx->state[6] += g;
    ctx->state[7] += h;
}

/**
 * \brief           Initialize a SHA-256 computation context
 * \param[out]      ctx: SHA-256 computation context to initialize
 */
void sha256_init(sha256_ctx_t* ctx) {
    ctx->datalen = 0;
    ctx->bitlen = 0;
    ctx->state[0] = 0x6a09e667;
    ctx->state[1] = 0xbb67ae85;
    ctx->state[2] = 0x3c6ef372;
    ctx->state[3] = 0xa54ff53a;
    ctx->state[4] = 0x510e527f;
    ctx->state[5] = 0x9b05688c;
    ctx->state[6] = 0x1f83d9ab;
    ctx->state[7] = 0x5be0cd19;
}

/**
 * \brief           Feed input data into a SHA-256 computation context
 * \note            Can be called multiple times in a row to hash data that is not
 *                      available as a single contiguous buffer (e.g. salt then password)
 * \param[in,out]   ctx: SHA-256 computation context
 * \param[in]       data: Pointer to input data
 * \param[in]       len: Length of input data in units of bytes
 */
void sha256_update(sha256_ctx_t* ctx, const uint8_t* data, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        ctx->data[ctx->datalen] = data[i];
        ++ctx->datalen;
        if (ctx->datalen == 64) {
            prv_sha256_transform(ctx, ctx->data);
            ctx->bitlen += 512;
            ctx->datalen = 0;
        }
    }
}

/**
 * \brief           Finalize a SHA-256 computation and output the resulting digest
 * \note            The context must not be reused after this call without re-initializing it
 * \param[in,out]   ctx: SHA-256 computation context
 * \param[out]      out_hash: Output buffer to write the digest to, \ref SHA256_HASH_SIZE bytes long
 */
void sha256_final(sha256_ctx_t* ctx, uint8_t out_hash[SHA256_HASH_SIZE]) {
    uint32_t i = ctx->datalen;

    /* Pad whatever data is left in the buffer */
    if (ctx->datalen < 56) {
        ctx->data[i++] = 0x80;
        while (i < 56) {
            ctx->data[i++] = 0x00;
        }
    } else {
        ctx->data[i++] = 0x80;
        while (i < 64) {
            ctx->data[i++] = 0x00;
        }
        prv_sha256_transform(ctx, ctx->data);
        memset(ctx->data, 0, 56);
    }

    /* Append the total message length in bits and process the final block */
    ctx->bitlen += (uint64_t)ctx->datalen * 8;
    ctx->data[63] = (uint8_t)(ctx->bitlen);
    ctx->data[62] = (uint8_t)(ctx->bitlen >> 8);
    ctx->data[61] = (uint8_t)(ctx->bitlen >> 16);
    ctx->data[60] = (uint8_t)(ctx->bitlen >> 24);
    ctx->data[59] = (uint8_t)(ctx->bitlen >> 32);
    ctx->data[58] = (uint8_t)(ctx->bitlen >> 40);
    ctx->data[57] = (uint8_t)(ctx->bitlen >> 48);
    ctx->data[56] = (uint8_t)(ctx->bitlen >> 56);
    prv_sha256_transform(ctx, ctx->data);

    /* Convert the little-endian state words to a big-endian digest */
    for (i = 0; i < 4; ++i) {
        out_hash[i]      = (uint8_t)(ctx->state[0] >> (24 - i * 8));
        out_hash[i + 4]  = (uint8_t)(ctx->state[1] >> (24 - i * 8));
        out_hash[i + 8]  = (uint8_t)(ctx->state[2] >> (24 - i * 8));
        out_hash[i + 12] = (uint8_t)(ctx->state[3] >> (24 - i * 8));
        out_hash[i + 16] = (uint8_t)(ctx->state[4] >> (24 - i * 8));
        out_hash[i + 20] = (uint8_t)(ctx->state[5] >> (24 - i * 8));
        out_hash[i + 24] = (uint8_t)(ctx->state[6] >> (24 - i * 8));
        out_hash[i + 28] = (uint8_t)(ctx->state[7] >> (24 - i * 8));
    }
}
