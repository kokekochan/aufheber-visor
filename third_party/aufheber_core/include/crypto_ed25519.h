#ifndef NOOSPHEERE_CRYPTO_ED25519_H
#define NOOSPHEERE_CRYPTO_ED25519_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* FIPS 180-4 SHA-256 */
typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t  data[64];
    size_t   datalen;
} ns_sha256_ctx;

void ns_sha256_init(ns_sha256_ctx *ctx);
void ns_sha256_update(ns_sha256_ctx *ctx, const uint8_t *data, size_t len);
void ns_sha256_final(ns_sha256_ctx *ctx, uint8_t out[32]);
void ns_sha256(const uint8_t *data, size_t len, uint8_t out[32]);
void ns_hex_encode(const uint8_t *in, size_t len, char *out_hex);
int  ns_hex_decode(const char *hex, uint8_t *out, size_t out_len);

/* FIPS 180-4 SHA-512 */
typedef struct {
    uint64_t state[8];
    uint64_t bitlen_lo;
    uint64_t bitlen_hi;
    uint8_t  data[128];
    size_t   datalen;
} ns_sha512_ctx;

void ns_sha512_init(ns_sha512_ctx *ctx);
void ns_sha512_update(ns_sha512_ctx *ctx, const uint8_t *data, size_t len);
void ns_sha512_final(ns_sha512_ctx *ctx, uint8_t out[64]);
void ns_sha512(const uint8_t *data, size_t len, uint8_t out[64]);

/* RFC 8032 Ed25519 */
void ns_ed25519_publickey(const uint8_t seed[32], uint8_t pk[32]);
void ns_ed25519_sign(const uint8_t *msg, size_t msg_len,
                     const uint8_t seed[32], const uint8_t pk[32],
                     uint8_t sig[64]);
/* Returns 1 if valid, 0 if invalid. */
int  ns_ed25519_verify(const uint8_t *msg, size_t msg_len,
                       const uint8_t pk[32], const uint8_t sig[64]);

/* OS-level CSPRNG (Linux getrandom syscall with /dev/urandom fallback).
 * Returns 0 on success, -1 on failure. */
int  ns_os_random_bytes(uint8_t *out, size_t len);

/* Load 32-byte Ed25519 seed from hex keyfile, or generate via OS CSPRNG and
 * persist with 0600 permissions if absent. Returns 0 on success, -1 on error. */
int  ns_keyfile_load_or_create(const char *path, uint8_t out_seed[32], int *out_created);

/* Self-test against official FIPS 180-4 and RFC 8032 Section 7.1 test vectors.
 * Returns 0 on pass, negative error code on failure. */
int  ns_crypto_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* NOOSPHEERE_CRYPTO_ED25519_H */
