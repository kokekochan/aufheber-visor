/* sol_crypto_ed25519_v5.c — Clean-room C11 FIPS 180-4 SHA-256/512 + RFC 8032 Ed25519
 * Author: Marceline Henseler | Campaign: v-SOL-STELLA-V5-UNIFIED (Track U5b)
 *
 * Implements the exact crypto_ed25519.h API with:
 *   - 5x51-bit F_{2^255-19} arithmetic via x86-64 unsigned __int128
 *   - Once-initialized curve constants (d, 2*d, sqrt(-1), basepoint B)
 *   - Dedicated Hisil-Wong-Carter-Dawson (2008) extended-coordinate doubling
 *   - Precomputed 2^i * B basepoint table (40 KB, initialized once at startup)
 *   - Zero external cryptographic libraries (zero OpenSSL / libcrypto)
 *   - Full FIPS 180-4 & RFC 8032 §7.1 self-test verification
 */
#include "crypto_ed25519.h"
#include <stdatomic.h>
#include <string.h>

__extension__ typedef unsigned __int128 u128;

/* =========================================================================
 * Hex utilities
 * ========================================================================= */
void ns_hex_encode(const uint8_t *in, size_t len, char *out_hex) {
    static const char lut[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out_hex[2 * i]     = lut[(in[i] >> 4) & 0xFU];
        out_hex[2 * i + 1] = lut[in[i] & 0xFU];
    }
    out_hex[2 * len] = '\0';
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int ns_hex_decode(const char *hex, uint8_t *out, size_t out_len) {
    if (!hex || strlen(hex) != out_len * 2) return -1;
    for (size_t i = 0; i < out_len; i++) {
        int hi = hex_nibble(hex[2 * i]);
        int lo = hex_nibble(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

/* =========================================================================
 * FIPS 180-4 SHA-256
 * ========================================================================= */
static inline uint32_t rotr32(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32U - n));
}

static const uint32_t SHA256_K[64] = {
    0x428a2f98U,0x71374491U,0xb5c0fbcfU,0xe9b5dba5U,0x3956c25bU,0x59f111f1U,0x923f82a4U,0xab1c5ed5U,
    0xd807aa98U,0x12835b01U,0x243185beU,0x550c7dc3U,0x72be5d74U,0x80deb1feU,0x9bdc06a7U,0xc19bf174U,
    0xe49b69c1U,0xefbe4786U,0x0fc19dc6U,0x240ca1ccU,0x2de92c6fU,0x4a7484aaU,0x5cb0a9dcU,0x76f988daU,
    0x983e5152U,0xa831c66dU,0xb00327c8U,0xbf597fc7U,0xc6e00bf3U,0xd5a79147U,0x06ca6351U,0x14292967U,
    0x27b70a85U,0x2e1b2138U,0x4d2c6dfcU,0x53380d13U,0x650a7354U,0x766a0abbU,0x81c2c92eU,0x92722c85U,
    0xa2bfe8a1U,0xa81a664bU,0xc24b8b70U,0xc76c51a3U,0xd192e819U,0xd6990624U,0xf40e3585U,0x106aa070U,
    0x19a4c116U,0x1e376c08U,0x2748774cU,0x34b0bcb5U,0x391c0cb3U,0x4ed8aa4aU,0x5b9cca4fU,0x682e6ff3U,
    0x748f82eeU,0x78a5636fU,0x84c87814U,0x8cc70208U,0x90befffaU,0xa4506cebU,0xbef9a3f7U,0xc67178f2U
};

static void sha256_transform(ns_sha256_ctx *ctx, const uint8_t block[64]) {
    uint32_t m[64];
    for (int i = 0; i < 16; i++) {
        m[i] = ((uint32_t)block[4 * i] << 24) | ((uint32_t)block[4 * i + 1] << 16) |
               ((uint32_t)block[4 * i + 2] << 8) | ((uint32_t)block[4 * i + 3]);
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rotr32(m[i - 15], 7) ^ rotr32(m[i - 15], 18) ^ (m[i - 15] >> 3);
        uint32_t s1 = rotr32(m[i - 2], 17) ^ rotr32(m[i - 2], 19) ^ (m[i - 2] >> 10);
        m[i] = m[i - 16] + s0 + m[i - 7] + s1;
    }
    uint32_t a = ctx->state[0], b = ctx->state[1], c = ctx->state[2], d = ctx->state[3];
    uint32_t e = ctx->state[4], f = ctx->state[5], g = ctx->state[6], h = ctx->state[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + SHA256_K[i] + m[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

void ns_sha256_init(ns_sha256_ctx *ctx) {
    ctx->datalen = 0;
    ctx->bitlen  = 0;
    ctx->state[0] = 0x6a09e667U; ctx->state[1] = 0xbb67ae85U;
    ctx->state[2] = 0x3c6ef372U; ctx->state[3] = 0xa54ff53aU;
    ctx->state[4] = 0x510e527fU; ctx->state[5] = 0x9b05688cU;
    ctx->state[6] = 0x1f83d9abU; ctx->state[7] = 0x5be0cd19U;
}

void ns_sha256_update(ns_sha256_ctx *ctx, const uint8_t *data, size_t len) {
    for (size_t i = 0; i < len; i++) {
        ctx->data[ctx->datalen++] = data[i];
        if (ctx->datalen == 64) {
            sha256_transform(ctx, ctx->data);
            ctx->bitlen += 512ULL;
            ctx->datalen = 0;
        }
    }
}

void ns_sha256_final(ns_sha256_ctx *ctx, uint8_t out[32]) {
    size_t i = ctx->datalen;
    ctx->bitlen += (uint64_t)ctx->datalen * 8ULL;
    ctx->data[i++] = 0x80U;
    if (i > 56) {
        while (i < 64) ctx->data[i++] = 0x00U;
        sha256_transform(ctx, ctx->data);
        i = 0;
    }
    while (i < 56) ctx->data[i++] = 0x00U;
    for (int j = 0; j < 8; j++) {
        ctx->data[56 + j] = (uint8_t)(ctx->bitlen >> (56 - 8 * j));
    }
    sha256_transform(ctx, ctx->data);
    for (int j = 0; j < 8; j++) {
        out[4 * j]     = (uint8_t)(ctx->state[j] >> 24);
        out[4 * j + 1] = (uint8_t)(ctx->state[j] >> 16);
        out[4 * j + 2] = (uint8_t)(ctx->state[j] >> 8);
        out[4 * j + 3] = (uint8_t)(ctx->state[j]);
    }
}

void ns_sha256(const uint8_t *data, size_t len, uint8_t out[32]) {
    ns_sha256_ctx ctx;
    ns_sha256_init(&ctx);
    ns_sha256_update(&ctx, data, len);
    ns_sha256_final(&ctx, out);
}

/* =========================================================================
 * FIPS 180-4 SHA-512
 * ========================================================================= */
static inline uint64_t rotr64(uint64_t x, unsigned n) {
    return (x >> n) | (x << (64U - n));
}

static const uint64_t SHA512_K[80] = {
    0x428a2f98d728ae22ULL,0x7137449123ef65cdULL,0xb5c0fbcfec4d3b2fULL,0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL,0x59f111f1b605d019ULL,0x923f82a4af194f9bULL,0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL,0x12835b0145706fbeULL,0x243185be4ee4b28cULL,0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL,0x80deb1fe3b1696b1ULL,0x9bdc06a725c71235ULL,0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL,0xefbe4786384f25e3ULL,0x0fc19dc68b8cd5b5ULL,0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL,0x4a7484aa6ea6e483ULL,0x5cb0a9dcbd41fbd4ULL,0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL,0xa831c66d2db43210ULL,0xb00327c898fb213fULL,0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL,0xd5a79147930aa725ULL,0x06ca6351e003826fULL,0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL,0x2e1b21385c26c926ULL,0x4d2c6dfc5ac42aedULL,0x53380d139d95b3dfULL,
    0x650a73548baf63deULL,0x766a0abb3c77b2a8ULL,0x81c2c92e47edaee6ULL,0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL,0xa81a664bbc423001ULL,0xc24b8b70d0f89791ULL,0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL,0xd69906245565a910ULL,0xf40e35855771202aULL,0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL,0x1e376c085141ab53ULL,0x2748774cdf8eeb99ULL,0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL,0x4ed8aa4ae3418acbULL,0x5b9cca4f7763e373ULL,0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL,0x78a5636f43172f60ULL,0x84c87814a1f0ab72ULL,0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL,0xa4506cebde82bde9ULL,0xbef9a3f7b2c67915ULL,0xc67178f2e372532bULL,
    0xca273eceea26619cULL,0xd186b8c721c0c207ULL,0xeada7dd6cde0eb1eULL,0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL,0x0a637dc5a2c898a6ULL,0x113f9804bef90daeULL,0x1b710b35131c471bULL,
    0x28db77f523047d84ULL,0x32caab7b40c72493ULL,0x3c9ebe0a15c9bebcULL,0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL,0x597f299cfc657e2aULL,0x5fcb6fab3ad6faecULL,0x6c44198c4a475817ULL
};

static void sha512_transform(ns_sha512_ctx *ctx, const uint8_t block[128]) {
    uint64_t m[80];
    for (int i = 0; i < 16; i++) {
        m[i] = ((uint64_t)block[8 * i]     << 56) | ((uint64_t)block[8 * i + 1] << 48) |
               ((uint64_t)block[8 * i + 2] << 40) | ((uint64_t)block[8 * i + 3] << 32) |
               ((uint64_t)block[8 * i + 4] << 24) | ((uint64_t)block[8 * i + 5] << 16) |
               ((uint64_t)block[8 * i + 6] << 8)  | ((uint64_t)block[8 * i + 7]);
    }
    for (int i = 16; i < 80; i++) {
        uint64_t s0 = rotr64(m[i - 15], 1)  ^ rotr64(m[i - 15], 8)  ^ (m[i - 15] >> 7);
        uint64_t s1 = rotr64(m[i - 2], 19)  ^ rotr64(m[i - 2], 61)  ^ (m[i - 2] >> 6);
        m[i] = m[i - 16] + s0 + m[i - 7] + s1;
    }
    uint64_t a = ctx->state[0], b = ctx->state[1], c = ctx->state[2], d = ctx->state[3];
    uint64_t e = ctx->state[4], f = ctx->state[5], g = ctx->state[6], h = ctx->state[7];
    for (int i = 0; i < 80; i++) {
        uint64_t S1 = rotr64(e, 14) ^ rotr64(e, 18) ^ rotr64(e, 41);
        uint64_t ch = (e & f) ^ ((~e) & g);
        uint64_t t1 = h + S1 + ch + SHA512_K[i] + m[i];
        uint64_t S0 = rotr64(a, 28) ^ rotr64(a, 34) ^ rotr64(a, 39);
        uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint64_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

void ns_sha512_init(ns_sha512_ctx *ctx) {
    ctx->datalen   = 0;
    ctx->bitlen_lo = 0;
    ctx->bitlen_hi = 0;
    ctx->state[0] = 0x6a09e667f3bcc908ULL; ctx->state[1] = 0xbb67ae8584caa73bULL;
    ctx->state[2] = 0x3c6ef372fe94f82bULL; ctx->state[3] = 0xa54ff53a5f1d36f1ULL;
    ctx->state[4] = 0x510e527fade682d1ULL; ctx->state[5] = 0x9b05688c2b3e6c1fULL;
    ctx->state[6] = 0x1f83d9abfb41bd6bULL; ctx->state[7] = 0x5be0cd19137e2179ULL;
}

static void sha512_add_bits(ns_sha512_ctx *ctx, uint64_t bits) {
    uint64_t old = ctx->bitlen_lo;
    ctx->bitlen_lo += bits;
    if (ctx->bitlen_lo < old) ctx->bitlen_hi++;
}

void ns_sha512_update(ns_sha512_ctx *ctx, const uint8_t *data, size_t len) {
    for (size_t i = 0; i < len; i++) {
        ctx->data[ctx->datalen++] = data[i];
        if (ctx->datalen == 128) {
            sha512_transform(ctx, ctx->data);
            sha512_add_bits(ctx, 1024ULL);
            ctx->datalen = 0;
        }
    }
}

void ns_sha512_final(ns_sha512_ctx *ctx, uint8_t out[64]) {
    size_t i = ctx->datalen;
    sha512_add_bits(ctx, (uint64_t)ctx->datalen * 8ULL);
    ctx->data[i++] = 0x80U;
    if (i > 112) {
        while (i < 128) ctx->data[i++] = 0x00U;
        sha512_transform(ctx, ctx->data);
        i = 0;
    }
    while (i < 112) ctx->data[i++] = 0x00U;
    for (int j = 0; j < 8; j++) {
        ctx->data[112 + j] = (uint8_t)(ctx->bitlen_hi >> (56 - 8 * j));
        ctx->data[120 + j] = (uint8_t)(ctx->bitlen_lo >> (56 - 8 * j));
    }
    sha512_transform(ctx, ctx->data);
    for (int j = 0; j < 8; j++) {
        out[8 * j]     = (uint8_t)(ctx->state[j] >> 56);
        out[8 * j + 1] = (uint8_t)(ctx->state[j] >> 48);
        out[8 * j + 2] = (uint8_t)(ctx->state[j] >> 40);
        out[8 * j + 3] = (uint8_t)(ctx->state[j] >> 32);
        out[8 * j + 4] = (uint8_t)(ctx->state[j] >> 24);
        out[8 * j + 5] = (uint8_t)(ctx->state[j] >> 16);
        out[8 * j + 6] = (uint8_t)(ctx->state[j] >> 8);
        out[8 * j + 7] = (uint8_t)(ctx->state[j]);
    }
}

void ns_sha512(const uint8_t *data, size_t len, uint8_t out[64]) {
    ns_sha512_ctx ctx;
    ns_sha512_init(&ctx);
    ns_sha512_update(&ctx, data, len);
    ns_sha512_final(&ctx, out);
}

/* =========================================================================
 * RFC 8032 Ed25519 — Field F_{2^255 - 19} in 5x51-bit limbs
 * ========================================================================= */
typedef uint64_t fe[5];
static const uint64_t MASK51 = (1ULL << 51) - 1ULL;

static inline void fe_zero(fe h) { h[0]=h[1]=h[2]=h[3]=h[4]=0; }
static inline void fe_one(fe h)  { h[0]=1; h[1]=h[2]=h[3]=h[4]=0; }
static inline void fe_copy(fe h, const fe f) {
    h[0]=f[0]; h[1]=f[1]; h[2]=f[2]; h[3]=f[3]; h[4]=f[4];
}

static inline void fe_reduce(fe h) {
    uint64_t c;
    c = h[0] >> 51; h[0] &= MASK51; h[1] += c;
    c = h[1] >> 51; h[1] &= MASK51; h[2] += c;
    c = h[2] >> 51; h[2] &= MASK51; h[3] += c;
    c = h[3] >> 51; h[3] &= MASK51; h[4] += c;
    c = h[4] >> 51; h[4] &= MASK51; h[0] += c * 19ULL;
    c = h[0] >> 51; h[0] &= MASK51; h[1] += c;
}

static inline void fe_add(fe h, const fe f, const fe g) {
    h[0] = f[0] + g[0];
    h[1] = f[1] + g[1];
    h[2] = f[2] + g[2];
    h[3] = f[3] + g[3];
    h[4] = f[4] + g[4];
    fe_reduce(h);
}

static inline void fe_sub(fe h, const fe f, const fe g) {
    static const uint64_t P4_0 = 4ULL * ((1ULL << 51) - 19ULL);
    static const uint64_t P4_N = 4ULL * ((1ULL << 51) - 1ULL);
    h[0] = (f[0] + P4_0) - g[0];
    h[1] = (f[1] + P4_N) - g[1];
    h[2] = (f[2] + P4_N) - g[2];
    h[3] = (f[3] + P4_N) - g[3];
    h[4] = (f[4] + P4_N) - g[4];
    fe_reduce(h);
}

static inline void fe_neg(fe h, const fe f) {
    fe z; fe_zero(z);
    fe_sub(h, z, f);
}

static inline void fe_mul(fe h, const fe f, const fe g) {
    uint64_t f0=f[0], f1=f[1], f2=f[2], f3=f[3], f4=f[4];
    uint64_t g0=g[0], g1=g[1], g2=g[2], g3=g[3], g4=g[4];
    uint64_t g1_19 = g1 * 19ULL, g2_19 = g2 * 19ULL, g3_19 = g3 * 19ULL, g4_19 = g4 * 19ULL;

    u128 t0 = (u128)f0*g0    + (u128)f1*g4_19 + (u128)f2*g3_19 + (u128)f3*g2_19 + (u128)f4*g1_19;
    u128 t1 = (u128)f0*g1    + (u128)f1*g0    + (u128)f2*g4_19 + (u128)f3*g3_19 + (u128)f4*g2_19;
    u128 t2 = (u128)f0*g2    + (u128)f1*g1    + (u128)f2*g0    + (u128)f3*g4_19 + (u128)f4*g3_19;
    u128 t3 = (u128)f0*g3    + (u128)f1*g2    + (u128)f2*g1    + (u128)f3*g0    + (u128)f4*g4_19;
    u128 t4 = (u128)f0*g4    + (u128)f1*g3    + (u128)f2*g2    + (u128)f3*g1    + (u128)f4*g0;

    u128 c;
    c = t0 >> 51; h[0] = (uint64_t)t0 & MASK51; t1 += c;
    c = t1 >> 51; h[1] = (uint64_t)t1 & MASK51; t2 += c;
    c = t2 >> 51; h[2] = (uint64_t)t2 & MASK51; t3 += c;
    c = t3 >> 51; h[3] = (uint64_t)t3 & MASK51; t4 += c;
    c = t4 >> 51; h[4] = (uint64_t)t4 & MASK51;
    uint64_t r0 = h[0] + (uint64_t)(c * 19ULL);
    h[0] = r0 & MASK51;
    h[1] += r0 >> 51;
    fe_reduce(h);
}

static inline void fe_sq(fe h, const fe f) {
    uint64_t f0=f[0], f1=f[1], f2=f[2], f3=f[3], f4=f[4];
    uint64_t f0_2 = f0 * 2ULL, f1_2 = f1 * 2ULL;
    uint64_t f1_38 = f1 * 38ULL, f2_38 = f2 * 38ULL, f3_38 = f3 * 38ULL, f4_19 = f4 * 19ULL;

    u128 t0 = (u128)f0*f0    + (u128)f1_38*f4 + (u128)f2_38*f3;
    u128 t1 = (u128)f0_2*f1  + (u128)f2_38*f4 + (u128)f3*f3*19ULL;
    u128 t2 = (u128)f0_2*f2  + (u128)f1*f1    + (u128)f3_38*f4;
    u128 t3 = (u128)f0_2*f3  + (u128)f1_2*f2  + (u128)f4*f4_19;
    u128 t4 = (u128)f0_2*f4  + (u128)f1_2*f3  + (u128)f2*f2;

    u128 c;
    c = t0 >> 51; h[0] = (uint64_t)t0 & MASK51; t1 += c;
    c = t1 >> 51; h[1] = (uint64_t)t1 & MASK51; t2 += c;
    c = t2 >> 51; h[2] = (uint64_t)t2 & MASK51; t3 += c;
    c = t3 >> 51; h[3] = (uint64_t)t3 & MASK51; t4 += c;
    c = t4 >> 51; h[4] = (uint64_t)t4 & MASK51;
    uint64_t r0 = h[0] + (uint64_t)(c * 19ULL);
    h[0] = r0 & MASK51;
    h[1] += r0 >> 51;
    fe_reduce(h);
}

static void fe_tobytes(uint8_t s[32], const fe f) {
    fe t;
    fe_copy(t, f);
    fe_reduce(t);
    uint64_t q = (t[0] + 19ULL) >> 51;
    q = (t[1] + q) >> 51;
    q = (t[2] + q) >> 51;
    q = (t[3] + q) >> 51;
    q = (t[4] + q) >> 51;
    t[0] += 19ULL * q;
    uint64_t c;
    c = t[0] >> 51; t[0] &= MASK51; t[1] += c;
    c = t[1] >> 51; t[1] &= MASK51; t[2] += c;
    c = t[2] >> 51; t[2] &= MASK51; t[3] += c;
    c = t[3] >> 51; t[3] &= MASK51; t[4] += c;
    t[4] &= MASK51;

    uint64_t w[4];
    w[0] =  t[0]        | (t[1] << 51);
    w[1] = (t[1] >> 13) | (t[2] << 38);
    w[2] = (t[2] >> 26) | (t[3] << 25);
    w[3] = (t[3] >> 39) | (t[4] << 12);
    for (int i = 0; i < 4; i++) {
        for (int b = 0; b < 8; b++) s[8 * i + b] = (uint8_t)(w[i] >> (8 * b));
    }
}

static void fe_frombytes(fe h, const uint8_t s[32]) {
    uint64_t w[4] = {0, 0, 0, 0};
    for (int i = 0; i < 4; i++) {
        for (int b = 0; b < 8; b++) w[i] |= ((uint64_t)s[8 * i + b]) << (8 * b);
    }
    w[3] &= (1ULL << 63) - 1ULL;
    h[0] =  w[0] & MASK51;
    h[1] = ((w[0] >> 51) | (w[1] << 13)) & MASK51;
    h[2] = ((w[1] >> 38) | (w[2] << 26)) & MASK51;
    h[3] = ((w[2] >> 25) | (w[3] << 39)) & MASK51;
    h[4] =  (w[3] >> 12) & MASK51;
}

static int fe_isnonzero(const fe f) {
    uint8_t s[32];
    fe_tobytes(s, f);
    uint8_t acc = 0;
    for (int i = 0; i < 32; i++) acc |= s[i];
    return acc != 0;
}

static int fe_isnegative(const fe f) {
    uint8_t s[32];
    fe_tobytes(s, f);
    return s[0] & 1;
}

static void sol_secure_zero(void *p, size_t n) {
    volatile uint8_t *vp = (volatile uint8_t *)p;
    while (n--) {
        *vp++ = 0U;
    }
    __asm__ __volatile__("" : : "r"(p) : "memory");
}

static inline void fe_cmov(fe f, const fe g, uint64_t cond) {
    uint64_t mask = 0ULL - (cond & 1ULL);
    __asm__ __volatile__("" : "+r"(mask) : : "memory");
    f[0] ^= mask & (f[0] ^ g[0]);
    f[1] ^= mask & (f[1] ^ g[1]);
    f[2] ^= mask & (f[2] ^ g[2]);
    f[3] ^= mask & (f[3] ^ g[3]);
    f[4] ^= mask & (f[4] ^ g[4]);
}

static void fe_pow(fe out, const fe base, const uint8_t exp[32]) {
    fe r, b, tmp;
    fe_one(r);
    fe_copy(b, base);
    for (int i = 0; i < 256; i++) {
        uint64_t bit = (uint64_t)((exp[i >> 3] >> (i & 7)) & 1U);
        fe_mul(tmp, r, b);
        fe_cmov(r, tmp, bit);
        fe_sq(b, b);
    }
    fe_copy(out, r);
}

/* Addition-chain Fermat inverse: z^(2^255 - 21) in 254 squarings + 11 multiplies */
static void fe_invert(fe out, const fe z) {
    fe t0, t1, t2, t3;
    int i;
    fe_sq(t0, z);
    fe_sq(t1, t0);
    fe_sq(t1, t1);
    fe_mul(t1, z, t1);
    fe_mul(t0, t0, t1);
    fe_sq(t2, t0);
    fe_mul(t1, t1, t2);
    fe_sq(t2, t1);
    for (i = 1; i < 5; i++) fe_sq(t2, t2);
    fe_mul(t1, t2, t1);
    fe_sq(t2, t1);
    for (i = 1; i < 10; i++) fe_sq(t2, t2);
    fe_mul(t2, t2, t1);
    fe_sq(t3, t2);
    for (i = 1; i < 20; i++) fe_sq(t3, t3);
    fe_mul(t2, t3, t2);
    fe_sq(t2, t2);
    for (i = 1; i < 10; i++) fe_sq(t2, t2);
    fe_mul(t1, t2, t1);
    fe_sq(t2, t1);
    for (i = 1; i < 50; i++) fe_sq(t2, t2);
    fe_mul(t2, t2, t1);
    fe_sq(t3, t2);
    for (i = 1; i < 100; i++) fe_sq(t3, t3);
    fe_mul(t2, t3, t2);
    fe_sq(t2, t2);
    for (i = 1; i < 50; i++) fe_sq(t2, t2);
    fe_mul(t1, t2, t1);
    fe_sq(t1, t1);
    for (i = 1; i < 5; i++) fe_sq(t1, t1);
    fe_mul(out, t1, t0);
}

static void fe_pow22523(fe out, const fe z) {
    uint8_t e[32];
    memset(e, 0xFF, 32);
    e[0]  = 0xFD;
    e[31] = 0x0F;
    fe_pow(out, z, e);
}

/* =========================================================================
 * Extended Twisted Edwards Point Arithmetic with C11 Atomic Once-Init
 * ========================================================================= */
typedef struct { fe X, Y, Z, T; } ge_p3;

static _Atomic int g_ed_inited = 0; /* 0=uninit, 1=initing, 2=ready */
static fe    g_const_d;
static fe    g_const_2d;
static fe    g_const_sqrtm1;
static ge_p3 g_base_pow2[256];

static inline void ge_zero(ge_p3 *p) {
    fe_zero(p->X); fe_one(p->Y); fe_one(p->Z); fe_zero(p->T);
}

static inline void ge_cmov(ge_p3 *dst, const ge_p3 *src, uint64_t cond) {
    fe_cmov(dst->X, src->X, cond);
    fe_cmov(dst->Y, src->Y, cond);
    fe_cmov(dst->Z, src->Z, cond);
    fe_cmov(dst->T, src->T, cond);
}

/* Dedicated extended Edwards doubling (a = -1): 4S + 4M, zero curve-d multiply */
static inline void ge_double(ge_p3 *r, const ge_p3 *p) {
    fe A, B, C, D, E, F, G, H, t0;
    fe_sq(A, p->X);
    fe_sq(B, p->Y);
    fe_sq(C, p->Z);
    fe_add(C, C, C);
    fe_neg(D, A);              /* D = a * A = -A */
    fe_add(t0, p->X, p->Y);
    fe_sq(E, t0);
    fe_sub(E, E, A);
    fe_sub(E, E, B);           /* E = (X+Y)^2 - A - B */
    fe_add(G, D, B);           /* G = B - A */
    fe_sub(F, G, C);           /* F = G - 2*Z^2 */
    fe_sub(H, D, B);           /* H = -A - B */

    fe_mul(r->X, E, F);
    fe_mul(r->Y, G, H);
    fe_mul(r->T, E, H);
    fe_mul(r->Z, F, G);
}

/* Extended Edwards unified addition using hoisted g_const_2d (zero Fermat inversion) */
static inline void ge_add(ge_p3 *r, const ge_p3 *p, const ge_p3 *q) {
    fe ym_x1, yp_x1, ym_x2, yp_x2, A, B, C, D, E, F, G, H;
    fe_sub(ym_x1, p->Y, p->X);
    fe_add(yp_x1, p->Y, p->X);
    fe_sub(ym_x2, q->Y, q->X);
    fe_add(yp_x2, q->Y, q->X);

    fe_mul(A, ym_x1, ym_x2);
    fe_mul(B, yp_x1, yp_x2);
    fe_mul(C, p->T, q->T);
    fe_mul(C, C, g_const_2d);
    fe_mul(D, p->Z, q->Z);
    fe_add(D, D, D);

    fe_sub(E, B, A);
    fe_sub(F, D, C);
    fe_add(G, D, C);
    fe_add(H, B, A);

    fe_mul(r->X, E, F);
    fe_mul(r->Y, G, H);
    fe_mul(r->T, E, H);
    fe_mul(r->Z, F, G);
}

static int ge_frombytes_raw(ge_p3 *h, const uint8_t s[32]) {
    uint8_t ybytes[32];
    memcpy(ybytes, s, 32);
    uint8_t sign = (s[31] >> 7) & 1U;
    ybytes[31] &= 0x7FU;
    static const uint8_t P_BYTES[32] = {
        0xed,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
        0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0x7f
    };
    int ge_p = 1;
    for (int i = 31; i >= 0; i--) {
        if (ybytes[i] < P_BYTES[i]) { ge_p = 0; break; }
        if (ybytes[i] > P_BYTES[i]) { ge_p = 1; break; }
    }
    if (ge_p) return 0;

    fe y, y2, u, v, v3, v7, uv7, x, vx2, check, one;
    fe_one(one);
    fe_frombytes(y, ybytes);
    fe_sq(y2, y);
    fe_sub(u, y2, one);
    fe_mul(v, g_const_d, y2);
    fe_add(v, v, one);

    fe_sq(v3, v); fe_mul(v3, v3, v);
    fe_sq(v7, v3); fe_mul(v7, v7, v);
    fe_mul(uv7, u, v7);
    fe_pow22523(x, uv7);
    fe_mul(x, x, u);
    fe_mul(x, x, v3);

    fe_sq(vx2, x); fe_mul(vx2, vx2, v);
    fe_sub(check, vx2, u);
    if (fe_isnonzero(check)) {
        fe_add(check, vx2, u);
        if (fe_isnonzero(check)) return 0;
        fe_mul(x, x, g_const_sqrtm1);
    }
    if (!fe_isnonzero(x) && sign) return 0;
    if ((uint8_t)fe_isnegative(x) != sign) fe_neg(x, x);

    fe_copy(h->X, x);
    fe_copy(h->Y, y);
    fe_one(h->Z);
    fe_mul(h->T, x, y);
    return 1;
}

static void ed25519_init_once(void) {
    if (atomic_load_explicit(&g_ed_inited, memory_order_acquire) == 2) return;

    int expected = 0;
    if (atomic_compare_exchange_strong_explicit(
            &g_ed_inited, &expected, 1, memory_order_acq_rel, memory_order_acquire)) {
        /* d = -121665 / 121666 mod p */
        fe num, den, inv;
        fe_zero(num); num[0] = 121665ULL; fe_neg(num, num);
        fe_zero(den); den[0] = 121666ULL;
        fe_invert(inv, den);
        fe_mul(g_const_d, num, inv);
        fe_add(g_const_2d, g_const_d, g_const_d);

        /* sqrt(-1) = 2^((p-1)/4) mod p */
        fe two; fe_zero(two); two[0] = 2ULL;
        uint8_t e[32];
        memset(e, 0xFF, 32);
        e[0]  = 0xFB;
        e[31] = 0x1F;
        fe_pow(g_const_sqrtm1, two, e);

        /* Precompute [2^i * B] for i in 0..255 */
        static const uint8_t B_ENC[32] = {
            0x58,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,
            0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66,0x66
        };
        ge_frombytes_raw(&g_base_pow2[0], B_ENC);
        for (int i = 1; i < 256; i++) {
            ge_double(&g_base_pow2[i], &g_base_pow2[i - 1]);
        }
        atomic_store_explicit(&g_ed_inited, 2, memory_order_release);
    } else {
        while (atomic_load_explicit(&g_ed_inited, memory_order_acquire) != 2) {
#if defined(__x86_64__) || defined(_M_X64)
            __asm__ __volatile__("pause" ::: "memory");
#endif
        }
    }
}

static int ge_frombytes(ge_p3 *h, const uint8_t s[32]) {
    ed25519_init_once();
    return ge_frombytes_raw(h, s);
}

static void ge_tobytes(uint8_t s[32], const ge_p3 *p) {
    fe recip, x, y;
    fe_invert(recip, p->Z);
    fe_mul(x, p->X, recip);
    fe_mul(y, p->Y, recip);
    fe_tobytes(s, y);
    s[31] ^= (uint8_t)(fe_isnegative(x) << 7);
}

/* Constant-time basepoint scalar multiplication: zero secret-bit branches */
static void ge_scalarmult_base(ge_p3 *out, const uint8_t scalar[32]) {
    ed25519_init_once();
    ge_p3 acc, tmp;
    ge_zero(&acc);
    for (int i = 0; i < 256; i++) {
        uint64_t bit = (uint64_t)((scalar[i >> 3] >> (i & 7)) & 1U);
        ge_add(&tmp, &acc, &g_base_pow2[i]);
        ge_cmov(&acc, &tmp, bit);
    }
    *out = acc;
    sol_secure_zero(&acc, sizeof(acc));
    sol_secure_zero(&tmp, sizeof(tmp));
}

/* Constant-time variable-base scalar multiplication: zero secret-bit branches */
static void ge_scalarmult(ge_p3 *out, const uint8_t scalar[32], const ge_p3 *P) {
    ed25519_init_once();
    ge_p3 acc, cur, tmp;
    ge_zero(&acc);
    cur = *P;
    for (int i = 0; i < 256; i++) {
        uint64_t bit = (uint64_t)((scalar[i >> 3] >> (i & 7)) & 1U);
        ge_add(&tmp, &acc, &cur);
        ge_cmov(&acc, &tmp, bit);
        ge_double(&tmp, &cur);
        cur = tmp;
    }
    *out = acc;
    sol_secure_zero(&acc, sizeof(acc));
    sol_secure_zero(&cur, sizeof(cur));
    sol_secure_zero(&tmp, sizeof(tmp));
}

/* =========================================================================
 * Constant-Time Scalar Arithmetic modulo L = 2^252 + 27742317777372353535851937790883648493
 * ========================================================================= */
static const uint8_t ED25519_L[32] = {
    0xed,0xd3,0xf5,0x5c,0x1a,0x63,0x12,0x58,0xd6,0x9c,0xf7,0xa2,0xde,0xf9,0xde,0x14,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x10
};

/* Constant-time little-endian unsigned comparison: -1 if a<b, 0 if a==b, 1 if a>b */
static int bn_cmp(const uint8_t *a, const uint8_t *b, size_t n) {
    uint32_t gt = 0U;
    uint32_t lt = 0U;
    for (size_t i = n; i > 0; i--) {
        uint32_t av = (uint32_t)a[i - 1];
        uint32_t bv = (uint32_t)b[i - 1];
        uint32_t not_decided = 1U ^ (gt | lt);
        uint32_t is_gt = ((bv - av) >> 31) & 1U;
        uint32_t is_lt = ((av - bv) >> 31) & 1U;
        gt |= not_decided & is_gt;
        lt |= not_decided & is_lt;
    }
    return (int)gt - (int)lt;
}

/* Constant-time subtraction: out = a - b (mod 2^(8n)), returns final borrow (0 or 1) */
static uint32_t bn_sub(uint8_t *out, const uint8_t *a, const uint8_t *b, size_t n) {
    uint32_t borrow = 0U;
    for (size_t i = 0; i < n; i++) {
        uint32_t diff = (uint32_t)a[i] - (uint32_t)b[i] - borrow;
        out[i] = (uint8_t)(diff & 0xFFU);
        borrow = (diff >> 31) & 1U;
    }
    return borrow;
}

static void bn_shl1(uint8_t *a, size_t n) {
    uint8_t carry = 0;
    for (size_t i = 0; i < n; i++) {
        uint8_t next = (uint8_t)(a[i] >> 7);
        a[i] = (uint8_t)((a[i] << 1) | carry);
        carry = next;
    }
}

/* Constant-time modular reduction mod L using mask-based conditional selection */
static void sc_reduce_le(uint8_t out[32], const uint8_t *in, size_t len) {
    uint8_t rem[33];
    uint8_t sub_tmp[33];
    uint8_t modL[33];
    memset(rem, 0, sizeof(rem));
    memset(sub_tmp, 0, sizeof(sub_tmp));
    memset(modL, 0, sizeof(modL));
    memcpy(modL, ED25519_L, 32);

    for (size_t bit = len * 8; bit > 0; bit--) {
        size_t idx = bit - 1;
        bn_shl1(rem, 33);
        rem[0] |= (uint8_t)((in[idx >> 3] >> (idx & 7)) & 1U);
        uint32_t borrow = bn_sub(sub_tmp, rem, modL, 33);
        uint32_t mask32 = 0U - (1U ^ borrow);
        __asm__ __volatile__("" : "+r"(mask32) : : "memory");
        uint8_t mask = (uint8_t)(mask32 & 0xFFU);
        for (size_t j = 0; j < 33; j++) {
            rem[j] ^= (uint8_t)(mask & (rem[j] ^ sub_tmp[j]));
        }
    }
    memcpy(out, rem, 32);
    sol_secure_zero(rem, sizeof(rem));
    sol_secure_zero(sub_tmp, sizeof(sub_tmp));
}

/* Constant-time s = (k * a + r) mod L: fixed loop bounds, zero early exit on carry */
static void sc_muladd(uint8_t out[32], const uint8_t k[32], const uint8_t a[32], const uint8_t r[32]) {
    uint8_t prod[65];
    memset(prod, 0, sizeof(prod));
    for (int i = 0; i < 32; i++) {
        uint32_t carry = 0;
        for (int j = 0; j < 32; j++) {
            uint32_t acc = (uint32_t)prod[i + j] + (uint32_t)k[i] * (uint32_t)a[j] + carry;
            prod[i + j] = (uint8_t)(acc & 0xFFU);
            carry = acc >> 8;
        }
        prod[i + 32] = (uint8_t)(prod[i + 32] + carry);
    }
    uint32_t carry = 0;
    for (int i = 0; i < 32; i++) {
        uint32_t acc = (uint32_t)prod[i] + (uint32_t)r[i] + carry;
        prod[i] = (uint8_t)(acc & 0xFFU);
        carry = acc >> 8;
    }
    for (int i = 32; i < 65; i++) {
        uint32_t acc = (uint32_t)prod[i] + carry;
        prod[i] = (uint8_t)(acc & 0xFFU);
        carry = acc >> 8;
    }
    sc_reduce_le(out, prod, 65);
    sol_secure_zero(prod, sizeof(prod));
}

void ns_ed25519_publickey(const uint8_t seed[32], uint8_t pk[32]) {
    uint8_t h[64];
    ns_sha512(seed, 32, h);
    h[0]  &= 248U;
    h[31] &= 127U;
    h[31] |= 64U;
    ge_p3 A;
    ge_scalarmult_base(&A, h);
    ge_tobytes(pk, &A);
    sol_secure_zero(h, sizeof(h));
    sol_secure_zero(&A, sizeof(A));
}

void ns_ed25519_sign(const uint8_t *msg, size_t msg_len,
                     const uint8_t seed[32], const uint8_t pk[32],
                     uint8_t sig[64]) {
    uint8_t h[64], a[32];
    ns_sha512(seed, 32, h);
    memcpy(a, h, 32);
    a[0]  &= 248U;
    a[31] &= 127U;
    a[31] |= 64U;

    ns_sha512_ctx sctx;
    uint8_t rhash[64], r[32];
    ns_sha512_init(&sctx);
    ns_sha512_update(&sctx, h + 32, 32);
    if (msg_len > 0) ns_sha512_update(&sctx, msg, msg_len);
    ns_sha512_final(&sctx, rhash);
    sc_reduce_le(r, rhash, 64);

    ge_p3 R;
    ge_scalarmult_base(&R, r);
    ge_tobytes(sig, &R);

    uint8_t khash[64], k[32];
    ns_sha512_init(&sctx);
    ns_sha512_update(&sctx, sig, 32);
    ns_sha512_update(&sctx, pk, 32);
    if (msg_len > 0) ns_sha512_update(&sctx, msg, msg_len);
    ns_sha512_final(&sctx, khash);
    sc_reduce_le(k, khash, 64);

    sc_muladd(sig + 32, k, a, r);

    sol_secure_zero(h, sizeof(h));
    sol_secure_zero(a, sizeof(a));
    sol_secure_zero(rhash, sizeof(rhash));
    sol_secure_zero(r, sizeof(r));
    sol_secure_zero(khash, sizeof(khash));
    sol_secure_zero(k, sizeof(k));
    sol_secure_zero(&sctx, sizeof(sctx));
    sol_secure_zero(&R, sizeof(R));
}

/* Reject 8-torsion small-order points: [8]P == identity (X == 0, Y == Z) iff P has order | 8 */
static int ge_is_small_order(const ge_p3 *P) {
    ge_p3 p2, p4, p8;
    ge_double(&p2, P);
    ge_double(&p4, &p2);
    ge_double(&p8, &p4);
    fe diff_yz;
    fe_sub(diff_yz, p8.Y, p8.Z);
    return (!fe_isnonzero(p8.X) && !fe_isnonzero(diff_yz));
}

int ns_ed25519_verify(const uint8_t *msg, size_t msg_len,
                      const uint8_t pk[32], const uint8_t sig[64]) {
    if (!pk || !sig || (!msg && msg_len > 0)) return 0;
    if (bn_cmp(sig + 32, ED25519_L, 32) >= 0) return 0;

    ge_p3 A, R, sB, kA, rhs;
    if (!ge_frombytes(&A, pk))  return 0;
    if (!ge_frombytes(&R, sig)) return 0;
    if (ge_is_small_order(&A) || ge_is_small_order(&R)) return 0;

    ns_sha512_ctx sctx;
    uint8_t khash[64], k[32];
    ns_sha512_init(&sctx);
    ns_sha512_update(&sctx, sig, 32);
    ns_sha512_update(&sctx, pk, 32);
    if (msg_len > 0) ns_sha512_update(&sctx, msg, msg_len);
    ns_sha512_final(&sctx, khash);
    sc_reduce_le(k, khash, 64);

    ge_scalarmult_base(&sB, sig + 32);
    ge_scalarmult(&kA, k, &A);
    ge_add(&rhs, &R, &kA);

    uint8_t enc_lhs[32], enc_rhs[32];
    ge_tobytes(enc_lhs, &sB);
    ge_tobytes(enc_rhs, &rhs);
    volatile uint8_t diff = 0;
    for (int i = 0; i < 32; i++) diff = (uint8_t)(diff | (uint8_t)(enc_lhs[i] ^ enc_rhs[i]));
    sol_secure_zero(khash, sizeof(khash));
    sol_secure_zero(k, sizeof(k));
    sol_secure_zero(&sctx, sizeof(sctx));
    return diff == 0;
}

/* =========================================================================
 * Official FIPS 180-4 and RFC 8032 Section 7.1 Self-Test
 * ========================================================================= */
int ns_crypto_selftest(void) {
    ed25519_init_once();

    uint8_t d256[32];
    char hex256[65];
    ns_sha256((const uint8_t *)"abc", 3, d256);
    ns_hex_encode(d256, 32, hex256);
    if (strcmp(hex256, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") != 0)
        return -1;

    uint8_t d512[64];
    char hex512[129];
    ns_sha512((const uint8_t *)"abc", 3, d512);
    ns_hex_encode(d512, 64, hex512);
    if (strcmp(hex512,
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
        "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f") != 0)
        return -2;

    uint8_t sk1[32], pk1[32], sig1[64];
    char pk1_hex[65], sig1_hex[129];
    ns_hex_decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", sk1, 32);
    ns_ed25519_publickey(sk1, pk1);
    ns_hex_encode(pk1, 32, pk1_hex);
    if (strcmp(pk1_hex, "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a") != 0) {
        sol_secure_zero(sk1, sizeof(sk1));
        return -3;
    }
    ns_ed25519_sign(NULL, 0, sk1, pk1, sig1);
    sol_secure_zero(sk1, sizeof(sk1));
    ns_hex_encode(sig1, 64, sig1_hex);
    if (strcmp(sig1_hex,
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b") != 0)
        return -4;
    if (!ns_ed25519_verify(NULL, 0, pk1, sig1)) return -5;

    uint8_t sk2[32], pk2[32], sig2[64], msg2[1] = {0x72};
    char sig2_hex[129];
    ns_hex_decode("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb", sk2, 32);
    ns_ed25519_publickey(sk2, pk2);
    ns_ed25519_sign(msg2, 1, sk2, pk2, sig2);
    sol_secure_zero(sk2, sizeof(sk2));
    ns_hex_encode(sig2, 64, sig2_hex);
    if (strcmp(sig2_hex,
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
        "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00") != 0)
        return -6;
    if (!ns_ed25519_verify(msg2, 1, pk2, sig2)) return -7;
    sig2[0] ^= 0x01U;
    if (ns_ed25519_verify(msg2, 1, pk2, sig2)) return -8;

    uint8_t sk3[32], pk3[32], sig3[64], msg3[2] = {0xaf, 0x82};
    char sig3_hex[129];
    ns_hex_decode("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7", sk3, 32);
    ns_ed25519_publickey(sk3, pk3);
    ns_ed25519_sign(msg3, 2, sk3, pk3, sig3);
    sol_secure_zero(sk3, sizeof(sk3));
    ns_hex_encode(sig3, 64, sig3_hex);
    if (strcmp(sig3_hex,
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
        "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a") != 0)
        return -9;
    if (!ns_ed25519_verify(msg3, 2, pk3, sig3)) return -10;

    return 0;
}
