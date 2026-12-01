#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "common.h"
#include "include/hiae.h"

#include "aes-bs8.h"

#define ENC_RATE  48 /* three state updates per bitsliced AESL batch */
#define DEC_RATE  32 /* two state updates per bitsliced AESL batch */
#define ALIGNMENT 32

#if SIZE_MAX > 0x1fffffffffffffffULL
#    define LENGTH_OK(LEN) ((LEN) <= (size_t) 0x1fffffffffffffffULL)
#else
#    define LENGTH_OK(LEN) 1
#endif

/* The state is sixteen unpacked AES blocks in a rolling array: logical block Si
 * lives at physical index (off + i) mod 16, and the Rol() of every update
 * becomes off += 1.
 * Only the AESL inputs of a wave are packed into the bitsliced domain.
 *
 * Update(x) is a nonlinear feedback shift register step: the new block entering the
 * register is AESL(S13) ^ AESL(S0 ^ S1) ^ x, and that block is only used again as the
 * AESL(S13) operand three steps later.
 * Three consecutive steps therefore need six independent AESL evaluations, which are
 * batched into a single 8-lane bitsliced round:
 *
 *   lane 0: AESL(S0 ^ S1)        for step 0
 *   lane 1: AESL(S1 ^ S2)        for step 1
 *   lane 2: AESL(S2 ^ S3 ^ x0)   for step 2
 *   lane 3: AESL(S13)            for step 0
 *   lane 4: AESL(S14)            for step 1
 *   lane 5: AESL(S15)            for step 2
 *
 * During decryption the feedback input is the recovered plaintext, which shortens the
 * S0 ^ S1 dependency distance to two steps, so decryption batches four lanes instead. */

#define S(k) st[(off + (k)) & 15]

static const uint8_t hiae_zeros[ENC_RATE] = { 0 };

#ifdef SBOX_VECTORIZED

/* On the vector targets, three-step runs keep the AESL feedback loop inside the packed
 * domain: the D lanes of the next batch are N = Dout ^ Lout ^ x, computed directly from
 * the previous packed batch output.
 * The dependency cycle that limits throughput is then fold -> AESL -> fold, and the
 * pack, unpack and state maintenance all run off the critical path.
 * `bout` is the previous batch output, still packed; `xp` holds the previous wave's
 * inputs packed into lanes 3-5.
 * A pipe is primed at the start of a run of consecutive three-step waves and is only
 * valid for that run. */
typedef struct HiaePipe {
    Vec bout[8];
    Vec xp[8];
} HiaePipe;

/* Prime the pipe so that the first fold reproduces S13, S14 and S15: with a zero batch
 * output, the folded D lanes are exactly the packed xp lanes. */
__attribute__((always_inline)) static inline void
hiae_pipe_prime(AesBlock *const st, const size_t off, HiaePipe *const pipe)
{
    AesBlocks g;
    size_t    k;

    memset(g, 0, 12 * sizeof(uint32_t));
    lane_put(g, 3, S(13));
    lane_put(g, 4, S(14));
    lane_put(g, 5, S(15));
    pack6(g);
    memcpy(pipe->xp, g, sizeof(pipe->xp));
    for (k = 0; k < 8; k++) {
        pipe->bout[k] = VSPLAT(0);
    }
}

/* Merge freshly packed [Lin | x] lanes with the folded feedback lanes.
 * In the packed representation, block b of the batch lives at bit 7-b of every byte: the
 * Lin lanes are bits 7-5 and the x/D lanes bits 4-2, so folding the Lout lanes onto the
 * D lanes is a right shift by three.
 * Remembers the x lanes in xp for the next fold. */
__attribute__((always_inline)) static inline void
hiae_pipe_fold(Vec p[8], const Vec bo[8], Vec xp[8])
{
    size_t k;

    for (k = 0; k < 8; k++) {
        const Vec xl = p[k] & VSPLAT(0x1c1c1c1c);
        const Vec dl = ((bo[k] ^ (bo[k] >> 3)) & VSPLAT(0x1c1c1c1c)) ^ xp[k];

        xp[k] = xl;
        p[k]  = (p[k] ^ xl) | dl;
    }
}

__attribute__((always_inline)) static inline void
hiae_pipe_step(AesBlocks b, HiaePipe *const pipe)
{
    Vec q[8];

    memcpy(q, b, sizeof(AesBlocks));
    hiae_pipe_fold(q, pipe->bout, pipe->xp);
    round_q(q);
    memcpy(pipe->bout, q, sizeof(pipe->bout));
    memcpy(b, q, sizeof(AesBlocks));
}

#else

/* On the scalar targets, three-step waves gather the D lanes straight from the state and
 * use the fused pack/AESL/unpack batch: without wide registers, the packed-domain fold
 * would cost more than the boundary crossing it avoids. */
typedef int HiaePipe;

__attribute__((always_inline)) static inline void
hiae_pipe_prime(AesBlock *const st, const size_t off, HiaePipe *const pipe)
{
    (void) st;
    (void) off;
    (void) pipe;
}

#endif

/* The linear tail of one Update step: combine the two AESL lanes of the batch, emit a
 * keystream block when encrypting, apply the input corrections and write the new block.
 * `enc` and `zero_input` are compile-time constants at every call site, so the dead
 * branches fold away. */
__attribute__((always_inline)) static inline void
hiae_step(AesBlock *const st, const size_t off, const size_t j, const AesBlocks b,
          const size_t llane, const size_t dlane, const AesBlock x, uint8_t *const dst,
          const int enc, const int zero_input)
{
    AesBlock t, n;

    lane_get(t, b, llane);
    if (!zero_input) {
        block_xor_in(t, x);
    }
    if (enc) {
        AesBlock ks, r;

        block_rotl40(r, S(9 + j));
        block_xor(ks, t, r);
        block_to_bytes(dst + 16 * j, ks);
    }
    lane_get(n, b, dlane);
    block_xor_in(n, t);
    if (!zero_input) {
        block_xor_in(S(3 + j), x);
        block_xor_in(S(13 + j), x);
    }
    block_copy(S(j), n);
}

/* Gather and evaluate the AESL lanes of a two-step wave (also the bulk decryption batch)
 * and of a one-step wave. */
__attribute__((always_inline)) static inline void
hiae_batch2(AesBlock *const st, const size_t off, AesBlocks b)
{
    lane_put_xor(b, 0, S(0), S(1));
    lane_put_xor(b, 1, S(1), S(2));
    lane_put(b, 2, S(13));
    lane_put(b, 3, S(14));

    aes_batch4(b);
}

__attribute__((always_inline)) static inline void
hiae_batch1(AesBlock *const st, const size_t off, AesBlocks b)
{
    lane_put_xor(b, 0, S(0), S(1));
    lane_put(b, 1, S(13));
    memset(b + 8, 0, 8 * sizeof(uint32_t));

    aes_batch4(b);
}

__attribute__((always_inline)) static inline void
hiae_wave3(AesBlock *const st, const size_t off, uint8_t *const dst, const AesBlock x0,
           const AesBlock x1, const AesBlock x2, HiaePipe *const pipe, const int enc)
{
    AesBlocks b;

    lane_put_xor(b, 0, S(0), S(1));
    lane_put_xor(b, 1, S(1), S(2));
    lane_put_xor3(b, 2, S(2), S(3), x0);
#ifdef SBOX_VECTORIZED
    lane_put(b, 3, x0);
    lane_put(b, 4, x1);
    lane_put(b, 5, x2);

    pack6(b);
    hiae_pipe_step(b, pipe);
    unpack6(b);
#else
    (void) pipe;
    lane_put(b, 3, S(13));
    lane_put(b, 4, S(14));
    lane_put(b, 5, S(15));

    aes_batch6(b);
#endif

    hiae_step(st, off, 0, b, 0, 3, x0, dst, enc, 0);
    hiae_step(st, off, 1, b, 1, 4, x1, dst, enc, 0);
    hiae_step(st, off, 2, b, 2, 5, x2, dst, enc, 0);
}

__attribute__((always_inline)) static inline void
hiae_wave2(AesBlock *const st, const size_t off, uint8_t *const dst, const AesBlock x0,
           const AesBlock x1, const int enc)
{
    AesBlocks b;

    hiae_batch2(st, off, b);

    hiae_step(st, off, 0, b, 0, 2, x0, dst, enc, 0);
    hiae_step(st, off, 1, b, 1, 3, x1, dst, enc, 0);
}

__attribute__((always_inline)) static inline void
hiae_wave1(AesBlock *const st, const size_t off, uint8_t *const dst, const AesBlock x0,
           const int enc)
{
    AesBlocks b;

    hiae_batch1(st, off, b);

    hiae_step(st, off, 0, b, 0, 1, x0, dst, enc, 0);
}

/* Force-inlined so that the init and finalize diffuse loops fully expand and their pipe
 * stays in registers; small-message cost is dominated by those loops. */
__attribute__((always_inline)) static inline void
hiae_update3(AesBlock *const st, const size_t off, const AesBlock x0, const AesBlock x1,
             const AesBlock x2, HiaePipe *const pipe)
{
    hiae_wave3(st, off, NULL, x0, x1, x2, pipe, 0);
}

static void
hiae_update2(AesBlock *const st, const size_t off, const AesBlock x0, const AesBlock x1)
{
    hiae_wave2(st, off, NULL, x0, x1, 0);
}

static void
hiae_update1(AesBlock *const st, const size_t off, const AesBlock x0)
{
    hiae_wave1(st, off, NULL, x0, 0);
}

static void
hiae_enc3(AesBlock *const st, const size_t off, uint8_t *const dst, const uint8_t *const src,
          HiaePipe *const pipe)
{
    AesBlock x0, x1, x2;

    block_from_bytes(x0, src);
    block_from_bytes(x1, src + 16);
    block_from_bytes(x2, src + 32);
    hiae_wave3(st, off, dst, x0, x1, x2, pipe, 1);
}

static void
hiae_enc2(AesBlock *const st, const size_t off, uint8_t *const dst, const uint8_t *const src)
{
    AesBlock x0, x1;

    block_from_bytes(x0, src);
    block_from_bytes(x1, src + 16);
    hiae_wave2(st, off, dst, x0, x1, 1);
}

static void
hiae_enc1(AesBlock *const st, const size_t off, uint8_t *const dst, const uint8_t *const src)
{
    AesBlock x0;

    block_from_bytes(x0, src);
    hiae_wave1(st, off, dst, x0, 1);
}

static void
hiae_absorb3(AesBlock *const st, const size_t off, const uint8_t *const src, HiaePipe *const pipe)
{
    AesBlock x0, x1, x2;

    block_from_bytes(x0, src);
    block_from_bytes(x1, src + 16);
    block_from_bytes(x2, src + 32);
    hiae_update3(st, off, x0, x1, x2, pipe);
}

static void
hiae_dec2(AesBlock *const st, const size_t off, uint8_t *const dst, const uint8_t *const src)
{
    AesBlocks b;
    AesBlock  c0, c1, r, t, m, n;

    block_from_bytes(c0, src);
    block_from_bytes(c1, src + 16);

    hiae_batch2(st, off, b);

    block_rotl40(r, S(9));
    block_xor(t, c0, r);
    lane_get(m, b, 0);
    block_xor_in(m, t);
    block_to_bytes(dst, m);
    lane_get(n, b, 2);
    block_xor_in(n, t);
    block_xor_in(S(3), m);
    block_xor_in(S(13), m);
    block_copy(S(0), n);

    block_rotl40(r, S(10));
    block_xor(t, c1, r);
    lane_get(m, b, 1);
    block_xor_in(m, t);
    block_to_bytes(dst + 16, m);
    lane_get(n, b, 3);
    block_xor_in(n, t);
    block_xor_in(S(4), m);
    block_xor_in(S(14), m);
    block_copy(S(1), n);
}

/* Decrypt the last 1..16 ciphertext bytes: the DecPartial construction of the spec, with
 * a full final block as the len == 16 case. */
static void
hiae_declast(AesBlock *const st, const size_t off, uint8_t *const dst, const uint8_t *const src,
             const size_t len)
{
    uint8_t   pad[16], ksb[16];
    AesBlocks b;
    AesBlock  cn, l, d, r, ks, ci, t, m, n;

    memset(pad, 0, sizeof pad);
    memcpy(pad, src, len);
    block_from_bytes(cn, pad);

    hiae_batch1(st, off, b);

    lane_get(l, b, 0);
    lane_get(d, b, 1);
    block_rotl40(r, S(9));

    /* keystream that would have encrypted the zero-padded block */
    block_xor(ks, l, r);
    block_xor_in(ks, cn);
    block_to_bytes(ksb, ks);

    /* complete the partial ciphertext block with the keystream tail, so that the
     * recovered plaintext block matches the zero-padded encryption input */
    memcpy(pad + len, ksb + len, 16 - len);
    block_from_bytes(ci, pad);

    block_xor(t, ci, r);
    block_xor(m, l, t);
    block_xor(n, d, t);
    block_xor_in(S(3), m);
    block_xor_in(S(13), m);
    block_copy(S(0), n);

    block_to_bytes(pad, m);
    memcpy(dst, pad, len);
}

static void
hiae_init(AesBlock *const st, const uint8_t *key, const uint8_t *nonce)
{
    static const uint8_t c0_bytes[16] = { 0x32, 0x43, 0xf6, 0xa8, 0x88, 0x5a, 0x30, 0x8d,
                                          0x31, 0x31, 0x98, 0xa2, 0xe0, 0x37, 0x07, 0x34 };
    static const uint8_t c1_bytes[16] = { 0x4a, 0x40, 0x93, 0x82, 0x22, 0x99, 0xf3, 0x1d,
                                          0x00, 0x82, 0xef, 0xa9, 0x8e, 0xc4, 0xe6, 0xc8 };
    AesBlock             c0, c1, k0, k1, n;
    HiaePipe             pipe;
    size_t               i, off;

    block_from_bytes(c0, c0_bytes);
    block_from_bytes(c1, c1_bytes);
    block_from_bytes(k0, key);
    block_from_bytes(k1, key + 16);
    block_from_bytes(n, nonce);

    block_copy(st[0], c0);
    block_copy(st[1], k0);
    block_copy(st[2], c0);
    block_copy(st[3], n);
    memset(st[4], 0, 16);
    block_copy(st[5], k0);
    memset(st[6], 0, 16);
    block_copy(st[7], c1);
    block_copy(st[8], k1);
    memset(st[9], 0, 16);
    block_xor(st[10], n, k1);
    block_copy(st[11], c0);
    block_copy(st[12], c1);
    block_copy(st[13], k1);
    memset(st[14], 0, 16);
    block_xor(st[15], c0, c1);

    /* Diffuse(k0, k1): 32 updates alternating between k0 and k1 */
    off = 0;
    hiae_pipe_prime(st, off, &pipe);
    for (i = 0; i < 5; i++) {
        hiae_update3(st, off, k0, k1, k0, &pipe);
        off = (off + 3) & 15;
        hiae_update3(st, off, k1, k0, k1, &pipe);
        off = (off + 3) & 15;
    }
    hiae_update2(st, off, k0, k1);
    /* 32 updates in total: the rotation offset is back to 0 */
}

static void
hiae_finalize(AesBlock *const st, size_t off, const uint64_t adlen, const uint64_t mlen,
              uint8_t *const mac)
{
    AesBlock t, tag;
    HiaePipe pipe;
    size_t   i;

    t[0] = (uint32_t) (adlen << 3);
    t[1] = (uint32_t) (adlen >> 29);
    t[2] = (uint32_t) (mlen << 3);
    t[3] = (uint32_t) (mlen >> 29);

    /* Diffuse(t, t) */
    hiae_pipe_prime(st, off, &pipe);
    for (i = 0; i < 10; i++) {
        hiae_update3(st, off, t, t, t, &pipe);
        off = (off + 3) & 15;
    }
    hiae_update2(st, off, t, t);

    block_copy(tag, st[0]);
    for (i = 1; i < 16; i++) {
        block_xor_in(tag, st[i]);
    }
    block_to_bytes(mac, tag);
}

#ifdef SBOX_VECTORIZED

/* Process whole three-step waves back to back, keeping the packed feedback in vector
 * registers across iterations: the serial fold -> AESL -> fold chain never touches
 * memory.
 * Encrypts when `enc` is set, otherwise only absorbs.
 * With zero_input set, the wave inputs are all-zero (keystream generation) and the state
 * XORs vanish.
 * Returns the new rotation offset after processing (total / 48) * 48 bytes. */
__attribute__((always_inline)) static inline size_t
hiae_bulk3(AesBlock *const st, size_t off, uint8_t *dst, const uint8_t *src, const size_t total,
           const int enc, const int zero_input)
{
    HiaePipe  pipe;
    Vec       bo[8], xpv[8];
    AesBlocks g;
    AesBlock  x0, x1, x2;
    size_t    i, k;

    if (total < ENC_RATE) {
        return off;
    }
    hiae_pipe_prime(st, off, &pipe);
    memcpy(xpv, pipe.xp, sizeof(pipe.xp));
    memcpy(bo, pipe.bout, sizeof(pipe.bout));
    if (zero_input) {
        memset(x0, 0, sizeof(AesBlock));
        memset(x1, 0, sizeof(AesBlock));
        memset(x2, 0, sizeof(AesBlock));
    }

    for (i = 0; i + ENC_RATE <= total; i += ENC_RATE) {
        Vec p[8], u[8];

        if (!zero_input) {
            block_from_bytes(x0, src + i);
            block_from_bytes(x1, src + i + 16);
            block_from_bytes(x2, src + i + 32);
        }
        lane_put_xor(g, 0, S(0), S(1));
        lane_put_xor(g, 1, S(1), S(2));
        if (zero_input) {
            lane_put_xor(g, 2, S(2), S(3));
            memset(g + 12, 0, 12 * sizeof(uint32_t));
        } else {
            lane_put_xor3(g, 2, S(2), S(3), x0);
            lane_put(g, 3, x0);
            lane_put(g, 4, x1);
            lane_put(g, 5, x2);
        }
        memcpy(p, g, 6 * sizeof(Vec));
        pack_q(p, 6);
        hiae_pipe_fold(p, bo, xpv);
        round_q(p);
        for (k = 0; k < 8; k++) {
            bo[k] = p[k];
            u[k]  = p[k];
        }
        unpack_q(u, 6);
        memcpy(g, u, 6 * sizeof(Vec));

        hiae_step(st, off, 0, g, 0, 3, x0, enc ? dst + i : NULL, enc, zero_input);
        hiae_step(st, off, 1, g, 1, 4, x1, enc ? dst + i : NULL, enc, zero_input);
        hiae_step(st, off, 2, g, 2, 5, x2, enc ? dst + i : NULL, enc, zero_input);

        off = (off + 3) & 15;
    }
    return off;
}

#else

__attribute__((always_inline)) static inline size_t
hiae_bulk3(AesBlock *const st, size_t off, uint8_t *dst, const uint8_t *src, const size_t total,
           const int enc, const int zero_input)
{
    HiaePipe pipe;
    size_t   i;

    hiae_pipe_prime(st, off, &pipe);
    for (i = 0; i + ENC_RATE <= total; i += ENC_RATE) {
        const uint8_t *const s = zero_input ? hiae_zeros : src + i;

        if (enc) {
            hiae_enc3(st, off, dst + i, s, &pipe);
        } else {
            hiae_absorb3(st, off, s, &pipe);
        }
        off = (off + 3) & 15;
    }
    return off;
}

#endif

static size_t
hiae_enc_bulk3(AesBlock *const st, const size_t off, uint8_t *dst, const uint8_t *src,
               const size_t total)
{
    return hiae_bulk3(st, off, dst, src, total, 1, 0);
}

static size_t
hiae_absorb_bulk3(AesBlock *const st, const size_t off, const uint8_t *src, const size_t total)
{
    return hiae_bulk3(st, off, NULL, src, total, 0, 0);
}

static size_t
hiae_stream_bulk3(AesBlock *const st, const size_t off, uint8_t *dst, const size_t total)
{
    return hiae_bulk3(st, off, dst, NULL, total, 1, 1);
}

/* Zero-pad and process the last 1..47 bytes of a message (or of the keystream), writing
 * `left` ciphertext bytes to dst.
 * Returns the new rotation offset. */
static size_t
hiae_enc_tail(AesBlock *const st, const size_t off, uint8_t *const dst, const uint8_t *const src,
              const size_t left)
{
    CRYPTO_ALIGN(ALIGNMENT) uint8_t srcpad[ENC_RATE];
    CRYPTO_ALIGN(ALIGNMENT) uint8_t dstpad[ENC_RATE];
    const size_t                    nblocks = (left + 15) / 16;

    memset(srcpad, 0, sizeof srcpad);
    memcpy(srcpad, src, left);
    if (nblocks == 3) {
        HiaePipe pipe;

        hiae_pipe_prime(st, off, &pipe);
        hiae_enc3(st, off, dstpad, srcpad, &pipe);
    } else if (nblocks == 2) {
        hiae_enc2(st, off, dstpad, srcpad);
    } else {
        hiae_enc1(st, off, dstpad, srcpad);
    }
    memcpy(dst, dstpad, left);
    return (off + nblocks) & 15;
}

static size_t
hiae_absorb_tail(AesBlock *const st, const size_t off, const uint8_t *const src, const size_t left)
{
    CRYPTO_ALIGN(ALIGNMENT) uint8_t pad[ENC_RATE];
    AesBlock                        x0, x1;
    const size_t                    nblocks = (left + 15) / 16;

    memset(pad, 0, sizeof pad);
    memcpy(pad, src, left);
    if (nblocks == 3) {
        HiaePipe pipe;

        hiae_pipe_prime(st, off, &pipe);
        hiae_absorb3(st, off, pad, &pipe);
    } else if (nblocks == 2) {
        block_from_bytes(x0, pad);
        block_from_bytes(x1, pad + 16);
        hiae_update2(st, off, x0, x1);
    } else {
        block_from_bytes(x0, pad);
        hiae_update1(st, off, x0);
    }
    return (off + nblocks) & 15;
}

static size_t
hiae_absorb_ad(AesBlock *const st, size_t off, const uint8_t *ad, const size_t adlen)
{
    const size_t i = (adlen / ENC_RATE) * ENC_RATE;

    off = hiae_absorb_bulk3(st, off, ad, adlen);
    if (adlen > i) {
        off = hiae_absorb_tail(st, off, ad + i, adlen - i);
    }
    return off;
}

int
hiae_encrypt_detached(uint8_t *c, uint8_t *mac, const uint8_t *m, size_t mlen, const uint8_t *ad,
                      size_t adlen, const uint8_t *npub, const uint8_t *k)
{
    CRYPTO_ALIGN(ALIGNMENT) AesBlock st[16];
    size_t                           off, i;

    if (!LENGTH_OK(mlen) || !LENGTH_OK(adlen)) {
        return -1;
    }
    hiae_init(st, k, npub);
    off = hiae_absorb_ad(st, 0, ad, adlen);

    off = hiae_enc_bulk3(st, off, c, m, mlen);
    i   = (mlen / ENC_RATE) * ENC_RATE;
    if (mlen > i) {
        off = hiae_enc_tail(st, off, c + i, m + i, mlen - i);
    }

    hiae_finalize(st, off, adlen, mlen, mac);

    return 0;
}

int
hiae_encrypt(uint8_t *c, const uint8_t *m, size_t mlen, const uint8_t *ad, size_t adlen,
             const uint8_t *npub, const uint8_t *k)
{
    return hiae_encrypt_detached(c, c + mlen, m, mlen, ad, adlen, npub, k);
}

int
hiae_decrypt_detached(uint8_t *m, const uint8_t *c, size_t clen, const uint8_t *mac,
                      const uint8_t *ad, size_t adlen, const uint8_t *npub, const uint8_t *k)
{
    CRYPTO_ALIGN(ALIGNMENT) AesBlock st[16];
    CRYPTO_ALIGN(16) uint8_t         computed_mac[16];
    CRYPTO_ALIGN(16) uint8_t         scratch[DEC_RATE];
    const size_t                     full = clen & ~(size_t) 15;
    size_t                           off, i;
    int                              ret;

    if (!LENGTH_OK(clen) || !LENGTH_OK(adlen)) {
        return -1;
    }
    hiae_init(st, k, npub);
    off = hiae_absorb_ad(st, 0, ad, adlen);

    i = 0;
    while (i + DEC_RATE <= full) {
        hiae_dec2(st, off, m != NULL ? m + i : scratch, c + i);
        off = (off + 2) & 15;
        i += DEC_RATE;
    }
    if (i < full) {
        hiae_declast(st, off, m != NULL ? m + i : scratch, c + i, 16);
        off = (off + 1) & 15;
        i += 16;
    }
    if (i < clen) {
        hiae_declast(st, off, m != NULL ? m + i : scratch, c + i, clen - i);
        off = (off + 1) & 15;
    }

    hiae_finalize(st, off, adlen, clen, computed_mac);
    ret = hiae_verify_16(computed_mac, mac);
    if (ret != 0 && m != NULL) {
        memset(m, 0, clen);
    }
    memset(computed_mac, 0, sizeof computed_mac);
    memset(scratch, 0, sizeof scratch);
#if defined(__GNUC__) || defined(__clang__)
    __asm__ __volatile__("" : : "r"(computed_mac), "r"(scratch) : "memory");
#endif
    return ret;
}

int
hiae_decrypt(uint8_t *m, const uint8_t *c, size_t clen, const uint8_t *ad, size_t adlen,
             const uint8_t *npub, const uint8_t *k)
{
    int ret = -1;

    if (clen >= hiae_ABYTES) {
        ret = hiae_decrypt_detached(m, c, clen - hiae_ABYTES, c + clen - hiae_ABYTES, ad, adlen,
                                    npub, k);
    }
    return ret;
}

int
hiae_mac(uint8_t *mac, const uint8_t *data, size_t datalen, const uint8_t *npub, const uint8_t *k)
{
    CRYPTO_ALIGN(ALIGNMENT) AesBlock st[16];
    size_t                           off;

    if (!LENGTH_OK(datalen)) {
        return -1;
    }
    hiae_init(st, k, npub);
    off = hiae_absorb_ad(st, 0, data, datalen);
    hiae_finalize(st, off, datalen, 0, mac);

    return 0;
}

int
hiae_stream(uint8_t *out, size_t outlen, const uint8_t *npub, const uint8_t *k)
{
    CRYPTO_ALIGN(ALIGNMENT) AesBlock st[16];
    uint8_t                          nonce[16];
    size_t                           off, i;

    if (!LENGTH_OK(outlen)) {
        return -1;
    }
    if (npub == NULL) {
        memset(nonce, 0, sizeof nonce);
        npub = nonce;
    }
    hiae_init(st, k, npub);

    off = hiae_stream_bulk3(st, 0, out, outlen);
    i   = (outlen / ENC_RATE) * ENC_RATE;
    if (outlen > i) {
        off = hiae_enc_tail(st, off, out + i, hiae_zeros, outlen - i);
    }
    return 0;
}
