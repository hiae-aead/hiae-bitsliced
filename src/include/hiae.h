#ifndef hiae_H
#define hiae_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define hiae_KEYBYTES  32
#define hiae_NPUBBYTES 16
#define hiae_ABYTES    16

/* Encrypt `mlen` bytes from `m` into `c`, authenticating `adlen` bytes of associated
 * data from `ad`.
 * The 16-byte authentication tag is written to `mac`.
 * Encryption is in-place safe: `c` may equal `m`.
 * Any other overlap of the two buffers is not supported.
 * Returns 0, or -1 if a length exceeds 2^61 - 1 bytes. */
int hiae_encrypt_detached(uint8_t *c, uint8_t *mac, const uint8_t *m, size_t mlen,
                          const uint8_t *ad, size_t adlen, const uint8_t *npub, const uint8_t *k);

/* Same as hiae_encrypt_detached, with the tag appended to the ciphertext.
 * `c` must have room for `mlen + hiae_ABYTES` bytes. */
int hiae_encrypt(uint8_t *c, const uint8_t *m, size_t mlen, const uint8_t *ad, size_t adlen,
                 const uint8_t *npub, const uint8_t *k);

/* Decrypt `clen` bytes from `c` into `m`, verifying the 16-byte tag `mac` over the
 * ciphertext and `adlen` bytes of associated data.
 * `m` can be NULL to only verify.
 * Decryption is in-place safe: `m` may equal `c`.
 * Any other overlap of the two buffers is not supported.
 * Returns 0 on success; on tag mismatch, returns -1 and zeroes `m`. */
int hiae_decrypt_detached(uint8_t *m, const uint8_t *c, size_t clen, const uint8_t *mac,
                          const uint8_t *ad, size_t adlen, const uint8_t *npub, const uint8_t *k);

/* Same as hiae_decrypt_detached, with the tag expected in the last hiae_ABYTES bytes
 * of `c`. */
int hiae_decrypt(uint8_t *m, const uint8_t *c, size_t clen, const uint8_t *ad, size_t adlen,
                 const uint8_t *npub, const uint8_t *k);

/* Authenticate `datalen` bytes from `data` without encrypting anything, writing the
 * 16-byte tag to `mac`.
 * Unlike encryption, a (key, nonce) pair may be reused across MAC computations.
 * Returns 0, or -1 if `datalen` exceeds 2^61 - 1 bytes. */
int hiae_mac(uint8_t *mac, const uint8_t *data, size_t datalen, const uint8_t *npub,
             const uint8_t *k);

/* Expand the key and optional nonce (NULL means 16 zero bytes) into `outlen` bytes of
 * keystream.
 * Returns 0, or -1 if `outlen` exceeds 2^61 - 1 bytes. */
int hiae_stream(uint8_t *out, size_t outlen, const uint8_t *npub, const uint8_t *k);

#ifdef __cplusplus
}
#endif

#endif
