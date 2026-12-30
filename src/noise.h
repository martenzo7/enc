/* noise.h - internal: the handshake Noise_XKpsk3_25519_ChaChaPoly_SHA512.
 *
 * Noise (https://noiseprotocol.org/noise.html) is a published recipe for
 * secure channels. We follow it exactly and check it against known answers in
 * tests/test_noise.c. Please do not "improve" it.
 *
 *     XK    the client already knows the server's key, and proves its own
 *           key in message 3, encrypted
 *     psk3  both sides must also know a shared 32-byte secret
 */
#ifndef ENC_NOISE_H
#define ENC_NOISE_H

#include <stddef.h>
#include <stdint.h>

#define NOISE_KEY  32
#define NOISE_HASH 64
#define NOISE_TAG  16
#define NOISE_MAX  65535 /* longest message Noise allows */

/* One direction of an encrypted channel. */
typedef struct {
    unsigned char key[NOISE_KEY];
    uint64_t counter; /* the nonce: one per message, never reused */
    int has_key;
} noise_cipher;

/* Server only: find the shared secret for a client's public key.
 * Return 0 if the client is known, -1 to refuse it. */
typedef int (*noise_find_psk)(void *ctx, const unsigned char *client_key,
                              unsigned char *psk);

typedef struct {
    int is_client;
    int step; /* messages done so far, 3 = finished */
    unsigned char hash[NOISE_HASH];  /* everything both sides have seen */
    unsigned char chain[NOISE_HASH]; /* mixes all shared secrets */
    noise_cipher cipher;
    unsigned char own_priv[NOISE_KEY], own_pub[NOISE_KEY];
    unsigned char eph_priv[NOISE_KEY], eph_pub[NOISE_KEY]; /* used once */
    unsigned char peer_pub[NOISE_KEY], peer_eph[NOISE_KEY];
    unsigned char psk[NOISE_KEY];
    noise_find_psk find_psk;
    void *find_ctx;
} noise_handshake;

/* All functions returning int give 0 on success and -1 on failure. After a
 * failure the handshake is dead: close the connection. */

int noise_client(noise_handshake *hs, const unsigned char *own_priv,
                 const unsigned char *server_pub, const unsigned char *psk,
                 const void *prologue, size_t prologue_len);
int noise_server(noise_handshake *hs, const unsigned char *own_priv,
                 noise_find_psk find_psk, void *find_ctx,
                 const void *prologue, size_t prologue_len);

/* Make or process the next handshake message. */
int noise_write(noise_handshake *hs, const void *payload, size_t payload_len,
                unsigned char *out, size_t cap, size_t *out_len);
int noise_read(noise_handshake *hs, const unsigned char *msg, size_t len,
               unsigned char *payload, size_t cap, size_t *payload_len);

/* After three messages: get the two channel keys. Wipes the handshake. */
int noise_finish(noise_handshake *hs, noise_cipher *send, noise_cipher *recv);

/* Encrypt adds NOISE_TAG bytes, decrypt removes them. */
int noise_encrypt(noise_cipher *c, const void *ad, size_t ad_len,
                  const void *plain, size_t len, unsigned char *out);
int noise_decrypt(noise_cipher *c, const void *ad, size_t ad_len,
                  const unsigned char *data, size_t len, unsigned char *out);

#endif
