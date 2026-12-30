#include "noise.h"

#include <sodium.h>
#include <string.h>

/* 36 characters; shorter than the hash, so Noise pads it with zeros. */
static const char NAME[] = "Noise_XKpsk3_25519_ChaChaPoly_SHA512";

/* ---- encryption of one message ---- */

static void make_nonce(unsigned char nonce[12], uint64_t counter)
{
    memset(nonce, 0, 4);
    for (int i = 0; i < 8; i++)
        nonce[4 + i] = (unsigned char)(counter >> (8 * i));
}

int noise_encrypt(noise_cipher *c, const void *ad, size_t ad_len,
                  const void *plain, size_t len, unsigned char *out)
{
    unsigned char nonce[12];
    if (!c->has_key || c->counter == UINT64_MAX)
        return -1;
    make_nonce(nonce, c->counter++);
    return crypto_aead_chacha20poly1305_ietf_encrypt(
        out, NULL, plain, len, ad, ad_len, NULL, nonce, c->key);
}

int noise_decrypt(noise_cipher *c, const void *ad, size_t ad_len,
                  const unsigned char *data, size_t len, unsigned char *out)
{
    unsigned char nonce[12];
    if (!c->has_key || c->counter == UINT64_MAX || len < NOISE_TAG)
        return -1;
    make_nonce(nonce, c->counter);
    if (crypto_aead_chacha20poly1305_ietf_decrypt(out, NULL, NULL, data, len,
                                                  ad, ad_len, nonce,
                                                  c->key) != 0)
        return -1;
    c->counter++;
    return 0;
}

/* ---- the running hash and key chain ---- */

static void mix_hash(noise_handshake *hs, const void *data, size_t len)
{
    crypto_hash_sha512_state st;
    crypto_hash_sha512_init(&st);
    crypto_hash_sha512_update(&st, hs->hash, NOISE_HASH);
    crypto_hash_sha512_update(&st, data, len);
    crypto_hash_sha512_final(&st, hs->hash);
}

static void hmac(unsigned char *out, const unsigned char *key,
                 const void *a, size_t a_len, const void *b, size_t b_len)
{
    crypto_auth_hmacsha512_state st;
    crypto_auth_hmacsha512_init(&st, key, NOISE_HASH);
    crypto_auth_hmacsha512_update(&st, a, a_len);
    crypto_auth_hmacsha512_update(&st, b, b_len);
    crypto_auth_hmacsha512_final(&st, out);
    sodium_memzero(&st, sizeof st);
}

/* HKDF: turn the chain key and new input into up to three fresh keys.
 * o3 may be NULL. o1 may be the chain key itself. */
static void hkdf(const unsigned char *chain, const void *in, size_t in_len,
                 unsigned char *o1, unsigned char *o2, unsigned char *o3)
{
    unsigned char temp[NOISE_HASH];
    const unsigned char one = 1, two = 2, three = 3;
    hmac(temp, chain, in, in_len, NULL, 0);
    hmac(o1, temp, &one, 1, NULL, 0);
    hmac(o2, temp, o1, NOISE_HASH, &two, 1);
    if (o3 != NULL)
        hmac(o3, temp, o2, NOISE_HASH, &three, 1);
    sodium_memzero(temp, sizeof temp);
}

static void set_key(noise_cipher *c, const unsigned char *key)
{
    memcpy(c->key, key, NOISE_KEY); /* the first 32 of 64 bytes */
    c->counter = 0;
    c->has_key = 1;
}

static void mix_key(noise_handshake *hs, const unsigned char *in)
{
    unsigned char key[NOISE_HASH];
    hkdf(hs->chain, in, NOISE_KEY, hs->chain, key, NULL);
    set_key(&hs->cipher, key);
    sodium_memzero(key, sizeof key);
}

static void mix_psk(noise_handshake *hs)
{
    unsigned char hash[NOISE_HASH], key[NOISE_HASH];
    hkdf(hs->chain, hs->psk, NOISE_KEY, hs->chain, hash, key);
    mix_hash(hs, hash, sizeof hash);
    set_key(&hs->cipher, key);
    sodium_memzero(hash, sizeof hash);
    sodium_memzero(key, sizeof key);
}

/* Diffie-Hellman: my private key + your public key gives the same secret as
 * your private key + my public key. */
static int mix_dh(noise_handshake *hs, const unsigned char *priv,
                  const unsigned char *pub)
{
    unsigned char shared[NOISE_KEY];
    if (crypto_scalarmult(shared, priv, pub) != 0)
        return -1; /* an invalid public key */
    mix_key(hs, shared);
    sodium_memzero(shared, sizeof shared);
    return 0;
}

static int encrypt_and_hash(noise_handshake *hs, const void *plain, size_t len,
                            unsigned char *out)
{
    if (noise_encrypt(&hs->cipher, hs->hash, NOISE_HASH, plain, len, out) != 0)
        return -1;
    mix_hash(hs, out, len + NOISE_TAG);
    return 0;
}

static int decrypt_and_hash(noise_handshake *hs, const unsigned char *data,
                            size_t len, unsigned char *out)
{
    if (noise_decrypt(&hs->cipher, hs->hash, NOISE_HASH, data, len, out) != 0)
        return -1;
    mix_hash(hs, data, len);
    return 0;
}

static void mix_ephemeral(noise_handshake *hs, const unsigned char *pub)
{
    mix_hash(hs, pub, NOISE_KEY);
    mix_key(hs, pub); /* extra step in every psk pattern */
}

/* ---- handshake ---- */

static int start(noise_handshake *hs, const unsigned char *own_priv,
                 const void *prologue, size_t prologue_len)
{
    memset(hs, 0, sizeof *hs);
    memcpy(hs->hash, NAME, sizeof NAME - 1);
    memcpy(hs->chain, hs->hash, NOISE_HASH);
    mix_hash(hs, prologue, prologue_len);

    memcpy(hs->own_priv, own_priv, NOISE_KEY);
    randombytes_buf(hs->eph_priv, NOISE_KEY);
    if (crypto_scalarmult_base(hs->own_pub, hs->own_priv) != 0 ||
        crypto_scalarmult_base(hs->eph_pub, hs->eph_priv) != 0)
        return -1;
    return 0;
}

int noise_client(noise_handshake *hs, const unsigned char *own_priv,
                 const unsigned char *server_pub, const unsigned char *psk,
                 const void *prologue, size_t prologue_len)
{
    if (start(hs, own_priv, prologue, prologue_len) != 0)
        return -1;
    hs->is_client = 1;
    memcpy(hs->peer_pub, server_pub, NOISE_KEY);
    memcpy(hs->psk, psk, NOISE_KEY);
    mix_hash(hs, hs->peer_pub, NOISE_KEY);
    return 0;
}

int noise_server(noise_handshake *hs, const unsigned char *own_priv,
                 noise_find_psk find_psk, void *find_ctx,
                 const void *prologue, size_t prologue_len)
{
    if (start(hs, own_priv, prologue, prologue_len) != 0)
        return -1;
    hs->find_psk = find_psk;
    hs->find_ctx = find_ctx;
    mix_hash(hs, hs->own_pub, NOISE_KEY);
    return 0;
}

/* Messages 1 and 3 go client -> server, message 2 the other way. */
static int my_turn_to_write(const noise_handshake *hs)
{
    return hs->step < 3 && (hs->step % 2 == 0) == hs->is_client;
}

int noise_write(noise_handshake *hs, const void *payload, size_t payload_len,
                unsigned char *out, size_t cap, size_t *out_len)
{
    size_t head = hs->step == 2 ? NOISE_KEY + NOISE_TAG : NOISE_KEY;
    if (!my_turn_to_write(hs) || cap > NOISE_MAX || cap < head + NOISE_TAG ||
        payload_len > cap - head - NOISE_TAG)
        return -1;

    if (hs->step == 2) {
        /* s, se, psk: "this is who I am", encrypted */
        if (encrypt_and_hash(hs, hs->own_pub, NOISE_KEY, out) != 0 ||
            mix_dh(hs, hs->own_priv, hs->peer_eph) != 0)
            return -1;
        mix_psk(hs);
    } else {
        /* e, then es (client) or ee (server) */
        memcpy(out, hs->eph_pub, NOISE_KEY);
        mix_ephemeral(hs, hs->eph_pub);
        if (mix_dh(hs, hs->eph_priv,
                   hs->is_client ? hs->peer_pub : hs->peer_eph) != 0)
            return -1;
    }
    if (encrypt_and_hash(hs, payload, payload_len, out + head) != 0)
        return -1;
    *out_len = head + payload_len + NOISE_TAG;
    hs->step++;
    return 0;
}

int noise_read(noise_handshake *hs, const unsigned char *msg, size_t len,
               unsigned char *payload, size_t cap, size_t *payload_len)
{
    size_t head = hs->step == 2 ? NOISE_KEY + NOISE_TAG : NOISE_KEY;
    if (hs->step > 2 || my_turn_to_write(hs) || len > NOISE_MAX ||
        len < head + NOISE_TAG || len - head - NOISE_TAG > cap)
        return -1;

    if (hs->step == 2) {
        if (decrypt_and_hash(hs, msg, head, hs->peer_pub) != 0 ||
            mix_dh(hs, hs->eph_priv, hs->peer_pub) != 0 ||
            hs->find_psk(hs->find_ctx, hs->peer_pub, hs->psk) != 0)
            return -1;
        mix_psk(hs);
    } else {
        memcpy(hs->peer_eph, msg, NOISE_KEY);
        mix_ephemeral(hs, hs->peer_eph);
        if (mix_dh(hs, hs->is_client ? hs->eph_priv : hs->own_priv,
                   hs->peer_eph) != 0)
            return -1;
    }
    /* This only decrypts if both sides computed the same keys. */
    if (decrypt_and_hash(hs, msg + head, len - head, payload) != 0)
        return -1;
    *payload_len = len - head - NOISE_TAG;
    hs->step++;
    return 0;
}

int noise_finish(noise_handshake *hs, noise_cipher *send, noise_cipher *recv)
{
    if (hs->step != 3)
        return -1;
    unsigned char k1[NOISE_HASH], k2[NOISE_HASH];
    hkdf(hs->chain, NULL, 0, k1, k2, NULL);
    set_key(hs->is_client ? send : recv, k1);
    set_key(hs->is_client ? recv : send, k2);
    sodium_memzero(k1, sizeof k1);
    sodium_memzero(k2, sizeof k2);
    sodium_memzero(hs, sizeof *hs);
    return 0;
}
