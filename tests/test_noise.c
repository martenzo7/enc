/* Checks noise.c against published answers, then that attacks fail. */
#include <sodium.h>
#include <stdio.h>
#include <string.h>

#include "noise.h"
#include "noise_vector.h"

static int checks, failures;

#define CHECK(cond)                                                     \
    do {                                                                \
        checks++;                                                       \
        if (!(cond)) {                                                  \
            failures++;                                                 \
            fprintf(stderr, "%s:%d: failed: %s\n", __FILE__, __LINE__,  \
                    #cond);                                             \
        }                                                               \
    } while (0)

static size_t unhex(const char *hex, unsigned char *out, size_t cap)
{
    size_t n = 0;
    CHECK(sodium_hex2bin(out, cap, hex, strlen(hex), NULL, &n, NULL) == 0);
    return n;
}

static unsigned char known_client[32], psk[32];

static int find(void *ctx, const unsigned char *key, unsigned char *out)
{
    (void)ctx;
    if (memcmp(key, known_client, 32) != 0)
        return -1;
    memcpy(out, psk, 32);
    return 0;
}

static void set_ephemeral(noise_handshake *hs, const char *hex)
{
    unhex(hex, hs->eph_priv, 32);
    crypto_scalarmult_base(hs->eph_pub, hs->eph_priv);
}

static void test_vector(void)
{
    unsigned char prologue[64], cpriv[32], spriv[32], spub[32], want_hash[64];
    size_t plen = unhex(V_PROLOGUE, prologue, sizeof prologue);
    unhex(V_PSK, psk, 32);
    unhex(V_CLIENT_PRIV, cpriv, 32);
    unhex(V_SERVER_PRIV, spriv, 32);
    unhex(V_SERVER_PUB, spub, 32);
    unhex(V_HASH, want_hash, 64);
    crypto_scalarmult_base(known_client, cpriv);

    noise_handshake c, s;
    CHECK(noise_client(&c, cpriv, spub, psk, prologue, plen) == 0);
    CHECK(noise_server(&s, spriv, find, NULL, prologue, plen) == 0);
    set_ephemeral(&c, V_CLIENT_EPH);
    set_ephemeral(&s, V_SERVER_EPH);

    noise_cipher ctx, crx, stx, srx;
    size_t n = sizeof V_MESSAGES / sizeof V_MESSAGES[0];
    CHECK(n == 6);
    for (size_t i = 0; i < n; i++) {
        unsigned char pay[128], want[256], msg[256], got[128];
        size_t pay_len = unhex(V_MESSAGES[i].payload, pay, sizeof pay);
        size_t want_len = unhex(V_MESSAGES[i].ciphertext, want, sizeof want);
        size_t msg_len = 0, got_len = 0;
        int from_client = i % 2 == 0;
        if (i < 3) {
            CHECK(noise_write(from_client ? &c : &s, pay, pay_len, msg,
                              sizeof msg, &msg_len) == 0);
            CHECK(noise_read(from_client ? &s : &c, msg, msg_len, got,
                             sizeof got, &got_len) == 0);
        } else {
            msg_len = pay_len + NOISE_TAG;
            got_len = pay_len;
            /* message 4 comes from the server */
            CHECK(noise_encrypt(from_client ? &ctx : &stx, NULL, 0, pay,
                                pay_len, msg) == 0);
            CHECK(noise_decrypt(from_client ? &srx : &crx, NULL, 0, msg,
                                msg_len, got) == 0);
        }
        CHECK(msg_len == want_len && memcmp(msg, want, want_len) == 0);
        CHECK(got_len == pay_len && memcmp(got, pay, pay_len) == 0);
        if (i == 2) {
            CHECK(memcmp(c.hash, want_hash, 64) == 0);
            CHECK(memcmp(s.hash, want_hash, 64) == 0);
            CHECK(noise_finish(&c, &ctx, &crx) == 0);
            CHECK(noise_finish(&s, &stx, &srx) == 0);
        }
    }

    /* A message cannot be replayed or changed. */
    unsigned char msg[20], out[4];
    CHECK(noise_encrypt(&ctx, NULL, 0, "abcd", 4, msg) == 0);
    msg[1] ^= 1;
    CHECK(noise_decrypt(&srx, NULL, 0, msg, sizeof msg, out) != 0);
    msg[1] ^= 1;
    CHECK(noise_decrypt(&srx, NULL, 0, msg, sizeof msg, out) == 0);
    CHECK(noise_decrypt(&srx, NULL, 0, msg, sizeof msg, out) != 0);
}

/* Run a handshake and return the number of messages accepted (3 = success).
 * flip damages one byte of that message (1 to 3, 0 = none). */
static int run(const unsigned char *cpriv, const unsigned char *server_pub,
               const unsigned char *client_psk, const unsigned char *spriv,
               int flip)
{
    noise_handshake c, s;
    unsigned char msg[128], pay[16];
    size_t len, pay_len;
    CHECK(noise_client(&c, cpriv, server_pub, client_psk, "p", 1) == 0);
    CHECK(noise_server(&s, spriv, find, NULL, "p", 1) == 0);
    for (int i = 0; i < 3; i++) {
        CHECK(noise_write(i % 2 ? &s : &c, NULL, 0, msg, sizeof msg, &len) ==
              0);
        if (flip == i + 1)
            msg[randombytes_uniform((uint32_t)len)] ^= 1;
        if (noise_read(i % 2 ? &c : &s, msg, len, pay, sizeof pay,
                       &pay_len) != 0)
            return i;
    }
    return 3;
}

static void test_attacks(void)
{
    unsigned char cpriv[32], spriv[32], spub[32], other[32], other_pub[32];
    randombytes_buf(cpriv, 32);
    randombytes_buf(spriv, 32);
    randombytes_buf(other, 32);
    crypto_scalarmult_base(known_client, cpriv);
    crypto_scalarmult_base(spub, spriv);
    crypto_scalarmult_base(other_pub, other);

    CHECK(run(cpriv, spub, psk, spriv, 0) == 3);
    CHECK(run(cpriv, other_pub, psk, spriv, 0) == 0); /* fake server */
    CHECK(run(other, spub, psk, spriv, 0) == 2);      /* unknown client */
    CHECK(run(cpriv, spub, other, spriv, 0) == 2);    /* wrong shared secret */
    for (int i = 0; i < 200; i++) {
        int flip = i % 3 + 1;
        CHECK(run(cpriv, spub, psk, spriv, flip) == flip - 1);
    }
}

int main(void)
{
    if (sodium_init() < 0)
        return 1;
    test_vector();
    test_attacks();
    printf("noise: %d checks, %d failed\n", checks, failures);
    return failures ? 1 : 0;
}
