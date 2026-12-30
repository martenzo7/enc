#include "code.h"

#include <sodium.h>
#include <string.h>

#define KEYS 64 /* two 32-byte keys */
#define SUM  4
#define BASE64 sodium_base64_VARIANT_URLSAFE_NO_PADDING

static void checksum(unsigned char *sum, const unsigned char *keys)
{
    unsigned char hash[32];
    crypto_generichash(hash, sizeof hash, keys, KEYS, NULL, 0);
    memcpy(sum, hash, SUM);
}

void code_write(char *code, const unsigned char *server_pub,
                const unsigned char *psk)
{
    unsigned char raw[KEYS + SUM];
    memcpy(raw, server_pub, 32);
    memcpy(raw + 32, psk, 32);
    checksum(raw + KEYS, raw);
    sodium_bin2base64(code, CODE_SIZE, raw, sizeof raw, BASE64);
    sodium_memzero(raw, sizeof raw);
}

int code_read(const char *code, unsigned char *server_pub, unsigned char *psk)
{
    unsigned char raw[KEYS + SUM], sum[SUM];
    size_t n = 0;
    int rc = -1;
    if (sodium_base642bin(raw, sizeof raw, code, strlen(code), " \r\t", &n,
                          NULL, BASE64) == 0 &&
        n == sizeof raw) {
        checksum(sum, raw);
        if (memcmp(sum, raw + KEYS, SUM) == 0) {
            memcpy(server_pub, raw, 32);
            memcpy(psk, raw + 32, 32);
            rc = 0;
        }
    }
    sodium_memzero(raw, sizeof raw);
    return rc;
}
