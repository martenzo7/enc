/* fuzz.c - throws damaged data at the code that reads vaults: whole files, and
 * the decrypted entries inside them.
 *
 *     ./build/fuzz [rounds] [seed]
 *
 * Any crash or memory bug is caught by the sanitizers. It includes vault.c
 * directly to reach its static functions and skip the slow password step. */
#include "../src/vault.c"

#include <stdio.h>

static void check(int ok, const char *what)
{
    if (!ok) {
        fprintf(stderr, "fuzz: %s\n", what);
        abort();
    }
}

static void clear(enc_vault *v)
{
    for (size_t i = 0; i < v->count; i++)
        entry_free(&v->entries[i]);
    free(v->entries);
    memset(v, 0, sizeof *v);
}

/* Any change to a file must be noticed. Uses an extra key, which is fast. */
static void fuzz_files(const enc_vault *v, const credential *c,
                       unsigned long rounds)
{
    unsigned char *good;
    size_t good_len;
    check(seal(v, &good, &good_len) == ENC_OK, "seal");
    for (unsigned long r = 0; r <= rounds; r++) {
        size_t len = good_len;
        if (r > 0 && rand() % 4 == 0)
            len = (size_t)rand() % (good_len + 1);
        unsigned char *buf = malloc(len ? len : 1);
        check(buf != NULL, "out of memory");
        memcpy(buf, good, len);
        for (int n = r > 0 ? 1 + rand() % 3 : 0; n > 0 && len > 0; n--) {
            /* mostly the header and slots, where the parsing is */
            size_t end = rand() % 4 && len > 60 ? 60 : len;
            buf[(size_t)rand() % end] = (unsigned char)rand();
        }
        int same = len == good_len && memcmp(buf, good, len) == 0;

        enc_vault out = {.key = sodium_malloc(KEY_LEN)};
        check(out.key != NULL, "out of memory");
        check((unseal(&out, buf, len, c) == ENC_OK) == same,
              same ? "a good file was refused" : "a damaged file was accepted");
        sodium_free(out.key);
        clear(&out);
        free(buf);
    }
    free(good);
}

int main(int argc, char *argv[])
{
    unsigned long rounds = argc > 1 ? strtoul(argv[1], NULL, 10) : 20000;
    unsigned seed = argc > 2 ? (unsigned)strtoul(argv[2], NULL, 10) : 1;
    unsigned long accepted = 0;
    if (sodium_init() < 0)
        return 1;
    srand(seed); /* rand() is fine here: tests should be repeatable */

    enc_vault sample = {0};
    check(enc_vault_set(&sample, "github", "osman", "secret") == ENC_OK &&
          enc_vault_set(&sample, "mail", "", "") == ENC_OK &&
          enc_vault_set(&sample, "x", "y", "z") == ENC_OK, "setup");
    unsigned char *good;
    size_t good_len;
    check(serialize(&sample, &good, &good_len) == ENC_OK, "serialize");

    for (unsigned long r = 0; r < rounds; r++) {
        size_t len = good_len;
        if (rand() % 4 == 0)
            len = (size_t)rand() % (good_len + 1);
        /* exactly len bytes, so reading one too many is caught */
        unsigned char *buf = malloc(len ? len : 1);
        check(buf != NULL, "out of memory");
        memcpy(buf, good, len);
        for (int n = rand() % 4; n > 0 && len > 0; n--)
            buf[(size_t)rand() % len] =
                (unsigned char)(rand() % 2 ? rand() % 8 : rand());

        enc_vault v = {0};
        if (deserialize(&v, buf, len) == ENC_OK) {
            /* What was accepted must turn back into the same bytes. */
            unsigned char *again;
            size_t again_len;
            check(serialize(&v, &again, &again_len) == ENC_OK, "serialize");
            check(again_len == len && memcmp(again, buf, len) == 0,
                  "accepted data does not round-trip");
            sodium_free(again);
            accepted++;
        }
        clear(&v);
        free(buf);
    }
    sodium_free(good);

    /* A password slot with nothing real in it, and two keys that work. */
    static const unsigned char id[2][16] = {"one", "two"};
    static const unsigned char key[32] = "key";
    sample.key = sodium_malloc(KEY_LEN);
    check(sample.key != NULL, "out of memory");
    randombytes_buf(sample.key, KEY_LEN);
    put_u32(sample.slots[0], TYPE_PASSWORD);
    sample.slot_count = 1;
    check(enc_vault_add_key(&sample, id[0], key) == ENC_OK &&
          enc_vault_add_key(&sample, id[1], key) == ENC_OK, "setup");
    credential c = {.key_id = id[1], .key = key};
    fuzz_files(&sample, &c, rounds);

    sodium_free(sample.key);
    clear(&sample);
    printf("fuzz: %lu rounds, %lu accepted, no problems\n", rounds, accepted);
    return 0;
}
