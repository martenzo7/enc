/* Tests for the engine. Run with: make test */
#define _POSIX_C_SOURCE 200809L

#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "enc.h"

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

#define PATH "test.vault"
#define PW   "correct horse"

static unsigned char image[65536];

static size_t load(void)
{
    FILE *f = fopen(PATH, "rb");
    if (f == NULL)
        return 0;
    size_t n = fread(image, 1, sizeof image, f);
    fclose(f);
    return n;
}

static void store(size_t n)
{
    FILE *f = fopen(PATH, "wb");
    if (f == NULL || fwrite(image, 1, n, f) != n || fclose(f) != 0) {
        perror(PATH);
        exit(1);
    }
}

static int contains(size_t n, const char *text)
{
    size_t len = strlen(text);
    for (size_t i = 0; i + len <= n; i++)
        if (memcmp(image + i, text, len) == 0)
            return 1;
    return 0;
}

static enc_status try_open(const char *pw)
{
    enc_vault *v;
    enc_status st = enc_vault_open(PATH, pw, strlen(pw), &v);
    CHECK((st == ENC_OK) == (v != NULL));
    enc_vault_close(v);
    return st;
}

static void test_entries_and_round_trip(void)
{
    enc_vault *v;
    CHECK(enc_vault_create(PATH, PW, strlen(PW), &v) == ENC_OK);
    CHECK(enc_vault_count(v) == 0);
    CHECK(enc_vault_set(v, "github", "osman", "hunter2") == ENC_OK);
    CHECK(enc_vault_set(v, "mail", "", "p\xc3\xa4ss") == ENC_OK);
    CHECK(enc_vault_set(v, "bank", "me", "1234") == ENC_OK);
    CHECK(enc_vault_set(v, "github", "osman", "new-secret") == ENC_OK);
    CHECK(enc_vault_count(v) == 3);
    CHECK(enc_vault_remove(v, "bank") == ENC_OK);
    CHECK(enc_vault_remove(v, "bank") == ENC_ERR_NOTFOUND);
    CHECK(enc_vault_save(v) == ENC_OK);
    enc_vault_close(v);

    CHECK(enc_vault_open(PATH, PW, strlen(PW), &v) == ENC_OK);
    CHECK(enc_vault_count(v) == 2);
    const enc_entry *e = enc_vault_find(v, "github");
    CHECK(e && !strcmp(e->user, "osman") && !strcmp(e->secret, "new-secret"));
    e = enc_vault_find(v, "mail");
    CHECK(e && !strcmp(e->user, "") && !strcmp(e->secret, "p\xc3\xa4ss"));
    CHECK(enc_vault_find(v, "bank") == NULL);
    CHECK(enc_vault_at(v, 2) == NULL);
    enc_vault_close(v);
}

static void test_file_reveals_nothing(void)
{
    size_t n = load();
    CHECK(n > 64);
    CHECK(!contains(n, "github"));
    CHECK(!contains(n, "osman"));
    CHECK(!contains(n, "new-secret"));
    struct stat info;
    CHECK(stat(PATH, &info) == 0 && (info.st_mode & 0777) == 0600);
}

static void test_create_never_overwrites(void)
{
    enc_vault *v;
    CHECK(enc_vault_create(PATH, "x", 1, &v) == ENC_ERR_EXISTS);
    CHECK(v == NULL);
    CHECK(try_open(PW) == ENC_OK);
}

static void test_damage_is_detected(void)
{
    size_t n = load();
    CHECK(try_open("wrong") == ENC_ERR_AUTH);

    /* one flipped bit in: nonce, salt, locked key, encrypted data, tag */
    const size_t spots[] = {16, 56, 96, 144, n - 1};
    for (size_t i = 0; i < sizeof spots / sizeof spots[0]; i++) {
        image[spots[i]] ^= 1;
        store(n);
        CHECK(try_open(PW) == ENC_ERR_AUTH);
        image[spots[i]] ^= 1;
    }

    store(n - 1); /* cut short */
    CHECK(try_open(PW) == ENC_ERR_AUTH);
    store(10);
    CHECK(try_open(PW) == ENC_ERR_FORMAT);
    store(0);
    CHECK(try_open(PW) == ENC_ERR_FORMAT);

    image[0] ^= 1; /* magic */
    store(n);
    CHECK(try_open(PW) == ENC_ERR_FORMAT);
    image[0] ^= 1;

    image[55] = 0xff; /* asks for an absurd amount of memory */
    store(n);
    CHECK(try_open(PW) == ENC_ERR_FORMAT);
    image[55] = 0;

    image[12] = 200; /* more slots than the file has room for */
    store(n);
    CHECK(try_open(PW) == ENC_ERR_FORMAT);
    image[12] = 1;

    store(n);
    CHECK(try_open(PW) == ENC_OK);
}

static void test_save(void)
{
    static unsigned char before[24];
    enc_vault *v;
    load();
    memcpy(before, image + 16, sizeof before);
    CHECK(enc_vault_open(PATH, PW, strlen(PW), &v) == ENC_OK);
    CHECK(enc_vault_save(v) == ENC_OK);
    load();
    CHECK(memcmp(before, image + 16, sizeof before) != 0); /* fresh nonce */

    /* Block the temporary file: the save fails, the old vault survives. */
    CHECK(mkdir(PATH ".tmp", 0700) == 0);
    CHECK(enc_vault_set(v, "extra", "", "x") == ENC_OK);
    CHECK(enc_vault_save(v) == ENC_ERR_IO);
    CHECK(rmdir(PATH ".tmp") == 0);
    enc_vault_close(v);
    CHECK(enc_vault_open(PATH, PW, strlen(PW), &v) == ENC_OK);
    CHECK(enc_vault_count(v) == 2);
    enc_vault_close(v);
}

static void test_change_password(void)
{
    enc_vault *v;
    CHECK(enc_vault_open(PATH, PW, strlen(PW), &v) == ENC_OK);
    CHECK(enc_vault_change_password(v, "", 0) == ENC_ERR_INVALID);
    CHECK(enc_vault_change_password(v, "new pw", 6) == ENC_OK);
    CHECK(enc_vault_save(v) == ENC_OK);
    enc_vault_close(v);
    CHECK(try_open(PW) == ENC_ERR_AUTH);
    CHECK(try_open("new pw") == ENC_OK);
}

static void test_limits(void)
{
    static char big[ENC_MAX_FIELD + 2];
    enc_vault *v;
    CHECK(enc_vault_open(PATH, "new pw", 6, &v) == ENC_OK);
    CHECK(enc_vault_set(v, "", "", "x") == ENC_ERR_INVALID);
    CHECK(enc_vault_set(v, "n", NULL, "x") == ENC_ERR_INVALID);
    memset(big, 'a', ENC_MAX_FIELD + 1);
    CHECK(enc_vault_set(v, "big", "", big) == ENC_ERR_INVALID);
    big[ENC_MAX_FIELD] = '\0';
    CHECK(enc_vault_set(v, "big", "", big) == ENC_OK);

    char name[32];
    while (enc_vault_count(v) < ENC_MAX_ENTRIES) {
        snprintf(name, sizeof name, "entry-%zu", enc_vault_count(v));
        if (enc_vault_set(v, name, "u", "s") != ENC_OK)
            break;
    }
    CHECK(enc_vault_count(v) == ENC_MAX_ENTRIES);
    CHECK(enc_vault_set(v, "one too many", "", "x") == ENC_ERR_FULL);
    CHECK(enc_vault_set(v, "big", "", "replaced") == ENC_OK);
    CHECK(enc_vault_save(v) == ENC_OK);
    enc_vault_close(v);

    CHECK(enc_vault_open(PATH, "new pw", 6, &v) == ENC_OK);
    CHECK(enc_vault_count(v) == ENC_MAX_ENTRIES);
    enc_vault_close(v);
}

static const unsigned char ID_A[16] = "stick A", ID_B[16] = "stick B";
static const unsigned char KEY_A[32] = "random key A", KEY_B[32] = "key B";

static enc_status try_key(const unsigned char *id, const unsigned char *key)
{
    enc_vault *v;
    enc_status st = enc_vault_open_key(PATH, id, key, &v);
    CHECK((st == ENC_OK) == (v != NULL));
    enc_vault_close(v);
    return st;
}

static void test_extra_keys(void)
{
    enc_vault *v;
    CHECK(try_key(ID_A, KEY_A) == ENC_ERR_NOTFOUND);
    CHECK(enc_vault_open(PATH, "new pw", 6, &v) == ENC_OK);
    CHECK(enc_vault_add_key(v, ID_A, KEY_A) == ENC_OK);
    CHECK(enc_vault_add_key(v, ID_A, KEY_B) == ENC_ERR_EXISTS);
    CHECK(enc_vault_add_key(v, ID_B, KEY_B) == ENC_OK);
    CHECK(enc_vault_key_count(v) == 2);
    CHECK(enc_vault_save(v) == ENC_OK);
    enc_vault_close(v);

    /* each of the three opens it alone */
    CHECK(try_key(ID_A, KEY_A) == ENC_OK);
    CHECK(try_key(ID_B, KEY_B) == ENC_OK);
    CHECK(try_open("new pw") == ENC_OK);
    CHECK(try_key(ID_A, KEY_B) == ENC_ERR_AUTH);
    CHECK(try_open("wrong") == ENC_ERR_AUTH);

    /* saving after opening with a key keeps all three */
    CHECK(enc_vault_open_key(PATH, ID_A, KEY_A, &v) == ENC_OK);
    CHECK(enc_vault_set(v, "big", "", "by key") == ENC_OK);
    CHECK(enc_vault_save(v) == ENC_OK);
    enc_vault_close(v);
    CHECK(try_key(ID_B, KEY_B) == ENC_OK);
    CHECK(try_open("new pw") == ENC_OK);

    /* there is a limit, and a new password removes the extra keys */
    CHECK(enc_vault_open_key(PATH, ID_B, KEY_B, &v) == ENC_OK);
    unsigned char id[16] = {0};
    while (enc_vault_key_count(v) < 15) {
        id[0]++;
        if (enc_vault_add_key(v, id, KEY_A) != ENC_OK)
            break;
    }
    id[0]++;
    CHECK(enc_vault_key_count(v) == 15);
    CHECK(enc_vault_add_key(v, id, KEY_A) == ENC_ERR_FULL);
    CHECK(enc_vault_change_password(v, "pw 3", 4) == ENC_OK);
    CHECK(enc_vault_key_count(v) == 0);
    CHECK(enc_vault_save(v) == ENC_OK);
    enc_vault_close(v);
    CHECK(try_key(ID_A, KEY_A) == ENC_ERR_NOTFOUND);
    CHECK(try_open("new pw") == ENC_ERR_AUTH);
    CHECK(try_open("pw 3") == ENC_OK);
}

static void test_two_programs(void)
{
    enc_vault *a, *b;
    CHECK(enc_vault_open(PATH, "pw 3", 4, &a) == ENC_OK);
    CHECK(enc_vault_open(PATH, "pw 3", 4, &b) == ENC_OK);
    CHECK(enc_vault_set(a, "big", "", "from a") == ENC_OK);
    CHECK(enc_vault_save(a) == ENC_OK);
    CHECK(enc_vault_save(a) == ENC_OK); /* its own change is fine */
    CHECK(enc_vault_save(b) == ENC_ERR_CHANGED);
    enc_vault_close(b);
    CHECK(unlink(PATH) == 0);
    CHECK(enc_vault_save(a) == ENC_OK);
    enc_vault_close(a);
    CHECK(try_open("pw 3") == ENC_OK);
}

/* The next two build files by hand from FORMAT.md, without the engine. */
static const unsigned char PLAIN[] = {1, 0, 0, 0, 1, 0, 0, 0, 'n',
                                      0, 0, 0, 0, 1, 0, 0, 0, 's'};

static void lock(unsigned char *out, const unsigned char *data, size_t len,
                 size_t public_len, const unsigned char *head,
                 const unsigned char *nonce, const unsigned char *key)
{
    crypto_aead_xchacha20poly1305_ietf_encrypt(out, NULL, data, len, head,
                                               public_len, NULL, nonce, key);
}

static void derive(unsigned char *key, const unsigned char *salt)
{
    CHECK(crypto_pwhash(key, 32, "old", 3, salt, 1, 64u << 20,
                        crypto_pwhash_ALG_ARGON2ID13) == 0);
}

static void check_upgraded(void)
{
    enc_vault *v;
    CHECK(enc_vault_open(PATH, "old", 3, &v) == ENC_OK);
    const enc_entry *e = enc_vault_find(v, "n");
    CHECK(e && !strcmp(e->secret, "s"));
    size_t n = load();
    static unsigned char again[sizeof image];
    memcpy(again, image, n);
    CHECK(enc_vault_save(v) == ENC_OK);
    enc_vault_close(v);
    load();
    CHECK(memcmp(again, image, n) != 0);
    CHECK(image[8] == 2);                      /* version */
    CHECK(image[44] == 3 && image[51] == 16);  /* 3 passes, 256 MiB */
    CHECK(try_open("old") == ENC_OK);
}

static void test_version_1(void)
{
    unsigned char key[32];
    memset(image, 0, 64);
    memcpy(image, "ENCVAULT", 8);
    image[8] = 1;
    image[12] = 1; /* one pass */
    image[19] = 4; /* 4 << 24 = 64 MiB */
    derive(key, image + 24);
    lock(image + 64, PLAIN, sizeof PLAIN, 64, image, image + 40, key);
    store(64 + sizeof PLAIN + 16);
    CHECK(try_open("wrong") == ENC_ERR_AUTH);
    CHECK(try_key(ID_A, KEY_A) == ENC_ERR_NOTFOUND);
    check_upgraded();
}

static void test_version_2(void)
{
    unsigned char with[32], vault_key[32];
    unsigned char *slot = image + 40;
    memset(vault_key, 7, sizeof vault_key);
    memset(image, 0, 40 + 3 * 104);
    memcpy(image, "ENCVAULT", 8);
    image[8] = 2;
    image[12] = 3; /* slots */

    slot[0] = 99; /* a type from the future: skipped, but kept */
    slot += 104;
    slot[0] = 1; /* password */
    slot[4] = 1;
    slot[11] = 4;
    derive(with, slot + 16);
    lock(slot + 56, vault_key, 32, 32, slot, slot + 32, with);
    slot += 104;
    slot[0] = 2; /* extra key */
    memcpy(slot + 16, ID_A, 16);
    lock(slot + 56, vault_key, 32, 32, slot, slot + 32, KEY_A);
    lock(image + 352, PLAIN, sizeof PLAIN, 352, image, image + 16, vault_key);
    store(352 + sizeof PLAIN + 16);

    CHECK(try_key(ID_A, KEY_A) == ENC_OK);
    enc_vault *v;
    CHECK(enc_vault_open(PATH, "old", 3, &v) == ENC_OK);
    CHECK(enc_vault_save(v) == ENC_OK);
    enc_vault_close(v);
    load();
    CHECK(image[12] == 3 && image[40] == 99);
    CHECK(image[148] == 3 && image[155] == 16); /* password was upgraded */
    CHECK(try_key(ID_A, KEY_A) == ENC_OK);      /* and the key still works */
    CHECK(try_open("old") == ENC_OK);

    image[40] = 1; /* two passwords are not allowed */
    store(352 + sizeof PLAIN + 16);
    CHECK(try_open("old") == ENC_ERR_FORMAT);
}

int main(void)
{
    /* Work in a private directory so no real vault can be touched. */
    char dir[] = "/tmp/enc-test-XXXXXX";
    if (mkdtemp(dir) == NULL || chdir(dir) != 0) {
        perror("temporary directory");
        return 1;
    }

    test_entries_and_round_trip();
    test_file_reveals_nothing();
    test_create_never_overwrites();
    test_damage_is_detected();
    test_save();
    test_change_password();
    test_limits();
    test_extra_keys();
    test_two_programs();
    test_version_1();
    test_version_2();

    unlink(PATH);
    if (chdir("/") != 0 || rmdir(dir) != 0)
        perror(dir);
    printf("%d checks, %d failed\n", checks, failures);
    return failures ? 1 : 0;
}
