/* vault.c - entries, encryption and the file format (see FORMAT.md). */
#define _POSIX_C_SOURCE 200809L

#include "enc.h"

#include <errno.h>
#include <sodium.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "file.h"

#define KEY_LEN   crypto_aead_xchacha20poly1305_ietf_KEYBYTES  /* 32 */
#define NONCE_LEN crypto_aead_xchacha20poly1305_ietf_NPUBBYTES /* 24 */
#define TAG_LEN   crypto_aead_xchacha20poly1305_ietf_ABYTES    /* 16 */
#define SALT_LEN  crypto_pwhash_SALTBYTES                      /* 16 */

/* Version 2: a header, then one slot for each way to open the vault, then the
 * encrypted entries. */
#define OFF_MAGIC   0
#define OFF_VERSION 8
#define OFF_SLOTS   12 /* number of slots */
#define OFF_NONCE   16
#define HEADER_LEN  40

/* Inside a slot. SLOT_PUBLIC bytes are readable by anyone. */
#define SLOT_TYPE   0
#define SLOT_OPS    4  /* password only, else 0 */
#define SLOT_MEM    8  /* password only, else 0 */
#define SLOT_ID     16 /* password: the salt. extra key: its id */
#define SLOT_PUBLIC 32
#define SLOT_NONCE  32
#define SLOT_BOX    56 /* the vault key, encrypted */
#define SLOT_LEN    (SLOT_BOX + KEY_LEN + TAG_LEN) /* 104 */
#define MAX_SLOTS   16

#define TYPE_PASSWORD 1
#define TYPE_KEY      2

/* Version 1 had no slots: the password made the vault key directly. */
#define V1_OPS        12
#define V1_MEM        16
#define V1_SALT       24
#define V1_NONCE      40
#define V1_HEADER_LEN 64

#define FORMAT_VERSION 2

/* Argon2id cost for new vaults: slow and memory-hungry on purpose, so that
 * someone who finds the stick can only try a few passwords per second. */
#define KDF_OPS 3
#define KDF_MEM ((uint64_t)256 * 1024 * 1024)

/* Costs accepted from a file. The header is read before it can be trusted,
 * so without limits a fake vault could ask for all your memory. */
#define KDF_OPS_MAX 16
#define KDF_MEM_MIN ((uint64_t)64 * 1024 * 1024)
#define KDF_MEM_MAX ((uint64_t)1024 * 1024 * 1024)

static const unsigned char MAGIC[8] = {'E', 'N', 'C', 'V', 'A', 'U', 'L', 'T'};

struct enc_vault {
    char *path;
    unsigned char *key; /* the vault key. sodium_malloc: guarded and wiped */
    unsigned char slots[MAX_SLOTS][SLOT_LEN]; /* exactly as in the file */
    size_t slot_count;
    unsigned char seen[32]; /* hash of the file as we last knew it */
    enc_entry *entries; /* growable array */
    size_t count;
    size_t capacity;
};

/* What someone offers to open a vault: a password, or an extra key. */
typedef struct {
    const char *password;
    size_t password_len;
    const unsigned char *key_id, *key; /* used if password is NULL */
} credential;

/* ---- numbers as little-endian bytes, the same on every CPU ---- */

static void put_u32(unsigned char *p, uint32_t x)
{
    for (int i = 0; i < 4; i++)
        p[i] = (unsigned char)(x >> (8 * i));
}

static void put_u64(unsigned char *p, uint64_t x)
{
    for (int i = 0; i < 8; i++)
        p[i] = (unsigned char)(x >> (8 * i));
}

static uint32_t get_u32(const unsigned char *p)
{
    uint32_t x = 0;
    for (int i = 0; i < 4; i++)
        x |= (uint32_t)p[i] << (8 * i);
    return x;
}

static uint64_t get_u64(const unsigned char *p)
{
    uint64_t x = 0;
    for (int i = 0; i < 8; i++)
        x |= (uint64_t)p[i] << (8 * i);
    return x;
}

/* ---- entries ---- */

/* The three strings share one sodium_malloc block that starts at name:
 *     name \0 user \0 secret \0
 * so freeing name wipes and frees all of them. */
static enc_status entry_make(enc_entry *e, const void *name, size_t name_len,
                             const void *user, size_t user_len,
                             const void *secret, size_t secret_len)
{
    if (name_len == 0 || name_len > ENC_MAX_FIELD ||
        user_len > ENC_MAX_FIELD || secret_len > ENC_MAX_FIELD)
        return ENC_ERR_INVALID;

    char *block = sodium_malloc(name_len + user_len + secret_len + 3);
    if (block == NULL)
        return ENC_ERR_NOMEM;

    char *p = block;
    e->name = p;
    memcpy(p, name, name_len);
    p += name_len;
    *p++ = '\0';

    e->user = p;
    memcpy(p, user, user_len);
    p += user_len;
    *p++ = '\0';

    e->secret = p;
    memcpy(p, secret, secret_len);
    p += secret_len;
    *p = '\0';
    return ENC_OK;
}

static void entry_free(enc_entry *e)
{
    sodium_free((void *)e->name);
    e->name = e->user = e->secret = NULL;
}

/* Index of the entry with this name, or v->count if there is none. */
static size_t find_index(const enc_vault *v, const char *name)
{
    size_t i = 0;
    while (i < v->count && strcmp(v->entries[i].name, name) != 0)
        i++;
    return i;
}

/* Put e at the end of the array, which takes ownership of it. */
static enc_status append(enc_vault *v, enc_entry e)
{
    if (v->count >= ENC_MAX_ENTRIES)
        return ENC_ERR_FULL;
    if (v->count == v->capacity) {
        size_t capacity = v->capacity ? v->capacity * 2 : 8;
        enc_entry *bigger = realloc(v->entries, capacity * sizeof *bigger);
        if (bigger == NULL)
            return ENC_ERR_NOMEM;
        v->entries = bigger;
        v->capacity = capacity;
    }
    v->entries[v->count++] = e;
    return ENC_OK;
}

enc_status enc_vault_set(enc_vault *v, const char *name, const char *user,
                         const char *secret)
{
    if (v == NULL || name == NULL || user == NULL || secret == NULL)
        return ENC_ERR_INVALID;

    /* Build the new entry first, so a failure leaves the old one alone. */
    enc_entry e;
    enc_status st = entry_make(&e, name, strlen(name), user, strlen(user),
                               secret, strlen(secret));
    if (st != ENC_OK)
        return st;

    size_t i = find_index(v, e.name);
    if (i < v->count) {
        entry_free(&v->entries[i]);
        v->entries[i] = e;
        return ENC_OK;
    }
    st = append(v, e);
    if (st != ENC_OK)
        entry_free(&e);
    return st;
}

enc_status enc_vault_remove(enc_vault *v, const char *name)
{
    if (v == NULL || name == NULL)
        return ENC_ERR_INVALID;
    size_t i = find_index(v, name);
    if (i == v->count)
        return ENC_ERR_NOTFOUND;

    entry_free(&v->entries[i]);
    /* Close the gap. memmove, not memcpy, because the ranges overlap. */
    memmove(&v->entries[i], &v->entries[i + 1],
            (v->count - i - 1) * sizeof v->entries[0]);
    v->count--;
    return ENC_OK;
}

const enc_entry *enc_vault_find(const enc_vault *v, const char *name)
{
    if (v == NULL || name == NULL)
        return NULL;
    return enc_vault_at(v, find_index(v, name));
}

const enc_entry *enc_vault_at(const enc_vault *v, size_t index)
{
    return (v != NULL && index < v->count) ? &v->entries[index] : NULL;
}

size_t enc_vault_count(const enc_vault *v)
{
    return v != NULL ? v->count : 0;
}

/* ---- entries <-> bytes ---- */

static unsigned char *put_string(unsigned char *p, const char *s)
{
    size_t len = strlen(s);
    put_u32(p, (uint32_t)len);
    memcpy(p + 4, s, len);
    return p + 4 + len;
}

/* Pack all entries into one buffer. The caller must sodium_free it. */
static enc_status serialize(const enc_vault *v, unsigned char **out,
                            size_t *out_len)
{
    size_t len = 4;
    for (size_t i = 0; i < v->count; i++) {
        const enc_entry *e = &v->entries[i];
        len += 12 + strlen(e->name) + strlen(e->user) + strlen(e->secret);
    }

    unsigned char *buf = sodium_malloc(len);
    if (buf == NULL)
        return ENC_ERR_NOMEM;

    put_u32(buf, (uint32_t)v->count);
    unsigned char *p = buf + 4;
    for (size_t i = 0; i < v->count; i++) {
        p = put_string(p, v->entries[i].name);
        p = put_string(p, v->entries[i].user);
        p = put_string(p, v->entries[i].secret);
    }
    *out = buf;
    *out_len = len;
    return ENC_OK;
}

/* Read one string at *pos and move *pos past it. Every length is checked
 * against the bytes really left before it is used. Returns 0 on success. */
static int take_string(const unsigned char *buf, size_t len, size_t *pos,
                       const unsigned char **s, size_t *s_len)
{
    if (len - *pos < 4)
        return -1;
    size_t n = get_u32(buf + *pos);
    *pos += 4;
    if (n > ENC_MAX_FIELD || n > len - *pos)
        return -1;
    *s = buf + *pos;
    *s_len = n;
    *pos += n;
    return memchr(*s, '\0', n) == NULL ? 0 : -1;
}

static enc_status deserialize(enc_vault *v, const unsigned char *buf,
                              size_t len)
{
    if (len < 4)
        return ENC_ERR_FORMAT;
    uint32_t count = get_u32(buf);
    size_t pos = 4;
    if (count > ENC_MAX_ENTRIES)
        return ENC_ERR_FORMAT;

    for (uint32_t i = 0; i < count; i++) {
        const unsigned char *s[3]; /* name, user, secret */
        size_t n[3];
        for (int k = 0; k < 3; k++)
            if (take_string(buf, len, &pos, &s[k], &n[k]) != 0)
                return ENC_ERR_FORMAT;

        enc_entry e;
        enc_status st = entry_make(&e, s[0], n[0], s[1], n[1], s[2], n[2]);
        if (st != ENC_OK)
            return st == ENC_ERR_INVALID ? ENC_ERR_FORMAT : st;
        st = append(v, e);
        if (st != ENC_OK) {
            entry_free(&e);
            return st;
        }
    }
    return pos == len ? ENC_OK : ENC_ERR_FORMAT;
}

/* ---- encryption ---- */

/* Password + salt -> key. Slow on purpose. */
static enc_status derive_key(unsigned char *key, const char *password,
                             size_t password_len, const unsigned char *salt,
                             uint32_t ops, uint64_t mem)
{
    if (crypto_pwhash(key, KEY_LEN, password, password_len, salt, ops,
                      (size_t)mem, crypto_pwhash_ALG_ARGON2ID13) != 0)
        return ENC_ERR_NOMEM; /* the only way it fails with valid input */
    return ENC_OK;
}

static int cost_is_sane(uint32_t ops, uint64_t mem)
{
    return ops >= 1 && ops <= KDF_OPS_MAX && mem >= KDF_MEM_MIN &&
           mem <= KDF_MEM_MAX;
}

/* ---- slots: the vault key, locked with one password or extra key ---- */

/* The public part of the slot must be filled in first. */
static void slot_lock(unsigned char *slot, const unsigned char *with,
                      const unsigned char *vault_key)
{
    randombytes_buf(slot + SLOT_NONCE, NONCE_LEN);
    crypto_aead_xchacha20poly1305_ietf_encrypt(
        slot + SLOT_BOX, NULL, vault_key, KEY_LEN, slot, SLOT_PUBLIC, NULL,
        slot + SLOT_NONCE, with);
}

/* ENC_ERR_NOTFOUND means the slot is for something else. */
static enc_status slot_unlock(const unsigned char *slot, const credential *c,
                              unsigned char *vault_key)
{
    uint32_t type = get_u32(slot + SLOT_TYPE);
    unsigned char *with = sodium_malloc(KEY_LEN);
    if (with == NULL)
        return ENC_ERR_NOMEM;

    enc_status st = ENC_ERR_NOTFOUND;
    if (type == TYPE_PASSWORD && c->password != NULL) {
        uint32_t ops = get_u32(slot + SLOT_OPS);
        uint64_t mem = get_u64(slot + SLOT_MEM);
        st = cost_is_sane(ops, mem)
                 ? derive_key(with, c->password, c->password_len,
                              slot + SLOT_ID, ops, mem)
                 : ENC_ERR_FORMAT;
    } else if (type == TYPE_KEY && c->password == NULL &&
               memcmp(slot + SLOT_ID, c->key_id, ENC_KEY_ID_LEN) == 0) {
        memcpy(with, c->key, KEY_LEN);
        st = ENC_OK;
    }
    if (st == ENC_OK && crypto_aead_xchacha20poly1305_ietf_decrypt(
                            vault_key, NULL, NULL, slot + SLOT_BOX,
                            KEY_LEN + TAG_LEN, slot, SLOT_PUBLIC,
                            slot + SLOT_NONCE, with) != 0)
        st = ENC_ERR_AUTH;
    sodium_free(with);
    return st;
}

/* Lock the current vault key with a password, replacing the old password. */
static enc_status set_password_slot(enc_vault *v, const char *password,
                                    size_t password_len)
{
    size_t i = 0;
    while (i < v->slot_count &&
           get_u32(v->slots[i] + SLOT_TYPE) != TYPE_PASSWORD)
        i++;
    if (i == MAX_SLOTS)
        return ENC_ERR_FULL;

    unsigned char slot[SLOT_LEN] = {0};
    unsigned char *with = sodium_malloc(KEY_LEN);
    if (with == NULL)
        return ENC_ERR_NOMEM;
    put_u32(slot + SLOT_TYPE, TYPE_PASSWORD);
    put_u32(slot + SLOT_OPS, KDF_OPS);
    put_u64(slot + SLOT_MEM, KDF_MEM);
    randombytes_buf(slot + SLOT_ID, SALT_LEN);
    enc_status st = derive_key(with, password, password_len, slot + SLOT_ID,
                               KDF_OPS, KDF_MEM);
    if (st == ENC_OK) {
        slot_lock(slot, with, v->key);
        memcpy(v->slots[i], slot, SLOT_LEN);
        if (i == v->slot_count)
            v->slot_count++;
    }
    sodium_free(with);
    return st;
}

enc_status enc_vault_add_key(enc_vault *v, const unsigned char *key_id,
                             const unsigned char *key)
{
    if (v == NULL || key_id == NULL || key == NULL)
        return ENC_ERR_INVALID;
    if (enc_vault_has_key(v, key_id))
        return ENC_ERR_EXISTS;
    if (v->slot_count == MAX_SLOTS)
        return ENC_ERR_FULL;

    unsigned char *slot = v->slots[v->slot_count];
    memset(slot, 0, SLOT_LEN);
    put_u32(slot + SLOT_TYPE, TYPE_KEY);
    memcpy(slot + SLOT_ID, key_id, ENC_KEY_ID_LEN);
    slot_lock(slot, key, v->key);
    v->slot_count++;
    return ENC_OK;
}

int enc_vault_has_key(const enc_vault *v, const unsigned char *key_id)
{
    if (v == NULL || key_id == NULL)
        return 0;
    for (size_t i = 0; i < v->slot_count; i++)
        if (get_u32(v->slots[i] + SLOT_TYPE) == TYPE_KEY &&
            memcmp(v->slots[i] + SLOT_ID, key_id, ENC_KEY_ID_LEN) == 0)
            return 1;
    return 0;
}

size_t enc_vault_key_count(const enc_vault *v)
{
    size_t n = 0;
    for (size_t i = 0; v != NULL && i < v->slot_count; i++)
        n += get_u32(v->slots[i] + SLOT_TYPE) == TYPE_KEY;
    return n;
}

/* ---- the whole file ---- */

/* Build the complete file: header, slots, encrypted entries. */
static enc_status seal(const enc_vault *v, unsigned char **out, size_t *out_len)
{
    unsigned char *plain;
    size_t plain_len;
    enc_status st = serialize(v, &plain, &plain_len);
    if (st != ENC_OK)
        return st;

    size_t head = HEADER_LEN + v->slot_count * SLOT_LEN;
    size_t len = head + plain_len + TAG_LEN;
    unsigned char *file = malloc(len);
    if (file == NULL) {
        sodium_free(plain);
        return ENC_ERR_NOMEM;
    }

    memcpy(file + OFF_MAGIC, MAGIC, sizeof MAGIC);
    put_u32(file + OFF_VERSION, FORMAT_VERSION);
    put_u32(file + OFF_SLOTS, (uint32_t)v->slot_count);
    /* A nonce must never repeat with the same key: new random one per save. */
    randombytes_buf(file + OFF_NONCE, NONCE_LEN);
    memcpy(file + HEADER_LEN, v->slots, v->slot_count * SLOT_LEN);

    /* Header and slots are not secret, but authenticated with the data. */
    crypto_aead_xchacha20poly1305_ietf_encrypt(
        file + head, NULL, plain, plain_len, file, head, NULL,
        file + OFF_NONCE, v->key);

    sodium_free(plain); /* wipes it too */
    *out = file;
    *out_len = len;
    return ENC_OK;
}

/* Decrypt the entries, which start after head bytes, with v->key. */
static enc_status decrypt_entries(enc_vault *v, const unsigned char *file,
                                  size_t len, size_t head,
                                  const unsigned char *nonce)
{
    size_t plain_len = len - head - TAG_LEN;
    unsigned char *plain = sodium_malloc(plain_len + 1); /* never 0 bytes */
    if (plain == NULL)
        return ENC_ERR_NOMEM;

    /* Fails if the key is wrong or if a single bit of the file changed. */
    enc_status st = ENC_ERR_AUTH;
    if (crypto_aead_xchacha20poly1305_ietf_decrypt(plain, NULL, NULL,
                                                   file + head, len - head,
                                                   file, head, nonce,
                                                   v->key) == 0)
        st = deserialize(v, plain, plain_len);
    sodium_free(plain);
    return st;
}

/* Read an old vault and convert it in memory. */
static enc_status unseal_v1(enc_vault *v, const unsigned char *file, size_t len,
                            const credential *c)
{
    uint32_t ops = get_u32(file + V1_OPS);
    uint64_t mem = get_u64(file + V1_MEM);
    if (len < V1_HEADER_LEN + TAG_LEN || !cost_is_sane(ops, mem))
        return ENC_ERR_FORMAT;
    if (c->password == NULL)
        return ENC_ERR_NOTFOUND;

    enc_status st = derive_key(v->key, c->password, c->password_len,
                               file + V1_SALT, ops, mem);
    if (st == ENC_OK)
        st = decrypt_entries(v, file, len, V1_HEADER_LEN, file + V1_NONCE);
    if (st == ENC_OK)
        st = enc_vault_change_password(v, c->password, c->password_len);
    return st;
}

static enc_status unseal_v2(enc_vault *v, const unsigned char *file, size_t len,
                            const credential *c)
{
    uint32_t slots = get_u32(file + OFF_SLOTS);
    size_t head = HEADER_LEN + (size_t)slots * SLOT_LEN;
    if (slots < 1 || slots > MAX_SLOTS || len < head + TAG_LEN)
        return ENC_ERR_FORMAT;
    memcpy(v->slots, file + HEADER_LEN, slots * SLOT_LEN);
    v->slot_count = slots;

    /* Exactly one password, or a fake file could make us try many. Types we
     * do not know come from a newer enc: skip them, but keep them. */
    size_t passwords = 0, mine = 0;
    for (size_t i = 0; i < slots; i++) {
        if (get_u32(v->slots[i] + SLOT_TYPE) == TYPE_PASSWORD) {
            passwords++;
            mine = i;
        }
    }
    if (passwords != 1)
        return ENC_ERR_FORMAT;

    enc_status st = ENC_ERR_NOTFOUND;
    for (size_t i = 0; i < slots && st == ENC_ERR_NOTFOUND; i++)
        st = slot_unlock(v->slots[i], c, v->key);
    if (st == ENC_OK)
        st = decrypt_entries(v, file, len, head, file + OFF_NONCE);
    if (st != ENC_OK || c->password == NULL)
        return st;

    /* Made when computers were slower? Use today's costs from now on.
     * If this fails the old slot stays and still works. */
    uint32_t ops = get_u32(v->slots[mine] + SLOT_OPS);
    uint64_t mem = get_u64(v->slots[mine] + SLOT_MEM);
    if (ops <= KDF_OPS && mem <= KDF_MEM && (ops < KDF_OPS || mem < KDF_MEM))
        (void)set_password_slot(v, c->password, c->password_len);
    return ENC_OK;
}

static enc_status unseal(enc_vault *v, const unsigned char *file, size_t len,
                         const credential *c)
{
    if (!enc_is_vault(file, len))
        return ENC_ERR_FORMAT;
    switch (get_u32(file + OFF_VERSION)) {
    case 1:  return unseal_v1(v, file, len, c);
    case 2:  return unseal_v2(v, file, len, c);
    default: return ENC_ERR_FORMAT;
    }
}

/* ---- vault lifecycle ---- */

static void remember_file(enc_vault *v, const unsigned char *file, size_t len)
{
    crypto_generichash(v->seen, sizeof v->seen, file, len, NULL, 0);
}

/* Is the file on disk still the one we know? */
static enc_status check_unchanged(const enc_vault *v)
{
    unsigned char *file, now[sizeof v->seen];
    size_t len;
    errno = 0;
    enc_status st = file_read(v->path, ENC_MAX_FILE, &file, &len);
    if (st == ENC_ERR_IO && errno == ENOENT)
        return ENC_OK; /* deleted: saving brings it back */
    if (st != ENC_OK)
        return st == ENC_ERR_FORMAT ? ENC_ERR_CHANGED : st;
    crypto_generichash(now, sizeof now, file, len, NULL, 0);
    free(file);
    return memcmp(now, v->seen, sizeof now) == 0 ? ENC_OK : ENC_ERR_CHANGED;
}

static enc_status vault_alloc(const char *path, enc_vault **out)
{
    if (sodium_init() < 0) /* safe to call more than once */
        return ENC_ERR_CRYPTO;

    enc_vault *v = calloc(1, sizeof *v);
    if (v == NULL)
        return ENC_ERR_NOMEM;
    v->path = strdup(path);
    v->key = sodium_malloc(KEY_LEN);
    if (v->path == NULL || v->key == NULL) {
        enc_vault_close(v);
        return ENC_ERR_NOMEM;
    }
    *out = v;
    return ENC_OK;
}

void enc_vault_close(enc_vault *v)
{
    if (v == NULL)
        return;
    for (size_t i = 0; i < v->count; i++)
        entry_free(&v->entries[i]);
    free(v->entries);
    sodium_free(v->key);
    free(v->path);
    free(v);
}

enc_status enc_vault_create(const char *path, const char *password,
                            size_t password_len, enc_vault **out)
{
    if (out == NULL)
        return ENC_ERR_INVALID;
    *out = NULL;
    if (path == NULL || password == NULL || password_len == 0)
        return ENC_ERR_INVALID;

    enc_vault *v;
    enc_status st = vault_alloc(path, &v);
    if (st != ENC_OK)
        return st;

    unsigned char *file = NULL;
    size_t len = 0;
    st = enc_vault_change_password(v, password, password_len);
    if (st == ENC_OK)
        st = seal(v, &file, &len);
    if (st == ENC_OK)
        st = file_create(path, file, len);
    if (st == ENC_OK)
        remember_file(v, file, len);
    free(file);

    if (st != ENC_OK) {
        enc_vault_close(v);
        return st;
    }
    *out = v;
    return ENC_OK;
}

static enc_status open_with(const char *path, const credential *c,
                            enc_vault **out)
{
    unsigned char *file;
    size_t len;
    enc_status st = file_read(path, ENC_MAX_FILE, &file, &len);
    if (st != ENC_OK)
        return st;

    enc_vault *v = NULL;
    st = vault_alloc(path, &v);
    if (st == ENC_OK)
        st = unseal(v, file, len, c);
    if (st == ENC_OK)
        remember_file(v, file, len);
    free(file);

    if (st != ENC_OK) {
        enc_vault_close(v);
        return st;
    }
    *out = v;
    return ENC_OK;
}

enc_status enc_vault_open(const char *path, const char *password,
                          size_t password_len, enc_vault **out)
{
    if (out == NULL)
        return ENC_ERR_INVALID;
    *out = NULL;
    if (path == NULL || password == NULL || password_len == 0)
        return ENC_ERR_INVALID;
    credential c = {.password = password, .password_len = password_len};
    return open_with(path, &c, out);
}

enc_status enc_vault_open_key(const char *path, const unsigned char *key_id,
                              const unsigned char *key, enc_vault **out)
{
    if (out == NULL)
        return ENC_ERR_INVALID;
    *out = NULL;
    if (path == NULL || key_id == NULL || key == NULL)
        return ENC_ERR_INVALID;
    credential c = {.key_id = key_id, .key = key};
    return open_with(path, &c, out);
}

enc_status enc_vault_save(enc_vault *v)
{
    if (v == NULL)
        return ENC_ERR_INVALID;
    unsigned char *file;
    size_t len;
    enc_status st = check_unchanged(v);
    if (st == ENC_OK)
        st = seal(v, &file, &len);
    if (st != ENC_OK)
        return st;
    st = file_replace(v->path, file, len);
    if (st == ENC_OK)
        remember_file(v, file, len);
    free(file);
    return st;
}

enc_status enc_vault_change_password(enc_vault *v, const char *password,
                                     size_t password_len)
{
    if (v == NULL || password == NULL || password_len == 0)
        return ENC_ERR_INVALID;

    /* A new vault key too: whoever could open the old file knows the old one.
     * Prepared on the side, so a failure leaves the vault as it was. */
    enc_vault fresh = {.key = sodium_malloc(KEY_LEN)};
    if (fresh.key == NULL)
        return ENC_ERR_NOMEM;
    randombytes_buf(fresh.key, KEY_LEN);
    enc_status st = set_password_slot(&fresh, password, password_len);
    if (st != ENC_OK) {
        sodium_free(fresh.key);
        return st;
    }

    sodium_free(v->key);
    v->key = fresh.key;
    memcpy(v->slots, fresh.slots, sizeof v->slots);
    v->slot_count = fresh.slot_count;
    return ENC_OK;
}

int enc_is_vault(const void *data, size_t len)
{
    return len >= V1_HEADER_LEN + TAG_LEN && len <= ENC_MAX_FILE &&
           memcmp(data, MAGIC, sizeof MAGIC) == 0;
}

const char *enc_strerror(enc_status st)
{
    switch (st) {
    case ENC_OK:           return "ok";
    case ENC_ERR_INVALID:  return "invalid argument";
    case ENC_ERR_NOMEM:    return "out of memory";
    case ENC_ERR_CRYPTO:   return "could not start the crypto library";
    case ENC_ERR_IO:       return "could not read or write the vault file";
    case ENC_ERR_EXISTS:   return "it already exists";
    case ENC_ERR_FORMAT:   return "not a vault, or an unsupported version";
    case ENC_ERR_AUTH:     return "wrong password or damaged vault";
    case ENC_ERR_NOTFOUND: return "not found";
    case ENC_ERR_FULL:     return "the vault is full";
    case ENC_ERR_CHANGED:  return "another program changed the vault, open it again";
    }
    return "unknown error";
}
