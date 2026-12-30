/*
 * enc.h - public API of the enc vault engine.
 *
 * A vault is one encrypted file, meant to live on a normal USB stick.
 * The engine never prints and never reads the keyboard: that is the job of
 * the program using it (a CLI today, maybe a GUI or a phone app later).
 *
 * Typical use:
 *
 *     enc_vault *v;
 *     enc_status st = enc_vault_open("/media/me/USB/my.vault", pw, pwlen, &v);
 *     if (st != ENC_OK) { puts(enc_strerror(st)); return 1; }
 *     enc_vault_set(v, "github", "osman", "s3cret");
 *     st = enc_vault_save(v);
 *     enc_vault_close(v);
 */
#ifndef ENC_H
#define ENC_H

#include <stddef.h>

#define ENC_MAX_FIELD   4096 /* longest name, user or secret, in bytes */
#define ENC_MAX_ENTRIES 4096
#define ENC_KEY_LEN     32   /* a key that is not a password, for example on USB */
#define ENC_KEY_ID_LEN  16   /* public name of such a key */
#define ENC_MAX_FILE    ((size_t)64 * 1024 * 1024) /* largest vault file */

typedef enum {
    ENC_OK = 0,
    ENC_ERR_INVALID,  /* bad argument: empty name, field too long... */
    ENC_ERR_NOMEM,    /* out of memory */
    ENC_ERR_CRYPTO,   /* libsodium could not start */
    ENC_ERR_IO,       /* reading or writing failed, see errno */
    ENC_ERR_EXISTS,   /* the file or key is already there */
    ENC_ERR_FORMAT,   /* not a vault, or an unsupported version */
    ENC_ERR_AUTH,     /* wrong password OR damaged file (cannot tell which) */
    ENC_ERR_NOTFOUND, /* no such entry, or this key does not open the vault */
    ENC_ERR_FULL,     /* no room for more entries or keys */
    ENC_ERR_CHANGED   /* save: another program changed the file meanwhile */
} enc_status;

/* Opaque type: callers only hold a pointer, the fields are in vault.c. */
typedef struct enc_vault enc_vault;

typedef struct {
    const char *name;
    const char *user; /* may be "" */
    const char *secret;
} enc_entry;

/* Create a new empty vault file. Never overwrites an existing file. */
enc_status enc_vault_create(const char *path, const char *password,
                            size_t password_len, enc_vault **out);

/* Open an existing vault. On any error *out is set to NULL.
 * A vault made with weaker password settings than today's is upgraded in
 * memory; the file itself changes at the next save. */
enc_status enc_vault_open(const char *path, const char *password,
                          size_t password_len, enc_vault **out);

/* Write changes to disk. Until this returns ENC_OK they are only in memory.
 * ENC_ERR_CHANGED if the file is not the one that was opened any more: open it
 * again, so that nobody's changes are lost. */
enc_status enc_vault_save(enc_vault *v);

/* Wipe all secrets from memory and free the vault. Does NOT save.
 * NULL is allowed. */
void enc_vault_close(enc_vault *v);

/* Add an entry, or replace the one with the same name. */
enc_status enc_vault_set(enc_vault *v, const char *name, const char *user,
                         const char *secret);

enc_status enc_vault_remove(enc_vault *v, const char *name);

/* Look up entries. Both return NULL if there is no such entry.
 * The result belongs to the vault and is only valid until the next
 * set, remove or close. */
const enc_entry *enc_vault_find(const enc_vault *v, const char *name);
const enc_entry *enc_vault_at(const enc_vault *v, size_t index);
size_t enc_vault_count(const enc_vault *v);

/* ---- ways to open a vault ----
 *
 * A vault has one password and any number (up to 15) of extra keys. EACH of
 * them opens the vault on its own. The engine does not care where an extra key
 * comes from: a USB stick today, something else later. */

/* Open with an extra key. ENC_ERR_NOTFOUND if this vault does not know it. */
enc_status enc_vault_open_key(const char *path, const unsigned char *key_id,
                              const unsigned char *key, enc_vault **out);

/* Let an extra key open this vault. The id must be random and belong to only
 * this key; the key must be ENC_KEY_LEN random bytes, never a password.
 * Call enc_vault_save() afterwards. */
enc_status enc_vault_add_key(enc_vault *v, const unsigned char *key_id,
                             const unsigned char *key);
int enc_vault_has_key(const enc_vault *v, const unsigned char *key_id);
size_t enc_vault_key_count(const enc_vault *v);

/* Set the password and remove ALL extra keys. The vault gets a new inner key,
 * so removed keys are useless for every later version of the file. Add the
 * keys you want to keep again, then call enc_vault_save().
 * Old copies of the file still open with the old password and keys. */
enc_status enc_vault_change_password(enc_vault *v, const char *password,
                                     size_t password_len);

/* Does this look like a vault file? Checks the start and the size only, so it
 * needs no password and proves nothing about who made the file. */
int enc_is_vault(const void *data, size_t len);

/* Human-readable text for a status. Never NULL. */
const char *enc_strerror(enc_status st);

#endif
