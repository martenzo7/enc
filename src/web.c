/* web.c - the API behind the page in web/. Requests are forms, answers JSON.
 *
 * Whoever can open a user's vault gets a secret token, and sends that with
 * every request. Other websites do not have it. */
#define _POSIX_C_SOURCE 200809L

#include "web.h"

#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "assets.h" /* made from web/ by the Makefile */
#include "enc.h"
#include "generate.h"
#include "http.h"
#include "popup.h"
#include "prompt.h"
#include "server.h"
#include "usb.h"

#ifndef LOCK_SECONDS
#define LOCK_SECONDS (5 * 60)
#endif
#define PATH_SIZE    256
#define TOKEN_SIZE   65 /* 32 random bytes in hex */

#define MAX_SESSIONS 64

/* Someone who is logged in. */
typedef struct {
    char token[TOKEN_SIZE]; /* "" = free */
    enc_vault *vault;       /* NULL = locked */
    char path[PATH_SIZE];
    time_t last_used;
    usb_guard guard;
    int by_stick; /* opened by a stick in this computer: unplugging it locks */
} session;

static session sessions[MAX_SESSIONS];
static session *s; /* whose request is being answered; may be NULL */

static int behind_proxy; /* we cannot tell who is at the other end */
static unsigned char slot_key[32]; /* random */

static time_t now(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec;
}

static void new_token(char *out)
{
    unsigned char raw[32];
    randombytes_buf(raw, sizeof raw);
    sodium_bin2hex(out, TOKEN_SIZE, raw, sizeof raw);
}

static int same_token(const char *a, const char *b)
{
    return strlen(a) == TOKEN_SIZE - 1 && sodium_memcmp(a, b, TOKEN_SIZE) == 0;
}

/* Close the vault and log out. */
static void lock_vault(void)
{
    if (s == NULL)
        return;
    enc_vault_close(s->vault);
    sodium_memzero(s, sizeof *s);
    s = NULL;
}

/* ---- answers ---- */

/* code lets the page react to a certain problem; it may be "". */
static void refuse(http_reply *r, int status, const char *code,
                   const char *text)
{
    r->status = status;
    r->len = 0;
    reply_text(r, "{\"code\":");
    reply_json(r, code);
    reply_text(r, ",\"error\":");
    reply_json(r, text);
    reply_text(r, "}");
}

static void refuse_status(http_reply *r, enc_status st)
{
    refuse(r, 400, st == ENC_ERR_AUTH ? "password" : "", enc_strerror(st));
}

static void done(http_reply *r)
{
    reply_text(r, "{}");
}

static void reply_number(http_reply *r, const char *name, size_t n)
{
    char text[64];
    snprintf(text, sizeof text, "\"%s\":%zu", name, n);
    reply_text(r, text);
}

/* A field that must be there. Otherwise answers and returns -1. */
static int need(const http_request *q, http_reply *r, const char *name,
                char *out, size_t size)
{
    int rc = form_get(q->body, name, out, size);
    if (rc == 1)
        return 0;
    refuse(r, 400, "", rc < 0 ? "That text is too long." : "Missing field.");
    return -1;
}

/* Save, or lock: never keep showing something that is not stored. */
static int save(http_reply *r)
{
    /* A device may push at this very moment. */
    int lock = server_begin_save(s->path);
    enc_status st = ENC_ERR_IO;
    if (lock >= 0) {
        st = enc_vault_save(s->vault);
        close(lock);
    }
    if (st == ENC_OK)
        return 0;
    char text[200];
    snprintf(text, sizeof text, "Not saved: %s.", enc_strerror(st));
    lock_vault();
    refuse(r, 409, "locked", text);
    return -1;
}

/* ---- requests that work without an open vault ---- */

/* Is the visitor on this computer, as the user who runs encd? Only then may a
 * stick plugged in here log them in: they could read its key anyway. */
static int is_local(const http_request *q)
{
    return !behind_proxy && http_same_user(q);
}

static void api_status(const http_request *q, http_reply *r)
{
    /* Say nothing about sticks to anyone else. */
    int local = is_local(q);
    if (s != NULL) {
        reply_text(r, "{\"open\":true,\"path\":");
        reply_json(r, s->path);
        reply_text(r, ",");
        reply_number(r, "keys", enc_vault_key_count(s->vault));
    } else {
        reply_text(r, "{\"open\":false");
    }
    reply_text(r, local ? ",\"local\":true," : ",\"local\":false,");
    reply_number(r, "usb", local ? usb_count() : 0);
    reply_text(r, "}");
}

/* ---- logging in ----
 *
 * Here anyone who can reach the page may try passwords. Every attempt costs
 * Argon2id time, and after a few mistakes there is a break. Answers are the
 * same whether or not a user exists. */

#define MAX_MISTAKES   5   /* for one user name */
#define MAX_ALL        40  /* for all names together, per break */
#define BREAK_SECONDS  60
#define THROTTLE_SLOTS 256

static struct {
    int mistakes;
    time_t until;
} throttle[THROTTLE_SLOTS], everyone;

static size_t throttle_slot(const char *user)
{
    unsigned char h[16];
    crypto_generichash(h, sizeof h, (const unsigned char *)user, strlen(user),
                       slot_key, sizeof slot_key); /* unguessable */
    return h[0] % THROTTLE_SLOTS;
}

static void start_session(enc_vault *v, const char *path)
{
    s = &sessions[0];
    for (int i = 0; i < MAX_SESSIONS; i++) {
        if (sessions[i].token[0] == '\0') {
            s = &sessions[i];
            break;
        }
        if (sessions[i].last_used < s->last_used)
            s = &sessions[i];
    }
    if (s->token[0] != '\0') { /* all taken: the least used one goes */
        session *slot = s;
        lock_vault();
        s = slot;
    }
    new_token(s->token);
    s->vault = v;
    s->last_used = now();
    snprintf(s->path, sizeof s->path, "%s", path);
}

static void api_login(const http_request *q, http_reply *r)
{
    char user[LINE_SIZE], path[PATH_SIZE], hex[2 * ENC_KEY_LEN + 1];
    unsigned char id[ENC_KEY_ID_LEN], key[ENC_KEY_LEN];
    login l = {0};
    enc_vault *v = NULL;
    size_t n;
    if (need(q, r, "user", user, sizeof user) != 0)
        return;

    size_t slot = throttle_slot(user);
    if (now() >= everyone.until && everyone.mistakes >= MAX_ALL)
        everyone.mistakes = 0;
    if (now() < throttle[slot].until || now() < everyone.until) {
        refuse(r, 429, "", "Too many attempts. Wait a minute and try again.");
        return;
    }

    enc_status st = ENC_ERR_AUTH;
    int known = server_vault_path(user, path, sizeof path) == 0;
    int with_password =
        form_get(q->body, "password", l.password, sizeof l.password) == 1;
    if (with_password && known) {
        st = enc_vault_open(path, l.password, strlen(l.password), &v);
        l.known = st == ENC_OK;
    } else if (with_password) {
        /* take as long as for a real user */
        unsigned char salt[crypto_pwhash_SALTBYTES] = {0};
        (void)!crypto_pwhash(key, sizeof key, l.password, strlen(l.password),
                             salt, 3, (size_t)256 * 1024 * 1024,
                             crypto_pwhash_ALG_ARGON2ID13);
    } else if (form_get(q->body, "key_id", hex, sizeof hex) == 1 &&
               sodium_hex2bin(id, sizeof id, hex, strlen(hex), NULL, &n,
                              NULL) == 0 && n == sizeof id &&
               form_get(q->body, "key", hex, sizeof hex) == 1 &&
               sodium_hex2bin(key, sizeof key, hex, strlen(hex), NULL, &n,
                              NULL) == 0 && n == sizeof key && known) {
        st = enc_vault_open_key(path, id, key, &v);
    }

    if (st == ENC_OK) {
        throttle[slot].mistakes = 0;
        lock_vault(); /* the old session of this page, if any */
        start_session(v, path);
        reply_text(r, "{\"token\":");
        reply_json(r, s->token);
        reply_text(r, "}");
    } else {
        if (++throttle[slot].mistakes >= MAX_MISTAKES) {
            throttle[slot].mistakes = MAX_MISTAKES - 1; /* then one a minute */
            throttle[slot].until = now() + BREAK_SECONDS;
        }
        if (++everyone.mistakes >= MAX_ALL)
            everyone.until = now() + BREAK_SECONDS;
        fprintf(stderr, "encd: web: failed login\n");
        refuse(r, 400, "password",
               with_password ? "Wrong user name or password."
                             : "That USB key does not open this user's vault.");
    }
    sodium_memzero(&l, sizeof l);
    sodium_memzero(key, sizeof key);
    sodium_memzero(hex, sizeof hex);
}

/* Log in with a stick that is plugged into this computer. */
static void api_login_stick(const http_request *q, http_reply *r)
{
    static char names[256][USER_NAME_SIZE];
    char user[LINE_SIZE], path[PATH_SIZE];
    enc_vault *v = NULL;
    if (!is_local(q)) {
        refuse(r, 403, "", "The USB key has to be in the server's computer.");
        return;
    }
    /* First the name in the form, then whoever the stick belongs to. */
    if (form_get(q->body, "user", user, sizeof user) != 1 ||
        server_vault_path(user, path, sizeof path) != 0 ||
        usb_open(path, &v) != ENC_OK) {
        size_t n = server_users(names, sizeof names / sizeof names[0]);
        for (size_t i = 0; i < n; i++) {
            enc_vault *other = NULL;
            char other_path[PATH_SIZE];
            if (server_vault_path(names[i], other_path, sizeof other_path) !=
                    0 || usb_open(other_path, &other) != ENC_OK)
                continue;
            if (v != NULL) {
                enc_vault_close(other);
                enc_vault_close(v);
                refuse(r, 400, "", "This USB key opens several vaults. Enter "
                                   "your user name first.");
                return;
            }
            v = other;
            memcpy(path, other_path, sizeof path);
            strcpy(user, names[i]);
        }
    }
    size_t wait = (size_t)popup_show(v != NULL); /* for the page */
    if (v == NULL) {
        refuse(r, 400, "usb", "This USB key does not open a vault on this "
                              "server.");
        r->len--; /* the last bracket */
        reply_text(r, ",");
        reply_number(r, "wait", wait);
        reply_text(r, "}");
        return;
    }
    lock_vault();
    start_session(v, path);
    s->by_stick = 1;
    reply_text(r, "{\"token\":");
    reply_json(r, s->token);
    reply_text(r, ",\"user\":");
    reply_json(r, user);
    reply_text(r, ",");
    reply_number(r, "wait", wait);
    reply_text(r, "}");
}

/* Let a USB key open the vault. The page read or made the key file, because
 * the stick is plugged into the visitor's computer, not into this one. */
static void api_key_add(const http_request *q, http_reply *r)
{
    char hex[2 * ENC_KEY_LEN + 1];
    unsigned char id[ENC_KEY_ID_LEN], key[ENC_KEY_LEN];
    size_t n;
    if (need(q, r, "key_id", hex, sizeof hex) != 0)
        return;
    if (sodium_hex2bin(id, sizeof id, hex, strlen(hex), NULL, &n, NULL) != 0 ||
        n != sizeof id || need(q, r, "key", hex, sizeof hex) != 0 ||
        sodium_hex2bin(key, sizeof key, hex, strlen(hex), NULL, &n, NULL) !=
            0 || n != sizeof key) {
        refuse(r, 400, "", "That is not a valid key file.");
        return;
    }
    enc_status st = enc_vault_add_key(s->vault, id, key);
    if (st == ENC_ERR_EXISTS)
        refuse(r, 400, "", "That USB key already opens this vault.");
    else if (st != ENC_OK)
        refuse_status(r, st);
    else if (save(r) == 0)
        done(r);
    sodium_memzero(key, sizeof key);
    sodium_memzero(hex, sizeof hex);
}

/* Remove all USB keys. The password is needed to lock the vault again. */
static void api_keys_remove(const http_request *q, http_reply *r)
{
    login l = {0};
    enc_vault *check = NULL;
    if (need(q, r, "password", l.password, sizeof l.password) != 0)
        return;
    enc_status st =
        enc_vault_open(s->path, l.password, strlen(l.password), &check);
    enc_vault_close(check);
    if (st != ENC_OK) {
        refuse(r, 400, "", "That password is wrong.");
    } else {
        st = enc_vault_change_password(s->vault, l.password,
                                       strlen(l.password));
        if (st != ENC_OK)
            refuse_status(r, st);
        else if (save(r) == 0)
            done(r);
    }
    sodium_memzero(&l, sizeof l);
}

static void api_generate(const http_request *q, http_reply *r)
{
    char text[GENERATE_SIZE], kind[16];
    if (form_get(q->body, "kind", kind, sizeof kind) == 1 &&
        strcmp(kind, "words") == 0)
        generate_words(text, DEFAULT_WORDS);
    else
        generate_secret(text);
    reply_text(r, "{\"text\":");
    reply_json(r, text);
    reply_text(r, "}");
    sodium_memzero(text, sizeof text);
}

static void api_lock(const http_request *q, http_reply *r)
{
    (void)q;
    lock_vault();
    done(r);
}

/* ---- requests about the open vault ---- */

/* The page being used without needing data, for example while typing. */
static void api_touch(const http_request *q, http_reply *r)
{
    (void)q;
    done(r);
}

/* Names can be any bytes, so the page refers to entries by the name in hex. */
static void api_entries(const http_request *q, http_reply *r)
{
    (void)q;
    static char id[2 * ENC_MAX_FIELD + 1];
    reply_text(r, "{\"entries\":[");
    for (size_t i = 0; i < enc_vault_count(s->vault); i++) {
        const enc_entry *e = enc_vault_at(s->vault, i);
        reply_text(r, i > 0 ? ",{\"id\":" : "{\"id\":");
        reply_json(r, sodium_bin2hex(id, sizeof id,
                                     (const unsigned char *)e->name,
                                     strlen(e->name)));
        reply_text(r, ",\"name\":");
        reply_json(r, e->name);
        reply_text(r, ",\"user\":");
        reply_json(r, e->user);
        reply_text(r, "}");
    }
    reply_text(r, "]}");
}

static const enc_entry *need_entry(const http_request *q, http_reply *r)
{
    static char id[2 * ENC_MAX_FIELD + 1];
    char name[LINE_SIZE];
    size_t n;
    const enc_entry *e = NULL;
    if (need(q, r, "id", id, sizeof id) != 0)
        return NULL;
    if (sodium_hex2bin((unsigned char *)name, sizeof name - 1, id, strlen(id),
                       NULL, &n, NULL) == 0) {
        name[n] = '\0';
        e = enc_vault_find(s->vault, name);
    }
    if (e == NULL)
        refuse(r, 404, "", "That secret is not there any more.");
    return e;
}

static void api_reveal(const http_request *q, http_reply *r)
{
    const enc_entry *e = need_entry(q, r);
    if (e == NULL)
        return;
    reply_text(r, "{\"secret\":");
    reply_json(r, e->secret);
    reply_text(r, "}");
}

static void api_delete(const http_request *q, http_reply *r)
{
    const enc_entry *e = need_entry(q, r);
    if (e == NULL)
        return;
    enc_vault_remove(s->vault, e->name);
    if (save(r) == 0)
        done(r);
}

/* Add an entry, or with an id change that one. Without a secret field the old
 * secret stays, so the page can edit an entry without showing it. */
static void api_save(const http_request *q, http_reply *r)
{
    char id[2], name[LINE_SIZE], user[LINE_SIZE], secret[LINE_SIZE];
    char old_name[LINE_SIZE] = "";
    const enc_entry *old = NULL;
    if (form_get(q->body, "id", id, sizeof id) != 0) {
        old = need_entry(q, r);
        if (old == NULL)
            return;
        snprintf(old_name, sizeof old_name, "%s", old->name);
    }
    if (need(q, r, "name", name, sizeof name) != 0 ||
        need(q, r, "user", user, sizeof user) != 0)
        return;
    int sent = form_get(q->body, "secret", secret, sizeof secret);
    int renamed = strcmp(name, old_name) != 0;

    if (sent < 0) {
        refuse(r, 400, "", "That secret is too long (4096 bytes at most).");
    } else if (sent == 0 && old == NULL) {
        refuse(r, 400, "", "Enter a secret.");
    } else if (name[0] == '\0') {
        refuse(r, 400, "", "Enter a name.");
    } else if (renamed && enc_vault_find(s->vault, name) != NULL) {
        refuse(r, 400, "", "There is already a secret with that name.");
    } else {
        enc_status st =
            enc_vault_set(s->vault, name, user, sent == 1 ? secret : old->secret);
        if (st != ENC_OK) {
            refuse_status(r, st);
        } else {
            if (renamed && old != NULL)
                enc_vault_remove(s->vault, old_name);
            if (save(r) == 0)
                done(r);
        }
    }
    sodium_memzero(secret, sizeof secret);
}

static void api_passwd(const http_request *q, http_reply *r)
{
    login old = {0}, fresh = {0};
    enc_vault *check = NULL;
    if (need(q, r, "old", old.password, sizeof old.password) != 0 ||
        need(q, r, "new", fresh.password, sizeof fresh.password) != 0)
        return;
    enc_status st = fresh.password[0] == '\0'
                        ? ENC_ERR_INVALID
                        : enc_vault_open(s->path, old.password,
                                         strlen(old.password), &check);
    enc_vault_close(check);
    if (st != ENC_OK) {
        refuse(r, 400, "", st == ENC_ERR_AUTH
                               ? "The current password is wrong."
                               : "Enter the current and the new password.");
    } else {
        size_t before = enc_vault_key_count(s->vault);
        st = enc_vault_change_password(s->vault, fresh.password,
                                       strlen(fresh.password));
        if (st != ENC_OK) {
            lock_vault(); /* it may have lost some keys: start again */
            refuse(r, 409, "locked", enc_strerror(st));
        } else if (save(r) == 0) {
            reply_text(r, "{");
            reply_number(r, "removed", before - enc_vault_key_count(s->vault));
            reply_text(r, "}");
        }
    }
    sodium_memzero(&old, sizeof old);
    sodium_memzero(&fresh, sizeof fresh);
}

/* ---- choosing what to do ---- */

enum { ANYONE, OPEN }; /* who may use a request: OPEN = who is logged in */

static const struct {
    const char *path;
    int needs;
    void (*run)(const http_request *, http_reply *);
} API[] = {
    {"/api/login", ANYONE, api_login},
    {"/api/login-stick", ANYONE, api_login_stick},
    {"/api/status", ANYONE, api_status},
    {"/api/generate", ANYONE, api_generate},
    {"/api/lock", ANYONE, api_lock},
    {"/api/touch", OPEN, api_touch},
    {"/api/entries", OPEN, api_entries},
    {"/api/reveal", OPEN, api_reveal},
    {"/api/save", OPEN, api_save},
    {"/api/delete", OPEN, api_delete},
    {"/api/passwd", OPEN, api_passwd},
    {"/api/key-add", OPEN, api_key_add},
    {"/api/keys-remove", OPEN, api_keys_remove},
};

static const struct {
    const char *path, *type;
    const unsigned char *data;
    size_t len;
} PAGES[] = {
    {"/", "text/html; charset=utf-8", asset_index_html,
     sizeof asset_index_html},
    {"/app.js", "text/javascript; charset=utf-8", asset_app_js,
     sizeof asset_app_js},
    {"/style.css", "text/css; charset=utf-8", asset_style_css,
     sizeof asset_style_css},
    {"/icon.svg", "image/svg+xml", asset_icon_svg, sizeof asset_icon_svg},
};

static void answer(const http_request *q, http_reply *r)
{
    int get = strcmp(q->method, "GET") == 0;
    for (size_t i = 0; get && i < sizeof PAGES / sizeof PAGES[0]; i++) {
        if (strcmp(q->path, PAGES[i].path) == 0) {
            r->type = PAGES[i].type;
            reply_bytes(r, PAGES[i].data, PAGES[i].len);
            return;
        }
    }

    /* Whose request is this? */
    s = NULL;
    for (int i = 0; i < MAX_SESSIONS; i++)
        if (sessions[i].token[0] != '\0' &&
            same_token(q->token, sessions[i].token))
            s = &sessions[i];

    r->type = "application/json";
    size_t i = 0, n = sizeof API / sizeof API[0];
    while (i < n && strcmp(q->path, API[i].path) != 0)
        i++;
    if (i == n || strcmp(q->method, "POST") != 0) {
        refuse(r, 404, "", "Not found.");
    } else if (API[i].needs == OPEN && s == NULL) {
        refuse(r, 409, "locked", "You were logged out.");
    } else {
        if (s != NULL && API[i].run != api_status) /* that one is automatic */
            s->last_used = now();
        API[i].run(q, r);
    }
}

/* ---- starting ---- */

static void idle(void)
{
    for (int i = 0; i < MAX_SESSIONS; i++) {
        s = &sessions[i];
        if (s->vault == NULL)
            continue;
        if (now() - s->last_used > LOCK_SECONDS) {
            lock_vault();
        } else if (s->by_stick && usb_pulled(&s->guard, s->vault)) {
            /* For visitors from elsewhere, the page watches the stick. */
            lock_vault();
        }
    }
}

int web_serve(int listener, int port, const char *origin)
{
    behind_proxy = origin != NULL;
    unsetenv("ENC_PASSWORD");
    randombytes_buf(slot_key, sizeof slot_key);
    http_serve(listener, port, origin, answer, idle);
    return 0;
}
