/* remote.c - this device's identity, and syncing a vault with a server.
 *
 * The identity is itself a vault, so it is encrypted with a password and can
 * live on the USB stick. Its entries:
 *     private-key   this device's secret key
 *     server        user = "host port", secret = the server's public key
 *     psk           the secret shared with the server
 *
 * Next to a synced vault, <vault>.sync remembers which version the server and
 * this device last agreed on. That is how we notice changes on both sides. */
#define _POSIX_C_SOURCE 200809L

#include "remote.h"

#include <errno.h>
#include <netdb.h>
#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "code.h"
#include "enc.h"
#include "file.h"
#include "net.h"
#include "prompt.h"
#include "usb.h"

#define TIMEOUT 30 /* seconds */
#define HEX_KEY (2 * NOISE_KEY + 1)
#define SYNC_LEN (NOISE_KEY + NET_DIGEST)

typedef struct {
    unsigned char priv[NOISE_KEY], server[NOISE_KEY], psk[NOISE_KEY];
    char host[256], port[32];
} identity;

static int problem(const char *text)
{
    fprintf(stderr, "enc: %s\n", text);
    return 1;
}

static enc_status set_key(enc_vault *v, const char *name, const char *user,
                          const unsigned char *key)
{
    char hex[HEX_KEY];
    sodium_bin2hex(hex, sizeof hex, key, NOISE_KEY);
    enc_status st = enc_vault_set(v, name, user, hex);
    sodium_memzero(hex, sizeof hex);
    return st;
}

static int get_key(const enc_vault *v, const char *name, unsigned char *key)
{
    const enc_entry *e = enc_vault_find(v, name);
    size_t n;
    return e != NULL &&
                   sodium_hex2bin(key, NOISE_KEY, e->secret, strlen(e->secret),
                                  NULL, &n, NULL) == 0 &&
                   n == NOISE_KEY
               ? 0
               : -1;
}

static void print_public_key(const unsigned char *priv)
{
    unsigned char pub[NOISE_KEY];
    char hex[HEX_KEY];
    crypto_scalarmult_base(pub, priv);
    fputs("Give this public key to the server's admin:\n", stderr);
    puts(sodium_bin2hex(hex, sizeof hex, pub, sizeof pub));
    fflush(stdout);
}

int remote_keygen(const char *path, login *l)
{
    unsigned char priv[NOISE_KEY];
    enc_vault *v = NULL;

    if (get_new_password(l->password, sizeof l->password) != 0)
        return 1;
    l->known = 1;
    enc_status st =
        enc_vault_create(path, l->password, strlen(l->password), &v);
    if (st != ENC_OK)
        return fail(st);

    randombytes_buf(priv, sizeof priv);
    st = set_key(v, "private-key", "", priv);
    if (st == ENC_OK)
        st = enc_vault_save(v);
    if (st == ENC_OK)
        print_public_key(priv);
    else
        unlink(path); /* made by us just now, and useless */
    enc_vault_close(v);
    sodium_memzero(priv, sizeof priv);
    return st == ENC_OK ? 0 : fail(st);
}

int remote_pubkey(const char *path, login *l)
{
    unsigned char priv[NOISE_KEY];
    enc_vault *v;
    int rc = 1;
    if (open_vault(path, l, &v) != ENC_OK)
        return 1;
    if (get_key(v, "private-key", priv) == 0) {
        print_public_key(priv);
        rc = 0;
    } else {
        problem("this is not an identity, make one with 'enc keygen'");
    }
    enc_vault_close(v);
    sodium_memzero(priv, sizeof priv);
    return rc;
}

int remote_trust(const char *path, const char *host, const char *port,
                 login *l)
{
    identity id;
    char code[LINE_SIZE], address[300];
    enc_vault *v = NULL;
    int rc = 1;

    if (strlen(host) >= sizeof id.host || strlen(port) >= sizeof id.port ||
        strchr(host, ' ') != NULL || *host == '\0' || *port == '\0')
        return problem("that is not a valid host and port");
    snprintf(address, sizeof address, "%s %s", host, port);

    enc_status st = open_vault(path, l, &v);
    if (st != ENC_OK)
        goto done;
    if (get_key(v, "private-key", id.priv) != 0) {
        problem("this is not an identity, make one with 'enc keygen'");
        goto done;
    }
    if (ask("Connection code from the server: ", 1, code, sizeof code) != 0)
        goto done;
    if (code_read(code, id.server, id.psk) != 0) {
        problem("that code is not complete or has a typo");
        goto done;
    }
    st = set_key(v, "server", address, id.server);
    if (st == ENC_OK)
        st = set_key(v, "psk", "", id.psk);
    if (st == ENC_OK)
        st = enc_vault_save(v);
    rc = st == ENC_OK ? 0 : fail(st);

done:
    enc_vault_close(v);
    sodium_memzero(&id, sizeof id);
    sodium_memzero(code, sizeof code);
    return rc;
}

/* ---- connecting ---- */

static int load_identity(identity *id, const char *path, login *l)
{
    enc_vault *v;
    if (open_vault(path, l, &v) != ENC_OK)
        return -1;
    const enc_entry *server = enc_vault_find(v, "server");
    int ok = server != NULL && get_key(v, "private-key", id->priv) == 0 &&
             get_key(v, "server", id->server) == 0 &&
             get_key(v, "psk", id->psk) == 0 &&
             sscanf(server->user, "%255s %31s", id->host, id->port) == 2;
    enc_vault_close(v);
    if (!ok) {
        problem("no server set up yet, use 'enc keygen' and 'enc trust'");
        return -1;
    }
    return 0;
}

static int dial(const char *host, const char *port)
{
    struct addrinfo hints = {.ai_family = AF_UNSPEC,
                             .ai_socktype = SOCK_STREAM};
    struct addrinfo *list, *a;
    int rc = getaddrinfo(host, port, &hints, &list);
    if (rc != 0) {
        fprintf(stderr, "enc: %s: %s\n", host, gai_strerror(rc));
        return -1;
    }

    /* A name can have several addresses: use the first that answers. */
    int fd = -1;
    for (a = list; a != NULL && fd < 0; a = a->ai_next) {
        fd = socket(a->ai_family, a->ai_socktype, a->ai_protocol);
        if (fd < 0)
            continue;
        net_set_timeout(fd, TIMEOUT);
        if (connect(fd, a->ai_addr, a->ai_addrlen) != 0) {
            int saved = errno;
            close(fd);
            errno = saved;
            fd = -1;
        }
    }
    freeaddrinfo(list);
    if (fd < 0)
        fprintf(stderr, "enc: cannot connect to %s port %s: %s\n", host, port,
                strerror(errno));
    return fd;
}

static int open_channel(net_channel *ch, const identity *id)
{
    int fd = dial(id->host, id->port);
    if (fd < 0)
        return -1;
    if (net_client(ch, fd, id->priv, id->server, id->psk) != 0) {
        close(fd);
        problem("this is NOT the server you trusted, or it is not working "
                "properly. Nothing was sent.");
        return -1;
    }
    return 0;
}

/* The server answers only clients it accepts; others are just cut off. */
static int refused(void)
{
    return problem("connection lost, or the server refused this device's key");
}

/* ---- sync state ---- */

static char *with_suffix(const char *path, const char *suffix)
{
    size_t len = strlen(path) + strlen(suffix) + 1;
    char *s = malloc(len);
    if (s != NULL)
        snprintf(s, len, "%s%s", path, suffix);
    return s;
}

/* The version last agreed on with this server; all zeros if none. */
static void load_base(const char *vault, const identity *id,
                      unsigned char *base)
{
    unsigned char *data = NULL;
    size_t len = 0;
    char *path = with_suffix(vault, ".sync");
    memset(base, 0, NET_DIGEST);
    if (path != NULL && file_read(path, SYNC_LEN, &data, &len) == ENC_OK &&
        len == SYNC_LEN && memcmp(data, id->server, NOISE_KEY) == 0)
        memcpy(base, data + NOISE_KEY, NET_DIGEST);
    free(data);
    free(path);
}

static int save_base(const char *vault, const identity *id,
                     const unsigned char *base)
{
    unsigned char data[SYNC_LEN];
    char *path = with_suffix(vault, ".sync");
    memcpy(data, id->server, NOISE_KEY);
    memcpy(data + NOISE_KEY, base, NET_DIGEST);
    enc_status st =
        path != NULL ? file_replace(path, data, sizeof data) : ENC_ERR_NOMEM;
    free(path);
    return st == ENC_OK ? 0 : fail(st);
}

/* ---- pull and push ---- */

/* Can we really open this file? */
static int check_opens(const char *path, login *l)
{
    enc_vault *v;
    enc_status st = open_vault(path, l, &v);
    enc_vault_close(v);
    return st == ENC_OK ? 0 : 1;
}

/* Replace the local vault, but only with one that opens: a broken or hostile
 * server must not be able to destroy the local copy. */
static int install(const char *vault, const unsigned char *data, size_t len,
                   login *l)
{
    int rc = 1;
    char *incoming = with_suffix(vault, ".incoming");
    if (incoming == NULL)
        return fail(ENC_ERR_NOMEM);
    enc_status st = file_replace(incoming, data, len);
    if (st != ENC_OK) {
        fail(st);
    } else {
        if (check_opens(incoming, l) == 0) {
            st = file_replace(vault, data, len);
            rc = st == ENC_OK ? 0 : fail(st);
        }
        unlink(incoming);
    }
    free(incoming);
    return rc;
}

/* ahead may be NULL. Otherwise it is set to 1 if this device has something
 * the server lacks, and an empty server is then not a problem. */
static int pull_check(const identity *id, const char *vault, login *l,
                      int *ahead)
{
    net_channel ch;
    unsigned char want[NET_DIGEST], remote[NET_DIGEST], local[NET_DIGEST];
    unsigned char base[NET_DIGEST];
    unsigned char *data = NULL, *mine = NULL;
    size_t len, mine_len;
    int code, rc = 1;

    if (open_channel(&ch, id) != 0)
        return 1;
    int ok = net_send_head(&ch, OP_GET, NULL, 0) == 0 &&
             net_recv_head(&ch, &code, want, &len) == 0 &&
             (code != REPLY_OK || net_recv_data(&ch, &data, len) == 0);
    close(ch.fd);
    sodium_memzero(&ch, sizeof ch);
    if (!ok)
        return refused();
    if (code == REPLY_EMPTY && ahead != NULL && access(vault, F_OK) == 0) {
        *ahead = 1;
        return 0;
    }
    if (code == REPLY_EMPTY)
        return problem("the server has no vault yet, use 'enc push'");
    if (code != REPLY_OK)
        return problem("the server had an error");

    net_digest(remote, data, len);
    if (memcmp(remote, want, NET_DIGEST) != 0 || !enc_is_vault(data, len)) {
        problem("the server did not send a valid vault");
        goto done;
    }

    errno = 0;
    enc_status st = file_read(vault, ENC_MAX_FILE, &mine, &mine_len);
    if (st == ENC_OK) {
        net_digest(local, mine, mine_len);
        load_base(vault, id, base);
        if (memcmp(local, remote, NET_DIGEST) == 0) {
            rc = save_base(vault, id, remote);
            fputs("Already up to date.\n", stderr);
            goto done;
        }
        if (memcmp(base, remote, NET_DIGEST) == 0) {
            if (ahead != NULL)
                *ahead = 1;
            else
                fputs("Nothing new on the server. You have changes to "
                      "push.\n", stderr);
            rc = 0;
            goto done;
        }
        if (memcmp(local, base, NET_DIGEST) != 0) {
            problem("this vault and the server's were both changed.\n"
                    "Pull into a new file name, copy your changes into it "
                    "with 'enc add',\nand push that file.");
            goto done;
        }
    } else if (!(st == ENC_ERR_IO && errno == ENOENT)) {
        fail(st);
        goto done;
    }

    rc = install(vault, data, len, l);
    if (rc == 0)
        rc = save_base(vault, id, remote);
    if (rc == 0)
        fputs("Pulled the vault from the server.\n", stderr);

done:
    free(data);
    free(mine);
    return rc;
}

static int pull(const identity *id, const char *vault, login *l)
{
    return pull_check(id, vault, l, NULL);
}

static int push(const identity *id, const char *vault, login *l)
{
    net_channel ch;
    unsigned char base[NET_DIGEST], local[NET_DIGEST], unused[NET_DIGEST];
    unsigned char *data;
    size_t len, none;
    int code, rc = 1;

    if (check_opens(vault, l) != 0)
        return 1;
    enc_status st = file_read(vault, ENC_MAX_FILE, &data, &len);
    if (st != ENC_OK)
        return fail(st);
    net_digest(local, data, len);
    load_base(vault, id, base);

    if (open_channel(&ch, id) != 0) {
        free(data);
        return 1;
    }
    int ok = net_send_head(&ch, OP_PUT, base, len) == 0 &&
             net_send_data(&ch, data, len) == 0 &&
             net_recv_head(&ch, &code, unused, &none) == 0;
    close(ch.fd);
    sodium_memzero(&ch, sizeof ch);
    free(data);

    if (!ok)
        return refused();
    if (code == REPLY_OK) {
        rc = save_base(vault, id, local);
        if (rc == 0)
            fputs("Pushed the vault to the server.\n", stderr);
    } else if (code == REPLY_CONFLICT) {
        problem("the server has changes you do not have, use 'enc pull' "
                "first");
    } else {
        problem("the server could not store the vault");
    }
    return rc;
}

static int pull_then_push(const identity *id, const char *vault, login *l)
{
    int ahead = 0;
    int rc = pull_check(id, vault, l, &ahead);
    return rc == 0 && ahead ? push(id, vault, l) : rc;
}

static int sync_with(const char *path, const char *vault,
                     int (*action)(const identity *, const char *, login *))
{
    identity id;
    login l = {0};
    int rc = 1;
    if (load_identity(&id, path, &l) == 0)
        rc = action(&id, vault, &l);
    sodium_memzero(&id, sizeof id);
    sodium_memzero(&l, sizeof l);
    return rc;
}

int remote_pull(const char *path, const char *vault)
{
    return sync_with(path, vault, pull);
}

int remote_push(const char *path, const char *vault)
{
    return sync_with(path, vault, push);
}

int remote_sync(const char *path, const char *vault)
{
    return sync_with(path, vault, pull_then_push);
}

int remote_watch(const char *path, const char *vault)
{
    int was_in = 0;
    fputs("Waiting for the USB key. Stop with Ctrl+C.\n", stderr);
    for (;;) {
        enc_vault *v;
        int fd = usb_watch_open();
        int is_in = usb_open(path, &v) == ENC_OK; /* fast: no password */
        enc_vault_close(v);

        if (is_in && !was_in) {
            fputs("USB key plugged in.\n", stderr);
            if (remote_sync(path, vault) != 0)
                fputs("Not synced. Fix the problem, then run 'enc sync' or "
                      "plug the stick in again.\n", stderr);
        } else if (!is_in && was_in) {
            fputs("USB key removed.\n", stderr);
        }
        was_in = is_in;
        usb_watch_wait(fd, -1);
        if (fd >= 0)
            close(fd);
    }
}
