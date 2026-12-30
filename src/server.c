/* server.c - encd, the server that stores vaults for enc.
 *
 * It only ever holds encrypted vaults and never sees a master password.
 * Everything lives in one directory:
 *     server.key           the server's private key
 *     keys/<public key>    one file per device: shared secret + user name
 *     users/<name>/vault   that user's vault, and vault.old before it
 *
 * Each connection gets its own process, so a crash or a slow client cannot
 * affect the others. */
#define _POSIX_C_SOURCE 200809L

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <signal.h>
#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "code.h"
#include "enc.h"
#include "file.h"
#include "net.h"

#define DEFAULT_HOST "127.0.0.1" /* only this computer, unless asked */
#define DEFAULT_PORT "7788"

#define MAX_CLIENTS       64 /* connections at once */
#define MAX_PER_ADDRESS   8
#define HANDSHAKE_SECONDS 10 /* to prove who you are */
#define SESSION_SECONDS   300
#define IDLE_SECONDS      30

#define MAX_USER 32
#define HEX_KEY  (2 * NOISE_KEY + 1)

static int usage(void)
{
    fputs("usage: encd init   <dir>\n"
          "       encd add    <dir> <user> <public key>   let a device in\n"
          "       encd list   <dir>\n"
          "       encd revoke <dir> <public key>          shut a device out\n"
          "       encd serve  <dir> [address] [port]\n"
          "\n"
          "serve listens on " DEFAULT_HOST " port " DEFAULT_PORT
          " by default.\n",
          stderr);
    return 2;
}

static int system_error(const char *what)
{
    fprintf(stderr, "encd: %s: %s\n", what, strerror(errno));
    return 1;
}

/* Names become directory names, so only safe characters are allowed. */
static int valid_user(const char *s)
{
    size_t len = strlen(s);
    return len > 0 && len <= MAX_USER &&
           strspn(s, "abcdefghijklmnopqrstuvwxyz0123456789_-") == len;
}

static int valid_key(const char *s)
{
    return strlen(s) == HEX_KEY - 1 &&
           strspn(s, "0123456789abcdef") == HEX_KEY - 1;
}

static int load_server_key(unsigned char *priv)
{
    unsigned char *data;
    size_t len;
    errno = 0;
    if (file_read("server.key", NOISE_KEY, &data, &len) != ENC_OK ||
        len != NOISE_KEY) {
        fputs("encd: no valid server.key here, run 'encd init' first\n",
              stderr);
        return -1;
    }
    memcpy(priv, data, NOISE_KEY);
    sodium_memzero(data, len);
    free(data);
    return 0;
}

/* Read keys/<hex>. Returns 0 if that device is allowed in. */
static int load_device(const char *hex, unsigned char *psk, char *user)
{
    char path[8 + HEX_KEY];
    unsigned char *data;
    size_t len;
    int rc = -1;
    snprintf(path, sizeof path, "keys/%s", hex);
    if (file_read(path, NOISE_KEY + MAX_USER, &data, &len) != ENC_OK)
        return -1;
    if (len > NOISE_KEY) {
        memcpy(psk, data, NOISE_KEY);
        memcpy(user, data + NOISE_KEY, len - NOISE_KEY);
        user[len - NOISE_KEY] = '\0';
        rc = valid_user(user) ? 0 : -1;
    }
    sodium_memzero(data, len);
    free(data);
    return rc;
}

/* ---- admin commands ---- */

static int cmd_init(const char *dir)
{
    unsigned char priv[NOISE_KEY];
    if (mkdir(dir, 0700) != 0 && errno != EEXIST)
        return system_error(dir);
    if (chdir(dir) != 0)
        return system_error(dir);
    if ((mkdir("keys", 0700) != 0 && errno != EEXIST) ||
        (mkdir("users", 0700) != 0 && errno != EEXIST))
        return system_error(dir);

    randombytes_buf(priv, sizeof priv);
    enc_status st = file_create("server.key", priv, sizeof priv);
    sodium_memzero(priv, sizeof priv);
    if (st != ENC_OK) {
        fprintf(stderr, "encd: server.key: %s\n", enc_strerror(st));
        return 1;
    }
    fputs("Server ready. Allow a device with 'encd add'.\n", stderr);
    return 0;
}

static int cmd_add(const char *user, const char *hex)
{
    unsigned char priv[NOISE_KEY], pub[NOISE_KEY], file[NOISE_KEY + MAX_USER];
    char path[16 + HEX_KEY + MAX_USER], code[CODE_SIZE];
    if (!valid_user(user)) {
        fputs("encd: user names are 1 to 32 of a-z 0-9 _ -\n", stderr);
        return 1;
    }
    if (!valid_key(hex)) {
        fputs("encd: that is not a public key from 'enc keygen'\n", stderr);
        return 1;
    }
    if (load_server_key(priv) != 0)
        return 1;
    crypto_scalarmult_base(pub, priv);
    sodium_memzero(priv, sizeof priv);

    snprintf(path, sizeof path, "users/%s", user);
    if (mkdir(path, 0700) != 0 && errno != EEXIST)
        return system_error(path);

    randombytes_buf(file, NOISE_KEY);
    memcpy(file + NOISE_KEY, user, strlen(user));
    snprintf(path, sizeof path, "keys/%s", hex);
    enc_status st = file_create(path, file, NOISE_KEY + strlen(user));
    if (st != ENC_OK) {
        fprintf(stderr, "encd: %s\n",
                st == ENC_ERR_EXISTS ? "that device was already added"
                                     : enc_strerror(st));
        return 1;
    }
    code_write(code, pub, file);
    fputs("Connection code for 'enc trust'. It is secret and is not shown "
          "again:\n", stderr);
    puts(code);
    sodium_memzero(file, sizeof file);
    sodium_memzero(code, sizeof code);
    return 0;
}

static int cmd_list(void)
{
    DIR *d = opendir("keys");
    if (d == NULL)
        return system_error("keys");
    struct dirent *item;
    while ((item = readdir(d)) != NULL) {
        unsigned char psk[NOISE_KEY];
        char user[MAX_USER + 1];
        if (valid_key(item->d_name) &&
            load_device(item->d_name, psk, user) == 0)
            printf("%s %s\n", item->d_name, user);
        sodium_memzero(psk, sizeof psk);
    }
    closedir(d);
    return 0;
}

static int cmd_revoke(const char *hex)
{
    char path[8 + HEX_KEY];
    if (!valid_key(hex)) {
        fputs("encd: that is not a public key\n", stderr);
        return 1;
    }
    snprintf(path, sizeof path, "keys/%s", hex);
    if (unlink(path) != 0)
        return system_error("that device");
    fputs("Device revoked. The user's vault is still stored.\n", stderr);
    return 0;
}

/* ---- one connection ---- */

typedef struct {
    char user[MAX_USER + 1];
} session;

static int find_device(void *ctx, const unsigned char *key, unsigned char *psk)
{
    session *s = ctx;
    char hex[HEX_KEY];
    sodium_bin2hex(hex, sizeof hex, key, NOISE_KEY);
    return load_device(hex, psk, s->user);
}

/* Reads the vault in the current directory. Returns a REPLY_ code. */
static int read_current(unsigned char **data, size_t *len,
                        unsigned char *digest)
{
    memset(digest, 0, NET_DIGEST);
    errno = 0;
    enc_status st = file_read("vault", ENC_MAX_FILE, data, len);
    if (st == ENC_ERR_IO && errno == ENOENT)
        return REPLY_EMPTY;
    if (st != ENC_OK)
        return REPLY_ERROR;
    net_digest(digest, *data, *len);
    return REPLY_OK;
}

static int handle_get(net_channel *ch)
{
    unsigned char *data = NULL, digest[NET_DIGEST];
    size_t len = 0;
    int code = read_current(&data, &len, digest);
    int rc = net_send_head(ch, code, digest, len);
    if (rc == 0 && code == REPLY_OK)
        rc = net_send_data(ch, data, len);
    free(data);
    return rc == 0 ? code : -1;
}

/* Store the new vault only if the client had seen the current one, so two
 * devices cannot silently overwrite each other's changes. */
static int store(const unsigned char *base, const unsigned char *data,
                 size_t len)
{
    unsigned char *old = NULL, current[NET_DIGEST], fresh[NET_DIGEST];
    size_t old_len = 0;

    /* One writer per user at a time. Closing the file frees the lock. */
    int lock = open("lock", O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    struct flock whole = {.l_type = F_WRLCK, .l_whence = SEEK_SET};
    if (lock < 0 || fcntl(lock, F_SETLKW, &whole) != 0) {
        if (lock >= 0)
            close(lock);
        return REPLY_ERROR;
    }

    int code = read_current(&old, &old_len, current);
    net_digest(fresh, data, len);
    if (code == REPLY_OK && memcmp(current, fresh, NET_DIGEST) == 0) {
        /* already stored: the client may have missed our last answer */
    } else if (code == REPLY_ERROR) {
        /* leave everything as it is */
    } else if (memcmp(current, base, NET_DIGEST) != 0) {
        code = REPLY_CONFLICT;
    } else {
        enc_status st = ENC_OK;
        if (code == REPLY_OK)
            st = file_replace("vault.old", old, old_len);
        if (st == ENC_OK)
            st = file_replace("vault", data, len);
        code = st == ENC_OK ? REPLY_OK : REPLY_ERROR;
    }
    free(old);
    close(lock);
    return code;
}

static int handle_put(net_channel *ch, const unsigned char *base, size_t len)
{
    unsigned char *data;
    if (net_recv_data(ch, &data, len) != 0)
        return -1;
    int code = enc_is_vault(data, len) ? store(base, data, len) : REPLY_ERROR;
    free(data);
    return net_send_head(ch, code, NULL, 0) == 0 ? code : -1;
}

static void serve_client(int fd, const unsigned char *priv, const char *from)
{
    static const char *const results[] = {"ok", "empty", "conflict", "error"};
    session s = {{0}};
    net_channel ch;

    /* SIGALRM ends this process: a hard limit, however slow the client. */
    net_set_timeout(fd, IDLE_SECONDS);
    alarm(HANDSHAKE_SECONDS);
    if (net_server(&ch, fd, priv, find_device, &s) != 0) {
        fprintf(stderr, "encd: %s refused\n", from);
        return;
    }
    alarm(SESSION_SECONDS);

    /* From here on, work inside this user's directory only. */
    char path[8 + MAX_USER];
    snprintf(path, sizeof path, "users/%s", s.user);
    if (chdir(path) != 0) {
        system_error(path);
        return;
    }

    int op, result = -1;
    unsigned char digest[NET_DIGEST];
    size_t len;
    if (net_recv_head(&ch, &op, digest, &len) == 0) {
        if (op == OP_GET && len == 0)
            result = handle_get(&ch);
        else if (op == OP_PUT)
            result = handle_put(&ch, digest, len);
        fprintf(stderr, "encd: %s %s %s: %s\n", from, s.user,
                op == OP_GET ? "get" : op == OP_PUT ? "put" : "unknown",
                result < 0 ? "failed" : results[result]);
    }
    sodium_memzero(&ch, sizeof ch);
}

/* ---- the listening process ---- */

static int listen_on(const char *host, const char *port)
{
    struct addrinfo hints = {.ai_family = AF_UNSPEC,
                             .ai_socktype = SOCK_STREAM,
                             .ai_flags = AI_PASSIVE};
    struct addrinfo *list;
    int rc = getaddrinfo(host, port, &hints, &list);
    if (rc != 0) {
        fprintf(stderr, "encd: %s: %s\n", host, gai_strerror(rc));
        return -1;
    }
    int fd = socket(list->ai_family, list->ai_socktype, list->ai_protocol);
    int yes = 1;
    if (fd >= 0)
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);
    if (fd < 0 || bind(fd, list->ai_addr, list->ai_addrlen) != 0 ||
        listen(fd, 64) != 0) {
        system_error("cannot listen");
        if (fd >= 0)
            close(fd);
        fd = -1;
    }
    freeaddrinfo(list);
    return fd;
}

static int cmd_serve(const char *host, const char *port)
{
    static struct {
        pid_t pid; /* 0 = free slot */
        char from[64];
    } clients[MAX_CLIENTS];
    unsigned char priv[NOISE_KEY];

    if (load_server_key(priv) != 0)
        return 1;
    int listener = listen_on(host, port);
    if (listener < 0)
        return 1;
    fprintf(stderr, "encd: listening on %s port %s\n", host, port);

    for (;;) {
        struct sockaddr_storage addr;
        socklen_t addr_len = sizeof addr;
        int fd = accept(listener, (struct sockaddr *)&addr, &addr_len);
        if (fd < 0) {
            if (errno != EINTR && errno != ECONNABORTED) {
                system_error("accept");
                sleep(1); /* for example out of files: do not spin */
            }
            continue;
        }

        /* Collect finished processes and free their slots. */
        pid_t done;
        while ((done = waitpid(-1, NULL, WNOHANG)) > 0)
            for (int i = 0; i < MAX_CLIENTS; i++)
                if (clients[i].pid == done)
                    clients[i].pid = 0;

        char from[64] = "?";
        getnameinfo((struct sockaddr *)&addr, addr_len, from, sizeof from,
                    NULL, 0, NI_NUMERICHOST);
        int slot = -1, same = 0;
        for (int i = 0; i < MAX_CLIENTS; i++) {
            if (clients[i].pid == 0)
                slot = i;
            else if (strcmp(clients[i].from, from) == 0)
                same++;
        }
        if (slot < 0 || same >= MAX_PER_ADDRESS) {
            fprintf(stderr, "encd: %s: too many connections\n", from);
            close(fd);
            continue;
        }

        pid_t pid = fork();
        if (pid == 0) {
            close(listener);
            serve_client(fd, priv, from);
            sodium_memzero(priv, sizeof priv);
            _exit(0);
        }
        close(fd);
        if (pid < 0) {
            system_error("fork");
            continue;
        }
        clients[slot].pid = pid;
        memcpy(clients[slot].from, from, sizeof from);
    }
}

int main(int argc, char *argv[])
{
    const struct rlimit none = {0, 0};
    setrlimit(RLIMIT_CORE, &none); /* no secrets in crash dumps */
    signal(SIGPIPE, SIG_IGN);
    umask(077); /* files are for this user only */
    if (argc < 3)
        return usage();
    if (sodium_init() < 0) {
        fputs("encd: could not start the crypto library\n", stderr);
        return 1;
    }

    const char *cmd = argv[1], *dir = argv[2];
    if (strcmp(cmd, "init") == 0 && argc == 3)
        return cmd_init(dir);

    /* Everything else works inside an existing server directory. */
    int add = strcmp(cmd, "add") == 0 && argc == 5;
    int list = strcmp(cmd, "list") == 0 && argc == 3;
    int revoke = strcmp(cmd, "revoke") == 0 && argc == 4;
    int serve = strcmp(cmd, "serve") == 0 && argc <= 5;
    if (!add && !list && !revoke && !serve)
        return usage();
    if (chdir(dir) != 0)
        return system_error(dir);
    if (add)
        return cmd_add(argv[3], argv[4]);
    if (list)
        return cmd_list();
    if (revoke)
        return cmd_revoke(argv[3]);
    return cmd_serve(argc > 3 ? argv[3] : DEFAULT_HOST,
                     argc > 4 ? argv[4] : DEFAULT_PORT);
}
