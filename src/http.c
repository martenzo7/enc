#define _POSIX_C_SOURCE 200809L

#include "http.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "net.h" /* net_set_timeout */

#define MAX_CONNECTIONS 16
#define MAX_REQUEST     (64 * 1024)
#define REQUEST_SECONDS 10

typedef struct {
    int fd; /* -1 = free */
    size_t len;
    time_t since;
    char buf[MAX_REQUEST + 1];
} connection;

static connection connections[MAX_CONNECTIONS];
static char allowed_host[2][32]; /* "127.0.0.1:7790", "localhost:7790" */
static const char *public_origin = ""; /* "https://vault.example.com" */

static time_t now(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec;
}

/* ---- building an answer ---- */

void reply_bytes(http_reply *r, const void *data, size_t len)
{
    if (r->len + len > r->cap) {
        /* Not realloc: it could leave a copy of a secret behind. */
        size_t cap = (r->len + len) * 2 + 1024;
        char *bigger = malloc(cap);
        if (bigger == NULL) {
            r->status = 500;
            return;
        }
        if (r->data != NULL) {
            memcpy(bigger, r->data, r->len);
            sodium_memzero(r->data, r->len);
            free(r->data);
        }
        r->data = bigger;
        r->cap = cap;
    }
    memcpy(r->data + r->len, data, len);
    r->len += len;
}

void reply_text(http_reply *r, const char *text)
{
    reply_bytes(r, text, strlen(text));
}

/* Length of the UTF-8 character at p, or 0 if it is not valid. Never reads
 * past the '\0', because that is not a valid following byte. */
static size_t utf8_len(const unsigned char *p)
{
    if (p[0] < 0x80)
        return 1;
    if (p[0] >= 0xC2 && p[0] <= 0xDF)
        return (p[1] & 0xC0) == 0x80 ? 2 : 0;
    if ((p[0] & 0xF0) == 0xE0) {
        if ((p[1] & 0xC0) != 0x80 || (p[2] & 0xC0) != 0x80 ||
            (p[0] == 0xE0 && p[1] < 0xA0) || (p[0] == 0xED && p[1] > 0x9F))
            return 0;
        return 3;
    }
    if (p[0] >= 0xF0 && p[0] <= 0xF4) {
        if ((p[1] & 0xC0) != 0x80 || (p[2] & 0xC0) != 0x80 ||
            (p[3] & 0xC0) != 0x80 || (p[0] == 0xF0 && p[1] < 0x90) ||
            (p[0] == 0xF4 && p[1] > 0x8F))
            return 0;
        return 4;
    }
    return 0;
}

void reply_json(http_reply *r, const char *data)
{
    const unsigned char *p = (const unsigned char *)data;
    reply_text(r, "\"");
    while (*p != '\0') {
        size_t n = utf8_len(p);
        if (n == 0) {
            reply_text(r, "\\ufffd");
            n = 1;
        } else if (*p < 0x20 || *p == '"' || *p == '\\' || *p == 0x7F) {
            char code[8];
            snprintf(code, sizeof code, "\\u%04x", *p);
            reply_text(r, code);
        } else {
            reply_bytes(r, p, n);
        }
        p += n;
    }
    reply_text(r, "\"");
}

/* ---- reading a request ---- */

static int hex_digit(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    c = (char)(c | 0x20);
    return c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
}

int form_get(const char *body, const char *name, char *out, size_t size)
{
    size_t name_len = strlen(name), n = 0;
    const char *p = body;
    while (strncmp(p, name, name_len) != 0 || p[name_len] != '=') {
        p = strchr(p, '&');
        if (p == NULL)
            return 0;
        p++;
    }
    for (p += name_len + 1; *p != '\0' && *p != '&'; p++) {
        char c = *p;
        if (c == '+') {
            c = ' ';
        } else if (c == '%') {
            int high = hex_digit(p[1]);
            int low = high < 0 ? -1 : hex_digit(p[2]);
            if (low < 0 || (high == 0 && low == 0))
                return -1;
            c = (char)(high * 16 + low);
            p += 2;
        }
        if (n + 1 >= size)
            return -1;
        out[n++] = c;
    }
    out[n] = '\0';
    return 1;
}

/* Take the next line out of the header part, or return NULL. */
static char *next_line(char **p)
{
    char *line = *p, *end = strstr(line, "\r\n");
    if (end == NULL)
        return NULL;
    *end = '\0';
    *p = end + 2;
    return line;
}

static int host_is_ours(const char *host)
{
    const char *name = strstr(public_origin, "://");
    return strcmp(host, allowed_host[0]) == 0 ||
           strcmp(host, allowed_host[1]) == 0 ||
           (name != NULL && strcmp(host, name + 3) == 0);
}

static int origin_is_ours(const char *origin)
{
    return (strncmp(origin, "http://", 7) == 0 &&
            (strcmp(origin + 7, allowed_host[0]) == 0 ||
             strcmp(origin + 7, allowed_host[1]) == 0)) ||
           (public_origin[0] != '\0' && strcmp(origin, public_origin) == 0);
}

/* Returns 0 if more bytes are needed, 1 when the request is complete, or an
 * HTTP error status. Only changes the buffer once everything has arrived. */
static int parse(connection *c, http_request *q)
{
    c->buf[c->len] = '\0';
    char *end = strstr(c->buf, "\r\n\r\n");
    if (end == NULL)
        return strlen(c->buf) != c->len ? 400 : c->len >= 16384 ? 431 : 0;
    char *body = end + 4;
    size_t have = c->len - (size_t)(body - c->buf), want = 0;

    /* The length first, on a line of its own; other headers can wait. */
    for (char *p = strstr(c->buf, "\r\n"); p != NULL && p < end;
         p = strstr(p + 2, "\r\n")) {
        if (strncasecmp(p + 2, "Transfer-Encoding:", 18) == 0)
            return 400;
        if (strncasecmp(p + 2, "Content-Length:", 15) == 0) {
            char *number = p + 17, *stop;
            number += strspn(number, " ");
            if (want != 0 || *number < '0' || *number > '9')
                return 400;
            unsigned long n = strtoul(number, &stop, 10);
            if (*stop != '\r')
                return 400;
            if (n > MAX_REQUEST - 16384 - 4)
                return 413;
            want = n;
        }
    }
    if (have < want)
        return 0;
    if (have > want || strlen(body) != have)
        return 400;

    end[2] = '\0'; /* keep the last header's line end */
    char *p = c->buf, *line = next_line(&p);
    char *path = line != NULL ? strchr(line, ' ') : NULL;
    char *version = path != NULL ? strchr(path + 1, ' ') : NULL;
    if (version == NULL || strcmp(version + 1, "HTTP/1.1") != 0)
        return 400;
    *path++ = '\0';
    *version = '\0';

    const char *host = NULL, *origin = NULL;
    *q = (http_request){.method = line, .path = path, .token = "",
                        .body = body};
    while ((line = next_line(&p)) != NULL) {
        char *value = strchr(line, ':');
        if (value == NULL)
            return 400;
        *value++ = '\0';
        value += strspn(value, " ");
        if (strcasecmp(line, "Host") == 0)
            host = value;
        else if (strcasecmp(line, "Origin") == 0)
            origin = value;
        else if (strcasecmp(line, "X-Enc-Token") == 0)
            q->token = value;
    }

    /* A hostile website can make the browser send requests here, and can even
     * point its own name at 127.0.0.1. Its name then shows up in these. */
    if (host == NULL || !host_is_ours(host))
        return 403;
    if (origin != NULL && !origin_is_ours(origin))
        return 403;
    return 1;
}

/* ---- the server ---- */

static void send_all(int fd, const char *p, size_t len)
{
    while (len > 0) {
        ssize_t n = send(fd, p, len, 0);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return;
        p += n;
        len -= (size_t)n;
    }
}

static void send_reply(int fd, http_reply *r)
{
    char head[900];
    int n = snprintf(
        head, sizeof head,
        "HTTP/1.1 %d %s\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %zu\r\n"
        "Connection: close\r\n"
        "Cache-Control: no-store\r\n"
        "X-Content-Type-Options: nosniff\r\n"
        "X-Frame-Options: DENY\r\n"
        "Referrer-Policy: no-referrer\r\n"
        "Cross-Origin-Opener-Policy: same-origin\r\n"
        "Cross-Origin-Resource-Policy: same-origin\r\n"
        /* Only our own files may run or load; nothing can be sent away. */
        "Content-Security-Policy: default-src 'none'; script-src 'self'; "
        "style-src 'self'; img-src 'self'; connect-src 'self'; "
        "form-action 'none'; base-uri 'none'; frame-ancestors 'none'\r\n\r\n",
        r->status, r->status == 200 ? "OK" : "Error",
        r->type != NULL ? r->type : "text/plain", r->len);
    send_all(fd, head, (size_t)n);
    send_all(fd, r->data, r->len);
    if (r->data != NULL)
        sodium_memzero(r->data, r->len);
    free(r->data);
}

static void hang_up(connection *c)
{
    sodium_memzero(c->buf, c->len); /* may hold a password */
    close(c->fd);
    c->fd = -1;
    c->len = 0;
}

int http_same_user(const http_request *q)
{
    struct sockaddr_in us, them;
    socklen_t a = sizeof us, b = sizeof them;
    if (getsockname(q->fd, (struct sockaddr *)&us, &a) != 0 ||
        getpeername(q->fd, (struct sockaddr *)&them, &b) != 0 ||
        us.sin_family != AF_INET || them.sin_family != AF_INET)
        return 0;

    /* The kernel lists every connection with the user who made it. The other
     * end is the line where "local" is their address and "remote" is ours. */
    FILE *f = fopen("/proc/net/tcp", "re");
    if (f == NULL)
        return 0;
    char line[512];
    int same = 0;
    while (!same && fgets(line, sizeof line, f) != NULL) {
        unsigned local, local_port, remote, remote_port, state, uid;
        if (sscanf(line, " %*[^:]: %x:%x %x:%x %x %*s %*s %*s %u", &local,
                   &local_port, &remote, &remote_port, &state, &uid) != 6)
            continue;
        same = state == 1 /* connected */ && local == them.sin_addr.s_addr &&
               local_port == ntohs(them.sin_port) &&
               remote == us.sin_addr.s_addr &&
               remote_port == ntohs(us.sin_port) && uid == getuid();
    }
    fclose(f);
    return same;
}

static void accept_one(int listener)
{
    int fd = accept(listener, NULL, NULL);
    if (fd < 0)
        return;
    /* Browsers open spare connections. If all places are taken, the one that
     * has waited longest goes. */
    connection *c = &connections[0];
    for (int i = 0; i < MAX_CONNECTIONS; i++) {
        if (connections[i].fd < 0) {
            c = &connections[i];
            break;
        }
        if (connections[i].since < c->since)
            c = &connections[i];
    }
    if (c->fd >= 0)
        hang_up(c);
    fcntl(fd, F_SETFD, FD_CLOEXEC);
    net_set_timeout(fd, 5);
    c->fd = fd;
    c->len = 0;
    c->since = now();
}

static void read_some(connection *c,
                      void (*answer)(const http_request *, http_reply *))
{
    ssize_t n = recv(c->fd, c->buf + c->len, MAX_REQUEST - c->len, 0);
    if (n < 0 && errno == EINTR)
        return;
    if (n <= 0) {
        hang_up(c);
        return;
    }
    c->len += (size_t)n;

    http_request q;
    http_reply r = {.status = 200};
    int state = parse(c, &q);
    if (state == 0 && c->len < MAX_REQUEST)
        return;
    q.fd = c->fd;
    if (state == 1) {
        answer(&q, &r);
    } else {
        r.status = state == 0 ? 413 : state;
        reply_text(&r, "Request refused.\n");
    }
    send_reply(c->fd, &r);
    hang_up(c);
}

int http_listen(int port)
{
    struct sockaddr_in a = {.sin_family = AF_INET,
                            .sin_port = htons((unsigned short)port)};
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK); /* never the network */
    int fd = socket(AF_INET, SOCK_STREAM, 0), yes = 1;
    if (fd >= 0) {
        fcntl(fd, F_SETFD, FD_CLOEXEC);
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);
    }
    if (fd < 0 || bind(fd, (struct sockaddr *)&a, sizeof a) != 0 ||
        listen(fd, 32) != 0) {
        fprintf(stderr, "enc: port %d: %s\n", port, strerror(errno));
        if (fd >= 0)
            close(fd);
        return -1;
    }
    return fd;
}

void http_serve(int listener, int port, const char *origin,
                void (*answer)(const http_request *, http_reply *),
                void (*idle)(void))
{
    snprintf(allowed_host[0], sizeof allowed_host[0], "127.0.0.1:%d", port);
    snprintf(allowed_host[1], sizeof allowed_host[1], "localhost:%d", port);
    if (origin != NULL)
        public_origin = origin;
    for (int i = 0; i < MAX_CONNECTIONS; i++)
        connections[i].fd = -1;

    for (;;) {
        struct pollfd p[MAX_CONNECTIONS + 1];
        for (int i = 0; i < MAX_CONNECTIONS; i++)
            p[i] = (struct pollfd){.fd = connections[i].fd, .events = POLLIN};
        p[MAX_CONNECTIONS] = (struct pollfd){.fd = listener, .events = POLLIN};

        int ready = poll(p, MAX_CONNECTIONS + 1, 1000);
        for (int i = 0; ready > 0 && i < MAX_CONNECTIONS; i++)
            if (p[i].fd >= 0 && p[i].revents != 0)
                read_some(&connections[i], answer);
        for (int i = 0; i < MAX_CONNECTIONS; i++)
            if (connections[i].fd >= 0 &&
                now() - connections[i].since > REQUEST_SECONDS)
                hang_up(&connections[i]);
        if (ready > 0 && p[MAX_CONNECTIONS].revents != 0)
            accept_one(listener);
        idle();
    }
}
