/* http.h - a very small HTTP server, for this computer only.
 *
 * It listens on 127.0.0.1, answers one request per connection, and accepts just
 * the part of HTTP that our own page uses. Everything else is refused. */
#ifndef ENC_HTTP_H
#define ENC_HTTP_H

#include <stddef.h>

typedef struct {
    const char *method, *path;
    const char *token; /* the X-Enc-Token header, or "" */
    const char *body;  /* ends with '\0' */
    int fd;
} http_request;

/* The answer. Everything in it is wiped after sending. */
typedef struct {
    int status;
    const char *type;
    char *data;
    size_t len, cap;
} http_reply;

void reply_bytes(http_reply *r, const void *data, size_t len);
void reply_text(http_reply *r, const char *text);
void reply_json(http_reply *r, const char *data); /* as a quoted string */

/* Read a field of a form body, as sent by URLSearchParams. Returns 1 if it is
 * there, 0 if not, -1 if it is too long or not valid. */
int form_get(const char *body, const char *name, char *out, size_t size);

/* Does the program at the other end run on this computer, as the same user as
 * we do? Then it can read whatever we can. Returns 0 if we cannot tell. */
int http_same_user(const http_request *q);

/* Returns a socket, or -1 after printing the problem. */
int http_listen(int port);

/* Serve for ever. answer handles a request; idle is called about every second.
 * origin may be NULL, or one more
 * address that the page may be opened with, such as "https://vault.example.com"
 * for a proxy that adds encryption. */
void http_serve(int listener, int port, const char *origin,
                void (*answer)(const http_request *, http_reply *),
                void (*idle)(void));

#endif
