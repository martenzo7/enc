/* The numbers in here come from the X11 protocol documents: "X Window System
 * Protocol", and the SHAPE and RANDR extensions. Every request starts with its
 * number, one byte of data, and its length counted in 4-byte units. */
#define _POSIX_C_SOURCE 200809L

#include "x11.h"

#include <errno.h>
#include <poll.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

enum {
    CREATE_WINDOW = 1, DESTROY_WINDOW = 4, MAP_WINDOW = 8, INTERN_ATOM = 16,
    CHANGE_PROPERTY = 18, GET_PROPERTY = 20, GET_INPUT_FOCUS = 43,
    CREATE_PIXMAP = 53, FREE_PIXMAP = 54, CREATE_GC = 55, FREE_GC = 60,
    COPY_AREA = 62, PUT_IMAGE = 72, CREATE_COLORMAP = 78, FREE_COLORMAP = 79,
    QUERY_EXTENSION = 98
};
enum { ATOM_ATOM = 4, ATOM_RESOURCE_MANAGER = 23, ATOM_STRING = 31 };

struct x11 {
    int fd;
    int broken;
    uint16_t sequence;    /* number of the last request */
    uint32_t next_id;     /* for the things we create */
    uint32_t root;        /* the window that covers the whole screen */
    uint32_t visual;      /* a pixel format with an alpha channel */
    int width, height;    /* of all screens together */
    uint8_t shape, randr; /* extension numbers, 0 = not there */
    uint32_t window, pixmap, gc, colormap;
    int w, h;             /* of our window */
};

/* ---- reading and writing ---- */

static int send_all(x11 *x, const void *data, size_t len)
{
    const char *p = data;
    while (len > 0 && !x->broken) {
        ssize_t n = send(x->fd, p, len, MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0) {
            x->broken = 1;
            break;
        }
        p += n;
        len -= (size_t)n;
    }
    return x->broken ? -1 : 0;
}

static int read_all(x11 *x, void *data, size_t len)
{
    char *p = data;
    while (len > 0 && !x->broken) {
        ssize_t n = recv(x->fd, p, len, 0);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0) { /* gone, or silent for too long */
            x->broken = 1;
            break;
        }
        p += n;
        len -= (size_t)n;
    }
    return x->broken ? -1 : 0;
}

static uint16_t get16(const unsigned char *p)
{
    uint16_t v;
    memcpy(&v, p, sizeof v);
    return v;
}

static uint32_t get32(const unsigned char *p)
{
    uint32_t v;
    memcpy(&v, p, sizeof v);
    return v;
}

/* Two 16-bit numbers in the place of one 32-bit number. */
static uint32_t pair(int a, int b)
{
    uint16_t half[2] = {(uint16_t)a, (uint16_t)b};
    uint32_t v;
    memcpy(&v, half, sizeof v);
    return v;
}

/* Send a request made of 32-bit words, with room for more data after it. */
static int request(x11 *x, int number, int data, const uint32_t *words,
                   size_t count, size_t extra)
{
    unsigned char head[4] = {(unsigned char)number, (unsigned char)data};
    uint16_t units = (uint16_t)(1 + count + (extra + 3) / 4);
    memcpy(head + 2, &units, sizeof units);
    x->sequence++;
    if (send_all(x, head, sizeof head) != 0)
        return -1;
    return send_all(x, words, count * sizeof *words);
}

#define REQUEST(x, number, data, ...)                                          \
    request(x, number, data, (const uint32_t[]){__VA_ARGS__},                  \
            sizeof((const uint32_t[]){__VA_ARGS__}) / sizeof(uint32_t), 0)

static int send_padded(x11 *x, const void *data, size_t len)
{
    static const char zeros[4];
    if (send_all(x, data, len) != 0)
        return -1;
    return send_all(x, zeros, (4 - len % 4) % 4);
}

/* Wait for the answer to the last request. The first 32 bytes go to head, up
 * to size of the rest to body. Returns the length of the rest, or -1 if the
 * request failed. */
static long reply(x11 *x, unsigned char *head, void *body, size_t size)
{
    for (;;) {
        if (read_all(x, head, 32) != 0)
            return -1;
        int kind = head[0] & 0x7f;
        if (kind > 1 && kind != 35) /* an event: not interesting */
            continue;
        size_t len = kind == 0 ? 0 : (size_t)get32(head + 4) * 4;
        size_t keep = len < size ? len : size;
        int ours = get16(head + 2) == x->sequence;
        if (kind == 1 && ours) {
            if (keep > 0 && read_all(x, body, keep) != 0)
                return -1;
            len -= keep;
        }
        for (char skip[256]; len > 0;) {
            size_t n = len < sizeof skip ? len : sizeof skip;
            if (read_all(x, skip, n) != 0)
                return -1;
            len -= n;
        }
        if (ours && kind != 35)
            return kind == 1 ? (long)keep : -1;
    }
}

/* ---- connecting ---- */

/* Find the secret cookie that lets us in, in the file ~/.Xauthority. Its
 * numbers are big-endian, whatever the computer uses. Returns its length. */
static size_t find_cookie(const char *display, unsigned char *cookie,
                          size_t size)
{
    char path[4096], host[256] = "";
    const char *file = getenv("XAUTHORITY"), *home = getenv("HOME");
    if (file == NULL || file[0] == '\0') {
        snprintf(path, sizeof path, "%s/.Xauthority", home != NULL ? home : "");
        file = path;
    }
    FILE *f = fopen(file, "re");
    if (f == NULL)
        return 0;
    gethostname(host, sizeof host - 1);

    size_t found = 0;
    int best = 0;
    for (;;) {
        unsigned char n[2];
        char part[4][512]; /* address, display number, kind, cookie */
        size_t len[4];
        int ok = fread(n, 1, 2, f) == 2;
        int family = n[0] << 8 | n[1];
        for (int i = 0; ok && i < 4; i++) {
            ok = fread(n, 1, 2, f) == 2;
            len[i] = ok ? (size_t)(n[0] << 8 | n[1]) : 0;
            ok = ok && len[i] < sizeof part[i] &&
                 fread(part[i], 1, len[i], f) == len[i];
            if (ok)
                part[i][len[i]] = '\0';
        }
        if (!ok)
            break;
        if (strcmp(part[2], "MIT-MAGIC-COOKIE-1") != 0 || len[3] > size ||
            (len[1] != 0 && strcmp(part[1], display) != 0))
            continue;
        /* made for this computer, for any, or for another name of it */
        int fit = family == 256 && strcmp(part[0], host) == 0 ? 3
                  : family == 65535                           ? 2
                                                              : 1;
        if (fit > best) {
            best = fit;
            found = len[3];
            memcpy(cookie, part[3], found);
        }
    }
    fclose(f);
    return found;
}

static int connect_socket(const char *display)
{
    struct sockaddr_un a = {.sun_family = AF_UNIX};
    int n = snprintf(a.sun_path, sizeof a.sun_path, "/tmp/.X11-unix/X%s",
                     display);
    if (n < 0 || (size_t)n >= sizeof a.sun_path)
        return -1;
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return -1;
    if (connect(fd, (struct sockaddr *)&a, sizeof a) != 0) {
        close(fd);
        return -1;
    }
    struct timeval limit = {.tv_sec = 5};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof limit);
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &limit, sizeof limit);
    return fd;
}

/* Read the description of the screen: which window is the background, and
 * which pixel format has red, green, blue and alpha. */
static int read_setup(x11 *x, const unsigned char *p, size_t len)
{
    if (len < 32)
        return -1;
    x->next_id = get32(p + 4);
    size_t at = 32 + ((size_t)get16(p + 16) + 3) / 4 * 4 + (size_t)p[21] * 8;
    uint16_t one = 1;
    unsigned char low_first = *(unsigned char *)&one;
    if (p[20] < 1 || p[22] != !low_first || at + 40 > len)
        return -1;

    const unsigned char *screen = p + at;
    x->root = get32(screen);
    x->width = get16(screen + 20);
    x->height = get16(screen + 22);
    at += 40;
    for (int d = 0; d < screen[39] && at + 8 <= len; d++) {
        int depth = p[at];
        size_t visuals = get16(p + at + 2);
        at += 8;
        for (size_t v = 0; v < visuals && at + 24 <= len; v++, at += 24)
            if (depth == 32 && p[at + 4] == 4 /* TrueColor */ &&
                get32(p + at + 8) == 0xff0000 && x->visual == 0)
                x->visual = get32(p + at);
    }
    return x->visual != 0 ? 0 : -1;
}

static int say_hello(x11 *x, const char *display)
{
    static const char kind[] = "MIT-MAGIC-COOKIE-1";
    unsigned char cookie[256], hello[12] = {0}, answer[8];
    size_t len = find_cookie(display, cookie, sizeof cookie);
    uint16_t one = 1;
    uint16_t numbers[5] = {11, 0, len > 0 ? sizeof kind - 1 : 0, (uint16_t)len,
                           0};
    hello[0] = *(unsigned char *)&one ? 'l' : 'B'; /* our byte order */
    memcpy(hello + 2, numbers, sizeof numbers);
    send_all(x, hello, sizeof hello);
    if (len > 0) {
        send_padded(x, kind, sizeof kind - 1);
        send_padded(x, cookie, len);
    }
    memset(cookie, 0, sizeof cookie);
    if (read_all(x, answer, sizeof answer) != 0 || answer[0] != 1)
        return -1;

    size_t size = (size_t)get16(answer + 6) * 4;
    unsigned char *setup = malloc(size + 1);
    int rc = setup != NULL && read_all(x, setup, size) == 0
                 ? read_setup(x, setup, size)
                 : -1;
    free(setup);
    return rc;
}

static uint8_t find_extension(x11 *x, const char *name)
{
    unsigned char head[32];
    size_t len = strlen(name);
    uint32_t words[] = {pair((int)len, 0)};
    request(x, QUERY_EXTENSION, 0, words, 1, len);
    send_padded(x, name, len);
    return reply(x, head, NULL, 0) >= 0 && head[8] ? head[9] : 0;
}

x11 *x11_open(void)
{
    const char *name = getenv("DISPLAY");
    if (name == NULL || name[0] == '\0') {
        fputs("enc: no desktop found (DISPLAY is not set)\n", stderr);
        return NULL;
    }
    char display[16] = "";
    const char *colon = strrchr(name, ':');
    if (colon != NULL && (colon == name || strncmp(name, "unix:", 5) == 0))
        snprintf(display, sizeof display, "%.*s",
                 (int)strspn(colon + 1, "0123456789"), colon + 1);
    x11 *x = calloc(1, sizeof *x);
    if (x == NULL)
        return NULL;
    x->fd = display[0] != '\0' ? connect_socket(display) : -1;
    if (x->fd < 0 || say_hello(x, display) != 0) {
        fprintf(stderr, "enc: cannot use the desktop at DISPLAY=%s\n", name);
        x11_close(x);
        return NULL;
    }
    x->shape = find_extension(x, "SHAPE");
    x->randr = find_extension(x, "RANDR");
    if (x->broken) {
        fputs("enc: the desktop does not answer\n", stderr);
        x11_close(x);
        return NULL;
    }
    return x;
}

void x11_close(x11 *x)
{
    if (x == NULL)
        return;
    if (x->fd >= 0)
        close(x->fd);
    free(x);
}

int x11_fd(const x11 *x)
{
    return x->fd;
}

int x11_drain(x11 *x)
{
    struct pollfd p = {.fd = x->fd, .events = POLLIN};
    unsigned char event[32], rest[256];
    while (!x->broken && poll(&p, 1, 0) > 0) {
        if (read_all(x, event, sizeof event) != 0)
            break;
        size_t len = (event[0] & 0x7f) == 35 || event[0] == 1
                         ? (size_t)get32(event + 4) * 4 : 0;
        while (len > 0 && !x->broken) {
            size_t n = len < sizeof rest ? len : sizeof rest;
            read_all(x, rest, n);
            len -= n;
        }
    }
    return x->broken ? -1 : 0;
}

/* ---- the screen ---- */

float x11_scale(x11 *x)
{
    /* Desktops keep settings as text on the background window, with a line
     * such as "Xft.dpi:  192" for a screen with twice the usual pixels. */
    unsigned char head[32];
    char *text = calloc(1, 16385);
    float scale = 1;
    REQUEST(x, GET_PROPERTY, 0, x->root, ATOM_RESOURCE_MANAGER, ATOM_STRING, 0,
            4096);
    if (text != NULL && reply(x, head, text, 16384) > 0) {
        const char *dpi = strstr(text, "Xft.dpi:");
        if (dpi != NULL)
            scale = strtof(dpi + 8, NULL) / 96;
    }
    free(text);
    return scale >= 1 && scale <= 4 ? scale : 1;
}

/* The middle and the top of the main screen. */
static void main_screen(x11 *x, int *centre, int *top)
{
    unsigned char head[32], list[24 * 16 + 4 * 64];
    *centre = x->width / 2;
    *top = 0;
    if (x->randr == 0)
        return;
    REQUEST(x, x->randr, 0, 1, 5); /* we know version 1.5 */
    if (reply(x, head, NULL, 0) < 0 || get32(head + 8) != 1 ||
        get32(head + 12) < 5)
        return;
    REQUEST(x, x->randr, 42, x->root, 1); /* which monitors are on? */
    long len = reply(x, head, list, sizeof list);
    long at = 0;
    for (uint32_t i = 0; len > 0 && i < get32(head + 12); i++) {
        if (at + 24 > len)
            break;
        const unsigned char *m = list + at;
        if (i == 0 || m[4]) { /* the first one, or better the main one */
            *centre = (int16_t)get16(m + 8) + get16(m + 12) / 2;
            *top = (int16_t)get16(m + 10);
        }
        if (m[4])
            break;
        at += 24 + 4L * get16(m + 6);
    }
}

static uint32_t atom(x11 *x, const char *name)
{
    unsigned char head[32];
    size_t len = strlen(name);
    uint32_t words[] = {pair((int)len, 0)};
    request(x, INTERN_ATOM, 0, words, 1, len);
    send_padded(x, name, len);
    return reply(x, head, NULL, 0) >= 0 ? get32(head + 8) : 0;
}

int x11_window(x11 *x, int width, int height)
{
    int centre, top;
    main_screen(x, &centre, &top);
    x->w = width;
    x->h = height;
    x->window = x->next_id + 1;
    x->pixmap = x->next_id + 2;
    x->gc = x->next_id + 3;
    x->colormap = x->next_id + 4;

    REQUEST(x, CREATE_COLORMAP, 0, x->colormap, x->root, x->visual);
    /* override-redirect: the window manager leaves it alone, so it has no
     * frame, does not take the keyboard and stays above other windows. */
    enum { BACKGROUND = 0x2, BORDER = 0x8, OVERRIDE = 0x200, COLORMAP = 0x2000 };
    REQUEST(x, CREATE_WINDOW, 32, x->window, x->root,
            pair(centre - width / 2, top), pair(width, height), pair(0, 1),
            x->visual, BACKGROUND | BORDER | OVERRIDE | COLORMAP, 0, 0, 1,
            x->colormap);
    REQUEST(x, CREATE_PIXMAP, 32, x->pixmap, x->window, pair(width, height));
    REQUEST(x, CREATE_GC, 0, x->gc, x->window, 0);

    uint32_t type = atom(x, "_NET_WM_WINDOW_TYPE");
    uint32_t notice = atom(x, "_NET_WM_WINDOW_TYPE_NOTIFICATION");
    REQUEST(x, CHANGE_PROPERTY, 0, x->window, type, ATOM_ATOM, 32, 1, notice);

    /* No rectangle in which it takes clicks: they go to what is behind. */
    if (x->shape != 0) {
        const unsigned char set_input[4] = {0, 2, 0, 0};
        uint32_t first;
        memcpy(&first, set_input, sizeof first);
        REQUEST(x, x->shape, 1, first, x->window, 0);
    }
    return x->broken ? -1 : 0;
}

int x11_show(x11 *x, const uint32_t *pixels)
{
    /* One request holds at most 256 KB, so send the picture in strips. They go
     * to a hidden picture first and are copied at once, to avoid flicker. */
    int rows = 200000 / (x->w * 4);
    for (int y = 0; y < x->h; y += rows) {
        int n = x->h - y < rows ? x->h - y : rows;
        size_t len = (size_t)n * (size_t)x->w * 4;
        const unsigned char format[4] = {0, 32, 0, 0};
        uint32_t last;
        memcpy(&last, format, sizeof last);
        uint32_t words[] = {x->pixmap, x->gc, pair(x->w, n), pair(0, y), last};
        request(x, PUT_IMAGE, 2, words, 5, len);
        send_all(x, pixels + (size_t)y * (size_t)x->w, len);
    }
    REQUEST(x, COPY_AREA, 0, x->pixmap, x->window, x->gc, 0, 0,
            pair(x->w, x->h));
    REQUEST(x, MAP_WINDOW, 0, x->window); /* does nothing after the first */

    /* Ask something, to wait until the server has caught up. */
    unsigned char head[32];
    request(x, GET_INPUT_FOCUS, 0, NULL, 0, 0);
    reply(x, head, NULL, 0);
    return x->broken ? -1 : 0;
}

int x11_window_close(x11 *x)
{
    REQUEST(x, DESTROY_WINDOW, 0, x->window);
    REQUEST(x, FREE_PIXMAP, 0, x->pixmap);
    REQUEST(x, FREE_GC, 0, x->gc);
    REQUEST(x, FREE_COLORMAP, 0, x->colormap);
    return x->broken ? -1 : 0;
}
