#define _POSIX_C_SOURCE 200809L

#include "prompt.h"

#include <errno.h>
#include <poll.h>
#include <sodium.h> /* sodium_memzero: a wipe the compiler cannot remove */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#include "face.h"
#include "loading.h"
#include "term.h"
#include "usb.h"

int fail(enc_status st)
{
    fprintf(stderr, "enc: %s", enc_strerror(st));
    if (st == ENC_ERR_IO && errno != 0)
        fprintf(stderr, ": %s", strerror(errno));
    fputc('\n', stderr);
    return 1;
}

static int cancelled, hinted;

void ask_start(void)
{
    cancelled = hinted = 0;
}

int ask_cancelled(void)
{
    return cancelled;
}

void ask_set_cancelled(void)
{
    cancelled = 1;
}

static int cancel(void)
{
    cancelled = 1;
    tcflush(STDIN_FILENO, TCIFLUSH); /* the rest of an arrow key */
    return -1;
}

/* Read one line from the keyboard (or a pipe) without the newline.
 * One byte at a time with read(), because stdio would keep its own copy of
 * the password in a buffer we cannot wipe. Returns 0 on success. */
static int read_line(char *buf, size_t size)
{
    size_t len = 0;
    int too_long = 0, terminal = isatty(STDIN_FILENO);
    for (;;) {
        char c;
        ssize_t n = read(STDIN_FILENO, &c, 1);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0 || (n == 0 && len == 0)) {
            fputs("enc: no input\n", stderr);
            return -1;
        }
        if (n == 0 || c == '\n')
            break;
        if (terminal && c == 27)
            return cancel();
        if (len + 1 < size)
            buf[len++] = c;
        else
            too_long = 1; /* keep reading, so the rest is not left behind */
    }
    buf[len] = '\0';
    if (too_long) {
        fputs("enc: input is too long\n", stderr);
        return -1;
    }
    if (terminal && strcmp(buf, "q") == 0)
        return cancel();
    return 0;
}

/* Wait for input or for one more USB key than before. Returns 1 for a key.
 * The terminal hands over whole lines, so this returns 0 after Enter. */
static int wait_for_stick(size_t *sticks)
{
    for (;;) {
        int fd = usb_watch_open();
        size_t before = *sticks;
        *sticks = usb_count();
        int input = 0;
        if (*sticks <= before)
            input = usb_watch_wait(fd, STDIN_FILENO);
        if (fd >= 0)
            close(fd);
        if (*sticks > before)
            return 1;
        if (input)
            return 0;
    }
}

static int (*give_up)(void);

void ask_until(int (*check)(void))
{
    give_up = check;
}

/* Wait for input. Returns -1 if we should stop asking. */
static int wait_for_input(void)
{
    struct pollfd p = {.fd = STDIN_FILENO, .events = POLLIN};
    while (give_up != NULL) {
        if (give_up()) {
            tcflush(STDIN_FILENO, TCIFLUSH); /* a half-typed answer */
            return -1;
        }
        if (poll(&p, 1, 300) > 0)
            break;
    }
    return 0;
}

/* ask(), but if sticks is not NULL also returns 1 when a USB key is plugged
 * in. Anything typed until then is thrown away. */
static int ask_or_stick(const char *question, int hidden, char *buf,
                        size_t size, size_t *sticks)
{
    term_hidden h = {.active = 0};
    if (hidden && term_hide(&h) != 0) {
        fputs("enc: could not hide the password\n", stderr);
        return -1;
    }

    if (!hinted && isatty(STDIN_FILENO) && isatty(STDERR_FILENO))
        fputs("  (to cancel: Esc, or q and Enter)\n", stderr);
    hinted = 1;
    fputs(question, stderr);
    int rc = sticks != NULL ? wait_for_stick(sticks) : wait_for_input();
    if (rc == 0)
        rc = read_line(buf, size);

    if (h.active)
        fputc('\n', stderr);
    term_unhide(&h);
    if (rc < 0 && cancelled)
        fputs(hidden ? "Cancelled.\n" : "\nCancelled.\n", stderr);
    return rc;
}

int ask(const char *question, int hidden, char *buf, size_t size)
{
    return ask_or_stick(question, hidden, buf, size, NULL);
}

int ask_new_password(char *buf, size_t size)
{
    if (ask("New password: ", 1, buf, size) != 0)
        return -1;
    if (buf[0] == '\0') {
        fputs("enc: the password cannot be empty\n", stderr);
        return -1;
    }

    char again[LINE_SIZE];
    int rc = ask("Repeat password: ", 1, again, sizeof again);
    if (rc == 0 && strcmp(buf, again) != 0) {
        fputs("enc: the passwords do not match\n", stderr);
        rc = -1;
    }
    sodium_memzero(again, sizeof again);
    return rc;
}

/* Returns 1 if ENC_PASSWORD was used, 0 if it is not set, -1 on error. */
static int from_environment(char *buf, size_t size)
{
    const char *env = getenv("ENC_PASSWORD");
    if (env == NULL || env[0] == '\0')
        return 0;
    size_t len = strlen(env);
    if (len >= size) {
        fputs("enc: ENC_PASSWORD is too long\n", stderr);
        return -1;
    }
    memcpy(buf, env, len + 1);
    return 1;
}

int get_new_password(char *buf, size_t size)
{
    int env = from_environment(buf, size);
    return env != 0 ? (env > 0 ? 0 : -1) : ask_new_password(buf, size);
}

static enc_status report(const char *path, enc_status st)
{
    if (st != ENC_OK) {
        fprintf(stderr, "enc: %s: %s", path, enc_strerror(st));
        if (st == ENC_ERR_IO && errno != 0)
            fprintf(stderr, ": %s", strerror(errno));
        fputc('\n', stderr);
    }
    return st;
}

/* One attempt to open a vault, in the form that loading_run() needs. */
typedef struct {
    const char *path;
    const char *password; /* NULL: use the USB key */
    enc_vault **out;
    enc_status st;
    int (*hear)(int opened); /* see on_stick_tried, or NULL */
} attempt;

static void run_attempt(void *ctx)
{
    attempt *a = ctx;
    a->st = a->password != NULL
                ? enc_vault_open(a->path, a->password, strlen(a->password),
                                 a->out)
                : usb_open(a->path, a->out);
    if (a->hear != NULL) {
        int before = errno, ms = a->hear(a->st == ENC_OK);
        nanosleep(&(struct timespec){ms / 1000, ms % 1000 * 1000000L}, NULL);
        errno = before;
    }
}

static enc_status try_password(const char *path, login *l, enc_vault **out)
{
    attempt a = {.path = path, .password = l->password, .out = out};
    loading_run("Checking the password", 0, run_attempt, &a);
    l->known = a.st == ENC_OK;
    return a.st;
}

static int (*stick_tried)(int opened);

void on_stick_tried(int (*hear)(int opened))
{
    stick_tried = hear;
}

static enc_status try_stick(const char *path, enc_vault **out)
{
    attempt a = {.path = path, .out = out, .hear = stick_tried};
    /* This takes no time at all, so slow it down enough to be seen. */
    loading_run("Checking your USB key", 600, run_attempt, &a);
    if (a.st == ENC_OK)
        loading_done("Unlocked with your USB key");
    return a.st;
}

typedef struct {
    const char *path, *why;
    enc_vault **out;
    enc_status st;
} face_attempt;

static void run_face(void *ctx)
{
    face_attempt *a = ctx;
    a->st = face_open(a->path, a->out, &a->why);
}

static enc_status try_face(const char *path, enc_vault **out)
{
    face_attempt a = {.path = path, .out = out};
    if (loading_run_until("Look at the camera and blink slowly (q: cancel)",
                          run_face, &a, face_stop) && a.st != ENC_OK) {
        cancelled = 1;
        fputs("Cancelled.\n", stderr);
        return a.st;
    }
    if (a.st == ENC_OK)
        loading_done("Unlocked with your face (beta)");
    else
        fprintf(stderr, "Face unlock: %s.\n", a.why);
    return a.st;
}

static enc_status open_any(const char *path, login *l, enc_vault **out,
                           int allow_stick, int allow_face)
{
    enc_status st;
    size_t sticks = 0;
    *out = NULL;
    l->by_face = 0;
    if (access(path, R_OK) != 0) /* say so before asking for a password */
        return report(path, ENC_ERR_IO);

    const char *set = getenv("ENC_PASSWORD");
    if (set != NULL && set[0] != '\0')
        allow_stick = allow_face = 0;
    if (allow_stick && (sticks = usb_count()) > 0) {
        st = try_stick(path, out);
        if (st != ENC_ERR_NOTFOUND)
            return report(path, st);
    }
    if (l->known) {
        st = try_password(path, l, out);
        if (st != ENC_ERR_AUTH)
            return report(path, st);
        fprintf(stderr, "%s has a different password.\n", path);
    }

    /* Not in scripts: there nobody expects the camera to turn on. */
    if (allow_face && isatty(STDIN_FILENO) && isatty(STDERR_FILENO) &&
        face_ready(path) && try_face(path, out) == ENC_OK) {
        l->by_face = 1;
        return ENC_OK;
    }
    if (cancelled)
        return ENC_ERR_INVALID;

    int env = from_environment(l->password, sizeof l->password);
    if (env < 0)
        return ENC_ERR_INVALID;
    while (env == 0) {
        int rc = ask_or_stick("Master password: ", 1, l->password,
                              sizeof l->password, allow_stick ? &sticks : NULL);
        if (rc < 0)
            return ENC_ERR_INVALID;
        if (rc == 0)
            break;
        st = try_stick(path, out);
        if (st == ENC_OK)
            return ENC_OK;
        fprintf(stderr, "That USB key does not open %s.\n", path);
    }
    return report(path, try_password(path, l, out));
}

enc_status open_with_password(const char *path, login *l, enc_vault **out)
{
    return open_any(path, l, out, 0, 0);
}

enc_status open_vault(const char *path, login *l, enc_vault **out)
{
    return open_any(path, l, out, 1, 1);
}

enc_status open_vault_no_face(const char *path, login *l, enc_vault **out)
{
    return open_any(path, l, out, 1, 0);
}
