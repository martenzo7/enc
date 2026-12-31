#define _POSIX_C_SOURCE 200809L

#include "loading.h"

#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#include "term.h"

#define FRAME_MS 60
#define BAR      16 /* cells */
#define BLOCK    5  /* cells that light up and move */

typedef struct {
    void (*work)(void *);
    void *ctx;
    int saved_errno; /* errno belongs to a thread, so it must be carried over */
    int finished;
    pthread_mutex_t lock;
} job;

/* The work runs in a second thread, while the first one draws. */
static void *worker(void *arg)
{
    job *j = arg;
    errno = 0;
    j->work(j->ctx);
    pthread_mutex_lock(&j->lock);
    j->saved_errno = errno;
    j->finished = 1;
    pthread_mutex_unlock(&j->lock);
    return NULL;
}

static void draw(const char *text, int frame)
{
    static const char *const spin[] = {"⠋", "⠙", "⠹", "⠸", "⠼",
                                       "⠴", "⠦", "⠧", "⠇", "⠏"};
    static const char ascii[] = "|/-\\";
    static const int shades[BLOCK] = {61, 105, 111, 117, 123};
    int utf8 = term_utf8(), colors = term_color();

    fputs("\r  ", stderr);
    if (colors)
        fputs("\033[1;38;5;141m", stderr);
    if (utf8)
        fputs(spin[frame % 10], stderr);
    else
        fputc(ascii[frame % 4], stderr);
    fprintf(stderr, "%s  %s  ", colors ? "\033[0m" : "", text);

    int head = frame % (BAR + BLOCK);
    for (int i = 0; i < BAR; i++) {
        int behind = head - i; /* 0 is the bright front of the block */
        int lit = behind >= 0 && behind < BLOCK;
        if (colors && lit)
            fprintf(stderr, "\033[38;5;%dm", shades[BLOCK - 1 - behind]);
        else if (colors)
            fputs("\033[38;5;238m", stderr);
        fputs(utf8 ? (lit ? "━" : "─") : (lit ? "=" : "-"), stderr);
    }
    fputs(colors ? "\033[0m\033[K" : "\033[K", stderr);
    fflush(stderr);
}

/* Get single keys, also Ctrl+C. term_unhide() undoes this. */
static void single_keys(void)
{
    struct termios t;
    if (tcgetattr(STDIN_FILENO, &t) != 0)
        return;
    t.c_lflag &= ~(tcflag_t)(ICANON | ISIG);
    t.c_cc[VMIN] = 1;
    t.c_cc[VTIME] = 0;
    tcsetattr(STDIN_FILENO, TCSANOW, &t);
}

static int wants_stop(void)
{
    struct pollfd p = {.fd = STDIN_FILENO, .events = POLLIN};
    char c;
    while (poll(&p, 1, 0) > 0 && read(STDIN_FILENO, &c, 1) == 1)
        if (c == 'q' || c == 27 || c == 3)
            return 1;
    return 0;
}

static int run(const char *text, int min_ms, void (*work)(void *), void *ctx,
               void (*stop)(void))
{
    job j = {.work = work, .ctx = ctx, .lock = PTHREAD_MUTEX_INITIALIZER};
    pthread_t thread;
    term_hidden h = {.active = 0};
    int show = isatty(STDERR_FILENO), stopped = 0;
    if (show)
        (void)term_hide(&h); /* someone may already be typing a password */
    if (!show || pthread_create(&thread, NULL, worker, &j) != 0) {
        term_unhide(&h);
        errno = 0;
        work(ctx);
        return 0;
    }
    if (stop != NULL && h.active)
        single_keys();

    for (int frame = 0, done = 0; !done || frame * FRAME_MS < min_ms;
         frame++) {
        const struct timespec pause = {0, FRAME_MS * 1000000L};
        if (text != NULL)
            draw(text, frame);
        if (stop != NULL && h.active && (stopped || wants_stop())) {
            stopped = 1;
            stop(); /* again each time: work may start another program */
        }
        nanosleep(&pause, NULL);
        pthread_mutex_lock(&j.lock);
        done = j.finished;
        pthread_mutex_unlock(&j.lock);
    }
    pthread_join(thread, NULL);
    if (text != NULL)
        fputs("\r\033[K", stderr);
    term_unhide(&h);
    errno = j.saved_errno;
    return stopped;
}

void loading_run(const char *text, int min_ms, void (*work)(void *), void *ctx)
{
    run(text, min_ms, work, ctx, NULL);
}

int loading_run_until(const char *text, void (*work)(void *), void *ctx,
                      void (*stop)(void))
{
    return run(text, 0, work, ctx, stop);
}

void loading_done(const char *text)
{
    if (!isatty(STDERR_FILENO))
        return;
    fprintf(stderr, "  %s%s%s  %s\n", term_color() ? "\033[1;38;5;114m" : "",
            term_utf8() ? "✓" : "ok", term_color() ? "\033[0m" : "", text);
}
