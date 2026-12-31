#define _DEFAULT_SOURCE /* SIGWINCH, TIOCGWINSZ */

#include "term.h"

#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <unistd.h>

#define MAX_LINES 200
#define LINE_BYTES 512

/* Terminals obey "escape sequences": ESC [ numbers letter. */
#define ENTER_SCREEN "\033[?1049h\033[?7l" /* second screen, no line wrap */
#define LEAVE_SCREEN "\033[0m\033[2J\033[?7h\033[?25h\033[?1049l"

static struct termios original;
static volatile sig_atomic_t started, resized;
static int use_color, use_utf8;

static char lines[MAX_LINES][LINE_BYTES];
static size_t used[MAX_LINES];
static int line_count;

static void put(const char *s, size_t len)
{
    while (len > 0) {
        ssize_t n = write(STDOUT_FILENO, s, len);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return;
        s += n;
        len -= (size_t)n;
    }
}

static void put_str(const char *s)
{
    put(s, strlen(s));
}

static void on_resize(int sig)
{
    (void)sig;
    resized = 1;
}

/* Killed or Ctrl+C: repair the terminal first, then die as usual. Only calls
 * functions that are allowed inside a signal handler. */
static void on_death(int sig)
{
    if (started) {
        ssize_t ignored =
            write(STDOUT_FILENO, LEAVE_SCREEN, sizeof LEAVE_SCREEN - 1);
        (void)ignored;
        tcsetattr(STDIN_FILENO, TCSANOW, &original);
    }
    signal(sig, SIG_DFL);
    raise(sig);
}

static void handle(int sig, void (*handler)(int))
{
    struct sigaction a = {.sa_handler = handler, .sa_flags = SA_RESTART};
    sigemptyset(&a.sa_mask);
    sigaction(sig, &a, NULL);
}

int term_utf8(void)
{
    const char *names[] = {"LC_ALL", "LC_CTYPE", "LANG"};
    for (int i = 0; i < 3; i++) {
        const char *v = getenv(names[i]);
        if (v != NULL && v[0] != '\0') /* the first one set decides */
            return strstr(v, "UTF-8") != NULL || strstr(v, "utf8") != NULL ||
                   strstr(v, "utf-8") != NULL;
    }
    return 0;
}

int term_color(void)
{
    const char *no_color = getenv("NO_COLOR");
    return no_color == NULL || no_color[0] == '\0';
}

int term_hide(term_hidden *h)
{
    sigset_t block;
    h->active = 0;
    if (tcgetattr(STDIN_FILENO, &h->old) != 0)
        return 0;

    /* Hold back Ctrl+C and Ctrl+Z until the terminal is normal again, or the
     * shell would be left with invisible typing. */
    sigemptyset(&block);
    sigaddset(&block, SIGINT);
    sigaddset(&block, SIGTERM);
    sigaddset(&block, SIGTSTP);
    sigprocmask(SIG_BLOCK, &block, &h->old_mask);

    struct termios quiet = h->old;
    quiet.c_lflag &= ~(tcflag_t)ECHO;
    quiet.c_cc[VEOL] = 27; /* Esc arrives at once, without Enter */
    if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &quiet) != 0) {
        sigprocmask(SIG_SETMASK, &h->old_mask, NULL);
        return -1;
    }
    h->active = 1;
    return 0;
}

void term_unhide(term_hidden *h)
{
    if (!h->active)
        return;
    tcsetattr(STDIN_FILENO, TCSAFLUSH, &h->old);
    sigprocmask(SIG_SETMASK, &h->old_mask, NULL);
    h->active = 0;
}

int term_start(void)
{
    if (tcgetattr(STDIN_FILENO, &original) != 0)
        return -1;
    use_color = term_color();
    use_utf8 = term_utf8();
    handle(SIGWINCH, on_resize);
    handle(SIGINT, on_death);
    handle(SIGTERM, on_death);
    handle(SIGHUP, on_death);
    handle(SIGTSTP, SIG_IGN);
    started = 1;
    put_str(ENTER_SCREEN);
    term_raw();
    return 0;
}

void term_stop(void)
{
    if (!started)
        return;
    tcsetattr(STDIN_FILENO, TCSAFLUSH, &original);
    put_str(LEAVE_SCREEN);
    started = 0;
}

void term_raw(void)
{
    struct termios raw = original;
    raw.c_lflag &= ~(tcflag_t)(ECHO | ICANON | ISIG | IEXTEN);
    raw.c_iflag &= ~(tcflag_t)(IXON | ICRNL);
    raw.c_cc[VMIN] = 1;
    raw.c_cc[VTIME] = 0;
    tcsetattr(STDIN_FILENO, TCSAFLUSH, &raw);
    put_str("\033[?25l\033[2J"); /* hide the cursor, clear */
}

void term_plain(const char *heading)
{
    struct termios plain = original;
    plain.c_cc[VEOL] = 27; /* Esc arrives at once, without Enter */
    tcsetattr(STDIN_FILENO, TCSAFLUSH, &plain);
    put_str("\033[0m\033[?7h\033[2J\033[H\033[?25h\n");
    if (use_color)
        put_str("\033[1;38;5;141m");
    put_str("  ");
    put_str(heading);
    put_str("\033[0m\n\n");
}

void term_pause(void)
{
    char c;
    put_str("\nPress Enter to go back. ");
    tcflush(STDIN_FILENO, TCIFLUSH);
    for (;;) {
        ssize_t n = read(STDIN_FILENO, &c, 1);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0 || c == '\n' || c == 27)
            break;
    }
    put_str("\033[?7l");
}

/* ---- keys ---- */

static int read_byte(int timeout_ms)
{
    struct pollfd p = {.fd = STDIN_FILENO, .events = POLLIN};
    unsigned char c;
    int n = poll(&p, 1, timeout_ms);
    if (n < 0)
        return errno == EINTR ? KEY_RESIZE : KEY_CLOSED;
    if (n == 0)
        return KEY_NONE;
    return read(STDIN_FILENO, &c, 1) == 1 ? c : KEY_CLOSED;
}

int term_key(int timeout_ms)
{
    if (resized) {
        resized = 0;
        put_str("\033[2J");
        return KEY_RESIZE;
    }
    int c = read_byte(timeout_ms);
    if (c == KEY_RESIZE) {
        resized = 0;
        put_str("\033[2J");
    }
    if (c == '\r' || c == '\n')
        return KEY_ENTER;
    if (c == 127 || c == 8)
        return KEY_BACKSPACE;
    if (c != 27)
        return c;

    /* Arrow keys arrive as ESC [ A or ESC O A. A lone ESC is the Esc key:
     * nothing follows it. */
    c = read_byte(50);
    if (c == KEY_NONE)
        return KEY_ESC;
    if (c != '[' && c != 'O')
        return KEY_NONE;
    do
        c = read_byte(50);
    while (c < 0x40 && c >= 0x20); /* numbers before the final letter */
    return c == 'A' ? KEY_UP : c == 'B' ? KEY_DOWN : KEY_NONE;
}

/* ---- drawing ---- */

static void size_of_window(int *rows, int *cols)
{
    struct winsize w;
    *rows = 24;
    *cols = 80;
    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &w) == 0 && w.ws_row > 0 &&
        w.ws_col > 0) {
        *rows = w.ws_row;
        *cols = w.ws_col;
    }
}

int draw_rows(void)
{
    int rows, cols;
    size_of_window(&rows, &cols);
    return rows < MAX_LINES ? rows : MAX_LINES;
}

void draw_begin(void)
{
    line_count = 0;
    memset(used, 0, sizeof used);
}

void draw_line(void)
{
    if (line_count < MAX_LINES)
        line_count++;
}

static void add(const char *s, size_t len)
{
    if (line_count == 0)
        draw_line();
    size_t *n = &used[line_count - 1];
    if (len > LINE_BYTES - *n)
        return; /* all or nothing, never half an escape sequence */
    memcpy(lines[line_count - 1] + *n, s, len);
    *n += len;
}

static void add_str(const char *s)
{
    add(s, strlen(s));
}

static void set_color(color c)
{
    static const char *const codes[] = {
        [C_TEXT] = "\033[0m",
        [C_DIM] = "\033[0;38;5;245m",
        [C_ACCENT] = "\033[0;1;38;5;141m",
        [C_SELECTED] = "\033[0;1;38;5;231;48;5;61m",
        [C_GOOD] = "\033[0;38;5;114m",
        [C_BAD] = "\033[0;38;5;210m",
        [C_ART] = "\033[0m"};
    if (use_color)
        add_str(codes[c]);
    else
        add_str(c == C_SELECTED ? "\033[0;7m" : "\033[0m");
}

void draw_text(color c, const char *text)
{
    set_color(c);
    add_str(text);
    add_str("\033[0m");
}

void draw_art(int step, const char *text)
{
    static const int shades[8] = {141, 105, 105, 111, 111, 117, 117, 123};
    char code[32];
    if (use_color) {
        snprintf(code, sizeof code, "\033[0;1;38;5;%dm", shades[step & 7]);
        add_str(code);
    }
    add_str(text);
    add_str("\033[0m");
}

/* Names and secrets can hold anything, including escape sequences that would
 * control the terminal. Those bytes are shown as '?'. */
static int safe_text(color c, const char *data, int max)
{
    int shown;
    const unsigned char *p = (const unsigned char *)data;
    set_color(c);
    for (shown = 0; *p != '\0'; shown++) {
        size_t len = 1;
        if (p[0] >= 0xC2 && p[0] <= 0xF4) /* start of a UTF-8 character */
            len = p[0] < 0xE0 ? 2 : p[0] < 0xF0 ? 3 : 4;
        for (size_t i = 1; i < len; i++)
            if ((p[i] & 0xC0) != 0x80)
                len = 1; /* also stops at the end of the text */
        int bad = len == 1 ? (p[0] < 0x20 || p[0] >= 0x7F)
                           : (!use_utf8 || (p[0] == 0xC2 && p[1] < 0xA0));
        if (shown == max - 1 && p[len] != '\0') {
            add_str("~"); /* there is more */
            shown++;
            break;
        }
        if (bad)
            add_str("?");
        else
            add((const char *)p, len);
        p += len;
    }
    return shown;
}

void draw_data(color c, const char *data, int max)
{
    safe_text(c, data, max);
    add_str("\033[0m");
}

void draw_cell(color c, const char *data, int width)
{
    for (int n = safe_text(c, data, width); n < width; n++)
        add_str(" ");
    add_str("\033[0m");
}

void draw_rule(void)
{
    set_color(C_DIM);
    for (int i = 0; i < TERM_WIDTH; i++)
        add_str(use_utf8 ? "\xe2\x94\x80" : "-");
    add_str("\033[0m");
}

void draw_show(void)
{
    int rows, cols;
    char where[32];
    size_of_window(&rows, &cols);
    int top = line_count < rows ? (rows - line_count) / 2 : 0;
    int left = cols > TERM_WIDTH ? (cols - TERM_WIDTH) / 2 : 0;

    for (int row = 0; row < rows; row++) {
        int i = row - top;
        snprintf(where, sizeof where, "\033[%d;1H\033[0m\033[2K", row + 1);
        put_str(where);
        if (i >= 0 && i < line_count) {
            snprintf(where, sizeof where, "\033[%d;%dH", row + 1, left + 1);
            put_str(where);
            put(lines[i], used[i]);
        }
    }
    sodium_memzero(lines, sizeof lines); /* may have held a secret */
}
