/* term.h - drawing on the terminal and reading single keys.
 *
 * Two modes: "raw" for menus (keys arrive at once, nothing is echoed) and
 * "plain" for normal questions with ask(). Both use the terminal's second
 * screen, so what was there before comes back when we leave. */
#ifndef ENC_TERM_H
#define ENC_TERM_H

#include <signal.h>
#include <stddef.h>
#include <termios.h>

#define TERM_WIDTH 62 /* everything is drawn in a column this wide */

enum {
    KEY_NONE = 1000, /* nothing was pressed in time */
    KEY_RESIZE,      /* draw again */
    KEY_CLOSED,      /* the terminal is gone */
    KEY_UP, KEY_DOWN, KEY_ENTER, KEY_ESC, KEY_BACKSPACE
};

/* Colours. Each starts with a reset, so they never mix. */
typedef enum { C_TEXT, C_DIM, C_ACCENT, C_SELECTED, C_GOOD, C_BAD, C_ART } color;

/* What the terminal can show. */
int term_utf8(void);
int term_color(void);

/* Hide what is typed, and show it again. Whatever was typed but not read yet is
 * thrown away both times, so it cannot show up later. Does nothing if stdin is
 * not a terminal. hide returns 0 on success. */
typedef struct {
    struct termios old;
    sigset_t old_mask;
    int active;
} term_hidden;
int term_hide(term_hidden *h);
void term_unhide(term_hidden *h);

int term_start(void); /* 0 on success; begins in raw mode */
void term_stop(void);

/* Switch to an empty plain screen with a heading, and back. */
void term_plain(const char *heading);
void term_raw(void);
void term_pause(void); /* in plain mode: "Press Enter to go back" */

int term_key(int timeout_ms); /* -1 waits forever */

/* Build a screen from lines, then show it, centred. */
int draw_rows(void); /* lines that fit */
void draw_begin(void);
void draw_line(void); /* start the next line */
void draw_text(color c, const char *text);          /* trusted text */
void draw_data(color c, const char *data, int max); /* anything, made safe */
void draw_cell(color c, const char *data, int width); /* padded with spaces */
void draw_art(int step, const char *text);          /* step 0-7 of a gradient */
void draw_rule(void);
void draw_show(void);

#endif
