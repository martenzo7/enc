/* tui.h - the menus shown by running enc without a command. */
#ifndef ENC_TUI_H
#define ENC_TUI_H

int tui_possible(void); /* are we on a real terminal? */
int tui_run(void);      /* returns an exit code */

#endif
