/* popup.h - a sign that drops from the top of the screen when a USB key is
 * plugged in: a tick if it opens one of your vaults, a cross if it does not. */
#ifndef ENC_POPUP_H
#define ENC_POPUP_H

#include <stdint.h>

/* These return an exit code. */
int popup_run(void);  /* wait for USB keys; ends with the desktop session */
int popup_on(void);   /* start it now, and at every login */
int popup_off(void);
int popup_demo(void); /* show both signs once */

int popup_is_on(void); /* will it start at the next login? */

/* For the page of encd. serve waits for USB keys like popup_run(), prints
 * nothing, and also trusts keys that open a user's vault in the server's
 * folder. It ends at once if there is no desktop or the popup already runs.
 * show makes the running popup, if any, show a sign now. It returns at once,
 * with the milliseconds until the tick or cross appears, or 0 if there is no
 * popup. Wait that long, and the vault opens together with the tick. */
void popup_serve(const char *server_dir);
int popup_show(int trusted);

/* For enc: like popup_show(), but if no popup is running, start one just for
 * this sign. once is what that new program does. */
int popup_sign(int trusted);
int popup_once(int trusted);

/* Draw the picture at a moment, in milliseconds. scale 1 is POPUP_WIDTH x
 * POPUP_HEIGHT pixels. Here for the tests. */
#define POPUP_WIDTH  240
#define POPUP_HEIGHT 200
#define POPUP_MS     3000 /* the whole show */
void popup_draw(uint32_t *pixels, int width, int height, float scale, float ms,
                int trusted);

#endif
