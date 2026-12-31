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

/* For face unlock: a face that blinks, for as long as the camera looks. begin
 * returns a number for end, which turns the face into a tick or a cross; if we
 * stop without calling end, or opened is -1, the popup just goes away. Both return at once, and
 * without a desktop nothing happens. face is what the new program does. */
int popup_face_begin(void);
void popup_face_end(int popup, int opened);
int popup_face(void);

/* Draw the picture at a moment, in milliseconds. scale 1 is POPUP_WIDTH x
 * POPUP_HEIGHT pixels. Here for the tests. */
#define POPUP_WIDTH  240
#define POPUP_HEIGHT 200
#define POPUP_MS     3000 /* the whole show */
void popup_draw(uint32_t *pixels, int width, int height, float scale, float ms,
                int trusted);

/* The same with the face. It can wait at POPUP_FACE_WAIT for any time; looking
 * is how long it has done so, in milliseconds, and moves the ring and eyes. */
#define POPUP_FACE_WAIT 1000
#define POPUP_FACE_GO   1360 /* go on here for the tick or cross */
void popup_draw_face(uint32_t *pixels, int width, int height, float scale,
                     float ms, float looking, int trusted);

#endif
