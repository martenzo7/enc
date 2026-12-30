/* x11.h - just enough of the X11 protocol to show a picture above all windows.
 *
 * Programs normally use the library libX11 for this. X11 itself is only
 * messages over a socket, so we write those and need no library. It works on
 * X11 desktops, and on Wayland desktops through their built-in Xwayland. */
#ifndef ENC_X11_H
#define ENC_X11_H

#include <stdint.h>

typedef struct x11 x11;

/* Connect to the display in $DISPLAY. NULL after printing the problem. */
x11 *x11_open(void);
void x11_close(x11 *x);

int x11_fd(const x11 *x); /* readable when there is something for... */
int x11_drain(x11 *x);    /* ...this. Returns -1 when the desktop is gone. */

/* The size of text on this screen: 1 is normal, 2 is twice as big. */
float x11_scale(x11 *x);

/* A see-through window that ignores the mouse, at the top centre of the main
 * screen. show copies width * height pixels into it, each 0xAARRGGBB with the
 * colours already multiplied by the alpha. These return 0, or -1 if the
 * desktop is gone. */
int x11_window(x11 *x, int width, int height);
int x11_show(x11 *x, const uint32_t *pixels);
int x11_window_close(x11 *x);

#endif
