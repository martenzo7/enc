/* usb.h - a USB stick as one of the ways to open a vault.
 *
 * The stick holds a file enc.key with a random key, and the vault has a slot
 * for that key. One stick can open any number of vaults, on any computer. */
#ifndef ENC_USB_H
#define ENC_USB_H

#include "enc.h"

/* Let the stick mounted at dir open this vault / let no stick open it.
 * These two return an exit code. */
int usb_add(const char *path, const char *dir);
int usb_remove(const char *path);

/* The folders of removable disks that are mounted now. Returns how many. */
#define USB_DIR_SIZE 512
size_t usb_folders(char (*dirs)[USB_DIR_SIZE], size_t max);

/* How many sticks with an enc.key are plugged in. */
size_t usb_count(void);

/* Open a vault with any stick that is plugged in. Prints nothing.
 * ENC_ERR_NOTFOUND if there is no stick for this vault. */
enc_status usb_open(const char *path, enc_vault **out);

/* Change the password, keeping the sticks that are plugged in. Sticks that are
 * not plugged in stop working, and the user is told. Does not save. */
enc_status usb_change_password(enc_vault *v, const char *password);

/* Wait until something is mounted or unmounted, or a few seconds pass.
 * Open the handle before looking for the stick, so no change is missed.
 * input is a file that also ends the wait when there is something to read,
 * or -1. Returns 1 in that case, else 0. */
int usb_watch_open(void);
int usb_watch_wait(int fd, int input);

#endif
