/* usb.h - a USB stick as one of the ways to open a vault.
 *
 * The stick holds a file enc.key with a random key, and the vault has a slot
 * for that key. One stick can open any number of vaults, on any computer. */
#ifndef ENC_USB_H
#define ENC_USB_H

#include "enc.h"
#include "prompt.h"

/* Let the stick mounted at dir open this vault / let no stick open it.
 * These two return an exit code. */
int usb_add(const char *path, const char *dir, login *l);
int usb_remove(const char *path, login *l);

/* The folders of removable disks that are mounted now. Returns how many. */
#define USB_DIR_SIZE 512
size_t usb_folders(char (*dirs)[USB_DIR_SIZE], size_t max);

/* How many sticks with an enc.key are plugged in. */
size_t usb_count(void);

/* Open a vault with any stick that is plugged in. Prints nothing.
 * ENC_ERR_NOTFOUND if there is no stick for this vault. */
enc_status usb_open(const char *path, enc_vault **out);

/* Every stick with an enc.key file, and whether it opens any of these vaults
 * or device keys. Returns how many. */
typedef struct {
    char dir[USB_DIR_SIZE];
    int trusted;
} usb_seen;
size_t usb_look(usb_seen *out, size_t max, const char *const *paths,
                size_t count);

/* Notices that a stick was unplugged. Start with {0} for each opened vault and
 * call usb_pulled() about once a second. It returns 1 when a stick that opens
 * this vault was plugged in at an earlier call and is gone now. */
#define USB_MAX_STICKS 8 /* plugged in at once */
typedef struct {
    unsigned char ids[USB_MAX_STICKS][ENC_KEY_ID_LEN];
    size_t count;
} usb_guard;
int usb_pulled(usb_guard *g, const enc_vault *v);

/* Change the password, keeping the sticks that are plugged in. Sticks that are
 * not plugged in stop working, and the user is told. Does not save.
 * other_id is a key of this vault that is not a stick, or NULL. It is kept if
 * other_key is given too, and stops working if that is NULL. */
enc_status usb_change_password(enc_vault *v, const char *password,
                               const unsigned char *other_id,
                               const unsigned char *other_key);

/* Wait until something is mounted or unmounted, or a few seconds pass.
 * Open the handle before looking for the stick, so no change is missed.
 * input is a file that also ends the wait when there is something to read,
 * or -1. Returns 1 in that case, else 0. */
int usb_watch_open(void);
int usb_watch_wait(int fd, int input);

#endif
