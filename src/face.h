/* face.h - a face in front of the camera as a way to open a vault. BETA.
 *
 * A face cannot be a key. The vault has a slot for a random key, as for a USB
 * stick, and that key is kept next to the vault in <vault>.face, encrypted by
 * systemd-creds for this user on this computer. enc uses it only after the
 * separate program enc-face says that the face matches.
 *
 * So this is weaker than the password or a stick: a video of the user may pass,
 * and any program of the same user can get the key without a camera. */
#ifndef ENC_FACE_H
#define ENC_FACE_H

#ifdef __cplusplus /* enc-face.cpp only needs these numbers */
#include <cstddef>
#else
#include <stddef.h>
#include "enc.h"
#include "prompt.h"
#endif

/* What enc-face writes at enroll and reads at check: 5 times 128 floats. */
#define FACE_TEMPLATE_LEN ((size_t)2560)

/* Exit codes of enc-face. */
enum {
    FACE_OK = 0,
    FACE_NO_MATCH = 10, /* or no blink, or nobody there */
    FACE_NO_CAMERA = 11,
    FACE_NO_MODELS = 12,
    FACE_BROKEN = 13
};

#ifndef __cplusplus

/* Let your face open this vault / not any more. Both need the password and
 * return an exit code. */
int face_add(const char *path, login *l);
int face_remove(const char *path, login *l);

/* Was a face set up for this vault on this computer? */
int face_ready(const char *path);

/* Turn on the camera and open the vault if the face matches. Prints nothing;
 * why says what went wrong. */
enc_status face_open(const char *path, enc_vault **out, const char **why);

/* Make a face_open() that runs in another thread give up. */
void face_stop(void);

/* Change the password. The face goes on working, and so do the sticks that are
 * plugged in. Does not save. */
enc_status face_change_password(const char *path, enc_vault *v,
                                const char *password);

/* Remove <vault>.face, when the vault does not know its key any more. */
void face_forget(const char *path);

#endif
#endif
