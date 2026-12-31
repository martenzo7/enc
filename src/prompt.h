/* prompt.h - questions on the terminal, for the command-line programs. */
#ifndef ENC_PROMPT_H
#define ENC_PROMPT_H

#include <stddef.h>

#include "enc.h"

#define LINE_SIZE (ENC_MAX_FIELD + 1)

/* Ask a question; with hidden set, what is typed does not show.
 * These return 0 on success, or print the problem and return -1. */
int ask(const char *question, int hidden, char *buf, size_t size);

/* On a terminal, Esc, or q and then Enter, cancels a question: ask() returns -1.
 * Only q alone, because a password may start with it. ask_cancelled() tells
 * whether that happened since ask_start(), which begins a new operation. */
void ask_start(void);
int ask_cancelled(void);
void ask_set_cancelled(void); /* cancelled in another way */

/* While check is set, ask() calls it a few times a second and gives up when it
 * returns 1. NULL turns this off. */
void ask_until(int (*check)(void));

/* Ask for a new password twice. */
int ask_new_password(char *buf, size_t size);

/* A password for a new file: ENC_PASSWORD if set, otherwise ask twice. */
int get_new_password(char *buf, size_t size);

/* The password typed so far, so that a second file with the same password does
 * not make us ask again. Start with {0} and wipe it at the end. */
typedef struct {
    char password[LINE_SIZE];
    int known;
    int by_face; /* the last vault was opened with a face */
} login;

/* While hear is set, it is told about every USB key that is tried: 1 if the key
 * opened the vault. It returns how many milliseconds to go on showing that we
 * are checking. NULL turns this off. */
void on_stick_tried(int (*hear)(int opened));

/* Open a vault in any way we can. With ENC_PASSWORD set only that is used.
 * Otherwise a USB key, then the password in l, then the user's face if that was
 * set up, then asking. Plugging in the USB key while it asks works too.
 * Prints any problem itself. A new way to unlock belongs here. */
enc_status open_vault(const char *path, login *l, enc_vault **out);

/* The same without the face. For everything that changes who can open the
 * vault: fooling the camera must not be enough to take it over. */
enc_status open_vault_no_face(const char *path, login *l, enc_vault **out);

/* The same, but the password is required: a USB key is not enough. */
enc_status open_with_password(const char *path, login *l, enc_vault **out);

/* Print the text for a failed status. Always returns 1, an exit code. */
int fail(enc_status st);

#endif
