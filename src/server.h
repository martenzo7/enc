/* server.h - what the page needs from encd. The current folder is the server's
 * folder. */
#ifndef ENC_SERVER_H
#define ENC_SERVER_H

#include <stddef.h>

/* Where a user's vault is. Returns 0 if that user exists and has one. */
int server_vault_path(const char *user, char *path, size_t size);

/* The names of all users with a vault. Returns how many. */
#define USER_NAME_SIZE 33
size_t server_users(char (*names)[USER_NAME_SIZE], size_t max);

/* Before saving a vault: wait until no device is pushing, and keep the current
 * file as vault.old. Close the returned file after saving. -1 on failure. */
int server_begin_save(const char *vault_path);

#endif
