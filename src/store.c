/* store.c - the users' folders on the server, for encd and its page. */
#define _POSIX_C_SOURCE 200809L

#include <dirent.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "enc.h"
#include "file.h"
#include "server.h"

int server_vault_path(const char *user, char *path, size_t size)
{
    /* The same names that "encd add" allows; above all no "/" and no ".". */
    size_t len = strlen(user);
    if (len == 0 || len > 32 ||
        strspn(user, "abcdefghijklmnopqrstuvwxyz0123456789_-") != len)
        return -1;
    int n = snprintf(path, size, "users/%s/vault", user);
    return n > 0 && (size_t)n < size && access(path, R_OK) == 0 ? 0 : -1;
}

size_t server_users(char (*names)[USER_NAME_SIZE], size_t max)
{
    char path[256];
    size_t n = 0;
    struct dirent *e;
    DIR *d = opendir("users");
    if (d == NULL)
        return 0;
    while (n < max && (e = readdir(d)) != NULL)
        if (server_vault_path(e->d_name, path, sizeof path) == 0)
            memcpy(names[n++], e->d_name, strlen(e->d_name) + 1);
    closedir(d);
    return n;
}

int server_begin_save(const char *vault_path)
{
    char path[256];
    size_t folder = strlen(vault_path) - strlen("vault");
    if (folder + sizeof "vault.old" > sizeof path)
        return -1;
    memcpy(path, vault_path, folder);

    /* The same lock as store() in server.c. Closing the file frees it. */
    strcpy(path + folder, "lock");
    int lock = open(path, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    struct flock whole = {.l_type = F_WRLCK, .l_whence = SEEK_SET};
    if (lock < 0)
        return -1;

    unsigned char *old;
    size_t len;
    if (fcntl(lock, F_SETLKW, &whole) != 0 ||
        file_read(vault_path, ENC_MAX_FILE, &old, &len) != ENC_OK) {
        close(lock);
        return -1;
    }
    strcpy(path + folder, "vault.old");
    enc_status st = file_replace(path, old, len);
    free(old);
    if (st != ENC_OK) {
        close(lock);
        return -1;
    }
    return lock;
}
