#define _POSIX_C_SOURCE 200809L

#include "files.h"

#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

char files[MAX_FILES][PATH_SIZE];
char data_dir[PATH_SIZE - 300];

int files_init(void)
{
    const char *xdg = getenv("XDG_DATA_HOME"), *home = getenv("HOME");
    int n;
    if (xdg != NULL && xdg[0] == '/')
        n = snprintf(data_dir, sizeof data_dir, "%s/enc", xdg);
    else if (home != NULL && home[0] == '/')
        n = snprintf(data_dir, sizeof data_dir, "%s/.local/share/enc", home);
    else
        return -1;
    if (n < 0 || (size_t)n >= sizeof data_dir)
        return -1;

    /* Make each missing folder on the way. */
    for (char *p = data_dir + 1;; p++) {
        if (*p != '/' && *p != '\0')
            continue;
        char end = *p;
        *p = '\0';
        int rc = mkdir(data_dir, 0700);
        *p = end;
        if (rc != 0 && errno != EEXIST)
            return -1;
        if (end == '\0')
            return 0;
    }
}

static int scan(const char *dir, const char *suffix, int n)
{
    DIR *d = opendir(dir);
    struct dirent *e;
    size_t suffix_len = strlen(suffix);
    if (d == NULL)
        return n;
    while (n < MAX_FILES && (e = readdir(d)) != NULL) {
        size_t len = strlen(e->d_name);
        if (e->d_name[0] != '.' && len > suffix_len &&
            strcmp(e->d_name + len - suffix_len, suffix) == 0 &&
            snprintf(files[n], PATH_SIZE, "%s/%s", dir, e->d_name) < PATH_SIZE)
            n++;
    }
    closedir(d);
    return n;
}

int find_files(const char *suffix)
{
    struct stat a, b;
    int n = scan(data_dir, suffix, 0);
    if (stat(data_dir, &a) == 0 && stat(".", &b) == 0 &&
        (a.st_dev != b.st_dev || a.st_ino != b.st_ino))
        n = scan(".", suffix, n);
    return n;
}

int files_add(const char *suffix, int n)
{
    return scan(data_dir, suffix, n);
}

int new_file_path(char *out, const char *name, const char *suffix)
{
    size_t len = strlen(name);
    if (len == 0 || len > 64 ||
        strspn(name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
                     "0123456789_-") != len)
        return -1;
    int n = snprintf(out, PATH_SIZE, "%s/%.64s%s", data_dir, name, suffix);
    return n > 0 && n < PATH_SIZE ? 0 : -1;
}
