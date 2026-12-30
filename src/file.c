#define _POSIX_C_SOURCE 200809L

#include "file.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h> /* rename */
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

enc_status file_read(const char *path, size_t max, unsigned char **data,
                     size_t *len)
{
    *data = NULL;
    *len = 0;

    /* O_NONBLOCK: do not hang if the path turns out to be a named pipe. */
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0)
        return ENC_ERR_IO;

    enc_status st = ENC_ERR_IO;
    unsigned char *buf = NULL;
    struct stat info;

    if (fstat(fd, &info) != 0)
        goto done;
    if (!S_ISREG(info.st_mode) || info.st_size <= 0 ||
        (unsigned long long)info.st_size > max) {
        st = ENC_ERR_FORMAT;
        goto done;
    }

    size_t size = (size_t)info.st_size;
    buf = malloc(size);
    if (buf == NULL) {
        st = ENC_ERR_NOMEM;
        goto done;
    }

    /* read() may return less than we asked for, so loop until we have it. */
    size_t got = 0;
    while (got < size) {
        ssize_t n = read(fd, buf + got, size - got);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0)
            goto done;
        if (n == 0)
            break; /* the file shrank; the decryption will reject it */
        got += (size_t)n;
    }

    *data = buf;
    *len = got;
    buf = NULL; /* the caller owns it now */
    st = ENC_OK;

done:
    free(buf);
    close(fd);
    return st;
}

/* Write everything, then force it from the kernel's cache onto the stick. */
static int write_and_sync(int fd, const unsigned char *data, size_t len)
{
    while (len > 0) {
        ssize_t n = write(fd, data, len);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0)
            return -1;
        data += n;
        len -= (size_t)n;
    }
    return fsync(fd);
}

/* A new or renamed file is also a change to its directory: sync that too. */
static int sync_parent_dir(const char *path)
{
    char *dir = strdup(path);
    if (dir == NULL)
        return -1;

    char *slash = strrchr(dir, '/');
    const char *name = dir;
    if (slash == NULL)
        name = ".";
    else if (slash == dir)
        name = "/";
    else
        *slash = '\0';

    int fd = open(name, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    free(dir);
    if (fd < 0)
        return -1;

    int rc = fsync(fd);
    if (rc != 0 && errno == EINVAL)
        rc = 0; /* this filesystem cannot sync directories */
    close(fd);
    return rc;
}

/* Write a file from scratch; on failure remove whatever was written. */
static enc_status write_new(const char *path, int extra_flags,
                            const unsigned char *data, size_t len)
{
    int fd = open(path, O_WRONLY | O_CREAT | O_CLOEXEC | extra_flags, 0600);
    if (fd < 0)
        return (errno == EEXIST) ? ENC_ERR_EXISTS : ENC_ERR_IO;

    int failed = write_and_sync(fd, data, len) != 0;
    int saved = errno;
    if (close(fd) != 0 && !failed) {
        failed = 1;
        saved = errno;
    }
    if (failed) {
        unlink(path);
        errno = saved; /* keep the first error for the caller */
        return ENC_ERR_IO;
    }
    return ENC_OK;
}

enc_status file_create(const char *path, const unsigned char *data, size_t len)
{
    /* O_EXCL makes "check it is missing, then create it" a single step. */
    enc_status st = write_new(path, O_EXCL, data, len);
    if (st != ENC_OK)
        return st;
    return sync_parent_dir(path) == 0 ? ENC_OK : ENC_ERR_IO;
}

enc_status file_replace(const char *path, const unsigned char *data, size_t len)
{
    static const char suffix[] = ".tmp";
    size_t path_len = strlen(path);
    char *tmp = malloc(path_len + sizeof suffix);
    if (tmp == NULL)
        return ENC_ERR_NOMEM;
    memcpy(tmp, path, path_len);
    memcpy(tmp + path_len, suffix, sizeof suffix); /* includes the '\0' */

    /* The old vault stays untouched until the new one is fully on disk. */
    enc_status st = write_new(tmp, O_TRUNC | O_NOFOLLOW, data, len);
    if (st == ENC_OK && rename(tmp, path) != 0) {
        int saved = errno;
        unlink(tmp);
        errno = saved;
        st = ENC_ERR_IO;
    }
    free(tmp);
    if (st != ENC_OK)
        return st;
    return sync_parent_dir(path) == 0 ? ENC_OK : ENC_ERR_IO;
}
