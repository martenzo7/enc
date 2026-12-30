#define _POSIX_C_SOURCE 200809L

#include "usb.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "file.h"
#include "prompt.h"

#define KEY_FILE   "enc.key"
#define MOUNTS     "/proc/self/mounts" /* Linux: everything that is mounted */
#define MAX_STICKS 8 /* plugged in at once */

/* enc.key is exactly this struct: all bytes, so there is no padding. */
typedef struct {
    unsigned char magic[8];
    unsigned char id[ENC_KEY_ID_LEN]; /* not secret */
    unsigned char key[ENC_KEY_LEN];
} stick;

static const unsigned char MAGIC[8] = {'E', 'N', 'C', 'U', 'S', 'B', 'K', '1'};

static int problem(const char *text)
{
    fprintf(stderr, "enc: %s\n", text);
    return 1;
}

static int key_path(char *out, size_t size, const char *dir)
{
    int n = snprintf(out, size, "%s/%s", dir, KEY_FILE);
    return n > 0 && (size_t)n < size ? 0 : -1;
}

static int read_stick(const char *dir, stick *s)
{
    char path[4200];
    unsigned char *data;
    size_t len;
    if (key_path(path, sizeof path, dir) != 0 ||
        file_read(path, sizeof *s, &data, &len) != ENC_OK)
        return -1;
    int ok = len == sizeof *s && memcmp(data, MAGIC, sizeof MAGIC) == 0;
    if (ok)
        memcpy(s, data, sizeof *s);
    sodium_memzero(data, len);
    free(data);
    return ok ? 0 : -1;
}

/* ---- finding sticks ---- */

/* The mounts list writes a space in a path as \040, and so on. */
static void unescape(char *s)
{
    char *out = s;
    while (*s != '\0') {
        if (s[0] == '\\' && s[1] >= '0' && s[1] <= '3' && s[2] >= '0' &&
            s[2] <= '7' && s[3] >= '0' && s[3] <= '7') {
            *out++ = (char)((s[1] - '0') * 64 + (s[2] - '0') * 8 + s[3] - '0');
            s += 4;
        } else {
            *out++ = *s++;
        }
    }
    *out = '\0';
}

/* The folder of the next mounted disk, or NULL at the end. Lines look like
 * "/dev/sdb1 /media/me/USB vfat rw,... 0 0". */
static char *next_mount(FILE *f, char **line, size_t *cap)
{
    while (getline(line, cap, f) > 0) {
        char *dir = strchr(*line, ' ');
        if (dir == NULL || strncmp(*line, "/dev/", 5) != 0)
            continue;
        dir++;
        dir[strcspn(dir, " ")] = '\0';
        unescape(dir);
        return dir;
    }
    return NULL;
}

/* Read the keys of all sticks that are plugged in. The caller wipes them. */
static size_t find_sticks(stick *found)
{
    /* ENC_USB_DIR: look only here. For systems without /proc. */
    const char *only = getenv("ENC_USB_DIR");
    if (only != NULL && only[0] != '\0')
        return read_stick(only, &found[0]) == 0;

    FILE *f = fopen(MOUNTS, "re");
    if (f == NULL)
        return 0;
    char *line = NULL, *dir;
    size_t cap = 0, n = 0;
    while (n < MAX_STICKS && (dir = next_mount(f, &line, &cap)) != NULL)
        if (read_stick(dir, &found[n]) == 0)
            n++;
    free(line);
    fclose(f);
    return n;
}

size_t usb_folders(char (*dirs)[USB_DIR_SIZE], size_t max)
{
    FILE *f = fopen(MOUNTS, "re");
    if (f == NULL)
        return 0;
    char *line = NULL, *dir;
    size_t cap = 0, n = 0;
    while (n < max && (dir = next_mount(f, &line, &cap)) != NULL) {
        int removable = strncmp(dir, "/media/", 7) == 0 ||
                        strncmp(dir, "/run/media/", 11) == 0 ||
                        strncmp(dir, "/mnt", 4) == 0;
        if (removable && strlen(dir) < USB_DIR_SIZE)
            strcpy(dirs[n++], dir);
    }
    free(line);
    fclose(f);
    return n;
}

size_t usb_count(void)
{
    stick found[MAX_STICKS];
    size_t n = find_sticks(found);
    sodium_memzero(found, sizeof found);
    return n;
}

enc_status usb_open(const char *path, enc_vault **out)
{
    stick found[MAX_STICKS];
    size_t n = find_sticks(found);
    enc_status st = ENC_ERR_NOTFOUND;
    *out = NULL;
    for (size_t i = 0; i < n && st == ENC_ERR_NOTFOUND; i++)
        st = enc_vault_open_key(path, found[i].id, found[i].key, out);
    sodium_memzero(found, sizeof found);
    return st;
}

/* ---- commands ---- */

/* Use the key already on the stick, so one stick can open several vaults, or
 * put a new one there. */
static int prepare_stick(const char *dir, stick *s)
{
    char path[4200];
    if (key_path(path, sizeof path, dir) != 0)
        return problem("that path is too long");
    if (read_stick(dir, s) == 0)
        return 0;

    memcpy(s->magic, MAGIC, sizeof MAGIC);
    randombytes_buf(s->id, sizeof s->id);
    randombytes_buf(s->key, sizeof s->key);
    errno = 0;
    enc_status st = file_create(path, (const unsigned char *)s, sizeof *s);
    if (st == ENC_ERR_EXISTS)
        return problem("the stick has an enc.key file that is not ours or is "
                       "damaged, not touching it");
    return st == ENC_OK ? 0 : fail(st);
}

/* A stick is a separate disk: its top folder is on another device than the
 * folder above it. */
static int check_folder(const char *path, const char *dir)
{
    char above[4200];
    struct stat top, up, vault;
    if (stat(path, &vault) != 0) {
        fprintf(stderr, "enc: %s: %s\n", path, strerror(errno));
        return 1;
    }
    if (snprintf(above, sizeof above, "%s/..", dir) >= (int)sizeof above ||
        stat(dir, &top) != 0 || stat(above, &up) != 0) {
        fprintf(stderr, "enc: %s: %s\n", dir, strerror(errno));
        return 1;
    }
    if (top.st_dev == vault.st_dev)
        return problem("the vault and the key would be on the same disk, so "
                       "whoever finds it\ncould open the vault. Keep the "
                       "vault on the computer, or use only a password.");
    if (top.st_dev == up.st_dev)
        return problem("that is not the top folder of a USB stick");
    return 0;
}

int usb_add(const char *path, const char *dir)
{
    login l = {0};
    stick s;
    enc_vault *v = NULL;
    int rc = 1;
    if (check_folder(path, dir) != 0)
        return 1;

    if (open_vault(path, &l, &v) == ENC_OK && prepare_stick(dir, &s) == 0) {
        enc_status st = enc_vault_add_key(v, s.id, s.key);
        if (st == ENC_ERR_EXISTS) {
            fputs("That stick already opens this vault.\n", stderr);
            rc = 0;
        } else {
            if (st == ENC_OK)
                st = enc_vault_save(v);
            rc = st == ENC_OK ? 0 : fail(st);
            if (rc == 0)
                fprintf(stderr,
                        "%s now opens with this stick, or with the password.\n"
                        "Keep the password somewhere safe in case the stick "
                        "breaks or gets lost.\n", path);
        }
    }
    enc_vault_close(v);
    sodium_memzero(&s, sizeof s);
    sodium_memzero(&l, sizeof l);
    return rc;
}

int usb_remove(const char *path)
{
    login l = {0};
    enc_vault *v = NULL;
    int rc = 1;
    /* The password is needed to lock the vault again without the stick. */
    if (open_with_password(path, &l, &v) == ENC_OK) {
        if (enc_vault_key_count(v) == 0) {
            problem("no USB stick opens this vault");
        } else {
            enc_status st =
                enc_vault_change_password(v, l.password, strlen(l.password));
            if (st == ENC_OK)
                st = enc_vault_save(v);
            rc = st == ENC_OK ? 0 : fail(st);
        }
        if (rc == 0)
            fprintf(stderr, "Only the password opens %s now. Older copies "
                    "still open with the stick.\n", path);
    }
    enc_vault_close(v);
    sodium_memzero(&l, sizeof l);
    return rc;
}

enc_status usb_change_password(enc_vault *v, const char *password)
{
    stick found[MAX_STICKS];
    int keep[MAX_STICKS];
    size_t n = find_sticks(found), before = enc_vault_key_count(v);
    for (size_t i = 0; i < n; i++)
        keep[i] = enc_vault_has_key(v, found[i].id);

    enc_status st = enc_vault_change_password(v, password, strlen(password));
    for (size_t i = 0; i < n && st == ENC_OK; i++)
        if (keep[i] && !enc_vault_has_key(v, found[i].id))
            st = enc_vault_add_key(v, found[i].id, found[i].key);
    sodium_memzero(found, sizeof found);

    if (st == ENC_OK && enc_vault_key_count(v) < before)
        fprintf(stderr, "%zu USB key(s) not plugged in will stop working. Use "
                "'enc usb-add' to add them again.\n",
                before - enc_vault_key_count(v));
    return st;
}

/* ---- noticing the stick ---- */

int usb_watch_open(void)
{
    return open(MOUNTS, O_RDONLY | O_CLOEXEC);
}

int usb_watch_wait(int fd, int input)
{
    /* The kernel reports a change of the mounts list as POLLPRI. The time
     * limit covers systems without it. Negative files are ignored. */
    struct pollfd p[2] = {{.fd = fd, .events = POLLPRI},
                          {.fd = input, .events = POLLIN}};
    return poll(p, 2, 3000) > 0 && p[1].revents != 0;
}
