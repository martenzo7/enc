#define _POSIX_C_SOURCE 200809L

#include "face.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "file.h"
#include "loading.h"
#include "popup.h"
#include "prompt.h"
#include "usb.h"

#define PATH_MAX_LEN 4200
#define SEALED_MAX   ((size_t)16 * 1024) /* <vault>.face, as text */

/* What is inside <vault>.face: all bytes, so there is no padding. */
typedef struct {
    unsigned char magic[8];
    unsigned char id[ENC_KEY_ID_LEN];
    unsigned char key[ENC_KEY_LEN];
    unsigned char face[FACE_TEMPLATE_LEN];
} secret;

static const unsigned char MAGIC[8] = {'E', 'N', 'C', 'F', 'A', 'C', 'E', '1'};

static int problem(const char *text)
{
    fprintf(stderr, "enc: %s\n", text);
    return 1;
}

static int face_path(char *out, const char *vault)
{
    int n = snprintf(out, PATH_MAX_LEN, "%s.face", vault);
    return n > 0 && n < PATH_MAX_LEN ? 0 : -1;
}

int face_ready(const char *path)
{
    char file[PATH_MAX_LEN];
    return face_path(file, path) == 0 && access(file, R_OK) == 0;
}

void face_forget(const char *path)
{
    char file[PATH_MAX_LEN];
    if (face_path(file, path) == 0)
        (void)unlink(file);
}

/* ---- other programs ---- */

/* The program that runs now, or 0, so that face_stop() can end it. */
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pid_t current;
static int stopped;

static void set_current(pid_t pid)
{
    pthread_mutex_lock(&lock);
    current = pid;
    pthread_mutex_unlock(&lock);
}

void face_stop(void)
{
    pthread_mutex_lock(&lock);
    stopped = 1;
    if (current > 0) /* not SIGTERM: it inherits that we hold signals back */
        kill(current, SIGKILL);
    pthread_mutex_unlock(&lock);
}

static int was_stopped(void)
{
    pthread_mutex_lock(&lock);
    int yes = stopped;
    pthread_mutex_unlock(&lock);
    return yes;
}

static void not_stopped(void)
{
    pthread_mutex_lock(&lock);
    stopped = 0;
    pthread_mutex_unlock(&lock);
}

/* Run a program, give it in (at most a pipe full, 64 KiB) and read what it
 * prints. Returns its exit code, or -1 if it did not run or printed more than
 * size bytes. Without loud its messages are hidden. */
static int run(char *const argv[], const void *in, size_t in_len, void *out,
               size_t size, size_t *got, int loud)
{
    int to[2], from[2], status, extra = 0;
    *got = 0;
    if (pipe(to) != 0)
        return -1;
    if (pipe(from) != 0) {
        close(to[0]);
        close(to[1]);
        return -1;
    }
    /* otherwise the child would hold its own input open */
    fcntl(to[1], F_SETFD, FD_CLOEXEC);
    fcntl(from[0], F_SETFD, FD_CLOEXEC);

    pid_t child = fork();
    if (child == 0) {
        int null = open("/dev/null", O_WRONLY | O_CLOEXEC);
        if (dup2(to[0], STDIN_FILENO) < 0 || dup2(from[1], STDOUT_FILENO) < 0 ||
            (!loud && dup2(null, STDERR_FILENO) < 0))
            _exit(127);
        if (to[0] > STDERR_FILENO)
            close(to[0]);
        if (from[1] > STDERR_FILENO)
            close(from[1]);
        execvp(argv[0], argv);
        _exit(127);
    }
    set_current(child > 0 ? child : 0);
    close(to[0]);
    close(from[1]);
    int ok = child > 0;
    for (size_t at = 0; ok && at < in_len;) {
        ssize_t n = write(to[1], (const char *)in + at, in_len - at);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0)
            break; /* it stopped early; its exit code says why */
        at += (size_t)n;
    }
    close(to[1]);
    while (ok) {
        char more;
        ssize_t n = *got < size
                        ? read(from[0], (char *)out + *got, size - *got)
                        : read(from[0], &more, 1);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            break;
        if (*got == size) {
            extra = 1;
            break;
        }
        *got += (size_t)n;
    }
    close(from[0]);
    if (!ok)
        return -1;
    /* Wait without removing it first: its number must not be used by another
     * program while face_stop() could still end it. */
    siginfo_t info;
    while (waitid(P_PID, (id_t)child, &info, WEXITED | WNOWAIT) < 0)
        if (errno != EINTR)
            break;
    set_current(0);
    while (waitpid(child, &status, 0) < 0)
        if (errno != EINTR)
            return -1;
    return !extra && WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

/* enc-face from the folder that enc is in, never one from PATH. */
static int run_helper(const char *what, const void *in, size_t in_len,
                      void *out, size_t size, size_t *got, int loud)
{
    char exe[PATH_MAX_LEN];
    ssize_t n = readlink("/proc/self/exe", exe, sizeof exe - 16);
    if (n <= 0)
        return -1;
    exe[n] = '\0';
    char *slash = strrchr(exe, '/');
    if (slash == NULL)
        return -1;
    strcpy(slash + 1, "enc-face");
    char command[16];
    snprintf(command, sizeof command, "%s", what);
    char *const argv[] = {exe, command, NULL};
    return run(argv, in, in_len, out, size, got, loud);
}

static const char *helper_problem(int code)
{
    switch (code) {
    case FACE_NO_MATCH:
        return "no matching face that blinked";
    case FACE_NO_CAMERA:
        return "the camera does not work, or another program is using it";
    case FACE_NO_MODELS:
        return "the face models are missing, run 'make install-face' again";
    case 127: /* there is no enc-face */
        return "face unlock is not installed, see 'make face' in the README";
    default:
        return "enc-face failed";
    }
}

/* systemd-creds encrypts with a key that only root can read and, if there is
 * one, the TPM chip. Only this user on this computer can decrypt it. */
static int seal(secret *s, unsigned char *out, size_t *len)
{
    char *const argv[] = {"systemd-creds", "encrypt", "--user",
                          "--name=enc-face", "-", "-", NULL};
    return run(argv, s, sizeof *s, out, SEALED_MAX, len, 1) == 0 && *len > 0
               ? 0 : -1;
}

/* Read and decrypt <vault>.face. The caller wipes s. */
static int load(const char *path, secret *s)
{
    char *const argv[] = {"systemd-creds", "decrypt", "--user",
                          "--name=enc-face", "-", "-", NULL};
    char file[PATH_MAX_LEN];
    unsigned char *data;
    size_t len, got = 0;
    if (face_path(file, path) != 0 ||
        file_read(file, SEALED_MAX, &data, &len) != ENC_OK)
        return -1;
    int rc = run(argv, data, len, s, sizeof *s, &got, 0);
    free(data);
    return rc == 0 && got == sizeof *s &&
                   memcmp(s->magic, MAGIC, sizeof MAGIC) == 0 ? 0 : -1;
}

/* ---- opening ---- */

enc_status face_open(const char *path, enc_vault **out, const char **why)
{
    secret s;
    char none[1];
    size_t got;
    enc_status st = ENC_ERR_NOTFOUND;
    *out = NULL;
    not_stopped();
    if (load(path, &s) != 0) {
        *why = "the face file cannot be read on this computer";
    } else {
        int popup = popup_face_begin();
        int rc = run_helper("check", s.face, sizeof s.face, none, 0, &got, 0);
        if (rc != FACE_OK) {
            *why = helper_problem(rc);
        } else {
            st = enc_vault_open_key(path, s.id, s.key, out);
            *why = st == ENC_OK ? NULL
                   : st == ENC_ERR_NOTFOUND
                       ? "this vault does not know your face any more, set it "
                         "up again"
                       : enc_strerror(st);
        }
        popup_face_end(popup, st != ENC_OK && was_stopped() ? -1 : st == ENC_OK);
    }
    sodium_memzero(&s, sizeof s);
    return st;
}

/* ---- commands ---- */

/* Lock the vault again without the key in <vault>.face. The other keys that
 * are here stay. */
static enc_status drop_old(const char *path, enc_vault *v, const char *password)
{
    secret old;
    int known = load(path, &old) == 0 && enc_vault_has_key(v, old.id);
    enc_status st = usb_change_password(v, password, known ? old.id : NULL,
                                        NULL);
    sodium_memzero(&old, sizeof old);
    return st;
}

typedef struct {
    secret *s;
    size_t got;
    int code;
} enrolling;

static void run_enroll(void *ctx)
{
    enrolling *e = ctx;
    e->code = run_helper("enroll", NULL, 0, e->s->face, sizeof e->s->face,
                         &e->got, 1);
}

int face_add(const char *path, login *l)
{
    secret s;
    unsigned char sealed[SEALED_MAX];
    char file[PATH_MAX_LEN];
    enc_vault *v = NULL;
    size_t len;
    int rc = 1;

    fputs("Face unlock is a BETA and weaker than your password or a USB key:\n"
          "  - a video of you, and maybe a good photo, can open the vault\n"
          "  - so can any program that runs as you, without the camera\n"
          "It works only on this computer. No picture is stored.\n\n", stderr);
    if (face_path(file, path) != 0)
        return problem("that path is too long");
    if (open_with_password(path, l, &v) != ENC_OK)
        return 1;

    memcpy(s.magic, MAGIC, sizeof MAGIC);
    randombytes_buf(s.id, sizeof s.id);
    randombytes_buf(s.key, sizeof s.key);
    int popup = popup_face_begin();
    enrolling e = {.s = &s};
    fputs("Press q to cancel.\n", stderr);
    not_stopped();
    int stop = loading_run_until(NULL, run_enroll, &e, face_stop);
    if (stop) {
        ask_set_cancelled();
        fputs("Cancelled. Nothing was changed.\n", stderr);
    } else if (e.code != FACE_OK || e.got != sizeof s.face) {
        problem(helper_problem(e.code));
    } else if (seal(&s, sealed, &len) != 0) {
        problem("could not protect the key. This needs systemd 256 or newer.");
    } else {
        enc_status st = ENC_OK;
        if (face_ready(path)) /* a new face replaces the old one */
            st = drop_old(path, v, l->password);
        if (st == ENC_OK)
            st = enc_vault_add_key(v, s.id, s.key);
        if (st == ENC_OK)
            st = enc_vault_save(v);
        if (st == ENC_OK)
            st = file_replace(file, sealed, len);
        rc = st == ENC_OK ? 0 : fail(st);
        if (rc == 0)
            fprintf(stderr, "%s now opens with your face on this computer.\n"
                    "Undo it with: enc face-remove %s\n", path, path);
    }
    popup_face_end(popup, stop ? -1 : rc == 0);
    enc_vault_close(v);
    sodium_memzero(&s, sizeof s);
    return rc;
}

int face_remove(const char *path, login *l)
{
    enc_vault *v = NULL;
    int rc = 1;
    if (!face_ready(path))
        return problem("face unlock is not set up for this vault here");
    /* The password is needed to lock the vault again without the face. */
    if (open_with_password(path, l, &v) == ENC_OK) {
        enc_status st = drop_old(path, v, l->password);
        if (st == ENC_OK)
            st = enc_vault_save(v);
        rc = st == ENC_OK ? 0 : fail(st);
        if (rc == 0) {
            face_forget(path);
            fprintf(stderr, "Your face does not open %s any more.\n", path);
        }
    }
    enc_vault_close(v);
    return rc;
}

enc_status face_change_password(const char *path, enc_vault *v,
                                const char *password)
{
    secret s;
    int known = face_ready(path) && load(path, &s) == 0 &&
                enc_vault_has_key(v, s.id);
    enc_status st = usb_change_password(v, password, known ? s.id : NULL,
                                        known ? s.key : NULL);
    sodium_memzero(&s, sizeof s);
    return st;
}
