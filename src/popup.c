#define _GNU_SOURCE /* ppoll, M_PI */

#include "popup.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "files.h"
#include "sound.h"
#include "usb.h"
#include "x11.h"

#define QUIET_MS   2000 /* no second sign so soon after one */
#define VERDICT_MS 1460 /* when the tick or cross, and its sound, starts */

/* ---- drawing ----
 *
 * Every shape is a function that tells how far a point is from its edge, less
 * than 0 inside. The colour of a pixel follows from that distance, and half a
 * pixel around the edge is mixed to make it smooth. */

typedef struct {
    float r, g, b;
} rgb;

static float clamp(float v)
{
    return v < 0 ? 0 : v > 1 ? 1 : v;
}

static float mix(float a, float b, float t)
{
    return a + (b - a) * t;
}

/* 0 before a, 1 after b, and a soft start and stop between. */
static float ease(float ms, float a, float b)
{
    float t = clamp((ms - a) / (b - a));
    return t * t * (3 - 2 * t);
}

/* The same, but it swings a little too far first. */
static float spring(float ms, float a, float b)
{
    float t = clamp((ms - a) / (b - a)) - 1;
    return 1 + 2.4f * t * t * t + 1.4f * t * t;
}

static float round_box(float x, float y, float w, float h, float radius)
{
    float dx = fabsf(x) - w / 2 + radius, dy = fabsf(y) - h / 2 + radius;
    float ox = dx > 0 ? dx : 0, oy = dy > 0 ? dy : 0;
    float in = dx > dy ? dx : dy;
    return sqrtf(ox * ox + oy * oy) + (in < 0 ? in : 0) - radius;
}

/* A line with round ends from a to b, of which only the first part is drawn. */
static float line(float x, float y, float ax, float ay, float bx, float by,
                  float part, float thick)
{
    if (part <= 0)
        return 1e6f;
    float vx = (bx - ax) * part, vy = (by - ay) * part;
    float t = clamp(((x - ax) * vx + (y - ay) * vy) / (vx * vx + vy * vy));
    return hypotf(x - ax - vx * t, y - ay - vy * t) - thick / 2;
}

/* The ring around the sign: a piece of it that turns, or all of it. */
static float ring(float x, float y, float radius, float turn, float part,
                  float thick)
{
    float half = (float)M_PI * part;
    float angle = atan2f(y, x) - turn;
    angle -= 2 * (float)M_PI * roundf(angle / (2 * (float)M_PI));
    if (fabsf(angle) <= half)
        return fabsf(hypotf(x, y) - radius) - thick / 2;
    float end = turn + (angle > 0 ? half : -half);
    return hypotf(x - radius * cosf(end), y - radius * sinf(end)) - thick / 2;
}

static void paint(rgb *c, rgb with, float amount)
{
    c->r = mix(c->r, with.r, amount);
    c->g = mix(c->g, with.g, amount);
    c->b = mix(c->b, with.b, amount);
}

/* The USB stick. */
static void paint_stick(rgb *c, rgb color, float x, float y, float scale,
                        float amount)
{
    float body = fabsf(round_box(x, y - 8, 30, 36, 6)) - 1.8f;
    float metal = fabsf(round_box(x, y + 17, 19, 15, 2)) - 1.8f;
    float holes = fminf(round_box(x + 4, y + 17, 3, 4, 1),
                        round_box(x - 4, y + 17, 3, 4, 1));
    float d = fminf(fminf(body, metal), holes);
    paint(c, color, amount * clamp(.5f - d * scale));
}

/* A smiling face, drawn with the same lines as the stick. shut is 1 when its
 * eyes are closed. */
static void paint_face(rgb *c, rgb color, float x, float y, float scale,
                       float shut, float amount)
{
    float head = fabsf(hypotf(x, y) - 31) - 1.8f;
    float eye = round_box(fabsf(x) - 11, y + 7, mix(6, 11, shut),
                          mix(11, 3.2f, shut), mix(3, 1.6f, shut));
    /* the lower part of a circle */
    float mouth = ring(x, y - 1, 16, (float)M_PI / 2, .36f, 3.6f);
    float d = fminf(fminf(head, eye), mouth);
    paint(c, color, amount * clamp(.5f - d * scale));
}

/* Where the show is, and how far the ring turned and the eyes closed. */
typedef struct {
    float ms, turn, shut;
    int face; /* a face instead of the USB stick */
} moment;

static void draw(uint32_t *pixels, int width, int height, float scale,
                 moment at, int trusted)
{
    const float ms = at.ms, turn = at.turn;
    static const rgb black = {0.02f, 0.02f, 0.04f}, violet = {.71f, .61f, 1},
                     ice = {.56f, .88f, 1}, green = {.25f, .87f, .53f},
                     red = {1, .33f, .42f};
    const rgb verdict = trusted ? green : red;

    /* A small capsule drops in, opens up, and leaves the same way. */
    float leave = ease(ms, 2450, 2700);
    float open = spring(ms, 260, 640) * (1 - leave);
    float w = mix(104, 148, open), h = mix(34, 148, open);
    float radius = mix(17, 44, clamp(open));
    float top = mix(-44, 12, spring(ms, 0, 380)) -
                60 * ease(ms, 2660, POPUP_MS - 40.0f);
    float shake = trusted ? 0
                          : 9 * sinf((ms - 1500) / 34) * ease(ms, 1500, 1540) *
                                (1 - ease(ms, 1560, 1980));

    float content = ease(ms, 420, 640) * (1 - ease(ms, 2380, 2520));
    float known = ease(ms, 1400, 1560); /* from checking to the verdict */
    float draw = ease(ms, VERDICT_MS, VERDICT_MS + 340);
    float pop = 1 + .07f * sinf((float)M_PI * clamp((ms - 1500) / 320));
    float part = mix(.28f, 1, known);

    for (int py = 0; py < height; py++) {
        for (int px = 0; px < width; px++) {
            float x = ((float)px + .5f - (float)width / 2) / scale - shake;
            float y = ((float)py + .5f) / scale - top - h / 2;
            float edge = round_box(x, y, w, h, radius) * scale;
            float alpha = clamp(.5f - edge);
            uint32_t *out = &pixels[(size_t)py * (size_t)width + (size_t)px];
            if (alpha <= 0) {
                *out = 0;
                continue;
            }
            rgb c = black;
            if (content > 0) {
                /* the ring: violet at the top to ice at the bottom */
                float sx = x / pop, sy = y / pop;
                rgb color = {mix(violet.r, ice.r, clamp(.5f + y / 100)),
                             mix(violet.g, ice.g, clamp(.5f + y / 100)),
                             mix(violet.b, ice.b, clamp(.5f + y / 100))};
                paint(&color, verdict, known);
                float d = ring(sx, sy, 50, turn, part, 5);
                paint(&c, color, content * clamp(.5f - d * scale));

                /* what is being checked */
                float checking = content * (1 - ease(ms, 1360, 1460));
                if (at.face)
                    paint_face(&c, color, x, y, scale, at.shut, checking);
                else
                    paint_stick(&c, color, x, y, scale, checking);

                /* the verdict, drawn like with a pen */
                if (trusted) {
                    float first = clamp(draw * 3);
                    float second = clamp(draw * 1.5f - .5f);
                    d = fminf(line(sx, sy, -21, 2, -6, 17, first, 7.5f),
                              line(sx, sy, -6, 17, 23, -16, second, 7.5f));
                } else {
                    float first = clamp(draw * 2), second = clamp(draw * 2 - 1);
                    d = fminf(line(sx, sy, -17, -17, 17, 17, first, 7.5f),
                              line(sx, sy, 17, -17, -17, 17, second, 7.5f));
                }
                paint(&c, verdict, content * clamp(.5f - d * scale));
            }
            /* a faint edge, to be seen on a black background */
            paint(&c, (rgb){1, 1, 1}, .16f * clamp(1.5f - fabsf(edge + 1)));
            uint32_t a = (uint32_t)(alpha * 255 + .5f);
            uint32_t r = (uint32_t)(c.r * alpha * 255 + .5f);
            uint32_t g = (uint32_t)(c.g * alpha * 255 + .5f);
            uint32_t b = (uint32_t)(c.b * alpha * 255 + .5f);
            *out = a << 24 | r << 16 | g << 8 | b;
        }
    }
}

void popup_draw(uint32_t *pixels, int width, int height, float scale, float ms,
                int trusted)
{
    draw(pixels, width, height, scale, (moment){.ms = ms, .turn = ms / 1000 * 7},
         trusted);
}

void popup_draw_face(uint32_t *pixels, int width, int height, float scale,
                     float ms, float looking, int trusted)
{
    /* It blinks slowly every two seconds, to show what the user has to do. */
    float t = fmodf(looking, 2000);
    float shut = ease(t, 1000, 1140) * (1 - ease(t, 1450, 1620));
    draw(pixels, width, height, scale,
         (moment){.ms = ms, .turn = (ms + looking) / 1000 * 5, .shut = shut,
                  .face = 1}, trusted);
}

static double now_ms(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec * 1000 + (double)t.tv_nsec / 1e6;
}

static void sleep_ms(double ms)
{
    if (ms > 0)
        nanosleep(&(struct timespec){.tv_sec = (time_t)(ms / 1000),
                                     .tv_nsec = (long)(ms * 1e6) % 1000000000},
                  NULL);
}

/* The locked file of the popup that runs (see open_lock) also says when its
 * last sign started, so that others can keep in step with it. */
static int lock_file = -1;

/* Returns -1 if the desktop is gone. */
static int play(x11 *x, int trusted)
{
    float scale = x11_scale(x);
    int w = (int)(POPUP_WIDTH * scale), h = (int)(POPUP_HEIGHT * scale);
    uint32_t *pixels = calloc((size_t)w * (size_t)h, sizeof *pixels);
    if (pixels == NULL)
        return 0;
    int rc = x11_window(x, w, h);
    if (rc == 0)
        sound_play(trusted, VERDICT_MS);
    double start = now_ms(), at = 0;
    if (lock_file >= 0)
        (void)!pwrite(lock_file, &start, sizeof start, 0);
    while (rc == 0 && at < POPUP_MS) {
        popup_draw(pixels, w, h, scale, (float)at, trusted);
        rc = x11_show(x, pixels);
        double next = at + 1000.0 / 60;
        sleep_ms(next - (now_ms() - start));
        at = now_ms() - start;
    }
    if (rc == 0)
        rc = x11_window_close(x);
    free(pixels);
    return rc;
}

/* ---- waiting for sticks ---- */

#define MAX_USERS 256

static const char *server_dir; /* encd: its users' vaults count too */

/* Add the files users/<name>/vault of a server. */
static size_t add_users(const char **paths, size_t n)
{
    static char found[MAX_USERS][PATH_SIZE];
    char users[PATH_SIZE - 300];
    struct dirent *e;
    int len = snprintf(users, sizeof users, "%s/users", server_dir);
    DIR *d = len > 0 && (size_t)len < sizeof users ? opendir(users) : NULL;
    if (d == NULL)
        return n;
    for (size_t i = 0; i < MAX_USERS && (e = readdir(d)) != NULL;) {
        if (e->d_name[0] == '.')
            continue;
        snprintf(found[i], PATH_SIZE, "%s/%s/vault", users, e->d_name);
        paths[n++] = found[i++];
    }
    closedir(d);
    return n;
}

static size_t look(usb_seen *seen)
{
    const char *paths[MAX_FILES + MAX_USERS];
    int n = find_files(".vault"); /* new ones may have been added */
    n = n < MAX_FILES ? files_add(".id", n) : n;
    for (int i = 0; i < n; i++)
        paths[i] = files[i];
    size_t count = (size_t)n;
    if (server_dir != NULL)
        count = add_users(paths, count);
    return usb_look(seen, USB_MAX_STICKS, paths, count);
}

static int is_new(const usb_seen *s, const usb_seen *before, size_t n)
{
    for (size_t i = 0; i < n; i++)
        if (strcmp(s->dir, before[i].dir) == 0)
            return 0;
    return 1;
}

/* One at a time: this file is locked while we run. */
static int open_lock(void)
{
    char path[PATH_SIZE];
    if (snprintf(path, sizeof path, "%s/popup.lock", data_dir) >=
        (int)sizeof path)
        return -1;
    return open(path, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
}

/* The process that shows the signs, or 0. The kernel knows who has the lock,
 * so this is never some other program that got an old number. */
static pid_t running(void)
{
    int fd = open_lock();
    struct flock l = {.l_type = F_WRLCK, .l_whence = SEEK_SET};
    pid_t pid = fd >= 0 && fcntl(fd, F_GETLK, &l) == 0 && l.l_type != F_UNLCK
                    ? l.l_pid : 0;
    if (fd >= 0)
        close(fd);
    return pid;
}

static int prepare(void)
{
    if (files_init() == 0)
        return 0;
    perror("enc: cannot make the ~/.local/share/enc folder");
    return 1;
}

/* popup_show() sends these signals. They only arrive while we wait. */
#define SHOW_TICK  SIGUSR1
#define SHOW_CROSS SIGUSR2
static volatile sig_atomic_t asked; /* the last one, or 0 */

static void on_signal(int number)
{
    asked = number;
}

/* Wait for a stick to come or go, a signal, or a few seconds. Returns -1 when
 * the desktop is gone. */
static int wait_for_news(int mounts, x11 *x, const sigset_t *awake)
{
    struct pollfd p[2] = {{.fd = mounts, .events = POLLPRI},
                          {.fd = x11_fd(x), .events = POLLIN}};
    const struct timespec limit = {.tv_sec = 3};
    if (ppoll(p, 2, &limit, awake) > 0 && p[1].revents != 0)
        return x11_drain(x);
    return 0;
}

/* ready: a file to write one byte to when everything works, or -1. */
static int wait_for_sticks(int ready)
{
    /* Before we have the lock, because then the signals may come. */
    struct sigaction act = {.sa_handler = on_signal};
    sigset_t show, awake;
    sigemptyset(&show);
    sigaddset(&show, SHOW_TICK);
    sigaddset(&show, SHOW_CROSS);
    sigprocmask(SIG_BLOCK, &show, &awake);
    sigaction(SHOW_TICK, &act, NULL);
    sigaction(SHOW_CROSS, &act, NULL);

    int lock = open_lock();
    struct flock l = {.l_type = F_WRLCK, .l_whence = SEEK_SET};
    if (lock < 0 || fcntl(lock, F_SETLK, &l) != 0) {
        fputs("enc: the popup is already running\n", stderr);
        return 1;
    }
    lock_file = lock;
    (void)!ftruncate(lock, 0); /* what an earlier one wrote */
    x11 *x = x11_open();
    if (x == NULL)
        return 1;
    if (chdir(data_dir) != 0) /* do not keep a stick busy */
        return 1;
    if (ready >= 0) {
        (void)!write(ready, "", 1);
        close(ready);
        /* problems were printed until here; now let go of the terminal */
        dup2(STDOUT_FILENO, STDERR_FILENO);
    }

    static usb_seen before[USB_MAX_STICKS], seen[USB_MAX_STICKS];
    size_t known = look(before); /* nothing happens for these */
    double last = -1e9;          /* when a sign was shown */
    for (;;) {
        int fd = usb_watch_open();
        size_t n = look(seen);
        for (size_t i = 0; i < n; i++) {
            if (!is_new(&seen[i], before, known))
                continue;
            if (!seen[i].trusted) { /* it may just be being set up */
                sleep_ms(500);
                static usb_seen again[USB_MAX_STICKS];
                size_t m = look(again);
                for (size_t j = 0; j < m; j++)
                    if (strcmp(again[j].dir, seen[i].dir) == 0)
                        seen[i].trusted = again[j].trusted;
            }
            fprintf(stderr, "USB key: %s\n",
                    seen[i].trusted ? "trusted" : "not trusted");
            if (play(x, seen[i].trusted) != 0)
                return 0;
            last = now_ms();
        }
        memcpy(before, seen, sizeof before);
        known = n;

        asked = 0;
        int gone = wait_for_news(fd, x, &awake) != 0;
        if (fd >= 0)
            close(fd);
        /* Plugging in a key also logs in on the page: one sign is enough. */
        if (!gone && asked != 0 && now_ms() - last > QUIET_MS) {
            gone = play(x, asked == SHOW_TICK) != 0;
            last = now_ms();
        }
        if (gone)
            return 0; /* logged out */
    }
}

void popup_serve(const char *dir)
{
    int null = open("/dev/null", O_RDWR | O_CLOEXEC);
    if (null < 0 || dup2(null, STDIN_FILENO) < 0 ||
        dup2(null, STDOUT_FILENO) < 0 || dup2(null, STDERR_FILENO) < 0)
        return;
    server_dir = dir;
    if (files_init() == 0)
        wait_for_sticks(-1);
}

/* Returns -1 if no popup is running, else like popup_show(). */
static int tell_running(int trusted)
{
    double start = 0;
    pid_t pid = files_init() == 0 ? running() : 0;
    if (pid <= 0 || kill(pid, trusted ? SHOW_TICK : SHOW_CROSS) != 0)
        return -1;
    int fd = open_lock();
    if (fd < 0 || pread(fd, &start, sizeof start, 0) != sizeof start)
        start = -1e9;
    if (fd >= 0)
        close(fd);
    double since = now_ms() - start;
    if (since < 0 || since > POPUP_MS + QUIET_MS)
        return VERDICT_MS; /* it starts now, because of our signal */
    return since < VERDICT_MS ? (int)(VERDICT_MS - since) : 0;
}

int popup_show(int trusted)
{
    int ms = tell_running(trusted);
    return ms > 0 ? ms : 0;
}

int popup_sign(int trusted)
{
    int ms = tell_running(trusted);
    if (ms >= 0)
        return ms;
    if (getenv("DISPLAY") == NULL)
        return 0;
    pid_t pid = fork();
    if (pid == 0) {
        if (fork() != 0) /* so that nobody has to wait for it */
            _exit(0);
        setsid();
        int null = open("/dev/null", O_RDWR);
        if (null >= 0 && dup2(null, STDIN_FILENO) >= 0 &&
            dup2(null, STDOUT_FILENO) >= 0 && dup2(null, STDERR_FILENO) >= 0)
            /* A new program, because this one has a copy of the open vault. */
            execl("/proc/self/exe", "enc", "popup", trusted ? "tick" : "cross",
                  (char *)NULL);
        _exit(1);
    }
    if (pid > 0)
        waitpid(pid, NULL, 0);
    return VERDICT_MS;
}

int popup_once(int trusted)
{
    /* With the lock, a second sign at the same moment is only a signal, and
     * that is ignored. */
    signal(SHOW_TICK, SIG_IGN);
    signal(SHOW_CROSS, SIG_IGN);
    int lock = prepare() == 0 ? open_lock() : -1;
    struct flock l = {.l_type = F_WRLCK, .l_whence = SEEK_SET};
    if (lock < 0 || fcntl(lock, F_SETLK, &l) != 0)
        return 1;
    lock_file = lock;
    (void)!ftruncate(lock, 0); /* what an earlier one wrote */
    x11 *x = x11_open();
    if (x == NULL)
        return 1;
    int rc = play(x, trusted) != 0;
    x11_close(x);
    return rc;
}

/* ---- face unlock ----
 *
 * The popup is a program of its own, so that it can go on after enc has ended.
 * It reads one byte from a pipe: whether the vault was opened. */

int popup_face_begin(void)
{
    int p[2];
    if (getenv("DISPLAY") == NULL || pipe2(p, O_CLOEXEC) != 0)
        return -1;
    pid_t pid = fork();
    if (pid == 0) {
        if (fork() != 0) /* so that nobody has to wait for it */
            _exit(0);
        setsid();
        int null = open("/dev/null", O_RDWR);
        if (null >= 0 && dup2(p[0], STDIN_FILENO) >= 0 &&
            dup2(null, STDOUT_FILENO) >= 0 && dup2(null, STDERR_FILENO) >= 0)
            execl("/proc/self/exe", "enc", "popup", "face", (char *)NULL);
        _exit(1);
    }
    close(p[0]);
    if (pid > 0) {
        waitpid(pid, NULL, 0);
        return p[1];
    }
    close(p[1]);
    return -1;
}

void popup_face_end(int popup, int opened)
{
    if (popup < 0)
        return;
    if (opened >= 0)
        (void)!write(popup, opened ? "y" : "n", 1);
    close(popup);
}

int popup_face(void)
{
    x11 *x = x11_open();
    if (x == NULL)
        return 1;
    float scale = x11_scale(x);
    int w = (int)(POPUP_WIDTH * scale), h = (int)(POPUP_HEIGHT * scale);
    uint32_t *pixels = calloc((size_t)w * (size_t)h, sizeof *pixels);
    int rc = pixels != NULL ? x11_window(x, w, h) : -1;
    double start = now_ms(), at = 0, answered = 0; /* 0: not yet */
    int opened = 0;
    while (rc == 0) {
        struct pollfd p = {.fd = STDIN_FILENO, .events = POLLIN};
        /* not before the popup has opened up */
        if (answered <= 0 && at >= POPUP_FACE_WAIT && poll(&p, 1, 0) > 0) {
            char c;
            if (read(STDIN_FILENO, &c, 1) != 1)
                break; /* enc was stopped */
            opened = c == 'y';
            answered = at;
            sound_play(opened, VERDICT_MS - POPUP_FACE_GO);
        }
        double looking = answered > 0 ? answered : at;
        looking = looking > POPUP_FACE_WAIT ? looking - POPUP_FACE_WAIT : 0;
        double ms = answered > 0           ? POPUP_FACE_GO + at - answered
                    : at < POPUP_FACE_WAIT ? at
                                           : POPUP_FACE_WAIT;
        if (ms >= POPUP_MS)
            break;
        popup_draw_face(pixels, w, h, scale, (float)ms, (float)looking, opened);
        rc = x11_show(x, pixels);
        /* fewer pictures while waiting: the camera program is busy */
        double next = at + 1000.0 / (ms == POPUP_FACE_WAIT ? 30 : 60);
        sleep_ms(next - (now_ms() - start));
        at = now_ms() - start;
    }
    if (rc == 0)
        rc = x11_window_close(x);
    free(pixels);
    x11_close(x);
    return rc != 0;
}

int popup_run(void)
{
    if (prepare() != 0)
        return 1;
    fputs("Plug in a USB key. Stop with Ctrl+C.\n", stderr);
    return wait_for_sticks(-1);
}

int popup_demo(void)
{
    x11 *x = x11_open();
    if (x == NULL)
        return 1;
    int rc = play(x, 1) != 0 || play(x, 0) != 0;
    x11_close(x);
    return rc;
}

/* ---- turning it on and off ---- */

/* Desktops start the programs that have a file in ~/.config/autostart. */
static int autostart_path(char *out, size_t size, int make)
{
    const char *config = getenv("XDG_CONFIG_HOME"), *home = getenv("HOME");
    char dir[PATH_SIZE];
    int n;
    if (config != NULL && config[0] == '/')
        n = snprintf(dir, sizeof dir, "%s", config);
    else if (home != NULL && home[0] == '/')
        n = snprintf(dir, sizeof dir, "%s/.config", home);
    else
        return -1;
    if (n < 0 || (size_t)n + 32 > sizeof dir)
        return -1;
    if (make && mkdir(dir, 0700) != 0 && errno != EEXIST)
        return -1;
    strcat(dir, "/autostart");
    if (make && mkdir(dir, 0700) != 0 && errno != EEXIST)
        return -1;
    n = snprintf(out, size, "%s/enc-popup.desktop", dir);
    return n > 0 && (size_t)n < size ? 0 : -1;
}

static int write_autostart(const char *path)
{
    char program[PATH_SIZE];
    ssize_t len = readlink("/proc/self/exe", program, sizeof program - 1);
    if (len <= 0)
        return -1;
    program[len] = '\0';
    for (const char *p = program; *p != '\0'; p++)
        if ((unsigned char)*p < ' ') /* would start a new setting */
            return -1;
    FILE *f = fopen(path, "we");
    if (f == NULL)
        return -1;
    fputs("[Desktop Entry]\nType=Application\nName=enc USB popup\n"
          "Comment=Shows a sign when a USB key is plugged in\nExec=\"", f);
    for (const char *p = program; *p != '\0'; p++) {
        if (*p == '%')
            fputc('%', f);
        else if (*p == '\\')
            fputs("\\\\\\", f); /* escaped once as text, once as a command */
        else if (*p == '"' || *p == '`' || *p == '$')
            fputs("\\\\", f);
        fputc(*p, f);
    }
    fputs("\" popup\nTerminal=false\nNoDisplay=true\n", f);
    return fclose(f) == 0 ? 0 : -1;
}

int popup_is_on(void)
{
    char path[PATH_SIZE];
    return autostart_path(path, sizeof path, 0) == 0 && access(path, F_OK) == 0;
}

/* Also when it works: the running one may be an older version, or belong to
 * encd and end with it. */
static int stop_running(void)
{
    pid_t pid = running();
    if (pid > 0 && kill(pid, SIGTERM) != 0) {
        perror("enc: cannot stop the popup");
        return 1;
    }
    for (int i = 0; i < 100 && running() != 0; i++)
        sleep_ms(20);
    return 0;
}

int popup_on(void)
{
    char path[PATH_SIZE], ok;
    int p[2];
    if (prepare() != 0 || stop_running() != 0)
        return 1;
    if (pipe(p) != 0) {
        perror("enc: pipe");
        return 1;
    }
    fflush(NULL);
    pid_t pid = fork();
    if (pid == 0) {
        close(p[0]);
        fcntl(p[1], F_SETFD, FD_CLOEXEC);
        setsid(); /* keep running when the terminal is closed */
        if (fork() != 0)
            _exit(0);
        int null = open("/dev/null", O_RDWR);
        if (null < 0 || dup2(null, STDIN_FILENO) < 0 ||
            dup2(null, STDOUT_FILENO) < 0)
            _exit(1);
        _exit(wait_for_sticks(p[1]));
    }
    close(p[1]);
    if (pid > 0)
        waitpid(pid, NULL, 0);
    ssize_t n = pid > 0 ? read(p[0], &ok, 1) : -1;
    close(p[0]);
    if (n != 1) /* it printed why */
        return 1;
    if (autostart_path(path, sizeof path, 1) != 0 ||
        write_autostart(path) != 0) {
        fprintf(stderr, "enc: it works now, but it will not start at the next "
                "login: %s\n", strerror(errno));
        return 1;
    }
    fputs("The popup is on, also after the next login.\n", stderr);
    return 0;
}

int popup_off(void)
{
    char path[PATH_SIZE];
    if (prepare() != 0 || stop_running() != 0)
        return 1;
    if (autostart_path(path, sizeof path, 0) == 0 && unlink(path) != 0 &&
        errno != ENOENT) {
        perror("enc: cannot remove the autostart file");
        return 1;
    }
    fputs("The popup is off.\n", stderr);
    return 0;
}
