#define _GNU_SOURCE /* memfd_create, M_PI */

#include "sound.h"

#include <fcntl.h>
#include <math.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#define RATE 44100 /* numbers per second */
#define MS(ms) ((size_t)(ms) * RATE / 1000)

/* Add a note. A bell is a few pure tones, of which the high ones fade first. A
 * buzz is a low tone with its odd multiples, which sounds rough. */
static void note(float *out, size_t count, size_t start, float hz, int bell)
{
    static const float BELL[][3] = {/* times hz, loudness, fading */
                                    {1, .30f, 7}, {2, .10f, 12},
                                    {3.01f, .05f, 20}};
    static const float BUZZ[][3] = {{1, .30f, 0}, {3, .10f, 0}, {5, .05f, 0}};
    const float length = bell ? .7f : .13f;
    for (size_t i = start; i < count; i++) {
        float t = (float)(i - start) / RATE;
        if (t >= length)
            break;
        /* start and stop softly, because a jump is heard as a click */
        float soft = fminf(1, fminf(t / .004f, (length - t) / .02f));
        for (int k = 0; k < 3; k++) {
            const float *p = bell ? BELL[k] : BUZZ[k];
            out[i] += soft * p[1] * expf(-p[2] * t) *
                      sinf(2 * (float)M_PI * hz * p[0] * t);
        }
    }
}

static void put(unsigned char *p, uint32_t v, int bytes) /* low byte first */
{
    for (int i = 0; i < bytes; i++)
        p[i] = (unsigned char)(v >> 8 * i);
}

/* A WAV file that exists only in memory. Returns the open file, or -1. */
static int make_wav(int good, int delay_ms)
{
    size_t start = MS(delay_ms), count = start + MS(900);
    size_t size = 44 + count * 2;
    float *mix = calloc(count, sizeof *mix);
    unsigned char *wav = malloc(size);
    int fd = -1;
    if (mix != NULL && wav != NULL) {
        if (good) {
            note(mix, count, start, 880.0f, 1);            /* A5 */
            note(mix, count, start + MS(110), 1318.5f, 1); /* E6 */
        } else {
            note(mix, count, start, 165.0f, 0);
            note(mix, count, start + MS(190), 131.0f, 0);
        }
        memcpy(wav, "RIFF....WAVEfmt ", 16);
        put(wav + 4, (uint32_t)size - 8, 4);
        put(wav + 16, 16, 4);
        put(wav + 20, 1, 2); /* plain numbers */
        put(wav + 22, 1, 2); /* one channel */
        put(wav + 24, RATE, 4);
        put(wav + 28, RATE * 2, 4);
        put(wav + 32, 2, 2);
        put(wav + 34, 16, 2);
        memcpy(wav + 36, "data", 4);
        put(wav + 40, (uint32_t)count * 2, 4);
        for (size_t i = 0; i < count; i++)
            put(wav + 44 + i * 2,
                (uint32_t)(int32_t)(fmaxf(-1, fminf(1, mix[i])) * 32000), 2);
        fd = memfd_create("enc-sound", MFD_CLOEXEC);
        if (fd >= 0 && (write(fd, wav, size) != (ssize_t)size ||
                        lseek(fd, 0, SEEK_SET) != 0)) {
            close(fd);
            fd = -1;
        }
    }
    free(mix);
    free(wav);
    return fd;
}

/* Try the players of PipeWire, PulseAudio and ALSA until one works. */
static void run_player(int wav)
{
    static const char *const PLAYERS[] = {"pw-play", "paplay", "aplay"};
    int null = open("/dev/null", O_WRONLY | O_CLOEXEC);
    if (null < 0 || dup2(wav, STDIN_FILENO) < 0 ||
        dup2(null, STDOUT_FILENO) < 0 || dup2(null, STDERR_FILENO) < 0)
        return;
    for (int i = 0; i < 3; i++) {
        int status = 1;
        pid_t pid = fork();
        if (pid == 0) {
            alarm(10);
            execlp(PLAYERS[i], PLAYERS[i], "/dev/stdin", (char *)NULL);
            _exit(127);
        }
        if (pid > 0 && waitpid(pid, &status, 0) == pid && status == 0)
            return;
    }
}

void sound_play(int good, int delay_ms)
{
    int wav = make_wav(good, delay_ms);
    if (wav < 0)
        return;
    /* A second fork, so that nobody has to wait for the player. */
    pid_t pid = fork();
    if (pid == 0) {
        if (fork() == 0)
            run_player(wav);
        _exit(0);
    }
    close(wav);
    if (pid > 0)
        waitpid(pid, NULL, 0);
}
