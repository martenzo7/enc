/* Draws the popup without a screen and checks the pictures.
 * usage: test_popup [folder for pictures] */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "popup.h"

static int checks, failed;

static void check(int ok, const char *what)
{
    checks++;
    if (!ok) {
        failed++;
        printf("FAILED: %s\n", what);
    }
}

typedef struct {
    int visible, green, red, broken;
} counts;

static counts count(const uint32_t *p, int n)
{
    counts c = {0};
    for (int i = 0; i < n; i++) {
        int a = (int)(p[i] >> 24), r = (int)(p[i] >> 16 & 255);
        int g = (int)(p[i] >> 8 & 255), b = (int)(p[i] & 255);
        c.visible += a > 0;
        c.green += g > 180 && r < 100;
        c.red += r > 200 && g < 120;
        c.broken += r > a || g > a || b > a; /* colours include the alpha */
    }
    return c;
}

/* A picture on a grey background, as a PPM file. */
static void save(const char *dir, const char *name, int trusted, int ms,
                 const uint32_t *p, int w, int h)
{
    char path[512];
    snprintf(path, sizeof path, "%s/%s-%d-%04d.ppm", dir, name, trusted, ms);
    FILE *f = fopen(path, "wb");
    if (f == NULL)
        return;
    fprintf(f, "P6 %d %d 255\n", w, h);
    for (int i = 0; i < w * h; i++)
        for (int s = 16; s >= 0; s -= 8)
            fputc((int)((p[i] >> s & 255) + 150 * (255 - (p[i] >> 24)) / 255),
                  f);
    fclose(f);
}

int main(int argc, char *argv[])
{
    static const float SCALES[] = {1, 1.5f, 2};
    for (int s = 0; s < 3; s++) {
        int w = (int)(POPUP_WIDTH * SCALES[s]);
        int h = (int)(POPUP_HEIGHT * SCALES[s]), n = w * h;
        uint32_t *p = malloc((size_t)n * sizeof *p);
        if (p == NULL)
            return 1;
        for (int trusted = 0; trusted < 2; trusted++) {
            int broken = 0, cut = 0;
            for (int ms = 0; ms <= POPUP_MS; ms += 50) {
                popup_draw(p, w, h, SCALES[s], (float)ms, trusted);
                broken += count(p, n).broken;
                for (int y = 0; y < h; y++) /* never touches the sides */
                    cut += p[y * w] != 0 || p[y * w + w - 1] != 0;
                for (int x = 0; x < w; x++)
                    cut += p[(h - 1) * w + x] != 0;
                if (argc > 1 && s == 0 && ms % 100 == 0)
                    save(argv[1], "popup", trusted, ms, p, w, h);
            }
            check(broken == 0, "valid colours");
            check(cut == 0, "stays inside its window");
            popup_draw(p, w, h, SCALES[s], 0, trusted);
            check(count(p, n).visible == 0, "starts above the screen");
            popup_draw(p, w, h, SCALES[s], POPUP_MS, trusted);
            check(count(p, n).visible == 0, "ends above the screen");
            popup_draw(p, w, h, SCALES[s], 1000, trusted);
            counts c = count(p, n);
            check(c.visible > n / 4 && c.green == 0 && c.red == 0,
                  "no verdict while checking");
            popup_draw(p, w, h, SCALES[s], 2100, trusted);
            c = count(p, n);
            check(trusted ? c.green > n / 50 && c.red == 0
                          : c.red > n / 50 && c.green == 0,
                  "the right verdict");

            /* the face: waiting, with its eyes open and closed, then the end */
            int bad = 0;
            for (int t = 0; t <= 4000; t += 50) {
                popup_draw_face(p, w, h, SCALES[s], POPUP_FACE_WAIT, (float)t,
                                trusted);
                c = count(p, n);
                bad += c.broken + c.green + c.red;
                if (argc > 1 && s == 2 && t % 100 == 0)
                    save(argv[1], "face", trusted, t, p, w, h);
            }
            check(bad == 0, "the face shows no verdict while waiting");
            popup_draw_face(p, w, h, SCALES[s], POPUP_FACE_WAIT, 500, trusted);
            uint32_t *open = malloc((size_t)n * sizeof *p);
            if (open == NULL)
                return 1;
            memcpy(open, p, (size_t)n * sizeof *p);
            popup_draw_face(p, w, h, SCALES[s], POPUP_FACE_WAIT, 1300, trusted);
            int left = 0; /* pixels of the eyes, inside the ring */
            for (int y = h * 3 / 10; y < h / 2; y++)
                for (int x = w * 4 / 10; x < w * 6 / 10; x++)
                    left += open[y * w + x] != p[y * w + x];
            check(left > 50, "the face blinks");
            free(open);
            popup_draw_face(p, w, h, SCALES[s], 2100, 3000, trusted);
            c = count(p, n);
            check(trusted ? c.green > n / 50 && c.red == 0
                          : c.red > n / 50 && c.green == 0,
                  "the right verdict after the face");
        }
        free(p);
    }
    printf("popup drawing: %d checks, %d failed\n", checks, failed);
    return failed != 0;
}
