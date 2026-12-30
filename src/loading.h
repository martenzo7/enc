/* loading.h - an animation while something slow runs. */
#ifndef ENC_LOADING_H
#define ENC_LOADING_H

/* Call work(ctx) and show text with a moving bar until it is done, but at
 * least for min_ms so that it can be seen. If stderr is not a terminal, work is
 * simply called. errno is what work left behind. */
void loading_run(const char *text, int min_ms, void (*work)(void *ctx),
                 void *ctx);

/* Print "ok <text>", only on a terminal. */
void loading_done(const char *text);

#endif
