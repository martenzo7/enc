#include "generate.h"

#include <sodium.h>
#include <string.h>

#include "words.h" /* made from data/wordlist.txt by the Makefile */

/* randombytes_uniform gives every choice the same chance. rand() is
 * predictable, and "random % size" would favour some choices. */

void generate_words(char *out, int count)
{
    for (int i = 0; i < count; i++) {
        const char *word = WORDS[randombytes_uniform(WORD_COUNT)];
        size_t len = strlen(word);
        if (i > 0)
            *out++ = ' ';
        memcpy(out, word, len);
        out += len;
    }
    *out = '\0';
}

void generate_secret(char *out)
{
    /* without 0 O 1 l I, which look alike */
    static const char set[] = "ABCDEFGHJKLMNPQRSTUVWXYZ"
                              "abcdefghijkmnopqrstuvwxyz23456789";
    for (int i = 0; i < 24; i++)
        *out++ = set[randombytes_uniform(sizeof set - 1)];
    *out = '\0';
}
