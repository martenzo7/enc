/* generate.h - random passwords. Call sodium_init() first. */
#ifndef ENC_GENERATE_H
#define ENC_GENERATE_H

#define DEFAULT_WORDS 8
#define MAX_WORDS     32
#define GENERATE_SIZE 512 /* room for either kind */

/* Words, easy to remember: for a master password. */
void generate_words(char *out, int count);

/* 24 letters and digits: for a website, stored in the vault. */
void generate_secret(char *out);

#endif
