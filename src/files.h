/* files.h - where the menus and the web page keep vaults and device keys:
 * ~/.local/share/enc. Files in the current folder are found too. */
#ifndef ENC_FILES_H
#define ENC_FILES_H

#define PATH_SIZE 4096
#define MAX_FILES 32

extern char files[MAX_FILES][PATH_SIZE]; /* what the last search found */
extern char data_dir[PATH_SIZE - 300];

int files_init(void); /* make the folder; 0 on success */

/* Search for names ending in suffix. Returns how many there are. */
int find_files(const char *suffix);
int files_add(const char *suffix, int n); /* add more from the data folder */

/* The path for a new file. Fails if the name has other characters than
 * letters, digits, - and _. out has PATH_SIZE bytes. */
int new_file_path(char *out, const char *name, const char *suffix);

#endif
