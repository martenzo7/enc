/* file.h - internal: the only part of the engine that touches the disk.
 * Porting to Windows means writing another version of file.c. */
#ifndef ENC_FILE_H
#define ENC_FILE_H

#include <stddef.h>

#include "enc.h"

/* Read a whole file into a malloc'd buffer. Files over max are refused. */
enc_status file_read(const char *path, size_t max, unsigned char **data,
                     size_t *len);

/* Create a file that must not exist yet. */
enc_status file_create(const char *path, const unsigned char *data, size_t len);

/* Replace a file so that a crash leaves the old or the new version,
 * not half of each. */
enc_status file_replace(const char *path, const unsigned char *data,
                        size_t len);

#endif
