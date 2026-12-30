/* code.h - internal: the connection code an admin gives to a user. It holds
 * the server's public key, the shared secret, and a checksum for typos. */
#ifndef ENC_CODE_H
#define ENC_CODE_H

#define CODE_SIZE 92 /* characters, with the '\0' */

void code_write(char *code, const unsigned char *server_pub,
                const unsigned char *psk);
int code_read(const char *code, unsigned char *server_pub, unsigned char *psk);

#endif
