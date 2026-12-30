/* net.h - internal: the encrypted channel shared by enc and encd.
 * PROTOCOL.md describes the bytes. */
#ifndef ENC_NET_H
#define ENC_NET_H

#include <stddef.h>

#include "noise.h"

#define NET_CHUNK   32768 /* most data in one encrypted record */
#define NET_DIGEST  32
#define NET_REQUEST (1 + NET_DIGEST + 4)

enum { OP_GET = 1, OP_PUT = 2 };
enum { REPLY_OK = 0, REPLY_EMPTY = 1, REPLY_CONFLICT = 2, REPLY_ERROR = 3 };

typedef struct {
    int fd;
    noise_cipher send, recv;
} net_channel;

/* These return 0 on success and -1 on failure. */

/* Client side. Fails if the server does not own server_pub. */
int net_client(net_channel *ch, int fd, const unsigned char *own_priv,
               const unsigned char *server_pub, const unsigned char *psk);

/* Server side. On success the client has proven who it is. */
int net_server(net_channel *ch, int fd, const unsigned char *own_priv,
               noise_find_psk find_psk, void *find_ctx);

/* The first record in each direction: a code, a digest and a data length. */
int net_send_head(net_channel *ch, int code, const unsigned char *digest,
                  size_t len);
int net_recv_head(net_channel *ch, int *code, unsigned char *digest,
                  size_t *len);

/* The data that follows. recv allocates it; the caller must free it. */
int net_send_data(net_channel *ch, const unsigned char *data, size_t len);
int net_recv_data(net_channel *ch, unsigned char **data, size_t len);

/* Fingerprint of a vault file. */
void net_digest(unsigned char *digest, const unsigned char *data, size_t len);

/* Give up on a peer that is silent for this long. */
void net_set_timeout(int fd, int seconds);

#endif
