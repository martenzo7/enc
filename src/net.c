#define _POSIX_C_SOURCE 200809L

#include "net.h"

#include <errno.h>
#include <sodium.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>

#include "enc.h"

/* Mixed into the handshake, so other versions or protocols cannot connect. */
static const char PROLOGUE[] = "enc-sync/1";

void net_set_timeout(int fd, int seconds)
{
    struct timeval tv = {.tv_sec = seconds};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
}

void net_digest(unsigned char *digest, const unsigned char *data, size_t len)
{
    crypto_generichash(digest, NET_DIGEST, data, len, NULL, 0);
}

/* ---- frames: a 2-byte big-endian length, then that many bytes ---- */

static int send_all(int fd, const unsigned char *p, size_t len)
{
    while (len > 0) {
        ssize_t n = send(fd, p, len, 0);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return -1;
        p += n;
        len -= (size_t)n;
    }
    return 0;
}

static int recv_all(int fd, unsigned char *p, size_t len)
{
    while (len > 0) {
        ssize_t n = recv(fd, p, len, 0);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            return -1; /* error, timeout, or the peer hung up */
        p += n;
        len -= (size_t)n;
    }
    return 0;
}

/* frame has 2 free bytes at the start for the length. */
static int send_frame(int fd, unsigned char *frame, size_t len)
{
    frame[0] = (unsigned char)(len >> 8);
    frame[1] = (unsigned char)len;
    return send_all(fd, frame, len + 2);
}

/* Every frame has one correct size, so anything else is refused before
 * reading it. */
static int recv_frame(int fd, unsigned char *buf, size_t len)
{
    unsigned char size[2];
    if (recv_all(fd, size, 2) != 0 || ((size_t)size[0] << 8 | size[1]) != len)
        return -1;
    return recv_all(fd, buf, len);
}

/* ---- handshake ---- */

static int run_handshake(net_channel *ch, int fd, noise_handshake *hs)
{
    static const size_t sizes[3] = {
        NOISE_KEY + NOISE_TAG, NOISE_KEY + NOISE_TAG,
        NOISE_KEY + NOISE_TAG + NOISE_TAG};
    unsigned char frame[2 + 64], nothing[1];
    size_t n;

    for (int i = 0; i < 3; i++) {
        if ((i % 2 == 0) == hs->is_client) {
            if (noise_write(hs, nothing, 0, frame + 2, 64, &n) != 0 ||
                send_frame(fd, frame, n) != 0)
                return -1;
        } else {
            if (recv_frame(fd, frame + 2, sizes[i]) != 0 ||
                noise_read(hs, frame + 2, sizes[i], nothing, 0, &n) != 0)
                return -1;
        }
    }
    ch->fd = fd;
    return noise_finish(hs, &ch->send, &ch->recv);
}

int net_client(net_channel *ch, int fd, const unsigned char *own_priv,
               const unsigned char *server_pub, const unsigned char *psk)
{
    noise_handshake hs;
    int rc = noise_client(&hs, own_priv, server_pub, psk, PROLOGUE,
                          sizeof PROLOGUE - 1);
    if (rc == 0)
        rc = run_handshake(ch, fd, &hs);
    sodium_memzero(&hs, sizeof hs);
    return rc;
}

int net_server(net_channel *ch, int fd, const unsigned char *own_priv,
               noise_find_psk find_psk, void *find_ctx)
{
    noise_handshake hs;
    int rc = noise_server(&hs, own_priv, find_psk, find_ctx, PROLOGUE,
                          sizeof PROLOGUE - 1);
    if (rc == 0)
        rc = run_handshake(ch, fd, &hs);
    sodium_memzero(&hs, sizeof hs);
    return rc;
}

/* ---- encrypted records ---- */

static int send_record(net_channel *ch, const unsigned char *data, size_t len)
{
    unsigned char frame[2 + NET_CHUNK + NOISE_TAG];
    if (noise_encrypt(&ch->send, NULL, 0, data, len, frame + 2) != 0)
        return -1;
    return send_frame(ch->fd, frame, len + NOISE_TAG);
}

static int recv_record(net_channel *ch, unsigned char *data, size_t len)
{
    unsigned char buf[NET_CHUNK + NOISE_TAG];
    if (recv_frame(ch->fd, buf, len + NOISE_TAG) != 0)
        return -1;
    return noise_decrypt(&ch->recv, NULL, 0, buf, len + NOISE_TAG, data);
}

int net_send_head(net_channel *ch, int code, const unsigned char *digest,
                  size_t len)
{
    unsigned char head[NET_REQUEST] = {0};
    head[0] = (unsigned char)code;
    if (digest != NULL)
        memcpy(head + 1, digest, NET_DIGEST);
    for (int i = 0; i < 4; i++)
        head[1 + NET_DIGEST + i] = (unsigned char)(len >> (8 * (3 - i)));
    return send_record(ch, head, sizeof head);
}

int net_recv_head(net_channel *ch, int *code, unsigned char *digest,
                  size_t *len)
{
    unsigned char head[NET_REQUEST];
    if (recv_record(ch, head, sizeof head) != 0)
        return -1;
    *code = head[0];
    memcpy(digest, head + 1, NET_DIGEST);
    *len = 0;
    for (int i = 0; i < 4; i++)
        *len = *len << 8 | head[1 + NET_DIGEST + i];
    return *len <= ENC_MAX_FILE ? 0 : -1;
}

int net_send_data(net_channel *ch, const unsigned char *data, size_t len)
{
    while (len > 0) {
        size_t n = len < NET_CHUNK ? len : NET_CHUNK;
        if (send_record(ch, data, n) != 0)
            return -1;
        data += n;
        len -= n;
    }
    return 0;
}

int net_recv_data(net_channel *ch, unsigned char **data, size_t len)
{
    unsigned char *buf = malloc(len ? len : 1);
    if (buf == NULL)
        return -1;
    for (size_t got = 0; got < len;) {
        size_t n = len - got < NET_CHUNK ? len - got : NET_CHUNK;
        if (recv_record(ch, buf + got, n) != 0) {
            free(buf);
            return -1;
        }
        got += n;
    }
    *data = buf;
    return 0;
}
