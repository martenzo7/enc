/* remote.h - the enc commands that talk to a server. Each returns an exit
 * code and prints its own messages. */
#ifndef ENC_REMOTE_H
#define ENC_REMOTE_H

#include "prompt.h"

/* These keep the password in l, so several steps ask for it only once. */
int remote_keygen(const char *identity, login *l);
int remote_pubkey(const char *identity, login *l); /* shows it again */
int remote_trust(const char *identity, const char *host, const char *port,
                 login *l);

int remote_pull(const char *identity, const char *vault);
int remote_push(const char *identity, const char *vault);
int remote_sync(const char *identity, const char *vault);

/* Sync each time the USB key is plugged in. Runs until it is stopped. */
int remote_watch(const char *identity, const char *vault);

#endif
