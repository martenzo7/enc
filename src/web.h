/* web.h - "encd serve --web": the users' vaults as a page in the browser.
 *
 * Every user logs in with their user name and opens the vault stored on the
 * server. The passwords are typed into a page from the server and the vaults
 * are opened there, so whoever controls the server can read what its users
 * open. */
#ifndef ENC_WEB_H
#define ENC_WEB_H

/* origin is the public address, such as "https://vault.example.com", or NULL.
 * Does not return. */
int web_serve(int listener, int port, const char *origin);

#endif
