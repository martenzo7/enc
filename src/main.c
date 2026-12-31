/* main.c - the enc command-line program. All vault work is in the engine. */
#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <signal.h>
#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>

#include "enc.h"
#include "face.h"
#include "generate.h"
#include "popup.h"
#include "prompt.h"
#include "remote.h"
#include "tui.h"
#include "usb.h"

static int usage(void)
{
    fputs("usage: enc                             open the menus\n"
          "       enc init     <vault>\n"
          "       enc list     <vault>\n"
          "       enc add      <vault> <name>\n"
          "       enc get      <vault> <name>\n"
          "       enc remove   <vault> <name>\n"
          "       enc passwd   <vault>             change the password\n"
          "       enc generate [words]             suggest a strong password\n"
          "\n"
          "Sync with a server (see encd):\n"
          "       enc keygen   <identity>          make this device's key\n"
          "       enc pubkey   <identity>          show that key again\n"
          "       enc trust    <identity> <host> <port>\n"
          "       enc pull     <identity> <vault>  server -> this device\n"
          "       enc push     <identity> <vault>  this device -> server\n"
          "       enc sync     <identity> <vault>  pull, then push\n"
          "\n"
          "Let a USB stick open a vault or identity, as well as the password:\n"
          "       enc usb-add    <vault> <folder of the stick>\n"
          "       enc usb-remove <vault>           only the password again\n"
          "       enc watch    <identity> <vault>  sync whenever the stick is\n"
          "                                        plugged in\n"
          "\n"
          "BETA, weaker than a password: let your face open a vault here:\n"
          "       enc face-add    <vault>\n"
          "       enc face-remove <vault>\n"
          "\n"
          "Show a sign at the top of the screen when a USB key is plugged in:\n"
          "       enc popup on | off               now and at every login\n"
          "       enc popup test                   just show what it looks like\n"
          "\n"
          "The master password comes from ENC_PASSWORD if it is set, then from\n"
          "the USB stick if it is plugged in, then your face if you set that\n"
          "up, otherwise enc asks for it.\n",
          stderr);
    return 2;
}

static int cmd_popup(const char *what)
{
    if (sodium_init() < 0)
        return fail(ENC_ERR_CRYPTO);
    return what == NULL                ? popup_run()
           : strcmp(what, "on") == 0   ? popup_on()
           : strcmp(what, "off") == 0  ? popup_off()
           : strcmp(what, "test") == 0 ? popup_demo()
           /* used by popup_sign() */
           : strcmp(what, "tick") == 0  ? popup_once(1)
           : strcmp(what, "cross") == 0 ? popup_once(0)
           : strcmp(what, "face") == 0  ? popup_face() /* popup_face_begin() */
                                       : usage();
}

static int cmd_init(const char *path)
{
    char password[LINE_SIZE];
    int rc = 1;
    if (get_new_password(password, sizeof password) == 0) {
        enc_vault *v;
        enc_status st =
            enc_vault_create(path, password, strlen(password), &v);
        enc_vault_close(v);
        rc = st == ENC_OK ? 0 : fail(st);
    }
    sodium_memzero(password, sizeof password);
    return rc;
}

static int cmd_generate(const char *arg)
{
    long count = DEFAULT_WORDS;
    char text[GENERATE_SIZE];
    if (arg != NULL) {
        char *end;
        count = strtol(arg, &end, 10);
        if (*arg == '\0' || *end != '\0' || count < 6 || count > MAX_WORDS) {
            fputs("enc: choose from 6 to 32 words\n", stderr);
            return 2;
        }
    }
    if (sodium_init() < 0)
        return fail(ENC_ERR_CRYPTO);
    generate_words(text, (int)count);
    puts(text);
    sodium_memzero(text, sizeof text);
    return 0;
}

static int with_login(int (*run)(const char *, login *), const char *path)
{
    login l = {0};
    int rc = run(path, &l);
    sodium_memzero(&l, sizeof l);
    return rc;
}

static int cmd_trust(const char *path, const char *host, const char *port)
{
    login l = {0};
    int rc = remote_trust(path, host, port, &l);
    sodium_memzero(&l, sizeof l);
    return rc;
}

static int cmd_usb(const char *path, const char *dir)
{
    login l = {0};
    int rc = dir != NULL ? usb_add(path, dir, &l) : usb_remove(path, &l);
    sodium_memzero(&l, sizeof l);
    return rc;
}

static int cmd_list(enc_vault *v, const char *unused)
{
    (void)unused;
    for (size_t i = 0; i < enc_vault_count(v); i++)
        puts(enc_vault_at(v, i)->name);
    return 0;
}

static int cmd_get(enc_vault *v, const char *name)
{
    const enc_entry *e = enc_vault_find(v, name);
    if (e == NULL)
        return fail(ENC_ERR_NOTFOUND);
    if (e->user[0] != '\0')
        fprintf(stderr, "user: %s\n", e->user);
    puts(e->secret); /* alone on stdout, so it can be piped */
    return 0;
}

static int cmd_add(enc_vault *v, const char *name)
{
    if (enc_vault_find(v, name) != NULL) {
        fprintf(stderr, "enc: '%s' already exists, remove it first\n", name);
        return 1;
    }

    char user[LINE_SIZE], secret[LINE_SIZE];
    int rc = 1;
    if (ask("User (can be empty): ", 0, user, sizeof user) == 0 &&
        ask("Secret: ", 1, secret, sizeof secret) == 0) {
        enc_status st = enc_vault_set(v, name, user, secret);
        if (st == ENC_OK)
            st = enc_vault_save(v);
        rc = (st == ENC_OK) ? 0 : fail(st);
    }
    sodium_memzero(user, sizeof user);
    sodium_memzero(secret, sizeof secret);
    return rc;
}

static int cmd_remove(enc_vault *v, const char *name)
{
    enc_status st = enc_vault_remove(v, name);
    if (st == ENC_OK)
        st = enc_vault_save(v);
    return st == ENC_OK ? 0 : fail(st);
}

static int cmd_passwd(enc_vault *v, const char *path)
{
    char password[LINE_SIZE];
    int rc = 1;
    /* Always asked: ENC_PASSWORD is the old one. */
    if (ask_new_password(password, sizeof password) == 0) {
        enc_status st = face_change_password(path, v, password);
        if (st == ENC_OK)
            st = enc_vault_save(v);
        rc = st == ENC_OK ? 0 : fail(st);
        if (rc == 0)
            fputs("Password changed. Older copies of this vault still open "
                  "with the old one.\n", stderr);
    }
    sodium_memzero(password, sizeof password);
    return rc;
}

/* Commands that work on an open vault, and whether they need a name. passwd
 * gets the path of the vault instead. */
static const struct {
    const char *name;
    int needs_entry;
    int (*run)(enc_vault *v, const char *entry);
} COMMANDS[] = {
    {"list", 0, cmd_list},     {"add", 1, cmd_add},
    {"get", 1, cmd_get},       {"remove", 1, cmd_remove},
    {"passwd", 0, cmd_passwd},
};

static int run_on_vault(int argc, char *argv[])
{
    size_t i = 0, n = sizeof COMMANDS / sizeof COMMANDS[0];
    while (i < n && strcmp(argv[1], COMMANDS[i].name) != 0)
        i++;
    if (i == n || argc != 3 + COMMANDS[i].needs_entry)
        return usage();

    login l = {0};
    enc_vault *v = NULL;
    int rc = 1;
    int passwd = COMMANDS[i].run == cmd_passwd;
    enc_status st = passwd ? open_vault_no_face(argv[2], &l, &v)
                           : open_vault(argv[2], &l, &v);
    sodium_memzero(&l, sizeof l);
    if (st == ENC_OK)
        rc = COMMANDS[i].run(v, passwd ? argv[2] : argc > 3 ? argv[3] : NULL);
    enc_vault_close(v);
    return rc;
}

int main(int argc, char *argv[])
{
    /* If we crash, do not write our memory (with secrets) to disk. */
    const struct rlimit none = {0, 0};
    setrlimit(RLIMIT_CORE, &none);
    signal(SIGPIPE, SIG_IGN); /* a lost connection becomes a normal error */

    const char *cmd = argc > 1 ? argv[1] : "";
    int rc;
    if (argc < 2 && tui_possible())
        rc = tui_run();
    else if (strcmp(cmd, "popup") == 0 && argc <= 3)
        rc = cmd_popup(argc == 3 ? argv[2] : NULL);
    else if (strcmp(cmd, "generate") == 0 && argc <= 3)
        rc = cmd_generate(argc == 3 ? argv[2] : NULL);
    else if (strcmp(cmd, "init") == 0 && argc == 3)
        rc = cmd_init(argv[2]);
    else if (strcmp(cmd, "keygen") == 0 && argc == 3)
        rc = with_login(remote_keygen, argv[2]);
    else if (strcmp(cmd, "pubkey") == 0 && argc == 3)
        rc = with_login(remote_pubkey, argv[2]);
    else if (strcmp(cmd, "trust") == 0 && argc == 5)
        rc = cmd_trust(argv[2], argv[3], argv[4]);
    else if (strcmp(cmd, "pull") == 0 && argc == 4)
        rc = remote_pull(argv[2], argv[3]);
    else if (strcmp(cmd, "push") == 0 && argc == 4)
        rc = remote_push(argv[2], argv[3]);
    else if (strcmp(cmd, "sync") == 0 && argc == 4)
        rc = remote_sync(argv[2], argv[3]);
    else if (strcmp(cmd, "watch") == 0 && argc == 4)
        rc = remote_watch(argv[2], argv[3]);
    else if (strcmp(cmd, "usb-add") == 0 && argc == 4)
        rc = cmd_usb(argv[2], argv[3]);
    else if (strcmp(cmd, "usb-remove") == 0 && argc == 3)
        rc = cmd_usb(argv[2], NULL);
    else if (strcmp(cmd, "face-add") == 0 && argc == 3)
        rc = with_login(face_add, argv[2]);
    else if (strcmp(cmd, "face-remove") == 0 && argc == 3)
        rc = with_login(face_remove, argv[2]);
    else if (argc >= 3)
        rc = run_on_vault(argc, argv);
    else
        rc = usage();

    if (fflush(stdout) != 0) {
        perror("enc: output");
        rc = 1;
    }
    return rc;
}
