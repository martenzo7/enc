/* tui.c - the menus. Every action is done by the same code as the commands;
 * this file only asks what to do and shows the result.
 *
 * Vaults made here live in ~/.local/share/enc. Vaults in the current folder
 * are offered too. */
#define _POSIX_C_SOURCE 200809L

#include "tui.h"

#include <errno.h>
#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "enc.h"
#include "face.h"
#include "files.h"
#include "generate.h"
#include "popup.h"
#include "prompt.h"
#include "remote.h"
#include "term.h"
#include "usb.h"

#define LOCK_SECONDS (5 * 60) /* close an open vault after 5 idle minutes */

static char message[200]; /* shown once, under the home menu */
static color message_color;

static void say(color c, const char *text)
{
    snprintf(message, sizeof message, "%s", text);
    message_color = c;
}

/* A plain screen for questions, and the end of it. */
static void plain(const char *heading)
{
    ask_start();
    term_plain(heading);
}

static void pause_unless_cancelled(void)
{
    if (ask_cancelled())
        say(C_TEXT, "Cancelled.");
    else
        term_pause();
}

static void report(int rc, const char *success)
{
    if (ask_cancelled())
        say(C_TEXT, "Cancelled.");
    else if (rc == 0)
        say(C_GOOD, success);
    else
        say(C_BAD, "That did not work.");
}

/* ---- menus ---- */

static void draw_logo(void)
{
    static const char *const art[] = {
        "       .-------.",
        "      /  .---.  \\          ___  ____  _____",
        "      |  |   |  |         / _ \\/ __ \\/ ___/",
        "    .-'--'---'--'-.      /  __/ / / / /__",
        "    |     (_)     |      \\___/_/ /_/\\___/",
        "    |     | |     |",
        "    |     '-'     |      your secrets, your keys",
        "    '-------------'",
    };
    for (int i = 0; i < 8; i++) {
        draw_line();
        draw_art(i, art[i]);
    }
}

typedef struct {
    const char *name, *hint;
} item;

/* Show a menu and return the chosen index, or -1 for back. */
static int menu(const char *heading, const item *items, int n, int selected)
{
    for (;;) {
        int rows = draw_rows(), logo = heading == NULL && rows >= n + 15;
        int fit = rows - 7 > 1 ? rows - 7 : 1; /* long lists scroll */
        int first = selected >= fit ? selected - fit + 1 : 0;

        draw_begin();
        if (logo) {
            draw_logo();
        } else {
            draw_line();
            draw_text(C_ACCENT, heading != NULL ? heading : "enc");
        }
        draw_line();
        draw_line();
        draw_rule();
        for (int i = first; i < n && i < first + fit; i++) {
            char row[TERM_WIDTH + 1];
            draw_line();
            if (items[i].hint != NULL) {
                snprintf(row, sizeof row, "  %-24s", items[i].name);
                draw_text(i == selected ? C_SELECTED : C_TEXT, row);
                draw_text(C_DIM, "  ");
                draw_text(C_DIM, items[i].hint);
            } else { /* a file or folder name */
                draw_text(i == selected ? C_SELECTED : C_TEXT, "  ");
                draw_cell(i == selected ? C_SELECTED : C_TEXT, items[i].name,
                          TERM_WIDTH - 2);
            }
        }
        draw_line();
        draw_rule();
        draw_line();
        draw_text(C_DIM, "  up/down move   enter choose   q ");
        draw_text(C_DIM, heading == NULL ? "quit" : "back");
        draw_line();
        if (heading == NULL && message[0] != '\0') {
            draw_text(message_color, "  ");
            draw_data(message_color, message, TERM_WIDTH - 4);
        }
        draw_show();

        int key = term_key(-1);
        if (key == KEY_UP || key == 'k')
            selected = selected > 0 ? selected - 1 : n - 1;
        else if (key == KEY_DOWN || key == 'j')
            selected = selected < n - 1 ? selected + 1 : 0;
        else if (key == KEY_ENTER)
            return selected;
        else if (key == 'q' || key == KEY_ESC || key == 3 ||
                 key == KEY_CLOSED) /* 3 = Ctrl+C */
            return -1;
    }
}

/* ---- files ---- */

/* Choose a file. Returns NULL if there is none or the user went back. */
static const char *pick(const char *heading, const char *suffix)
{
    int n = find_files(suffix);
    if (n <= 1)
        return n == 1 ? files[0] : NULL;
    item items[MAX_FILES];
    for (int i = 0; i < n; i++)
        items[i] = (item){files[i], NULL};
    int i = menu(heading, items, n, 0);
    return i < 0 ? NULL : files[i];
}

/* ---- an open vault ---- */

static const enc_vault *opened; /* the vault that is open now */
static usb_guard guard;
static int by_stick; /* opened with a USB key: unplugging it locks */
static int pulled;   /* that happened */

static int check_stick(void)
{
    if (by_stick && !pulled)
        pulled = usb_pulled(&guard, opened);
    return pulled;
}

/* The next key, or KEY_CLOSED if the vault has to be locked: because its USB
 * key was unplugged, nobody pressed a key for long, or the terminal is gone. */
static int vault_key(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    time_t end = t.tv_sec + LOCK_SECONDS;
    while (t.tv_sec < end) {
        if (check_stick()) {
            say(C_GOOD, "Vault locked: its USB key was unplugged.");
            return KEY_CLOSED;
        }
        int key = term_key(300);
        if (key != KEY_NONE)
            return key;
        clock_gettime(CLOCK_MONOTONIC, &t);
    }
    say(C_GOOD, "Vault locked after 5 minutes without a key press.");
    return KEY_CLOSED;
}

/* Save, or close the vault: never keep showing something that is not stored.
 * Returns 0 if the vault can stay open. */
static int save(enc_vault *v)
{
    enc_status st = enc_vault_save(v);
    if (st == ENC_OK)
        return 0;
    snprintf(message, sizeof message, "Not saved: %s.", enc_strerror(st));
    message_color = C_BAD;
    return -1;
}

static int add_entry(enc_vault *v)
{
    char name[LINE_SIZE], user[LINE_SIZE], secret[LINE_SIZE];
    int rc = 0;
    plain("New entry");
    if (ask("  Name, for example github: ", 0, name, sizeof name) == 0 &&
        name[0] != '\0') {
        if (enc_vault_find(v, name) != NULL) {
            fputs("\n  That name is already used. Delete it first.\n", stderr);
            ask("\n  Press Enter to go back. ", 0, user, sizeof user);
        } else if (ask("  User (can be empty): ", 0, user, sizeof user) == 0 &&
                   ask("  Secret (hidden, empty = make a strong one): ", 1,
                       secret, sizeof secret) == 0) {
            if (secret[0] == '\0')
                generate_secret(secret);
            enc_status st = enc_vault_set(v, name, user, secret);
            if (st == ENC_OK) {
                rc = save(v);
            } else {
                fail(st);
                ask("\n  Press Enter to go back. ", 0, user, sizeof user);
            }
        }
    }
    sodium_memzero(user, sizeof user);
    sodium_memzero(secret, sizeof secret);
    term_raw();
    return rc;
}

/* One entry. Returns 1 if it should be deleted, 0 for back, -1 to lock. */
static int show_entry(const enc_entry *e)
{
    int visible = 0, sure = 0;
    for (;;) {
        draw_begin();
        draw_line();
        draw_data(C_ACCENT, e->name, TERM_WIDTH);
        draw_line();
        draw_line();
        draw_rule();
        draw_line();
        draw_text(C_DIM, "  user    ");
        draw_data(C_TEXT, e->user[0] ? e->user : "-", TERM_WIDTH - 12);
        draw_line();
        draw_text(C_DIM, "  secret  ");
        if (!visible) {
            draw_text(C_TEXT, "************");
        } else {
            /* long secrets take several lines */
            const size_t width = TERM_WIDTH - 12;
            char part[TERM_WIDTH];
            size_t len = strlen(e->secret), at = 0;
            do {
                size_t n = len - at < width ? len - at : width;
                /* do not cut a UTF-8 character in half */
                while (at + n < len && n > 1 &&
                       ((unsigned char)e->secret[at + n] & 0xC0) == 0x80)
                    n--;
                memcpy(part, e->secret + at, n);
                part[n] = '\0';
                if (at > 0) {
                    draw_line();
                    draw_text(C_DIM, "          ");
                }
                draw_data(C_GOOD, part, TERM_WIDTH);
                at += n;
            } while (at < len);
            sodium_memzero(part, sizeof part);
        }
        draw_line();
        draw_rule();
        draw_line();
        if (sure)
            draw_text(C_BAD, "  Delete this for good?   y yes   any other key no");
        else
            draw_text(C_DIM, visible ? "  s hide   d delete   q back"
                                     : "  s show   d delete   q back");
        draw_show();

        int key = vault_key();
        if (key == KEY_CLOSED || key == 3)
            return -1;
        if (key == KEY_RESIZE)
            continue;
        if (sure) {
            if (key == 'y')
                return 1;
            sure = 0;
        } else if (key == 's') {
            visible = !visible;
        } else if (key == 'd') {
            sure = 1;
        } else if (key == 'q' || key == KEY_ESC || key == KEY_BACKSPACE) {
            return 0;
        }
    }
}

/* Browse a vault until it is locked. Closes v. */
static void browse(const char *path, enc_vault *v, int with_stick)
{
    char filter[64] = "";
    size_t selected = 0;
    int typing = 0;
    const char *base = strrchr(path, '/');
    base = base != NULL ? base + 1 : path;
    say(C_GOOD, "Vault locked.");
    opened = v;
    by_stick = with_stick;
    pulled = 0;
    memset(&guard, 0, sizeof guard);
    ask_until(check_stick);

    for (;;) {
        /* which entries match the search */
        static size_t match[ENC_MAX_ENTRIES];
        size_t n = 0;
        for (size_t i = 0; i < enc_vault_count(v); i++)
            if (strstr(enc_vault_at(v, i)->name, filter) != NULL)
                match[n++] = i;
        if (selected >= n)
            selected = n > 0 ? n - 1 : 0;

        int rows = draw_rows();
        size_t fit = rows > 9 ? (size_t)rows - 8 : 1;
        size_t first = selected >= fit ? selected - fit + 1 : 0;
        char count[64];
        snprintf(count, sizeof count, "   %zu of %zu", n, enc_vault_count(v));

        draw_begin();
        draw_line();
        draw_data(C_ACCENT, base, TERM_WIDTH - 20);
        draw_text(C_DIM, count);
        draw_line();
        if (typing || filter[0] != '\0') {
            draw_text(C_DIM, "  search: ");
            draw_data(C_TEXT, filter, TERM_WIDTH - 12);
            draw_text(C_ACCENT, typing ? "_" : "");
        }
        draw_line();
        draw_rule();
        if (n == 0) {
            draw_line();
            draw_text(C_DIM, enc_vault_count(v) == 0
                                 ? "  Nothing here yet. Press a to add."
                                 : "  No match.");
        }
        for (size_t i = first; i < n && i < first + fit; i++) {
            const enc_entry *e = enc_vault_at(v, match[i]);
            color c = i == selected ? C_SELECTED : C_TEXT;
            draw_line();
            draw_text(c, i == selected ? "> " : "  ");
            draw_cell(c, e->name, 34);
            draw_text(C_DIM, "  ");
            draw_data(C_DIM, e->user, 22);
        }
        draw_line();
        draw_rule();
        draw_line();
        draw_text(C_DIM, typing
                             ? "  type to search   enter done   esc clear"
                             : "  enter open   a add   / search   q lock");
        draw_show();

        int key = vault_key();
        if (key == KEY_CLOSED || key == 3)
            break;
        if (key == KEY_UP && selected > 0) {
            selected--;
        } else if (key == KEY_DOWN) {
            selected++; /* corrected above if it is too far */
        } else if (typing) {
            size_t len = strlen(filter);
            if (key == KEY_ENTER) {
                typing = 0;
            } else if (key == KEY_ESC) {
                typing = 0;
                filter[0] = '\0';
            } else if (key == KEY_BACKSPACE && len > 0) {
                filter[len - 1] = '\0';
            } else if (key >= ' ' && key < 256 && len + 1 < sizeof filter) {
                filter[len] = (char)key;
                filter[len + 1] = '\0';
            }
        } else if (key == '/') {
            typing = 1;
        } else if (key == 'k' && selected > 0) {
            selected--;
        } else if (key == 'j') {
            selected++;
        } else if (key == 'a') {
            if (add_entry(v) != 0)
                break;
        } else if (key == KEY_ENTER && n > 0) {
            const enc_entry *e = enc_vault_at(v, match[selected]);
            int what = show_entry(e);
            if (what < 0)
                break;
            if (what > 0) {
                enc_vault_remove(v, e->name);
                if (save(v) != 0)
                    break;
            }
        } else if (key == 'q') {
            break;
        } else if (key == KEY_ESC) {
            if (filter[0] == '\0')
                break;
            filter[0] = '\0';
        }
    }
    ask_until(NULL);
    opened = NULL;
    enc_vault_close(v);
}

/* ---- home menu actions ---- */

static void do_open(void)
{
    if (find_files(".vault") == 0) {
        say(C_BAD, "No vault yet. Create one first.");
        return;
    }
    const char *path = pick("Which vault?", ".vault");
    if (path == NULL)
        return;
    login l = {0};
    enc_vault *v;
    plain("Open vault");
    on_stick_tried(popup_sign);
    enc_status st = open_vault(path, &l, &v);
    on_stick_tried(NULL);
    int with_stick = !l.known && !l.by_face; /* no password was needed */
    sodium_memzero(&l, sizeof l);
    if (st != ENC_OK)
        pause_unless_cancelled();
    term_raw();
    if (st == ENC_OK)
        browse(path, v, with_stick);
}

static void do_create(void)
{
    char name[LINE_SIZE], password[LINE_SIZE], idea[GENERATE_SIZE];
    char path[PATH_SIZE];
    enc_vault *v = NULL;
    int ok = 0;

    plain("Create a new vault");
    if (ask("  Name (empty = my): ", 0, name, sizeof name) != 0)
        goto done;
    if (name[0] == '\0')
        strcpy(name, "my");
    if (new_file_path(path, name, ".vault") != 0) {
        fputs("\n  Use only letters, digits, - and _ (at most 64).\n", stderr);
        goto done;
    }
    if (access(path, F_OK) == 0) {
        fputs("\n  You already have a vault with that name.\n", stderr);
        goto done;
    }

    generate_words(idea, DEFAULT_WORDS);
    fprintf(stderr,
            "\n  The master password opens everything, and nobody can reset it."
            "\n  Make it long. A strong one, just for you:\n\n      %s\n\n"
            "  Write it on paper if you use it. Typing stays hidden.\n\n",
            idea);
    if (get_new_password(password, sizeof password) != 0)
        goto done;
    enc_status st = enc_vault_create(path, password, strlen(password), &v);
    if (st == ENC_OK)
        ok = 1;
    else
        fail(st);

done:
    sodium_memzero(password, sizeof password);
    sodium_memzero(idea, sizeof idea);
    if (!ok)
        pause_unless_cancelled();
    term_raw();
    if (ok)
        browse(path, v, 0);
}

static void do_login(void)
{
    char path[PATH_SIZE], host[LINE_SIZE], port[LINE_SIZE];
    login l = {0};
    int rc, n = find_files(".id");
    if (n > 0) {
        const char *chosen = pick("Which device key?", ".id");
        if (chosen == NULL)
            return;
        snprintf(path, sizeof path, "%s", chosen);
    } else {
        snprintf(path, sizeof path, "%s/device.id", data_dir);
    }

    plain("Log in to a server");
    if (n > 0) {
        rc = remote_pubkey(path, &l);
    } else {
        fputs("This device needs its own key. Choose a password to protect it."
              "\nUsing your vault's password means typing it less often.\n\n",
              stderr);
        rc = remote_keygen(path, &l);
    }
    if (rc == 0) {
        fputs("\nOn the server, this lets the device in and prints a code:\n"
              "  encd add <server folder> <user name> <the key above>\n\n",
              stderr);
        rc = 1;
        if (ask("Server address (empty = this computer): ", 0, host,
                sizeof host) == 0 &&
            ask("Port (empty = 7788): ", 0, port, sizeof port) == 0)
            rc = remote_trust(path, host[0] ? host : "127.0.0.1",
                              port[0] ? port : "7788", &l);
    }
    sodium_memzero(&l, sizeof l);
    if (rc != 0)
        pause_unless_cancelled();
    term_raw();
    report(rc, "Server saved. Choose Sync to connect.");
}

static void do_sync(void)
{
    char id[PATH_SIZE], vault[PATH_SIZE];
    if (find_files(".id") == 0) {
        say(C_BAD, "Log in to a server first.");
        return;
    }
    const char *chosen = pick("Which device key?", ".id");
    if (chosen == NULL)
        return;
    snprintf(id, sizeof id, "%s", chosen);
    if (find_files(".vault") > 0) {
        chosen = pick("Which vault?", ".vault");
        if (chosen == NULL)
            return;
        snprintf(vault, sizeof vault, "%s", chosen);
    } else { /* a new device: fetch the vault */
        snprintf(vault, sizeof vault, "%s/my.vault", data_dir);
    }
    plain("Sync");
    int rc = remote_sync(id, vault);
    pause_unless_cancelled();
    term_raw();
    report(rc, "Synced with the server.");
}

static void do_usb(void)
{
    static const item what[] = {
        {"Let a stick open it", "as well as the password"},
        {"Remove all sticks", "only the password again"},
    };
    static char dirs[8][USB_DIR_SIZE];
    char path[PATH_SIZE];
    int n = find_files(".vault");
    /* device keys too, so that syncing needs no password */
    n = n < MAX_FILES ? files_add(".id", n) : n;
    if (n == 0) {
        say(C_BAD, "No vault yet. Create one first.");
        return;
    }
    item items[MAX_FILES];
    for (int i = 0; i < n; i++)
        items[i] = (item){files[i], NULL};
    int chosen = menu("USB key for which file?", items, n, 0);
    if (chosen < 0)
        return;
    snprintf(path, sizeof path, "%s", files[chosen]);
    int action = menu("USB key", what, 2, 0);
    if (action < 0)
        return;

    int stick = 0;
    if (action == 0) {
        int sticks = (int)usb_folders(dirs, 8);
        if (sticks == 0) {
            say(C_BAD, "No USB stick found. Plug one in and open it first.");
            return;
        }
        for (int i = 0; i < sticks; i++)
            items[i] = (item){dirs[i], NULL};
        stick = menu("Which stick?", items, sticks, 0);
        if (stick < 0)
            return;
    }
    login l = {0};
    plain("USB key");
    int rc = action == 0 ? usb_add(path, dirs[stick], &l) : usb_remove(path, &l);
    sodium_memzero(&l, sizeof l);
    pause_unless_cancelled();
    term_raw();
    report(rc, action == 0 ? "The stick is ready." : "Sticks removed.");
}

static void do_face(void)
{
    static const item what[] = {
        {"Let my face open it", "beta: weaker than the password"},
        {"Remove my face", "from this vault"},
    };
    char path[PATH_SIZE];
    if (find_files(".vault") == 0) {
        say(C_BAD, "No vault yet. Create one first.");
        return;
    }
    const char *chosen = pick("Face unlock for which vault?", ".vault");
    if (chosen == NULL)
        return;
    snprintf(path, sizeof path, "%s", chosen);
    int action = menu("Face unlock (beta)", what, 2, 0);
    if (action < 0)
        return;
    login l = {0};
    plain("Face unlock (beta)");
    int rc = action == 0 ? face_add(path, &l) : face_remove(path, &l);
    sodium_memzero(&l, sizeof l);
    pause_unless_cancelled();
    term_raw();
    report(rc, action == 0 ? "Your face opens it now." : "Face removed.");
}

static void do_generate(void)
{
    char text[GENERATE_SIZE];
    plain("A strong password");
    generate_words(text, DEFAULT_WORDS);
    fprintf(stderr, "  %s\n", text);
    sodium_memzero(text, sizeof text);
    pause_unless_cancelled();
    term_raw();
}

static void do_popup(void)
{
    int on = popup_is_on();
    plain("USB popup");
    int rc = on ? popup_off() : popup_on();
    if (rc == 0 && !on)
        fputs("\nPlug in your USB key to see it. A green tick means that it "
              "opens\none of your vaults, a red cross that it does not.\n",
              stderr);
    pause_unless_cancelled();
    term_raw();
    report(rc, on ? "The popup is off." : "The popup is on.");
}

int tui_possible(void)
{
    const char *term = getenv("TERM");
    return isatty(STDIN_FILENO) && isatty(STDOUT_FILENO) &&
           isatty(STDERR_FILENO) && term != NULL && strcmp(term, "dumb") != 0;
}

int tui_run(void)
{
    static const item home[] = {
        {"Open a vault", "see and add secrets"},
        {"Create a vault", "start here"},
        {"Log in to a server", "use your vault on every device"},
        {"Sync", "exchange changes with the server"},
        {"USB key", "open a vault with a stick"},
        {"Generate a password", "eight random words"},
        {"USB popup on or off", "a sign when a key is plugged in"},
        {"Face unlock (beta)", "open a vault with the camera"},
        {"Quit", ""},
    };
    static void (*const run[])(void) = {do_open, do_create, do_login,
                                        do_sync, do_usb,    do_generate,
                                        do_popup, do_face};
    if (sodium_init() < 0)
        return fail(ENC_ERR_CRYPTO);
    if (files_init() != 0) {
        perror("enc: cannot make the ~/.local/share/enc folder");
        return 1;
    }
    if (term_start() != 0) {
        perror("enc: terminal");
        return 1;
    }
    int chosen = find_files(".vault") > 0 ? 0 : 1;
    for (;;) {
        chosen = menu(NULL, home, 9, chosen);
        message[0] = '\0';
        if (chosen < 0 || chosen == 8)
            break;
        run[chosen]();
        if (chosen == 1 && find_files(".vault") > 0)
            chosen = 0;
    }
    term_stop();
    return 0;
}
