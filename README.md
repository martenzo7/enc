# enc
```
       .-------.
      /  .---.  \          ___  ____  _____
      |  |   |  |         / _ \/ __ \/ ___/
    .-'--'---'--'-.      /  __/ / / / /__
    |     (_)     |      \___/_/ /_/\___/
    |     | |     |
    |     '-'     |      your secrets, your keys
    '-------------'
```

Keeps passwords and secrets in one encrypted file on a normal USB stick, and can
sync that file through your own server.

- `enc`: the program, with menus and commands
- `encd`: an optional server that stores vaults it cannot read (unless you
  turn on its web page with `--web`)
- `libenc.a`: the engine, a small C library

<img src="docs/tui.gif" width="640" alt="The menus of enc in a terminal: opening a vault with the master password, adding an entry, searching for github and showing its secret.">

> **Early version, not reviewed by security experts. Use fake passwords only,
> and do not put the server on the public internet yet.**

## Install

On Linux, without root:

    curl -fsSL https://raw.githubusercontent.com/martenzo7/enc/main/install.sh | bash

It downloads the source, builds it, and puts `enc` and `encd` in `~/.local/bin`.
Run it again to update. You can [read the script](install.sh) first.

Then run `enc` to open the menus, where you can create a vault, log in to a
server, sync and set up a USB key. Vaults made there are in
`~/.local/share/enc`. An open vault locks after 5 minutes without a key press.

## Build it yourself

    sudo apt install gcc make libsodium-dev
    make             # builds build/enc and build/encd
    make -j4 test    # all tests, with memory-bug detectors on (uses python3, tmux, curl, Chromium and Node)
    make fuzz        # a longer fuzzing run
    make install     # copies the programs to ~/.local/bin

## A web page on the server

    encd serve ~/enc-server --web

<img src="docs/web.gif" width="640" alt="The web page: logging in with a name and master password, then opening the github box and showing its secret."> <img src="docs/web-phone.png" width="223" alt="The same vault on a phone, with four coloured boxes.">

Users open http://127.0.0.1:7790 and log in with their name on the server and
their vault's master password, or by choosing `enc.key` on their USB stick. A
user must have pushed a vault first. `--web-port` changes the port.

**This gives up a protection.** Without `--web` the server cannot read any
vault. With it, passwords are typed into a page from the server and vaults are
opened there, so whoever controls the server can read what its users open.

The page only listens on the server itself, because plain http would show
passwords to the network. To reach it from other devices, either

- use an SSH tunnel: `ssh -L 7790:127.0.0.1:7790 you@server`, then open
  http://127.0.0.1:7790, or
- put a proxy that adds https in front, such as Caddy, and name the address:
  `encd serve ~/enc-server --web --web-origin https://vault.example.com`

After 5 wrong attempts for a user, that user has to wait a minute. Users are
logged out after 5 minutes without use, and when they unplug the USB key they
logged in with.

If the server is the computer you are sitting at, plugging in the USB key logs
you in by itself. `encd` only does this for programs of the user who runs it,
which could read the stick anyway, and never with `--web-origin`. If you reach
that page through an SSH tunnel as that user, a stick left in the server counts
too. In all other cases a browser cannot notice the stick, so you choose the
file `enc.key` each time.

## Unplugging the USB key

If you opened the vault with a USB key, unplugging the key locks it within a
second or two, in the menus and on the web page. If you opened it with the
master password, unplugging a key changes nothing.

## The USB popup

<img src="docs/popup.gif" width="480" alt="The popup drops from the top of the screen and checks the USB key. On the left it ends with a green tick, on the right with a red cross.">

    enc popup on        # now, and at every login
    enc popup off
    enc popup test      # just show what it looks like

When a USB key is plugged in, a sign drops from the top of the screen: a green
tick if the key opens one of your vaults in `~/.local/share/enc`, a red cross if
it does not, each with its own sound. Sticks without an `enc.key` file show nothing. It is also in the
menus. The popup only informs: it opens no vault for anyone, and it is no proof,
since any program could draw a tick.

It is for Linux desktops, on X11 or on Wayland with Xwayland, and needs no extra
libraries. The sound needs `pw-play`, `paplay` or `aplay`; most desktops have one. The desktop has to mount sticks by itself, as GNOME and KDE do.

`encd serve ~/enc-server --web` brings the popup along while it runs, if it is on
a computer with a desktop and without `--web-origin`. It then also trusts keys
that open a user's vault on the server, and shows the sign when you log in on the
page with a key that is already plugged in. If you visit a server on another
computer, run `enc popup on` on yours.

"Open a vault" in the menus of `enc` always shows the sign when it checks a USB
key, even when the popup is off.

## Face unlock (beta)

> **The weakest way to open a vault, and off unless you set it up.** A video of
> you can open it, and maybe a good photo. So can any program that runs as you,
> without using the camera. For anything that matters, use a USB key.

It is not part of the normal install. It needs OpenCV, systemd 256 or newer, and
39 MB of face models, which `make` downloads and checks:

    sudo apt install g++ curl libopencv-dev
    make install-face                    # installs enc and enc-face
    enc face-add ~/.local/share/enc/my.vault

It is also in the menus. From then on `enc` turns on the camera when you open
that vault: look at it and **blink slowly**. If that fails, it asks for the
password. `ENC_CAMERA=2` uses `/dev/video2` instead of the first camera.

- On a desktop, a popup with a face shows that the camera is on. It blinks to
  show you what to do, and ends with a green tick or a red cross.
- It works for one vault on one computer. The key is in `my.vault.face`,
  encrypted by `systemd-creds` for your user on this computer, with its TPM chip
  if it has one. A copy of the vault and that file does not open elsewhere.
- No picture is stored or sent. The same file holds numbers that describe your
  face, also encrypted.
- Your face cannot change the password or add a USB key.
- The blink is there to stop a photo that is held still, moved or tilted. It
  cannot tell a video from a real person.
- `enc face-remove <vault>` undoes it. Older copies of the vault still open with
  the old key.

To cancel a question, such as the master password, press Esc, or type only `q`
and press Enter.

## Use the commands

Everything in the menus also exists as a command:

    ./build/enc generate             # suggests a strong master password
    ./build/enc init   my.vault
    ./build/enc add    my.vault github
    ./build/enc get    my.vault github
    ./build/enc list   my.vault
    ./build/enc remove my.vault github
    ./build/enc passwd my.vault      # changes the master password

`enc` asks for the master password. For testing, it can come from a `.env` file
instead (copy `.env.example`):

    set -a; . ./.env; set +a

Never put a real master password in `.env`: it is stored as plain text.

## Sync through a server

Each device has its own key, like SSH. On the server:

    ./build/encd init  ~/enc-server
    ./build/encd serve ~/enc-server              # this computer only
    ./build/encd serve ~/enc-server 0.0.0.0      # reachable from the network

Do not run it as root. To add a device:

    ./build/enc  keygen my.id                               # device: prints a public key
    ./build/encd add ~/enc-server <username> <public key>   # server: prints a code
    ./build/enc  trust my.id <server address> 7788          # device: asks for the code

Then, on that device:

    ./build/enc push my.id my.vault
    ./build/enc pull my.id my.vault

The code is secret, so send it privately. `encd list` shows the devices and
`encd revoke` shuts one out.

## Two ways to open a vault

Every vault has a **master password**. You can also let a **USB stick** open it.
Either one is enough on its own:

    ./build/enc usb-add my.vault /media/<you>/<stick>   # allow a stick
    ./build/enc list my.vault                           # no password needed
    ./build/enc usb-remove my.vault                     # only the password again

`usb-add` puts a random key in `enc.key` on the stick. The same stick can open
several vaults, on any computer, and a vault can have several sticks.

- You can also plug the stick in while `enc` is asking for the password.
- **Whoever has both the stick and the vault file can open the vault.** Do not
  keep them together. `enc` refuses to set up a stick that also holds the vault.
- To carry the vault itself on a stick, use only a strong password.
- Without the vault file, a lost stick opens nothing. Still, run `usb-remove`
  and then `usb-add` with a new one. Older copies of the vault, such as
  backups, still open with the old stick.
- Keep the password somewhere safe: it is the only way in if the stick breaks.
- `passwd` keeps the sticks that are plugged in and removes all others.

To sync without a password, allow the stick for the identity too:

    ./build/enc usb-add my.id /media/<you>/<stick>
    ./build/enc watch my.id my.vault    # syncs whenever the stick is plugged in

`watch` needs a desktop that mounts sticks automatically, as GNOME does.

## What it protects

- **Lost or stolen stick, or a server that was broken into:** the vault is
  useless without the master password, as long as that password is strong.
- **Damaged or edited vault:** detected when opening it.
- **Fake server or unknown device:** refused before any data is exchanged.

It does not protect against malware on the computer where you open the vault,
and a normal USB stick can be copied. Always keep a backup of the file.

The vault uses 256-bit symmetric encryption. Details: [FORMAT.md](FORMAT.md), [PROTOCOL.md](PROTOCOL.md) and the
library API in [include/enc.h](include/enc.h).

## Platforms

Developed on Linux. File access is kept in `src/file.c`, which needs a Windows
version. macOS and other systems have not been tested.

## Contributing

Contributions are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) explains how to
report a bug, run the tests and send a pull request.

## Credits

- Word list: [EFF large wordlist](https://www.eff.org/dice), CC BY 3.0 US.
- Noise test vector: [cacophony](https://github.com/haskell-cryptography/cacophony).

## License

[MIT](LICENSE). The word list in `data/wordlist.txt` is not covered by it: it
comes from the EFF under [CC BY 3.0 US](https://creativecommons.org/licenses/by/3.0/us/),
with the dice numbers removed.
