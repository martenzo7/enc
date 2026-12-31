# Contributing to enc

Bug reports, ideas, documentation fixes and code are all welcome.

## Report a bug or suggest something

Open an [issue](https://github.com/martenzo7/enc/issues). For a bug, include:

- what you did, what you expected and what happened
- your Linux distribution, and your desktop if it is about the USB popup
- the commit you built (`git rev-parse --short HEAD`)

Never attach a real vault, `.id` file, `enc.key`, `.env` file or password.

## Security problems

Do not put the details of a security hole in a public issue. Open an issue that
only says you found one and asks for a private way to send the details.

## Set up

Fork the repository on GitHub, then:

    git clone https://github.com/<your username>/enc.git
    cd enc
    sudo apt install gcc make libsodium-dev
    make
    git switch -c my-change

The full test suite also needs python3, tmux, curl, Chromium and Node.

## Test

    make -j4 test     # everything, with memory-bug detectors on
    make test-vault   # just one suite; the others are in the Makefile
    make fuzz         # a longer run, for changes to how vaults are read

If you cannot run some of the tests, say which ones in the pull request.

## Send a pull request

1. Keep it to one change. For something big, open an issue first.
2. Add or update a test when behavior changes.
3. Fix all compiler warnings.
4. Update the README if users will notice the change.
5. Push your branch to your fork and open a pull request against `main`. Say
   what changed, why, and how you tested it.

## Code

- C11, four spaces, in the style of the code around it.
- No new dependencies without discussing them first. libsodium is the only
  library. The one exception is `enc-face`, an optional program that uses OpenCV
  and is only built by `make face`. Keep OpenCV out of `enc` and `encd`.
- Use libsodium for cryptography, never your own primitives.
- Wipe passwords and keys with `sodium_memzero` when done, and never print or
  log them.
- Treat vault files and everything from the network as hostile: check lengths
  before using them.
- Changes to the vault format or the sync protocol need an issue first, and an
  update to [FORMAT.md](FORMAT.md) or [PROTOCOL.md](PROTOCOL.md).

## Where things are

| Path | What |
| --- | --- |
| `src/vault.c`, `include/enc.h` | the encryption engine and its API |
| `src/main.c`, `src/tui.c` | the `enc` commands and menus |
| `src/server.c`, `src/web.c` | the `encd` server and its web page |
| `src/noise.c`, `src/net.c` | the encrypted connection |
| `src/usb.c`, `src/popup.c` | USB keys and the popup |
| `src/face.c`, `face/` | face unlock (beta) and its camera program |
| `web/` | the files of the web page |
| `tests/` | the tests |

## License

By contributing, you agree that your work is released under the
[MIT license](LICENSE).
