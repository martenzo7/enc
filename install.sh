#!/bin/sh
# Installs enc and encd for the current user, without root:
#
#   curl -fsSL https://raw.githubusercontent.com/martenzo7/enc/main/install.sh | bash
#
# Run it again to update. Settings (environment variables):
#   PREFIX      where to install, default ~/.local (programs go to PREFIX/bin)
#   ENC_SOURCE  build this local folder instead of downloading

# Everything is in functions and main runs on the last line, so a download that
# breaks off halfway does nothing.
set -eu

url=https://github.com/martenzo7/enc/archive/refs/heads/main.tar.gz
tmp=

if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
    accent=$(printf '\033[1;38;5;141m') dim=$(printf '\033[38;5;245m')
    good=$(printf '\033[38;5;114m') bad=$(printf '\033[38;5;210m')
    reset=$(printf '\033[0m')
else
    accent='' dim='' good='' bad='' reset=''
fi

step() { printf '  %s*%s %s\n' "$accent" "$reset" "$1"; }
die() {
    printf '  %sx %s%s\n' "$bad" "$1" "$reset" >&2
    exit 1
}

logo() {
    printf '%s' "$accent"
    cat <<'ART'

       .-------.
      /  .---.  \          ___  ____  _____
      |  |   |  |         / _ \/ __ \/ ___/
    .-'--'---'--'-.      /  __/ / / / /__
    |     (_)     |      \___/_/ /_/\___/
    |     | |     |
    |     '-'     |      your secrets, your keys
    '-------------'

ART
    printf '%s' "$reset"
}

have() { command -v "$1" >/dev/null 2>&1; }

have_everything() {
    have cc && have make && have tar && have awk &&
        echo '#include <sodium.h>
              int main(void) { return sodium_init() < 0; }' |
        cc -x c - -lsodium -o "$tmp/check" 2>/dev/null
}

# Offer to install what is missing. Asks first, because it needs sudo.
get_tools() {
    if have apt-get; then
        cmd='apt-get install -y gcc make libsodium-dev'
    elif have dnf; then
        cmd='dnf install -y gcc make libsodium-devel'
    elif have pacman; then
        cmd='pacman -S --needed --noconfirm gcc make libsodium'
    elif have zypper; then
        cmd='zypper install -y gcc make libsodium-devel'
    else
        die 'Please install a C compiler, make and the libsodium headers first.'
    fi
    [ "$(id -u)" -eq 0 ] || cmd="sudo $cmd"

    step 'Some build tools are missing. This installs them:'
    printf '\n      %s\n\n' "$cmd"
    # The script itself comes in through stdin, so ask on the terminal.
    answer=
    if (: </dev/tty) 2>/dev/null; then
        printf '  Run it now? [y/N] '
        read -r answer </dev/tty || answer=
    fi
    case $answer in
    [yY]*) $cmd </dev/tty || die 'That did not work.' ;;
    *) die 'Run that command yourself, then start this installer again.' ;;
    esac
    have_everything || die 'Something is still missing.'
}

main() {
    prefix=${PREFIX:-$HOME/.local}
    logo
    [ "$(uname -s)" = Linux ] || die 'Only Linux is supported for now.'
    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT
    trap 'exit 1' INT TERM

    have_everything || get_tools

    mkdir "$tmp/enc"
    if [ -n "${ENC_SOURCE:-}" ]; then
        step "Copying $ENC_SOURCE"
        for part in Makefile data include src web; do
            cp -R "$ENC_SOURCE/$part" "$tmp/enc/"
        done
    else
        step 'Downloading from GitHub'
        if have curl; then
            curl -fsSL "$url" -o "$tmp/enc.tar.gz" || die 'Download failed.'
        elif have wget; then
            wget -qO "$tmp/enc.tar.gz" "$url" || die 'Download failed.'
        else
            die 'Please install curl or wget first.'
        fi
        tar -xzf "$tmp/enc.tar.gz" -C "$tmp/enc" --strip-components=1 ||
            die 'The download is damaged.'
    fi
    [ -f "$tmp/enc/Makefile" ] || die 'The source code is not there yet.'

    step 'Building'
    make -C "$tmp/enc" all >"$tmp/log" 2>&1 || {
        tail -n 20 "$tmp/log" >&2
        die 'Building failed.'
    }
    step "Installing to $prefix/bin"
    make -C "$tmp/enc" install PREFIX="$prefix" >"$tmp/log" 2>&1 || {
        tail -n 20 "$tmp/log" >&2
        die 'Installing failed.'
    }
    "$prefix/bin/enc" generate >/dev/null || die 'enc does not start.'

    printf '\n  %sDone.%s Start with:  %senc%s\n' "$good" "$reset" "$accent" "$reset"
    case :$PATH: in
    *":$prefix/bin:"*) ;;
    *)
        printf '\n  First add it to your PATH, then open a new terminal:\n'
        printf "      echo 'export PATH=\"%s/bin:\$PATH\"' >> ~/.profile\n" "$prefix"
        ;;
    esac
    printf '\n  %sUSB popup:     enc popup on%s\n' "$dim" "$reset"
    printf '  %sRun a server:  encd init ~/enc-server && encd serve ~/enc-server%s\n' "$dim" "$reset"
    printf '  %sUninstall:     rm %s/bin/enc %s/bin/encd%s\n\n' "$dim" "$prefix" "$prefix" "$reset"
    printf '  %sEarly version, not reviewed by experts: use fake passwords.%s\n\n' "$dim" "$reset"
}

main
