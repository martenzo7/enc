#!/bin/sh
# Tests the USB key with a pretend stick: a small memory disk, mounted in a
# private namespace that only this script can see. Needs no root and never
# touches real disks or your settings.
# usage: test_usb.sh <directory with enc and encd>
if [ -z "$ENC_TEST_INSIDE" ]; then
    if ! unshare -rm true 2>/dev/null; then
        echo "usb: SKIPPED, this system does not allow private mounts"
        exit 0
    fi
    ENC_TEST_INSIDE=1 exec unshare -rm sh "$0" "$@"
fi

bin=$(cd "$1" && pwd) || exit 1
dir=$(mktemp -d /tmp/enc-usb-XXXXXX) || exit 1
port=$((24000 + $$ % 2000))
checks=0
failed=0
server=
watcher=
stick="$dir/MY STICK" # the space tests unescaping
trap 'kill $server $watcher 2>/dev/null
      tmux -L "enc-usb-$$" kill-server 2>/dev/null; umount "$stick" 2>/dev/null
      rm -rf "$dir"' EXIT
trap 'exit 1' INT TERM
cd "$dir" || exit 1
export HOME="$dir/home"
unset XDG_CONFIG_HOME XDG_DATA_HOME ENC_PASSWORD ENC_USB_DIR DISPLAY
mkdir "$HOME" "$stick" "$dir/other"

expect() { # <exit code> <text or ""> <command...>, without any input
    want=$1 text=$2
    shift 2
    "$@" >out 2>&1 </dev/null
    got=$?
    checks=$((checks + 1))
    if [ $got -ne "$want" ] ||
        { [ -n "$text" ] && ! grep -q -- "$text" out; }; then
        failed=$((failed + 1))
        echo "FAILED ($got, wanted $want '$text'): $*"
        cat out
    fi
}
wait_for() { # <text> <file>
    checks=$((checks + 1))
    n=0
    until grep -q -- "$1" "$2"; do
        n=$((n + 1))
        if [ $n -gt 100 ]; then
            failed=$((failed + 1))
            echo "FAILED: '$1' never appeared"
            cat "$2"
            return
        fi
        sleep 0.1
    done
}
plug() { mount -t tmpfs /dev/pretend "$stick" && cp saved/* "$stick" 2>/dev/null; }
unplug() { mkdir -p saved; cp "$stick"/* saved/; umount "$stick"; }
pw='the master password'
typed() { printf '%s\n' "$pw" | "$bin/enc" "$@" >typed.out 2>&1; }

# a vault, and a server that knows this device
printf '%s\n%s\n' "$pw" "$pw" | "$bin/enc" init my.vault 2>/dev/null
"$bin/encd" init srv 2>/dev/null
key=$(printf '%s\n%s\n' "$pw" "$pw" | "$bin/enc" keygen my.id 2>/dev/null)
code=$("$bin/encd" add srv me "$key" 2>/dev/null)
printf '%s\n%s\n' "$pw" "$code" | "$bin/enc" trust my.id 127.0.0.1 $port 2>/dev/null
"$bin/encd" serve srv 127.0.0.1 $port 2>server.log &
server=$!
wait_for listening server.log

# setting up
plug
expect 1 "not the top folder" "$bin/enc" usb-add my.vault /proc/self
expect 1 "same disk" "$bin/enc" usb-add my.vault "$dir/other"
cp my.vault "$stick/carried.vault"
expect 1 "same disk" "$bin/enc" usb-add "$stick/carried.vault" "$stick"
rm "$stick/carried.vault"
printf 'wrong\n' | "$bin/enc" usb-add my.vault "$stick" >/dev/null 2>&1
expect 1 "" test -e "$stick/enc.key"
expect 1 "no input" "$bin/enc" list my.vault
typed usb-add my.vault "$stick"
typed usb-add my.id "$stick"
expect 0 "" test -s "$stick/enc.key"
expect 0 "already opens" "$bin/enc" usb-add my.vault "$stick"

# the stick alone opens it
expect 0 "" "$bin/enc" list my.vault
expect 0 "Pushed" "$bin/enc" sync my.id my.vault
printf 'me\nsecret\n' | "$bin/enc" add my.vault github 2>/dev/null
expect 0 "secret" "$bin/enc" get my.vault github

# the password alone opens it
unplug
expect 1 "no input" "$bin/enc" list my.vault
typed list my.vault
expect 0 "" grep -q github typed.out
printf 'wrong\n' | "$bin/enc" list my.vault >wrong.out 2>&1
expect 0 "" grep -q "wrong password" wrong.out

# a different stick, and a damaged one
plug
cp "$stick/enc.key" good.key
{ printf ENCUSBK1; head -c 48 /dev/urandom; } >"$stick/enc.key"
expect 1 "no input" "$bin/enc" list my.vault
{ head -c 55 good.key; printf x; } >"$stick/enc.key"
expect 1 "wrong password or damaged" "$bin/enc" list my.vault
cp good.key "$stick/enc.key"
expect 0 github "$bin/enc" list my.vault
unplug

# plugging it in while enc asks for the password, on a real terminal
if command -v tmux >/dev/null; then
    t() { tmux -L "enc-usb-$$" "$@"; }
    screen() { # <text>: wait until it is on the screen
        checks=$((checks + 1))
        n=0
        until t capture-pane -p | grep -qF -- "$1"; do
            n=$((n + 1))
            if [ $n -gt 100 ]; then
                failed=$((failed + 1))
                echo "FAILED: '$1' did not appear"
                t capture-pane -p
                return
            fi
            sleep 0.1
        done
    }
    t -f /dev/null new-session -d -x 80 -y 24 "PS1='shell> ' sh"
    screen "shell>"
    t pipe-pane "cat >'$dir/terminal.log'"

    t send-keys "$bin/enc list my.vault" Enter
    screen "Master password:"
    t send-keys "half a passw"
    plug
    screen "Unlocked with your USB key"
    screen "github"
    screen "shell>"
    expect 0 "" grep -q "Checking your USB key" terminal.log
    expect 1 "" grep -q "half a passw" terminal.log
    unplug

    # a key for some other vault: say so, and keep asking
    t send-keys "clear; $bin/enc list my.vault" Enter
    screen "Master password:"
    mv saved good-key
    mkdir saved
    { printf ENCUSBK1; head -c 48 /dev/urandom; } >saved/enc.key
    plug
    screen "That USB key does not open my.vault"
    t send-keys "$pw" Enter
    screen "github"
    umount "$stick"
    rm -r saved
    mv good-key saved

    # typing during the animation must not show
    plug
    t send-keys "clear; $bin/enc list my.vault" Enter
    screen "Checking your USB key"
    t send-keys "typed too early"
    screen "github"
    sleep 0.3
    expect 1 "" grep -q "typed too" terminal.log
    unplug

    # in the menus
    t send-keys "clear; $bin/enc" Enter
    screen "Open a vault"
    t send-keys Enter
    screen "Master password:"
    plug
    screen "1 of 1"
    t send-keys q
    screen "Vault locked."
    t send-keys Enter # still plugged in: opens straight away
    screen "1 of 1"

    # unplugging locks it: in the list, with a secret shown, and while typing
    unplug
    screen "its USB key was unplugged"
    plug
    t send-keys Enter
    screen "1 of 1"
    t send-keys Enter
    screen "s show"
    t send-keys s
    screen "secret  secret"
    unplug
    screen "its USB key was unplugged"
    plug
    t send-keys Enter
    screen "1 of 1"
    t send-keys a
    screen "Name, for example"
    t send-keys "qqq"
    unplug
    screen "its USB key was unplugged"
    # opened with the password: a stick coming and going changes nothing
    t send-keys Enter
    screen "Master password:"
    t send-keys "$pw" Enter
    screen "1 of 1"
    sleep 1
    screen "1 of 1"
    t send-keys Left # an unknown key must not lock
    sleep 0.5
    screen "1 of 1"
    plug
    sleep 1
    unplug
    sleep 1.5
    screen "1 of 1"
    t send-keys q
    screen "Vault locked."
    plug
    t kill-server
    unplug
fi

# watch: plug in, and it syncs by itself
"$bin/enc" watch my.id my.vault 2>watch.log </dev/null &
watcher=$!
wait_for Waiting watch.log
plug
wait_for "Pushed" watch.log
umount "$stick"
wait_for "removed" watch.log
kill $watcher

# changing the password with the stick plugged in keeps the stick
plug
cp my.vault stolen.vault
printf 'new\nnew\n' | "$bin/enc" passwd my.vault 2>/dev/null
expect 0 github "$bin/enc" list my.vault
unplug
typed list my.vault
expect 0 "" grep -q "wrong password" typed.out
pw=new
typed list my.vault
expect 0 "" grep -q github typed.out

# without it, the stick stops working and the user is told
printf 'new\nthird\nthird\n' | "$bin/enc" passwd my.vault 2>passwd.out
expect 0 "" grep -q "1 USB key(s) not plugged in" passwd.out
plug
expect 1 "no input" "$bin/enc" list my.vault

# removing needs the password, and only affects the new file
pw=third
typed usb-add my.vault "$stick"
expect 0 github "$bin/enc" list my.vault
expect 1 "no input" "$bin/enc" usb-remove my.vault
typed usb-remove my.vault
expect 1 "no input" "$bin/enc" list my.vault
typed list my.vault
expect 0 "" grep -q github typed.out
expect 0 github "$bin/enc" list stolen.vault

echo "usb: $checks checks, $failed failed"
[ $failed -eq 0 ]
