#!/bin/sh
# Drives the menus with real key presses, inside a hidden tmux window.
# usage: test_tui.sh <directory with enc and encd>
command -v tmux >/dev/null || { echo "tui: SKIPPED, needs tmux"; exit 0; }
bin=$(cd "$1" && pwd) || exit 1
dir=$(mktemp -d /tmp/enc-tui-XXXXXX) || exit 1
port=$((22000 + $$ % 2000))
sock=enc-test-$$
checks=0
failed=0
server=
trap 'tmux -L "$sock" kill-server 2>/dev/null
      test -n "$server" && kill "$server" 2>/dev/null; rm -rf "$dir"' EXIT
trap 'exit 1' INT TERM
cd "$dir" || exit 1
mkdir home

t() { tmux -L "$sock" "$@"; }
key() { t send-keys "$@"; }
text() { t send-keys -l -- "$1"; }
line() { text "$1"; t send-keys Enter; }
bad() {
    failed=$((failed + 1))
    echo "FAILED: $1"
    t capture-pane -p
}
sees() { # wait until this text is on the screen
    checks=$((checks + 1))
    n=0
    until t capture-pane -p | grep -qF -- "$1"; do
        n=$((n + 1))
        [ $n -gt 100 ] && { bad "'$1' did not appear"; return; }
        sleep 0.1
    done
}
not_there() {
    checks=$((checks + 1))
    if t capture-pane -p | grep -qF -- "$1"; then bad "'$1' is visible"; fi
}

t -f /dev/null new-session -d -x 80 -y 24 \
    "env -u DISPLAY -u ENC_PASSWORD -u XDG_DATA_HOME -u ENC_USB_DIR HOME=$dir/home PS1='shell> ' sh"
sees "shell>"
line "clear; $bin/enc"

# create a vault (the menu starts there when there is none)
sees "your secrets, your keys"
key Enter
sees "Name (empty = my)"
key Enter
sees "New password:"
line "master pw"
sees "Repeat password:"
line "master pw"
sees "Nothing here yet"
not_there "master pw"

# add entries: a typed secret, a generated one, and a hostile name
key a; sees "Name, for example"; line github
sees "User"; line osman
sees "Secret"; line hunter2
sees "1 of 1"
not_there hunter2
key a; sees "Name, for example"; line mail
sees "User"; key Enter
sees "Secret"; key Enter
sees "2 of 2"
printf 'master pw' >pw
printf 'u\nx\n' | ENC_PASSWORD="$(cat pw)" "$bin/enc" add \
    home/.local/share/enc/my.vault "$(printf 'evil\033[2Jname')" 2>/dev/null

# the file changed under the open vault: adding must not destroy that
key a; sees "Name, for example"; line lost
sees "User"; key Enter
sees "Secret"; line x
sees "Not saved: another program changed the vault"
key Enter; sees "Master password:"; line "wrong"
sees "wrong password"
key Enter; sees "your secrets, your keys"
key Enter; sees "Master password:"; line "master pw"
sees "3 of 3"
sees "evil?[2Jname"

# cancelling: Esc at once, q with Enter, and without a second question
key q; sees "Vault locked."
key Enter; sees "Master password:"; sees "to cancel"
text "half a pass"; key Escape; sees "Cancelled."; sees "your secrets, your keys"
key Enter; sees "Master password:"; line q
sees "Cancelled."; sees "your secrets, your keys"
key Enter; sees "Master password:"; line "master pw"
sees "3 of 3"
key a; sees "Name, for example"; key Escape
sees "3 of 3"

# search, show, hide, delete
key /; text gith; sees "1 of 3"
key Enter; key Enter
sees "************"
not_there hunter2
key s; sees hunter2
key s; sees "************"
key d; sees "Delete this for good?"
key n; sees "s show"
key d; sees "Delete this for good?"; key y
sees "0 of 2"
key Escape; sees "2 of 2"

# a tiny and a huge window
t resize-window -x 30 -y 6; sleep 0.3; key Down; sleep 0.2
t resize-window -x 200 -y 60; sees "2 of 2"
t resize-window -x 80 -y 24; sees "2 of 2"
key q
sees "Vault locked."

# log in to a real server and sync
"$bin/encd" init srv 2>/dev/null
"$bin/encd" serve srv 127.0.0.1 "$port" 2>server.log &
server=$!
key Down; key Down; key Enter
sees "needs its own key"
line "master pw"; sees "Repeat password:"; line "master pw"
sees "Server address"
public=$(t capture-pane -p | grep -oE '[0-9a-f]{64}')
code=$("$bin/encd" add srv osman "$public" 2>/dev/null)
key Enter
sees "Port"; line "$port"
sees "Connection code"; line "$code"
sees "Server saved"
not_there "$code"
key Down; key Enter
sees "Master password:"; line "master pw"
sees "Pushed the vault"
key Enter; sees "Synced with the server."
checks=$((checks + 1))
[ -s srv/users/osman/vault ] || bad "nothing on the server"

# leaving, and being killed, both give the normal terminal back
key q; sees "shell>"
line "clear; stty -a | grep -o ' -*echo '"
sees " echo"
line "clear; $bin/enc"; sees "your secrets"
pkill -TERM -P "$(t display -p '#{pane_pid}')" enc
sees "shell>"
line "clear; stty -a | grep -o ' -*echo '"
sees " echo"

# without a terminal it shows the help instead
checks=$((checks + 1))
"$bin/enc" </dev/null 2>&1 | grep -q "usage: enc" || bad "no usage text"

echo "tui: $checks checks, $failed failed"
[ $failed -eq 0 ]
