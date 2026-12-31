#!/bin/sh
# Tests how enc uses face unlock, with a pretend enc-face and a pretend
# systemd-creds: no camera, no OpenCV and no real keys are used.
# usage: test_face.sh <directory with enc>
command -v tmux >/dev/null || { echo "face: SKIPPED, needs tmux"; exit 0; }
real=$(cd "$1" && pwd) || exit 1
dir=$(mktemp -d /tmp/enc-face-XXXXXX) || exit 1
sock=enc-face-$$
tests=$(cd "$(dirname "$0")" && pwd)
x=
number=$((55000 + $$ % 4000))
socket=/tmp/.X11-unix/X$number
checks=0
failed=0
trap 'tmux -L "$sock" kill-server 2>/dev/null
      kill $x 2>/dev/null; rm -rf "$dir" "$socket"' EXIT
trap 'exit 1' INT TERM
cd "$dir" || exit 1
mkdir bin home path stick
cp "$real/enc" bin/enc # it looks for enc-face next to itself
bin=$dir/bin

# the camera: the file "answer" holds the exit code, "used" counts its uses
cat >bin/enc-face <<EOF
#!/bin/sh
echo \$1 >>"$dir/used"
code=\$(cat "$dir/answer")
if [ "\$1" = enroll ]; then
    [ \$code -eq 0 ] && head -c 2560 "$dir/myface"
else
    cat >"$dir/seen"
    cmp -s "$dir/seen" "$dir/myface" || exit 13
fi
exit \$code
EOF
# "encrypts" by adding the name of the computer in front
cat >path/systemd-creds <<EOF
#!/bin/sh
[ "\$2 \$3" = "--user --name=enc-face" ] || exit 1
case \$1 in
encrypt) cat "$dir/computer" - ;;
decrypt) cat >"$dir/blob"
    head -c 9 "$dir/blob" | cmp -s - "$dir/computer" || exit 1
    tail -c +10 "$dir/blob" ;;
esac
EOF
chmod +x bin/enc-face path/systemd-creds
printf 'computerA' >computer
head -c 2560 /dev/urandom >myface
echo 0 >answer
: >used

ok() { # <what> <command...>
    what=$1
    shift
    checks=$((checks + 1))
    if ! "$@" >out 2>&1; then
        failed=$((failed + 1))
        echo "FAILED: $what"
        cat out
    fi
}
fails() { ! "$@"; }
t() { tmux -L "$sock" "$@"; }
line() { t send-keys -l -- "$1"; t send-keys Enter; }
sees() {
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
run() { line "clear; $*"; }

export HOME="$dir/home" PATH="$dir/path:$PATH"
unset XDG_DATA_HOME ENC_PASSWORD DISPLAY
export ENC_USB_DIR="$dir/none"
printf 'pw\npw\n' | "$bin/enc" init my.vault 2>/dev/null
printf 'me\nhunter2\n' >entry
ENC_PASSWORD=pw "$bin/enc" add my.vault github <entry 2>/dev/null
t -f /dev/null new-session -d -x 100 -y 40 "PS1='shell> ' sh"
sees "shell>"
t pipe-pane "cat >'$dir/terminal.log'"

# never the camera when face unlock was not set up
run "$bin/enc list my.vault"; sees "Master password:"; line pw
sees github
ok "camera unused" test ! -s used

# setting up: needs the password, and a failed attempt changes nothing
cp my.vault before.vault
echo 10 >answer
run "$bin/enc face-add my.vault"; sees "BETA"; sees "Master password:"; line pw
sees "no matching face"
ok "vault unchanged" cmp my.vault before.vault
ok "no face file" test ! -e my.vault.face
echo 0 >answer
run "$bin/enc face-add my.vault"; sees "Master password:"; line pw
sees "now opens with your face"
ok "face file is private" sh -c 'ls -l my.vault.face | grep -q "^-rw-------"'

# opening
run "$bin/enc get my.vault github"; sees "Unlocked with your face"; sees hunter2
echo 10 >answer
run "$bin/enc list my.vault"; sees "no matching face"
sees "Master password:"; line pw; sees github
echo 11 >answer
run "$bin/enc list my.vault"; sees "camera does not work"
sees "Master password:"; line pw; sees github
echo 0 >answer

# cancelling while the camera looks, and at the question after it
cp bin/enc-face good-helper
cat >bin/enc-face <<EOF
#!/bin/sh
echo \$\$ >"$dir/pid"
exec sleep 30
EOF
run "$bin/enc list my.vault"; sees "q: cancel"
n=0; until [ -s pid ] || [ $n -gt 50 ]; do sleep 0.1; n=$((n + 1)); done
t send-keys q; sees "Cancelled."; sees "shell>"
ok "the camera program ended" fails kill -0 "$(cat pid)"
ok "no password question" fails sh -c "tmux -L $sock capture-pane -p | grep 'Master password'"
cp my.vault before.vault; cp my.vault.face before.face; rm pid
run "$bin/enc face-add my.vault"; sees "Master password:"; line pw
sees "Press q to cancel"
n=0; until [ -s pid ] || [ $n -gt 50 ]; do sleep 0.1; n=$((n + 1)); done
t send-keys q; sees "Nothing was changed"
ok "setup ended" fails kill -0 "$(cat pid)"
ok "same vault" cmp my.vault before.vault
ok "same face" cmp my.vault.face before.face
cp good-helper bin/enc-face
echo 10 >answer
run "$bin/enc list my.vault"; sees "Master password:"; t send-keys Escape
sees "Cancelled."
run "stty -a | grep -o ' -*echo '"; sees " echo"
echo 0 >answer
# a password may begin with q
printf 'quiet\nquiet\n' | "$bin/enc" init q.vault 2>/dev/null
ENC_PASSWORD=quiet "$bin/enc" add q.vault begins-with-q <entry 2>/dev/null
run "$bin/enc list q.vault"; sees "Master password:"; line quiet
sees begins-with-q

# the popup with the face, on a pretend screen
if command -v python3 >/dev/null && [ -w /tmp/.X11-unix ]; then
    cookie=00112233445566778899aabbccddeeff
    for player in pw-play paplay aplay; do # silence
        printf '#!/bin/sh\nexit 0\n' >path/$player
        chmod +x path/$player
    done
    python3 - $number $cookie <<'P'
import struct, sys
part = lambda b: struct.pack(">H", len(b)) + b
open("auth", "wb").write(struct.pack(">H", 65535) + part(b"") + part(sys.argv[1].encode()) + part(b"MIT-MAGIC-COOKIE-1") + part(bytes.fromhex(sys.argv[2])))
P
    python3 "$tests/fake_x11.py" "$socket" $cookie >x.log 2>&1 &
    x=$!
    signs() { # <count> <last colour>
        n=0
        until [ "$(grep -c '^popup' x.log)" -ge "$1" ]; do
            n=$((n + 1))
            [ $n -gt 100 ] && { cat x.log; return 1; }
            sleep 0.1
        done
        grep '^popup' x.log | tail -1 | grep -q " $2\$"
    }
    screen="DISPLAY=:$number XAUTHORITY=$dir/auth"
    run "$screen $bin/enc get my.vault github"; sees hunter2
    ok "a green tick for the face" signs 1 green
    echo 10 >answer
    run "$screen $bin/enc list my.vault"; sees "no matching face"
    sees "Master password:"; line pw; sees github
    ok "a red cross for no face" signs 2 red
    echo 0 >answer
    ok "no crash in the popup" fails grep -E "Traceback|Assertion" x.log
fi

# not in scripts, and not when ENC_PASSWORD is set
: >used
printf 'pw\n' | "$bin/enc" list my.vault >script.out 2>&1
ok "a script uses the password" grep -q github script.out
run "ENC_PASSWORD=pw $bin/enc list my.vault"; sees github
ok "camera unused in scripts" test ! -s used

# a face cannot change who gets in
run "$bin/enc passwd my.vault"; sees "Master password:"; line pw
sees "New password:"; line new; sees "Repeat"; line new; sees "Password changed"
run "$bin/enc usb-add my.vault /"; sleep 0.3
ok "camera unused for changes" test ! -s used
# but it goes on working after a password change
run "$bin/enc list my.vault"; sees "Unlocked with your face"; sees github

# a copy on another computer does not open
printf 'computerB' >computer
run "$bin/enc list my.vault"; sees "cannot be read on this computer"
sees "Master password:"; line new; sees github
printf 'computerA' >computer

# setting up again replaces the old key
cp my.vault.face old.face
run "$bin/enc face-add my.vault"; sees "Master password:"; line new
sees "now opens with your face"
cp my.vault.face new.face
cp old.face my.vault.face
run "$bin/enc list my.vault"; sees "does not know your face any more"
sees "Master password:"; line new; sees github
cp new.face my.vault.face

# in the menus; it is not a USB key, so nothing locks the vault
mkdir -p home/.local/share/enc empty
cp my.vault my.vault.face home/.local/share/enc/
run "cd empty; $bin/enc"; sees "Face unlock (beta)"
t send-keys Enter; sees "1 of 1"
sleep 1; sees "1 of 1"
t send-keys q; sees "Vault locked."
t send-keys q; sees "shell>"
run "cd .."

# removing: the key is gone from the vault, not only the file
run "$bin/enc face-remove my.vault"; sees "Master password:"; line new
sees "does not open my.vault any more"
ok "face file is gone" test ! -e my.vault.face
cp new.face my.vault.face
run "$bin/enc list my.vault"; sees "does not know your face any more"
sees "Master password:"; line new; sees github
rm my.vault.face
run "$bin/enc face-remove my.vault"; sees "not set up"

# damaged files, and no enc-face installed
head -c 5000 /dev/urandom >my.vault.face
run "$bin/enc list my.vault"; sees "cannot be read"; sees "Master password:"
line new; sees github
cp new.face my.vault.face
rm bin/enc-face
run "$bin/enc list my.vault"; sees "not installed"; sees "Master password:"
line new; sees github
ok "no memory errors" fails grep "Sanitizer\|runtime error" terminal.log

echo "face: $checks checks, $failed failed"
[ $failed -eq 0 ]
