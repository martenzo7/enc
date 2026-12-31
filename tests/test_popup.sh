#!/bin/sh
# Tests the popup with a pretend X11 server and a pretend USB stick, so nothing
# appears on your screen and your autostart folder is not touched.
# usage: test_popup.sh <directory with enc>
command -v python3 >/dev/null || { echo "popup: SKIPPED, needs python3"; exit 0; }
bin=$(cd "$1" && pwd) || exit 1
number=$((60000 + $$ % 5000))
socket=/tmp/.X11-unix/X$number
if [ ! -w /tmp/.X11-unix ]; then
    echo "popup: SKIPPED, no folder for X11 sockets"
    exit 0
fi
dir=$(mktemp -d /tmp/enc-popup-XXXXXX) || exit 1
checks=0
failed=0
x=
server=
trap 'tmux -L "enc-popup-$$" kill-server 2>/dev/null; HOME="$dir/my home" "$bin/enc" popup off 2>/dev/null; kill $x $server 2>/dev/null; rm -rf "$dir" "$socket"' EXIT
trap 'exit 1' INT TERM
cd "$dir" || exit 1
mkdir "my home" stick fake
# a pretend sound player, so that the tests are silent
cat >fake/pw-play <<'P'
#!/bin/sh
cat "$1" >"$SOUNDS/$(date +%s%N).wav"
P
printf '#!/bin/sh\nexit 1\n' >fake/paplay
cp fake/paplay fake/aplay
chmod +x fake/*
export SOUNDS="$dir" PATH="$dir/fake:$PATH"
export HOME="$dir/my home" ENC_USB_DIR="$dir/stick" XAUTHORITY="$dir/auth"
unset XDG_DATA_HOME XDG_CONFIG_HOME ENC_PASSWORD WAYLAND_DISPLAY DISPLAY

ok() { # <what> <command...>
    what=$1
    shift
    checks=$((checks + 1))
    "$@" >out 2>&1 || {
        failed=$((failed + 1))
        echo "FAILED: $what"
        cat out x.log 2>/dev/null
    }
}
no() { ! "$@"; }
lines() { # <count> <text>: wait until x.log has that many of these lines
    n=0
    until [ "$(grep -c -- "$2" x.log)" -ge "$1" ]; do
        n=$((n + 1))
        [ $n -gt 120 ] && return 1
        sleep 0.1
    done
    [ "$(grep -c -- "$2" x.log)" -eq "$1" ]
}
data="$HOME/.local/share/enc"
start="$HOME/.config/autostart/enc-popup.desktop"

# no desktop: a clear message, and nothing is set up
ok "says there is no desktop" sh -c '"$1/enc" popup on 2>&1 | grep "no desktop"' - "$bin"
ok "no autostart file then" no test -e "$start"

cookie=00112233445566778899aabbccddeeff
python3 - "$number" "$cookie" <<'P'
import struct, sys
part = lambda b: struct.pack(">H", len(b)) + b
entry = lambda family, host, number, cookie: struct.pack(">H", family) + part(host) + part(number) + part(b"MIT-MAGIC-COOKIE-1") + part(cookie)
number, cookie = sys.argv[1].encode(), bytes.fromhex(sys.argv[2])
open("auth", "wb").write(entry(256, b"other", number, b"x" * 16) + entry(65535, b"", b"1", b"y" * 16) + entry(65535, b"", number, cookie))
P
python3 "$OLDPWD/tests/fake_x11.py" "$socket" $cookie >x.log 2>&1 &
x=$!
export DISPLAY=:$number
ok "pretend server" lines 1 listening

# the demo: centre of the main screen (1000..3000), at its top, twice as big
ok "demo" "$bin/enc" popup test
ok "a tick" grep -q "^popup 1760 40 480 400 no-clicks green$" x.log
ok "a cross" grep -q "^popup 1760 40 480 400 no-clicks red$" x.log
cat >sounds.py <<'P'
import glob, math, struct, sys, wave
files = sorted(glob.glob("*.wav"))
assert len(files) == 2, files
def power(s, hz):
    a = sum(v * math.cos(2 * math.pi * hz * i / 44100) for i, v in enumerate(s))
    b = sum(v * math.sin(2 * math.pi * hz * i / 44100) for i, v in enumerate(s))
    return math.hypot(a, b) / len(s)
for file, notes, others in zip(files, [(880, 1318.5), (165, 131)], [(165, 131), (880, 1318.5)]):
    w = wave.open(file)
    assert (w.getnchannels(), w.getsampwidth(), w.getframerate()) == (1, 2, 44100)
    s = struct.unpack("<%dh" % w.getnframes(), w.readframes(w.getnframes()))
    start = 1460 * 441 // 10
    assert not any(s[:start]), "sound before the sign"
    s = s[start:]
    assert 6000 < max(map(abs, s)) < 31000, "too quiet or distorted"
    assert abs(s[0]) < 300 and abs(s[-1]) < 300, "clicks"
    for n, o in zip(notes, others):
        assert power(s, n) > 200 and power(s, o) < power(s, n) / 4, (file, n)
P
ok "the right sounds" python3 sounds.py
ok "bad cookie" sh -c 'XAUTHORITY=/dev/null "$1/enc" popup test 2>&1 | grep "cannot use"' - "$bin"

# face unlock: stays until it is told how it went, and goes if enc stops
before=$(grep -c "^popup" x.log)
started=$(date +%s%N)
(sleep 2.5; printf y) | "$bin/enc" popup face
ok "face, opened" lines $((before + 1)) "^popup"
ok "then a green tick" sh -c 'grep "^popup" x.log | tail -1 | grep "no-clicks green$"'
ok "not before the answer" test $((($(date +%s%N) - started) / 1000000)) -gt 3900
printf n | "$bin/enc" popup face
ok "face, not opened" sh -c 'grep "^popup" x.log | tail -1 | grep "no-clicks red$"'
sleep 1.5 | "$bin/enc" popup face
ok "no sign if enc stops" sh -c 'grep "^popup" x.log | tail -1 | grep "no-clicks$"'
ok "three popups" lines $((before + 3)) "^popup"

# on: runs by itself, and only once
mkdir -p "$data"
ENC_PASSWORD=x "$bin/enc" init "$data/my.vault" 2>/dev/null
ok "on" "$bin/enc" popup on
ok "on again" "$bin/enc" popup on
ok "only one runs" sh -c '"$1/enc" popup 2>&1 | grep "already running"' - "$bin"
ok "autostart file" grep -qF "Exec=\"$bin/enc\" popup" "$start"

# a key for another vault, a damaged one, no key, and the right one
{ printf ENCUSBK1; head -c 48 /dev/urandom; } >stick/enc.key
ok "a strange key: cross" lines 3 " red"
rm stick/enc.key
sleep 3.5
echo hello >stick/enc.key
ok "a damaged key: cross" lines 4 " red"
rm stick/enc.key
touch stick/holiday.jpg
sleep 3.5
ok "an ordinary stick: nothing" lines 7 "^popup"
ENC_USB_DIR= ; export ENC_USB_DIR
key=$(mktemp -p "$dir")
if unshare -rm true 2>/dev/null; then
    # let "enc usb-add" make a real key, on a small memory disk
    ENC_PASSWORD=x unshare -rm sh -c 'mount -t tmpfs none /mnt && "$1/enc" usb-add "$2" /mnt && cat /mnt/enc.key >"$3"' - "$bin" "$data/my.vault" "$key" >add.log 2>&1
    cp "$key" stick/enc.key
    ok "the right key: tick" lines 3 " green"
    ok "one popup for each key" lines 8 "^popup"
fi

# off, and the end of the desktop session
"$bin/enc" popup off 2>/dev/null
ok "stopped" lines 7 closed
ok "autostart file removed" no test -e "$start"
ok "off again" "$bin/enc" popup off
ok "on once more" "$bin/enc" popup on
"$bin/enc" popup off 2>/dev/null

# the page of encd brings it along, for keys of the server's vaults
if command -v curl >/dev/null && [ -s stick/enc.key ]; then
    export ENC_USB_DIR="$dir/stick"
    port=$((34000 + $$ % 2000))
    mv "$data/my.vault" there.copy
    "$bin/encd" init srv 2>/dev/null
    "$bin/encd" add srv osman "$(printf %063d8 0)" >/dev/null 2>&1
    cp there.copy srv/users/osman/vault
    before=$(grep -c "^popup" x.log)
    "$bin/encd" serve srv 127.0.0.1 $((port + 2000)) --web-port $port 2>encd.log &
    server=$!
    sleep 1.5
    login() { curl -s -m 5 -X POST -d user=osman "http://127.0.0.1:$port/api/login-stick"; }
    ok "log in with the key that is in" sh -c 'curl -s -m 5 -X POST -d user=osman "$1" | grep "\"wait\":1[0-9][0-9][0-9]}"' - "http://127.0.0.1:$port/api/login-stick"
    ok "a tick on login" lines $((before + 1)) "^popup"
    ok "and it is green" sh -c 'grep "^popup" x.log | tail -1 | grep green'
    mv stick/enc.key good.key
    sleep 3.5
    cp good.key stick/enc.key # plugged in, and the page logs in at once
    sleep 3.5
    login >/dev/null
    ok "only one sign for both" lines $((before + 2)) "^popup"
    sleep 3.5
    ok "still only one" lines $((before + 2)) "^popup"
    ok "it is green too" sh -c 'grep "^popup" x.log | tail -1 | grep green'
    { printf ENCUSBK1; head -c 48 /dev/urandom; } >stick/enc.key
    login >/dev/null
    ok "a cross when the login fails" sh -c 'sleep 3.5; grep "^popup" x.log | tail -1 | grep red'
    kill -9 $server
    sleep 0.5
    ok "ends with encd" sh -c 'DISPLAY= "$1/enc" popup 2>&1 | grep "no desktop"' - "$bin"
    ok "no memory problems" no grep -E "ERROR|runtime error" encd.log
fi
# opening a vault in the menus, with no popup running
if command -v tmux >/dev/null && [ -s good.key ]; then
    export ENC_USB_DIR="$dir/stick"
    t() { tmux -L "enc-popup-$$" "$@"; }
    screen() {
        n=0
        until t capture-pane -p | grep -qF -- "$1"; do
            n=$((n + 1))
            [ $n -gt 100 ] && { t capture-pane -p; return 1; }
            sleep 0.1
        done
    }
    # does the text appear together with the mark? 0.4 s apart is allowed,
    # because looking at the screen takes time too
    cat >together.py <<'P'
import subprocess, sys, time
text, marks = sys.argv[2], int(sys.argv[3])
shown = None
for i in range(400):
    now = time.monotonic_ns() // 1000000
    if shown is None and text in subprocess.run(["tmux", "-L", sys.argv[1], "capture-pane", "-p"], capture_output=True, text=True).stdout:
        shown = now
    lines = [l for l in open("x.log") if l.startswith("mark")]
    if shown and len(lines) > marks:
        apart = shown - int(lines[marks].split()[1])
        print("apart:", apart, "ms")
        sys.exit(abs(apart) > 400)
    time.sleep(0.02)
sys.exit("never both")
P
    marks() { grep -c "^mark" x.log; }
    together() { python3 together.py "enc-popup-$$" "$1" "$2"; }
    cp there.copy "$data/my.vault"
    cp good.key stick/enc.key
    before=$(grep -c "^popup" x.log)
    t -f /dev/null new-session -d -x 80 -y 24 "$bin/enc"
    screen "Open a vault"
    m=$(marks)
    t send-keys Enter
    ok "opens together with the tick" together "Nothing here yet" $m
    ok "a tick for opening" lines $((before + 1)) "^popup"
    ok "in green" sh -c 'grep "^popup" x.log | tail -1 | grep green'
    ok "nothing on the terminal" screen "Nothing here yet"
    t send-keys q
    screen "Vault locked"
    { printf ENCUSBK1; head -c 48 /dev/urandom; } >stick/enc.key
    t send-keys Enter
    ok "a wrong key: asks" screen "Master password:"
    ok "a cross for it" lines $((before + 2)) "^popup"
    ok "in red" sh -c 'grep "^popup" x.log | tail -1 | grep red'
    t send-keys x Enter
    screen "Nothing here yet"
    sleep 3.5
    ok "no sign for a password" lines $((before + 2)) "^popup"
    # with the popup on, still one sign and not two
    "$bin/enc" popup on 2>/dev/null
    t send-keys q
    screen "Vault locked"
    cp good.key stick/enc.key
    m=$(marks)
    t send-keys Enter
    ok "together with the popup on" together "Nothing here yet" $m
    ok "one sign with the popup on" lines $((before + 3)) "^popup"
    sleep 3.5
    ok "still one" lines $((before + 3)) "^popup"
    # plugged in while it asks for the password
    t send-keys q
    screen "Vault locked"
    rm stick/enc.key
    t send-keys Enter
    screen "Master password:"
    sleep 3.5
    m=$(marks)
    cp good.key stick/enc.key
    ok "together after plugging in" together "Nothing here yet" $m
    t kill-server
    "$bin/enc" popup off 2>/dev/null
fi
ok "on for the last time" "$bin/enc" popup on
kill $x
x=
sleep 1
ok "ends with the desktop" sh -c 'DISPLAY= "$1/enc" popup 2>&1 | grep "no desktop"' - "$bin"
ok "no crash" no grep -E "Traceback|Assertion" x.log

echo "popup: $checks checks, $failed failed"
[ $failed -eq 0 ]
