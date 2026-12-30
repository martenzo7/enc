#!/bin/sh
# Talks to "encd serve --web" as the page does, and as an attacker would.
# usage: test_web.sh <directory with enc and encd>
command -v curl >/dev/null || { echo "web: SKIPPED, needs curl"; exit 0; }
bin=$(cd "$1" && pwd) || exit 1
dir=$(mktemp -d /tmp/enc-web-XXXXXX) || exit 1
port=$((26000 + $$ % 2000))
sync_port=$((port + 2000))
checks=0
failed=0
server=
near=
trap 'kill $server $near 2>/dev/null; rm -rf "$dir"' EXIT
trap 'exit 1' INT TERM
cd "$dir" || exit 1
mkdir home sticks
export HOME="$dir/home" ENC_USB_DIR="$dir/sticks"
unset XDG_DATA_HOME ENC_PASSWORD DISPLAY WAYLAND_DISPLAY

# req <expected status> <text in the answer or ""> <curl arguments...>
req() {
    want=$1 text=$2
    shift 2
    got=$(curl -s -m 20 -o out -w '%{http_code}' "$@")
    checks=$((checks + 1))
    if [ "$got" != "$want" ] ||
        { [ -n "$text" ] && ! grep -qF -- "$text" out; }; then
        failed=$((failed + 1))
        echo "FAILED ($got, wanted $want '$text'): $*"
        head -c 600 out
        echo
    fi
}
# call <status> <text> <name> [field=value...]
call() {
    want=$1 text=$2 name=$3
    shift 3
    for f in "$@"; do
        set -- "$@" --data-urlencode "$f"
        shift
    done
    req "$want" "$text" -X POST -H "X-Enc-Token: $token" "$@" "$url/api/$name"
}

# enc itself has no web server
"$bin/enc" web >out 2>&1
rc=$? checks=$((checks + 1))
[ $rc -eq 2 ] && grep -q usage out || { failed=$((failed + 1)); echo "FAILED: enc web"; }

"$bin/encd" init srv 2>/dev/null
"$bin/encd" serve srv 127.0.0.1 $sync_port --web-origin http://x.example 2>/dev/null
rc=$? checks=$((checks + 1))
[ $rc -eq 2 ] || { failed=$((failed + 1)); echo "FAILED: accepted an http origin"; }
"$bin/encd" add srv osman "$(printf %063d8 0)" >/dev/null 2>&1
pw='master & pass=100%'
file=srv/users/osman/vault
ENC_PASSWORD=$pw "$bin/enc" init osman.vault 2>/dev/null
cp osman.vault $file
"$bin/encd" serve srv 127.0.0.1 $sync_port --web-port $port --web-origin https://vault.example.com 2>server.log &
server=$!
n=0
until grep -q 'page at' server.log || [ $n -gt 50 ]; do sleep 0.1; n=$((n + 1)); done
url=http://127.0.0.1:$port token=

# getting in
req 200 "app.js" "$url/"
checks=$((checks + 1))
curl -si "$url/" | grep -q "Content-Security-Policy: default-src 'none'" || { failed=$((failed + 1)); echo "FAILED: no CSP"; }
call 200 '"open":false' status
call 409 "logged out" entries
token=$(printf %064d 0)
call 409 "logged out" entries
for name in unlock create sync device connect usb-add start; do call 404 "" $name; done
call 400 "Wrong user name or password" login user=osman password=no
call 400 "Wrong user name or password" login user=nobody "password=$pw"
call 400 "Wrong user name or password" login user=../osman "password=$pw"
call 200 token login user=osman "password=$pw"
token=$(grep -oE '[0-9a-f]{64}' out)

# other websites, other names for this computer, other methods
req 403 "" -X POST -H "X-Enc-Token: $token" -H "Host: evil.example:$port" "$url/api/status"
req 403 "" -X POST -H "X-Enc-Token: $token" -H "Origin: http://evil.example" "$url/api/status"
req 403 "" -X POST -H "X-Enc-Token: $token" -H "Origin: null" "$url/api/status"
req 200 "" -X POST -H "X-Enc-Token: $token" -H "Origin: $url" "$url/api/status"
req 404 "" -H "X-Enc-Token: $token" "$url/api/status"
req 404 "" --path-as-is "$url/../../etc/passwd"

# broken requests
req 400 "" -X POST -H "Transfer-Encoding: chunked" -d x "$url/api/status"
req 400 "" -X POST -H "Content-Length: 1x" -d "" "$url/api/status"
head -c 70000 /dev/zero | tr '\0' a >big
req 413 "" -H "Expect:" -d @big "$url/api/status"
python3 - $port <<'PY'
import os, random, socket, sys
random.seed(1)
good = b"POST /api/login HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nContent-Length: 6\r\n\r\nuser=%%" % int(sys.argv[1])
for i in range(300):
    b = bytearray(good)
    for _ in range(random.randrange(1, 6)):
        b[random.randrange(len(b))] = random.randrange(256)
    if i % 3 == 0: b = b[:random.randrange(len(b))]
    s = socket.create_connection(("127.0.0.1", int(sys.argv[1])))
    s.sendall(bytes(b)); s.close()
PY
call 200 '"open":true' status

req 200 "" -X POST -H "X-Enc-Token: $token" -H "Host: vault.example.com" -H "Origin: https://vault.example.com" "$url/api/status"
req 403 "" -X POST -H "X-Enc-Token: $token" -H "Origin: http://vault.example.com" "$url/api/status"

# secrets
call 200 '"entries":[]' entries
call 200 "" save "name=git hub" user=osman "secret=a&b=c%+ü\"<script>"
call 400 "already a secret" save "name=git hub" user= secret=x
call 400 "Enter a name" save name= user= secret=x
call 200 '"name":"git hub"' entries
id=$(grep -oE '"id":"[0-9a-f]+' out | cut -d'"' -f4)
call 200 'a&b=c%+ü\u0022<script>' reveal "id=$id"
call 200 "" save "id=$id" name=github user=new
call 404 "" reveal "id=$id"
id=$(printf github | od -An -tx1 | tr -d ' \n')
call 200 'a&b=c%+ü' reveal "id=$id"
call 400 "too long" save name=big user= "secret=$(head -c 5000 big)"
odd=$(printf 'bad\033[2J\377')
call 200 "" save "name=$odd" user= secret=1
call 200 '\u001b[2J' entries
checks=$((checks + 1))
python3 -c 'import json; assert len(json.load(open("out"))["entries"]) == 2' || { failed=$((failed + 1)); echo "FAILED: not valid JSON"; }
call 200 "" delete "id=$(printf '%s' "$odd" | od -An -tx1 | tr -d ' \n')"

checks=$((checks + 1))
[ -s srv/users/osman/vault.old ] || { failed=$((failed + 1)); echo "FAILED: no vault.old"; }

# logging out, and in again
call 200 "" lock
call 409 "logged out" reveal "id=$id"
token=
call 200 token login user=osman "password=$pw"
token=$(grep -oE '[0-9a-f]{64}' out)

# another program changes the file: nothing gets lost
ENC_PASSWORD=$pw "$bin/enc" add $file other >/dev/null 2>&1 <<X
u
s
X
call 409 "Not saved" save name=lost user= secret=1
token=
call 200 token login user=osman "password=$pw"
token=$(grep -oE '[0-9a-f]{64}' out)
call 200 '"name":"other"' entries

# the master password
call 400 "current password is wrong" passwd old=x new=y
call 200 '"removed":0' passwd "old=$pw" new=second
call 200 "" lock
token=
call 400 "Wrong" login user=osman "password=$pw"
call 200 token login user=osman password=second
token=$(grep -oE '[0-9a-f]{64}' out)

# a second user sees only their own vault
"$bin/encd" add srv eve "$(printf %063d9 0)" >/dev/null 2>&1
ENC_PASSWORD=evepw "$bin/enc" init eve.vault 2>/dev/null
cp eve.vault srv/users/eve/vault
first=$token token=
call 400 "Wrong" login user=eve password=second
call 200 token login user=eve password=evepw
token=$(grep -oE '[0-9a-f]{64}' out)
[ "$token" != "$first" ] || { failed=$((failed + 1)); echo "FAILED: same token"; }
call 200 '"entries":[]' entries

# USB keys
id=$(printf %032d 7) key=$(printf %064d 8)
call 400 "not a valid" key-add key_id=12 "key=$key"
call 200 "" key-add "key_id=$id" "key=$key"
call 400 "already" key-add "key_id=$id" "key=$key"
call 200 "" lock
call 409 "logged out" entries
call 400 "does not open" login user=eve "key_id=$id" "key=$(printf %064d 9)"
call 400 "does not open" login user=osman "key_id=$id" "key=$key"
call 200 token login user=eve "key_id=$id" "key=$key"
token=$(grep -oE '[0-9a-f]{64}' out)
call 400 "wrong" keys-remove password=no
call 200 "" keys-remove password=evepw
call 200 "" lock
token=
call 400 "does not open" login user=eve "key_id=$id" "key=$key"

# a stick in the server only counts for the user who runs encd, and never
# behind a proxy, where everybody looks the same
head -c 48 /dev/urandom >random
{ printf ENCUSBK1; cat random; } >sticks/enc.key
call 403 "server's computer" login-stick user=osman
call 200 '"local":false' status
call 200 '"usb":0' status
"$bin/encd" serve srv 127.0.0.1 $((sync_port + 4000)) --web-port $((port + 8000)) 2>near.log &
near=$!
n=0
until grep -q 'page at' near.log || [ $n -gt 50 ]; do sleep 0.1; n=$((n + 1)); done
url=http://127.0.0.1:$((port + 8000))
call 200 '"usb":1' status
call 400 "does not open a vault" login-stick user=osman
req 403 "" -X POST -H "Origin: http://evil.example" "$url/api/login-stick"
call 200 token login user=eve password=evepw
token=$(grep -oE '[0-9a-f]{64}' out)
hex=$(od -An -v -tx1 random | tr -d ' \n')
call 200 "" key-add "key_id=$(echo "$hex" | cut -c1-32)" "key=$(echo "$hex" | cut -c33-96)"
call 200 "" lock
token=
call 200 '"user":"eve"' login-stick user=
call 200 '"user":"eve"' login-stick user=osman
token=$(grep -oE '[0-9a-f]{64}' out)
call 200 '"entries":[]' entries
sleep 1.2
rm sticks/enc.key
sleep 2.2
call 409 "logged out" entries

# another user of the same computer gets nothing from the stick
{ printf ENCUSBK1; cat random; } >sticks/enc.key
kill $near; near=
echo 'unsigned getuid(void) { return 54321; }' >other.c
if cc -shared -fPIC -w -o other.so other.c 2>/dev/null && [ -x "$bin/../encd" ]; then
    # encd believes that it is run by someone else than curl
    LD_PRELOAD=./other.so "$bin/../encd" serve srv 127.0.0.1 $((sync_port + 4000)) --web-port $((port + 8000)) 2>other.log &
    near=$!
    n=0
    until grep -q 'page at' other.log || [ $n -gt 50 ]; do sleep 0.1; n=$((n + 1)); done
    token=
    call 200 '"local":false' status
    call 200 '"usb":0' status
    call 403 "server's computer" login-stick user=eve
    kill $near; near=
else
    echo "web: SKIPPED the check with another user"
fi
checks=$((checks + 1))
if grep -E "ERROR|runtime error" near.log; then failed=$((failed + 1)); fi
url=http://127.0.0.1:$port token=

# guessing: a break after a few mistakes, for this user name only
for i in 1 2 3 4 5; do call 400 "Wrong" login user=mallory password=$i; done
call 429 "Too many" login user=mallory password=6
token=$first
call 200 '"name":"other"' entries
checks=$((checks + 1))
if grep -E "ERROR|runtime error" server.log; then failed=$((failed + 1)); fi

# stopping encd stops the page too, also when it is killed hard
kill -9 $server; server=
sleep 0.5
checks=$((checks + 1))
curl -s -m 2 "$url/" >/dev/null && { failed=$((failed + 1)); echo "FAILED: the page outlived encd"; }

echo "web: $checks checks, $failed failed"
[ $failed -eq 0 ]
