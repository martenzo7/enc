#!/bin/sh
# Runs a real server and several devices on this computer.
# usage: test_sync.sh <directory with enc and encd>
bin=$(cd "$1" && pwd) || exit 1
dir=$(mktemp -d /tmp/enc-sync-XXXXXX) || exit 1
port=$((20000 + $$ % 20000))
server=
checks=0
failed=0
trap 'test -n "$server" && kill "$server" 2>/dev/null; rm -rf "$dir"' EXIT
trap 'exit 1' INT TERM
cd "$dir" || exit 1
export ENC_PASSWORD='test password'

# expect <exit code> <text in the output, or ""> <command...>
expect() {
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
add() { printf 'me\n%s\n' "$3" | "$bin/enc" add "$1" "$2" 2>/dev/null; }

start_server() { # directory
    "$bin/encd" serve "$1" 127.0.0.1 "$port" 2>>log &
    server=$!
    n=0
    until grep -q "listening" log || [ $n -gt 50 ]; do
        sleep 0.1
        n=$((n + 1))
    done
}
stop_server() { kill "$server"; wait "$server" 2>/dev/null; server=; : >log; }

# new_device <identity> <user>
new_device() {
    key=$("$bin/enc" keygen "$1" 2>/dev/null)
    code=$("$bin/encd" add srv "$2" "$key" 2>/dev/null)
    echo "$code" | "$bin/enc" trust "$1" 127.0.0.1 "$port" 2>/dev/null
}

: >log
expect 0 "ready" "$bin/encd" init srv
expect 1 "exists" "$bin/encd" init srv
expect 1 "user names" "$bin/encd" add srv ../evil "$(printf %064d 0)"
expect 1 "not a public key" "$bin/encd" add srv osman ../../x
new_device laptop.id osman; laptop=$key
new_device phone.id osman
new_device other.id someone
start_server srv

# first push, and a second device
"$bin/enc" init a.vault
add a.vault github secret-one
expect 1 "no vault yet" "$bin/enc" pull laptop.id new.vault
expect 0 "Pushed" "$bin/enc" push laptop.id a.vault
expect 0 "Pushed" "$bin/enc" push laptop.id a.vault
expect 0 "Pulled" "$bin/enc" pull phone.id b.vault
expect 0 "secret-one" "$bin/enc" get b.vault github
expect 0 "up to date" "$bin/enc" pull phone.id b.vault

# another user sees nothing of it
expect 1 "no vault yet" "$bin/enc" pull other.id c.vault

# changes travel
add b.vault mail secret-two
expect 0 "changes to push" "$bin/enc" pull phone.id b.vault
expect 0 "Pushed" "$bin/enc" push phone.id b.vault
expect 0 "Pulled" "$bin/enc" pull laptop.id a.vault
expect 0 "secret-two" "$bin/enc" get a.vault mail

# both sides changed: nobody loses data
add a.vault from-a 1
add b.vault from-b 2
expect 0 "Pushed" "$bin/enc" push laptop.id a.vault
expect 1 "changes you do not have" "$bin/enc" push phone.id b.vault
expect 1 "both changed" "$bin/enc" pull phone.id b.vault
expect 0 "from-b" "$bin/enc" list b.vault

# the server holds only encrypted data
checks=$((checks + 1))
if grep -rq -e secret-one -e github srv; then
    failed=$((failed + 1)); echo "FAILED: plain text on the server"
fi

# a server that swaps in a broken vault cannot destroy the local one
cp srv/users/osman/vault good
printf 'ENCVAULT' >srv/users/osman/vault
head -c 500 /dev/urandom >>srv/users/osman/vault
cp a.vault before
expect 1 "unsupported" "$bin/enc" pull laptop.id a.vault
expect 0 "" cmp a.vault before
cp good srv/users/osman/vault

# random bytes do not hurt the server
i=0
while [ $i -lt 20 ]; do
    python3 -c 'import os, socket, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])))
n = int(sys.argv[2])
s.sendall((b"\0\x30" if n % 2 else b"") + os.urandom(n * 7))
s.close()' "$port" $i 2>/dev/null
    i=$((i + 1))
done
expect 0 "up to date" "$bin/enc" pull laptop.id a.vault

# revoked device, and an identity that was never set up
expect 0 "revoked" "$bin/encd" revoke srv "$laptop"
expect 1 "refused" "$bin/enc" pull laptop.id a.vault
expect 0 "Pulled" "$bin/enc" pull phone.id fresh.vault
"$bin/enc" keygen empty.id >/dev/null 2>&1
expect 1 "no server set up" "$bin/enc" pull empty.id x.vault

# a different server on the same address is noticed
stop_server
"$bin/encd" init fake 2>/dev/null
start_server fake
expect 1 "NOT the server" "$bin/enc" push phone.id fresh.vault
grep -E "ERROR|runtime error" log && failed=$((failed + 1))

# passwd and generate
printf 'next one\nnext one\n' | "$bin/enc" passwd a.vault 2>/dev/null
expect 1 "wrong password" "$bin/enc" list a.vault
ENC_PASSWORD='next one' expect 0 "github" "$bin/enc" list a.vault
expect 0 "^\([a-z-]* \)\{7\}[a-z-]*$" "$bin/enc" generate
expect 2 "6 to 32" "$bin/enc" generate 2

echo "sync: $checks checks, $failed failed"
[ $failed -eq 0 ]
