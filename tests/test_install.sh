#!/bin/sh
# Runs install.sh through a pipe, as users do, into a temporary folder.
# A stand-in for curl supplies this source code instead of GitHub.
# usage: test_install.sh <project folder>
src=$(cd "$1" && pwd) || exit 1
dir=$(mktemp -d /tmp/enc-install-XXXXXX) || exit 1
trap 'rm -rf "$dir"' EXIT
trap 'exit 1' INT TERM
cd "$dir" || exit 1
checks=0
failed=0
ok() { # <description> <command...>
    what=$1
    shift
    checks=$((checks + 1))
    "$@" >/dev/null 2>&1 && return
    failed=$((failed + 1))
    echo "FAILED: $what"
    cat out
}

mkdir -p fake pack/enc-main "my home"
cp -R "$src/Makefile" "$src/data" "$src/include" "$src/src" "$src/web" pack/enc-main/
tar -czf enc.tar.gz -C pack enc-main
cat >fake/curl <<SH
#!/bin/sh
while [ "\$1" != -o ]; do shift; done
cp "$dir/enc.tar.gz" "\$2"
SH
chmod +x fake/curl
unset ENC_SOURCE PREFIX MAKEFLAGS MFLAGS MAKELEVEL

run() { cat "$src/install.sh" | HOME="$dir/my home" PATH="$dir/fake:$PATH" "$@" bash >out 2>&1; }

run env
ok "first install" grep -q "Done" out
ok "enc runs" "my home/.local/bin/enc" generate
ok "encd is there" test -x "my home/.local/bin/encd"
ok "PATH hint" grep -q "add it to your PATH" out
run env ENC_SOURCE="$src" PREFIX="$dir/my home/.local"
ok "update" grep -q "Done" out

# a download that broke off must do nothing at all
head -c 3000 "$src/install.sh" | HOME="$dir/none" bash >out 2>&1
ok "partial script does nothing" test ! -e none

# errors are reported and leave nothing behind
echo broken >enc.tar.gz
HOME="$dir/none" PATH="$dir/fake:$PATH" setsid bash "$src/install.sh" >out 2>&1
ok "damaged download" grep -q "damaged" out
ok "nothing installed" test ! -e none
mkdir tools
for p in bash sh cat uname mktemp rm mkdir id printf apt-get; do
    ln -s "$(command -v $p)" tools/ 2>/dev/null
done
[ -e tools/apt-get ] || { echo '#!/bin/sh' >tools/apt-get; chmod +x tools/apt-get; }
HOME="$dir/none" PATH="$dir/tools" "$(command -v setsid)" "$(command -v bash)" "$src/install.sh" >out 2>&1 </dev/null
ok "names the missing tools" grep -q "libsodium-dev" out
ok "installs nothing unasked" grep -q "Run that command yourself" out

echo "install: $checks checks, $failed failed"
[ $failed -eq 0 ]
