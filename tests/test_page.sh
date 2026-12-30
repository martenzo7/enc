#!/bin/sh
# Uses the page in a real (hidden) Chromium, with a pretend USB stick.
# usage: test_page.sh <directory with enc and encd> [folder for screenshots]
browser=$(command -v chromium || command -v chromium-browser || command -v google-chrome)
if [ -z "$browser" ] || ! node -e 'process.exit(typeof WebSocket === "function" ? 0 : 1)' 2>/dev/null; then
    echo "page: SKIPPED, needs Chromium and Node 22 or newer"
    exit 0
fi
if [ -z "$ENC_TEST_INSIDE" ]; then
    if ! unshare -rm true 2>/dev/null; then
        echo "page: SKIPPED, this system does not allow private mounts"
        exit 0
    fi
    # a private view of the system, where /mnt and /media can be replaced
    ENC_TEST_INSIDE=1 exec unshare -rm sh "$0" "$@"
fi
here=$(cd "$(dirname "$0")" && pwd)
bin=$(cd "$1" && pwd) || exit 1
shots=${2:+$(cd "$2" && pwd)}
dir=$(mktemp -d /tmp/enc-page-XXXXXX) || exit 1
trap 'umount /mnt 2>/dev/null; rm -rf "$dir" 2>/dev/null || { sleep 1; rm -rf "$dir"; }' EXIT
mount -t tmpfs none /media 2>/dev/null # hide real sticks
mkdir "$dir/home"
cd "$dir" || exit 1
unset XDG_DATA_HOME ENC_PASSWORD ENC_USB_DIR DISPLAY WAYLAND_DISPLAY
HOME="$dir/home" timeout 100 node "$here/test_page.mjs" "$bin" "$browser" $((30000 + $$ % 2000)) "$shots"
