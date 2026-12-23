#!/bin/bash
# Learn a launch profile inside a private X display (run with sudo).
#   sudo engine/bench/learn.sh /usr/bin/xed [rounds]
# The app runs as you, never as root, on a throwaway Xvfb with its own
# session bus, so nothing appears on your desktop. The profile lands in
# engine/profiles/<name>.json, owned by you.
set -euo pipefail
engine=$(cd "$(dirname "$0")/.." && pwd)
spindle=$(cd "$engine/.." && pwd)
[ "$(id -u)" = 0 ] || { echo "run with sudo" >&2; exit 1; }
user=${SUDO_USER:?run this through sudo, not as a root login}
app=${1:?usage: learn.sh /path/to/app [rounds]}
rounds=${2:-4}
name=$(basename "$app")
bin="$engine/target/release/spindled"
[ -x "$bin" ] || { echo "build first: cargo build --release" >&2; exit 1; }
# Root-owned private work dir; the env file inside is owned by the user (who
# writes it) but sits in a directory the user cannot modify, so it cannot be
# swapped for a symlink to a file root would then read back.
work=$(mktemp -d /var/tmp/spindled-learn.XXXXXX)
chmod 711 "$work"
envfile="$work/session.env"
install -m 600 -o "$user" /dev/null "$envfile"
stage=${XVFB_BIN:-/usr/bin}  # where xvfb-run lives

setsid sudo -u "$user" env PATH="$stage:/usr/bin:/bin" HOME="$(getent passwd "$user" | cut -d: -f6)" \
    NO_AT_BRIDGE=1 "$stage/xvfb-run" -a -s '-screen 0 1366x768x24 -nolisten tcp' \
    dbus-run-session -- sh -c 'printf "DISPLAY=%s\nXAUTHORITY=%s\nDBUS_SESSION_BUS_ADDRESS=%s\n" \
        "$DISPLAY" "$XAUTHORITY" "$DBUS_SESSION_BUS_ADDRESS" > "$1"; exec sleep 3600' sh "$envfile" &
session=$!
cleanup() { kill -TERM -- "-$session" 2>/dev/null || true; rm -rf "$work"; }
trap cleanup EXIT

for _ in $(seq 100); do [ -s "$envfile" ] && break; sleep 0.1; done
[ -s "$envfile" ] || { echo "private X session did not start" >&2; exit 1; }
args=()
while IFS= read -r line; do args+=(--env "$line"); done < "$envfile"
args+=(--env NO_AT_BRIDGE=1)

sudo -u "$user" mkdir -p "$engine/profiles"
"$bin" learn --out "$engine/profiles/$name.json" --rounds "$rounds" "${args[@]}" -- "$app"
