#!/bin/bash
# Learn launch profiles for several apps in one sudo session.
#   sudo engine/bench/learn_all.sh            # default app set below
#   sudo engine/bench/learn_all.sh caja       # only the named entries
# Each app runs as you on one throwaway private X display with its own
# session bus, so nothing appears on your desktop and running instances of
# the same apps (Caja's desktop, your Firefox) are never contacted.
set -euo pipefail
engine=$(cd "$(dirname "$0")/.." && pwd)
spindle=$(cd "$engine/.." && pwd)
[ "$(id -u)" = 0 ] || { echo "run with sudo" >&2; exit 1; }
user=${SUDO_USER:?run this through sudo}
bin="$engine/target/release/spindled"
[ -x "$bin" ] || { echo "build first: cargo build --release" >&2; exit 1; }
stage=${XVFB_BIN:-/usr/bin}  # where xvfb-run lives

# name | command (run as you). Keep each app on its private bus/display.
APPS=(
    "caja|/usr/bin/caja --no-desktop --browser"
    "mate-terminal|/usr/bin/mate-terminal --disable-factory"
    "gnome-calculator|/usr/bin/gnome-calculator"
    "libreoffice|/usr/bin/libreoffice --writer --norestore --nologo"
)

work=$(mktemp -d /var/tmp/spindled-learnall.XXXXXX)
chmod 755 "$work"
envfile="$work/session.env"
install -m 666 /dev/null "$envfile"
setsid sudo -u "$user" env PATH="$stage:/usr/bin:/bin" HOME="$(getent passwd "$user" | cut -d: -f6)" \
    NO_AT_BRIDGE=1 "$stage/xvfb-run" -a -s '-screen 0 1366x768x24 -nolisten tcp' \
    dbus-run-session -- sh -c 'printf "DISPLAY=%s\nXAUTHORITY=%s\nDBUS_SESSION_BUS_ADDRESS=%s\n" \
        "$DISPLAY" "$XAUTHORITY" "$DBUS_SESSION_BUS_ADDRESS" > "$1"; exec sleep 3600' sh "$envfile" &
session=$!
cleanup() { kill -TERM -- "-$session" 2>/dev/null || true; rm -rf "$work"; }
trap cleanup EXIT
for _ in $(seq 100); do [ -s "$envfile" ] && break; sleep 0.1; done
[ -s "$envfile" ] || { echo "private X session did not start" >&2; exit 1; }
envargs=()
while IFS= read -r line; do envargs+=(--env "$line"); done < "$envfile"
envargs+=(--env NO_AT_BRIDGE=1)
sudo -u "$user" mkdir -p "$engine/profiles"

for entry in "${APPS[@]}"; do
    name=${entry%%|*}
    cmd=${entry#*|}
    if [ $# -gt 0 ] && [[ " $* " != *" $name "* ]]; then continue; fi
    echo "== $name: $cmd"
    read -r -a argv <<< "$cmd"
    "$bin" learn --app "$name" --out "$engine/profiles/$name.json" --rounds 4 \
        "${envargs[@]}" -- "${argv[@]}" || echo "!! $name failed, continuing"
done
