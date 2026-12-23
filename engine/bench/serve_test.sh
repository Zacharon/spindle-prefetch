#!/bin/bash
# Functional test of the exec-triggered daemon (run with sudo):
#   sudo engine/bench/serve_test.sh
# Starts `spindled serve` on engine/profiles, makes Xed's profile cold,
# launches Xed as you on a private display and checks that the daemon saw
# the exec, prefetched the profile, and skipped a second, already-warm launch.
set -uo pipefail
engine=$(cd "$(dirname "$0")/.." && pwd)
spindle=$(cd "$engine/.." && pwd)
[ "$(id -u)" = 0 ] || { echo "run with sudo" >&2; exit 1; }
user=${SUDO_USER:?run this through sudo}
bin="${SPINDLED:-$engine/dist/spindled}"   # frozen copy, unaffected by rebuilds
profile="$engine/profiles/xed.json"
[ -f "$profile" ] || { echo "learn a profile first: sudo engine/bench/learn.sh /usr/bin/xed" >&2; exit 1; }
work=$(mktemp -d /var/tmp/spindled-servetest.XXXXXX)
chmod 711 "$work"   # traversable, not listable or writable by anyone but root
log="$work/serve.log"
envfile="$work/session.env"
install -m 600 /dev/null "$log"
# Sourced by the user's shell below: owned by the user, mode 600, inside a
# directory only root can modify. (It used to be mode 666, i.e. any local
# user could inject commands into the invoker's shell.)
install -m 600 -o "$user" /dev/null "$envfile"
stage=${XVFB_BIN:-/usr/bin}  # where xvfb-run lives
pass=0; fail=0
check() { if [ "$2" = ok ]; then echo "PASS $1  $3"; pass=$((pass+1)); else echo "FAIL $1  $3"; fail=$((fail+1)); fi; }

cleanup() {
    [ -n "${serve:-}" ] && kill -TERM "$serve" 2>/dev/null && wait "$serve" 2>/dev/null
    [ -n "${session:-}" ] && kill -TERM -- "-$session" 2>/dev/null
    # Written as the user: root must not follow a symlink planted at this path.
    sudo -u "$user" tee "$engine/serve-test.log" < "$log" >/dev/null 2>&1
    rm -rf "$work"
}
trap cleanup EXIT

# engine/profiles is owned by the user, which `serve` refuses by default; opt in
# explicitly (only world-readable files from it are ever prefetched).
"$bin" serve --profiles "$engine/profiles" --allow-user-profiles --cooldown-s 0 > "$log" 2>&1 &
serve=$!
for _ in $(seq 300); do grep -q '"event":"profiles"' "$log" && break; sleep 0.1; done
sleep 2   # first plan build happens right after profiles load
grep -q '"xed"' "$log"; check "daemon loaded xed profile" "$([ $? = 0 ] && echo ok)" "$(grep -m1 profiles "$log")"

setsid sudo -u "$user" env PATH="$stage:/usr/bin:/bin" HOME="$(getent passwd "$user" | cut -d: -f6)" \
    NO_AT_BRIDGE=1 "$stage/xvfb-run" -a -s '-screen 0 1366x768x24 -nolisten tcp' \
    dbus-run-session -- sh -c 'printf "export DISPLAY=%s XAUTHORITY=%s DBUS_SESSION_BUS_ADDRESS=%s\n" \
        "$DISPLAY" "$XAUTHORITY" "$DBUS_SESSION_BUS_ADDRESS" > "$1"; exec sleep 600' sh "$envfile" &
session=$!
for _ in $(seq 100); do [ -s "$envfile" ] && break; sleep 0.1; done

as_user() { sudo -u "$user" bash -c ". '$envfile'; export NO_AT_BRIDGE=1; $1"; }
sectors() { awk '{print $3}' /sys/block/sda/stat; }

as_user "'$bin' evict '$profile' >/dev/null"
before=$(sectors)
as_user "timeout 8 /usr/bin/xed >/dev/null 2>&1"   # killed after 8 s
after=$(sectors)
sleep 1
line=$(grep '"event":"prefetch"' "$log" | grep '"xed"' | tail -1)
check "exec of xed triggered a prefetch" "$([ -n "$line" ] && echo ok)" "$line"
issued=$(echo "$line" | sed -n 's/.*"issued_mib":\([0-9.]*\).*/\1/p')
check "prefetch issued the profile (~20 MiB)" \
    "$(awk -v x="${issued:-0}" 'BEGIN{print (x>15 && x<40)?"ok":""}')" "issued ${issued:-none} MiB"
echo "      disk read during cold launch + prefetch: $(( (after-before)/2048 )) MiB"

as_user "timeout 6 /usr/bin/xed >/dev/null 2>&1"
sleep 1
skip=$(grep -c '"event":"skip_warm"' "$log")
check "second (warm) launch skipped" "$([ "$skip" -ge 1 ] && echo ok)" "skip_warm events: $skip"
errs=$(grep -c '"event":"\(error\|plan_error\)"' "$log")
check "no daemon errors" "$([ "$errs" = 0 ] && echo ok)" "$errs errors"
echo "$pass passed, $fail failed (log: engine/serve-test.log)"
[ "$fail" = 0 ]
