#!/bin/sh
# Exercise the real init dispatch and stop wait with a simulated Entware
# rc.func. No process signals, firewall changes or /opt writes on the host.
set -eu

repo=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
init="$repo/packages/keenetic/keen-pbr-sx/files/opt/etc/init.d/S80keen-pbr-sx"
pkg="$repo/packages/keenetic/keen-pbr-sx/files"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

cat > "$tmp/rc.func" <<'EOF'
case "$1" in
    stop)
        echo stop >> "$TRACE"
        [ -f "$RUNNING" ] || exit 1
        case "$STOP_MODE" in
            stuck) exit 1 ;;
            race) rm -f "$RUNNING"; exit 1 ;;
            *) rm -f "$RUNNING"; exit 0 ;;
        esac
        ;;
    start)
        echo start >> "$TRACE"
        [ ! -f "$RUNNING" ] || exit 90
        [ "$START_RC" = 0 ] || exit "$START_RC"
        touch "$RUNNING"
        exit 0
        ;;
esac
exit 99
EOF

# Extract the actual lifecycle code, replacing only the external rc.func
# and interface-forward paths. Stub hardware-specific preparation.
cat > "$tmp/init" <<'EOF'
#!/bin/sh
PROCS=keen-pbr-sx
STOP_WAIT_SECONDS=2
pidof() { [ -f "$RUNNING" ]; }
sleep() { :; }
log_warn() { echo warn >> "$TRACE"; }
log_error() { echo error >> "$TRACE"; }
stop_xray() {
    [ ! -f "$RUNNING" ] || exit 91
    echo xray >> "$TRACE"
}
prepare_start() { echo prepare >> "$TRACE"; }
prepare_stop() { :; }
cleanup_after_stop() { :; }
EOF
awk '/^wait_for_daemon_stop\(\)/ { keep=1 } keep { print }' "$init" |
    sed 's@/opt/etc/init.d/rc.func@'"$tmp"'/rc.func@g; s@/opt/usr/lib/keen-pbr-sx/interface-forward.sh@'"$tmp"'/forward@g' >> "$tmp/init"
chmod +x "$tmp/init"
cat > "$tmp/forward" <<'EOF'
#!/bin/sh
echo forward >> "$TRACE"
EOF
chmod +x "$tmp/forward"

export RUNNING="$tmp/running" TRACE="$tmp/trace" STOP_MODE=normal START_RC=0
fail() { echo "Keenetic restart: $*" >&2; exit 1; }
assert_trace() {
    actual=$(tr '\n' ' ' < "$TRACE")
    [ "$actual" = "$1" ] || fail "expected [$1], got [$actual]"
}
run_case() {
    state="$1"; STOP_MODE="$2"; action="$3"; START_RC="$4"
    expected_rc="$5"; expected_trace="$6"
    rm -f "$RUNNING"
    [ "$state" != running ] || touch "$RUNNING"
    : > "$TRACE"
    rc=0
    "$tmp/init" "$action" || rc=$?
    [ "$rc" = "$expected_rc" ] || fail "$action: expected rc=$expected_rc, got $rc"
    assert_trace "$expected_trace"
}

run_case stopped normal restart 0 0 'xray prepare start forward '
run_case stopped normal restartall 0 0 'xray prepare start forward '
run_case running normal restart 0 0 'stop xray prepare start forward '
run_case running race restart 0 0 'stop warn xray prepare start forward '
run_case running stuck restart 0 1 'stop warn error '
run_case stopped normal restart 7 7 'xray prepare start '

# Exercise both real postinst variants and prerm with a synchronous stand-in
# for start_detached (opkg's process-group handling is hardware-tested).
cat > "$tmp/pkg.sh" <<'EOF'
migrate_from_legacy() { :; }
record_dnsmasq_state() { :; }
real_removal() { return 1; }
start_detached() { "$@"; }
EOF
export KEEN_PBR_PKG_LIB="$tmp/pkg.sh" KEEN_PBR_INIT="$tmp/init"
export KEEN_PBR_HOOK="$tmp/no-hook" PKG_UPGRADE=1
STOP_MODE=normal
START_RC=0
for postinst in postinst postinst-headless; do
    touch "$RUNNING"
    : > "$TRACE"
    # Redirect the maintainer script's absolute mkdir/config paths.
    sed 's@/opt/usr/lib/keen-pbr-sx@'"$tmp"'/lib@g; s@/opt/etc/keen-pbr-sx/config.json@'"$tmp"'/config.json@g' \
        "$pkg/$postinst" > "$tmp/postinst"
    sh "$pkg/prerm" upgrade >/dev/null
    [ ! -f "$RUNNING" ] || fail "prerm did not stop daemon"
    sh "$tmp/postinst" >/dev/null
    [ -f "$RUNNING" ] || fail "$postinst did not start daemon"
    assert_trace 'stop xray xray prepare start forward '
done

echo 'Keenetic restart and upgrade: PASS'
