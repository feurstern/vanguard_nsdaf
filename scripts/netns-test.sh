#!/usr/bin/env bash
#
# Integration test in a sandboxed virtual network.
#
# Builds a network namespace joined to the host by a veth pair, attaches
# Vanguard to the host end, and pushes real traffic through it with ping and a
# UDP flood. Everything happens inside the sandbox: if the program misbehaves,
# the only connectivity that breaks is a virtual cable that this script deletes
# on the way out.
#
# veth interfaces get `--mode skb` (generic XDP). Native/driver XDP needs driver
# support that veth only partly provides, and the point of this stage is
# behaviour, not throughput -- see scripts/benchmark.sh for that.
#
#   sudo ./scripts/netns-test.sh
#
set -uo pipefail

NS=vanguard-test
HOST_IF=vg-host
PEER_IF=vg-peer
HOST_IP=10.99.0.1
PEER_IP=10.99.0.2
PREFIX=24
PIN_DIR=/sys/fs/bpf/vanguard-netns
BIN=${VANGUARD_BIN:-target/release/vanguard-firewall}
LOG=$(mktemp)
STATE_FILE=$(mktemp -u)
CONF_FILE=$(mktemp -u)
DAEMON_PID=""

PASS=0
FAIL=0

# ------------------------------------------------------------------ reporting

c_red=$'\033[31m'; c_green=$'\033[32m'; c_yellow=$'\033[33m'; c_dim=$'\033[2m'; c_off=$'\033[0m'

info()  { printf '%s==>%s %s\n' "$c_dim" "$c_off" "$*"; }
ok()    { PASS=$((PASS+1)); printf '%sPASS%s %s\n' "$c_green" "$c_off" "$*"; }
bad()   { FAIL=$((FAIL+1)); printf '%sFAIL%s %s\n' "$c_red" "$c_off" "$*"; }
warn()  { printf '%sWARN%s %s\n' "$c_yellow" "$c_off" "$*"; }
die()   { printf '%sERROR%s %s\n' "$c_red" "$c_off" "$*" >&2; exit 1; }

# ------------------------------------------------------------------- teardown

cleanup() {
    local rc=$?
    set +e
    if [[ -n "$DAEMON_PID" ]] && kill -0 "$DAEMON_PID" 2>/dev/null; then
        kill -TERM "$DAEMON_PID" 2>/dev/null
        wait "$DAEMON_PID" 2>/dev/null
    fi
    # Deleting the namespace takes the peer with it; deleting the host end
    # takes the pair. Both are attempted because either may already be gone.
    ip netns del "$NS" 2>/dev/null
    ip link del "$HOST_IF" 2>/dev/null
    rm -rf "$PIN_DIR" 2>/dev/null
    rm -f "$LOG" "$STATE_FILE" "$CONF_FILE"
    return $rc
}
trap cleanup EXIT

# ---------------------------------------------------------------- preflight

[[ $EUID -eq 0 ]] || die "must run as root (XDP needs CAP_BPF and CAP_NET_ADMIN)"
[[ -x $BIN ]] || die "$BIN not found -- run 'cargo build --release' first"
command -v ip >/dev/null || die "'ip' not found (install iproute2)"

if ! mountpoint -q /sys/fs/bpf 2>/dev/null && ! grep -q ' /sys/fs/bpf bpf ' /proc/mounts; then
    info "mounting bpffs on /sys/fs/bpf"
    mount -t bpf bpffs /sys/fs/bpf || die "cannot mount bpffs"
fi

# A leftover sandbox from an interrupted run would make every result below a lie.
ip netns del "$NS" 2>/dev/null
ip link del "$HOST_IF" 2>/dev/null
rm -rf "$PIN_DIR"

# ------------------------------------------------------------------- sandbox

info "building the sandbox: $NS <-[$PEER_IF | $HOST_IF]-> host"

ip netns add "$NS" || die "cannot create the namespace"
ip link add "$HOST_IF" type veth peer name "$PEER_IF" || die "cannot create the veth pair"
ip link set "$PEER_IF" netns "$NS" || die "cannot move $PEER_IF into $NS"

ip addr add "$HOST_IP/$PREFIX" dev "$HOST_IF"
ip link set "$HOST_IF" up
ip netns exec "$NS" ip addr add "$PEER_IP/$PREFIX" dev "$PEER_IF"
ip netns exec "$NS" ip link set "$PEER_IF" up
ip netns exec "$NS" ip link set lo up

# Generic XDP on veth reuses the host stack's checksum handling; without this,
# some kernels deliver frames the program then judges malformed.
ethtool -K "$HOST_IF" tx off rx off >/dev/null 2>&1 || true
ip netns exec "$NS" ethtool -K "$PEER_IF" tx off rx off >/dev/null 2>&1 || true

info "checking bare connectivity before attaching anything"
if ! ip netns exec "$NS" ping -c1 -W2 "$HOST_IP" >/dev/null 2>&1; then
    die "the sandbox has no connectivity even before Vanguard is attached"
fi
ok "sandbox connectivity established"

# ------------------------------------------------------------------- helpers

vg() { "$BIN" --pin-dir "$PIN_DIR" "$@"; }

# Ping from inside the sandbox. Succeeds only if replies come back.
ping_works() {
    ip netns exec "$NS" ping -c2 -W1 -i0.2 "$HOST_IP" >/dev/null 2>&1
}

# Total packets dropped, summed over every drop reason.
dropped_total() {
    vg stats 2>/dev/null | awk '/^total dropped/ {gsub(/,/,"",$3); print $3; found=1} END {if (!found) print 0}'
}

counter_for() {
    vg stats 2>/dev/null | awk -v r="$1" '$1==r {gsub(/,/,"",$2); print $2; found=1} END {if (!found) print 0}'
}

# --------------------------------------------------------------------- attach

# Started with --state-file because that is how the systemd unit runs it, and
# because one of the checks below stops and restarts the daemon to prove live
# rules survive the pin directory being wiped, as a reboot wipes it.
start_daemon() {
    # The binary directly, NOT through the vg() helper. Backgrounding a shell
    # function puts a subshell in between, so $! would be the subshell's pid;
    # SIGTERM would kill the wrapper, `wait` would return, and the daemon
    # would still be attached when the next start tried to take the interface.
    "$BIN" --pin-dir "$PIN_DIR" run --iface "$HOST_IF" --mode skb \
        --stats-interval 0 --state-file "$STATE_FILE" >>"$LOG" 2>&1 &
    DAEMON_PID=$!

    for _ in $(seq 1 50); do
        [[ -e "$PIN_DIR/CONFIG" ]] && break
        sleep 0.1
    done
    if [[ ! -e "$PIN_DIR/CONFIG" ]]; then
        echo "--- daemon output ---"; cat "$LOG"
        die "Vanguard did not come up"
    fi
    # The maps exist, but give the attach a moment to land.
    sleep 0.3

    if ! kill -0 "$DAEMON_PID" 2>/dev/null; then
        echo "--- daemon output ---"; cat "$LOG"
        die "Vanguard exited immediately"
    fi
}

# A clean stop: the daemon writes its state file and detaches on SIGTERM.
stop_daemon() {
    [[ -n "$DAEMON_PID" ]] || return 0
    kill -TERM "$DAEMON_PID" 2>/dev/null
    wait "$DAEMON_PID" 2>/dev/null
    # `wait` returning is not quite proof that the XDP link is gone: the
    # kernel releases it as the process is reaped. A start that raced it would
    # fail with EBUSY and look like a Vanguard bug rather than a test bug.
    for _ in $(seq 1 50); do
        kill -0 "$DAEMON_PID" 2>/dev/null || break
        sleep 0.1
    done
    DAEMON_PID=""
}

info "attaching Vanguard to $HOST_IF in skb mode"
start_daemon
ok "attached (this proves the BPF verifier accepted the program)"

# =========================================================== the actual tests

info "--- transparency ---"
if ping_works; then
    ok "traffic still flows with no rules configured"
else
    bad "an unconfigured firewall broke connectivity"
fi

info "--- blocklist ---"
vg block "$PEER_IP" >/dev/null
if ping_works; then
    bad "a blocked source was still able to reach the host"
else
    ok "blocking $PEER_IP stopped the traffic"
fi

if [[ $(counter_for "drop:blocklist") -gt 0 ]]; then
    ok "the drops were attributed to the blocklist"
else
    bad "packets were dropped but not counted against drop:blocklist"
fi

vg unblock "$PEER_IP" >/dev/null
if ping_works; then
    ok "unblocking restored the traffic (no restart, no reattach)"
else
    bad "traffic did not recover after unblock"
fi

info "--- blocking a whole prefix ---"
vg block "10.99.0.0/$PREFIX" >/dev/null
if ping_works; then
    bad "a /$PREFIX block did not cover an address inside it"
else
    ok "the /$PREFIX prefix block covered $PEER_IP"
fi

info "--- allowlist precedence ---"
vg allow "$PEER_IP" >/dev/null
if ping_works; then
    ok "the allowlist overrode a covering block"
else
    bad "an allowlisted host was still blocked by a covering prefix"
fi
vg unallow "$PEER_IP" >/dev/null
vg unblock "10.99.0.0/$PREFIX" >/dev/null

info "--- kill switch ---"
vg block "$PEER_IP" >/dev/null
vg disable >/dev/null
if ping_works; then
    ok "'disable' made the program a pass-through without detaching"
else
    bad "'disable' did not stop enforcement"
fi
vg enable >/dev/null
if ping_works; then
    bad "'enable' did not restore enforcement"
else
    ok "'enable' restored enforcement"
fi
vg unblock "$PEER_IP" >/dev/null

info "--- monitor mode ---"
vg block "$PEER_IP" >/dev/null
vg monitor on >/dev/null
if ping_works; then
    ok "monitor mode counts without dropping"
else
    bad "monitor mode dropped traffic"
fi
vg monitor off >/dev/null
vg unblock "$PEER_IP" >/dev/null

info "--- ICMP rate limit ---"
before=$(counter_for "drop:rate-icmp")
vg set icmp-pps 5 >/dev/null
vg set icmp-burst 5 >/dev/null
# A flood of 200 pings against a budget of 5/s must lose most of them.
ip netns exec "$NS" ping -f -c 200 -W1 "$HOST_IP" >/dev/null 2>&1
after=$(counter_for "drop:rate-icmp")
if [[ $after -gt $before ]]; then
    ok "the ICMP limiter throttled a ping flood ($((after - before)) packets dropped)"
else
    bad "a 200-packet ping flood was not throttled by a 5/s budget"
fi
vg set icmp-pps 0 >/dev/null

info "--- port rules ---"
vg port udp 11211 drop >/dev/null
before=$(counter_for "drop:port-rule")
# memcached's port, the classic amplification reflector.
ip netns exec "$NS" bash -c \
    'for _ in $(seq 1 20); do printf "stats\r\n" >/dev/udp/'"$HOST_IP"'/11211 2>/dev/null || true; done'
after=$(counter_for "drop:port-rule")
if [[ $after -gt $before ]]; then
    ok "the udp/11211 drop rule fired ($((after - before)) packets)"
else
    bad "udp/11211 traffic was not dropped by the port rule"
fi
vg unport udp 11211 >/dev/null

info "--- source port rules ---"
# A reflected amplification packet: it arrives FROM the reflector's port to an
# arbitrary port here. No destination-port rule can express that, which is why
# the source direction exists.
send_from_port() {
    local sport=$1 dport=$2 count=$3
    if command -v python3 >/dev/null; then
        ip netns exec "$NS" python3 -I -c '
import socket, sys
sport, host, dport, count = int(sys.argv[1]), sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("", sport))
for _ in range(count):
    s.sendto(b"x" * 64, (host, dport))
' "$sport" "$HOST_IP" "$dport" "$count" >/dev/null 2>&1
    elif command -v socat >/dev/null; then
        for _ in $(seq 1 "$count"); do
            printf 'x' | ip netns exec "$NS" \
                socat -u - "UDP4-DATAGRAM:$HOST_IP:$dport,bind=:$sport" >/dev/null 2>&1 || true
        done
    elif command -v nc >/dev/null; then
        for _ in $(seq 1 "$count"); do
            printf 'x' | ip netns exec "$NS" \
                nc -u -w1 -p "$sport" "$HOST_IP" "$dport" >/dev/null 2>&1 || true
        done
    else
        return 2
    fi
}

vg port udp 11211 drop --src >/dev/null
before=$(counter_for "drop:src-port")
send_from_port 11211 40000 20
rc=$?
if [[ $rc -eq 2 ]]; then
    warn "no python3, socat or nc -- skipping the source-port test"
    warn "  the same ground is covered by 'cargo test' (BPF_PROG_TEST_RUN)"
else
    after=$(counter_for "drop:src-port")
    if [[ $after -gt $before ]]; then
        ok "a source-port rule caught reflected traffic ($((after - before)) packets)"
    else
        bad "udp traffic from source port 11211 was not dropped by the src rule"
    fi

    # The destination direction must be untouched by it: a rule on one side
    # leaking into the other would drop real client traffic.
    before=$(counter_for "drop:src-port")
    send_from_port 40000 11211 10
    after=$(counter_for "drop:src-port")
    if [[ $after -eq $before ]]; then
        ok "the source rule did not fire on the same port used as a destination"
    else
        bad "a source-port rule matched traffic going TO that port"
    fi
fi
vg unport udp 11211 --src >/dev/null

info "--- live rules survive the pin directory being wiped ---"
# bpffs is RAM, so a reboot empties it and every live block would be lost. The
# state file is what carries them across; this is that path, end to end.
vg block 10.99.0.7 >/dev/null
vg port udp 9999 drop --src >/dev/null
stop_daemon

# Checked by content, not by existence: the daemon also writes this file at
# startup, so `-s` alone would pass without the shutdown save working at all.
if grep -q '^block 10\.99\.0\.7 never$' "$STATE_FILE" 2>/dev/null; then
    ok "the daemon saved the live block to its state file"
else
    bad "the state file does not list the block that was live at shutdown"
fi

# As a reboot leaves it: maps gone, state file still on disk.
rm -rf "$PIN_DIR"
start_daemon

if vg list blocklist 2>/dev/null | grep -q '10\.99\.0\.7'; then
    ok "a live block came back after the maps were wiped"
else
    bad "a live block was lost when the pin directory was recreated"
fi
if vg list ports 2>/dev/null | grep -q '9999.*src'; then
    ok "a live source-port rule came back too"
else
    bad "a live source-port rule was lost across the restart"
fi
vg unblock 10.99.0.7 >/dev/null
vg unport udp 9999 --src >/dev/null

info "--- config reconciliation ---"
# Deleting a line from the policy file and reloading must actually remove the
# rule, and must not touch anything added from the command line. Getting this
# wrong in either direction is how a firewall accumulates rules nobody can
# account for.
vg block 10.99.0.8 >/dev/null              # live: must survive both applies
cat >"$CONF_FILE" <<EOF
[policy]
blocklist = ["10.99.0.9/32"]
EOF
vg apply --config "$CONF_FILE" >/dev/null
if vg list blocklist 2>/dev/null | grep -q '10\.99\.0\.9.*config'; then
    ok "applying a policy file installed its blocklist entry, marked as config"
else
    bad "the policy file's blocklist entry was not installed"
fi

cat >"$CONF_FILE" <<EOF
[policy]
blocklist = []
EOF
vg apply --config "$CONF_FILE" >/dev/null
if vg list blocklist 2>/dev/null | grep -q '10\.99\.0\.9'; then
    bad "an entry dropped from the policy file was not removed on reapply"
else
    ok "an entry dropped from the policy file was removed on reapply"
fi
if vg list blocklist 2>/dev/null | grep -q '10\.99\.0\.8'; then
    ok "a rule added by hand survived the policy file being reapplied"
else
    bad "reapplying the policy file deleted a rule added from the command line"
fi
vg unblock 10.99.0.8 >/dev/null

info "--- TCP flag checks ---"
if command -v hping3 >/dev/null; then
    before=$(counter_for "drop:tcp-flags")
    # Three combinations no conforming stack emits. Each needs a real TCP
    # header, so none of them may use --rawip (-0), which sends an IP packet
    # with no transport header at all and so exercises nothing here.
    #   -p 80 with no flag option: a NULL scan, every flag clear.
    #   -S -F:                     SYN+FIN, mutually contradictory.
    #   -F -P -U:                  FIN+PSH+URG, the XMAS scan.
    ip netns exec "$NS" hping3 -c 5 -i u1000 -p 80 "$HOST_IP" >/dev/null 2>&1 || true
    ip netns exec "$NS" hping3 -c 5 -i u1000 -p 80 -S -F "$HOST_IP" >/dev/null 2>&1 || true
    ip netns exec "$NS" hping3 -c 5 -i u1000 -p 80 -F -P -U "$HOST_IP" >/dev/null 2>&1 || true
    after=$(counter_for "drop:tcp-flags")
    if [[ $after -gt $before ]]; then
        ok "synthetic TCP flag combinations were dropped ($((after - before)) packets)"
    else
        # Not a warning. hping3 is present, it was asked for three packets no
        # stack should emit, and the firewall did not notice -- which is the
        # failure this check exists to find.
        bad "hping3 sent NULL/SYN+FIN/XMAS packets and none were dropped"
    fi
else
    warn "hping3 not installed -- skipping the scan-signature test"
    warn "  the same ground is covered by 'cargo test' (BPF_PROG_TEST_RUN)"
fi

info "--- per-source rate limit ---"
before=$(counter_for "drop:rate-per-ip")
vg set per-ip-pps 10 >/dev/null
vg set per-ip-burst 10 >/dev/null
ip netns exec "$NS" ping -f -c 300 -W1 "$HOST_IP" >/dev/null 2>&1
after=$(counter_for "drop:rate-per-ip")
if [[ $after -gt $before ]]; then
    ok "the per-source limiter throttled a flood ($((after - before)) packets dropped)"
else
    bad "a 300-packet flood was not throttled by a 10/s per-source budget"
fi
vg set per-ip-pps 0 >/dev/null

info "--- recovery ---"
if ping_works; then
    ok "connectivity is intact after every limit was lifted"
else
    bad "connectivity did not recover after the limits were removed"
fi

# ------------------------------------------------------------------- summary

echo
info "final counters"
vg stats || true

echo
if [[ $FAIL -eq 0 ]]; then
    printf '%s%d checks passed, 0 failed%s\n' "$c_green" "$PASS" "$c_off"
    exit 0
else
    printf '%s%d checks passed, %d FAILED%s\n' "$c_red" "$PASS" "$FAIL" "$c_off"
    echo
    echo "--- daemon output ---"
    cat "$LOG"
    exit 1
fi
