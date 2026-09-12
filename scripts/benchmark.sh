#!/usr/bin/env bash
#
# The Phase 2 deliverable: what does a flood cost with, and without, XDP?
#
# Floods an interface with the kernel's own pktgen and measures receiver CPU
# under three filtering strategies:
#
#   1. unfiltered   -- packets traverse the stack and are delivered or refused
#                      by the socket layer. This is the baseline cost.
#   2. nftables     -- dropped in netfilter, after sk_buff allocation. This is
#                      the "current setup" the proposal compares against.
#   3. vanguard     -- dropped in XDP, before sk_buff allocation.
#
# The number that matters is softirq CPU time, because that is where per-packet
# receive work is accounted. A drop that happens after allocation still pays for
# the allocation.
#
#   sudo ./scripts/benchmark.sh                       # self-contained, veth
#   sudo ./scripts/benchmark.sh --iface eth0 --mode driver --duration 30
#
# ---------------------------------------------------------------------------
# On measuring this honestly
#
# In the default self-contained mode, pktgen runs on the same host it is
# flooding, so the generator's own CPU time is included in every measurement.
# That inflates all three numbers by the same roughly constant amount, which
# preserves the *comparison* but understates the ratio. veth also cannot do
# native XDP, so mode 3 runs in the slower generic mode -- again understating
# the advantage.
#
# For a number worth quoting, run pktgen from a *separate* machine against a
# physical NIC with --mode driver. This script prints the pktgen recipe for the
# sending host when given --remote.
# ---------------------------------------------------------------------------
set -uo pipefail

IFACE=""
MODE=skb
DURATION=15
PKT_SIZE=64
CLONE=100000
THREADS=2
REMOTE=0
TARGET_IP=""

NS=vanguard-bench
HOST_IF=vg-bench
PEER_IF=vg-bpeer
HOST_IP=10.98.0.1
PEER_IP=10.98.0.2
PIN_DIR=/sys/fs/bpf/vanguard-bench
BIN=${VANGUARD_BIN:-target/release/vanguard-firewall}
DAEMON_PID=""
OWN_SANDBOX=0
NFT_TABLE=vanguard_bench

c_dim=$'\033[2m'; c_bold=$'\033[1m'; c_red=$'\033[31m'; c_off=$'\033[0m'
info() { printf '%s==>%s %s\n' "$c_dim" "$c_off" "$*"; }
die()  { printf '%sERROR%s %s\n' "$c_red" "$c_off" "$*" >&2; exit 1; }

usage() {
    sed -n '2,/^set -uo/p' "$0" | sed 's/^# \?//; $d'
    cat <<'EOF'
Options:
  --iface <name>     Flood this interface instead of building a veth sandbox.
  --mode <m>         XDP mode: auto, driver, skb, hw. Default: skb (veth) /
                     driver (when --iface is given).
  --duration <s>     Seconds per scenario. Default: 15.
  --pkt-size <n>     Frame size in bytes. Default: 64 (worst case: maximum
                     packets per second for a given bitrate).
  --threads <n>      pktgen sender threads. Default: 2.
  --remote           Print the pktgen recipe for a separate sending host and
                     exit, instead of generating traffic locally.
  -h, --help         This text.
EOF
    exit 0
}

while [[ $# -gt 0 ]]; do
    case $1 in
        --iface)    IFACE=$2; MODE=driver; shift 2 ;;
        --mode)     MODE=$2; shift 2 ;;
        --duration) DURATION=$2; shift 2 ;;
        --pkt-size) PKT_SIZE=$2; shift 2 ;;
        --threads)  THREADS=$2; shift 2 ;;
        --remote)   REMOTE=1; shift ;;
        -h|--help)  usage ;;
        *) die "unknown option $1 (try --help)" ;;
    esac
done

# ------------------------------------------------------------------- teardown

cleanup() {
    local rc=$?
    set +e
    if [[ -n "$DAEMON_PID" ]] && kill -0 "$DAEMON_PID" 2>/dev/null; then
        kill -TERM "$DAEMON_PID" 2>/dev/null; wait "$DAEMON_PID" 2>/dev/null
    fi
    pktgen_stop
    nft delete table inet "$NFT_TABLE" 2>/dev/null
    if [[ $OWN_SANDBOX -eq 1 ]]; then
        ip netns del "$NS" 2>/dev/null
        ip link del "$HOST_IF" 2>/dev/null
    fi
    rm -rf "$PIN_DIR" 2>/dev/null
    return $rc
}
trap cleanup EXIT

# ------------------------------------------------------------- remote recipe

if [[ $REMOTE -eq 1 ]]; then
    [[ -n $IFACE ]] || die "--remote needs --iface to name the interface being defended"
    mac=$(cat "/sys/class/net/$IFACE/address" 2>/dev/null || echo "<target MAC>")
    ip4=$(ip -4 -o addr show dev "$IFACE" | awk '{print $4}' | cut -d/ -f1 | head -1)
    cat <<EOF

Run this on the SENDING host (a different machine on the same L2 segment).
It floods $IFACE with randomised sources, which is what a real volumetric
attack looks like and what defeats per-IP tracking.

  modprobe pktgen
  SEND_IF=<the sender's interface>

  echo "rem_device_all" > /proc/net/pktgen/kpktgend_0
  echo "add_device \$SEND_IF" > /proc/net/pktgen/kpktgend_0

  cat > /proc/net/pktgen/\$SEND_IF <<'PKT'
count 0
clone_skb 100000
pkt_size $PKT_SIZE
delay 0
dst $ip4
dst_mac $mac
udp_src_min 1024
udp_src_max 65535
udp_dst_min 9
udp_dst_max 9
flag IPSRC_RND
src_min 1.0.0.0
src_max 223.255.255.255
PKT

  echo "start" > /proc/net/pktgen/pgctrl     # Ctrl-C or 'stop' to end

On the RECEIVING host ($IFACE), watch the cost:

  sudo $BIN run --iface $IFACE --mode driver --stats-interval 2
  # in another shell:
  mpstat -P ALL 2    # or: watch -n1 'grep -E "^(cpu|softirq)" /proc/stat'

Then compare against the current setup by stopping Vanguard and using:

  nft add table inet bench
  nft add chain inet bench input '{ type filter hook input priority 0; }'
  nft add rule inet bench input udp dport 9 drop

EOF
    exit 0
fi

# ---------------------------------------------------------------- preflight

[[ $EUID -eq 0 ]] || die "must run as root"
[[ -x $BIN ]] || die "$BIN not found -- run 'cargo build --release' first"
command -v nft >/dev/null || die "'nft' not found (install nftables) -- it is the baseline being compared against"

if ! grep -q ' /sys/fs/bpf bpf ' /proc/mounts; then
    mount -t bpf bpffs /sys/fs/bpf || die "cannot mount bpffs"
fi

modprobe pktgen 2>/dev/null
[[ -d /proc/net/pktgen ]] || die "pktgen is unavailable (CONFIG_NET_PKTGEN=m). Install the kernel's pktgen module, or use --remote."

# ------------------------------------------------------------------- sandbox

if [[ -z $IFACE ]]; then
    info "no --iface given: building a self-contained veth sandbox"
    ip netns del "$NS" 2>/dev/null; ip link del "$HOST_IF" 2>/dev/null
    ip netns add "$NS" || die "cannot create the namespace"
    ip link add "$HOST_IF" type veth peer name "$PEER_IF" || die "cannot create the veth pair"
    ip link set "$PEER_IF" netns "$NS"
    ip addr add "$HOST_IP/24" dev "$HOST_IF"; ip link set "$HOST_IF" up
    ip netns exec "$NS" ip addr add "$PEER_IP/24" dev "$PEER_IF"
    ip netns exec "$NS" ip link set "$PEER_IF" up
    OWN_SANDBOX=1
    IFACE=$HOST_IF
    TARGET_IP=$HOST_IP
    SEND_IF=$PEER_IF
    SEND_NS="ip netns exec $NS"
    TARGET_MAC=$(cat "/sys/class/net/$HOST_IF/address")
    cat <<EOF

${c_bold}Note on this measurement${c_off}
  pktgen will run on this same host, so its own CPU time is inside every number
  below. All three scenarios pay it equally, so the ranking holds -- but the
  ratio understates reality. veth also cannot do native XDP, so scenario 3 runs
  in the slower generic mode.

  For a figure worth putting in a proposal:
    sudo $0 --iface <physical NIC> --remote

EOF
else
    [[ -e "/sys/class/net/$IFACE" ]] || die "no such interface: $IFACE"
    TARGET_IP=$(ip -4 -o addr show dev "$IFACE" | awk '{print $4}' | cut -d/ -f1 | head -1)
    [[ -n $TARGET_IP ]] || die "$IFACE has no IPv4 address"
    TARGET_MAC=$(cat "/sys/class/net/$IFACE/address")
    SEND_IF=$IFACE
    SEND_NS=""
    info "flooding $IFACE ($TARGET_IP) locally -- see --remote for a cleaner measurement"
fi

# --------------------------------------------------------------------- pktgen

pktgen_stop() {
    [[ -d /proc/net/pktgen ]] || return 0
    echo "stop" > /proc/net/pktgen/pgctrl 2>/dev/null
    for t in $(seq 0 $((THREADS - 1))); do
        echo "rem_device_all" > "/proc/net/pktgen/kpktgend_$t" 2>/dev/null
    done
}

pktgen_setup() {
    pktgen_stop
    for t in $(seq 0 $((THREADS - 1))); do
        local dev="$SEND_IF@$t"
        echo "add_device $dev" > "/proc/net/pktgen/kpktgend_$t" 2>/dev/null || continue
        {
            echo "count 0"                  # run until stopped
            echo "clone_skb $CLONE"         # reuse the skb: maximum pps
            echo "pkt_size $PKT_SIZE"
            echo "delay 0"
            echo "dst $TARGET_IP"
            echo "dst_mac $TARGET_MAC"
            echo "udp_src_min 1024"
            echo "udp_src_max 65535"
            echo "udp_dst_min 9"            # discard port
            echo "udp_dst_max 9"
            # Randomised sources: this is the shape of a real volumetric attack,
            # and the case where per-IP tracking buys nothing.
            echo "flag IPSRC_RND"
            echo "src_min 1.0.0.0"
            echo "src_max 223.255.255.255"
        } > "/proc/net/pktgen/$dev" 2>/dev/null
    done
}

pktgen_results() {
    local total=0
    for t in $(seq 0 $((THREADS - 1))); do
        local f="/proc/net/pktgen/$SEND_IF@$t"
        [[ -f $f ]] || continue
        local pps
        pps=$(grep -oE '[0-9]+pps' "$f" | head -1 | tr -d 'pps')
        [[ -n $pps ]] && total=$((total + pps))
    done
    echo "$total"
}

# ------------------------------------------------------------ CPU measurement

# Softirq CPU jiffies only, which is where per-packet receive work lands. A drop
# that happens after sk_buff allocation still pays for the allocation, and this
# is the counter where that shows up.
softirq_jiffies() {
    awk '/^cpu /{print $7+$8}' /proc/stat
}

total_jiffies() {
    awk '/^cpu /{print $2+$3+$4+$5+$6+$7+$8+$9+$10+$11}' /proc/stat
}

declare -A RESULT_SOFTIRQ RESULT_PPS RESULT_DELIVERED

# Runs one scenario and records softirq share, sender pps, and how many packets
# actually reached the stack.
measure() {
    local label=$1
    info "scenario: $label (${DURATION}s)"

    pktgen_setup

    local rx_before rx_after si_before si_after tot_before tot_after
    rx_before=$(awk -v i="$IFACE" '$1 ~ i":" {print $2}' /proc/net/dev)
    si_before=$(softirq_jiffies)
    tot_before=$(total_jiffies)

    echo "start" > /proc/net/pktgen/pgctrl &
    local pgpid=$!
    sleep "$DURATION"
    pktgen_stop
    wait $pgpid 2>/dev/null

    si_after=$(softirq_jiffies)
    tot_after=$(total_jiffies)
    rx_after=$(awk -v i="$IFACE" '$1 ~ i":" {print $2}' /proc/net/dev)

    local si=$((si_after - si_before))
    local tot=$((tot_after - tot_before))
    local pct="0.0"
    [[ $tot -gt 0 ]] && pct=$(awk -v s="$si" -v t="$tot" 'BEGIN{printf "%.1f", 100.0*s/t}')

    RESULT_SOFTIRQ[$label]=$pct
    RESULT_PPS[$label]=$(pktgen_results)
    RESULT_DELIVERED[$label]=$(( (rx_after - rx_before) / DURATION ))

    printf '    softirq CPU %5s%%   sender %10s pps   into stack %10s pps\n' \
        "$pct" "${RESULT_PPS[$label]}" "${RESULT_DELIVERED[$label]}"
}

# ------------------------------------------------------------------ scenarios

echo
info "=== 1/3  unfiltered: the cost of letting the flood in ==="
measure "unfiltered"

echo
info "=== 2/3  nftables: dropped in netfilter, after sk_buff allocation ==="
nft delete table inet "$NFT_TABLE" 2>/dev/null
nft add table inet "$NFT_TABLE"
nft add chain inet "$NFT_TABLE" input '{ type filter hook input priority -300; policy accept; }'
nft add rule inet "$NFT_TABLE" input iif "$IFACE" udp dport 9 drop
measure "nftables"
nft delete table inet "$NFT_TABLE"

echo
info "=== 3/3  vanguard: dropped in XDP, before sk_buff allocation ==="
rm -rf "$PIN_DIR"
"$BIN" --pin-dir "$PIN_DIR" run --iface "$IFACE" --mode "$MODE" --stats-interval 0 \
    >/tmp/vanguard-bench.log 2>&1 &
DAEMON_PID=$!
for _ in $(seq 1 50); do [[ -e "$PIN_DIR/CONFIG" ]] && break; sleep 0.1; done
if ! kill -0 "$DAEMON_PID" 2>/dev/null; then
    cat /tmp/vanguard-bench.log
    die "Vanguard failed to attach to $IFACE in $MODE mode"
fi
sleep 0.3

# Drop the flood by port rule, which is the cheapest decisive verdict Vanguard
# has and the closest match to what the nftables rule above does.
"$BIN" --pin-dir "$PIN_DIR" port udp 9 drop >/dev/null

measure "vanguard"

echo
info "Vanguard's own view of what it did:"
"$BIN" --pin-dir "$PIN_DIR" stats || true

kill -TERM "$DAEMON_PID" 2>/dev/null; wait "$DAEMON_PID" 2>/dev/null; DAEMON_PID=""

# -------------------------------------------------------------------- report

echo
printf '%s' "$c_bold"
printf '%-14s %14s %16s %18s\n' "scenario" "softirq CPU" "sender pps" "reached the stack"
printf '%s' "$c_off"
printf '%s\n' "------------------------------------------------------------------------"
for label in unfiltered nftables vanguard; do
    printf '%-14s %13s%% %16s %18s\n' \
        "$label" "${RESULT_SOFTIRQ[$label]:-n/a}" \
        "${RESULT_PPS[$label]:-n/a}" "${RESULT_DELIVERED[$label]:-n/a}"
done
echo

base=${RESULT_SOFTIRQ[unfiltered]:-0}
nftv=${RESULT_SOFTIRQ[nftables]:-0}
vgv=${RESULT_SOFTIRQ[vanguard]:-0}
awk -v b="$base" -v n="$nftv" -v v="$vgv" '
BEGIN {
    if (n > 0 && v >= 0) {
        printf "Against the netfilter baseline, XDP used %.2fx the softirq CPU", (n > 0 ? v/n : 0);
        if (n > v) printf "  (a %.0f%% saving)", 100.0*(n-v)/n;
        printf ".\n";
    }
    if (b > 0) printf "Against no filtering at all, XDP used %.2fx the softirq CPU.\n", v/b;
}'

cat <<EOF

Reading this: "reached the stack" is the count from /proc/net/dev, which
increments when the driver hands a frame up. An XDP_DROP happens before that,
so a working XDP filter should show a near-zero figure in row 3 while the
sender's pps stays high -- the packets were generated and discarded without the
stack ever seeing them. That gap is the saving.
EOF
