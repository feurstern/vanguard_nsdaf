#!/usr/bin/env bash
#
# Idempotent installer for Vanguard.
#
#   sudo ./install.sh                              # binary + unit + docs
#   sudo ./install.sh --iface eth0                 # ...and seed /etc/vanguard/eth0.toml
#   sudo ./install.sh --binary ./vanguard-firewall --iface eth0
#
# What this deliberately does NOT do:
#   * enable or start anything -- you decide when an interface gets a firewall
#   * turn off monitor mode or write any rate limit -- arming is a human
#     decision made from a day of real data, never from an installer
#   * overwrite an existing /etc/vanguard/<iface>.toml
#   * restart a running instance (an upgrade is a separate, deliberate step)
#   * mount bpffs, edit /etc/fstab, touch /sys/fs/bpf, or ever run `unload`
#
# An installer that arms a firewall is an installer that causes an outage
# during a routine package update.
set -euo pipefail

BIN_SRC=""
IFACE=""
PREFIX=/usr/local
UNIT_DIR=/etc/systemd/system
CONF_DIR=/etc/vanguard

c_red=$'\033[31m'; c_green=$'\033[32m'; c_yellow=$'\033[33m'; c_dim=$'\033[2m'; c_off=$'\033[0m'
info() { printf '%s==>%s %s\n' "$c_dim" "$c_off" "$*"; }
ok()   { printf '%s ok %s %s\n' "$c_green" "$c_off" "$*"; }
warn() { printf '%sWARN%s %s\n' "$c_yellow" "$c_off" "$*"; }
die()  { printf '%sERROR%s %s\n' "$c_red" "$c_off" "$*" >&2; exit 1; }

usage() { sed -n '2,/^set -euo/p' "$0" | sed 's/^# \?//; $d'; }

while [[ $# -gt 0 ]]; do
    case $1 in
        --binary) BIN_SRC=${2:?--binary needs a path}; shift 2 ;;
        --iface)  IFACE=${2:?--iface needs a name};    shift 2 ;;
        --prefix) PREFIX=${2:?--prefix needs a path};  shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) die "unknown option $1 (try --help)" ;;
    esac
done

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
if [[ -z $BIN_SRC ]]; then
    for candidate in "$here/vanguard-firewall" "$here/../target/release/vanguard-firewall"; do
        [[ -f $candidate ]] && { BIN_SRC=$candidate; break; }
    done
fi

# ------------------------------------------------------------------ preflight

[[ $EUID -eq 0 ]] || die "must run as root"
[[ -n $BIN_SRC && -f $BIN_SRC ]] || die "no binary found -- pass --binary <path>"
for f in vanguard@.service vanguard-reclaim vanguard.instance.toml.in vanguard vanguard-cluster; do
    [[ -f $here/$f ]] || die "$f not found next to this script"
done

# The artifact must actually contain BPF bytecode. A binary built with
# AYA_BUILD_SKIP=1 installs perfectly and then cannot filter a single packet;
# this is the cheapest place to catch that. The pattern is an ELF64/LE header
# with e_type=ET_REL(1) and e_machine=EM_BPF(247), which is the embedded data
# plane -- the outer executable is ET_DYN/EM_X86_64 and will not match.
if echo | grep -qP '' 2>/dev/null; then
    if grep -aqP '\x7fELF\x02\x01\x01\x00{9}\x01\x00\xf7\x00' "$BIN_SRC"; then
        ok "the binary carries an embedded EM_BPF object"
    else
        die "$BIN_SRC has no embedded EM_BPF object -- was it built with AYA_BUILD_SKIP=1?"
    fi
else
    warn "grep has no -P support; skipping the embedded-bytecode check"
fi

# Catches the glibc mismatch that a build on the wrong machine produces, and
# proves the dynamic loader is happy before anything is installed.
if ! "$BIN_SRC" --version >/dev/null 2>&1; then
    die "$BIN_SRC will not run on this host. If it was built elsewhere, check glibc:
    builder:  objdump -T <binary> | grep -oE 'GLIBC_[0-9.]+' | sort -Vu | tail -1
    here:     ldd --version | head -1"
fi

if ! grep -q ' /sys/fs/bpf bpf ' /proc/mounts; then
    warn "/sys/fs/bpf is not a mounted bpf filesystem. Vanguard will refuse to start."
    warn "  mount now:      mount -t bpf bpffs /sys/fs/bpf"
    warn "  make permanent: echo 'bpffs /sys/fs/bpf bpf defaults 0 0' >> /etc/fstab"
    warn "  This script does not mount filesystems or edit fstab for you."
fi
command -v ip >/dev/null || warn "iproute2 is not installed; the stale-XDP reclaim helper will do nothing"
command -v bpftool >/dev/null || \
    warn "bpftool is not installed. Not required, but it is the best way to confirm the \
program is really attached (package 'bpftool' or 'linux-tools-common')."

# -------------------------------------------------------------------- install

install -d -m 0755 "$PREFIX/bin" "$PREFIX/libexec" "$PREFIX/share/doc/vanguard"
install -d -m 0750 "$CONF_DIR"

# Install beside, then rename: writing over a running executable gets ETXTBSY,
# and rename(2) is atomic, so a concurrently starting instance sees either the
# whole old binary or the whole new one, never a half-written file.
install -m 0755 -o root -g root "$BIN_SRC" "$PREFIX/bin/.vanguard-firewall.new"
mv -f "$PREFIX/bin/.vanguard-firewall.new" "$PREFIX/bin/vanguard-firewall"
ok "installed $PREFIX/bin/vanguard-firewall ($("$PREFIX/bin/vanguard-firewall" --version))"

install -m 0755 -o root -g root "$here/vanguard-reclaim"  "$PREFIX/libexec/vanguard-reclaim"
install -m 0644 -o root -g root "$here/vanguard@.service" "$UNIT_DIR/vanguard@.service"
ok "installed the reclaim helper and the unit template"

# `vanguard` fills in --pin-dir from the instance that is actually loaded, so
# an operator typing under pressure does not have to remember a path. The
# cluster wrapper is only useful on a PVE node, but it costs nothing elsewhere
# and refuses to run where there is no cluster.
install -m 0755 -o root -g root "$here/vanguard"         "$PREFIX/bin/vanguard"
install -m 0755 -o root -g root "$here/vanguard-cluster" "$PREFIX/bin/vanguard-cluster"
ok "installed the vanguard and vanguard-cluster wrappers"

# 0640: no secrets, but the allowlist is a map of which networks bypass your
# mitigation -- useful to an attacker, useless to an unprivileged local user.
if [[ -f $here/../vanguard.example.toml ]]; then
    install -m 0640 -o root -g root "$here/../vanguard.example.toml" \
        "$CONF_DIR/vanguard.example.toml"
fi
for doc in "$here/README.md" "$here/../README.md"; do
    [[ -f $doc ]] && { install -m 0644 "$doc" "$PREFIX/share/doc/vanguard/README.md"; break; }
done
[[ -f $here/PROXMOX.md ]] && \
    install -m 0644 "$here/PROXMOX.md" "$PREFIX/share/doc/vanguard/PROXMOX.md"

# --------------------------------------------------------- per-interface seed

if [[ -n $IFACE ]]; then
    conf="$CONF_DIR/$IFACE.toml"
    if [[ -e $conf ]]; then
        info "$conf already exists -- left untouched"
    else
        [[ -e /sys/class/net/$IFACE ]] || \
            warn "no interface named $IFACE on this host (writing the config anyway)"
        sed "s/@IFACE@/$IFACE/g" "$here/vanguard.instance.toml.in" > "$conf.new"
        chmod 0640 "$conf.new"; chown root:root "$conf.new"
        mv -n "$conf.new" "$conf" || rm -f "$conf.new"
        ok "seeded $conf (monitor mode, no rate limits armed)"
    fi
fi

systemctl daemon-reload
ok "systemd reloaded"

# ------------------------------------------------------------------ next steps

i=${IFACE:-<iface>}
cat <<EOF

Nothing has been enabled or started. Next:

  1. Put your management network in the allowlist, so an armed policy can
     never lock you out:
       \$EDITOR $CONF_DIR/$i.toml

  2. Check the unit and that the device unit name resolves:
       systemd-analyze verify vanguard@$i.service
       systemctl list-units --type=device | grep $i

  3. Start it. It ships in MONITOR MODE: it counts, it does not drop.
       systemctl enable --now vanguard@\$(systemd-escape $i)
       journalctl -u vanguard@$i -f

  4. Confirm it is seeing traffic ("No packets counted yet" means the attach
     did not take). The wrapper finds the pin directory on its own:
       vanguard status

  5. Arm only after a day of real data -- see the runbook at
     $PREFIX/share/doc/vanguard/README.md
$(
[[ -f $PREFIX/share/doc/vanguard/PROXMOX.md ]] && cat <<PVE

On Proxmox VE, read this first. It covers which interface to attach to on a
bridged or bonded node, the corosync fencing risk, and a staged cluster
rollout:
  $PREFIX/share/doc/vanguard/PROXMOX.md
PVE
)
EOF
