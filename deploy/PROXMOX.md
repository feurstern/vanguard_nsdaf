# Vanguard on Proxmox VE

Deploying Vanguard across a Proxmox cluster, written for the people who will
run it. [`README.md`](README.md) in this directory is the general operator
guide and still applies; this document covers what is specific to a hypervisor
node — which interface to attach to, what can fence a node, and how to roll a
policy across a cluster without taking VMs with it.

Read it end to end before touching the first node. The order of the sections is
the order of the work.

**Contents**

1. [What this can and cannot do for you](#1-what-this-can-and-cannot-do-for-you)
2. [Prerequisites, per node](#2-prerequisites-per-node)
3. [Choosing the attach point](#3-choosing-the-attach-point)
4. [Things that can fence a node](#4-things-that-can-fence-a-node)
5. [Build](#5-build)
6. [Staging gate](#6-staging-gate)
7. [Pilot: two nodes, monitor mode, seven days](#7-pilot-two-nodes-monitor-mode-seven-days)
8. [Choosing thresholds](#8-choosing-thresholds)
9. [Arming a node](#9-arming-a-node)
10. [Cluster rollout and keeping policy in sync](#10-cluster-rollout-and-keeping-policy-in-sync)
11. [Operations](#11-operations)
12. [Known limitations](#12-known-limitations)
13. [Rollback and uninstall](#13-rollback-and-uninstall)
14. [Per-node checklist](#14-per-node-checklist)

---

## 1. What this can and cannot do for you

Vanguard attaches to one physical interface and drops hostile traffic in the
NIC driver's receive path, before the kernel allocates an `sk_buff`. On a
hypervisor that means it filters, by source, **everything arriving on that
interface** — traffic for the host and traffic for every VM behind it. A VM
never sees a packet Vanguard drops, and the VM's own guest firewall never has
to spend a cycle on it.

It is good at:

- a spoofed-source volumetric flood, where per-source state is useless because
  no source ever repeats — the interface-wide budget is the control that works;
- reflected amplification (memcached, chargen, SSDP, NTP, DNS), both as a
  target and as a potential reflector;
- SYN floods, scan traffic, and malformed or bogon-sourced packets;
- taking a specific attacker off the node in one command, cluster-wide.

**It cannot help once the flood fills the uplink.** Your VM traffic rides a 1G
link. A 2 Gbit/s attack saturates the fibre before a single packet reaches the
NIC, and no amount of filtering on this side of the cable changes that. The
only answers there are upstream: RTBH or FlowSpec with your transit provider,
or a scrubbing service. What Vanguard buys you below that line is that the
node's CPU, the host stack and the VMs stay healthy while the link is busy —
which is the difference between "one customer is slow" and "the node falls over
and HA migrates twenty VMs onto an already-struggling cluster".

Be explicit about this with whoever is signing off the work. A tool that
removes the CPU-exhaustion failure mode is worth deploying; a tool sold as
"DDoS protection" on a 1G port will disappoint someone at the worst moment.

---

## 2. Prerequisites, per node

```sh
# Kernel. XDP needs 4.18+; bpf_link attachment (and the fail-open behaviour
# that follows from it) needs 5.9+. PVE 8 ships 6.8, PVE 9 ships 6.14.
uname -r

# bpffs must be mounted. On PVE it normally already is.
grep ' /sys/fs/bpf bpf ' /proc/mounts \
  || { mount -t bpf bpffs /sys/fs/bpf
       echo 'bpffs /sys/fs/bpf bpf defaults 0 0' >> /etc/fstab; }

# Useful, not required. The best way to confirm an attach really took.
apt-get install -y bpftool

# Which driver each interface uses -- this decides the attach mode.
for i in /sys/class/net/*/device; do
    n=$(basename "$(dirname "$i")")
    printf '%-10s %s\n' "$n" "$(ethtool -i "$n" 2>/dev/null | awk '/^driver/{print $2}')"
done
```

### Attach mode by driver

Native (`driver`) mode runs the program inside the driver's receive path and is
where the performance comes from. Generic (`skb`) mode runs it after the kernel
has allocated a socket buffer: most of the saving is gone, but **the policy
behaves identically** — every test in this repo passes in both modes.

| Driver | Typical card | Mode |
|---|---|---|
| `igb`, `igc` | Intel I210/I211/I350/I225 | `driver` |
| `ixgbe`, `i40e`, `ice` | Intel 10G/25G/40G | `driver` |
| `mlx5_core` | Mellanox ConnectX-4+ | `driver` |
| `bnxt_en` | Broadcom NetXtreme-E | `driver` |
| `e1000e` | Intel 82574/I219 | `skb` |
| `tg3` | Broadcom NetXtreme BCM57xx | `skb` |
| `r8169` | Realtek | `skb` |
| `virtio_net` | a VM's NIC | `skb` unless the host offers native |

At 1G line rate — about 1.49 Mpps at 64 bytes — generic mode is comfortable on
any modern server CPU. **If you are unsure, use `skb`.** A node that filters
slightly less efficiently is better than a node whose NIC driver mishandles a
native attach during business hours.

Set it per node without editing the policy, using the unit's environment file:

```sh
echo 'VANGUARD_RUN_ARGS=--mode skb' > /etc/vanguard/eno1.env
chmod 0640 /etc/vanguard/eno1.env
```

---

## 3. Choosing the attach point

This is the decision that most often goes wrong, and getting it wrong produces
a firewall that looks healthy and filters nothing.

**Attach to the physical interface that carries the traffic — never to
`vmbr0`.**

A Linux bridge is not where packets arrive. With generic XDP on a bridge you
see only frames the host itself receives after bridging; VM traffic has already
been forwarded and never passes the program. The counters move a little, the
status page looks fine, and the VMs are unprotected. Native XDP on a bridge is
not supported at all.

For the two node types in this estate:

### pve1–pve4 — single NIC, VLAN-aware `vmbr0`

Find the NIC on the bridge's `bridge-ports` line:

```sh
awk '/iface vmbr0/,/^$/' /etc/network/interfaces | grep bridge-ports
# bridge-ports eno1          -> attach to eno1
```

```sh
systemctl enable --now vanguard@eno1
```

### pve5–pve7 — `bond0` under a VLAN-aware `vmbr0`

Attach to **`bond0`**, not to its member NICs. XDP on a bond runs on the
packets the bond delivers upward, so one instance covers both legs and survives
a failover. Attaching to the members instead would mean two instances with two
blocklists, two sets of counters, and a rule you added to one leg quietly not
applying to the other.

```sh
cat /sys/class/net/bond0/bonding/slaves      # which NICs, for the driver check
systemctl enable --now vanguard@bond0
```

Use native mode only if **every** member NIC supports it; one member that does
not will fail the attach for the whole bond. `skb` always works.

### Never attach to `vmbr1` or the 10G NIC under it

Inter-node traffic — migration, Ceph or other storage replication, corosync if
it is on that path — is the cluster talking to itself, from addresses you
control. Rate-limiting it buys nothing and a mistake there takes out storage or
quorum for the whole cluster. Leave it alone.

### VLAN tags

`vmbr0` is VLAN-aware, so tagged frames arrive on the physical NIC. Vanguard
parses 802.1Q and QinQ up to two tags deep and applies the policy to the inner
IP header, so the policy works whether or not the NIC strips the tag in
hardware. Nothing to configure.

Note what this means for policy: a port rule applies to **every VLAN and every
tenant on that interface**. See [Known limitations](#12-known-limitations).

### Confirming the attach took

```sh
ip -d link show dev eno1 | grep -i xdp      # prog/xdp id N name vanguard
vanguard status                             # must not say "No packets counted yet"
```

"No packets counted yet" on a live interface means the program is loaded but
seeing nothing — almost always the wrong attach point.

---

## 4. Things that can fence a node

A Proxmox node that loses corosync quorum gets fenced, and with HA enabled its
VMs are restarted elsewhere. A rate limiter is perfectly capable of causing
that. Before arming anything, find every cluster-critical flow that crosses the
interface you are filtering.

```sh
# Which addresses corosync uses, and on which interface they live.
grep -E 'ring[0-9]_addr|name:' /etc/pve/corosync.conf
ip -br addr

# The migration network, if one is configured.
grep -E 'migration|ha:' /etc/datacenter.cfg 2>/dev/null

# Ceph, if you run it.
grep -E 'public_network|cluster_network' /etc/ceph/ceph.conf 2>/dev/null
```

Then:

- **If every corosync ring and the storage network are on `vmbr1`/10G**, which
  is the intended design here, the interface you are filtering carries no
  cluster-critical traffic and this section costs you nothing. Confirm it
  rather than assuming it.
- **If any ring address is in the `vmbr0` subnet**, put every other node's
  address on that subnet in the allowlist *before* arming, on every node. An
  allowlisted source bypasses every check including the rate limiters.
- Corosync is also sensitive to latency, not only to loss. Monitor mode cannot
  affect it — nothing is dropped — which is another reason the pilot period is
  not optional.

```sh
# Generate the allowlist lines from corosync's own view of the cluster.
awk '/ring0_addr/ {print "  \"" $2 "/32\","}' /etc/pve/corosync.conf
```

Keep an eye on `journalctl -u corosync -f` and `pvecm status` throughout the
pilot and for the first hour after arming each node.

---

## 5. Build

Build once, on the builder image, and ship the single resulting binary to every
node. Do not install a Rust toolchain on a hypervisor.

```sh
docker build -f deploy/Dockerfile.builder -t vanguard-builder .
docker run --rm -v "$PWD:/src" -w /src vanguard-builder \
    cargo build --release --locked
```

The image is Debian 12 (glibc 2.36), which runs on PVE 8 (Debian 12) and PVE 9
(Debian 13). The reverse is not true: a binary built on Debian 13 will not run
on PVE 8.

The toolchain is pinned, and so is the workspace's `rust-version`. Both pins
are load-bearing — see the comments in [`Dockerfile.builder`](Dockerfile.builder).

Verify the artifact before it leaves your workstation:

```sh
# It must carry the embedded BPF object. A binary built with AYA_BUILD_SKIP=1
# installs perfectly and then filters nothing.
grep -aqP '\x7fELF\x02\x01\x01\x00{9}\x01\x00\xf7\x00' target/release/vanguard-firewall \
    && echo "embedded EM_BPF object present"

# glibc requirement vs. the nodes.
objdump -T target/release/vanguard-firewall | grep -oE 'GLIBC_[0-9.]+' | sort -Vu | tail -1
```

`install.sh` repeats both checks and refuses to install a binary that fails
them.

---

## 6. Staging gate

**Run this on a machine with the PVE kernel before any production node.** The
test suites are the strongest evidence available that the data plane does what
it claims, and they are cheap. A spare node, a decommissioned one, or a
scratch install will do.

```sh
scp target/release/vanguard-firewall root@staging:/tmp/
scp -r scripts root@staging:/tmp/
# and the test executable cargo built, which needs no toolchain to run:
scp target/release/deps/prog_test_run-* root@staging:/tmp/

ssh root@staging '
    mount | grep -q /sys/fs/bpf || mount -t bpf bpffs /sys/fs/bpf
    /tmp/prog_test_run-*                     # 46 kernel tests
    VANGUARD_BIN=/tmp/vanguard-firewall /tmp/scripts/netns-test.sh
'
```

What to require:

- the kernel suite prints **`46 passed; 0 failed`** and **zero `SKIPPED`
  lines**. A run that skips everything passes while proving nothing;
- `netns-test.sh` prints **`24 checks passed, 0 failed`**.

Both run inside a sandbox: the kernel tests use `BPF_PROG_TEST_RUN` and never
attach to an interface, and the netns test builds its own veth pair and deletes
it on the way out. Neither touches a real NIC.

The single most valuable assertion in either suite is the one you cannot see:
loading the program means **the BPF verifier accepted it on this kernel**.

---

## 7. Pilot: two nodes, monitor mode, seven days

Pick one node of each type — say **pve4** (single NIC) and **pve7** (bonded) —
so both attach paths are exercised. Use a maintenance window for the install
itself; monitor mode drops nothing, but a native-mode attach can bounce a NIC
on some drivers.

```sh
# On the pilot node.
./install.sh --binary ./vanguard-firewall --iface eno1

# Allowlist first, always. Individual hosts, never a whole RFC1918 prefix:
# an allowlist entry is checked before every other rule, and nothing stops a
# forged packet claiming a 10.x source.
$EDITOR /etc/vanguard/eno1.toml
#   allowlist = [
#     "198.51.100.10/32",   # jump host
#     "198.51.100.11/32",   # monitoring
#     "198.51.100.12/32",   # PBS
#   ]
#   ... plus peer node addresses, if a cluster link is on this interface.

systemd-analyze verify vanguard@eno1.service
systemctl enable --now vanguard@eno1
journalctl -u vanguard@eno1 -f
```

The unit ships with `monitor_only = true` and every limit at zero. It
classifies and counts exactly as enforcing mode does and then passes the packet
anyway, so the drop rows read as *"would have dropped"*.

Run it for **at least seven days**, and make sure that window contains:

- a full backup cycle (PBS or vzdump);
- at least one live migration onto and off the node;
- a Ceph rebalance, if you run Ceph;
- whatever your busiest day of the week is.

Each of those is a legitimate traffic pattern that looks like an attack to a
badly chosen threshold. Finding that out in monitor mode costs nothing.

What to watch:

```sh
vanguard stats --watch
vanguard status
vanguard events            # a sampled line per drop, while you are looking
```

With every limit at zero the only rows that should move are `drop:tcp-flags`,
`drop:bogon-src` and `drop:malformed`. **Any other row moving while all limits
are zero is worth understanding before you arm anything.**

Record the peak you see for each of: packets per second in total, packets per
second from the busiest single source, SYNs per second from one source, and
ICMP per second from one source.

---

## 8. Choosing thresholds

From your observed peaks, not from a blog post. The working rule is **two to
three times the peak you measured**, then re-check in monitor mode.

```sh
# Still in monitor mode: this changes what is counted, not what is dropped.
vanguard set per-ip-pps 20000
vanguard set per-ip-burst 40000
vanguard set syn-pps 2000
vanguard set syn-burst 4000
vanguard set icmp-pps 100
vanguard set icmp-burst 200
vanguard set global-pps 1200000
vanguard set global-burst 2400000
```

Then watch the `drop:rate-*` rows for another day or two. **Those are the
customers you are about to disconnect.** When that number is one you can
defend, you are ready to arm.

### What the interface-wide limit actually does

`global-pps` is given as an aggregate, but the bucket lives in a per-CPU map:
there is no shared counter, because one would need an atomic operation on every
packet, which is the cost this whole program exists to avoid. Vanguard divides
the figure by the number of CPUs servicing the interface's RX queues (summed
over its members, for a bond) and gives each CPU an equal share.

The consequence, which matters when you pick the number:

- a **spoofed-source flood** hashes across every RX queue, so it meets the
  aggregate — this is the case the limit exists for, and it works;
- a **single flow** is steered by the NIC to a single queue, so it is capped at
  one CPU's share, not at the total. On an 8-queue NIC with `global-pps`
  1,200,000, one flow is capped at 150,000 pps.

`vanguard status` prints both numbers and says so. If the queue count is wrong
for your setup, or you want the limits to stay put across an `ethtool -L`, pin
it with `global_cpus` in the policy file.

### Port rules

Two directions, and both are worth having:

```sh
# You do not serve memcached: stop being usable as a reflector.
vanguard port udp 11211 drop

# You are not expecting replies from one either: stop being a target.
vanguard port udp 11211 drop --src
```

Destination rules shut services you do not run. Source rules catch reflected
floods, which are replies from real servers and therefore arrive *from* the
reflector's port to an arbitrary port on you — no destination rule can express
that. Source rules can only `drop`; the sender picks its own source port, so a
source `pass` would be an exemption any attacker could claim.

`/etc/vanguard/vanguard.example.toml` has the annotated list. In short: 11211,
19, 17, 3702 and 10001 are safe on both sides for a hypervisor; 1900, 389 and
111 are safe only if no tenant needs SSDP discovery, external LDAP over UDP, or
NFS to an outside server. **Never** put a source rule on 53, 123 or 443 —
those replies answer your own hosts' DNS, NTP and QUIC queries, and dropping
them breaks the network rather than the attack.

---

## 9. Arming a node

One node at a time, in a window, with a second way into the machine (iKVM, IPMI
serial-over-LAN, or another node's console) already open.

```sh
# 1. Confirm the allowlist is what you think it is.
vanguard list allowlist

# 2. Arm.
vanguard monitor off

# 3. Watch, for at least 15 minutes.
vanguard stats --watch
#    ...and from elsewhere: ping a VM, open a console, check corosync.
ssh root@pve4 pvecm status
```

Then **write it back to the policy file**, or the next restart reverts it:

```sh
$EDITOR /etc/vanguard/eno1.toml     # monitor_only = false, plus every limit
systemctl reload vanguard@eno1      # applies it without detaching
```

Backing out, fastest first:

```sh
vanguard monitor on          # stop dropping, keep counting   (one map write)
vanguard disable             # total pass-through, still attached
vanguard set per-ip-pps 0    # lift one limiter
```

Prefer any of those to `systemctl stop`. They are single map writes that take
effect on the next packet; stopping detaches the program and reattaching later
is a window with no protection at all.

---

## 10. Cluster rollout and keeping policy in sync

### Order

Roll out **one node at a time**, leaving at least a day between nodes once the
pilot nodes have been armed for a week. If a driver resets its queues on a
native attach, migrate the node's VMs off first.

A sensible order: pve4 and pve7 (the pilots) → one more of each type → the
rest. Never two nodes in the same HA group on the same day.

### One canonical policy

Keep the authoritative file in `/etc/pve/`, which is replicated across the
cluster by pmxcfs, and **copy** it to each node:

```sh
mkdir -p /etc/pve/priv/vanguard
cp /etc/vanguard/eno1.toml /etc/pve/priv/vanguard/policy.toml
```

Push it and apply it, per node type, without detaching anything:

```sh
vanguard-cluster --nodes pve1,pve2,pve3,pve4 --sh \
  'cp /etc/pve/priv/vanguard/policy.toml /etc/vanguard/eno1.toml && systemctl reload vanguard@eno1'

vanguard-cluster --nodes pve5,pve6,pve7 --sh \
  'cp /etc/pve/priv/vanguard/policy.toml /etc/vanguard/bond0.toml && systemctl reload vanguard@bond0'
```

Spelling the interface out per group is deliberate: a command that discovers
the interface for itself is one typo away from writing `bond0`'s policy into
`eno1.toml` on four nodes at once, and a policy push is exactly when you do not
want cleverness.

**Copy, never symlink.** `/etc/pve` is a FUSE filesystem backed by pmxcfs,
which becomes unreadable when the node loses quorum. A symlink would mean that
the moment a node most needs its firewall to start — during the network event
that cost it quorum — the policy file is unreachable and the unit fails. A copy
on local disk always reads.

The `[general].interface` line differs between node types, which is why the
unit passes `--iface %I` on the command line and the flag wins over the file: a
single canonical policy is correct on both `eno1` and `bond0` nodes. Per-node
differences that are not policy — the attach mode, most often — belong in
`/etc/vanguard/<iface>.env`.

### What a reload does

An apply is a reconciliation, not a merge. Entries the policy file installs are
marked as coming from it, and on the next apply **marked entries the file no
longer lists are removed**:

| | in the file now | not in the file now |
|---|---|---|
| installed by the file | rewritten | **removed** |
| added from the command line | left alone | left alone |

So deleting a line and reloading really does delete the rule across the
cluster, and an incident block typed at 3am is never wiped by a routine policy
push. `vanguard list blocklist` shows which is which in its `source` column,
and each reload prints what it removed.

### Running a command on every node

```sh
vanguard-cluster status
vanguard-cluster block 203.0.113.7 --ttl 30m
vanguard-cluster --nodes pve5,pve6,pve7 monitor off
vanguard-cluster --dry-run block 203.0.113.7        # see the plan first
```

It reads the node list and ring addresses from `/etc/pve/corosync.conf`, runs
the local node without ssh, uses the root SSH access a PVE cluster already has,
keeps each node's output in one piece rather than interleaving seven streams,
and exits non-zero naming the nodes that failed. Streaming commands (`events`,
`--watch`) are refused — run those on one node.

---

## 11. Operations

### Incident playbook

```sh
# 1. What is actually happening.
vanguard stats --watch                       # on the node under attack
vanguard events | head -50                   # sampled sources and reasons

# 2. Take the source off the whole cluster. A TTL means you cannot forget it.
vanguard-cluster block 203.0.113.0/24 --ttl 1h

# 3. If a rate limit is hurting real customers, lift it rather than argue.
vanguard set per-ip-pps 0
# ...or stop enforcing entirely, without detaching:
vanguard monitor on

# 4. If the attack is volumetric and the uplink is full, this is upstream.
#    Call the transit provider. Nothing on the node can help.
```

Blocks added this way carry no config mark, so the next policy push leaves them
alone. They also survive a reboot, via the state file — but a `--ttl` block
whose deadline passed while the node was down is simply not restored.

### Reboots and kernel upgrades

Nothing special. The maps live in bpffs, which is RAM and is emptied by a
reboot; the unit passes `--state-file /var/lib/vanguard/<iface>.state`, and the
daemon writes the live rules there every 30 seconds and at a clean stop, then
reads them back when it finds it had to create the pin directory. Rules from
the policy file come back because the file is applied at every start.

After a kernel upgrade, confirm the program still loads — a verifier that got
stricter is the one thing that could break:

```sh
vanguard-cluster --sh 'systemctl is-active vanguard@* ; vanguard status | head -3'
```

### Alerting

The one thing to alert on is **the unit, not the counters**:

```sh
systemctl is-failed 'vanguard@*'
```

On kernels 5.9+ the program is attached with a `bpf_link` owned by the running
process. If the process is killed or panics, the kernel drops the link and the
interface stops being filtered. That is the right failure direction — a dead
firewall should not take the network with it — but it means a dead daemon is
silent, and `drop counters are flat` is indistinguishable from `nothing is
attacking us`. node_exporter's systemd collector covers this; so does a
two-line check in whatever you already run.

Worth a second alert: `vanguard status` reporting *"No packets counted yet"* on
a node that has been up for an hour.

### XDP drops are invisible to pve-firewall

A packet dropped by Vanguard never reaches netfilter, so it appears in no
`pve-firewall` log and in no `iptables` counter. Vanguard's own `stats`,
`events` and journal are the only record. Tell whoever investigates traffic
complaints, or you will spend an afternoon on it.

Vanguard and `pve-firewall` do not conflict: Vanguard runs first and drops
hostile volume; `pve-firewall` keeps doing per-VM policy on what gets through.

---

## 12. Known limitations

Deploy knowing these. None is a defect to be fixed before going live; each is a
boundary to design around.

- **The policy cannot tell VMs apart.** It matches on source address, protocol
  and port, not on destination VM. A `port udp 1194 drop` rule applies to every
  tenant on the interface. If one customer needs a port shut and another needs
  it open, this is the wrong layer — use `pve-firewall` per VM.
- **No metrics exporter.** `stats` is text. Scraping means parsing it, or
  reading the pinned maps yourself.
- **IPv6 extension headers are not parsed.** A packet with a hop-by-hop or
  destination-options header is treated as non-TCP/UDP, so the port rules and
  the SYN limiter do not see it. The blocklist, allowlist, bogon check and
  general per-source limiter still apply. An attacker who knows this can evade
  the port rules over IPv6 by adding an extension header.
- **Per-source buckets are approximate.** The rate-limit state is a shared LRU
  hash updated without atomics, so two CPUs handling the same source can race
  and admit slightly more than the configured rate. Deliberate: the alternative
  costs more per packet than it saves.
- **No jumbo frames.** Multi-buffer XDP (`frags`) is not implemented. If this
  interface carries an MTU above ~3500, test before arming.
- **A native attach can reset NIC queues.** Some drivers reinitialise the ring
  on the first XDP attach, which is a sub-second link blip. Hence the
  maintenance window, and hence migrating VMs off first if you have seen it on
  that driver.
- **The interface-wide limit is per-CPU.** See
  [section 8](#8-choosing-thresholds).

---

## 13. Rollback and uninstall

```sh
# Stop enforcing, keep everything in place. Instant, reversible.
vanguard-cluster monitor on

# Stop the service on one node.
systemctl disable --now vanguard@eno1
ip -d link show dev eno1          # no prog/xdp line

# Remove the pinned maps as well: discards every rule and counter.
vanguard unload --confirm

# Full uninstall of one node.
rm -f /usr/local/bin/vanguard-firewall /usr/local/bin/vanguard \
      /usr/local/bin/vanguard-cluster /usr/local/libexec/vanguard-reclaim
rm -f /etc/systemd/system/vanguard@.service
rm -rf /etc/vanguard /var/lib/vanguard /usr/local/share/doc/vanguard
systemctl daemon-reload
```

Nothing Vanguard installs persists in the kernel across a reboot: the maps are
in bpffs and the attachment is a link held by a process. A node that has been
powered off has no trace of it beyond the files above.

---

## 14. Per-node checklist

Copy this per node. Do not skip the allowlist line; it is the one that keeps
you able to log in.

```
Node: ______________   Interface: ______________   Driver: ______________

[ ] Kernel >= 5.9                        uname -r
[ ] bpffs mounted, and in /etc/fstab     grep /sys/fs/bpf /proc/mounts
[ ] Attach point is the physical NIC or bond0 -- never vmbr0, never vmbr1
[ ] Attach mode chosen for the driver (skb if unsure)   -> /etc/vanguard/*.env
[ ] Corosync rings and storage checked; nothing cluster-critical on this iface
    (or every peer address allowlisted on every node)
[ ] Binary verified: embedded EM_BPF object, runs --version on the node
[ ] Staging gate passed: 46/46 kernel tests, 0 SKIPPED; 24/24 netns checks
[ ] Allowlist written: jump host, monitoring, backup -- individual /32s
[ ] Installed, enabled, MONITOR MODE confirmed      vanguard status
[ ] Attach confirmed                                ip -d link show dev <iface>
[ ] Counters moving                                 vanguard stats
[ ] >= 7 days monitored, covering a backup, a migration and the busy day
[ ] Thresholds set live and watched for >= 1 day in monitor mode
[ ] Armed                                           vanguard monitor off
[ ] Watched 15 min; corosync healthy                pvecm status
[ ] Written back to the policy file and reloaded
[ ] Alerting on systemctl is-failed vanguard@<iface>
[ ] Reboot drill passed: live block survived        (see deploy/README.md)
```
