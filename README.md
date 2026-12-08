# Vanguard

Edge-level DDoS mitigation for Linux. Hostile packets are discarded inside the
NIC driver's receive path — before the kernel allocates an `sk_buff` for them, and
before anything the operating system does on their behalf can be billed to a
paying customer.

Written in Rust, compiled to eBPF, attached with XDP. One standalone binary with
the bytecode inside it.

```
sudo vanguard-firewall run --iface eth0 --config vanguard.toml
```

---

## What it actually does

The data plane is a single XDP program that classifies every arriving frame and
returns one verdict. In order, cheapest and most decisive first:

| Check | Notes |
|---|---|
| **Malformed headers** | IHL below the 20-byte minimum, total length shorter than the header, version mismatch. The classic ways payload gets smuggled past a parser that trusts what it reads. |
| **Allowlist** (LPM) | Checked before everything else. Your management network can never be cut off by your own mitigation. |
| **Blocklist** (LPM) | CIDR prefixes, IPv4 and IPv6. Optional TTL, with expiry evaluated *in the data plane* so a temporary block lapses on time even with nothing running in user space. |
| **Bogon sources** | `0.0.0.0/8`, loopback, multicast-as-source, reserved space. RFC1918 is deliberately *not* included — on a colocation network that traffic is routine. |
| **Fragments** | Off by default. Fragmentation is legitimate; this is for use during a fragmentation attack. |
| **TCP flag combinations** | NULL scan, XMAS scan, SYN+FIN, SYN+RST, FIN+RST. No conforming stack emits these, so there is no legitimate traffic to lose. |
| **Port rules** | Per protocol and port, matched on the destination port or the source port. `drop` refuses outright; `pass` exempts from per-source limits (destination only). A source rule is how reflected amplification traffic is caught: it arrives *from* the reflector's port to an arbitrary port on you. |
| **Per-source token buckets** | Separate budgets for general packets, bare SYNs, and ICMP — one map lookup for all three. Optionally aggregated to a `/24` so a botnet inside one netblock shares a budget. |
| **Interface-wide bucket** | The backstop, in a per-CPU map. This is the limiter that actually contains a spoofed-source flood, where per-IP state buys nothing because no source ever repeats. The configured aggregate is divided by the number of CPUs servicing the interface's RX queues, so one flow — which the NIC steers to one queue — is capped at one CPU's share. |

Everything else — ARP, LLDP, any non-IP frame — passes untouched. Dropping ARP
would take the host off the network within one neighbour-cache lifetime, and the
symptom (everything works, then nothing does, several minutes later) is a bad
afternoon.

VLAN and QinQ tags are parsed, up to two deep. Without that, every frame on a
trunk port would fall through to the non-IP path and the entire policy would
silently apply to nothing — while the counters looked perfectly healthy.

### Two things worth knowing before you deploy it

**It ships in monitor mode.** `monitor_only = true` classifies and counts
exactly as enforcing mode does, then passes the packet anyway. The stats read
as *"would have dropped"*. Run it that way for a day against real traffic and
you get the only number that matters before arming anything: how much legitimate
traffic your intended policy would have killed. `vanguard-firewall monitor off`
arms it.

**Rate limits start disabled.** Every `*_pps` defaults to zero, which means
unlimited. The right thresholds depend entirely on what your traffic looks like,
and a guessed limit that is too low is indistinguishable from an outage. Get
them from monitor mode and a day of data.

**It fails open, including when it crashes.** On kernels 5.9 and later the
program is attached with a `bpf_link` owned by the running process. If that
process is killed, panics, or is OOM-killed, the kernel drops the link and the
interface stops being filtered. That is the right failure direction for a
mitigation tool — a dead firewall should not take the network with it — but it
means "the daemon is running" is the thing to alert on, not "the daemon is
dropping packets".

---

## Requirements

- Linux 5.15 or newer (developed against 6.x). Needs `CONFIG_BPF_SYSCALL`,
  `CONFIG_XDP_SOCKETS`, and BTF (`/sys/kernel/btf/vmlinux`).
- `bpffs` mounted at `/sys/fs/bpf` — Vanguard tells you the `mount` command if
  it is not.
- `CAP_BPF` and `CAP_NET_ADMIN`. In practice, root.
- For native XDP, a driver that supports it: `ixgbe`, `i40e`, `ice`, `mlx5`,
  `bnxt`, `virtio_net` on a modern host. Everything else can run `--mode skb`.

### Build requirements

- A Rust toolchain with the `rust-src` component (`rustup component add rust-src`).
- `bpf-linker`: `cargo install bpf-linker`.
- LLVM, for `bpf-linker` to link against.

```
cargo build --release
```

That single command does all of it: compiles the `no_std` data plane to eBPF
bytecode for `bpfel-unknown-none`, links it with `bpf-linker`, embeds the
resulting object into the control-plane binary with `include_bytes_aligned!`, and
produces `target/release/vanguard-firewall`. There is no `.o` to ship alongside
it and no way for the bytecode and the loader to drift out of version step.

#### If the build fails with `ERROR llvm: Invalid record`

This is the one build failure worth documenting up front, because the message
gives no hint of the cause.

`bpf-linker` reads LLVM bitcode using whatever `libLLVM` it was compiled
against, and LLVM only reads bitcode from its own version or older. So the rustc
that compiles the data plane must have an LLVM version **no newer** than
`bpf-linker`'s. Check both:

```
rustc --version --verbose | grep LLVM
ldd "$(command -v bpf-linker)" | grep -i llvm
```

The build defaults to the **stable** toolchain, which is normally an LLVM release
or two behind a distribution's, and is therefore the safer choice. `-Z build-std`
is still required — `bpfel-unknown-none` is a tier-3 target with no precompiled
`core` — so the build script sets `RUSTC_BOOTSTRAP=1` to unlock it. That is an
escape hatch rather than a stable feature, but `aya-build` supports it
explicitly, and the payoff is that the project needs no nightly toolchain at all.

If your LLVM happens to be *newer* than your rustc's, override it:

```
VANGUARD_EBPF_TOOLCHAIN=nightly cargo build --release
```

`AYA_BUILD_SKIP=1` skips the eBPF step entirely, for `cargo check` on a machine
with no BPF toolchain. The resulting binary cannot load, and the test suite
asserts the embedded object is a real BPF ELF so the omission cannot pass
unnoticed.

---

## Using it

```
# Attach, apply a policy, report every two seconds
sudo vanguard-firewall run --iface eth0 --mode driver --config vanguard.toml

# Rules change on the next packet -- from any other shell, no reload
sudo vanguard-firewall block 203.0.113.7
sudo vanguard-firewall block 203.0.113.0/24 --ttl 30m
sudo vanguard-firewall allow 192.0.2.10        # a host, never a whole RFC1918 prefix
sudo vanguard-firewall port udp 11211 drop         # do not serve memcached
sudo vanguard-firewall port udp 11211 drop --src   # do not accept its reflections
sudo vanguard-firewall set per-ip-pps 30000

# Re-apply a policy file to a running instance: limits rewritten, entries the
# file no longer lists removed, program never detached.
sudo vanguard-firewall apply --config vanguard.toml

# Look at what is happening
sudo vanguard-firewall status
sudo vanguard-firewall stats --watch
sudo vanguard-firewall events
sudo vanguard-firewall list blocklist

# Panic buttons
sudo vanguard-firewall monitor on     # stop dropping, keep counting
sudo vanguard-firewall disable        # full pass-through, still attached
sudo vanguard-firewall enable
```

### Why rule changes need no restart

Every map is pinned by name under `/sys/fs/bpf/vanguard`. `vanguard-firewall
block` opens the pinned `BLOCKLIST4`, inserts a key, and exits. The running XDP
program sees the new rule on its very next packet. There is no daemon in the
path, no socket to reconnect, no window in which the interface is unprotected,
and no reason for a rule change to disturb a single established connection.

The same pinning means **the blocklist survives a restart** of the control
plane. Stopping `run` detaches the XDP program but leaves the maps in place, so
an upgrade or a crash does not discard the rules currently holding off an attack.

It does **not** survive a reboot: bpffs is RAM, and the maps go with it. That is
what `run --state-file <path>` is for. The daemon writes the rules added from
the command line to that file every 30 seconds and at shutdown, and reads it
back only when it had to create the pin directory — so a reboot restores them
and an ordinary restart, where the maps are still there, never resurrects
anything an operator has since removed. The systemd unit passes
`--state-file /var/lib/vanguard/<iface>.state`.

### The config file owns the entries it installs

Every allowlist, blocklist and port-rule entry written from the policy file is
marked as coming from it. On the next start or `apply`, marked entries the file
no longer lists are **removed** — so deleting a line and reloading really does
delete the rule. Entries added from the command line carry no mark and are left
alone; `list` shows which is which in its `source` column. This is the only way
a policy file can be the source of truth without an operator's incident blocks
being wiped every time it is applied.

`disable` is the fast kill switch, and it is better than detaching: it is a
single map write that makes the program a pass-through while leaving it attached
and the rules intact. Detaching under attack means a window with no protection.

---

## Testing

Three layers, in increasing cost and realism. This mirrors the plan in the
proposal, and each layer catches things the one below it cannot.

### 1. Unit tests — `BPF_PROG_TEST_RUN`

```
cargo test                # control-plane tests only
sudo -E cargo test        # everything, including the data plane
```

`BPF_PROG_TEST_RUN` hands a raw byte array straight to the verified program and
returns its verdict. Every data-plane test therefore exercises **the actual
bytecode a NIC would run** — the real verifier, the real maps, the real bounds
checks — with no interface, no traffic generator, and root only on the machine
running `cargo test`.

Forty-six such tests cover the blocklist and its prefix matching, allowlist
precedence, TTL expiry, every scan signature (and, more importantly, every
*legitimate* flag combination that must survive), bogon detection, VLAN and QinQ,
malformed headers, destination and source port rules, all four rate limiters,
monitor mode, config-origin markers, and the precedence order between them.

Without root each one prints `SKIPPED` and returns. That is deliberate — it keeps
`cargo test` useful while working on the control plane — but it means **CI must
run the suite privileged or it proves nothing about the data plane**.

The single most valuable assertion in the suite is the least visible one: loading
the program at all means the BPF verifier accepted it.

### 2. Integration test — network namespaces

```
sudo ./scripts/netns-test.sh
```

Builds a network namespace joined to the host by a `veth` pair, attaches
Vanguard to the host end in `skb` mode, and pushes real traffic through it with
`ping`, `/dev/udp`, `python3` and `hping3` if present. Twenty-four checks: blocks
an address and confirms the pings stop; unblocks it and confirms they resume;
checks the allowlist overrides a covering block, that `disable` and `monitor`
behave, that the rate limiters throttle a flood, that a source-port rule catches
traffic *from* a reflector port without touching the same port used as a
destination, that live rules come back after the pin directory is wiped (a
reboot, simulated), and that re-applying a policy file removes what it dropped
while leaving command-line rules alone.

#### Running both without root on the host

Neither suite needs root on your workstation if you have Docker: the container
gets the privileges, the host does not. Programs are loaded into the host kernel
for the duration of a test run and are never attached to a host interface.

```
# Build the image once, and build the binaries as yourself inside it.
docker build -f deploy/Dockerfile.builder -t vanguard-builder .
docker run --rm --user "$(id -u):$(id -g)" -e CARGO_HOME=/cargo \
    -v "$PWD:/src" -v "$PWD/.cargo-home:/cargo" -w /src vanguard-builder \
    cargo test --release --locked --no-run

# Kernel tests, privileged, with a bpffs private to the container.
docker run --rm --privileged -v "$PWD:/src" -w /src vanguard-builder \
    sh -c 'mount -t bpf bpffs /sys/fs/bpf && ./target/release/deps/prog_test_run-*'
```

The run must print **zero `SKIPPED` lines**. One that skips everything passes
while proving nothing. The netns script needs a few more tools in the image
(`iproute2`, `iputils-ping`, `ethtool`, `hping3`, `python3-minimal`) and must
run in the container's *own* network namespace — not `--network host`, which
would put the veth pair and the XDP program on your real machine.

Everything happens inside the sandbox. If the program misbehaves, the only
connectivity that breaks is a virtual cable the script deletes on the way out.

### 3. Load test — `pktgen`

```
sudo ./scripts/benchmark.sh                          # self-contained, veth
sudo ./scripts/benchmark.sh --iface eth0 --remote     # recipe for a real test
```

This is the Phase 2 deliverable. It floods an interface with the kernel's own
`pktgen` and measures receiver softirq CPU under three filtering strategies:
unfiltered, dropped by `nftables`, and dropped by Vanguard. Softirq is the right
counter because that is where per-packet receive work is accounted — and a drop
that happens after `sk_buff` allocation still pays for the allocation, which is
precisely the cost being eliminated.

**On measuring this honestly.** In self-contained mode `pktgen` runs on the same
host it floods, so the generator's own CPU is inside all three numbers. That
preserves the ranking but understates the ratio. `veth` also cannot do native
XDP, so Vanguard runs in the slower generic mode — understating it again. For a
figure worth quoting in a proposal, run `--remote` to get the `pktgen` recipe for
a separate sending host and point it at a physical NIC with `--mode driver`.

The script generates randomised source addresses, which is what a real
volumetric attack looks like and the case where per-IP tracking buys nothing.

---

## Layout

```
vanguard-common/    no_std types shared across the map boundary
vanguard-ebpf/      the XDP data plane -- no_std, compiles only for BPF
vanguard/           the control plane: loader, CLI, policy, telemetry
  build.rs          compiles the data plane and embeds the bytecode
  tests/            BPF_PROG_TEST_RUN suite
scripts/            netns integration test, pktgen benchmark
```

The split between the two planes is sharp on purpose. The data plane makes
per-packet decisions and holds no policy of its own; the control plane decides
policy and never sees a packet. Everything between them goes through BPF maps,
which is what makes a rule change take effect on the next packet.

`vanguard-common` is the seam, and it is the one place where a mistake is
expensive: the kernel checks `key_size` and `value_size` when a program attaches
to an existing pinned map, so a layout change that is not matched on both sides
would otherwise be read as garbage thresholds. It carries an `ABI_VERSION` that
the control plane refuses to run against a mismatch, plus layout assertions on
every shared struct.

The packet headers in `vanguard-common::packet` are used both to *parse* frames
in the data plane and to *build* them in the tests, so a layout error cannot
hide behind a test fixture that repeats it.

### Notes for anyone changing the data plane

The constraints are unusual and mostly invisible:

- **No `memset`.** The BPF backend refuses to emit a call to one, so
  `[0u8; 16]`-then-assign and `Default::default()` on a large struct will fail to
  link. Write the array literal, or the real initial values. There are comments
  at each site.
- **No panics.** A panic in a BPF program is not a crash, it is a *load
  failure*. Which means no indexing with a variable, no slicing, no `unwrap`, no
  arithmetic that can overflow in debug. Constant indices into fixed-size arrays
  are fine; a `while i < N` loop over an array is not.
- **No unbounded loops.** The two VLAN tags are unrolled by hand and the IPv6
  address masking is unrolled across four words for this reason.
- **512-byte stack.** Currently using 408, measured as the largest frame
  displacement in the linked object. That is 104 bytes of headroom: one more
  large local, or one more struct copied onto the stack, and the program stops
  loading. Prefer `&` over a copy, and keep per-packet scratch in maps.
- **Every packet read goes through `ptr_at`.** The verifier will not accept a
  load it cannot tie back to a comparison of that exact shape against `data_end`.

Useful sanity check on a build, without needing root:

```
OBJ=$(find target/release/build -name vanguard-xdp -type f | head -1)
llvm-readelf -r "$OBJ" | grep -A50 relxdp   # relocations should be maps only
llvm-objdump -d --section=xdp "$OBJ" | grep -oE 'r10 - 0x[0-9a-f]+' | sort -u | tail -1
```

---

## Running under systemd

Production deployment — a per-interface template unit, a builder image, an
installer and an operator runbook — lives in [`deploy/`](deploy/). Start with
[`deploy/README.md`](deploy/README.md).

The short version:

```
sudo deploy/install.sh --binary target/release/vanguard-firewall --iface eth0
sudo systemctl enable --now vanguard@$(systemd-escape eth0)
```

Each instance gets its own config (`/etc/vanguard/eth0.toml`) and its own pin
directory (`/sys/fs/bpf/vanguard-eth0`), so every CLI command against it needs
the matching `--pin-dir`, before the subcommand. The installed `vanguard`
wrapper fills that in from whichever instance is loaded, which is what you want
at three in the morning:

```
vanguard status                                          # the wrapper
vanguard-firewall --pin-dir /sys/fs/bpf/vanguard-eth0 status   # the same thing
```

`bpffs` must be mounted before any of this starts. Add to `/etc/fstab`:

```
bpffs /sys/fs/bpf bpf defaults 0 0
```

Three things the runbook explains at length and are worth stating here too: the
unit ships in **monitor mode** and arming it is a deliberate, separate step; a
restart or `systemctl reload` re-applies the config file over the live maps, so
a live `set`, `monitor off` or `disable` is **reverted** unless it is written
back to the file; and the same reload **removes** entries that an earlier
version of the file had installed and this one no longer lists.

### On Proxmox VE

[`deploy/PROXMOX.md`](deploy/PROXMOX.md) is a deployment guide for a Proxmox
cluster: which interface to attach to on a bridged or bonded node (never
`vmbr0` itself), the corosync fencing risk, a staged monitor-mode pilot, and a
node-at-a-time rollout with `vanguard-cluster`.

---

## Memory

The two rate-limit maps are `BPF_MAP_TYPE_LRU_HASH`, which the kernel
pre-allocates. At 2^18 entries each they reserve roughly 50 MB of kernel memory
between them — a deliberate ceiling, set in `vanguard-common`. 2^20 would have
been closer to half a gigabyte for a marginal gain, and under the flood that
would justify it no source repeats anyway.

The blocklist and allowlist tries use `BPF_F_NO_PREALLOC`, so their large
`max_entries` is a ceiling rather than an allocation: ten prefixes cost ten
prefixes' worth of memory.

## License

MIT OR Apache-2.0
