# Deploying Vanguard

Operator guide: building a release, installing it as a systemd service, and
running it day to day.

On **Proxmox VE**, read [`PROXMOX.md`](PROXMOX.md) first. It covers the one
decision this guide does not — which interface a hypervisor node should attach
to — plus the corosync fencing risk and a cluster rollout. Everything here
still applies.

## What you ship

One file: **`vanguard-firewall`**, the binary produced by the `vanguard` crate.

`vanguard-ebpf` is compiled to BPF bytecode at build time and embedded into
that binary; `vanguard-common` is a library compiled into both halves. Neither
is a deployable artifact. There is no `.o` to ship alongside and no way for the
loader and the bytecode to fall out of version step.

The same binary is both the daemon (`run`) and the operator CLI (`block`,
`stats`, `set`). The CLI does not talk to the daemon — it talks to the pinned
BPF maps directly, which is why rule changes need no reload and take effect on
the next packet.

## Files

| Path | Mode | Purpose |
|---|---|---|
| `/usr/local/bin/vanguard-firewall` | 0755 | the whole product |
| `/usr/local/bin/vanguard` | 0755 | wrapper that fills in `--pin-dir` |
| `/usr/local/bin/vanguard-cluster` | 0755 | runs one command on every PVE node |
| `/usr/local/libexec/vanguard-reclaim` | 0755 | stale-XDP recovery helper |
| `/etc/systemd/system/vanguard@.service` | 0644 | template unit |
| `/etc/vanguard/<iface>.toml` | 0640 | per-instance policy |
| `/etc/vanguard/<iface>.env` | 0640 | optional per-node flags (`VANGUARD_RUN_ARGS`) |
| `/var/lib/vanguard/<iface>.state` | 0600 | live rules, so they survive a reboot |
| `/sys/fs/bpf/vanguard-<iface>/` | 0700 | pinned maps, created at runtime |

---

## 1. Build

Build on a builder whose distro and major version **match production**. The
binary links dynamically against glibc, and a binary built against a newer
glibc than production's will not start there. This is the most likely way to
produce an artifact that passes every test and then fails on the edge.

```sh
docker build -f deploy/Dockerfile.builder -t vanguard-builder .
docker run --rm -v "$PWD:/src" -w /src vanguard-builder \
    cargo build --release --locked
```

Edit the `FROM` line in [`Dockerfile.builder`](Dockerfile.builder) to your
production distro first. A dedicated VM running that distro works just as well;
the point is the pinned triple (distro, rustc, bpf-linker), recorded in the
release notes.

### If the build fails with `ERROR llvm: Invalid record`

`bpf-linker` reads LLVM bitcode with the `libLLVM` it was built against, and
LLVM reads only its own version or older — so rustc's LLVM must be **no newer**
than bpf-linker's. The builder image installs `bpf-linker` with the same pinned
toolchain that compiles the data plane, which satisfies this by construction.
If you build outside the image, check both:

```sh
rustc --version --verbose | grep LLVM
ldd "$(command -v bpf-linker)" | grep -i llvm
```

### Verify the artifact before shipping it

```sh
# 1. The project's own assertions, including the embedded-bytecode check.
cargo test --release --locked

# 2. The shipped file really carries an embedded BPF object.
#    ELF64/LE, e_type=ET_REL(1), e_machine=EM_BPF(247).
grep -aboP '\x7fELF\x02\x01\x01\x00{9}\x01\x00\xf7\x00' target/release/vanguard-firewall

# 3. glibc requirement vs production.
objdump -T target/release/vanguard-firewall | grep -oE 'GLIBC_[0-9.]+' | sort -Vu | tail -1
ssh prod 'ldd --version | head -1'
```

Check 2 matters because a binary built with `AYA_BUILD_SKIP=1` installs
perfectly and then cannot filter a single packet. `install.sh` runs the same
check and refuses such a binary.

---

## 2. Install

```sh
scp target/release/vanguard-firewall prod:/tmp/
ssh prod
sudo /path/to/deploy/install.sh --binary /tmp/vanguard-firewall --iface eth0
```

The installer is idempotent. It **does not** enable, start, arm enforcement, or
overwrite an existing config — it prints the commands instead. Turning on a
packet filter is an operator decision, not a side effect of an upgrade.

`bpffs` must be mounted at `/sys/fs/bpf`. systemd normally mounts it; if not:

```sh
echo 'bpffs /sys/fs/bpf bpf defaults 0 0' | sudo tee -a /etc/fstab
sudo mount -t bpf bpffs /sys/fs/bpf
```

---

## 3. Enable an interface

```sh
sudo systemctl enable --now vanguard@$(systemd-escape eth0)
systemctl status vanguard@eth0
journalctl -u vanguard@eth0 -n 30 --no-pager
```

Use `systemd-escape` even for simple names — it is the identity for anything
without a dash, and it is what makes `br-lan` work. The unit uses `%i` (escaped)
for the device-unit binding and `%I` (unescaped) for the interface name, config
path and pin directory, so both forms come out right.

The journal should show `vanguard is protecting eth0 in driver (native) mode`,
the pin directory, the CPU count, and a `MONITOR ONLY` line. There should be
**no** ASCII-art banner (it is suppressed when stdout is not a terminal) and no
repeating stats blocks (`stats_interval = 0`).

A second interface is the same command again; confirm the isolation:

```sh
ls /sys/fs/bpf/          # vanguard-eth0 and vanguard-eth1, separate dirs
```

If both instances report identical counters, the `--pin-dir` wiring is wrong
and they are sharing state.

---

## 4. Addressing an instance

The template uses a per-instance pin directory, and `vanguard-firewall` needs
it named with `--pin-dir`, **before** the subcommand. Without it you address the
default `/sys/fs/bpf/vanguard` and get *"the firewall is not loaded"*.

The installed `vanguard` wrapper finds it for you:

```sh
vanguard status                     # the node's only instance
vanguard -i bond0 status            # when a node runs more than one
vanguard instances                  # what is loaded, and whether its unit is up
```

It refuses to guess when a node has several instances, skips the test
directories `cargo test` leaves behind, warns when the maps are pinned but the
unit is not running — a status page that quietly stopped updating is worse than
no status page — and re-runs itself under `sudo` when it has to.

Everything below is written as `vanguard <command>`. The long form is always
available: `vanguard-firewall --pin-dir /sys/fs/bpf/vanguard-eth0 <command>`.

---

## 5. Monitor, then arm

This is the whole point of the tool's default posture. Do not compress it.

```sh
# Day 0 -- before anything else, so an armed policy can never lock you out.
# Individual hosts. NOT a whole RFC1918 prefix: an allowlist entry is checked
# before every other rule, and nothing stops a forged packet claiming a 10.x
# source, so `allow 10.0.0.0/8` on an internet-facing NIC is a one-line bypass
# of the firewall for anyone who notices.
vanguard allow 198.51.100.10            # jump host
vanguard allow 198.51.100.11            # monitoring
vanguard allow 198.51.100.12            # backups
#   ...and write the same entries into /etc/vanguard/eth0.toml's `allowlist`.

# Day 0-1 -- watch. With every limit at 0, the only "would drop" rows should be
# drop:tcp-flags, drop:bogon-src and drop:malformed. Any other row moving while
# all limits are zero is worth understanding before you arm.
vanguard stats --watch
vanguard events

# Day 1 -- thresholds from your observed peaks, not from a blog post. Monitor
# mode is still on, so this changes what is counted, not what is dropped.
vanguard set per-ip-pps 20000
vanguard set per-ip-burst 40000
vanguard set syn-pps 2000
vanguard set syn-burst 4000

# Day 2 -- watch the drop:rate-* rows. Those are the customers you are about to
# disconnect. When that number is one you can defend, arm:
vanguard monitor off
vanguard status                            # "enforcing"
```

### Then write it back to the config file, or you will lose it

**The single most important operational fact in this deployment.** Every start,
and every `systemctl reload`, applies the config file to the live maps —
forcing `enabled = 1` and rewriting every limit from the file. So:

> A live `set`, a live `monitor off` and a live `disable` are **all reverted by
> the next restart or reload.**

Rule *entries* are reconciled rather than merely merged. Every entry the file
installs is marked as coming from the file, and on the next apply, **marked
entries the file no longer lists are removed**:

| | added from the file | added from the command line |
|---|---|---|
| in the file now | rewritten | left alone |
| not in the file now | **removed** | left alone |

So deleting a line and reloading really does delete the rule, and an incident
block typed at 3am is never wiped by a routine config push. `vanguard list
blocklist` shows which is which in its `source` column, and a start or reload
prints every entry it removed.

A live `unblock` of a prefix the file lists still comes back on the next apply —
the file is the source of truth for what it owns. The CLI says so when you do
it.

After arming, edit `/etc/vanguard/eth0.toml`: set `monitor_only = false` and
copy in the same numbers you applied live. Unknown keys are a hard error by
design, so a typo surfaces at the next restart.

### Rolling back, fastest first

```sh
vanguard monitor on          # stop dropping, keep counting
vanguard disable             # total pass-through, still attached
vanguard set per-ip-pps 0    # lift one limiter
```

Prefer `disable` over `systemctl stop` during an incident: it is one map write,
the program stays attached and the rules stay intact, so `enable` restores
everything instantly. Stopping detaches, and reattaching later is a window with
no protection at all.

---

## 6. Live rule changes

```sh
vanguard block 203.0.113.7
vanguard block 203.0.113.0/24 --ttl 30m
vanguard unblock 203.0.113.0/24        # exact prefix, not longest match
vanguard allow 192.0.2.50
vanguard port udp 11211 drop
vanguard list blocklist
```

Two things catch people. `unblock` deletes by *exact* prefix — `list blocklist`
shows what is actually there. And a `--ttl` block expires in the data plane, so
it lapses on time with nothing running in user space, but it is not swept from
the map; `list` shows it as `expired`.

Port rules come in two directions:

```sh
vanguard port udp 11211 drop          # nothing may reach udp/11211 here
vanguard port udp 11211 drop --src    # nothing may arrive FROM udp/11211
vanguard list ports                   # proto, port, dir, source, action
```

The source form is the one that catches a reflected amplification flood: those
packets are replies from real memcached/chargen/SSDP servers, so they arrive
*from* the reflector's port to an arbitrary port on you, and no
destination-port rule can express that. Source rules can only `drop` — the
sender picks its own source port, so a source `pass` would be an exemption any
attacker could claim.

**Never** put a source rule on 53, 123 or 443. Those are also the ports that
answer your own hosts' DNS, NTP and QUIC queries; a source-drop there does not
stop a DNS amplification attack so much as stop DNS. Rate limits are the tool
for those.

### Live rules now survive a reboot

The maps live in bpffs, which is RAM, so a reboot empties them. The unit passes
`--state-file /var/lib/vanguard/<iface>.state`; the daemon writes the
command-line rules there every 30 seconds and at a clean stop, and reads them
back **only when it had to create the pin directory** — after a reboot or an
`unload`, never over maps that are still in place. A rule you removed while the
daemon was down therefore stays removed.

Two consequences worth knowing. A `SIGKILL` loses up to 30 seconds of blocks,
which is the real reason `TimeoutStopSec` matters. And if the state file exists
but cannot be read, the daemon starts anyway, says so, and **stops saving for
that run** rather than overwriting a file whose contents it could not see.

---

## 7. Upgrade

```sh
vanguard list blocklist > ~/blocklist-$(date +%F).txt     # save first
sudo ./install.sh --binary /tmp/vanguard-firewall        # atomic rename
sudo systemctl restart vanguard@eth0
vanguard status
```

Across the restart: SIGTERM → the loop notices within ~200 ms → the state file
is written → final totals printed → the XDP program detaches → the maps stay
pinned → the new process reuses them. The blocklist is never lost. The
unprotected window is the few hundred milliseconds between detach and reattach,
so **do not upgrade during an active attack** — apply live `set`/`block`
instead and upgrade afterwards.

For a *policy* change, do not restart at all:

```sh
sudo systemctl reload vanguard@eth0     # applies /etc/vanguard/eth0.toml
```

That rewrites the limits and reconciles the rule entries against the file
without detaching the program. No unprotected window, and no NIC queue reset —
which on some drivers is what a reattach costs. It does not re-read
`[general]`: interface, mode and pin directory still need a restart.

### The one upgrade that is not a simple restart

If a release changes any map's size or type, or bumps `ABI_VERSION`, the pinned
maps from the old build are unusable. You will see either a map size/type
mismatch from the loader, or *"the loaded data plane speaks ABI vN but this
binary speaks vM"*. Recovery **discards every rule that existed only live**:

```sh
vanguard list blocklist > ~/blocklist-$(date +%F).txt     # SAVE THIS FIRST
sudo systemctl stop vanguard@eth0
vanguard unload --confirm
sudo systemctl start vanguard@eth0
# re-add anything that was not in /etc/vanguard/eth0.toml
```

Both failure modes fail *safe*: the old program stays attached and keeps
filtering until you stop it, so the cost is a noisy restart, not an unprotected
interface.

---

## 8. Teardown

```sh
sudo systemctl disable --now vanguard@eth0
ip -d link show dev eth0                 # no prog/xdp line
vanguard unload --confirm                 # discards rules and counters
```

`unload` refuses without `--confirm`, and refuses any path outside a bpffs
mount — the only thing between a typo and `rm -rf` on an unrelated tree.

---

## 9. Verifying a deployment

```sh
IF=eth0; P=/sys/fs/bpf/vanguard-$IF

systemd-analyze verify vanguard@$IF.service
systemd-analyze security vanguard@$IF.service
systemctl list-units --type=device | grep $IF    # the BindsTo target must exist

vanguard-firewall --pin-dir $P status            # ABI version, state, limits
ip -d link show dev $IF                          # prog/xdp id N name vanguard
ls -l $P                                         # 11 pins
```

`status` printing *"No packets counted yet. Is the program attached?"* on a live
interface means the attach did not take.

Before trusting the deployment, run these five drills in a maintenance window.
Each proves something the happy path does not:

1. **The blocklist survives a restart.** `vanguard block 203.0.113.7`, then
   `systemctl restart vanguard@eth0`, then `vanguard list blocklist` — the entry
   must still be there. This is the central design promise.
2. **It survives a reboot too.** `vanguard block 203.0.113.8`, wait 30 seconds
   for the checkpoint (or `systemctl stop`, which forces one), `reboot`, then
   `vanguard list blocklist`. Confirm `/var/lib/vanguard/eth0.state` exists and
   is `0600`. Without the state file this entry is the one that would be gone.
3. **Deleting a line from the config really deletes the rule.** Add a prefix to
   `blocklist` in `/etc/vanguard/eth0.toml`, `systemctl reload vanguard@eth0`,
   and see it in `vanguard list blocklist` with source `config`. Remove the line,
   reload again: it must be gone, the journal must name it as removed, and a
   separate prefix you blocked from the command line must still be there with
   source `live`.
4. **A clean stop really detaches.** `systemctl stop vanguard@eth0`, then
   `ip -d link show dev eth0` shows no `prog/xdp`.
5. **A hard kill fails open, and the helper is conservative.** `systemctl kill
   -s SIGKILL vanguard@eth0`, then `ip -d link show dev eth0`.

   On kernels 5.9 and later there should be **no `prog/xdp` line**: the
   attachment is a `bpf_link` owned by the process, so the kernel tears it down
   when the process dies. The interface is unfiltered until systemd restarts
   the unit, and the reclaim helper has nothing to do. That is the designed
   failure direction, and it is why your alerting must watch
   `systemctl is-failed vanguard@eth0` rather than the drop counters.

   If the program *is* still attached — an older kernel, where aya falls back
   to a netlink attach — the journal should show `vanguard-reclaim: detaching
   stale vanguard program` on the next start. **Then repeat with an unrelated
   XDP program attached** and confirm the helper says *"is not vanguard;
   leaving it alone"* and does not detach it. That second half is the half that
   matters: a reclaim helper that detaches someone else's program during your
   incident is worse than no helper.

Keep an external ping and an SSH session running throughout. In monitor mode
nothing can be dropped, so any connectivity change is caused by something other
than the policy — most likely a `--mode driver` attach the NIC driver handled
badly. `mode = "skb"` is the fallback; the policy behaves identically and only
throughput changes.

### Pre-production test suites

```sh
cargo test --release --locked                                  # on the builder
sudo -E cargo test --release --locked                          # needs root + a real kernel
sudo VANGUARD_BIN=/usr/local/bin/vanguard-firewall ./scripts/netns-test.sh
```

Neither needs root on a workstation if you have Docker — build as yourself in
the builder image, then run the privileged bits in a container with its own
bpffs and its own network namespace:

```sh
docker run --rm --user "$(id -u):$(id -g)" -e CARGO_HOME=/cargo \
    -v "$PWD:/src" -v "$PWD/.cargo-home:/cargo" -w /src vanguard-builder \
    cargo test --release --locked --no-run

docker run --rm --privileged -v "$PWD:/src" -w /src vanguard-builder \
    sh -c 'mount -t bpf bpffs /sys/fs/bpf && ./target/release/deps/prog_test_run-*'
```

Not `--network host`: that would put the test's veth pair and its XDP program
on the real machine.

The `netns-test.sh` run is the best gate available, because it honours
`VANGUARD_BIN` and therefore exercises **the exact binary you are about to run
in production**, in a sandboxed veth namespace with real traffic. The privileged
`cargo test` run is the `BPF_PROG_TEST_RUN` suite; if it prints `SKIPPED` lines
it did not actually run and proves nothing — the most important assertion in it
is the verifier accepting the bytecode at all.

---

## Hardening we have not turned on yet

[`vanguard@.service`](vanguard@.service) leaves two directives commented out
because they interact with BPF in ways that need confirming on your kernel
rather than asserting:

- **`ProtectKernelTunables=yes`** remounts `/sys` read-only, which collides with
  map pinning. `ReadWritePaths=/sys/fs/bpf` is believed to re-open the subtree,
  but confirm with a cold start before trusting it.
- **`MemoryDenyWriteExecute=yes`** should be fine for a Rust binary with no JIT,
  but it is the kind of option that fails at load time on an unusual libc.

Enable them one at a time, each followed by a full stop/start. Three directives
are deliberately **never** to be set, and the unit says so inline:
`PrivateNetwork` (the process would get an empty netns and could not see the
interface), `PrivateUsers` (CAP_BPF in a non-initial user namespace does not
authorise loading an XDP program), and `DynamicUser` (implies both).
`ProcSubset=pid` is also excluded — it would hide `/proc/mounts`, which the
bpffs check reads on every start.

`systemd-analyze security` will never score this unit "safe". It is a root
service holding `CAP_BPF` and `CAP_NET_ADMIN`, and it should not pretend
otherwise.
