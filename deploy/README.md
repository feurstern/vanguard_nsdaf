# Deploying Vanguard

Operator guide: building a release, installing it as a systemd service, and
running it day to day.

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
| `/usr/local/libexec/vanguard-reclaim` | 0755 | stale-XDP recovery helper |
| `/etc/systemd/system/vanguard@.service` | 0644 | template unit |
| `/etc/vanguard/<iface>.toml` | 0640 | per-instance policy |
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

## 4. Every CLI command needs `--pin-dir`

The template uses a per-instance pin directory, and the flag goes **before** the
subcommand. Without it you address the default `/sys/fs/bpf/vanguard` and get
*"the firewall is not loaded"*. Put this in `/etc/profile.d/vanguard.sh`:

```sh
vg() {  # vg eth0 status   |   vg eth0 block 203.0.113.7
    local iface=$1; shift
    sudo vanguard-firewall --pin-dir "/sys/fs/bpf/vanguard-$iface" "$@"
}
```

Everything below uses that helper.

---

## 5. Monitor, then arm

This is the whole point of the tool's default posture. Do not compress it.

```sh
# Day 0 -- before anything else, so an armed policy can never lock you out.
vg eth0 allow 10.0.0.0/8
vg eth0 allow 198.51.100.0/24            # monitoring, backups
#   ...and write the same entries into /etc/vanguard/eth0.toml's `allowlist`.

# Day 0-1 -- watch. With every limit at 0, the only "would drop" rows should be
# drop:tcp-flags, drop:bogon-src and drop:malformed. Any other row moving while
# all limits are zero is worth understanding before you arm.
vg eth0 stats --watch
vg eth0 events

# Day 1 -- thresholds from your observed peaks, not from a blog post. Monitor
# mode is still on, so this changes what is counted, not what is dropped.
vg eth0 set per-ip-pps 20000
vg eth0 set per-ip-burst 40000
vg eth0 set syn-pps 2000
vg eth0 set syn-burst 4000

# Day 2 -- watch the drop:rate-* rows. Those are the customers you are about to
# disconnect. When that number is one you can defend, arm:
vg eth0 monitor off
vg eth0 status                            # "enforcing"
```

### Then write it back to the config file, or you will lose it

**The single most important operational fact in this deployment.** Every start
runs `apply_policy()`, which writes the config file over the live `CONFIG` map —
forcing `enabled = 1` and rewriting every limit from the file. So:

> A live `set`, a live `monitor off` and a live `disable` are **all reverted by
> the next restart.**

Blocklist and allowlist *entries* survive a restart (they live in pinned maps),
but entries listed in the file are re-added, so a live `unblock` of a
file-listed prefix comes back too.

After arming, edit `/etc/vanguard/eth0.toml`: set `monitor_only = false` and
copy in the same numbers you applied live. Unknown keys are a hard error by
design, so a typo surfaces at the next restart.

### Rolling back, fastest first

```sh
vg eth0 monitor on          # stop dropping, keep counting
vg eth0 disable             # total pass-through, still attached
vg eth0 set per-ip-pps 0    # lift one limiter
```

Prefer `disable` over `systemctl stop` during an incident: it is one map write,
the program stays attached and the rules stay intact, so `enable` restores
everything instantly. Stopping detaches, and reattaching later is a window with
no protection at all.

---

## 6. Live rule changes

```sh
vg eth0 block 203.0.113.7
vg eth0 block 203.0.113.0/24 --ttl 30m
vg eth0 unblock 203.0.113.0/24        # exact prefix, not longest match
vg eth0 allow 192.0.2.50
vg eth0 port udp 11211 drop
vg eth0 list blocklist
```

Two things catch people. `unblock` deletes by *exact* prefix — `list blocklist`
shows what is actually there. And a `--ttl` block expires in the data plane, so
it lapses on time with nothing running in user space, but it is not swept from
the map; `list` shows it as `expired`.

---

## 7. Upgrade

```sh
vg eth0 list blocklist > ~/blocklist-$(date +%F).txt     # save first
sudo ./install.sh --binary /tmp/vanguard-firewall        # atomic rename
sudo systemctl restart vanguard@eth0
vg eth0 status
```

Across the restart: SIGTERM → the loop notices within ~200 ms → final totals
printed → the XDP program detaches → the maps stay pinned → the new process
reuses them. The blocklist is never lost. The unprotected window is the few
hundred milliseconds between detach and reattach, so **do not upgrade during an
active attack** — apply live `set`/`block` instead and upgrade afterwards.

### The one upgrade that is not a simple restart

If a release changes any map's size or type, or bumps `ABI_VERSION`, the pinned
maps from the old build are unusable. You will see either a map size/type
mismatch from the loader, or *"the loaded data plane speaks ABI vN but this
binary speaks vM"*. Recovery **discards every rule that existed only live**:

```sh
vg eth0 list blocklist > ~/blocklist-$(date +%F).txt     # SAVE THIS FIRST
sudo systemctl stop vanguard@eth0
vg eth0 unload --confirm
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
vg eth0 unload --confirm                 # discards rules and counters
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

Before trusting the deployment, run these three drills in a maintenance window.
Each proves something the happy path does not:

1. **The blocklist survives a restart.** `vg eth0 block 203.0.113.7`, then
   `systemctl restart vanguard@eth0`, then `vg eth0 list blocklist` — the entry
   must still be there. This is the central design promise.
2. **A clean stop really detaches.** `systemctl stop vanguard@eth0`, then
   `ip -d link show dev eth0` shows no `prog/xdp`. If it still does, the signal
   path or `TimeoutStopSec` is wrong and every future restart will hit `EBUSY`.
3. **SIGKILL recovery.** `systemctl kill -s SIGKILL vanguard@eth0`, confirm the
   journal shows `vanguard-reclaim: detaching stale vanguard program`, then
   `systemctl start` succeeds. **Then repeat with an unrelated XDP program
   attached** and confirm the helper says *"is not vanguard; leaving it alone"*
   and does not detach it. That second half is the half that matters.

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
