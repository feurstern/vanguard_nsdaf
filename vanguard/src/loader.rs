//! Loading, attaching, and applying policy.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, bail};
use aya::{
    Ebpf, EbpfLoader,
    maps::lpm_trie::Key,
    programs::{Xdp, XdpMode},
};
use vanguard_common::{
    ALLOW_CONFIG, BLOCK_FLAG_CONFIG, BlockEntry, Config, PORT_FLAG_CONFIG, PortKey,
};

use crate::{
    clock::monotonic_ns,
    config::{ResolvedConfig, direction_name, stale_config_entries},
    maps::PinnedMaps,
    net::{Cidr, proto_name},
};

/// The name of the XDP function in the data plane.
pub const PROGRAM_NAME: &str = "vanguard";

/// Parses the `--mode` flag.
///
/// The distinction is the entire performance story of this tool. `driver` runs
/// the program inside the NIC driver's receive path, before an `sk_buff` is ever
/// allocated -- that is where the multi-million-packets-per-second numbers come
/// from. `skb` runs it after allocation, which costs most of the saving but
/// works on interfaces with no XDP support, notably `veth` pairs and most
/// virtio setups.
pub fn parse_mode(s: &str) -> anyhow::Result<XdpMode> {
    match s.trim().to_ascii_lowercase().as_str() {
        "auto" | "default" => Ok(XdpMode::Default),
        "driver" | "native" | "drv" => Ok(XdpMode::Driver),
        "skb" | "generic" => Ok(XdpMode::Skb),
        "hw" | "hardware" | "offload" => Ok(XdpMode::Hardware),
        other => bail!("unknown XDP mode `{other}`; expected auto, driver, skb or hw"),
    }
}

pub fn mode_name(mode: XdpMode) -> &'static str {
    match mode {
        XdpMode::Default => "auto",
        XdpMode::Driver => "driver (native)",
        XdpMode::Skb => "skb (generic)",
        XdpMode::Hardware => "hardware offload",
    }
}

/// Confirms that the pin directory's parent is a real bpffs mount.
///
/// Pinning into a plain directory on `/` looks like it works -- the file is
/// created -- and then nothing can reopen it as a map. Catching that here saves
/// an operator a genuinely baffling debugging session.
pub fn ensure_bpffs(pin_dir: &Path) -> anyhow::Result<()> {
    let mount_point = pin_dir.parent().unwrap_or(Path::new("/sys/fs/bpf"));

    let mounts = std::fs::read_to_string("/proc/mounts").context("cannot read /proc/mounts")?;
    let mounted_as_bpf = mounts.lines().any(|line| {
        let mut parts = line.split_whitespace();
        let _device = parts.next();
        let target = parts.next();
        let fstype = parts.next();
        target == Some(&*mount_point.to_string_lossy()) && fstype == Some("bpf")
    });

    if !mounted_as_bpf {
        bail!(
            "{} is not a bpf filesystem, so maps cannot be pinned there.\n\
             Mount it with:\n  sudo mount -t bpf bpffs {}\n\
             To make it permanent, add this to /etc/fstab:\n  \
             bpffs {} bpf defaults 0 0",
            mount_point.display(),
            mount_point.display(),
            mount_point.display(),
        );
    }
    Ok(())
}

/// A loaded and attached firewall.
pub struct Firewall {
    /// Held for the process lifetime. Dropping it closes the program fd, which
    /// detaches the XDP hook -- the maps survive because they are pinned.
    pub ebpf: Ebpf,
    pub pin_dir: PathBuf,
    pub interface: String,
    pub mode: XdpMode,
}

/// Loads the embedded bytecode, reusing any maps already pinned in `pin_dir`.
///
/// Reuse is the point: an existing pin directory carries the live blocklist, so
/// restarting the process -- for an upgrade, a config change, or a crash -- does
/// not lose the rules that are currently holding off an attack.
pub fn load(pin_dir: &Path) -> anyhow::Result<Ebpf> {
    ensure_bpffs(pin_dir)?;
    std::fs::create_dir_all(pin_dir)
        .with_context(|| format!("cannot create pin directory {}", pin_dir.display()))?;

    EbpfLoader::new()
        .default_map_pin_directory(pin_dir)
        .load(crate::EBPF_OBJ)
        .with_context(|| {
            format!(
                "cannot load the eBPF program.\n\
                 If the error above mentions a map size or type mismatch, {} was left \
                 behind by a different build; remove it and try again.\n\
                 If it mentions permissions, this needs CAP_BPF and CAP_NET_ADMIN \
                 (in practice, root).",
                pin_dir.display()
            )
        })
}

/// Attaches the program to an interface.
pub fn attach(ebpf: &mut Ebpf, interface: &str, mode: XdpMode) -> anyhow::Result<()> {
    let program: &mut Xdp = ebpf
        .program_mut(PROGRAM_NAME)
        .with_context(|| format!("the object has no program named `{PROGRAM_NAME}`"))?
        .try_into()
        .context("the `vanguard` program is not an XDP program")?;

    program.load().context("the kernel rejected the program")?;

    program.attach(interface, mode).with_context(|| {
        let hint = match mode {
            XdpMode::Driver => format!(
                "\n`{interface}`'s driver may not support native XDP. Virtual interfaces \
                 (veth, virtio without a modern host) usually need `--mode skb`."
            ),
            XdpMode::Hardware => format!(
                "\n`{interface}` almost certainly does not support hardware offload; \
                 very few NICs do. Try `--mode driver`."
            ),
            _ => String::new(),
        };
        format!("cannot attach to `{interface}` in {} mode{hint}", mode_name(mode))
    })?;

    Ok(())
}

/// What [`apply_policy`] changed beyond writing what the file lists: the
/// entries it *removed* because an earlier version of the file had put them
/// there and this one no longer does. Each line is ready to print.
#[derive(Debug, Default)]
pub struct Reconciled {
    pub removed: Vec<String>,
}

/// Writes a resolved policy into the live maps and removes what the file no
/// longer lists.
///
/// Every entry the file installs is marked as coming from the config file
/// ([`ALLOW_CONFIG`], [`BLOCK_FLAG_CONFIG`], [`PORT_FLAG_CONFIG`]). On the next
/// start, marked entries the file has dropped are deleted, so deleting a line
/// from the file and restarting really does remove it. Entries added on the
/// command line carry no mark and are never touched here: the file has no
/// opinion about them.
///
/// Order matters. The allowlist goes in before the blocklist, and both go in
/// before the config that arms the limiters, so there is no instant at which the
/// rate limiters are live but the operator's own management network is not yet
/// exempt from them. Within each map, new entries are written before stale ones
/// are removed, so an entry present in both versions of the file never
/// disappears even briefly.
///
/// `divisor` is the number of CPUs the interface-wide budget is split across;
/// see [`rx_cpu_count`].
pub fn apply_policy(
    pinned: &PinnedMaps,
    resolved: &ResolvedConfig,
    divisor: u32,
) -> anyhow::Result<Reconciled> {
    let now = monotonic_ns();
    let mut report = Reconciled::default();

    // --- allowlist first ---
    {
        let mut v4 = pinned.allowlist_v4()?;
        let mut v6 = pinned.allowlist_v6()?;

        let mut present = Vec::new();
        for entry in v4.iter() {
            let (key, value) = entry?;
            present.push((
                Cidr::from_key_v4(key.data(), key.prefix_len()),
                value == ALLOW_CONFIG,
            ));
        }
        for entry in v6.iter() {
            let (key, value) = entry?;
            present.push((
                Cidr::from_key_v6(key.data(), key.prefix_len()),
                value == ALLOW_CONFIG,
            ));
        }
        let stale = stale_config_entries(present, &resolved.allowlist);

        for cidr in &resolved.allowlist {
            match cidr {
                Cidr::V4 { addr, prefix } => v4
                    .insert(&Key::new(*prefix, *addr), ALLOW_CONFIG, 0)
                    .with_context(|| format!("cannot allowlist {cidr}"))?,
                Cidr::V6 { addr, prefix } => v6
                    .insert(&Key::new(*prefix, *addr), ALLOW_CONFIG, 0)
                    .with_context(|| format!("cannot allowlist {cidr}"))?,
            }
        }
        for cidr in stale {
            match cidr {
                Cidr::V4 { addr, prefix } => v4.remove(&Key::new(prefix, addr)),
                Cidr::V6 { addr, prefix } => v6.remove(&Key::new(prefix, addr)),
            }
            .with_context(|| format!("cannot remove stale allowlist entry {cidr}"))?;
            report
                .removed
                .push(format!("allowlist {cidr} (no longer in the config file)"));
        }
    }

    // --- blocklist ---
    {
        let mut v4 = pinned.blocklist_v4()?;
        let mut v6 = pinned.blocklist_v6()?;

        let mut present = Vec::new();
        for entry in v4.iter() {
            let (key, value) = entry?;
            present.push((
                Cidr::from_key_v4(key.data(), key.prefix_len()),
                value.flags & BLOCK_FLAG_CONFIG != 0,
            ));
        }
        for entry in v6.iter() {
            let (key, value) = entry?;
            present.push((
                Cidr::from_key_v6(key.data(), key.prefix_len()),
                value.flags & BLOCK_FLAG_CONFIG != 0,
            ));
        }
        let stale = stale_config_entries(present, &resolved.blocklist);

        // Entries from the config file are permanent (`expires_ns == 0`);
        // temporary blocks come from `vanguard block --ttl`. A file entry
        // that was also blocked live becomes config-owned and permanent.
        let entry = BlockEntry {
            expires_ns: 0,
            added_ns: now,
            flags: BLOCK_FLAG_CONFIG,
            _pad: 0,
        };
        for cidr in &resolved.blocklist {
            match cidr {
                Cidr::V4 { addr, prefix } => v4
                    .insert(&Key::new(*prefix, *addr), entry, 0)
                    .with_context(|| format!("cannot block {cidr}"))?,
                Cidr::V6 { addr, prefix } => v6
                    .insert(&Key::new(*prefix, *addr), entry, 0)
                    .with_context(|| format!("cannot block {cidr}"))?,
            }
        }
        for cidr in stale {
            match cidr {
                Cidr::V4 { addr, prefix } => v4.remove(&Key::new(prefix, addr)),
                Cidr::V6 { addr, prefix } => v6.remove(&Key::new(prefix, addr)),
            }
            .with_context(|| format!("cannot remove stale blocklist entry {cidr}"))?;
            report
                .removed
                .push(format!("blocklist {cidr} (no longer in the config file)"));
        }
    }

    // --- port rules ---
    {
        let mut rules = pinned.port_rules()?;

        let mut present = Vec::new();
        for entry in rules.iter() {
            let (key, value) = entry?;
            present.push((key, value & PORT_FLAG_CONFIG != 0));
        }
        let desired: Vec<PortKey> = resolved.port_rules.iter().map(|(key, _)| *key).collect();
        let stale = stale_config_entries(present, &desired);

        for (key, action) in &resolved.port_rules {
            rules
                .insert(key, action | PORT_FLAG_CONFIG, 0)
                .with_context(|| format!("cannot install port rule for port {}", key.port))?;
        }
        for key in stale {
            rules.remove(&key).with_context(|| {
                format!("cannot remove stale port rule for port {}", key.port)
            })?;
            report.removed.push(format!(
                "port rule {}/{} ({}) (no longer in the config file)",
                proto_name(key.proto),
                key.port,
                direction_name(key.dir)
            ));
        }
    }

    // --- config last, which is what arms everything above ---
    pinned.write_config(&resolved.to_bpf_config(divisor))?;

    Ok(report)
}

/// Number of CPUs currently online.
pub fn online_cpu_count() -> anyhow::Result<u32> {
    let cpus = aya::util::online_cpus()
        .map_err(|(msg, err)| anyhow::anyhow!("cannot list online CPUs ({msg}): {err}"))?;
    Ok(u32::try_from(cpus.len()).unwrap_or(u32::MAX).max(1))
}

/// Number of RX queues `iface` has, read from `<sysfs_net>/<iface>/queues`.
///
/// For a bond the queues that matter are the members': with XDP on a bond the
/// kernel runs the program on each member's receive path, so this sums
/// `rx-*` over the names in `bonding/slaves`. `None` when nothing can be read,
/// which callers treat as "unknown".
pub fn rx_queue_count(sysfs_net: &Path, iface: &str) -> Option<u32> {
    fn count(dev: &Path) -> Option<u32> {
        let n = std::fs::read_dir(dev.join("queues"))
            .ok()?
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().starts_with("rx-"))
            .count();
        u32::try_from(n).ok().filter(|&n| n > 0)
    }

    let dev = sysfs_net.join(iface);
    if let Ok(members) = std::fs::read_to_string(dev.join("bonding/slaves")) {
        let total: u32 = members
            .split_whitespace()
            .filter_map(|member| count(&sysfs_net.join(member)))
            .sum();
        if total > 0 {
            return Some(total);
        }
    }
    count(&dev)
}

/// The number of CPUs that actually receive `iface`'s packets, as best sysfs
/// can tell: its RX queue count (see [`rx_queue_count`]) capped at `online`
/// CPUs, never below one.
///
/// This is what the interface-wide budget must be divided by. The bucket is
/// per-CPU, but only a CPU servicing one of the interface's RX queues ever
/// spends from its share -- so dividing by every CPU in the machine (which is
/// what the possible-CPU count did) would set the real limit to a fraction of
/// the configured one. What sysfs cannot show is two queues whose interrupts
/// are pinned to the same CPU; `limits.global_cpus` overrides this for that.
pub fn rx_cpu_count(sysfs_net: &Path, iface: &str, online: u32) -> u32 {
    let online = online.max(1);
    rx_queue_count(sysfs_net, iface)
        .unwrap_or(online)
        .min(online)
        .max(1)
}

/// Removes the pin directory, discarding all rules and counters.
///
/// This is the escape hatch for an ABI mismatch. It refuses to touch anything
/// outside a bpffs mount, because the argument is a path from the command line
/// and a typo should not be able to delete an unrelated directory tree.
pub fn remove_pins(pin_dir: &Path) -> anyhow::Result<()> {
    ensure_bpffs(pin_dir)?;
    if !pin_dir.exists() {
        return Ok(());
    }
    std::fs::remove_dir_all(pin_dir)
        .with_context(|| format!("cannot remove {}", pin_dir.display()))?;
    Ok(())
}

/// Reads the live config, applies a mutation, and writes it back.
///
/// Read-modify-write rather than a full rewrite, so `vanguard set per-ip-pps
/// 5000` does not silently reset every other threshold to its default.
pub fn update_config(
    pinned: &PinnedMaps,
    mutate: impl FnOnce(&mut Config) -> anyhow::Result<()>,
) -> anyhow::Result<Config> {
    let mut cfg = pinned.read_config()?;
    mutate(&mut cfg)?;
    cfg.abi_version = vanguard_common::ABI_VERSION;
    pinned.write_config(&cfg)?;
    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_spellings_all_resolve() {
        assert_eq!(parse_mode("auto").unwrap(), XdpMode::Default);
        assert_eq!(parse_mode("driver").unwrap(), XdpMode::Driver);
        assert_eq!(parse_mode("NATIVE").unwrap(), XdpMode::Driver);
        assert_eq!(parse_mode("drv").unwrap(), XdpMode::Driver);
        assert_eq!(parse_mode("skb").unwrap(), XdpMode::Skb);
        assert_eq!(parse_mode("generic").unwrap(), XdpMode::Skb);
        assert_eq!(parse_mode(" hw ").unwrap(), XdpMode::Hardware);
        assert!(parse_mode("turbo").is_err());
    }

    #[test]
    fn every_mode_has_a_display_name() {
        for mode in [
            XdpMode::Default,
            XdpMode::Driver,
            XdpMode::Skb,
            XdpMode::Hardware,
        ] {
            assert!(!mode_name(mode).is_empty());
        }
    }

    /// Pinning into a non-bpffs path creates files that can never be reopened
    /// as maps, so this check has to fire before anything is written.
    #[test]
    fn a_non_bpffs_pin_directory_is_refused_with_the_mount_command() {
        let err = ensure_bpffs(Path::new("/tmp/definitely-not-bpffs/vanguard"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("not a bpf filesystem"), "{err}");
        assert!(err.contains("mount -t bpf"), "no mount command given: {err}");
    }

    /// `remove_pins` deletes a directory tree from a command-line argument, so
    /// the bpffs guard is the only thing standing between a typo and an
    /// unrelated `rm -rf`.
    #[test]
    fn remove_pins_refuses_paths_outside_bpffs() {
        assert!(remove_pins(Path::new("/tmp/vanguard-not-bpffs")).is_err());
        assert!(remove_pins(Path::new("/home")).is_err());
    }

    #[test]
    fn cpu_count_is_plausible() {
        let n = online_cpu_count().unwrap();
        assert!((1..8192).contains(&n), "implausible CPU count: {n}");
    }

    /// A throwaway `/sys/class/net` look-alike. Each test gets its own
    /// directory, removed again on drop.
    struct FakeSysfs(PathBuf);

    impl FakeSysfs {
        fn new(name: &str) -> Self {
            let root = std::env::temp_dir().join(format!(
                "vanguard-sysfs-{name}-{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&root);
            std::fs::create_dir_all(&root).unwrap();
            Self(root)
        }

        fn nic(&self, name: &str, rx: u32, tx: u32) -> &Self {
            for i in 0..rx {
                std::fs::create_dir_all(self.0.join(name).join(format!("queues/rx-{i}"))).unwrap();
            }
            for i in 0..tx {
                std::fs::create_dir_all(self.0.join(name).join(format!("queues/tx-{i}"))).unwrap();
            }
            self
        }

        fn bond(&self, name: &str, members: &[&str]) -> &Self {
            // A bond has queues of its own (16 by default) that say nothing
            // about where packets are received.
            self.nic(name, 16, 16);
            std::fs::create_dir_all(self.0.join(name).join("bonding")).unwrap();
            std::fs::write(
                self.0.join(name).join("bonding/slaves"),
                format!("{}\n", members.join(" ")),
            )
            .unwrap();
            self
        }
    }

    impl Drop for FakeSysfs {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn rx_queues_are_counted_and_tx_queues_ignored() {
        let sys = FakeSysfs::new("plain");
        sys.nic("eno1", 4, 8);
        assert_eq!(rx_queue_count(&sys.0, "eno1"), Some(4));
    }

    /// The bond's own 16 queues are a software artefact; the program runs on
    /// the members' receive paths, so their queues are what count.
    #[test]
    fn a_bond_counts_its_members_queues_not_its_own() {
        let sys = FakeSysfs::new("bond");
        sys.nic("eno1", 4, 4).nic("eno2", 4, 4).bond("bond0", &["eno1", "eno2"]);
        assert_eq!(rx_queue_count(&sys.0, "bond0"), Some(8));
    }

    #[test]
    fn an_unknown_interface_is_none_not_zero() {
        let sys = FakeSysfs::new("missing");
        assert_eq!(rx_queue_count(&sys.0, "eth9"), None);
    }

    /// The regression this replaces: a 64-CPU host whose 1G NIC has 4 RX
    /// queues has 4 receiving CPUs, not 64 -- dividing by 64 would leave the
    /// real interface-wide limit at a sixteenth of the configured one.
    #[test]
    fn the_divisor_is_the_queue_count_capped_at_online_cpus() {
        let sys = FakeSysfs::new("divisor");
        sys.nic("eno1", 4, 4).nic("big", 128, 128);
        assert_eq!(rx_cpu_count(&sys.0, "eno1", 64), 4);
        // More queues than CPUs: every CPU receives, no more.
        assert_eq!(rx_cpu_count(&sys.0, "big", 64), 64);
        // Nothing readable: fall back to the online count rather than 1,
        // which would make the per-CPU share the whole budget on every CPU.
        assert_eq!(rx_cpu_count(&sys.0, "nope", 8), 8);
        // Never zero.
        assert_eq!(rx_cpu_count(&sys.0, "nope", 0), 1);
    }
}
