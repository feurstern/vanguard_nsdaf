//! Loading, attaching, and applying policy.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, bail};
use aya::{
    Ebpf, EbpfLoader,
    maps::lpm_trie::Key,
    programs::{Xdp, XdpMode},
};
use vanguard_common::{BlockEntry, Config};

use crate::{clock::monotonic_ns, config::ResolvedConfig, maps::PinnedMaps, net::Cidr};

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

/// Writes a resolved policy into the live maps.
///
/// Order matters. The allowlist goes in before the blocklist, and both go in
/// before the config that arms the limiters, so there is no instant at which the
/// rate limiters are live but the operator's own management network is not yet
/// exempt from them.
pub fn apply_policy(pinned: &PinnedMaps, resolved: &ResolvedConfig) -> anyhow::Result<()> {
    let now = monotonic_ns();

    // --- allowlist first ---
    {
        let mut v4 = pinned.allowlist_v4()?;
        let mut v6 = pinned.allowlist_v6()?;
        for cidr in &resolved.allowlist {
            match cidr {
                Cidr::V4 { addr, prefix } => v4
                    .insert(&Key::new(*prefix, *addr), 1u8, 0)
                    .with_context(|| format!("cannot allowlist {cidr}"))?,
                Cidr::V6 { addr, prefix } => v6
                    .insert(&Key::new(*prefix, *addr), 1u8, 0)
                    .with_context(|| format!("cannot allowlist {cidr}"))?,
            }
        }
    }

    // --- blocklist ---
    {
        let mut v4 = pinned.blocklist_v4()?;
        let mut v6 = pinned.blocklist_v6()?;
        // Entries from the config file are permanent (`expires_ns == 0`);
        // temporary blocks come from `vanguard block --ttl`.
        let entry = BlockEntry {
            expires_ns: 0,
            added_ns: now,
            flags: 0,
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
    }

    // --- port rules ---
    {
        let mut rules = pinned.port_rules()?;
        for (key, action) in &resolved.port_rules {
            rules
                .insert(key, action, 0)
                .with_context(|| format!("cannot install port rule for port {}", key.port))?;
        }
    }

    // --- config last, which is what arms everything above ---
    let nr_cpus = nr_cpus()?;
    pinned.write_config(&resolved.to_bpf_config(nr_cpus))?;

    Ok(())
}

/// Number of CPUs the kernel will allocate per-CPU map slots for.
pub fn nr_cpus() -> anyhow::Result<u32> {
    let n = aya::util::nr_cpus()
        .map_err(|(msg, err)| anyhow::anyhow!("cannot determine CPU count ({msg}): {err}"))?;
    Ok(u32::try_from(n).unwrap_or(u32::MAX))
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
        let n = nr_cpus().unwrap();
        assert!((1..8192).contains(&n), "implausible CPU count: {n}");
    }
}
