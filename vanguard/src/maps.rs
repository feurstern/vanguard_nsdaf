//! Typed access to the pinned maps.
//!
//! Every map the data plane uses is pinned by name under a bpffs directory.
//! That is the whole reason `vanguard block ...` is instant and needs no daemon
//! in the path: this module opens the pin, inserts a key, and closes it. The
//! running XDP program sees the new rule on its very next packet, and there is
//! no window in which the interface is unprotected.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, bail};
use aya::maps::{Array, HashMap as BpfHashMap, LpmTrie, Map, MapData, PerCpuArray, RingBuf};
use vanguard_common::{BlockEntry, Config, Counters, DropEvent, PortKey};

// Map names as the data plane declares them. BPF object names are capped at 15
// characters by the kernel, which is why these are terse.
pub const MAP_CONFIG: &str = "CONFIG";
pub const MAP_STATS: &str = "STATS";
pub const MAP_BLOCK4: &str = "BLOCKLIST4";
pub const MAP_BLOCK6: &str = "BLOCKLIST6";
pub const MAP_ALLOW4: &str = "ALLOWLIST4";
pub const MAP_ALLOW6: &str = "ALLOWLIST6";
pub const MAP_RATE4: &str = "RATELIMIT4";
pub const MAP_RATE6: &str = "RATELIMIT6";
pub const MAP_GLOBALRATE: &str = "GLOBALRATE";
pub const MAP_PORTRULES: &str = "PORTRULES";
pub const MAP_EVENTS: &str = "EVENTS";

/// Every map that must exist for the pin directory to be usable.
pub const ALL_MAPS: &[&str] = &[
    MAP_CONFIG,
    MAP_STATS,
    MAP_BLOCK4,
    MAP_BLOCK6,
    MAP_ALLOW4,
    MAP_ALLOW6,
    MAP_RATE4,
    MAP_RATE6,
    MAP_GLOBALRATE,
    MAP_PORTRULES,
    MAP_EVENTS,
];

/// Handle onto a directory of pinned maps.
#[derive(Debug)]
pub struct PinnedMaps {
    dir: PathBuf,
}

impl PinnedMaps {
    /// Opens an existing pin directory, failing with an actionable message if
    /// the firewall is not loaded.
    pub fn open(dir: impl Into<PathBuf>) -> anyhow::Result<Self> {
        let dir = dir.into();
        if !dir.is_dir() {
            bail!(
                "{} does not exist -- the firewall is not loaded.\n\
                 Start it with:  sudo vanguard-firewall run --iface <interface>",
                dir.display()
            );
        }
        let missing: Vec<_> = ALL_MAPS
            .iter()
            .filter(|name| !dir.join(name).exists())
            .collect();
        if !missing.is_empty() {
            bail!(
                "{} is missing pinned maps ({}).\n\
                 This usually means the directory was left behind by an older build. \
                 Remove it and start the firewall again:\n  \
                 sudo rm -rf {}",
                dir.display(),
                missing
                    .iter()
                    .map(|n| n.to_string())
                    .collect::<Vec<_>>()
                    .join(", "),
                dir.display()
            );
        }
        Ok(Self { dir })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn load(&self, name: &str) -> anyhow::Result<Map> {
        let path = self.dir.join(name);
        let data = MapData::from_pin(&path).with_context(|| {
            format!(
                "cannot open pinned map {} (are you root, or in a user namespace \
                 without CAP_BPF?)",
                path.display()
            )
        })?;
        // `from_map_data` reads the map's real type out of the kernel rather
        // than trusting us to name the right variant, so a layout drift shows
        // up here as a clear type error.
        Map::from_map_data(data).with_context(|| format!("map {name} has an unexpected type"))
    }

    pub fn config(&self) -> anyhow::Result<Array<MapData, Config>> {
        Ok(self.load(MAP_CONFIG)?.try_into()?)
    }

    pub fn stats(&self) -> anyhow::Result<PerCpuArray<MapData, Counters>> {
        Ok(self.load(MAP_STATS)?.try_into()?)
    }

    pub fn blocklist_v4(&self) -> anyhow::Result<LpmTrie<MapData, [u8; 4], BlockEntry>> {
        Ok(self.load(MAP_BLOCK4)?.try_into()?)
    }

    pub fn blocklist_v6(&self) -> anyhow::Result<LpmTrie<MapData, [u8; 16], BlockEntry>> {
        Ok(self.load(MAP_BLOCK6)?.try_into()?)
    }

    pub fn allowlist_v4(&self) -> anyhow::Result<LpmTrie<MapData, [u8; 4], u8>> {
        Ok(self.load(MAP_ALLOW4)?.try_into()?)
    }

    pub fn allowlist_v6(&self) -> anyhow::Result<LpmTrie<MapData, [u8; 16], u8>> {
        Ok(self.load(MAP_ALLOW6)?.try_into()?)
    }

    pub fn port_rules(&self) -> anyhow::Result<BpfHashMap<MapData, PortKey, u32>> {
        Ok(self.load(MAP_PORTRULES)?.try_into()?)
    }

    pub fn events(&self) -> anyhow::Result<RingBuf<MapData>> {
        Ok(self.load(MAP_EVENTS)?.try_into()?)
    }

    /// Reads the live config, checking that the loaded data plane speaks the
    /// same ABI as this binary.
    ///
    /// Without this, a `vanguard-firewall` built after a struct change would
    /// happily write new-layout bytes into an old-layout map and quietly set
    /// nonsense thresholds.
    pub fn read_config(&self) -> anyhow::Result<Config> {
        let map = self.config()?;
        let cfg = map.get(&0, 0).context("cannot read the config map")?;
        if cfg.abi_version != vanguard_common::ABI_VERSION {
            bail!(
                "the loaded data plane speaks ABI v{} but this binary speaks v{}.\n\
                 Stop the firewall, remove {}, and start it again.",
                cfg.abi_version,
                vanguard_common::ABI_VERSION,
                self.dir.display()
            );
        }
        Ok(cfg)
    }

    /// Writes the config back. Callers should read-modify-write so that a
    /// single tuning change does not clobber the rest of the policy.
    pub fn write_config(&self, cfg: &Config) -> anyhow::Result<()> {
        let mut map = self.config()?;
        map.set(0, cfg, 0).context("cannot write the config map")
    }
}

/// Size of one [`DropEvent`] as it appears in the ring buffer.
pub const EVENT_SIZE: usize = size_of::<DropEvent>();

/// Reinterprets a ring buffer record as a [`DropEvent`].
///
/// Returns `None` for a short record rather than reading past it. The data plane
/// only ever reserves exactly `size_of::<DropEvent>()`, so a mismatch means the
/// pinned map belongs to a different build -- which is worth surviving rather
/// than reading out of bounds.
pub fn parse_event(bytes: &[u8]) -> Option<DropEvent> {
    if bytes.len() < EVENT_SIZE {
        return None;
    }
    // SAFETY: `DropEvent` is `#[repr(C)]` and contains only integers and
    // integer arrays, so every bit pattern of the right length is a valid
    // value. `read_unaligned` is used because the ring buffer record is only
    // guaranteed 8-byte aligned and we do not want to rely on that here.
    Some(unsafe { bytes.as_ptr().cast::<DropEvent>().read_unaligned() })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn map_names_fit_the_kernel_limit() {
        // BPF_OBJ_NAME_LEN is 16 including the NUL terminator.
        for name in ALL_MAPS {
            assert!(
                name.len() <= 15,
                "map name `{name}` is {} characters; the kernel truncates at 15",
                name.len()
            );
        }
    }

    #[test]
    fn map_names_are_unique() {
        let mut sorted = ALL_MAPS.to_vec();
        sorted.sort_unstable();
        let before = sorted.len();
        sorted.dedup();
        assert_eq!(before, sorted.len(), "duplicate map name in ALL_MAPS");
    }

    #[test]
    fn a_missing_pin_directory_gives_an_actionable_error() {
        let err = PinnedMaps::open("/nonexistent/vanguard-test")
            .unwrap_err()
            .to_string();
        assert!(err.contains("not loaded"), "unhelpful error: {err}");
        assert!(err.contains("run --iface"), "no next step given: {err}");
    }

    #[test]
    fn a_short_ring_buffer_record_is_refused_not_read() {
        assert!(parse_event(&[]).is_none());
        assert!(parse_event(&[0u8; EVENT_SIZE - 1]).is_none());
        assert!(parse_event(&[0u8; EVENT_SIZE]).is_some());
    }

    #[test]
    fn a_ring_buffer_record_round_trips() {
        let event = DropEvent {
            ts_ns: 1_234_567_890,
            src: [10, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            dst: [192, 0, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            src_port: 40000,
            dst_port: 443,
            pkt_len: 64,
            reason: vanguard_common::R_RATE_SYN as u16,
            family: vanguard_common::FAMILY_V4,
            proto: vanguard_common::packet::IPPROTO_TCP,
            tcp_flags: vanguard_common::packet::TCP_SYN,
            _pad: 0,
        };

        // SAFETY: reading a `Copy` POD struct as its own bytes.
        let bytes: &[u8] = unsafe {
            std::slice::from_raw_parts((&event as *const DropEvent).cast::<u8>(), EVENT_SIZE)
        };
        assert_eq!(parse_event(bytes), Some(event));
    }
}
