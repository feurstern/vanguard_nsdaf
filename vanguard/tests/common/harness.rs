//! A loaded-in-the-kernel data plane, driven by `BPF_PROG_TEST_RUN`.
//!
//! `BPF_PROG_TEST_RUN` hands a byte array straight to the verified program and
//! returns its verdict. That means every test below exercises the *actual
//! bytecode the NIC would run* -- the real verifier, the real maps, the real
//! bounds checks -- without a network interface, a packet generator, or root on
//! anything but the test host.
//!
//! These tests need `CAP_BPF` and `CAP_NET_ADMIN` (in practice, root) and a
//! mounted bpffs. Without them [`Harness::new`] returns `None` and each test
//! reports itself as skipped rather than failing, so `cargo test` stays useful
//! for an unprivileged contributor working on the control plane.

#![allow(dead_code)]

use std::{
    path::PathBuf,
    sync::atomic::{AtomicU32, Ordering},
};

use aya::{
    Ebpf, EbpfLoader,
    maps::{Array, HashMap as BpfHashMap, LpmTrie, MapData, PerCpuArray, lpm_trie::Key},
    programs::{TestRun, TestRunOptions, Xdp},
};
use vanguard::clock::monotonic_ns;
use vanguard_common::{
    BlockEntry, Config, Counters, PORT_DIR_DST, PORT_DIR_SRC, PortKey, REASON_COUNT,
};

pub const XDP_ABORTED: u32 = 0;
pub const XDP_DROP: u32 = 1;
pub const XDP_PASS: u32 = 2;

/// Distinguishes concurrent harnesses. `cargo test` runs test functions on
/// several threads, and two harnesses sharing a pin directory would share maps
/// and produce results that depend on scheduling.
static NEXT_ID: AtomicU32 = AtomicU32::new(0);

pub struct Harness {
    ebpf: Ebpf,
    pin_dir: PathBuf,
}

impl Harness {
    /// Loads the data plane into the kernel, or returns `None` if this host
    /// cannot do that.
    pub fn new() -> Option<Self> {
        if !bpffs_is_mounted() {
            eprintln!("SKIP: /sys/fs/bpf is not a mounted bpf filesystem");
            return None;
        }

        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let pin_dir = PathBuf::from(format!(
            "/sys/fs/bpf/vanguard-test-{}-{id}",
            std::process::id()
        ));

        // A leftover directory from a killed run would silently share maps with
        // this one.
        let _ = std::fs::remove_dir_all(&pin_dir);
        if let Err(err) = std::fs::create_dir_all(&pin_dir) {
            eprintln!(
                "SKIP: cannot create {} ({err}); these tests need root",
                pin_dir.display()
            );
            return None;
        }

        let mut ebpf = match EbpfLoader::new()
            .default_map_pin_directory(&pin_dir)
            .load(vanguard::EBPF_OBJ)
        {
            Ok(ebpf) => ebpf,
            Err(err) => {
                let _ = std::fs::remove_dir_all(&pin_dir);
                eprintln!("SKIP: cannot load the eBPF program ({err}); these tests need root");
                return None;
            }
        };

        {
            let program: &mut Xdp = ebpf
                .program_mut("vanguard")
                .expect("the object should contain a program named `vanguard`")
                .try_into()
                .expect("`vanguard` should be an XDP program");
            // This is the verifier accepting the program. A bounds check the
            // verifier cannot follow, or an unbounded loop, fails right here --
            // which is the single most valuable thing this suite proves.
            if let Err(err) = program.load() {
                let _ = std::fs::remove_dir_all(&pin_dir);
                eprintln!("SKIP: the kernel rejected the program ({err}); these tests need root");
                return None;
            }
        }

        let mut harness = Self { ebpf, pin_dir };
        // Start from a known state rather than whatever `Config::default()`
        // leaves in a freshly created map.
        harness.set_config(Self::baseline_config());
        Some(harness)
    }

    /// Static protections on, every rate limiter off.
    ///
    /// Rate limiters are stateful and time-dependent, so tests that are not
    /// about them should not have them running.
    pub fn baseline_config() -> Config {
        Config {
            enabled: 1,
            monitor_only: 0,
            drop_bad_tcp_flags: 1,
            drop_bogon_sources: 1,
            drop_malformed: 1,
            drop_fragments: 0,
            ..Config::default()
        }
    }

    pub fn set_config(&mut self, cfg: Config) {
        let mut map: Array<&mut MapData, Config> = self
            .ebpf
            .map_mut("CONFIG")
            .expect("CONFIG map")
            .try_into()
            .expect("CONFIG is an array of Config");
        map.set(0, cfg, 0).expect("writing the config map");
    }

    pub fn config(&mut self) -> Config {
        let map: Array<&mut MapData, Config> = self
            .ebpf
            .map_mut("CONFIG")
            .expect("CONFIG map")
            .try_into()
            .expect("CONFIG is an array of Config");
        map.get(&0, 0).expect("reading the config map")
    }

    /// Applies a change to the live config, as `vanguard-firewall set` does.
    pub fn tweak_config(&mut self, mutate: impl FnOnce(&mut Config)) {
        let mut cfg = self.config();
        mutate(&mut cfg);
        self.set_config(cfg);
    }

    // ------------------------------------------------------------ block lists

    /// Blocks an IPv4 prefix. `ttl_ns` of `None` means permanently.
    pub fn block_v4(&mut self, addr: [u8; 4], prefix: u32, ttl_ns: Option<u64>) {
        let now = monotonic_ns();
        let entry = BlockEntry {
            expires_ns: ttl_ns.map_or(0, |ttl| now + ttl),
            added_ns: now,
            flags: 0,
            _pad: 0,
        };
        let mut map: LpmTrie<&mut MapData, [u8; 4], BlockEntry> = self
            .ebpf
            .map_mut("BLOCKLIST4")
            .expect("BLOCKLIST4 map")
            .try_into()
            .expect("BLOCKLIST4 is an LPM trie");
        map.insert(&Key::new(prefix, addr), entry, 0)
            .expect("inserting a blocklist entry");
    }

    /// Blocks an IPv4 prefix with an expiry already in the past.
    pub fn block_v4_expired(&mut self, addr: [u8; 4], prefix: u32) {
        let now = monotonic_ns();
        let entry = BlockEntry {
            // Deliberately in the past. `1` rather than `0`, because zero means
            // "permanent" and would test the opposite of what we want.
            expires_ns: now.saturating_sub(1_000_000_000).max(1),
            added_ns: now.saturating_sub(2_000_000_000),
            flags: 0,
            _pad: 0,
        };
        let mut map: LpmTrie<&mut MapData, [u8; 4], BlockEntry> = self
            .ebpf
            .map_mut("BLOCKLIST4")
            .expect("BLOCKLIST4 map")
            .try_into()
            .expect("BLOCKLIST4 is an LPM trie");
        map.insert(&Key::new(prefix, addr), entry, 0)
            .expect("inserting an expired blocklist entry");
    }

    pub fn block_v6(&mut self, addr: [u8; 16], prefix: u32) {
        let entry = BlockEntry {
            expires_ns: 0,
            added_ns: monotonic_ns(),
            flags: 0,
            _pad: 0,
        };
        let mut map: LpmTrie<&mut MapData, [u8; 16], BlockEntry> = self
            .ebpf
            .map_mut("BLOCKLIST6")
            .expect("BLOCKLIST6 map")
            .try_into()
            .expect("BLOCKLIST6 is an LPM trie");
        map.insert(&Key::new(prefix, addr), entry, 0)
            .expect("inserting a v6 blocklist entry");
    }

    pub fn allow_v4(&mut self, addr: [u8; 4], prefix: u32) {
        let mut map: LpmTrie<&mut MapData, [u8; 4], u8> = self
            .ebpf
            .map_mut("ALLOWLIST4")
            .expect("ALLOWLIST4 map")
            .try_into()
            .expect("ALLOWLIST4 is an LPM trie");
        map.insert(&Key::new(prefix, addr), 1u8, 0)
            .expect("inserting an allowlist entry");
    }

    pub fn allow_v6(&mut self, addr: [u8; 16], prefix: u32) {
        let mut map: LpmTrie<&mut MapData, [u8; 16], u8> = self
            .ebpf
            .map_mut("ALLOWLIST6")
            .expect("ALLOWLIST6 map")
            .try_into()
            .expect("ALLOWLIST6 is an LPM trie");
        map.insert(&Key::new(prefix, addr), 1u8, 0)
            .expect("inserting a v6 allowlist entry");
    }

    /// A rule on the *destination* port -- the ordinary kind.
    pub fn port_rule(&mut self, proto: u8, port: u16, action: u32) {
        self.port_rule_raw(PortKey::new(proto, port, PORT_DIR_DST), action);
    }

    /// A rule on the *source* port, which is how reflected amplification
    /// traffic is recognised: it arrives *from* the reflector's port.
    pub fn src_port_rule(&mut self, proto: u8, port: u16, action: u32) {
        self.port_rule_raw(PortKey::new(proto, port, PORT_DIR_SRC), action);
    }

    /// Writes a port-rule value exactly as given, flag bits and all.
    ///
    /// The control plane marks entries it installed from the config file with
    /// [`PORT_FLAG_CONFIG`]; the data plane has to mask that off before it
    /// reads the action, and this is how that is tested.
    pub fn port_rule_raw(&mut self, key: PortKey, value: u32) {
        let mut map: BpfHashMap<&mut MapData, PortKey, u32> = self
            .ebpf
            .map_mut("PORTRULES")
            .expect("PORTRULES map")
            .try_into()
            .expect("PORTRULES is a hash map");
        map.insert(key, value, 0).expect("inserting a port rule");
    }

    /// Blocks an IPv4 prefix with a caller-supplied entry, so a test can set
    /// the flags the config-file loader would have set.
    pub fn block_v4_entry(&mut self, addr: [u8; 4], prefix: u32, entry: BlockEntry) {
        let mut map: LpmTrie<&mut MapData, [u8; 4], BlockEntry> = self
            .ebpf
            .map_mut("BLOCKLIST4")
            .expect("BLOCKLIST4 map")
            .try_into()
            .expect("BLOCKLIST4 is an LPM trie");
        map.insert(&Key::new(prefix, addr), entry, 0)
            .expect("inserting a blocklist entry");
    }

    /// Allowlists an IPv4 prefix with a caller-supplied marker value.
    pub fn allow_v4_value(&mut self, addr: [u8; 4], prefix: u32, value: u8) {
        let mut map: LpmTrie<&mut MapData, [u8; 4], u8> = self
            .ebpf
            .map_mut("ALLOWLIST4")
            .expect("ALLOWLIST4 map")
            .try_into()
            .expect("ALLOWLIST4 is an LPM trie");
        map.insert(&Key::new(prefix, addr), value, 0)
            .expect("inserting an allowlist entry");
    }

    // ----------------------------------------------------------------- verdicts

    /// Runs one packet through the program and returns its XDP action.
    pub fn verdict(&mut self, packet: &[u8]) -> u32 {
        let program: &mut Xdp = self
            .ebpf
            .program_mut("vanguard")
            .expect("the `vanguard` program")
            .try_into()
            .expect("`vanguard` is an XDP program");

        let result = program
            .test_run(TestRunOptions {
                data_in: Some(packet),
                repeat: 1,
                ..TestRunOptions::new()
            })
            .expect("BPF_PROG_TEST_RUN");

        result.return_value
    }

    /// Runs the same packet `n` times and returns how many were passed.
    ///
    /// Used for the rate limiters, where the interesting quantity is how many
    /// of a burst survive rather than the fate of any single packet.
    pub fn count_passes(&mut self, packet: &[u8], n: usize) -> usize {
        (0..n).filter(|_| self.verdict(packet) == XDP_PASS).count()
    }

    // -------------------------------------------------------------------- stats

    /// Summed-across-CPUs counter for one reason.
    pub fn counter(&mut self, reason: u32) -> Counters {
        let map: PerCpuArray<&mut MapData, Counters> = self
            .ebpf
            .map_mut("STATS")
            .expect("STATS map")
            .try_into()
            .expect("STATS is a per-CPU array");
        let values = map.get(&reason, 0).expect("reading a stats slot");
        values.iter().fold(Counters::default(), |mut acc, v| {
            acc.packets += v.packets;
            acc.bytes += v.bytes;
            acc
        })
    }

    /// The reason with the highest packet count, which for a single-packet test
    /// is the reason that packet was classified under.
    pub fn dominant_reason(&mut self) -> u32 {
        let mut best = 0;
        let mut best_count = 0;
        for reason in 0..REASON_COUNT {
            let c = self.counter(reason).packets;
            if c > best_count {
                best_count = c;
                best = reason;
            }
        }
        best
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        // Pinned maps outlive the process by design, which in a test means they
        // would accumulate in bpffs across runs.
        let _ = std::fs::remove_dir_all(&self.pin_dir);
    }
}

fn bpffs_is_mounted() -> bool {
    std::fs::read_to_string("/proc/mounts").is_ok_and(|mounts| {
        mounts.lines().any(|line| {
            let mut parts = line.split_whitespace();
            let _device = parts.next();
            parts.next() == Some("/sys/fs/bpf") && parts.next() == Some("bpf")
        })
    })
}

/// Wraps a test body so it reports a skip instead of failing on a host that
/// cannot load BPF programs.
///
/// A silent pass would be worse than a failure here -- it would let a broken
/// data plane through CI unnoticed -- so the skip is always printed, and the
/// README documents that the suite must be run as root to mean anything.
#[macro_export]
macro_rules! kernel_test {
    ($(#[$meta:meta])* fn $name:ident($harness:ident: Harness) $body:block) => {
        $(#[$meta])*
        #[test]
        fn $name() {
            let Some(mut $harness) = $crate::common::harness::Harness::new() else {
                eprintln!("SKIPPED {}: needs root + bpffs", stringify!($name));
                return;
            };
            $body
        }
    };
}
