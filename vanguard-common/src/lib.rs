//! The contract between the Vanguard XDP data plane and its control plane.
//!
//! Every type here crosses a BPF map boundary, so all of them are `#[repr(C)]`
//! with explicit padding. The kernel checks `key_size` and `value_size` when a
//! program is attached to an existing (pinned) map, which means an accidental
//! layout change surfaces as a load failure rather than as silently misread
//! counters -- see [`ABI_VERSION`].

#![no_std]

pub mod packet;

/// Bumped whenever the layout *or the meaning* of anything in this file
/// changes.
///
/// The control plane writes it into slot 0 of the config map and refuses to
/// adopt a pinned map set that reports a different value, so a stale
/// `/sys/fs/bpf/vanguard` left behind by an older build is caught immediately
/// instead of being reinterpreted as garbage thresholds.
///
/// v2: source-port rules (`PortKey::dir`), the `drop:src-port` reason (which
/// grows the stats map), config-origin markers on block, allow and port
/// entries, and `Config::global_divisor`.
pub const ABI_VERSION: u32 = 2;

// ---------------------------------------------------------------- map sizing

/// LPM tries are created with `BPF_F_NO_PREALLOC`, so this is a ceiling rather
/// than an allocation: a blocklist of ten prefixes costs ten prefixes' worth of
/// memory.
pub const MAX_BLOCK_ENTRIES: u32 = 1 << 20;
pub const MAX_ALLOW_ENTRIES: u32 = 1 << 14;

/// Distinct sources tracked for rate limiting, per address family.
///
/// This one *is* an allocation. `BPF_MAP_TYPE_LRU_HASH` is always
/// pre-allocated, so at roughly 96 bytes of kernel memory per slot the two rate
/// maps together reserve on the order of 50 MB. 2^20 would have been closer to
/// half a gigabyte for a marginal gain -- and under the flood that would
/// justify it, no source repeats anyway, so the interface-wide bucket is doing
/// the work and this map is pure churn.
pub const MAX_RATE_ENTRIES: u32 = 1 << 18;

pub const MAX_PORT_RULES: u32 = 1 << 12;

/// Ring buffer size. Must be a power-of-two multiple of the page size.
pub const EVENTS_RING_BYTES: u32 = 1 << 20;

// The kernel rejects `BPF_MAP_TYPE_RINGBUF` creation outright if this does not
// hold, which would make the whole program fail to load. Checking it here turns
// a runtime load failure into a compile error.
const _: () = assert!(EVENTS_RING_BYTES.is_power_of_two());
const _: () = assert!(EVENTS_RING_BYTES >= 4096);

// ------------------------------------------------------------------- verdicts

// Reasons double as indices into the stats array. Everything below
// `R_BLOCKLIST` is a pass, everything from it upward is a drop -- see
// [`reason_is_drop`]. Keep that ordering when adding variants.
pub const R_PASS: u32 = 0;
pub const R_PASS_ALLOWLIST: u32 = 1;
pub const R_PASS_NON_IP: u32 = 2;
pub const R_PASS_PORT_RULE: u32 = 3;
pub const R_BLOCKLIST: u32 = 4;
pub const R_RATE_IP: u32 = 5;
pub const R_RATE_SYN: u32 = 6;
pub const R_RATE_ICMP: u32 = 7;
pub const R_RATE_GLOBAL: u32 = 8;
pub const R_BAD_TCP_FLAGS: u32 = 9;
pub const R_BOGON_SRC: u32 = 10;
pub const R_FRAGMENT: u32 = 11;
pub const R_MALFORMED: u32 = 12;
pub const R_PORT_RULE: u32 = 13;
pub const R_SRC_PORT_RULE: u32 = 14;

/// Number of slots in the stats map.
pub const REASON_COUNT: u32 = 15;

/// The first reason that means "this packet does not belong on the wire".
pub const FIRST_DROP_REASON: u32 = R_BLOCKLIST;

#[inline(always)]
pub const fn reason_is_drop(reason: u32) -> bool {
    reason >= FIRST_DROP_REASON
}

pub const fn reason_name(reason: u32) -> &'static str {
    match reason {
        R_PASS => "pass",
        R_PASS_ALLOWLIST => "pass:allowlist",
        R_PASS_NON_IP => "pass:non-ip",
        R_PASS_PORT_RULE => "pass:port-rule",
        R_BLOCKLIST => "drop:blocklist",
        R_RATE_IP => "drop:rate-per-ip",
        R_RATE_SYN => "drop:rate-syn",
        R_RATE_ICMP => "drop:rate-icmp",
        R_RATE_GLOBAL => "drop:rate-global",
        R_BAD_TCP_FLAGS => "drop:tcp-flags",
        R_BOGON_SRC => "drop:bogon-src",
        R_FRAGMENT => "drop:fragment",
        R_MALFORMED => "drop:malformed",
        R_PORT_RULE => "drop:port-rule",
        R_SRC_PORT_RULE => "drop:src-port",
        _ => "unknown",
    }
}

pub const fn reason_explanation(reason: u32) -> &'static str {
    match reason {
        R_PASS => "no policy matched",
        R_PASS_ALLOWLIST => "source is on the allowlist, all checks bypassed",
        R_PASS_NON_IP => "not IPv4/IPv6 (ARP, LLDP, ...), left to the kernel",
        R_PASS_PORT_RULE => "an explicit port rule allowed it past the rate limiters",
        R_BLOCKLIST => "source matched a blocklist prefix",
        R_RATE_IP => "source exceeded its packets-per-second budget",
        R_RATE_SYN => "source exceeded its SYN-per-second budget",
        R_RATE_ICMP => "source exceeded its ICMP-per-second budget",
        R_RATE_GLOBAL => "the interface-wide budget is saturated",
        R_BAD_TCP_FLAGS => "illegal TCP flag combination (NULL/XMAS/SYN+FIN scan)",
        R_BOGON_SRC => "source address cannot legitimately appear on the wire",
        R_FRAGMENT => "IP fragment, and fragments are configured to drop",
        R_MALFORMED => "header lengths contradict the packet",
        R_PORT_RULE => "destination port matched a drop rule",
        R_SRC_PORT_RULE => "source port matched a drop rule (reflection/amplification)",
        _ => "",
    }
}

// -------------------------------------------------------------------- counters

/// One stats slot, kept per-CPU so the data plane needs no atomics.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    pub packets: u64,
    pub bytes: u64,
}

// ---------------------------------------------------------------------- config

/// Live tunables. Slot 0 of a `BPF_MAP_TYPE_ARRAY`, so the control plane can
/// rewrite any of these while the program keeps running -- no reload, no
/// dropped connections.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// Must equal [`ABI_VERSION`].
    pub abi_version: u32,
    /// `0` short-circuits the whole program to `XDP_PASS`.
    pub enabled: u32,
    /// `1` classifies and counts exactly as usual but always returns
    /// `XDP_PASS`. This is how you roll a new policy onto production traffic:
    /// watch the `would-drop` column for a day before arming it.
    pub monitor_only: u32,

    /// Per-source budgets. `0` disables the individual limiter.
    pub per_ip_pps: u32,
    pub per_ip_burst: u32,
    pub syn_pps: u32,
    pub syn_burst: u32,
    pub icmp_pps: u32,
    pub icmp_burst: u32,

    /// Interface-wide backstop, already divided by the CPU count by the control
    /// plane because the bucket lives in a per-CPU map. This is the limiter that
    /// actually contains a randomised-source flood, where per-IP state is
    /// useless.
    pub global_pps_per_cpu: u32,
    pub global_burst_per_cpu: u32,

    /// Prefix length that per-source rate-limit state is aggregated to. `32`
    /// (resp. `128`) tracks single addresses; `24` makes a botnet spread across
    /// one /24 share a single budget.
    pub aggregate_prefix_v4: u32,
    pub aggregate_prefix_v6: u32,

    // Boolean policy switches, as u32 to keep the layout obvious across the
    // map boundary.
    pub drop_fragments: u32,
    pub drop_bad_tcp_flags: u32,
    pub drop_bogon_sources: u32,
    pub drop_malformed: u32,

    /// Emit one ring-buffer event per `2^n` drops. Under a real flood the ring
    /// is the only part of this program that can become a bottleneck, so this
    /// exists to throttle it.
    pub event_sample_shift: u32,

    /// How many per-CPU buckets the interface-wide budget was split across:
    /// the number of CPUs that actually receive packets for the interface
    /// (its RX queues, capped at the online CPU count), not every CPU the
    /// kernel *could* bring online. Written by the daemon at start so that a
    /// later `set global-pps` divides by the same number. The data plane never
    /// reads it.
    pub global_divisor: u32,

    /// Keeps the struct at a round 80 bytes and leaves room for one more knob
    /// without an [`ABI_VERSION`] bump forcing a re-pin.
    pub _reserved1: u32,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            abi_version: ABI_VERSION,
            enabled: 1,
            monitor_only: 0,
            per_ip_pps: 0,
            per_ip_burst: 0,
            syn_pps: 0,
            syn_burst: 0,
            icmp_pps: 0,
            icmp_burst: 0,
            global_pps_per_cpu: 0,
            global_burst_per_cpu: 0,
            aggregate_prefix_v4: 32,
            aggregate_prefix_v6: 128,
            drop_fragments: 0,
            drop_bad_tcp_flags: 1,
            drop_bogon_sources: 1,
            drop_malformed: 1,
            event_sample_shift: 0,
            global_divisor: 1,
            _reserved1: 0,
        }
    }
}

// ------------------------------------------------------------------- blocklist

/// Value of a blocklist LPM entry.
///
/// The key is `[u8; 4]`/`[u8; 16]` rather than an integer on purpose: the kernel
/// LPM trie matches `prefix_len` bits of the key's raw bytes starting from the
/// most significant one, so a host-order integer key would match the wrong bits
/// on a little-endian machine.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct BlockEntry {
    /// `bpf_ktime_get_ns` deadline, or `0` for a permanent block. Expiry is
    /// evaluated in the data plane, so a temporary block lapses on time even if
    /// nothing in user space is running.
    pub expires_ns: u64,
    /// When the entry was added, same clock. Purely informational.
    pub added_ns: u64,
    /// [`BLOCK_FLAG_CONFIG`] or zero. Never read by the data plane.
    pub flags: u32,
    pub _pad: u32,
}

/// The entry was put there by the config file rather than by `block`.
///
/// This is what lets a restart *remove* a prefix that was deleted from the
/// file: without knowing where an entry came from, the loader could only ever
/// add, and the live blocklist would become the union of every config file
/// the host has ever run.
pub const BLOCK_FLAG_CONFIG: u32 = 1;

// ------------------------------------------------------------------- allowlist

/// Allowlist values. The data plane only tests for presence; the value records
/// where the entry came from, for the same reason as [`BLOCK_FLAG_CONFIG`].
pub const ALLOW_LIVE: u8 = 1;
pub const ALLOW_CONFIG: u8 = 2;

// ------------------------------------------------------------------ rate state

/// Scaling factor for token buckets. Tokens are stored as `packets * SCALE` so
/// that a slow refill (a few packets per second) still makes progress between
/// consecutive packets instead of being truncated to zero.
pub const TOKEN_SCALE: u64 = 1024;

/// All three per-source buckets in one map value, so the hot path performs a
/// single hash lookup instead of three.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct RateState {
    pub tokens: u64,
    pub last_ns: u64,
    pub syn_tokens: u64,
    pub syn_last_ns: u64,
    pub icmp_tokens: u64,
    pub icmp_last_ns: u64,
}

// ----------------------------------------------------------------- port rules

/// Key of the port policy map. Exactly four bytes so the layout is identical
/// on both sides with no compiler discretion involved.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PortKey {
    pub port: u16,
    pub proto: u8,
    /// [`PORT_DIR_DST`] or [`PORT_DIR_SRC`]: which port of the packet `port`
    /// is matched against.
    pub dir: u8,
}

impl PortKey {
    pub const fn new(proto: u8, port: u16, dir: u8) -> Self {
        Self { port, proto, dir }
    }
}

/// Match the destination port: the service being attacked, or a reflector
/// service an attacker wants to use *you* as.
pub const PORT_DIR_DST: u8 = 0;
/// Match the source port: the reflector service a reflection/amplification
/// flood is bouncing off. Those floods arrive *from* port 11211, 19, 1900...
/// towards whatever destination port the attacker picked, so only a
/// source-port rule can see them.
///
/// Source-port rules are drop-only. The source port is chosen by whoever
/// sends the packet, so a source-port `pass` would let any attacker exempt
/// themselves from the per-source limiters; the control plane refuses to
/// create one and the data plane ignores one if it exists anyway.
pub const PORT_DIR_SRC: u8 = 1;

pub const PORT_ACTION_DROP: u32 = 1;
/// Skip the per-source rate limiters. The interface-wide backstop still
/// applies, so this cannot be used to open an unbounded hole.
pub const PORT_ACTION_PASS: u32 = 2;
/// The bits of a port-rule value that carry the action. The rest are flags.
pub const PORT_ACTION_MASK: u32 = 0xff;
/// The rule was installed by the config file rather than by `port`. See
/// [`BLOCK_FLAG_CONFIG`] for why that matters.
pub const PORT_FLAG_CONFIG: u32 = 0x100;

/// The action a stored port-rule value asks for, flags removed.
#[inline(always)]
pub const fn port_action(value: u32) -> u32 {
    value & PORT_ACTION_MASK
}

// ---------------------------------------------------------------------- events

pub const FAMILY_V4: u8 = 4;
pub const FAMILY_V6: u8 = 6;

/// A sampled drop, streamed to user space over a `BPF_MAP_TYPE_RINGBUF`.
///
/// Alignment is 8 (the leading `u64`), which is what `RingBuf::reserve`
/// requires.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct DropEvent {
    pub ts_ns: u64,
    /// IPv4 addresses occupy the first four bytes; the rest is zero.
    pub src: [u8; 16],
    pub dst: [u8; 16],
    pub src_port: u16,
    pub dst_port: u16,
    pub pkt_len: u16,
    pub reason: u16,
    pub family: u8,
    pub proto: u8,
    pub tcp_flags: u8,
    pub _pad: u8,
}

// ------------------------------------------------------- aya Pod (user space)

#[cfg(feature = "user")]
mod pod {
    // SAFETY: every one of these is `#[repr(C)]`, `Copy`, `'static`, and
    // contains only integers and integer arrays -- no padding that could be
    // read as uninitialised, no pointers, no niches. That is exactly the
    // contract `aya::Pod` asks for.
    macro_rules! pod {
        ($($ty:ty),+ $(,)?) => { $(unsafe impl aya::Pod for $ty {})+ };
    }

    pod!(
        super::Config,
        super::Counters,
        super::BlockEntry,
        super::RateState,
        super::PortKey,
        super::DropEvent,
    );
}

// ----------------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;

    /// The kernel rejects attaching a program to a pinned map whose
    /// `value_size` disagrees, so these sizes are part of the on-disk ABI.
    /// If one changes, [`ABI_VERSION`] must change with it.
    #[test]
    fn abi_layout_is_pinned() {
        assert_eq!(size_of::<Config>(), 80, "Config layout changed");
        assert_eq!(size_of::<Counters>(), 16);
        assert_eq!(size_of::<BlockEntry>(), 24);
        assert_eq!(size_of::<RateState>(), 48);
        assert_eq!(size_of::<PortKey>(), 4);
        assert_eq!(size_of::<DropEvent>(), 56);
    }

    /// `RingBuf::reserve` asserts `8 % align_of::<T>() == 0`, and a failed
    /// assert in a BPF program compiles to a panic that makes the whole thing
    /// unloadable.
    #[test]
    fn drop_event_is_ringbuf_compatible() {
        // The kernel reserves ring buffer records on an 8-byte boundary, so
        // aya asserts `8 % align_of::<T>() == 0`. Alignment of exactly 8
        // satisfies it; anything larger cannot be satisfied at all.
        assert_eq!(align_of::<DropEvent>(), 8);
    }

    /// The pass/drop split is a numeric comparison in the hot path, so the
    /// ordering of the reason constants is load-bearing.
    #[test]
    fn reason_ordering_separates_pass_from_drop() {
        for r in [R_PASS, R_PASS_ALLOWLIST, R_PASS_NON_IP, R_PASS_PORT_RULE] {
            assert!(!reason_is_drop(r), "{} classified as a drop", reason_name(r));
        }
        for r in [
            R_BLOCKLIST,
            R_RATE_IP,
            R_RATE_SYN,
            R_RATE_ICMP,
            R_RATE_GLOBAL,
            R_BAD_TCP_FLAGS,
            R_BOGON_SRC,
            R_FRAGMENT,
            R_MALFORMED,
            R_PORT_RULE,
            R_SRC_PORT_RULE,
        ] {
            assert!(reason_is_drop(r), "{} classified as a pass", reason_name(r));
        }
    }

    /// The stats map is sized by `REASON_COUNT`, so a reason outside it would
    /// be counted nowhere -- and a slot past the last reason would be dead
    /// weight that still has to be summed on every read.
    #[test]
    fn the_last_reason_is_the_last_stats_slot() {
        assert_eq!(R_SRC_PORT_RULE, REASON_COUNT - 1);
    }

    /// `PortKey` is a map key: its size is part of the on-disk ABI, and the
    /// direction byte must sit where the padding byte used to be so that the
    /// key stays exactly four bytes with no compiler-chosen padding.
    #[test]
    fn a_port_key_is_four_bytes_with_the_direction_last() {
        assert_eq!(size_of::<PortKey>(), 4);
        let key = PortKey::new(17, 0x1234, PORT_DIR_SRC);
        // SAFETY: reading a 4-byte `repr(C)` integer-only struct as bytes.
        let bytes: [u8; 4] = unsafe { core::mem::transmute(key) };
        assert_eq!(bytes[2], 17, "proto is not the third byte");
        assert_eq!(bytes[3], PORT_DIR_SRC, "dir is not the fourth byte");
    }

    /// The data plane compares the masked action against the action
    /// constants, so the config-origin flag must live entirely outside the
    /// mask or a config-file rule would silently stop matching.
    #[test]
    fn the_config_flag_never_changes_the_action() {
        for action in [PORT_ACTION_DROP, PORT_ACTION_PASS] {
            assert_eq!(port_action(action | PORT_FLAG_CONFIG), action);
            assert_eq!(port_action(action), action);
        }
        assert_eq!(PORT_FLAG_CONFIG & PORT_ACTION_MASK, 0);
    }

    #[test]
    fn origin_markers_are_distinct() {
        assert_ne!(ALLOW_LIVE, ALLOW_CONFIG);
        assert_ne!(BLOCK_FLAG_CONFIG, 0);
    }

    #[test]
    fn every_reason_is_named_and_in_range() {
        for r in 0..REASON_COUNT {
            assert_ne!(reason_name(r), "unknown", "reason {r} has no name");
            assert_ne!(reason_explanation(r), "", "reason {r} has no explanation");
        }
        assert_eq!(reason_name(REASON_COUNT), "unknown");
    }

    #[test]
    fn default_config_declares_the_current_abi() {
        let cfg = Config::default();
        assert_eq!(cfg.abi_version, ABI_VERSION);
        assert_eq!(cfg.enabled, 1);
        assert_eq!(cfg.monitor_only, 0);
        assert_eq!(cfg.aggregate_prefix_v4, 32);
        assert_eq!(cfg.aggregate_prefix_v6, 128);
        // A zero divisor would be a division by zero waiting in `set`.
        assert_eq!(cfg.global_divisor, 1);
    }
}
