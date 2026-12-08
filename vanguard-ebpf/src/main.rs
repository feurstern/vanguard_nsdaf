//! Vanguard XDP data plane.
//!
//! This runs in the NIC driver's receive path, before `sk_buff` allocation and
//! before the kernel network stack sees the frame. Everything here is written
//! against the constraints that implies:
//!
//! * No loops the verifier cannot bound, no heap, no panics. A panic in a BPF
//!   program is not a crash, it is a *load failure*, so the whole thing simply
//!   would not attach.
//! * Every read from packet memory goes through [`ptr_at`], which proves to the
//!   verifier that the access is inside `[data, data_end)`.
//! * The 512-byte stack limit is real. [`Flow`] is the one aggregate we build,
//!   and it is deliberately small.
//! * Verdicts are cheap and ordered: an allowlist hit costs one LPM lookup and
//!   returns, while the expensive per-source state is only touched by traffic
//!   that has already survived every static check.

#![no_std]
#![no_main]

use aya_ebpf::{
    bindings::xdp_action,
    helpers::bpf_ktime_get_ns,
    macros::{map, xdp},
    maps::{Array, HashMap, LpmTrie, LruHashMap, PerCpuArray, RingBuf, lpm_trie::Key},
    programs::XdpContext,
};
use vanguard_common::{packet::*, *};

// ---------------------------------------------------------------------- maps
//
// Every map is pinned by name. That is what makes "update rules with zero
// downtime" true rather than aspirational: `vanguard block 1.2.3.4` opens
// /sys/fs/bpf/vanguard/BLOCKLIST4 and inserts a key. The running program picks
// it up on the very next packet, and there is no daemon in the path to restart,
// no socket to reconnect, and no window where the interface is unprotected.

#[map]
static CONFIG: Array<Config> = Array::pinned(1, 0);

#[map]
static STATS: PerCpuArray<Counters> = PerCpuArray::pinned(REASON_COUNT, 0);

#[map]
static BLOCKLIST4: LpmTrie<[u8; 4], BlockEntry> = LpmTrie::pinned(MAX_BLOCK_ENTRIES, 0);

#[map]
static BLOCKLIST6: LpmTrie<[u8; 16], BlockEntry> = LpmTrie::pinned(MAX_BLOCK_ENTRIES, 0);

#[map]
static ALLOWLIST4: LpmTrie<[u8; 4], u8> = LpmTrie::pinned(MAX_ALLOW_ENTRIES, 0);

#[map]
static ALLOWLIST6: LpmTrie<[u8; 16], u8> = LpmTrie::pinned(MAX_ALLOW_ENTRIES, 0);

// LRU rather than plain hash: a spoofed-source flood would otherwise fill a
// fixed hash map within seconds and then fail every insert. With LRU the map
// self-evicts and the interface-wide bucket does the real containment.
#[map]
static RATELIMIT4: LruHashMap<[u8; 4], RateState> = LruHashMap::pinned(MAX_RATE_ENTRIES, 0);

#[map]
static RATELIMIT6: LruHashMap<[u8; 16], RateState> = LruHashMap::pinned(MAX_RATE_ENTRIES, 0);

#[map]
static GLOBALRATE: PerCpuArray<RateState> = PerCpuArray::pinned(1, 0);

#[map]
static PORTRULES: HashMap<PortKey, u32> = HashMap::pinned(MAX_PORT_RULES, 0);

#[map]
static EVENTS: RingBuf = RingBuf::pinned(EVENTS_RING_BYTES, 0);

// --------------------------------------------------------------- packet access

/// Returns a pointer to a `T` at `offset` from the start of packet data, having
/// proved to the verifier that all `size_of::<T>()` bytes are in bounds.
///
/// Every single read from packet memory in this program funnels through here.
/// The verifier will not accept a load it cannot tie back to a comparison of
/// this exact shape against `data_end`.
#[inline(always)]
fn ptr_at<T>(ctx: &XdpContext, offset: usize) -> Result<*const T, ()> {
    let start = ctx.data();
    let end = ctx.data_end();
    let len = size_of::<T>();

    if start + offset + len > end {
        return Err(());
    }
    Ok((start + offset) as *const T)
}

/// Copies a header out of packet memory.
///
/// `read_unaligned` is not optional: the frame sits at whatever offset the
/// driver chose, and only the byte-array field layout in
/// [`vanguard_common::packet`] keeps that sound.
#[inline(always)]
fn load<T>(ctx: &XdpContext, offset: usize) -> Result<T, ()> {
    let ptr = ptr_at::<T>(ctx, offset)?;
    Ok(unsafe { ptr.read_unaligned() })
}

// ------------------------------------------------------------------------ flow

/// Everything the policy engine needs, extracted once.
///
/// IPv4 addresses live in the first four bytes of the 16-byte arrays so that
/// both families share one code path for events and so the struct stays a
/// single fixed size on the BPF stack.
#[derive(Copy, Clone)]
struct Flow {
    src: [u8; 16],
    dst: [u8; 16],
    src_port: u16,
    dst_port: u16,
    family: u8,
    proto: u8,
    tcp_flags: u8,
    /// Part of a fragment train (first fragment included).
    fragment: bool,
    /// A later fragment, which carries no L4 header and therefore has no ports.
    later_fragment: bool,
    /// Header fields contradict each other or the packet is truncated.
    malformed: bool,
}

/// Widens an IPv4 address into the 16-byte field both families share.
///
/// Written as one array literal rather than `let mut a = [0; 16]` followed by
/// stores: the latter compiles to a `memset`, and the BPF backend refuses to
/// emit a call to one. Every zero-initialised aggregate in this file is written
/// this way for the same reason.
#[inline(always)]
const fn v4_to_16(a: [u8; 4]) -> [u8; 16] {
    [
        a[0], a[1], a[2], a[3], 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ]
}

impl Flow {
    #[inline(always)]
    fn src4(&self) -> [u8; 4] {
        [self.src[0], self.src[1], self.src[2], self.src[3]]
    }

    #[inline(always)]
    const fn is_syn_only(&self) -> bool {
        // A connection request, as opposed to the SYN+ACK of a handshake we
        // initiated. Only the former should be charged against the SYN budget.
        self.proto == IPPROTO_TCP && (self.tcp_flags & (TCP_SYN | TCP_ACK)) == TCP_SYN
    }

    #[inline(always)]
    const fn is_icmp(&self) -> bool {
        self.proto == IPPROTO_ICMP || self.proto == IPPROTO_ICMPV6
    }
}

// -------------------------------------------------------------------- parsing

#[inline(always)]
const fn is_vlan(ether_type: u16) -> bool {
    ether_type == ETH_P_8021Q || ether_type == ETH_P_8021AD
}

/// Reads the L4 ports and TCP flags that sit at `l4_offset`.
#[inline(always)]
fn parse_l4(ctx: &XdpContext, flow: &mut Flow, l4_offset: usize) {
    match flow.proto {
        IPPROTO_TCP => match load::<TcpHdr>(ctx, l4_offset) {
            Ok(tcp) => {
                flow.src_port = tcp.src_port();
                flow.dst_port = tcp.dst_port();
                flow.tcp_flags = tcp.flags;
                // A data offset below the minimum header size is nonsense that
                // some stacks have historically mis-parsed.
                if tcp.data_offset_bytes() < TcpHdr::LEN {
                    flow.malformed = true;
                }
            }
            // Claims to be TCP but is too short to hold a TCP header.
            Err(()) => flow.malformed = true,
        },
        IPPROTO_UDP => match load::<UdpHdr>(ctx, l4_offset) {
            Ok(udp) => {
                flow.src_port = udp.src_port();
                flow.dst_port = udp.dst_port();
                // The UDP length field covers the header itself, so anything
                // below 8 is impossible.
                if (udp.total_len() as usize) < UdpHdr::LEN {
                    flow.malformed = true;
                }
            }
            Err(()) => flow.malformed = true,
        },
        IPPROTO_ICMP | IPPROTO_ICMPV6 => {
            if load::<IcmpHdr>(ctx, l4_offset).is_err() {
                flow.malformed = true;
            }
        }
        // Anything else (SCTP, GRE, ESP, ...) is carried by address and
        // protocol alone; there are no ports to read.
        _ => {}
    }
}

#[inline(always)]
fn parse_ipv4(ctx: &XdpContext, offset: usize) -> Result<Flow, ()> {
    let ip: Ipv4Hdr = load(ctx, offset)?;
    let ihl = ip.ihl_bytes();

    // A truthful IPv4 header has version 4, an IHL of at least five words, and
    // a total length no shorter than its own header. Each of these has been
    // used to smuggle payload past a naive parser.
    let header_is_a_lie =
        ip.version() != 4 || ihl < Ipv4Hdr::LEN || (ip.total_len() as usize) < ihl;

    let mut flow = Flow {
        src: v4_to_16(ip.src),
        dst: v4_to_16(ip.dst),
        src_port: 0,
        dst_port: 0,
        family: FAMILY_V4,
        proto: ip.proto,
        tcp_flags: 0,
        fragment: ip.is_fragment(),
        later_fragment: ip.is_later_fragment(),
        malformed: header_is_a_lie,
    };

    // Reading L4 at an offset derived from a header we have already caught
    // lying would be reading at an attacker-chosen offset.
    if header_is_a_lie {
        return Ok(flow);
    }

    // Later fragments carry no L4 header; the ports stay zero.
    if !flow.later_fragment {
        parse_l4(ctx, &mut flow, offset + ihl);
    }
    Ok(flow)
}

#[inline(always)]
fn parse_ipv6(ctx: &XdpContext, offset: usize) -> Result<Flow, ()> {
    let ip: Ipv6Hdr = load(ctx, offset)?;

    let mut flow = Flow {
        src: ip.src,
        dst: ip.dst,
        src_port: 0,
        dst_port: 0,
        family: FAMILY_V6,
        proto: ip.next_hdr,
        tcp_flags: 0,
        fragment: false,
        later_fragment: false,
        malformed: ip.version() != 6,
    };

    if flow.malformed {
        return Ok(flow);
    }

    // Extension headers are not walked. Chasing a chain of unknown length is
    // exactly the unbounded loop the verifier rejects, and a fixed-iteration
    // walk would still be a partial answer. Traffic that uses them keeps every
    // address-level protection (blocklist, allowlist, bogon check, per-source
    // and interface-wide rate limits) but escapes everything that needs the L4
    // header: port rules, the TCP flag checks and the SYN budget. IPv6
    // fragments are never recognised as fragments either. That fails open --
    // no legitimate packet is dropped over a header we did not parse -- but it
    // is an evasion path, documented as a known limitation in
    // deploy/PROXMOX.md.
    parse_l4(ctx, &mut flow, offset + Ipv6Hdr::LEN);
    Ok(flow)
}

// ------------------------------------------------------------- token buckets

/// Takes one packet's worth of credit from a token bucket, refilling it for the
/// time that has passed.
///
/// Two details carry their weight here:
///
/// * `last_ns` only advances when the refill was large enough to credit at
///   least one scaled token. Advancing it unconditionally would make the
///   integer division truncate to zero at high packet rates and the bucket
///   would never refill again -- a limiter that latches shut under load.
/// * The elapsed window is clamped to one second. An idle source coming back
///   after an hour must not be able to compute a refill that overflows `u64`,
///   and the bucket caps at `burst` anyway.
/// Scaled capacity of a bucket whose burst allowance is `burst` packets.
///
/// A burst below one packet would mean the bucket could never hold enough to
/// admit anything, which would silently blackhole the traffic it governs.
#[inline(always)]
const fn bucket_capacity(burst: u32) -> u64 {
    if burst as u64 > 1 {
        burst as u64 * TOKEN_SCALE
    } else {
        TOKEN_SCALE
    }
}

#[inline(always)]
fn take_token(tokens: &mut u64, last_ns: &mut u64, pps: u32, burst: u32, now: u64) -> bool {
    const MAX_ELAPSED_US: u64 = 1_000_000;

    let capacity = bucket_capacity(burst);

    let elapsed_us = (now.saturating_sub(*last_ns) / 1_000).min(MAX_ELAPSED_US);
    // Bounded by MAX_ELAPSED_US * u32::MAX * TOKEN_SCALE / 1e6, which is about
    // 4.4e15 -- three orders of magnitude below u64::MAX.
    let refill = elapsed_us * pps as u64 * TOKEN_SCALE / 1_000_000;

    let mut available = *tokens;
    if refill > 0 {
        available = available.saturating_add(refill).min(capacity);
        *last_ns = now;
    }

    if available >= TOKEN_SCALE {
        *tokens = available - TOKEN_SCALE;
        true
    } else {
        *tokens = available;
        false
    }
}

/// Applies the three per-source budgets in order of specificity.
///
/// SYN and ICMP are charged against their own buckets *and* the general one, so
/// a SYN flood is caught by whichever limit is tighter.
#[inline(always)]
fn apply_source_budgets(state: &mut RateState, cfg: &Config, flow: &Flow, now: u64) -> u32 {
    if cfg.icmp_pps > 0
        && flow.is_icmp()
        && !take_token(
            &mut state.icmp_tokens,
            &mut state.icmp_last_ns,
            cfg.icmp_pps,
            cfg.icmp_burst,
            now,
        )
    {
        return R_RATE_ICMP;
    }

    if cfg.syn_pps > 0
        && flow.is_syn_only()
        && !take_token(
            &mut state.syn_tokens,
            &mut state.syn_last_ns,
            cfg.syn_pps,
            cfg.syn_burst,
            now,
        )
    {
        return R_RATE_SYN;
    }

    if cfg.per_ip_pps > 0
        && !take_token(
            &mut state.tokens,
            &mut state.last_ns,
            cfg.per_ip_pps,
            cfg.per_ip_burst,
            now,
        )
    {
        return R_RATE_IP;
    }

    R_PASS
}

/// Mask for the `word_index`-th 32-bit word of an address under a `bits`-long
/// prefix.
///
/// The two guard arms are not cosmetic: without them the shift amount could
/// reach 32, which is undefined for a `u32` and panics in a debug build.
#[inline(always)]
const fn word_mask(bits: u32, word_index: u32) -> u32 {
    let start = word_index * 32;
    if bits >= start + 32 {
        u32::MAX
    } else if bits <= start {
        0
    } else {
        u32::MAX << (32 - (bits - start))
    }
}

/// Zeroes the host bits of an IPv4 address below `prefix_len`.
///
/// Done in one 32-bit word rather than a byte loop: a loop over a variable
/// index emits a bounds check, and a bounds check emits a panic path that the
/// verifier would see as an unbounded jump.
#[inline(always)]
fn mask_addr4(addr: [u8; 4], prefix_len: u32) -> [u8; 4] {
    let bits = if prefix_len > 32 { 32 } else { prefix_len };
    (u32::from_be_bytes(addr) & word_mask(bits, 0)).to_be_bytes()
}

/// The IPv6 equivalent, unrolled across four words for the same reason.
#[inline(always)]
fn mask_addr6(addr: [u8; 16], prefix_len: u32) -> [u8; 16] {
    let bits = if prefix_len > 128 { 128 } else { prefix_len };

    let w0 = (u32::from_be_bytes([addr[0], addr[1], addr[2], addr[3]]) & word_mask(bits, 0))
        .to_be_bytes();
    let w1 = (u32::from_be_bytes([addr[4], addr[5], addr[6], addr[7]]) & word_mask(bits, 1))
        .to_be_bytes();
    let w2 = (u32::from_be_bytes([addr[8], addr[9], addr[10], addr[11]]) & word_mask(bits, 2))
        .to_be_bytes();
    let w3 = (u32::from_be_bytes([addr[12], addr[13], addr[14], addr[15]]) & word_mask(bits, 3))
        .to_be_bytes();

    [
        w0[0], w0[1], w0[2], w0[3], w1[0], w1[1], w1[2], w1[3], w2[0], w2[1], w2[2], w2[3], w3[0],
        w3[1], w3[2], w3[3],
    ]
}

/// State for a source we have not seen before: every bucket full.
///
/// Note that this is *not* `RateState::default()`. A zeroed 48-byte struct
/// compiles to a `memset`, which the BPF backend refuses to emit. Writing the
/// real starting values is both the workaround and the clearer statement of
/// intent -- a new source begins with its full burst allowance, rather than
/// beginning empty and relying on the first refill to fill it.
#[inline(always)]
fn fresh_state(cfg: &Config, now: u64) -> RateState {
    RateState {
        tokens: bucket_capacity(cfg.per_ip_burst),
        last_ns: now,
        syn_tokens: bucket_capacity(cfg.syn_burst),
        syn_last_ns: now,
        icmp_tokens: bucket_capacity(cfg.icmp_burst),
        icmp_last_ns: now,
    }
}

#[inline(always)]
fn rate_limit(cfg: &Config, flow: &Flow, now: u64) -> u32 {
    if cfg.per_ip_pps == 0 && cfg.syn_pps == 0 && cfg.icmp_pps == 0 {
        return R_PASS;
    }

    if flow.family == FAMILY_V4 {
        let key = mask_addr4(flow.src4(), cfg.aggregate_prefix_v4);
        if let Some(ptr) = RATELIMIT4.get_ptr_mut(&key) {
            // SAFETY: `get_ptr_mut` returns a pointer to a live map value,
            // valid for the duration of the program run. It is *shared*: this
            // is an LRU hash, not a per-CPU map, so packets from one source
            // landing on several RX queues update the same buckets without
            // atomics. The worst outcome is a lost update -- the limiter
            // admits slightly more than configured -- never a wrong verdict
            // for an unrelated source or a memory-safety problem.
            return apply_source_budgets(unsafe { &mut *ptr }, cfg, flow, now);
        }
        let mut fresh = fresh_state(cfg, now);
        let reason = apply_source_budgets(&mut fresh, cfg, flow, now);
        let _ = RATELIMIT4.insert(&key, &fresh, 0);
        reason
    } else {
        let key = mask_addr6(flow.src, cfg.aggregate_prefix_v6);
        if let Some(ptr) = RATELIMIT6.get_ptr_mut(&key) {
            // SAFETY: as above.
            return apply_source_budgets(unsafe { &mut *ptr }, cfg, flow, now);
        }
        let mut fresh = fresh_state(cfg, now);
        let reason = apply_source_budgets(&mut fresh, cfg, flow, now);
        let _ = RATELIMIT6.insert(&key, &fresh, 0);
        reason
    }
}

/// The interface-wide backstop.
///
/// This is the limiter that matters against a randomised-source flood, where
/// per-IP state buys nothing because no source repeats. The bucket lives in a
/// per-CPU map, so the control plane pre-divides the configured aggregate rate
/// by the CPU count.
#[inline(always)]
fn global_limit(cfg: &Config, now: u64) -> u32 {
    if cfg.global_pps_per_cpu == 0 {
        return R_PASS;
    }
    match GLOBALRATE.get_ptr_mut(0) {
        // SAFETY: index 0 of a one-element per-CPU array, no other CPU can
        // reach this value, so the &mut is genuinely exclusive.
        Some(ptr) => {
            let state = unsafe { &mut *ptr };
            if take_token(
                &mut state.tokens,
                &mut state.last_ns,
                cfg.global_pps_per_cpu,
                cfg.global_burst_per_cpu,
                now,
            ) {
                R_PASS
            } else {
                R_RATE_GLOBAL
            }
        }
        None => R_PASS,
    }
}

// ------------------------------------------------------------- static policy

/// TCP flag combinations that no conforming stack emits.
///
/// Deliberately limited to the combinations that are unambiguously synthetic.
/// A tempting sixth rule -- "FIN without ACK" -- is left out because a handful
/// of embedded stacks do send it, and a mitigation tool that severs legitimate
/// connections is worse than one that lets a scan through.
#[inline(always)]
const fn bad_tcp_flags(flags: u8) -> bool {
    let f = flags & TCP_FLAG_BITS;

    f == 0                                                  // NULL scan
        || f == (TCP_FIN | TCP_PSH | TCP_URG)               // XMAS scan
        || (f & (TCP_SYN | TCP_FIN)) == (TCP_SYN | TCP_FIN) // mutually exclusive
        || (f & (TCP_SYN | TCP_RST)) == (TCP_SYN | TCP_RST)
        || (f & (TCP_FIN | TCP_RST)) == (TCP_FIN | TCP_RST)
}

/// Source addresses that cannot legitimately appear as the *source* of a packet
/// arriving on an interface.
///
/// RFC1918 space is intentionally absent: on a colocation network that traffic
/// is routine. These are addresses that are either unroutable by definition or
/// only ever valid as a destination.
#[inline(always)]
const fn bogon_src_v4(a: [u8; 4]) -> bool {
    a[0] == 0                       // 0.0.0.0/8, "this host on this network"
        || a[0] == 127              // 127.0.0.0/8, loopback arriving on a NIC
        || (a[0] >= 224 && a[0] <= 239) // 224.0.0.0/4, multicast as a source
        || a[0] >= 240              // 240.0.0.0/4 reserved, and 255.255.255.255
}

#[inline(always)]
fn bogon_src_v6(a: [u8; 16]) -> bool {
    // ff00::/8, multicast as a source.
    if a[0] == 0xff {
        return true;
    }
    // ::/128 unspecified and ::1/128 loopback, tested as two 64-bit halves so
    // that no index is a variable.
    let hi = u64::from_be_bytes([a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7]]);
    let lo = u64::from_be_bytes([a[8], a[9], a[10], a[11], a[12], a[13], a[14], a[15]]);
    hi == 0 && lo <= 1
}

#[inline(always)]
fn allowlisted(flow: &Flow) -> bool {
    if flow.family == FAMILY_V4 {
        ALLOWLIST4.get(&Key::new(32, flow.src4())).is_some()
    } else {
        ALLOWLIST6.get(&Key::new(128, flow.src)).is_some()
    }
}

/// A blocklist hit that has not expired.
///
/// Expiry is evaluated here rather than by a user-space reaper so that a
/// temporary block lapses exactly on time even if nothing is running in user
/// space, and so that `vanguard block --ttl 10m` needs no bookkeeping thread.
#[inline(always)]
fn blocklisted(flow: &Flow, now: u64) -> bool {
    let entry = if flow.family == FAMILY_V4 {
        BLOCKLIST4.get(&Key::new(32, flow.src4()))
    } else {
        BLOCKLIST6.get(&Key::new(128, flow.src))
    };
    match entry {
        Some(e) => e.expires_ns == 0 || e.expires_ns > now,
        None => false,
    }
}

/// The action stored for one port-rule key, flags masked off, or `0` for none.
#[inline(always)]
fn port_action_for(key: &PortKey) -> u32 {
    // SAFETY: the value is a plain u32 and the map is only written from user
    // space; no aliasing concern.
    match unsafe { PORTRULES.get(key) } {
        Some(value) => port_action(*value),
        None => 0,
    }
}

/// What the port rules say about this packet: [`R_PORT_RULE`] or
/// [`R_SRC_PORT_RULE`] to drop it, [`R_PASS_PORT_RULE`] to exempt it from the
/// per-source limiters, or [`R_PASS`] when no rule applies.
///
/// Two lookups, in a deliberate order:
///
/// * The **destination** port is the service being attacked, or a reflector
///   service an attacker wants to use this host as.
/// * The **source** port catches reflection/amplification floods, which
///   arrive *from* the reflector's port (11211, 19, 1900...) towards whatever
///   destination port the attacker chose. A destination rule can never see
///   them.
///
/// Either kind of drop beats a destination `pass`, so exempting a port from
/// the rate limiters cannot reopen a reflection vector on it. A source-port
/// `pass` is ignored outright: the sender picks its own source port, so
/// honouring one would let any attacker exempt itself. The control plane
/// refuses to create one; this is the second line.
#[inline(always)]
fn port_verdict(flow: &Flow) -> u32 {
    // Later fragments carry no L4 header, so their ports are not real.
    if flow.later_fragment {
        return R_PASS;
    }
    if flow.proto != IPPROTO_TCP && flow.proto != IPPROTO_UDP {
        return R_PASS;
    }

    let dst = port_action_for(&PortKey::new(flow.proto, flow.dst_port, PORT_DIR_DST));
    if dst == PORT_ACTION_DROP {
        return R_PORT_RULE;
    }
    if port_action_for(&PortKey::new(flow.proto, flow.src_port, PORT_DIR_SRC)) == PORT_ACTION_DROP
    {
        return R_SRC_PORT_RULE;
    }
    if dst == PORT_ACTION_PASS {
        return R_PASS_PORT_RULE;
    }
    R_PASS
}

// ----------------------------------------------------------- policy pipeline

/// Decides the fate of one packet.
///
/// Ordered cheapest-and-most-decisive first. The allowlist is checked before
/// everything except malformedness so that an operator's own monitoring and
/// peering traffic can never be rate-limited by its own mitigation.
#[inline(always)]
fn classify(cfg: &Config, flow: &Flow, now: u64) -> u32 {
    if flow.malformed {
        // Still honour the switch: on an interface carrying unusual
        // encapsulation an operator may prefer to leave this to the stack.
        if cfg.drop_malformed != 0 {
            return R_MALFORMED;
        }
        return R_PASS;
    }

    if allowlisted(flow) {
        return R_PASS_ALLOWLIST;
    }

    if blocklisted(flow, now) {
        return R_BLOCKLIST;
    }

    if cfg.drop_bogon_sources != 0 {
        let bogon = if flow.family == FAMILY_V4 {
            bogon_src_v4(flow.src4())
        } else {
            bogon_src_v6(flow.src)
        };
        if bogon {
            return R_BOGON_SRC;
        }
    }

    if cfg.drop_fragments != 0 && flow.fragment {
        return R_FRAGMENT;
    }

    if cfg.drop_bad_tcp_flags != 0
        && flow.proto == IPPROTO_TCP
        && !flow.later_fragment
        && bad_tcp_flags(flow.tcp_flags)
    {
        return R_BAD_TCP_FLAGS;
    }

    match port_verdict(flow) {
        R_PORT_RULE => return R_PORT_RULE,
        R_SRC_PORT_RULE => return R_SRC_PORT_RULE,
        // An explicit pass skips the per-source limiters but still pays into
        // the interface-wide budget below, so it cannot become an unbounded
        // hole.
        R_PASS_PORT_RULE => {
            let global = global_limit(cfg, now);
            if global != R_PASS {
                return global;
            }
            return R_PASS_PORT_RULE;
        }
        _ => {}
    }

    let per_source = rate_limit(cfg, flow, now);
    if per_source != R_PASS {
        return per_source;
    }

    global_limit(cfg, now)
}

// ------------------------------------------------------------ telemetry

#[inline(always)]
fn count(reason: u32, bytes: u32) {
    if let Some(ptr) = STATS.get_ptr_mut(reason) {
        // SAFETY: per-CPU map, so this CPU's slot is exclusively ours and the
        // read-modify-write needs no atomics.
        unsafe {
            (*ptr).packets += 1;
            (*ptr).bytes += bytes as u64;
        }
    }
}

/// Emits a sampled drop record to user space.
///
/// The ring buffer is the one part of this program whose cost scales with the
/// *attack* rather than with the traffic, so sampling is a first-class control
/// rather than a debug flag. Bits 8 and up of the nanosecond clock are used as
/// the sampling source; the low bits are too correlated with packet arrival on
/// a busy queue to be usable.
#[inline(always)]
fn emit_event(cfg: &Config, flow: &Flow, reason: u32, now: u64, pkt_len: u32) {
    if cfg.event_sample_shift > 0 {
        let mask = (1u64 << (cfg.event_sample_shift & 31)) - 1;
        if (now >> 8) & mask != 0 {
            return;
        }
    }

    if let Some(mut entry) = EVENTS.reserve::<DropEvent>(0) {
        entry.write(DropEvent {
            ts_ns: now,
            src: flow.src,
            dst: flow.dst,
            src_port: flow.src_port,
            dst_port: flow.dst_port,
            pkt_len: pkt_len as u16,
            reason: reason as u16,
            family: flow.family,
            proto: flow.proto,
            tcp_flags: flow.tcp_flags,
            _pad: 0,
        });
        entry.submit(0);
    }
    // A full ring is not an error and must never affect the verdict: dropping
    // the *record* is always preferable to dropping or admitting the packet on
    // the basis of telemetry backpressure.
}

// -------------------------------------------------------------- entry point

#[xdp]
pub fn vanguard(ctx: XdpContext) -> u32 {
    match try_vanguard(&ctx) {
        Ok(action) => action,
        // Fail open. `Err` here means a header could not be read at all, which
        // on a real interface means a runt frame the kernel stack is better
        // equipped to account for than we are. A mitigation tool that
        // blackholes traffic when it is confused is a worse outage than the
        // attack it was bought to stop.
        Err(()) => xdp_action::XDP_PASS,
    }
}

fn try_vanguard(ctx: &XdpContext) -> Result<u32, ()> {
    let cfg = CONFIG.get(0).ok_or(())?;

    // Kill switch, and the guard against a stale pinned map set from an older
    // build being interpreted as this build's layout.
    if cfg.enabled == 0 || cfg.abi_version != ABI_VERSION {
        return Ok(xdp_action::XDP_PASS);
    }

    let pkt_len = (ctx.data_end() - ctx.data()) as u32;

    let eth: EthHdr = load(ctx, 0)?;
    let mut ether_type = eth.ether_type();
    let mut offset = EthHdr::LEN;

    // Up to two VLAN tags (802.1Q, then QinQ), unrolled by hand. A trunk port
    // legitimately delivers tagged frames, and without this every one of them
    // would fall through to the non-IP path and bypass the whole policy. Two is
    // where it stops: an unbounded walk is not something the verifier accepts,
    // and nothing in a datacenter fabric stacks three.
    if is_vlan(ether_type) {
        let vlan: VlanHdr = load(ctx, offset)?;
        ether_type = vlan.ether_type();
        offset += VlanHdr::LEN;

        if is_vlan(ether_type) {
            let vlan: VlanHdr = load(ctx, offset)?;
            ether_type = vlan.ether_type();
            offset += VlanHdr::LEN;
        }
    }

    let flow = match ether_type {
        ETH_P_IP => parse_ipv4(ctx, offset)?,
        ETH_P_IPV6 => parse_ipv6(ctx, offset)?,
        // ARP, LLDP, and anything else non-IP. Dropping ARP here would take the
        // host off the network within one cache lifetime.
        _ => {
            count(R_PASS_NON_IP, pkt_len);
            return Ok(xdp_action::XDP_PASS);
        }
    };

    let now = unsafe { bpf_ktime_get_ns() };
    let reason = classify(cfg, &flow, now);

    count(reason, pkt_len);

    if reason_is_drop(reason) {
        emit_event(cfg, &flow, reason, now, pkt_len);
        // In monitor mode the packet is classified, counted and reported
        // exactly as it would be in enforcing mode, and then passed. The stats
        // therefore read as "would have dropped", which is what makes a
        // policy safe to roll onto production traffic before arming it.
        if cfg.monitor_only != 0 {
            return Ok(xdp_action::XDP_PASS);
        }
        return Ok(xdp_action::XDP_DROP);
    }

    Ok(xdp_action::XDP_PASS)
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    // Unreachable in practice: this program has no indexing, slicing, unwrap,
    // or arithmetic that can panic. If a future change introduces one, the BPF
    // verifier will reject the resulting infinite loop at load time -- a loud
    // failure at deploy time rather than a silent one in production.
    loop {}
}
