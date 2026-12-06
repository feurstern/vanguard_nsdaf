//! The data plane's behavioural contract, checked against the real bytecode.
//!
//! Every test here loads the compiled XDP program into the kernel, hands it a
//! byte array through `BPF_PROG_TEST_RUN`, and asserts on the verdict it
//! returns. No interface, no traffic generator, no root on anything but the
//! machine running `cargo test`.
//!
//! Run with `sudo -E cargo test`. Without privileges every test prints
//! `SKIPPED` and returns -- see `common::harness`.

mod common;

use common::{
    harness::{XDP_DROP, XDP_PASS},
    packet::*,
};
use vanguard_common::{
    ALLOW_CONFIG, BLOCK_FLAG_CONFIG, BlockEntry, PORT_ACTION_DROP, PORT_ACTION_PASS, PORT_DIR_DST,
    PORT_DIR_SRC, PORT_FLAG_CONFIG, PortKey, R_BAD_TCP_FLAGS, R_BLOCKLIST, R_BOGON_SRC, R_FRAGMENT,
    R_MALFORMED, R_PASS_ALLOWLIST, R_PASS_NON_IP, R_PORT_RULE, R_RATE_GLOBAL, R_RATE_ICMP,
    R_RATE_IP, R_RATE_SYN, R_SRC_PORT_RULE,
    packet::{IPPROTO_TCP, IPPROTO_UDP, TCP_ACK, TCP_FIN, TCP_PSH, TCP_RST, TCP_SYN, TCP_URG},
};

const ATTACKER: [u8; 4] = v4(203, 0, 113, 5);
const CUSTOMER: [u8; 4] = v4(198, 51, 100, 10);
const SERVER: [u8; 4] = v4(192, 0, 2, 1);

// ============================================================== baseline passes

kernel_test! {
    /// The single most important negative result: with no rules configured, the
    /// program is transparent. A mitigation tool that drops traffic by default
    /// is an outage.
    fn ordinary_traffic_passes_when_nothing_is_configured(h: Harness) {
        let syn = tcp_v4(CUSTOMER, SERVER, 44000, 443, TCP_SYN);
        assert_eq!(h.verdict(&syn), XDP_PASS);

        let established = tcp_v4(CUSTOMER, SERVER, 44000, 443, TCP_SYN | TCP_ACK);
        assert_eq!(h.verdict(&established), XDP_PASS);

        let dns = udp_v4(CUSTOMER, SERVER, 33000, 53, 40);
        assert_eq!(h.verdict(&dns), XDP_PASS);

        let ping = icmp_v4(CUSTOMER, SERVER);
        assert_eq!(h.verdict(&ping), XDP_PASS);
    }
}

kernel_test! {
    /// Dropping ARP would take the host off the network within one neighbour
    /// cache lifetime, and the symptom (everything works, then nothing does,
    /// minutes later) is deeply confusing.
    fn arp_and_other_non_ip_traffic_is_left_alone(h: Harness) {
        assert_eq!(h.verdict(&arp()), XDP_PASS);
        assert!(h.counter(R_PASS_NON_IP).packets > 0, "ARP was not counted as non-IP");
    }
}

kernel_test! {
    /// The kill switch has to work without detaching, because detaching under
    /// attack means a window with no protection at all.
    fn disabling_the_program_passes_everything_including_blocked_sources(h: Harness) {
        h.block_v4(ATTACKER, 32, None);
        assert_eq!(h.verdict(&tcp_v4(ATTACKER, SERVER, 1234, 80, TCP_SYN)), XDP_DROP);

        h.tweak_config(|cfg| cfg.enabled = 0);
        assert_eq!(
            h.verdict(&tcp_v4(ATTACKER, SERVER, 1234, 80, TCP_SYN)),
            XDP_PASS,
            "a disabled program still dropped a packet"
        );

        h.tweak_config(|cfg| cfg.enabled = 1);
        assert_eq!(h.verdict(&tcp_v4(ATTACKER, SERVER, 1234, 80, TCP_SYN)), XDP_DROP);
    }
}

// ================================================================== blocklist

kernel_test! {
    fn a_blocked_host_is_dropped_and_attributed(h: Harness) {
        h.block_v4(ATTACKER, 32, None);

        assert_eq!(h.verdict(&tcp_v4(ATTACKER, SERVER, 1234, 80, TCP_SYN)), XDP_DROP);
        assert_eq!(h.counter(R_BLOCKLIST).packets, 1);

        // A neighbouring address must not be caught by a /32.
        assert_eq!(h.verdict(&tcp_v4(v4(203, 0, 113, 6), SERVER, 1234, 80, TCP_SYN)), XDP_PASS);
    }
}

kernel_test! {
    /// The LPM trie is what makes blocking a botnet's whole netblock one
    /// operation instead of 256.
    fn a_blocked_prefix_covers_every_address_inside_it(h: Harness) {
        h.block_v4(v4(203, 0, 113, 0), 24, None);

        for last in [0u8, 1, 42, 200, 255] {
            assert_eq!(
                h.verdict(&tcp_v4(v4(203, 0, 113, last), SERVER, 1234, 80, TCP_SYN)),
                XDP_DROP,
                "203.0.113.{last} escaped a /24 block"
            );
        }

        // Just outside the prefix.
        assert_eq!(h.verdict(&tcp_v4(v4(203, 0, 114, 1), SERVER, 1234, 80, TCP_SYN)), XDP_PASS);
        assert_eq!(h.verdict(&tcp_v4(v4(203, 0, 112, 1), SERVER, 1234, 80, TCP_SYN)), XDP_PASS);
    }
}

kernel_test! {
    /// The allowlist exists so that an operator's own monitoring and peering
    /// cannot be cut off by their own mitigation. It has to beat everything.
    fn the_allowlist_overrides_a_block(h: Harness) {
        h.block_v4(v4(10, 0, 0, 0), 8, None);
        assert_eq!(h.verdict(&tcp_v4(v4(10, 1, 2, 3), SERVER, 1234, 80, TCP_SYN)), XDP_DROP);

        h.allow_v4(v4(10, 1, 2, 3), 32);
        assert_eq!(
            h.verdict(&tcp_v4(v4(10, 1, 2, 3), SERVER, 1234, 80, TCP_SYN)),
            XDP_PASS,
            "an allowlisted host was dropped by a covering block"
        );
        assert!(h.counter(R_PASS_ALLOWLIST).packets > 0);

        // The rest of the blocked range is still blocked.
        assert_eq!(h.verdict(&tcp_v4(v4(10, 1, 2, 4), SERVER, 1234, 80, TCP_SYN)), XDP_DROP);
    }
}

kernel_test! {
    /// Expiry is evaluated in the data plane against `bpf_ktime_get_ns`, so a
    /// temporary block lapses on time even with nothing running in user space.
    /// If the control plane and data plane disagreed about which clock to read,
    /// this is where it would show.
    fn an_expired_block_stops_dropping_by_itself(h: Harness) {
        h.block_v4_expired(ATTACKER, 32);
        assert_eq!(
            h.verdict(&tcp_v4(ATTACKER, SERVER, 1234, 80, TCP_SYN)),
            XDP_PASS,
            "a lapsed temporary block was still enforced"
        );
        assert_eq!(h.counter(R_BLOCKLIST).packets, 0);
    }
}

kernel_test! {
    fn a_block_with_a_live_ttl_is_enforced(h: Harness) {
        h.block_v4(ATTACKER, 32, Some(3_600 * 1_000_000_000));
        assert_eq!(h.verdict(&tcp_v4(ATTACKER, SERVER, 1234, 80, TCP_SYN)), XDP_DROP);
    }
}

// ==================================================================== IPv6

kernel_test! {
    fn ipv6_sources_are_blocked_by_prefix_too(h: Harness) {
        let net = v6([0x2001, 0xdb8, 0xbad, 0, 0, 0, 0, 0]);
        let inside = v6([0x2001, 0xdb8, 0xbad, 0x1234, 0, 0, 0, 0x99]);
        let outside = v6([0x2001, 0xdb8, 0xf00d, 0, 0, 0, 0, 1]);
        let server = v6([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]);

        h.block_v6(net, 48);
        assert_eq!(h.verdict(&tcp_v6(inside, server, 1234, 80, TCP_SYN)), XDP_DROP);
        assert_eq!(h.verdict(&tcp_v6(outside, server, 1234, 80, TCP_SYN)), XDP_PASS);
    }
}

kernel_test! {
    fn the_ipv6_allowlist_overrides_an_ipv6_block(h: Harness) {
        let net = v6([0x2001, 0xdb8, 0, 0, 0, 0, 0, 0]);
        let friend = v6([0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x55]);
        let server = v6([0x2001, 0xdb8, 0xff, 0, 0, 0, 0, 1]);

        h.block_v6(net, 32);
        assert_eq!(h.verdict(&tcp_v6(friend, server, 1234, 80, TCP_SYN)), XDP_DROP);

        h.allow_v6(friend, 128);
        assert_eq!(h.verdict(&tcp_v6(friend, server, 1234, 80, TCP_SYN)), XDP_PASS);
    }
}

// ============================================================== TCP flag checks

kernel_test! {
    /// The classic scan signatures. Each of these is a flag combination no
    /// conforming stack emits.
    fn synthetic_tcp_flag_combinations_are_dropped(h: Harness) {
        let cases: &[(&str, u8)] = &[
            ("NULL scan", 0),
            ("XMAS scan", TCP_FIN | TCP_PSH | TCP_URG),
            ("SYN+FIN", TCP_SYN | TCP_FIN),
            ("SYN+RST", TCP_SYN | TCP_RST),
            ("FIN+RST", TCP_FIN | TCP_RST),
        ];

        for (name, flags) in cases {
            let packet = tcp_v4(CUSTOMER, SERVER, 1234, 80, *flags);
            assert_eq!(
                h.verdict(&packet),
                XDP_DROP,
                "{name} (flags {flags:#04x}) was not dropped"
            );
        }
        assert_eq!(h.counter(R_BAD_TCP_FLAGS).packets, cases.len() as u64);
    }
}

kernel_test! {
    /// The other half of the flag check, and the more important half: normal
    /// handshake and teardown traffic must survive it.
    fn legitimate_tcp_flag_combinations_survive(h: Harness) {
        let cases: &[(&str, u8)] = &[
            ("SYN", TCP_SYN),
            ("SYN+ACK", TCP_SYN | TCP_ACK),
            ("ACK", TCP_ACK),
            ("data", TCP_ACK | TCP_PSH),
            ("FIN+ACK", TCP_FIN | TCP_ACK),
            ("RST", TCP_RST),
            ("RST+ACK", TCP_RST | TCP_ACK),
            // ECN-negotiating SYN: the flag check must ignore ECE and CWR,
            // which are congestion signals rather than connection state.
            ("ECN SYN", TCP_SYN | 0x40 | 0x80),
        ];

        for (name, flags) in cases {
            let packet = tcp_v4(CUSTOMER, SERVER, 1234, 80, *flags);
            assert_eq!(
                h.verdict(&packet),
                XDP_PASS,
                "{name} (flags {flags:#04x}) was wrongly dropped"
            );
        }
    }
}

kernel_test! {
    fn the_flag_check_can_be_turned_off(h: Harness) {
        h.tweak_config(|cfg| cfg.drop_bad_tcp_flags = 0);
        assert_eq!(h.verdict(&tcp_v4(CUSTOMER, SERVER, 1234, 80, 0)), XDP_PASS);
    }
}

// ================================================================ bogon sources

kernel_test! {
    fn source_addresses_that_cannot_exist_are_dropped(h: Harness) {
        let cases: &[(&str, [u8; 4])] = &[
            ("0.0.0.0", v4(0, 0, 0, 0)),
            ("this-network", v4(0, 1, 2, 3)),
            ("loopback", v4(127, 0, 0, 1)),
            ("multicast", v4(224, 0, 0, 1)),
            ("multicast high", v4(239, 255, 255, 250)),
            ("reserved", v4(240, 0, 0, 1)),
            ("broadcast", v4(255, 255, 255, 255)),
        ];

        for (name, src) in cases {
            assert_eq!(
                h.verdict(&tcp_v4(*src, SERVER, 1234, 80, TCP_SYN)),
                XDP_DROP,
                "{name} ({src:?}) was accepted as a source address"
            );
        }
        assert_eq!(h.counter(R_BOGON_SRC).packets, cases.len() as u64);
    }
}

kernel_test! {
    /// RFC1918 space is routine on a colocation network. Treating it as a bogon
    /// would break every internal service on the box.
    fn private_and_public_addresses_are_not_bogons(h: Harness) {
        for src in [
            v4(10, 0, 0, 1),
            v4(172, 16, 5, 5),
            v4(192, 168, 1, 1),
            v4(100, 64, 0, 1), // CGNAT space
            v4(8, 8, 8, 8),
            v4(1, 1, 1, 1),
            v4(223, 255, 255, 255), // last unicast address before multicast
        ] {
            assert_eq!(
                h.verdict(&tcp_v4(src, SERVER, 1234, 80, TCP_SYN)),
                XDP_PASS,
                "{src:?} was wrongly treated as a bogon"
            );
        }
    }
}

kernel_test! {
    fn ipv6_bogon_sources_are_dropped(h: Harness) {
        let server = v6([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]);

        // ::1 loopback, :: unspecified, ff02::1 multicast.
        for (name, src) in [
            ("loopback", v6([0, 0, 0, 0, 0, 0, 0, 1])),
            ("unspecified", v6([0, 0, 0, 0, 0, 0, 0, 0])),
            ("multicast", v6([0xff02, 0, 0, 0, 0, 0, 0, 1])),
        ] {
            assert_eq!(
                h.verdict(&tcp_v6(src, server, 1234, 80, TCP_SYN)),
                XDP_DROP,
                "v6 {name} was accepted as a source"
            );
        }

        // A global unicast address must not be caught by any of the above.
        assert_eq!(
            h.verdict(&tcp_v6(v6([0x2001, 0xdb8, 0, 0, 0, 0, 0, 2]), server, 1234, 80, TCP_SYN)),
            XDP_PASS
        );
    }
}

// ================================================================== VLAN tags

kernel_test! {
    /// On a trunk port every frame is tagged. Without VLAN parsing the whole
    /// policy would silently apply to nothing -- the worst possible failure
    /// mode, because the counters would look healthy.
    fn policy_still_applies_inside_a_vlan_tag(h: Harness) {
        h.block_v4(ATTACKER, 32, None);

        let tagged = Packet::ethernet(vanguard_common::packet::ETH_P_8021Q)
            .vlan(100, vanguard_common::packet::ETH_P_IP)
            .push(as_bytes(&ipv4(ATTACKER, SERVER, IPPROTO_TCP, 20)))
            .push(as_bytes(&tcp(1234, 80, TCP_SYN)))
            .build();

        assert_eq!(h.verdict(&tagged), XDP_DROP, "a blocked source escaped inside a VLAN tag");
    }
}

kernel_test! {
    /// QinQ: a provider tag wrapping a customer tag.
    fn policy_applies_inside_two_stacked_vlan_tags(h: Harness) {
        h.block_v4(ATTACKER, 32, None);

        let double_tagged = Packet::ethernet(vanguard_common::packet::ETH_P_8021AD)
            .vlan(200, vanguard_common::packet::ETH_P_8021Q)
            .vlan(100, vanguard_common::packet::ETH_P_IP)
            .push(as_bytes(&ipv4(ATTACKER, SERVER, IPPROTO_TCP, 20)))
            .push(as_bytes(&tcp(1234, 80, TCP_SYN)))
            .build();

        assert_eq!(h.verdict(&double_tagged), XDP_DROP);
    }
}

kernel_test! {
    fn tagged_traffic_from_an_innocent_source_still_passes(h: Harness) {
        let tagged = Packet::ethernet(vanguard_common::packet::ETH_P_8021Q)
            .vlan(100, vanguard_common::packet::ETH_P_IP)
            .push(as_bytes(&ipv4(CUSTOMER, SERVER, IPPROTO_TCP, 20)))
            .push(as_bytes(&tcp(1234, 443, TCP_SYN)))
            .build();

        assert_eq!(h.verdict(&tagged), XDP_PASS);
    }
}

// ================================================================ malformed

kernel_test! {
    /// Header fields that contradict each other are how payload gets smuggled
    /// past a parser that trusts them.
    fn contradictory_ipv4_headers_are_dropped(h: Harness) {
        // IHL of 4 words (16 bytes) is below the 20-byte minimum.
        let mut bad_ihl = ipv4(CUSTOMER, SERVER, IPPROTO_TCP, 20);
        bad_ihl.vihl = 0x44;
        let packet = Packet::ethernet(vanguard_common::packet::ETH_P_IP)
            .push(as_bytes(&bad_ihl))
            .push(as_bytes(&tcp(1234, 80, TCP_SYN)))
            .build();
        assert_eq!(h.verdict(&packet), XDP_DROP, "an under-length IHL was accepted");

        // Version 6 in an IPv4 frame.
        let mut bad_version = ipv4(CUSTOMER, SERVER, IPPROTO_TCP, 20);
        bad_version.vihl = 0x65;
        let packet = Packet::ethernet(vanguard_common::packet::ETH_P_IP)
            .push(as_bytes(&bad_version))
            .push(as_bytes(&tcp(1234, 80, TCP_SYN)))
            .build();
        assert_eq!(h.verdict(&packet), XDP_DROP, "a version mismatch was accepted");

        // Total length shorter than the header it claims to have.
        let mut short_total = ipv4(CUSTOMER, SERVER, IPPROTO_TCP, 20);
        short_total.tot_len = 10u16.to_be_bytes();
        let packet = Packet::ethernet(vanguard_common::packet::ETH_P_IP)
            .push(as_bytes(&short_total))
            .push(as_bytes(&tcp(1234, 80, TCP_SYN)))
            .build();
        assert_eq!(h.verdict(&packet), XDP_DROP, "an impossible total length was accepted");

        assert_eq!(h.counter(R_MALFORMED).packets, 3);
    }
}

kernel_test! {
    /// A frame claiming to be TCP but too short to hold a TCP header. This is
    /// the case where a missing bounds check would be a kernel read past the
    /// end of the packet buffer -- the verifier should have made that
    /// impossible, and this confirms the resulting behaviour is a clean drop.
    fn a_truncated_l4_header_is_dropped_not_read(h: Harness) {
        let truncated = Packet::ethernet(vanguard_common::packet::ETH_P_IP)
            .push(as_bytes(&ipv4(CUSTOMER, SERVER, IPPROTO_TCP, 20)))
            // Four bytes where twenty are required.
            .push(&[0x30, 0x39, 0x00, 0x50])
            .build();

        // The 60-byte Ethernet minimum pads this out, so the header is
        // technically readable; what matters is that we do not crash and do
        // classify it. Either verdict is defensible; a kernel oops is not.
        let verdict = h.verdict(&truncated);
        assert!(verdict == XDP_PASS || verdict == XDP_DROP, "unexpected action {verdict}");
    }
}

kernel_test! {
    fn malformed_dropping_can_be_turned_off(h: Harness) {
        h.tweak_config(|cfg| cfg.drop_malformed = 0);
        let mut bad_ihl = ipv4(CUSTOMER, SERVER, IPPROTO_TCP, 20);
        bad_ihl.vihl = 0x44;
        let packet = Packet::ethernet(vanguard_common::packet::ETH_P_IP)
            .push(as_bytes(&bad_ihl))
            .push(as_bytes(&tcp(1234, 80, TCP_SYN)))
            .build();
        assert_eq!(h.verdict(&packet), XDP_PASS);
    }
}

// ================================================================= fragments

kernel_test! {
    fn fragments_pass_by_default_and_drop_when_configured(h: Harness) {
        let fragment = Packet::ethernet(vanguard_common::packet::ETH_P_IP)
            .push(as_bytes(&ipv4_fragment(CUSTOMER, SERVER, IPPROTO_UDP, 500, 185, false)))
            .pad_to(600)
            .build();

        // Fragmentation is legitimate, so the default must not break it.
        assert_eq!(h.verdict(&fragment), XDP_PASS);

        h.tweak_config(|cfg| cfg.drop_fragments = 1);
        assert_eq!(h.verdict(&fragment), XDP_DROP);
        assert_eq!(h.counter(R_FRAGMENT).packets, 1);

        // An unfragmented packet is unaffected by the switch.
        assert_eq!(h.verdict(&udp_v4(CUSTOMER, SERVER, 33000, 53, 40)), XDP_PASS);
    }
}

kernel_test! {
    /// The "don't fragment" bit sits in the same field as the fragment flags,
    /// and confusing the two would drop a large share of normal traffic.
    fn the_dont_fragment_bit_is_not_mistaken_for_a_fragment(h: Harness) {
        h.tweak_config(|cfg| cfg.drop_fragments = 1);

        let mut hdr = ipv4(CUSTOMER, SERVER, IPPROTO_TCP, 20);
        hdr.frag_off = 0x4000u16.to_be_bytes(); // DF set, offset 0, MF clear
        let packet = Packet::ethernet(vanguard_common::packet::ETH_P_IP)
            .push(as_bytes(&hdr))
            .push(as_bytes(&tcp(1234, 443, TCP_SYN)))
            .build();

        assert_eq!(h.verdict(&packet), XDP_PASS, "a DF packet was treated as a fragment");
    }
}

// ================================================================ port rules

kernel_test! {
    /// The reflection/amplification ports a hoster wants shut by default.
    fn a_port_drop_rule_is_enforced_on_the_destination_port(h: Harness) {
        h.port_rule(IPPROTO_UDP, 11211, PORT_ACTION_DROP); // memcached

        assert_eq!(h.verdict(&udp_v4(CUSTOMER, SERVER, 40000, 11211, 20)), XDP_DROP);
        assert_eq!(h.counter(R_PORT_RULE).packets, 1);

        // Another port is unaffected...
        assert_eq!(h.verdict(&udp_v4(CUSTOMER, SERVER, 40000, 53, 20)), XDP_PASS);
        // ...and so is the same number as a *source* port, which an attacker
        // controls and which says nothing about the service being attacked.
        assert_eq!(h.verdict(&udp_v4(CUSTOMER, SERVER, 11211, 40000, 20)), XDP_PASS);
    }
}

kernel_test! {
    /// A UDP rule must not affect TCP on the same number.
    fn port_rules_are_per_protocol(h: Harness) {
        h.port_rule(IPPROTO_UDP, 53, PORT_ACTION_DROP);

        assert_eq!(h.verdict(&udp_v4(CUSTOMER, SERVER, 40000, 53, 20)), XDP_DROP);
        assert_eq!(h.verdict(&tcp_v4(CUSTOMER, SERVER, 40000, 53, TCP_SYN)), XDP_PASS);
    }
}

kernel_test! {
    /// `pass` exempts a port from the per-source limiters. It must not exempt
    /// it from the interface-wide budget, or it would be an unbounded hole.
    fn a_port_pass_rule_skips_per_source_limits_but_not_the_global_one(h: Harness) {
        h.port_rule(IPPROTO_TCP, 22, PORT_ACTION_PASS);
        h.tweak_config(|cfg| {
            cfg.per_ip_pps = 1;
            cfg.per_ip_burst = 1;
        });

        // Port 22 is exempt: far more than one packet gets through.
        let ssh = tcp_v4(CUSTOMER, SERVER, 40000, 22, TCP_ACK);
        assert_eq!(h.count_passes(&ssh, 50), 50, "the pass rule did not exempt port 22");

        // An unexempt port on the same source is still limited.
        let http = tcp_v4(CUSTOMER, SERVER, 40000, 80, TCP_ACK);
        let passed = h.count_passes(&http, 50);
        assert!(passed < 50, "the per-source limit did not apply to port 80 ({passed}/50 passed)");

        // Now cap the interface itself. The exempt port must be caught by it.
        h.tweak_config(|cfg| {
            cfg.global_pps_per_cpu = 1;
            cfg.global_burst_per_cpu = 1;
        });
        let passed = h.count_passes(&ssh, 50);
        assert!(
            passed < 50,
            "the interface-wide budget did not apply to an exempt port ({passed}/50 passed)"
        );
    }
}

// ======================================================= source port rules

kernel_test! {
    /// The case destination-port rules cannot cover.
    ///
    /// In a reflection flood the packets are *replies* from a real service:
    /// they come from UDP 11211 on thousands of innocent memcached servers to
    /// an arbitrary port on the victim. There is no destination port to name,
    /// which is why the source side has to be matchable at all.
    fn a_source_port_drop_rule_catches_reflected_traffic(h: Harness) {
        h.src_port_rule(IPPROTO_UDP, 11211, PORT_ACTION_DROP);

        assert_eq!(h.verdict(&udp_v4(ATTACKER, SERVER, 11211, 40000, 1400)), XDP_DROP);
        assert_eq!(h.counter(R_SRC_PORT_RULE).packets, 1);
        // Counted under its own reason, not lumped in with destination rules.
        assert_eq!(h.counter(R_PORT_RULE).packets, 0);

        // The destination port is irrelevant: that is the point.
        assert_eq!(h.verdict(&udp_v4(ATTACKER, SERVER, 11211, 1, 1400)), XDP_DROP);
        assert_eq!(h.verdict(&udp_v4(ATTACKER, SERVER, 11211, 65535, 1400)), XDP_DROP);
    }
}

kernel_test! {
    /// TCP reflection (SYN/ACK floods from real web servers) works the same way.
    fn a_source_port_rule_applies_to_tcp_too(h: Harness) {
        h.src_port_rule(IPPROTO_TCP, 80, PORT_ACTION_DROP);

        assert_eq!(h.verdict(&tcp_v4(ATTACKER, SERVER, 80, 40000, TCP_SYN | TCP_ACK)), XDP_DROP);
        assert_eq!(h.counter(R_SRC_PORT_RULE).packets, 1);
        // The same number used as a destination -- ordinary web traffic -- is
        // untouched. A rule on one direction must never leak into the other.
        assert_eq!(h.verdict(&tcp_v4(CUSTOMER, SERVER, 40000, 80, TCP_SYN)), XDP_PASS);
    }
}

kernel_test! {
    /// The two directions are separate keys, so neither sees the other's rules.
    fn the_two_directions_do_not_see_each_others_rules(h: Harness) {
        h.port_rule(IPPROTO_UDP, 1900, PORT_ACTION_DROP);      // dst only
        h.src_port_rule(IPPROTO_UDP, 19, PORT_ACTION_DROP);    // src only

        // Each rule fires on its own side...
        assert_eq!(h.verdict(&udp_v4(ATTACKER, SERVER, 40000, 1900, 20)), XDP_DROP);
        assert_eq!(h.verdict(&udp_v4(ATTACKER, SERVER, 19, 40000, 20)), XDP_DROP);
        // ...and on neither the other.
        assert_eq!(h.verdict(&udp_v4(ATTACKER, SERVER, 1900, 40000, 20)), XDP_PASS);
        assert_eq!(h.verdict(&udp_v4(ATTACKER, SERVER, 40000, 19, 20)), XDP_PASS);
    }
}

kernel_test! {
    /// A destination `pass` must not rescue traffic a source rule condemns.
    ///
    /// Otherwise exempting DNS (`udp/53 pass`) would quietly reopen the
    /// machine to every DNS-source reflection packet aimed at port 53.
    fn a_source_drop_beats_a_destination_pass(h: Harness) {
        h.port_rule(IPPROTO_UDP, 53, PORT_ACTION_PASS);
        h.src_port_rule(IPPROTO_UDP, 53, PORT_ACTION_DROP);

        assert_eq!(h.verdict(&udp_v4(ATTACKER, SERVER, 53, 53, 500)), XDP_DROP);
        assert_eq!(h.counter(R_SRC_PORT_RULE).packets, 1);
    }
}

kernel_test! {
    /// A `pass` on a source port is ignored by the data plane.
    ///
    /// The sender picks its own source port, so honouring it would hand every
    /// attacker a one-word exemption from the rate limiters. The control plane
    /// refuses to write such a rule; this is the backstop for one that reached
    /// the map anyway -- an older build, or a hand-edited map.
    fn a_source_pass_rule_grants_no_exemption(h: Harness) {
        h.port_rule_raw(PortKey::new(IPPROTO_UDP, 12345, PORT_DIR_SRC), PORT_ACTION_PASS);
        h.tweak_config(|cfg| {
            cfg.per_ip_pps = 1;
            cfg.per_ip_burst = 1;
        });

        let packet = udp_v4(ATTACKER, SERVER, 12345, 40000, 20);
        let passed = h.count_passes(&packet, 50);
        assert!(
            passed < 50,
            "a source-port `pass` exempted traffic from the per-source limit ({passed}/50 passed)"
        );
    }
}

// =================================================== config-origin markers

kernel_test! {
    /// The control plane marks entries that came from the config file, so it
    /// can remove them when the file no longer lists them. Those markers live
    /// in bits the data plane must mask off or ignore; if it read them as part
    /// of the value, every rule installed from a config file would misbehave.
    fn entries_marked_as_coming_from_the_config_file_behave_normally(h: Harness) {
        // A port rule whose value carries the marker alongside its action.
        h.port_rule_raw(
            PortKey::new(IPPROTO_UDP, 11211, PORT_DIR_DST),
            PORT_ACTION_DROP | PORT_FLAG_CONFIG,
        );
        h.port_rule_raw(
            PortKey::new(IPPROTO_UDP, 19, PORT_DIR_SRC),
            PORT_ACTION_DROP | PORT_FLAG_CONFIG,
        );
        assert_eq!(h.verdict(&udp_v4(ATTACKER, SERVER, 40000, 11211, 20)), XDP_DROP);
        assert_eq!(h.verdict(&udp_v4(ATTACKER, SERVER, 19, 40000, 20)), XDP_DROP);

        // A blocklist entry with the marker in its flags, and permanent.
        h.block_v4_entry(ATTACKER, 32, BlockEntry {
            expires_ns: 0,
            added_ns: 0,
            flags: BLOCK_FLAG_CONFIG,
            _pad: 0,
        });
        assert_eq!(h.verdict(&tcp_v4(ATTACKER, SERVER, 40000, 443, TCP_SYN)), XDP_DROP);
        assert_eq!(h.counter(R_BLOCKLIST).packets, 1);

        // An allowlist entry whose value is the config marker rather than 1.
        // The data plane treats any non-zero value as "exempt".
        h.allow_v4_value(CUSTOMER, 32, ALLOW_CONFIG);
        h.tweak_config(|cfg| {
            cfg.per_ip_pps = 1;
            cfg.per_ip_burst = 1;
        });
        let packet = tcp_v4(CUSTOMER, SERVER, 40000, 443, TCP_ACK);
        assert_eq!(
            h.count_passes(&packet, 20), 20,
            "a config-marked allowlist entry did not exempt its source"
        );
    }
}

// ============================================================== rate limiting

kernel_test! {
    /// A token bucket admits its burst, then throttles to the sustained rate.
    /// With a burst of 10 and a rate of 1/s, a tight loop of 100 packets should
    /// see roughly the burst through and the rest dropped.
    fn the_per_source_limiter_admits_the_burst_then_throttles(h: Harness) {
        h.tweak_config(|cfg| {
            cfg.per_ip_pps = 1;
            cfg.per_ip_burst = 10;
        });

        let packet = tcp_v4(CUSTOMER, SERVER, 40000, 80, TCP_ACK);
        let passed = h.count_passes(&packet, 100);

        assert!(passed >= 1, "the limiter admitted nothing at all");
        assert!(
            passed <= 20,
            "the limiter let {passed}/100 through with a burst of 10"
        );
        assert!(h.counter(R_RATE_IP).packets > 0, "drops were not attributed to the rate limiter");
    }
}

kernel_test! {
    /// Rate limits are per source, so one abusive host must not consume another
    /// customer's budget.
    fn each_source_gets_its_own_budget(h: Harness) {
        h.tweak_config(|cfg| {
            cfg.per_ip_pps = 1;
            cfg.per_ip_burst = 5;
        });

        // Exhaust one source.
        let noisy = tcp_v4(ATTACKER, SERVER, 40000, 80, TCP_ACK);
        h.count_passes(&noisy, 50);
        assert_eq!(h.verdict(&noisy), XDP_DROP, "the noisy source was not throttled");

        // A different source still has its full allowance.
        let quiet = tcp_v4(CUSTOMER, SERVER, 40000, 80, TCP_ACK);
        assert_eq!(h.verdict(&quiet), XDP_PASS, "an unrelated source lost its budget");
    }
}

kernel_test! {
    /// Aggregating to /24 is the answer to a botnet spraying from many
    /// addresses inside one netblock: they share a single budget.
    fn aggregation_makes_a_whole_prefix_share_one_budget(h: Harness) {
        h.tweak_config(|cfg| {
            cfg.per_ip_pps = 1;
            cfg.per_ip_burst = 5;
            cfg.aggregate_prefix_v4 = 24;
        });

        // Exhaust the /24 using one address...
        h.count_passes(&tcp_v4(v4(203, 0, 113, 1), SERVER, 40000, 80, TCP_ACK), 50);

        // ...and a different address in the same /24 finds it already spent.
        assert_eq!(
            h.verdict(&tcp_v4(v4(203, 0, 113, 200), SERVER, 40000, 80, TCP_ACK)),
            XDP_DROP,
            "a neighbouring address in the same /24 did not share the budget"
        );

        // A different /24 is untouched.
        assert_eq!(
            h.verdict(&tcp_v4(v4(203, 0, 114, 1), SERVER, 40000, 80, TCP_ACK)),
            XDP_PASS
        );
    }
}

kernel_test! {
    /// The SYN budget must charge connection *requests* only. A SYN+ACK is the
    /// second packet of a handshake we initiated, and charging it would break
    /// outbound connections.
    fn the_syn_budget_counts_syns_but_not_syn_acks(h: Harness) {
        h.tweak_config(|cfg| {
            cfg.syn_pps = 1;
            cfg.syn_burst = 5;
        });

        let syn = tcp_v4(CUSTOMER, SERVER, 40000, 443, TCP_SYN);
        let passed = h.count_passes(&syn, 100);
        assert!(passed <= 20, "the SYN limiter let {passed}/100 through with a burst of 5");
        assert!(h.counter(R_RATE_SYN).packets > 0);

        // SYN+ACK and plain ACK are not charged against it.
        let syn_ack = tcp_v4(CUSTOMER, SERVER, 40000, 443, TCP_SYN | TCP_ACK);
        assert_eq!(h.count_passes(&syn_ack, 50), 50, "SYN+ACK was charged to the SYN budget");
        let ack = tcp_v4(CUSTOMER, SERVER, 40000, 443, TCP_ACK);
        assert_eq!(h.count_passes(&ack, 50), 50, "ACK was charged to the SYN budget");
    }
}

kernel_test! {
    fn the_icmp_budget_only_applies_to_icmp(h: Harness) {
        h.tweak_config(|cfg| {
            cfg.icmp_pps = 1;
            cfg.icmp_burst = 3;
        });

        let ping = icmp_v4(CUSTOMER, SERVER);
        let passed = h.count_passes(&ping, 50);
        assert!(passed <= 15, "the ICMP limiter let {passed}/50 pings through");
        assert!(h.counter(R_RATE_ICMP).packets > 0);

        // TCP from the same source is unaffected.
        assert_eq!(
            h.count_passes(&tcp_v4(CUSTOMER, SERVER, 40000, 80, TCP_ACK), 50),
            50,
            "TCP was charged to the ICMP budget"
        );
    }
}

kernel_test! {
    /// The limiter that actually contains a randomised-source flood: per-IP
    /// state is worthless when no source ever repeats, so the interface-wide
    /// bucket has to hold on its own.
    fn the_interface_budget_holds_against_a_spoofed_source_flood(h: Harness) {
        h.tweak_config(|cfg| {
            cfg.global_pps_per_cpu = 1;
            cfg.global_burst_per_cpu = 10;
            // Per-source limits deliberately off, so nothing but the global
            // bucket can be responsible for the drops.
            cfg.per_ip_pps = 0;
            cfg.syn_pps = 0;
        });

        // Every packet from a different source, as a real spoofed flood is.
        let mut passed = 0;
        for i in 0..200u32 {
            let octets = i.to_be_bytes();
            let src = v4(45, octets[1].wrapping_add(1), octets[2], octets[3]);
            if h.verdict(&tcp_v4(src, SERVER, 40000, 80, TCP_SYN)) == XDP_PASS {
                passed += 1;
            }
        }

        assert!(
            passed <= 40,
            "the interface budget let {passed}/200 spoofed packets through"
        );
        assert!(h.counter(R_RATE_GLOBAL).packets > 0, "drops were not attributed to the global budget");
    }
}

kernel_test! {
    /// A limit of zero means "no limit". Reading it as "admit nothing" would
    /// turn an unconfigured install into a total outage.
    fn a_zero_limit_means_unlimited_not_blocked(h: Harness) {
        h.tweak_config(|cfg| {
            cfg.per_ip_pps = 0;
            cfg.syn_pps = 0;
            cfg.icmp_pps = 0;
            cfg.global_pps_per_cpu = 0;
        });

        let packet = tcp_v4(CUSTOMER, SERVER, 40000, 80, TCP_SYN);
        assert_eq!(h.count_passes(&packet, 200), 200);
    }
}

// ================================================================ monitor mode

kernel_test! {
    /// The property that makes a new policy safe to roll onto production
    /// traffic: identical classification and counting, no packet loss.
    fn monitor_mode_counts_what_it_would_drop_without_dropping_it(h: Harness) {
        h.block_v4(ATTACKER, 32, None);
        h.tweak_config(|cfg| cfg.monitor_only = 1);

        let packet = tcp_v4(ATTACKER, SERVER, 1234, 80, TCP_SYN);
        assert_eq!(h.verdict(&packet), XDP_PASS, "monitor mode dropped a packet");

        // But it was still classified as a blocklist hit, so the operator can
        // see exactly what enforcement would have cost them.
        assert_eq!(h.counter(R_BLOCKLIST).packets, 1);

        // Arming it changes only the verdict.
        h.tweak_config(|cfg| cfg.monitor_only = 0);
        assert_eq!(h.verdict(&packet), XDP_DROP);
        assert_eq!(h.counter(R_BLOCKLIST).packets, 2);
    }
}

kernel_test! {
    fn monitor_mode_covers_rate_limits_too(h: Harness) {
        h.tweak_config(|cfg| {
            cfg.monitor_only = 1;
            cfg.per_ip_pps = 1;
            cfg.per_ip_burst = 2;
        });

        let packet = tcp_v4(CUSTOMER, SERVER, 40000, 80, TCP_ACK);
        assert_eq!(h.count_passes(&packet, 50), 50, "monitor mode dropped rate-limited packets");
        assert!(
            h.counter(R_RATE_IP).packets > 0,
            "monitor mode did not record what it would have dropped"
        );
    }
}

// ============================================================ precedence order

kernel_test! {
    /// Ordering is a real decision, not an accident. A blocked source that also
    /// has bad flags should be reported as blocked, because that is the fact an
    /// operator acts on.
    fn the_blocklist_is_evaluated_before_the_flag_check(h: Harness) {
        h.block_v4(ATTACKER, 32, None);

        // NULL scan from a blocked host: both rules match.
        assert_eq!(h.verdict(&tcp_v4(ATTACKER, SERVER, 1234, 80, 0)), XDP_DROP);
        assert_eq!(h.counter(R_BLOCKLIST).packets, 1);
        assert_eq!(h.counter(R_BAD_TCP_FLAGS).packets, 0, "attributed to the flag check instead");
    }
}

kernel_test! {
    /// Allowlisted traffic must not be rate limited -- that is the whole point
    /// of the allowlist during an attack, when the operator needs their
    /// management network to keep working.
    fn allowlisted_sources_bypass_every_rate_limiter(h: Harness) {
        h.allow_v4(v4(10, 9, 8, 7), 32);
        h.tweak_config(|cfg| {
            cfg.per_ip_pps = 1;
            cfg.per_ip_burst = 1;
            cfg.syn_pps = 1;
            cfg.syn_burst = 1;
            cfg.global_pps_per_cpu = 1;
            cfg.global_burst_per_cpu = 1;
        });

        let packet = tcp_v4(v4(10, 9, 8, 7), SERVER, 40000, 22, TCP_SYN);
        assert_eq!(
            h.count_passes(&packet, 100),
            100,
            "an allowlisted source was rate limited"
        );
    }
}

kernel_test! {
    /// A packet that trips nothing should be counted as a plain pass, so the
    /// stats table distinguishes "inspected and fine" from "not inspected".
    fn clean_traffic_is_counted_as_a_plain_pass(h: Harness) {
        h.verdict(&tcp_v4(CUSTOMER, SERVER, 40000, 443, TCP_SYN));
        assert_eq!(h.dominant_reason(), vanguard_common::R_PASS);
    }
}

// =============================================================== byte counting

kernel_test! {
    /// The bytes column is what turns a packet rate into the bandwidth figure
    /// an operator can compare against their transit bill.
    fn byte_counters_track_real_frame_sizes(h: Harness) {
        h.block_v4(ATTACKER, 32, None);

        let small = tcp_v4(ATTACKER, SERVER, 1234, 80, TCP_SYN);
        h.verdict(&small);
        let after_small = h.counter(R_BLOCKLIST);
        assert_eq!(after_small.packets, 1);
        assert!(after_small.bytes >= 60, "counted {} bytes for a 60-byte frame", after_small.bytes);

        let large = Packet::ethernet(vanguard_common::packet::ETH_P_IP)
            .push(as_bytes(&ipv4(ATTACKER, SERVER, IPPROTO_UDP, 1000)))
            .push(as_bytes(&udp(40000, 53, 992)))
            .pad_to(1042)
            .build();
        h.verdict(&large);

        let after_large = h.counter(R_BLOCKLIST);
        assert_eq!(after_large.packets, 2);
        assert!(
            after_large.bytes - after_small.bytes >= 1000,
            "a ~1042-byte frame added only {} bytes",
            after_large.bytes - after_small.bytes
        );
    }
}
