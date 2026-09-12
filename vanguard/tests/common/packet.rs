//! Synthetic packets for the `BPF_PROG_TEST_RUN` suite.
//!
//! These are built from the *same* header structs the data plane parses with,
//! from `vanguard_common::packet`. That is the point: if a field is mislaid or
//! a padding byte appears, the builder and the parser move together and the
//! test keeps passing for the wrong reason -- so `vanguard-common` carries
//! layout assertions of its own, and these builders only have to get the
//! *semantics* right.

#![allow(dead_code)] // Each test binary uses a different subset.

use vanguard_common::packet::*;

/// Views any POD struct as its bytes.
pub fn as_bytes<T: Copy>(value: &T) -> &[u8] {
    // SAFETY: `T` here is always one of the `#[repr(C)]`, integer-only header
    // structs, so every byte of it is initialised.
    unsafe { std::slice::from_raw_parts((value as *const T).cast::<u8>(), size_of::<T>()) }
}

pub const SRC_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
pub const DST_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];

/// A frame under construction.
pub struct Packet {
    pub bytes: Vec<u8>,
}

impl Packet {
    /// Starts an Ethernet frame announcing `ether_type`.
    pub fn ethernet(ether_type: u16) -> Self {
        let eth = EthHdr {
            dst: DST_MAC,
            src: SRC_MAC,
            ether_type: ether_type.to_be_bytes(),
        };
        Self {
            bytes: as_bytes(&eth).to_vec(),
        }
    }

    /// Inserts an 802.1Q tag. The EtherType already written is the tag's own,
    /// and `inner` is what the tag announces.
    pub fn vlan(mut self, vlan_id: u16, inner: u16) -> Self {
        let tag = VlanHdr {
            tci: vlan_id.to_be_bytes(),
            ether_type: inner.to_be_bytes(),
        };
        self.bytes.extend_from_slice(as_bytes(&tag));
        self
    }

    pub fn push(mut self, bytes: &[u8]) -> Self {
        self.bytes.extend_from_slice(bytes);
        self
    }

    /// Pads to `len` bytes. XDP test runs need a plausible frame size, and the
    /// kernel requires at least 14 bytes of input.
    pub fn pad_to(mut self, len: usize) -> Self {
        if self.bytes.len() < len {
            self.bytes.resize(len, 0);
        }
        self
    }

    pub fn build(self) -> Vec<u8> {
        // Below the 60-byte Ethernet minimum a real NIC would not deliver the
        // frame at all, so tests should not depend on shorter ones.
        let mut bytes = self.bytes;
        if bytes.len() < 60 {
            bytes.resize(60, 0);
        }
        bytes
    }
}

/// An IPv4 header. `payload_len` is the L4 length that goes into `tot_len`.
pub fn ipv4(src: [u8; 4], dst: [u8; 4], proto: u8, payload_len: u16) -> Ipv4Hdr {
    Ipv4Hdr {
        vihl: 0x45, // version 4, 5-word header
        tos: 0,
        tot_len: (Ipv4Hdr::LEN as u16 + payload_len).to_be_bytes(),
        id: [0, 1],
        frag_off: [0, 0],
        ttl: 64,
        proto,
        check: [0, 0], // XDP does not verify the L3 checksum, and neither do we
        src,
        dst,
    }
}

/// An IPv4 header describing a fragment.
///
/// `offset` is in units of 8 bytes, as on the wire. `more` sets the MF bit.
pub fn ipv4_fragment(
    src: [u8; 4],
    dst: [u8; 4],
    proto: u8,
    payload_len: u16,
    offset: u16,
    more: bool,
) -> Ipv4Hdr {
    let mut hdr = ipv4(src, dst, proto, payload_len);
    let flags = if more { 0x2000u16 } else { 0 };
    hdr.frag_off = (flags | (offset & 0x1fff)).to_be_bytes();
    hdr
}

pub fn ipv6(src: [u8; 16], dst: [u8; 16], next_hdr: u8, payload_len: u16) -> Ipv6Hdr {
    Ipv6Hdr {
        vtc_flow: [0x60, 0, 0, 0], // version 6
        payload_len: payload_len.to_be_bytes(),
        next_hdr,
        hop_limit: 64,
        src,
        dst,
    }
}

pub fn tcp(src_port: u16, dst_port: u16, flags: u8) -> TcpHdr {
    TcpHdr {
        src_port: src_port.to_be_bytes(),
        dst_port: dst_port.to_be_bytes(),
        seq: [0, 0, 0, 1],
        ack_seq: [0; 4],
        doff_res: 0x50, // 5-word header
        flags,
        window: 1024u16.to_be_bytes(),
        check: [0, 0],
        urg_ptr: [0, 0],
    }
}

pub fn udp(src_port: u16, dst_port: u16, payload_len: u16) -> UdpHdr {
    UdpHdr {
        src_port: src_port.to_be_bytes(),
        dst_port: dst_port.to_be_bytes(),
        len: (UdpHdr::LEN as u16 + payload_len).to_be_bytes(),
        check: [0, 0],
    }
}

pub fn icmp_echo_request() -> IcmpHdr {
    IcmpHdr {
        type_: 8,
        code: 0,
        check: [0, 0],
        rest: [0, 1, 0, 1],
    }
}

// ------------------------------------------------------- whole-packet helpers

/// A complete IPv4 TCP frame.
pub fn tcp_v4(src: [u8; 4], dst: [u8; 4], src_port: u16, dst_port: u16, flags: u8) -> Vec<u8> {
    Packet::ethernet(ETH_P_IP)
        .push(as_bytes(&ipv4(src, dst, IPPROTO_TCP, TcpHdr::LEN as u16)))
        .push(as_bytes(&tcp(src_port, dst_port, flags)))
        .build()
}

/// A complete IPv4 UDP frame with `payload_len` bytes of zero payload.
pub fn udp_v4(
    src: [u8; 4],
    dst: [u8; 4],
    src_port: u16,
    dst_port: u16,
    payload_len: u16,
) -> Vec<u8> {
    Packet::ethernet(ETH_P_IP)
        .push(as_bytes(&ipv4(
            src,
            dst,
            IPPROTO_UDP,
            UdpHdr::LEN as u16 + payload_len,
        )))
        .push(as_bytes(&udp(src_port, dst_port, payload_len)))
        .push(&vec![0u8; payload_len as usize])
        .build()
}

/// A complete IPv4 ICMP echo request.
pub fn icmp_v4(src: [u8; 4], dst: [u8; 4]) -> Vec<u8> {
    Packet::ethernet(ETH_P_IP)
        .push(as_bytes(&ipv4(
            src,
            dst,
            IPPROTO_ICMP,
            IcmpHdr::LEN as u16,
        )))
        .push(as_bytes(&icmp_echo_request()))
        .build()
}

/// A complete IPv6 TCP frame.
pub fn tcp_v6(
    src: [u8; 16],
    dst: [u8; 16],
    src_port: u16,
    dst_port: u16,
    flags: u8,
) -> Vec<u8> {
    Packet::ethernet(ETH_P_IPV6)
        .push(as_bytes(&ipv6(src, dst, IPPROTO_TCP, TcpHdr::LEN as u16)))
        .push(as_bytes(&tcp(src_port, dst_port, flags)))
        .build()
}

/// An ARP frame. Contents past the EtherType do not matter: the data plane must
/// pass anything non-IP without inspecting it.
pub fn arp() -> Vec<u8> {
    Packet::ethernet(ETH_P_ARP).pad_to(42).build()
}

/// Convenience: `10.1.2.3` as bytes.
pub const fn v4(a: u8, b: u8, c: u8, d: u8) -> [u8; 4] {
    [a, b, c, d]
}

/// Builds an IPv6 address from its eight groups.
pub const fn v6(groups: [u16; 8]) -> [u8; 16] {
    let mut out = [0u8; 16];
    let mut i = 0;
    while i < 8 {
        let [hi, lo] = groups[i].to_be_bytes();
        out[i * 2] = hi;
        out[i * 2 + 1] = lo;
        i += 1;
    }
    out
}
