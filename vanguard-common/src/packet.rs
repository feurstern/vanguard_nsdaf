//! Minimal, explicitly-laid-out packet headers.
//!
//! Every multi-byte field is a `[u8; N]` in network byte order. That buys two
//! things which matter a great deal here:
//!
//! * **Alignment 1.** XDP hands us a raw pointer into the NIC's receive buffer
//!   at an arbitrary offset. A struct containing `u16`/`u32` would have an
//!   alignment the packet cannot promise; byte arrays never do.
//! * **One definition, two users.** The data plane parses packets with these
//!   structs and the test harness *builds* packets with them, so a layout
//!   mistake cannot hide behind a hand-written test fixture that repeats it.

// ------------------------------------------------------------------ EtherType

pub const ETH_P_IP: u16 = 0x0800;
pub const ETH_P_ARP: u16 = 0x0806;
pub const ETH_P_IPV6: u16 = 0x86dd;
pub const ETH_P_8021Q: u16 = 0x8100;
pub const ETH_P_8021AD: u16 = 0x88a8;

// ---------------------------------------------------------------- IP protocol

pub const IPPROTO_ICMP: u8 = 1;
pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;
pub const IPPROTO_ICMPV6: u8 = 58;

// ------------------------------------------------------------------ TCP flags

pub const TCP_FIN: u8 = 0x01;
pub const TCP_SYN: u8 = 0x02;
pub const TCP_RST: u8 = 0x04;
pub const TCP_PSH: u8 = 0x08;
pub const TCP_ACK: u8 = 0x10;
pub const TCP_URG: u8 = 0x20;
pub const TCP_ECE: u8 = 0x40;
pub const TCP_CWR: u8 = 0x80;

/// The six classic flag bits, excluding ECE/CWR which are congestion signals
/// rather than connection state and must not participate in scan detection.
pub const TCP_FLAG_BITS: u8 = TCP_FIN | TCP_SYN | TCP_RST | TCP_PSH | TCP_ACK | TCP_URG;

// -------------------------------------------------------------------- headers

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct EthHdr {
    pub dst: [u8; 6],
    pub src: [u8; 6],
    pub ether_type: [u8; 2],
}

impl EthHdr {
    pub const LEN: usize = size_of::<Self>();

    #[inline(always)]
    pub const fn ether_type(&self) -> u16 {
        u16::from_be_bytes(self.ether_type)
    }
}

/// The 802.1Q tag that *follows* the EtherType which announced it: two bytes of
/// tag control information, then the EtherType of the next layer.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct VlanHdr {
    pub tci: [u8; 2],
    pub ether_type: [u8; 2],
}

impl VlanHdr {
    pub const LEN: usize = size_of::<Self>();

    #[inline(always)]
    pub const fn ether_type(&self) -> u16 {
        u16::from_be_bytes(self.ether_type)
    }

    #[inline(always)]
    pub const fn vlan_id(&self) -> u16 {
        u16::from_be_bytes(self.tci) & 0x0fff
    }
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct Ipv4Hdr {
    /// Version in the high nibble, header length (in 32-bit words) in the low.
    pub vihl: u8,
    pub tos: u8,
    pub tot_len: [u8; 2],
    pub id: [u8; 2],
    /// Three flag bits then a 13-bit fragment offset.
    pub frag_off: [u8; 2],
    pub ttl: u8,
    pub proto: u8,
    pub check: [u8; 2],
    pub src: [u8; 4],
    pub dst: [u8; 4],
}

impl Ipv4Hdr {
    pub const LEN: usize = size_of::<Self>();

    #[inline(always)]
    pub const fn version(&self) -> u8 {
        self.vihl >> 4
    }

    /// Header length in bytes, including options.
    #[inline(always)]
    pub const fn ihl_bytes(&self) -> usize {
        ((self.vihl & 0x0f) as usize) * 4
    }

    #[inline(always)]
    pub const fn total_len(&self) -> u16 {
        u16::from_be_bytes(self.tot_len)
    }

    #[inline(always)]
    pub const fn frag_offset(&self) -> u16 {
        u16::from_be_bytes(self.frag_off) & 0x1fff
    }

    #[inline(always)]
    pub const fn more_fragments(&self) -> bool {
        u16::from_be_bytes(self.frag_off) & 0x2000 != 0
    }

    /// True for any datagram that is part of a fragment train, first one
    /// included. Only the first fragment carries L4 ports, so the rest cannot
    /// be classified by port at all.
    #[inline(always)]
    pub const fn is_fragment(&self) -> bool {
        self.more_fragments() || self.frag_offset() != 0
    }

    /// True for fragments that carry no L4 header.
    #[inline(always)]
    pub const fn is_later_fragment(&self) -> bool {
        self.frag_offset() != 0
    }
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct Ipv6Hdr {
    /// Version, traffic class and flow label, packed.
    pub vtc_flow: [u8; 4],
    pub payload_len: [u8; 2],
    pub next_hdr: u8,
    pub hop_limit: u8,
    pub src: [u8; 16],
    pub dst: [u8; 16],
}

impl Ipv6Hdr {
    pub const LEN: usize = size_of::<Self>();

    #[inline(always)]
    pub const fn version(&self) -> u8 {
        self.vtc_flow[0] >> 4
    }

    #[inline(always)]
    pub const fn payload_len(&self) -> u16 {
        u16::from_be_bytes(self.payload_len)
    }
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct TcpHdr {
    pub src_port: [u8; 2],
    pub dst_port: [u8; 2],
    pub seq: [u8; 4],
    pub ack_seq: [u8; 4],
    /// Data offset in the high nibble, reserved bits in the low.
    pub doff_res: u8,
    /// CWR ECE URG ACK PSH RST SYN FIN, high bit first.
    pub flags: u8,
    pub window: [u8; 2],
    pub check: [u8; 2],
    pub urg_ptr: [u8; 2],
}

impl TcpHdr {
    pub const LEN: usize = size_of::<Self>();

    #[inline(always)]
    pub const fn src_port(&self) -> u16 {
        u16::from_be_bytes(self.src_port)
    }

    #[inline(always)]
    pub const fn dst_port(&self) -> u16 {
        u16::from_be_bytes(self.dst_port)
    }

    #[inline(always)]
    pub const fn data_offset_bytes(&self) -> usize {
        ((self.doff_res >> 4) as usize) * 4
    }
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct UdpHdr {
    pub src_port: [u8; 2],
    pub dst_port: [u8; 2],
    pub len: [u8; 2],
    pub check: [u8; 2],
}

impl UdpHdr {
    pub const LEN: usize = size_of::<Self>();

    #[inline(always)]
    pub const fn src_port(&self) -> u16 {
        u16::from_be_bytes(self.src_port)
    }

    #[inline(always)]
    pub const fn dst_port(&self) -> u16 {
        u16::from_be_bytes(self.dst_port)
    }

    /// The length field, which covers the UDP header itself.
    ///
    /// Named `total_len` rather than `len` to match [`Ipv4Hdr::total_len`] and
    /// because a bare `len` on a wire header reads as "size of this struct",
    /// which it is not.
    #[inline(always)]
    pub const fn total_len(&self) -> u16 {
        u16::from_be_bytes(self.len)
    }
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct IcmpHdr {
    pub type_: u8,
    pub code: u8,
    pub check: [u8; 2],
    pub rest: [u8; 4],
}

impl IcmpHdr {
    pub const LEN: usize = size_of::<Self>();
}

// ---------------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use super::*;

    /// The wire formats are fixed by RFC; if a field ever grows or a padding
    /// byte sneaks in, every offset in the data plane shifts silently.
    #[test]
    fn header_sizes_match_the_wire() {
        assert_eq!(EthHdr::LEN, 14);
        assert_eq!(VlanHdr::LEN, 4);
        assert_eq!(Ipv4Hdr::LEN, 20);
        assert_eq!(Ipv6Hdr::LEN, 40);
        assert_eq!(TcpHdr::LEN, 20);
        assert_eq!(UdpHdr::LEN, 8);
        assert_eq!(IcmpHdr::LEN, 8);
    }

    /// Byte-array fields keep alignment at 1, which is what lets the data plane
    /// read a header straight out of an arbitrarily-offset NIC buffer.
    #[test]
    fn headers_are_byte_aligned() {
        assert_eq!(align_of::<EthHdr>(), 1);
        assert_eq!(align_of::<Ipv4Hdr>(), 1);
        assert_eq!(align_of::<Ipv6Hdr>(), 1);
        assert_eq!(align_of::<TcpHdr>(), 1);
        assert_eq!(align_of::<UdpHdr>(), 1);
    }

    #[test]
    fn ipv4_bitfields_decode() {
        let mut hdr = Ipv4Hdr {
            vihl: 0x45,
            ..Default::default()
        };
        assert_eq!(hdr.version(), 4);
        assert_eq!(hdr.ihl_bytes(), 20);

        // A header carrying 12 bytes of options: IHL = 8 words.
        hdr.vihl = 0x48;
        assert_eq!(hdr.ihl_bytes(), 32);

        // Fragment offset 185 (1480 bytes / 8) with "more fragments" set.
        hdr.frag_off = (0x2000u16 | 185).to_be_bytes();
        assert!(hdr.more_fragments());
        assert_eq!(hdr.frag_offset(), 185);
        assert!(hdr.is_fragment());
        assert!(hdr.is_later_fragment());

        // "Don't fragment" alone is an ordinary unfragmented packet.
        hdr.frag_off = 0x4000u16.to_be_bytes();
        assert!(!hdr.is_fragment());
        assert!(!hdr.is_later_fragment());
    }

    #[test]
    fn vlan_id_masks_off_pcp_and_dei() {
        // Priority 5, DEI clear, VLAN 100.
        let hdr = VlanHdr {
            tci: (0xa000u16 | 100).to_be_bytes(),
            ether_type: ETH_P_IP.to_be_bytes(),
        };
        assert_eq!(hdr.vlan_id(), 100);
        assert_eq!(hdr.ether_type(), ETH_P_IP);
    }
}
