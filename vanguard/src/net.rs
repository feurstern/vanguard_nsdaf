//! CIDR parsing and conversion to LPM trie keys.

use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    str::FromStr,
};

use anyhow::{Context as _, bail};

/// A network prefix, stored already normalised: every bit below `prefix` is
/// zero.
///
/// Normalising at parse time is not cosmetic. The kernel's LPM trie ignores
/// bits past `prefix_len` when *matching* but stores the key verbatim, and
/// deletion requires an exact key match. Without normalisation,
/// `unblock 10.0.0.5/24` would silently fail to remove the entry that
/// `block 10.0.0.0/24` created.
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Cidr {
    V4 { addr: [u8; 4], prefix: u32 },
    V6 { addr: [u8; 16], prefix: u32 },
}

impl Cidr {
    pub fn new(addr: IpAddr, prefix: u32) -> anyhow::Result<Self> {
        match addr {
            IpAddr::V4(v4) => {
                if prefix > 32 {
                    bail!("IPv4 prefix length must be 0-32, got /{prefix}");
                }
                let bits = u32::from(v4) & mask32(prefix);
                Ok(Self::V4 {
                    addr: bits.to_be_bytes(),
                    prefix,
                })
            }
            IpAddr::V6(v6) => {
                if prefix > 128 {
                    bail!("IPv6 prefix length must be 0-128, got /{prefix}");
                }
                let bits = u128::from(v6) & mask128(prefix);
                Ok(Self::V6 {
                    addr: bits.to_be_bytes(),
                    prefix,
                })
            }
        }
    }

    pub const fn prefix(&self) -> u32 {
        match self {
            Self::V4 { prefix, .. } | Self::V6 { prefix, .. } => *prefix,
        }
    }

    pub const fn is_v4(&self) -> bool {
        matches!(self, Self::V4 { .. })
    }

    /// The address as an LPM key payload, in network byte order.
    pub const fn key_v4(&self) -> Option<[u8; 4]> {
        match self {
            Self::V4 { addr, .. } => Some(*addr),
            Self::V6 { .. } => None,
        }
    }

    pub const fn key_v6(&self) -> Option<[u8; 16]> {
        match self {
            Self::V6 { addr, .. } => Some(*addr),
            Self::V4 { .. } => None,
        }
    }

    /// Rebuilds a `Cidr` from the raw pieces the kernel handed back during a
    /// map iteration.
    pub fn from_key_v4(addr: [u8; 4], prefix: u32) -> Self {
        Self::V4 { addr, prefix }
    }

    pub fn from_key_v6(addr: [u8; 16], prefix: u32) -> Self {
        Self::V6 { addr, prefix }
    }

    /// True if this prefix is a single host, which is what the CLI reports for
    /// a bare address.
    pub const fn is_host(&self) -> bool {
        match self {
            Self::V4 { prefix, .. } => *prefix == 32,
            Self::V6 { prefix, .. } => *prefix == 128,
        }
    }
}

impl FromStr for Cidr {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();
        let (addr_part, prefix_part) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };

        let addr: IpAddr = addr_part
            .parse()
            .with_context(|| format!("`{addr_part}` is not an IP address"))?;

        let prefix = match prefix_part {
            Some(p) => p
                .trim()
                .parse::<u32>()
                .with_context(|| format!("`{p}` is not a prefix length"))?,
            // A bare address means that single host.
            None => {
                if addr.is_ipv4() {
                    32
                } else {
                    128
                }
            }
        };

        Self::new(addr, prefix)
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V4 { addr, prefix } => {
                let ip = Ipv4Addr::from(*addr);
                if *prefix == 32 {
                    write!(f, "{ip}")
                } else {
                    write!(f, "{ip}/{prefix}")
                }
            }
            Self::V6 { addr, prefix } => {
                let ip = Ipv6Addr::from(*addr);
                if *prefix == 128 {
                    write!(f, "{ip}")
                } else {
                    write!(f, "{ip}/{prefix}")
                }
            }
        }
    }
}

/// A prefix mask, guarding against the shift-by-width that `u32::MAX << 32`
/// would be.
const fn mask32(prefix: u32) -> u32 {
    if prefix == 0 {
        0
    } else if prefix >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - prefix)
    }
}

const fn mask128(prefix: u32) -> u128 {
    if prefix == 0 {
        0
    } else if prefix >= 128 {
        u128::MAX
    } else {
        u128::MAX << (128 - prefix)
    }
}

/// Renders the source or destination of a [`vanguard_common::DropEvent`], where
/// an IPv4 address occupies the first four bytes of a 16-byte field.
pub fn format_event_addr(family: u8, raw: [u8; 16]) -> String {
    if family == vanguard_common::FAMILY_V4 {
        Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3]).to_string()
    } else {
        Ipv6Addr::from(raw).to_string()
    }
}

/// Human-readable IP protocol name, for display only.
pub fn proto_name(proto: u8) -> String {
    use vanguard_common::packet::{IPPROTO_ICMP, IPPROTO_ICMPV6, IPPROTO_TCP, IPPROTO_UDP};
    match proto {
        IPPROTO_ICMP => "icmp".to_string(),
        IPPROTO_TCP => "tcp".to_string(),
        IPPROTO_UDP => "udp".to_string(),
        IPPROTO_ICMPV6 => "icmp6".to_string(),
        other => format!("proto{other}"),
    }
}

/// Parses the protocol name accepted by port rules on the command line and in
/// the config file.
pub fn parse_proto(name: &str) -> anyhow::Result<u8> {
    use vanguard_common::packet::{IPPROTO_TCP, IPPROTO_UDP};
    match name.trim().to_ascii_lowercase().as_str() {
        "tcp" => Ok(IPPROTO_TCP),
        "udp" => Ok(IPPROTO_UDP),
        other => bail!("port rules only apply to `tcp` or `udp`, got `{other}`"),
    }
}

/// Renders the TCP flag byte the way `tcpdump` does, for drop events.
pub fn format_tcp_flags(flags: u8) -> String {
    use vanguard_common::packet::*;
    if flags == 0 {
        return "-".to_string();
    }
    let mut out = String::new();
    for (bit, name) in [
        (TCP_SYN, "S"),
        (TCP_ACK, "A"),
        (TCP_FIN, "F"),
        (TCP_RST, "R"),
        (TCP_PSH, "P"),
        (TCP_URG, "U"),
        (TCP_ECE, "E"),
        (TCP_CWR, "C"),
    ] {
        if flags & bit != 0 {
            out.push_str(name);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bare_address_becomes_a_host_prefix() {
        let c: Cidr = "203.0.113.7".parse().unwrap();
        assert_eq!(c.prefix(), 32);
        assert!(c.is_host());
        assert_eq!(c.key_v4(), Some([203, 0, 113, 7]));
        assert_eq!(c.to_string(), "203.0.113.7");

        let c: Cidr = "2001:db8::1".parse().unwrap();
        assert_eq!(c.prefix(), 128);
        assert!(c.is_host());
    }

    /// The property that makes `unblock` work: any address inside a prefix
    /// parses to the same key as the network address itself.
    #[test]
    fn host_bits_are_masked_off() {
        let network: Cidr = "10.1.2.0/24".parse().unwrap();
        let inside: Cidr = "10.1.2.200/24".parse().unwrap();
        assert_eq!(network, inside);
        assert_eq!(inside.key_v4(), Some([10, 1, 2, 0]));
        assert_eq!(inside.to_string(), "10.1.2.0/24");

        let v6n: Cidr = "2001:db8:abcd::/48".parse().unwrap();
        let v6i: Cidr = "2001:db8:abcd:1234::99/48".parse().unwrap();
        assert_eq!(v6n, v6i);
    }

    #[test]
    fn edge_prefixes_do_not_overflow_the_shift() {
        // /0 must mask everything away rather than shifting by the full width.
        let all: Cidr = "1.2.3.4/0".parse().unwrap();
        assert_eq!(all.key_v4(), Some([0, 0, 0, 0]));

        let all6: Cidr = "2001:db8::1/0".parse().unwrap();
        assert_eq!(all6.key_v6(), Some([0; 16]));

        // /32 and /128 must keep every bit.
        let host: Cidr = "1.2.3.4/32".parse().unwrap();
        assert_eq!(host.key_v4(), Some([1, 2, 3, 4]));
    }

    #[test]
    fn odd_prefix_lengths_split_a_byte_correctly() {
        // /12 keeps the top four bits of the second octet: 0x1f & 0xf0 = 0x10.
        let c: Cidr = "172.31.255.255/12".parse().unwrap();
        assert_eq!(c.key_v4(), Some([172, 16, 0, 0]));
        assert_eq!(c.to_string(), "172.16.0.0/12");
    }

    #[test]
    fn out_of_range_and_malformed_input_is_rejected() {
        assert!("10.0.0.0/33".parse::<Cidr>().is_err());
        assert!("2001:db8::/129".parse::<Cidr>().is_err());
        assert!("not-an-ip".parse::<Cidr>().is_err());
        assert!("10.0.0.0/".parse::<Cidr>().is_err());
        assert!("10.0.0.0/abc".parse::<Cidr>().is_err());
        assert!("".parse::<Cidr>().is_err());
    }

    #[test]
    fn families_do_not_leak_into_each_other() {
        let v4: Cidr = "10.0.0.1".parse().unwrap();
        assert!(v4.is_v4());
        assert!(v4.key_v6().is_none());

        let v6: Cidr = "2001:db8::1".parse().unwrap();
        assert!(!v6.is_v4());
        assert!(v6.key_v4().is_none());
    }

    #[test]
    fn protocol_names_round_trip() {
        assert_eq!(parse_proto("TCP").unwrap(), 6);
        assert_eq!(parse_proto(" udp ").unwrap(), 17);
        assert!(parse_proto("sctp").is_err());
        assert_eq!(proto_name(6), "tcp");
        assert_eq!(proto_name(99), "proto99");
    }

    #[test]
    fn tcp_flags_render_like_tcpdump() {
        use vanguard_common::packet::*;
        assert_eq!(format_tcp_flags(0), "-");
        assert_eq!(format_tcp_flags(TCP_SYN), "S");
        assert_eq!(format_tcp_flags(TCP_SYN | TCP_ACK), "SA");
        assert_eq!(format_tcp_flags(TCP_FIN | TCP_PSH | TCP_URG), "FPU");
    }

    #[test]
    fn event_addresses_render_per_family() {
        let mut raw = [0u8; 16];
        raw[..4].copy_from_slice(&[192, 0, 2, 33]);
        assert_eq!(
            format_event_addr(vanguard_common::FAMILY_V4, raw),
            "192.0.2.33"
        );

        let v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets();
        assert_eq!(
            format_event_addr(vanguard_common::FAMILY_V6, v6),
            "2001:db8::1"
        );
    }
}
