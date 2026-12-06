//! Draining the drop-event ring buffer.

use std::{
    os::fd::{AsRawFd as _, BorrowedFd},
    time::Duration,
};

use aya::maps::{MapData, RingBuf};
use vanguard_common::{DropEvent, reason_name};

use crate::{
    maps::parse_event,
    net::{format_event_addr, format_tcp_flags, proto_name},
};

/// Waits until the ring buffer has data or `timeout` elapses.
///
/// A `poll` rather than a sleep-and-check loop: under attack the ring fills in
/// microseconds and a fixed sleep would either burn a core spinning or let the
/// ring overflow and lose records. Returns `true` if the fd is readable.
pub fn wait_readable(fd: BorrowedFd<'_>, timeout: Duration) -> std::io::Result<bool> {
    let mut pollfd = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };

    let timeout_ms = i32::try_from(timeout.as_millis()).unwrap_or(i32::MAX);

    // SAFETY: a single valid pollfd, count 1, matching the pointer we pass.
    let rc = unsafe { libc::poll(&mut pollfd, 1, timeout_ms) };
    match rc {
        // Timed out with nothing to read.
        0 => Ok(false),
        n if n > 0 => Ok(pollfd.revents & libc::POLLIN != 0),
        _ => {
            let err = std::io::Error::last_os_error();
            // A signal arriving mid-poll is how Ctrl-C reaches us; it is the
            // normal shutdown path, not a failure.
            if err.kind() == std::io::ErrorKind::Interrupted {
                Ok(false)
            } else {
                Err(err)
            }
        }
    }
}

/// Pulls every record currently in the ring, up to `limit`.
///
/// The cap exists because the data plane can fill the ring faster than user
/// space can format lines. Without it a single drain call under a full flood
/// would never return and the stats loop would stop reporting -- exactly when an
/// operator most needs it to.
pub fn drain(ring: &mut RingBuf<MapData>, limit: usize) -> Vec<DropEvent> {
    let mut events = Vec::new();
    while events.len() < limit {
        match ring.next() {
            Some(item) => match parse_event(&item) {
                Some(event) => events.push(event),
                // A record of the wrong size means the pinned map belongs to
                // another build. Skip it rather than misreading it.
                None => continue,
            },
            None => break,
        }
    }
    events
}

/// Throws away whatever is already in the ring, and says how much.
///
/// A ring buffer has one consumer position, so a reader that starts late
/// inherits the backlog: under a flood that is a full ring of events from
/// before the command was typed, which would scroll past looking like live
/// traffic. The cap is about twice the ring's capacity in minimum-size
/// records, so a ring being refilled as fast as it is drained cannot keep this
/// looping for ever.
pub fn discard_backlog(ring: &mut RingBuf<MapData>) -> usize {
    let mut discarded = 0usize;
    while discarded < 32768 {
        match ring.next() {
            Some(_) => discarded += 1,
            None => break,
        }
    }
    discarded
}

/// One event as a single log line.
pub fn format_event(event: &DropEvent) -> String {
    let src = format_event_addr(event.family, event.src);
    let dst = format_event_addr(event.family, event.dst);
    let proto = proto_name(event.proto);

    let endpoint = |addr: &str, port: u16| -> String {
        if port == 0 {
            addr.to_string()
        } else if event.family == vanguard_common::FAMILY_V6 {
            format!("[{addr}]:{port}")
        } else {
            format!("{addr}:{port}")
        }
    };

    let flags = if event.proto == vanguard_common::packet::IPPROTO_TCP {
        format!(" flags={}", format_tcp_flags(event.tcp_flags))
    } else {
        String::new()
    };

    format!(
        "{:<22} {:<6} {:>22} -> {:<22} {:>5}B{}",
        reason_name(u32::from(event.reason)),
        proto,
        endpoint(&src, event.src_port),
        endpoint(&dst, event.dst_port),
        event.pkt_len,
        flags,
    )
}

/// Header for the event stream.
pub fn event_header() -> String {
    format!(
        "{:<22} {:<6} {:>22}    {:<22} {:>6}\n{}",
        "reason",
        "proto",
        "source",
        "destination",
        "size",
        "-".repeat(90)
    )
}

/// Counts events by reason, for a summary at the end of a capture.
pub fn summarise(events: &[DropEvent]) -> Vec<(u32, usize)> {
    let mut counts = std::collections::BTreeMap::<u32, usize>::new();
    for event in events {
        *counts.entry(u32::from(event.reason)).or_default() += 1;
    }
    counts.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use vanguard_common::{
        FAMILY_V4, FAMILY_V6, R_BAD_TCP_FLAGS, R_RATE_SYN,
        packet::{IPPROTO_TCP, IPPROTO_UDP, TCP_FIN, TCP_PSH, TCP_SYN, TCP_URG},
    };

    fn v4_event(reason: u32, proto: u8, dst_port: u16, flags: u8) -> DropEvent {
        let mut src = [0u8; 16];
        src[..4].copy_from_slice(&[198, 51, 100, 23]);
        let mut dst = [0u8; 16];
        dst[..4].copy_from_slice(&[203, 0, 113, 9]);
        DropEvent {
            ts_ns: 42,
            src,
            dst,
            src_port: 54321,
            dst_port,
            pkt_len: 64,
            reason: reason as u16,
            family: FAMILY_V4,
            proto,
            tcp_flags: flags,
            _pad: 0,
        }
    }

    #[test]
    fn a_tcp_event_names_the_reason_the_flags_and_both_endpoints() {
        let line = format_event(&v4_event(R_RATE_SYN, IPPROTO_TCP, 443, TCP_SYN));
        assert!(line.contains("drop:rate-syn"), "{line}");
        assert!(line.contains("198.51.100.23:54321"), "{line}");
        assert!(line.contains("203.0.113.9:443"), "{line}");
        assert!(line.contains("tcp"), "{line}");
        assert!(line.contains("flags=S"), "{line}");
    }

    #[test]
    fn flags_are_omitted_for_non_tcp() {
        let line = format_event(&v4_event(R_RATE_SYN, IPPROTO_UDP, 53, 0));
        assert!(!line.contains("flags="), "{line}");
        assert!(line.contains("udp"), "{line}");
    }

    #[test]
    fn a_scan_signature_is_legible_in_the_log_line() {
        let line = format_event(&v4_event(
            R_BAD_TCP_FLAGS,
            IPPROTO_TCP,
            22,
            TCP_FIN | TCP_PSH | TCP_URG,
        ));
        assert!(line.contains("drop:tcp-flags"), "{line}");
        assert!(line.contains("flags=FPU"), "{line}");
    }

    /// `2001:db8::1:443` would be unparseable; the brackets are not optional.
    #[test]
    fn ipv6_endpoints_are_bracketed() {
        let mut event = v4_event(R_RATE_SYN, IPPROTO_TCP, 443, TCP_SYN);
        event.family = FAMILY_V6;
        event.src = std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets();
        event.dst = std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2).octets();

        let line = format_event(&event);
        assert!(line.contains("[2001:db8::1]:54321"), "{line}");
        assert!(line.contains("[2001:db8::2]:443"), "{line}");
    }

    /// Later IP fragments and non-port protocols have no port, and printing
    /// `:0` would suggest a real one.
    #[test]
    fn a_zero_port_is_left_off() {
        // GRE has no ports at all, so neither endpoint should grow one.
        let mut event = v4_event(R_RATE_SYN, 47, 0, 0);
        event.src_port = 0;

        let line = format_event(&event);
        assert!(line.contains("198.51.100.23"), "{line}");
        assert!(line.contains("203.0.113.9"), "{line}");
        assert!(!line.contains(":0"), "invented a port 0: {line}");
        assert!(line.contains("proto47"), "{line}");
    }

    #[test]
    fn a_summary_counts_by_reason_in_order() {
        let events = vec![
            v4_event(R_RATE_SYN, IPPROTO_TCP, 443, TCP_SYN),
            v4_event(R_BAD_TCP_FLAGS, IPPROTO_TCP, 22, 0),
            v4_event(R_RATE_SYN, IPPROTO_TCP, 443, TCP_SYN),
        ];
        assert_eq!(
            summarise(&events),
            vec![(R_RATE_SYN, 2), (R_BAD_TCP_FLAGS, 1)]
        );
        assert!(summarise(&[]).is_empty());
    }

    #[test]
    fn the_header_lines_up_with_the_rows() {
        let header = event_header();
        assert!(header.contains("reason"));
        assert!(header.contains("source"));
        assert!(header.contains("destination"));
    }
}
