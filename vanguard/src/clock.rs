//! The one clock both halves of the system must agree on.

/// Reads `CLOCK_MONOTONIC` in nanoseconds.
///
/// This must be exactly the clock `bpf_ktime_get_ns()` reads, because block
/// expiry deadlines computed here are compared against it in the data plane. It
/// is deliberately *not* `bpf_ktime_get_boot_ns` (`CLOCK_BOOTTIME`): the two
/// diverge across a suspend, and a mismatch would make every temporary block
/// either expire instantly or never.
///
/// `std::time::Instant` wraps the same clock but refuses to expose the raw
/// value, so this goes through `clock_gettime` directly.
pub fn monotonic_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid, correctly-sized, exclusively-borrowed timespec.
    // CLOCK_MONOTONIC is always available on Linux, so this cannot fail for any
    // reason we could act on.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    debug_assert_eq!(rc, 0, "clock_gettime(CLOCK_MONOTONIC) failed");

    (ts.tv_sec as u64) * 1_000_000_000 + (ts.tv_nsec as u64)
}

/// Formats a nanosecond duration the way an operator reads it.
pub fn format_duration_ns(ns: u64) -> String {
    let secs = ns / 1_000_000_000;
    if secs < 60 {
        return format!("{secs}s");
    }
    let mins = secs / 60;
    if mins < 60 {
        return format!("{}m{}s", mins, secs % 60);
    }
    let hours = mins / 60;
    if hours < 24 {
        return format!("{}h{}m", hours, mins % 60);
    }
    format!("{}d{}h", hours / 24, hours % 24)
}

/// Parses a duration in the shorthand the CLI accepts: `30s`, `10m`, `4h`,
/// `7d`, or a bare number of seconds.
pub fn parse_duration(s: &str) -> anyhow::Result<std::time::Duration> {
    use anyhow::{Context as _, bail};

    let s = s.trim();
    if s.is_empty() {
        bail!("empty duration");
    }

    let (digits, multiplier) = match s.as_bytes()[s.len() - 1] {
        b's' => (&s[..s.len() - 1], 1u64),
        b'm' => (&s[..s.len() - 1], 60),
        b'h' => (&s[..s.len() - 1], 3600),
        b'd' => (&s[..s.len() - 1], 86400),
        b'0'..=b'9' => (s, 1),
        other => bail!(
            "unknown duration unit `{}`; use s, m, h or d",
            other as char
        ),
    };

    let value: u64 = digits
        .parse()
        .with_context(|| format!("`{digits}` is not a number"))?;
    if value == 0 {
        bail!("duration must be greater than zero");
    }

    value
        .checked_mul(multiplier)
        .map(std::time::Duration::from_secs)
        .context("duration overflows")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn monotonic_clock_moves_forward_and_never_back() {
        let a = monotonic_ns();
        let b = monotonic_ns();
        assert!(b >= a, "monotonic clock went backwards: {a} then {b}");
        assert!(a > 0, "monotonic clock read zero");
    }

    #[test]
    fn durations_parse_with_and_without_units() {
        assert_eq!(parse_duration("45").unwrap().as_secs(), 45);
        assert_eq!(parse_duration("30s").unwrap().as_secs(), 30);
        assert_eq!(parse_duration("10m").unwrap().as_secs(), 600);
        assert_eq!(parse_duration("2h").unwrap().as_secs(), 7200);
        assert_eq!(parse_duration("7d").unwrap().as_secs(), 604_800);
        assert_eq!(parse_duration(" 5m ").unwrap().as_secs(), 300);
    }

    #[test]
    fn bad_durations_are_rejected_rather_than_guessed() {
        assert!(parse_duration("").is_err());
        assert!(parse_duration("10x").is_err());
        assert!(parse_duration("abc").is_err());
        // Zero would mean "block until the clock passes now", i.e. immediately
        // expired -- almost certainly not what the operator meant.
        assert!(parse_duration("0").is_err());
        assert!(parse_duration("0m").is_err());
    }

    #[test]
    fn durations_render_at_a_sensible_scale() {
        assert_eq!(format_duration_ns(5_000_000_000), "5s");
        assert_eq!(format_duration_ns(90_000_000_000), "1m30s");
        assert_eq!(format_duration_ns(3_700_000_000_000), "1h1m");
        assert_eq!(format_duration_ns(90_000 * 1_000_000_000), "1d1h");
    }
}
