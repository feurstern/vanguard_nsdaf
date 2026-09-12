//! Reading and rendering the per-CPU counters.
//!
//! This module is the deliverable of the proof of concept. The claim being
//! tested is "the CPU stays flat while millions of packets per second are
//! discarded", and the number that demonstrates it is the drop rate reported
//! here next to the host's own CPU figures.

use std::{fmt::Write as _, time::Duration};

use anyhow::Context as _;
use vanguard_common::{Counters, REASON_COUNT, reason_is_drop, reason_name};

use crate::maps::PinnedMaps;

/// Counters summed across every CPU, at one instant.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Snapshot {
    pub per_reason: Vec<Counters>,
}

impl Snapshot {
    pub fn read(pinned: &PinnedMaps) -> anyhow::Result<Self> {
        let map = pinned.stats()?;
        let mut per_reason = Vec::with_capacity(REASON_COUNT as usize);

        for reason in 0..REASON_COUNT {
            let values = map
                .get(&reason, 0)
                .with_context(|| format!("cannot read stats slot {reason}"))?;
            // Per-CPU maps hand back one value per CPU; the data plane never
            // needed a lock to write them, and summing here is where they
            // become a single number.
            let total = values.iter().fold(Counters::default(), |mut acc, v| {
                acc.packets = acc.packets.saturating_add(v.packets);
                acc.bytes = acc.bytes.saturating_add(v.bytes);
                acc
            });
            per_reason.push(total);
        }

        Ok(Self { per_reason })
    }

    pub fn get(&self, reason: u32) -> Counters {
        self.per_reason
            .get(reason as usize)
            .copied()
            .unwrap_or_default()
    }

    pub fn total_passed(&self) -> Counters {
        self.sum(|r| !reason_is_drop(r))
    }

    pub fn total_dropped(&self) -> Counters {
        self.sum(reason_is_drop)
    }

    fn sum(&self, mut predicate: impl FnMut(u32) -> bool) -> Counters {
        let mut acc = Counters::default();
        for reason in 0..REASON_COUNT {
            if predicate(reason) {
                let c = self.get(reason);
                acc.packets = acc.packets.saturating_add(c.packets);
                acc.bytes = acc.bytes.saturating_add(c.bytes);
            }
        }
        acc
    }

    /// Difference between two snapshots.
    ///
    /// Saturating rather than wrapping: the counters are reset when the pin
    /// directory is recreated, and a negative delta should read as zero rather
    /// than as 18 quintillion packets per second.
    pub fn delta(&self, earlier: &Self) -> Self {
        let per_reason = (0..REASON_COUNT)
            .map(|reason| {
                let now = self.get(reason);
                let then = earlier.get(reason);
                Counters {
                    packets: now.packets.saturating_sub(then.packets),
                    bytes: now.bytes.saturating_sub(then.bytes),
                }
            })
            .collect();
        Self { per_reason }
    }

    pub fn is_empty(&self) -> bool {
        self.per_reason.iter().all(|c| c.packets == 0)
    }
}

/// Formats a rate table for one interval.
///
/// `monitor_only` changes the wording rather than the numbers: in that mode the
/// data plane classifies and counts exactly as it would when enforcing, then
/// passes the packet. Labelling those counts "dropped" would be a lie an
/// operator might act on.
pub fn render_rates(delta: &Snapshot, elapsed: Duration, monitor_only: bool) -> String {
    let secs = elapsed.as_secs_f64().max(0.001);
    let mut out = String::new();

    let verb = if monitor_only { "would drop" } else { "dropped" };
    let passed = delta.total_passed();
    let dropped = delta.total_dropped();
    let total = passed.packets + dropped.packets;

    let _ = writeln!(
        out,
        "{:<22} {:>14} {:>14} {:>12}",
        "reason", "packets/s", "bits/s", "share"
    );
    let _ = writeln!(out, "{}", "-".repeat(66));

    for reason in 0..REASON_COUNT {
        let c = delta.get(reason);
        if c.packets == 0 {
            continue;
        }
        let share = if total > 0 {
            (c.packets as f64 / total as f64) * 100.0
        } else {
            0.0
        };
        let _ = writeln!(
            out,
            "{:<22} {:>14} {:>14} {:>11.1}%",
            reason_name(reason),
            human_count(c.packets as f64 / secs),
            human_count((c.bytes as f64 * 8.0) / secs),
            share,
        );
    }

    let _ = writeln!(out, "{}", "-".repeat(66));
    let _ = writeln!(
        out,
        "{:<22} {:>14} {:>14}",
        "passed",
        human_count(passed.packets as f64 / secs),
        human_count((passed.bytes as f64 * 8.0) / secs),
    );
    let _ = writeln!(
        out,
        "{:<22} {:>14} {:>14}",
        verb,
        human_count(dropped.packets as f64 / secs),
        human_count((dropped.bytes as f64 * 8.0) / secs),
    );

    if total == 0 {
        let _ = writeln!(out, "\n(no traffic seen in the last {secs:.0}s)");
    }

    out
}

/// Cumulative totals since the maps were created.
pub fn render_totals(snapshot: &Snapshot, monitor_only: bool) -> String {
    let mut out = String::new();
    let verb = if monitor_only {
        "would have dropped"
    } else {
        "dropped"
    };

    let _ = writeln!(
        out,
        "{:<22} {:>16} {:>14}  meaning",
        "reason", "packets", "bytes"
    );
    let _ = writeln!(out, "{}", "-".repeat(110));

    for reason in 0..REASON_COUNT {
        let c = snapshot.get(reason);
        let _ = writeln!(
            out,
            "{:<22} {:>16} {:>14}  {}",
            reason_name(reason),
            group_digits(c.packets),
            human_count(c.bytes as f64),
            vanguard_common::reason_explanation(reason),
        );
    }

    let passed = snapshot.total_passed();
    let dropped = snapshot.total_dropped();
    let _ = writeln!(out, "{}", "-".repeat(110));
    let _ = writeln!(
        out,
        "{:<22} {:>16} {:>14}",
        "total passed",
        group_digits(passed.packets),
        human_count(passed.bytes as f64)
    );
    let _ = writeln!(
        out,
        "{:<22} {:>16} {:>14}",
        format!("total {verb}"),
        group_digits(dropped.packets),
        human_count(dropped.bytes as f64)
    );

    out
}

/// SI-suffixed count, for rates that span six orders of magnitude between
/// "idle" and "under attack".
pub fn human_count(v: f64) -> String {
    const UNITS: [&str; 6] = ["", "K", "M", "G", "T", "P"];
    let mut value = v;
    let mut unit = 0;
    while value >= 1000.0 && unit < UNITS.len() - 1 {
        value /= 1000.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{value:.0}")
    } else {
        format!("{value:.2}{}", UNITS[unit])
    }
}

/// Thousands separators, because a raw 14-digit packet count is unreadable.
pub fn group_digits(v: u64) -> String {
    let digits = v.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, ch) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use vanguard_common::{R_BLOCKLIST, R_PASS, R_RATE_GLOBAL, R_RATE_SYN};

    fn snapshot(entries: &[(u32, u64, u64)]) -> Snapshot {
        let mut per_reason = vec![Counters::default(); REASON_COUNT as usize];
        for &(reason, packets, bytes) in entries {
            per_reason[reason as usize] = Counters { packets, bytes };
        }
        Snapshot { per_reason }
    }

    #[test]
    fn pass_and_drop_totals_partition_the_counters() {
        let s = snapshot(&[
            (R_PASS, 1000, 64_000),
            (R_BLOCKLIST, 50, 3_200),
            (R_RATE_SYN, 25, 1_600),
        ]);
        assert_eq!(s.total_passed().packets, 1000);
        assert_eq!(s.total_dropped().packets, 75);
        assert_eq!(s.total_dropped().bytes, 4_800);
    }

    /// The counters restart at zero when the pin directory is recreated. A
    /// wrapping subtraction there would report an absurd rate rather than none.
    #[test]
    fn a_counter_reset_reads_as_zero_not_as_a_huge_rate() {
        let before = snapshot(&[(R_PASS, 1_000_000, 64_000_000)]);
        let after = snapshot(&[(R_PASS, 5, 320)]);
        let delta = after.delta(&before);
        assert_eq!(delta.get(R_PASS).packets, 0);
        assert_eq!(delta.get(R_PASS).bytes, 0);
    }

    #[test]
    fn deltas_subtract_per_reason() {
        let before = snapshot(&[(R_PASS, 100, 6_400), (R_BLOCKLIST, 10, 640)]);
        let after = snapshot(&[(R_PASS, 350, 22_400), (R_BLOCKLIST, 40, 2_560)]);
        let delta = after.delta(&before);
        assert_eq!(delta.get(R_PASS).packets, 250);
        assert_eq!(delta.get(R_BLOCKLIST).packets, 30);
    }

    #[test]
    fn monitor_mode_says_would_drop_rather_than_dropped() {
        let delta = snapshot(&[(R_RATE_GLOBAL, 24_000_000, 1_536_000_000)]);
        let enforcing = render_rates(&delta, Duration::from_secs(1), false);
        let monitoring = render_rates(&delta, Duration::from_secs(1), true);

        assert!(enforcing.contains("dropped"));
        assert!(!enforcing.contains("would drop"));
        assert!(monitoring.contains("would drop"));
    }

    #[test]
    fn rates_divide_by_the_interval() {
        let delta = snapshot(&[(R_RATE_GLOBAL, 2_000_000, 0)]);
        let one_sec = render_rates(&delta, Duration::from_secs(1), false);
        let two_sec = render_rates(&delta, Duration::from_secs(2), false);
        assert!(one_sec.contains("2.00M"), "{one_sec}");
        assert!(two_sec.contains("1.00M"), "{two_sec}");
    }

    #[test]
    fn a_zero_interval_does_not_divide_by_zero() {
        let delta = snapshot(&[(R_PASS, 10, 640)]);
        let out = render_rates(&delta, Duration::ZERO, false);
        assert!(!out.contains("NaN"), "{out}");
        assert!(!out.contains("inf"), "{out}");
    }

    #[test]
    fn an_idle_interval_says_so_instead_of_printing_nothing() {
        let out = render_rates(&Snapshot::default(), Duration::from_secs(2), false);
        assert!(out.contains("no traffic seen"), "{out}");
    }

    #[test]
    fn quiet_reasons_are_omitted_from_the_rate_table() {
        let delta = snapshot(&[(R_BLOCKLIST, 5, 320)]);
        let out = render_rates(&delta, Duration::from_secs(1), false);
        assert!(out.contains("drop:blocklist"));
        assert!(!out.contains("drop:fragment"), "printed an idle reason: {out}");
    }

    /// Totals are the report an operator reads after a test run, so every
    /// reason appears whether it fired or not -- a zero is information.
    #[test]
    fn totals_list_every_reason_with_an_explanation() {
        let out = render_totals(&snapshot(&[(R_PASS, 1, 64)]), false);
        for reason in 0..REASON_COUNT {
            assert!(
                out.contains(reason_name(reason)),
                "{} missing from totals",
                reason_name(reason)
            );
        }
        assert!(out.contains("source matched a blocklist prefix"), "{out}");
    }

    #[test]
    fn si_suffixes_cover_idle_through_flood() {
        assert_eq!(human_count(0.0), "0");
        assert_eq!(human_count(999.0), "999");
        assert_eq!(human_count(1_000.0), "1.00K");
        assert_eq!(human_count(24_000_000.0), "24.00M");
        assert_eq!(human_count(1.4e10), "14.00G");
        // Must not run off the end of the unit table.
        assert!(human_count(1e30).ends_with('P'));
    }

    #[test]
    fn digit_grouping_handles_every_length() {
        assert_eq!(group_digits(0), "0");
        assert_eq!(group_digits(7), "7");
        assert_eq!(group_digits(999), "999");
        assert_eq!(group_digits(1_000), "1,000");
        assert_eq!(group_digits(12_345), "12,345");
        assert_eq!(group_digits(1_234_567_890), "1,234,567,890");
    }

    #[test]
    fn an_empty_snapshot_is_recognised() {
        assert!(Snapshot::default().is_empty());
        assert!(snapshot(&[]).is_empty());
        assert!(!snapshot(&[(R_PASS, 1, 1)]).is_empty());
    }
}
