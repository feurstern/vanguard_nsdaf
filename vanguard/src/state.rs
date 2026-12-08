//! Live rules that have to survive a reboot.
//!
//! Pinned maps live in bpffs, which is memory: every reboot -- and every
//! kernel upgrade is one -- starts with an empty pin directory. Rules from the
//! config file come back by themselves at the next start. Rules added on the
//! command line (`block`, `allow`, `port`) would not, and those are exactly the
//! ones holding off whatever attack prompted them.
//!
//! So the daemon writes the live rules -- every entry without a config-origin
//! mark -- to a small text file every [`SAVE_INTERVAL`] and when it stops, and
//! reads them back when it starts on a *freshly created* pin directory. It
//! never reads them back over an existing one: after a plain restart the maps
//! still hold the truth, including anything deliberately removed since the
//! last save.
//!
//! Temporary blocks are stored with a wall-clock expiry, because the monotonic
//! clock the data plane compares against starts again from zero at boot. A
//! block whose time ran out while the machine was down is not restored.

use std::{
    fmt::Write as _,
    fs::{File, OpenOptions},
    io::Write as _,
    os::unix::fs::OpenOptionsExt as _,
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context as _, bail};
use aya::maps::lpm_trie::Key;
use vanguard_common::{
    ALLOW_CONFIG, ALLOW_LIVE, BLOCK_FLAG_CONFIG, BlockEntry, PORT_ACTION_DROP, PORT_ACTION_PASS,
    PORT_FLAG_CONFIG, PortKey, port_action,
};

use crate::{
    clock::monotonic_ns,
    config::{check_port_rule, direction_name, parse_direction},
    maps::PinnedMaps,
    net::{Cidr, parse_proto, proto_name},
};

/// How often the daemon writes the file. A rule added live is on disk within
/// this long, so a crash or power cut loses at most this much.
pub const SAVE_INTERVAL: Duration = Duration::from_secs(30);

const NS_PER_SEC: u64 = 1_000_000_000;

const HEADER: &str = "\
# Vanguard live rules: written by the running daemon, read back only when it
# starts on an empty pin directory (after a reboot or `unload`). Rules from the
# config file are not listed here; they come back from the config file.
# Delete this file to make the next fresh start forget every live rule.
";

/// One rule that was added on the command line.
///
/// Variant order is load-bearing: sorting puts allowlist entries first, so a
/// restore never writes a block before the exemptions that should override it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum LiveRule {
    Allow { cidr: Cidr },
    /// `expires_unix` is a wall-clock deadline in seconds since the epoch, or
    /// `None` for a permanent block.
    Block { cidr: Cidr, expires_unix: Option<u64> },
    /// `action` is a bare action, never carrying [`PORT_FLAG_CONFIG`].
    Port { key: PortKey, action: u32 },
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LiveState {
    pub rules: Vec<LiveRule>,
}

/// What [`LiveState::restore`] did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Restored {
    pub restored: usize,
    /// Temporary blocks whose deadline passed while nothing was running.
    pub expired: usize,
}

/// Wall-clock time in nanoseconds since the epoch.
pub fn unix_now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
}

/// Converts a data-plane deadline (monotonic nanoseconds, `0` = permanent) to
/// a wall-clock deadline in whole seconds.
///
/// Both clocks are read at (nearly) the same instant by the caller, so
/// `now_unix_ns - now_mono_ns` is the constant offset between them and the
/// result is the same on every call -- which is what lets the daemon skip
/// rewriting an unchanged file. The remaining time is rounded *up*, so a
/// restored block never ends earlier than the original would have.
pub fn mono_to_unix(expires_ns: u64, now_mono_ns: u64, now_unix_ns: u64) -> Option<u64> {
    if expires_ns == 0 {
        return None;
    }
    let deadline_unix_ns = now_unix_ns.saturating_add(expires_ns.saturating_sub(now_mono_ns));
    Some(deadline_unix_ns.div_ceil(NS_PER_SEC))
}

/// Converts a wall-clock deadline back to a data-plane deadline on the
/// current boot's monotonic clock, or `None` if it has already passed.
pub fn unix_to_mono(expires_unix: u64, now_unix_ns: u64, now_mono_ns: u64) -> Option<u64> {
    let deadline_unix_ns = expires_unix.saturating_mul(NS_PER_SEC);
    if deadline_unix_ns <= now_unix_ns {
        return None;
    }
    Some(now_mono_ns.saturating_add(deadline_unix_ns - now_unix_ns))
}

const fn action_name(action: u32) -> &'static str {
    if action == PORT_ACTION_PASS { "pass" } else { "drop" }
}

impl LiveState {
    /// Reads every live (unmarked) entry out of the maps.
    ///
    /// Blocks that have already expired are left out: they are inert in the
    /// data plane and would only be skipped again on restore.
    pub fn capture(pinned: &PinnedMaps, now_mono_ns: u64, now_unix_ns: u64) -> anyhow::Result<Self> {
        let mut rules = Vec::new();

        for entry in pinned.allowlist_v4()?.iter() {
            let (key, value) = entry?;
            if value != ALLOW_CONFIG {
                rules.push(LiveRule::Allow {
                    cidr: Cidr::from_key_v4(key.data(), key.prefix_len()),
                });
            }
        }
        for entry in pinned.allowlist_v6()?.iter() {
            let (key, value) = entry?;
            if value != ALLOW_CONFIG {
                rules.push(LiveRule::Allow {
                    cidr: Cidr::from_key_v6(key.data(), key.prefix_len()),
                });
            }
        }

        let mut push_block = |cidr: Cidr, value: BlockEntry| {
            if value.flags & BLOCK_FLAG_CONFIG != 0 {
                return;
            }
            if value.expires_ns != 0 && value.expires_ns <= now_mono_ns {
                return;
            }
            rules.push(LiveRule::Block {
                cidr,
                expires_unix: mono_to_unix(value.expires_ns, now_mono_ns, now_unix_ns),
            });
        };
        for entry in pinned.blocklist_v4()?.iter() {
            let (key, value) = entry?;
            push_block(Cidr::from_key_v4(key.data(), key.prefix_len()), value);
        }
        for entry in pinned.blocklist_v6()?.iter() {
            let (key, value) = entry?;
            push_block(Cidr::from_key_v6(key.data(), key.prefix_len()), value);
        }

        for entry in pinned.port_rules()?.iter() {
            let (key, value) = entry?;
            if value & PORT_FLAG_CONFIG != 0 {
                continue;
            }
            let action = port_action(value);
            if action == PORT_ACTION_DROP || action == PORT_ACTION_PASS {
                rules.push(LiveRule::Port { key, action });
            }
        }

        rules.sort();
        Ok(Self { rules })
    }

    /// Writes the rules into the maps as live entries.
    ///
    /// Meant for a freshly created pin directory, where the config map is
    /// still zeroed and the data plane is therefore a pass-through: nothing is
    /// enforced until the config file is applied afterwards.
    pub fn restore(
        &self,
        pinned: &PinnedMaps,
        now_mono_ns: u64,
        now_unix_ns: u64,
    ) -> anyhow::Result<Restored> {
        let mut allow4 = pinned.allowlist_v4()?;
        let mut allow6 = pinned.allowlist_v6()?;
        let mut block4 = pinned.blocklist_v4()?;
        let mut block6 = pinned.blocklist_v6()?;
        let mut ports = pinned.port_rules()?;
        let mut report = Restored::default();

        let mut rules = self.rules.clone();
        rules.sort();
        for rule in &rules {
            match rule {
                LiveRule::Allow { cidr } => match cidr {
                    Cidr::V4 { addr, prefix } => {
                        allow4.insert(&Key::new(*prefix, *addr), ALLOW_LIVE, 0)
                    }
                    Cidr::V6 { addr, prefix } => {
                        allow6.insert(&Key::new(*prefix, *addr), ALLOW_LIVE, 0)
                    }
                }
                .with_context(|| format!("cannot restore allowlist entry {cidr}"))?,
                LiveRule::Block { cidr, expires_unix } => {
                    let expires_ns = match expires_unix {
                        None => 0,
                        Some(deadline) => match unix_to_mono(*deadline, now_unix_ns, now_mono_ns) {
                            Some(ns) => ns,
                            None => {
                                report.expired += 1;
                                continue;
                            }
                        },
                    };
                    let entry = BlockEntry {
                        expires_ns,
                        added_ns: now_mono_ns,
                        flags: 0,
                        _pad: 0,
                    };
                    match cidr {
                        Cidr::V4 { addr, prefix } => {
                            block4.insert(&Key::new(*prefix, *addr), entry, 0)
                        }
                        Cidr::V6 { addr, prefix } => {
                            block6.insert(&Key::new(*prefix, *addr), entry, 0)
                        }
                    }
                    .with_context(|| format!("cannot restore block {cidr}"))?;
                }
                LiveRule::Port { key, action } => ports
                    .insert(key, action, 0)
                    .with_context(|| format!("cannot restore port rule for port {}", key.port))?,
            }
            report.restored += 1;
        }
        Ok(report)
    }

    /// The file format: one rule per line, `#` comments.
    ///
    /// ```text
    /// allow 192.0.2.10
    /// block 203.0.113.0/24 until 1767225600
    /// block 198.51.100.7 never
    /// port udp 11211 src drop
    /// ```
    pub fn render(&self) -> String {
        let mut out = String::from(HEADER);
        for rule in &self.rules {
            let _ = match rule {
                LiveRule::Allow { cidr } => writeln!(out, "allow {cidr}"),
                LiveRule::Block {
                    cidr,
                    expires_unix: None,
                } => writeln!(out, "block {cidr} never"),
                LiveRule::Block {
                    cidr,
                    expires_unix: Some(deadline),
                } => writeln!(out, "block {cidr} until {deadline}"),
                LiveRule::Port { key, action } => writeln!(
                    out,
                    "port {} {} {} {}",
                    proto_name(key.proto),
                    key.port,
                    direction_name(key.dir),
                    action_name(*action)
                ),
            };
        }
        out
    }

    /// Parses the file, collecting a warning per line it cannot use instead of
    /// failing.
    ///
    /// The file is read while the firewall is starting. A damaged line must
    /// cost that one rule, loudly -- not stop the firewall from coming up and
    /// leave the interface unprotected.
    pub fn parse(text: &str) -> (Self, Vec<String>) {
        let mut rules = Vec::new();
        let mut warnings = Vec::new();
        for (number, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            match parse_line(line) {
                Ok(rule) => rules.push(rule),
                Err(err) => warnings.push(format!("line {}: {err:#}", number + 1)),
            }
        }
        (Self { rules }, warnings)
    }

    /// Writes the file atomically: a temporary file in the same directory,
    /// synced, then renamed over the old one. A crash mid-write leaves the
    /// previous version intact rather than half a file.
    pub fn save(&self, path: &Path) -> anyhow::Result<()> {
        write_atomically(path, &self.render())
    }

    /// Reads the file, or `None` if there is none yet.
    pub fn load(path: &Path) -> anyhow::Result<Option<(Self, Vec<String>)>> {
        match std::fs::read_to_string(path) {
            Ok(text) => Ok(Some(Self::parse(&text))),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => {
                Err(err).with_context(|| format!("cannot read state file {}", path.display()))
            }
        }
    }
}

fn parse_line(line: &str) -> anyhow::Result<LiveRule> {
    let words: Vec<&str> = line.split_whitespace().collect();
    match words.as_slice() {
        ["allow", cidr] => Ok(LiveRule::Allow {
            cidr: cidr.parse()?,
        }),
        ["block", cidr, "never"] => Ok(LiveRule::Block {
            cidr: cidr.parse()?,
            expires_unix: None,
        }),
        ["block", cidr, "until", deadline] => Ok(LiveRule::Block {
            cidr: cidr.parse()?,
            expires_unix: Some(
                deadline
                    .parse()
                    .with_context(|| format!("`{deadline}` is not a UNIX time"))?,
            ),
        }),
        ["port", proto, port, dir, action] => {
            let proto_num = parse_proto(proto)?;
            let port: u16 = port
                .parse()
                .with_context(|| format!("`{port}` is not a port number"))?;
            if port == 0 {
                bail!("port 0 is not a real port");
            }
            let dir = parse_direction(dir)?;
            let action = match *action {
                "drop" => PORT_ACTION_DROP,
                "pass" => PORT_ACTION_PASS,
                other => bail!("unknown port action `{other}`"),
            };
            check_port_rule(dir, action, proto, port)?;
            Ok(LiveRule::Port {
                key: PortKey::new(proto_num, port, dir),
                action,
            })
        }
        _ => bail!("not a rule this version understands: `{line}`"),
    }
}

fn write_atomically(path: &Path, text: &str) -> anyhow::Result<()> {
    let name = path
        .file_name()
        .with_context(|| format!("{} is not a file path", path.display()))?;
    let tmp = path.with_file_name(format!(".{}.tmp", name.to_string_lossy()));

    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        // The allowlist is a map of which networks bypass the mitigation:
        // root's business only.
        .mode(0o600)
        .open(&tmp)
        .with_context(|| format!("cannot create {}", tmp.display()))?;
    file.write_all(text.as_bytes())
        .and_then(|()| file.sync_all())
        .with_context(|| format!("cannot write {}", tmp.display()))?;
    drop(file);

    std::fs::rename(&tmp, path)
        .with_context(|| format!("cannot move {} into place", tmp.display()))?;
    // The rename itself is only durable once the directory is synced.
    if let Some(dir) = path.parent()
        && let Ok(dir) = File::open(dir)
    {
        let _ = dir.sync_all();
    }
    Ok(())
}

/// Captures the live rules and writes them to `path` if they differ from what
/// was written last time (`last`). Returns whether it wrote.
///
/// Skipping unchanged content keeps a quiet system from rewriting the same
/// bytes every [`SAVE_INTERVAL`] forever.
pub fn checkpoint(pinned: &PinnedMaps, path: &Path, last: &mut Option<String>) -> anyhow::Result<bool> {
    let state = LiveState::capture(pinned, monotonic_ns(), unix_now_ns())?;
    let text = state.render();
    if last.as_deref() == Some(text.as_str()) {
        return Ok(false);
    }
    write_atomically(path, &text)?;
    *last = Some(text);
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use vanguard_common::{PORT_DIR_DST, PORT_DIR_SRC};

    const SEC: u64 = NS_PER_SEC;

    fn sample() -> LiveState {
        LiveState {
            rules: vec![
                LiveRule::Allow {
                    cidr: "192.0.2.10".parse().unwrap(),
                },
                LiveRule::Allow {
                    cidr: "2001:db8::/48".parse().unwrap(),
                },
                LiveRule::Block {
                    cidr: "203.0.113.0/24".parse().unwrap(),
                    expires_unix: Some(1_767_225_600),
                },
                LiveRule::Block {
                    cidr: "198.51.100.7".parse().unwrap(),
                    expires_unix: None,
                },
                LiveRule::Port {
                    key: PortKey::new(17, 11211, PORT_DIR_SRC),
                    action: PORT_ACTION_DROP,
                },
                LiveRule::Port {
                    key: PortKey::new(6, 22, PORT_DIR_DST),
                    action: PORT_ACTION_PASS,
                },
            ],
        }
    }

    #[test]
    fn the_file_round_trips_every_kind_of_rule() {
        let state = sample();
        let (parsed, warnings) = LiveState::parse(&state.render());
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(parsed, state);
    }

    #[test]
    fn the_file_is_readable_by_a_human() {
        let text = sample().render();
        assert!(text.contains("block 203.0.113.0/24 until 1767225600"), "{text}");
        assert!(text.contains("block 198.51.100.7 never"), "{text}");
        assert!(text.contains("port udp 11211 src drop"), "{text}");
        assert!(text.contains("allow 2001:db8::/48"), "{text}");
    }

    /// One damaged line costs that rule, with a line number -- never the
    /// whole restore, which would bring the firewall up with no live rules.
    #[test]
    fn a_bad_line_is_a_warning_not_a_failure() {
        let text = "# comment\n\nallow 192.0.2.1\nblock 10.0.0.0/33 never\nfrobnicate\nblock 192.0.2.99 never\n";
        let (state, warnings) = LiveState::parse(text);
        assert_eq!(state.rules.len(), 2, "{state:?}");
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert!(warnings[0].starts_with("line 4:"), "{warnings:?}");
        assert!(warnings[1].starts_with("line 5:"), "{warnings:?}");
    }

    /// The same rule the config file and the CLI enforce: a source-port pass
    /// is an exemption every attacker could claim. A hand-edited state file
    /// must not be a way around it.
    #[test]
    fn a_source_port_pass_in_the_file_is_refused() {
        let (state, warnings) = LiveState::parse("port udp 53 src pass\n");
        assert!(state.rules.is_empty());
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("can only drop"), "{warnings:?}");
    }

    #[test]
    fn a_permanent_block_has_no_deadline_on_either_clock() {
        assert_eq!(mono_to_unix(0, 5 * SEC, 1_700_000_000 * SEC), None);
    }

    #[test]
    fn a_deadline_survives_the_trip_through_wall_clock_time() {
        // Booted 5 s ago, a block with 90 s left, wall clock mid-second.
        let now_mono = 5 * SEC;
        let now_unix = 1_700_000_000 * SEC + SEC / 2;
        let wall = mono_to_unix(now_mono + 90 * SEC, now_mono, now_unix).unwrap();
        // 1_700_000_000.5 + 90, rounded up: never restored shorter.
        assert_eq!(wall, 1_700_000_091);

        // After a reboot: 3 s of uptime, wall clock 10 s later than before.
        let restored = unix_to_mono(wall, now_unix + 10 * SEC, 3 * SEC).unwrap();
        // 80.5 s were left; the new deadline is 3 s + 80.5 s on the new clock.
        assert_eq!(restored, 3 * SEC + 80 * SEC + SEC / 2);
    }

    #[test]
    fn the_wall_clock_deadline_is_stable_between_captures() {
        // Two captures 7.3 s apart must agree, or the daemon would rewrite the
        // file on every pass for nothing.
        let expires = 500 * SEC;
        let a = mono_to_unix(expires, 100 * SEC, 1_700_000_000 * SEC + 123);
        let b = mono_to_unix(expires, 107 * SEC + SEC * 3 / 10, 1_700_000_007 * SEC + SEC * 3 / 10 + 123);
        assert_eq!(a, b);
    }

    #[test]
    fn a_deadline_that_passed_while_down_is_not_restored() {
        assert_eq!(unix_to_mono(1_700_000_000, 1_700_000_000 * SEC, 3 * SEC), None);
        assert_eq!(unix_to_mono(1_700_000_000, 1_700_000_500 * SEC, 3 * SEC), None);
    }

    #[test]
    fn allowlist_entries_sort_first_for_restore() {
        let mut rules = vec![
            LiveRule::Port {
                key: PortKey::new(17, 19, PORT_DIR_SRC),
                action: PORT_ACTION_DROP,
            },
            LiveRule::Block {
                cidr: "10.0.0.0/8".parse().unwrap(),
                expires_unix: None,
            },
            LiveRule::Allow {
                cidr: "10.1.2.3".parse().unwrap(),
            },
        ];
        rules.sort();
        assert!(matches!(rules[0], LiveRule::Allow { .. }), "{rules:?}");
    }

    struct TempDir(std::path::PathBuf);
    impl TempDir {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("vanguard-state-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn save_then_load_gives_back_the_same_rules_in_a_private_file() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = TempDir::new("roundtrip");
        let path = dir.0.join("eno1.state");
        sample().save(&path).unwrap();

        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "state file is {mode:o}, not 0600");

        let (loaded, warnings) = LiveState::load(&path).unwrap().unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(loaded, sample());

        // No temporary file left behind.
        let leftovers: Vec<_> = std::fs::read_dir(&dir.0)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
    }

    #[test]
    fn a_missing_file_is_simply_no_state() {
        let dir = TempDir::new("missing");
        assert!(LiveState::load(&dir.0.join("nope.state")).unwrap().is_none());
    }

    #[test]
    fn saving_over_an_existing_file_replaces_it() {
        let dir = TempDir::new("replace");
        let path = dir.0.join("bond0.state");
        sample().save(&path).unwrap();
        LiveState::default().save(&path).unwrap();
        let (loaded, _) = LiveState::load(&path).unwrap().unwrap();
        assert!(loaded.rules.is_empty());
    }
}
