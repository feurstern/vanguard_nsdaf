//! The on-disk policy file and its translation into the data plane's config
//! struct.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, bail};
use serde::Deserialize;
use vanguard_common::{
    Config as BpfConfig, PORT_ACTION_DROP, PORT_ACTION_PASS, PORT_DIR_DST, PORT_DIR_SRC, PortKey,
};

use crate::net::{Cidr, parse_proto};

pub const DEFAULT_PIN_DIR: &str = "/sys/fs/bpf/vanguard";

/// Resolves the pin directory from the two places it can be set.
///
/// `--pin-dir` wins over `general.pin_dir`, which is the same precedence every
/// other setting `run` accepts already follows. Because `general.pin_dir`
/// defaults to [`DEFAULT_PIN_DIR`], a config file that omits the key and no
/// config file at all resolve identically -- which is why `run` can consult the
/// file unconditionally without a third branch.
///
/// This exists as a function rather than two lines inside `cmd_run` because the
/// precedence is the whole point: the key was previously parsed and then
/// ignored, so a config file asking for a non-default pin directory silently had
/// no effect.
pub fn resolve_pin_dir(flag: Option<&Path>, from_file: &str) -> PathBuf {
    match flag {
        Some(path) => path.to_path_buf(),
        None => PathBuf::from(from_file),
    }
}

/// The `vanguard.toml` document.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileConfig {
    #[serde(default)]
    pub general: General,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub policy: Policy,
    /// Static port rules, applied before the rate limiters.
    #[serde(default)]
    pub port_rules: Vec<PortRule>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct General {
    pub interface: Option<String>,
    #[serde(default = "default_mode")]
    pub mode: String,
    #[serde(default)]
    pub monitor_only: bool,
    #[serde(default = "default_pin_dir")]
    pub pin_dir: String,
    /// Seconds between stats lines while running in the foreground.
    #[serde(default = "default_stats_interval")]
    pub stats_interval: u64,
}

impl Default for General {
    fn default() -> Self {
        Self {
            interface: None,
            mode: default_mode(),
            monitor_only: false,
            pin_dir: default_pin_dir(),
            stats_interval: default_stats_interval(),
        }
    }
}

fn default_mode() -> String {
    "auto".to_string()
}
fn default_pin_dir() -> String {
    DEFAULT_PIN_DIR.to_string()
}
fn default_stats_interval() -> u64 {
    2
}

/// Rate budgets. Every one of these is zero-means-disabled, so a fresh config
/// file enforces nothing until an operator has chosen numbers for their own
/// traffic.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    #[serde(default)]
    pub per_ip_pps: u32,
    #[serde(default)]
    pub per_ip_burst: u32,
    #[serde(default)]
    pub syn_pps: u32,
    #[serde(default)]
    pub syn_burst: u32,
    #[serde(default)]
    pub icmp_pps: u32,
    #[serde(default)]
    pub icmp_burst: u32,
    /// Interface-wide budget, expressed as an aggregate for the interface. The
    /// bucket lives in a per-CPU array, so the loader divides this by the
    /// number of CPUs that receive the interface's traffic -- see
    /// `global_cpus`.
    #[serde(default)]
    pub global_pps: u64,
    #[serde(default)]
    pub global_burst: u64,
    /// How many CPUs the interface-wide budget is split across. `0` (the
    /// default) detects it: the interface's RX queue count -- summed over the
    /// members of a bond -- capped at the number of online CPUs. Set it by
    /// hand only when the queues' interrupts share CPUs, which detection
    /// cannot see (check `/proc/interrupts`).
    #[serde(default)]
    pub global_cpus: u32,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    #[serde(default)]
    pub drop_fragments: bool,
    #[serde(default = "default_true")]
    pub drop_bad_tcp_flags: bool,
    #[serde(default = "default_true")]
    pub drop_bogon_sources: bool,
    #[serde(default = "default_true")]
    pub drop_malformed: bool,
    #[serde(default = "default_prefix_v4")]
    pub aggregate_prefix_v4: u32,
    #[serde(default = "default_prefix_v6")]
    pub aggregate_prefix_v6: u32,
    #[serde(default)]
    pub event_sample_shift: u32,
    #[serde(default)]
    pub allowlist: Vec<String>,
    #[serde(default)]
    pub blocklist: Vec<String>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            drop_fragments: false,
            drop_bad_tcp_flags: true,
            drop_bogon_sources: true,
            drop_malformed: true,
            aggregate_prefix_v4: 32,
            aggregate_prefix_v6: 128,
            event_sample_shift: 0,
            allowlist: Vec::new(),
            blocklist: Vec::new(),
        }
    }
}

fn default_true() -> bool {
    true
}
fn default_prefix_v4() -> u32 {
    32
}
fn default_prefix_v6() -> u32 {
    128
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortRule {
    pub proto: String,
    pub port: u16,
    /// `drop` or `pass`.
    pub action: String,
    /// `dst` (the default) matches the destination port; `src` matches the
    /// source port, which is how reflection floods are recognised. Source
    /// rules can only `drop`.
    #[serde(default)]
    pub direction: Option<String>,
    #[serde(default)]
    pub note: Option<String>,
}

/// A validated policy file, ready to apply.
#[derive(Debug)]
pub struct ResolvedConfig {
    pub file: FileConfig,
    pub allowlist: Vec<Cidr>,
    pub blocklist: Vec<Cidr>,
    /// Keys carry the direction. Values are bare actions; the loader adds the
    /// config-origin flag when it writes them.
    pub port_rules: Vec<(PortKey, u32)>,
}

/// Parses a port-rule direction as written in the config file.
pub fn parse_direction(s: &str) -> anyhow::Result<u8> {
    match s.trim().to_ascii_lowercase().as_str() {
        "dst" | "destination" => Ok(PORT_DIR_DST),
        "src" | "source" => Ok(PORT_DIR_SRC),
        other => bail!("unknown port-rule direction `{other}`; expected `dst` or `src`"),
    }
}

/// The word `list ports` and the state file use for a direction.
pub const fn direction_name(dir: u8) -> &'static str {
    if dir == PORT_DIR_SRC { "src" } else { "dst" }
}

/// Refuses a source-port `pass`.
///
/// The source port is chosen by whoever sends the packet, so a rule that
/// exempted a source port from the per-source limiters would be an exemption
/// any attacker could claim by picking that port. The data plane ignores such
/// an entry anyway; refusing it here means nobody believes one is in force.
pub fn check_port_rule(dir: u8, action: u32, proto: &str, port: u16) -> anyhow::Result<()> {
    if dir == PORT_DIR_SRC && action == PORT_ACTION_PASS {
        bail!(
            "a source-port rule can only drop ({proto}/{port}): the sender chooses its own \
             source port, so `pass` would let any attacker exempt itself from the rate limiters"
        );
    }
    Ok(())
}

/// Which entries a restart should delete from a live map: the ones the config
/// file put there (`from_config`) that the file no longer lists.
///
/// Entries added on the command line are never returned -- the file has no
/// opinion about them. This is the whole reconciliation rule, kept as a pure
/// function so it is tested without a kernel.
pub fn stale_config_entries<K: Ord + Clone>(
    present: impl IntoIterator<Item = (K, bool)>,
    desired: &[K],
) -> Vec<K> {
    let desired: std::collections::BTreeSet<&K> = desired.iter().collect();
    let mut stale: Vec<K> = present
        .into_iter()
        .filter(|(key, from_config)| *from_config && !desired.contains(key))
        .map(|(key, _)| key)
        .collect();
    stale.sort();
    stale.dedup();
    stale
}

impl FileConfig {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read config file {}", path.display()))?;
        toml::from_str(&text).with_context(|| format!("cannot parse {}", path.display()))
    }

    /// Checks everything that can be checked before touching the kernel.
    ///
    /// Doing this up front matters: half-applying a policy would leave the
    /// interface in a state no config file describes.
    pub fn resolve(self) -> anyhow::Result<ResolvedConfig> {
        let mut allowlist = Vec::with_capacity(self.policy.allowlist.len());
        for entry in &self.policy.allowlist {
            allowlist.push(
                entry
                    .parse::<Cidr>()
                    .with_context(|| format!("policy.allowlist entry `{entry}`"))?,
            );
        }

        let mut blocklist = Vec::with_capacity(self.policy.blocklist.len());
        for entry in &self.policy.blocklist {
            blocklist.push(
                entry
                    .parse::<Cidr>()
                    .with_context(|| format!("policy.blocklist entry `{entry}`"))?,
            );
        }

        let mut port_rules = Vec::with_capacity(self.port_rules.len());
        for rule in &self.port_rules {
            let proto = parse_proto(&rule.proto)
                .with_context(|| format!("port rule for port {}", rule.port))?;
            let action = match rule.action.trim().to_ascii_lowercase().as_str() {
                "drop" => PORT_ACTION_DROP,
                "pass" => PORT_ACTION_PASS,
                other => bail!(
                    "port rule for {}/{} has action `{other}`; expected `drop` or `pass`",
                    rule.proto,
                    rule.port
                ),
            };
            let dir = match &rule.direction {
                Some(d) => parse_direction(d)
                    .with_context(|| format!("port rule for {}/{}", rule.proto, rule.port))?,
                None => PORT_DIR_DST,
            };
            if rule.port == 0 {
                bail!("port rule for {} has port 0", rule.proto);
            }
            check_port_rule(dir, action, &rule.proto, rule.port)?;
            let key = PortKey::new(proto, rule.port, dir);
            // Two rules for one key would silently resolve to whichever came
            // last -- a `drop` overridden by a later `pass` is exactly the kind
            // of mistake that should stop the file loading.
            if port_rules.iter().any(|(existing, _)| *existing == key) {
                bail!(
                    "there are two port rules for {}/{} ({}); keep one",
                    rule.proto,
                    rule.port,
                    direction_name(dir)
                );
            }
            port_rules.push((key, action));
        }

        if self.policy.aggregate_prefix_v4 > 32 {
            bail!(
                "policy.aggregate_prefix_v4 must be 0-32, got {}",
                self.policy.aggregate_prefix_v4
            );
        }
        if self.policy.aggregate_prefix_v6 > 128 {
            bail!(
                "policy.aggregate_prefix_v6 must be 0-128, got {}",
                self.policy.aggregate_prefix_v6
            );
        }
        if self.policy.event_sample_shift > 31 {
            bail!(
                "policy.event_sample_shift must be 0-31, got {}",
                self.policy.event_sample_shift
            );
        }

        // A bucket whose burst is smaller than its per-second rate cannot ever
        // absorb one second of traffic, which is almost never what anyone
        // means. Refusing is friendlier than silently under-delivering.
        check_burst("per_ip", self.limits.per_ip_pps, self.limits.per_ip_burst)?;
        check_burst("syn", self.limits.syn_pps, self.limits.syn_burst)?;
        check_burst("icmp", self.limits.icmp_pps, self.limits.icmp_burst)?;
        if self.limits.global_pps > 0 && self.limits.global_burst < self.limits.global_pps {
            bail!(
                "limits.global_burst ({}) is below limits.global_pps ({}); \
                 a burst below the sustained rate cannot absorb one second of traffic",
                self.limits.global_burst,
                self.limits.global_pps
            );
        }

        Ok(ResolvedConfig {
            file: self,
            allowlist,
            blocklist,
            port_rules,
        })
    }
}

fn check_burst(name: &str, pps: u32, burst: u32) -> anyhow::Result<()> {
    if pps > 0 && burst < pps {
        bail!(
            "limits.{name}_burst ({burst}) is below limits.{name}_pps ({pps}); \
             a burst below the sustained rate cannot absorb one second of traffic"
        );
    }
    Ok(())
}

impl ResolvedConfig {
    /// The number of per-CPU buckets the interface-wide budget is split
    /// across: `limits.global_cpus` when the file sets it, otherwise what the
    /// loader `detected` for the interface. Never zero.
    pub fn global_divisor(&self, detected: u32) -> u32 {
        match self.file.limits.global_cpus {
            0 => detected.max(1),
            manual => manual,
        }
    }

    /// Builds the struct that goes into slot 0 of the config map.
    ///
    /// `divisor` splits the interface-wide budget because the backstop bucket
    /// lives in a per-CPU array: each CPU refills its own share independently,
    /// so writing the aggregate into every slot would multiply the real limit
    /// by the number of receiving CPUs. It must be the number of CPUs that
    /// actually *receive* the interface's packets -- see [`Self::global_divisor`]
    /// -- not every CPU the machine could bring online, or the real limit ends
    /// up a fraction of the configured one.
    pub fn to_bpf_config(&self, divisor: u32) -> BpfConfig {
        let cpus = divisor.max(1) as u64;
        let per_cpu = |aggregate: u64| -> u32 {
            if aggregate == 0 {
                return 0;
            }
            // Round up, so splitting never lands on zero and silently disables
            // the limiter an operator explicitly asked for.
            u32::try_from(aggregate.div_ceil(cpus)).unwrap_or(u32::MAX)
        };

        BpfConfig {
            enabled: 1,
            monitor_only: u32::from(self.file.general.monitor_only),
            per_ip_pps: self.file.limits.per_ip_pps,
            per_ip_burst: self.file.limits.per_ip_burst,
            syn_pps: self.file.limits.syn_pps,
            syn_burst: self.file.limits.syn_burst,
            icmp_pps: self.file.limits.icmp_pps,
            icmp_burst: self.file.limits.icmp_burst,
            global_pps_per_cpu: per_cpu(self.file.limits.global_pps),
            global_burst_per_cpu: per_cpu(self.file.limits.global_burst),
            aggregate_prefix_v4: self.file.policy.aggregate_prefix_v4,
            aggregate_prefix_v6: self.file.policy.aggregate_prefix_v6,
            drop_fragments: u32::from(self.file.policy.drop_fragments),
            drop_bad_tcp_flags: u32::from(self.file.policy.drop_bad_tcp_flags),
            drop_bogon_sources: u32::from(self.file.policy.drop_bogon_sources),
            drop_malformed: u32::from(self.file.policy.drop_malformed),
            event_sample_shift: self.file.policy.event_sample_shift,
            global_divisor: u32::try_from(cpus).unwrap_or(u32::MAX),
            ..BpfConfig::default()
        }
    }
}

/// Every key `vanguard-firewall set` accepts, for the error message and the
/// help text.
pub const TUNABLES: &[&str] = &[
    "per-ip-pps",
    "per-ip-burst",
    "syn-pps",
    "syn-burst",
    "icmp-pps",
    "icmp-burst",
    "global-pps",
    "global-burst",
    "aggregate-prefix-v4",
    "aggregate-prefix-v6",
    "drop-fragments",
    "drop-bad-tcp-flags",
    "drop-bogon-sources",
    "drop-malformed",
    "event-sample-shift",
];

/// A validated edit to the live config, ready to apply once the maps are open.
///
/// Fallible because one check can only happen at apply time: the
/// interface-wide budget is divided by the divisor stored in the live config,
/// and only then is it known whether the per-CPU share fits.
pub type ConfigEdit = Box<dyn FnOnce(&mut BpfConfig) -> anyhow::Result<()>>;

/// Validates one `key value` pair and returns the edit it implies.
///
/// Separated from applying it so that a mistyped key or an unparseable value is
/// reported *before* anything touches the kernel. Otherwise `set per-ip-ppps 5`
/// on a machine where the firewall happens not to be running would report "the
/// firewall is not loaded" and leave the actual typo undiscovered.
///
/// `global-pps` and `global-burst` are given as an aggregate for the interface
/// but stored per receiving CPU. The edit divides by `global_divisor` from the
/// live config -- the number the daemon detected (or was told) at start -- so a
/// value set here means exactly what the same value means in the config file.
pub fn parse_setting(key: &str, value: &str) -> anyhow::Result<ConfigEdit> {
    let normalised = key.trim().to_ascii_lowercase().replace('_', "-");

    let number = || -> anyhow::Result<u64> {
        value
            .trim()
            .parse::<u64>()
            .with_context(|| format!("`{value}` is not a number"))
    };
    let bounded = |max: u64| -> anyhow::Result<u32> {
        let v = number()?;
        if v > max {
            bail!("{normalised} must be 0-{max}, got {v}");
        }
        Ok(v as u32)
    };
    let as_u32 = || -> anyhow::Result<u32> {
        let v = number()?;
        u32::try_from(v).with_context(|| format!("{v} is too large for {normalised}"))
    };
    let boolean = || -> anyhow::Result<u32> {
        match value.trim().to_ascii_lowercase().as_str() {
            "1" | "on" | "true" | "yes" => Ok(1),
            "0" | "off" | "false" | "no" => Ok(0),
            other => bail!("`{other}` is not a boolean; use on or off"),
        }
    };
    // The aggregate is divided across the receiving CPUs at apply time,
    // rounding up so that a small limit never lands on zero and silently
    // disables the limiter that was asked for. Zero stays zero: unlimited.
    let per_cpu = |aggregate: u64, divisor: u32, name: &str| -> anyhow::Result<u32> {
        if aggregate == 0 {
            return Ok(0);
        }
        u32::try_from(aggregate.div_ceil(u64::from(divisor.max(1))))
            .with_context(|| format!("{aggregate} is too large for {name}"))
    };

    macro_rules! set {
        ($field:ident = $v:expr) => {{
            let v = $v;
            Ok(Box::new(move |cfg: &mut BpfConfig| {
                cfg.$field = v;
                Ok(())
            }))
        }};
    }
    macro_rules! set_per_cpu {
        ($field:ident) => {{
            let aggregate = number()?;
            let name = normalised.clone();
            Ok(Box::new(move |cfg: &mut BpfConfig| {
                cfg.$field = per_cpu(aggregate, cfg.global_divisor, &name)?;
                Ok(())
            }))
        }};
    }

    match normalised.as_str() {
        "per-ip-pps" => set!(per_ip_pps = as_u32()?),
        "per-ip-burst" => set!(per_ip_burst = as_u32()?),
        "syn-pps" => set!(syn_pps = as_u32()?),
        "syn-burst" => set!(syn_burst = as_u32()?),
        "icmp-pps" => set!(icmp_pps = as_u32()?),
        "icmp-burst" => set!(icmp_burst = as_u32()?),
        "global-pps" => set_per_cpu!(global_pps_per_cpu),
        "global-burst" => set_per_cpu!(global_burst_per_cpu),
        "aggregate-prefix-v4" => set!(aggregate_prefix_v4 = bounded(32)?),
        "aggregate-prefix-v6" => set!(aggregate_prefix_v6 = bounded(128)?),
        "drop-fragments" => set!(drop_fragments = boolean()?),
        "drop-bad-tcp-flags" => set!(drop_bad_tcp_flags = boolean()?),
        "drop-bogon-sources" => set!(drop_bogon_sources = boolean()?),
        "drop-malformed" => set!(drop_malformed = boolean()?),
        "event-sample-shift" => set!(event_sample_shift = bounded(31)?),
        other => bail!(
            "unknown setting `{other}`. Available settings:\n  {}",
            TUNABLES.join("\n  ")
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
[general]
interface = "eth0"
mode = "driver"
monitor_only = true

[limits]
per_ip_pps = 20000
per_ip_burst = 40000
global_pps = 4000000
global_burst = 8000000

[policy]
drop_fragments = true
aggregate_prefix_v4 = 24
allowlist = ["10.0.0.0/8", "192.168.1.50"]
blocklist = ["203.0.113.0/24"]

[[port_rules]]
proto = "udp"
port = 11211
action = "drop"
note = "memcached amplification"
"#;

    #[test]
    fn a_full_document_parses_and_resolves() {
        let cfg: FileConfig = toml::from_str(SAMPLE).unwrap();
        let resolved = cfg.resolve().unwrap();

        assert_eq!(resolved.file.general.interface.as_deref(), Some("eth0"));
        assert_eq!(resolved.file.general.mode, "driver");
        assert!(resolved.file.general.monitor_only);
        assert_eq!(resolved.allowlist.len(), 2);
        assert_eq!(resolved.blocklist.len(), 1);
        assert_eq!(resolved.port_rules.len(), 1);
        assert_eq!(resolved.port_rules[0].0, PortKey::new(17, 11211, PORT_DIR_DST));
        assert_eq!(resolved.port_rules[0].1, PORT_ACTION_DROP);
    }

    #[test]
    fn an_empty_document_yields_safe_defaults() {
        let cfg: FileConfig = toml::from_str("").unwrap();
        let resolved = cfg.resolve().unwrap();
        let bpf = resolved.to_bpf_config(8);

        // Nothing rate-limited until an operator picks numbers...
        assert_eq!(bpf.per_ip_pps, 0);
        assert_eq!(bpf.global_pps_per_cpu, 0);
        // ...but the free, unambiguous protections are on.
        assert_eq!(bpf.drop_bad_tcp_flags, 1);
        assert_eq!(bpf.drop_bogon_sources, 1);
        assert_eq!(bpf.drop_malformed, 1);
        // And fragment dropping, which does break legitimate traffic, is not.
        assert_eq!(bpf.drop_fragments, 0);
        assert_eq!(bpf.enabled, 1);
        assert_eq!(bpf.monitor_only, 0);
    }

    /// The per-CPU split is the easiest place in this program to introduce a
    /// silent factor-of-N error in the limit an operator configured.
    #[test]
    fn global_budget_is_divided_across_cpus() {
        let cfg: FileConfig = toml::from_str(
            r#"
[limits]
global_pps = 4000000
global_burst = 8000000
"#,
        )
        .unwrap();
        let resolved = cfg.resolve().unwrap();

        let bpf = resolved.to_bpf_config(8);
        assert_eq!(bpf.global_pps_per_cpu, 500_000);
        assert_eq!(bpf.global_burst_per_cpu, 1_000_000);

        // A single-CPU box gets the whole budget.
        let bpf = resolved.to_bpf_config(1);
        assert_eq!(bpf.global_pps_per_cpu, 4_000_000);

        // A CPU count of zero must not divide by zero.
        let bpf = resolved.to_bpf_config(0);
        assert_eq!(bpf.global_pps_per_cpu, 4_000_000);
    }

    /// Rounding down would turn a small configured limit into "disabled" on a
    /// many-core machine, which is the opposite of what the operator asked for.
    #[test]
    fn a_small_global_budget_rounds_up_rather_than_to_zero() {
        let cfg: FileConfig = toml::from_str(
            r#"
[limits]
global_pps = 10
global_burst = 20
"#,
        )
        .unwrap();
        let bpf = cfg.resolve().unwrap().to_bpf_config(64);
        assert_eq!(bpf.global_pps_per_cpu, 1);
        assert_eq!(bpf.global_burst_per_cpu, 1);
    }

    #[test]
    fn monitor_only_reaches_the_data_plane() {
        let cfg: FileConfig = toml::from_str("[general]\nmonitor_only = true\n").unwrap();
        assert_eq!(cfg.resolve().unwrap().to_bpf_config(4).monitor_only, 1);
    }

    #[test]
    fn invalid_cidrs_are_caught_before_anything_is_applied() {
        let cfg: FileConfig =
            toml::from_str("[policy]\nblocklist = [\"10.0.0.0/33\"]\n").unwrap();
        let err = cfg.resolve().unwrap_err().to_string();
        assert!(err.contains("blocklist"), "unhelpful error: {err}");
    }

    #[test]
    fn out_of_range_policy_values_are_rejected() {
        for doc in [
            "[policy]\naggregate_prefix_v4 = 33\n",
            "[policy]\naggregate_prefix_v6 = 129\n",
            "[policy]\nevent_sample_shift = 32\n",
        ] {
            let cfg: FileConfig = toml::from_str(doc).unwrap();
            assert!(cfg.resolve().is_err(), "accepted bad policy: {doc}");
        }
    }

    #[test]
    fn a_burst_below_the_sustained_rate_is_rejected() {
        let cfg: FileConfig =
            toml::from_str("[limits]\nper_ip_pps = 1000\nper_ip_burst = 100\n").unwrap();
        assert!(cfg.resolve().is_err());

        let cfg: FileConfig =
            toml::from_str("[limits]\nglobal_pps = 1000\nglobal_burst = 100\n").unwrap();
        assert!(cfg.resolve().is_err());

        // Equal is fine.
        let cfg: FileConfig =
            toml::from_str("[limits]\nper_ip_pps = 1000\nper_ip_burst = 1000\n").unwrap();
        assert!(cfg.resolve().is_ok());
    }

    #[test]
    fn bad_port_rules_are_rejected() {
        for doc in [
            "[[port_rules]]\nproto = \"udp\"\nport = 53\naction = \"maybe\"\n",
            "[[port_rules]]\nproto = \"sctp\"\nport = 53\naction = \"drop\"\n",
            "[[port_rules]]\nproto = \"udp\"\nport = 0\naction = \"drop\"\n",
        ] {
            let cfg: FileConfig = toml::from_str(doc).unwrap();
            assert!(cfg.resolve().is_err(), "accepted bad port rule: {doc}");
        }
    }

    /// A typo in a key name must not be silently ignored -- an operator who
    /// misspells `per_ip_pps` would otherwise believe a limit is in force.
    #[test]
    fn unknown_keys_are_an_error_not_a_shrug() {
        assert!(toml::from_str::<FileConfig>("[limits]\nper_ip_ppps = 5\n").is_err());
        assert!(toml::from_str::<FileConfig>("[genral]\ninterface = \"eth0\"\n").is_err());
    }

    // ------------------------------------------------------ `set` tunables

    /// The error message from a rejected setting.
    ///
    /// The `map(drop)` discards the boxed closure, which has no `Debug` impl
    /// and so cannot go through `unwrap_err` directly.
    fn setting_err(key: &str, value: &str) -> String {
        parse_setting(key, value)
            .map(drop)
            .unwrap_err()
            .to_string()
    }

    /// Applies a setting to a default config whose live divisor is `divisor`,
    /// as if the daemon had detected that many receiving CPUs, and hands it
    /// back.
    fn apply(key: &str, value: &str, divisor: u32) -> anyhow::Result<BpfConfig> {
        let edit = parse_setting(key, value)?;
        let mut cfg = BpfConfig {
            global_divisor: divisor,
            ..BpfConfig::default()
        };
        edit(&mut cfg)?;
        Ok(cfg)
    }

    #[test]
    fn every_advertised_tunable_is_actually_settable() {
        for key in TUNABLES {
            // `1` is a valid value for every one of them: in range for the
            // prefixes and the shift, and truthy for the booleans.
            apply(key, "1", 4)
                .unwrap_or_else(|err| panic!("advertised tunable `{key}` is not settable: {err}"));
        }
    }

    #[test]
    fn tunable_keys_accept_underscores_and_mixed_case() {
        assert_eq!(apply("per_ip_pps", "500", 4).unwrap().per_ip_pps, 500);
        assert_eq!(apply("PER-IP-PPS", "500", 4).unwrap().per_ip_pps, 500);
        assert_eq!(apply("  syn-pps  ", "10", 4).unwrap().syn_pps, 10);
    }

    #[test]
    fn booleans_accept_the_spellings_an_operator_will_actually_type() {
        for truthy in ["1", "on", "true", "yes", "ON", "Yes"] {
            assert_eq!(
                apply("drop-fragments", truthy, 4).unwrap().drop_fragments,
                1,
                "`{truthy}` was not read as true"
            );
        }
        for falsy in ["0", "off", "false", "no", "OFF"] {
            assert_eq!(
                apply("drop-fragments", falsy, 4).unwrap().drop_fragments,
                0,
                "`{falsy}` was not read as false"
            );
        }
        assert!(apply("drop-fragments", "maybe", 4).is_err());
    }

    /// `set global-pps` and the config file's `global_pps` must mean the same
    /// thing, or a threshold would change silently depending on where it was
    /// written.
    #[test]
    fn set_global_pps_matches_the_config_file_semantics() {
        let via_set = apply("global-pps", "4000000", 8).unwrap();

        let via_file: FileConfig =
            toml::from_str("[limits]\nglobal_pps = 4000000\nglobal_burst = 4000000\n").unwrap();
        let via_file = via_file.resolve().unwrap().to_bpf_config(8);

        assert_eq!(via_set.global_pps_per_cpu, via_file.global_pps_per_cpu);
        assert_eq!(via_set.global_pps_per_cpu, 500_000);
    }

    #[test]
    fn out_of_range_tunables_are_rejected_with_the_range() {
        let err = setting_err("aggregate-prefix-v4", "33");
        assert!(err.contains("0-32"), "range not stated: {err}");

        assert!(parse_setting("aggregate-prefix-v6", "129").is_err());
        assert!(parse_setting("event-sample-shift", "32").is_err());

        // The boundaries themselves are fine.
        assert!(parse_setting("aggregate-prefix-v4", "32").is_ok());
        assert!(parse_setting("aggregate-prefix-v6", "128").is_ok());
        assert!(parse_setting("event-sample-shift", "31").is_ok());
    }

    #[test]
    fn a_non_numeric_value_is_rejected() {
        let err = setting_err("per-ip-pps", "lots");
        assert!(err.contains("not a number"), "{err}");
    }

    /// The error has to name the alternatives. An operator who typed
    /// `per-ip-pss` should not have to go and read the source.
    #[test]
    fn an_unknown_key_lists_what_is_available() {
        let err = setting_err("per-ip-pss", "1000");
        assert!(err.contains("unknown setting"), "{err}");
        assert!(err.contains("per-ip-pps"), "did not suggest the real key: {err}");
    }

    #[test]
    fn a_zero_global_budget_stays_zero_rather_than_rounding_up_to_one() {
        // Zero means unlimited, and div_ceil must not turn that into a limit
        // of one packet per second per CPU.
        assert_eq!(apply("global-pps", "0", 64).unwrap().global_pps_per_cpu, 0);
        assert_eq!(
            apply("global-burst", "0", 64).unwrap().global_burst_per_cpu,
            0
        );
    }

    #[test]
    fn a_cpu_count_of_zero_does_not_divide_by_zero() {
        assert_eq!(apply("global-pps", "1000", 0).unwrap().global_pps_per_cpu, 1000);
    }

    /// The regression the divisor exists for: `set` used to divide by every
    /// CPU the kernel *could* bring online, while the config file was meant
    /// to mean the same number. Both now divide by the live divisor.
    #[test]
    fn set_global_pps_divides_by_the_live_divisor_not_the_machine() {
        // A 64-CPU host whose NIC has 4 RX queues: 4 buckets, not 64.
        assert_eq!(apply("global-pps", "400000", 4).unwrap().global_pps_per_cpu, 100_000);
        assert_eq!(apply("global-burst", "800000", 4).unwrap().global_burst_per_cpu, 200_000);
    }

    #[test]
    fn a_per_cpu_share_too_large_for_the_map_is_refused_at_apply_time() {
        // u32::MAX * 2 on one CPU cannot be stored; on two CPUs it can.
        let huge = (u64::from(u32::MAX) * 2).to_string();
        assert!(apply("global-pps", &huge, 1).is_err());
        assert_eq!(
            apply("global-pps", &huge, 2).unwrap().global_pps_per_cpu,
            u32::MAX
        );
    }

    // ------------------------------------------------- divisor and directions

    #[test]
    fn the_resolved_divisor_prefers_the_manual_override() {
        let auto: FileConfig = toml::from_str("[limits]\n").unwrap();
        let auto = auto.resolve().unwrap();
        assert_eq!(auto.global_divisor(6), 6);
        // Detection can fail and report zero; the result is still usable.
        assert_eq!(auto.global_divisor(0), 1);

        let manual: FileConfig = toml::from_str("[limits]\nglobal_cpus = 2\n").unwrap();
        let manual = manual.resolve().unwrap();
        assert_eq!(manual.global_divisor(6), 2);
    }

    #[test]
    fn the_divisor_used_is_recorded_in_the_live_config() {
        // `set global-pps` reads it back later, so it has to be there.
        let cfg: FileConfig = toml::from_str("").unwrap();
        assert_eq!(cfg.resolve().unwrap().to_bpf_config(4).global_divisor, 4);
        let cfg: FileConfig = toml::from_str("").unwrap();
        assert_eq!(cfg.resolve().unwrap().to_bpf_config(0).global_divisor, 1);
    }

    #[test]
    fn a_source_port_rule_parses_and_resolves() {
        let cfg: FileConfig = toml::from_str(
            "[[port_rules]]\nproto = \"udp\"\nport = 11211\naction = \"drop\"\ndirection = \"src\"\n",
        )
        .unwrap();
        let resolved = cfg.resolve().unwrap();
        assert_eq!(
            resolved.port_rules,
            vec![(PortKey::new(17, 11211, PORT_DIR_SRC), PORT_ACTION_DROP)]
        );
    }

    #[test]
    fn a_rule_without_a_direction_matches_the_destination_port() {
        let cfg: FileConfig =
            toml::from_str("[[port_rules]]\nproto = \"tcp\"\nport = 22\naction = \"pass\"\n")
                .unwrap();
        assert_eq!(cfg.resolve().unwrap().port_rules[0].0.dir, PORT_DIR_DST);
    }

    /// Anyone can send from any source port, so a source-port exemption from
    /// the rate limiters is an exemption for every attacker.
    #[test]
    fn a_source_port_pass_rule_is_refused_with_the_reason() {
        let cfg: FileConfig = toml::from_str(
            "[[port_rules]]\nproto = \"udp\"\nport = 53\naction = \"pass\"\ndirection = \"src\"\n",
        )
        .unwrap();
        let err = cfg.resolve().unwrap_err().to_string();
        assert!(err.contains("can only drop"), "{err}");
    }

    #[test]
    fn an_unknown_direction_is_refused() {
        let cfg: FileConfig = toml::from_str(
            "[[port_rules]]\nproto = \"udp\"\nport = 53\naction = \"drop\"\ndirection = \"up\"\n",
        )
        .unwrap();
        assert!(cfg.resolve().is_err());
    }

    #[test]
    fn duplicate_port_rules_are_refused() {
        let cfg: FileConfig = toml::from_str(
            "[[port_rules]]\nproto = \"udp\"\nport = 1194\naction = \"drop\"\n\
             [[port_rules]]\nproto = \"udp\"\nport = 1194\naction = \"pass\"\n",
        )
        .unwrap();
        let err = cfg.resolve().unwrap_err().to_string();
        assert!(err.contains("two port rules"), "{err}");

        // The same port in both directions is two different rules.
        let cfg: FileConfig = toml::from_str(
            "[[port_rules]]\nproto = \"udp\"\nport = 11211\naction = \"drop\"\n\
             [[port_rules]]\nproto = \"udp\"\nport = 11211\naction = \"drop\"\ndirection = \"src\"\n",
        )
        .unwrap();
        assert_eq!(cfg.resolve().unwrap().port_rules.len(), 2);
    }

    #[test]
    fn directions_round_trip_through_their_names() {
        for dir in [PORT_DIR_DST, PORT_DIR_SRC] {
            assert_eq!(parse_direction(direction_name(dir)).unwrap(), dir);
        }
        assert_eq!(parse_direction("Source").unwrap(), PORT_DIR_SRC);
    }

    // --------------------------------------------------------- reconciliation

    /// The rule that makes a restart able to remove what the file no longer
    /// lists, without ever touching what an operator added by hand.
    #[test]
    fn only_config_entries_the_file_dropped_are_stale() {
        let present = vec![("kept", true), ("dropped", true), ("live", false)];
        assert_eq!(stale_config_entries(present, &["kept"]), vec!["dropped"]);
    }

    #[test]
    fn a_live_entry_is_never_stale_even_if_the_file_never_listed_it() {
        let present = vec![("live-a", false), ("live-b", false)];
        assert!(stale_config_entries(present, &[]).is_empty());
    }

    #[test]
    fn an_empty_file_removes_every_config_entry() {
        let present = vec![(2, true), (1, true), (3, false)];
        assert_eq!(stale_config_entries(present, &[]), vec![1, 2]);
    }

    fn example_config_text() -> String {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../vanguard.example.toml");
        std::fs::read_to_string(path).expect("vanguard.example.toml should be readable")
    }

    /// The example is the first thing anyone edits. A key renamed in the code
    /// but not in the example would hand every new operator a parse error.
    #[test]
    fn the_shipped_example_config_parses_and_resolves() {
        let cfg: FileConfig =
            toml::from_str(&example_config_text()).expect("the example config should parse");
        let resolved = cfg.resolve().expect("the example config should resolve");

        // It must ship in monitor mode. An example that starts enforcing
        // guessed thresholds on someone's production interface is a trap.
        assert!(
            resolved.file.general.monitor_only,
            "vanguard.example.toml must ship with monitor_only = true"
        );
    }

    /// The same guarantee for the template `deploy/install.sh` seeds every
    /// systemd instance from. It is generated by substitution rather than
    /// copied, so nothing else would catch a key renamed in the code -- and the
    /// first time anyone found out would be a firewall that will not start.
    #[test]
    fn the_deploy_instance_template_parses_and_resolves() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../deploy/vanguard.instance.toml.in"
        );
        let text = std::fs::read_to_string(path)
            .expect("deploy/vanguard.instance.toml.in should be readable")
            .replace("@IFACE@", "eth0");

        let cfg: FileConfig =
            toml::from_str(&text).expect("the deploy instance template should parse");
        let resolved = cfg
            .resolve()
            .expect("the deploy instance template should resolve");

        // The substitution must actually have happened, or this test passes by
        // checking a placeholder.
        assert_eq!(
            resolved.file.general.interface.as_deref(),
            Some("eth0"),
            "@IFACE@ substitution did not reach general.interface"
        );
        assert!(
            !text.contains("@IFACE@"),
            "an @IFACE@ placeholder survived substitution"
        );

        // It is installed on a production edge by a script. It must ship in
        // monitor mode, with nothing rate limited, for the same reason the
        // example does -- more so, because this one is actually loaded.
        assert!(
            resolved.file.general.monitor_only,
            "the deploy template must ship with monitor_only = true"
        );
        assert_eq!(
            resolved.file.limits.per_ip_pps, 0,
            "the deploy template must ship with no rate limits armed"
        );
        assert_eq!(
            resolved.file.general.stats_interval, 0,
            "the deploy template runs under systemd; a non-zero stats_interval \
             writes to the journal forever"
        );
    }

    /// Whether a commented line is a list entry: a quoted string, a comma, and
    /// optionally a comment saying what it is.
    fn is_list_entry(rest: &str) -> bool {
        let code = rest.split_once(" #").map_or(rest, |(code, _)| code).trim();
        code.starts_with('"') && code.ends_with("\",")
    }

    /// Uncomments the suggestions in the example file.
    ///
    /// Deliberately a state machine rather than a per-line guess. The prose in
    /// that file legitimately contains things like `action = "drop" refuses the
    /// port outright`, which any shape-matching heuristic would mistake for a
    /// setting. So: a commented `[[table]]` header opens a block, and only
    /// consecutive commented lines after it are uncommented. List entries are
    /// recognised separately by their trailing comma, which prose never has.
    fn uncomment_suggestions(text: &str) -> String {
        let mut out = Vec::new();
        let mut in_table_block = false;

        for line in text.lines() {
            let body = line.trim_start().strip_prefix("# ");

            match body {
                Some(rest) if rest.starts_with("[[") => {
                    in_table_block = true;
                    out.push(rest.to_string());
                }
                Some(rest) if in_table_block => out.push(rest.to_string()),
                // A quoted string ending in a comma is a list entry. The
                // entries in the example carry a trailing comment saying what
                // the host is -- which is how a real allowlist should be
                // written -- so that is stripped before the shape is checked.
                // TOML allows it inside an array, so the line stays valid.
                Some(rest) if is_list_entry(rest) => out.push(format!("  {rest}")),
                // Anything else -- prose, a blank line, a real setting --
                // closes an open block and passes through untouched.
                _ => {
                    in_table_block = false;
                    out.push(line.to_string());
                }
            }
        }
        out.join("\n")
    }

    /// Commented-out configuration is code that never runs, so it rots quietly.
    /// This enables every suggestion in the example file and checks the result
    /// is valid -- including the amplification-port rules an operator is most
    /// likely to turn on during their first incident.
    #[test]
    fn the_commented_out_suggestions_in_the_example_are_valid() {
        let uncommented = uncomment_suggestions(&example_config_text());

        let cfg: FileConfig = toml::from_str(&uncommented).unwrap_or_else(|err| {
            panic!("a commented-out suggestion in vanguard.example.toml is invalid: {err}")
        });
        let resolved = cfg
            .resolve()
            .expect("the uncommented example config should resolve");

        // Sanity-check that the uncommenting actually did something, or this
        // test would pass by doing nothing at all.
        assert!(
            !resolved.port_rules.is_empty(),
            "the uncommenting transform found no port rules; the test is not testing anything"
        );
        assert!(
            !resolved.allowlist.is_empty(),
            "the uncommenting transform found no allowlist entries"
        );
        assert!(
            !resolved.blocklist.is_empty(),
            "the uncommenting transform found no blocklist entries"
        );
        // The example must demonstrate source rules, not just describe them:
        // they are the half of the port policy an operator is least likely to
        // think of, and a file that only shows destination rules teaches that
        // destination rules are all there is.
        assert!(
            resolved
                .port_rules
                .iter()
                .any(|(key, _)| key.dir == PORT_DIR_SRC),
            "the example has no source-port rule to copy"
        );
        assert!(
            resolved
                .port_rules
                .iter()
                .any(|(key, _)| key.dir == PORT_DIR_DST),
            "the example has no destination-port rule to copy"
        );
        // Every reflection source the example suggests dropping must be one
        // the machine never legitimately queries. 53, 123 and 443 are answers
        // to questions your own hosts asked, and dropping those breaks DNS,
        // NTP and QUIC rather than any attack.
        for (key, _) in &resolved.port_rules {
            assert!(
                key.dir != PORT_DIR_SRC || !matches!(key.port, 53 | 123 | 443),
                "the example suggests a source-drop rule on port {}, which would \
                 break the replies to this machine's own queries",
                key.port
            );
        }
    }

    #[test]
    fn the_pin_dir_flag_wins_over_the_config_file() {
        assert_eq!(
            resolve_pin_dir(Some(Path::new("/sys/fs/bpf/from-flag")), "/sys/fs/bpf/from-file"),
            PathBuf::from("/sys/fs/bpf/from-flag")
        );
    }

    #[test]
    fn the_config_file_pin_dir_is_used_when_the_flag_is_absent() {
        // The regression this guards: `general.pin_dir` used to be parsed and
        // then never read, so a config file asking for its own pin directory
        // was silently ignored.
        assert_eq!(
            resolve_pin_dir(None, "/sys/fs/bpf/vanguard-eth0"),
            PathBuf::from("/sys/fs/bpf/vanguard-eth0")
        );
    }

    #[test]
    fn an_absent_config_file_still_resolves_to_the_default_pin_dir() {
        // `FileConfig::default()` is what `run` uses with no --config, and its
        // `general.pin_dir` defaults to DEFAULT_PIN_DIR -- so the no-file case
        // must land on the same directory it always did.
        let cfg = FileConfig::default();
        assert_eq!(
            resolve_pin_dir(None, &cfg.general.pin_dir),
            PathBuf::from(DEFAULT_PIN_DIR)
        );
    }
}
