//! `vanguard-firewall` -- the command line.
use figlet_rs::FIGlet;
use std::{
    io::IsTerminal as _,
    os::fd::AsFd as _,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Context as _, bail};
use aya::maps::lpm_trie::Key;
use clap::{Args, Parser, Subcommand};
use vanguard::{
    clock::{format_duration_ns, monotonic_ns, parse_duration},
    config::{DEFAULT_PIN_DIR, FileConfig, parse_setting, resolve_pin_dir},
    events::{drain, event_header, format_event, wait_readable},
    loader::{
        apply_policy, attach, load, mode_name, nr_cpus, parse_mode, remove_pins, update_config,
    },
    maps::PinnedMaps,
    net::{Cidr, parse_proto},
    stats::{Snapshot, group_digits, render_rates, render_totals},
};
use vanguard_common::{BlockEntry, PORT_ACTION_DROP, PORT_ACTION_PASS, PortKey};

#[derive(Parser)]
#[command(
    name = "vanguard-firewall",
    version,
    about = "Edge-level DDoS mitigation on XDP",
    long_about = "Drops hostile traffic in the network driver's receive path, before the \
                  kernel allocates an sk_buff for it.\n\n\
                  Rules live in pinned BPF maps, so `block`, `allow` and `set` take effect \
                  on the next packet without restarting anything."
)]
struct Cli {
    /// Directory of pinned maps.
    ///
    /// `run` falls back to `general.pin_dir` from its config file; everything
    /// else falls back to the built-in default. Deliberately not a
    /// `default_value`: that would make "not given" indistinguishable from
    /// "given the default", and the config file could never be consulted.
    #[arg(long, global = true)]
    pin_dir: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Load the program, attach it to an interface, and report what it drops.
    Run(RunArgs),

    /// Block one or more addresses or CIDRs.
    Block {
        /// Addresses or CIDRs. A bare address means that single host.
        #[arg(required = true)]
        targets: Vec<String>,
        /// Expire the block after this long (`30s`, `10m`, `4h`, `7d`).
        /// Without it the block is permanent.
        #[arg(long)]
        ttl: Option<String>,
    },

    /// Remove blocks. The prefix must match the one that was added.
    Unblock {
        #[arg(required = true)]
        targets: Vec<String>,
    },

    /// Exempt addresses from every check, including the rate limiters.
    Allow {
        #[arg(required = true)]
        targets: Vec<String>,
    },

    /// Remove allowlist entries.
    Unallow {
        #[arg(required = true)]
        targets: Vec<String>,
    },

    /// Show the blocklist, allowlist, or port rules.
    List {
        #[arg(value_enum, default_value_t = ListWhat::Blocklist)]
        what: ListWhat,
    },

    /// Add a port rule.
    Port {
        /// `tcp` or `udp`.
        proto: String,
        port: u16,
        /// `drop` refuses the port outright; `pass` exempts it from the
        /// per-source rate limiters (the interface-wide budget still applies).
        #[arg(value_enum)]
        action: PortAction,
    },

    /// Remove a port rule.
    Unport { proto: String, port: u16 },

    /// Show counters.
    Stats {
        /// Refresh continuously instead of printing once.
        #[arg(short, long)]
        watch: bool,
        /// Seconds between refreshes in `--watch` mode.
        #[arg(short, long, default_value_t = 2)]
        interval: u64,
    },

    /// Stream drop events as they happen.
    Events {
        /// Stop after this many events.
        #[arg(short, long)]
        count: Option<usize>,
    },

    /// Show the live configuration.
    Status,

    /// Change one live tunable.
    Set {
        /// Rates: per-ip-pps, per-ip-burst, syn-pps, syn-burst, icmp-pps,
        /// icmp-burst, global-pps, global-burst.
        /// Policy: aggregate-prefix-v4, aggregate-prefix-v6, drop-fragments,
        /// drop-bad-tcp-flags, drop-bogon-sources, drop-malformed,
        /// event-sample-shift.
        ///
        /// global-pps and global-burst are given as an aggregate across all
        /// CPUs, matching the config file.
        key: String,
        value: String,
    },

    /// Make the program a pass-through without detaching it.
    Disable,

    /// Undo `disable`.
    Enable,

    /// Classify and count as usual, but never actually drop.
    Monitor {
        #[arg(value_parser = ["on", "off"])]
        state: String,
    },

    /// Delete the pinned maps, discarding all rules and counters.
    Unload {
        /// Required, because this throws away the live blocklist.
        #[arg(long)]
        confirm: bool,
    },
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum ListWhat {
    Blocklist,
    Allowlist,
    Ports,
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum PortAction {
    Drop,
    Pass,
}

#[derive(Args)]
struct RunArgs {
    /// Interface to protect. Overrides the config file.
    #[arg(short, long)]
    iface: Option<String>,

    /// XDP attachment mode: `auto`, `driver`, `skb`, or `hw`.
    ///
    /// `driver` is where the performance comes from. `skb` is the fallback for
    /// veth pairs and other virtual interfaces, and is what the network
    /// namespace test harness uses.
    #[arg(short, long)]
    mode: Option<String>,

    /// Policy file.
    #[arg(short, long)]
    config: Option<PathBuf>,

    /// Count and report as usual, but never drop. Overrides the config file.
    #[arg(long)]
    monitor_only: bool,

    /// Seconds between stats lines. `0` prints nothing until exit.
    #[arg(long)]
    stats_interval: Option<u64>,

    /// Also print every sampled drop event.
    #[arg(long)]
    show_events: bool,
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    // The banner is decorative, so it is fenced in on three sides: only for
    // `run`, only to a terminal, and only after parsing. Printing it earlier put
    // it ahead of `--version` and in front of `stats` output that another
    // program might be parsing, and repeated it in the journal on every restart.
    if matches!(cli.command, Command::Run(_)) && std::io::stdout().is_terminal() {
        print_banner();
    }

    // Only `run` has a config file to consult, so it resolves its own pin
    // directory; everything else takes the flag or the built-in default.
    let pin_dir = cli
        .pin_dir
        .clone()
        .unwrap_or_else(|| PathBuf::from(DEFAULT_PIN_DIR));

    match cli.command {
        Command::Run(args) => cmd_run(cli.pin_dir.as_deref(), args),
        Command::Block { targets, ttl } => cmd_block(&pin_dir, &targets, ttl.as_deref()),
        Command::Unblock { targets } => cmd_unblock(&pin_dir, &targets),
        Command::Allow { targets } => cmd_allow(&pin_dir, &targets),
        Command::Unallow { targets } => cmd_unallow(&pin_dir, &targets),
        Command::List { what } => cmd_list(&pin_dir, what),
        Command::Port {
            proto,
            port,
            action,
        } => cmd_port(&pin_dir, &proto, port, action),
        Command::Unport { proto, port } => cmd_unport(&pin_dir, &proto, port),
        Command::Stats { watch, interval } => cmd_stats(&pin_dir, watch, interval),
        Command::Events { count } => cmd_events(&pin_dir, count),
        Command::Status => cmd_status(&pin_dir),
        Command::Set { key, value } => cmd_set(&pin_dir, &key, &value),
        Command::Disable => cmd_toggle(&pin_dir, false),
        Command::Enable => cmd_toggle(&pin_dir, true),
        Command::Monitor { state } => cmd_monitor(&pin_dir, state == "on"),
        Command::Unload { confirm } => cmd_unload(&pin_dir, confirm),
    }
}

/// Prints the startup banner, or nothing at all.
///
/// Every failure here is swallowed: a font that will not render is not a reason
/// to refuse to start a firewall, which is what the two `unwrap`s this replaces
/// would have done.
fn print_banner() {
    if let Ok(font) = FIGlet::standard()
        && let Some(art) = font.convert("Vanguard NSDAP")
    {
        println!("{art}");
    }
}

// ------------------------------------------------------------------------ run

fn cmd_run(pin_dir_flag: Option<&Path>, args: RunArgs) -> anyhow::Result<()> {
    let mut file_config = match &args.config {
        Some(path) => FileConfig::load(path)?,
        None => FileConfig::default(),
    };

    // Command-line flags win over the file, so an operator can flip a single
    // setting for one run without editing the policy.
    if let Some(iface) = &args.iface {
        file_config.general.interface = Some(iface.clone());
    }
    if let Some(mode) = &args.mode {
        file_config.general.mode = mode.clone();
    }
    if args.monitor_only {
        file_config.general.monitor_only = true;
    }
    if let Some(interval) = args.stats_interval {
        file_config.general.stats_interval = interval;
    }

    // Same precedence as every other setting here: the flag wins over the file.
    let pin_dir = resolve_pin_dir(pin_dir_flag, &file_config.general.pin_dir);

    let interface =
        file_config.general.interface.clone().context(
            "no interface given: pass --iface or set general.interface in the config file",
        )?;
    let mode = parse_mode(&file_config.general.mode)?;
    let stats_interval = file_config.general.stats_interval;
    let monitor_only = file_config.general.monitor_only;

    let resolved = file_config.resolve()?;

    // Everything above this point can fail without having touched the kernel.
    let mut ebpf = load(&pin_dir)?;
    attach(&mut ebpf, &interface, mode)?;

    let pinned = PinnedMaps::open(&pin_dir)?;
    apply_policy(&pinned, &resolved)?;

    println!(
        "vanguard is protecting {interface} in {} mode",
        mode_name(mode)
    );
    println!("  maps pinned at   {}", pin_dir.display());
    println!("  CPUs             {}", nr_cpus()?);
    if monitor_only {
        println!(
            "  MONITOR ONLY     nothing will actually be dropped; \
             the counters read as \"would drop\""
        );
    }
    println!(
        "  rules            {} blocked, {} allowed, {} port rules",
        resolved.blocklist.len(),
        resolved.allowlist.len(),
        resolved.port_rules.len()
    );
    println!(
        "\nRules can be changed from another shell while this runs:\n  \
         vanguard-firewall block <ip>      vanguard-firewall set per-ip-pps <n>\n"
    );

    run_loop(&pinned, stats_interval, monitor_only, args.show_events)?;

    // Dropping `ebpf` detaches the program. The maps stay pinned, so the
    // blocklist survives to the next start.
    drop(ebpf);
    println!(
        "detached from {interface}; pinned maps left in place at {}",
        pin_dir.display()
    );
    Ok(())
}

/// The foreground loop: drain events, print rates, exit cleanly on a signal.
fn run_loop(
    pinned: &PinnedMaps,
    stats_interval: u64,
    monitor_only: bool,
    show_events: bool,
) -> anyhow::Result<()> {
    let term = Arc::new(AtomicBool::new(false));
    for signal in [signal_hook::consts::SIGINT, signal_hook::consts::SIGTERM] {
        signal_hook::flag::register(signal, Arc::clone(&term))
            .with_context(|| format!("cannot install handler for signal {signal}"))?;
    }

    let mut ring = pinned.events()?;
    let start = Snapshot::read(pinned)?;
    let mut previous = start.clone();
    let mut previous_at = Instant::now();

    if show_events {
        println!("{}", event_header());
    }

    while !term.load(Ordering::Relaxed) {
        // A short poll rather than a sleep: the ring fills in microseconds
        // under a real flood, and we want to be woken rather than to spin.
        let readable = wait_readable(ring.as_fd(), Duration::from_millis(200))
            .context("poll on the event ring failed")?;

        if readable {
            // Drained whether or not we are printing. Leaving records in the
            // ring would make `poll` return immediately every time and turn
            // this loop into a spin.
            let events = drain(&mut ring, 512);
            if show_events {
                for event in &events {
                    println!("{}", format_event(event));
                }
            }
        }

        if stats_interval > 0 && previous_at.elapsed() >= Duration::from_secs(stats_interval) {
            let now = Snapshot::read(pinned)?;
            let elapsed = previous_at.elapsed();
            print!(
                "{}",
                render_rates(&now.delta(&previous), elapsed, monitor_only)
            );
            println!();
            previous = now;
            previous_at = Instant::now();
        }
    }

    println!("\nsignal received, shutting down\n");
    let final_snapshot = Snapshot::read(pinned)?;
    println!("Totals for this run:");
    print!(
        "{}",
        render_totals(&final_snapshot.delta(&start), monitor_only)
    );
    Ok(())
}

// -------------------------------------------------------------- list mutation

fn cmd_block(pin_dir: &Path, targets: &[String], ttl: Option<&str>) -> anyhow::Result<()> {
    // Everything knowable without privilege is checked first, so a mistyped
    // address reports itself rather than hiding behind "the firewall is not
    // loaded" on a machine where it happens not to be running.
    let cidrs = parse_targets(targets)?;
    let ttl_duration = ttl.map(parse_duration).transpose()?;

    let pinned = PinnedMaps::open(pin_dir)?;
    pinned.read_config()?;

    let now = monotonic_ns();
    // Zero means permanent, which is what the data plane checks for.
    let expires_ns = ttl_duration.map_or(0, |d| now + d.as_nanos() as u64);
    let entry = BlockEntry {
        expires_ns,
        added_ns: now,
        flags: 0,
        _pad: 0,
    };

    let mut v4 = pinned.blocklist_v4()?;
    let mut v6 = pinned.blocklist_v6()?;

    for cidr in &cidrs {
        match cidr {
            Cidr::V4 { addr, prefix } => v4.insert(&Key::new(*prefix, *addr), entry, 0)?,
            Cidr::V6 { addr, prefix } => v6.insert(&Key::new(*prefix, *addr), entry, 0)?,
        }
        match ttl {
            Some(spec) => println!("blocked {cidr} for {spec}"),
            None => println!("blocked {cidr}"),
        }
    }
    Ok(())
}

fn cmd_unblock(pin_dir: &Path, targets: &[String]) -> anyhow::Result<()> {
    let cidrs = parse_targets(targets)?;
    let pinned = PinnedMaps::open(pin_dir)?;
    let mut v4 = pinned.blocklist_v4()?;
    let mut v6 = pinned.blocklist_v6()?;

    for cidr in &cidrs {
        let result = match cidr {
            Cidr::V4 { addr, prefix } => v4.remove(&Key::new(*prefix, *addr)),
            Cidr::V6 { addr, prefix } => v6.remove(&Key::new(*prefix, *addr)),
        };
        match result {
            Ok(()) => println!("unblocked {cidr}"),
            // The LPM trie deletes by exact prefix, not by longest match, so
            // this is the common "you have to name the prefix you added" case.
            Err(_) => println!(
                "{cidr} was not blocked (deletion needs the exact prefix; \
                 run `list blocklist` to see what is there)"
            ),
        }
    }
    Ok(())
}

fn cmd_allow(pin_dir: &Path, targets: &[String]) -> anyhow::Result<()> {
    let cidrs = parse_targets(targets)?;
    let pinned = PinnedMaps::open(pin_dir)?;
    pinned.read_config()?;
    let mut v4 = pinned.allowlist_v4()?;
    let mut v6 = pinned.allowlist_v6()?;

    for cidr in &cidrs {
        match cidr {
            Cidr::V4 { addr, prefix } => v4.insert(&Key::new(*prefix, *addr), 1u8, 0)?,
            Cidr::V6 { addr, prefix } => v6.insert(&Key::new(*prefix, *addr), 1u8, 0)?,
        }
        println!("allowed {cidr} (exempt from every check)");
    }
    Ok(())
}

fn cmd_unallow(pin_dir: &Path, targets: &[String]) -> anyhow::Result<()> {
    let cidrs = parse_targets(targets)?;
    let pinned = PinnedMaps::open(pin_dir)?;
    let mut v4 = pinned.allowlist_v4()?;
    let mut v6 = pinned.allowlist_v6()?;

    for cidr in &cidrs {
        let result = match cidr {
            Cidr::V4 { addr, prefix } => v4.remove(&Key::new(*prefix, *addr)),
            Cidr::V6 { addr, prefix } => v6.remove(&Key::new(*prefix, *addr)),
        };
        match result {
            Ok(()) => println!("removed {cidr} from the allowlist"),
            Err(_) => println!("{cidr} was not on the allowlist"),
        }
    }
    Ok(())
}

fn cmd_port(pin_dir: &Path, proto: &str, port: u16, action: PortAction) -> anyhow::Result<()> {
    if port == 0 {
        bail!("port 0 is not a real port");
    }
    let proto_num = parse_proto(proto)?;
    let pinned = PinnedMaps::open(pin_dir)?;
    pinned.read_config()?;
    let value = match action {
        PortAction::Drop => PORT_ACTION_DROP,
        PortAction::Pass => PORT_ACTION_PASS,
    };

    let mut rules = pinned.port_rules()?;
    rules.insert(PortKey::new(proto_num, port), value, 0)?;

    match action {
        PortAction::Drop => println!("dropping all {proto}/{port} traffic"),
        PortAction::Pass => println!(
            "{proto}/{port} exempt from the per-source rate limiters \
             (the interface-wide budget still applies)"
        ),
    }
    Ok(())
}

fn cmd_unport(pin_dir: &Path, proto: &str, port: u16) -> anyhow::Result<()> {
    let proto_num = parse_proto(proto)?;
    let pinned = PinnedMaps::open(pin_dir)?;
    let mut rules = pinned.port_rules()?;
    match rules.remove(&PortKey::new(proto_num, port)) {
        Ok(()) => println!("removed the {proto}/{port} rule"),
        Err(_) => println!("no rule for {proto}/{port}"),
    }
    Ok(())
}

fn cmd_list(pin_dir: &Path, what: ListWhat) -> anyhow::Result<()> {
    let pinned = PinnedMaps::open(pin_dir)?;
    let now = monotonic_ns();

    match what {
        ListWhat::Blocklist => {
            let mut rows = Vec::new();
            for entry in pinned.blocklist_v4()?.iter() {
                let (key, value) = entry?;
                rows.push((
                    Cidr::from_key_v4(key.data(), key.prefix_len()).to_string(),
                    value,
                ));
            }
            for entry in pinned.blocklist_v6()?.iter() {
                let (key, value) = entry?;
                rows.push((
                    Cidr::from_key_v6(key.data(), key.prefix_len()).to_string(),
                    value,
                ));
            }

            if rows.is_empty() {
                println!("the blocklist is empty");
                return Ok(());
            }
            // Sorted by prefix text only; `BlockEntry` has no meaningful order.
            rows.sort_by(|a, b| a.0.cmp(&b.0));
            println!("{:<44} {:<14} added", "prefix", "expires");
            println!("{:-<78}", "");
            for (prefix, entry) in rows {
                let expires = if entry.expires_ns == 0 {
                    "never".to_string()
                } else if entry.expires_ns <= now {
                    // Expiry is enforced in the data plane, so a lapsed entry
                    // is already inert; it just has not been swept yet.
                    "expired".to_string()
                } else {
                    format!("in {}", format_duration_ns(entry.expires_ns - now))
                };
                let added = format!(
                    "{} ago",
                    format_duration_ns(now.saturating_sub(entry.added_ns))
                );
                println!("{prefix:<44} {expires:<14} {added}");
            }
        }
        ListWhat::Allowlist => {
            let mut rows = Vec::new();
            for entry in pinned.allowlist_v4()?.iter() {
                let (key, _) = entry?;
                rows.push(Cidr::from_key_v4(key.data(), key.prefix_len()).to_string());
            }
            for entry in pinned.allowlist_v6()?.iter() {
                let (key, _) = entry?;
                rows.push(Cidr::from_key_v6(key.data(), key.prefix_len()).to_string());
            }
            if rows.is_empty() {
                println!("the allowlist is empty");
                return Ok(());
            }
            rows.sort();
            for row in rows {
                println!("{row}");
            }
        }
        ListWhat::Ports => {
            let rules = pinned.port_rules()?;
            let mut rows = Vec::new();
            for entry in rules.iter() {
                let (key, action) = entry?;
                let action = match action {
                    PORT_ACTION_DROP => "drop",
                    PORT_ACTION_PASS => "pass (skips per-source limits)",
                    _ => "unknown",
                };
                rows.push((
                    vanguard::net::proto_name(key.proto),
                    key.port,
                    action.to_string(),
                ));
            }
            if rows.is_empty() {
                println!("no port rules");
                return Ok(());
            }
            rows.sort();
            println!("{:<6} {:>6}  action", "proto", "port");
            println!("{:-<48}", "");
            for (proto, port, action) in rows {
                println!("{proto:<6} {port:>6}  {action}");
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- observation

fn cmd_stats(pin_dir: &Path, watch: bool, interval: u64) -> anyhow::Result<()> {
    let pinned = PinnedMaps::open(pin_dir)?;
    let cfg = pinned.read_config()?;
    let monitor_only = cfg.monitor_only != 0;

    if !watch {
        print!("{}", render_totals(&Snapshot::read(&pinned)?, monitor_only));
        return Ok(());
    }

    let interval = Duration::from_secs(interval.max(1));
    let term = Arc::new(AtomicBool::new(false));
    for signal in [signal_hook::consts::SIGINT, signal_hook::consts::SIGTERM] {
        signal_hook::flag::register(signal, Arc::clone(&term))?;
    }

    let mut previous = Snapshot::read(&pinned)?;
    let mut previous_at = Instant::now();

    while !term.load(Ordering::Relaxed) {
        std::thread::sleep(Duration::from_millis(200));
        if previous_at.elapsed() < interval {
            continue;
        }
        let now = Snapshot::read(&pinned)?;
        let elapsed = previous_at.elapsed();
        print!(
            "{}",
            render_rates(&now.delta(&previous), elapsed, monitor_only)
        );
        println!();
        previous = now;
        previous_at = Instant::now();
    }
    Ok(())
}

fn cmd_events(pin_dir: &Path, count: Option<usize>) -> anyhow::Result<()> {
    let pinned = PinnedMaps::open(pin_dir)?;
    let cfg = pinned.read_config()?;
    if cfg.event_sample_shift > 0 {
        println!(
            "(sampling one drop in {}; lower policy.event_sample_shift to see more)",
            1u64 << cfg.event_sample_shift
        );
    }

    let mut ring = pinned.events()?;
    let term = Arc::new(AtomicBool::new(false));
    for signal in [signal_hook::consts::SIGINT, signal_hook::consts::SIGTERM] {
        signal_hook::flag::register(signal, Arc::clone(&term))?;
    }

    println!("{}", event_header());
    let mut seen = 0usize;

    while !term.load(Ordering::Relaxed) {
        if wait_readable(ring.as_fd(), Duration::from_millis(250))? {
            for event in drain(&mut ring, 512) {
                println!("{}", format_event(&event));
                seen += 1;
                if let Some(limit) = count
                    && seen >= limit
                {
                    return Ok(());
                }
            }
        }
    }
    Ok(())
}

fn cmd_status(pin_dir: &Path) -> anyhow::Result<()> {
    let pinned = PinnedMaps::open(pin_dir)?;
    let cfg = pinned.read_config()?;
    let cpus = nr_cpus()?;

    let on_off = |v: u32| if v != 0 { "on" } else { "off" };
    let limit = |v: u32| {
        if v == 0 {
            "disabled".to_string()
        } else {
            group_digits(u64::from(v))
        }
    };

    println!("pin directory        {}", pinned.dir().display());
    println!("ABI version          {}", cfg.abi_version);
    println!(
        "state                {}",
        if cfg.enabled == 0 {
            "DISABLED (pass-through)"
        } else if cfg.monitor_only != 0 {
            "MONITOR ONLY (counting, not dropping)"
        } else {
            "enforcing"
        }
    );
    println!();
    println!("per-source pps       {}", limit(cfg.per_ip_pps));
    println!("per-source burst     {}", limit(cfg.per_ip_burst));
    println!("SYN pps              {}", limit(cfg.syn_pps));
    println!("SYN burst            {}", limit(cfg.syn_burst));
    println!("ICMP pps             {}", limit(cfg.icmp_pps));
    println!("ICMP burst           {}", limit(cfg.icmp_burst));
    println!(
        "interface pps        {} ({} per CPU x {cpus} CPUs)",
        limit(cfg.global_pps_per_cpu.saturating_mul(cpus)),
        limit(cfg.global_pps_per_cpu),
    );
    println!(
        "interface burst      {} ({} per CPU)",
        limit(cfg.global_burst_per_cpu.saturating_mul(cpus)),
        limit(cfg.global_burst_per_cpu),
    );
    println!();
    println!(
        "rate aggregation     /{} (v4), /{} (v6)",
        cfg.aggregate_prefix_v4, cfg.aggregate_prefix_v6
    );
    println!("drop fragments       {}", on_off(cfg.drop_fragments));
    println!("drop bad TCP flags   {}", on_off(cfg.drop_bad_tcp_flags));
    println!("drop bogon sources   {}", on_off(cfg.drop_bogon_sources));
    println!("drop malformed       {}", on_off(cfg.drop_malformed));
    println!(
        "event sampling       {}",
        if cfg.event_sample_shift == 0 {
            "every drop".to_string()
        } else {
            format!("1 in {}", 1u64 << cfg.event_sample_shift)
        }
    );

    let snapshot = Snapshot::read(&pinned)?;
    if snapshot.is_empty() {
        println!(
            "\nNo packets counted yet. Is the program attached? \
             `run` must be active for traffic to be inspected."
        );
    } else {
        println!(
            "\n{} packets passed, {} {} since load",
            group_digits(snapshot.total_passed().packets),
            group_digits(snapshot.total_dropped().packets),
            if cfg.monitor_only != 0 {
                "would have been dropped"
            } else {
                "dropped"
            },
        );
    }
    Ok(())
}

// ------------------------------------------------------------------- tuning

fn cmd_set(pin_dir: &Path, key: &str, value: &str) -> anyhow::Result<()> {
    // Validated before the pin directory is opened, so a mistyped key reports
    // itself instead of hiding behind "the firewall is not loaded".
    let edit = parse_setting(key, value, nr_cpus()?)?;

    let pinned = PinnedMaps::open(pin_dir)?;
    let cfg = update_config(&pinned, |cfg| {
        edit(cfg);
        Ok(())
    })?;

    println!(
        "{} = {value}",
        key.trim().to_ascii_lowercase().replace('_', "-")
    );
    if cfg.monitor_only != 0 {
        println!("(monitor mode is on, so this changes what is counted, not what is dropped)");
    }
    Ok(())
}

fn cmd_toggle(pin_dir: &Path, enable: bool) -> anyhow::Result<()> {
    let pinned = PinnedMaps::open(pin_dir)?;
    update_config(&pinned, |cfg| {
        cfg.enabled = u32::from(enable);
        Ok(())
    })?;

    if enable {
        println!("enforcing again");
    } else {
        println!(
            "disabled: every packet now passes untouched.\n\
             The program is still attached and the rules are still there, so \
             `enable` restores enforcement instantly."
        );
    }
    Ok(())
}

fn cmd_monitor(pin_dir: &Path, on: bool) -> anyhow::Result<()> {
    let pinned = PinnedMaps::open(pin_dir)?;
    update_config(&pinned, |cfg| {
        cfg.monitor_only = u32::from(on);
        Ok(())
    })?;

    if on {
        println!(
            "monitor mode on: packets are classified and counted but never dropped.\n\
             Watch `stats` -- the drop rows now mean \"would have dropped\"."
        );
    } else {
        println!("monitor mode off: policy is being enforced");
    }
    Ok(())
}

fn cmd_unload(pin_dir: &Path, confirm: bool) -> anyhow::Result<()> {
    if !confirm {
        bail!(
            "this deletes every rule and counter in {}.\n\
             If the firewall is running, stop it first (its rules would be \
             recreated on the next start anyway).\n\
             Re-run with --confirm if that is what you want.",
            pin_dir.display()
        );
    }
    remove_pins(pin_dir)?;
    println!("removed {}", pin_dir.display());
    Ok(())
}

// -------------------------------------------------------------------- helpers

/// Parses every target before applying any of them.
///
/// A typo in the third of five arguments should not leave two rules half
/// applied and no clear record of which.
fn parse_targets(targets: &[String]) -> anyhow::Result<Vec<Cidr>> {
    let mut out = Vec::with_capacity(targets.len());
    for target in targets {
        out.push(
            target
                .parse::<Cidr>()
                .with_context(|| format!("cannot parse `{target}`"))?,
        );
    }
    Ok(out)
}
