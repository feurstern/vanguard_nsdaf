//! `vanguard-firewall` -- the command line.
use figlet_rs::FIGlet;
use std::{
    collections::BTreeSet,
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
    config::{
        DEFAULT_PIN_DIR, FileConfig, check_port_rule, direction_name, parse_setting,
        resolve_pin_dir,
    },
    events::{discard_backlog, drain, event_header, format_event, wait_readable},
    loader::{
        Reconciled, apply_policy, attach, load, mode_name, online_cpu_count, parse_mode,
        remove_pins, rx_cpu_count, rx_queue_count, update_config,
    },
    maps::{MAP_CONFIG, PinnedMaps},
    net::{Cidr, parse_proto},
    state::{LiveState, SAVE_INTERVAL, checkpoint, unix_now_ns},
    stats::{Snapshot, group_digits, render_rates, render_totals},
};
use vanguard_common::{
    ALLOW_CONFIG, ALLOW_LIVE, BLOCK_FLAG_CONFIG, BlockEntry, PORT_ACTION_DROP, PORT_ACTION_PASS,
    PORT_DIR_DST, PORT_DIR_SRC, PORT_FLAG_CONFIG, PortKey, port_action,
};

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
        /// Match the *source* port instead of the destination port. This is
        /// how reflection/amplification floods are caught: they arrive from
        /// the reflector's port (11211, 19, 1900...) to any destination port.
        /// Source rules can only `drop`.
        #[arg(long)]
        src: bool,
    },

    /// Remove a port rule.
    Unport {
        proto: String,
        port: u16,
        /// Remove the source-port rule rather than the destination-port one.
        #[arg(long)]
        src: bool,
    },

    /// Apply a policy file to the running firewall without restarting it.
    ///
    /// The same thing a restart does to the maps -- limits rewritten, entries
    /// the file no longer lists removed -- but without detaching the program,
    /// so there is no unprotected window and no NIC reset. This is what
    /// `systemctl reload vanguard@<iface>` runs.
    Apply {
        /// Policy file.
        #[arg(short, long)]
        config: PathBuf,
    },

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
    ///
    /// Without it the daemon leaves the event ring alone, so that
    /// `vanguard-firewall events` in another shell is its only reader and
    /// sees every sampled event rather than whatever the two did not race for.
    #[arg(long)]
    show_events: bool,

    /// Keep live rules (`block`, `allow`, `port`) in this file, so they
    /// survive a reboot.
    ///
    /// Written every 30 seconds and at shutdown. Read back only when the pin
    /// directory did not exist yet -- after a reboot or an `unload` -- never
    /// over maps that are still there.
    #[arg(long)]
    state_file: Option<PathBuf>,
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
            src,
        } => cmd_port(&pin_dir, &proto, port, action, src),
        Command::Unport { proto, port, src } => cmd_unport(&pin_dir, &proto, port, src),
        Command::Apply { config } => cmd_apply(&pin_dir, &config),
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
        && let Some(art) = font.convert("Vanguard NSDAF")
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

    // Asked before `load`, which creates the directory: a missing config map
    // means there is nothing to carry over, so this start is the one that may
    // restore the state file. A restart with the maps still pinned must not,
    // or it would resurrect rules the operator removed while it was down.
    let fresh = !pin_dir.join(MAP_CONFIG).exists();

    // Everything above this point can fail without having touched the kernel.
    let mut ebpf = load(&pin_dir)?;
    attach(&mut ebpf, &interface, mode)?;

    let pinned = PinnedMaps::open(&pin_dir)?;

    // Restored before the policy is applied, so the config file's entries win
    // over stale saved ones and the limiters are not armed until both are in.
    let start = match (&args.state_file, fresh) {
        (Some(path), true) => restore_state(&pinned, path),
        _ => StateStart::Ready(None),
    };
    let (restored, unreadable) = match start {
        StateStart::Ready(report) => (report, false),
        StateStart::Unreadable => (None, true),
    };

    // The interface-wide budget is a per-CPU token bucket, and only the CPUs
    // that service this interface's RX queues ever draw on it. Dividing by
    // anything else makes the real limit a fraction of the configured one.
    let online = online_cpu_count()?;
    let sysfs = Path::new("/sys/class/net");
    let detected = rx_cpu_count(sysfs, &interface, online);
    if rx_queue_count(sysfs, &interface).is_none() {
        eprintln!(
            "warning: cannot read the RX queue count for {interface}; \
             assuming {detected}. Set limits.global_cpus to be sure."
        );
    }
    let divisor = resolved.global_divisor(detected);

    let reconciled = apply_policy(&pinned, &resolved, divisor)?;

    println!(
        "vanguard is protecting {interface} in {} mode",
        mode_name(mode)
    );
    println!("  maps pinned at   {}", pin_dir.display());
    println!("  RX CPUs          {divisor} (of {online} online)");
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
    if let Some(report) = &restored {
        println!(
            "  restored         {} live rules from {} ({} expired while down)",
            report.restored,
            args.state_file.as_ref().map_or_else(
                || String::from("the state file"),
                |p| p.display().to_string()
            ),
            report.expired
        );
    }
    print_reconciled(&reconciled);
    println!(
        "\nRules can be changed from another shell while this runs:\n  \
         vanguard-firewall block <ip>      vanguard-firewall set per-ip-pps <n>\n"
    );

    // An unreadable state file is left strictly alone. Overwriting it would
    // turn one bad read into the permanent loss of every block an operator
    // had added by hand -- the very thing the file exists to prevent.
    let save_to = if unreadable {
        eprintln!(
            "warning: live rules will NOT be saved this run, so that {} is \
             left as it is. Move it aside and restart to resume saving.",
            args.state_file
                .as_ref()
                .map_or_else(String::new, |p| p.display().to_string())
        );
        None
    } else {
        args.state_file.as_deref()
    };

    run_loop(
        &pinned,
        stats_interval,
        monitor_only,
        args.show_events,
        save_to,
    )?;

    // Dropping `ebpf` detaches the program. The maps stay pinned, so the
    // blocklist survives to the next start.
    drop(ebpf);
    println!(
        "detached from {interface}; pinned maps left in place at {}",
        pin_dir.display()
    );
    Ok(())
}

/// How the state file was left after a start tried to read it.
enum StateStart {
    /// Nothing to restore, or restored as well as it could be. Saving over
    /// the file from now on is safe.
    Ready(Option<vanguard::state::Restored>),
    /// The file is there and could not be read. Its contents are unknown, so
    /// the daemon must not write over them.
    Unreadable,
}

/// Reads the state file into the freshly created maps.
///
/// Never fatal. A state file that is missing, unreadable or half corrupt is a
/// reason to start with fewer live rules and say so, not a reason to leave the
/// interface unprotected.
fn restore_state(pinned: &PinnedMaps, path: &Path) -> StateStart {
    let loaded = match LiveState::load(path) {
        Ok(Some(loaded)) => loaded,
        // No file yet: the first start on this machine.
        Ok(None) => return StateStart::Ready(None),
        Err(err) => {
            eprintln!("warning: cannot read {}: {err:#}", path.display());
            return StateStart::Unreadable;
        }
    };
    let (state, warnings) = loaded;
    // Individual bad lines are survivable -- the rest of the file still
    // parsed, and the checkpoint that rewrites it will drop the bad ones.
    for warning in &warnings {
        eprintln!("warning: {}: {warning}", path.display());
    }
    match state.restore(pinned, monotonic_ns(), unix_now_ns()) {
        Ok(report) => StateStart::Ready(Some(report)),
        Err(err) => {
            eprintln!(
                "warning: cannot restore live rules from {}: {err:#}",
                path.display()
            );
            // The file read fine; the maps are the problem. Nothing to protect
            // the file from, and the next checkpoint will refresh it.
            StateStart::Ready(None)
        }
    }
}

/// Reports entries an earlier version of the config file had installed and
/// this one no longer lists.
fn print_reconciled(reconciled: &Reconciled) {
    if reconciled.removed.is_empty() {
        return;
    }
    println!(
        "  removed          {} entries the config file no longer lists:",
        reconciled.removed.len()
    );
    for line in &reconciled.removed {
        println!("                   {line}");
    }
}

/// The foreground loop: print rates, save live rules, exit cleanly on a signal.
///
/// The event ring is opened only with `--show-events`. A ring buffer has a
/// single consumer position, so a daemon draining it in the background would
/// take records away from an operator running `vanguard-firewall events`, and
/// each would see an arbitrary half of the stream. Leaving it alone by default
/// makes that command the only reader. The ring overwrites nothing when it
/// fills: the data plane counts the loss and carries on.
fn run_loop(
    pinned: &PinnedMaps,
    stats_interval: u64,
    monitor_only: bool,
    show_events: bool,
    state_file: Option<&Path>,
) -> anyhow::Result<()> {
    let term = Arc::new(AtomicBool::new(false));
    for signal in [signal_hook::consts::SIGINT, signal_hook::consts::SIGTERM] {
        signal_hook::flag::register(signal, Arc::clone(&term))
            .with_context(|| format!("cannot install handler for signal {signal}"))?;
    }

    let mut ring = if show_events {
        Some(pinned.events()?)
    } else {
        None
    };
    let start = Snapshot::read(pinned)?;
    let mut previous = start.clone();
    let mut previous_at = Instant::now();

    // Primed with what is already in the maps, so the first checkpoint only
    // writes if something actually changed after startup.
    let mut saved: Option<String> = None;
    let mut saved_at = Instant::now();
    let mut save_warned = false;
    if let Some(path) = state_file {
        save_state(pinned, path, &mut saved, &mut save_warned);
    }

    if show_events {
        println!("{}", event_header());
    }

    while !term.load(Ordering::Relaxed) {
        match &mut ring {
            // A short poll rather than a sleep: the ring fills in microseconds
            // under a real flood, and we want to be woken rather than to spin.
            Some(ring) => {
                let readable = wait_readable(ring.as_fd(), Duration::from_millis(200))
                    .context("poll on the event ring failed")?;
                if readable {
                    // Drained on every pass. Leaving records in the ring would
                    // make `poll` return immediately every time and turn this
                    // loop into a spin.
                    for event in drain(ring, 512) {
                        println!("{}", format_event(&event));
                    }
                }
            }
            None => std::thread::sleep(Duration::from_millis(200)),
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

        if let Some(path) = state_file
            && saved_at.elapsed() >= SAVE_INTERVAL
        {
            save_state(pinned, path, &mut saved, &mut save_warned);
            saved_at = Instant::now();
        }
    }

    println!("\nsignal received, shutting down\n");
    // The last word on what was live, written while the maps are still there.
    if let Some(path) = state_file {
        save_state(pinned, path, &mut saved, &mut save_warned);
    }
    let final_snapshot = Snapshot::read(pinned)?;
    println!("Totals for this run:");
    print!(
        "{}",
        render_totals(&final_snapshot.delta(&start), monitor_only)
    );
    Ok(())
}

/// Checkpoints the live rules, complaining at most once per outage.
///
/// A full or read-only `/var` must not stop a running firewall, so the error
/// is reported and the loop carries on. The flag keeps a lasting failure from
/// filling the journal with the same line every 30 seconds.
fn save_state(pinned: &PinnedMaps, path: &Path, saved: &mut Option<String>, warned: &mut bool) {
    match checkpoint(pinned, path, saved) {
        Ok(_) => *warned = false,
        Err(err) if !*warned => {
            eprintln!("warning: cannot save live rules to {}: {err:#}", path.display());
            *warned = true;
        }
        Err(_) => {}
    }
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
        // No config mark: this entry is the operator's, so reloading the
        // policy file leaves it alone.
        flags: 0,
        _pad: 0,
    };

    let owned = config_owned_blocks(&pinned)?;
    let mut v4 = pinned.blocklist_v4()?;
    let mut v6 = pinned.blocklist_v6()?;

    for cidr in &cidrs {
        // Overwriting would clear the config mark, and the entry would then
        // outlive the line in the file that put it there.
        if owned.contains(cidr) {
            println!("{cidr} is already blocked by the config file; left as it is");
            continue;
        }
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
    let owned = config_owned_blocks(&pinned)?;
    let mut v4 = pinned.blocklist_v4()?;
    let mut v6 = pinned.blocklist_v6()?;

    for cidr in &cidrs {
        let result = match cidr {
            Cidr::V4 { addr, prefix } => v4.remove(&Key::new(*prefix, *addr)),
            Cidr::V6 { addr, prefix } => v6.remove(&Key::new(*prefix, *addr)),
        };
        match result {
            Ok(()) => {
                println!("unblocked {cidr}");
                if owned.contains(cidr) {
                    println!(
                        "  (it is listed in the config file, so it comes back on the \
                         next reload or restart unless the line is removed there too)"
                    );
                }
            }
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
    let owned = config_owned_allows(&pinned)?;
    let mut v4 = pinned.allowlist_v4()?;
    let mut v6 = pinned.allowlist_v6()?;

    for cidr in &cidrs {
        if owned.contains(cidr) {
            println!("{cidr} is already allowed by the config file; left as it is");
            continue;
        }
        match cidr {
            Cidr::V4 { addr, prefix } => v4.insert(&Key::new(*prefix, *addr), ALLOW_LIVE, 0)?,
            Cidr::V6 { addr, prefix } => v6.insert(&Key::new(*prefix, *addr), ALLOW_LIVE, 0)?,
        }
        println!("allowed {cidr} (exempt from every check)");
    }
    Ok(())
}

fn cmd_unallow(pin_dir: &Path, targets: &[String]) -> anyhow::Result<()> {
    let cidrs = parse_targets(targets)?;
    let pinned = PinnedMaps::open(pin_dir)?;
    let owned = config_owned_allows(&pinned)?;
    let mut v4 = pinned.allowlist_v4()?;
    let mut v6 = pinned.allowlist_v6()?;

    for cidr in &cidrs {
        let result = match cidr {
            Cidr::V4 { addr, prefix } => v4.remove(&Key::new(*prefix, *addr)),
            Cidr::V6 { addr, prefix } => v6.remove(&Key::new(*prefix, *addr)),
        };
        match result {
            Ok(()) => {
                println!("removed {cidr} from the allowlist");
                if owned.contains(cidr) {
                    println!(
                        "  (it is listed in the config file, so it comes back on the \
                         next reload or restart unless the line is removed there too)"
                    );
                }
            }
            Err(_) => println!("{cidr} was not on the allowlist"),
        }
    }
    Ok(())
}

fn cmd_port(
    pin_dir: &Path,
    proto: &str,
    port: u16,
    action: PortAction,
    src: bool,
) -> anyhow::Result<()> {
    if port == 0 {
        bail!("port 0 is not a real port");
    }
    let dir = if src { PORT_DIR_SRC } else { PORT_DIR_DST };
    let value = match action {
        PortAction::Drop => PORT_ACTION_DROP,
        PortAction::Pass => PORT_ACTION_PASS,
    };
    check_port_rule(dir, value, proto, port)?;

    let proto_num = parse_proto(proto)?;
    let pinned = PinnedMaps::open(pin_dir)?;
    pinned.read_config()?;

    let key = PortKey::new(proto_num, port, dir);
    let mut rules = pinned.port_rules()?;
    // A key the config file owns keeps its mark, so changing the action by
    // hand does not quietly take the rule out of the file's reach.
    let flag = rules
        .get(&key, 0)
        .map_or(0, |existing| existing & PORT_FLAG_CONFIG);
    rules.insert(key, value | flag, 0)?;

    match (action, src) {
        (PortAction::Drop, false) => println!("dropping all traffic to {proto}/{port}"),
        (PortAction::Drop, true) => println!(
            "dropping all traffic from source port {proto}/{port} \
             (reflection and amplification replies)"
        ),
        (PortAction::Pass, _) => println!(
            "{proto}/{port} exempt from the per-source rate limiters \
             (the interface-wide budget still applies)"
        ),
    }
    if flag != 0 {
        println!(
            "  (this port is listed in the config file; the file's action \
             returns on the next reload or restart)"
        );
    }
    Ok(())
}

fn cmd_unport(pin_dir: &Path, proto: &str, port: u16, src: bool) -> anyhow::Result<()> {
    let proto_num = parse_proto(proto)?;
    let dir = if src { PORT_DIR_SRC } else { PORT_DIR_DST };
    let pinned = PinnedMaps::open(pin_dir)?;
    let mut rules = pinned.port_rules()?;
    let key = PortKey::new(proto_num, port, dir);
    let owned = rules.get(&key, 0).is_ok_and(|v| v & PORT_FLAG_CONFIG != 0);

    match rules.remove(&key) {
        Ok(()) => {
            println!("removed the {} {proto}/{port} rule", direction_name(dir));
            if owned {
                println!(
                    "  (it is listed in the config file, so it comes back on the \
                     next reload or restart unless the line is removed there too)"
                );
            }
        }
        Err(_) => println!("no {} rule for {proto}/{port}", direction_name(dir)),
    }
    Ok(())
}

/// Applies a policy file to maps that are already loaded.
///
/// Deliberately does not touch the program or its link: an operator reloading
/// a policy must not create a window in which the interface is unprotected,
/// and on some drivers re-attaching resets the NIC's queues.
fn cmd_apply(pin_dir: &Path, config: &Path) -> anyhow::Result<()> {
    let file_config = FileConfig::load(config)?;
    let resolved = file_config.resolve()?;

    let pinned = PinnedMaps::open(pin_dir)?;
    let cfg = pinned.read_config()?;

    // Reuse the divisor the running instance was started with. Recomputing it
    // here would need the interface name, which the policy file does not have
    // to carry, and would silently change the limits if it disagreed.
    let divisor = cfg.global_divisor.max(1);
    let reconciled = apply_policy(&pinned, &resolved, divisor)?;

    println!(
        "applied {}: {} blocked, {} allowed, {} port rules",
        config.display(),
        resolved.blocklist.len(),
        resolved.allowlist.len(),
        resolved.port_rules.len()
    );
    print_reconciled(&reconciled);
    if resolved.file.general.monitor_only {
        println!("monitor mode is on: nothing is actually dropped");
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
            println!("{:<40} {:<14} {:<7} added", "prefix", "expires", "source");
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
                let source = origin_name(entry.flags & BLOCK_FLAG_CONFIG != 0);
                println!("{prefix:<40} {expires:<14} {source:<7} {added}");
            }
        }
        ListWhat::Allowlist => {
            let mut rows = Vec::new();
            for entry in pinned.allowlist_v4()?.iter() {
                let (key, value) = entry?;
                rows.push((
                    Cidr::from_key_v4(key.data(), key.prefix_len()).to_string(),
                    value,
                ));
            }
            for entry in pinned.allowlist_v6()?.iter() {
                let (key, value) = entry?;
                rows.push((
                    Cidr::from_key_v6(key.data(), key.prefix_len()).to_string(),
                    value,
                ));
            }
            if rows.is_empty() {
                println!("the allowlist is empty");
                return Ok(());
            }
            rows.sort();
            println!("{:<40} source", "prefix");
            println!("{:-<48}", "");
            for (prefix, value) in rows {
                println!("{prefix:<40} {}", origin_name(value == ALLOW_CONFIG));
            }
        }
        ListWhat::Ports => {
            let rules = pinned.port_rules()?;
            let mut rows = Vec::new();
            for entry in rules.iter() {
                let (key, value) = entry?;
                let action = match port_action(value) {
                    PORT_ACTION_DROP => "drop",
                    PORT_ACTION_PASS => "pass (skips per-source limits)",
                    _ => "unknown",
                };
                rows.push((
                    vanguard::net::proto_name(key.proto),
                    key.port,
                    direction_name(key.dir),
                    origin_name(value & PORT_FLAG_CONFIG != 0),
                    action,
                ));
            }
            if rows.is_empty() {
                println!("no port rules");
                return Ok(());
            }
            rows.sort();
            println!(
                "{:<6} {:>6} {:<4} {:<7} action",
                "proto", "port", "dir", "source"
            );
            println!("{:-<62}", "");
            for (proto, port, dir, source, action) in rows {
                println!("{proto:<6} {port:>6} {dir:<4} {source:<7} {action}");
            }
        }
    }
    Ok(())
}

/// Where an entry came from, for the `source` column.
const fn origin_name(from_config: bool) -> &'static str {
    if from_config { "config" } else { "live" }
}

/// The blocklist prefixes the config file installed, by exact prefix.
///
/// Collected by iterating rather than by looking each one up: a lookup in an
/// LPM trie is a longest-prefix match, so asking about `10.1.2.3/32` would
/// answer about `10.0.0.0/8` if that is what is there.
fn config_owned_blocks(pinned: &PinnedMaps) -> anyhow::Result<BTreeSet<Cidr>> {
    let mut owned = BTreeSet::new();
    for entry in pinned.blocklist_v4()?.iter() {
        let (key, value) = entry?;
        if value.flags & BLOCK_FLAG_CONFIG != 0 {
            owned.insert(Cidr::from_key_v4(key.data(), key.prefix_len()));
        }
    }
    for entry in pinned.blocklist_v6()?.iter() {
        let (key, value) = entry?;
        if value.flags & BLOCK_FLAG_CONFIG != 0 {
            owned.insert(Cidr::from_key_v6(key.data(), key.prefix_len()));
        }
    }
    Ok(owned)
}

/// The allowlist prefixes the config file installed, by exact prefix.
fn config_owned_allows(pinned: &PinnedMaps) -> anyhow::Result<BTreeSet<Cidr>> {
    let mut owned = BTreeSet::new();
    for entry in pinned.allowlist_v4()?.iter() {
        let (key, value) = entry?;
        if value == ALLOW_CONFIG {
            owned.insert(Cidr::from_key_v4(key.data(), key.prefix_len()));
        }
    }
    for entry in pinned.allowlist_v6()?.iter() {
        let (key, value) = entry?;
        if value == ALLOW_CONFIG {
            owned.insert(Cidr::from_key_v6(key.data(), key.prefix_len()));
        }
    }
    Ok(owned)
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

    // Whatever accumulated before this command started is history, and under a
    // flood it is a full ring of it. Showing it would read as live traffic.
    let skipped = discard_backlog(&mut ring);
    if skipped > 0 {
        println!("(discarded {skipped} events that were already in the ring)");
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
    // What the running instance actually divided by, not what this process
    // would compute now: the two differ if the NIC's queue count changed.
    let cpus = cfg.global_divisor.max(1);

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
        "interface pps        {} ({} per RX CPU x {cpus} RX CPUs)",
        limit(cfg.global_pps_per_cpu.saturating_mul(cpus)),
        limit(cfg.global_pps_per_cpu),
    );
    println!(
        "interface burst      {} ({} per RX CPU)",
        limit(cfg.global_burst_per_cpu.saturating_mul(cpus)),
        limit(cfg.global_burst_per_cpu),
    );
    if cfg.global_pps_per_cpu != 0 {
        println!(
            "                     the budget is per-CPU, so a single flow -- which the \
             NIC steers\n                     to one queue -- is capped at the per-CPU share, \
             not the total"
        );
    }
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
    // itself instead of hiding behind "the firewall is not loaded". The edit
    // itself runs against the live config, so the aggregate limits are divided
    // by the divisor the running instance is actually using.
    let edit = parse_setting(key, value)?;

    let pinned = PinnedMaps::open(pin_dir)?;
    let cfg = update_config(&pinned, edit)?;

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
    println!(
        "The next `run` starts with an empty blocklist, unless it is given a \
         --state-file\nthat an earlier run wrote (the systemd unit passes one)."
    );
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
