/// println!/print! that exits quietly when stdout is closed (e.g. `| head`).
macro_rules! out {
    ($($t:tt)*) => {{
        use std::io::Write as _;
        if let Err(e) = writeln!(std::io::stdout(), $($t)*) {
            if e.kind() == std::io::ErrorKind::BrokenPipe {
                std::process::exit(0);
            }
        }
    }};
}

macro_rules! outp {
    ($($t:tt)*) => {{
        use std::io::Write as _;
        if let Err(e) = write!(std::io::stdout(), $($t)*) {
            if e.kind() == std::io::ErrorKind::BrokenPipe {
                std::process::exit(0);
            }
        }
    }};
}

mod banner;
mod discovery;
mod probe;
mod search;
mod sys;
mod targets;
mod tls;
mod udp;

use banner::{Banner, PortState};
use clap::{Args, Parser, Subcommand};
use discovery::discover;
use probe::{probe_tcp, ProbeConfig};
use search::{lookup, value_to_string, Facet, Query};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use sys::raise_fd_limit;
use targets::{
    expand_hosts, parse_cidr_lines, parse_cidrs, parse_ports, single_hosts, Permutation, Proto,
    TargetSpace, COMMON_PORTS, COMMON_UDP_PORTS,
};
use udp::{probe_udp, UdpConfig};
use tokio::sync::{mpsc, Semaphore};
use tokio::task::JoinSet;

#[derive(Parser, Debug)]
#[command(
    name = "lab_crawler",
    version,
    about = "Authorized network crawler: discover hosts, sweep TCP+UDP ports, fingerprint services into a JSONL index, then search it"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Discover live hosts, sweep TCP and UDP ports, and index service banners
    Scan(Box<ScanArgs>),
    /// Search the banner index with filters and facets
    Search(SearchArgs),
    /// Show everything indexed about one IP
    Host(HostArgs),
}

#[derive(Args, Debug)]
struct ScanArgs {
    /// Targets: IPs and/or CIDRs, comma separated (e.g. 192.168.1.0/24,10.0.0.5,::1)
    #[arg(long, alias = "ips", default_value = "127.0.0.1")]
    targets: String,

    /// File with one IP/CIDR per line (added to --targets)
    #[arg(long)]
    targets_file: Option<PathBuf>,

    /// IPs/CIDRs never to touch, comma separated
    #[arg(long, default_value = "")]
    exclude: String,

    /// File with one IP/CIDR per line to exclude
    #[arg(long)]
    exclude_file: Option<PathBuf>,

    /// Refuse to run if the targets expand to more addresses than this
    #[arg(long, default_value_t = 65_536)]
    max_hosts: u128,

    /// TCP ports: list/ranges, `all` (1-65535), `common`, or `none`
    #[arg(long, alias = "ports", default_value = "all")]
    tcp_ports: String,

    /// UDP ports: list/ranges, `all` (1-65535), `common`, or `none`
    #[arg(long, default_value = "all")]
    udp_ports: String,

    /// Quick scan: `common` TCP and UDP ports instead of all 65535 of each
    #[arg(long)]
    quick: bool,

    /// Scan every address instead of only hosts found alive by discovery
    #[arg(long)]
    no_discovery: bool,

    /// Per-probe wait during host discovery, in milliseconds
    #[arg(long, default_value_t = 1000)]
    discovery_ms: u64,

    /// Maximum probes in flight (raised open-file limit permitting)
    #[arg(long, default_value_t = 2048)]
    concurrency: usize,

    /// Maximum new probes per second (0 = unlimited)
    #[arg(long, default_value_t = 3000)]
    rate: u32,

    /// Seed for randomized target order (default: time based)
    #[arg(long)]
    seed: Option<u64>,

    /// Probe in sequential order instead of randomized
    #[arg(long)]
    no_shuffle: bool,

    /// TCP connect timeout in milliseconds
    #[arg(long, default_value_t = 1000)]
    connect_ms: u64,

    /// Wait for first banner byte, in milliseconds
    #[arg(long, default_value_t = 1200)]
    read_ms: u64,

    /// Overall per-service grab budget in milliseconds
    #[arg(long, default_value_t = 6000)]
    overall_ms: u64,

    /// Wait for each UDP reply, in milliseconds
    #[arg(long, default_value_t = 1000)]
    udp_timeout_ms: u64,

    /// Extra UDP sends when the first gets no reply
    #[arg(long, default_value_t = 1)]
    udp_retries: u32,

    /// User-Agent for HTTP probes
    #[arg(long, default_value = concat!("lab_crawler/", env!("CARGO_PKG_VERSION")))]
    user_agent: String,

    /// Server name to send in TLS SNI and HTTP Host
    #[arg(long)]
    sni: Option<String>,

    /// Don't retry silent TCP ports with a TLS handshake
    #[arg(long)]
    no_tls_fallback: bool,

    /// JSONL index to append banners to
    #[arg(long)]
    output: Option<PathBuf>,

    /// Also index closed/filtered/open|filtered ports (default: only open services)
    #[arg(long)]
    record_all: bool,

    /// Print closed/filtered ports to stdout too
    #[arg(long)]
    verbose: bool,

    /// Print each banner as JSON instead of a summary line
    #[arg(long)]
    json: bool,

    /// Seconds between progress reports on stderr (0 = off)
    #[arg(long, default_value_t = 10)]
    progress_secs: u64,
}

#[derive(Args, Debug)]
struct SearchArgs {
    /// Query, e.g. 'port:22 product:openssh -os:windows "ubuntu"'
    #[arg(default_value = "", allow_hyphen_values = true)]
    query: String,

    /// JSONL index file (repeat for several)
    #[arg(long, short, default_value = "scan.jsonl")]
    index: Vec<PathBuf>,

    /// Facets to summarize, e.g. port,product:10,ssl.cert.issuer_cn
    #[arg(long, value_delimiter = ',')]
    facets: Vec<String>,

    /// Maximum results to print
    #[arg(long, default_value_t = 20)]
    limit: usize,

    /// Only print the number of matches (and facets)
    #[arg(long)]
    count: bool,

    /// Include every historical banner, not just the latest per ip:port
    #[arg(long)]
    history: bool,

    /// Print matching documents as JSONL
    #[arg(long)]
    json: bool,
}

#[derive(Args, Debug)]
struct HostArgs {
    /// IP address to look up
    ip: String,

    /// JSONL index file (repeat for several)
    #[arg(long, short, default_value = "scan.jsonl")]
    index: Vec<PathBuf>,

    /// Print the full banners as JSONL
    #[arg(long)]
    json: bool,
}

fn summary_line(b: &Banner) -> String {
    let what = [b.product.as_deref(), b.version.as_deref()]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(" ");
    let mut extra = Vec::new();
    if let Some(h) = &b.http {
        extra.push(format!("status={}", h.status));
        if let Some(t) = &h.title {
            extra.push(format!("title=\"{}\"", truncate(t, 60)));
        }
    }
    if let Some(cn) = b.ssl.as_ref().and_then(|s| s.cert.as_ref()).and_then(|c| c.subject_cn.as_ref()) {
        extra.push(format!("cn={cn}"));
    }
    if !b.hostnames.is_empty() && b.ssl.is_none() {
        extra.push(format!("names={}", b.hostnames.join(",")));
    }
    if !b.tags.is_empty() {
        extra.push(format!("tags={}", b.tags.join(",")));
    }
    let first = b.data.lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or("");
    format!(
        "{:<28} {:<13} {:<28} {} | {}",
        format!("{}/{}", format_addr(&b.ip_str, b.port), b.transport),
        b.module.as_deref().unwrap_or("?"),
        truncate(&what, 28),
        extra.join(" "),
        truncate(first, 80)
    )
}

fn format_addr(ip: &str, port: u16) -> String {
    if ip.contains(':') { format!("[{ip}]:{port}") } else { format!("{ip}:{port}") }
}

fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        format!("{}…", s.chars().take(n.saturating_sub(1)).collect::<String>())
    }
}

fn fmt_duration(secs: u64) -> String {
    match secs {
        s if s < 60 => format!("{s}s"),
        s if s < 3600 => format!("{}m{:02}s", s / 60, s % 60),
        s => format!("{}h{:02}m", s / 3600, (s % 3600) / 60),
    }
}

/// Paces probe starts at `rate`/s by deadline (`start + n / rate`), so it
/// stays accurate above the ~1 ms timer resolution. After a stall it
/// catches up by at most `MAX_LAG` worth of probes rather than bursting.
struct Pacer {
    start: tokio::time::Instant,
    rate: f64,
    issued: u64,
}

impl Pacer {
    const MAX_LAG: Duration = Duration::from_millis(50);

    fn new(rate: u32) -> Pacer {
        Pacer { start: tokio::time::Instant::now(), rate: rate as f64, issued: 0 }
    }

    async fn wait(&mut self) {
        let due = self.start + Duration::from_secs_f64(self.issued as f64 / self.rate);
        let now = tokio::time::Instant::now();
        // Timers fire on ~1 ms ticks: only sleep when more than a tick early.
        // Deadlines are absolute, so the long-run rate stays exact.
        if due > now + Duration::from_millis(1) {
            tokio::time::sleep_until(due).await;
        } else if now - due > Self::MAX_LAG {
            self.start += now - due - Self::MAX_LAG;
        }
        self.issued += 1;
    }
}

#[derive(Default)]
struct Counters {
    done: AtomicU64,
    open: AtomicU64,
}

async fn run_scan(args: ScanArgs) -> Result<(), Box<dyn std::error::Error>> {
    if args.concurrency == 0 {
        return Err("--concurrency must be greater than 0".into());
    }
    let mut include = parse_cidrs(&args.targets)?;
    if let Some(p) = &args.targets_file {
        include.extend(parse_cidr_lines(&std::fs::read_to_string(p)?)?);
    }
    if include.is_empty() {
        return Err("no targets given".into());
    }
    let mut exclude = parse_cidrs(&args.exclude)?;
    if let Some(p) = &args.exclude_file {
        exclude.extend(parse_cidr_lines(&std::fs::read_to_string(p)?)?);
    }
    let all_hosts = expand_hosts(&include, &exclude, args.max_hosts)?;
    if let Some(v6) = all_hosts.iter().find(|h| h.is_ipv6()) {
        let usable = std::net::UdpSocket::bind("[::]:0").and_then(|s| s.connect((*v6, 9)));
        if let Err(e) = usable {
            return Err(format!(
                "IPv6 target {v6} is not reachable from this machine ({e}); remove IPv6 targets or enable IPv6"
            )
            .into());
        }
    }
    let (tcp_spec, udp_spec) = if args.quick {
        ("common", "common")
    } else {
        (args.tcp_ports.as_str(), args.udp_ports.as_str())
    };
    let tcp_ports = parse_ports(tcp_spec, COMMON_PORTS)?;
    let udp_ports = parse_ports(udp_spec, COMMON_UDP_PORTS)?;
    if tcp_ports.is_empty() && udp_ports.is_empty() {
        return Err("no ports to scan (both --tcp-ports and --udp-ports are `none`)".into());
    }

    // Every probe holds a socket (TLS fallback briefly two), so the open-file
    // limit caps concurrency. Raise it, then stay safely under it.
    let mut concurrency = args.concurrency;
    if let Some(limit) = raise_fd_limit(concurrency as u64 * 2 + 256) {
        let usable = (limit.saturating_sub(128) / 2).max(16) as usize;
        if concurrency > usable {
            eprintln!(
                "note: open-file limit is {limit}; lowering --concurrency from {concurrency} to {usable}"
            );
            concurrency = usable;
        }
    }

    let stop = Arc::new(AtomicBool::new(false));
    {
        let stop = stop.clone();
        tokio::spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                eprintln!("\nInterrupted: finishing in-flight probes and saving results (Ctrl-C again to quit now)");
                stop.store(true, Ordering::SeqCst);
                if tokio::signal::ctrl_c().await.is_ok() {
                    std::process::exit(130);
                }
            }
        });
    }

    // Phase 1: host discovery. Addresses listed individually are always scanned.
    let singles: BTreeSet<IpAddr> = single_hosts(&include).into_iter().collect();
    let needs_discovery = !args.no_discovery && all_hosts.iter().any(|h| !singles.contains(h));
    let mut macs: HashMap<IpAddr, String> = HashMap::new();
    let hosts: Vec<IpAddr> = if needs_discovery {
        eprintln!("Discovering live hosts among {} addresses...", all_hosts.len());
        let started = Instant::now();
        let live = discover(&all_hosts, Duration::from_millis(args.discovery_ms), concurrency).await;
        eprintln!(
            "Found {} live host(s) in {}:",
            live.len(),
            fmt_duration(started.elapsed().as_secs())
        );
        for (ip, info) in &live {
            eprintln!(
                "  {:<40} {:<18} ({})",
                ip.to_string(),
                info.mac.as_deref().unwrap_or("-"),
                info.evidence
            );
            if let Some(mac) = &info.mac {
                macs.insert(*ip, mac.clone());
            }
        }
        let mut hosts: Vec<IpAddr> = all_hosts
            .iter()
            .copied()
            .filter(|h| live.contains_key(h) || singles.contains(h))
            .collect();
        hosts.sort_unstable();
        hosts
    } else {
        all_hosts.clone()
    };
    if hosts.is_empty() {
        eprintln!("No live hosts found. Use --no-discovery to scan every address anyway.");
        return Ok(());
    }
    if stop.load(Ordering::SeqCst) {
        return Ok(());
    }

    // Phase 2: the port sweep, over a lazily generated random permutation.
    let space = Arc::new(TargetSpace { hosts, tcp_ports, udp_ports });
    let total = space.len();
    let perm = Arc::new(if args.no_shuffle {
        Permutation::identity(total)
    } else {
        let seed = args.seed.unwrap_or_else(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0)
        });
        Permutation::new(total, seed)
    });
    eprintln!(
        "Scanning {} host(s) x ({} TCP + {} UDP ports) = {} probes, concurrency={}, rate={}",
        space.hosts.len(),
        space.tcp_ports.len(),
        space.udp_ports.len(),
        total,
        concurrency,
        if args.rate == 0 { "unlimited".to_string() } else { format!("{}/s", args.rate) }
    );

    let mut writer = match &args.output {
        Some(path) => Some(BufWriter::new(OpenOptions::new().create(true).append(true).open(path)?)),
        None => None,
    };

    let tcp_cfg = Arc::new(ProbeConfig {
        connect_timeout: Duration::from_millis(args.connect_ms),
        read_timeout: Duration::from_millis(args.read_ms),
        overall_timeout: Duration::from_millis(args.overall_ms),
        user_agent: args.user_agent.clone(),
        sni: args.sni.clone(),
        tls_fallback: !args.no_tls_fallback,
    });
    let udp_cfg = Arc::new(UdpConfig {
        timeout: Duration::from_millis(args.udp_timeout_ms),
        retries: args.udp_retries,
    });

    let counters = Arc::new(Counters::default());
    let (res_tx, mut res_rx) = mpsc::channel::<Banner>(concurrency.saturating_mul(2).max(16));
    let sem = Arc::new(Semaphore::new(concurrency));
    let rate = args.rate;

    // Dispatcher: paces probe starts and keeps at most `concurrency` in flight.
    let dispatcher = {
        let (space, perm, stop) = (space.clone(), perm.clone(), stop.clone());
        tokio::spawn(async move {
            let mut pacer = (rate > 0).then(|| Pacer::new(rate));
            let mut workers = JoinSet::new();
            for i in 0..total {
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                let Ok(permit) = sem.clone().acquire_owned().await else { break };
                if let Some(p) = pacer.as_mut() {
                    p.wait().await;
                }
                let (proto, addr) = space.get(perm.get(i));
                let tx = res_tx.clone();
                let (tcp_cfg, udp_cfg) = (tcp_cfg.clone(), udp_cfg.clone());
                workers.spawn(async move {
                    let _permit = permit;
                    let b = match proto {
                        Proto::Tcp => probe_tcp(addr, &tcp_cfg).await,
                        Proto::Udp => probe_udp(addr, &udp_cfg).await,
                    };
                    let _ = tx.send(b).await;
                });
                while let Some(done) = workers.try_join_next() {
                    if let Err(e) = done {
                        eprintln!("worker task error: {e}");
                    }
                }
            }
            while let Some(done) = workers.join_next().await {
                if let Err(e) = done {
                    eprintln!("worker task error: {e}");
                }
            }
        })
    };

    let progress = (args.progress_secs > 0).then(|| {
        let counters = counters.clone();
        let every = Duration::from_secs(args.progress_secs);
        tokio::spawn(async move {
            let started = Instant::now();
            let mut t = tokio::time::interval(every);
            t.tick().await;
            loop {
                t.tick().await;
                let done = counters.done.load(Ordering::Relaxed);
                let secs = started.elapsed().as_secs_f64().max(0.001);
                let per_sec = done as f64 / secs;
                let eta = if per_sec > 0.0 { ((total - done) as f64 / per_sec) as u64 } else { 0 };
                eprintln!(
                    "[progress] {:.1}% ({done}/{total}), {} open, {:.0} probes/s, ETA {}",
                    done as f64 * 100.0 / total.max(1) as f64,
                    counters.open.load(Ordering::Relaxed),
                    per_sec,
                    fmt_duration(eta)
                );
            }
        })
    });

    let started = Instant::now();
    let (mut open_tcp, mut open_udp, mut closed, mut filtered, mut open_filtered, mut local_err) =
        (0u64, 0u64, 0u64, 0u64, 0u64, 0u64);
    let mut first_local_err: Option<String> = None;
    let mut products: BTreeMap<String, usize> = BTreeMap::new();
    while let Some(mut b) = res_rx.recv().await {
        counters.done.fetch_add(1, Ordering::Relaxed);
        if b.mac.is_none() {
            if let Ok(ip) = b.ip_str.parse::<IpAddr>() {
                b.mac = macs.get(&ip).cloned();
            }
        }
        if b.tags.iter().any(|t| t == "local-error") {
            local_err += 1;
            first_local_err.get_or_insert_with(|| b.data.clone());
        }
        let label = match b.state {
            PortState::Open => {
                counters.open.fetch_add(1, Ordering::Relaxed);
                if b.transport == "udp" { open_udp += 1 } else { open_tcp += 1 }
                if let Some(p) = &b.product {
                    *products.entry(p.clone()).or_default() += 1;
                }
                if args.json {
                    out!("{}", serde_json::to_string(&b)?);
                } else {
                    out!("{}", summary_line(&b));
                }
                None
            }
            PortState::Closed => {
                closed += 1;
                Some("CLOSED")
            }
            PortState::Filtered => {
                filtered += 1;
                Some("FILTERED")
            }
            PortState::OpenFiltered => {
                open_filtered += 1;
                Some("OPEN|FILTERED")
            }
        };
        if let (Some(label), true) = (label, args.verbose) {
            out!("{label:<14} {}/{}", format_addr(&b.ip_str, b.port), b.transport);
        }
        if let Some(w) = writer.as_mut() {
            if b.state == PortState::Open || args.record_all {
                serde_json::to_writer(&mut *w, &b)?;
                w.write_all(b"\n")?;
                if b.state == PortState::Open {
                    w.flush()?; // keep open findings even if the run is killed
                }
            }
        }
    }
    if let Some(mut w) = writer {
        w.flush()?;
    }
    dispatcher.await?;
    if let Some(p) = progress {
        p.abort();
    }

    let done = counters.done.load(Ordering::Relaxed);
    eprintln!(
        "\nDone: {done}/{total} probes in {}{}",
        fmt_duration(started.elapsed().as_secs()),
        if done < total { " (interrupted)" } else { "" }
    );
    eprintln!(
        "Open: {open_tcp} TCP, {open_udp} UDP | closed={closed} filtered={filtered} open|filtered(udp)={open_filtered}"
    );
    if !products.is_empty() {
        let list: Vec<String> = products.iter().map(|(p, c)| format!("{p} ({c})")).collect();
        eprintln!("Products: {}", list.join(", "));
    }
    if local_err > 0 {
        eprintln!(
            "warning: {local_err} probe(s) failed with local socket errors (first: {}); \
             their results are unknown. Lower --concurrency/--rate and rescan.",
            first_local_err.unwrap_or_default()
        );
    }
    Ok(())
}

/// Load JSONL docs from the index files, skipping unparsable lines.
fn load_index(paths: &[PathBuf]) -> Result<Vec<Value>, Box<dyn std::error::Error>> {
    let mut docs = Vec::new();
    let mut bad = 0usize;
    for path in paths {
        let file = std::fs::File::open(path)
            .map_err(|e| format!("cannot open index {}: {e}", path.display()))?;
        for line in BufReader::new(file).lines() {
            let line = line?;
            if line.trim().is_empty() {
                continue;
            }
            match serde_json::from_str::<Value>(&line) {
                Ok(v) if v.get("ip_str").is_some() => docs.push(v),
                _ => bad += 1,
            }
        }
    }
    if bad > 0 {
        eprintln!("warning: skipped {bad} unrecognized line(s) in index");
    }
    Ok(docs)
}

/// Keep only the newest open banner for each ip:port.
fn latest_per_service(docs: Vec<Value>) -> Vec<Value> {
    let mut latest: HashMap<(String, i64, String), Value> = HashMap::new();
    for d in docs {
        let key = (
            lookup(&d, "ip_str").map(value_to_string).unwrap_or_default(),
            lookup(&d, "port").and_then(Value::as_i64).unwrap_or(0),
            lookup(&d, "transport").map(value_to_string).unwrap_or_else(|| "tcp".into()),
        );
        let ts = |v: &Value| lookup(v, "timestamp_unix").and_then(Value::as_u64).unwrap_or(0);
        match latest.get(&key) {
            Some(prev) if ts(prev) > ts(&d) => {}
            _ => {
                latest.insert(key, d);
            }
        }
    }
    let mut out: Vec<Value> = latest
        .into_values()
        .filter(|d| lookup(d, "state").and_then(Value::as_str) == Some("open"))
        .collect();
    out.sort_by_key(|d| {
        (
            lookup(d, "ip_str")
                .and_then(Value::as_str)
                .and_then(|s| s.parse::<std::net::IpAddr>().ok()),
            lookup(d, "port").and_then(Value::as_i64),
            lookup(d, "transport").map(value_to_string),
        )
    });
    out
}

fn doc_to_banner(d: &Value) -> Option<Banner> {
    serde_json::from_value(d.clone()).ok()
}

fn run_search(args: SearchArgs) -> Result<(), Box<dyn std::error::Error>> {
    let query = Query::parse(&args.query)?;
    let mut docs = load_index(&args.index)?;
    if !args.history {
        docs = latest_per_service(docs);
    }
    let mut facets: Vec<(Facet, usize)> = args
        .facets
        .iter()
        .filter(|f| !f.is_empty())
        .map(|f| match f.rsplit_once(':') {
            Some((name, n)) if n.parse::<usize>().is_ok() => (Facet::new(name), n.parse().unwrap()),
            _ => (Facet::new(f), 10),
        })
        .collect();

    let mut total = 0usize;
    for d in docs.iter().filter(|d| query.matches(d)) {
        total += 1;
        for (f, _) in facets.iter_mut() {
            f.add(d);
        }
        if args.count || total > args.limit {
            continue;
        }
        if args.json {
            out!("{d}");
        } else if let Some(b) = doc_to_banner(d) {
            out!("{}", summary_line(&b));
        }
    }
    out!("Total results: {total}");
    for (f, n) in &facets {
        out!("\nTop {} values for {}:", n, f.field);
        for (val, c) in f.top(*n) {
            out!("  {:<40} {c}", truncate(val, 40));
        }
    }
    Ok(())
}

fn run_host(args: HostArgs) -> Result<(), Box<dyn std::error::Error>> {
    let ip: std::net::IpAddr = args.ip.parse().map_err(|_| format!("invalid IP: {}", args.ip))?;
    let docs: Vec<Value> = latest_per_service(load_index(&args.index)?)
        .into_iter()
        .filter(|d| lookup(d, "ip_str").and_then(Value::as_str).and_then(|s| s.parse().ok()) == Some(ip))
        .collect();
    if docs.is_empty() {
        return Err(format!("no open services indexed for {ip}").into());
    }
    if args.json {
        for d in &docs {
            out!("{d}");
        }
        return Ok(());
    }
    let banners: Vec<Banner> = docs.iter().filter_map(doc_to_banner).collect();
    let tcp: Vec<String> = banners.iter().filter(|b| b.transport == "tcp").map(|b| b.port.to_string()).collect();
    let udp: Vec<String> = banners.iter().filter(|b| b.transport == "udp").map(|b| b.port.to_string()).collect();
    let macs: BTreeSet<&str> = banners.iter().filter_map(|b| b.mac.as_deref()).collect();
    let os: BTreeSet<&str> = banners.iter().filter_map(|b| b.os.as_deref()).collect();
    let names: BTreeSet<&str> = banners
        .iter()
        .flat_map(|b| b.hostnames.iter())
        .map(String::as_str)
        .collect();
    let tags: BTreeSet<&str> = banners.iter().flat_map(|b| b.tags.iter().map(String::as_str)).collect();
    let last = banners.iter().map(|b| b.timestamp.as_str()).max().unwrap_or("");
    out!("{ip}");
    out!("  Last update: {last}");
    if !macs.is_empty() {
        out!("  MAC:         {}", macs.into_iter().collect::<Vec<_>>().join(", "));
    }
    if !tcp.is_empty() {
        out!("  TCP ports:   {}", tcp.join(", "));
    }
    if !udp.is_empty() {
        out!("  UDP ports:   {}", udp.join(", "));
    }
    if !os.is_empty() {
        out!("  OS:          {}", os.into_iter().collect::<Vec<_>>().join(", "));
    }
    if !names.is_empty() {
        out!("  Hostnames:   {}", names.into_iter().collect::<Vec<_>>().join(", "));
    }
    if !tags.is_empty() {
        out!("  Tags:        {}", tags.into_iter().collect::<Vec<_>>().join(", "));
    }
    for b in &banners {
        let what = [b.product.as_deref(), b.version.as_deref()].into_iter().flatten().collect::<Vec<_>>().join(" ");
        out!("\n{}/{}  {}  {}", b.port, b.transport, b.module.as_deref().unwrap_or("?"), what);
        if let Some(s) = &b.ssl {
            outp!("  TLS: {} {}", s.version, s.cipher);
            if let Some(c) = &s.cert {
                outp!(" | cert CN={} issuer={} expires={}", c.subject_cn.as_deref().unwrap_or("-"), c.issuer_cn.as_deref().unwrap_or("-"), c.not_after);
            }
            out!();
        }
        if let Some(h) = &b.http {
            out!("  HTTP {} title={:?} html_hash={}", h.status, h.title.as_deref().unwrap_or(""), h.html_hash);
        }
        for line in b.data.lines().take(12) {
            out!("  | {}", truncate(line, 100));
        }
    }
    Ok(())
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let res = match cli.cmd {
        Cmd::Scan(a) => run_scan(*a).await,
        Cmd::Search(a) => run_search(a),
        Cmd::Host(a) => run_host(a),
    };
    if let Err(e) = res {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

