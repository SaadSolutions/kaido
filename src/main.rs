mod banner;
mod probe;
mod search;
mod targets;
mod tls;

use banner::{Banner, PortState};
use clap::{Args, Parser, Subcommand};
use probe::{probe_target, ProbeConfig};
use search::{lookup, value_to_string, Facet, Query};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use targets::{build_targets, expand_hosts, parse_cidr_lines, parse_cidrs, parse_ports, shuffle};
use tokio::sync::{mpsc, Semaphore};
use tokio::task::JoinSet;

#[derive(Parser, Debug)]
#[command(
    name = "lab_crawler",
    version,
    about = "Authorized lab service crawler: grab & fingerprint banners into a JSONL index, then search it"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Crawl targets and index service banners
    Scan(ScanArgs),
    /// Search the banner index with filters and facets
    Search(SearchArgs),
    /// Show everything indexed about one IP
    Host(HostArgs),
}

#[derive(Args, Debug)]
struct ScanArgs {
    /// Targets: IPs and/or CIDRs, comma separated (e.g. 127.0.0.1,10.0.0.0/24,::1)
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

    /// Ports or ranges, comma separated; `common` expands to a curated service list
    #[arg(long, default_value = "21,22,25,80,443,3306,6379,8080,8443,11211")]
    ports: String,

    /// Maximum concurrent connections
    #[arg(long, default_value_t = 256)]
    concurrency: usize,

    /// Maximum new connections per second (0 = unlimited)
    #[arg(long, default_value_t = 500)]
    rate: u32,

    /// Seed for randomized target order (default: time based)
    #[arg(long)]
    seed: Option<u64>,

    /// Probe in sequential order instead of randomized
    #[arg(long)]
    no_shuffle: bool,

    /// Connect timeout in milliseconds
    #[arg(long, default_value_t = 1500)]
    connect_ms: u64,

    /// Wait for first banner byte, in milliseconds
    #[arg(long, default_value_t = 1200)]
    read_ms: u64,

    /// Overall per-service grab budget in milliseconds
    #[arg(long, default_value_t = 6000)]
    overall_ms: u64,

    /// User-Agent for HTTP probes
    #[arg(long, default_value = concat!("lab_crawler/", env!("CARGO_PKG_VERSION")))]
    user_agent: String,

    /// Server name to send in TLS SNI and HTTP Host
    #[arg(long)]
    sni: Option<String>,

    /// Don't retry silent ports with a TLS handshake
    #[arg(long)]
    no_tls_fallback: bool,

    /// JSONL index to append banners to
    #[arg(long)]
    output: Option<PathBuf>,

    /// Also index closed/filtered ports (by default only open services are indexed)
    #[arg(long)]
    record_all: bool,

    /// Print closed/filtered ports to stdout too
    #[arg(long)]
    verbose: bool,

    /// Print each banner as JSON instead of a summary line
    #[arg(long)]
    json: bool,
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
    if !b.tags.is_empty() {
        extra.push(format!("tags={}", b.tags.join(",")));
    }
    let first = b.data.lines().next().unwrap_or("").trim();
    format!(
        "{:<22} {:<9} {:<28} {} | {}",
        format_addr(&b.ip_str, b.port),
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

async fn run_scan(args: ScanArgs) -> Result<(), Box<dyn std::error::Error>> {
    if args.concurrency == 0 {
        return Err("--concurrency must be greater than 0".into());
    }
    let mut include = parse_cidrs(&args.targets)?;
    if let Some(p) = &args.targets_file {
        include.extend(parse_cidr_lines(&std::fs::read_to_string(p)?)?);
    }
    let mut exclude = parse_cidrs(&args.exclude)?;
    if let Some(p) = &args.exclude_file {
        exclude.extend(parse_cidr_lines(&std::fs::read_to_string(p)?)?);
    }
    let hosts = expand_hosts(&include, &exclude, args.max_hosts)?;
    let ports = parse_ports(&args.ports)?;
    let mut target_list: Vec<SocketAddr> = build_targets(&hosts, &ports);
    if !args.no_shuffle {
        let seed = args.seed.unwrap_or_else(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0)
        });
        shuffle(&mut target_list, seed);
    }
    eprintln!(
        "Crawling {} services ({} hosts x {} ports), concurrency={}, rate={}/s",
        target_list.len(),
        hosts.len(),
        ports.len(),
        args.concurrency,
        if args.rate == 0 { "unlimited".to_string() } else { args.rate.to_string() }
    );

    let mut writer = match &args.output {
        Some(path) => Some(BufWriter::new(OpenOptions::new().create(true).append(true).open(path)?)),
        None => None,
    };

    let cfg = Arc::new(ProbeConfig {
        connect_timeout: Duration::from_millis(args.connect_ms),
        read_timeout: Duration::from_millis(args.read_ms),
        overall_timeout: Duration::from_millis(args.overall_ms),
        user_agent: args.user_agent.clone(),
        sni: args.sni.clone(),
        tls_fallback: !args.no_tls_fallback,
    });

    let (res_tx, mut res_rx) = mpsc::channel::<Banner>(args.concurrency.saturating_mul(2).max(16));
    let sem = Arc::new(Semaphore::new(args.concurrency));
    let rate = args.rate;

    // Dispatcher: paces connection starts and keeps at most `concurrency` in flight.
    let dispatcher = tokio::spawn(async move {
        let mut ticker = (rate > 0).then(|| {
            let mut t = tokio::time::interval(Duration::from_secs_f64(1.0 / rate as f64));
            t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            t
        });
        let mut workers = JoinSet::new();
        for addr in target_list {
            if let Some(t) = ticker.as_mut() {
                t.tick().await;
            }
            let Ok(permit) = sem.clone().acquire_owned().await else { break };
            let tx = res_tx.clone();
            let cfg = cfg.clone();
            workers.spawn(async move {
                let _permit = permit;
                let _ = tx.send(probe_target(addr, &cfg).await).await;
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
    });

    let (mut open, mut closed, mut filtered) = (0usize, 0usize, 0usize);
    let mut products: BTreeMap<String, usize> = BTreeMap::new();
    while let Some(b) = res_rx.recv().await {
        match b.state {
            PortState::Open => {
                open += 1;
                if let Some(p) = &b.product {
                    *products.entry(p.clone()).or_default() += 1;
                }
                if args.json {
                    println!("{}", serde_json::to_string(&b)?);
                } else {
                    println!("{}", summary_line(&b));
                }
            }
            PortState::Closed => {
                closed += 1;
                if args.verbose {
                    println!("CLOSED   {}", format_addr(&b.ip_str, b.port));
                }
            }
            PortState::Filtered => {
                filtered += 1;
                if args.verbose {
                    println!("FILTERED {}", format_addr(&b.ip_str, b.port));
                }
            }
        }
        if let Some(w) = writer.as_mut() {
            if b.state == PortState::Open || args.record_all {
                serde_json::to_writer(&mut *w, &b)?;
                w.write_all(b"\n")?;
            }
        }
    }
    if let Some(mut w) = writer {
        w.flush()?;
    }
    dispatcher.await?;

    eprintln!("Summary: open={open}, closed={closed}, filtered={filtered}");
    if !products.is_empty() {
        let list: Vec<String> = products.iter().map(|(p, c)| format!("{p} ({c})")).collect();
        eprintln!("Products: {}", list.join(", "));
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
    let mut latest: HashMap<(String, i64), Value> = HashMap::new();
    for d in docs {
        let key = (
            lookup(&d, "ip_str").map(value_to_string).unwrap_or_default(),
            lookup(&d, "port").and_then(Value::as_i64).unwrap_or(0),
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
            println!("{d}");
        } else if let Some(b) = doc_to_banner(d) {
            println!("{}", summary_line(&b));
        }
    }
    println!("Total results: {total}");
    for (f, n) in &facets {
        println!("\nTop {} values for {}:", n, f.field);
        for (val, c) in f.top(*n) {
            println!("  {:<40} {c}", truncate(val, 40));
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
            println!("{d}");
        }
        return Ok(());
    }
    let banners: Vec<Banner> = docs.iter().filter_map(doc_to_banner).collect();
    let ports: Vec<String> = banners.iter().map(|b| b.port.to_string()).collect();
    let os: BTreeSet<&str> = banners.iter().filter_map(|b| b.os.as_deref()).collect();
    let names: BTreeSet<&str> = banners
        .iter()
        .filter_map(|b| b.ssl.as_ref()?.cert.as_ref())
        .flat_map(|c| c.subject_cn.iter().chain(c.san.iter()))
        .map(String::as_str)
        .collect();
    let tags: BTreeSet<&str> = banners.iter().flat_map(|b| b.tags.iter().map(String::as_str)).collect();
    let last = banners.iter().map(|b| b.timestamp.as_str()).max().unwrap_or("");
    println!("{ip}");
    println!("  Last update: {last}");
    println!("  Ports:       {}", ports.join(", "));
    if !os.is_empty() {
        println!("  OS:          {}", os.into_iter().collect::<Vec<_>>().join(", "));
    }
    if !names.is_empty() {
        println!("  Hostnames:   {}", names.into_iter().collect::<Vec<_>>().join(", "));
    }
    if !tags.is_empty() {
        println!("  Tags:        {}", tags.into_iter().collect::<Vec<_>>().join(", "));
    }
    for b in &banners {
        let what = [b.product.as_deref(), b.version.as_deref()].into_iter().flatten().collect::<Vec<_>>().join(" ");
        println!("\n{}/{}  {}  {}", b.port, b.transport, b.module.as_deref().unwrap_or("?"), what);
        if let Some(s) = &b.ssl {
            print!("  TLS: {} {}", s.version, s.cipher);
            if let Some(c) = &s.cert {
                print!(" | cert CN={} issuer={} expires={}", c.subject_cn.as_deref().unwrap_or("-"), c.issuer_cn.as_deref().unwrap_or("-"), c.not_after);
            }
            println!();
        }
        if let Some(h) = &b.http {
            println!("  HTTP {} title={:?} html_hash={}", h.status, h.title.as_deref().unwrap_or(""), h.html_hash);
        }
        for line in b.data.lines().take(12) {
            println!("  | {}", truncate(line, 100));
        }
    }
    Ok(())
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let res = match cli.cmd {
        Cmd::Scan(a) => run_scan(a).await,
        Cmd::Search(a) => run_search(a),
        Cmd::Host(a) => run_host(a),
    };
    if let Err(e) = res {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

