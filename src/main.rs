mod probe;
mod targets;

use clap::Parser;
use probe::{probe_target, Observation, PortState};
use std::fs::OpenOptions;
use std::io::{BufWriter, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use targets::{build_targets, parse_ports};
use tokio::sync::{mpsc, Semaphore};
use tokio::task::JoinSet;

#[derive(Parser, Debug)]
#[command(name = "lab_crawler", about = "Authorized lab banner crawler & JSONL indexer")]
struct Args {
    /// Target IP addresses (comma-separated, e.g. 127.0.0.1 or 127.0.0.1,::1)
    #[arg(long, default_value = "127.0.0.1")]
    ips: String,

    /// Ports or ranges (comma-separated, e.g. 21,22,80,443,6379,8000-8010)
    #[arg(long, default_value = "21,22,25,80,443,6379,8080")]
    ports: String,

    /// Maximum concurrent connection tasks
    #[arg(long, default_value_t = 256)]
    concurrency: usize,

    /// Connect timeout in milliseconds
    #[arg(long, default_value_t = 1500)]
    connect_ms: u64,

    /// Read/banner timeout in milliseconds
    #[arg(long, default_value_t = 1200)]
    read_ms: u64,

    /// Overall per-target budget in milliseconds
    #[arg(long, default_value_t = 4000)]
    overall_ms: u64,

    /// Optional JSONL output file path for indexing/querying
    #[arg(long)]
    output: Option<PathBuf>,

    /// Only print open ports to stdout (all observations still go to --output)
    #[arg(long, default_value_t = false)]
    only_open: bool,
}

fn parse_ips(spec: &str) -> Result<Vec<IpAddr>, String> {
    let mut ips = Vec::new();
    for part in spec.split(',') {
        let s = part.trim();
        if s.is_empty() {
            continue;
        }
        let ip: IpAddr = s
            .parse()
            .map_err(|_| format!("invalid IP address: '{s}'"))?;
        ips.push(ip);
    }
    ips.sort_unstable();
    ips.dedup();
    if ips.is_empty() {
        return Err("no valid IP addresses provided".to_string());
    }
    Ok(ips)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    if args.concurrency == 0 {
        return Err("--concurrency must be greater than 0".into());
    }

    let ips = parse_ips(&args.ips)?;
    let ports = parse_ports(&args.ports)?;
    let target_list: Vec<SocketAddr> = build_targets(&ips, &ports);

    let mut writer = match &args.output {
        Some(path) => {
            let file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)?;
            Some(BufWriter::new(file))
        }
        None => None,
    };

    // Bounded work queue (producer) -> worker pool -> result channel (indexer/writer)
    let (work_tx, mut work_rx) = mpsc::channel::<SocketAddr>(args.concurrency.saturating_mul(2).max(16));
    let (res_tx, mut res_rx) = mpsc::channel::<Observation>(args.concurrency.saturating_mul(2).max(16));

    let producer = tokio::spawn(async move {
        for addr in target_list {
            if work_tx.send(addr).await.is_err() {
                break;
            }
        }
    });

    let sem = Arc::new(Semaphore::new(args.concurrency));
    let connect_timeout = Duration::from_millis(args.connect_ms);
    let read_timeout = Duration::from_millis(args.read_ms);
    let overall_timeout = Duration::from_millis(args.overall_ms);

    let mut workers = JoinSet::new();
    while let Some(addr) = work_rx.recv().await {
        let permit = sem.clone().acquire_owned().await?;
        let tx = res_tx.clone();
        workers.spawn(async move {
            let _permit = permit;
            let obs = probe_target(addr, connect_timeout, read_timeout, overall_timeout).await;
            let _ = tx.send(obs).await;
        });
    }

    // Drop our sender clone so res_rx closes once all spawned workers finish.
    drop(res_tx);

    let mut open_count = 0usize;
    let mut closed_count = 0usize;
    let mut filtered_count = 0usize;

    while let Some(obs) = res_rx.recv().await {
        match obs.state {
            PortState::Open => {
                open_count += 1;
                let proto = obs.protocol_hint.unwrap_or("unknown");
                let banner = obs.banner.as_deref().unwrap_or("<silent>");
                println!("OPEN  {}:{} [{}] -> {}", obs.ip, obs.port, proto, banner);
            }
            PortState::Closed => {
                closed_count += 1;
                if !args.only_open {
                    println!("CLOSED {}:{}", obs.ip, obs.port);
                }
            }
            PortState::Filtered => {
                filtered_count += 1;
                if !args.only_open {
                    println!("FILTERED {}:{}", obs.ip, obs.port);
                }
            }
        }

        if let Some(w) = writer.as_mut() {
            serde_json::to_writer(&mut *w, &obs)?;
            w.write_all(b"\n")?;
        }
    }

    if let Some(mut w) = writer {
        w.flush()?;
    }

    while let Some(joined) = workers.join_next().await {
        if let Err(e) = joined {
            eprintln!("worker task error: {e}");
        }
    }
    producer.await?;

    eprintln!(
        "Summary: open={open_count}, closed={closed_count}, filtered={filtered_count}"
    );
    Ok(())
}