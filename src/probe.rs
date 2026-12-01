use serde::Serialize;
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

const MAX_BANNER_BYTES: usize = 4096;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PortState {
    Open,
    Closed,
    Filtered,
}

#[derive(Debug, Clone, Serialize)]
pub struct Observation {
    pub timestamp_unix: u64,
    pub ip: IpAddr,
    pub port: u16,
    pub state: PortState,
    pub protocol_hint: Option<&'static str>,
    pub banner: Option<String>,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn format_host_header_value(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("[{v6}]"),
    }
}

fn sanitize_banner(raw: &[u8]) -> Option<String> {
    if raw.is_empty() {
        return None;
    }
    let text = String::from_utf8_lossy(raw);
    let cleaned: String = text
        .chars()
        .filter_map(|c| {
            if c == '\n' || c == '\r' {
                Some(' ')
            } else if c.is_control() {
                None
            } else {
                Some(c)
            }
        })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

async fn read_bounded(stream: &mut TcpStream, idle_timeout: Duration) -> Vec<u8> {
    let mut out = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];

    while out.len() < MAX_BANNER_BYTES {
        let remaining = MAX_BANNER_BYTES - out.len();
        let max_read = chunk.len().min(remaining);
        match timeout(idle_timeout, stream.read(&mut chunk[..max_read])).await {
            Ok(Ok(0)) => break, // Clean EOF
            Ok(Ok(n)) => {
                out.extend_from_slice(&chunk[..n]);
                // If we got fewer bytes than requested, don't block waiting for more.
                if n < max_read {
                    break;
                }
            }
            Ok(Err(_)) | Err(_) => break,
        }
    }
    out
}

fn infer_protocol(port: u16, banner: Option<&str>) -> Option<&'static str> {
    if let Some(b) = banner {
        if b.starts_with("SSH-") {
            return Some("ssh");
        }
        if b.starts_with("220") && (port == 21 || port == 25 || b.to_ascii_lowercase().contains("ftp") || b.to_ascii_lowercase().contains("smtp")) {
            return Some(if port == 21 { "ftp" } else if port == 25 { "smtp" } else { "banner-220" });
        }
        if b.starts_with("HTTP/") {
            return Some("http");
        }
        if b.starts_with("+PONG") || b.starts_with("-NOAUTH") || b.starts_with("-ERR") {
            return Some("redis");
        }
    }
    match port {
        21 => Some("ftp"),
        22 => Some("ssh"),
        25 => Some("smtp"),
        80 | 8080 | 8000 => Some("http"),
        443 | 8443 => Some("tls-or-https"),
        6379 => Some("redis"),
        _ => None,
    }
}

pub async fn probe_target(
    addr: SocketAddr,
    connect_timeout: Duration,
    read_timeout: Duration,
    overall_timeout: Duration,
) -> Observation {
    let ts = now_unix();
    let res = timeout(overall_timeout, async {
        let connect_res = timeout(connect_timeout, TcpStream::connect(addr)).await;
        let mut stream = match connect_res {
            Ok(Ok(s)) => s,
            Ok(Err(e)) if e.kind() == ErrorKind::ConnectionRefused => {
                return Observation {
                    timestamp_unix: ts,
                    ip: addr.ip(),
                    port: addr.port(),
                    state: PortState::Closed,
                    protocol_hint: None,
                    banner: None,
                };
            }
            Ok(Err(_)) | Err(_) => {
                return Observation {
                    timestamp_unix: ts,
                    ip: addr.ip(),
                    port: addr.port(),
                    state: PortState::Filtered,
                    protocol_hint: None,
                    banner: None,
                };
            }
        };

        // 1. Wait briefly for server-speaks-first banners (SSH, FTP, SMTP, etc.)
        let mut raw = read_bounded(&mut stream, read_timeout).await;

        // 2. If silent, send a targeted probe based on port
        if raw.is_empty() {
            if addr.port() == 6379 {
                let ping = b"*1\r\n$4\r\nPING\r\n";
                if stream.write_all(ping).await.is_ok() {
                    raw = read_bounded(&mut stream, read_timeout).await;
                }
            } else {
                let host_val = format_host_header_value(addr.ip());
                let req = format!("HEAD / HTTP/1.0\r\nHost: {host_val}\r\nConnection: close\r\n\r\n");
                if stream.write_all(req.as_bytes()).await.is_ok() {
                    raw = read_bounded(&mut stream, read_timeout).await;
                }
            }
        }

        let banner = sanitize_banner(&raw);
        let protocol_hint = infer_protocol(addr.port(), banner.as_deref());

        Observation {
            timestamp_unix: ts,
            ip: addr.ip(),
            port: addr.port(),
            state: PortState::Open,
            protocol_hint,
            banner,
        }
    })
    .await;

    match res {
        Ok(obs) => obs,
        Err(_) => Observation {
            timestamp_unix: ts,
            ip: addr.ip(),
            port: addr.port(),
            state: PortState::Filtered,
            protocol_hint: None,
            banner: None,
        },
    }
}