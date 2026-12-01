//! Per-service grabbing. Each open port goes through:
//! 1. a passive read for server-speaks-first protocols (SSH, FTP, SMTP, ...),
//! 2. protocol-specific follow-ups (SMTP EHLO),
//! 3. otherwise an active probe chosen by port (TLS, Redis, memcached, HTTP),
//! 4. a TLS retry when a silent/plain-HTTP probe suggests TLS on an odd port.
//!
//! UDP lives in `udp.rs`.

use crate::banner::{
    fingerprint_greeting, fingerprint_mysql, fingerprint_server_header, fingerprint_ssh,
    hex_dump, kv_lookup, mmh3_32, Banner, Fingerprint, HttpInfo, PortState, SslInfo, Transport,
};
use crate::sys::{exhaustion_backoff, is_local_exhaustion, EXHAUSTION_RETRIES};
use crate::tls;
use std::io::{self, ErrorKind};
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

const MAX_BANNER_BYTES: usize = 8 * 1024;
const MAX_HTTP_BYTES: usize = 64 * 1024;
const IDLE_AFTER_DATA: Duration = Duration::from_millis(250);

#[derive(Debug, Clone)]
pub struct ProbeConfig {
    pub connect_timeout: Duration,
    pub read_timeout: Duration,
    pub overall_timeout: Duration,
    pub user_agent: String,
    pub sni: Option<String>,
    pub tls_fallback: bool,
}

pub enum Connect {
    Ok(TcpStream),
    /// RST received: host is up, nothing listening.
    Closed,
    /// No answer (dropped, timed out, or host/network unreachable).
    Filtered,
    /// This machine ran out of sockets/descriptors even after retrying.
    LocalError(io::Error),
}

/// TCP connect with a timeout. Failures caused by local resource exhaustion
/// are retried with backoff instead of being mistaken for a filtered port.
pub async fn tcp_connect(addr: SocketAddr, connect_timeout: std::time::Duration) -> Connect {
    let mut attempt = 0;
    loop {
        match timeout(connect_timeout, TcpStream::connect(addr)).await {
            Ok(Ok(s)) => {
                // Scanning our own machine, the kernel can connect a socket to
                // itself (source port == destination port): nothing listens.
                if s.local_addr().ok() == s.peer_addr().ok() {
                    return Connect::Closed;
                }
                return Connect::Ok(s);
            }
            Ok(Err(e)) if e.kind() == ErrorKind::ConnectionRefused => return Connect::Closed,
            Ok(Err(e)) if is_local_exhaustion(&e) => {
                if attempt >= EXHAUSTION_RETRIES {
                    return Connect::LocalError(e);
                }
                tokio::time::sleep(exhaustion_backoff(attempt)).await;
                attempt += 1;
            }
            Ok(Err(_)) | Err(_) => return Connect::Filtered,
        }
    }
}

async fn reconnect(addr: SocketAddr, cfg: &ProbeConfig) -> Option<TcpStream> {
    match tcp_connect(addr, cfg.connect_timeout).await {
        Connect::Ok(s) => Some(s),
        _ => None,
    }
}

/// Ports where the service normally speaks TLS immediately.
fn is_tls_port(port: u16) -> bool {
    matches!(
        port,
        443 | 465 | 636 | 993 | 995 | 2376 | 4443 | 5986 | 6443 | 8443 | 9443 | 10250
    )
}

/// Wrapped-in-TLS protocols that are not HTTP (server speaks first after handshake).
fn tls_greeting_module(port: u16) -> Option<&'static str> {
    match port {
        465 => Some("smtps"),
        993 => Some("imaps"),
        995 => Some("pop3s"),
        _ => None,
    }
}

/// Read until EOF, the byte cap, or the stream goes idle. Waits up to
/// `first_timeout` for the first byte, then `IDLE_AFTER_DATA` between chunks.
async fn read_until_idle<S: AsyncRead + Unpin>(
    stream: &mut S,
    first_timeout: Duration,
    cap: usize,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(1024);
    let mut chunk = [0u8; 4096];
    while out.len() < cap {
        let wait = if out.is_empty() { first_timeout } else { IDLE_AFTER_DATA.min(first_timeout) };
        let max_read = chunk.len().min(cap - out.len());
        match timeout(wait, stream.read(&mut chunk[..max_read])).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => out.extend_from_slice(&chunk[..n]),
            Ok(Err(_)) | Err(_) => break,
        }
    }
    out
}

fn host_header(addr: SocketAddr, sni: Option<&str>) -> String {
    if let Some(s) = sni {
        return s.to_string();
    }
    match addr {
        SocketAddr::V4(a) => a.ip().to_string(),
        SocketAddr::V6(a) => format!("[{}]", a.ip()),
    }
}

async fn http_exchange<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    addr: SocketAddr,
    cfg: &ProbeConfig,
) -> Vec<u8> {
    let req = format!(
        "GET / HTTP/1.1\r\nHost: {}\r\nUser-Agent: {}\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        host_header(addr, cfg.sni.as_deref()),
        cfg.user_agent
    );
    if stream.write_all(req.as_bytes()).await.is_err() {
        return Vec::new();
    }
    read_until_idle(stream, cfg.read_timeout, MAX_HTTP_BYTES).await
}

fn dechunk(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = body;
    while let Some(eol) = rest.windows(2).position(|w| w == b"\r\n") {
        let size_s = String::from_utf8_lossy(&rest[..eol]);
        let size_s = size_s.split(';').next().unwrap_or("").trim();
        let Ok(size) = usize::from_str_radix(size_s, 16) else { break };
        rest = &rest[eol + 2..];
        if size == 0 {
            break;
        }
        let take = size.min(rest.len());
        out.extend_from_slice(&rest[..take]);
        rest = &rest[take..];
        rest = rest.strip_prefix(b"\r\n").unwrap_or(rest);
    }
    out
}

fn extract_title(html: &str) -> Option<String> {
    let lower = html.to_ascii_lowercase();
    let start = lower.find("<title")?;
    let open_end = start + lower[start..].find('>')? + 1;
    let close = open_end + lower[open_end..].find("</title")?;
    let title: String = html[open_end..close].split_whitespace().collect::<Vec<_>>().join(" ");
    (!title.is_empty()).then_some(title)
}

/// Parse a raw HTTP response into (header block, HttpInfo).
pub fn parse_http(raw: &[u8]) -> Option<(Vec<u8>, HttpInfo)> {
    if !raw.starts_with(b"HTTP/") {
        return None;
    }
    let (head_end, sep_len) = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| (p, 4))
        .or_else(|| raw.windows(2).position(|w| w == b"\n\n").map(|p| (p, 2)))
        .unwrap_or((raw.len(), 0));
    let head = &raw[..head_end];
    let body_raw = &raw[(head_end + sep_len).min(raw.len())..];
    let head_text = String::from_utf8_lossy(head);
    let mut lines = head_text.lines();
    let status: u16 = lines.next()?.split_whitespace().nth(1)?.parse().ok()?;
    let mut info = HttpInfo { status, ..Default::default() };
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let k = k.trim().to_ascii_lowercase();
            let v = v.trim().to_string();
            info.headers
                .entry(k)
                .and_modify(|e| {
                    e.push_str(", ");
                    e.push_str(&v)
                })
                .or_insert(v);
        }
    }
    let chunked = info
        .headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    let body = if chunked { dechunk(body_raw) } else { body_raw.to_vec() };
    let body_text = String::from_utf8_lossy(&body);
    info.server = info.headers.get("server").cloned();
    info.location = info.headers.get("location").cloned();
    info.title = extract_title(&body_text);
    info.html_hash = mmh3_32(body_text.as_bytes(), 0) as i32;
    info.html_length = body.len();
    let mut header_block = head.to_vec();
    header_block.extend_from_slice(b"\r\n\r\n");
    Some((header_block, info))
}

fn apply_fp(b: &mut Banner, fp: Fingerprint) {
    if fp.product.is_some() {
        b.product = fp.product;
        b.version = fp.version;
    }
    if fp.os.is_some() {
        b.os = fp.os;
    }
}

fn apply_http(b: &mut Banner, raw: &[u8], module: &str) -> bool {
    let Some((header_block, info)) = parse_http(raw) else { return false };
    b.module = Some(module.to_string());
    b.set_data(&header_block);
    if let Some(server) = &info.server {
        apply_fp(b, fingerprint_server_header(server));
    }
    b.http = Some(info);
    true
}

fn apply_ssl(b: &mut Banner, ssl: SslInfo) {
    if let Some(c) = &ssl.cert {
        for name in c.subject_cn.iter().chain(c.san.iter()) {
            if name.parse::<std::net::IpAddr>().is_err() {
                b.add_hostname(name);
            }
        }
        if c.self_signed {
            b.tags.push("self-signed".into());
        }
        if c.expired {
            b.tags.push("expired-cert".into());
        }
    }
    b.ssl = Some(ssl);
}

fn looks_like_tls_wanted(raw: &[u8]) -> bool {
    // TLS alert / handshake record, or the classic nginx/apache complaints.
    if raw.first().is_some_and(|&b| b == 0x15 || b == 0x16) && raw.get(1) == Some(&0x03) {
        return true;
    }
    let text = String::from_utf8_lossy(raw).to_ascii_lowercase();
    text.contains("sent to https port")
        || text.contains("speaking plain http to an ssl")
        || text.contains("client sent an http request to an https server")
}

/// Classify and enrich a banner the server sent without being asked.
async fn handle_greeting(stream: &mut TcpStream, b: &mut Banner, raw: Vec<u8>, cfg: &ProbeConfig) {
    if let Some(fp) = fingerprint_mysql(&raw) {
        b.module = Some("mysql".into());
        b.set_data(&raw);
        apply_fp(b, fp);
        return;
    }
    let text = String::from_utf8_lossy(&raw).into_owned();
    if text.starts_with("SSH-") {
        b.module = Some("ssh".into());
        b.set_data(&raw);
        apply_fp(b, fingerprint_ssh(&text));
        return;
    }
    if text.starts_with("RFB ") {
        b.module = Some("vnc".into());
        b.set_data(&raw);
        b.product = Some("VNC".into());
        b.version = text.get(4..11).map(|v| v.trim().to_string());
        return;
    }
    if text.starts_with("HTTP/") && apply_http(b, &raw, "http") {
        return;
    }
    // Redis answers non-local clients in protected mode / with auth errors
    // before any command is sent.
    if text.starts_with('-') && (text.contains("Redis") || b.port == 6379) {
        b.module = Some("redis".into());
        b.product = Some("Redis".into());
        b.set_data(&raw);
        if text.starts_with("-DENIED") {
            b.tags.push("protected-mode".into());
        } else if text.starts_with("-NOAUTH") {
            b.tags.push("auth-required".into());
        }
        return;
    }
    let lower = text.to_ascii_lowercase();
    let mut data = raw;
    let module = if text.starts_with("220") {
        let smtp = lower.contains("smtp") || matches!(b.port, 25 | 587 | 2525);
        if smtp {
            // Grab the capability list like a mail-server crawler would.
            if stream.write_all(b"EHLO crawler.local\r\n").await.is_ok() {
                let more = read_until_idle(stream, cfg.read_timeout, MAX_BANNER_BYTES).await;
                data.extend_from_slice(&more);
            }
            let _ = stream.write_all(b"QUIT\r\n").await;
            "smtp"
        } else if lower.contains("ftp") || b.port == 21 {
            "ftp"
        } else {
            "banner"
        }
    } else if text.starts_with("+OK") {
        "pop3"
    } else if text.starts_with("* OK") {
        "imap"
    } else {
        "banner"
    };
    b.module = Some(module.into());
    b.set_data(&data);
    apply_fp(b, fingerprint_greeting(&text));
}

async fn probe_redis(stream: &mut TcpStream, b: &mut Banner, cfg: &ProbeConfig) -> bool {
    if stream.write_all(b"*2\r\n$4\r\nINFO\r\n$6\r\nserver\r\n").await.is_err() {
        return false;
    }
    let raw = read_until_idle(stream, cfg.read_timeout, MAX_BANNER_BYTES).await;
    let text = String::from_utf8_lossy(&raw).into_owned();
    if !(text.starts_with('$') || text.starts_with('-')) {
        if !raw.is_empty() {
            b.set_data(&raw);
        }
        return !raw.is_empty();
    }
    b.module = Some("redis".into());
    b.product = Some("Redis".into());
    // Drop the RESP bulk-length line (`$586`) so `data` is the INFO text itself.
    let body = match raw.iter().position(|&c| c == b'\n') {
        Some(nl) if raw.first() == Some(&b'$') => &raw[nl + 1..],
        _ => &raw[..],
    };
    b.set_data(body);
    b.version = kv_lookup(&text, "redis_version").map(str::to_string);
    // INFO reports e.g. "Linux 6.8.0-45-generic x86_64": keep the OS name.
    if let Some(os) = kv_lookup(&text, "os").and_then(|o| o.split_whitespace().next()) {
        b.os = Some(os.to_string());
    }
    if text.starts_with("-NOAUTH") || text.starts_with("-DENIED") {
        b.tags.push("auth-required".into());
    }
    true
}

async fn probe_memcached(stream: &mut TcpStream, b: &mut Banner, cfg: &ProbeConfig) -> bool {
    if stream.write_all(b"version\r\n").await.is_err() {
        return false;
    }
    let raw = read_until_idle(stream, cfg.read_timeout, MAX_BANNER_BYTES).await;
    let text = String::from_utf8_lossy(&raw).into_owned();
    if let Some(v) = text.strip_prefix("VERSION ") {
        b.module = Some("memcached".into());
        b.product = Some("Memcached".into());
        b.version = Some(v.trim().to_string());
        b.set_data(&raw);
        return true;
    }
    false
}

/// RDP: X.224 Connection Request with an RDP negotiation request (TLS|CredSSP).
const RDP_NEG_REQUEST: &[u8] = &[
    0x03, 0x00, 0x00, 0x13, 0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x08, 0x00,
    0x03, 0x00, 0x00, 0x00,
];

/// Describe an RDP X.224 Connection Confirm, if `raw` is one.
pub fn parse_rdp(raw: &[u8]) -> Option<String> {
    // TPKT v3, then X.224 CC TPDU (0xd0).
    if raw.len() < 11 || raw[0] != 0x03 || raw[1] != 0x00 || raw[5] & 0xf0 != 0xd0 {
        return None;
    }
    let neg = raw.get(11..19);
    let desc = match neg {
        Some(n) if n[0] == 0x02 => {
            let proto = u32::from_le_bytes([n[4], n[5], n[6], n[7]]);
            let name = match proto {
                0 => "standard RDP security",
                1 => "TLS",
                2 => "CredSSP (NLA)",
                8 => "CredSSP with early user auth",
                _ => "unknown",
            };
            format!("Remote Desktop Protocol\nSelected security: {name} (0x{proto:x})")
        }
        Some(n) if n[0] == 0x03 => {
            let code = u32::from_le_bytes([n[4], n[5], n[6], n[7]]);
            format!("Remote Desktop Protocol\nNegotiation failure code: 0x{code:x}")
        }
        _ => "Remote Desktop Protocol (legacy, no negotiation)".to_string(),
    };
    Some(desc)
}

async fn probe_rdp(stream: &mut TcpStream, b: &mut Banner, cfg: &ProbeConfig) -> bool {
    if stream.write_all(RDP_NEG_REQUEST).await.is_err() {
        return false;
    }
    let raw = read_until_idle(stream, cfg.read_timeout, MAX_BANNER_BYTES).await;
    let Some(desc) = parse_rdp(&raw) else { return false };
    b.module = Some("rdp".into());
    b.set_text(format!("{desc}\n{}", hex_dump(&raw, 64)));
    true
}

/// TLS handshake on `tcp`, then a greeting read or HTTP request inside it.
async fn probe_tls(tcp: TcpStream, addr: SocketAddr, b: &mut Banner, cfg: &ProbeConfig) -> bool {
    // Bound the handshake: non-TLS services often just wait for a newline.
    let budget = cfg.connect_timeout + cfg.read_timeout;
    let hs = timeout(budget, tls::handshake(tcp, addr.ip(), cfg.sni.as_deref())).await;
    let Ok(Ok((mut tls, ssl))) = hs else {
        return false;
    };
    apply_ssl(b, ssl);
    if let Some(module) = tls_greeting_module(addr.port()) {
        let raw = read_until_idle(&mut tls, cfg.read_timeout, MAX_BANNER_BYTES).await;
        b.module = Some(module.into());
        b.set_data(&raw);
        apply_fp(b, fingerprint_greeting(&String::from_utf8_lossy(&raw)));
        return true;
    }
    let raw = http_exchange(&mut tls, addr, cfg).await;
    if !apply_http(b, &raw, "https") {
        b.module = Some("tls".into());
        b.set_data(&raw);
    }
    true
}

async fn grab(stream: TcpStream, addr: SocketAddr, b: &mut Banner, cfg: &ProbeConfig) {
    let port = addr.port();

    // TLS-first ports: don't wait for a greeting that will never come.
    let mut stream = if is_tls_port(port) {
        if probe_tls(stream, addr, b, cfg).await {
            return;
        }
        // Handshake failed; reconnect and fall through to the plain probes.
        match reconnect(addr, cfg).await {
            Some(s) => s,
            None => return,
        }
    } else {
        stream
    };

    let raw = read_until_idle(&mut stream, cfg.read_timeout, MAX_BANNER_BYTES).await;
    if !raw.is_empty() {
        if looks_like_tls_wanted(&raw) {
            b.set_data(&raw);
        } else {
            handle_greeting(&mut stream, b, raw, cfg).await;
            return;
        }
    }

    let handled = match port {
        6379 => probe_redis(&mut stream, b, cfg).await,
        11211 => probe_memcached(&mut stream, b, cfg).await,
        3389 => probe_rdp(&mut stream, b, cfg).await,
        _ => false,
    };
    if handled {
        return;
    }
    if matches!(port, 6379 | 11211 | 3389) {
        // That probe consumed the connection; HTTP needs a fresh one.
        match reconnect(addr, cfg).await {
            Some(s) => stream = s,
            None => return,
        }
    }

    let raw = http_exchange(&mut stream, addr, cfg).await;
    if !looks_like_tls_wanted(&raw) && apply_http(b, &raw, "http") {
        return;
    }
    if !raw.is_empty() && !looks_like_tls_wanted(&raw) {
        b.module = Some("unknown".into());
        b.set_data(&raw);
        return;
    }

    // Silent, or the server told us it wanted TLS: try a TLS handshake.
    if cfg.tls_fallback && !is_tls_port(port) {
        if let Some(s) = reconnect(addr, cfg).await {
            probe_tls(s, addr, b, cfg).await;
        }
    }
}

pub async fn probe_tcp(addr: SocketAddr, cfg: &ProbeConfig) -> Banner {
    let new = |state| Banner::new(addr.ip(), addr.port(), Transport::Tcp, state);
    let stream = match tcp_connect(addr, cfg.connect_timeout).await {
        Connect::Ok(s) => s,
        Connect::Closed => return new(PortState::Closed),
        Connect::Filtered => return new(PortState::Filtered),
        Connect::LocalError(e) => {
            let mut b = new(PortState::Filtered);
            b.tags.push("local-error".into());
            b.set_text(format!("local socket error: {e}"));
            return b;
        }
    };
    let mut b = new(PortState::Open);
    // The port is open; if grabbing runs past the budget keep what we have.
    if timeout(cfg.overall_timeout, grab(stream, addr, &mut b, cfg)).await.is_err() {
        b.tags.push("timeout".into());
    }
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_parse_basic() {
        let raw = b"HTTP/1.1 200 OK\r\nServer: nginx/1.18.0 (Ubuntu)\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\n\r\n<html><head><TITLE>\n Hello  World </title></head></html>";
        let (hdr, info) = parse_http(raw).unwrap();
        assert!(hdr.ends_with(b"\r\n\r\n"));
        assert_eq!(info.status, 200);
        assert_eq!(info.title.as_deref(), Some("Hello World"));
        assert_eq!(info.headers["set-cookie"], "a=1, b=2");
        assert_eq!(info.server.as_deref(), Some("nginx/1.18.0 (Ubuntu)"));
    }

    #[test]
    fn http_chunked() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n7\r\n<title>\r\n3\r\nabc\r\n8\r\n</title>\r\n0\r\n\r\n";
        let (_, info) = parse_http(raw).unwrap();
        assert_eq!(info.title.as_deref(), Some("abc"));
        assert_eq!(info.html_length, 18);
    }

    #[test]
    fn rdp_parse() {
        let nla = [
            0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00, 0x02, 0x1f, 0x08,
            0x00, 0x02, 0x00, 0x00, 0x00,
        ];
        assert!(parse_rdp(&nla).unwrap().contains("CredSSP (NLA)"));
        assert!(parse_rdp(b"HTTP/1.1 200 OK").is_none());
    }

    #[test]
    fn tls_hint() {
        assert!(looks_like_tls_wanted(&[0x15, 0x03, 0x01, 0x00, 0x02]));
        assert!(looks_like_tls_wanted(b"HTTP/1.1 400 Bad Request\r\n\r\nThe plain HTTP request was sent to HTTPS port"));
        assert!(!looks_like_tls_wanted(b"HTTP/1.1 200 OK\r\n\r\n"));
    }
}
