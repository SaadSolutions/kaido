//! Shodan-style service banner record plus helpers for hashing and
//! fingerprinting (product / version extraction).

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PortState {
    Open,
    Closed,
    Filtered,
    /// UDP only: no reply and no ICMP error, so open and filtered look the same.
    OpenFiltered,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    Tcp,
    Udp,
}

impl Transport {
    pub fn as_str(self) -> &'static str {
        match self {
            Transport::Tcp => "tcp",
            Transport::Udp => "udp",
        }
    }
}

/// One observation of one service, modelled on the banner documents an
/// internet-wide crawler indexes: raw `data`, its hash, the module that
/// grabbed it, and parsed protocol-specific sections.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Banner {
    pub timestamp: String,
    pub timestamp_unix: u64,
    pub ip_str: String,
    pub port: u16,
    pub transport: String,
    pub state: PortState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub module: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
    /// Names learned from the service itself (NetBIOS, mDNS, TLS certs).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hostnames: Vec<String>,
    /// Hardware address, when the host is on the local network.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
    /// Raw service response (control characters other than CR/LF/TAB removed).
    pub data: String,
    /// MurmurHash3 (x86, 32-bit, seed 0) of `data`, as a signed integer.
    pub hash: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http: Option<HttpInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssl: Option<SslInfo>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HttpInfo {
    pub status: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    pub headers: BTreeMap<String, String>,
    pub html_hash: i32,
    pub html_length: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SslInfo {
    pub version: String,
    pub cipher: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alpn: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cert: Option<CertInfo>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CertInfo {
    pub subject: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject_cn: Option<String>,
    pub issuer: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer_cn: Option<String>,
    pub serial: String,
    pub not_before: String,
    pub not_after: String,
    pub expired: bool,
    pub self_signed: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub san: Vec<String>,
    pub fingerprint_sha256: String,
}

impl Banner {
    pub fn new(ip: std::net::IpAddr, port: u16, transport: Transport, state: PortState) -> Banner {
        let now = now_unix();
        Banner {
            timestamp: iso8601(now),
            timestamp_unix: now,
            ip_str: ip.to_string(),
            port,
            transport: transport.as_str().to_string(),
            state,
            module: None,
            product: None,
            version: None,
            os: None,
            hostnames: Vec::new(),
            mac: None,
            data: String::new(),
            hash: 0,
            http: None,
            ssl: None,
            tags: Vec::new(),
        }
    }

    pub fn set_data(&mut self, raw: &[u8]) {
        self.set_text(clean_text(raw));
    }

    pub fn set_text(&mut self, text: String) {
        self.data = text;
        self.hash = mmh3_32(self.data.as_bytes(), 0) as i32;
    }

    pub fn add_hostname(&mut self, name: &str) {
        let name = name.trim().trim_end_matches('.');
        if !name.is_empty() && !self.hostnames.iter().any(|h| h.eq_ignore_ascii_case(name)) {
            self.hostnames.push(name.to_string());
        }
    }
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Format a unix timestamp as `YYYY-MM-DDTHH:MM:SSZ` (UTC).
pub fn iso8601(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

// Howard Hinnant's days-to-civil algorithm.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Lossy UTF-8 decode keeping CR, LF and TAB but dropping other control chars.
pub fn clean_text(raw: &[u8]) -> String {
    String::from_utf8_lossy(raw)
        .chars()
        .filter(|&c| c == '\r' || c == '\n' || c == '\t' || !c.is_control())
        .collect()
}

/// Mostly-printable payloads become text; binary ones a hex dump.
pub fn text_or_hex(raw: &[u8]) -> String {
    if raw.is_empty() {
        return String::new();
    }
    let printable = raw
        .iter()
        .filter(|&&b| b == b'\r' || b == b'\n' || b == b'\t' || (0x20..0x7f).contains(&b))
        .count();
    if printable * 10 >= raw.len() * 9 {
        clean_text(raw)
    } else {
        hex_dump(raw, 512)
    }
}

/// Classic 16-bytes-per-line hex dump, capped at `max` bytes.
pub fn hex_dump(raw: &[u8], max: usize) -> String {
    let mut out = String::new();
    for (i, chunk) in raw[..raw.len().min(max)].chunks(16).enumerate() {
        let hex: Vec<String> = chunk.iter().map(|b| format!("{b:02x}")).collect();
        let ascii: String = chunk
            .iter()
            .map(|&b| if (0x20..0x7f).contains(&b) { b as char } else { '.' })
            .collect();
        out.push_str(&format!("{:04x}  {:<47}  {}\n", i * 16, hex.join(" "), ascii));
    }
    if raw.len() > max {
        out.push_str(&format!("... ({} bytes total)\n", raw.len()));
    }
    out
}

/// MurmurHash3 x86_32 — the hash used for banner / HTML fingerprints.
pub fn mmh3_32(data: &[u8], seed: u32) -> u32 {
    const C1: u32 = 0xcc9e_2d51;
    const C2: u32 = 0x1b87_3593;
    let mut h = seed;
    let chunks = data.chunks_exact(4);
    let tail = chunks.remainder();
    for chunk in chunks {
        let mut k = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        k = k.wrapping_mul(C1).rotate_left(15).wrapping_mul(C2);
        h ^= k;
        h = h.rotate_left(13).wrapping_mul(5).wrapping_add(0xe654_6b64);
    }
    let mut k: u32 = 0;
    for (i, &b) in tail.iter().enumerate() {
        k |= (b as u32) << (8 * i);
    }
    if !tail.is_empty() {
        k = k.wrapping_mul(C1).rotate_left(15).wrapping_mul(C2);
        h ^= k;
    }
    h ^= data.len() as u32;
    h ^= h >> 16;
    h = h.wrapping_mul(0x85eb_ca6b);
    h ^= h >> 13;
    h = h.wrapping_mul(0xc2b2_ae35);
    h ^= h >> 16;
    h
}

/// Result of fingerprinting a banner.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Fingerprint {
    pub product: Option<String>,
    pub version: Option<String>,
    pub os: Option<String>,
}

fn is_version_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+' | '~')
}

/// Take the leading version-looking token (must start with a digit).
fn take_version(s: &str) -> Option<String> {
    let s = s.trim_start_matches([' ', '/', 'v', '_']);
    if !s.starts_with(|c: char| c.is_ascii_digit()) {
        return None;
    }
    let v: String = s.chars().take_while(|&c| is_version_char(c)).collect();
    let v = v.trim_end_matches(['.', '-', '_']).to_string();
    (!v.is_empty()).then_some(v)
}

fn detect_os(text: &str) -> Option<String> {
    let l = text.to_ascii_lowercase();
    for (needle, os) in [
        ("ubuntu", "Ubuntu"),
        ("debian", "Debian"),
        ("centos", "CentOS"),
        ("red hat", "Red Hat"),
        ("fedora", "Fedora"),
        ("freebsd", "FreeBSD"),
        ("openbsd", "OpenBSD"),
        ("win64", "Windows"),
        ("win32", "Windows"),
        ("windows", "Windows"),
        ("microsoft", "Windows"),
    ] {
        if l.contains(needle) {
            return Some(os.to_string());
        }
    }
    None
}

/// Known product names searched for inside free-form greeting banners.
const KNOWN_PRODUCTS: &[(&str, &str)] = &[
    ("vsftpd", "vsftpd"),
    ("proftpd", "ProFTPD"),
    ("pure-ftpd", "Pure-FTPd"),
    ("filezilla server", "FileZilla Server"),
    ("microsoft ftp service", "Microsoft FTP Service"),
    ("postfix", "Postfix"),
    ("exim", "Exim"),
    ("sendmail", "Sendmail"),
    ("microsoft esmtp", "Microsoft Exchange smtpd"),
    ("opensmtpd", "OpenSMTPD"),
    ("dovecot", "Dovecot"),
    ("courier", "Courier"),
    ("cyrus", "Cyrus"),
];

pub fn fingerprint_greeting(text: &str) -> Fingerprint {
    let lower = text.to_ascii_lowercase();
    for (needle, name) in KNOWN_PRODUCTS {
        if let Some(pos) = lower.find(needle) {
            let after = &text[pos + needle.len()..];
            return Fingerprint {
                product: Some((*name).to_string()),
                version: take_version(after),
                os: detect_os(text),
            };
        }
    }
    Fingerprint { os: detect_os(text), ..Default::default() }
}

/// `SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6` -> OpenSSH / 8.9p1 / Ubuntu
pub fn fingerprint_ssh(banner: &str) -> Fingerprint {
    let line = banner.lines().next().unwrap_or("");
    let software = line.splitn(3, '-').nth(2).unwrap_or("");
    let (sw, comment) = software.split_once(' ').unwrap_or((software, ""));
    let (product, version) = match sw.split_once('_') {
        Some((p, v)) => (p, take_version(v)),
        None => (sw, None),
    };
    let product = match product.to_ascii_lowercase().as_str() {
        "dropbear" => "Dropbear sshd".to_string(),
        "" => return Fingerprint::default(),
        _ => product.to_string(),
    };
    Fingerprint { product: Some(product), version, os: detect_os(comment) }
}

/// `nginx/1.18.0 (Ubuntu)` -> nginx / 1.18.0 / Ubuntu
pub fn fingerprint_server_header(server: &str) -> Fingerprint {
    let first = server.split_whitespace().next().unwrap_or("");
    let (product, version) = match first.split_once('/') {
        Some((p, v)) => (p, take_version(v)),
        None => (first, None),
    };
    let product = match product.to_ascii_lowercase().as_str() {
        "apache" => "Apache httpd".to_string(),
        "microsoft-iis" => "Microsoft IIS httpd".to_string(),
        "simplehttp" => "SimpleHTTPServer".to_string(),
        _ => product.to_string(),
    };
    Fingerprint {
        product: (!product.is_empty()).then_some(product),
        version,
        os: detect_os(server),
    }
}

/// Parse the MySQL/MariaDB initial handshake packet.
pub fn fingerprint_mysql(raw: &[u8]) -> Option<Fingerprint> {
    // 3-byte length, 1-byte seq, then protocol version 10.
    if raw.len() < 6 || raw[4] != 0x0a {
        return None;
    }
    let rest = &raw[5..];
    let end = rest.iter().position(|&b| b == 0)?;
    let ver = std::str::from_utf8(&rest[..end]).ok()?;
    let (product, version) = if let Some(idx) = ver.find("-MariaDB") {
        let v = ver[..idx].trim_start_matches("5.5.5-");
        ("MariaDB", v.to_string())
    } else {
        ("MySQL", ver.split('-').next().unwrap_or(ver).to_string())
    };
    Some(Fingerprint {
        product: Some(product.to_string()),
        version: Some(version),
        os: detect_os(ver),
    })
}

/// Extract `key:value` from a `key:value\r\n` style listing (Redis INFO).
pub fn kv_lookup<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.lines().find_map(|l| {
        l.strip_prefix(key)
            .and_then(|r| r.strip_prefix(':'))
            .map(str::trim)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mmh3_known_vectors() {
        assert_eq!(mmh3_32(b"", 0), 0);
        assert_eq!(mmh3_32(b"hello", 0) as i32, 613_153_351);
        assert_eq!(mmh3_32(b"foo", 0) as i32, -156_908_512);
        assert_eq!(mmh3_32(b"The quick brown fox jumps over the lazy dog", 0), 0x2e4f_f723);
    }

    #[test]
    fn iso_dates() {
        assert_eq!(iso8601(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso8601(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(iso8601(1_796_160_236), "2026-12-01T21:23:56Z");
    }

    #[test]
    fn ssh_fp() {
        let f = fingerprint_ssh("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n");
        assert_eq!(f.product.as_deref(), Some("OpenSSH"));
        assert_eq!(f.version.as_deref(), Some("8.9p1"));
        assert_eq!(f.os.as_deref(), Some("Ubuntu"));
        let f = fingerprint_ssh("SSH-2.0-dropbear_2020.81");
        assert_eq!(f.product.as_deref(), Some("Dropbear sshd"));
        assert_eq!(f.version.as_deref(), Some("2020.81"));
    }

    #[test]
    fn server_header_fp() {
        let f = fingerprint_server_header("Apache/2.4.41 (Ubuntu)");
        assert_eq!(f.product.as_deref(), Some("Apache httpd"));
        assert_eq!(f.version.as_deref(), Some("2.4.41"));
        assert_eq!(f.os.as_deref(), Some("Ubuntu"));
        let f = fingerprint_server_header("cloudflare");
        assert_eq!(f.product.as_deref(), Some("cloudflare"));
        assert_eq!(f.version, None);
    }

    #[test]
    fn greeting_fp() {
        let f = fingerprint_greeting("220 (vsFTPd 3.0.3)\r\n");
        assert_eq!(f.product.as_deref(), Some("vsftpd"));
        assert_eq!(f.version.as_deref(), Some("3.0.3"));
        let f = fingerprint_greeting("220 mx.example.org ESMTP Exim 4.93 Ubuntu");
        assert_eq!(f.product.as_deref(), Some("Exim"));
        assert_eq!(f.version.as_deref(), Some("4.93"));
        let f = fingerprint_greeting("220 mail.example.com ESMTP Postfix (Debian/GNU)");
        assert_eq!(f.product.as_deref(), Some("Postfix"));
        assert_eq!(f.version, None);
        assert_eq!(f.os.as_deref(), Some("Debian"));
    }

    #[test]
    fn mysql_fp() {
        let mut pkt = vec![0x4a, 0, 0, 0, 0x0a];
        pkt.extend_from_slice(b"5.5.5-10.6.12-MariaDB-0ubuntu0.22.04.1\0rest");
        let f = fingerprint_mysql(&pkt).unwrap();
        assert_eq!(f.product.as_deref(), Some("MariaDB"));
        assert_eq!(f.version.as_deref(), Some("10.6.12"));
        let mut pkt = vec![0x4a, 0, 0, 0, 0x0a];
        pkt.extend_from_slice(b"8.0.33\0");
        assert_eq!(fingerprint_mysql(&pkt).unwrap().product.as_deref(), Some("MySQL"));
        assert!(fingerprint_mysql(b"SSH-2.0-x").is_none());
    }
}
