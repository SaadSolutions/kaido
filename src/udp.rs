//! UDP service probing.
//!
//! UDP has no handshake, so a port only proves itself *open* by answering.
//! Each port gets the datagram its protocol expects (an empty datagram for
//! unknown ports), and the result is classified as:
//!
//! * `open`: any datagram came back from the target.
//! * `closed`: the target sent ICMP port-unreachable (seen as ECONNREFUSED /
//!   WSAECONNRESET on a connected socket).
//! * `filtered`: ICMP host/network unreachable.
//! * `open_filtered`: silence after every retry (open but ignoring us, or
//!   dropped by a firewall; UDP cannot tell these apart).
//!
//! Note that most operating systems rate-limit ICMP port-unreachable
//! messages (Linux: about one per second), so on a full 65535-port sweep most
//! closed ports also end up `open_filtered`. Only answering ports are indexed.

use crate::banner::{
    fingerprint_server_header, hex_dump, text_or_hex, Banner, PortState, Transport,
};
use crate::sys::{exhaustion_backoff, is_local_exhaustion, EXHAUSTION_RETRIES};
use std::io::{self, ErrorKind};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::time::{timeout, Instant};

const MAX_DATAGRAMS: usize = 8;
const MAX_UDP_BYTES: usize = 64 * 1024;
const COLLECT_IDLE: Duration = Duration::from_millis(200);

#[derive(Debug, Clone)]
pub struct UdpConfig {
    /// How long to wait for a reply to each send.
    pub timeout: Duration,
    /// Extra sends after the first one goes unanswered (UDP drops packets).
    pub retries: u32,
}

static NEXT_ID: AtomicU16 = AtomicU16::new(0x4c43);

fn next_id() -> u16 {
    NEXT_ID.fetch_add(1, Ordering::Relaxed)
}

/// What to send to a port, and whether replies may come from another port
/// (SSDP, TFTP and WS-Discovery reply from a fresh source port).
#[derive(Debug, Clone)]
pub struct UdpProbe {
    pub payload: Vec<u8>,
    pub any_source_port: bool,
}

// ---------------------------------------------------------------- payloads

pub fn dns_query(id: u16, name: &str, qtype: u16, qclass: u16) -> Vec<u8> {
    let mut q = Vec::with_capacity(32 + name.len());
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00]); // RD
    q.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.trim_end_matches('.').split('.') {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&qclass.to_be_bytes());
    q
}

/// NetBIOS node-status (NBSTAT) query for the wildcard name `*`.
fn nbstat_query(id: u16) -> Vec<u8> {
    let mut q = Vec::with_capacity(50);
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x20]);
    q.extend_from_slice(b"CK");
    q.extend_from_slice(&[b'A'; 30]);
    q.extend_from_slice(&[0, 0x00, 0x21, 0x00, 0x01]);
    q
}

/// SNMPv2c GetRequest, community "public", for sysDescr.0.
const SNMP_SYSDESCR_OID: &[u8] = &[0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00];

fn snmp_get_sysdescr(id: u16) -> Vec<u8> {
    let [a, b] = id.to_be_bytes();
    let mut p = vec![
        0x30, 0x29, 0x02, 0x01, 0x01, 0x04, 0x06, b'p', b'u', b'b', b'l', b'i', b'c', 0xa0, 0x1c,
        0x02, 0x04, 0x00, 0x00, a, b, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x0e, 0x30, 0x0c,
        0x06, 0x08,
    ];
    p.extend_from_slice(SNMP_SYSDESCR_OID);
    p.extend_from_slice(&[0x05, 0x00]);
    p
}

/// ONC-RPC call with AUTH_NONE credentials.
fn rpc_call(xid: u32, prog: u32, vers: u32, proc_: u32) -> Vec<u8> {
    let mut p = Vec::with_capacity(40);
    for v in [xid, 0, 2, prog, vers, proc_, 0, 0, 0, 0] {
        p.extend_from_slice(&v.to_be_bytes());
    }
    p
}

const SSDP_MSEARCH: &[u8] = b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n";

const WSD_PROBE: &[u8] = b"<?xml version=\"1.0\" encoding=\"utf-8\"?><soap:Envelope xmlns:soap=\"http://www.w3.org/2003/05/soap-envelope\" xmlns:wsa=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\" xmlns:wsd=\"http://schemas.xmlsoap.org/ws/2005/04/discovery\"><soap:Header><wsa:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</wsa:To><wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</wsa:Action><wsa:MessageID>urn:uuid:5f2a6c1e-0b5d-4a43-9d7c-1a2b3c4d5e6f</wsa:MessageID></soap:Header><soap:Body><wsd:Probe/></soap:Body></soap:Envelope>";

/// CLDAP rootDSE search (objectClass=*), as Active Directory answers it.
const CLDAP_ROOTDSE: &[u8] = &[
    0x30, 0x84, 0x00, 0x00, 0x00, 0x2d, 0x02, 0x01, 0x01, 0x63, 0x84, 0x00, 0x00, 0x00, 0x24,
    0x04, 0x00, 0x0a, 0x01, 0x00, 0x0a, 0x01, 0x00, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x01,
    0x01, 0x00, 0x87, 0x0b, b'o', b'b', b'j', b'e', b'c', b't', b'c', b'l', b'a', b's', b's',
    0x30, 0x84, 0x00, 0x00, 0x00, 0x00,
];

/// IPMI "Get Channel Authentication Capabilities" over RMCP.
const IPMI_AUTH_CAPS: &[u8] = &[
    0x06, 0x00, 0xff, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09, 0x20,
    0x18, 0xc8, 0x81, 0x00, 0x38, 0x8e, 0x04, 0xb5,
];

fn sip_options(ip: IpAddr) -> Vec<u8> {
    let host = match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("[{v6}]"),
    };
    format!(
        "OPTIONS sip:{host} SIP/2.0\r\n\
         Via: SIP/2.0/UDP crawler.invalid:5060;branch=z9hG4bK-lc{id}\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:probe@crawler.invalid>;tag=lc{id}\r\n\
         To: <sip:{host}>\r\n\
         Call-ID: lc{id}@crawler.invalid\r\n\
         CSeq: 1 OPTIONS\r\n\
         Accept: application/sdp\r\n\
         Content-Length: 0\r\n\r\n",
        id = next_id()
    )
    .into_bytes()
}

fn stun_binding(id: u16) -> Vec<u8> {
    let mut p = vec![0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42];
    p.extend_from_slice(b"lab_crawl");
    p.push(0);
    p.extend_from_slice(&id.to_be_bytes());
    p
}

/// The datagram to send to `addr`. Unknown ports get an empty datagram,
/// which still draws an ICMP port-unreachable from closed ports.
pub fn probe_for(addr: SocketAddr) -> UdpProbe {
    let id = next_id();
    let plain = |payload: Vec<u8>| UdpProbe { payload, any_source_port: false };
    let any = |payload: Vec<u8>| UdpProbe { payload, any_source_port: true };
    match addr.port() {
        7 | 17 | 19 => plain(b"\r\n".to_vec()),
        53 => plain(dns_query(id, "version.bind", 16, 3)),
        69 => any(b"\x00\x01lab_crawler_probe\x00octet\x00".to_vec()),
        111 => plain(rpc_call(id as u32 | 0x4c43_0000, 100_000, 2, 4)),
        123 => {
            let mut p = vec![0u8; 48];
            p[0] = 0x23; // LI 0, version 4, mode 3 (client)
            plain(p)
        }
        137 => plain(nbstat_query(id)),
        161 => plain(snmp_get_sysdescr(id)),
        389 => plain(CLDAP_ROOTDSE.to_vec()),
        623 => plain(IPMI_AUTH_CAPS.to_vec()),
        1194 => plain(vec![0x38, 0x4c, 0x61, 0x62, 0x43, 0x72, 0x61, 0x77, 0x6c, 0, 0, 0, 0, 0]),
        1434 => plain(vec![0x02]),
        1900 => any(SSDP_MSEARCH.to_vec()),
        2049 => plain(rpc_call(id as u32 | 0x4c43_0000, 100_003, 3, 0)),
        3478 => plain(stun_binding(id)),
        3702 => any(WSD_PROBE.to_vec()),
        5060 => plain(sip_options(addr.ip())),
        5351 => plain(vec![0, 0]),
        5353 => plain(dns_query(id, "_services._dns-sd._udp.local", 12, 1)),
        5683 => plain({
            let [a, b] = id.to_be_bytes();
            let mut p = vec![0x40, 0x01, a, b, 0xbb];
            p.extend_from_slice(b".well-known");
            p.push(0x04);
            p.extend_from_slice(b"core");
            p
        }),
        10001 => plain(vec![0x01, 0x00, 0x00, 0x00]),
        11211 => plain({
            let mut p = vec![0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00];
            p.extend_from_slice(b"version\r\n");
            p
        }),
        _ => plain(Vec::new()),
    }
}

// ----------------------------------------------------------------- parsers

fn be16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(at)?, *b.get(at + 1)?]))
}

fn be32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes([*b.get(at)?, *b.get(at + 1)?, *b.get(at + 2)?, *b.get(at + 3)?]))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsRecord {
    pub name: String,
    pub rtype: u16,
    pub value: String,
}

#[derive(Debug, Clone)]
pub struct DnsMessage {
    pub rcode: u8,
    pub records: Vec<DnsRecord>,
}

/// Read a (possibly compressed) DNS name; returns it and the offset just
/// past it in the original byte stream.
fn read_name(msg: &[u8], mut pos: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut end = None;
    let mut hops = 0;
    loop {
        let len = *msg.get(pos)? as usize;
        if len & 0xc0 == 0xc0 {
            let ptr = ((len & 0x3f) << 8) | *msg.get(pos + 1)? as usize;
            end.get_or_insert(pos + 2);
            hops += 1;
            if hops > 32 {
                return None;
            }
            pos = ptr;
        } else if len & 0xc0 != 0 {
            return None;
        } else if len == 0 {
            end.get_or_insert(pos + 1);
            break;
        } else {
            let label = msg.get(pos + 1..pos + 1 + len)?;
            labels.push(String::from_utf8_lossy(label).into_owned());
            pos += 1 + len;
        }
    }
    Some((labels.join("."), end?))
}

fn rtype_name(t: u16) -> String {
    match t {
        1 => "A".into(),
        2 => "NS".into(),
        5 => "CNAME".into(),
        12 => "PTR".into(),
        16 => "TXT".into(),
        28 => "AAAA".into(),
        33 => "SRV".into(),
        47 => "NSEC".into(),
        other => format!("TYPE{other}"),
    }
}

pub fn parse_dns(msg: &[u8]) -> Option<DnsMessage> {
    let flags = be16(msg, 2)?;
    if flags & 0x8000 == 0 {
        return None; // not a response
    }
    let counts = [be16(msg, 4)?, be16(msg, 6)?, be16(msg, 8)?, be16(msg, 10)?];
    let mut pos = 12;
    for _ in 0..counts[0] {
        let (_, after) = read_name(msg, pos)?;
        pos = after + 4;
    }
    let total = counts[1] as usize + counts[2] as usize + counts[3] as usize;
    let mut records = Vec::new();
    for _ in 0..total.min(128) {
        let Some((name, after)) = read_name(msg, pos) else { break };
        let (Some(rtype), Some(rdlen)) = (be16(msg, after), be16(msg, after + 8)) else { break };
        let start = after + 10;
        let Some(rdata) = msg.get(start..start + rdlen as usize) else { break };
        let value = match rtype {
            1 if rdata.len() == 4 => Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]).to_string(),
            28 if rdata.len() == 16 => {
                Ipv6Addr::from(<[u8; 16]>::try_from(rdata).ok()?).to_string()
            }
            2 | 5 | 12 => read_name(msg, start).map(|(n, _)| n).unwrap_or_default(),
            16 => {
                let mut parts = Vec::new();
                let mut i = 0;
                while i < rdata.len() {
                    let l = rdata[i] as usize;
                    let s = rdata.get(i + 1..i + 1 + l).unwrap_or(&rdata[i + 1..]);
                    parts.push(format!("\"{}\"", String::from_utf8_lossy(s)));
                    i += 1 + l;
                }
                parts.join(" ")
            }
            33 if rdata.len() >= 7 => {
                let port = be16(rdata, 4).unwrap_or(0);
                let target = read_name(msg, start + 6).map(|(n, _)| n).unwrap_or_default();
                format!("{target}:{port}")
            }
            _ => format!("<{} bytes>", rdata.len()),
        };
        records.push(DnsRecord { name, rtype, value });
        pos = start + rdlen as usize;
    }
    Some(DnsMessage { rcode: (flags & 0x0f) as u8, records })
}

fn rcode_name(rc: u8) -> String {
    match rc {
        0 => "NOERROR".into(),
        1 => "FORMERR".into(),
        2 => "SERVFAIL".into(),
        3 => "NXDOMAIN".into(),
        4 => "NOTIMP".into(),
        5 => "REFUSED".into(),
        other => format!("RCODE{other}"),
    }
}

/// Guess the DNS server software from a version.bind answer.
pub fn dns_software(version: &str) -> (Option<String>, Option<String>) {
    let v = version.trim().trim_matches('"').trim();
    let lower = v.to_ascii_lowercase();
    let after = |prefix_len: usize| {
        let rest = v[prefix_len..].trim_start_matches(['-', ' ', '/']);
        let ver: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
            .collect();
        (!ver.is_empty() && ver.starts_with(|c: char| c.is_ascii_digit())).then_some(ver)
    };
    for (prefix, product) in [
        ("dnsmasq", "dnsmasq"),
        ("unbound", "Unbound"),
        ("powerdns recursor", "PowerDNS Recursor"),
        ("powerdns authoritative server", "PowerDNS Authoritative Server"),
        ("knot dns", "Knot DNS"),
        ("knot resolver", "Knot Resolver"),
        ("microsoft dns", "Microsoft DNS"),
    ] {
        if lower.starts_with(prefix) {
            return (Some(product.into()), after(prefix.len()));
        }
    }
    if v.starts_with(|c: char| c.is_ascii_digit()) {
        // BIND answers with its bare version, e.g. "9.18.18-0ubuntu0.22.04.1-Ubuntu".
        let ver: String = v.chars().take_while(|c| c.is_ascii_digit() || *c == '.').collect();
        return (Some("BIND".into()), Some(ver.trim_end_matches('.').to_string()));
    }
    (None, None)
}

pub struct NbName {
    pub name: String,
    pub suffix: u8,
    pub group: bool,
}

/// Parse a NetBIOS node-status response: the name table and adapter MAC.
pub fn parse_nbstat(raw: &[u8]) -> Option<(Vec<NbName>, Option<[u8; 6]>)> {
    if raw.get(2)? & 0x80 == 0 {
        return None;
    }
    let (_, mut pos) = read_name(raw, 12)?;
    if be16(raw, pos)? != 0x21 {
        return None;
    }
    pos += 10; // type, class, ttl, rdlength
    let count = *raw.get(pos)? as usize;
    pos += 1;
    let mut names = Vec::with_capacity(count);
    for _ in 0..count {
        let e = raw.get(pos..pos + 18)?;
        let name = String::from_utf8_lossy(&e[..15]).trim_end_matches([' ', '\0']).to_string();
        names.push(NbName { name, suffix: e[15], group: e[16] & 0x80 != 0 });
        pos += 18;
    }
    let mac = raw
        .get(pos..pos + 6)
        .and_then(|m| <[u8; 6]>::try_from(m).ok())
        .filter(|m| m.iter().any(|&b| b != 0));
    Some((names, mac))
}

pub fn format_mac(m: &[u8; 6]) -> String {
    m.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":")
}

/// Read a BER length at `pos`; returns (length, bytes used by the length).
fn ber_len(b: &[u8], pos: usize) -> Option<(usize, usize)> {
    let first = *b.get(pos)?;
    if first < 0x80 {
        return Some((first as usize, 1));
    }
    let n = (first & 0x7f) as usize;
    if n == 0 || n > 4 {
        return None;
    }
    let mut len = 0usize;
    for i in 0..n {
        len = (len << 8) | *b.get(pos + 1 + i)? as usize;
    }
    Some((len, 1 + n))
}

/// Pull the sysDescr.0 string out of an SNMP GetResponse.
pub fn parse_snmp_sysdescr(raw: &[u8]) -> Option<String> {
    if raw.first() != Some(&0x30) {
        return None;
    }
    let at = raw.windows(SNMP_SYSDESCR_OID.len()).position(|w| w == SNMP_SYSDESCR_OID)?;
    let vpos = at + SNMP_SYSDESCR_OID.len();
    if *raw.get(vpos)? != 0x04 {
        return None; // noSuchObject etc.
    }
    let (len, used) = ber_len(raw, vpos + 1)?;
    let s = raw.get(vpos + 1 + used..vpos + 1 + used + len)?;
    Some(String::from_utf8_lossy(s).trim().to_string())
}

fn rpc_program_name(prog: u32) -> &'static str {
    match prog {
        100_000 => "portmapper",
        100_003 => "nfs",
        100_005 => "mountd",
        100_011 => "rquotad",
        100_021 => "nlockmgr",
        100_024 => "status",
        100_227 => "nfs_acl",
        _ => "?",
    }
}

/// Parse a successful ONC-RPC reply header; returns the offset of the results.
fn rpc_accepted(raw: &[u8]) -> Option<usize> {
    if be32(raw, 4)? != 1 || be32(raw, 8)? != 0 {
        return None; // not a REPLY / not MSG_ACCEPTED
    }
    let verf_len = be32(raw, 16)? as usize;
    let stat_at = 20 + verf_len.div_ceil(4) * 4;
    (be32(raw, stat_at)? == 0).then_some(stat_at + 4)
}

pub fn parse_portmap_dump(raw: &[u8]) -> Option<Vec<String>> {
    let mut pos = rpc_accepted(raw)?;
    let mut out = Vec::new();
    while be32(raw, pos)? == 1 && out.len() < 256 {
        let (prog, vers, proto, port) =
            (be32(raw, pos + 4)?, be32(raw, pos + 8)?, be32(raw, pos + 12)?, be32(raw, pos + 16)?);
        let proto = match proto {
            6 => "tcp".to_string(),
            17 => "udp".to_string(),
            p => p.to_string(),
        };
        out.push(format!("{prog} v{vers} {proto} {port} {}", rpc_program_name(prog)));
        pos += 20;
    }
    Some(out)
}

/// Parse `key;value;key;value` pairs from a SQL Server Browser reply.
pub fn parse_mssql_browser(raw: &[u8]) -> Option<Vec<(String, String)>> {
    if raw.first() != Some(&0x05) || raw.len() < 4 {
        return None;
    }
    let text = String::from_utf8_lossy(&raw[3..]);
    let fields: Vec<&str> = text.split(';').collect();
    let pairs = fields
        .chunks(2)
        .filter(|c| c.len() == 2 && !c[0].is_empty())
        .map(|c| (c[0].to_string(), c[1].to_string()))
        .collect::<Vec<_>>();
    (!pairs.is_empty()).then_some(pairs)
}

/// Ubiquiti discovery TLVs: (hostname, model, firmware).
pub fn parse_ubiquiti(raw: &[u8]) -> Option<(Option<String>, Option<String>, Option<String>)> {
    if raw.len() < 4 || raw[0] != 0x01 || raw[1] != 0x00 {
        return None;
    }
    let (mut host, mut model, mut fw) = (None, None, None);
    let mut pos = 4;
    while pos + 3 <= raw.len() {
        let t = raw[pos];
        let l = be16(raw, pos + 1)? as usize;
        let v = raw.get(pos + 3..pos + 3 + l)?;
        let s = || Some(String::from_utf8_lossy(v).to_string());
        match t {
            0x0b => host = s(),
            0x0c | 0x14 => model = model.or_else(s),
            0x03 => fw = s(),
            _ => {}
        }
        pos += 3 + l;
    }
    Some((host, model, fw))
}

/// STUN SOFTWARE attribute from a Binding success response.
pub fn parse_stun(raw: &[u8]) -> Option<Option<String>> {
    if be16(raw, 0)? != 0x0101 || be32(raw, 4)? != 0x2112_a442 {
        return None;
    }
    let mut pos = 20;
    while pos + 4 <= raw.len() {
        let t = be16(raw, pos)?;
        let l = be16(raw, pos + 2)? as usize;
        let v = raw.get(pos + 4..pos + 4 + l)?;
        if t == 0x8022 {
            return Some(Some(String::from_utf8_lossy(v).trim_end_matches('\0').to_string()));
        }
        pos += 4 + l.div_ceil(4) * 4;
    }
    Some(None)
}

/// Split SIP/SSDP style text into (status line, lowercase header map).
fn header_lines(text: &str) -> (String, Vec<(String, String)>) {
    let mut lines = text.lines();
    let status = lines.next().unwrap_or("").trim().to_string();
    let headers = lines
        .take_while(|l| !l.trim().is_empty())
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    (status, headers)
}

fn header<'a>(h: &'a [(String, String)], key: &str) -> Option<&'a str> {
    h.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
}

fn linux_or_detect(text: &str) -> Option<String> {
    crate::banner::fingerprint_greeting(text).os.or_else(|| {
        let l = text.to_ascii_lowercase();
        if l.contains("linux") {
            Some("Linux".into())
        } else if l.contains("cisco ios") {
            Some("Cisco IOS".into())
        } else if l.contains("darwin") || l.contains("mac os") {
            Some("macOS".into())
        } else {
            None
        }
    })
}

/// Fill in `b` from the datagrams the target sent back.
pub fn interpret(b: &mut Banner, port: u16, datagrams: &[Vec<u8>]) {
    let first = &datagrams[0];
    let all_text = || {
        datagrams.iter().map(|d| text_or_hex(d)).collect::<Vec<_>>().join("\n")
    };
    fn set(b: &mut Banner, module: &str, data: String) {
        b.module = Some(module.to_string());
        b.set_text(data);
    }

    match port {
        53 | 5353 => {
            if let Some(msg) = parse_dns(first) {
                let module = if port == 53 { "dns" } else { "mdns" };
                let mut lines = vec![format!("DNS response: {}", rcode_name(msg.rcode))];
                for d in datagrams {
                    let Some(m) = parse_dns(d) else { continue };
                    for r in m.records {
                        if port == 5353 && matches!(r.rtype, 1 | 28 | 33) {
                            let host = if r.rtype == 33 {
                                r.value.rsplit_once(':').map(|(h, _)| h.to_string()).unwrap_or_default()
                            } else {
                                r.name.clone()
                            };
                            b.add_hostname(&host);
                        }
                        if port == 53 && r.rtype == 16 && r.name.eq_ignore_ascii_case("version.bind") {
                            let (product, version) = dns_software(&r.value);
                            b.product = product;
                            b.version = version;
                        }
                        lines.push(format!("{} {} {}", r.name, rtype_name(r.rtype), r.value));
                    }
                }
                set(b, module, lines.join("\n"));
                return;
            }
        }
        123 => {
            if first.len() >= 48 && first[0] & 0x07 == 4 {
                let version = (first[0] >> 3) & 0x07;
                let stratum = first[1];
                let refid = &first[12..16];
                let refid = if stratum <= 1 {
                    String::from_utf8_lossy(refid).trim_end_matches('\0').to_string()
                } else {
                    Ipv4Addr::new(refid[0], refid[1], refid[2], refid[3]).to_string()
                };
                b.product = Some("NTP".into());
                b.version = Some(format!("v{version}"));
                set(b, "ntp", format!("NTP v{version} server\nStratum: {stratum}\nReference ID: {refid}"));
                return;
            }
        }
        137 => {
            if let Some((names, mac)) = parse_nbstat(first) {
                let mut lines = vec!["NetBIOS name table:".to_string()];
                for n in &names {
                    lines.push(format!(
                        "  {:<15} <{:02x}> {}",
                        n.name,
                        n.suffix,
                        if n.group { "GROUP" } else { "UNIQUE" }
                    ));
                }
                if let Some(host) = names.iter().find(|n| !n.group && n.suffix == 0x00) {
                    b.add_hostname(&host.name);
                }
                if let Some(m) = mac {
                    lines.push(format!("MAC: {}", format_mac(&m)));
                    b.mac.get_or_insert_with(|| format_mac(&m));
                }
                set(b, "netbios", lines.join("\n"));
                return;
            }
        }
        161 => {
            if let Some(descr) = parse_snmp_sysdescr(first) {
                b.os = linux_or_detect(&descr);
                b.tags.push("snmp-public".into());
                set(b, "snmp", format!("SNMP community 'public'\nsysDescr: {descr}"));
                return;
            }
            if first.first() == Some(&0x30) {
                set(b, "snmp", hex_dump(first, 512));
                return;
            }
        }
        111 => {
            if let Some(list) = parse_portmap_dump(first) {
                b.product = Some("rpcbind".into());
                set(b, "portmap", format!("RPC programs:\n{}", list.join("\n")));
                return;
            }
        }
        2049 => {
            if rpc_accepted(first).is_some() {
                set(b, "nfs", "NFS v3 (RPC NULL accepted)".into());
                return;
            }
        }
        389 => {
            if first.first() == Some(&0x30) {
                // Show the printable strings (rootDSE attribute values).
                let strings: Vec<String> = first
                    .split(|&c| !(0x20..0x7f).contains(&c))
                    .filter(|s| s.len() >= 4)
                    .map(|s| String::from_utf8_lossy(s).into_owned())
                    .collect();
                set(b, "cldap", format!("CLDAP rootDSE:\n{}", strings.join("\n")));
                return;
            }
        }
        623 => {
            if first.len() >= 4 && first[0] == 0x06 && first[2] == 0xff {
                let mut desc = "IPMI (RMCP)".to_string();
                if first.get(20) == Some(&0x00) {
                    if let Some(&ext) = first.get(24) {
                        desc.push_str(if ext & 0x02 != 0 { "\nIPMI 2.0 supported" } else { "\nIPMI 1.5" });
                    }
                }
                b.product = Some("IPMI".into());
                set(b, "ipmi", format!("{desc}\n{}", hex_dump(first, 64)));
                return;
            }
        }
        1194 => {
            if first.first().is_some_and(|&op| op >> 3 == 8) {
                b.product = Some("OpenVPN".into());
                set(b, "openvpn", format!("OpenVPN server hard reset\n{}", hex_dump(first, 64)));
                return;
            }
        }
        1434 => {
            if let Some(pairs) = parse_mssql_browser(first) {
                b.product = Some("Microsoft SQL Server".into());
                for (k, v) in &pairs {
                    match k.as_str() {
                        "Version" => b.version = b.version.clone().or(Some(v.clone())),
                        "ServerName" => b.add_hostname(v),
                        _ => {}
                    }
                }
                let lines: Vec<String> = pairs.iter().map(|(k, v)| format!("{k}: {v}")).collect();
                set(b, "mssql-browser", lines.join("\n"));
                return;
            }
        }
        1900 => {
            let text = all_text();
            if text.starts_with("HTTP/1.1 200") || text.starts_with("HTTP/1.0 200") {
                let (_, h) = header_lines(&text);
                if let Some(server) = header(&h, "server") {
                    b.os = linux_or_detect(server);
                }
                set(b, "ssdp", text);
                return;
            }
        }
        3478 => {
            if let Some(software) = parse_stun(first) {
                if let Some(sw) = &software {
                    let fp = fingerprint_server_header(sw);
                    b.product = fp.product;
                    b.version = fp.version;
                }
                set(b, "stun", format!("STUN binding response\nSoftware: {}", software.unwrap_or_default()));
                return;
            }
        }
        3702 => {
            let text = all_text();
            if text.contains("Envelope") {
                set(b, "ws-discovery", text);
                return;
            }
        }
        5060 => {
            let text = String::from_utf8_lossy(first).into_owned();
            if text.starts_with("SIP/2.0") {
                let (_, h) = header_lines(&text);
                if let Some(ua) = header(&h, "user-agent").or_else(|| header(&h, "server")) {
                    let fp = fingerprint_server_header(ua);
                    b.product = fp.product;
                    b.version = fp.version;
                    b.os = fp.os;
                }
                set(b, "sip", text);
                return;
            }
        }
        5351 => {
            if first.len() >= 12 && first[0] == 0 && first[1] == 128 {
                let result = be16(first, 2).unwrap_or(0);
                let ip = Ipv4Addr::new(first[8], first[9], first[10], first[11]);
                b.product = Some("NAT-PMP".into());
                set(b, "nat-pmp", format!("NAT-PMP result: {result}\nExternal address: {ip}"));
                return;
            }
        }
        5683 => {
            if first.len() >= 4 && first[0] >> 6 == 1 {
                let code = first[1];
                let payload = first
                    .iter()
                    .position(|&c| c == 0xff)
                    .map(|i| String::from_utf8_lossy(&first[i + 1..]).into_owned())
                    .unwrap_or_default();
                set(b, "coap", format!("CoAP response {}.{:02}\n{payload}", code >> 5, code & 0x1f));
                return;
            }
        }
        10001 => {
            if let Some((host, model, fw)) = parse_ubiquiti(first) {
                if let Some(h) = &host {
                    b.add_hostname(h);
                }
                b.product = model.clone().or(Some("Ubiquiti".into()));
                b.version = fw.clone();
                set(
                    b,
                    "ubiquiti",
                    format!(
                        "Ubiquiti discovery\nHostname: {}\nModel: {}\nFirmware: {}",
                        host.unwrap_or_default(),
                        model.unwrap_or_default(),
                        fw.unwrap_or_default()
                    ),
                );
                return;
            }
        }
        11211 => {
            let body = first.get(8..).unwrap_or(&[]);
            let text = String::from_utf8_lossy(body).into_owned();
            if let Some(v) = text.strip_prefix("VERSION ") {
                b.product = Some("Memcached".into());
                b.version = Some(v.trim().to_string());
                set(b, "memcached", text);
                return;
            }
        }
        69 => {
            if matches!(be16(first, 0), Some(3) | Some(5)) {
                set(b, "tftp", text_or_hex(first.get(4..).unwrap_or(&[])));
                return;
            }
        }
        7 => {
            set(b, "echo", all_text());
            return;
        }
        17 => {
            set(b, "qotd", all_text());
            return;
        }
        19 => {
            set(b, "chargen", all_text());
            return;
        }
        _ => {}
    }

    // Port answered but not in the protocol we expected (or no probe exists).
    set(b, "unknown", all_text());
}

// ------------------------------------------------------------------ engine

/// Local ports of this process's in-flight UDP probe sockets. When the target
/// is this very machine, a "reply" from one of these ports is our own probe
/// traffic, not a service.
fn own_ports() -> &'static Mutex<HashSet<u16>> {
    static PORTS: OnceLock<Mutex<HashSet<u16>>> = OnceLock::new();
    PORTS.get_or_init(|| Mutex::new(HashSet::new()))
}

struct PortGuard(Option<u16>);

impl PortGuard {
    fn register(sock: &UdpSocket) -> PortGuard {
        let port = sock.local_addr().ok().map(|a| a.port());
        if let Some(p) = port {
            own_ports().lock().unwrap_or_else(|e| e.into_inner()).insert(p);
        }
        PortGuard(port)
    }
}

impl Drop for PortGuard {
    fn drop(&mut self) {
        if let Some(p) = self.0 {
            own_ports().lock().unwrap_or_else(|e| e.into_inner()).remove(&p);
        }
    }
}

fn is_own_port(port: u16) -> bool {
    own_ports().lock().unwrap_or_else(|e| e.into_inner()).contains(&port)
}

/// Is `ip` one of this machine's addresses? (Routing to it picks it as source.)
fn is_self(ip: IpAddr) -> bool {
    static CACHE: OnceLock<Mutex<HashMap<IpAddr, bool>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(&v) = cache.lock().unwrap_or_else(|e| e.into_inner()).get(&ip) {
        return v;
    }
    let v = ip.is_loopback() || {
        let bind: SocketAddr = if ip.is_ipv4() {
            (Ipv4Addr::UNSPECIFIED, 0).into()
        } else {
            (Ipv6Addr::UNSPECIFIED, 0).into()
        };
        std::net::UdpSocket::bind(bind)
            .and_then(|s| s.connect((ip, 9)).map(|_| s))
            .and_then(|s| s.local_addr())
            .is_ok_and(|local| local.ip() == ip)
    };
    cache.lock().unwrap_or_else(|e| e.into_inner()).insert(ip, v);
    v
}

enum SendOutcome {
    Sent,
    Closed,
    Filtered,
    Local(io::Error),
}

fn classify_err(e: &io::Error) -> SendOutcome {
    match e.kind() {
        // ICMP port unreachable: ECONNREFUSED (unix) / WSAECONNRESET (Windows).
        ErrorKind::ConnectionRefused | ErrorKind::ConnectionReset => SendOutcome::Closed,
        _ if is_local_exhaustion(e) => SendOutcome::Local(io::Error::new(e.kind(), e.to_string())),
        _ => SendOutcome::Filtered,
    }
}

async fn bind_for(addr: SocketAddr) -> io::Result<UdpSocket> {
    let local: SocketAddr = if addr.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let mut attempt = 0;
    loop {
        match UdpSocket::bind(local).await {
            Ok(s) => return Ok(s),
            Err(e) if is_local_exhaustion(&e) && attempt < EXHAUSTION_RETRIES => {
                tokio::time::sleep(exhaustion_backoff(attempt)).await;
                attempt += 1;
            }
            Err(e) => return Err(e),
        }
    }
}

async fn send(sock: &UdpSocket, connected: bool, addr: SocketAddr, payload: &[u8]) -> SendOutcome {
    let mut attempt = 0;
    loop {
        let r = if connected { sock.send(payload).await } else { sock.send_to(payload, addr).await };
        match r {
            Ok(_) => return SendOutcome::Sent,
            Err(e) => match classify_err(&e) {
                SendOutcome::Local(_) if attempt < EXHAUSTION_RETRIES => {
                    tokio::time::sleep(exhaustion_backoff(attempt)).await;
                    attempt += 1;
                }
                other => return other,
            },
        }
    }
}

enum RecvOutcome {
    Data(Vec<u8>),
    Timeout,
    Closed,
    Filtered,
}

/// Receive one datagram from the target before `deadline`. With
/// `self_target`, datagrams from our own probe sockets are ignored.
async fn recv_one(
    sock: &UdpSocket,
    connected: bool,
    addr: SocketAddr,
    deadline: Instant,
    self_target: bool,
) -> RecvOutcome {
    let mut buf = vec![0u8; 65_536];
    loop {
        let now = Instant::now();
        if now >= deadline {
            return RecvOutcome::Timeout;
        }
        let r = if connected {
            timeout(deadline - now, sock.recv(&mut buf)).await.map(|r| r.map(|n| (n, addr)))
        } else {
            timeout(deadline - now, sock.recv_from(&mut buf)).await
        };
        match r {
            Err(_) => return RecvOutcome::Timeout,
            Ok(Ok((n, from))) => {
                if from.ip() != addr.ip() || (self_target && from.port() != addr.port() && is_own_port(from.port())) {
                    continue; // stray packet, or our own probe traffic
                }
                buf.truncate(n);
                return RecvOutcome::Data(buf);
            }
            Ok(Err(e)) => match classify_err(&e) {
                SendOutcome::Closed => return RecvOutcome::Closed,
                SendOutcome::Local(_) => tokio::time::sleep(Duration::from_millis(10)).await,
                _ => return RecvOutcome::Filtered,
            },
        }
    }
}

pub async fn probe_udp(addr: SocketAddr, cfg: &UdpConfig) -> Banner {
    let mut b = Banner::new(addr.ip(), addr.port(), Transport::Udp, PortState::OpenFiltered);
    let probe = probe_for(addr);
    let sock = match bind_for(addr).await {
        Ok(s) => s,
        Err(e) => {
            b.state = PortState::Filtered;
            b.tags.push("local-error".into());
            b.set_text(format!("local socket error: {e}"));
            return b;
        }
    };
    let _guard = PortGuard::register(&sock);
    let self_target = is_self(addr.ip());
    let connected = !probe.any_source_port;
    if connected {
        if let Err(e) = sock.connect(addr).await {
            b.state = PortState::Filtered;
            b.set_text(format!("connect error: {e}"));
            return b;
        }
    }
    // Our socket *is* the target port: nothing else can be listening there.
    if self_target && sock.local_addr().is_ok_and(|l| l.port() == addr.port()) {
        b.state = PortState::Closed;
        return b;
    }

    let mut datagrams: Vec<Vec<u8>> = Vec::new();
    'attempts: for _ in 0..=cfg.retries {
        match send(&sock, connected, addr, &probe.payload).await {
            SendOutcome::Sent => {}
            SendOutcome::Closed => {
                b.state = PortState::Closed;
                return b;
            }
            SendOutcome::Filtered => {
                b.state = PortState::Filtered;
                return b;
            }
            SendOutcome::Local(e) => {
                b.state = PortState::Filtered;
                b.tags.push("local-error".into());
                b.set_text(format!("local socket error: {e}"));
                return b;
            }
        }
        match recv_one(&sock, connected, addr, Instant::now() + cfg.timeout, self_target).await {
            RecvOutcome::Data(d) => {
                datagrams.push(d);
                break 'attempts;
            }
            RecvOutcome::Closed => {
                b.state = PortState::Closed;
                return b;
            }
            RecvOutcome::Filtered => {
                b.state = PortState::Filtered;
                return b;
            }
            RecvOutcome::Timeout => {}
        }
    }
    if datagrams.is_empty() {
        return b; // open|filtered
    }

    // Collect follow-up datagrams (SSDP/mDNS answer in several packets).
    let mut total = datagrams[0].len();
    while datagrams.len() < MAX_DATAGRAMS && total < MAX_UDP_BYTES {
        match recv_one(&sock, connected, addr, Instant::now() + COLLECT_IDLE, self_target).await {
            RecvOutcome::Data(d) => {
                total += d.len();
                if !datagrams.contains(&d) {
                    datagrams.push(d);
                }
            }
            _ => break,
        }
    }
    b.state = PortState::Open;
    interpret(&mut b, addr.port(), &datagrams);
    b
}

/// Probe kept deliberately tiny for host discovery: true if the host proved
/// it exists (any reply, or an ICMP port-unreachable).
pub async fn udp_alive(addr: SocketAddr, wait: Duration) -> bool {
    let probe = probe_for(addr);
    let Ok(sock) = bind_for(addr).await else { return false };
    let _guard = PortGuard::register(&sock);
    let self_target = is_self(addr.ip());
    if sock.connect(addr).await.is_err() {
        return false;
    }
    if self_target && sock.local_addr().is_ok_and(|l| l.port() == addr.port()) {
        return true; // it's us, and we certainly exist
    }
    match send(&sock, true, addr, &probe.payload).await {
        SendOutcome::Sent => {}
        SendOutcome::Closed => return true,
        _ => return false,
    }
    matches!(
        recv_one(&sock, true, addr, Instant::now() + wait, self_target).await,
        RecvOutcome::Data(_) | RecvOutcome::Closed
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn banner(port: u16) -> Banner {
        Banner::new("192.0.2.1".parse().unwrap(), port, Transport::Udp, PortState::Open)
    }

    /// Build a DNS response by hand: header + question echo + answers.
    fn dns_response(id: u16, question: &[u8], answers: &[u8], ancount: u16) -> Vec<u8> {
        let mut m = Vec::new();
        m.extend_from_slice(&id.to_be_bytes());
        m.extend_from_slice(&[0x84, 0x00, 0, 1]);
        m.extend_from_slice(&ancount.to_be_bytes());
        m.extend_from_slice(&[0, 0, 0, 0]);
        m.extend_from_slice(question);
        m.extend_from_slice(answers);
        m
    }

    #[test]
    fn dns_version_bind() {
        let q = dns_query(7, "version.bind", 16, 3);
        let question = &q[12..];
        // answer: pointer to name at 12, TXT, CH, ttl 0, rdata "\x069.18.1"
        let mut ans = vec![0xc0, 0x0c, 0x00, 0x10, 0x00, 0x03, 0, 0, 0, 0, 0x00, 0x07, 0x06];
        ans.extend_from_slice(b"9.18.1");
        let msg = dns_response(7, question, &ans, 1);
        let parsed = parse_dns(&msg).unwrap();
        assert_eq!(parsed.records[0].name, "version.bind");
        assert_eq!(parsed.records[0].value, "\"9.18.1\"");
        let mut b = banner(53);
        interpret(&mut b, 53, &[msg]);
        assert_eq!(b.module.as_deref(), Some("dns"));
        assert_eq!(b.product.as_deref(), Some("BIND"));
        assert_eq!(b.version.as_deref(), Some("9.18.1"));
        // Not a response (QR bit clear) -> rejected.
        assert!(parse_dns(&q).is_none());
        // Pointer loop must not hang.
        let looped = dns_response(1, &[0xc0, 0x0c, 0, 1, 0, 1], &[], 0);
        assert!(parse_dns(&looped).is_none());
    }

    #[test]
    fn dns_software_names() {
        assert_eq!(dns_software("\"dnsmasq-2.89\""), (Some("dnsmasq".into()), Some("2.89".into())));
        assert_eq!(dns_software("unbound 1.17.1"), (Some("Unbound".into()), Some("1.17.1".into())));
        assert_eq!(
            dns_software("9.18.18-0ubuntu0.22.04.1-Ubuntu"),
            (Some("BIND".into()), Some("9.18.18".into()))
        );
        assert_eq!(dns_software("none of your business"), (None, None));
    }

    #[test]
    fn mdns_hostnames() {
        let q = dns_query(9, "_services._dns-sd._udp.local", 12, 1);
        let question = &q[12..];
        // A record: name "tv.local", 10.0.0.5
        let mut ans = vec![2, b't', b'v', 5, b'l', b'o', b'c', b'a', b'l', 0];
        ans.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 120, 0, 4, 10, 0, 0, 5]);
        let msg = dns_response(9, question, &ans, 1);
        let mut b = banner(5353);
        interpret(&mut b, 5353, &[msg]);
        assert_eq!(b.module.as_deref(), Some("mdns"));
        assert_eq!(b.hostnames, vec!["tv.local".to_string()]);
        assert!(b.data.contains("tv.local A 10.0.0.5"));
    }

    #[test]
    fn netbios_status() {
        let mut r = nbstat_query(0x1337);
        r[2] = 0x84; // response
        r[7] = 1; // ancount
        // Reuse the query's name as the answer name; replace type/class with
        // the RR header: type NBSTAT, class IN, ttl 0, rdlength 65.
        r.truncate(r.len() - 4);
        r.extend_from_slice(&[0x00, 0x21, 0x00, 0x01, 0, 0, 0, 0, 0x00, 0x41]);
        r.push(2);
        let mut e1 = b"DESKTOP-LAB    ".to_vec();
        e1.extend_from_slice(&[0x00, 0x04, 0x00]);
        let mut e2 = b"WORKGROUP      ".to_vec();
        e2.extend_from_slice(&[0x00, 0x84, 0x00]);
        r.extend_from_slice(&e1);
        r.extend_from_slice(&e2);
        r.extend_from_slice(&[0x00, 0x15, 0x5d, 0x01, 0x02, 0x03]);
        let (names, mac) = parse_nbstat(&r).unwrap();
        assert_eq!(names.len(), 2);
        assert!(!names[0].group && names[1].group);
        assert_eq!(format_mac(&mac.unwrap()), "00:15:5d:01:02:03");
        let mut b = banner(137);
        interpret(&mut b, 137, &[r]);
        assert_eq!(b.hostnames, vec!["DESKTOP-LAB".to_string()]);
        assert_eq!(b.mac.as_deref(), Some("00:15:5d:01:02:03"));
    }

    #[test]
    fn snmp_sysdescr() {
        let req = snmp_get_sysdescr(5);
        assert_eq!(req.len(), 43);
        assert_eq!(req[1] as usize, req.len() - 2);
        let mut resp = req.clone();
        let descr = b"Linux router 5.10.0 #1 SMP";
        resp.truncate(resp.len() - 2);
        resp.push(0x04);
        resp.push(descr.len() as u8);
        resp.extend_from_slice(descr);
        assert_eq!(parse_snmp_sysdescr(&resp).unwrap(), "Linux router 5.10.0 #1 SMP");
        let mut b = banner(161);
        interpret(&mut b, 161, &[resp]);
        assert_eq!(b.os.as_deref(), Some("Linux"));
        assert!(b.tags.contains(&"snmp-public".to_string()));
        assert!(parse_snmp_sysdescr(&req).is_none()); // NULL value, not a string
    }

    #[test]
    fn ber_lengths() {
        assert_eq!(ber_len(&[0x05], 0), Some((5, 1)));
        assert_eq!(ber_len(&[0x81, 0xc8], 0), Some((200, 2)));
        assert_eq!(ber_len(&[0x82, 0x01, 0x00], 0), Some((256, 3)));
        assert_eq!(ber_len(&[0x80], 0), None);
    }

    #[test]
    fn portmap_dump() {
        let mut r = Vec::new();
        for v in [0x1234u32, 1, 0, 0, 0, 0] {
            r.extend_from_slice(&v.to_be_bytes()); // xid, REPLY, ACCEPTED, verf(0,0), SUCCESS
        }
        for v in [1u32, 100_000, 2, 6, 111, 1, 100_003, 3, 17, 2049, 0] {
            r.extend_from_slice(&v.to_be_bytes());
        }
        let list = parse_portmap_dump(&r).unwrap();
        assert_eq!(list, vec!["100000 v2 tcp 111 portmapper", "100003 v3 udp 2049 nfs"]);
    }

    #[test]
    fn mssql_browser() {
        let mut r = vec![0x05, 0x00, 0x00];
        r.extend_from_slice(b"ServerName;SQLBOX;InstanceName;MSSQLSERVER;IsClustered;No;Version;15.0.2000.5;tcp;1433;;");
        let mut b = banner(1434);
        interpret(&mut b, 1434, &[r]);
        assert_eq!(b.product.as_deref(), Some("Microsoft SQL Server"));
        assert_eq!(b.version.as_deref(), Some("15.0.2000.5"));
        assert_eq!(b.hostnames, vec!["SQLBOX".to_string()]);
    }

    #[test]
    fn ntp_and_natpmp_and_stun() {
        let mut ntp = vec![0u8; 48];
        ntp[0] = 0x24; // v4 server
        ntp[1] = 2;
        ntp[12..16].copy_from_slice(&[192, 0, 2, 9]);
        let mut b = banner(123);
        interpret(&mut b, 123, &[ntp]);
        assert_eq!(b.module.as_deref(), Some("ntp"));
        assert!(b.data.contains("Stratum: 2") && b.data.contains("192.0.2.9"));

        let nat = vec![0, 128, 0, 0, 0, 0, 0, 9, 203, 0, 113, 7];
        let mut b = banner(5351);
        interpret(&mut b, 5351, &[nat]);
        assert!(b.data.contains("203.0.113.7"));

        let mut stun = vec![0x01, 0x01, 0x00, 0x0c, 0x21, 0x12, 0xa4, 0x42];
        stun.extend_from_slice(&[0; 12]);
        stun.extend_from_slice(&[0x80, 0x22, 0x00, 0x08]);
        stun.extend_from_slice(b"coturn/4");
        let mut b = banner(3478);
        interpret(&mut b, 3478, &[stun]);
        assert_eq!(b.product.as_deref(), Some("coturn"));
    }

    #[test]
    fn ubiquiti_and_sip() {
        let mut u = vec![0x01, 0x00, 0x00, 0x20];
        u.extend_from_slice(&[0x0b, 0x00, 0x03]);
        u.extend_from_slice(b"ap1");
        u.extend_from_slice(&[0x0c, 0x00, 0x04]);
        u.extend_from_slice(b"U6LR");
        let mut b = banner(10001);
        interpret(&mut b, 10001, &[u]);
        assert_eq!(b.product.as_deref(), Some("U6LR"));
        assert_eq!(b.hostnames, vec!["ap1".to_string()]);

        let sip = b"SIP/2.0 200 OK\r\nUser-Agent: Asterisk PBX 18.10.0\r\n\r\n".to_vec();
        let mut b = banner(5060);
        interpret(&mut b, 5060, &[sip]);
        assert_eq!(b.module.as_deref(), Some("sip"));
        assert_eq!(b.product.as_deref(), Some("Asterisk"));
    }

    #[test]
    fn unknown_binary_is_hex() {
        let mut b = banner(40000);
        interpret(&mut b, 40000, &[vec![0x00, 0xff, 0x10, 0x80]]);
        assert_eq!(b.module.as_deref(), Some("unknown"));
        assert!(b.data.starts_with("0000  00 ff 10 80"));
    }

    #[tokio::test]
    async fn live_open_closed_and_silent() {
        let cfg = UdpConfig { timeout: Duration::from_millis(300), retries: 1 };
        // Open: a local echo-ish server on an unknown port.
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let open_addr = server.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            while let Ok((_, from)) = server.recv_from(&mut buf).await {
                let _ = server.send_to(b"hello from udp", from).await;
            }
        });
        let b = probe_udp(open_addr, &cfg).await;
        assert_eq!(b.state, PortState::Open);
        assert_eq!(b.data, "hello from udp");

        // Closed: bind then drop to get a port nobody listens on.
        let closed_addr = UdpSocket::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap();
        let b = probe_udp(closed_addr, &cfg).await;
        assert_eq!(b.state, PortState::Closed);

        // Silent: a socket that reads but never replies.
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let silent_addr = silent.local_addr().unwrap();
        let b = probe_udp(silent_addr, &cfg).await;
        assert_eq!(b.state, PortState::OpenFiltered);
        drop(silent);

        assert!(udp_alive(closed_addr, Duration::from_millis(300)).await);
    }
}
