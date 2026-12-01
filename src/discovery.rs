//! Host discovery: decide which addresses in a range are live before the
//! (expensive) full port sweep.
//!
//! Without raw sockets there is no ICMP ping, so a host proves it exists by:
//! * a TCP connect that succeeds **or is refused** (a RST means a host sent it),
//! * a UDP reply **or ICMP port-unreachable** on a few chatty LAN ports,
//! * an entry in this machine's ARP/neighbor table. Probing makes the OS ARP
//!   for every local address, so even devices that drop all traffic (phones,
//!   firewalled PCs) show up here with their MAC address.

use crate::probe::{tcp_connect, Connect};
use crate::udp::udp_alive;
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

/// TCP ports that at least one common device type listens on (or answers
/// with a RST): SSH, web, SMB/RPC, RDP, WSD, iOS lockdown, AirPlay, Chromecast,
/// printers, RTSP cameras, DNS, FTP, telnet, NAS UIs.
pub const DISCOVERY_TCP_PORTS: &[u16] = &[
    21, 22, 23, 53, 80, 135, 139, 443, 445, 554, 3389, 5000, 5357, 7000, 8008, 8080, 8443, 9100,
    49152, 62078,
];

/// UDP ports where replies or ICMP errors are likely: DNS, NTP, NetBIOS,
/// SNMP, mDNS.
pub const DISCOVERY_UDP_PORTS: &[u16] = &[53, 123, 137, 161, 5353];

#[derive(Debug, Clone)]
pub struct HostInfo {
    pub evidence: String,
    pub mac: Option<String>,
}

async fn host_alive(ip: IpAddr, wait: Duration, sem: Arc<Semaphore>) -> Option<String> {
    let mut probes = JoinSet::new();
    for &port in DISCOVERY_TCP_PORTS {
        let sem = sem.clone();
        probes.spawn(async move {
            let _permit = sem.acquire_owned().await.ok()?;
            match tcp_connect(SocketAddr::new(ip, port), wait).await {
                Connect::Ok(_) => Some(format!("tcp/{port} open")),
                Connect::Closed => Some(format!("tcp/{port} reset")),
                _ => None,
            }
        });
    }
    for &port in DISCOVERY_UDP_PORTS {
        let sem = sem.clone();
        probes.spawn(async move {
            let _permit = sem.acquire_owned().await.ok()?;
            udp_alive(SocketAddr::new(ip, port), wait)
                .await
                .then(|| format!("udp/{port} reply"))
        });
    }
    while let Some(r) = probes.join_next().await {
        if let Ok(Some(evidence)) = r {
            return Some(evidence); // dropping `probes` aborts the rest
        }
    }
    None
}

/// Probe every address in `hosts`; returns the live ones.
pub async fn discover(
    hosts: &[IpAddr],
    wait: Duration,
    max_sockets: usize,
) -> BTreeMap<IpAddr, HostInfo> {
    let sem = Arc::new(Semaphore::new(max_sockets.max(1)));
    let mut set = JoinSet::new();
    for &ip in hosts {
        let sem = sem.clone();
        set.spawn(async move { (ip, host_alive(ip, wait, sem).await) });
    }
    let mut live = BTreeMap::new();
    while let Some(r) = set.join_next().await {
        if let Ok((ip, Some(evidence))) = r {
            live.insert(ip, HostInfo { evidence, mac: None });
        }
    }

    let neighbors = read_neighbors().await;
    for &ip in hosts {
        if let Some(mac) = neighbors.get(&ip) {
            live.entry(ip)
                .or_insert_with(|| HostInfo { evidence: "arp".into(), mac: None })
                .mac = Some(mac.clone());
        }
    }
    live
}

/// Parse a MAC written as `aa:bb:cc:dd:ee:ff`, `aa-bb-...` or macOS's
/// unpadded `a:b:c:d:e:f`. Rejects zero, broadcast and multicast addresses.
pub fn parse_mac(token: &str) -> Option<String> {
    let parts: Vec<&str> = token.split([':', '-']).collect();
    if parts.len() != 6 {
        return None;
    }
    let mut bytes = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        if p.is_empty() || p.len() > 2 {
            return None;
        }
        bytes[i] = u8::from_str_radix(p, 16).ok()?;
    }
    if bytes == [0; 6] || bytes == [0xff; 6] || bytes[0] & 0x01 == 1 {
        return None;
    }
    Some(bytes.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":"))
}

/// Linux `/proc/net/arp`: only complete entries (flag 0x2).
pub fn parse_proc_arp(text: &str) -> HashMap<IpAddr, String> {
    let mut out = HashMap::new();
    for line in text.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let flags = u32::from_str_radix(cols[2].trim_start_matches("0x"), 16).unwrap_or(0);
        if flags & 0x2 == 0 {
            continue;
        }
        if let (Ok(ip), Some(mac)) = (cols[0].parse::<Ipv4Addr>(), parse_mac(cols[3])) {
            out.insert(IpAddr::V4(ip), mac);
        }
    }
    out
}

/// Output of `arp -a` on Windows/macOS/BSD: one IP and one MAC per line.
pub fn parse_arp_output(text: &str) -> HashMap<IpAddr, String> {
    let mut out = HashMap::new();
    for line in text.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let ip = tokens
            .iter()
            .find_map(|t| t.trim_matches(|c| c == '(' || c == ')').parse::<Ipv4Addr>().ok());
        let mac = tokens.iter().find_map(|t| parse_mac(t));
        if let (Some(ip), Some(mac)) = (ip, mac) {
            out.insert(IpAddr::V4(ip), mac);
        }
    }
    out
}

fn read_neighbors_blocking() -> HashMap<IpAddr, String> {
    #[cfg(target_os = "linux")]
    if let Ok(text) = std::fs::read_to_string("/proc/net/arp") {
        return parse_proc_arp(&text);
    }
    // -n: no reverse DNS (macOS/BSD); Windows ignores it with -a.
    let args: &[&str] = if cfg!(windows) { &["-a"] } else { &["-an"] };
    match std::process::Command::new("arp").args(args).output() {
        Ok(o) => parse_arp_output(&String::from_utf8_lossy(&o.stdout)),
        Err(_) => HashMap::new(),
    }
}

/// This machine's IPv4 ARP table (IP -> MAC).
pub async fn read_neighbors() -> HashMap<IpAddr, String> {
    tokio::task::spawn_blocking(read_neighbors_blocking).await.unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn macs() {
        assert_eq!(parse_mac("A4-2B-B0-01-02-03").as_deref(), Some("a4:2b:b0:01:02:03"));
        assert_eq!(parse_mac("a4:2b:b0:1:2:3").as_deref(), Some("a4:2b:b0:01:02:03"));
        assert_eq!(parse_mac("00:00:00:00:00:00"), None);
        assert_eq!(parse_mac("ff-ff-ff-ff-ff-ff"), None);
        assert_eq!(parse_mac("01-00-5e-00-00-fb"), None); // multicast
        assert_eq!(parse_mac("192.168.1.1"), None);
        assert_eq!(parse_mac("dynamic"), None);
    }

    #[test]
    fn proc_arp() {
        let t = "IP address       HW type     Flags       HW address            Mask     Device\n\
                 192.168.1.1      0x1         0x2         a4:2b:b0:01:02:03     *        eth0\n\
                 192.168.1.50     0x1         0x0         00:00:00:00:00:00     *        eth0\n";
        let m = parse_proc_arp(t);
        assert_eq!(m.len(), 1);
        assert_eq!(m[&"192.168.1.1".parse::<IpAddr>().unwrap()], "a4:2b:b0:01:02:03");
    }

    #[test]
    fn windows_and_macos_arp() {
        let win = "\nInterface: 192.168.1.202 --- 0x5\n  Internet Address      Physical Address      Type\n  \
                   192.168.1.1           a4-2b-b0-01-02-03     dynamic\n  \
                   192.168.1.255         ff-ff-ff-ff-ff-ff     static\n  \
                   224.0.0.22            01-00-5e-00-00-16     static\n";
        let m = parse_arp_output(win);
        assert_eq!(m.len(), 1);
        assert!(m.contains_key(&"192.168.1.1".parse::<IpAddr>().unwrap()));

        let mac = "? (192.168.1.1) at a4:2b:b0:1:2:3 on en0 ifscope [ethernet]\n\
                   ? (192.168.1.77) at (incomplete) on en0 ifscope [ethernet]\n";
        let m = parse_arp_output(mac);
        assert_eq!(m.len(), 1);
        assert_eq!(m[&"192.168.1.1".parse::<IpAddr>().unwrap()], "a4:2b:b0:01:02:03");
    }

    #[tokio::test]
    async fn discovers_localhost() {
        let live = discover(&["127.0.0.1".parse().unwrap()], Duration::from_millis(500), 64).await;
        assert!(live.contains_key(&"127.0.0.1".parse::<IpAddr>().unwrap()));
    }
}
