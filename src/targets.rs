use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// A curated list of commonly-exposed service ports, similar in spirit to the
/// port set an internet-wide service crawler cycles through. Selected with
/// `--ports common`.
pub const COMMON_PORTS: &[u16] = &[
    21, 22, 23, 25, 53, 80, 81, 110, 111, 135, 139, 143, 161, 389, 443, 445, 465, 502, 587,
    636, 993, 995, 1080, 1433, 1521, 1883, 2049, 2181, 2375, 2376, 3000, 3306, 3389, 4443, 5000,
    5432, 5601, 5672, 5900, 5984, 6379, 6443, 7001, 8000, 8008, 8080, 8081, 8088, 8443, 8888,
    9000, 9042, 9090, 9200, 9300, 9443, 10250, 11211, 15672, 27017,
];

/// An IPv4 or IPv6 network in CIDR notation. A bare IP is a /32 or /128.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    pub addr: IpAddr,
    pub prefix: u8,
}

impl Cidr {
    pub fn parse(s: &str) -> Result<Cidr, String> {
        let s = s.trim();
        let (ip_s, prefix_s) = match s.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (s, None),
        };
        let addr: IpAddr = ip_s
            .parse()
            .map_err(|_| format!("invalid IP address: '{ip_s}'"))?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix_s {
            Some(p) => p
                .parse::<u8>()
                .ok()
                .filter(|&p| p <= max)
                .ok_or_else(|| format!("invalid prefix length in '{s}'"))?,
            None => max,
        };
        // Normalize to the network address.
        let addr = mask(addr, prefix);
        Ok(Cidr { addr, prefix })
    }

    fn host_bits(&self) -> u32 {
        let max = if self.addr.is_ipv4() { 32 } else { 128 };
        max - self.prefix as u32
    }

    /// Number of addresses in the network, saturating at u128::MAX.
    pub fn size(&self) -> u128 {
        let bits = self.host_bits();
        if bits >= 128 {
            u128::MAX
        } else {
            1u128 << bits
        }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        if ip.is_ipv4() != self.addr.is_ipv4() {
            return false;
        }
        mask(ip, self.prefix) == self.addr
    }

    /// Iterate over every address in the network.
    pub fn hosts(&self) -> impl Iterator<Item = IpAddr> + '_ {
        let base = ip_to_u128(self.addr);
        let size = self.size();
        let v4 = self.addr.is_ipv4();
        (0..size).map(move |i| u128_to_ip(base + i, v4))
    }
}

fn ip_to_u128(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(v4) => u32::from(v4) as u128,
        IpAddr::V6(v6) => u128::from(v6),
    }
}

fn u128_to_ip(n: u128, v4: bool) -> IpAddr {
    if v4 {
        IpAddr::V4(Ipv4Addr::from(n as u32))
    } else {
        IpAddr::V6(Ipv6Addr::from(n))
    }
}

fn mask(ip: IpAddr, prefix: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => {
            let m: u32 = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix as u32) };
            IpAddr::V4(Ipv4Addr::from(u32::from(v4) & m))
        }
        IpAddr::V6(v6) => {
            let m: u128 = if prefix == 0 { 0 } else { u128::MAX << (128 - prefix as u32) };
            IpAddr::V6(Ipv6Addr::from(u128::from(v6) & m))
        }
    }
}

/// Parse a comma/whitespace separated list of IPs and CIDRs.
pub fn parse_cidrs(spec: &str) -> Result<Vec<Cidr>, String> {
    spec.split(|c: char| c == ',' || c.is_whitespace())
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('#'))
        .map(Cidr::parse)
        .collect()
}

/// Parse a file with one IP/CIDR per line (`#` comments allowed).
pub fn parse_cidr_lines(text: &str) -> Result<Vec<Cidr>, String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if !line.is_empty() {
            out.extend(parse_cidrs(line)?);
        }
    }
    Ok(out)
}

/// Expand target networks into a deduplicated host list, dropping excluded
/// addresses. Refuses to expand more than `max_hosts` addresses.
pub fn expand_hosts(
    include: &[Cidr],
    exclude: &[Cidr],
    max_hosts: u128,
) -> Result<Vec<IpAddr>, String> {
    let total: u128 = include.iter().fold(0u128, |acc, c| acc.saturating_add(c.size()));
    if total > max_hosts {
        return Err(format!(
            "target set expands to {total} addresses, above --max-hosts {max_hosts}; \
             narrow the ranges or raise --max-hosts"
        ));
    }
    let mut hosts: Vec<IpAddr> = include
        .iter()
        .flat_map(|c| c.hosts())
        .filter(|ip| !exclude.iter().any(|e| e.contains(*ip)))
        .collect();
    hosts.sort_unstable();
    hosts.dedup();
    if hosts.is_empty() {
        return Err("no target addresses left after exclusions".to_string());
    }
    Ok(hosts)
}

pub fn parse_ports(spec: &str) -> Result<Vec<u16>, String> {
    let mut ports = Vec::new();
    for part in spec.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if part.eq_ignore_ascii_case("common") {
            ports.extend_from_slice(COMMON_PORTS);
            continue;
        }
        if let Some((start_s, end_s)) = part.split_once('-') {
            let start: u16 = start_s
                .trim()
                .parse()
                .map_err(|_| format!("invalid start port in range: '{part}'"))?;
            let end: u16 = end_s
                .trim()
                .parse()
                .map_err(|_| format!("invalid end port in range: '{part}'"))?;
            if start == 0 || end == 0 || start > end {
                return Err(format!("invalid port range: '{part}'"));
            }
            ports.extend(start..=end);
        } else {
            let p: u16 = part
                .parse()
                .map_err(|_| format!("invalid port: '{part}'"))?;
            if p == 0 {
                return Err("port 0 is not valid for TCP scanning".to_string());
            }
            ports.push(p);
        }
    }
    ports.sort_unstable();
    ports.dedup();
    if ports.is_empty() {
        return Err("no valid ports specified".to_string());
    }
    Ok(ports)
}

pub fn build_targets(ips: &[IpAddr], ports: &[u16]) -> Vec<SocketAddr> {
    let mut targets = Vec::with_capacity(ips.len().saturating_mul(ports.len()));
    for &ip in ips {
        for &port in ports {
            targets.push(SocketAddr::new(ip, port));
        }
    }
    targets
}

/// SplitMix64: small, dependency-free PRNG used only for ordering targets.
struct SplitMix64(u64);

impl SplitMix64 {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

/// Fisher-Yates shuffle so probes are spread across hosts and ports instead
/// of hammering one host sequentially (the way internet-wide crawlers order
/// their work).
pub fn shuffle<T>(items: &mut [T], seed: u64) {
    let mut rng = SplitMix64(seed);
    for i in (1..items.len()).rev() {
        let j = (rng.next() % (i as u64 + 1)) as usize;
        items.swap(i, j);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_parse_and_contains() {
        let c = Cidr::parse("192.168.1.77/24").unwrap();
        assert_eq!(c.addr, "192.168.1.0".parse::<IpAddr>().unwrap());
        assert_eq!(c.size(), 256);
        assert!(c.contains("192.168.1.255".parse().unwrap()));
        assert!(!c.contains("192.168.2.1".parse().unwrap()));
        assert!(!c.contains("::1".parse().unwrap()));
        assert!(Cidr::parse("10.0.0.0/33").is_err());
        assert_eq!(Cidr::parse("::1").unwrap().size(), 1);
    }

    #[test]
    fn expand_with_exclusions() {
        let inc = parse_cidrs("10.0.0.0/30, 10.0.0.1").unwrap();
        let exc = parse_cidrs("10.0.0.2").unwrap();
        let hosts = expand_hosts(&inc, &exc, 1024).unwrap();
        let s: Vec<String> = hosts.iter().map(|h| h.to_string()).collect();
        assert_eq!(s, ["10.0.0.0", "10.0.0.1", "10.0.0.3"]);
        assert!(expand_hosts(&parse_cidrs("10.0.0.0/8").unwrap(), &[], 65536).is_err());
    }

    #[test]
    fn ports_common_keyword() {
        let p = parse_ports("common,22,60000-60001").unwrap();
        assert!(p.contains(&27017) && p.contains(&60001));
        assert_eq!(p.iter().filter(|&&x| x == 22).count(), 1);
    }

    #[test]
    fn shuffle_is_deterministic_permutation() {
        let mut a: Vec<u32> = (0..100).collect();
        let mut b = a.clone();
        shuffle(&mut a, 7);
        shuffle(&mut b, 7);
        assert_eq!(a, b);
        let mut sorted = a.clone();
        sorted.sort();
        assert_eq!(sorted, (0..100).collect::<Vec<_>>());
        assert_ne!(a, sorted);
    }
}
