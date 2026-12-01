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

/// UDP ports that have a protocol-specific probe in `udp.rs`.
/// Selected with `--udp-ports common`.
pub const COMMON_UDP_PORTS: &[u16] = &[
    7, 17, 19, 53, 69, 111, 123, 137, 161, 389, 623, 1194, 1434, 1900, 2049, 3478, 3702, 5060,
    5351, 5353, 5683, 10001, 11211,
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

    /// A single address (/32 or /128) rather than a range.
    pub fn is_single(&self) -> bool {
        self.host_bits() == 0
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

/// Parse a port spec: numbers, ranges (`8000-8100`), `all` (1-65535),
/// `common` (`common_list`), or `none` (no ports).
pub fn parse_ports(spec: &str, common_list: &[u16]) -> Result<Vec<u16>, String> {
    if spec.trim().eq_ignore_ascii_case("none") {
        return Ok(Vec::new());
    }
    let mut ports = Vec::new();
    for part in spec.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if part.eq_ignore_ascii_case("common") {
            ports.extend_from_slice(common_list);
            continue;
        }
        if part.eq_ignore_ascii_case("all") {
            ports.extend(1..=u16::MAX);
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

/// Addresses that were listed individually (not as part of a range).
pub fn single_hosts(include: &[Cidr]) -> Vec<IpAddr> {
    include.iter().filter(|c| c.is_single()).map(|c| c.addr).collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proto {
    Tcp,
    Udp,
}

/// The full (host x protocol x port) work space, addressed by index so it
/// never has to be materialised: all 65535 TCP + UDP ports on a /24 is 33M
/// probes, far too many to hold in memory.
pub struct TargetSpace {
    pub hosts: Vec<IpAddr>,
    pub tcp_ports: Vec<u16>,
    pub udp_ports: Vec<u16>,
}

impl TargetSpace {
    pub fn per_host(&self) -> u64 {
        (self.tcp_ports.len() + self.udp_ports.len()) as u64
    }

    pub fn len(&self) -> u64 {
        self.hosts.len() as u64 * self.per_host()
    }

    pub fn get(&self, idx: u64) -> (Proto, SocketAddr) {
        let per = self.per_host();
        let ip = self.hosts[(idx / per) as usize];
        let p = (idx % per) as usize;
        if p < self.tcp_ports.len() {
            (Proto::Tcp, SocketAddr::new(ip, self.tcp_ports[p]))
        } else {
            (Proto::Udp, SocketAddr::new(ip, self.udp_ports[p - self.tcp_ports.len()]))
        }
    }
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

/// A keyed pseudorandom permutation of `0..n` computed on the fly (a Feistel
/// network over the next even power of two, plus cycle-walking). Gives the
/// random host/port spread internet-wide crawlers use, in O(1) memory: every
/// index is visited exactly once.
pub struct Permutation {
    n: u64,
    half_bits: u32,
    half_mask: u64,
    keys: [u64; 4],
    identity: bool,
}

impl Permutation {
    pub fn new(n: u64, seed: u64) -> Permutation {
        let mut bits = 64 - n.saturating_sub(1).leading_zeros();
        bits = bits.max(2);
        if bits % 2 == 1 {
            bits += 1;
        }
        let half_bits = bits / 2;
        let mut rng = SplitMix64(seed);
        Permutation {
            n,
            half_bits,
            half_mask: (1u64 << half_bits) - 1,
            keys: [rng.next(), rng.next(), rng.next(), rng.next()],
            identity: false,
        }
    }

    pub fn identity(n: u64) -> Permutation {
        Permutation { n, half_bits: 0, half_mask: 0, keys: [0; 4], identity: true }
    }

    fn round(&self, r: u64, key: u64) -> u64 {
        let mut z = r ^ key;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        (z ^ (z >> 31)) & self.half_mask
    }

    fn feistel(&self, x: u64) -> u64 {
        let mut l = x >> self.half_bits;
        let mut r = x & self.half_mask;
        for &k in &self.keys {
            let next = l ^ self.round(r, k);
            l = r;
            r = next;
        }
        (l << self.half_bits) | r
    }

    /// The `i`-th element of the permutation (`i < n`).
    pub fn get(&self, i: u64) -> u64 {
        debug_assert!(i < self.n);
        if self.identity {
            return i;
        }
        let mut x = i;
        loop {
            x = self.feistel(x);
            if x < self.n {
                return x;
            }
        }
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
    fn ports_keywords() {
        let p = parse_ports("common,22,60000-60001", COMMON_PORTS).unwrap();
        assert!(p.contains(&27017) && p.contains(&60001));
        assert_eq!(p.iter().filter(|&&x| x == 22).count(), 1);
        let all = parse_ports("all,80", COMMON_PORTS).unwrap();
        assert_eq!(all.len(), 65535);
        assert_eq!((all[0], all[65534]), (1, 65535));
        assert!(parse_ports("none", COMMON_UDP_PORTS).unwrap().is_empty());
        assert!(parse_ports("", COMMON_PORTS).is_err());
        assert!(parse_ports("0", COMMON_PORTS).is_err());
    }

    #[test]
    fn permutation_is_bijection() {
        for n in [1u64, 2, 3, 5, 17, 100, 1000, 4097, 65_535 * 3] {
            let p = Permutation::new(n, 42);
            let mut seen = vec![false; n as usize];
            for i in 0..n {
                let v = p.get(i) as usize;
                assert!(!seen[v], "duplicate at n={n}");
                seen[v] = true;
            }
            assert!(seen.iter().all(|&s| s));
        }
        let p = Permutation::new(1000, 1);
        let moved = (0..1000).filter(|&i| p.get(i) != i).count();
        assert!(moved > 900);
        assert_eq!(Permutation::identity(5).get(3), 3);
    }

    #[test]
    fn target_space_indexing() {
        let ts = TargetSpace {
            hosts: vec!["10.0.0.1".parse().unwrap(), "10.0.0.2".parse().unwrap()],
            tcp_ports: vec![22, 80],
            udp_ports: vec![53],
        };
        assert_eq!(ts.len(), 6);
        assert_eq!(ts.get(0), (Proto::Tcp, "10.0.0.1:22".parse().unwrap()));
        assert_eq!(ts.get(2), (Proto::Udp, "10.0.0.1:53".parse().unwrap()));
        assert_eq!(ts.get(4), (Proto::Tcp, "10.0.0.2:80".parse().unwrap()));
        assert!(single_hosts(&parse_cidrs("10.0.0.0/30,10.0.0.9").unwrap())
            .contains(&"10.0.0.9".parse().unwrap()));
    }
}
