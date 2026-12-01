use std::net::{IpAddr, SocketAddr};

pub fn parse_ports(spec: &str) -> Result<Vec<u16>, String> {
    let mut ports = Vec::new();
    for part in spec.split(',') {
        let part = part.trim();
        if part.is_empty() {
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
            for p in start..=end {
                ports.push(p);
            }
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