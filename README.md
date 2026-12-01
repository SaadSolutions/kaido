# lab_crawler

A Shodan-style service crawler for networks you are authorized to scan.

1. It finds the live hosts in a range.
2. It sweeps every TCP and UDP port on them.
3. It grabs and fingerprints each service it finds.
4. It writes one JSON document per service to an index (JSONL).
5. It lets you search that index with filters and facets.

## Scan

```bash
cargo run --release -- scan --targets 192.168.1.0/24 --output home.jsonl
```

By default this scans **all 65,535 TCP ports and all 65,535 UDP ports on every live host** in the range:

1. **Host discovery.** Every address gets a quick check:
   - TCP connects to ~20 common ports. A RST counts too, since it proves a host is there.
   - UDP probes to DNS, NTP, NetBIOS, SNMP and mDNS. An ICMP "port unreachable" also counts.
   - This machine's ARP table is read afterwards, which also catches devices that drop everything (phones, firewalled PCs) and records their MAC addresses.

   Individually listed IPs are always scanned. `--no-discovery` scans every address in the range.
2. **Port sweep.** The (host × TCP/UDP × port) space is visited in a random order computed on the fly (a keyed Feistel permutation), so a /24 × 131,070 ports never has to be held in memory. `--seed` makes the order repeatable and `--no-shuffle` scans in order.

Useful options:

| Option | Default | Meaning |
|---|---|---|
| `--tcp-ports` / `--udp-ports` | `all` | lists, ranges, `all`, `common`, or `none` |
| `--quick` | off | `common` TCP (~60) and UDP (~23) ports only |
| `--rate` | 3000 | new probes per second (0 = unlimited) |
| `--concurrency` | 2048 | probes in flight; the open-file limit is raised automatically and concurrency lowered if it's still too low |
| `--connect-ms` | 1000 | TCP connect timeout |
| `--udp-timeout-ms` / `--udp-retries` | 1000 / 1 | wait per UDP send; extra sends when there is no reply |
| `--discovery-ms` | 1000 | wait per discovery probe |
| `--exclude`, `--exclude-file` | | never touch these IPs/CIDRs |
| `--max-hosts` | 65536 | refuse larger target sets |
| `--record-all` | off | also index closed/filtered ports |
| `--verbose` | off | also print closed/filtered ports |

Progress is printed every 10 s (`--progress-secs`). Ctrl-C stops dispatching, finishes in-flight probes, and keeps everything found so far. Open results are flushed to the index as they arrive.

### How long a full scan takes

Closed TCP ports answer instantly. Firewalled hosts make every probe wait out its timeout, and UDP ports that stay silent wait `udp-timeout × (retries + 1)`. Roughly, per live host at the defaults:

- **Responsive host:** about 45-60 seconds for TCP + UDP. The 3000/s rate cap sets the floor.
- **Heavily firewalled host:** about 1.5-2 minutes.

Times add up: 15 live hosts take roughly 15-30 minutes.

For quicker results use `--quick`, or narrow the ports. To trade accuracy for speed use `--udp-retries 0` and `--udp-timeout-ms 500`.

### TCP: what gets grabbed

| Service | How |
|---|---|
| SSH, FTP, POP3, IMAP, VNC, MySQL/MariaDB | passive greeting read, product/version/OS parsed |
| SMTP | greeting + `EHLO` capability list |
| HTTP | `GET /`: status, headers, title, `Server` fingerprint, body hash |
| TLS (443, 8443, 993, …) | handshake + leaf cert (CN, SANs, issuer, validity, SHA-256), then HTTP or greeting inside TLS |
| TLS on unusual ports | retried with a TLS handshake when a port is silent or asks for TLS |
| Redis | `INFO server`; protected-mode / auth-required detected |
| Memcached | `version` |
| RDP (3389) | X.224 negotiation: selected security (TLS / NLA) |

TLS uses rustls, so servers that only speak TLS 1.0/1.1 won't complete a handshake.

### UDP: how it works

UDP has no handshake, so each port is sent the datagram its protocol expects (an empty datagram for unknown ports):

- **open:** any reply came back. These are the only UDP results indexed by default.
- **closed:** the host sent ICMP port-unreachable.
- **open|filtered:** silence after every retry. Most operating systems rate-limit ICMP replies, so on a full sweep most closed UDP ports end up here. That is normal, and nmap behaves the same way.

Protocol probes and what is extracted:

| Port | Protocol | Extracted |
|---|---|---|
| 53 | DNS | `version.bind` → BIND / dnsmasq / Unbound / PowerDNS version |
| 5353 | mDNS | advertised services, `.local` hostnames |
| 137 | NetBIOS | name table: computer name, workgroup, MAC |
| 161 | SNMP (`public`) | `sysDescr` → OS; tagged `snmp-public` |
| 123 | NTP | version, stratum, reference ID |
| 1900 | SSDP/UPnP | device description headers (SERVER, LOCATION) |
| 3702 | WS-Discovery | ONVIF/printer probe matches |
| 111 / 2049 | RPC portmap / NFS | registered RPC programs / NFS v3 |
| 389 | CLDAP | Active Directory rootDSE strings |
| 623 | IPMI | RMCP; IPMI 1.5 / 2.0 |
| 1434 | SQL Server Browser | server name, instances, version |
| 5060 | SIP | `User-Agent`/`Server` |
| 3478 | STUN | `SOFTWARE` attribute |
| 5351 | NAT-PMP | router's external IP |
| 5683 | CoAP | `/.well-known/core` resources |
| 10001 | Ubiquiti discovery | hostname, model, firmware |
| 11211 | memcached | version |
| 69 / 1194 / 7 / 17 / 19 | TFTP / OpenVPN / echo / qotd / chargen | presence and response |

When the scanning machine is inside its own target range, its own probe traffic is filtered out. That includes TCP self-connects and UDP sockets that reach themselves or each other, so it can't show up as fake open ports.

### Banner document

```json
{"timestamp":"2026-12-01T21:42:19Z","timestamp_unix":1796161339,"ip_str":"127.0.0.1",
 "port":12222,"transport":"tcp","state":"open","module":"ssh","product":"OpenSSH",
 "version":"8.9p1","os":"Ubuntu","data":"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n",
 "hash":-5958492}
```

`hash` and `http.html_hash` are MurmurHash3 (x86_32, seed 0) as signed ints.
Other fields:
- `transport` is `tcp` or `udp`.
- `hostnames` holds names from certificates, NetBIOS, mDNS and similar sources.
- `mac` is filled for hosts on your local network.
- Optional sections are `http`, `ssl` (with `cert`) and `tags`. Tags include `self-signed`, `expired-cert`, `auth-required`, `protected-mode`, `snmp-public` and `timeout`.

## Search

```bash
cargo run -- search -i scan.jsonl 'port:22,2222 product:openssh -os:windows' --facets product,version:5
cargo run -- search -i scan.jsonl 'has_ssl:true ssl.cert.expired:true' --facets ssl.cert.issuer_cn
cargo run -- search -i scan.jsonl 'net:10.0.0.0/24 http.title:"admin"' --json
cargo run -- search -i scan.jsonl 'transport:udp' --facets module,port
cargo run -- search -i scan.jsonl 'tag:snmp-public' --facets os
```

- `key:value` filter. A comma means OR (`port:80,8080`) and a leading `-` negates it.
- Bare words and `"quoted phrases"` are searched case-insensitively in `data`, `http.title` and `product`.
- `net:` / `ip:` take CIDRs. `port`, `hash`, `http.status` and `http.html_hash` are matched exactly.
- `before:` / `after:` take `YYYY-MM-DD`. The shortcuts are `has_ssl`, `has_http` and `tag`.
- Any other key is a dotted JSON path matched by substring (e.g. `ssl.cert.subject_cn:lab`).
- Results show the latest banner per `ip:port/transport`. Use `--history` for all of them and `--count` for totals only.

## Host view

```bash
cargo run -- host 10.0.0.5 -i scan.jsonl
```

Lists the host's MAC, open TCP and UDP ports, OS guesses, hostnames, tags, and the banner for each service.
