# lab_crawler

A Shodan-style service crawler for networks you are authorized to scan. It
connects to each target, grabs and fingerprints the service banner, writes
one JSON document per service to an index (JSONL), and lets you search that
index with filters and facets.

## Crawl

```bash
cargo run --release -- scan --targets 10.0.0.0/24,10.0.1.5 --ports common --output scan.jsonl
```

- **Targets:** IPs and CIDRs (`--targets`, `--targets-file`), with `--exclude` /
  `--exclude-file`. `--max-hosts` (default 65536) stops oversized ranges.
- **Ports:** lists and ranges, plus `common`, a curated list of ~60 service ports.
- **Ordering:** targets are shuffled across hosts and ports (`--seed` makes the
  order reproducible, `--no-shuffle` turns it off). `--rate` caps new
  connections per second (default 500) and `--concurrency` caps open ones.
- **Index:** only open services go into the index unless you pass `--record-all`.

### What gets grabbed

| Service | How |
|---|---|
| SSH, FTP, POP3, IMAP, VNC, MySQL/MariaDB | passive greeting read, product/version/OS parsed |
| SMTP | greeting + `EHLO` capability list |
| HTTP | `GET /`: status, headers, title, `Server` fingerprint, body hash |
| TLS (443, 8443, 993, …) | handshake + leaf cert (CN, SANs, issuer, validity, SHA-256), then HTTP or greeting inside TLS |
| TLS on unusual ports | retried with a TLS handshake when a port is silent or complains about plain HTTP |
| Redis | `INFO server` (version, OS, `auth-required` tag) |
| Memcached | `version` |

TLS uses rustls, so servers that only speak TLS 1.0/1.1 won't complete a handshake.

### Banner document

```json
{"timestamp":"2026-12-01T21:42:19Z","timestamp_unix":1796161339,"ip_str":"127.0.0.1",
 "port":12222,"transport":"tcp","state":"open","module":"ssh","product":"OpenSSH",
 "version":"8.9p1","os":"Ubuntu","data":"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n",
 "hash":-5958492}
```

`hash` and `http.html_hash` are MurmurHash3 (x86_32, seed 0) as signed ints.
Optional sections: `http`, `ssl` (with `cert`), and `tags` (`self-signed`,
`expired-cert`, `auth-required`, `timeout`).

## Search

```bash
cargo run -- search -i scan.jsonl 'port:22,2222 product:openssh -os:windows' --facets product,version:5
cargo run -- search -i scan.jsonl 'has_ssl:true ssl.cert.expired:true' --facets ssl.cert.issuer_cn
cargo run -- search -i scan.jsonl 'net:10.0.0.0/24 http.title:"admin"' --json
```

- `key:value` filter. A comma means OR (`port:80,8080`) and a leading `-` negates it.
- Bare words and `"quoted phrases"` are searched case-insensitively in `data`, `http.title` and `product`.
- `net:` / `ip:` take CIDRs. `port`, `hash`, `http.status` and `http.html_hash` are matched exactly.
- `before:` / `after:` take `YYYY-MM-DD`. The shortcuts are `has_ssl`, `has_http` and `tag`.
- Any other key is a dotted JSON path matched by substring (e.g. `ssl.cert.subject_cn:lab`).
- Results show the latest banner per `ip:port`. Use `--history` for all of them and `--count` for totals only.

## Host view

```bash
cargo run -- host 10.0.0.5 -i scan.jsonl
```

Lists the host's open ports, OS guesses, hostnames from certificates, tags, and the banner for each service.
