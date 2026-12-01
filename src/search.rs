//! Query the JSONL banner index with a Shodan-like filter syntax:
//!
//!   port:22,2222 product:openssh -os:windows net:10.0.0.0/8 "Ubuntu"
//!   http.title:"admin panel" ssl.cert.expired:true has_ssl:true
//!
//! * `key:value` — field filter; comma separates OR alternatives.
//! * `-key:value` — negated filter.
//! * bare words / "quoted phrases" — case-insensitive search of `data`,
//!   `http.title` and `product`.
//! * `net:`/`ip:` accept CIDRs; `port`, `hash`, `http.status`,
//!   `http.html_hash` compare numerically; `before:`/`after:` compare the
//!   `YYYY-MM-DD` date; `has_ssl`, `has_http`, `tag` are shortcuts.
//! * other keys are dotted JSON paths matched case-insensitively by substring.

use crate::targets::Cidr;
use serde_json::Value;
use std::collections::HashMap;

#[derive(Debug, Clone)]
enum Term {
    Filter { key: String, values: Vec<String>, negate: bool },
    Text { needle: String, negate: bool },
}

#[derive(Debug, Clone, Default)]
pub struct Query {
    terms: Vec<Term>,
}

fn tokenize(q: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quote = false;
    for c in q.chars() {
        match c {
            '"' => in_quote = !in_quote,
            c if c.is_whitespace() && !in_quote => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

impl Query {
    pub fn parse(q: &str) -> Result<Query, String> {
        let mut terms = Vec::new();
        for tok in tokenize(q) {
            let (negate, body) = match tok.strip_prefix('-') {
                Some(rest) if !rest.is_empty() => (true, rest.to_string()),
                _ => (false, tok.clone()),
            };
            match body.split_once(':') {
                Some((k, v)) if !k.is_empty() && !k.contains(char::is_whitespace) => {
                    let values: Vec<String> = v
                        .split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect();
                    if values.is_empty() {
                        return Err(format!("filter '{k}' has no value"));
                    }
                    let key = k.to_ascii_lowercase();
                    if key == "net" || key == "ip" {
                        for v in &values {
                            Cidr::parse(v)?;
                        }
                    }
                    terms.push(Term::Filter { key, values, negate });
                }
                _ => terms.push(Term::Text { needle: body.to_ascii_lowercase(), negate }),
            }
        }
        Ok(Query { terms })
    }

    pub fn matches(&self, doc: &Value) -> bool {
        self.terms.iter().all(|t| match t {
            Term::Filter { key, values, negate } => {
                values.iter().any(|v| filter_match(doc, key, v)) != *negate
            }
            Term::Text { needle, negate } => text_match(doc, needle) != *negate,
        })
    }
}

/// Resolve a dotted path like `ssl.cert.subject_cn` within a JSON document.
pub fn lookup<'a>(doc: &'a Value, path: &str) -> Option<&'a Value> {
    path.split('.').try_fold(doc, |v, k| v.get(k))
}

pub fn value_to_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

fn str_field(doc: &Value, path: &str) -> String {
    lookup(doc, path).map(value_to_string).unwrap_or_default()
}

fn text_match(doc: &Value, needle: &str) -> bool {
    ["data", "http.title", "product"]
        .iter()
        .any(|p| str_field(doc, p).to_ascii_lowercase().contains(needle))
}

fn parse_bool(v: &str) -> bool {
    matches!(v.to_ascii_lowercase().as_str(), "true" | "yes" | "1")
}

fn filter_match(doc: &Value, key: &str, want: &str) -> bool {
    match key {
        "net" | "ip" => {
            let (Ok(cidr), Ok(ip)) = (Cidr::parse(want), str_field(doc, "ip_str").parse()) else {
                return false;
            };
            cidr.contains(ip)
        }
        "port" | "hash" | "http.status" | "http.html_hash" | "http.html_length" => {
            let have = lookup(doc, key).and_then(Value::as_i64);
            have.is_some() && want.parse::<i64>().ok() == have
        }
        "has_ssl" => lookup(doc, "ssl").is_some_and(|v| !v.is_null()) == parse_bool(want),
        "has_http" => lookup(doc, "http").is_some_and(|v| !v.is_null()) == parse_bool(want),
        "tag" => lookup(doc, "tags")
            .and_then(Value::as_array)
            .is_some_and(|t| t.iter().any(|x| x.as_str().is_some_and(|s| s.eq_ignore_ascii_case(want)))),
        "before" | "after" => {
            let date = str_field(doc, "timestamp");
            let date = date.get(..10).unwrap_or("");
            if key == "before" { date < want } else { date > want }
        }
        _ => match lookup(doc, key) {
            Some(Value::Bool(b)) => *b == parse_bool(want),
            Some(Value::Array(items)) => items
                .iter()
                .any(|i| value_to_string(i).to_ascii_lowercase().contains(&want.to_ascii_lowercase())),
            Some(v) if !v.is_null() => value_to_string(v)
                .to_ascii_lowercase()
                .contains(&want.to_ascii_lowercase()),
            _ => false,
        },
    }
}

/// Count values of a field across matching docs. Arrays count each element.
#[derive(Debug, Default)]
pub struct Facet {
    pub field: String,
    counts: HashMap<String, usize>,
}

impl Facet {
    pub fn new(field: &str) -> Facet {
        Facet { field: field.to_string(), counts: HashMap::new() }
    }

    pub fn add(&mut self, doc: &Value) {
        let vals: Vec<String> = match lookup(doc, &self.field) {
            Some(Value::Array(a)) => a.iter().map(value_to_string).collect(),
            Some(Value::Null) | None => return,
            Some(v) => vec![value_to_string(v)],
        };
        for v in vals {
            *self.counts.entry(v).or_default() += 1;
        }
    }

    pub fn top(&self, n: usize) -> Vec<(&str, usize)> {
        let mut v: Vec<(&str, usize)> = self.counts.iter().map(|(k, c)| (k.as_str(), *c)).collect();
        // Most common first; ties in numeric order when both values are numbers.
        v.sort_by(|a, b| {
            b.1.cmp(&a.1).then_with(|| match (a.0.parse::<f64>(), b.0.parse::<f64>()) {
                (Ok(x), Ok(y)) => x.partial_cmp(&y).unwrap_or(std::cmp::Ordering::Equal),
                _ => a.0.cmp(b.0),
            })
        });
        v.truncate(n);
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn doc() -> Value {
        json!({
            "timestamp": "2026-12-01T03:23:56Z",
            "ip_str": "10.1.2.3", "port": 22, "state": "open",
            "product": "OpenSSH", "version": "8.9p1", "os": "Ubuntu",
            "data": "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3", "hash": -12345,
            "tags": ["self-signed"],
            "ssl": {"cert": {"subject_cn": "lab.local", "expired": true}}
        })
    }

    #[test]
    fn filters() {
        let d = doc();
        let m = |q: &str| Query::parse(q).unwrap().matches(&d);
        assert!(m("port:22"));
        assert!(m("port:80,22"));
        assert!(!m("port:2"));
        assert!(m("product:openssh version:8.9"));
        assert!(m("net:10.0.0.0/8 -os:windows"));
        assert!(!m("net:192.168.0.0/16"));
        assert!(m("\"openssh_8.9p1 ubuntu\""));
        assert!(!m("-ubuntu"));
        assert!(m("ssl.cert.subject_cn:lab ssl.cert.expired:true has_ssl:true has_http:false"));
        assert!(m("tag:self-signed hash:-12345"));
        assert!(m("after:2026-11-30 before:2026-12-02"));
        assert!(Query::parse("net:999.0.0.0/8").is_err());
    }

    #[test]
    fn facets() {
        let mut f = Facet::new("port");
        for p in [22, 80, 22] {
            f.add(&json!({ "port": p }));
        }
        assert_eq!(f.top(5), vec![("22", 2), ("80", 1)]);
    }
}
