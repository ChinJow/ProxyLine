//! Proxy list parser (AC 1).
//!
//! Formats: `ip:port`, `ip:port:user:pass`, `user:pass@ip:port`, `user:pass:ip:port`,
//! `scheme://user:pass@host:port`. Separators `:` `@` `|` and whitespace. Bracketed IPv6.
//! Errors are per line and never echo the password.

use crate::secret::Secret;
use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, Ipv6Addr};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    /// Scheme-less entry: detected by `probe`.
    #[default]
    Auto,
    Http,
    Https,
    Socks4,
    Socks4a,
    Socks5,
    Socks5h,
}

impl Protocol {
    /// A scheme name (`socks5`, …) or `auto`, any case.
    pub fn from_name(s: &str) -> Option<Self> {
        if s.eq_ignore_ascii_case("auto") { Some(Self::Auto) } else { Self::from_scheme(s) }
    }

    fn from_scheme(s: &str) -> Option<Self> {
        Some(match s.to_ascii_lowercase().as_str() {
            "http" => Self::Http,
            "https" => Self::Https,
            "socks4" => Self::Socks4,
            "socks4a" => Self::Socks4a,
            "socks5" => Self::Socks5,
            "socks5h" => Self::Socks5h,
            _ => return None,
        })
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamSpec {
    #[serde(default)]
    pub protocol: Protocol,
    /// IP literal (IPv6 without brackets) or lower-cased hostname.
    pub host: String,
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pass: Option<Secret>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LineError {
    /// 1-based.
    pub line_no: usize,
    /// The line with everything after its first field masked.
    pub text_redacted: String,
    pub reason: &'static str,
}

pub fn parse_list(input: &str) -> (Vec<UpstreamSpec>, Vec<LineError>) {
    let (mut ok, mut errs) = (Vec::new(), Vec::new());
    for (i, raw) in input.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match parse_line(line) {
            Ok(spec) => ok.push(spec),
            Err(reason) => errs.push(LineError { line_no: i + 1, text_redacted: redact(line), reason }),
        }
    }
    (ok, errs)
}

fn is_sep(c: char) -> bool {
    c == ':' || c == '|' || c.is_whitespace()
}

/// Split on separators, keeping `[v6]` as one token (brackets kept). Empty tokens are dropped.
fn tokenize(s: &str) -> Vec<&str> {
    let (mut out, mut rest) = (Vec::new(), s);
    loop {
        rest = rest.trim_start_matches(is_sep);
        if rest.is_empty() {
            return out;
        }
        let end = if rest.starts_with('[') {
            rest.find(']').map_or(rest.len(), |e| e + 1)
        } else {
            rest.find(is_sep).unwrap_or(rest.len())
        };
        out.push(&rest[..end]);
        rest = &rest[end..];
    }
}

fn split_scheme(line: &str) -> (Option<&str>, &str) {
    match line.split_once("://") {
        Some((s, r)) => (Some(s), r.trim_end_matches('/')),
        None => (None, line),
    }
}

/// Error text: scheme, then only the first token of the host side (or of the line when there is
/// no `@`); everything else is `***`. The password is never the first token of a valid layout.
fn redact(line: &str) -> String {
    let (scheme, rest) = split_scheme(line);
    let mut out = scheme.map(|s| format!("{s}://")).unwrap_or_default();
    let toks = match rest.rfind('@') {
        Some(at) => {
            out.push_str("***@");
            tokenize(&rest[at + 1..])
        }
        None => tokenize(rest),
    };
    if let Some(first) = toks.first() {
        out.push_str(first);
    }
    if toks.len() > 1 {
        out.push_str(":***");
    }
    out
}

fn parse_line(line: &str) -> Result<UpstreamSpec, &'static str> {
    let (scheme, rest) = split_scheme(line);
    let protocol = match scheme {
        Some(s) => Protocol::from_scheme(s).ok_or("unknown scheme")?,
        None => Protocol::Auto,
    };
    let (host, port, user, pass) = if let Some(at) = rest.rfind('@') {
        let hp = tokenize(&rest[at + 1..]);
        if hp.len() != 2 {
            return Err("expected host:port after '@'");
        }
        let creds = rest[..at].trim();
        let (user, pass) = match creds.split_once(is_sep) {
            Some((u, p)) => (u, Some(p.trim()).filter(|p| !p.is_empty())),
            None => (creds, None),
        };
        (hp[0], hp[1], Some(user), pass)
    } else {
        match tokenize(rest)[..] {
            [h, p] => (h, p, None, None),
            [a, b, c, d] if host_like(a) && b.bytes().all(|x| x.is_ascii_digit()) => (a, b, Some(c), Some(d)),
            [a, b, c, d] => (c, d, Some(a), Some(b)),
            _ => return Err("expected 2 or 4 fields"),
        }
    };
    if user == Some("") {
        return Err("empty username");
    }
    Ok(UpstreamSpec {
        protocol,
        host: parse_host(host).ok_or("invalid host")?,
        port: port.parse().ok().filter(|p| *p != 0).ok_or("invalid port")?,
        user: user.map(str::to_owned),
        pass: pass.map(Secret::new),
    })
}

fn parse_host(tok: &str) -> Option<String> {
    if let Some(v6) = tok.strip_prefix('[').and_then(|t| t.strip_suffix(']')) {
        return v6.parse::<Ipv6Addr>().ok().map(|_| v6.to_owned());
    }
    if tok.parse::<Ipv4Addr>().is_ok() {
        return Some(tok.to_owned());
    }
    let name = tok.len() <= 253
        && tok.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.' | b'_'))
        && tok.bytes().any(|c| c.is_ascii_alphabetic());
    name.then(|| tok.to_ascii_lowercase())
}

/// Disambiguates 4-field lines: a dotted name, IP literal or `localhost` reads as a host.
fn host_like(tok: &str) -> bool {
    tok == "localhost" || tok.starts_with('[') || (tok.contains('.') && parse_host(tok).is_some())
}

#[cfg(test)]
fn one(line: &str) -> UpstreamSpec {
    let (ok, errs) = parse_list(line);
    assert!(errs.is_empty(), "{line}: {errs:?}");
    assert_eq!(ok.len(), 1);
    ok.into_iter().next().unwrap()
}

#[cfg(test)]
fn check(s: &UpstreamSpec, proto: Protocol, host: &str, port: u16, auth: Option<(&str, &str)>) {
    assert_eq!((s.protocol, s.host.as_str(), s.port), (proto, host, port));
    assert_eq!(s.user.as_deref(), auth.map(|a| a.0));
    assert_eq!(s.pass.as_ref().map(Secret::expose), auth.map(|a| a.1));
}

#[test]
fn parses_all_five_formats() {
    let a = Some(("user", "pass"));
    check(&one("1.2.3.4:8080"), Protocol::Auto, "1.2.3.4", 8080, None);
    check(&one("1.2.3.4:8080:user:pass"), Protocol::Auto, "1.2.3.4", 8080, a);
    check(&one("user:pass@1.2.3.4:8080"), Protocol::Auto, "1.2.3.4", 8080, a);
    check(&one("user:pass:1.2.3.4:8080"), Protocol::Auto, "1.2.3.4", 8080, a);
    check(&one("socks5://user:pass@Proxy.Example.com:1080"), Protocol::Socks5, "proxy.example.com", 1080, a);
    // Hostname-first 4-field and numeric password.
    check(&one("proxy.example.com:3128:bob:1234"), Protocol::Auto, "proxy.example.com", 3128, Some(("bob", "1234")));
    check(&one("bob:1234:10.0.0.1:3128"), Protocol::Auto, "10.0.0.1", 3128, Some(("bob", "1234")));
    // Password containing ':' and '@' in URL form.
    check(&one("http://u:p:a@ss@h.io:80/"), Protocol::Http, "h.io", 80, Some(("u", "p:a@ss")));
    for (s, p) in [
        ("http", Protocol::Http),
        ("HTTPS", Protocol::Https),
        ("socks4", Protocol::Socks4),
        ("socks4a", Protocol::Socks4a),
        ("socks5", Protocol::Socks5),
        ("socks5h", Protocol::Socks5h),
    ] {
        check(&one(&format!("{s}://h.io:1")), p, "h.io", 1, None);
    }
    // SOCKS4 user id without password.
    let s4 = one("socks4://alice@h.io:1080");
    assert_eq!((s4.user.as_deref(), s4.pass.is_none()), (Some("alice"), true));
}

#[test]
fn all_separators() {
    let a = Some(("user", "pass"));
    for line in [
        "1.2.3.4|8080|user|pass",
        "1.2.3.4 8080 user pass",
        "1.2.3.4\t8080\tuser\tpass",
        "1.2.3.4:8080|user pass",
        "user|pass@1.2.3.4|8080",
        "user pass @ 1.2.3.4 8080",
        "user|pass|1.2.3.4|8080",
        "  user  pass  1.2.3.4  8080  ",
    ] {
        check(&one(line), Protocol::Auto, "1.2.3.4", 8080, a);
    }
    check(&one("1.2.3.4 | 8080"), Protocol::Auto, "1.2.3.4", 8080, None);
}

#[test]
fn mixed_paste_with_invalid_lines_reports_per_line() {
    let input = "\
# comment
1.2.3.4:8080

not a proxy line at all
user:pass@1.2.3.4:99999
socks5://h.io:1080
ftp://u:p@h.io:21
1.2.3.4
http://u:p@[::1]:3128
";
    let (ok, errs) = parse_list(input);
    assert_eq!(ok.len(), 3);
    let lines: Vec<_> = errs.iter().map(|e| (e.line_no, e.reason)).collect();
    assert_eq!(
        lines,
        [(4, "expected 2 or 4 fields"), (5, "invalid port"), (7, "unknown scheme"), (8, "expected 2 or 4 fields")]
    );
}

#[test]
fn ipv6_bracketed() {
    check(&one("[2001:db8::1]:8080"), Protocol::Auto, "2001:db8::1", 8080, None);
    check(&one("[::1]:1080:user:pass"), Protocol::Auto, "::1", 1080, Some(("user", "pass")));
    check(&one("user:pass:[::1]:1080"), Protocol::Auto, "::1", 1080, Some(("user", "pass")));
    check(&one("u:p@[2001:db8::2]:3128"), Protocol::Auto, "2001:db8::2", 3128, Some(("u", "p")));
    check(&one("socks5h://u:p@[2001:db8::3]:1080"), Protocol::Socks5h, "2001:db8::3", 1080, Some(("u", "p")));
    // Unbracketed IPv6 and bad literals are errors.
    let (ok, errs) = parse_list("2001:db8::1:8080\n[zz::1]:80");
    assert!(ok.is_empty());
    assert_eq!(errs.len(), 2);
}

#[test]
fn error_never_contains_password() {
    let input = "\
user:s3cret:1.2.3.4:99999
user:s3cret@1.2.3.4:abc
user:s3cret:1.2.3.4
ftp://user:s3cret@1.2.3.4:21
http://user:s3cret@h.io
1.2.3.4:80:user:s3cret:extra
h.io:0:user:s3cret
user:s3cret:bad_host!:80
";
    let (ok, errs) = parse_list(input);
    assert!(ok.is_empty(), "{} parsed", ok.len());
    assert_eq!(errs.len(), 8);
    for e in &errs {
        let all = format!("{e:?} {} {}", e.text_redacted, e.reason);
        assert!(!all.contains("s3cret"), "line {} leaks", e.line_no);
    }
    // A good line's Debug output is redacted too.
    assert!(!format!("{:?}", one("1.2.3.4:80:user:s3cret")).contains("s3cret"));
}
