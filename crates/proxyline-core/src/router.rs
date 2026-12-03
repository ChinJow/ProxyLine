//! Rule → Target for **captured** connections only. Local ports never consult rules: a 1:1 port
//! always uses its upstream and a rotating port its pool (see `local_ports_ignore_rules`).

use crate::config::{Capture, CaptureMode, Rule, RuleMatch, Target};
use std::net::IpAddr;

/// What is known about a captured flow.
#[derive(Clone, Copy, Debug)]
pub struct Flow<'a> {
    pub pid: Option<u32>,
    /// Executable path or name of the owning process.
    pub exe: Option<&'a str>,
    pub dst: IpAddr,
    /// Sniffed SNI / `Host`.
    pub domain: Option<&'a str>,
}

/// First matching rule wins. Include mode: unmatched flows go Direct. Exclude mode: matched flows
/// go Direct, the rest to `default_target`. ProxyLine's own flows (`own_pid`) are always Direct.
pub fn route(rules: &[Rule], cap: &Capture, flow: &Flow, own_pid: u32) -> Target {
    if flow.pid == Some(own_pid) {
        return Target::Direct;
    }
    let hit = rules.iter().find(|r| matches(&r.matcher, flow));
    match (cap.mode, hit) {
        (CaptureMode::Include, Some(r)) => r.target.clone(),
        (CaptureMode::Include, None) | (CaptureMode::Exclude, Some(_)) => Target::Direct,
        (CaptureMode::Exclude, None) => cap.default_target.clone(),
    }
}

/// `App`: full path or file name, case-insensitive. `Domain`: exact, or `*.suffix` (which also
/// matches the bare suffix). `Cidr`: the destination IP (IPv4-mapped IPv6 counts as IPv4).
pub fn matches(m: &RuleMatch, f: &Flow) -> bool {
    match m {
        RuleMatch::App(name) => f.exe.is_some_and(|exe| {
            let file = exe.rsplit(['/', '\\']).next().unwrap_or(exe);
            exe.eq_ignore_ascii_case(name) || file.eq_ignore_ascii_case(name)
        }),
        RuleMatch::Domain(pat) => f.domain.is_some_and(|d| {
            let (d, pat) = (d.trim_end_matches('.').to_ascii_lowercase(), pat.to_ascii_lowercase());
            match pat.strip_prefix("*.") {
                Some(suffix) => d == suffix || d.strip_suffix(suffix).is_some_and(|p| p.ends_with('.')),
                None => d == pat,
            }
        }),
        RuleMatch::Cidr(net) => net.contains(&f.dst.to_canonical()),
        RuleMatch::Any => true,
    }
}

#[cfg(test)]
fn rule(m: RuleMatch, t: Target) -> Rule {
    Rule { matcher: m, target: t }
}

#[cfg(test)]
fn flow<'a>(exe: Option<&'a str>, dst: &str, domain: Option<&'a str>) -> Flow<'a> {
    Flow { pid: Some(1234), exe, dst: dst.parse().unwrap(), domain }
}

#[cfg(test)]
fn pool(name: &str) -> Target {
    Target::Pool(name.into())
}

#[test]
fn app_rule_matches_exe() {
    let rules = [rule(RuleMatch::App("curl-proxied.exe".into()), pool("p"))];
    let cap = Capture::default();
    for exe in [r"C:\Tools\CURL-PROXIED.exe", "curl-proxied.exe", "/usr/bin/curl-proxied.exe"] {
        assert_eq!(route(&rules, &cap, &flow(Some(exe), "1.1.1.1", None), 1), pool("p"), "{exe}");
    }
    for exe in [Some(r"C:\Windows\curl.exe"), Some("curl-proxied.exe.bak"), None] {
        assert_eq!(route(&rules, &cap, &flow(exe, "1.1.1.1", None), 1), Target::Direct);
    }
}

#[test]
fn wildcard_domain_order() {
    let rules = [
        rule(RuleMatch::Domain("api.example.com".into()), Target::Direct),
        rule(RuleMatch::Domain("*.example.com".into()), pool("p")),
        rule(RuleMatch::Domain("*.com".into()), Target::Upstream(9)),
    ];
    let cap = Capture::default();
    let r = |d| route(&rules, &cap, &flow(None, "1.1.1.1", Some(d)), 1);
    assert_eq!(r("api.example.com"), Target::Direct, "earlier exact rule wins");
    assert_eq!(r("WWW.example.com."), pool("p"));
    assert_eq!(r("example.com"), pool("p"), "*.suffix covers the bare suffix");
    assert_eq!(r("notexample.com"), Target::Upstream(9));
    assert_eq!(r("example.org"), Target::Direct);
    // Reversed order: the wildcard now shadows the exact rule.
    let rev: Vec<_> = rules.iter().rev().cloned().collect();
    assert_eq!(route(&rev, &cap, &flow(None, "1.1.1.1", Some("api.example.com")), 1), Target::Upstream(9));
    // No sniffed name: domain rules can't match.
    assert_eq!(route(&rules, &cap, &flow(None, "1.1.1.1", None), 1), Target::Direct);
}

#[test]
fn cidr_match_v4_v6() {
    let rules = [
        rule(RuleMatch::Cidr("10.0.0.0/8".parse().unwrap()), pool("v4")),
        rule(RuleMatch::Cidr("2001:db8::/32".parse().unwrap()), pool("v6")),
    ];
    let cap = Capture::default();
    let r = |ip| route(&rules, &cap, &flow(None, ip, None), 1);
    assert_eq!(r("10.1.2.3"), pool("v4"));
    assert_eq!(r("::ffff:10.1.2.3"), pool("v4"), "v4-mapped v6");
    assert_eq!(r("2001:db8::1"), pool("v6"));
    assert_eq!(r("11.0.0.1"), Target::Direct);
    assert_eq!(r("2001:db9::1"), Target::Direct);
}

#[test]
fn include_mode_default_direct() {
    let rules = [rule(RuleMatch::App("a.exe".into()), pool("p"))];
    let cap = Capture { mode: CaptureMode::Include, default_target: pool("ignored"), ..Default::default() };
    assert_eq!(route(&rules, &cap, &flow(Some("a.exe"), "1.1.1.1", None), 1), pool("p"));
    assert_eq!(route(&rules, &cap, &flow(Some("b.exe"), "1.1.1.1", None), 1), Target::Direct);
    assert_eq!(route(&[], &cap, &flow(Some("a.exe"), "1.1.1.1", None), 1), Target::Direct);
}

#[test]
fn exclude_mode_inverts() {
    let rules = [
        rule(RuleMatch::App("game.exe".into()), pool("p")),
        rule(RuleMatch::Cidr("192.168.0.0/16".parse().unwrap()), Target::Upstream(1)),
    ];
    let cap = Capture { mode: CaptureMode::Exclude, default_target: pool("all"), ..Default::default() };
    assert_eq!(route(&rules, &cap, &flow(Some("game.exe"), "1.1.1.1", None), 1), Target::Direct);
    assert_eq!(route(&rules, &cap, &flow(Some("x.exe"), "192.168.1.1", None), 1), Target::Direct);
    assert_eq!(route(&rules, &cap, &flow(Some("x.exe"), "1.1.1.1", None), 1), pool("all"));
}

#[test]
fn own_pid_forced_direct() {
    // Include with a catch-all rule, and Exclude with no rules: both proxy every other flow.
    let any = [rule(RuleMatch::Any, pool("p"))];
    let include = Capture::default();
    let exclude = Capture { mode: CaptureMode::Exclude, default_target: pool("p"), ..Default::default() };
    for (rules, cap) in [(&any[..], &include), (&[][..], &exclude)] {
        let mut f = flow(Some("proxyline.exe"), "1.1.1.1", None);
        assert_eq!(route(rules, cap, &f, 4242), pool("p"));
        f.pid = Some(4242);
        assert_eq!(route(rules, cap, &f, 4242), Target::Direct, "{:?}", cap.mode);
    }
}

/// Rules say "everything Direct", yet a 1:1 port and a rotating port still go through their
/// upstream; the same rules do apply to a captured flow.
#[tokio::test]
async fn local_ports_ignore_rules() {
    use crate::config::{Config, Pool, StickyKey, Strategy, Upstream};
    use crate::engine::{Engine, EngineOp, Origin};
    use crate::health::mock_proxy;
    use crate::net::OutboundOpts;
    use crate::parse::{Protocol, UpstreamSpec};
    use crate::proto::{TargetAddr, http};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let direct = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let direct_addr = direct.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = direct.accept().await {
            // Read the replayed request first (closing with unread bytes would send RST).
            let _ = s.read(&mut [0u8; 1024]).await;
            let _ = s.write_all(b"direct").await;
        }
    });
    let (px, _) = mock_proxy(b"proxied").await;
    let mut cfg = Config { rules: vec![rule(RuleMatch::Any, Target::Direct)], ..Default::default() };
    cfg.capture.enabled = true;
    let e = Engine::new(cfg, None, OutboundOpts::default());
    let spec = UpstreamSpec { protocol: Protocol::Http, host: "127.0.0.1".into(), port: px.port(), user: None, pass: None };
    let id = e.add_upstream(Upstream { spec, ..Default::default() });
    let p = Pool {
        name: "p".into(),
        members: vec![id],
        strategy: Strategy::RoundRobin,
        sticky_key: StickyKey::ClientAddr,
        ttl_secs: 60,
        on_failure: false,
        listen_port: None,
    };
    e.apply(EngineOp::UpsertPool { pool: p }, Origin::Local).unwrap();
    e.start();
    let snap = e.snapshot(0);
    let ports = [snap.upstreams[0].local_port.unwrap(), snap.pools[0].pool.listen_port.unwrap()];
    for port in ports {
        let mut s = crate::net::tcp_connect(([127, 0, 0, 1], port).into(), &OutboundOpts::default()).await.unwrap();
        assert_eq!(http::connect(&mut s, &TargetAddr::Ip(direct_addr), None).await.unwrap(), 200);
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        assert_eq!(out, "proxied", "port {port} must use its own target");
    }
    // A captured flow to the same destination follows the rule.
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut app = crate::net::tcp_connect(l.local_addr().unwrap(), &OutboundOpts::default()).await.unwrap();
    let (conn, _) = l.accept().await.unwrap();
    app.write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n").await.unwrap();
    let ctx = e.ctx();
    tokio::spawn(async move { crate::inbound::captured(conn, direct_addr, Some(1), Some("app.exe".into()), &ctx).await });
    let mut out = String::new();
    app.read_to_string(&mut out).await.unwrap();
    assert_eq!(out, "direct");
}
