//! Live checks against the real upstream in `PROXYLINE_TEST_PROXY` (env or `.env.test`).
//! All `#[ignore]`. The value (it holds credentials) is never printed, logged or put in a message.

use proxyline_core::config::{Config, Upstream};
use proxyline_core::dial;
use proxyline_core::engine::Engine;
use proxyline_core::net::OutboundOpts;
use proxyline_core::parse::{Protocol, parse_list};
use proxyline_core::probe;
use proxyline_core::proto::{TargetAddr, socks};
use std::collections::HashSet;
use std::net::IpAddr;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::OnceCell;

const IP_CHECK: (&str, u16) = ("api.ipify.org", 80);

fn test_proxy() -> Option<String> {
    if let Ok(v) = std::env::var("PROXYLINE_TEST_PROXY") {
        return Some(v);
    }
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../.env.test");
    std::fs::read_to_string(path).ok()?.lines().find_map(|l| {
        let v = l.trim().strip_prefix("PROXYLINE_TEST_PROXY=")?;
        Some(v.trim().trim_matches(['"', '\'']).to_owned())
    })
}

async fn live_upstream(target: &TargetAddr) -> (Upstream, Protocol) {
    let raw = test_proxy().expect("PROXYLINE_TEST_PROXY not set (env or .env.test)");
    let (mut specs, errs) = parse_list(&raw);
    assert!(errs.is_empty() && specs.len() == 1, "PROXYLINE_TEST_PROXY must be exactly one valid proxy line");
    let up = Upstream { spec: specs.remove(0), ..Default::default() };
    let proto = probe::resolve(&OnceCell::new(), &up, target, &OutboundOpts::default()).await;
    (up, proto.expect("could not detect the upstream protocol"))
}

#[tokio::test]
#[ignore = "needs PROXYLINE_TEST_PROXY and internet"]
async fn live_http_upstream_reaches_ip_check() {
    let target = TargetAddr::Domain(IP_CHECK.0.into(), IP_CHECK.1);
    let (up, proto) = live_upstream(&target).await;
    let io = async {
        let mut s = dial::connect(&up, proto, &target, &OutboundOpts::default()).await?;
        let req = format!("GET / HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n", IP_CHECK.0);
        s.write_all(req.as_bytes()).await?;
        let mut out = Vec::new();
        s.read_to_end(&mut out).await?;
        std::io::Result::Ok(out)
    };
    let out = tokio::time::timeout(Duration::from_secs(30), io).await.expect("timed out").expect("request through upstream failed");
    let text = String::from_utf8_lossy(&out);
    assert!(text.starts_with("HTTP/1.1 200"), "IP check did not answer 200");
    let body = text.split_once("\r\n\r\n").map_or("", |(_, b)| b.trim());
    assert!(body.parse::<IpAddr>().is_ok(), "IP check body is not an IP address");
}

/// GET the IP check over `s`; `uri` is `/` for a tunnel or the absolute URI for forwarding.
/// Returns the exit IP, or `None` on any failure (never the raw response).
async fn exit_ip<S: AsyncRead + AsyncWrite + Unpin>(mut s: S, uri: &str) -> Option<IpAddr> {
    let req = format!("GET {uri} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n", IP_CHECK.0);
    s.write_all(req.as_bytes()).await.ok()?;
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(30), s.read_to_end(&mut out)).await.ok()?.ok()?;
    let text = String::from_utf8_lossy(&out);
    text.starts_with("HTTP/1.1 200").then_some(())?;
    text.split_once("\r\n\r\n")?.1.trim().parse().ok()
}

/// Engine with the live upstream on one 1:1 local port.
fn live_engine() -> (Engine, u16) {
    let raw = test_proxy().expect("PROXYLINE_TEST_PROXY not set (env or .env.test)");
    let e = Engine::new(Config::default(), None, OutboundOpts::default());
    let (ids, errs) = e.import(&raw);
    assert!(errs.is_empty() && ids.len() == 1, "PROXYLINE_TEST_PROXY must be exactly one valid proxy line");
    e.start();
    let row = &e.snapshot(0).upstreams[0];
    assert!(row.listening, "local port not listening");
    (e, row.local_port.unwrap())
}

/// Distinct exit IPs over `n` requests, each on a new client connection to local `port`
/// (absolute-form HTTP through ProxyLine).
async fn distinct_via_local(port: u16, n: usize) -> usize {
    let mut ips = HashSet::new();
    for _ in 0..n {
        if let Ok(s) = TcpStream::connect(("127.0.0.1", port)).await
            && let Some(ip) = exit_ip(s, &format!("http://{}/", IP_CHECK.0)).await
        {
            ips.insert(ip);
        }
    }
    ips.len()
}

#[tokio::test]
#[ignore = "needs PROXYLINE_TEST_PROXY and internet"]
async fn live_backconnect_rotates() {
    let (_e, port) = live_engine();
    for _attempt in 0..2 {
        if distinct_via_local(port, 10).await >= 2 {
            return;
        }
    }
    // Baseline: does the upstream rotate at all when dialed directly?
    let target = TargetAddr::Domain(IP_CHECK.0.into(), IP_CHECK.1);
    let (up, proto) = live_upstream(&target).await;
    let mut base = HashSet::new();
    for _ in 0..10 {
        if let Ok(s) = dial::connect(&up, proto, &target, &OutboundOpts::default()).await
            && let Some(ip) = exit_ip(s, "/").await
        {
            base.insert(ip);
        }
    }
    panic!("fewer than 2 distinct exit IPs via the local port; direct baseline saw {} distinct", base.len());
}

/// Default handshake health check (CONNECT www.google.com:443) through the live upstream, then a
/// request through a rotating pool port holding it.
#[tokio::test]
#[ignore = "needs PROXYLINE_TEST_PROXY and internet"]
async fn live_health_alive_with_latency() {
    use proxyline_core::config::{Pool, StickyKey, Strategy};
    use proxyline_core::health::Status;
    let (e, _) = live_engine();
    e.check_health().await;
    let h = e.snapshot(0).upstreams[0].health;
    assert_eq!(h.status, Status::Alive, "health check through the live upstream failed");
    assert!(h.latency_ms.is_some(), "no latency recorded");
    let id = e.snapshot(0).upstreams[0].id;
    let pool = Pool {
        name: "live".into(),
        members: vec![id],
        strategy: Strategy::RoundRobin,
        sticky_key: StickyKey::ClientAddr,
        ttl_secs: 60,
        on_failure: true,
        listen_port: None,
    };
    e.upsert_pool(pool).unwrap();
    e.rotate("live").unwrap();
    let port = e.snapshot(0).pools[0].pool.listen_port.expect("pool port not assigned");
    let s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    assert!(exit_ip(s, &format!("http://{}/", IP_CHECK.0)).await.is_some(), "no exit IP via the pool port");
}

#[tokio::test]
#[ignore = "needs PROXYLINE_TEST_PROXY and internet"]
async fn live_one_to_one_smoke() {
    let (_e, port) = live_engine();
    let target = TargetAddr::Domain(IP_CHECK.0.into(), IP_CHECK.1);
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    socks::socks5_handshake(&mut s, socks::CMD_CONNECT, &target, None).await.expect("SOCKS5 CONNECT via local port failed");
    assert!(exit_ip(s, "/").await.is_some(), "no exit IP via SOCKS5 on the local port");
    let s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    assert!(exit_ip(s, &format!("http://{}/", IP_CHECK.0)).await.is_some(), "no exit IP via HTTP on the local port");
}
