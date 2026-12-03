//! AC 2/3: every upstream protocol and the probe, against in-process mocks.

mod common;

use common::*;
use proxyline_core::dial::{self, BoxIo};
use proxyline_core::net::{self, OutboundOpts};
use proxyline_core::parse::Protocol;
use proxyline_core::probe;
use proxyline_core::proto::{TargetAddr, socks};
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::OnceCell;

fn opts() -> OutboundOpts {
    OutboundOpts::default()
}

/// Sends `req`, reads to EOF and returns the body (the exit IP for `ip_echo`).
async fn body(mut s: BoxIo, req: String) -> String {
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), s.read_to_end(&mut out)).await.unwrap().unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(text.starts_with("HTTP/1.1 200"), "{text}");
    text.split_once("\r\n\r\n").unwrap().1.to_owned()
}

fn get(host: impl std::fmt::Display) -> String {
    format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n")
}

async fn tunnel_exit(proxy: SocketAddr, proto: Protocol, auth: Auth, target: TargetAddr) -> String {
    let up = upstream(proxy, proto, auth);
    let s = dial::connect(&up, proto, &target, &opts()).await.unwrap();
    body(s, get(&target)).await
}

fn expect_err<T>(r: io::Result<T>) -> io::Error {
    r.err().expect("expected an error")
}

#[tokio::test]
async fn http_forward() {
    let echo = ip_echo().await;
    let px = mock_http_proxy(Some(("u", "p")), exit(2)).await;
    let up = upstream(px, Protocol::Http, Some(("u", "p")));
    let s = dial::connect_proxy(&up, Protocol::Http, &opts()).await.unwrap();
    let auth = dial::proxy_authorization(&up).unwrap();
    let req = format!("GET http://{echo}/ HTTP/1.1\r\nHost: {echo}\r\nProxy-Authorization: {auth}\r\nConnection: close\r\n\r\n");
    assert_eq!(body(s, req).await, "127.0.0.2");
}

#[tokio::test]
async fn http_connect_auth() {
    let echo = ip_echo().await;
    let px = mock_http_proxy(Some(("user", "p@ss:w")), exit(3)).await;
    let ex = tunnel_exit(px, Protocol::Http, Some(("user", "p@ss:w")), TargetAddr::Ip(echo)).await;
    assert_eq!(ex, "127.0.0.3");
}

#[cfg(feature = "tls")]
#[tokio::test]
async fn https_proxy_connect() {
    let echo = ip_echo().await;
    let px = mock_https_proxy(Some(("u", "p")), exit(4)).await;
    let mut up = upstream(px, Protocol::Https, Some(("u", "p")));
    // Self-signed mock certificate; verification is on by default.
    let target = TargetAddr::Ip(echo);
    assert!(dial::connect(&up, Protocol::Https, &target, &opts()).await.is_err());
    up.tls_insecure = true;
    let s = dial::connect(&up, Protocol::Https, &target, &opts()).await.unwrap();
    assert_eq!(body(s, get(echo)).await, "127.0.0.4");
}

#[tokio::test]
async fn socks4_connect() {
    let echo = ip_echo().await;
    let px = mock_socks4(exit(5)).await;
    assert_eq!(tunnel_exit(px, Protocol::Socks4, None, TargetAddr::Ip(echo)).await, "127.0.0.5");
    // Plain SOCKS4 resolves a domain locally.
    let t = TargetAddr::Domain("localhost".into(), echo.port());
    assert_eq!(tunnel_exit(px, Protocol::Socks4, None, t).await, "127.0.0.5");
}

#[tokio::test]
async fn socks4a_domain() {
    let echo = ip_echo().await;
    let px = mock_socks4(exit(6)).await;
    let t = TargetAddr::Domain("localhost".into(), echo.port());
    assert_eq!(tunnel_exit(px, Protocol::Socks4a, Some(("id", "")), t).await, "127.0.0.6");
}

#[tokio::test]
async fn socks5_noauth() {
    let echo = ip_echo().await;
    let px = mock_socks5_min(None, exit(7)).await;
    assert_eq!(tunnel_exit(px, Protocol::Socks5, None, TargetAddr::Ip(echo)).await, "127.0.0.7");
    let t = TargetAddr::Domain("localhost".into(), echo.port());
    assert_eq!(tunnel_exit(px, Protocol::Socks5h, None, t).await, "127.0.0.7");
}

#[tokio::test]
async fn socks5_userpass() {
    let echo = ip_echo().await;
    let px = mock_socks5_min(Some(("user", "pass")), exit(8)).await;
    let t = TargetAddr::Domain("localhost".into(), echo.port());
    assert_eq!(tunnel_exit(px, Protocol::Socks5, Some(("user", "pass")), t).await, "127.0.0.8");
}

#[tokio::test]
async fn socks5_udp_associate_roundtrip() {
    let echo = udp_echo().await;
    // BND.ADDR 0.0.0.0 must be replaced by the upstream's IP.
    let px = mock_socks5_udp(Ipv4Addr::UNSPECIFIED.into()).await;
    let assoc = dial::udp_associate(&upstream(px, Protocol::Socks5, None), &opts()).await.unwrap();
    assert_eq!(assoc.relay.ip(), px.ip());
    let u = net::udp_bind(Ipv4Addr::LOCALHOST.into(), &opts()).unwrap();
    let mut pkt = socks::udp_header(&TargetAddr::Ip(echo)).unwrap();
    pkt.extend(b"ping");
    u.send_to(&pkt, assoc.relay).await.unwrap();
    let mut buf = [0u8; 1500];
    let (n, _) = tokio::time::timeout(Duration::from_secs(5), u.recv_from(&mut buf)).await.unwrap().unwrap();
    let (from, data) = socks::parse_udp(&buf[..n]).unwrap();
    assert_eq!((from, data), (TargetAddr::Ip(echo), &b"ping"[..]));
}

async fn probe_at(proxy: SocketAddr, auth: Auth) -> Option<Protocol> {
    let echo = ip_echo().await;
    probe::probe(&upstream(proxy, Protocol::Auto, auth), &TargetAddr::Ip(echo), &opts()).await
}

#[tokio::test]
async fn probe_detects_http() {
    let px = mock_http_proxy(Some(("u", "p")), exit(1)).await;
    assert_eq!(probe_at(px, Some(("u", "p"))).await, Some(Protocol::Http));
    // Wrong credentials still identify the protocol (407).
    assert_eq!(probe_at(px, None).await, Some(Protocol::Http));
}

#[cfg(feature = "tls")]
#[tokio::test]
async fn probe_detects_https() {
    let px = mock_https_proxy(None, exit(1)).await;
    assert_eq!(probe_at(px, None).await, Some(Protocol::Https));
}

#[tokio::test]
async fn probe_detects_socks4() {
    let px = mock_socks4(exit(1)).await;
    assert_eq!(probe_at(px, None).await, Some(Protocol::Socks4));
    let echo = ip_echo().await;
    let t = TargetAddr::Domain("localhost".into(), echo.port());
    let got = probe::probe(&upstream(px, Protocol::Auto, None), &t, &opts()).await;
    assert_eq!(got, Some(Protocol::Socks4a));
}

#[tokio::test]
async fn probe_detects_socks5() {
    let px = mock_socks5_min(Some(("u", "p")), exit(1)).await;
    assert_eq!(probe_at(px, Some(("u", "p"))).await, Some(Protocol::Socks5));
    // `resolve` caches per upstream and passes explicit protocols through.
    let echo = TargetAddr::Ip(ip_echo().await);
    let (cell, up) = (OnceCell::new(), upstream(px, Protocol::Auto, None));
    assert_eq!(probe::resolve(&cell, &up, &echo, &opts()).await, Some(Protocol::Socks5));
    assert_eq!(cell.get(), Some(&Protocol::Socks5));
    let fixed = upstream(px, Protocol::Http, None);
    assert_eq!(probe::resolve(&OnceCell::new(), &fixed, &echo, &opts()).await, Some(Protocol::Http));
}

#[tokio::test]
async fn probe_wrong_protocol_resolves_fast() {
    let limit = if cfg!(debug_assertions) { Duration::from_secs(5) } else { Duration::from_millis(500) };
    // Nothing matches: every probe is refused at once, so the result is fast, not the 3 s cap.
    let dead = closer().await;
    let t0 = Instant::now();
    assert_eq!(probe_at(dead, None).await, None);
    assert!(t0.elapsed() < limit, "no-match probe took {:?}", t0.elapsed());
    // Each mock sees three wrong-protocol probes and still resolves fast.
    for px in [mock_http_proxy(None, exit(1)).await, mock_socks4(exit(1)).await, mock_socks5_min(None, exit(1)).await] {
        let t0 = Instant::now();
        assert!(probe_at(px, None).await.is_some());
        assert!(t0.elapsed() < limit, "probe took {:?}", t0.elapsed());
    }
}

#[tokio::test]
async fn bad_auth_is_error_not_panic() {
    let target = TargetAddr::Ip(ip_echo().await);
    let px = mock_http_proxy(Some(("u", "p")), exit(1)).await;
    for auth in [Some(("u", "wrong")), None] {
        let e = expect_err(dial::connect(&upstream(px, Protocol::Http, auth), Protocol::Http, &target, &opts()).await);
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
    }
    let px = mock_socks5_min(Some(("u", "p")), exit(1)).await;
    for auth in [Some(("u", "wrong")), None] {
        let e = expect_err(dial::connect(&upstream(px, Protocol::Socks5, auth), Protocol::Socks5, &target, &opts()).await);
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
    }
    // Wrong protocol entirely, and an unresolved protocol.
    let e = expect_err(dial::connect(&upstream(px, Protocol::Http, None), Protocol::Http, &target, &opts()).await);
    assert_ne!(e.kind(), io::ErrorKind::PermissionDenied);
    let e = expect_err(dial::connect(&upstream(px, Protocol::Auto, None), Protocol::Auto, &target, &opts()).await);
    assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
}
