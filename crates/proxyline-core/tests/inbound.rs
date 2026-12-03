//! AC 4/5: the local listener mux (HTTP, SOCKS4/4a, SOCKS5, UDP ASSOCIATE), against mocks.

mod common;

use common::*;
use proxyline_core::config::Upstream;
use proxyline_core::inbound::{self, Ctx, Member};
use proxyline_core::net::{self, OutboundOpts};
use proxyline_core::pool::PoolState;
use proxyline_core::parse::Protocol;
use proxyline_core::proto::{TargetAddr, http, socks};
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const T: Duration = Duration::from_secs(10);

/// A local port serving `members` (given distinct ids 1.., as in any real config).
async fn local(members: Vec<Upstream>) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let members = members.into_iter().zip(1..).map(|(u, id)| Arc::new(Member::new(Upstream { id, ..u }))).collect();
    let rt = Arc::new(Mutex::new(PoolState::fixed(members)));
    tokio::spawn(inbound::serve(l, rt, Arc::new(Ctx::default())));
    addr
}

/// Sends a GET (origin-form unless `uri` is given), returns the body (the exit IP for `ip_echo`).
async fn get<S: AsyncRead + AsyncWrite + Unpin>(mut s: S, host: SocketAddr, uri: &str) -> String {
    let req = format!("GET {uri} HTTP/1.1\r\nHost: {host}\r\nConnection: keep-alive\r\n\r\n");
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    tokio::time::timeout(T, s.read_to_end(&mut out)).await.unwrap().unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(text.starts_with("HTTP/1.1 200"), "{text}");
    text.split_once("\r\n\r\n").unwrap().1.to_owned()
}

async fn via_connect(port: SocketAddr, echo: SocketAddr) -> String {
    let mut s = TcpStream::connect(port).await.unwrap();
    assert_eq!(http::connect(&mut s, &TargetAddr::Ip(echo), None).await.unwrap(), 200);
    get(s, echo, "/").await
}

async fn via_forward(port: SocketAddr, echo: SocketAddr) -> String {
    get(TcpStream::connect(port).await.unwrap(), echo, &format!("http://{echo}/")).await
}

async fn via_socks5(port: SocketAddr, echo: SocketAddr, auth: Option<(&str, &str)>) -> String {
    let mut s = TcpStream::connect(port).await.unwrap();
    socks::socks5_handshake(&mut s, socks::CMD_CONNECT, &TargetAddr::Ip(echo), auth).await.unwrap();
    get(s, echo, "/").await
}

#[tokio::test]
async fn same_port_accepts_http_and_socks5() {
    let echo = ip_echo().await;
    // The upstream needs auth: ProxyLine adds it for both CONNECT and absolute-form forwarding.
    let px = mock_http_proxy(Some(("u", "p")), exit(2)).await;
    let port = local(vec![upstream(px, Protocol::Http, Some(("u", "p")))]).await;
    assert_eq!(via_connect(port, echo).await, "127.0.0.2");
    assert_eq!(via_forward(port, echo).await, "127.0.0.2");
    assert_eq!(via_socks5(port, echo, None).await, "127.0.0.2");
}

#[tokio::test]
async fn socks4_inbound() {
    let echo = ip_echo().await;
    let px = mock_socks5_min(None, exit(3)).await;
    let port = local(vec![upstream(px, Protocol::Socks5, None)]).await;
    for (target, use_4a) in [(TargetAddr::Ip(echo), false), (TargetAddr::Domain("localhost".into(), echo.port()), true)] {
        let mut s = TcpStream::connect(port).await.unwrap();
        assert_eq!(socks::socks4(&mut s, &target, "anyone", use_4a).await.unwrap(), socks::SOCKS4_GRANTED);
        assert_eq!(get(s, echo, "/").await, "127.0.0.3");
    }
}

#[tokio::test]
async fn no_credentials_required_inbound() {
    let echo = ip_echo().await;
    // The upstream needs auth; the client sends none on any protocol.
    let px = mock_socks5_min(Some(("u", "p")), exit(4)).await;
    let port = local(vec![upstream(px, Protocol::Socks5, Some(("u", "p")))]).await;
    assert_eq!(via_socks5(port, echo, None).await, "127.0.0.4");
    assert_eq!(via_connect(port, echo).await, "127.0.0.4");
    // Absolute form over a SOCKS upstream is sent in origin form.
    assert_eq!(via_forward(port, echo).await, "127.0.0.4");
}

#[tokio::test]
async fn socks5_any_credentials_accepted() {
    let echo = ip_echo().await;
    let px = mock_http_proxy(None, exit(5)).await;
    let port = local(vec![upstream(px, Protocol::Auto, None)]).await;
    for auth in [("anyone", "whatever"), ("session-42", ""), ("x", "y")] {
        assert_eq!(via_socks5(port, echo, Some(auth)).await, "127.0.0.5");
    }
}

/// UDP ASSOCIATE through `port`, one datagram to `echo` and back. Returns the control connection
/// and the client-facing relay address.
async fn udp_roundtrip(port: SocketAddr, echo: SocketAddr) -> (TcpStream, SocketAddr) {
    let mut c = TcpStream::connect(port).await.unwrap();
    let any = TargetAddr::Ip((Ipv4Addr::UNSPECIFIED, 0).into());
    let TargetAddr::Ip(bnd) = socks::socks5_handshake(&mut c, socks::CMD_UDP_ASSOCIATE, &any, None).await.unwrap() else {
        panic!("BND.ADDR is a domain");
    };
    assert_eq!(bnd.ip(), port.ip(), "relay must be reachable on the listener's IP");
    let u = net::udp_bind(Ipv4Addr::LOCALHOST.into(), &OutboundOpts::default()).unwrap();
    let mut pkt = socks::udp_header(&TargetAddr::Ip(echo)).unwrap();
    pkt.extend(b"ping");
    u.send_to(&pkt, bnd).await.unwrap();
    let mut buf = [0u8; 1500];
    let (n, _) = tokio::time::timeout(T, u.recv_from(&mut buf)).await.unwrap().unwrap();
    assert_eq!(socks::parse_udp(&buf[..n]).unwrap(), (TargetAddr::Ip(echo), &b"ping"[..]));
    (c, bnd)
}

#[tokio::test]
async fn udp_associate_roundtrip() {
    let echo = udp_echo().await;
    let px = mock_socks5_udp(Ipv4Addr::LOCALHOST.into()).await;
    let port = local(vec![upstream(px, Protocol::Socks5, None)]).await;
    udp_roundtrip(port, echo).await;
}

#[tokio::test]
async fn udp_bnd_addr_zero_replaced_with_upstream_ip() {
    let echo = udp_echo().await;
    let px = mock_socks5_udp(Ipv4Addr::UNSPECIFIED.into()).await;
    let port = local(vec![upstream(px, Protocol::Socks5, None)]).await;
    udp_roundtrip(port, echo).await;
}

#[tokio::test]
async fn udp_assoc_closes_with_tcp() {
    let echo = udp_echo().await;
    let px = mock_socks5_udp(Ipv4Addr::LOCALHOST.into()).await;
    let port = local(vec![upstream(px, Protocol::Socks5, None)]).await;
    let (c, bnd) = udp_roundtrip(port, echo).await;
    drop(c);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let u = net::udp_bind(Ipv4Addr::LOCALHOST.into(), &OutboundOpts::default()).unwrap();
    let mut pkt = socks::udp_header(&TargetAddr::Ip(echo)).unwrap();
    pkt.extend(b"late");
    let _ = u.send_to(&pkt, bnd).await;
    let mut buf = [0u8; 1500];
    // Nothing comes back: a timeout, or (Windows) ConnectionReset from the closed port.
    let r = tokio::time::timeout(Duration::from_millis(500), u.recv_from(&mut buf)).await;
    assert!(!matches!(r, Ok(Ok(_))), "relay still forwarding after the TCP connection closed");
}

#[tokio::test]
async fn pool_udp_selects_socks5_members_only() {
    let echo = udp_echo().await;
    let http_px = mock_http_proxy(None, exit(6)).await;
    let s4 = mock_socks4(exit(6)).await;
    let s5 = mock_socks5_udp(Ipv4Addr::LOCALHOST.into()).await;
    // HTTP and SOCKS4 come first; the SOCKS5 member is scheme-less and found by probing.
    let port = local(vec![
        upstream(http_px, Protocol::Http, None),
        upstream(s4, Protocol::Socks4, None),
        upstream(s5, Protocol::Auto, None),
    ])
    .await;
    udp_roundtrip(port, echo).await;

    // No SOCKS5 member: reply 07 (command not supported).
    let port = local(vec![upstream(http_px, Protocol::Http, None), upstream(s4, Protocol::Auto, None)]).await;
    let mut c = TcpStream::connect(port).await.unwrap();
    let any = TargetAddr::Ip((Ipv4Addr::UNSPECIFIED, 0).into());
    let e = socks::socks5_handshake(&mut c, socks::CMD_UDP_ASSOCIATE, &any, None).await.unwrap_err();
    assert!(e.to_string().contains("(7)"), "{e}");
}

#[tokio::test]
async fn pool_udp_skips_dead_members() {
    let echo = udp_echo().await;
    let dead = closer().await;
    let live = mock_socks5_udp(Ipv4Addr::LOCALHOST.into()).await;
    let mut ups = vec![upstream(dead, Protocol::Socks5, None), upstream(live, Protocol::Socks5, None)];
    (ups[0].id, ups[1].id) = (1, 2);
    let ctx = Arc::new(Ctx::default());
    ctx.health.record(1, None, 1); // the first SOCKS5 member is Dead: UDP must not pick it
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap();
    let members = ups.into_iter().map(|u| Arc::new(Member::new(u))).collect();
    tokio::spawn(inbound::serve(l, Arc::new(Mutex::new(PoolState::fixed(members))), ctx));
    udp_roundtrip(port, echo).await;
}
