//! AC 8/9: rotating ports, each with its own pool and strategy; health marks Dead and pools skip.

mod common;

use common::*;
use proxyline_core::config::{Config, Pool, StickyKey, Strategy, UpstreamId};
use proxyline_core::engine::{Engine, EngineOp, Origin, Snapshot};
use proxyline_core::health::Status;
use proxyline_core::net::OutboundOpts;
use proxyline_core::parse::Protocol;
use proxyline_core::proto::{TargetAddr, http, socks};
use std::net::SocketAddr;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

fn pool(name: &str, members: Vec<UpstreamId>, strategy: Strategy) -> Pool {
    Pool {
        name: name.into(),
        members,
        strategy,
        sticky_key: StickyKey::Socks5Username,
        ttl_secs: 600,
        on_failure: false,
        listen_port: None,
    }
}

fn pool_port(s: &Snapshot, name: &str) -> u16 {
    let row = s.pools.iter().find(|p| p.pool.name == name).unwrap();
    assert!(row.listening, "{:?}", row.error);
    row.pool.listen_port.unwrap()
}

async fn get<S: AsyncRead + AsyncWrite + Unpin>(mut s: S, echo: SocketAddr) -> String {
    s.write_all(format!("GET / HTTP/1.1\r\nHost: {echo}\r\n\r\n").as_bytes()).await.unwrap();
    let mut out = String::new();
    tokio::time::timeout(Duration::from_secs(10), s.read_to_string(&mut out)).await.unwrap().unwrap();
    out.split_once("\r\n\r\n").unwrap().1.to_owned()
}

/// Exit IP of one new client connection through local `port` (HTTP CONNECT).
async fn exit_via(port: u16, echo: SocketAddr) -> String {
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    assert_eq!(http::connect(&mut s, &TargetAddr::Ip(echo), None).await.unwrap(), 200);
    get(s, echo).await
}

/// Same over SOCKS5 with `user` as the session tag.
async fn exit_as(port: u16, echo: SocketAddr, user: &str) -> String {
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    socks::socks5_handshake(&mut s, socks::CMD_CONNECT, &TargetAddr::Ip(echo), Some((user, "x"))).await.unwrap();
    get(s, echo).await
}

#[tokio::test]
async fn two_rotating_ports_independent_pools_and_strategies() {
    let echo = ip_echo().await;
    let e = Engine::new(Config::default(), None, OutboundOpts::default());
    let mut ids = Vec::new();
    for n in 21..=24 {
        ids.push(e.add_upstream(upstream(mock_http_proxy(None, exit(n)).await, Protocol::Http, None)));
    }
    e.upsert_pool(pool("rr", vec![ids[0], ids[1]], Strategy::RoundRobin)).unwrap();
    e.upsert_pool(pool("manual", vec![ids[2], ids[3]], Strategy::Manual)).unwrap();
    e.start();
    let s = e.snapshot(0);
    let (a, b) = (pool_port(&s, "rr"), pool_port(&s, "manual"));
    assert_ne!(a, b);
    assert!(s.upstreams.iter().all(|u| u.listening), "1:1 ports still serve alongside the pools");

    // Interleaved use: each port rotates by its own strategy only.
    let (mut seen_a, mut seen_b) = (Vec::new(), Vec::new());
    for _ in 0..2 {
        seen_a.push(exit_via(a, echo).await);
        seen_b.push(exit_via(b, echo).await);
        seen_a.push(exit_via(a, echo).await);
    }
    assert_eq!(seen_a, ["127.0.0.21", "127.0.0.22", "127.0.0.21", "127.0.0.22"]);
    assert_eq!(seen_b, ["127.0.0.23", "127.0.0.23"]);

    // Rotating one pool leaves the other alone.
    e.apply(EngineOp::Rotate { pool: "manual".into() }, Origin::Remote).unwrap();
    assert_eq!(exit_via(b, echo).await, "127.0.0.24");
    assert_eq!(exit_via(b, echo).await, "127.0.0.24");
    assert_eq!(exit_via(a, echo).await, "127.0.0.21");

    // Switch "rr" to sticky-by-SOCKS5-username in place: same port, session tags pin members.
    e.upsert_pool(pool("rr", vec![ids[0], ids[1]], Strategy::Sticky)).unwrap();
    assert_eq!(pool_port(&e.snapshot(0), "rr"), a);
    let s1 = exit_as(a, echo, "session-1").await;
    let s2 = exit_as(a, echo, "session-2").await;
    assert_ne!(s1, s2);
    for _ in 0..3 {
        assert_eq!(exit_as(a, echo, "session-1").await, s1);
        assert_eq!(exit_as(a, echo, "session-2").await, s2);
    }
}

#[tokio::test]
async fn health_marks_dead_and_pool_skips() {
    let echo = ip_echo().await;
    let mut cfg = Config::default();
    cfg.health.target = echo.to_string();
    cfg.health.timeout_secs = 5;
    let e = Engine::new(cfg, None, OutboundOpts::default());
    let dead = e.add_upstream(upstream(closer().await, Protocol::Http, None));
    let good = e.add_upstream(upstream(mock_http_proxy(None, exit(31)).await, Protocol::Http, None));
    e.upsert_pool(pool("p", vec![dead, good], Strategy::RoundRobin)).unwrap();
    // Rounds before `start`: its own immediate round would make the failure count racy.
    for _ in 0..3 {
        e.check_health().await;
    }
    let s = e.snapshot(0);
    let row = |id| s.upstreams.iter().find(|u| u.id == id).unwrap().health;
    assert_eq!((row(dead).status, row(dead).consecutive_failures), (Status::Dead, 3));
    assert_eq!(row(good).status, Status::Alive);
    assert!(row(good).latency_ms.is_some());
    e.start();
    // Round-robin would alternate onto the dead member; it is skipped instead.
    let port = pool_port(&e.snapshot(0), "p");
    for _ in 0..4 {
        assert_eq!(exit_via(port, echo).await, "127.0.0.31");
    }
}
