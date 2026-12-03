//! AC 6: every client connection opens its own upstream connection, through an engine 1:1 port.

mod common;

use common::*;
use proxyline_core::config::{Config, Upstream};
use proxyline_core::engine::Engine;
use proxyline_core::health::Status;
use proxyline_core::net::OutboundOpts;
use proxyline_core::parse::Protocol;
use proxyline_core::proto::{TargetAddr, http};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream};

/// A TCP pass-through to `to` that counts accepted connections.
async fn counting(to: SocketAddr, n: Arc<AtomicUsize>) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            n.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut up = TcpStream::connect(to).await.unwrap();
                let _ = copy_bidirectional(&mut s, &mut up).await;
            });
        }
    });
    addr
}

/// Engine with one upstream; returns the engine and its local port once the start-up health
/// round (one upstream connection, CONNECT to `echo`) is done.
async fn one_to_one(up: Upstream, echo: SocketAddr) -> (Engine, SocketAddr) {
    let mut cfg = Config::default();
    cfg.health.target = echo.to_string();
    let e = Engine::new(cfg, None, OutboundOpts::default());
    e.add_upstream(up);
    e.start();
    let t0 = std::time::Instant::now();
    while e.snapshot(u64::MAX).upstreams[0].health.status != Status::Alive {
        assert!(t0.elapsed() < Duration::from_secs(5), "start-up health round did not finish");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let row = &e.snapshot(0).upstreams[0];
    assert!(row.listening, "{:?}", row.error);
    (e, SocketAddr::from(([127, 0, 0, 1], row.local_port.unwrap())))
}

/// One client connection: CONNECT to `echo` through `port`, GET, return the exit IP.
async fn exit_via(port: SocketAddr, echo: SocketAddr) -> String {
    let mut s = TcpStream::connect(port).await.unwrap();
    assert_eq!(http::connect(&mut s, &TargetAddr::Ip(echo), None).await.unwrap(), 200);
    s.write_all(format!("GET / HTTP/1.1\r\nHost: {echo}\r\n\r\n").as_bytes()).await.unwrap();
    let mut out = String::new();
    tokio::time::timeout(Duration::from_secs(10), s.read_to_string(&mut out)).await.unwrap().unwrap();
    out.split_once("\r\n\r\n").unwrap().1.to_owned()
}

#[tokio::test]
async fn fresh_upstream_conn_per_client_connection() {
    let echo = ip_echo().await;
    let n = Arc::new(AtomicUsize::new(0));
    let px = counting(mock_http_proxy(None, exit(7)).await, n.clone()).await;
    let (_e, port) = one_to_one(upstream(px, Protocol::Http, None), echo).await;
    assert_eq!(n.load(Ordering::SeqCst), 1, "the start-up health check");
    for _ in 0..3 {
        assert_eq!(exit_via(port, echo).await, "127.0.0.7");
    }
    // Concurrent clients: none shares an upstream connection with another.
    let mut set = tokio::task::JoinSet::new();
    for _ in 0..4 {
        set.spawn(exit_via(port, echo));
    }
    assert!(set.join_all().await.iter().all(|x| x == "127.0.0.7"));
    assert_eq!(n.load(Ordering::SeqCst), 1 + 3 + 4);
}

#[tokio::test]
async fn consecutive_requests_get_different_exits() {
    let echo = ip_echo().await;
    let px = mock_backconnect(vec![exit(11), exit(12), exit(13)]).await;
    let (_e, port) = one_to_one(upstream(px, Protocol::Http, None), echo).await;
    let mut seen = Vec::new();
    for _ in 0..3 {
        seen.push(exit_via(port, echo).await);
    }
    // The start-up health check took exit 11.
    assert_eq!(seen, ["127.0.0.12", "127.0.0.13", "127.0.0.11"]);
}
