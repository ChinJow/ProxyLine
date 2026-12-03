//! AC 7: 1,000 upstreams on 1,000 local ports (1:1), plus the per-port error path.

mod common;

use common::*;
use proxyline_core::config::{Config, Upstream};
use proxyline_core::engine::Engine;
use proxyline_core::net::OutboundOpts;
use proxyline_core::parse::Protocol;
use proxyline_core::proto::{TargetAddr, http, socks};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;

const N: usize = 1000;
const AUTH: Auth = Some(("user", "pass"));

/// A distinct exit identity per upstream (all of 127.0.0.0/8 is loopback).
fn exit_ip(i: usize) -> IpAddr {
    Ipv4Addr::new(127, 1 + (i / 250) as u8, 0, 1 + (i % 250) as u8).into()
}

/// Mock upstream `i` and its import line. The five formats cycle; four of them are scheme-less
/// (probed), the scheme form cycles http/socks5/socks5h/socks4/socks4a.
async fn mock_line(i: usize) -> String {
    let (fmt, v, ex) = (i % 5, i / 5, exit_ip(i));
    if fmt == 4 {
        let scheme = ["http", "socks5", "socks5h", "socks4", "socks4a"][v % 5];
        let a = match scheme {
            "http" => mock_http_proxy(AUTH, ex).await,
            "socks5" | "socks5h" => mock_socks5_min(AUTH, ex).await,
            _ => mock_socks4(ex).await,
        };
        return format!("{scheme}://user:pass@{}:{}", a.ip(), a.port());
    }
    let auth = if fmt == 0 { None } else { AUTH };
    let a = match v % 3 {
        0 => mock_http_proxy(auth, ex).await,
        1 => mock_socks5_min(auth, ex).await,
        _ if fmt == 0 => mock_socks4(ex).await,
        _ => mock_http_proxy(auth, ex).await,
    };
    let (ip, port) = (a.ip(), a.port());
    match fmt {
        0 => format!("{ip}:{port}"),
        1 => format!("{ip}:{port}:user:pass"),
        2 => format!("user:pass@{ip}:{port}"),
        _ => format!("user:pass:{ip}:{port}"),
    }
}

/// One request through local `port`; client protocol cycles CONNECT / SOCKS5 / absolute form.
async fn exit_via(i: usize, port: u16, echo: SocketAddr) -> std::io::Result<String> {
    let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await?;
    let target = TargetAddr::Ip(echo);
    let uri = match i % 3 {
        0 => {
            http::connect(&mut s, &target, None).await?;
            "/".to_owned()
        }
        1 => {
            socks::socks5_handshake(&mut s, socks::CMD_CONNECT, &target, None).await?;
            "/".to_owned()
        }
        _ => format!("http://{echo}/"),
    };
    s.write_all(format!("GET {uri} HTTP/1.1\r\nHost: {echo}\r\n\r\n").as_bytes()).await?;
    let mut out = String::new();
    s.read_to_string(&mut out).await?;
    Ok(out.split_once("\r\n\r\n").map_or(out.clone(), |(_, b)| b.to_owned()))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scale_1000_ports() {
    let echo = ip_echo().await;
    let mut text = String::new();
    for i in 0..N {
        text.push_str(&mock_line(i).await);
        text.push('\n');
    }

    let t = Instant::now();
    let engine = Engine::new(Config::default(), None, OutboundOpts::default());
    let (ids, errors) = engine.import(&text);
    assert!(errors.is_empty(), "{errors:?}");
    assert_eq!(ids.len(), N);
    engine.start();
    let snap = engine.snapshot(0);
    let elapsed = t.elapsed();
    assert!(snap.upstreams.iter().all(|r| r.listening && r.error.is_none()), "some ports are not listening");
    assert!(elapsed < Duration::from_secs(5), "1,000 ports took {elapsed:?}");
    let ports: Vec<u16> = snap.upstreams.iter().map(|r| r.local_port.unwrap()).collect();
    let mut uniq = ports.clone();
    uniq.sort_unstable();
    uniq.dedup();
    assert_eq!(uniq.len(), N);

    // 1,000 requests at concurrency 64; each local port reaches its own upstream's exit.
    let sem = Arc::new(Semaphore::new(64));
    let mut set = tokio::task::JoinSet::new();
    for (i, port) in ports.into_iter().enumerate() {
        let sem = sem.clone();
        set.spawn(async move {
            let _permit = sem.acquire().await.unwrap();
            let got = tokio::time::timeout(Duration::from_secs(20), exit_via(i, port, echo)).await;
            (i, got.map_err(|_| std::io::Error::other("timed out")).and_then(|r| r))
        });
    }
    let mut bad = Vec::new();
    while let Some(r) = set.join_next().await {
        let (i, got) = r.unwrap();
        match got {
            Ok(ip) if ip == exit_ip(i).to_string() => {}
            other => bad.push(format!("#{i}: {other:?}")),
        }
    }
    assert!(bad.is_empty(), "{} wrong exits, first: {:?}", bad.len(), &bad[..bad.len().min(5)]);
}

#[tokio::test]
async fn busy_port_is_a_per_upstream_error() {
    // A port held by someone else stands in for any unbindable port (in use, or excluded).
    let busy = [(); 2].map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap());
    let [p, q] = busy.each_ref().map(|l| l.local_addr().unwrap().port());
    let px = mock_http_proxy(None, exit(1)).await;
    let mut cfg = Config { port_range: (q, q.saturating_add(50)), ..Default::default() };
    let pinned = Upstream { id: 1, local_port: Some(p), ..upstream(px, Protocol::Http, None) };
    cfg.upstreams = vec![pinned, Upstream { id: 2, ..upstream(px, Protocol::Http, None) }];
    let engine = Engine::new(cfg, None, OutboundOpts::default());
    engine.start();
    let rows = engine.snapshot(0).upstreams;
    // The pinned port fails on its own row only.
    assert!(!rows[0].listening && rows[0].error.is_some());
    // The auto-assigned one skips the unbindable first port of the range.
    assert!(rows[1].listening && rows[1].error.is_none(), "{:?}", rows[1].error);
    assert!(rows[1].local_port.is_some_and(|x| x > q), "{:?}", rows[1].local_port);
}
