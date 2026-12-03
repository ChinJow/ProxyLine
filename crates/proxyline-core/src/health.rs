//! Upstream health. Active checks run every `health.interval_secs`, deduplicated by
//! `host:port:user` and protocol, at most 100 at once, through the `core::net` socket factory. Dial failures on
//! client connections count too (passive), as do their successes. `fail_threshold` consecutive
//! failures mark a member Dead (pools skip it); one success makes it Alive again.

use crate::config::{self, HealthMode, UpstreamId};
use crate::dial::{self, BoxIo};
use crate::inbound::{Ctx, Member, host_port};
use crate::net::OutboundOpts;
use crate::parse::Protocol;
use crate::probe;
use crate::proto::{TargetAddr, http};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    #[default]
    Unknown,
    Alive,
    Dead,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthState {
    pub status: Status,
    /// Of the last success: an active check, or a client dial through the upstream.
    pub latency_ms: Option<u64>,
    pub consecutive_failures: u32,
}

/// Health per upstream id.
#[derive(Debug, Default)]
pub struct Table(Mutex<HashMap<UpstreamId, HealthState>>);

impl Table {
    pub fn get(&self, id: UpstreamId) -> HealthState {
        crate::pool::lock(&self.0).get(&id).copied().unwrap_or_default()
    }

    pub fn is_dead(&self, id: UpstreamId) -> bool {
        self.get(id).status == Status::Dead
    }

    /// `Some(latency)` for a success, `None` for a failure (active or passive).
    pub fn record(&self, id: UpstreamId, result: Option<Duration>, fail_threshold: u32) {
        let mut t = crate::pool::lock(&self.0);
        let h = t.entry(id).or_default();
        match result {
            Some(d) => {
                *h = HealthState { status: Status::Alive, latency_ms: Some(d.as_millis() as u64), consecutive_failures: 0 }
            }
            None => {
                h.consecutive_failures += 1;
                if h.consecutive_failures >= fail_threshold.max(1) && h.status != Status::Dead {
                    h.status = Status::Dead;
                    let n = h.consecutive_failures;
                    tracing::warn!(upstream = id, "upstream marked dead after {n} consecutive failure{}", if n == 1 { "" } else { "s" });
                }
            }
        }
    }

    /// Drops a removed upstream's state (ids can be reused).
    pub fn forget(&self, id: UpstreamId) {
        crate::pool::lock(&self.0).remove(&id);
    }
}

/// One check through `m`: CONNECT `cfg.target` (handshake mode) or GET `cfg.url` (url mode).
/// Returns the latency, measured from the start of the TCP connect to the proxy.
pub async fn check(m: &Member, cfg: &config::Health, opts: &OutboundOpts) -> io::Result<Duration> {
    let bad = |msg| io::Error::new(io::ErrorKind::InvalidInput, msg);
    let start = Instant::now();
    let (target, get) = match cfg.mode {
        HealthMode::Handshake => (host_port(&cfg.target, 443).ok_or_else(|| bad("bad health.target"))?, None),
        HealthMode::Url => {
            let (tls, rest) = if let Some(r) = cfg.url.strip_prefix("https://") {
                (true, r)
            } else {
                (false, cfg.url.strip_prefix("http://").ok_or_else(|| bad("health.url must be http(s)://"))?)
            };
            let (hp, path) = rest.find('/').map_or((rest, "/"), |i| (&rest[..i], &rest[i..]));
            (host_port(hp, if tls { 443 } else { 80 }).ok_or_else(|| bad("bad health.url host"))?, Some((tls, hp, path)))
        }
    };
    let run = async {
        let p = probe::resolve(&m.proto, &m.up, &target, opts)
            .await
            .ok_or_else(|| io::Error::other("upstream protocol could not be detected"))?;
        let mut s = dial::connect(&m.up, p, &target, opts).await?;
        if let Some((tls, hp, path)) = get {
            if tls {
                let host = match &target {
                    TargetAddr::Domain(h, _) => h.clone(),
                    TargetAddr::Ip(a) => a.ip().to_string(),
                };
                s = dial::tls_wrap(s, &host, false).await?;
            }
            let req = format!("GET {path} HTTP/1.1\r\nHost: {hp}\r\nConnection: close\r\nUser-Agent: proxyline\r\n\r\n");
            s.write_all(req.as_bytes()).await?;
            status_ok(&mut s).await?;
        }
        io::Result::Ok(())
    };
    tokio::time::timeout(Duration::from_secs(cfg.timeout_secs.max(1)), run)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "health check timed out"))??;
    Ok(start.elapsed())
}

async fn status_ok(s: &mut BoxIo) -> io::Result<()> {
    let head = http::read_head(s).await?;
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut resp = httparse::Response::new(&mut headers);
    match resp.parse(&head) {
        Ok(httparse::Status::Complete(_)) if resp.code.is_some_and(|c| (200..400).contains(&c)) => Ok(()),
        _ => Err(io::Error::other("health URL did not answer 2xx/3xx")),
    }
}

/// host, port, user, protocol.
type Endpoint = (String, u16, Option<String>, Protocol);

/// One active round over every upstream in `ctx`, one check per `host:port:user` and protocol.
pub async fn round(ctx: &Ctx) {
    let (groups, cfg) = {
        let r = ctx.routes();
        // One check per distinct endpoint; the protocol is part of it (same host:port as HTTP and SOCKS5 can differ).
        let mut g: HashMap<Endpoint, Vec<Arc<Member>>> = HashMap::new();
        for m in r.members.values() {
            let s = &m.up.spec;
            g.entry((s.host.to_ascii_lowercase(), s.port, s.user.clone(), s.protocol)).or_default().push(m.clone());
        }
        (g, r.health.clone())
    };
    let sem = Arc::new(Semaphore::new(100));
    let mut set = JoinSet::new();
    for ms in groups.into_values() {
        let (sem, cfg, opts) = (sem.clone(), cfg.clone(), ctx.opts.clone());
        set.spawn(async move {
            let _permit = sem.acquire().await;
            let r = check(&ms[0], &cfg, &opts).await;
            if let Err(e) = &r {
                tracing::debug!(upstream = ms[0].up.id, "health check failed: {e}");
            }
            (ms.iter().map(|m| m.up.id).collect::<Vec<_>>(), r.ok())
        });
    }
    while let Some(r) = set.join_next().await {
        if let Ok((ids, r)) = r {
            for id in ids {
                ctx.health.record(id, r, cfg.fail_threshold);
            }
        }
    }
}

/// Test-only proxy: answers any first request head with `200`, writes `then`, closes. Counts
/// accepted connections.
#[cfg(test)]
pub(crate) async fn mock_proxy(then: &'static [u8]) -> (std::net::SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let n = Arc::new(AtomicUsize::new(0));
    let count = n.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            count.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                if http::read_head(&mut s).await.is_ok() {
                    let _ = s.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await;
                    let _ = s.write_all(then).await;
                    // Take a following request before closing: closing with unread bytes sends
                    // RST, and Windows then drops what the client hasn't read yet.
                    let mut sink = [0u8; 1024];
                    let _ = tokio::time::timeout(Duration::from_millis(200), tokio::io::AsyncReadExt::read(&mut s, &mut sink)).await;
                }
            });
        }
    });
    (addr, n)
}

/// A broken proxy: accepts and closes at once. (A closed port would do too, but Windows retries
/// a refused connect for ~2 s.)
#[cfg(test)]
async fn dead_addr() -> std::net::SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { while l.accept().await.is_ok() {} });
    addr
}

/// A ctx whose routes hold `addrs` as HTTP upstreams with ids 1.., plus `user`s.
#[cfg(test)]
fn ctx_with(ups: &[(std::net::SocketAddr, Option<&str>)], health: config::Health) -> Arc<Ctx> {
    use crate::config::Upstream;
    use crate::parse::{Protocol, UpstreamSpec};
    let ctx = Arc::new(Ctx::default());
    {
        let mut r = ctx.routes_mut();
        for (i, (a, user)) in ups.iter().enumerate() {
            let spec = UpstreamSpec {
                protocol: Protocol::Http,
                host: a.ip().to_string(),
                port: a.port(),
                user: user.map(str::to_owned),
                pass: None,
            };
            let id = i as UpstreamId + 1;
            r.members.insert(id, Arc::new(Member::new(Upstream { id, spec, ..Default::default() })));
        }
        r.health = health;
    }
    ctx
}

#[cfg(test)]
fn fast() -> config::Health {
    config::Health { target: "127.0.0.1:9".into(), timeout_secs: 5, ..Default::default() }
}

#[tokio::test]
async fn dedupe_by_host_port_user() {
    use std::sync::atomic::Ordering;
    let (px, n) = mock_proxy(b"").await;
    let ctx = ctx_with(&[(px, Some("a")), (px, Some("a")), (px, Some("b")), (px, None)], fast());
    round(&ctx).await;
    assert_eq!(n.load(Ordering::SeqCst), 3, "one check per host:port:user");
    for id in 1..=4 {
        let h = ctx.health.get(id);
        assert_eq!(h.status, Status::Alive);
        assert!(h.latency_ms.is_some());
    }
}

#[tokio::test]
async fn protocols_are_checked_apart() {
    use std::sync::atomic::Ordering;
    let (px, n) = mock_proxy(b"").await;
    let ctx = ctx_with(&[(px, None), (px, None)], fast());
    {
        let mut r = ctx.routes_mut();
        let mut up = r.members[&2].up.clone();
        up.spec.protocol = Protocol::Socks5;
        r.members.insert(2, Arc::new(Member::new(up)));
    }
    round(&ctx).await;
    assert_eq!(n.load(Ordering::SeqCst), 2, "same host:port, different protocol");
}

#[tokio::test]
async fn dead_after_3_consecutive_failures() {
    let ctx = ctx_with(&[(dead_addr().await, None)], fast());
    for i in 1..=3 {
        assert!(!ctx.health.is_dead(1), "dead after only {} failures", i - 1);
        round(&ctx).await;
        assert_eq!(ctx.health.get(1).consecutive_failures, i);
    }
    assert!(ctx.health.is_dead(1));
}

#[tokio::test]
async fn passive_failures_count() {
    use crate::pool::PoolState;
    let dead = dead_addr().await;
    let ctx = ctx_with(&[(dead, None)], fast());
    let m = ctx.routes().members[&1].clone();
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local = l.local_addr().unwrap();
    tokio::spawn(crate::inbound::serve(l, Arc::new(Mutex::new(PoolState::fixed(vec![m]))), ctx.clone()));
    // One client connection whose upstream dial fails: a passive failure.
    let mut c = crate::net::tcp_connect(local, &OutboundOpts::default()).await.unwrap();
    let code = http::connect(&mut c, &TargetAddr::Domain("example.com".into(), 80), None).await.unwrap();
    assert_eq!(code, 502);
    assert_eq!(ctx.health.get(1).consecutive_failures, 1);
    round(&ctx).await;
    round(&ctx).await;
    assert!(ctx.health.is_dead(1), "2 active + 1 passive = 3");
}

#[tokio::test]
async fn passive_success_marks_alive() {
    use crate::pool::PoolState;
    let (px, _) = mock_proxy(b"").await;
    let ctx = ctx_with(&[(px, None)], fast());
    ctx.health.record(1, None, 3);
    ctx.health.record(1, None, 3);
    let m = ctx.routes().members[&1].clone();
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local = l.local_addr().unwrap();
    tokio::spawn(crate::inbound::serve(l, Arc::new(Mutex::new(PoolState::fixed(vec![m]))), ctx.clone()));
    // One client connection through the upstream succeeds: Alive, failures reset, no active round.
    let mut c = crate::net::tcp_connect(local, &OutboundOpts::default()).await.unwrap();
    let code = http::connect(&mut c, &TargetAddr::Domain("example.com".into(), 80), None).await.unwrap();
    assert_eq!(code, 200);
    let h = ctx.health.get(1);
    assert_eq!((h.status, h.consecutive_failures), (Status::Alive, 0));
    assert!(h.latency_ms.is_some());
}

#[tokio::test]
async fn success_resets() {
    let t = Table::default();
    t.record(1, None, 3);
    t.record(1, None, 3);
    t.record(1, Some(Duration::from_millis(7)), 3);
    assert_eq!(t.get(1), HealthState { status: Status::Alive, latency_ms: Some(7), consecutive_failures: 0 });
    for _ in 0..3 {
        t.record(1, None, 3);
    }
    assert!(t.is_dead(1));
    // Through a real check: one success revives it.
    let (px, _) = mock_proxy(b"").await;
    let ctx = ctx_with(&[(px, None)], fast());
    for _ in 0..3 {
        ctx.health.record(1, None, 3);
    }
    round(&ctx).await;
    assert_eq!(ctx.health.get(1).status, Status::Alive);
}

#[tokio::test]
async fn url_mode_optional() {
    assert_eq!(config::Health::default().mode, HealthMode::Handshake);
    let url = config::Health { mode: HealthMode::Url, url: "http://example.com/generate_204".into(), ..fast() };
    // Handshake mode needs only the CONNECT reply; url mode also needs the GET's response.
    let (silent, _) = mock_proxy(b"").await;
    let (answers, _) = mock_proxy(b"HTTP/1.1 204 No Content\r\n\r\n").await;
    let ctx = ctx_with(&[(silent, None)], fast());
    round(&ctx).await;
    assert_eq!(ctx.health.get(1).status, Status::Alive);
    let ctx = ctx_with(&[(silent, None), (answers, None)], url);
    round(&ctx).await;
    assert_eq!(ctx.health.get(1).consecutive_failures, 1, "url mode must GET the URL");
    assert_eq!(ctx.health.get(2).status, Status::Alive);
}
