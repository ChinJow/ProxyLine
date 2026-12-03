//! OS capture wiring: core's router and `OwnPorts` as the capture [`Policy`], and a supervisor
//! that starts, stops and restarts `proxyline_capture` to follow the engine (`SetCapture`, rule
//! changes, engine start/stop). Captured connections go to `inbound::captured`, which routes them
//! (ProxyLine's own PID is forced Direct there, over the bypass `OutboundOpts`).

use proxyline_capture::{self as cap, CaptureConfig, Policy};
use proxyline_core::config::{CaptureMode, RuleMatch, Target};
use proxyline_core::engine::Engine;
use proxyline_core::inbound::{self, Ctx, Routes};
use proxyline_core::net::{OutboundOpts, Proto};
use proxyline_core::router::{self, Flow};
use std::io;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::task::{AbortHandle, JoinHandle};

pub const NOT_ELEVATED: &str = if cfg!(windows) {
    "capture needs Administrator rights: run `proxyline run --capture` from an elevated terminal (proxy-only mode needs none: drop --capture)"
} else {
    "capture needs root: run `sudo proxyline run --capture` (proxy-only mode needs none: drop --capture)"
};

/// `OutboundOpts` from `bypass_opts()`. The Linux mark needs CAP_NET_ADMIN, so it is set only
/// when elevated; the macOS `bind_if` is set by the supervisor while capture runs.
pub fn outbound_opts() -> OutboundOpts {
    let b = cap::bypass_opts();
    OutboundOpts { mark: b.mark.filter(|_| cap::is_elevated()), ..Default::default() }
}

/// Can this process run capture? Errors are user-facing ([`NOT_ELEVATED`]).
pub fn check() -> Result<(), String> {
    if !cap::is_elevated() {
        return Err(NOT_ELEVATED.into());
    }
    Ok(())
}

fn explain(e: io::Error) -> String {
    match e.kind() {
        io::ErrorKind::PermissionDenied => NOT_ELEVATED.into(),
        _ => format!("capture failed to start: {e}"),
    }
}

/// The capture backend's view of the engine's live rules and own ports.
pub struct EnginePolicy(pub Arc<Ctx>);

impl Policy for EnginePolicy {
    /// Exact for app/CIDR rules. The domain is unknown at SYN time, so in include mode any domain
    /// rule with a non-Direct target says yes. ProxyLine's own PID never (forced Direct).
    fn wants_capture(&self, pid: u32, exe: Option<&Path>, dst: IpAddr) -> bool {
        let own = std::process::id();
        if pid == own {
            return false;
        }
        let r = self.0.routes();
        let flow = Flow { pid: Some(pid), exe: exe.and_then(Path::to_str), dst, domain: None };
        router::route(&r.rules, &r.capture, &flow, own) != Target::Direct
            || (r.capture.mode == CaptureMode::Include
                && r.rules.iter().any(|r| matches!(r.matcher, RuleMatch::Domain(_)) && r.target != Target::Direct))
    }

    fn is_own_port(&self, port: u16) -> bool {
        self.0.opts.own_ports.read().unwrap_or_else(|e| e.into_inner()).contains(&(Proto::Tcp, port))
    }
}

/// Linux drops UDP/443 globally (nft can't match a PID), so only while something is proxied;
/// Windows/macOS scope the drop per PID through the policy.
fn quic_drop(r: &Routes) -> bool {
    let proxies = match r.capture.mode {
        CaptureMode::Include => r.rules.iter().any(|r| r.target != Target::Direct),
        CaptureMode::Exclude => r.capture.default_target != Target::Direct,
    };
    r.capture.block_quic && (proxies || !cfg!(target_os = "linux"))
}

/// Capture should be off (`None`) or on with this QUIC setting.
fn desired(e: &Engine) -> Option<bool> {
    // Engine lock first and released: `Engine::edit` nests the routes lock inside it.
    let running = e.running();
    let ctx = e.ctx();
    let r = ctx.routes();
    (running && r.capture.enabled).then(|| quic_drop(&r))
}

struct Live {
    quic: bool,
    _cap: cap::Capture,
    conns: AbortHandle,
}

impl Drop for Live {
    fn drop(&mut self) {
        self.conns.abort();
    }
}

/// macOS: own sockets pinned to the primary interface while capture runs (0 = unpinned).
fn set_bind_if(ctx: &Ctx, on: bool) {
    let i = if on { cap::bypass_opts().bind_if.unwrap_or(0) } else { 0 };
    ctx.opts.bind_if.store(i, Ordering::Relaxed);
}

async fn start(e: &Engine, port: u16, quic: bool) -> io::Result<Live> {
    let ctx = e.ctx();
    let policy = Arc::new(EnginePolicy(ctx.clone()));
    let (c, mut rx) = cap::start(CaptureConfig { redirect_port: port, policy, bypass_cidrs: vec![], block_quic: quic }).await?;
    set_bind_if(&ctx, true);
    tracing::info!(redirect_port = port, block_quic = quic, "capture started");
    let conns = tokio::spawn(async move {
        while let Some(c) = rx.recv().await {
            let ctx = ctx.clone();
            tokio::spawn(async move {
                let (dst, exe) = (c.orig_dst, c.exe.map(|p| p.to_string_lossy().into_owned()));
                if let Err(e) = inbound::captured(c.stream, dst, c.pid, exe, &ctx).await {
                    tracing::debug!("captured connection to {dst} failed: {e}");
                }
            });
        }
    });
    Ok(Live { quic, _cap: c, conns: conns.abort_handle() })
}

/// Retries `f` while it fails with `AddrInUse`, for about 1 s; other errors return at once.
async fn retry_in_use<T, F: Future<Output = io::Result<T>>>(mut f: impl FnMut() -> F) -> io::Result<T> {
    for _ in 0..10 {
        match f().await {
            Err(e) if e.kind() == io::ErrorKind::AddrInUse => tokio::time::sleep(Duration::from_millis(100)).await,
            r => return r,
        }
    }
    f().await
}

fn disable(e: &Engine) {
    let mut c = e.ctx().routes().capture.clone();
    c.enabled = false;
    let _ = e.set_capture(c);
}

async fn reconcile(e: &Engine, port: u16, live: &mut Option<Live>) {
    let want = desired(e);
    if live.as_ref().map(|l| l.quic) == want {
        return;
    }
    live.take();
    set_bind_if(&e.ctx(), false);
    let Some(quic) = want else {
        tracing::info!("capture stopped");
        return;
    };
    // A restart races the old listener's aborted tasks for the port.
    match retry_in_use(|| start(e, port, quic)).await {
        Ok(l) => *live = Some(l),
        Err(err) => {
            tracing::error!("{}", explain(err));
            disable(e);
        }
    }
}

/// Wires OS capture to `engine`: installs the `SetCapture` check (so enabling it unelevated
/// fails with [`NOT_ELEVATED`]), optionally turns capture on (`enable`, i.e.
/// `run --capture`), starts it now if wanted (an error only when `enable`; otherwise capture is
/// switched off with an error log), then follows the engine. Abort the task to stop capture.
pub async fn attach(engine: Arc<Engine>, redirect_port: u16, enable: bool) -> Result<JoinHandle<()>, String> {
    engine.set_capture_check(|c| if c.enabled { check() } else { Ok(()) });
    let mut changes = engine.subscribe();
    if enable {
        let mut c = engine.ctx().routes().capture.clone();
        c.enabled = true;
        engine.set_capture(c)?;
    }
    let mut live = None;
    if let Some(quic) = desired(&engine) {
        match start(&engine, redirect_port, quic).await {
            Ok(l) => live = Some(l),
            Err(e) if enable => return Err(explain(e)),
            Err(e) => {
                tracing::error!("{}", explain(e));
                disable(&engine);
            }
        }
    }
    Ok(tokio::spawn(async move {
        let mut refresh = tokio::time::interval(Duration::from_secs(5));
        loop {
            tokio::select! {
                r = changes.changed() => match r {
                    Ok(()) => reconcile(&engine, redirect_port, &mut live).await,
                    Err(_) => return,
                },
                // macOS re-resolves the primary interface (bypass_opts caches it for 5 s).
                _ = refresh.tick(), if cfg!(target_os = "macos") => set_bind_if(&engine.ctx(), live.is_some()),
            }
        }
    }))
}

#[cfg(test)]
fn policy(rules: Vec<proxyline_core::config::Rule>, capture: proxyline_core::config::Capture) -> EnginePolicy {
    let ctx = Arc::new(Ctx::default());
    *ctx.routes_mut() = Routes { rules, capture, ..Default::default() };
    EnginePolicy(ctx)
}

#[cfg(test)]
fn rule(m: RuleMatch, t: Target) -> proxyline_core::config::Rule {
    proxyline_core::config::Rule { matcher: m, target: t }
}

#[test]
fn wants_capture_when_domain_rule_exists() {
    let (exe, dst) = (Some(Path::new(r"C:\Apps\any.exe")), IpAddr::from([1, 1, 1, 1]));
    let p = policy(vec![rule(RuleMatch::Domain("*.example.com".into()), Target::Pool("p".into()))], Default::default());
    assert!(p.wants_capture(1234, exe, dst), "domain unknown at SYN time: must capture");
    assert!(p.wants_capture(1234, None, dst));
    let p = policy(vec![rule(RuleMatch::Domain("*.example.com".into()), Target::Direct)], Default::default());
    assert!(!p.wants_capture(1234, exe, dst), "a Direct-only domain rule proxies nothing");
    let p = policy(vec![rule(RuleMatch::App("game.exe".into()), Target::Pool("p".into()))], Default::default());
    assert!(p.wants_capture(1234, Some(Path::new(r"C:\Games\GAME.exe")), dst));
    assert!(!p.wants_capture(1234, exe, dst), "app rule for another exe");
    assert!(!policy(vec![], Default::default()).wants_capture(1234, exe, dst), "include mode, no rules");
}

#[test]
fn own_ports_honored() {
    let p = policy(vec![], Default::default());
    p.0.opts.own_ports.write().unwrap().extend([(Proto::Tcp, 40001), (Proto::Udp, 40002)]);
    assert!(p.is_own_port(40001));
    assert!(!p.is_own_port(40002), "a UDP own port is not a TCP one");
    assert!(!p.is_own_port(40003));
}

#[test]
fn own_pid_forced_direct() {
    use proxyline_core::config::Capture;
    let own = std::process::id();
    let dst = IpAddr::from([1, 1, 1, 1]);
    let exclude = Capture { mode: CaptureMode::Exclude, default_target: Target::Pool("p".into()), ..Default::default() };
    for (rules, cap) in [(vec![rule(RuleMatch::Any, Target::Pool("p".into()))], Capture::default()), (vec![], exclude)] {
        let p = policy(rules, cap);
        assert!(p.wants_capture(own.wrapping_add(1), None, dst), "{:?}: others are captured", p.0.routes().capture.mode);
        assert!(!p.wants_capture(own, None, dst), "own PID is never captured");
        // And if it is captured anyway (Linux/macOS capture every flow), routing sends it Direct.
        let r = p.0.routes();
        assert_eq!(router::route(&r.rules, &r.capture, &Flow { pid: Some(own), exe: None, dst, domain: None }, own), Target::Direct);
    }
}

#[test]
fn quic_drop_follows_rules() {
    let mut r = Routes::default();
    assert_eq!(quic_drop(&r), !cfg!(target_os = "linux"), "no non-Direct rule");
    r.rules = vec![rule(RuleMatch::Any, Target::Pool("p".into()))];
    assert!(quic_drop(&r));
    r.capture.block_quic = false;
    assert!(!quic_drop(&r));
}

#[tokio::test]
async fn restart_retries_busy_port_then_gives_up() {
    use std::time::Instant;
    // Port freed after 3 attempts (the old listener's tasks released it): the restart succeeds.
    let n = std::cell::Cell::new(0);
    let r = retry_in_use(|| {
        n.set(n.get() + 1);
        let k = n.get();
        async move { if k <= 3 { Err(io::ErrorKind::AddrInUse.into()) } else { Ok(k) } }
    })
    .await;
    assert_eq!(r.unwrap(), 4);
    // Other errors (not elevated, no driver) are not retried.
    n.set(0);
    let r: io::Result<()> = retry_in_use(|| {
        n.set(n.get() + 1);
        async { Err(io::ErrorKind::PermissionDenied.into()) }
    })
    .await;
    assert_eq!((r.unwrap_err().kind(), n.get()), (io::ErrorKind::PermissionDenied, 1));
    // Still busy after ~1 s: give up (capture is then disabled).
    let t0 = Instant::now();
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let r = retry_in_use(|| tokio::net::TcpListener::bind(("127.0.0.1", port))).await;
    assert_eq!(r.unwrap_err().kind(), io::ErrorKind::AddrInUse);
    assert!(t0.elapsed() >= Duration::from_millis(900), "{:?}", t0.elapsed());
}
