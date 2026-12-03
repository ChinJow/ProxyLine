//! Control plane (Decision 2). One engine per user serves `127.0.0.1:0`; its port and a random
//! token live in owner-only `control.json` next to the config. Each connection carries one JSON
//! line `{"token": "..", "req": ..}` and gets one JSON line back, `{"Ok": Resp}` or
//! `{"Err": "reason"}`. Frontends drive an engine through [`Backend`]: `Local` when they embed it,
//! `Remote` when they attach to a running one (e.g. an elevated `proxyline run --capture`).

use crate::config::write_owner_only;
use crate::engine::{Engine, EngineOp, OpResult, Origin, Snapshot};
use crate::net::{self, OutboundOpts};
use crate::pool::lock;
use serde::{Deserialize, Serialize};
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Once};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};
use tokio::task::AbortHandle;

/// File name inside the config dir.
pub const FILE: &str = "control.json";
/// How often a stopped/disconnected frontend re-probes `control.json` (see [`resume`]).
pub const REPROBE: Duration = Duration::from_secs(1);
const TIMEOUT: Duration = Duration::from_secs(5);
/// Loopback connect; Windows retries a refused SYN for ~2 s, a live engine accepts at once.
const CONNECT_TIMEOUT: Duration = Duration::from_millis(300);
/// Upper bound of one request line (an `Import` of thousands of lines fits easily).
const MAX_LINE: u64 = 16 << 20;
/// Bytes read before the token is checked. Longer lines must start with the token field.
const PRE_AUTH: usize = 64 << 10;
/// Concurrent control connections; more are closed at once.
const MAX_CONNS: usize = 32;
/// Served `(control.json, token)` pairs the panic hook removes (one hook for every `serve`).
static LIVE: Mutex<Vec<(PathBuf, String)>> = Mutex::new(Vec::new());
static HOOK: Once = Once::new();

#[derive(Serialize, Deserialize)]
struct ControlFile {
    port: u16,
    token: String,
    pid: u32,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Req {
    Ping,
    /// `log_cursor`: the last log sequence number the caller has (`u64::MAX` for no logs).
    Snapshot { log_cursor: u64 },
    Op(EngineOp),
    Stop,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Resp {
    Pong { pid: u32 },
    Snapshot(Box<Snapshot>),
    Op(OpResult),
    Stopped,
}

#[derive(Serialize, Deserialize)]
struct Msg {
    token: String,
    req: Req,
}

/// A served engine. Dropping it stops serving and deletes `control.json` (if it is still ours).
pub struct Server {
    path: PathBuf,
    token: String,
    addr: SocketAddr,
    task: AbortHandle,
    stopped: watch::Receiver<bool>,
}

impl Server {
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Resolves once a client sent `Stop`; by then the engine is stopped and `control.json` gone.
    pub async fn stopped(&self) {
        let _ = self.stopped.clone().wait_for(|s| *s).await;
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
        lock(&LIVE).retain(|(_, t)| *t != self.token);
        remove_if_ours(&self.path, &self.token);
    }
}

/// Serves `engine` and writes `<dir>/control.json`. Fails with `AlreadyExists` while another
/// engine answers there (single instance per config dir); a stale file is replaced. The file is
/// also deleted on `Stop`, on drop and by a panic hook.
// ponytail: two engines starting in the same instant can both pass the check; a lock file would close that.
pub async fn serve(engine: Arc<Engine>, dir: &Path) -> io::Result<Server> {
    if let Ok(c) = ControlClient::open(dir)
        && let Ok(pid) = c.ping().await
    {
        let msg = format!("another ProxyLine engine is already running (pid {pid})");
        return Err(io::Error::new(io::ErrorKind::AlreadyExists, msg));
    }
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = l.local_addr()?;
    let token: String = rand::random::<[u8; 16]>().iter().map(|b| format!("{b:02x}")).collect();
    let path = dir.join(FILE);
    let file = ControlFile { port: addr.port(), token: token.clone(), pid: std::process::id() };
    write_owner_only(&path, &serde_json::to_vec(&file)?)?;
    lock(&LIVE).push((path.clone(), token.clone()));
    HOOK.call_once(|| {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            // try_lock: a panic while LIVE is held must not deadlock the hook.
            if let Ok(live) = LIVE.try_lock() {
                live.iter().for_each(|(p, t)| remove_if_ours(p, t));
            }
            prev(info);
        }));
    });
    let (tx, stopped) = watch::channel(false);
    let task = tokio::spawn(accept(l, engine, token.clone(), path.clone(), Arc::new(tx))).abort_handle();
    Ok(Server { path, token, addr, task, stopped })
}

async fn accept(l: TcpListener, engine: Arc<Engine>, token: String, path: PathBuf, tx: Arc<watch::Sender<bool>>) {
    let mut rx = tx.subscribe();
    let slots = Arc::new(Semaphore::new(MAX_CONNS));
    loop {
        tokio::select! {
            r = l.accept() => match r {
                Ok((s, _)) => {
                    let Ok(slot) = slots.clone().try_acquire_owned() else {
                        tracing::debug!("control connection refused: {MAX_CONNS} already open");
                        continue;
                    };
                    let (e, t, p, tx) = (engine.clone(), token.clone(), path.clone(), tx.clone());
                    tokio::spawn(async move {
                        if let Err(e) = handle(s, &e, &t, &p, &tx).await {
                            tracing::debug!("control connection failed: {e}");
                        }
                        drop(slot);
                    });
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
            },
            _ = rx.changed() => return, // only ever set to true (Stop)
        }
    }
}

/// Reads one request line within [`TIMEOUT`]. Only [`PRE_AUTH`] bytes are read unless they start
/// with this engine's token (`Msg` serializes `token` first); `None` = refused before parsing.
async fn read_request(s: &mut TcpStream, token: &str) -> io::Result<Option<Vec<u8>>> {
    let read = async {
        let mut r = BufReader::new(s);
        let mut line = Vec::new();
        (&mut r).take(PRE_AUTH as u64).read_until(b'\n', &mut line).await?;
        if line.len() == PRE_AUTH && !line.ends_with(b"\n") {
            let prefix = format!("{{\"token\":\"{token}\"");
            let head = line.get(..prefix.len()).and_then(|h| std::str::from_utf8(h).ok());
            if !head.is_some_and(|h| same(h, &prefix)) {
                return Ok(None);
            }
            r.take(MAX_LINE - PRE_AUTH as u64).read_until(b'\n', &mut line).await?;
        }
        Ok(Some(line))
    };
    tokio::time::timeout(TIMEOUT, read).await.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "control request timed out"))?
}

async fn handle(mut s: TcpStream, engine: &Engine, token: &str, path: &Path, tx: &watch::Sender<bool>) -> io::Result<()> {
    let line = read_request(&mut s, token).await?;
    let resp = match line.as_deref().map(serde_json::from_slice::<Msg>) {
        None => Err("bad token".to_owned()),
        Some(Ok(m)) if !same(&m.token, token) => Err("bad token".to_owned()),
        Some(Ok(m)) => match m.req {
            Req::Ping => Ok(Resp::Pong { pid: std::process::id() }),
            Req::Snapshot { log_cursor } => Ok(Resp::Snapshot(Box::new(engine.snapshot(log_cursor)))),
            Req::Op(op) => engine.apply(op, Origin::Remote).map(Resp::Op),
            Req::Stop => {
                engine.stop();
                remove_if_ours(path, token);
                Ok(Resp::Stopped)
            }
        },
        Some(Err(_)) => Err("bad request".to_owned()),
    };
    let mut out = serde_json::to_vec(&resp)?;
    out.push(b'\n');
    s.write_all(&out).await?;
    if resp == Ok(Resp::Stopped) {
        tx.send_replace(true);
    }
    Ok(())
}

/// Constant-time token comparison.
fn same(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn read_file(path: &Path) -> io::Result<ControlFile> {
    Ok(serde_json::from_slice(&std::fs::read(path)?)?)
}

fn remove_if_ours(path: &Path, token: &str) {
    if read_file(path).is_ok_and(|f| f.token == token) {
        let _ = std::fs::remove_file(path);
    }
}

/// Deletes `<dir>/control.json` when the process that wrote it is gone; returns its pid.
pub fn remove_stale(dir: &Path) -> Option<u32> {
    let path = dir.join(FILE);
    let f = read_file(&path).ok().filter(|f| !pid_alive(f.pid))?;
    remove_if_ours(&path, &f.token);
    Some(f.pid)
}

#[cfg(windows)]
fn pid_alive(pid: u32) -> bool {
    use windows::Win32::Foundation::{CloseHandle, ERROR_ACCESS_DENIED, STILL_ACTIVE};
    use windows::Win32::System::Threading::{GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
    // SAFETY: query-only calls on a handle we close.
    unsafe {
        match OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) {
            Ok(h) => {
                let mut code = 0;
                let alive = GetExitCodeProcess(h, &mut code).is_err() || code == STILL_ACTIVE.0 as u32;
                let _ = CloseHandle(h);
                alive
            }
            // Exists but not ours to query (e.g. another user's engine).
            Err(e) => e.code() == ERROR_ACCESS_DENIED.to_hresult(),
        }
    }
}

#[cfg(unix)]
fn pid_alive(pid: u32) -> bool {
    let Ok(pid) = libc::pid_t::try_from(pid) else { return false };
    // SAFETY: signal 0 only checks that the process exists.
    pid > 0 && (unsafe { libc::kill(pid, 0) } == 0 || io::Error::last_os_error().raw_os_error() == Some(libc::EPERM))
}

/// Talks to the engine named by a `control.json`. One connection per call.
#[derive(Clone, Debug)]
pub struct ControlClient {
    addr: SocketAddr,
    token: String,
}

impl ControlClient {
    /// Reads `<dir>/control.json` without contacting the engine. A file whose pid is gone is
    /// stale (`NotFound`), so nobody waits on a connect to a dead port.
    pub fn open(dir: &Path) -> io::Result<Self> {
        let f = read_file(&dir.join(FILE))?;
        if !pid_alive(f.pid) {
            return Err(io::Error::new(io::ErrorKind::NotFound, format!("stale {FILE}: pid {} is not running", f.pid)));
        }
        Ok(Self { addr: (Ipv4Addr::LOCALHOST, f.port).into(), token: f.token })
    }

    /// [`open`](Self::open) + [`ping`](Self::ping): Ok only while an engine answers.
    pub async fn connect(dir: &Path) -> io::Result<Self> {
        let c = Self::open(dir)?;
        c.ping().await?;
        Ok(c)
    }

    /// The engine's process id.
    pub async fn ping(&self) -> io::Result<u32> {
        match self.call(Req::Ping).await? {
            Ok(Resp::Pong { pid }) => Ok(pid),
            Ok(r) => Err(io::Error::other(format!("unexpected reply {r:?}"))),
            Err(e) => Err(io::Error::new(io::ErrorKind::PermissionDenied, e)),
        }
    }

    /// Transport errors are `io`; the engine's own refusals are the inner `Err`.
    pub async fn call(&self, req: Req) -> io::Result<Result<Resp, String>> {
        let call = async {
            let mut s = tokio::time::timeout(CONNECT_TIMEOUT, net::tcp_connect(self.addr, &OutboundOpts::default()))
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "control endpoint did not accept"))??;
            let mut msg = serde_json::to_vec(&Msg { token: self.token.clone(), req })?;
            msg.push(b'\n');
            s.write_all(&msg).await?;
            let mut line = String::new();
            BufReader::new(&mut s).read_line(&mut line).await?;
            Ok(serde_json::from_str(&line)?)
        };
        tokio::time::timeout(TIMEOUT, call)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "control endpoint did not answer"))?
    }

    async fn req(&self, req: Req) -> Result<Resp, String> {
        self.call(req).await.map_err(|e| e.to_string())?
    }
}

/// How a frontend reaches its engine; both arms behave the same (`EngineOp` + `Snapshot`).
pub enum Backend {
    /// Embedded. The frontend also serves it ([`serve`]) so the CLI and other frontends can attach.
    Local(Arc<Engine>),
    /// Attached through `control.json` (ops arrive as `Origin::Remote`).
    Remote(ControlClient),
}

impl Backend {
    pub async fn apply(&self, op: EngineOp) -> Result<OpResult, String> {
        match self {
            Self::Local(e) => e.apply(op, Origin::Local),
            Self::Remote(c) => match c.req(Req::Op(op)).await? {
                Resp::Op(r) => Ok(r),
                r => Err(format!("unexpected reply {r:?}")),
            },
        }
    }

    pub async fn snapshot(&self, log_cursor: u64) -> Result<Snapshot, String> {
        match self {
            Self::Local(e) => Ok(e.snapshot(log_cursor)),
            Self::Remote(c) => match c.req(Req::Snapshot { log_cursor }).await? {
                Resp::Snapshot(s) => Ok(*s),
                r => Err(format!("unexpected reply {r:?}")),
            },
        }
    }

    /// Stops listeners (and, through the capture supervisor, capture). `Local`: the frontend
    /// stays open and drops its [`Server`], which deletes `control.json`. `Remote`: the engine
    /// does that itself; a headless `run` then exits.
    pub async fn stop(&self) -> Result<(), String> {
        match self {
            Self::Local(e) => {
                e.stop();
                Ok(())
            }
            Self::Remote(c) => match c.req(Req::Stop).await? {
                Resp::Stopped => Ok(()),
                r => Err(format!("unexpected reply {r:?}")),
            },
        }
    }
}

/// What a stopped or disconnected frontend does next.
#[derive(Debug, PartialEq, Eq)]
pub enum Resume<T> {
    Attach(T),
    StartLocal,
    Wait,
}

/// One step of the Stopped/Disconnected state. Call it every [`REPROBE`] with
/// `user_start = false`, and once with `true` when the user presses Start (TUI: `s`). A running
/// engine always wins (auto-attach); a Local engine starts only on that explicit request, and
/// only after this re-probe found nothing, so it can't race a newly started elevated engine.
/// `probe` is typically `async { ControlClient::connect(&dir).await.ok() }`.
pub async fn resume<T>(probe: impl Future<Output = Option<T>>, user_start: bool) -> Resume<T> {
    match probe.await {
        Some(c) => Resume::Attach(c),
        None if user_start => Resume::StartLocal,
        None => Resume::Wait,
    }
}

#[cfg(test)]
fn tmp_dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("proxyline-control-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

#[tokio::test]
async fn remote_backend_snapshot_and_op_match_local() {
    use crate::config::{Config, Pool, StickyKey, Strategy};
    let dir = tmp_dir("match");
    let e = Arc::new(Engine::new(Config::default(), None, OutboundOpts::default()));
    let srv = serve(e.clone(), &dir).await.unwrap();
    let local = Backend::Local(e.clone());
    let remote = Backend::Remote(ControlClient::connect(&dir).await.unwrap());

    let r = remote.apply(EngineOp::Import { text: "1.2.3.4:1:u:pw\nbad line\n5.6.7.8:2".into() }).await.unwrap();
    assert!(matches!(r, OpResult::Added { ref ids, ref errors } if *ids == [1, 2] && errors.len() == 1), "{r:?}");
    let r = local.apply(EngineOp::Import { text: "9.9.9.9:3".into() }).await.unwrap();
    assert_eq!(r, OpResult::Added { ids: vec![3], errors: vec![] });
    let pool = Pool {
        name: "p".into(),
        members: vec![1, 2, 3],
        strategy: Strategy::Manual,
        sticky_key: StickyKey::ClientAddr,
        ttl_secs: 60,
        on_failure: false,
        listen_port: None,
    };
    remote.apply(EngineOp::UpsertPool { pool }).await.unwrap();
    remote.apply(EngineOp::Rotate { pool: "p".into() }).await.unwrap();
    let nope = EngineOp::Rotate { pool: "nope".into() };
    assert_eq!(remote.apply(nope.clone()).await, local.apply(nope).await, "same refusal text");
    let lan = EngineOp::SetBindAddr { addr: "0.0.0.0".parse().unwrap() };
    assert!(remote.apply(lan).await.unwrap_err().contains("change bind_addr locally"), "remote ops are Origin::Remote");

    let (a, b) = (local.snapshot(u64::MAX).await.unwrap(), remote.snapshot(u64::MAX).await.unwrap());
    assert_eq!(a, b);
    assert_eq!((a.upstreams.len(), a.pools[0].current), (3, Some(2)));
    assert!(serde_json::to_string(&b).is_ok_and(|s| !s.contains("pw\"")), "snapshot never carries passwords");

    remote.stop().await.unwrap();
    srv.stopped().await;
    assert!(!e.running());
    assert!(!dir.join(FILE).exists());
    assert!(ControlClient::connect(&dir).await.is_err());
    drop(srv);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn bad_token_rejected() {
    use crate::config::Config;
    let dir = tmp_dir("token");
    let e = Arc::new(Engine::new(Config::default(), None, OutboundOpts::default()));
    let srv = serve(e.clone(), &dir).await.unwrap();
    let bad = ControlClient { addr: srv.addr(), token: "0".repeat(32) };
    let import = Req::Op(EngineOp::Import { text: "1.2.3.4:1".into() });
    assert_eq!(bad.call(import.clone()).await.unwrap(), Err("bad token".into()));
    assert_eq!(bad.call(Req::Stop).await.unwrap(), Err("bad token".into()));
    assert!(bad.ping().await.is_err());
    assert!(e.snapshot(u64::MAX).upstreams.is_empty(), "nothing applied");
    // Garbage is refused too.
    let mut s = net::tcp_connect(srv.addr(), &OutboundOpts::default()).await.unwrap();
    s.write_all(b"{\"req\":\"stop\"}\n").await.unwrap();
    let mut line = String::new();
    BufReader::new(&mut s).read_line(&mut line).await.unwrap();
    assert_eq!(line.trim(), r#"{"Err":"bad request"}"#);
    // The real token still works, and the engine kept serving.
    let good = ControlClient::open(&dir).unwrap();
    assert!(matches!(good.call(import).await.unwrap(), Ok(Resp::Op(_))));
    drop(srv);
    assert!(!dir.join(FILE).exists(), "drop deletes control.json");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn stopped_state_auto_attaches_never_auto_starts() {
    use std::cell::Cell;
    // Fake prober with its own clock: the engine shows up on the 6th re-probe.
    let ticks = Cell::new(0u32);
    let probe = || {
        ticks.set(ticks.get() + 1);
        let up = ticks.get() > 5;
        async move { up.then_some("engine") }
    };
    for _ in 0..5 {
        assert_eq!(resume(probe(), false).await, Resume::Wait, "never auto-starts a Local engine");
    }
    assert_eq!(resume(probe(), false).await, Resume::Attach("engine"));
    // Start pressed: the re-probe runs first, so a running engine still wins.
    assert_eq!(resume(probe(), true).await, Resume::Attach("engine"));
    assert_eq!(resume(async { None::<()> }, true).await, Resume::StartLocal);
}

#[tokio::test]
async fn oversized_or_slow_pre_auth_request_rejected() {
    use crate::config::Config;
    let dir = tmp_dir("preauth");
    let e = Arc::new(Engine::new(Config::default(), None, OutboundOpts::default()));
    let srv = serve(e.clone(), &dir).await.unwrap();
    let reply = async |s: &mut TcpStream| {
        let mut line = String::new();
        tokio::time::timeout(TIMEOUT * 2, BufReader::new(s).read_line(&mut line)).await.unwrap().map(|_| line)
    };
    // 1 MiB without a newline and without the token in front: refused after PRE_AUTH bytes.
    let mut s = TcpStream::connect(srv.addr()).await.unwrap();
    let junk = vec![b'x'; 1 << 20];
    let _ = s.write_all(&junk).await; // the engine stops reading early; a reset here is fine
    assert!(reply(&mut s).await.map_or(true, |l| l.trim() == r#"{"Err":"bad token"}"#));
    // A long request with a wrong token in front is refused the same way.
    let bad = format!("{{\"token\":\"{}\",\"req\":{{\"op\":{{\"import\":{{\"text\":\"{}\"}}}}}}}}\n", "0".repeat(32), "x".repeat(PRE_AUTH));
    let mut s = TcpStream::connect(srv.addr()).await.unwrap();
    let _ = s.write_all(bad.as_bytes()).await;
    assert!(reply(&mut s).await.map_or(true, |l| l.trim() == r#"{"Err":"bad token"}"#));
    assert!(e.snapshot(u64::MAX).upstreams.is_empty(), "nothing applied");
    // A client that never finishes its line is dropped after TIMEOUT.
    let mut s = TcpStream::connect(srv.addr()).await.unwrap();
    s.write_all(b"{\"token\":").await.unwrap();
    let t0 = std::time::Instant::now();
    let r = reply(&mut s).await;
    assert!(r.as_ref().map_or(true, |l| l.is_empty()), "no reply to a partial line: {r:?}");
    assert!(t0.elapsed() < TIMEOUT * 2);
    // A long request carrying the right token still goes through (Import > PRE_AUTH bytes).
    let text: String = (1..=6000).map(|i| format!("10.0.{}.{}:{}\n", i / 250, i % 250, 1000 + i)).collect();
    assert!(text.len() > PRE_AUTH);
    let good = ControlClient::open(&dir).unwrap();
    let r = good.call(Req::Op(EngineOp::Import { text })).await.unwrap();
    assert!(matches!(r, Ok(Resp::Op(OpResult::Added { ref ids, .. })) if ids.len() == 6000), "{r:?}");
    drop(srv);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn stale_control_file_detected_fast() {
    let dir = tmp_dir("stale");
    std::fs::create_dir_all(&dir).unwrap();
    let closed = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap().local_addr().unwrap().port();
    let mut child = if cfg!(windows) { std::process::Command::new("cmd").args(["/C", "exit"]).spawn() } else { std::process::Command::new("true").spawn() }.unwrap();
    let dead = child.id();
    child.wait().unwrap();
    let write = |pid| std::fs::write(dir.join(FILE), serde_json::to_vec(&ControlFile { port: closed, token: "t".into(), pid }).unwrap()).unwrap();
    write(dead);
    let t0 = std::time::Instant::now();
    assert_eq!(ControlClient::connect(&dir).await.unwrap_err().kind(), io::ErrorKind::NotFound);
    assert!(t0.elapsed() < Duration::from_millis(500), "dead pid: {:?}", t0.elapsed());
    assert_eq!(remove_stale(&dir), Some(dead));
    assert!(!dir.join(FILE).exists());
    // A live pid (ours) on a closed port: the connect timeout bounds the wait instead.
    write(std::process::id());
    let t0 = std::time::Instant::now();
    assert!(ControlClient::connect(&dir).await.is_err());
    assert!(t0.elapsed() < Duration::from_secs(1), "live pid, closed port: {:?}", t0.elapsed());
    assert_eq!(remove_stale(&dir), None, "a live engine's file is never removed");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn panic_hook_installed_once() {
    use crate::config::Config;
    let e = Arc::new(Engine::new(Config::default(), None, OutboundOpts::default()));
    let (a, b) = (tmp_dir("hook-a"), tmp_dir("hook-b"));
    let ours = |d: &Path| lock(&LIVE).iter().filter(|(p, _)| p.starts_with(d)).count();
    for _ in 0..3 {
        let (x, y) = (serve(e.clone(), &a).await.unwrap(), serve(e.clone(), &b).await.unwrap());
        assert!(HOOK.is_completed());
        assert_eq!((ours(&a), ours(&b)), (1, 1), "each live server registered once");
        drop(x);
        assert_eq!((ours(&a), ours(&b)), (0, 1));
        drop(y);
    }
    assert_eq!((ours(&a), ours(&b)), (0, 0), "Start/Stop cycles leave nothing behind");
    let _ = (std::fs::remove_dir_all(&a), std::fs::remove_dir_all(&b));
}
