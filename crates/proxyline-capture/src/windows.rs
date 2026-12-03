//! Windows capture: WinDivert reflect-NAT into a local transparent listener.
//!
//! Handles: `guard` (drop genuine inbound to the redirect port; higher priority than `nat`, so packets `nat`
//! reinjects skip it), `sock` (SOCKET layer sniff -> pid map), `nat` (outbound TCP), `quic` (outbound
//! UDP/443, dropped only for PIDs the policy captures). The pure state below is tested without the driver.
#![cfg_attr(not(feature = "windivert"), allow(dead_code))]

use crate::Policy;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::time::{Duration, Instant};

pub const NAT_FILTER: &str = "outbound and tcp and !loopback";
pub const SOCK_FILTER: &str = "tcp or udp";
pub const QUIC_FILTER: &str = "outbound and udp.DstPort == 443";
pub fn guard_filter(redirect_port: u16) -> String {
    format!("inbound and tcp.DstPort == {redirect_port}")
}
/// WinDivert 2.x: higher value = higher priority; reinjected packets only reach lower-priority handles.
pub const GUARD_PRIORITY: i16 = 1;
pub const NAT_PRIORITY: i16 = 0;
pub const QUIC_PRIORITY: i16 = 0;
pub const SOCK_PRIORITY: i16 = 0;

/// A SYN whose owner is unknown is held this long, then dropped (never passed through).
pub const SYN_HOLD: Duration = Duration::from_millis(50);
const IDLE: Duration = Duration::from_secs(120);
const CLOSE_GRACE: Duration = Duration::from_secs(10);
const PENDING_MAX: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Proto {
    Tcp,
    Udp,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SockEvent {
    Bind,
    Connect,
    Close,
}

/// Owner PID by `(proto, local_addr, local_port)`. BIND/CONNECT overwrite, CLOSE evicts.
#[derive(Default)]
pub struct PidMap(HashMap<(Proto, IpAddr, u16), u32>);

fn unspecified(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        IpAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    }
}

impl PidMap {
    pub fn event(&mut self, ev: SockEvent, proto: Proto, addr: IpAddr, port: u16, pid: u32) {
        let addr = addr.to_canonical();
        match ev {
            SockEvent::Bind | SockEvent::Connect => {
                self.0.insert((proto, addr, port), pid);
            }
            SockEvent::Close => {
                self.0.remove(&(proto, addr, port));
                // A wildcard BIND entry for the same socket must not outlive it either.
                let wild = (proto, unspecified(addr), port);
                if self.0.get(&wild) == Some(&pid) {
                    self.0.remove(&wild);
                }
            }
        }
    }

    pub fn get(&self, proto: Proto, addr: IpAddr, port: u16) -> Option<u32> {
        let addr = addr.to_canonical();
        self.0.get(&(proto, addr, port)).or_else(|| self.0.get(&(proto, unspecified(addr), port))).copied()
    }
}

pub struct Flow {
    pub orig_dst_port: u16,
    pub pid: u32,
    pub exe: Option<PathBuf>,
    last: Instant,
    closing: Option<Instant>,
}

/// Reflected flows keyed by `(orig_dst_ip, src_port)`: exactly the listener's peer address.
#[derive(Default)]
pub struct Conntrack(HashMap<(IpAddr, u16), Flow>);

impl Conntrack {
    pub fn insert(&mut self, orig_dst: SocketAddr, src_port: u16, pid: u32, exe: Option<PathBuf>, now: Instant) {
        let flow = Flow { orig_dst_port: orig_dst.port(), pid, exe, last: now, closing: None };
        self.0.insert((orig_dst.ip(), src_port), flow);
    }

    /// Marks activity (and FIN/RST) on a tracked flow; returns its original destination port.
    pub fn touch(&mut self, orig_dst_ip: IpAddr, src_port: u16, fin_or_rst: bool, now: Instant) -> Option<u16> {
        let f = self.0.get_mut(&(orig_dst_ip, src_port))?;
        f.last = now;
        if fin_or_rst && f.closing.is_none() {
            f.closing = Some(now);
        }
        Some(f.orig_dst_port)
    }

    /// Listener accept check: `Some((orig_dst, pid, exe))` only for peers we reflected. No open relay.
    pub fn peer(&self, peer: SocketAddr) -> Option<(SocketAddr, u32, Option<PathBuf>)> {
        let f = self.0.get(&(peer.ip(), peer.port()))?;
        Some((SocketAddr::new(peer.ip(), f.orig_dst_port), f.pid, f.exe.clone()))
    }

    /// Evicts flows closed (FIN/RST) more than `CLOSE_GRACE` ago and flows idle for 2 minutes.
    pub fn sweep(&mut self, now: Instant) {
        self.0.retain(|_, f| {
            now.duration_since(f.last) < IDLE && f.closing.is_none_or(|c| now.duration_since(c) < CLOSE_GRACE)
        });
    }
}

/// SYNs waiting for their owner PID; anything older than `SYN_HOLD` is dropped on the next take.
pub struct Pending<T>(VecDeque<(Instant, T)>);

impl<T> Default for Pending<T> {
    fn default() -> Self {
        Self(VecDeque::new())
    }
}

impl<T> Pending<T> {
    pub fn push(&mut self, since: Instant, item: T) {
        // ponytail: drop-newest cap; per-flow queues if SYN floods ever matter.
        if self.0.len() < PENDING_MAX {
            self.0.push_back((since, item));
        }
    }

    /// Removes everything; returns only items still inside the hold window (the rest are dropped).
    pub fn take_fresh(&mut self, now: Instant) -> Vec<(Instant, T)> {
        self.0.drain(..).filter(|(t, _)| now.duration_since(*t) <= SYN_HOLD).collect()
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    Pass,
    Hold,
    Reflect(u32, Option<PathBuf>),
}

/// Per-SYN decision: own port -> own PID -> owner lookup (pid map, then `table`) -> policy.
pub fn decide_syn(
    pids: &PidMap,
    src: SocketAddr,
    dst: SocketAddr,
    policy: &dyn Policy,
    own_pid: u32,
    table: &dyn Fn(SocketAddr) -> Option<u32>,
    exe_of: &dyn Fn(u32) -> Option<PathBuf>,
) -> Verdict {
    if policy.is_own_port(src.port()) {
        return Verdict::Pass;
    }
    let Some(pid) = pids.get(Proto::Tcp, src.ip(), src.port()).or_else(|| table(src)) else {
        return Verdict::Hold;
    };
    if pid == own_pid {
        return Verdict::Pass;
    }
    let exe = exe_of(pid);
    if policy.wants_capture(pid, exe.as_deref(), dst.ip()) { Verdict::Reflect(pid, exe) } else { Verdict::Pass }
}

/// UDP/443 is dropped only when its owner PID is known, not ours, and captured by policy.
pub fn quic_drop(
    pids: &PidMap,
    src: SocketAddr,
    dst: IpAddr,
    policy: &dyn Policy,
    own_pid: u32,
    exe_of: &dyn Fn(u32) -> Option<PathBuf>,
) -> bool {
    match pids.get(Proto::Udp, src.ip(), src.port()) {
        Some(pid) if pid != own_pid => policy.wants_capture(pid, exe_of(pid).as_deref(), dst),
        _ => false,
    }
}

#[cfg(feature = "windivert")]
pub use backend::{Running, start};

#[cfg(feature = "windivert")]
mod backend {
    use super::*;
    use crate::{CaptureConfig, CapturedConn, procinfo, reflect};
    use std::ffi::CString;
    use std::io;
    use std::sync::{Arc, Mutex};
    use std::thread::JoinHandle;
    use tokio::net::TcpListener;
    use tokio::sync::mpsc;
    use windivert_sys::address::WINDIVERT_ADDRESS;
    use windivert_sys::{WinDivertEvent, WinDivertFlags, WinDivertLayer, WinDivertShutdownMode};
    use windows048::Win32::Foundation::HANDLE;

    pub(super) struct Handle(HANDLE);

    impl Handle {
        fn open(filter: &str, layer: WinDivertLayer, priority: i16, flags: WinDivertFlags) -> io::Result<Self> {
            let c = CString::new(filter)?;
            // SAFETY: c is a valid NUL-terminated string for the duration of the call.
            let h = unsafe { windivert_sys::WinDivertOpen(c.as_ptr(), layer, priority, flags) };
            if h.is_invalid() {
                let e = io::Error::last_os_error();
                return Err(io::Error::new(e.kind(), format!("WinDivertOpen({filter:?}): {e}")));
            }
            Ok(Self(h))
        }

        fn recv(&self, buf: &mut [u8], addr: &mut WINDIVERT_ADDRESS) -> io::Result<usize> {
            let mut n = 0u32;
            let (ptr, len) = if buf.is_empty() { (std::ptr::null_mut(), 0) } else { (buf.as_mut_ptr(), buf.len()) };
            // SAFETY: ptr/len describe a writable buffer (or null/0 for the SOCKET layer); addr is valid.
            let ok = unsafe { windivert_sys::WinDivertRecv(self.0, ptr.cast(), len as u32, &mut n, addr) };
            if ok.as_bool() { Ok(n as usize) } else { Err(io::Error::last_os_error()) }
        }

        fn send(&self, pkt: &[u8], addr: &WINDIVERT_ADDRESS) {
            // SAFETY: pkt is a valid readable buffer of the stated length; addr is valid.
            unsafe {
                windivert_sys::WinDivertSend(self.0, pkt.as_ptr().cast(), pkt.len() as u32, std::ptr::null_mut(), addr);
            }
        }

        fn shutdown(&self) {
            // SAFETY: valid handle; unblocks recv in other threads.
            unsafe { windivert_sys::WinDivertShutdown(self.0, WinDivertShutdownMode::Both) };
        }
    }

    impl Drop for Handle {
        fn drop(&mut self) {
            // SAFETY: valid handle, closed exactly once.
            unsafe { windivert_sys::WinDivertClose(self.0) };
        }
    }

    // SAFETY: WinDivert handles may be used from multiple threads concurrently.
    unsafe impl Send for Handle {}
    // SAFETY: as above.
    unsafe impl Sync for Handle {}

    type Packet = (Vec<u8>, WINDIVERT_ADDRESS);

    #[derive(Default)]
    struct State {
        conntrack: Conntrack,
        pids: PidMap,
        pending: Pending<Packet>,
        last_sweep: Option<Instant>,
    }

    struct Ctx {
        port: u16,
        policy: Arc<dyn crate::Policy>,
        own_pid: u32,
        state: Mutex<State>,
        nat: Handle,
        /// Exe path by pid, so OpenProcess doesn't run on every SYN under the state lock.
        exes: Mutex<HashMap<u32, (Option<PathBuf>, Instant)>>,
    }

    /// Cached [`procinfo::exe_path`]; entries expire so a reused pid is looked up again.
    fn exe_of(ctx: &Ctx, pid: u32) -> Option<PathBuf> {
        const TTL: Duration = Duration::from_secs(10);
        let now = Instant::now();
        let mut m = ctx.exes.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((exe, _)) = m.get(&pid).filter(|(_, at)| now.duration_since(*at) < TTL) {
            return exe.clone();
        }
        if m.len() >= 1024 {
            m.retain(|_, (_, at)| now.duration_since(*at) < TTL);
        }
        let exe = procinfo::exe_path(pid);
        m.insert(pid, (exe.clone(), now));
        exe
    }

    pub struct Running {
        ctx: Arc<Ctx>,
        others: Vec<Arc<Handle>>,
        threads: Vec<JoinHandle<()>>,
        tasks: Vec<tokio::task::JoinHandle<()>>,
    }

    impl Drop for Running {
        fn drop(&mut self) {
            self.ctx.nat.shutdown();
            self.others.iter().for_each(|h| h.shutdown());
            self.threads.drain(..).for_each(|t| drop(t.join()));
            self.tasks.iter().for_each(|t| t.abort());
        }
    }

    enum Out {
        Send,
        Drop,
        Hold,
    }

    /// One outbound TCP packet on `nat`. `table` is the owner from the one-shot GetExtendedTcpTable
    /// fallback, looked up by the caller outside the state lock.
    fn on_nat(ctx: &Ctx, st: &mut State, p: &mut [u8], addr: &mut WINDIVERT_ADDRESS, now: Instant, table: Option<u32>) -> Out {
        let Some(f) = reflect::parse(p).filter(|f| f.proto == reflect::TCP) else { return Out::Send };
        // Reflected packets are injected inbound; reflect:: already recomputed both checksums.
        let reflected = |addr: &mut WINDIVERT_ADDRESS| {
            addr.set_outbound(false);
            addr.set_ipchecksum(true);
            addr.set_tcpchecksum(true);
            Out::Send
        };
        if f.src.port() == ctx.port {
            // Reverse path: listener -> app.
            return match st.conntrack.touch(f.dst.ip(), f.dst.port(), f.is_fin_or_rst(), now) {
                Some(dp) if reflect::reverse(p, dp) => reflected(addr),
                _ => Out::Drop,
            };
        }
        if f.is_syn() {
            let exe = |pid| exe_of(ctx, pid);
            return match decide_syn(&st.pids, f.src, f.dst, &*ctx.policy, ctx.own_pid, &|_| table, &exe) {
                Verdict::Pass => {
                    // A reused port must not inherit a closing reflected flow's entry.
                    st.conntrack.0.remove(&(f.dst.ip(), f.src.port()));
                    Out::Send
                }
                Verdict::Hold => Out::Hold,
                Verdict::Reflect(pid, exe) => {
                    st.conntrack.insert(f.dst, f.src.port(), pid, exe, now);
                    if reflect::forward(p, ctx.port) { reflected(addr) } else { Out::Drop }
                }
            };
        }
        match st.conntrack.touch(f.dst.ip(), f.src.port(), f.is_fin_or_rst(), now) {
            Some(_) if reflect::forward(p, ctx.port) => reflected(addr),
            Some(_) => Out::Drop,
            None => Out::Send,
        }
    }

    fn nat_loop(ctx: Arc<Ctx>) {
        let mut buf = vec![0u8; 0xffff];
        loop {
            let mut addr = WINDIVERT_ADDRESS::default();
            let Ok(n) = ctx.nat.recv(&mut buf, &mut addr) else { return };
            let p = &mut buf[..n];
            // GetExtendedTcpTable runs before taking the state lock, and only for SYNs the pid map misses.
            let table = reflect::parse(p)
                .filter(|f| f.proto == reflect::TCP && f.is_syn() && f.src.port() != ctx.port && !ctx.policy.is_own_port(f.src.port()))
                .filter(|f| ctx.state.lock().unwrap_or_else(|e| e.into_inner()).pids.get(Proto::Tcp, f.src.ip(), f.src.port()).is_none())
                .and_then(|f| procinfo::tcp_owner(f.src));
            let now = Instant::now();
            let mut st = ctx.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.last_sweep.is_none_or(|t| now.duration_since(t) > Duration::from_secs(10)) {
                st.conntrack.sweep(now);
                st.last_sweep = Some(now);
            }
            match on_nat(&ctx, &mut st, p, &mut addr, now, table) {
                Out::Send => ctx.nat.send(p, &addr),
                Out::Drop => {}
                Out::Hold => st.pending.push(now, (p.to_vec(), addr)),
            }
        }
    }

    fn sock_loop(ctx: Arc<Ctx>, sock: Arc<Handle>) {
        loop {
            let mut addr = WINDIVERT_ADDRESS::default();
            if sock.recv(&mut [], &mut addr).is_err() {
                return;
            }
            let ev = match addr.event() {
                WinDivertEvent::SocketBind => SockEvent::Bind,
                WinDivertEvent::SocketConnect => SockEvent::Connect,
                WinDivertEvent::SocketClose => SockEvent::Close,
                _ => continue,
            };
            // SAFETY: SOCKET-layer events carry the Socket union member.
            let s = unsafe { addr.union_field.Socket };
            let proto = match s.protocol {
                reflect::TCP => Proto::Tcp,
                reflect::UDP => Proto::Udp,
                _ => continue,
            };
            let ip = if addr.ipv6() {
                let w = s.local_addr;
                let v = (u128::from(w[3]) << 96) | (u128::from(w[2]) << 64) | (u128::from(w[1]) << 32) | u128::from(w[0]);
                IpAddr::V6(Ipv6Addr::from(v))
            } else {
                IpAddr::V4(Ipv4Addr::from(s.local_addr[0]))
            };
            let now = Instant::now();
            let mut st = ctx.state.lock().unwrap_or_else(|e| e.into_inner());
            st.pids.event(ev, proto, ip, s.local_port, s.process_id);
            // Retry held SYNs (pid map only; the table fallback already ran once).
            for (since, (mut p, mut a)) in st.pending.take_fresh(now) {
                match on_nat(&ctx, &mut st, &mut p, &mut a, now, None) {
                    Out::Send => ctx.nat.send(&p, &a),
                    Out::Drop => {}
                    Out::Hold => st.pending.push(since, (p, a)),
                }
            }
        }
    }

    fn quic_loop(ctx: Arc<Ctx>, quic: Arc<Handle>) {
        let mut buf = vec![0u8; 0xffff];
        loop {
            let mut addr = WINDIVERT_ADDRESS::default();
            let Ok(n) = quic.recv(&mut buf, &mut addr) else { return };
            let p = &buf[..n];
            let drop = reflect::parse(p).is_some_and(|f| {
                let st = ctx.state.lock().unwrap_or_else(|e| e.into_inner());
                quic_drop(&st.pids, f.src, f.dst.ip(), &*ctx.policy, ctx.own_pid, &|pid| exe_of(&ctx, pid))
            });
            if !drop {
                quic.send(p, &addr);
            }
        }
    }

    async fn accept_loop(l: TcpListener, ctx: Arc<Ctx>, tx: mpsc::Sender<CapturedConn>) {
        loop {
            let (stream, peer) = match l.accept().await {
                Ok(x) => x,
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    continue;
                }
            };
            let hit = ctx.state.lock().unwrap_or_else(|e| e.into_inner()).conntrack.peer(peer);
            // Not a flow we reflected: close it (no open relay).
            let Some((orig_dst, pid, exe)) = hit else { continue };
            let conn = CapturedConn { stream: Box::new(stream), orig_dst, pid: Some(pid), exe };
            if tx.send(conn).await.is_err() {
                return;
            }
        }
    }

    /// WinDivert 2.2.2 x64 driver (signed, from the official basil00 release; LGPLv3, see driver/WinDivert-LICENSE).
    const DRIVER: &[u8] = include_bytes!("../driver/WinDivert64.sys");

    /// The statically linked WinDivert loads `WinDivert64.sys` from the exe's folder, so the embedded copy is
    /// written there (only when missing or different; an in-use identical file is left alone).
    pub(super) fn ensure_driver() -> io::Result<()> {
        if !crate::is_elevated() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let sys = std::env::current_exe()?.with_file_name("WinDivert64.sys");
        if std::fs::read(&sys).is_ok_and(|b| b == DRIVER) {
            return Ok(());
        }
        std::fs::write(&sys, DRIVER).map_err(|e| io::Error::other(format!("cannot write {}: {e}", sys.display())))
    }

    pub(super) fn open_all(port: u16, quic: bool) -> io::Result<(Handle, Handle, Handle, Option<Handle>)> {
        let guard = Handle::open(&guard_filter(port), WinDivertLayer::Network, GUARD_PRIORITY, WinDivertFlags::new().set_drop())?;
        let sniff = WinDivertFlags::new().set_sniff().set_recv_only();
        let sock = Handle::open(SOCK_FILTER, WinDivertLayer::Socket, SOCK_PRIORITY, sniff)?;
        let nat = Handle::open(NAT_FILTER, WinDivertLayer::Network, NAT_PRIORITY, WinDivertFlags::new())?;
        let quic = match quic {
            true => Some(Handle::open(QUIC_FILTER, WinDivertLayer::Network, QUIC_PRIORITY, WinDivertFlags::new())?),
            false => None,
        };
        Ok((guard, sock, nat, quic))
    }

    pub async fn start(cfg: CaptureConfig) -> io::Result<(Running, mpsc::Receiver<CapturedConn>)> {
        ensure_driver()?;
        let v4 = TcpListener::bind((Ipv4Addr::UNSPECIFIED, cfg.redirect_port)).await?;
        let port = v4.local_addr()?.port();
        let v6 = TcpListener::bind((Ipv6Addr::UNSPECIFIED, port)).await.ok();
        // Guard first so the listener is never reachable from the LAN, sock before nat to fill the pid map.
        let (guard, sock, nat, quic) = open_all(port, cfg.block_quic)?;
        let ctx = Arc::new(Ctx { port, policy: cfg.policy, own_pid: std::process::id(), state: Mutex::default(), nat, exes: Mutex::default() });
        let (sock, guard, quic) = (Arc::new(sock), Arc::new(guard), quic.map(Arc::new));
        let mut threads = vec![
            std::thread::spawn({
                let (c, s) = (ctx.clone(), sock.clone());
                move || sock_loop(c, s)
            }),
            std::thread::spawn({
                let c = ctx.clone();
                move || nat_loop(c)
            }),
        ];
        if let Some(q) = &quic {
            let (c, q) = (ctx.clone(), q.clone());
            threads.push(std::thread::spawn(move || quic_loop(c, q)));
        }
        let (tx, rx) = mpsc::channel(256);
        let mut tasks = vec![tokio::spawn(accept_loop(v4, ctx.clone(), tx.clone()))];
        if let Some(v6) = v6 {
            tasks.push(tokio::spawn(accept_loop(v6, ctx.clone(), tx)));
        }
        let others = [Some(sock), Some(guard), quic].into_iter().flatten().collect();
        Ok((Running { ctx, others, threads, tasks }, rx))
    }
}

#[cfg(test)]
struct FakePolicy {
    own_port: u16,
    captured_pid: u32,
}

#[cfg(test)]
impl Policy for FakePolicy {
    fn wants_capture(&self, pid: u32, _: Option<&std::path::Path>, _: IpAddr) -> bool {
        pid == self.captured_pid
    }
    fn is_own_port(&self, port: u16) -> bool {
        port == self.own_port
    }
}

#[cfg(test)]
fn sa(s: &str) -> SocketAddr {
    s.parse().unwrap()
}

#[cfg(test)]
#[test]
fn conntrack_keyed_by_dst_and_port() {
    let (mut ct, now) = (Conntrack::default(), Instant::now());
    ct.insert(sa("203.0.113.5:443"), 50000, 7, Some("app.exe".into()), now);
    let (orig, pid, exe) = ct.peer(sa("203.0.113.5:50000")).unwrap();
    assert_eq!((orig, pid, exe), (sa("203.0.113.5:443"), 7, Some("app.exe".into())));
    assert_eq!(ct.touch("203.0.113.5".parse().unwrap(), 50000, false, now), Some(443));
    assert!(ct.peer(sa("203.0.113.5:50001")).is_none(), "other src port");
    assert!(ct.peer(sa("203.0.113.6:50000")).is_none(), "other dst ip");
}

#[cfg(test)]
#[test]
fn conntrack_rejects_unknown_peer() {
    let (mut ct, now) = (Conntrack::default(), Instant::now());
    assert!(ct.peer(sa("192.168.1.50:40000")).is_none(), "empty table: LAN peer rejected");
    ct.insert(sa("203.0.113.5:443"), 50000, 7, None, now);
    assert!(ct.peer(sa("192.168.1.50:50000")).is_none(), "same port, unknown ip rejected");
    assert!(ct.peer(sa("[2001:db8::5]:50000")).is_none());
}

#[cfg(test)]
#[test]
fn conntrack_evicts() {
    let (mut ct, t0) = (Conntrack::default(), Instant::now());
    ct.insert(sa("203.0.113.1:443"), 1, 7, None, t0);
    ct.insert(sa("203.0.113.2:443"), 2, 7, None, t0);
    ct.insert(sa("203.0.113.3:443"), 3, 7, None, t0);
    ct.touch("203.0.113.1".parse().unwrap(), 1, true, t0); // FIN/RST
    ct.sweep(t0 + Duration::from_secs(1));
    assert!(ct.peer(sa("203.0.113.1:1")).is_some(), "grace for the closing handshake");
    ct.touch("203.0.113.3".parse().unwrap(), 3, false, t0 + Duration::from_secs(100));
    ct.sweep(t0 + CLOSE_GRACE + Duration::from_secs(1));
    assert!(ct.peer(sa("203.0.113.1:1")).is_none(), "evicted after FIN/RST");
    assert!(ct.peer(sa("203.0.113.2:2")).is_some());
    ct.sweep(t0 + IDLE + Duration::from_secs(1));
    assert!(ct.peer(sa("203.0.113.2:2")).is_none(), "idle 2 min evicted");
    assert!(ct.peer(sa("203.0.113.3:3")).is_some(), "recently active kept");
}

#[cfg(test)]
#[test]
fn pending_syn_dropped_after_50ms() {
    let t0 = Instant::now();
    let mut q = Pending::default();
    q.push(t0, "syn");
    let fresh = q.take_fresh(t0 + Duration::from_millis(10));
    assert_eq!(fresh.len(), 1, "still inside the hold window");
    q.push(fresh[0].0, fresh[0].1); // unresolved: re-held with its original timestamp
    assert!(q.take_fresh(t0 + Duration::from_millis(60)).is_empty(), "dropped after 50 ms");
    assert!(q.take_fresh(t0).is_empty(), "and gone for good");
    // An owner miss holds the SYN instead of passing it.
    let p = FakePolicy { own_port: 1, captured_pid: 7 };
    let v = decide_syn(&PidMap::default(), sa("10.0.0.1:50000"), sa("1.1.1.1:443"), &p, 99, &|_| None, &|_| None);
    assert_eq!(v, Verdict::Hold);
}

#[cfg(test)]
#[test]
fn pidmap_evicts_on_close_and_separates_tcp_udp() {
    let mut m = PidMap::default();
    let ip: IpAddr = "10.0.0.1".parse().unwrap();
    m.event(SockEvent::Connect, Proto::Tcp, ip, 5000, 10);
    m.event(SockEvent::Bind, Proto::Udp, ip, 5000, 20);
    assert_eq!(m.get(Proto::Tcp, ip, 5000), Some(10));
    assert_eq!(m.get(Proto::Udp, ip, 5000), Some(20), "UDP entry separate from TCP");
    m.event(SockEvent::Connect, Proto::Tcp, ip, 5000, 11);
    assert_eq!(m.get(Proto::Tcp, ip, 5000), Some(11), "CONNECT overwrites");
    m.event(SockEvent::Close, Proto::Tcp, ip, 5000, 11);
    assert_eq!(m.get(Proto::Tcp, ip, 5000), None, "CLOSE evicts");
    assert_eq!(m.get(Proto::Udp, ip, 5000), Some(20), "UDP untouched by TCP close");
    // Wildcard bind falls back for lookups and is evicted with the socket; v4-mapped is canonical.
    m.event(SockEvent::Bind, Proto::Tcp, "0.0.0.0".parse().unwrap(), 6000, 30);
    assert_eq!(m.get(Proto::Tcp, "::ffff:10.0.0.1".parse().unwrap(), 6000), Some(30));
    m.event(SockEvent::Close, Proto::Tcp, ip, 6000, 30);
    assert_eq!(m.get(Proto::Tcp, ip, 6000), None);
}

#[cfg(test)]
#[test]
fn own_ports_checked_before_pidmap() {
    let p = FakePolicy { own_port: 40000, captured_pid: 7 };
    let (src, dst) = (sa("10.0.0.1:40000"), sa("1.1.1.1:443"));
    let no = |_: SocketAddr| None;
    // Empty pid map and table miss: an own-port SYN still passes (not held/dropped).
    assert_eq!(decide_syn(&PidMap::default(), src, dst, &p, 99, &no, &|_| None), Verdict::Pass);
    let mut m = PidMap::default();
    m.event(SockEvent::Connect, Proto::Tcp, src.ip(), 40000, 7);
    assert_eq!(decide_syn(&m, src, dst, &p, 99, &no, &|_| None), Verdict::Pass, "own port wins over a captured pid");
    m.event(SockEvent::Connect, Proto::Tcp, src.ip(), 40001, 7);
    let v = decide_syn(&m, sa("10.0.0.1:40001"), dst, &p, 99, &no, &|_| Some("a.exe".into()));
    assert_eq!(v, Verdict::Reflect(7, Some("a.exe".into())));
    m.event(SockEvent::Connect, Proto::Tcp, src.ip(), 40002, 99);
    assert_eq!(decide_syn(&m, sa("10.0.0.1:40002"), dst, &p, 99, &no, &|_| None), Verdict::Pass, "own pid");
    let tbl = |_: SocketAddr| Some(7);
    assert!(matches!(decide_syn(&PidMap::default(), sa("10.0.0.1:1"), dst, &p, 99, &tbl, &|_| None), Verdict::Reflect(7, _)));
}

#[cfg(test)]
#[test]
fn quic_drop_only_for_matched_pid() {
    let p = FakePolicy { own_port: 0, captured_pid: 7 };
    let ip: IpAddr = "10.0.0.1".parse().unwrap();
    let dst: IpAddr = "142.250.0.1".parse().unwrap();
    let mut m = PidMap::default();
    m.event(SockEvent::Bind, Proto::Udp, ip, 6000, 7);
    m.event(SockEvent::Bind, Proto::Udp, ip, 6001, 8);
    m.event(SockEvent::Connect, Proto::Tcp, ip, 6002, 7);
    let none = |_: u32| None;
    assert!(quic_drop(&m, sa("10.0.0.1:6000"), dst, &p, 99, &none), "captured pid dropped");
    assert!(!quic_drop(&m, sa("10.0.0.1:6001"), dst, &p, 99, &none), "other pid passes");
    assert!(!quic_drop(&m, sa("10.0.0.1:6002"), dst, &p, 99, &none), "TCP entry is not a UDP owner");
    assert!(!quic_drop(&m, sa("10.0.0.1:6003"), dst, &p, 99, &none), "unknown owner passes");
    assert!(!quic_drop(&m, sa("10.0.0.1:6000"), dst, &p, 7, &none), "own pid passes");
}

#[cfg(test)]
#[test]
fn filter_strings_and_priorities() {
    assert_eq!(NAT_FILTER, "outbound and tcp and !loopback");
    assert_eq!(guard_filter(18080), "inbound and tcp.DstPort == 18080");
    assert_eq!(QUIC_FILTER, "outbound and udp.DstPort == 443");
    assert_eq!(SOCK_FILTER, "tcp or udp");
    const { assert!(GUARD_PRIORITY > NAT_PRIORITY, "reflected packets reinjected by nat must skip guard") };
}

#[cfg(all(test, feature = "windivert"))]
#[test]
#[ignore = "needs Administrator"]
fn windivert_opens_handles() {
    backend::ensure_driver().expect("write embedded driver");
    let (_guard, _sock, _nat, quic) = backend::open_all(18080, true).expect("open handles");
    assert!(quic.is_some());
}
