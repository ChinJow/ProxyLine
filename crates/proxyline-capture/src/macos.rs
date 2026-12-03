//! macOS capture: utun (tun-rs) + ipstack userspace TCP. IPv4 routes 0/1 + 128/1 via 198.18.0.1, IPv6
//! routes ::/1 + 8000::/1 via fdfe:dcba:9876::1 (so dual-stack hosts can't leak v6 Direct).
//! Own sockets are pinned to the physical interface with `IP_BOUND_IF` (`bypass_opts().bind_if`).

use crate::{CaptureConfig, CapturedConn, Policy, procinfo};
use std::ffi::CString;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroU32;
use std::pin::Pin;
use std::process::Command;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Once};
use std::task::{Context, Poll, ready};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc;

const TUN_ADDR: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);
const TUN_ADDR6: Ipv6Addr = Ipv6Addr::new(0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 1);
const ROUTES: [&str; 4] = ["0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"];
const MTU: u16 = 1500;

/// Primary interface index, re-resolved when older than 5 s.
pub fn primary_if_index() -> Option<u32> {
    static IDX: AtomicU32 = AtomicU32::new(0);
    static AT: AtomicU64 = AtomicU64::new(0);
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    if IDX.load(Ordering::Relaxed) == 0 || now.saturating_sub(AT.load(Ordering::Relaxed)) >= 5 {
        // `route get default` still answers the physical default route while 0/1 + 128/1 point at utun.
        let out = Command::new("route").args(["-n", "get", "default"]).output().ok()?;
        let text = String::from_utf8_lossy(&out.stdout);
        let name = text.lines().find_map(|l| l.trim().strip_prefix("interface:"))?.trim();
        let c = CString::new(name).ok()?;
        // SAFETY: c is a valid NUL-terminated interface name.
        let idx = unsafe { libc::if_nametoindex(c.as_ptr()) };
        IDX.store(idx, Ordering::Relaxed);
        AT.store(now, Ordering::Relaxed);
    }
    Some(IDX.load(Ordering::Relaxed)).filter(|&i| i != 0)
}

fn route(op: &str, net: &str) -> io::Result<()> {
    let (family, gw) = if net.contains(':') { ("-inet6", TUN_ADDR6.to_string()) } else { ("-inet", TUN_ADDR.to_string()) };
    let out = Command::new("route").args(["-n", op, family, "-net", net, &gw]).output()?;
    if out.status.success() {
        return Ok(());
    }
    Err(io::Error::other(format!("route {op} {net}: {}", String::from_utf8_lossy(&out.stderr).trim())))
}

/// Deletes our split-default routes (only routes via our utun addresses match, never another VPN's).
/// Every route is attempted; the first error is returned.
pub fn cleanup() -> io::Result<()> {
    let errs: Vec<_> = ROUTES.iter().filter_map(|n| route("delete", n).err()).collect();
    errs.into_iter().next().map_or(Ok(()), Err)
}

/// tun-rs exposes poll_recv/poll_send; ipstack wants AsyncRead + AsyncWrite.
struct Tun(tun_rs::AsyncDevice);

impl AsyncRead for Tun {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let n = ready!(self.0.poll_recv(cx, buf.initialize_unfilled()))?;
        buf.advance(n);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Tun {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        self.0.poll_send(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

pub struct Running {
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Running {
    fn drop(&mut self) {
        self.task.abort();
        if let Err(e) = cleanup() {
            tracing::warn!("utun route cleanup: {e}");
        }
    }
}

async fn owner(udp: bool, port: u16) -> (Option<u32>, Option<std::path::PathBuf>) {
    let pid = tokio::task::spawn_blocking(move || procinfo::owner(udp, port)).await.ok().flatten();
    (pid, pid.and_then(procinfo::exe_path))
}

/// Non-captured UDP goes Direct through a socket pinned to the physical interface.
async fn relay_udp(mut app: ipstack::IpStackUdpStream, dst: SocketAddr) -> io::Result<()> {
    use socket2::{Domain, Socket, Type};
    let s = Socket::new(Domain::for_address(dst), Type::DGRAM, None)?;
    let idx = crate::bypass_opts().bind_if.and_then(NonZeroU32::new);
    if dst.is_ipv4() { s.bind_device_by_index_v4(idx)? } else { s.bind_device_by_index_v6(idx)? }
    s.set_nonblocking(true)?;
    s.connect(&dst.into())?;
    let s = tokio::net::UdpSocket::from_std(s.into())?;
    let (mut a, mut b) = (vec![0u8; 65535], vec![0u8; 65535]);
    loop {
        tokio::select! {
            n = app.read(&mut a) => match n? { 0 => return Ok(()), n => { s.send(&a[..n]).await?; } },
            n = s.recv(&mut b) => app.write_all(&b[..n?]).await?,
        }
    }
}

async fn run(mut stack: ipstack::IpStack, policy: Arc<dyn Policy>, tx: mpsc::Sender<CapturedConn>) {
    let own_pid = std::process::id();
    while let Ok(s) = stack.accept().await {
        match s {
            ipstack::IpStackStream::Tcp(t) => {
                let tx = tx.clone();
                tokio::spawn(async move {
                    // ipstack: local = the app's endpoint, peer = the original destination.
                    let (pid, exe) = owner(false, t.local_addr().port()).await;
                    let orig_dst = t.peer_addr();
                    let _ = tx.send(CapturedConn { stream: Box::new(t), orig_dst, pid, exe }).await;
                });
            }
            ipstack::IpStackStream::Udp(u) => {
                let policy = policy.clone();
                tokio::spawn(async move {
                    let dst = u.peer_addr();
                    if dst.port() == 443 {
                        let (pid, exe) = owner(true, u.local_addr().port()).await;
                        if pid.is_some_and(|p| p != own_pid && policy.wants_capture(p, exe.as_deref(), dst.ip())) {
                            return; // QUIC dropped for captured apps: they fall back to TCP.
                        }
                    }
                    let _ = relay_udp(u, dst).await;
                });
            }
            _ => {}
        }
    }
}

pub async fn start(cfg: CaptureConfig) -> io::Result<(Running, mpsc::Receiver<CapturedConn>)> {
    let _ = cleanup(); // stale routes from a previous run
    if primary_if_index().is_none() {
        return Err(io::Error::other("no primary interface (route -n get default); refusing to capture"));
    }
    let dev = tun_rs::DeviceBuilder::new()
        .ipv4(TUN_ADDR, 15, Some(TUN_ADDR))
        .ipv6(TUN_ADDR6, 64)
        .mtu(MTU)
        .associate_route(false)
        .build_async()?;
    for net in ROUTES {
        if let Err(e) = route("add", net) {
            let _ = cleanup();
            return Err(e);
        }
    }
    static HOOK: Once = Once::new();
    HOOK.call_once(|| {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let _ = cleanup();
            prev(info);
        }));
    });
    let mut conf = ipstack::IpStackConfig::default();
    conf.mtu(MTU).map_err(io::Error::other)?;
    conf.udp_timeout(Duration::from_secs(60));
    let stack = ipstack::IpStack::new(conf, Tun(dev));
    let (tx, rx) = mpsc::channel(256);
    let task = tokio::spawn(run(stack, cfg.policy, tx));
    Ok((Running { task }, rx))
}
