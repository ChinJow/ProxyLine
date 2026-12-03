//! Linux capture: nftables `redirect` into a loopback listener + `SO_ORIGINAL_DST`.
//! Own sockets carry `SO_MARK = LINUX_MARK` and are returned early by the ruleset.

use crate::{CaptureConfig, CapturedConn, LINUX_MARK, nft, procinfo};
use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::os::fd::AsRawFd;
use std::process::{Command, Stdio};
use std::sync::Once;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

/// True while our nft table is installed; whoever flips it to false deletes the table.
static ACTIVE: AtomicBool = AtomicBool::new(false);

pub struct Running {
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for Running {
    fn drop(&mut self) {
        self.tasks.iter().for_each(|t| t.abort());
        if ACTIVE.swap(false, Ordering::SeqCst)
            && let Err(e) = cleanup()
        {
            tracing::error!("nft cleanup failed: {e}; run `proxyline stop --cleanup`");
        }
    }
}

fn nft(script: &str) -> io::Result<()> {
    let mut child = Command::new("nft").args(["-f", "-"]).stdin(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
    child.stdin.take().expect("piped stdin").write_all(script.as_bytes())?;
    let out = child.wait_with_output()?;
    if out.status.success() {
        return Ok(());
    }
    Err(io::Error::other(format!("nft -f - failed: {}", String::from_utf8_lossy(&out.stderr).trim())))
}

pub fn cleanup() -> io::Result<()> {
    nft(&nft::cleanup())
}

/// Panic hook + SIGINT/SIGTERM/SIGHUP: delete the table while capture is active. Installed once.
/// The binary owns exit: a signal only ends the process here if the binary has not exited
/// gracefully within `EXIT_GRACE` (tokio's handlers replace the default action for good).
fn install_cleanup_hooks() {
    const EXIT_GRACE: Duration = Duration::from_secs(3);
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if ACTIVE.swap(false, Ordering::SeqCst) {
                let _ = cleanup();
            }
            prev(info);
        }));
        use tokio::signal::unix::{SignalKind, signal};
        for (kind, n) in [(SignalKind::interrupt(), 2), (SignalKind::terminate(), 15), (SignalKind::hangup(), 1)] {
            let Ok(mut s) = signal(kind) else { continue };
            tokio::spawn(async move {
                s.recv().await;
                if ACTIVE.swap(false, Ordering::SeqCst) {
                    let _ = cleanup();
                }
                tokio::time::sleep(EXIT_GRACE).await;
                std::process::exit(128 + n);
            });
        }
    });
}

/// `SO_ORIGINAL_DST` / `IP6T_SO_ORIGINAL_DST` of a redirected connection.
fn original_dst(s: &TcpStream) -> io::Result<SocketAddr> {
    let fd = s.as_raw_fd();
    // SAFETY: getsockopt writes at most `len` bytes into the zeroed sockaddr of matching size.
    unsafe {
        if s.local_addr()?.is_ipv4() {
            let mut a: libc::sockaddr_in = std::mem::zeroed();
            let mut len = std::mem::size_of_val(&a) as libc::socklen_t;
            if libc::getsockopt(fd, libc::SOL_IP, libc::SO_ORIGINAL_DST, (&raw mut a).cast(), &mut len) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(SocketAddr::new(Ipv4Addr::from(u32::from_be(a.sin_addr.s_addr)).into(), u16::from_be(a.sin_port)))
        } else {
            let mut a: libc::sockaddr_in6 = std::mem::zeroed();
            let mut len = std::mem::size_of_val(&a) as libc::socklen_t;
            if libc::getsockopt(fd, libc::SOL_IPV6, libc::IP6T_SO_ORIGINAL_DST, (&raw mut a).cast(), &mut len) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(SocketAddr::new(Ipv6Addr::from(a.sin6_addr.s6_addr).into(), u16::from_be(a.sin6_port)))
        }
    }
}

/// Peer must be an address of this host (binding to it succeeds only for local addresses).
fn is_local(ip: IpAddr) -> bool {
    UdpSocket::bind((ip, 0)).is_ok()
}

async fn accept_loop(l: TcpListener, port: u16, tx: mpsc::Sender<CapturedConn>) {
    loop {
        let (stream, peer) = match l.accept().await {
            Ok(x) => x,
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(10)).await;
                continue;
            }
        };
        if !is_local(peer.ip()) {
            continue;
        }
        // Direct connects to the listener have no NAT entry -> ENOENT -> rejected (no open relay).
        let Ok(orig_dst) = original_dst(&stream) else { continue };
        if orig_dst.port() == port && is_local(orig_dst.ip()) {
            continue;
        }
        let owner = tokio::task::spawn_blocking(move || procinfo::tcp_owner(peer)).await.ok().flatten();
        let (pid, exe) = owner.map_or((None, None), |(p, e)| (Some(p), e));
        if tx.send(CapturedConn { stream: Box::new(stream), orig_dst, pid, exe }).await.is_err() {
            return;
        }
    }
}

pub async fn start(cfg: CaptureConfig) -> io::Result<(Running, mpsc::Receiver<CapturedConn>)> {
    let v4 = TcpListener::bind((Ipv4Addr::LOCALHOST, cfg.redirect_port)).await?;
    let port = v4.local_addr()?.port();
    let v6 = TcpListener::bind((Ipv6Addr::LOCALHOST, port)).await.ok();
    install_cleanup_hooks();
    nft(&nft::ruleset(port, LINUX_MARK, &cfg.bypass_cidrs, cfg.block_quic))?;
    ACTIVE.store(true, Ordering::SeqCst);
    tracing::warn!(
        "capture active (nft table inet proxyline -> :{port}). A hard crash (SIGKILL/OOM) leaves the redirect \
         and blackholes TCP until `proxyline stop --cleanup` or reboot"
    );
    let (tx, rx) = mpsc::channel(256);
    let mut tasks = vec![tokio::spawn(accept_loop(v4, port, tx.clone()))];
    if let Some(v6) = v6 {
        tasks.push(tokio::spawn(accept_loop(v6, port, tx)));
    }
    Ok((Running { tasks }, rx))
}
