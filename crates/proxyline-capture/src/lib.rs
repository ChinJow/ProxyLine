//! ProxyLine transparent capture (Windows, Linux, macOS). Does NOT depend on `proxyline-core`.
//!
//! # API for the binaries
//!
//! ```ignore
//! let (capture, mut conns) = proxyline_capture::start(CaptureConfig {
//!     redirect_port: 18080,                 // Win/Linux transparent listener port (0 = OS picks)
//!     policy: Arc::new(MyPolicy { .. }),    // impl Policy, backed by core's router + OwnPorts
//!     bypass_cidrs: vec![],                 // Linux nft only: (addr, prefix) never redirected
//!     block_quic: true,                     // see `CaptureConfig::block_quic`
//! }).await?;                                // Err(PermissionDenied) unelevated, Err(NotFound) no driver
//! while let Some(c) = conns.recv().await {  // c: CapturedConn { stream, orig_dst, pid, exe }
//!     router.handle(c.stream, c.orig_dst, c.pid, c.exe);   // core decides Direct/proxy
//! }
//! capture.stop();                           // or drop: closes handles / removes nft table / routes
//! ```
//!
//! - [`Policy`] is asked by the backend on its fast path:
//!   - `wants_capture(pid, exe, dst_ip)`: "can any non-Direct rule apply to this flow?" Must return true
//!     whenever a domain rule exists (the domain is unknown at SYN time) or the app/CIDR rules could match.
//!     Windows: false = SYN reinjected unchanged (never reaches the listener). Windows/macOS: also gates the
//!     UDP/443 (QUIC) drop. Linux ignores it (nft cannot match a PID): every TCP flow is captured.
//!   - `is_own_port(port)`: true if ProxyLine owns this local TCP port, i.e. core's
//!     `OwnPorts` contains `(Proto::Tcp, port)`. Checked before any PID lookup (Windows).
//! - ProxyLine's own PID is always passed through by the Windows backend; the router must still force own-PID
//!   flows Direct (Linux/macOS capture them).
//! - [`bypass_opts`] returns plain fields to copy into `core::net::OutboundOpts { mark, bind_if, .. }`:
//!   Linux `mark = Some(0x5050)`; macOS `bind_if` = primary interface index (re-resolved lazily every 5 s,
//!   so call it again every 5 s and after `ENETUNREACH`); Windows both `None`.
//! - [`cleanup`] removes leftover redirect state without a running engine (`proxyline stop --cleanup`).
//! - [`is_elevated`] for the `run --capture` precheck.
//!
//! Linux: `start` installs a panic hook and SIGINT/SIGTERM/SIGHUP handlers that delete the nft table while
//! capture is active; a signal then `exit(128 + sig)`s only if the binary has not exited on its own within 3 s.
//! A hard crash (SIGKILL/OOM) leaves the redirect: TCP is blackholed until `cleanup()`.
//! QUIC: Linux drops UDP/443 globally when `block_quic` is true, so pass
//! `capture.block_quic && any_non_direct_rule`; restart capture when that flips.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod nft;
#[cfg_attr(not(feature = "windivert"), allow(dead_code))]
mod procinfo;
pub use procinfo::{RunningApp, running_apps};
#[cfg(all(windows, feature = "windivert"))]
mod reflect;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(windows)]
mod windows;

#[cfg(target_os = "linux")]
use self::linux as backend;
#[cfg(target_os = "macos")]
use self::macos as backend;
#[cfg(all(windows, feature = "windivert"))]
use self::windows as backend;

/// Asked by the backend for each new flow; implemented by the binary on top of core's router.
pub trait Policy: Send + Sync + 'static {
    /// Can any non-Direct rule apply to a flow from `pid`/`exe` to `dst`? (true if any domain rule exists.)
    fn wants_capture(&self, pid: u32, exe: Option<&Path>, dst: IpAddr) -> bool;
    /// Is `port` a local TCP port of a socket ProxyLine itself opened (core `OwnPorts`)?
    fn is_own_port(&self, port: u16) -> bool;
}

/// Any byte stream (`tokio::net::TcpStream` on Windows/Linux, ipstack stream on macOS).
pub trait Io: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Io for T {}

/// One captured TCP connection, already accepted; the app believes it talks to `orig_dst`.
pub struct CapturedConn {
    pub stream: Box<dyn Io>,
    pub orig_dst: SocketAddr,
    pub pid: Option<u32>,
    pub exe: Option<PathBuf>,
}

pub struct CaptureConfig {
    /// Transparent listener port (Windows/Linux). 0 = OS picks.
    pub redirect_port: u16,
    pub policy: Arc<dyn Policy>,
    /// Linux only: destinations never redirected, as (network address, prefix length).
    pub bypass_cidrs: Vec<(IpAddr, u8)>,
    /// Windows/macOS: enable the PID-scoped UDP/443 drop. Linux: drop ALL UDP/443 (pass false when no
    /// non-Direct rule exists).
    pub block_quic: bool,
}

/// Plain loop-prevention fields for `core::net::OutboundOpts`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BypassOpts {
    pub mark: Option<u32>,
    pub bind_if: Option<u32>,
}

/// Linux `SO_MARK` value set on ProxyLine's own sockets; nft returns early for it.
pub const LINUX_MARK: u32 = 0x5050;

pub fn bypass_opts() -> BypassOpts {
    #[cfg(target_os = "linux")]
    return BypassOpts { mark: Some(LINUX_MARK), bind_if: None };
    #[cfg(target_os = "macos")]
    return BypassOpts { mark: None, bind_if: macos::primary_if_index() };
    #[allow(unreachable_code)]
    BypassOpts::default()
}

/// Running capture; `stop()` or drop tears it down (handles closed / nft table deleted / routes removed).
pub struct Capture(#[allow(dead_code)] Running);

impl Capture {
    pub fn stop(self) {}
}

#[cfg(any(all(windows, feature = "windivert"), target_os = "linux", target_os = "macos"))]
use backend::Running;
#[cfg(not(any(all(windows, feature = "windivert"), target_os = "linux", target_os = "macos")))]
struct Running;

/// Starts capture. Needs a tokio runtime and admin/root.
pub async fn start(cfg: CaptureConfig) -> io::Result<(Capture, mpsc::Receiver<CapturedConn>)> {
    if !is_elevated() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "capture requires administrator/root privileges (run elevated, or use proxy-only mode)",
        ));
    }
    #[cfg(any(all(windows, feature = "windivert"), target_os = "linux", target_os = "macos"))]
    {
        let (running, rx) = backend::start(cfg).await?;
        Ok((Capture(running), rx))
    }
    #[cfg(not(any(all(windows, feature = "windivert"), target_os = "linux", target_os = "macos")))]
    {
        let _ = (cfg, Running);
        Err(io::Error::new(io::ErrorKind::Unsupported, "capture is not available in this build"))
    }
}

/// Removes leftover redirect state (Linux nft table, macOS utun routes) without a running engine.
pub fn cleanup() -> io::Result<()> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    return backend::cleanup();
    #[allow(unreachable_code)]
    Ok(())
}

pub fn is_elevated() -> bool {
    #[cfg(windows)]
    // SAFETY: no arguments, no preconditions.
    return unsafe { ::windows::Win32::UI::Shell::IsUserAnAdmin() }.as_bool();
    #[cfg(unix)]
    // SAFETY: geteuid has no preconditions.
    return unsafe { libc::geteuid() } == 0;
    #[allow(unreachable_code)]
    false
}

#[cfg(test)]
#[tokio::test]
async fn start_unelevated_is_clear_error() {
    if is_elevated() {
        return;
    }
    struct P;
    impl Policy for P {
        fn wants_capture(&self, _: u32, _: Option<&Path>, _: IpAddr) -> bool {
            false
        }
        fn is_own_port(&self, _: u16) -> bool {
            false
        }
    }
    let cfg = CaptureConfig { redirect_port: 0, policy: Arc::new(P), bypass_cidrs: vec![], block_quic: false };
    let err = start(cfg).await.err().expect("must fail unelevated");
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    assert!(err.to_string().contains("administrator"));
}

#[cfg(all(test, windows, feature = "windivert"))]
#[test]
fn windivert_static_helper_links() {
    // Hand-built IPv4/TCP SYN (20 + 20 bytes, no payload), checksums zeroed.
    let mut pkt = [0u8; 40];
    pkt[0] = 0x45; // v4, IHL 5
    pkt[3] = 40; // total length
    pkt[8] = 64; // TTL
    pkt[9] = 6; // TCP
    pkt[12..16].copy_from_slice(&[10, 0, 0, 1]);
    pkt[16..20].copy_from_slice(&[10, 0, 0, 2]);
    pkt[20..22].copy_from_slice(&1234u16.to_be_bytes());
    pkt[22..24].copy_from_slice(&80u16.to_be_bytes());
    pkt[32] = 0x50; // data offset 5
    pkt[33] = 0x02; // SYN
    // SAFETY: pkt is a valid, writable buffer of the stated length; pAddr may be null.
    let ok = unsafe {
        windivert_sys::WinDivertHelperCalcChecksums(
            pkt.as_mut_ptr().cast(),
            pkt.len() as u32,
            std::ptr::null_mut(),
            windivert_sys::ChecksumFlags::new(),
        )
    };
    assert!(ok.as_bool(), "CalcChecksums failed");
    assert_ne!(u16::from_be_bytes([pkt[10], pkt[11]]), 0, "ip checksum filled");
    assert_ne!(u16::from_be_bytes([pkt[36], pkt[37]]), 0, "tcp checksum filled");
}
