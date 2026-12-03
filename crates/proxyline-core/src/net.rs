//! The socket factory. Every outbound socket ProxyLine opens (dial, Direct, health, probe, UDP
//! relay) is created here, so capture bypass (`OutboundOpts`) and own-port tracking can't be missed.

use socket2::{Domain, Socket, Type};
use std::collections::HashSet;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::ops::Deref;
use std::pin::Pin;
use std::sync::atomic::AtomicU32;
use std::sync::{Arc, RwLock};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Proto {
    Tcp,
    Udp,
}

/// Local ports of sockets ProxyLine owns; shared with capture so its own flows are passed through.
pub type OwnPorts = Arc<RwLock<HashSet<(Proto, u16)>>>;

#[derive(Clone, Debug, Default)]
pub struct OutboundOpts {
    /// Linux `SO_MARK`.
    pub mark: Option<u32>,
    /// macOS `IP_BOUND_IF` interface index (0 = none). Shared so capture can re-resolve it while
    /// the engine runs.
    pub bind_if: Arc<AtomicU32>,
    pub own_ports: OwnPorts,
}

/// Removes its port from `OwnPorts` on drop.
#[derive(Debug)]
struct PortGuard {
    ports: OwnPorts,
    key: (Proto, u16),
}

impl PortGuard {
    fn new(sock: &Socket, opts: &OutboundOpts, proto: Proto) -> io::Result<Self> {
        let port = sock.local_addr()?.as_socket().map_or(0, |a| a.port());
        let key = (proto, port);
        opts.own_ports.write().unwrap_or_else(|e| e.into_inner()).insert(key);
        Ok(Self { ports: opts.own_ports.clone(), key })
    }
}

impl Drop for PortGuard {
    fn drop(&mut self) {
        self.ports.write().unwrap_or_else(|e| e.into_inner()).remove(&self.key);
    }
}

fn socket(v6: bool, ty: Type, opts: &OutboundOpts) -> io::Result<Socket> {
    let s = Socket::new(if v6 { Domain::IPV6 } else { Domain::IPV4 }, ty, None)?;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Some(m) = opts.mark {
        s.set_mark(m)?;
    }
    #[cfg(target_vendor = "apple")]
    if let Some(i) = std::num::NonZeroU32::new(opts.bind_if.load(std::sync::atomic::Ordering::Relaxed)) {
        if v6 { s.bind_device_by_index_v6(Some(i))? } else { s.bind_device_by_index_v4(Some(i))? }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
    let _ = opts;
    s.set_nonblocking(true)?;
    Ok(s)
}

fn any_addr(v6: bool) -> SocketAddr {
    let ip: IpAddr = if v6 { Ipv6Addr::UNSPECIFIED.into() } else { Ipv4Addr::UNSPECIFIED.into() };
    SocketAddr::new(ip, 0)
}

/// Outbound TCP: bind port 0, register the port, then connect.
pub async fn tcp_connect(addr: SocketAddr, opts: &OutboundOpts) -> io::Result<TcpConn> {
    let s = socket(addr.is_ipv6(), Type::STREAM, opts)?;
    s.bind(&any_addr(addr.is_ipv6()).into())?;
    let guard = PortGuard::new(&s, opts, Proto::Tcp)?;
    let stream = TcpSocket::from_std_stream(s.into()).connect(addr).await?;
    stream.set_nodelay(true)?;
    Ok(TcpConn { stream, _guard: guard })
}

/// Outbound UDP on `ip:0`, registered like `tcp_connect`.
pub fn udp_bind(ip: IpAddr, opts: &OutboundOpts) -> io::Result<UdpConn> {
    let s = socket(ip.is_ipv6(), Type::DGRAM, opts)?;
    s.bind(&SocketAddr::new(ip, 0).into())?;
    let guard = PortGuard::new(&s, opts, Proto::Udp)?;
    Ok(UdpConn { sock: UdpSocket::from_std(s.into())?, _guard: guard })
}

#[derive(Debug)]
pub struct TcpConn {
    stream: TcpStream,
    _guard: PortGuard,
}

impl Deref for TcpConn {
    type Target = TcpStream;
    fn deref(&self) -> &TcpStream {
        &self.stream
    }
}

impl AsyncRead for TcpConn {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for TcpConn {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[derive(Debug)]
pub struct UdpConn {
    sock: UdpSocket,
    _guard: PortGuard,
}

impl Deref for UdpConn {
    type Target = UdpSocket;
    fn deref(&self) -> &UdpSocket {
        &self.sock
    }
}

#[tokio::test]
async fn tcp_connect_registers_and_unregisters_own_port() {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let opts = OutboundOpts::default();
    let has = |k| opts.own_ports.read().unwrap().contains(&k);

    let c = tcp_connect(l.local_addr().unwrap(), &opts).await.unwrap();
    let port = c.local_addr().unwrap().port();
    let (_srv, peer) = l.accept().await.unwrap();
    assert_eq!(peer.port(), port);
    assert!(has((Proto::Tcp, port)));
    drop(c);
    assert!(!has((Proto::Tcp, port)));

    let u = udp_bind(Ipv4Addr::LOCALHOST.into(), &opts).unwrap();
    let port = u.local_addr().unwrap().port();
    assert!(has((Proto::Udp, port)));
    drop(u);
    assert!(opts.own_ports.read().unwrap().is_empty());
}
