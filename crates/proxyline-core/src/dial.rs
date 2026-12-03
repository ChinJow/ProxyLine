//! Upstream dialer. Every call opens a fresh connection (backconnect: no pooling, no reuse).

use crate::config::Upstream;
use crate::net::{self, OutboundOpts, TcpConn};
use crate::parse::Protocol;
use crate::proto::{TargetAddr, http, socks};
use crate::secret::Secret;
use std::io;
use std::net::SocketAddr;
use tokio::io::{AsyncRead, AsyncWrite};

pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}
pub type BoxIo = Box<dyn Io>;

/// Tunnel to `target` through `up`. `proto` is the resolved protocol (see `probe::resolve`).
pub async fn connect(up: &Upstream, proto: Protocol, target: &TargetAddr, opts: &OutboundOpts) -> io::Result<BoxIo> {
    use io::ErrorKind::{ConnectionRefused, PermissionDenied};
    let mut s = connect_proxy(up, proto, opts).await?;
    match proto {
        Protocol::Auto => unreachable!("connect_proxy rejects Auto"),
        Protocol::Http | Protocol::Https => match http::connect(&mut s, target, proxy_authorization(up).as_deref()).await? {
            200..=299 => {}
            407 => return Err(io::Error::new(PermissionDenied, "proxy authentication failed (407)")),
            c => return Err(io::Error::new(ConnectionRefused, format!("proxy CONNECT failed ({c})"))),
        },
        Protocol::Socks4 | Protocol::Socks4a => {
            let user = up.spec.user.as_deref().unwrap_or("");
            match socks::socks4(&mut s, target, user, proto == Protocol::Socks4a).await? {
                socks::SOCKS4_GRANTED => {}
                c => return Err(io::Error::new(ConnectionRefused, format!("SOCKS4 request rejected ({c:#x})"))),
            }
        }
        Protocol::Socks5 | Protocol::Socks5h => {
            socks::socks5_handshake(&mut s, socks::CMD_CONNECT, target, auth(up)).await?;
        }
    }
    Ok(s)
}

/// Connection to the proxy itself (TLS for HTTPS), before any handshake. Used directly for
/// absolute-form HTTP forwarding together with [`proxy_authorization`].
pub async fn connect_proxy(up: &Upstream, proto: Protocol, opts: &OutboundOpts) -> io::Result<BoxIo> {
    if proto == Protocol::Auto {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "upstream protocol not resolved"));
    }
    let tcp = tcp_to(up, opts).await?;
    if proto == Protocol::Https {
        return tls_wrap(tcp, &up.spec.host, up.tls_insecure).await;
    }
    Ok(Box::new(tcp))
}

/// TLS client over `s` (proxy TLS, or the health check's `https://` URL).
#[cfg(feature = "tls")]
pub(crate) async fn tls_wrap<S: Io + 'static>(s: S, host: &str, insecure: bool) -> io::Result<BoxIo> {
    Ok(Box::new(crate::proto::tls::connect(s, host, insecure).await?))
}

#[cfg(not(feature = "tls"))]
pub(crate) async fn tls_wrap<S: Io + 'static>(_: S, _: &str, _: bool) -> io::Result<BoxIo> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "built without TLS support"))
}

/// TCP to the upstream's host, trying each resolved address.
pub(crate) async fn tcp_to(up: &Upstream, opts: &OutboundOpts) -> io::Result<TcpConn> {
    let mut last = io::Error::new(io::ErrorKind::NotFound, "upstream host resolved to no address");
    for addr in tokio::net::lookup_host((up.spec.host.as_str(), up.spec.port)).await? {
        match net::tcp_connect(addr, opts).await {
            Ok(c) => return Ok(c),
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// `Proxy-Authorization` value for HTTP(S) upstreams with credentials.
pub fn proxy_authorization(up: &Upstream) -> Option<String> {
    auth(up).map(|(u, p)| http::basic_auth(u, p))
}

pub(crate) fn auth(up: &Upstream) -> Option<(&str, &str)> {
    let pass = up.spec.pass.as_ref().map_or("", Secret::expose);
    up.spec.user.as_deref().map(|u| (u, pass))
}

/// A SOCKS5 UDP association. It lives as long as `control`: drop this to end it.
pub struct UdpAssoc {
    pub control: TcpConn,
    /// Where to send SOCKS5 UDP datagrams (`socks::udp_header`).
    pub relay: SocketAddr,
}

/// UDP ASSOCIATE on a SOCKS5 upstream. A `0.0.0.0`/`::` BND.ADDR is replaced by the upstream's IP.
pub async fn udp_associate(up: &Upstream, opts: &OutboundOpts) -> io::Result<UdpAssoc> {
    let mut control = tcp_to(up, opts).await?;
    let peer = control.peer_addr()?.ip();
    let any = TargetAddr::Ip(SocketAddr::new(std::net::Ipv4Addr::UNSPECIFIED.into(), 0));
    let bnd = socks::socks5_handshake(&mut control, socks::CMD_UDP_ASSOCIATE, &any, auth(up)).await?;
    let TargetAddr::Ip(mut relay) = bnd else {
        return Err(io::Error::new(io::ErrorKind::Unsupported, "SOCKS5 UDP relay given as a domain"));
    };
    if relay.ip().is_unspecified() {
        relay.set_ip(peer);
    }
    Ok(UdpAssoc { control, relay })
}
