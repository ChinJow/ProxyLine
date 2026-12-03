//! In-process mock upstreams. All bind 127.0.0.1:0 and close at once on a first byte from the
//! wrong protocol, so concurrent probes settle in milliseconds. A mock's exit identity is the
//! 127.0.0.N address its outbound socket binds to; `ip_echo` reports it back.
#![allow(dead_code)] // each test crate uses a different subset

use proxyline_core::config::Upstream;
use proxyline_core::parse::{Protocol, UpstreamSpec};
use proxyline_core::proto::{TargetAddr, http, socks};
use proxyline_core::secret::Secret;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, copy_bidirectional};
use tokio::net::{TcpListener, TcpSocket, TcpStream, UdpSocket};

pub type Auth = Option<(&'static str, &'static str)>;

pub fn exit(n: u8) -> IpAddr {
    Ipv4Addr::new(127, 0, 0, n).into()
}

pub fn upstream(addr: SocketAddr, protocol: Protocol, auth: Auth) -> Upstream {
    let spec = UpstreamSpec {
        protocol,
        host: addr.ip().to_string(),
        port: addr.port(),
        user: auth.map(|a| a.0.to_owned()),
        pass: auth.map(|a| Secret::new(a.1)),
    };
    Upstream { spec, ..Default::default() }
}

async fn serve<F, Fut>(handler: F) -> SocketAddr
where
    F: Fn(TcpStream) -> Fut + Send + 'static,
    Fut: Future<Output = io::Result<()>> + Send + 'static,
{
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            tokio::spawn(handler(s));
        }
    });
    addr
}

/// Peeks the first byte without consuming it.
async fn first_byte(s: &TcpStream) -> io::Result<u8> {
    let mut b = [0u8];
    match s.peek(&mut b).await? {
        0 => Err(io::ErrorKind::UnexpectedEof.into()),
        _ => Ok(b[0]),
    }
}

/// Connects to `target` from `exit`.
async fn connect_from(exit: IpAddr, target: &TargetAddr) -> io::Result<TcpStream> {
    let addrs: Vec<SocketAddr> = match target {
        TargetAddr::Ip(a) => vec![*a],
        TargetAddr::Domain(h, p) => tokio::net::lookup_host((h.as_str(), *p)).await?.collect(),
    };
    let a = addrs.into_iter().find(|a| a.is_ipv4() == exit.is_ipv4()).ok_or(io::ErrorKind::NotFound)?;
    let s = if exit.is_ipv4() { TcpSocket::new_v4()? } else { TcpSocket::new_v6()? };
    s.bind(SocketAddr::new(exit, 0))?;
    s.connect(a).await
}

/// Minimal HTTP server: answers any request with the caller's IP as the body, then closes.
pub async fn ip_echo() -> SocketAddr {
    serve(|mut s| async move {
        let peer = s.peer_addr()?.ip().to_string();
        http::read_head(&mut s).await?;
        let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{peer}", peer.len());
        s.write_all(resp.as_bytes()).await?;
        s.shutdown().await
    })
    .await
}

/// UDP echo server.
pub async fn udp_echo() -> SocketAddr {
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = s.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, from)) = s.recv_from(&mut buf).await {
            let _ = s.send_to(&buf[..n], from).await;
        }
    });
    addr
}

/// HTTP proxy: CONNECT and absolute-form forwarding, optional Basic auth.
pub async fn mock_http_proxy(auth: Auth, exit: IpAddr) -> SocketAddr {
    mock_http(auth, vec![exit]).await
}

/// HTTP proxy whose exit IP rotates on every connection.
pub async fn mock_backconnect(exits: Vec<IpAddr>) -> SocketAddr {
    mock_http(None, exits).await
}

async fn mock_http(auth: Auth, exits: Vec<IpAddr>) -> SocketAddr {
    let n = Arc::new(AtomicUsize::new(0));
    serve(move |s| {
        let exit = exits[n.fetch_add(1, Ordering::Relaxed) % exits.len()];
        async move {
            if first_byte(&s).await?.is_ascii_uppercase() {
                http_proxy(s, auth, exit).await?;
            }
            Ok(())
        }
    })
    .await
}

/// HTTPS-to-proxy: TLS (self-signed via rcgen) in front of the HTTP proxy.
#[cfg(feature = "tls")]
pub async fn mock_https_proxy(auth: Auth, exit: IpAddr) -> SocketAddr {
    use rustls::pki_types::PrivateKeyDer;
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_owned(), "127.0.0.1".to_owned()]).unwrap();
    let key = PrivateKeyDer::Pkcs8(ck.key_pair.serialize_der().into());
    let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![ck.cert.der().clone()], key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    serve(move |s| {
        let acceptor = acceptor.clone();
        async move {
            if first_byte(&s).await? == 0x16 {
                http_proxy(acceptor.accept(s).await?, auth, exit).await?;
            }
            Ok(())
        }
    })
    .await
}

async fn http_proxy<S: AsyncRead + AsyncWrite + Unpin>(mut s: S, auth: Auth, exit: IpAddr) -> io::Result<()> {
    let head = http::read_head(&mut s).await?;
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut req = httparse::Request::new(&mut headers);
    req.parse(&head).map_err(|_| io::ErrorKind::InvalidData)?;
    let (method, path) = (req.method.unwrap_or(""), req.path.unwrap_or(""));
    let is_auth = |h: &&httparse::Header| h.name.eq_ignore_ascii_case("proxy-authorization");
    if let Some((u, p)) = auth
        && req.headers.iter().find(is_auth).map(|h| h.value) != Some(http::basic_auth(u, p).as_bytes())
    {
        return s.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n").await;
    }
    let bad_gateway = b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n";
    if method == "CONNECT" {
        let Ok(mut up) = connect_from(exit, &parse_hostport(path)?).await else {
            return s.write_all(bad_gateway).await;
        };
        s.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await?;
        let _ = copy_bidirectional(&mut s, &mut up).await;
    } else {
        let rest = path.strip_prefix("http://").ok_or(io::ErrorKind::InvalidData)?;
        let (hp, origin) = rest.find('/').map_or((rest, "/"), |i| (&rest[..i], &rest[i..]));
        let Ok(mut up) = connect_from(exit, &parse_hostport(hp)?).await else {
            return s.write_all(bad_gateway).await;
        };
        let mut fwd = format!("{method} {origin} HTTP/1.1\r\n");
        for h in req.headers.iter().filter(|h| !is_auth(h)) {
            fwd.push_str(&format!("{}: {}\r\n", h.name, String::from_utf8_lossy(h.value)));
        }
        fwd.push_str("\r\n");
        up.write_all(fwd.as_bytes()).await?;
        let _ = copy_bidirectional(&mut s, &mut up).await;
    }
    Ok(())
}

fn parse_hostport(s: &str) -> io::Result<TargetAddr> {
    if let Ok(a) = s.parse() {
        return Ok(TargetAddr::Ip(a));
    }
    let (h, p) = s.rsplit_once(':').ok_or(io::ErrorKind::InvalidData)?;
    Ok(TargetAddr::Domain(h.to_owned(), p.parse().map_err(|_| io::ErrorKind::InvalidData)?))
}

async fn read_cstr(s: &mut TcpStream) -> io::Result<String> {
    let mut v = Vec::new();
    loop {
        match s.read_u8().await? {
            0 => return String::from_utf8(v).map_err(|_| io::ErrorKind::InvalidData.into()),
            _ if v.len() > 255 => return Err(io::ErrorKind::InvalidData.into()),
            b => v.push(b),
        }
    }
}

/// SOCKS4 and 4a (user id ignored).
pub async fn mock_socks4(exit: IpAddr) -> SocketAddr {
    serve(move |mut s| async move {
        if first_byte(&s).await? != 4 {
            return Ok(());
        }
        let mut h = [0u8; 8];
        s.read_exact(&mut h).await?;
        read_cstr(&mut s).await?;
        let port = u16::from_be_bytes([h[2], h[3]]);
        let target = match h[4..8] {
            [0, 0, 0, x] if x != 0 => TargetAddr::Domain(read_cstr(&mut s).await?, port),
            [a, b, c, d] => TargetAddr::Ip(SocketAddr::new(Ipv4Addr::new(a, b, c, d).into(), port)),
            _ => unreachable!(),
        };
        if h[1] != 1 {
            return s.write_all(&[0, 0x5B, 0, 0, 0, 0, 0, 0]).await;
        }
        match connect_from(exit, &target).await {
            Ok(mut up) => {
                s.write_all(&[0, 0x5A, 0, 0, 0, 0, 0, 0]).await?;
                let _ = copy_bidirectional(&mut s, &mut up).await;
                Ok(())
            }
            Err(_) => s.write_all(&[0, 0x5B, 0, 0, 0, 0, 0, 0]).await,
        }
    })
    .await
}

async fn read_field(s: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut v = vec![0u8; s.read_u8().await? as usize];
    s.read_exact(&mut v).await?;
    Ok(v)
}

/// SOCKS5 CONNECT only; no-auth, or user/pass when `auth` is set.
pub async fn mock_socks5_min(auth: Auth, exit: IpAddr) -> SocketAddr {
    serve(move |mut s| async move {
        if first_byte(&s).await? != 5 {
            return Ok(());
        }
        let mut g = [0u8; 2];
        s.read_exact(&mut g).await?;
        let mut methods = vec![0u8; g[1] as usize];
        s.read_exact(&mut methods).await?;
        let want = if auth.is_some() { 2 } else { 0 };
        if !methods.contains(&want) {
            return s.write_all(&[5, 0xFF]).await;
        }
        s.write_all(&[5, want]).await?;
        if let Some((u, p)) = auth {
            s.read_u8().await?;
            let ok = read_field(&mut s).await? == u.as_bytes() && read_field(&mut s).await? == p.as_bytes();
            s.write_all(&[1, if ok { 0 } else { 1 }]).await?;
            if !ok {
                return Ok(());
            }
        }
        let mut r = [0u8; 3];
        s.read_exact(&mut r).await?;
        let target = socks::read_addr(&mut s).await?;
        let reply = |code| [5, code, 0, 1, 0, 0, 0, 0, 0, 0];
        if r[1] != socks::CMD_CONNECT {
            return s.write_all(&reply(7)).await;
        }
        match connect_from(exit, &target).await {
            Ok(mut up) => {
                s.write_all(&reply(0)).await?;
                let _ = copy_bidirectional(&mut s, &mut up).await;
                Ok(())
            }
            Err(_) => s.write_all(&reply(5)).await,
        }
    })
    .await
}

/// SOCKS5 with UDP ASSOCIATE (fast-socks5 server). BND.ADDR in the reply is `reply_ip`.
pub async fn mock_socks5_udp(reply_ip: IpAddr) -> SocketAddr {
    use fast_socks5::server::{Socks5ServerProtocol, run_udp_proxy};
    use fast_socks5::{ReplyError, Socks5Command};
    serve(move |s| async move {
        let (proto, cmd, target) = Socks5ServerProtocol::accept_no_auth(s)
            .await
            .map_err(io::Error::other)?
            .read_command()
            .await
            .map_err(io::Error::other)?;
        let lo = Some(Ipv4Addr::LOCALHOST.into());
        match cmd {
            Socks5Command::UDPAssociate => {
                run_udp_proxy(proto, &target, lo, reply_ip, lo).await.map_err(io::Error::other)?;
            }
            _ => proto.reply_error(&ReplyError::CommandNotSupported).await.map_err(io::Error::other)?,
        }
        Ok(())
    })
    .await
}

/// Accepts and immediately closes: what every mock does on the wrong protocol.
pub async fn closer() -> SocketAddr {
    serve(|s| async move {
        drop(s);
        Ok(())
    })
    .await
}
