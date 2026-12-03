//! SOCKS4/4a and SOCKS5 (RFC 1928, RFC 1929 user/pass) client side, plus shared address codecs.

use super::TargetAddr;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const CMD_CONNECT: u8 = 1;
pub const CMD_UDP_ASSOCIATE: u8 = 3;
pub const SOCKS4_GRANTED: u8 = 0x5A;

fn err(kind: io::ErrorKind, msg: &'static str) -> io::Error {
    io::Error::new(kind, msg)
}

/// SOCKS4 (or 4a when `use_4a` and the target is a domain) CONNECT. Plain SOCKS4 resolves domains
/// locally. Returns the reply code (`SOCKS4_GRANTED` on success).
pub async fn socks4<S>(s: &mut S, target: &TargetAddr, user: &str, use_4a: bool) -> io::Result<u8>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (ip, port, domain) = match target {
        TargetAddr::Ip(SocketAddr::V4(a)) => (*a.ip(), a.port(), None),
        TargetAddr::Domain(h, p) if use_4a => (Ipv4Addr::new(0, 0, 0, 1), *p, Some(h.as_str())),
        TargetAddr::Domain(h, p) => {
            let a = tokio::net::lookup_host((h.as_str(), *p)).await?.find_map(|a| match a {
                SocketAddr::V4(a) => Some(*a.ip()),
                SocketAddr::V6(_) => None,
            });
            (a.ok_or_else(|| err(io::ErrorKind::NotFound, "no IPv4 address for SOCKS4 target"))?, *p, None)
        }
        TargetAddr::Ip(SocketAddr::V6(_)) => return Err(err(io::ErrorKind::Unsupported, "SOCKS4 cannot reach IPv6")),
    };
    let mut req = vec![4, CMD_CONNECT];
    req.extend(port.to_be_bytes());
    req.extend(ip.octets());
    req.extend(user.as_bytes());
    req.push(0);
    if let Some(d) = domain {
        req.extend(d.as_bytes());
        req.push(0);
    }
    s.write_all(&req).await?;
    let mut r = [0u8; 8];
    s.read_exact(&mut r).await?;
    if r[0] != 0 || !(0x5A..=0x5D).contains(&r[1]) {
        return Err(err(io::ErrorKind::InvalidData, "not a SOCKS4 reply"));
    }
    Ok(r[1])
}

/// Method negotiation: offers user/pass (02) as well as no-auth (00) when `has_auth`.
/// Returns the server's choice (0xFF = none acceptable).
pub async fn socks5_greeting<S>(s: &mut S, has_auth: bool) -> io::Result<u8>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    s.write_all(if has_auth { &[5, 2, 0, 2] } else { &[5, 1, 0] }).await?;
    let mut r = [0u8; 2];
    s.read_exact(&mut r).await?;
    if r[0] != 5 {
        return Err(err(io::ErrorKind::InvalidData, "not a SOCKS5 reply"));
    }
    Ok(r[1])
}

/// Greeting, optional RFC 1929 auth, then `cmd` to `target`. Returns BND.ADDR.
/// SOCKS5 and SOCKS5h both send domains as-is, so name resolution never happens locally.
pub async fn socks5_handshake<S>(
    s: &mut S,
    cmd: u8,
    target: &TargetAddr,
    auth: Option<(&str, &str)>,
) -> io::Result<TargetAddr>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    match (socks5_greeting(s, auth.is_some()).await?, auth) {
        (0, _) => {}
        (2, Some((u, p))) => {
            let (u, p) = (u.as_bytes(), p.as_bytes());
            if u.len() > 255 || p.len() > 255 {
                return Err(err(io::ErrorKind::InvalidInput, "SOCKS5 credentials too long"));
            }
            let mut req = vec![1, u.len() as u8];
            req.extend(u);
            req.push(p.len() as u8);
            req.extend(p);
            s.write_all(&req).await?;
            let mut r = [0u8; 2];
            s.read_exact(&mut r).await?;
            if r[1] != 0 {
                return Err(err(io::ErrorKind::PermissionDenied, "SOCKS5 authentication failed"));
            }
        }
        _ => return Err(err(io::ErrorKind::PermissionDenied, "no acceptable SOCKS5 auth method")),
    }
    let mut req = vec![5, cmd, 0];
    encode_addr(&mut req, target)?;
    s.write_all(&req).await?;
    let mut r = [0u8; 3];
    s.read_exact(&mut r).await?;
    if r[0] != 5 {
        return Err(err(io::ErrorKind::InvalidData, "not a SOCKS5 reply"));
    }
    if r[1] != 0 {
        return Err(io::Error::new(io::ErrorKind::ConnectionRefused, format!("SOCKS5 request rejected ({})", r[1])));
    }
    read_addr(s).await
}

/// ATYP + address + port.
pub fn encode_addr(buf: &mut Vec<u8>, t: &TargetAddr) -> io::Result<()> {
    match t {
        TargetAddr::Ip(SocketAddr::V4(a)) => {
            buf.push(1);
            buf.extend(a.ip().octets());
        }
        TargetAddr::Ip(SocketAddr::V6(a)) => {
            buf.push(4);
            buf.extend(a.ip().octets());
        }
        TargetAddr::Domain(h, _) => {
            let n = u8::try_from(h.len()).map_err(|_| err(io::ErrorKind::InvalidInput, "domain too long"))?;
            buf.push(3);
            buf.push(n);
            buf.extend(h.as_bytes());
        }
    }
    buf.extend(port(t).to_be_bytes());
    Ok(())
}

fn port(t: &TargetAddr) -> u16 {
    match t {
        TargetAddr::Ip(a) => a.port(),
        TargetAddr::Domain(_, p) => *p,
    }
}

/// Reads ATYP + address + port from a stream.
pub async fn read_addr<S: AsyncRead + Unpin>(s: &mut S) -> io::Result<TargetAddr> {
    let atyp = s.read_u8().await?;
    let mut buf = vec![atyp];
    let len = match atyp {
        1 => 6,
        4 => 18,
        3 => {
            let n = s.read_u8().await?;
            buf.push(n);
            n as usize + 2
        }
        _ => return Err(err(io::ErrorKind::InvalidData, "bad SOCKS5 address type")),
    };
    let start = buf.len();
    buf.resize(start + len, 0);
    s.read_exact(&mut buf[start..]).await?;
    decode_addr(&buf).map(|(a, _)| a)
}

/// Parses ATYP + address + port from the start of `b`; returns it and the bytes used.
pub fn decode_addr(b: &[u8]) -> io::Result<(TargetAddr, usize)> {
    let short = || err(io::ErrorKind::InvalidData, "truncated SOCKS5 address");
    let (ip_len, off) = match b.first() {
        Some(1) => (4, 1),
        Some(4) => (16, 1),
        Some(3) => (*b.get(1).ok_or_else(short)? as usize, 2),
        _ => return Err(err(io::ErrorKind::InvalidData, "bad SOCKS5 address type")),
    };
    let end = off + ip_len;
    let p = b.get(end..end + 2).ok_or_else(short)?;
    let p = u16::from_be_bytes([p[0], p[1]]);
    let a = &b[off..end];
    let addr = match b[0] {
        1 => TargetAddr::Ip(SocketAddr::new(IpAddr::from(<[u8; 4]>::try_from(a).unwrap()), p)),
        4 => TargetAddr::Ip(SocketAddr::new(Ipv6Addr::from(<[u8; 16]>::try_from(a).unwrap()).into(), p)),
        _ => {
            let h = std::str::from_utf8(a).map_err(|_| err(io::ErrorKind::InvalidData, "non-UTF-8 domain"))?;
            TargetAddr::Domain(h.to_owned(), p)
        }
    };
    Ok((addr, end + 2))
}

/// SOCKS5 UDP datagram header (RFC 1928 §7): RSV RSV FRAG=0 ATYP ADDR PORT.
pub fn udp_header(target: &TargetAddr) -> io::Result<Vec<u8>> {
    let mut b = vec![0, 0, 0];
    encode_addr(&mut b, target)?;
    Ok(b)
}

/// Splits a SOCKS5 UDP datagram into its address and payload. Fragments are rejected.
pub fn parse_udp(b: &[u8]) -> io::Result<(TargetAddr, &[u8])> {
    if b.len() < 4 || b[2] != 0 {
        return Err(err(io::ErrorKind::InvalidData, "bad or fragmented SOCKS5 UDP datagram"));
    }
    let (a, n) = decode_addr(&b[3..])?;
    Ok((a, &b[3 + n..]))
}

#[test]
fn addr_codec_roundtrip() {
    for t in [
        TargetAddr::Ip("1.2.3.4:80".parse().unwrap()),
        TargetAddr::Ip("[2001:db8::1]:443".parse().unwrap()),
        TargetAddr::Domain("example.com".into(), 8080),
    ] {
        let mut d = udp_header(&t).unwrap();
        d.extend(b"xyz");
        assert_eq!(parse_udp(&d).unwrap(), (t, &b"xyz"[..]));
    }
    assert!(parse_udp(&[0, 0, 1, 1, 1, 2, 3, 4, 0, 80]).is_err());
}
