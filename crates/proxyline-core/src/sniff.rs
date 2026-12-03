//! Destination host name of a captured flow from its first client bytes: TLS SNI or the HTTP
//! `Host` header. The bytes read here are replayed upstream unchanged.
//!
//! ECH limitation: with Encrypted ClientHello the visible SNI is the *outer* name (for example
//! `cloudflare-ech.com`), so domain rules can miss. App and IP rules still apply.

use crate::proto::TargetAddr;
use std::io;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt};

pub const TIMEOUT: Duration = Duration::from_millis(300);
/// One maximal TLS record plus its header.
const MAX: usize = 5 + 16 * 1024 + 256;

/// Reads from `s` until a host name is found, the bytes can't contain one, the peer stops
/// sending, or `wait` passes. Returns the bytes read (to replay) and the host name.
pub async fn sniff<S: AsyncRead + Unpin>(s: &mut S, wait: Duration) -> io::Result<(Vec<u8>, Option<String>)> {
    let deadline = tokio::time::Instant::now() + wait;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(found) = hostname(&buf) {
            return Ok((buf, found));
        }
        if buf.len() >= MAX {
            return Ok((buf, None));
        }
        match tokio::time::timeout_at(deadline, s.read(&mut chunk)).await {
            Err(_) | Ok(Ok(0)) => return Ok((buf, None)),
            Ok(n) => buf.extend_from_slice(&chunk[..n?]),
        }
    }
}

/// `None`: need more bytes. `Some(None)`: these bytes carry no host name.
pub fn hostname(b: &[u8]) -> Option<Option<String>> {
    match b.first()? {
        0x16 => {
            let len = u16::from_be_bytes([*b.get(3)?, *b.get(4)?]) as usize;
            Some(sni(b.get(5..5 + len)?))
        }
        c if c.is_ascii_uppercase() => http_host(b),
        _ => Some(None),
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (a, b) = self.0.split_at_checked(n)?;
        self.0 = b;
        Some(a)
    }
    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }
    /// A `u8`/`u16` length-prefixed field.
    fn vec8(&mut self) -> Option<&'a [u8]> {
        let n = self.u8()? as usize;
        self.take(n)
    }
    fn vec16(&mut self) -> Option<&'a [u8]> {
        let n = self.u16()? as usize;
        self.take(n)
    }
}

/// `server_name` from a ClientHello handshake message (first record only).
fn sni(hs: &[u8]) -> Option<String> {
    let mut r = Reader(hs);
    if r.u8()? != 1 {
        return None;
    }
    r.take(3 + 2 + 32)?; // length, legacy_version, random
    r.vec8()?; // session id
    r.vec16()?; // cipher suites
    r.vec8()?; // compression methods
    let mut ext = Reader(r.vec16()?);
    while let Some(ty) = ext.u16() {
        let mut d = Reader(ext.vec16()?);
        if ty == 0 {
            let mut list = Reader(d.vec16()?);
            if list.u8()? != 0 {
                return None; // not host_name
            }
            return std::str::from_utf8(list.vec16()?).ok().map(str::to_ascii_lowercase);
        }
    }
    None
}

fn http_host(b: &[u8]) -> Option<Option<String>> {
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut headers);
    match req.parse(b) {
        Ok(httparse::Status::Partial) => None,
        Ok(httparse::Status::Complete(_)) => {
            let host = req.headers.iter().find(|h| h.name.eq_ignore_ascii_case("host"));
            let host = host.and_then(|h| std::str::from_utf8(h.value).ok());
            Some(match host.and_then(|h| crate::inbound::host_port(h.trim(), 80)) {
                Some(TargetAddr::Domain(d, _)) => Some(d),
                _ => None,
            })
        }
        Err(_) => Some(None),
    }
}

#[cfg(test)]
fn client_hello(name: &str) -> Vec<u8> {
    let be16 = |n: usize| (n as u16).to_be_bytes();
    let n = name.as_bytes();
    let mut sni = be16(n.len() + 3).to_vec();
    sni.push(0);
    sni.extend(be16(n.len()));
    sni.extend(n);
    let mut ext = vec![0x00, 0x0a, 0, 2, 0x00, 0x1d]; // supported_groups first
    ext.extend([0, 0]);
    ext.extend(be16(sni.len()));
    ext.extend(sni);
    let mut body = vec![3, 3];
    body.extend([7u8; 32]);
    body.extend([0, 0, 2, 0x13, 0x01, 1, 0]); // session id, one suite, null compression
    body.extend(be16(ext.len()));
    body.extend(ext);
    let mut hs = vec![1];
    hs.extend(&(body.len() as u32).to_be_bytes()[1..]);
    hs.extend(body);
    let mut rec = vec![0x16, 3, 1];
    rec.extend(be16(hs.len()));
    rec.extend(hs);
    rec
}

#[tokio::test]
async fn extracts_sni() {
    use tokio::io::AsyncWriteExt;
    let h = client_hello("WWW.Example.com");
    assert_eq!(hostname(&h), Some(Some("www.example.com".into())));
    for i in 0..h.len() {
        assert_eq!(hostname(&h[..i]), None, "prefix {i} is incomplete");
    }
    // Split across writes; every byte read is returned for replay.
    let (mut a, mut b) = tokio::io::duplex(64 * 1024);
    let h2 = h.clone();
    tokio::spawn(async move {
        a.write_all(&h2[..10]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        a.write_all(&h2[10..]).await.unwrap();
        a.write_all(b"more").await.unwrap();
        tokio::time::sleep(Duration::from_secs(5)).await;
    });
    let (bytes, host) = sniff(&mut b, TIMEOUT).await.unwrap();
    assert_eq!(host.as_deref(), Some("www.example.com"));
    assert!(bytes.starts_with(&h));
}

#[test]
fn extracts_host() {
    let req = b"GET /x HTTP/1.1\r\nUser-Agent: t\r\nHost: Example.COM:8080\r\n\r\n";
    assert_eq!(hostname(req), Some(Some("example.com".into())));
    assert_eq!(hostname(&req[..20]), None);
    assert_eq!(hostname(b"GET / HTTP/1.1\r\nHost: 10.0.0.1\r\n\r\n"), Some(None), "IP literal is no host name");
    assert_eq!(hostname(b"SSH-2.0-OpenSSH\r\n"), Some(None));
    assert_eq!(hostname(&[0x00, 0x01]), Some(None));
}

#[tokio::test]
async fn timeout_returns_none() {
    use tokio::io::AsyncWriteExt;
    // Server-first protocol: the client sends nothing.
    let (_a, mut b) = tokio::io::duplex(1024);
    let t = std::time::Instant::now();
    assert_eq!(sniff(&mut b, TIMEOUT).await.unwrap(), (vec![], None));
    let e = t.elapsed();
    assert!(e >= TIMEOUT && e < Duration::from_secs(3), "{e:?}");
    // A partial ClientHello, then silence: the partial bytes still come back for replay.
    let (mut a, mut b) = tokio::io::duplex(1024);
    a.write_all(&client_hello("x.com")[..20]).await.unwrap();
    let (bytes, host) = sniff(&mut b, TIMEOUT).await.unwrap();
    assert_eq!((bytes.len(), host), (20, None));
}
