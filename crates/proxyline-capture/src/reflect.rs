//! Pure packet rewrites for Windows reflect-NAT (checksums via the WinDivert helper; no driver needed).
//!
//! forward: app `A:sp -> B:dp`  becomes `B:sp -> A:redirect` (inbound), so the listener's peer is `B:sp`.
//! reverse: listener `A:redirect -> B:sp` becomes `B:dp -> A:sp` (inbound), `dp` taken from conntrack.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub const TCP: u8 = 6;
pub const UDP: u8 = 17;
const FIN: u8 = 0x01;
const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const ACK: u8 = 0x10;

/// Parsed IPv4/IPv6 TCP or UDP header fields (IPv6 extension headers are not followed).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Flow {
    pub proto: u8,
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub tcp_flags: u8,
    l4: usize,
}

impl Flow {
    pub fn is_syn(&self) -> bool {
        self.tcp_flags & (SYN | ACK) == SYN
    }
    pub fn is_fin_or_rst(&self) -> bool {
        self.tcp_flags & (FIN | RST) != 0
    }
}

pub fn parse(p: &[u8]) -> Option<Flow> {
    let (proto, src, dst, l4) = match p.first()? >> 4 {
        4 if p.len() >= 20 => {
            let ihl = usize::from(p[0] & 0x0f) * 4;
            let src = IpAddr::V4(Ipv4Addr::new(p[12], p[13], p[14], p[15]));
            let dst = IpAddr::V4(Ipv4Addr::new(p[16], p[17], p[18], p[19]));
            (p[9], src, dst, ihl)
        }
        6 if p.len() >= 40 => {
            let src = IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&p[8..24]).ok()?));
            let dst = IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&p[24..40]).ok()?));
            (p[6], src, dst, 40)
        }
        _ => return None,
    };
    let min = if proto == TCP { 20 } else { 8 };
    if (proto != TCP && proto != UDP) || l4 < 20 || p.len() < l4 + min {
        return None;
    }
    let port = |o: usize| u16::from_be_bytes([p[l4 + o], p[l4 + o + 1]]);
    let tcp_flags = if proto == TCP { p[l4 + 13] } else { 0 };
    Some(Flow { proto, src: SocketAddr::new(src, port(0)), dst: SocketAddr::new(dst, port(2)), tcp_flags, l4 })
}

/// Forward reflect (see module doc). Returns false if `p` is not TCP.
pub fn forward(p: &mut [u8], redirect_port: u16) -> bool {
    rewrite(p, 2, redirect_port)
}

/// Reverse reflect (see module doc). Returns false if `p` is not TCP.
pub fn reverse(p: &mut [u8], orig_dst_port: u16) -> bool {
    rewrite(p, 0, orig_dst_port)
}

/// Swap src/dst IP, set the TCP port at offset `port_off` (0 = src, 2 = dst), recompute checksums.
fn rewrite(p: &mut [u8], port_off: usize, port: u16) -> bool {
    let Some(f) = parse(p).filter(|f| f.proto == TCP) else { return false };
    let (a, b, len) = if p[0] >> 4 == 4 { (12, 16, 4) } else { (8, 24, 16) };
    for i in 0..len {
        p.swap(a + i, b + i);
    }
    p[f.l4 + port_off..f.l4 + port_off + 2].copy_from_slice(&port.to_be_bytes());
    // SAFETY: p is a valid, writable buffer of the stated length; pAddr may be null.
    unsafe {
        windivert_sys::WinDivertHelperCalcChecksums(
            p.as_mut_ptr().cast(),
            p.len() as u32,
            std::ptr::null_mut(),
            windivert_sys::ChecksumFlags::new(),
        )
    }
    .as_bool()
}

/// Independent RFC 1071 checks (not the WinDivert helper) so the tests prove the helper's output.
#[cfg(test)]
fn sum16(data: &[u8], mut acc: u32) -> u32 {
    for c in data.chunks(2) {
        acc += u32::from(u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]));
    }
    acc
}

#[cfg(test)]
fn checksums_ok(p: &[u8]) -> bool {
    let fold = |mut s: u32| {
        while s > 0xffff {
            s = (s & 0xffff) + (s >> 16);
        }
        s == 0xffff
    };
    let f = parse(p).unwrap();
    let (pseudo, ip_ok) = if p[0] >> 4 == 4 {
        let seg = (p.len() - f.l4) as u32;
        (sum16(&p[12..20], 6 + seg), fold(sum16(&p[..f.l4], 0)))
    } else {
        ((sum16(&p[8..40], 6 + (p.len() - 40) as u32)), true)
    };
    ip_ok && fold(sum16(&p[f.l4..], pseudo))
}

#[cfg(test)]
fn tcp_packet(src: SocketAddr, dst: SocketAddr, flags: u8, payload: &[u8]) -> Vec<u8> {
    let mut ip = match (src.ip(), dst.ip()) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            let mut h = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, TCP, 0, 0];
            h.extend(s.octets());
            h.extend(d.octets());
            h
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            let mut h = vec![0x60, 0, 0, 0, 0, 0, TCP, 64];
            h.extend(s.octets());
            h.extend(d.octets());
            h
        }
        _ => unreachable!(),
    };
    let mut tcp = vec![0u8; 20];
    tcp[0..2].copy_from_slice(&src.port().to_be_bytes());
    tcp[2..4].copy_from_slice(&dst.port().to_be_bytes());
    tcp[12] = 0x50;
    tcp[13] = flags;
    tcp.extend_from_slice(payload);
    if ip.len() == 20 {
        let total = (20 + tcp.len()) as u16;
        ip[2..4].copy_from_slice(&total.to_be_bytes());
    } else {
        ip[4..6].copy_from_slice(&(tcp.len() as u16).to_be_bytes());
    }
    ip.extend(tcp);
    ip
}

#[cfg(test)]
#[test]
fn reflect_rewrites_v4_and_checksums() {
    let app: SocketAddr = "192.168.1.10:50000".parse().unwrap();
    let dst: SocketAddr = "203.0.113.5:443".parse().unwrap();
    let mut p = tcp_packet(app, dst, SYN, b"hello");
    let f = parse(&p).unwrap();
    assert!(f.is_syn() && !f.is_fin_or_rst());
    assert!(forward(&mut p, 18080));
    let r = parse(&p).unwrap();
    assert_eq!(r.src, "203.0.113.5:50000".parse().unwrap(), "listener peer = (orig_dst_ip, src_port)");
    assert_eq!(r.dst, "192.168.1.10:18080".parse().unwrap());
    assert!(checksums_ok(&p), "v4 ip+tcp checksums valid");
    assert!(p.ends_with(b"hello"));
}

#[cfg(test)]
#[test]
fn reflect_v6() {
    let app: SocketAddr = "[2001:db8::10]:50000".parse().unwrap();
    let dst: SocketAddr = "[2001:db8:1::5]:443".parse().unwrap();
    let mut p = tcp_packet(app, dst, SYN, b"x");
    assert!(forward(&mut p, 18080));
    let r = parse(&p).unwrap();
    assert_eq!(r.src, "[2001:db8:1::5]:50000".parse().unwrap());
    assert_eq!(r.dst, "[2001:db8::10]:18080".parse().unwrap());
    assert!(checksums_ok(&p), "v6 tcp checksum valid");
    let mut udp = tcp_packet(app, dst, 0, b"");
    udp[6] = UDP;
    assert!(!forward(&mut udp, 18080), "non-TCP is not reflected");
}

#[cfg(test)]
#[test]
fn reflect_reverse_roundtrip() {
    let app: SocketAddr = "192.168.1.10:50000".parse().unwrap();
    let dst: SocketAddr = "203.0.113.5:443".parse().unwrap();
    let mut syn = tcp_packet(app, dst, SYN, b"");
    assert!(forward(&mut syn, 18080));
    let seen = parse(&syn).unwrap();
    // The listener answers its peer: A:redirect -> B:sp.
    let mut reply = tcp_packet(seen.dst, seen.src, SYN | ACK, b"");
    assert!(reverse(&mut reply, dst.port()));
    let r = parse(&reply).unwrap();
    assert_eq!((r.src, r.dst), (dst, app), "app sees the reply from orig_dst");
    assert!(checksums_ok(&reply));
}
