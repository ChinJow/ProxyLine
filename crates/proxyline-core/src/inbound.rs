//! Local listener side (no auth). The first byte picks the protocol: `0x05` SOCKS5, `0x04`
//! SOCKS4/4a, anything else HTTP. Every client connection dials a fresh upstream connection.
//! A local port serves one [`PoolRt`] and never consults routing rules; only [`captured`]
//! connections are routed.

use crate::config::{self, Capture, CaptureMode, Rule, RuleMatch, Target, Upstream, UpstreamId};
use crate::dial::{self, BoxIo, UdpAssoc};
use crate::health;
use crate::net::{self, OutboundOpts, UdpConn};
use crate::parse::Protocol;
use crate::pool::{PickKey, PoolRt, lock};
use crate::probe;
use crate::proto::{TargetAddr, http, socks};
use crate::router::{self, Flow};
use crate::sniff;
use crate::stats::Stats;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::OnceCell;
use tokio::task::JoinSet;

/// Client negotiation plus the upstream dial must finish within this.
const HANDSHAKE: Duration = Duration::from_secs(30);

/// An upstream plus its cached protocol (probed on first use when scheme-less).
#[derive(Debug)]
pub struct Member {
    pub up: Upstream,
    pub proto: OnceCell<Protocol>,
}

impl Member {
    pub fn new(up: Upstream) -> Self {
        Self { up, proto: OnceCell::new() }
    }
}

/// Routing state, kept in sync with the config by the engine.
#[derive(Debug, Default)]
pub struct Routes {
    pub members: HashMap<UpstreamId, Arc<Member>>,
    /// Each upstream's own runtime: its 1:1 port and `Target::Upstream`.
    pub ups: HashMap<UpstreamId, Arc<PoolRt>>,
    pub pools: HashMap<String, Arc<PoolRt>>,
    pub rules: Vec<Rule>,
    pub capture: Capture,
    pub health: config::Health,
}

/// State shared by every listener of an engine.
#[derive(Debug, Default)]
pub struct Ctx {
    pub opts: OutboundOpts,
    pub stats: Stats,
    pub health: health::Table,
    pub(crate) routes: RwLock<Routes>,
}

impl Ctx {
    pub fn routes(&self) -> RwLockReadGuard<'_, Routes> {
        self.routes.read().unwrap_or_else(|e| e.into_inner())
    }

    pub fn routes_mut(&self) -> RwLockWriteGuard<'_, Routes> {
        self.routes.write().unwrap_or_else(|e| e.into_inner())
    }
}

type Client = BufReader<TcpStream>;

/// Accepts on `l` until the task is dropped or aborted; its connections end with it.
/// TCP goes to the member `rt` picks; UDP ASSOCIATE to the first SOCKS5 member it picks.
pub async fn serve(l: TcpListener, rt: Arc<PoolRt>, ctx: Arc<Ctx>) {
    let mut conns = JoinSet::new();
    loop {
        tokio::select! {
            r = l.accept() => match r {
                Ok((c, _)) => {
                    let (rt, ctx) = (rt.clone(), ctx.clone());
                    conns.spawn(async move {
                        if let Err(e) = tracked(&ctx.stats, handle(c, &rt, &ctx)).await {
                            tracing::debug!("client connection failed: {e}");
                        }
                    });
                }
                // Transient (e.g. out of handles): back off instead of spinning.
                Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
            },
            Some(_) = conns.join_next() => {}
        }
    }
}

async fn tracked(stats: &Stats, f: impl Future<Output = io::Result<()>>) -> io::Result<()> {
    stats.conns.fetch_add(1, Relaxed);
    stats.active.fetch_add(1, Relaxed);
    let r = f.await;
    stats.active.fetch_sub(1, Relaxed);
    if r.is_err() {
        stats.failed.fetch_add(1, Relaxed);
    }
    r
}

async fn relay<C: AsyncRead + AsyncWrite + Unpin>(c: &mut C, up: &mut BoxIo, stats: &Stats) {
    let _ = copy_bidirectional(&mut Counted { io: c, stats }, up).await;
}

/// The client side of a relay, counting bytes as they flow (not at close), so the live graph is live.
struct Counted<'a, C> {
    io: &'a mut C,
    stats: &'a Stats,
}

impl<C: AsyncRead + Unpin> AsyncRead for Counted<'_, C> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let r = Pin::new(&mut *self.io).poll_read(cx, buf);
        self.stats.bytes_up.fetch_add((buf.filled().len() - before) as u64, Relaxed);
        r
    }
}

impl<C: AsyncWrite + Unpin> AsyncWrite for Counted<'_, C> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, b: &[u8]) -> Poll<io::Result<usize>> {
        let r = Pin::new(&mut *self.io).poll_write(cx, b);
        if let Poll::Ready(Ok(n)) = r {
            self.stats.bytes_down.fetch_add(n as u64, Relaxed);
        }
        r
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.io).poll_shutdown(cx)
    }
}

/// A connection being served: where it dials and what it offers as sticky keys.
struct Via<'a> {
    rt: &'a PoolRt,
    ctx: &'a Ctx,
    peer: Option<IpAddr>,
    /// SOCKS5 username.
    user: Option<String>,
    /// Owning executable (captured).
    app: Option<String>,
}

enum Next {
    Relay(BoxIo),
    Udp(Box<(UdpAssoc, UdpConn, UdpConn)>),
}

async fn handle(c: TcpStream, rt: &PoolRt, ctx: &Ctx) -> io::Result<()> {
    let (peer, local) = (c.peer_addr()?.ip(), c.local_addr()?.ip());
    let mut c = BufReader::new(c);
    let mut v = Via { rt, ctx, peer: Some(peer), user: None, app: None };
    let next = tokio::time::timeout(HANDSHAKE, negotiate(&mut c, local, &mut v))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "handshake timed out"))??;
    match next {
        Next::Relay(mut up) => {
            relay(&mut c, &mut up, &ctx.stats).await;
            Ok(())
        }
        Next::Udp(u) => {
            let (assoc, client_sock, up_sock) = *u;
            udp_relay(&mut c, peer, assoc, client_sock, up_sock, &ctx.stats).await
        }
    }
}

async fn negotiate(c: &mut Client, local: IpAddr, v: &mut Via<'_>) -> io::Result<Next> {
    match c.fill_buf().await?.first() {
        None => Err(io::ErrorKind::UnexpectedEof.into()),
        Some(5) => socks5(c, local, v).await,
        Some(4) => socks4(c, v).await,
        Some(_) => http_in(c, v).await,
    }
}

type Dial<'a> = Pin<Box<dyn Future<Output = io::Result<BoxIo>> + Send + 'a>>;

/// Picks a member (Dead ones skipped), resolves its protocol and runs `f` with it. A failure that
/// is the member's fault counts toward its health; with `on_failure` the next member is tried,
/// up to 3 attempts in total.
async fn via<'a>(v: &Via<'_>, target: &TargetAddr, f: impl Fn(Arc<Member>, Protocol) -> Dial<'a>) -> io::Result<BoxIo> {
    let domain = match target {
        TargetAddr::Domain(d, _) => d.clone(),
        TargetAddr::Ip(a) => a.ip().to_string(),
    };
    let key = PickKey { client: v.peer, process: v.app.as_deref(), domain: Some(&domain), username: v.user.as_deref() };
    let threshold = v.ctx.routes().health.fail_threshold;
    let mut tried = Vec::new();
    loop {
        let m = lock(v.rt)
            .pick(&key, Instant::now(), |id| tried.contains(&id) || v.ctx.health.is_dead(id))
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no upstream to dial"))?;
        let start = Instant::now();
        let r = match probe::resolve(&m.proto, &m.up, target, &v.ctx.opts).await {
            Some(p) => f(m.clone(), p).await,
            None => Err(io::Error::other("upstream protocol could not be detected")),
        };
        let e = match r {
            Ok(x) => {
                v.ctx.health.record(m.up.id, Some(start.elapsed()), threshold);
                return Ok(x);
            }
            Err(e) => e,
        };
        // The proxy answered but refused the target (not an OS-level refusal): not its fault.
        if e.kind() == io::ErrorKind::ConnectionRefused && e.raw_os_error().is_none() {
            return Err(e);
        }
        v.ctx.health.record(m.up.id, None, threshold);
        tried.push(m.up.id);
        if !lock(v.rt).failed(m.up.id, Instant::now()) || tried.len() >= 3 {
            return Err(e);
        }
    }
}

async fn dial(v: &Via<'_>, target: &TargetAddr) -> io::Result<BoxIo> {
    let opts = &v.ctx.opts;
    via(v, target, |m, p| Box::pin(async move { dial::connect(&m.up, p, target, opts).await })).await
}

/// A captured (redirected) connection to `dst`, owned by `pid`/`exe`. Sniffs SNI/`Host`, routes
/// by the rules, dials by the sniffed host name when there is one, and replays the sniffed bytes.
/// A rule naming a missing upstream or pool fails the connection; it never falls back to Direct.
pub async fn captured<S>(mut c: S, dst: SocketAddr, pid: Option<u32>, exe: Option<String>, ctx: &Ctx) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    tracked(&ctx.stats, async {
        let (head, host) = sniff::sniff(&mut c, sniff::TIMEOUT).await?;
        let (target, rt) = {
            let r = ctx.routes();
            let flow = Flow { pid, exe: exe.as_deref(), dst: dst.ip(), domain: host.as_deref() };
            let own = std::process::id();
            let t = router::route(&r.rules, &r.capture, &flow, own);
            // Unknown owner (Linux/macOS lookup failed): an App rule can't be evaluated, so fail closed
            // instead of letting Include mode send the flow Direct (Windows never reflects such flows).
            let app_rule = |x: &Rule| matches!(x.matcher, RuleMatch::App(_)) && x.target != Target::Direct;
            if t == Target::Direct && pid.is_none() && r.capture.mode == CaptureMode::Include && r.rules.iter().any(app_rule) {
                tracing::warn!("captured connection to {dst} closed: owner process unknown and app rules exist");
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, "owner process unknown"));
            }
            let rt = match &t {
                Target::Upstream(id) => r.ups.get(id).cloned(),
                Target::Pool(name) => r.pools.get(name).cloned(),
                Target::Direct => None,
            };
            (t, rt)
        };
        let mut up: BoxIo = match (target, rt) {
            (Target::Direct, _) => Box::new(net::tcp_connect(dst, &ctx.opts).await?),
            (_, Some(rt)) => {
                let v = Via { rt: &rt, ctx, peer: None, user: None, app: exe.clone() };
                let to = host.clone().map_or(TargetAddr::Ip(dst), |h| TargetAddr::Domain(h, dst.port()));
                dial(&v, &to).await?
            }
            (t, None) => return Err(io::Error::new(io::ErrorKind::NotFound, format!("rule target {t:?} does not exist"))),
        };
        up.write_all(&head).await?;
        relay(&mut c, &mut up, &ctx.stats).await;
        Ok(())
    })
    .await
}

fn socks5_reply(code: u8, bnd: SocketAddr) -> io::Result<Vec<u8>> {
    let mut r = vec![5, code, 0];
    socks::encode_addr(&mut r, &TargetAddr::Ip(bnd))?;
    Ok(r)
}

fn unspecified() -> SocketAddr {
    (Ipv4Addr::UNSPECIFIED, 0).into()
}

async fn socks5(c: &mut Client, local: IpAddr, via: &mut Via<'_>) -> io::Result<Next> {
    let mut g = [0u8; 2];
    c.read_exact(&mut g).await?;
    let mut methods = vec![0u8; g[1] as usize];
    c.read_exact(&mut methods).await?;
    if methods.contains(&2) {
        // Any user/pass is accepted. The username is the `Socks5Username` sticky-pool session
        // tag; the password is read and dropped.
        c.write_all(&[5, 2]).await?;
        let mut v = [0u8; 2];
        c.read_exact(&mut v).await?;
        let mut tag = vec![0u8; v[1] as usize];
        c.read_exact(&mut tag).await?;
        let mut pass = vec![0u8; c.read_u8().await? as usize];
        c.read_exact(&mut pass).await?;
        c.write_all(&[1, 0]).await?;
        via.user = Some(String::from_utf8_lossy(&tag).into_owned());
    } else if methods.contains(&0) {
        c.write_all(&[5, 0]).await?;
    } else {
        c.write_all(&[5, 0xFF]).await?;
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "client offered no usable SOCKS5 method"));
    }
    let mut r = [0u8; 3];
    c.read_exact(&mut r).await?;
    let target = socks::read_addr(c).await?;
    match r[1] {
        socks::CMD_CONNECT => match dial(via, &target).await {
            Ok(up) => {
                c.write_all(&socks5_reply(0, unspecified())?).await?;
                Ok(Next::Relay(up))
            }
            Err(e) => {
                let code = if e.kind() == io::ErrorKind::ConnectionRefused { 5 } else { 1 };
                c.write_all(&socks5_reply(code, unspecified())?).await?;
                Err(e)
            }
        },
        socks::CMD_UDP_ASSOCIATE => udp_setup(c, local, via).await,
        _ => {
            c.write_all(&socks5_reply(7, unspecified())?).await?;
            Err(io::Error::new(io::ErrorKind::Unsupported, "unsupported SOCKS5 command"))
        }
    }
}

/// Picks a SOCKS5 member in the port's strategy order (Dead ones skipped, as for TCP), opens an
/// association on it and two relay sockets: one facing the client (on the listener's IP), one
/// facing the upstream relay. Replies `07` when no member speaks SOCKS5.
async fn udp_setup(c: &mut Client, local: IpAddr, v: &Via<'_>) -> io::Result<Next> {
    let any = TargetAddr::Ip(unspecified());
    let opts = &v.ctx.opts;
    let key = PickKey { client: v.peer, username: v.user.as_deref(), ..Default::default() };
    let mut tried = Vec::new();
    let mut chosen = None;
    // `pick` offers every member again once all are skipped: stop at the first repeat.
    loop {
        let m = lock(v.rt).pick(&key, Instant::now(), |id| tried.contains(&id) || v.ctx.health.is_dead(id));
        let Some(m) = m.filter(|m| !tried.contains(&m.up.id)) else { break };
        tried.push(m.up.id);
        if matches!(probe::resolve(&m.proto, &m.up, &any, opts).await, Some(Protocol::Socks5 | Protocol::Socks5h)) {
            chosen = Some(m);
            break;
        }
    }
    let Some(m) = chosen else {
        c.write_all(&socks5_reply(7, unspecified())?).await?;
        return Err(io::Error::new(io::ErrorKind::Unsupported, "UDP ASSOCIATE needs a SOCKS5 upstream"));
    };
    let setup = async {
        let assoc = dial::udp_associate(&m.up, opts).await?;
        let client_sock = net::udp_bind(local, opts)?;
        let up_ip: IpAddr = if assoc.relay.is_ipv6() { Ipv6Addr::UNSPECIFIED.into() } else { Ipv4Addr::UNSPECIFIED.into() };
        let up_sock = net::udp_bind(up_ip, opts)?;
        io::Result::Ok((assoc, client_sock, up_sock))
    };
    match setup.await {
        Ok((assoc, client_sock, up_sock)) => {
            c.write_all(&socks5_reply(0, client_sock.local_addr()?)?).await?;
            Ok(Next::Udp(Box::new((assoc, client_sock, up_sock))))
        }
        Err(e) => {
            c.write_all(&socks5_reply(1, unspecified())?).await?;
            Err(e)
        }
    }
}

/// Datagrams keep their SOCKS5 UDP header both ways, so they are passed through unchanged.
/// Only the client's IP may send in; only the upstream relay's IP may answer. Ends with either
/// TCP control connection.
async fn udp_relay(c: &mut Client, peer: IpAddr, assoc: UdpAssoc, cs: UdpConn, us: UdpConn, stats: &Stats) -> io::Result<()> {
    let UdpAssoc { mut control, relay } = assoc;
    let (mut from_client, mut from_up) = (vec![0u8; 65536], vec![0u8; 65536]);
    let (mut sink1, mut sink2) = ([0u8; 64], [0u8; 64]);
    let mut client: Option<SocketAddr> = None;
    // Windows reports an earlier ICMP port-unreachable as ConnectionReset on the next recv.
    let fatal = |e: io::Error| (e.kind() != io::ErrorKind::ConnectionReset).then_some(e);
    loop {
        tokio::select! {
            r = cs.recv_from(&mut from_client) => match r {
                Ok((n, from)) if from.ip() == peer => {
                    client = Some(from);
                    stats.bytes_up.fetch_add(n as u64, Relaxed);
                    let _ = us.send_to(&from_client[..n], relay).await;
                }
                Ok(_) => {}
                Err(e) => if let Some(e) = fatal(e) { return Err(e) },
            },
            r = us.recv_from(&mut from_up) => match r {
                Ok((n, from)) if from.ip() == relay.ip() => if let Some(to) = client {
                    stats.bytes_down.fetch_add(n as u64, Relaxed);
                    let _ = cs.send_to(&from_up[..n], to).await;
                },
                Ok(_) => {}
                Err(e) => if let Some(e) = fatal(e) { return Err(e) },
            },
            r = c.read(&mut sink1) => if matches!(r, Ok(0) | Err(_)) { return Ok(()) },
            r = control.read(&mut sink2) => if matches!(r, Ok(0) | Err(_)) { return Ok(()) },
        }
    }
}

/// NUL-terminated field, at most 255 bytes.
async fn read_cstr(c: &mut Client) -> io::Result<Vec<u8>> {
    let mut v = Vec::new();
    (&mut *c).take(256).read_until(0, &mut v).await?;
    if v.pop() != Some(0) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "SOCKS4 field too long"));
    }
    Ok(v)
}

async fn socks4(c: &mut Client, v: &Via<'_>) -> io::Result<Next> {
    let mut h = [0u8; 8];
    c.read_exact(&mut h).await?;
    read_cstr(c).await?; // user id: ignored
    let port = u16::from_be_bytes([h[2], h[3]]);
    let target = match h[4..8] {
        [0, 0, 0, x] if x != 0 => {
            let d = String::from_utf8(read_cstr(c).await?).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 domain"))?;
            TargetAddr::Domain(d, port)
        }
        [a, b, cc, d] => TargetAddr::Ip((Ipv4Addr::new(a, b, cc, d), port).into()),
        _ => unreachable!(),
    };
    let reply = |code| [0, code, 0, 0, 0, 0, 0, 0];
    if h[1] != socks::CMD_CONNECT {
        c.write_all(&reply(0x5B)).await?;
        return Err(io::Error::new(io::ErrorKind::Unsupported, "unsupported SOCKS4 command"));
    }
    match dial(v, &target).await {
        Ok(up) => {
            c.write_all(&reply(socks::SOCKS4_GRANTED)).await?;
            Ok(Next::Relay(up))
        }
        Err(e) => {
            c.write_all(&reply(0x5B)).await?;
            Err(e)
        }
    }
}

/// `host:port`, `[v6]:port`, or `host` with `default` port.
pub(crate) fn host_port(s: &str, default: u16) -> Option<TargetAddr> {
    let (h, p) = match s.rsplit_once(':') {
        Some((h, p)) if !p.contains(']') => (h, p.parse().ok()?),
        _ => (s, default),
    };
    let h = h.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(h);
    if h.is_empty() {
        return None;
    }
    Some(match h.parse::<IpAddr>() {
        Ok(ip) => TargetAddr::Ip((ip, p).into()),
        Err(_) => TargetAddr::Domain(h.to_ascii_lowercase(), p),
    })
}

const HOP_BY_HOP: [&str; 4] = ["connection", "proxy-connection", "keep-alive", "proxy-authorization"];

/// Request head with hop-by-hop headers replaced: `Connection: close` is forced, so one client
/// connection carries one request.
// ponytail: no keep-alive on forwarded plain HTTP; parse responses if per-request reuse matters.
fn forward_head(req: &httparse::Request, uri: &str, auth: Option<&str>) -> Vec<u8> {
    let mut h = format!("{} {uri} HTTP/1.1\r\n", req.method.unwrap_or("GET")).into_bytes();
    for x in req.headers.iter().filter(|x| !HOP_BY_HOP.iter().any(|n| x.name.eq_ignore_ascii_case(n))) {
        h.extend_from_slice(x.name.as_bytes());
        h.extend_from_slice(b": ");
        h.extend_from_slice(x.value);
        h.extend_from_slice(b"\r\n");
    }
    if let Some(a) = auth {
        h.extend_from_slice(format!("Proxy-Authorization: {a}\r\n").as_bytes());
    }
    h.extend_from_slice(b"Connection: close\r\n\r\n");
    h
}

async fn http_in(c: &mut Client, v: &Via<'_>) -> io::Result<Next> {
    const BAD_REQUEST: &[u8] = b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    const BAD_GATEWAY: &[u8] = b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    let bad = |m| io::Error::new(io::ErrorKind::InvalidData, m);
    let head = http::read_head(c).await?;
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut req = httparse::Request::new(&mut headers);
    if !matches!(req.parse(&head), Ok(httparse::Status::Complete(_))) {
        c.write_all(BAD_REQUEST).await?;
        return Err(bad("malformed HTTP request"));
    }
    let path = req.path.unwrap_or("");
    if req.method == Some("CONNECT") {
        let Some(target) = host_port(path, 443) else {
            c.write_all(BAD_REQUEST).await?;
            return Err(bad("bad CONNECT target"));
        };
        return match dial(v, &target).await {
            Ok(up) => {
                c.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").await?;
                Ok(Next::Relay(up))
            }
            Err(e) => {
                c.write_all(BAD_GATEWAY).await?;
                Err(e)
            }
        };
    }
    // Absolute form: http://host[:port]/path
    let rest = path.get(..7).filter(|s| s.eq_ignore_ascii_case("http://")).map(|_| &path[7..]);
    let Some((target, origin)) = rest.and_then(|r| {
        let (hp, origin) = r.find(['/', '?']).map_or((r, "/"), |i| (&r[..i], &r[i..]));
        Some((host_port(hp, 80)?, origin))
    }) else {
        c.write_all(BAD_REQUEST).await?;
        return Err(bad("not a proxy request (expected CONNECT or an absolute URI)"));
    };
    let opts = &v.ctx.opts;
    let (target, req) = (&target, &req);
    let forward = via(v, target, |m, p| Box::pin(async move {
        let up = &m.up;
        if matches!(p, Protocol::Http | Protocol::Https) {
            let mut s = dial::connect_proxy(up, p, opts).await?;
            s.write_all(&forward_head(req, path, dial::proxy_authorization(up).as_deref())).await?;
            Ok(s)
        } else {
            let mut s = dial::connect(up, p, target, opts).await?;
            let origin = if origin.starts_with('?') { format!("/{origin}") } else { origin.to_owned() };
            s.write_all(&forward_head(req, &origin, None)).await?;
            Ok(s)
        }
    }));
    match forward.await {
        Ok(s) => Ok(Next::Relay(s)),
        Err(e) => {
            c.write_all(BAD_GATEWAY).await?;
            Err(e)
        }
    }
}

#[test]
fn host_port_forms() {
    let ip = |s: &str| TargetAddr::Ip(s.parse().unwrap());
    assert_eq!(host_port("1.2.3.4:8080", 80), Some(ip("1.2.3.4:8080")));
    assert_eq!(host_port("[::1]:443", 80), Some(ip("[::1]:443")));
    assert_eq!(host_port("[::1]", 80), Some(ip("[::1]:80")));
    assert_eq!(host_port("Example.com", 80), Some(TargetAddr::Domain("example.com".into(), 80)));
    assert_eq!(host_port("example.com:x", 80), None);
    assert_eq!(host_port(":80", 80), None);
}

/// Bytes show up in the counters while the connection is still open (the live graph), not at close.
#[tokio::test]
async fn relay_counts_while_open() {
    let (mut app, mut client) = tokio::io::duplex(64);
    let (up, mut far) = tokio::io::duplex(64);
    let stats = Arc::new(Stats::default());
    let s = stats.clone();
    let task = tokio::spawn(async move {
        let mut up: BoxIo = Box::new(up);
        relay(&mut client, &mut up, &s).await;
    });
    app.write_all(b"hello").await.unwrap();
    far.read_exact(&mut [0; 5]).await.unwrap();
    far.write_all(b"welcome").await.unwrap();
    app.read_exact(&mut [0; 7]).await.unwrap();
    assert_eq!((stats.bytes_up.load(Relaxed), stats.bytes_down.load(Relaxed)), (5, 7));
    task.abort();
}

/// Linux/macOS hand over flows whose owner lookup failed (pid None). With an App rule that would
/// proxy, Include mode must close them instead of sending them Direct; a known owner still goes Direct.
#[tokio::test]
async fn unknown_owner_with_app_rule_fails_closed() {
    async fn app_conn() -> (TcpStream, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut app = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
        let (conn, _) = l.accept().await.unwrap();
        app.write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n").await.unwrap();
        (app, conn)
    }
    let direct = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dst = direct.local_addr().unwrap();
    let ctx = Arc::new(Ctx::default());
    {
        let mut r = ctx.routes_mut();
        r.rules = vec![Rule { matcher: RuleMatch::App("a.exe".into()), target: Target::Pool("p".into()) }];
        r.capture.mode = CaptureMode::Include;
    }
    let (mut app, conn) = app_conn().await;
    let r = tokio::time::timeout(Duration::from_secs(5), captured(conn, dst, None, None, &ctx)).await.unwrap();
    assert_eq!(r.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(app.read(&mut [0u8; 16]).await.unwrap_or(0), 0, "app connection closed");
    let reached = tokio::time::timeout(Duration::from_millis(200), direct.accept()).await;
    assert!(reached.is_err(), "nothing may reach the destination Direct");

    // Known owner that no App rule matches: Include mode sends it Direct, as before.
    let (_app, conn) = app_conn().await;
    let c = ctx.clone();
    tokio::spawn(async move { captured(conn, dst, Some(42), Some("b.exe".into()), &c).await });
    tokio::time::timeout(Duration::from_secs(5), direct.accept()).await.unwrap().unwrap();
}
