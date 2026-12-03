//! Protocol detection for scheme-less upstreams (AC 2).

use crate::config::Upstream;
use crate::dial;
use crate::net::OutboundOpts;
use crate::parse::Protocol;
use crate::proto::{TargetAddr, http, socks};
use std::io;
use std::time::Duration;
use tokio::sync::{OnceCell, Semaphore};
use tokio::task::JoinSet;

pub const PROBE_CAP: Duration = Duration::from_secs(3);
static PROBES: Semaphore = Semaphore::const_new(200);

/// The upstream's protocol: its configured one, or a cached probe result. Only a successful probe
/// is cached, so a failed one is retried on the next call. At most 200 probes run at once.
pub async fn resolve(
    cell: &OnceCell<Protocol>,
    up: &Upstream,
    target: &TargetAddr,
    opts: &OutboundOpts,
) -> Option<Protocol> {
    if up.spec.protocol != Protocol::Auto {
        return Some(up.spec.protocol);
    }
    let detect = || async {
        let _permit = PROBES.acquire().await.map_err(|_| ())?;
        probe(up, target, opts).await.ok_or(())
    };
    cell.get_or_try_init(detect).await.ok().copied()
}

/// Runs the HTTP CONNECT, SOCKS5, SOCKS4 and TLS+CONNECT probes concurrently against `up`;
/// the first valid reply wins. `None` if all fail or `PROBE_CAP` passes.
pub async fn probe(up: &Upstream, target: &TargetAddr, opts: &OutboundOpts) -> Option<Protocol> {
    let mut set = JoinSet::new();
    for p in [
        Protocol::Http,
        Protocol::Socks5,
        Protocol::Socks4,
        #[cfg(feature = "tls")]
        Protocol::Https,
    ] {
        let (up, target, opts) = (up.clone(), target.clone(), opts.clone());
        set.spawn(async move { probe_one(&up, p, &target, &opts).await.ok().flatten() });
    }
    let first = async {
        while let Some(r) = set.join_next().await {
            if let Ok(Some(p)) = r {
                return Some(p);
            }
        }
        None
    };
    tokio::time::timeout(PROBE_CAP, first).await.ok().flatten()
}

/// HTTP proxies answer a well-formed CONNECT with anything but 400; a 400 usually means a TLS port
/// that got plain text.
fn http_reply_ok(code: u16) -> bool {
    (100..600).contains(&code) && code != 400
}

async fn probe_one(up: &Upstream, p: Protocol, target: &TargetAddr, opts: &OutboundOpts) -> io::Result<Option<Protocol>> {
    let mut tcp = dial::tcp_to(up, opts).await?;
    let auth = dial::proxy_authorization(up);
    Ok(match p {
        Protocol::Http => http_reply_ok(http::connect(&mut tcp, target, auth.as_deref()).await?).then_some(p),
        Protocol::Socks5 => {
            socks::socks5_greeting(&mut tcp, up.spec.user.is_some()).await?;
            Some(p)
        }
        Protocol::Socks4 => {
            let domain = matches!(target, TargetAddr::Domain(..));
            let code = socks::socks4(&mut tcp, target, up.spec.user.as_deref().unwrap_or(""), domain).await?;
            Some(if domain && code == socks::SOCKS4_GRANTED { Protocol::Socks4a } else { Protocol::Socks4 })
        }
        #[cfg(feature = "tls")]
        Protocol::Https => {
            // The probe never verifies certificates; dialing later honours `tls_insecure`.
            let mut s = crate::proto::tls::connect(tcp, &up.spec.host, true).await?;
            http_reply_ok(http::connect(&mut s, target, auth.as_deref()).await?).then_some(p)
        }
        _ => None,
    })
}
