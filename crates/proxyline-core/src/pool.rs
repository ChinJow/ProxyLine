//! Member selection for rotating ports and pool targets.
//!
//! Stickiness pins the pool *member*, not the exit IP: a backconnect member's provider may still
//! rotate its exit behind the same member.

use crate::config::{Pool, StickyKey, Strategy, UpstreamId};
use crate::inbound::Member;
use rand::Rng;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// What a connection offers as a sticky key. Missing keys mean no stickiness (round-robin).
#[derive(Clone, Copy, Debug, Default)]
pub struct PickKey<'a> {
    pub client: Option<IpAddr>,
    /// Owning executable (captured traffic only).
    pub process: Option<&'a str>,
    /// Requested or sniffed host name, else the target IP.
    pub domain: Option<&'a str>,
    /// SOCKS5 username (the session tag; inbound accepts any credentials).
    pub username: Option<&'a str>,
}

/// A pool's config, resolved members and rotation state. Shared as [`PoolRt`].
#[derive(Debug)]
pub struct PoolState {
    pub pool: Pool,
    pub members: Vec<Arc<Member>>,
    /// Index of the current (manual/timed) or next (round-robin) member.
    cursor: usize,
    switched: Option<Instant>,
    sticky: HashMap<String, (UpstreamId, Instant)>,
}

pub type PoolRt = Mutex<PoolState>;

pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl PoolState {
    pub fn new(pool: Pool, members: Vec<Arc<Member>>) -> Self {
        Self { pool, members, cursor: 0, switched: None, sticky: HashMap::new() }
    }

    /// Round-robin over `members`, no failover: a 1:1 port is this with one member.
    pub fn fixed(members: Vec<Arc<Member>>) -> Self {
        let pool = Pool {
            name: String::new(),
            members: members.iter().map(|m| m.up.id).collect(),
            strategy: Strategy::RoundRobin,
            sticky_key: StickyKey::ClientAddr,
            ttl_secs: 0,
            on_failure: false,
            listen_port: None,
        };
        Self::new(pool, members)
    }

    /// Replaces config and members, keeping the rotation position.
    pub fn update(&mut self, pool: Pool, members: Vec<Arc<Member>>) {
        if pool.strategy != self.pool.strategy || pool.sticky_key != self.pool.sticky_key {
            self.sticky.clear();
        }
        self.pool = pool;
        self.members = members;
    }

    /// The member the next pick prefers (for display).
    pub fn current(&self) -> Option<UpstreamId> {
        let n = self.members.len();
        (n > 0).then(|| self.members[self.cursor % n].up.id)
    }

    /// Chooses a member, skipping those `skip` rejects (Dead or already tried). If every member
    /// is skipped, all are candidates again: health can be wrong, and a dial is the real test.
    pub fn pick(&mut self, key: &PickKey, now: Instant, skip: impl Fn(UpstreamId) -> bool) -> Option<Arc<Member>> {
        let n = self.members.len();
        if n == 0 {
            return None;
        }
        let mut ok: Vec<bool> = self.members.iter().map(|m| !skip(m.up.id)).collect();
        if !ok.contains(&true) {
            ok.fill(true);
        }
        // First candidate at or after `from`, cyclically.
        let from = |from: usize| (0..n).map(|i| (from + i) % n).find(|&i| ok[i]).expect("at least one candidate");
        let ttl = Duration::from_secs(self.pool.ttl_secs);
        let i = match self.pool.strategy {
            Strategy::RoundRobin => self.next(from(self.cursor)),
            Strategy::Random => {
                let c: Vec<usize> = (0..n).filter(|&i| ok[i]).collect();
                c[rand::thread_rng().gen_range(0..c.len())]
            }
            Strategy::Timed => {
                let since = *self.switched.get_or_insert(now);
                if now.duration_since(since) >= ttl {
                    self.cursor = (self.cursor + 1) % n;
                    self.switched = Some(now);
                }
                from(self.cursor)
            }
            Strategy::Manual => from(self.cursor),
            Strategy::Sticky => {
                let k = match self.pool.sticky_key {
                    StickyKey::ClientAddr => key.client.map(|c| c.to_string()),
                    StickyKey::ClientProcess => key.process.map(str::to_owned),
                    StickyKey::TargetDomain => key.domain.map(str::to_owned),
                    StickyKey::Socks5Username => key.username.map(str::to_owned),
                };
                let pinned = k.as_ref().and_then(|k| self.sticky.get(k)).filter(|(_, at)| now.duration_since(*at) < ttl);
                match pinned.and_then(|(id, _)| (0..n).find(|&i| ok[i] && self.members[i].up.id == *id)) {
                    Some(i) => i,
                    None => {
                        let i = self.next(from(self.cursor));
                        if let Some(k) = k {
                            self.sticky.retain(|_, (_, at)| now.duration_since(*at) < ttl);
                            self.sticky.insert(k, (self.members[i].up.id, now));
                        }
                        i
                    }
                }
            }
        };
        Some(self.members[i].clone())
    }

    fn next(&mut self, i: usize) -> usize {
        self.cursor = (i + 1) % self.members.len();
        i
    }

    /// Manual rotation: the next member becomes current and sticky pins are dropped.
    pub fn rotate(&mut self, now: Instant) {
        if !self.members.is_empty() {
            self.cursor = (self.cursor + 1) % self.members.len();
        }
        self.switched = Some(now);
        self.sticky.clear();
    }

    /// A dial through `id` failed. With `on_failure`, selection moves off it. Returns `on_failure`.
    pub fn failed(&mut self, id: UpstreamId, now: Instant) -> bool {
        if self.pool.on_failure {
            if self.current() == Some(id) && self.pool.strategy != Strategy::RoundRobin {
                self.rotate(now);
            }
            self.sticky.retain(|_, (m, _)| *m != id);
        }
        self.pool.on_failure
    }
}

#[cfg(test)]
fn state(strategy: Strategy, key: StickyKey, ids: &[UpstreamId]) -> PoolState {
    use crate::config::Upstream;
    let members = ids.iter().map(|&id| Arc::new(Member::new(Upstream { id, ..Default::default() }))).collect();
    let mut s = PoolState::fixed(members);
    (s.pool.strategy, s.pool.sticky_key, s.pool.ttl_secs) = (strategy, key, 60);
    s
}

#[cfg(test)]
fn ids(s: &mut PoolState, key: &PickKey, now: Instant, n: usize) -> Vec<UpstreamId> {
    (0..n).map(|_| s.pick(key, now, |_| false).unwrap().up.id).collect()
}

#[test]
fn round_robin_cycles() {
    let mut s = state(Strategy::RoundRobin, StickyKey::ClientAddr, &[1, 2, 3]);
    assert_eq!(ids(&mut s, &PickKey::default(), Instant::now(), 7), [1, 2, 3, 1, 2, 3, 1]);
}

#[test]
fn random_covers_members() {
    let mut s = state(Strategy::Random, StickyKey::ClientAddr, &[1, 2, 3]);
    let seen: std::collections::HashSet<_> = ids(&mut s, &PickKey::default(), Instant::now(), 200).into_iter().collect();
    assert_eq!(seen.len(), 3);
}

#[test]
fn timed_switches_after_interval() {
    let mut s = state(Strategy::Timed, StickyKey::ClientAddr, &[1, 2]);
    let t0 = Instant::now();
    let k = PickKey::default();
    assert_eq!(ids(&mut s, &k, t0, 3), [1, 1, 1]);
    assert_eq!(ids(&mut s, &k, t0 + Duration::from_secs(59), 2), [1, 1]);
    assert_eq!(ids(&mut s, &k, t0 + Duration::from_secs(60), 2), [2, 2]);
    assert_eq!(ids(&mut s, &k, t0 + Duration::from_secs(120), 1), [1]);
}

#[test]
fn sticky_by_client_addr_within_ttl() {
    let mut s = state(Strategy::Sticky, StickyKey::ClientAddr, &[1, 2, 3]);
    let t0 = Instant::now();
    let a = PickKey { client: Some("10.0.0.1".parse().unwrap()), ..Default::default() };
    let b = PickKey { client: Some("10.0.0.2".parse().unwrap()), ..Default::default() };
    assert_eq!(ids(&mut s, &a, t0, 3), [1, 1, 1]);
    assert_eq!(ids(&mut s, &b, t0, 2), [2, 2]);
    assert_eq!(ids(&mut s, &a, t0 + Duration::from_secs(59), 1), [1]);
    // TTL over: re-picked round-robin, then pinned again.
    assert_eq!(ids(&mut s, &a, t0 + Duration::from_secs(60), 2), [3, 3]);
    // No key: plain round-robin.
    assert_eq!(ids(&mut s, &PickKey::default(), t0, 2), [1, 2]);
}

#[test]
fn sticky_by_process() {
    let mut s = state(Strategy::Sticky, StickyKey::ClientProcess, &[1, 2]);
    let t0 = Instant::now();
    let chrome = PickKey { process: Some("chrome.exe"), client: Some("10.0.0.1".parse().unwrap()), ..Default::default() };
    let curl = PickKey { process: Some("curl.exe"), client: Some("10.0.0.1".parse().unwrap()), ..Default::default() };
    assert_eq!(ids(&mut s, &chrome, t0, 2), [1, 1]);
    assert_eq!(ids(&mut s, &curl, t0, 2), [2, 2]);
    assert_eq!(ids(&mut s, &chrome, t0, 1), [1]);
}

#[test]
fn sticky_by_domain() {
    let mut s = state(Strategy::Sticky, StickyKey::TargetDomain, &[1, 2]);
    let t0 = Instant::now();
    let a = PickKey { domain: Some("a.com"), ..Default::default() };
    let b = PickKey { domain: Some("b.com"), ..Default::default() };
    assert_eq!(ids(&mut s, &a, t0, 1), [1]);
    assert_eq!(ids(&mut s, &b, t0, 1), [2]);
    assert_eq!(ids(&mut s, &a, t0, 2), [1, 1]);
}

#[test]
fn sticky_by_socks5_username() {
    let mut s = state(Strategy::Sticky, StickyKey::Socks5Username, &[1, 2, 3]);
    let t0 = Instant::now();
    let tag = |u| PickKey { username: Some(u), ..Default::default() };
    assert_eq!(ids(&mut s, &tag("session-1"), t0, 2), [1, 1]);
    assert_eq!(ids(&mut s, &tag("session-2"), t0, 2), [2, 2]);
    assert_eq!(ids(&mut s, &tag("session-1"), t0, 1), [1]);
    // A pinned member that is skipped (Dead) is replaced and re-pinned.
    assert_eq!(s.pick(&tag("session-1"), t0, |id| id == 1).unwrap().up.id, 3);
    assert_eq!(ids(&mut s, &tag("session-1"), t0, 1), [3]);
}

#[test]
fn manual_only_moves_on_rotate() {
    let mut s = state(Strategy::Manual, StickyKey::ClientAddr, &[1, 2]);
    let t0 = Instant::now();
    let k = PickKey::default();
    assert_eq!(ids(&mut s, &k, t0 + Duration::from_secs(3600), 3), [1, 1, 1]);
    s.rotate(t0);
    assert_eq!((ids(&mut s, &k, t0, 2), s.current()), (vec![2, 2], Some(2)));
    s.rotate(t0);
    assert_eq!(ids(&mut s, &k, t0, 1), [1]);
}

#[test]
fn skips_dead_members() {
    for strategy in [Strategy::RoundRobin, Strategy::Random, Strategy::Timed, Strategy::Manual, Strategy::Sticky] {
        let mut s = state(strategy, StickyKey::ClientAddr, &[1, 2, 3]);
        let k = PickKey { client: Some("10.0.0.1".parse().unwrap()), ..Default::default() };
        for _ in 0..20 {
            let id = s.pick(&k, Instant::now(), |id| id != 2).unwrap().up.id;
            assert_eq!(id, 2, "{strategy:?}");
        }
        // All dead: still picks rather than refusing.
        assert!(s.pick(&k, Instant::now(), |_| true).is_some());
    }
}

#[test]
fn on_failure_advances() {
    let t0 = Instant::now();
    let k = PickKey { username: Some("s"), ..Default::default() };
    for strategy in [Strategy::Manual, Strategy::Timed] {
        let mut s = state(strategy, StickyKey::ClientAddr, &[1, 2]);
        assert!(!s.failed(1, t0), "flag off: no move");
        assert_eq!(ids(&mut s, &k, t0, 1), [1]);
        s.pool.on_failure = true;
        assert!(s.failed(1, t0));
        assert_eq!(ids(&mut s, &k, t0, 2), [2, 2], "{strategy:?}");
    }
    let mut s = state(Strategy::Sticky, StickyKey::Socks5Username, &[1, 2]);
    s.pool.on_failure = true;
    assert_eq!(ids(&mut s, &k, t0, 1), [1]);
    s.failed(1, t0);
    assert_eq!(ids(&mut s, &k, t0, 2), [2, 2]);
}
