//! The engine: owns the config, the local listeners (one per upstream, 1:1, plus one per pool:
//! the rotating ports), health checks and the shared stats. Frontends change it through
//! [`EngineOp`] ([`Engine::apply`]) and read it through [`Snapshot`].

use crate::config::{Capture, Config, Health, HealthMode, Pool, Rule, Theme, Upstream, UpstreamId};
use crate::health::{self, HealthState};
use crate::inbound::{self, Ctx, Member, Routes};
use crate::logs;
use crate::net::OutboundOpts;
use crate::parse::{self, LineError, Protocol};
use crate::pool::{PoolState, lock};
use crate::stats::StatsSnapshot;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::watch;
use tokio::task::AbortHandle;

pub struct Engine {
    /// Where the config is persisted; `None` keeps everything in memory.
    path: Option<PathBuf>,
    ctx: Arc<Ctx>,
    st: Mutex<State>,
    /// Bumped after every config change, start and stop (see [`Engine::subscribe`]).
    changed: watch::Sender<()>,
    /// Set by the binary that owns OS capture; vets `SetCapture` before it is stored.
    capture_check: OnceLock<CaptureCheck>,
}

/// Rejects a capture config this process can't run (e.g. not elevated), with a user-facing reason.
pub type CaptureCheck = fn(&Capture) -> Result<(), String>;

#[derive(Default)]
struct State {
    cfg: Config,
    running: bool,
    ports: HashMap<Key, Port>,
    /// Stats ticker and health loop.
    tasks: Vec<AbortHandle>,
}

/// A local listener: an upstream's 1:1 port or a pool's rotating port.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Key {
    Up(UpstreamId),
    Pool(String),
}

#[derive(Default)]
struct Port {
    task: Option<AbortHandle>,
    error: Option<String>,
}

impl Port {
    fn close(&mut self) {
        if let Some(t) = self.task.take() {
            t.abort();
        }
    }

    fn listening(&self) -> bool {
        self.task.as_ref().is_some_and(|t| !t.is_finished())
    }
}

/// Where an op comes from. Remote ops (control-plane token holders) may not expose the proxy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    Local,
    Remote,
}

/// Every mutating engine call, as data. **Data only, never filesystem paths**: an elevated
/// engine accepts ops from token holders, so no op may name a file (frontends read a `.txt`
/// themselves and send `Import { text }`), and the config dir, log path and `control.json`
/// location can't be changed through any op.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum EngineOp {
    Import { text: String },
    /// The id is assigned by the engine.
    AddUpstream { upstream: Upstream },
    /// Unknown ids are skipped; an error only if none matched.
    RemoveUpstreams { ids: Vec<UpstreamId> },
    /// `Auto` re-probes. Health of the changed upstreams starts over.
    SetProtocol { ids: Vec<UpstreamId>, protocol: Protocol },
    /// Adds the pool, or replaces the one with the same name.
    UpsertPool { pool: Pool },
    RemovePool { name: String },
    Rotate { pool: String },
    /// `None` appends; `Some(i)` replaces rule `i` (or appends when `i == len`).
    UpsertRule { index: Option<usize>, rule: Rule },
    MoveRule { from: usize, to: usize },
    RemoveRule { index: usize },
    SetCapture { capture: Capture },
    SetHealth { health: Health },
    SetTheme { theme: Theme },
    /// Rejected from `Origin::Remote` unless loopback.
    SetBindAddr { addr: IpAddr },
}

macro_rules! op_kinds {
    ($($k:ident),* $(,)?) => {
        /// Data-less mirror of [`EngineOp`], for TUI key maps and GUI callbacks.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
        pub enum OpKind { $($k),* }

        impl OpKind {
            /// Every kind (generated from the same list as the enum, so it can't miss one).
            pub const ALL: &[OpKind] = &[$(OpKind::$k),*];
        }
    };
}

op_kinds!(
    Import,
    AddUpstream,
    RemoveUpstreams,
    SetProtocol,
    UpsertPool,
    RemovePool,
    Rotate,
    UpsertRule,
    MoveRule,
    RemoveRule,
    SetCapture,
    SetHealth,
    SetTheme,
    SetBindAddr,
);

impl EngineOp {
    /// Exhaustive: a new op won't compile until it has an [`OpKind`].
    pub fn kind(&self) -> OpKind {
        match self {
            Self::Import { .. } => OpKind::Import,
            Self::AddUpstream { .. } => OpKind::AddUpstream,
            Self::RemoveUpstreams { .. } => OpKind::RemoveUpstreams,
            Self::SetProtocol { .. } => OpKind::SetProtocol,
            Self::UpsertPool { .. } => OpKind::UpsertPool,
            Self::RemovePool { .. } => OpKind::RemovePool,
            Self::Rotate { .. } => OpKind::Rotate,
            Self::UpsertRule { .. } => OpKind::UpsertRule,
            Self::MoveRule { .. } => OpKind::MoveRule,
            Self::RemoveRule { .. } => OpKind::RemoveRule,
            Self::SetCapture { .. } => OpKind::SetCapture,
            Self::SetHealth { .. } => OpKind::SetHealth,
            Self::SetTheme { .. } => OpKind::SetTheme,
            Self::SetBindAddr { .. } => OpKind::SetBindAddr,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OpResult {
    Done,
    /// `Import` / `AddUpstream`: the new ids and the rejected lines (redacted).
    Added { ids: Vec<UpstreamId>, errors: Vec<String> },
}

/// Read-only view for frontends and the control plane. Never carries passwords.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Snapshot {
    pub running: bool,
    pub bind_addr: IpAddr,
    pub upstreams: Vec<UpstreamRow>,
    pub pools: Vec<PoolRow>,
    /// Ordered; first match wins (captured traffic only).
    pub rules: Vec<Rule>,
    pub capture: Capture,
    pub health: Health,
    pub theme: Theme,
    /// Banner texts (e.g. a non-loopback `bind_addr`).
    pub warnings: Vec<String>,
    pub stats: StatsSnapshot,
    /// Log lines after the requested cursor, as `(seq, line)`.
    pub logs: Vec<(u64, String)>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamRow {
    pub id: UpstreamId,
    /// The configured protocol, or the probed one once known.
    pub protocol: Protocol,
    pub host: String,
    pub port: u16,
    pub user: Option<String>,
    pub local_port: Option<u16>,
    pub listening: bool,
    /// Why the local port isn't listening.
    pub error: Option<String>,
    pub health: HealthState,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolRow {
    /// Config, with `listen_port` as assigned.
    pub pool: Pool,
    /// The member the next pick prefers.
    pub current: Option<UpstreamId>,
    pub listening: bool,
    pub error: Option<String>,
}

impl Engine {
    pub fn new(cfg: Config, path: Option<PathBuf>, opts: OutboundOpts) -> Self {
        let ctx = Arc::new(Ctx { opts, ..Default::default() });
        let e = Self { path, ctx, st: Mutex::new(State::default()), changed: watch::channel(()).0, capture_check: OnceLock::new() };
        e.sync(&cfg);
        e.lock().cfg = cfg;
        e
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.st.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Shared connection state, e.g. for handing captured connections to [`inbound::captured`].
    pub fn ctx(&self) -> Arc<Ctx> {
        self.ctx.clone()
    }

    pub fn running(&self) -> bool {
        self.lock().running
    }

    /// Notified after every config change, `start` and `stop` (the capture supervisor follows it).
    pub fn subscribe(&self) -> watch::Receiver<()> {
        self.changed.subscribe()
    }

    /// Installs the `SetCapture` check (first call wins).
    pub fn set_capture_check(&self, check: CaptureCheck) {
        let _ = self.capture_check.set(check);
    }

    /// Binds every local port (a port that fails is reported on its row only), and starts the
    /// stats ticker and the health loop. Must be called inside a tokio runtime.
    pub fn start(&self) {
        let mut st = self.lock();
        if st.running {
            return;
        }
        st.running = true;
        if let Some(w) = bind_warning(st.cfg.bind_addr) {
            tracing::warn!("{w}");
        }
        let keys = all_keys(&st.cfg);
        self.listen(&mut st, &keys);
        self.save(&st.cfg);
        self.ctx.stats.restart_clock();
        let ctx = self.ctx.clone();
        let ticker = tokio::spawn(async move {
            let mut t = tokio::time::interval(Duration::from_secs(1));
            loop {
                t.tick().await;
                ctx.stats.tick();
            }
        });
        // The first round runs right away, so statuses don't sit at Unknown for an interval.
        let ctx = self.ctx.clone();
        let checks = tokio::spawn(async move {
            loop {
                health::round(&ctx).await;
                let secs = ctx.routes().health.interval_secs.max(1);
                tokio::time::sleep(Duration::from_secs(secs)).await;
            }
        });
        st.tasks = vec![ticker.abort_handle(), checks.abort_handle()];
        self.changed.send_replace(());
    }

    /// Closes all listeners and their connections.
    pub fn stop(&self) {
        let mut st = self.lock();
        st.running = false;
        for t in st.tasks.drain(..) {
            t.abort();
        }
        for p in st.ports.values_mut() {
            p.close();
            p.error = None;
        }
        self.changed.send_replace(());
    }

    /// Runs one active health round now (the loop also runs one every `interval_secs`).
    pub async fn check_health(&self) {
        health::round(&self.ctx).await;
    }

    pub fn apply(&self, op: EngineOp, origin: Origin) -> Result<OpResult, String> {
        let done = |r: Result<(), String>| r.map(|()| OpResult::Done);
        match op {
            EngineOp::Import { text } => {
                let (ids, errors) = self.import(&text);
                let errors = errors.iter().map(|e| format!("line {}: {}: {}", e.line_no, e.reason, e.text_redacted)).collect();
                Ok(OpResult::Added { ids, errors })
            }
            EngineOp::AddUpstream { upstream } => Ok(OpResult::Added { ids: vec![self.add_upstream(upstream)], errors: vec![] }),
            EngineOp::RemoveUpstreams { ids } => match self.remove_upstreams(&ids) {
                0 => Err(format!("no upstream {ids:?}")),
                _ => Ok(OpResult::Done),
            },
            EngineOp::SetProtocol { ids, protocol } => done(self.set_protocol(&ids, protocol)),
            EngineOp::UpsertPool { pool } => done(self.upsert_pool(pool)),
            EngineOp::RemovePool { name } => done(self.remove_pool(&name)),
            EngineOp::Rotate { pool } => done(self.rotate(&pool)),
            EngineOp::UpsertRule { index, rule } => done(self.upsert_rule(index, rule)),
            EngineOp::MoveRule { from, to } => done(self.move_rule(from, to)),
            EngineOp::RemoveRule { index } => done(self.remove_rule(index)),
            EngineOp::SetCapture { capture } => done(self.set_capture(capture)),
            EngineOp::SetHealth { health } => done(self.set_health(health)),
            EngineOp::SetTheme { theme } => done(self.set_theme(theme)),
            EngineOp::SetBindAddr { addr } => done(self.set_bind_addr(addr, origin)),
        }
    }

    /// Parses `text` and adds every valid line. Invalid lines are reported, never fatal.
    pub fn import(&self, text: &str) -> (Vec<UpstreamId>, Vec<LineError>) {
        let (specs, errors) = parse::parse_list(text);
        let ids = self.add(specs.into_iter().map(|spec| Upstream { spec, ..Default::default() }).collect());
        (ids, errors)
    }

    /// Adds an upstream (its `id` is assigned here) and, when running, starts its port.
    pub fn add_upstream(&self, up: Upstream) -> UpstreamId {
        self.add(vec![up])[0]
    }

    fn add(&self, ups: Vec<Upstream>) -> Vec<UpstreamId> {
        let mut ids = Vec::new();
        let _ = self.edit(|st| {
            let mut next = st.cfg.upstreams.iter().map(|u| u.id).max().unwrap_or(0);
            for mut up in ups {
                next += 1;
                up.id = next;
                st.cfg.upstreams.push(up);
                ids.push(next);
            }
            Ok(ids.iter().map(|&id| Key::Up(id)).collect())
        });
        ids
    }

    /// Removes the upstreams (also from every pool) and closes their ports. Returns how many
    /// existed.
    pub fn remove_upstreams(&self, ids: &[UpstreamId]) -> usize {
        let ids: HashSet<UpstreamId> = ids.iter().copied().collect();
        let mut n = 0;
        let _ = self.edit(|st| {
            let before = st.cfg.upstreams.len();
            st.cfg.upstreams.retain(|u| !ids.contains(&u.id));
            n = before - st.cfg.upstreams.len();
            if n == 0 {
                return Err(String::new());
            }
            for id in &ids {
                close(st, &Key::Up(*id));
            }
            for p in &mut st.cfg.pools {
                p.members.retain(|m| !ids.contains(m));
            }
            Ok(vec![])
        });
        for id in ids {
            self.ctx.health.forget(id);
        }
        n
    }

    /// Sets the protocol of `ids`; their ports keep listening and switch over for new connections.
    pub fn set_protocol(&self, ids: &[UpstreamId], protocol: Protocol) -> Result<(), String> {
        let ids: HashSet<UpstreamId> = ids.iter().copied().collect();
        let mut changed = Vec::new();
        self.edit(|st| {
            let mut found = false;
            for u in st.cfg.upstreams.iter_mut().filter(|u| ids.contains(&u.id)) {
                found = true;
                if u.spec.protocol != protocol {
                    u.spec.protocol = protocol;
                    changed.push(u.id);
                }
            }
            if found { Ok(vec![]) } else { Err(format!("no upstream {ids:?}")) }
        })?;
        for id in changed {
            self.ctx.health.forget(id);
        }
        Ok(())
    }

    /// Adds `pool` or replaces the one with its name. A replacement without `listen_port` keeps
    /// the old port; the port is rebound only when it changes.
    pub fn upsert_pool(&self, mut pool: Pool) -> Result<(), String> {
        if pool.name.trim().is_empty() {
            return Err("pool name is empty".into());
        }
        self.edit(|st| {
            if let Some(m) = pool.members.iter().find(|m| !st.cfg.upstreams.iter().any(|u| u.id == **m)) {
                return Err(format!("no upstream {m}"));
            }
            let key = Key::Pool(pool.name.clone());
            let listening = st.ports.get(&key).is_some_and(Port::listening);
            match st.cfg.pools.iter_mut().find(|p| p.name == pool.name) {
                Some(old) => {
                    pool.listen_port = pool.listen_port.or(old.listen_port);
                    let rebind = old.listen_port != pool.listen_port || !listening;
                    *old = pool;
                    Ok(if rebind { vec![key] } else { vec![] })
                }
                None => {
                    st.cfg.pools.push(pool);
                    Ok(vec![key])
                }
            }
        })
    }

    pub fn remove_pool(&self, name: &str) -> Result<(), String> {
        self.edit(|st| {
            let n = st.cfg.pools.len();
            st.cfg.pools.retain(|p| p.name != name);
            if st.cfg.pools.len() == n {
                return Err(format!("no pool {name:?}"));
            }
            close(st, &Key::Pool(name.to_owned()));
            Ok(vec![])
        })
    }

    /// Manual rotation: the pool's next member becomes current; sticky pins are dropped.
    pub fn rotate(&self, pool: &str) -> Result<(), String> {
        let rt = self.ctx.routes().pools.get(pool).cloned().ok_or_else(|| format!("no pool {pool:?}"))?;
        lock(&rt).rotate(Instant::now());
        tracing::info!(pool, "rotated");
        Ok(())
    }

    pub fn upsert_rule(&self, index: Option<usize>, rule: Rule) -> Result<(), String> {
        self.edit(|st| {
            let rules = &mut st.cfg.rules;
            match index {
                Some(i) if i < rules.len() => rules[i] = rule,
                None => rules.push(rule),
                Some(i) if i == rules.len() => rules.push(rule),
                Some(i) => return Err(format!("no rule {i}")),
            }
            Ok(vec![])
        })
    }

    pub fn move_rule(&self, from: usize, to: usize) -> Result<(), String> {
        self.edit(|st| {
            let rules = &mut st.cfg.rules;
            if from >= rules.len() || to >= rules.len() {
                return Err(format!("rule index out of range ({} rules)", rules.len()));
            }
            let r = rules.remove(from);
            rules.insert(to, r);
            Ok(vec![])
        })
    }

    pub fn remove_rule(&self, index: usize) -> Result<(), String> {
        self.edit(|st| {
            if index >= st.cfg.rules.len() {
                return Err(format!("no rule {index}"));
            }
            st.cfg.rules.remove(index);
            Ok(vec![])
        })
    }

    /// Stores the capture settings and applies mode/default target to routing at once. The OS
    /// capture backend lives in the binaries: it follows [`Engine::subscribe`], and its
    /// [`CaptureCheck`] can reject the change here (e.g. not elevated).
    pub fn set_capture(&self, capture: Capture) -> Result<(), String> {
        if let Some(check) = self.capture_check.get() {
            check(&capture)?;
        }
        self.edit(|st| {
            st.cfg.capture = capture;
            Ok(vec![])
        })
    }

    /// Takes effect from the next health round.
    pub fn set_health(&self, health: Health) -> Result<(), String> {
        if health.fail_threshold == 0 || health.interval_secs == 0 || health.timeout_secs == 0 {
            return Err("fail_threshold, interval_secs and timeout_secs must be at least 1".into());
        }
        if health.mode == HealthMode::Url && !(health.url.starts_with("http://") || health.url.starts_with("https://")) {
            return Err("health url must start with http:// or https://".into());
        }
        self.edit(|st| {
            st.cfg.health = health;
            Ok(vec![])
        })
    }

    pub fn set_theme(&self, theme: Theme) -> Result<(), String> {
        let hex = theme.accent.strip_prefix('#').filter(|h| h.len() == 6 && h.chars().all(|c| c.is_ascii_hexdigit()));
        if hex.is_none() {
            return Err("accent must be #RRGGBB".into());
        }
        self.edit(|st| {
            st.cfg.theme = theme;
            Ok(vec![])
        })
    }

    /// Rebinds every port when running. A non-loopback address exposes an open proxy, so it is
    /// rejected from `Origin::Remote`; locally it is applied with a warning and a banner.
    pub fn set_bind_addr(&self, addr: IpAddr, origin: Origin) -> Result<(), String> {
        if origin == Origin::Remote && !addr.is_loopback() {
            return Err("change bind_addr locally".into());
        }
        let running = {
            let mut st = self.lock();
            st.cfg.bind_addr = addr;
            self.save(&st.cfg);
            st.running
        };
        self.changed.send_replace(());
        if running {
            self.stop();
            self.start();
        } else if let Some(w) = bind_warning(addr) {
            tracing::warn!("{w}");
        }
        Ok(())
    }

    /// `log_cursor`: the last log sequence number the caller already has (0 for all).
    pub fn snapshot(&self, log_cursor: u64) -> Snapshot {
        let st = self.lock();
        let routes = self.ctx.routes();
        let port = |k: &Key| st.ports.get(k).map_or((false, None), |p| (p.listening(), p.error.clone()));
        let upstreams = st
            .cfg
            .upstreams
            .iter()
            .map(|u| {
                let (listening, error) = port(&Key::Up(u.id));
                let probed = routes.members.get(&u.id).and_then(|m| m.proto.get().copied());
                UpstreamRow {
                    id: u.id,
                    protocol: probed.unwrap_or(u.spec.protocol),
                    host: u.spec.host.clone(),
                    port: u.spec.port,
                    user: u.spec.user.clone(),
                    local_port: u.local_port,
                    listening,
                    error,
                    health: self.ctx.health.get(u.id),
                }
            })
            .collect();
        let pools = st
            .cfg
            .pools
            .iter()
            .map(|p| {
                let (listening, error) = port(&Key::Pool(p.name.clone()));
                let current = routes.pools.get(&p.name).and_then(|rt| lock(rt).current());
                PoolRow { pool: p.clone(), current, listening, error }
            })
            .collect();
        Snapshot {
            running: st.running,
            bind_addr: st.cfg.bind_addr,
            upstreams,
            pools,
            rules: st.cfg.rules.clone(),
            capture: st.cfg.capture.clone(),
            health: st.cfg.health.clone(),
            theme: st.cfg.theme.clone(),
            warnings: bind_warning(st.cfg.bind_addr).into_iter().collect(),
            stats: self.ctx.stats.snapshot(),
            logs: logs::RING.since(log_cursor),
        }
    }

    /// Runs `f` on the state; on success syncs routing, binds the returned ports (when running)
    /// and saves the config.
    fn edit(&self, f: impl FnOnce(&mut State) -> Result<Vec<Key>, String>) -> Result<(), String> {
        let mut st = self.lock();
        let keys = f(&mut st)?;
        self.sync(&st.cfg);
        if st.running {
            self.listen(&mut st, &keys);
        }
        self.save(&st.cfg);
        self.changed.send_replace(());
        Ok(())
    }

    /// Rebuilds routing from `cfg`, keeping existing members (probed protocols) and pool
    /// rotation state.
    fn sync(&self, cfg: &Config) {
        let mut r = self.ctx.routes_mut();
        let Routes { members: old, ups: mut old_ups, pools: mut old_pools, .. } = std::mem::take(&mut *r);
        let members: HashMap<_, _> = cfg
            .upstreams
            .iter()
            .map(|u| {
                let kept = old.get(&u.id).filter(|m| m.up.spec == u.spec).cloned();
                (u.id, kept.unwrap_or_else(|| Arc::new(Member::new(u.clone()))))
            })
            .collect();
        // A 1:1 listener holds its runtime, so a changed member is swapped in place.
        let ups = members
            .iter()
            .map(|(id, m)| match old_ups.remove(id) {
                Some(rt) => {
                    lock(&rt).members = vec![m.clone()];
                    (*id, rt)
                }
                None => (*id, Arc::new(Mutex::new(PoolState::fixed(vec![m.clone()])))),
            })
            .collect();
        let pools = cfg
            .pools
            .iter()
            .map(|p| {
                let ms = p.members.iter().filter_map(|id| members.get(id).cloned()).collect();
                let rt = match old_pools.remove(&p.name) {
                    Some(rt) => {
                        lock(&rt).update(p.clone(), ms);
                        rt
                    }
                    None => Arc::new(Mutex::new(PoolState::new(p.clone(), ms))),
                };
                (p.name.clone(), rt)
            })
            .collect();
        *r = Routes {
            members,
            ups,
            pools,
            rules: cfg.rules.clone(),
            capture: cfg.capture.clone(),
            health: cfg.health.clone(),
        };
    }

    /// Binds the ports of `keys`. Pinned ports are bound as configured. Others take the lowest
    /// free port of `port_range`, skipping ports that are in use or reserved (e.g. Windows
    /// excluded port ranges); the caller persists the chosen ports.
    // Binding is a non-blocking syscall, so one pass is as fast as spawning per port.
    fn listen(&self, st: &mut State, keys: &[Key]) {
        if keys.is_empty() {
            return;
        }
        let keys: HashSet<&Key> = keys.iter().collect();
        let State { cfg, ports, .. } = st;
        let ip = cfg.bind_addr;
        let mut taken: HashSet<u16> =
            cfg.upstreams.iter().filter_map(|u| u.local_port).chain(cfg.pools.iter().filter_map(|p| p.listen_port)).collect();
        let (lo, hi) = (u32::from(cfg.port_range.0), u32::from(cfg.port_range.1));
        let mut next = lo;
        let routes = self.ctx.routes();
        let slots = cfg
            .upstreams
            .iter_mut()
            .map(|u| (Key::Up(u.id), &mut u.local_port))
            .chain(cfg.pools.iter_mut().map(|p| (Key::Pool(p.name.clone()), &mut p.listen_port)));
        for (key, slot) in slots.filter(|(k, _)| keys.contains(k)) {
            let res = match *slot {
                Some(p) => bind((ip, p).into()),
                None => loop {
                    while next <= hi && taken.contains(&(next as u16)) {
                        next += 1;
                    }
                    if next > hi {
                        break Err(io::Error::new(io::ErrorKind::AddrNotAvailable, "no free port left in port_range"));
                    }
                    let p = next as u16;
                    taken.insert(p);
                    match bind((ip, p).into()) {
                        Ok(l) => {
                            *slot = Some(p);
                            break Ok(l);
                        }
                        Err(e) if matches!(e.kind(), io::ErrorKind::AddrInUse | io::ErrorKind::PermissionDenied) => {}
                        Err(e) => break Err(e),
                    }
                },
            };
            let rt = match &key {
                Key::Up(id) => routes.ups.get(id),
                Key::Pool(name) => routes.pools.get(name),
            };
            let rt = rt.cloned().expect("routes are synced before listening");
            let port = ports.entry(key.clone()).or_default();
            port.close();
            match res {
                Ok(l) => {
                    port.task = Some(tokio::spawn(inbound::serve(l, rt, self.ctx.clone())).abort_handle());
                    port.error = None;
                }
                Err(e) => {
                    tracing::warn!("local port for {key:?} not listening: {e}");
                    port.error = Some(e.to_string());
                }
            }
        }
    }

    fn save(&self, cfg: &Config) {
        if let Some(p) = &self.path
            && let Err(e) = cfg.save(p)
        {
            tracing::warn!("saving config failed: {e}");
        }
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.stop();
    }
}

fn all_keys(cfg: &Config) -> Vec<Key> {
    cfg.upstreams.iter().map(|u| Key::Up(u.id)).chain(cfg.pools.iter().map(|p| Key::Pool(p.name.clone()))).collect()
}

fn close(st: &mut State, key: &Key) {
    if let Some(mut p) = st.ports.remove(key) {
        p.close();
    }
}

fn bind(addr: SocketAddr) -> io::Result<tokio::net::TcpListener> {
    let l = std::net::TcpListener::bind(addr)?;
    l.set_nonblocking(true)?;
    tokio::net::TcpListener::from_std(l)
}

fn bind_warning(ip: IpAddr) -> Option<String> {
    (!ip.is_loopback()).then(|| format!("bind_addr {ip} is not loopback: open proxy reachable from network"))
}

/// One instance of `k` (tests and frontends' parity checks).
#[cfg(test)]
fn sample(k: OpKind) -> EngineOp {
    use crate::config::{RuleMatch, StickyKey, Strategy, Target};
    use crate::parse::UpstreamSpec;
    use crate::secret::Secret;
    let spec = UpstreamSpec {
        protocol: Protocol::Socks5,
        host: "h.example".into(),
        port: 1080,
        user: Some("u".into()),
        pass: Some(Secret::new("pw")),
    };
    let pool = Pool {
        name: "p".into(),
        members: vec![1],
        strategy: Strategy::Sticky,
        sticky_key: StickyKey::Socks5Username,
        ttl_secs: 60,
        on_failure: true,
        listen_port: Some(30000),
    };
    let rule = Rule { matcher: RuleMatch::Domain("*.example.com".into()), target: Target::Pool("p".into()) };
    match k {
        OpKind::Import => EngineOp::Import { text: "1.2.3.4:8080:u:pw".into() },
        OpKind::AddUpstream => EngineOp::AddUpstream { upstream: Upstream { spec, ..Default::default() } },
        OpKind::RemoveUpstreams => EngineOp::RemoveUpstreams { ids: vec![1] },
        OpKind::SetProtocol => EngineOp::SetProtocol { ids: vec![1], protocol: Protocol::Http },
        OpKind::UpsertPool => EngineOp::UpsertPool { pool },
        OpKind::RemovePool => EngineOp::RemovePool { name: "p".into() },
        OpKind::Rotate => EngineOp::Rotate { pool: "p".into() },
        OpKind::UpsertRule => EngineOp::UpsertRule { index: Some(0), rule },
        OpKind::MoveRule => EngineOp::MoveRule { from: 0, to: 1 },
        OpKind::RemoveRule => EngineOp::RemoveRule { index: 0 },
        OpKind::SetCapture => EngineOp::SetCapture { capture: Capture::default() },
        OpKind::SetHealth => EngineOp::SetHealth { health: Health::default() },
        OpKind::SetTheme => EngineOp::SetTheme { theme: Theme::default() },
        OpKind::SetBindAddr => EngineOp::SetBindAddr { addr: "127.0.0.1".parse().unwrap() },
    }
}

#[tokio::test]
async fn first_health_round_runs_at_start() {
    use crate::health::Status;
    use crate::parse::UpstreamSpec;
    let (px, checks) = crate::health::mock_proxy(b"").await;
    let health = Health { target: "127.0.0.1:9".into(), interval_secs: 3600, ..Default::default() };
    let e = Engine::new(Config { health, port_range: (42100, 42199), ..Default::default() }, None, OutboundOpts::default());
    let spec = UpstreamSpec { protocol: Protocol::Http, host: "127.0.0.1".into(), port: px.port(), ..Default::default() };
    e.add_upstream(Upstream { spec, ..Default::default() });
    e.start();
    let t0 = std::time::Instant::now();
    while e.snapshot(u64::MAX).upstreams[0].health.status != Status::Alive {
        assert!(t0.elapsed() < Duration::from_secs(5), "no health round right after start");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(checks.load(std::sync::atomic::Ordering::SeqCst), 1, "one round, not one per interval tick");
    e.stop();
}

/// No op can carry a filesystem path: by type review (no `PathBuf`/`Path` field above), and at
/// runtime no serialized value of any op names an existing or absolute path, and no field is
/// named like one.
#[test]
fn engine_op_has_no_path_fields() {
    fn walk(v: &serde_json::Value, k: OpKind) {
        match v {
            serde_json::Value::String(s) => {
                let p = std::path::Path::new(s);
                assert!(s.is_empty() || (!p.exists() && !p.is_absolute()), "{k:?} carries a path-like value {s:?}");
            }
            serde_json::Value::Array(a) => a.iter().for_each(|v| walk(v, k)),
            serde_json::Value::Object(o) => o.iter().for_each(|(name, v)| {
                let n = name.to_ascii_lowercase();
                assert!(!["path", "file", "dir"].iter().any(|w| n.contains(w)), "{k:?} has field {name:?}");
                walk(v, k);
            }),
            _ => {}
        }
    }
    let mut seen = HashSet::new();
    for &k in OpKind::ALL {
        let op = sample(k);
        assert_eq!(op.kind(), k);
        assert!(seen.insert(k));
        let v = serde_json::to_value(&op).unwrap();
        walk(&v, k);
        // Round-trips over the control plane unchanged.
        assert_eq!(serde_json::from_value::<EngineOp>(v).unwrap(), op);
    }
}

#[test]
fn remote_non_loopback_bind_rejected() {
    let e = Engine::new(Config::default(), None, OutboundOpts::default());
    let lan: IpAddr = "0.0.0.0".parse().unwrap();
    let err = e.apply(EngineOp::SetBindAddr { addr: lan }, Origin::Remote).unwrap_err();
    assert!(err.contains("change bind_addr locally"), "{err}");
    let s = e.snapshot(0);
    assert!(s.bind_addr.is_loopback() && s.warnings.is_empty());
    let lo2: IpAddr = "127.0.0.2".parse().unwrap();
    assert_eq!(e.apply(EngineOp::SetBindAddr { addr: lo2 }, Origin::Remote), Ok(OpResult::Done));
    assert_eq!(e.snapshot(0).bind_addr, lo2);
    e.apply(EngineOp::SetBindAddr { addr: lan }, Origin::Local).unwrap();
    let s = e.snapshot(0);
    assert_eq!(s.bind_addr, lan);
    assert_eq!(s.warnings.len(), 1, "local change is applied with a banner");
}

#[test]
fn ops_edit_config() {
    use crate::config::{RuleMatch, Target};
    let e = Engine::new(Config::default(), None, OutboundOpts::default());
    let r = e.apply(EngineOp::Import { text: "1.2.3.4:1\nbad line\n5.6.7.8:2".into() }, Origin::Local).unwrap();
    let OpResult::Added { ids, errors } = r else { panic!("{r:?}") };
    assert_eq!((ids, errors.len()), (vec![1, 2], 1));
    let EngineOp::UpsertPool { mut pool } = sample(OpKind::UpsertPool) else { unreachable!() };
    pool.members = vec![1, 9];
    assert!(e.upsert_pool(pool.clone()).unwrap_err().contains("no upstream 9"));
    pool.members = vec![1, 2];
    e.upsert_pool(pool).unwrap();
    e.rotate("p").unwrap();
    assert_eq!(e.snapshot(0).pools[0].current, Some(2));
    assert!(e.rotate("nope").is_err());
    let rule = |d: &str| Rule { matcher: RuleMatch::Domain(d.into()), target: Target::Direct };
    for d in ["a", "b", "c"] {
        e.upsert_rule(None, rule(d)).unwrap();
    }
    e.move_rule(2, 0).unwrap();
    e.remove_rule(1).unwrap();
    e.upsert_rule(Some(1), rule("z")).unwrap();
    assert_eq!(e.snapshot(0).rules, [rule("c"), rule("z")]);
    assert!(e.upsert_rule(Some(5), rule("x")).is_err());
    assert_eq!(e.remove_upstreams(&[1, 99]), 1);
    assert_eq!(e.remove_upstreams(&[1]), 0);
    assert_eq!(e.snapshot(0).pools[0].pool.members, [2]);
    assert!(e.set_theme(Theme { accent: "orange".into() }).is_err());
    assert!(e.set_health(Health { fail_threshold: 0, ..Default::default() }).is_err());
    e.remove_pool("p").unwrap();
    assert!(e.snapshot(0).pools.is_empty());
}

#[tokio::test]
async fn set_protocol_swaps_the_listening_member() {
    use crate::parse::UpstreamSpec;
    let e = Engine::new(Config::default(), None, OutboundOpts::default());
    let spec = UpstreamSpec { protocol: Protocol::Http, host: "h.example".into(), port: 1, ..Default::default() };
    let id = e.add_upstream(Upstream { spec, ..Default::default() });
    let rt = e.ctx.routes().ups[&id].clone(); // what a 1:1 listener holds
    e.set_protocol(&[id], Protocol::Socks5).unwrap();
    assert_eq!(lock(&rt).members[0].up.spec.protocol, Protocol::Socks5);
    assert_eq!(e.snapshot(0).upstreams[0].protocol, Protocol::Socks5);
    assert!(e.set_protocol(&[99], Protocol::Http).is_err());
}
