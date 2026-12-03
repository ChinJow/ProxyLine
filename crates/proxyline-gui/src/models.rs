//! Core `Snapshot` -> Slint rows (diffed), and GUI callbacks -> `EngineOp`.
//!
//! Parity with the engine is structural: [`wire_callbacks`] has an exhaustive `match OpKind`
//! (no `_` arm), so a new `EngineOp` variant breaks this build until it has a GUI callback.

use std::cell::RefCell;
use std::collections::HashMap;
use std::net::IpAddr;
use std::rc::Rc;

use proxyline_core::config::{CaptureMode, HealthMode, Pool, Rule, RuleMatch, StickyKey, Strategy, Target, Theme, Upstream};
use proxyline_core::engine::{EngineOp, OpKind, Snapshot};
use proxyline_core::health::Status;
use proxyline_core::parse::{self, Protocol};
use proxyline_core::stats::StatsSnapshot;
use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel};

use crate::{AppRow, AppWindow, EngineState, LogRow, PoolRow, RuleRow, Stats, UpstreamRow};

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum BackendState {
    Local,
    Remote,
    Stopped,
    Disconnected,
}

pub fn engine_state(s: BackendState) -> EngineState {
    match s {
        BackendState::Local => EngineState::Local,
        BackendState::Remote => EngineState::Remote,
        BackendState::Stopped => EngineState::Stopped,
        BackendState::Disconnected => EngineState::Disconnected,
    }
}

/// Index into `Labels.strategies`.
const STRATEGIES: [Strategy; 5] = [Strategy::RoundRobin, Strategy::Random, Strategy::Timed, Strategy::Sticky, Strategy::Manual];

/// Index into the Proxies page's protocol menu (its filter is this list after "All").
const PROTOCOLS: [Protocol; 7] =
    [Protocol::Auto, Protocol::Http, Protocol::Https, Protocol::Socks4, Protocol::Socks4a, Protocol::Socks5, Protocol::Socks5h];

/// The Proxies page filter: search text, protocol (0 = all, else `PROTOCOLS[i - 1]`) and health
/// (0 any, 1 alive, 2 dead, 3 checking).
pub struct Filter {
    pub query: String,
    pub proto: i32,
    pub health: i32,
}

impl Filter {
    pub fn of(ui: &AppWindow) -> Self {
        Self { query: ui.get_proxy_query().trim().to_lowercase(), proto: ui.get_proxy_proto(), health: ui.get_proxy_health() }
    }
}

/// The upstreams the Proxies page shows, each with its pool names.
pub fn shown<'a>(s: &'a Snapshot, f: &Filter) -> Vec<(&'a proxyline_core::engine::UpstreamRow, String)> {
    let mut pool_of: HashMap<u32, Vec<&str>> = HashMap::new();
    for p in &s.pools {
        for m in &p.pool.members {
            pool_of.entry(*m).or_default().push(&p.pool.name);
        }
    }
    s.upstreams
        .iter()
        .map(|u| (u, pool_of.get(&u.id).map_or(String::new(), |p| p.join(", "))))
        .filter(|(u, pools)| {
            let proto = f.proto == 0 || PROTOCOLS.get(f.proto as usize - 1) == Some(&u.protocol);
            let health = match f.health {
                1 => u.health.status == Status::Alive,
                2 => u.health.status == Status::Dead,
                3 => u.health.status == Status::Unknown,
                _ => true,
            };
            let hay = || format!("{} :{} {pools}", address(&u.host, u.port), u.local_port.unwrap_or(0)).to_lowercase();
            proto && health && (f.query.is_empty() || hay().contains(&f.query))
        })
        .collect()
}

/// `ip:port` of each listening local port among `rows`, one per line (a wildcard bind is
/// reachable on loopback).
pub fn local_list(s: &Snapshot, rows: &[(&proxyline_core::engine::UpstreamRow, String)]) -> String {
    let ip = match s.bind_addr {
        IpAddr::V4(a) if a.is_unspecified() => IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        IpAddr::V6(a) if a.is_unspecified() => IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
        ip => ip,
    };
    rows.iter()
        .filter(|(u, _)| u.listening)
        .filter_map(|(u, _)| u.local_port)
        .map(|p| address(&ip.to_string(), p) + "
")
        .collect()
}

// ---------------------------------------------------------------- row mappers

fn address(host: &str, port: u16) -> String {
    if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") }
}

pub fn upstream_row(u: &proxyline_core::engine::UpstreamRow, pool: &str) -> UpstreamRow {
    UpstreamRow {
        id: u.id as i32,
        address: address(&u.host, u.port).into(),
        protocol: format!("{:?}", u.protocol).to_uppercase().into(),
        local_port: u.local_port.map_or(0, i32::from),
        health: match u.health.status {
            Status::Unknown => 0,
            Status::Alive => 1,
            Status::Dead => 2,
        },
        latency_ms: u.health.latency_ms.map_or(0, |ms| ms.min(i32::MAX as u64) as i32),
        pool: pool.into(),
    }
}

pub fn rule_row(r: &Rule, s: &Snapshot) -> RuleRow {
    let (kind, pattern) = match &r.matcher {
        RuleMatch::App(p) => (0, p.clone()),
        RuleMatch::Domain(p) => (1, p.clone()),
        RuleMatch::Cidr(n) => (2, n.to_string()),
        RuleMatch::Any => (3, String::new()),
    };
    let target = match &r.target {
        Target::Direct => "Direct".to_owned(),
        Target::Pool(name) => name.clone(),
        Target::Upstream(id) => match s.upstreams.iter().find(|u| u.id == *id).and_then(|u| u.local_port) {
            Some(port) => port.to_string(),
            None => format!("#{id}"),
        },
    };
    RuleRow { kind, pattern: pattern.into(), target: target.into() }
}

/// "Direct", a pool name, an upstream's local port, or `#id`.
pub fn parse_target(t: &str, s: &Snapshot) -> Result<Target, String> {
    let t = t.trim();
    if t.eq_ignore_ascii_case("direct") {
        return Ok(Target::Direct);
    }
    if s.pools.iter().any(|p| p.pool.name == t) {
        return Ok(Target::Pool(t.to_owned()));
    }
    let up = match (t.strip_prefix('#'), t.parse::<u16>()) {
        (Some(id), _) => s.upstreams.iter().find(|u| id.parse() == Ok(u.id)),
        (None, Ok(port)) => s.upstreams.iter().find(|u| u.local_port == Some(port)),
        _ => None,
    };
    up.map(|u| Target::Upstream(u.id)).ok_or_else(|| format!("unknown target {t:?}: use Direct, a pool name or an upstream's local port"))
}

/// Proxy targets the Rules page offers, as (value for [`parse_target`], label). No Direct.
pub fn rule_targets(s: &Snapshot) -> Vec<(String, String)> {
    let pools = s.pools.iter().map(|p| {
        let port = p.pool.listen_port.map_or(String::new(), |port| format!(", port {port}"));
        (p.pool.name.clone(), format!("{}  ·  pool of {}{port}", p.pool.name, p.pool.members.len()))
    });
    let ups = s.upstreams.iter().map(|u| {
        let value = u.local_port.map_or(format!("#{}", u.id), |p| p.to_string());
        let label = format!("{value}  ·  {}", address(&u.host, u.port));
        (value, label)
    });
    pools.chain(ups).collect()
}

/// Ops that add `rules`. They must send traffic through a proxy, so Direct is refused and
/// Exclude mode (where a match means Direct) is switched to Include first.
pub fn add_rules_ops(s: &Snapshot, rules: Vec<Rule>) -> Result<Vec<EngineOp>, String> {
    if rules.iter().any(|r| r.target == Target::Direct) {
        return Err("rules send traffic through a proxy: pick a pool or a local port".into());
    }
    let mut ops = Vec::new();
    if s.capture.mode == CaptureMode::Exclude {
        let mut capture = s.capture.clone();
        capture.mode = CaptureMode::Include;
        ops.push(EngineOp::SetCapture { capture });
    }
    ops.extend(rules.into_iter().map(|rule| EngineOp::UpsertRule { index: None, rule }));
    Ok(ops)
}

pub fn rule_from(kind: i32, pattern: &str, target: Target) -> Result<Rule, String> {
    let p = pattern.trim().to_owned();
    let matcher = match kind {
        0 => RuleMatch::App(p),
        1 => RuleMatch::Domain(p.to_ascii_lowercase()),
        2 => RuleMatch::Cidr(p.parse().map_err(|_| format!("{p:?} is not a CIDR (e.g. 10.0.0.0/8)"))?),
        _ => RuleMatch::Any,
    };
    Ok(Rule { matcher, target })
}

pub fn upstream_from_line(line: &str) -> Result<Upstream, String> {
    let (mut ok, errs) = parse::parse_list(line);
    match (ok.pop(), errs.first()) {
        (Some(spec), None) if ok.is_empty() => Ok(Upstream { id: 0, spec, local_port: None, tls_insecure: false }),
        (_, Some(e)) => Err(format!("{}: {}", e.reason, e.text_redacted)),
        _ => Err("enter exactly one upstream".into()),
    }
}

pub fn stats(s: &Snapshot) -> Stats {
    let (mut alive, mut dead, mut unknown) = (0, 0, 0);
    for u in &s.upstreams {
        match u.health.status {
            Status::Alive => alive += 1,
            Status::Dead => dead += 1,
            Status::Unknown => unknown += 1,
        }
    }
    let listening = s.upstreams.iter().filter(|u| u.listening).count() + s.pools.iter().filter(|p| p.listening).count();
    let lat: Vec<u64> = s.upstreams.iter().filter(|u| u.health.status == Status::Alive).filter_map(|u| u.health.latency_ms).collect();
    let ms = |v: Option<u64>| v.map_or("—".into(), |v| format!("{v} ms")).into();
    let mut out = Stats {
        active_ports: listening as i32,
        total_ports: (s.upstreams.len() + s.pools.len()) as i32,
        alive,
        dead,
        unknown,
        avg_latency: ms((!lat.is_empty()).then(|| lat.iter().sum::<u64>() / lat.len() as u64)),
        best_latency: ms(lat.iter().copied().min()),
        ..Default::default()
    };
    traffic(&s.stats, &mut out);
    out
}

/// Stats while no engine is attached: zeros, formatted.
pub fn idle_stats() -> Stats {
    let mut out = Stats { avg_latency: "—".into(), best_latency: "—".into(), ..Default::default() };
    traffic(&StatsSnapshot::default(), &mut out);
    out
}

fn traffic(st: &StatsSnapshot, out: &mut Stats) {
    let last = |r: &[u64]| format_rate(r.last().copied().unwrap_or(0)).into();
    let peak = |r: &[u64]| format_rate(r.iter().copied().max().unwrap_or(0)).into();
    let int = |v: u64| v.min(i32::MAX as u64) as i32;
    out.connections = int(st.active);
    out.total_conns = int(st.conns);
    out.failed = int(st.failed);
    out.down_rate = last(&st.rate_down);
    out.up_rate = last(&st.rate_up);
    out.down_peak = peak(&st.rate_down);
    out.up_peak = peak(&st.rate_up);
    out.data_total = format_bytes(st.bytes_up + st.bytes_down).into();
    out.data_down = format_bytes(st.bytes_down).into();
    out.data_up = format_bytes(st.bytes_up).into();
    out.uptime = format_uptime(st.uptime).into();
}

pub fn format_uptime(s: u64) -> String {
    let (d, h, m, sec) = (s / 86400, s / 3600 % 24, s / 60 % 60, s % 60);
    if d > 0 { format!("{d}d {h:02}:{m:02}:{sec:02}") } else { format!("{h:02}:{m:02}:{sec:02}") }
}

/// Bars per mini sparkline on the stat cards.
const SPARK: usize = 40;

/// The newest `SPARK` samples scaled to 0..1, left-padded with zeros so bars don't shift while the ring fills.
pub fn spark(samples: &[u64]) -> Vec<f32> {
    let tail = &samples[samples.len().saturating_sub(SPARK)..];
    let max = tail.iter().copied().max().unwrap_or(0).max(1) as f32;
    let mut v = vec![0.0; SPARK - tail.len()];
    v.extend(tail.iter().map(|x| *x as f32 / max));
    v
}

/// Ring segments (alive, dead, checking) of a donut in a 100x100 viewbox, clockwise from 12 o'clock.
pub fn donut(parts: [u64; 3]) -> [String; 3] {
    use std::f64::consts::{FRAC_PI_2, TAU};
    use std::fmt::Write;
    let total: u64 = parts.iter().sum();
    let pt = |f: f64| (50.0 + 40.0 * (f * TAU - FRAC_PI_2).cos(), 50.0 + 40.0 * (f * TAU - FRAC_PI_2).sin());
    let mut start = 0.0;
    parts.map(|p| {
        if p == 0 {
            return String::new();
        }
        let end = start + p as f64 / total as f64;
        let (x, y) = pt(start);
        let mut s = format!("M{x:.2} {y:.2}");
        // One SVG arc can't draw a full circle: split into pieces of at most half a turn.
        let n = ((end - start) / 0.5).ceil() as usize;
        for k in 1..=n {
            let (x, y) = pt(start + (end - start) * k as f64 / n as f64);
            let _ = write!(s, " A40 40 0 0 1 {x:.2} {y:.2}");
        }
        start = end;
        s
    })
}

/// Everything drawn on the dashboard from one snapshot (`None`: no engine, empty graphs).
pub fn dashboard(ui: &AppWindow, s: Option<&Snapshot>) {
    let empty = StatsSnapshot::default();
    let st = s.map_or(&empty, |s| &s.stats);
    let peak = st.rate_down.iter().chain(&st.rate_up).copied().max().unwrap_or(0);
    let max = nice_max(peak as f64);
    let (w, h) = (ui.get_graph_width(), ui.get_graph_height());
    let (line, area) = graph_paths(&st.rate_down, max, w, h);
    ui.set_graph_down_line(line.into());
    ui.set_graph_down_area(area.into());
    let (line, area) = graph_paths(&st.rate_up, max, w, h);
    ui.set_graph_up_line(line.into());
    ui.set_graph_up_area(area.into());
    ui.set_graph_max(format_rate(max as u64).into());
    ui.set_graph_mid(format_rate(max as u64 / 2).into());
    let floats = |v: Vec<f32>| ModelRc::new(VecModel::from(v));
    ui.set_spark_down(floats(spark(&st.rate_down)));
    ui.set_spark_up(floats(spark(&st.rate_up)));
    ui.set_spark_conns(floats(spark(&st.active_hist)));
    let count = |x: Status| s.map_or(0, |s| s.upstreams.iter().filter(|u| u.health.status == x).count() as u64);
    let [a, d, u] = donut([count(Status::Alive), count(Status::Dead), count(Status::Unknown)]);
    ui.set_donut_alive(a.into());
    ui.set_donut_dead(d.into());
    ui.set_donut_unknown(u.into());
}

/// `"INFO target: message"` (the core ring's format) -> level 0..3 and the rest.
pub fn log_row(time: &str, line: &str) -> LogRow {
    let (lvl, text) = line.split_once(' ').unwrap_or(("INFO", line));
    let level = match lvl {
        "TRACE" | "DEBUG" => 0,
        "WARN" => 2,
        "ERROR" => 3,
        _ => 1,
    };
    LogRow { time: time.into(), level, text: text.into() }
}

/// Diff `rows` into `model`: `set_row_data` only where a row changed, then grow/shrink the tail.
/// Returns how many rows were written or inserted (removals are not counted).
pub fn sync_model<T: Clone + PartialEq + 'static>(model: &VecModel<T>, rows: impl IntoIterator<Item = T>) -> usize {
    let mut changed = 0;
    let mut n = 0;
    for row in rows {
        if n < model.row_count() {
            if model.row_data(n).as_ref() != Some(&row) {
                model.set_row_data(n, row);
                changed += 1;
            }
        } else {
            model.push(row);
            changed += 1;
        }
        n += 1;
    }
    while model.row_count() > n {
        model.remove(model.row_count() - 1);
    }
    changed
}

pub const LOG_CAP: usize = proxyline_core::logs::CAP;

/// Shared VecModels bound once to the window; `apply` diffs a snapshot into them.
pub struct Models {
    pub upstreams: Rc<VecModel<UpstreamRow>>,
    pub pools: Rc<VecModel<PoolRow>>,
    pub rules: Rc<VecModel<RuleRow>>,
    /// Newest first.
    pub logs: Rc<VecModel<LogRow>>,
    pub recent: Rc<VecModel<LogRow>>,
    pub warnings: Rc<VecModel<SharedString>>,
    pub targets: Rc<VecModel<SharedString>>,
    pub target_labels: Rc<VecModel<SharedString>>,
}

impl Models {
    pub fn new() -> Self {
        Self {
            upstreams: Rc::new(VecModel::default()),
            pools: Rc::new(VecModel::default()),
            rules: Rc::new(VecModel::default()),
            logs: Rc::new(VecModel::default()),
            recent: Rc::new(VecModel::default()),
            warnings: Rc::new(VecModel::default()),
            targets: Rc::new(VecModel::default()),
            target_labels: Rc::new(VecModel::default()),
        }
    }

    /// The Proxies table, filtered (also rerun when the filter changes).
    pub fn apply_upstreams(&self, ui: &AppWindow, s: &Snapshot) {
        sync_model(&self.upstreams, shown(s, &Filter::of(ui)).into_iter().map(|(u, pools)| upstream_row(u, &pools)));
    }

    pub fn bind(&self, ui: &AppWindow) {
        ui.set_upstreams(ModelRc::from(self.upstreams.clone()));
        ui.set_pools(ModelRc::from(self.pools.clone()));
        ui.set_rules(ModelRc::from(self.rules.clone()));
        ui.set_logs(ModelRc::from(self.logs.clone()));
        ui.set_recent_logs(ModelRc::from(self.recent.clone()));
        ui.set_warnings(ModelRc::from(self.warnings.clone()));
        ui.set_rule_targets(ModelRc::from(self.targets.clone()));
        ui.set_rule_target_labels(ModelRc::from(self.target_labels.clone()));
    }

    pub fn apply(&self, ui: &AppWindow, s: &Snapshot) {
        self.apply_upstreams(ui, s);
        let by_id: HashMap<u32, &proxyline_core::engine::UpstreamRow> = s.upstreams.iter().map(|u| (u.id, u)).collect();
        sync_model(
            &self.pools,
            s.pools.iter().map(|p| PoolRow {
                name: p.pool.name.as_str().into(),
                port: p.pool.listen_port.map_or(0, i32::from),
                strategy: STRATEGIES.iter().position(|x| *x == p.pool.strategy).unwrap_or(0) as i32,
                members: p.pool.members.len() as i32,
                alive: p.pool.members.iter().filter(|m| by_id.get(m).is_some_and(|u| u.health.status == Status::Alive)).count() as i32,
                current: p.current.and_then(|id| by_id.get(&id)).map_or("—".into(), |u| address(&u.host, u.port)).into(),
            }),
        );
        sync_model(&self.rules, s.rules.iter().map(|r| rule_row(r, s)));
        let targets = rule_targets(s);
        sync_model(&self.targets, targets.iter().map(|(v, _)| SharedString::from(v.as_str())));
        sync_model(&self.target_labels, targets.iter().map(|(_, l)| SharedString::from(l.as_str())));
        sync_model(&self.warnings, s.warnings.iter().map(|w| SharedString::from(w.as_str())));
        ui.set_stats(stats(s));
        ui.set_include_mode(s.capture.mode == CaptureMode::Include);
        ui.set_capture_enabled(s.capture.enabled);
    }

    /// New ring lines go on top (newest first) without rewriting the rows below.
    pub fn push_logs(&self, time: &str, lines: &[(u64, String)]) {
        for (_, l) in lines {
            self.logs.insert(0, log_row(time, l));
        }
        while self.logs.row_count() > LOG_CAP {
            self.logs.remove(self.logs.row_count() - 1);
        }
        sync_model(&self.recent, self.logs.iter().take(6));
    }

    pub fn clear_logs(&self) {
        self.logs.clear();
        self.recent.clear();
    }
}

// ---------------------------------------------------------------- callbacks -> EngineOp

/// Shows a local validation error (or clears it with "").
pub fn show_error(ui: &slint::Weak<AppWindow>, e: &str) {
    if let Some(ui) = ui.upgrade() {
        ui.set_op_error(e.into());
    }
}

fn shown_ids(ui: &slint::Weak<AppWindow>, s: &Snapshot) -> Result<Vec<u32>, String> {
    let ui = ui.upgrade().ok_or("no window")?;
    let ids: Vec<u32> = shown(s, &Filter::of(&ui)).iter().map(|(u, _)| u.id).collect();
    if ids.is_empty() { Err("no upstream matches the filter".into()) } else { Ok(ids) }
}

/// Copies the shown upstreams' local ports to the clipboard; returns how many (-1 on error).
pub fn wire_copy(ui: &AppWindow, snap: Rc<RefCell<Option<Snapshot>>>) {
    // Kept alive: on X11/Wayland the clipboard is served by this owner.
    let board: RefCell<Option<arboard::Clipboard>> = RefCell::new(None);
    let w = ui.as_weak();
    ui.on_copy_shown_local(move || {
        let snap = snap.borrow();
        let (Some(ui), Some(s)) = (w.upgrade(), snap.as_ref()) else { return 0 };
        let text = local_list(s, &shown(s, &Filter::of(&ui)));
        if text.is_empty() {
            return 0;
        }
        let mut b = board.borrow_mut();
        let r = match b.as_mut() {
            Some(c) => c.set_text(&text),
            None => arboard::Clipboard::new().and_then(|mut c| c.set_text(&text).map(|()| *b = Some(c))),
        };
        match r {
            Ok(()) => text.lines().count() as i32,
            Err(e) => {
                ui.set_op_error(format!("clipboard: {e}").into());
                -1
            }
        }
    });
}

/// The Rules page's app picker: running programs, a search filter and a checked set.
#[derive(Default)]
struct Picker {
    all: Vec<proxyline_capture::RunningApp>,
    picked: Vec<String>,
    query: String,
}

impl Picker {
    fn rows(&self) -> Vec<AppRow> {
        let q = self.query.trim().to_lowercase();
        self.all
            .iter()
            .map(|a| (a, a.path.as_ref().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default()))
            .filter(|(a, path)| q.is_empty() || a.name.to_lowercase().contains(&q) || path.to_lowercase().contains(&q))
            .map(|(a, path)| AppRow {
                name: a.name.as_str().into(),
                path: path.into(),
                system: a.system,
                selected: self.picked.contains(&a.name),
            })
            .collect()
    }
}

/// Wires the app picker. `add-apps` sends one `App` rule per checked program (skipping
/// programs that already have one) through the chosen proxy target.
pub fn wire_apps(ui: &AppWindow, snap: Rc<RefCell<Option<Snapshot>>>, apply: Rc<dyn Fn(EngineOp)>) {
    let model = Rc::new(VecModel::<AppRow>::default());
    ui.set_apps(ModelRc::from(model.clone()));
    let picker = Rc::new(RefCell::new(Picker::default()));
    let show = {
        let (w, picker, model) = (ui.as_weak(), picker.clone(), model.clone());
        move || {
            let p = picker.borrow();
            sync_model(&model, p.rows());
            if let Some(ui) = w.upgrade() {
                ui.set_apps_selected(p.picked.len() as i32);
            }
        }
    };
    let show = Rc::new(show);
    let (p, f) = (picker.clone(), show.clone());
    ui.on_load_apps(move || {
        let mut p = p.borrow_mut();
        p.all = proxyline_capture::running_apps();
        let Picker { all, picked, .. } = &mut *p;
        picked.retain(|n| all.iter().any(|a| &a.name == n));
        drop(p);
        f();
    });
    let (p, f) = (picker.clone(), show.clone());
    ui.on_filter_apps(move |q| {
        p.borrow_mut().query = q.to_string();
        f();
    });
    let (p, f) = (picker.clone(), show.clone());
    ui.on_toggle_app(move |name| {
        let mut p = p.borrow_mut();
        match p.picked.iter().position(|n| n == name.as_str()) {
            Some(i) => drop(p.picked.remove(i)),
            None => p.picked.push(name.to_string()),
        }
        drop(p);
        f();
    });
    let w = ui.as_weak();
    ui.on_add_apps(move |target| {
        let names = std::mem::take(&mut picker.borrow_mut().picked);
        show();
        let ops = snap.borrow().as_ref().map(|s| {
            let target = parse_target(&target, s)?;
            let has = |n: &str| s.rules.iter().any(|r| matches!(&r.matcher, RuleMatch::App(p) if p.eq_ignore_ascii_case(n)));
            let rules = names.iter().filter(|n| !has(n)).map(|n| Rule { matcher: RuleMatch::App(n.clone()), target: target.clone() });
            add_rules_ops(s, rules.collect())
        });
        match ops {
            Some(Ok(ops)) => ops.into_iter().for_each(|op| apply(op)),
            Some(Err(e)) => show_error(&w, &e),
            None => show_error(&w, "the engine is not running"),
        }
    });
}

/// Wires every op callback. `snap` is the latest snapshot (ops that edit a pool/capture/health
/// start from it); `apply` sends the op to the backend.
pub fn wire_callbacks(ui: &AppWindow, snap: Rc<RefCell<Option<Snapshot>>>, apply: Rc<dyn Fn(EngineOp)>) {
    for kind in OpKind::ALL {
        let (w, s, a) = (ui.as_weak(), snap.clone(), apply.clone());
        let (w2, s2, a2) = (w.clone(), s.clone(), a.clone());
        // Each arm builds its op from the current snapshot, or shows why it can't.
        let with = move |f: &dyn Fn(&Snapshot) -> Result<EngineOp, String>| {
            let op = s.borrow().as_ref().map(f);
            match op {
                Some(Ok(op)) => a(op),
                Some(Err(e)) => show_error(&w, &e),
                None => show_error(&w, "the engine is not running"),
            }
        };
        // Exhaustive on purpose: no `_` arm (GUI/engine parity is a build error, not a test).
        match kind {
            OpKind::Import => {
                let with2 = with.clone();
                ui.on_import_text(move |text| with2(&|_| Ok(EngineOp::Import { text: text.to_string() })));
                let w = ui.as_weak();
                ui.on_import_file(move |path| match std::fs::read_to_string(path.trim()) {
                    // The GUI reads the file itself; ops never carry paths.
                    Ok(text) => with(&|_| Ok(EngineOp::Import { text: text.clone() })),
                    Err(e) => {
                        if let Some(ui) = w.upgrade() {
                            ui.set_import_result(format!("Could not read the file: {e}").into());
                        }
                    }
                });
            }
            OpKind::AddUpstream => {
                ui.on_add_upstream(move |line| with(&|_| upstream_from_line(&line).map(|upstream| EngineOp::AddUpstream { upstream })))
            }
            OpKind::RemoveUpstreams => {
                let with2 = with.clone();
                ui.on_remove_upstream(move |id| with2(&|_| Ok(EngineOp::RemoveUpstreams { ids: vec![id as u32] })));
                let w = ui.as_weak();
                ui.on_remove_shown(move || with(&|s| Ok(EngineOp::RemoveUpstreams { ids: shown_ids(&w, s)? })));
            }
            OpKind::SetProtocol => {
                let w = ui.as_weak();
                ui.on_set_shown_protocol(move |i| {
                    with(&|s| {
                        let protocol = *PROTOCOLS.get(i as usize).ok_or("unknown protocol")?;
                        Ok(EngineOp::SetProtocol { ids: shown_ids(&w, s)?, protocol })
                    })
                })
            }
            OpKind::UpsertPool => {
                let with2 = with.clone();
                ui.on_create_pool(move |name, port, strategy| {
                    with2(&|_| {
                        let pool = Pool {
                            name: name.trim().to_owned(),
                            members: vec![],
                            strategy: STRATEGIES.get(strategy as usize).copied().unwrap_or_default(),
                            sticky_key: StickyKey::default(),
                            ttl_secs: 600,
                            on_failure: false,
                            listen_port: u16::try_from(port).ok().filter(|p| *p > 0),
                        };
                        Ok(EngineOp::UpsertPool { pool })
                    })
                });
                ui.on_set_pool_strategy(move |name, strategy| {
                    with(&|s| {
                        let mut pool = s.pools.iter().find(|p| p.pool.name == name.as_str()).ok_or(format!("no pool {name:?}"))?.pool.clone();
                        pool.strategy = STRATEGIES.get(strategy as usize).copied().unwrap_or_default();
                        Ok(EngineOp::UpsertPool { pool })
                    })
                });
            }
            OpKind::RemovePool => ui.on_remove_pool(move |name| with(&|_| Ok(EngineOp::RemovePool { name: name.to_string() }))),
            OpKind::Rotate => ui.on_rotate_pool(move |name| with(&|_| Ok(EngineOp::Rotate { pool: name.to_string() }))),
            OpKind::UpsertRule => ui.on_add_rule(move |kind, pattern, target| {
                let ops = s2.borrow().as_ref().map(|s| add_rules_ops(s, vec![rule_from(kind, &pattern, parse_target(&target, s)?)?]));
                match ops {
                    Some(Ok(ops)) => ops.into_iter().for_each(|op| a2(op)),
                    Some(Err(e)) => show_error(&w2, &e),
                    None => show_error(&w2, "the engine is not running"),
                }
            }),
            OpKind::MoveRule => ui.on_move_rule(move |index, delta| {
                with(&|_| match usize::try_from(index + delta) {
                    Ok(to) => Ok(EngineOp::MoveRule { from: index as usize, to }),
                    Err(_) => Err("the rule is already first".into()),
                })
            }),
            OpKind::RemoveRule => ui.on_remove_rule(move |index| with(&|_| Ok(EngineOp::RemoveRule { index: index as usize }))),
            OpKind::SetCapture => {
                let with2 = with.clone();
                ui.on_set_capture(move |on| {
                    with2(&|s| {
                        let mut capture = s.capture.clone();
                        capture.enabled = on;
                        Ok(EngineOp::SetCapture { capture })
                    })
                });
                ui.on_set_include_mode(move |include| {
                    with(&|s| {
                        let mut capture = s.capture.clone();
                        capture.mode = if include { CaptureMode::Include } else { CaptureMode::Exclude };
                        Ok(EngineOp::SetCapture { capture })
                    })
                });
            }
            OpKind::SetHealth => ui.on_set_health(move |mode, interval, threshold, url| {
                with(&|s| {
                    let mut health = s.health.clone();
                    health.mode = if mode == 1 { HealthMode::Url } else { HealthMode::Handshake };
                    health.interval_secs = interval.max(0) as u64;
                    health.fail_threshold = threshold.max(0) as u32;
                    if mode == 1 {
                        health.url = url.trim().to_owned();
                    }
                    Ok(EngineOp::SetHealth { health })
                })
            }),
            OpKind::SetTheme => {
                let w = ui.as_weak();
                ui.on_set_accent(move |hex| {
                    let Some(rgb) = parse_hex(&hex) else { return show_error(&w, &format!("{hex:?} is not a #RRGGBB color")) };
                    if let Some(ui) = w.upgrade() {
                        apply_accent(&ui, rgb); // instant feedback; the engine persists it
                    }
                    with(&|_| Ok(EngineOp::SetTheme { theme: Theme { accent: to_hex(rgb) } }));
                })
            }
            OpKind::SetBindAddr => ui.on_set_bind_addr(move |addr| {
                with(&|_| {
                    let ip = addr.trim().trim_matches(['[', ']']);
                    let addr: IpAddr = ip.parse().map_err(|_| format!("{ip:?} is not an IP address"))?;
                    Ok(EngineOp::SetBindAddr { addr })
                })
            }),
        }
    }
}

// ---------------------------------------------------------------- traffic graph

/// Graph paths in pixels of a `w` x `h` plot (the Path's viewbox is its own size, so no fit
/// scaling applies): x spans the whole width over the ring's slots, newest on the right.
pub fn graph_paths(samples: &[u64], max: f64, w: f32, h: f32) -> (String, String) {
    use std::fmt::Write;
    let len = samples.len().min(proxyline_core::stats::RATE_SAMPLES);
    if len < 2 || w <= 0.0 || h <= 0.0 {
        return (String::new(), String::new());
    }
    let samples = &samples[samples.len() - len..];
    let slots = (proxyline_core::stats::RATE_SAMPLES - 1) as f32;
    let x = |i: usize| (slots - (len - 1 - i) as f32) / slots * w;
    let mut line = String::with_capacity(len * 16);
    for (i, v) in samples.iter().enumerate() {
        // 1 px inset at the bottom so a zero line isn't half-clipped by the plot edge.
        let y = h - 1.0 - (*v as f64 / max.max(1.0)).clamp(0.0, 1.0) as f32 * (h * 0.92 - 1.0);
        let _ = write!(line, "{}{:.1} {:.1} ", if i == 0 { "M" } else { "L" }, x(i), y);
    }
    let area = format!("{line}L{:.1} {h:.1} L{:.1} {h:.1} Z", x(len - 1), x(0));
    (line.trim_end().to_owned(), area)
}

/// Round a peak up to 1/2/5 x 10^n so the axis label does not jitter every sample.
pub fn nice_max(peak: f64) -> f64 {
    if peak <= 1.0 {
        return 1024.0;
    }
    let mag = 10f64.powf(peak.log10().floor());
    [1.0, 2.0, 5.0, 10.0].iter().map(|m| m * mag).find(|v| *v >= peak).unwrap_or(10.0 * mag)
}

pub fn format_rate(bps: u64) -> String {
    format!("{}/s", format_bytes(bps))
}

pub fn format_bytes(b: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = b as f64;
    let mut u = 0;
    while v >= 1000.0 && u < UNITS.len() - 1 {
        v /= 1000.0;
        u += 1;
    }
    if u == 0 { format!("{b} B") } else { format!("{v:.1} {}", UNITS[u]) }
}

// ---------------------------------------------------------------- theme

pub const DEFAULT_ACCENT: &str = "#F2A65A";
/// Must match `Theme.bg` in ui/theme.slint.
#[cfg(test)]
pub const BG: [u8; 3] = [0x0D, 0x0F, 0x13];
const INK_DARK: [u8; 3] = [0x1C, 0x14, 0x0C];
const INK_LIGHT: [u8; 3] = [0xFF, 0xFF, 0xFF];

/// RGBA tokens derived from one accent color.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct AccentTokens {
    pub accent: [u8; 4],
    pub hover: [u8; 4],
    pub press: [u8; 4],
    pub soft: [u8; 4],
    pub glow: [u8; 4],
    pub on_accent: [u8; 4],
}

pub fn parse_hex(s: &str) -> Option<[u8; 3]> {
    let h = s.trim().trim_start_matches('#');
    if h.len() != 6 || !h.is_ascii() {
        return None;
    }
    let byte = |i: usize| u8::from_str_radix(&h[i..i + 2], 16).ok();
    Some([byte(0)?, byte(2)?, byte(4)?])
}

pub fn to_hex(c: [u8; 3]) -> String {
    format!("#{:02X}{:02X}{:02X}", c[0], c[1], c[2])
}

/// Sets the `Theme` accent tokens and the shown hex.
pub fn apply_accent(ui: &AppWindow, rgb: [u8; 3]) {
    let t = accent_tokens(rgb);
    let c = |v: [u8; 4]| slint::Color::from_argb_u8(v[3], v[0], v[1], v[2]);
    let th = ui.global::<crate::Theme>();
    th.set_accent(c(t.accent));
    th.set_accent_hover(c(t.hover));
    th.set_accent_press(c(t.press));
    th.set_accent_soft(c(t.soft));
    th.set_accent_glow(c(t.glow));
    th.set_on_accent(c(t.on_accent));
    ui.set_accent_hex(to_hex(rgb).into());
}

fn mix(a: [u8; 3], b: [u8; 3], t: f64) -> [u8; 3] {
    std::array::from_fn(|i| (a[i] as f64 + (b[i] as f64 - a[i] as f64) * t).round() as u8)
}

fn rgba(c: [u8; 3], a: u8) -> [u8; 4] {
    [c[0], c[1], c[2], a]
}

/// WCAG relative luminance.
pub fn luminance(c: [u8; 3]) -> f64 {
    let ch = |v: u8| {
        let v = v as f64 / 255.0;
        if v <= 0.03928 { v / 12.92 } else { ((v + 0.055) / 1.055).powf(2.4) }
    };
    0.2126 * ch(c[0]) + 0.7152 * ch(c[1]) + 0.0722 * ch(c[2])
}

pub fn contrast(a: [u8; 3], b: [u8; 3]) -> f64 {
    let (la, lb) = (luminance(a), luminance(b));
    (la.max(lb) + 0.05) / (la.min(lb) + 0.05)
}

pub fn accent_tokens(c: [u8; 3]) -> AccentTokens {
    let on = if contrast(c, INK_DARK) >= contrast(c, INK_LIGHT) { INK_DARK } else { INK_LIGHT };
    AccentTokens {
        accent: rgba(c, 0xFF),
        hover: rgba(mix(c, [0xFF; 3], 0.14), 0xFF),
        press: rgba(mix(c, [0; 3], 0.12), 0xFF),
        soft: rgba(c, 0x24),
        glow: rgba(c, 0x59),
        on_accent: rgba(on, 0xFF),
    }
}

/// True for loopback binds (with or without a port) and for empty input (= default 127.0.0.1).
pub fn is_loopback_bind(s: &str) -> bool {
    use std::net::SocketAddr;
    let s = s.trim();
    if s.is_empty() {
        return true;
    }
    if let Ok(sa) = s.parse::<SocketAddr>() {
        return sa.ip().is_loopback();
    }
    if let Ok(ip) = s.trim_matches(['[', ']']).parse::<IpAddr>() {
        return ip.is_loopback();
    }
    let host = s.rsplit_once(':').map_or(s, |(h, _)| h);
    host.eq_ignore_ascii_case("localhost")
}

#[cfg(test)]
mod tests {
    use super::*;
    use proxyline_core::config::Config;
    use proxyline_core::engine::{Engine, Origin};
    use proxyline_core::net::OutboundOpts;
    use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType};
    use std::sync::Arc;

    fn row(id: i32, latency: i32) -> UpstreamRow {
        UpstreamRow { id, address: format!("10.0.0.{id}:8080").into(), latency_ms: latency, health: 1, ..Default::default() }
    }

    /// Headless Slint platform (per test thread) so `AppWindow` and its callbacks run in tests.
    struct TestPlatform;
    impl slint::platform::Platform for TestPlatform {
        fn create_window_adapter(&self) -> Result<Rc<dyn slint::platform::WindowAdapter>, slint::PlatformError> {
            Ok(MinimalSoftwareWindow::new(RepaintBufferType::ReusedBuffer))
        }
    }

    fn test_ui() -> AppWindow {
        let _ = slint::platform::set_platform(Box::new(TestPlatform));
        AppWindow::new().unwrap()
    }

    fn tmp(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("proxyline-gui-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn app_rules_go_through_a_proxy_only() {
        let e = engine(&tmp("proxy-only"));
        let mut s = e.snapshot(u64::MAX);
        let vals: Vec<String> = rule_targets(&s).into_iter().map(|(v, _)| v).collect();
        assert_eq!(vals, ["p", "#1", "#2"], "pools, then upstreams; never Direct");
        let app = |t| Rule { matcher: RuleMatch::App("game.exe".into()), target: t };
        assert!(add_rules_ops(&s, vec![app(Target::Direct)]).is_err());
        assert_eq!(add_rules_ops(&s, vec![app(Target::Pool("p".into()))]).unwrap().len(), 1);
        s.capture.mode = CaptureMode::Exclude;
        let ops = add_rules_ops(&s, vec![app(Target::Pool("p".into()))]).unwrap();
        assert!(matches!(&ops[0], EngineOp::SetCapture { capture } if capture.mode == CaptureMode::Include));
        assert!(matches!(&ops[1], EngineOp::UpsertRule { index: None, .. }));
    }

    #[test]
    fn picker_filters_and_keeps_checks() {
        let app = |n: &str, p: Option<&str>, system| proxyline_capture::RunningApp { name: n.into(), path: p.map(Into::into), system };
        let mut p = Picker {
            all: vec![app("chrome.exe", Some(r"C:\Program Files\Google\chrome.exe"), false), app("svchost.exe", None, true)],
            picked: vec!["svchost.exe".into()],
            query: String::new(),
        };
        assert_eq!(p.rows().len(), 2);
        p.query = "GOOGLE".into(); // path match, case-insensitive
        assert_eq!(p.rows().iter().map(|r| r.name.to_string()).collect::<Vec<_>>(), ["chrome.exe"]);
        p.query = "svc".into();
        assert!(p.rows()[0].selected && p.rows()[0].system);
    }

    /// A config-backed engine with upstreams 1-2 and pool "p".
    fn engine(dir: &std::path::Path) -> Arc<Engine> {
        let e = Arc::new(Engine::new(Config::default(), Some(dir.join("config.toml")), OutboundOpts::default()));
        e.apply(EngineOp::Import { text: "1.2.3.4:1080\n5.6.7.8:3128".into() }, Origin::Local).unwrap();
        let pool = Pool {
            name: "p".into(),
            members: vec![1, 2],
            strategy: Strategy::Manual,
            sticky_key: StickyKey::default(),
            ttl_secs: 60,
            on_failure: false,
            listen_port: None,
        };
        e.apply(EngineOp::UpsertPool { pool }, Origin::Local).unwrap();
        e
    }

    #[test]
    fn diff_updates_only_changed_rows() {
        let m = VecModel::from(vec![row(1, 10), row(2, 20), row(3, 30)]);
        assert_eq!(sync_model(&m, vec![row(1, 10), row(2, 99), row(3, 30)]), 1);
        assert_eq!(m.row_data(1).unwrap().latency_ms, 99);
        assert_eq!(sync_model(&m, vec![row(1, 10)]), 0);
        assert_eq!(m.row_count(), 1);
        assert_eq!(sync_model(&m, vec![row(1, 10), row(5, 1)]), 1);
        assert_eq!(m.row_count(), 2);
    }

    #[test]
    fn thousand_row_update_fast() {
        let m = VecModel::from((0..1000).map(|i| row(i, i)).collect::<Vec<_>>());
        let next: Vec<_> = (0..1000).map(|i| row(i, if i % 10 == 0 { i + 1 } else { i })).collect();
        let t = std::time::Instant::now();
        assert_eq!(sync_model(&m, next), 100);
        let limit = if cfg!(debug_assertions) { 50 } else { 5 };
        assert!(t.elapsed().as_millis() < limit, "{:?}", t.elapsed());
    }

    #[test]
    fn proxy_filter_and_local_list() {
        let e = engine(&tmp("filter"));
        e.apply(EngineOp::SetProtocol { ids: vec![2], protocol: Protocol::Socks5 }, Origin::Local).unwrap();
        let mut s = e.snapshot(u64::MAX);
        let ids = |s: &Snapshot, query: &str, proto, health| {
            shown(s, &Filter { query: query.into(), proto, health }).iter().map(|(u, _)| u.id).collect::<Vec<_>>()
        };
        assert_eq!(ids(&s, "", 0, 0), [1, 2]);
        assert_eq!(ids(&s, "", 6, 0), [2]); // SOCKS5
        assert_eq!(ids(&s, "5.6.7", 0, 0), [2]);
        assert_eq!(ids(&s, "p", 1, 3), [1]); // pool name, Auto, still checking
        assert!(ids(&s, "", 0, 2).is_empty());

        s.bind_addr = "0.0.0.0".parse().unwrap();
        s.upstreams[0].local_port = Some(20001);
        s.upstreams[0].listening = true;
        s.upstreams[1].local_port = Some(20002); // not listening: left out
        assert_eq!(local_list(&s, &shown(&s, &Filter { query: String::new(), proto: 0, health: 0 })), "127.0.0.1:20001
");
    }

    /// Runtime companion to the exhaustive `match OpKind` in `wire_callbacks`: every GUI
    /// callback reaches `apply` with the op kind it stands for, and together they cover every kind.
    #[test]
    fn every_opkind_has_gui_callback() {
        let dir = tmp("parity");
        let e = engine(&dir);
        let ui = test_ui();
        let sent = Rc::new(RefCell::new(Vec::<OpKind>::new()));
        let s = sent.clone();
        wire_callbacks(&ui, Rc::new(RefCell::new(Some(e.snapshot(u64::MAX)))), Rc::new(move |op: EngineOp| s.borrow_mut().push(op.kind())));
        let file = dir.join("list.txt");
        std::fs::write(&file, "9.9.9.9:80\n").unwrap();

        let calls: Vec<(OpKind, Box<dyn Fn()>)> = vec![
            (OpKind::Import, Box::new(|| ui.invoke_import_text("1.1.1.1:80".into()))),
            (OpKind::Import, Box::new(|| ui.invoke_import_file(file.to_string_lossy().as_ref().into()))),
            (OpKind::AddUpstream, Box::new(|| ui.invoke_add_upstream("socks5://u:pw@2.2.2.2:1080".into()))),
            (OpKind::RemoveUpstreams, Box::new(|| ui.invoke_remove_upstream(1))),
            (OpKind::RemoveUpstreams, Box::new(|| ui.invoke_remove_shown())),
            (OpKind::SetProtocol, Box::new(|| ui.invoke_set_shown_protocol(5))),
            (OpKind::UpsertPool, Box::new(|| ui.invoke_create_pool("q".into(), 0, 1))),
            (OpKind::UpsertPool, Box::new(|| ui.invoke_set_pool_strategy("p".into(), 2))),
            (OpKind::RemovePool, Box::new(|| ui.invoke_remove_pool("p".into()))),
            (OpKind::Rotate, Box::new(|| ui.invoke_rotate_pool("p".into()))),
            (OpKind::UpsertRule, Box::new(|| ui.invoke_add_rule(1, "*.example.com".into(), "p".into()))),
            (OpKind::MoveRule, Box::new(|| ui.invoke_move_rule(1, -1))),
            (OpKind::RemoveRule, Box::new(|| ui.invoke_remove_rule(0))),
            (OpKind::SetCapture, Box::new(|| ui.invoke_set_capture(true))),
            (OpKind::SetCapture, Box::new(|| ui.invoke_set_include_mode(false))),
            (OpKind::SetHealth, Box::new(|| ui.invoke_set_health(1, 30, 3, "http://example.com/".into()))),
            (OpKind::SetTheme, Box::new(|| ui.invoke_set_accent("#5EC2BD".into()))),
            (OpKind::SetBindAddr, Box::new(|| ui.invoke_set_bind_addr("127.0.0.1".into()))),
        ];
        for (kind, call) in &calls {
            call();
            assert_eq!(sent.borrow_mut().pop(), Some(*kind), "callback for {kind:?} did not reach apply");
            assert_eq!(ui.get_op_error(), "", "{kind:?}");
        }
        for k in OpKind::ALL {
            assert!(calls.iter().any(|(c, _)| c == k), "no GUI callback exercised for {k:?}");
        }
        // Invalid input never reaches apply.
        ui.invoke_add_upstream("not a proxy".into());
        ui.invoke_add_rule(2, "nope".into(), "Direct".into());
        ui.invoke_set_accent("#12".into());
        assert!(sent.borrow().is_empty());
        assert_ne!(ui.get_op_error(), "");
    }

    #[test]
    fn accent_change_persists() {
        let dir = tmp("accent");
        let e = engine(&dir);
        let ui = test_ui();
        let snap = Rc::new(RefCell::new(Some(e.snapshot(u64::MAX))));
        let en = e.clone();
        wire_callbacks(&ui, snap, Rc::new(move |op| drop(en.apply(op, Origin::Local).unwrap())));
        ui.invoke_set_accent("#5ec2bd".into());
        assert_eq!(ui.get_accent_hex(), "#5EC2BD");
        let cfg = Config::load(&dir.join("config.toml")).unwrap();
        assert_eq!(cfg.theme.accent, "#5EC2BD");
    }

    #[test]
    fn snapshot_maps_to_rows() {
        let dir = tmp("rows");
        let e = engine(&dir);
        let t = parse_target("p", &e.snapshot(u64::MAX)).unwrap();
        e.apply(EngineOp::UpsertRule { index: None, rule: rule_from(2, "10.0.0.0/8", t).unwrap() }, Origin::Local).unwrap();
        let s = e.snapshot(u64::MAX);
        let ui = test_ui();
        let m = Models::new();
        m.bind(&ui);
        m.apply(&ui, &s);
        let u = m.upstreams.row_data(0).unwrap();
        assert_eq!((u.address.as_str(), u.pool.as_str(), u.health), ("1.2.3.4:1080", "p", 0));
        let p = m.pools.row_data(0).unwrap();
        assert_eq!((p.name.as_str(), p.members, p.strategy), ("p", 2, 4));
        let r = m.rules.row_data(0).unwrap();
        assert_eq!((r.kind, r.pattern.as_str(), r.target.as_str()), (2, "10.0.0.0/8", "p"));
        assert_eq!(ui.get_stats().total_ports, 3);
    // An upstream in several pools lists every one.
    let mut q = s.pools[0].pool.clone();
    (q.name, q.members, q.listen_port) = ("q".into(), vec![1], None);
    e.apply(EngineOp::UpsertPool { pool: q }, Origin::Local).unwrap();
    m.apply(&ui, &e.snapshot(u64::MAX));
    assert_eq!(m.upstreams.row_data(0).unwrap().pool.as_str(), "p, q");
        assert_eq!(parse_target("DIRECT", &s), Ok(Target::Direct));
        assert!(parse_target("nope", &s).is_err());
        m.push_logs("12:00:00", &[(1, "WARN core: a".into()), (2, "INFO core: b".into())]);
        let top = m.logs.row_data(0).unwrap();
        assert_eq!((top.level, top.text.as_str()), (1, "core: b"));
        assert_eq!(m.recent.row_count(), 2);
    }

    #[test]
    fn default_accent_is_soft_with_comfortable_contrast() {
        let c = parse_hex(DEFAULT_ACCENT).unwrap();
        let on_bg = contrast(c, BG);
        // Legible as text/lines on the dark surface (>= 4.5), but well below white-on-bg glare (~19).
        assert!((4.5..12.0).contains(&on_bg), "accent vs bg {on_bg:.2}");
        let t = accent_tokens(c);
        let ink = [t.on_accent[0], t.on_accent[1], t.on_accent[2]];
        assert_eq!(ink, INK_DARK);
        assert!(contrast(c, ink) >= 7.0);
    }

    #[test]
    fn accent_tokens_derive_from_one_color() {
        let c = parse_hex("#5EC2BD").unwrap();
        let t = accent_tokens(c);
        let rgb = |v: [u8; 4]| [v[0], v[1], v[2]];
        assert_eq!(rgb(t.accent), c);
        assert!(luminance(rgb(t.hover)) > luminance(c));
        assert!(luminance(rgb(t.press)) < luminance(c));
        assert_eq!((rgb(t.soft), t.soft[3]), (c, 0x24));
        // a dark custom accent switches to light ink
        assert_eq!(rgb(accent_tokens([0x30, 0x20, 0x80]).on_accent), INK_LIGHT);
    }

    #[test]
    fn hex_parse_and_format() {
        assert_eq!(parse_hex("#F2A65A"), Some([0xF2, 0xA6, 0x5A]));
        assert_eq!(parse_hex(" f2a65a "), Some([0xF2, 0xA6, 0x5A]));
        assert_eq!(parse_hex("#F2A65"), None);
        assert_eq!(parse_hex("#GGGGGG"), None);
        assert_eq!(parse_hex("#ééé"), None);
        assert_eq!(to_hex([0xF2, 0xA6, 0x5A]), DEFAULT_ACCENT);
    }

    #[test]
    fn loopback_bind_detection() {
        for ok in ["", "127.0.0.1", "127.0.0.1:9000", "::1", "[::1]:80", "localhost", "LOCALHOST:1"] {
            assert!(is_loopback_bind(ok), "{ok}");
        }
        for bad in ["0.0.0.0", "192.168.1.5:8080", "::", "example.com"] {
            assert!(!is_loopback_bind(bad), "{bad}");
        }
    }

    #[test]
    fn graph_spans_full_width() {
        // A full ring starts at x=0 and ends at x=w; a short one is right-aligned.
        let full: Vec<u64> = (0..120).collect();
        let (line, area) = graph_paths(&full, 119.0, 600.0, 100.0);
        assert!(line.starts_with("M0.0 99.0 "), "{}", &line[..20]);
        assert!(line.ends_with("L600.0 8.0"), "{line}");
        assert!(area.ends_with("L600.0 100.0 L0.0 100.0 Z"));
        let (line, _) = graph_paths(&[0, 50, 100], 100.0, 119.0, 100.0);
        assert!(line.starts_with("M117.0 99.0") && line.ends_with("L119.0 8.0"), "{line}");
        assert_eq!(graph_paths(&[1], 1.0, 10.0, 10.0), (String::new(), String::new()));
        assert_eq!(nice_max(1300.0), 2000.0);
        assert_eq!(nice_max(5000.0), 5000.0);
        assert_eq!(format_rate(999), "999 B/s");
        assert_eq!(format_rate(12_400_000), "12.4 MB/s");
    }

    #[test]
    fn dashboard_helpers() {
        assert_eq!(format_uptime(0), "00:00:00");
        assert_eq!(format_uptime(3 * 3600 + 62), "03:01:02");
        assert_eq!(format_uptime(2 * 86400 + 5), "2d 00:00:05");
        // Short ring: left-padded; long ring: newest SPARK, scaled to its own max.
        let s = spark(&[5, 10]);
        assert_eq!((s.len(), s[SPARK - 2], s[SPARK - 1], s[0]), (SPARK, 0.5, 1.0, 0.0));
        assert_eq!(spark(&(0..100).collect::<Vec<_>>())[0], 60.0 / 99.0);
        assert!(spark(&[]).iter().all(|v| *v == 0.0));
        // Segments chain clockwise from 12 o'clock; a full ring is split (one arc can't close a circle).
        let [a, d, u] = donut([3, 1, 0]);
        assert!(a.starts_with("M50.00 10.00") && a.ends_with("10.00 50.00"), "{a}");
        assert!(d.starts_with("M10.00 50.00") && d.ends_with("50.00 10.00"), "{d}");
        assert!(u.is_empty());
        let [full, ..] = donut([4, 0, 0]);
        assert_eq!(full.matches('A').count(), 2);
        assert_eq!(donut([0, 0, 0]), [String::new(), String::new(), String::new()]);
    }
}
