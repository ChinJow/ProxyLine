//! `proxyline tui`: an htop-like terminal UI over [`Backend`], so it works embedded (`Local`, it
//! also serves `control.json`) or attached to a running engine (`Remote`). Every mutation is an
//! [`EngineOp`]; [`KEYMAP`] binds each [`OpKind`] to a key (test `every_opkind_has_tui_binding`).

use crate::capture;
use proxyline_core::config::{Capture, CaptureMode, Config, HealthMode, Pool, Rule, RuleMatch, StickyKey, Strategy, Target, Theme, Upstream};
use proxyline_core::control::{self, Backend, ControlClient, Resume, Server};
use proxyline_core::engine::{Engine, EngineOp, OpKind, OpResult, Snapshot};
use proxyline_core::health::Status;
use proxyline_core::parse;
use ratatui::backend::TestBackend;
use ratatui::buffer::Buffer;
use ratatui::crossterm::event::{self, DisableBracketedPaste, EnableBracketedPaste, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::crossterm::execute;
use ratatui::prelude::*;
use ratatui::widgets::{Block, Borders, Paragraph, Row, Sparkline, Table, TableState, Tabs, Wrap};
use std::collections::VecDeque;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::task::JoinHandle;

/// Soft orange, the GUI's default accent (`Theme.accent` overrides it).
const ORANGE: Color = Color::Rgb(0xF2, 0xA6, 0x5A);
const DIM: Color = Color::Rgb(0x8A, 0x8F, 0x98);
/// Same default as `proxyline run --redirect-port`.
const REDIRECT_PORT: u16 = 18080;
const LOG_CAP: usize = 2000;
const POLL: Duration = Duration::from_millis(500);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tab {
    Proxies,
    Pools,
    Rules,
    Logs,
    Settings,
}

const TABS: [(Tab, &str); 5] =
    [(Tab::Proxies, "Proxies"), (Tab::Pools, "Ports/Pools"), (Tab::Rules, "Rules"), (Tab::Logs, "Logs/Stats"), (Tab::Settings, "Settings")];

/// Per-tab key bindings for every op (several keys may share a kind).
pub const KEYMAP: &[(Tab, char, OpKind, &str)] = &[
    (Tab::Proxies, 'i', OpKind::Import, "import"),
    (Tab::Proxies, 'a', OpKind::AddUpstream, "add"),
    (Tab::Proxies, 'd', OpKind::RemoveUpstreams, "remove"),
    (Tab::Proxies, 'p', OpKind::SetProtocol, "protocol"),
    (Tab::Pools, 'a', OpKind::UpsertPool, "new pool"),
    (Tab::Pools, 't', OpKind::UpsertPool, "strategy"),
    (Tab::Pools, 'r', OpKind::Rotate, "rotate"),
    (Tab::Pools, 'd', OpKind::RemovePool, "remove"),
    (Tab::Rules, 'a', OpKind::UpsertRule, "add"),
    (Tab::Rules, 'e', OpKind::UpsertRule, "edit"),
    (Tab::Rules, '[', OpKind::MoveRule, "up"),
    (Tab::Rules, ']', OpKind::MoveRule, "down"),
    (Tab::Rules, 'd', OpKind::RemoveRule, "delete"),
    (Tab::Rules, 'm', OpKind::SetCapture, "include/exclude"),
    (Tab::Rules, 'g', OpKind::SetCapture, "default target"),
    (Tab::Rules, 'c', OpKind::SetCapture, "capture"),
    (Tab::Settings, 'c', OpKind::SetCapture, "capture"),
    (Tab::Settings, 'h', OpKind::SetHealth, "health"),
    (Tab::Settings, 'a', OpKind::SetTheme, "accent"),
    (Tab::Settings, 'b', OpKind::SetBindAddr, "bind addr"),
];

#[derive(Debug, PartialEq)]
pub enum Cmd {
    Op(EngineOp),
    Start,
    Stop,
    Quit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Local,
    Remote,
    Stopped,
    Disconnected,
}

/// What a finished prompt turns into.
#[derive(Clone, Copy, Debug)]
enum Then {
    Import,
    AddUpstream,
    Protocol(u32),
    Pool,
    Rule(Option<usize>),
    DefaultTarget,
    Health,
    Accent,
    Bind,
}

struct Input {
    prompt: &'static str,
    buf: String,
    then: Then,
}

/// Pure UI state: keys in, [`Cmd`]s out, drawn by [`draw`].
pub struct App {
    pub tab: Tab,
    pub state: State,
    snap: Option<Snapshot>,
    logs: VecDeque<String>,
    cursor: u64,
    /// Selected row per tab (Logs: lines scrolled up from the bottom).
    sel: [usize; 5],
    input: Option<Input>,
    status: (String, bool),
}

impl App {
    pub fn new(state: State) -> Self {
        Self { tab: Tab::Proxies, state, snap: None, logs: VecDeque::new(), cursor: 0, sel: [0; 5], input: None, status: (String::new(), false) }
    }

    fn info(&mut self, s: impl Into<String>) {
        self.status = (s.into(), false);
    }

    fn err(&mut self, s: impl Into<String>) {
        self.status = (s.into(), true);
    }

    /// A new backend means a new log ring.
    fn set_state(&mut self, s: State) {
        if matches!(s, State::Local | State::Remote) {
            self.logs.clear();
            self.cursor = 0;
        }
        self.state = s;
    }

    fn update(&mut self, mut s: Snapshot) {
        for (seq, line) in s.logs.drain(..) {
            self.cursor = seq;
            if self.logs.len() == LOG_CAP {
                self.logs.pop_front();
            }
            self.logs.push_back(line);
        }
        self.snap = Some(s);
    }

    fn len(&self, tab: Tab) -> usize {
        let Some(s) = &self.snap else { return 0 };
        match tab {
            Tab::Proxies => s.upstreams.len(),
            Tab::Pools => s.pools.len(),
            Tab::Rules => s.rules.len(),
            Tab::Logs => self.logs.len(),
            Tab::Settings => 0,
        }
    }

    pub fn on_paste(&mut self, text: &str) {
        if let Some(i) = &mut self.input {
            i.buf.push_str(text);
        }
    }

    pub fn on_key(&mut self, k: KeyEvent) -> Option<Cmd> {
        if k.modifiers.contains(KeyModifiers::CONTROL) && k.code == KeyCode::Char('c') {
            return Some(Cmd::Quit);
        }
        if let Some(i) = &mut self.input {
            match k.code {
                KeyCode::Esc => self.input = None,
                KeyCode::Backspace => drop(i.buf.pop()),
                KeyCode::Char(c) => i.buf.push(c),
                KeyCode::Enter => {
                    let i = self.input.take()?;
                    match finish(i.then, &i.buf, self.snap.as_ref()) {
                        Ok(op) => return Some(Cmd::Op(op)),
                        Err(e) => self.err(e),
                    }
                }
                _ => {}
            }
            return None;
        }
        let t = self.tab as usize;
        let max = self.len(self.tab).saturating_sub(1);
        let sel = &mut self.sel[t];
        match k.code {
            KeyCode::Char('q') => return Some(Cmd::Quit),
            KeyCode::Char('S') => return Some(Cmd::Stop),
            KeyCode::Char('s') => return Some(Cmd::Start),
            KeyCode::Tab => self.tab = TABS[(t + 1) % 5].0,
            KeyCode::BackTab => self.tab = TABS[(t + 4) % 5].0,
            KeyCode::Char(c @ '1'..='5') => self.tab = TABS[c as usize - '1' as usize].0,
            // Logs scroll from the bottom, so up/down are inverted there.
            KeyCode::Up | KeyCode::Down | KeyCode::PageUp | KeyCode::PageDown | KeyCode::Home | KeyCode::End => {
                let up = matches!(k.code, KeyCode::Up | KeyCode::PageUp | KeyCode::Home) != (self.tab == Tab::Logs);
                let step = match k.code {
                    KeyCode::Up | KeyCode::Down => 1,
                    KeyCode::PageUp | KeyCode::PageDown => 20,
                    _ => usize::MAX,
                };
                *sel = if up { sel.saturating_sub(step) } else { sel.saturating_add(step).min(max) };
            }
            KeyCode::Char(c) => return self.action(c),
            _ => {}
        }
        None
    }

    fn prompt(&mut self, prompt: &'static str, buf: String, then: Then) -> Option<Cmd> {
        self.input = Some(Input { prompt, buf, then });
        None
    }

    fn action(&mut self, c: char) -> Option<Cmd> {
        enum Do {
            Op(EngineOp),
            Ask(&'static str, String, Then),
        }
        let s = self.snap.as_ref()?;
        let sel = self.sel[self.tab as usize];
        let capture = |f: &dyn Fn(&mut Capture)| {
            let mut c = s.capture.clone();
            f(&mut c);
            Do::Op(EngineOp::SetCapture { capture: c })
        };
        let d = match (self.tab, c) {
            (Tab::Proxies, 'i') => Do::Ask("import: path to a .txt, or paste the list", String::new(), Then::Import),
            (Tab::Proxies, 'a') => Do::Ask("add upstream (e.g. socks5://user:pass@host:port)", String::new(), Then::AddUpstream),
            (Tab::Proxies, 'd') => Do::Op(EngineOp::RemoveUpstreams { ids: vec![s.upstreams.get(sel)?.id] }),
            (Tab::Proxies, 'p') => {
                Do::Ask("protocol: auto|http|https|socks4|socks4a|socks5|socks5h [all]", String::new(), Then::Protocol(s.upstreams.get(sel)?.id))
            }
            (Tab::Pools, 'a') => Do::Ask("pool: NAME [rr|random|timed|sticky|manual] [member ids]", String::new(), Then::Pool),
            (Tab::Pools, 't') => {
                let mut pool = s.pools.get(sel)?.pool.clone();
                pool.strategy = next_strategy(pool.strategy);
                Do::Op(EngineOp::UpsertPool { pool })
            }
            (Tab::Pools, 'r') => Do::Op(EngineOp::Rotate { pool: s.pools.get(sel)?.pool.name.clone() }),
            (Tab::Pools, 'd') => Do::Op(EngineOp::RemovePool { name: s.pools.get(sel)?.pool.name.clone() }),
            (Tab::Rules, 'a') => Do::Ask("rule: app|domain|cidr|any PATTERN -> direct|pool NAME|up ID", String::new(), Then::Rule(None)),
            (Tab::Rules, 'e') => Do::Ask("edit rule", rule_text(s.rules.get(sel)?), Then::Rule(Some(sel))),
            (Tab::Rules, '[') if sel > 0 && sel < s.rules.len() => Do::Op(EngineOp::MoveRule { from: sel, to: sel - 1 }),
            (Tab::Rules, ']') if sel + 1 < s.rules.len() => Do::Op(EngineOp::MoveRule { from: sel, to: sel + 1 }),
            (Tab::Rules, 'd') if sel < s.rules.len() => Do::Op(EngineOp::RemoveRule { index: sel }),
            (Tab::Rules | Tab::Settings, 'c') => capture(&|c| c.enabled = !c.enabled),
            (Tab::Rules, 'm') => capture(&|c| {
                c.mode = if c.mode == CaptureMode::Include { CaptureMode::Exclude } else { CaptureMode::Include }
            }),
            (Tab::Rules, 'g') => Do::Ask("default target (exclude mode): direct|pool NAME|up ID", target_text(&s.capture.default_target), Then::DefaultTarget),
            (Tab::Settings, 'h') => Do::Ask("health: handshake|url INTERVAL_S FAIL_THRESHOLD TARGET-or-URL", health_text(s), Then::Health),
            (Tab::Settings, 'a') => Do::Ask("accent #RRGGBB", s.theme.accent.clone(), Then::Accent),
            (Tab::Settings, 'b') => Do::Ask("bind address", s.bind_addr.to_string(), Then::Bind),
            _ => return None,
        };
        match d {
            Do::Op(op) => {
                if let EngineOp::MoveRule { to, .. } = op {
                    self.sel[Tab::Rules as usize] = to;
                }
                Some(Cmd::Op(op))
            }
            Do::Ask(p, buf, then) => self.prompt(p, buf, then),
        }
    }
}

fn next_strategy(s: Strategy) -> Strategy {
    match s {
        Strategy::RoundRobin => Strategy::Random,
        Strategy::Random => Strategy::Timed,
        Strategy::Timed => Strategy::Sticky,
        Strategy::Sticky => Strategy::Manual,
        Strategy::Manual => Strategy::RoundRobin,
    }
}

fn strategy_name(s: Strategy) -> &'static str {
    match s {
        Strategy::RoundRobin => "rr",
        Strategy::Random => "random",
        Strategy::Timed => "timed",
        Strategy::Sticky => "sticky",
        Strategy::Manual => "manual",
    }
}

fn target_text(t: &Target) -> String {
    match t {
        Target::Direct => "direct".into(),
        Target::Pool(n) => format!("pool {n}"),
        Target::Upstream(id) => format!("up {id}"),
    }
}

fn rule_text(r: &Rule) -> String {
    let m = match &r.matcher {
        RuleMatch::App(s) => format!("app {s}"),
        RuleMatch::Domain(s) => format!("domain {s}"),
        RuleMatch::Cidr(n) => format!("cidr {n}"),
        RuleMatch::Any => "any".into(),
    };
    format!("{m} -> {}", target_text(&r.target))
}

fn health_text(s: &Snapshot) -> String {
    let h = &s.health;
    let (mode, t) = match h.mode {
        HealthMode::Handshake => ("handshake", &h.target),
        HealthMode::Url => ("url", &h.url),
    };
    format!("{mode} {} {} {t}", h.interval_secs, h.fail_threshold)
}

fn parse_target(s: &str) -> Result<Target, String> {
    let w: Vec<&str> = s.split_whitespace().collect();
    match w.as_slice() {
        ["direct"] => Ok(Target::Direct),
        ["pool", n] => Ok(Target::Pool((*n).into())),
        ["up" | "upstream", id] => id.parse().map(Target::Upstream).map_err(|_| format!("bad upstream id {id}")),
        _ => Err("target: direct | pool NAME | up ID".into()),
    }
}

fn parse_rule(s: &str) -> Result<Rule, String> {
    let (m, t) = s.split_once("->").ok_or("rule: MATCH -> TARGET")?;
    let w: Vec<&str> = m.split_whitespace().collect();
    let matcher = match w.as_slice() {
        ["app", p] => RuleMatch::App((*p).into()),
        ["domain", p] => RuleMatch::Domain((*p).into()),
        ["cidr", p] => RuleMatch::Cidr(p.parse().map_err(|_| format!("bad CIDR {p}"))?),
        ["any"] => RuleMatch::Any,
        _ => return Err("match: app NAME | domain NAME | cidr NET | any".into()),
    };
    Ok(Rule { matcher, target: parse_target(t)? })
}

/// Builds the op for a finished prompt. Files are read here, client-side (ops carry no paths).
fn finish(then: Then, buf: &str, s: Option<&Snapshot>) -> Result<EngineOp, String> {
    let s = s.ok_or("no engine data yet")?;
    let t = buf.trim();
    Ok(match then {
        Then::Import => {
            let text = if !t.contains('\n') && Path::new(t).is_file() { std::fs::read_to_string(t).map_err(|e| e.to_string())? } else { buf.into() };
            EngineOp::Import { text }
        }
        Then::AddUpstream => {
            let (specs, errs) = parse::parse_list(t);
            let spec = specs.into_iter().next().ok_or_else(|| errs.first().map_or("empty line", |e| e.reason).to_string())?;
            EngineOp::AddUpstream { upstream: Upstream { spec, ..Default::default() } }
        }
        Then::Protocol(id) => {
            let mut w = t.split_whitespace();
            let name = w.next().unwrap_or_default();
            let protocol = parse::Protocol::from_name(name).ok_or_else(|| format!("unknown protocol {name:?}"))?;
            let ids = match w.next() {
                None => vec![id],
                Some("all") => s.upstreams.iter().map(|u| u.id).collect(),
                Some(x) => return Err(format!("expected `all`, got {x:?}")),
            };
            EngineOp::SetProtocol { ids, protocol }
        }
        Then::Pool => {
            let mut w = t.split(|c: char| c.is_whitespace() || c == ',').filter(|w| !w.is_empty());
            let name = w.next().ok_or("pool name required")?;
            let mut pool = s.pools.iter().find(|p| p.pool.name == name).map(|p| p.pool.clone()).unwrap_or(Pool {
                name: name.into(),
                members: Vec::new(),
                strategy: Strategy::RoundRobin,
                sticky_key: StickyKey::ClientAddr,
                ttl_secs: 600,
                on_failure: false,
                listen_port: None,
            });
            let mut members = Vec::new();
            for x in w {
                match [Strategy::RoundRobin, Strategy::Random, Strategy::Timed, Strategy::Sticky, Strategy::Manual].into_iter().find(|s| strategy_name(*s) == x) {
                    Some(st) => pool.strategy = st,
                    None => members.push(x.parse().map_err(|_| format!("bad member id {x}"))?),
                }
            }
            if !members.is_empty() {
                pool.members = members;
            }
            EngineOp::UpsertPool { pool }
        }
        Then::Rule(index) => EngineOp::UpsertRule { index, rule: parse_rule(t)? },
        Then::DefaultTarget => EngineOp::SetCapture { capture: Capture { default_target: parse_target(t)?, ..s.capture.clone() } },
        Then::Health => {
            let w: Vec<&str> = t.split_whitespace().collect();
            let mut h = s.health.clone();
            let [mode, interval, threshold, rest @ ..] = w.as_slice() else { return Err("health: MODE INTERVAL_S FAIL_THRESHOLD [TARGET-or-URL]".into()) };
            h.mode = match *mode {
                "handshake" => HealthMode::Handshake,
                "url" => HealthMode::Url,
                m => return Err(format!("bad mode {m}")),
            };
            h.interval_secs = interval.parse().map_err(|_| "bad interval")?;
            h.fail_threshold = threshold.parse().map_err(|_| "bad fail threshold")?;
            if let [x] = rest {
                *(if h.mode == HealthMode::Url { &mut h.url } else { &mut h.target }) = (*x).into();
            }
            EngineOp::SetHealth { health: h }
        }
        Then::Accent => EngineOp::SetTheme { theme: Theme { accent: t.into() } },
        Then::Bind => EngineOp::SetBindAddr { addr: t.parse::<IpAddr>().map_err(|_| format!("bad address {t}"))? },
    })
}

fn accent(s: Option<&Snapshot>) -> Color {
    s.and_then(|s| s.theme.accent.strip_prefix('#').filter(|h| h.len() == 6).and_then(|h| u32::from_str_radix(h, 16).ok()))
        .map_or(ORANGE, |v| Color::Rgb((v >> 16) as u8, (v >> 8) as u8, v as u8))
}

fn human(b: u64) -> String {
    match b {
        0..1024 => format!("{b} B"),
        1024..1_048_576 => format!("{:.1} KiB", b as f64 / 1024.0),
        1_048_576..1_073_741_824 => format!("{:.1} MiB", b as f64 / 1_048_576.0),
        _ => format!("{:.2} GiB", b as f64 / 1_073_741_824.0),
    }
}

pub fn draw(f: &mut Frame, app: &App) {
    let acc = accent(app.snap.as_ref());
    let bold = Style::new().fg(acc).add_modifier(Modifier::BOLD);
    let mut banners: Vec<Line> = match app.state {
        State::Stopped => vec![Line::styled(" Engine stopped. Press s to start it (it attaches instead if an engine is running).", Style::new().fg(Color::Black).bg(acc))],
        State::Disconnected => vec![Line::styled(" Engine disconnected. Re-probing every 1 s; press s to start one here.", Style::new().fg(Color::Black).bg(acc))],
        _ => vec![],
    };
    if let Some(s) = &app.snap {
        banners.extend(s.warnings.iter().map(|w| Line::styled(format!(" ! {w}"), Style::new().fg(Color::Black).bg(Color::LightRed))));
    }
    let [tabs, cards, spark, banner, body, status, help] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(3),
        Constraint::Length(3),
        Constraint::Length(banners.len() as u16),
        Constraint::Min(3),
        Constraint::Length(1),
        Constraint::Length(1),
    ])
    .areas(f.area());

    let t = Tabs::new(TABS.iter().enumerate().map(|(i, (_, n))| format!("{} {n}", i + 1)))
        .select(app.tab as usize)
        .style(Style::new().fg(DIM))
        .highlight_style(bold.add_modifier(Modifier::REVERSED));
    f.render_widget(t, tabs);
    f.render_widget(Paragraph::new(banners), banner);

    let (state, sty) = match app.state {
        State::Local => ("running (embedded)", Style::new().fg(Color::LightGreen)),
        State::Remote => ("running (attached)", Style::new().fg(Color::LightGreen)),
        State::Stopped => ("stopped", Style::new().fg(Color::LightRed)),
        State::Disconnected => ("disconnected", Style::new().fg(Color::LightRed)),
    };
    let s = app.snap.as_ref();
    let count = |st: Status| s.map_or(0, |s| s.upstreams.iter().filter(|u| u.health.status == st).count());
    let st = s.map(|s| s.stats.clone()).unwrap_or_default();
    let card_text = [
        ("Engine", Line::styled(state, sty)),
        ("Upstreams", Line::from(format!("{} ({} alive, {} dead)", s.map_or(0, |s| s.upstreams.len()), count(Status::Alive), count(Status::Dead)))),
        ("Pools", Line::from(format!("{}", s.map_or(0, |s| s.pools.len())))),
        ("Connections", Line::from(format!("{} open, {} failed", st.active, st.failed))),
        ("Traffic", Line::from(format!("↑{} ↓{}", human(st.bytes_up), human(st.bytes_down)))),
    ];
    let areas = Layout::horizontal([Constraint::Ratio(1, 5); 5]).split(cards);
    for ((title, line), a) in card_text.into_iter().zip(areas.iter()) {
        f.render_widget(Paragraph::new(line).block(card(title, acc)), *a);
    }
    let rate = st.rate();
    let rate = &rate[rate.len().saturating_sub(spark.width.saturating_sub(2) as usize)..];
    let last = rate.last().copied().unwrap_or(0);
    f.render_widget(Sparkline::default().data(rate).style(Style::new().fg(acc)).block(card(&format!("Traffic {}/s", human(last)), acc)), spark);

    match app.tab {
        Tab::Proxies => {
            let ups = s.map_or(&[][..], |s| &s.upstreams);
            let header = ["ID", "PROTO", "UPSTREAM", "USER", "PORT", "STATUS", "LATENCY"];
            let widths = [6, 8, 32, 16, 8, 8, 9].map(Constraint::Length);
            table(f, body, "Proxies", &header, &widths, ups.len(), app.sel[0], acc, |i| {
                let u = &ups[i];
                let (status, color) = match u.health.status {
                    Status::Alive => ("alive", Color::LightGreen),
                    Status::Dead => ("dead", Color::LightRed),
                    Status::Unknown => ("unknown", DIM),
                };
                let port = u.local_port.map_or("-".into(), |p| if u.error.is_some() { format!("{p}!") } else { p.to_string() });
                Row::new([
                    Text::from(u.id.to_string()),
                    Text::from(format!("{:?}", u.protocol).to_lowercase()),
                    Text::from(format!("{}:{}", u.host, u.port)),
                    Text::from(u.user.clone().unwrap_or_else(|| "-".into())),
                    Text::from(port),
                    Text::styled(status, Style::new().fg(color)),
                    Text::from(u.health.latency_ms.map_or("-".into(), |ms| format!("{ms} ms"))),
                ])
            });
        }
        Tab::Pools => {
            let pools = s.map_or(&[][..], |s| &s.pools);
            let header = ["NAME", "PORT", "STRATEGY", "MEMBERS", "CURRENT", "LISTENING"];
            let widths = [16, 8, 10, 30, 8, 30].map(Constraint::Length);
            table(f, body, "Ports/Pools", &header, &widths, pools.len(), app.sel[1], acc, |i| {
                let p = &pools[i];
                let members = p.pool.members.iter().map(u32::to_string).collect::<Vec<_>>().join(",");
                let listen = match (&p.error, p.listening) {
                    (Some(e), _) => e.clone(),
                    (None, true) => "yes".into(),
                    (None, false) => "no".into(),
                };
                Row::new([
                    p.pool.name.clone(),
                    p.pool.listen_port.map_or("-".into(), |n| n.to_string()),
                    strategy_name(p.pool.strategy).into(),
                    members,
                    p.current.map_or("-".into(), |id| id.to_string()),
                    listen,
                ])
            });
        }
        Tab::Rules => {
            let [cap, rest] = Layout::vertical([Constraint::Length(1), Constraint::Min(3)]).areas(body);
            if let Some(s) = s {
                let c = &s.capture;
                f.render_widget(
                    Line::from(format!(
                        " capture {}  mode {:?}  default {}  block QUIC {}",
                        if c.enabled { "ON" } else { "off" },
                        c.mode,
                        target_text(&c.default_target),
                        c.block_quic
                    ))
                    .style(Style::new().fg(acc)),
                    cap,
                );
            }
            let rules = s.map_or(&[][..], |s| &s.rules);
            let widths = [Constraint::Length(4), Constraint::Length(40), Constraint::Min(10)];
            table(f, rest, "Rules (first match wins; captured traffic only)", &["#", "MATCH", "TARGET"], &widths, rules.len(), app.sel[2], acc, |i| {
                let r = rule_text(&rules[i]);
                let (m, t) = r.split_once(" -> ").unwrap_or((&r, ""));
                Row::new([i.to_string(), m.into(), t.into()])
            });
        }
        Tab::Logs => {
            let h = body.height.saturating_sub(2) as usize;
            let end = app.logs.len().saturating_sub(app.sel[3]);
            let lines: Vec<Line> = app.logs.range(end.saturating_sub(h)..end).map(|l| Line::raw(l.as_str())).collect();
            let title = format!("Logs (redacted)  {} lines  conns {} active / {} total / {} failed", app.logs.len(), st.active, st.conns, st.failed);
            f.render_widget(Paragraph::new(lines).block(card(&title, acc)), body);
        }
        Tab::Settings => {
            let lines = s.map_or_else(Vec::new, |s| {
                let h = &s.health;
                vec![
                    Line::from(format!("Bind address   {}", s.bind_addr)),
                    Line::from(format!(
                        "Capture        {}  mode {:?}  default {}",
                        if s.capture.enabled { "ON" } else { "off" },
                        s.capture.mode,
                        target_text(&s.capture.default_target)
                    )),
                    Line::from(format!(
                        "Health         {:?}  every {} s  timeout {} s  dead after {} failures  target {}  url {}",
                        h.mode, h.interval_secs, h.timeout_secs, h.fail_threshold, h.target, h.url
                    )),
                    Line::from(vec![Span::raw("Theme accent   "), Span::styled(format!("{} ███", s.theme.accent), Style::new().fg(acc))]),
                ]
            });
            f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }).block(card("Settings", acc)), body);
        }
    }

    match &app.input {
        Some(i) => f.render_widget(Line::from(vec![Span::styled(format!("{}: ", i.prompt), bold), Span::raw(format!("{}_", i.buf.replace('\n', "⏎")))]), status),
        None => {
            let (msg, e) = &app.status;
            f.render_widget(Line::styled(msg.as_str(), Style::new().fg(if *e { Color::LightRed } else { Color::LightGreen })), status);
        }
    }
    let mut keys: Vec<Span> = vec![];
    for (_, k, _, what) in KEYMAP.iter().filter(|(t, ..)| *t == app.tab) {
        keys.extend([Span::styled(format!(" {k}"), bold), Span::styled(format!(" {what} "), Style::new().fg(DIM))]);
    }
    for (k, what) in [("Tab", "switch"), ("↑↓", "select"), ("S", "stop"), ("s", "start"), ("q", "quit")] {
        keys.extend([Span::styled(format!(" {k}"), bold), Span::styled(format!(" {what} "), Style::new().fg(DIM))]);
    }
    f.render_widget(Line::from(keys), help);
}

fn card(title: &str, acc: Color) -> Block<'static> {
    Block::new().borders(Borders::ALL).border_style(Style::new().fg(DIM)).title(Span::styled(format!(" {title} "), Style::new().fg(acc)))
}

/// Virtualized: builds rows only for the visible window around `sel`.
#[allow(clippy::too_many_arguments)]
fn table<'a>(f: &mut Frame, area: Rect, title: &str, header: &[&'a str], widths: &[Constraint], len: usize, sel: usize, acc: Color, row: impl Fn(usize) -> Row<'a>) {
    let h = (area.height.saturating_sub(3) as usize).max(1);
    let sel = sel.min(len.saturating_sub(1));
    let start = (sel + 1).saturating_sub(h);
    let rows: Vec<Row> = (start..len.min(start + h)).map(row).collect();
    let t = Table::new(rows, widths.to_vec())
        .header(Row::new(header.to_vec()).style(Style::new().fg(acc).add_modifier(Modifier::BOLD)))
        .block(card(&format!("{title}  {len}"), acc))
        .row_highlight_style(Style::new().fg(Color::Black).bg(acc));
    let mut st = TableState::default().with_selected((len > 0).then_some(sel - start));
    f.render_stateful_widget(t, area, &mut st);
}

/// The buffer as text lines (used by `--once` and the tests).
pub fn buffer_text(b: &Buffer) -> String {
    b.content.chunks(b.area.width as usize).map(|r| r.iter().map(|c| c.symbol()).collect::<String>().trim_end().to_string() + "\n").collect()
}

/// The TUI plus its engine connection.
pub struct Session {
    pub app: App,
    dir: PathBuf,
    backend: Option<Backend>,
    /// The embedded engine's control server and capture supervisor.
    local: Option<(Server, JoinHandle<()>)>,
    /// Stopped/Disconnected: the in-flight auto-attach probe.
    probe: Option<JoinHandle<Option<ControlClient>>>,
}

impl Session {
    pub fn with(backend: Option<Backend>, dir: &Path) -> Self {
        let state = match &backend {
            Some(Backend::Local(_)) => State::Local,
            Some(Backend::Remote(_)) => State::Remote,
            None => State::Stopped,
        };
        Self { app: App::new(state), dir: dir.into(), backend, local: None, probe: None }
    }

    /// Attaches to a running engine; otherwise starts one here when `start` (else stays Stopped).
    pub async fn open(dir: &Path, start: bool) -> Result<Self, String> {
        let mut s = Self::with(None, dir);
        s.resume(start).await?;
        Ok(s)
    }

    async fn resume(&mut self, user_start: bool) -> Result<(), String> {
        match control::resume(async { ControlClient::connect(&self.dir).await.ok() }, user_start).await {
            Resume::Attach(c) => self.attach(c),
            Resume::StartLocal => {
                let path = self.dir.join("config.toml");
                let cfg = Config::load(&path).map_err(|e| e.to_string())?;
                let engine = Arc::new(Engine::new(cfg, Some(path), capture::outbound_opts()));
                let server = control::serve(engine.clone(), &self.dir).await.map_err(|e| e.to_string())?;
                engine.start();
                let sup = capture::attach(engine.clone(), REDIRECT_PORT, false).await?;
                self.local = Some((server, sup));
                self.backend = Some(Backend::Local(engine));
                self.app.set_state(State::Local);
                self.app.info("engine started");
            }
            Resume::Wait => {}
        }
        Ok(())
    }

    fn attach(&mut self, c: ControlClient) {
        self.backend = Some(Backend::Remote(c));
        self.app.set_state(State::Remote);
        self.app.info("attached to the running engine");
    }

    /// Stopped/Disconnected auto-attach (never starts an engine). The probe runs on its own task
    /// so a slow connect never blocks input: this picks up a finished one and, when `start`,
    /// launches the next.
    pub async fn reprobe(&mut self, start: bool) {
        if let Some(h) = self.probe.take_if(|h| h.is_finished())
            && let Ok(Some(c)) = h.await
            && self.backend.is_none()
        {
            self.attach(c);
            self.refresh().await;
        }
        if start && self.backend.is_none() && self.probe.is_none() {
            let dir = self.dir.clone();
            self.probe = Some(tokio::spawn(async move { ControlClient::connect(&dir).await.ok() }));
        }
    }

    /// Snapshot when connected (a failure means Disconnected).
    pub async fn refresh(&mut self) {
        let Some(b) = &self.backend else { return };
        match b.snapshot(self.app.cursor).await {
            Ok(s) => self.app.update(s),
            Err(e) => {
                self.backend = None;
                self.app.set_state(State::Disconnected);
                self.app.err(e);
            }
        }
    }

    fn drop_local(&mut self) {
        if let Some((server, sup)) = self.local.take() {
            sup.abort(); // drops the capture
            drop(server); // deletes control.json
        }
    }

    /// Runs a command; `true` means quit.
    pub async fn exec(&mut self, cmd: Cmd) -> bool {
        match cmd {
            Cmd::Quit => return true,
            Cmd::Op(op) => {
                let Some(b) = &self.backend else {
                    self.app.err("engine stopped: press s to start it");
                    return false;
                };
                let kind = op.kind();
                match b.apply(op).await {
                    Ok(OpResult::Added { ids, errors }) => {
                        let first = errors.first().map_or(String::new(), |e| format!(" (first: {e})"));
                        self.app.info(format!("added {} upstream(s), {} line(s) skipped{first}", ids.len(), errors.len()));
                    }
                    Ok(OpResult::Done) => self.app.info(format!("{kind:?}: ok")),
                    Err(e) => self.app.err(format!("{kind:?}: {e}")),
                }
                self.refresh().await;
            }
            Cmd::Stop => match self.backend.take() {
                Some(b) => {
                    match b.stop().await {
                        Ok(()) => self.app.info("engine stopped"),
                        Err(e) => self.app.err(e),
                    }
                    self.drop_local();
                    self.app.set_state(State::Stopped);
                }
                None => self.app.err("engine is not running"),
            },
            Cmd::Start if self.backend.is_some() => self.app.info("engine already running"),
            Cmd::Start => {
                if let Err(e) = self.resume(true).await {
                    self.app.err(e);
                }
                self.refresh().await;
            }
        }
        false
    }

    pub async fn shutdown(mut self) {
        if let Some(Backend::Local(e)) = &self.backend {
            e.stop();
        }
        self.drop_local();
    }

    async fn event_loop(&mut self, term: &mut ratatui::DefaultTerminal) -> std::io::Result<()> {
        let mut last = Instant::now();
        let mut dirty = true;
        loop {
            if dirty {
                term.draw(|f| draw(f, &self.app))?;
                dirty = false;
            }
            while event::poll(Duration::ZERO)? {
                let cmd = match event::read()? {
                    Event::Key(k) if k.kind == KeyEventKind::Press => self.app.on_key(k),
                    Event::Paste(t) => {
                        self.app.on_paste(&t);
                        None
                    }
                    _ => None,
                };
                dirty = true;
                if let Some(c) = cmd
                    && self.exec(c).await
                {
                    return Ok(());
                }
            }
            let every = if self.backend.is_some() { POLL } else { control::REPROBE };
            let due = last.elapsed() >= every;
            if self.backend.is_some() {
                if due {
                    self.refresh().await;
                }
            } else {
                let was = self.probe.is_some();
                self.reprobe(due).await;
                dirty |= was && self.probe.is_none();
            }
            if due {
                last = Instant::now();
                dirty = true;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    }
}

/// `proxyline tui`. `once`: render one frame as text to stdout and exit (attaches, never starts).
pub async fn run(dir: &Path, once: bool) -> Result<(), Box<dyn std::error::Error>> {
    let mut s = Session::open(dir, !once).await?;
    s.refresh().await;
    if once {
        let mut t = Terminal::new(TestBackend::new(120, 32))?;
        t.draw(|f| draw(f, &s.app))?;
        print!("{}", buffer_text(t.backend().buffer()));
        s.shutdown().await;
        return Ok(());
    }
    let mut term = ratatui::init();
    let _ = execute!(std::io::stdout(), EnableBracketedPaste);
    let r = s.event_loop(&mut term).await;
    let _ = execute!(std::io::stdout(), DisableBracketedPaste);
    ratatui::restore();
    s.shutdown().await;
    Ok(r?)
}

// Tests live at module level so `cargo test -p proxyline tui::<name>` matches.
#[cfg(test)]
use proxyline_core::{logs, net::OutboundOpts, parse::{Protocol, UpstreamSpec}};

#[cfg(test)]
fn engine(n: u32) -> Arc<Engine> {
    let pool = |name: &str, members| Pool {
        name: name.into(),
        members,
        strategy: Strategy::Manual,
        sticky_key: StickyKey::ClientAddr,
        ttl_secs: 600,
        on_failure: false,
        listen_port: None,
    };
    let rule = |d: &str| Rule { matcher: RuleMatch::Domain(d.into()), target: Target::Direct };
    let cfg = Config {
        upstreams: (1..=n)
            .map(|id| Upstream { id, spec: UpstreamSpec { protocol: Protocol::Http, host: format!("host-{id:04}"), port: 8000, ..Default::default() }, ..Default::default() })
            .collect(),
        pools: vec![pool("web", vec![1, 2]), pool("alt", vec![2, 3])],
        rules: vec![rule("a.com"), rule("b.com"), rule("c.com")],
        ..Default::default()
    };
    Arc::new(Engine::new(cfg, None, OutboundOpts::default()))
}

#[cfg(test)]
async fn session(e: &Arc<Engine>, name: &str) -> Session {
    let dir = std::env::temp_dir().join(format!("proxyline-tui-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut s = Session::with(Some(Backend::Local(e.clone())), &dir);
    s.refresh().await;
    s
}

#[cfg(test)]
fn render(app: &App) -> String {
    let mut t = Terminal::new(TestBackend::new(140, 40)).unwrap();
    t.draw(|f| draw(f, app)).unwrap();
    buffer_text(t.backend().buffer())
}

#[cfg(test)]
fn key(c: char) -> KeyEvent {
    KeyEvent::new(KeyCode::Char(c), KeyModifiers::NONE)
}

#[tokio::test]
async fn renders_all_tabs() {
    let s = session(&engine(3), "tabs").await;
    let mut app = s.app;
    for ((tab, name), marker) in TABS.into_iter().zip(["LATENCY", "STRATEGY", "first match wins", "Logs (redacted)", "Bind address"]) {
        app.tab = tab;
        let out = render(&app);
        assert!(out.contains(name), "{name}");
        assert!(out.contains(marker), "{name}: {marker}\n{out}");
        assert!(out.contains("Engine") && out.contains("Traffic"), "header cards");
    }
}

#[tokio::test]
async fn proxies_table_shows_status_and_latency() {
    let e = engine(3);
    e.ctx().health.record(1, Some(Duration::from_millis(42)), 3);
    e.ctx().health.record(2, None, 1);
    let out = render(&session(&e, "status").await.app);
    let line = |h: &str| out.lines().find(|l| l.contains(h)).unwrap().to_string();
    assert!(line("host-0001").contains("alive") && line("host-0001").contains("42 ms"), "{out}");
    assert!(line("host-0002").contains("dead"), "{out}");
    assert!(line("host-0003").contains("unknown"), "{out}");
}

#[tokio::test]
async fn thousand_rows_renders_only_visible() {
    let mut app = session(&engine(1000), "thousand").await.app;
    let mut t = Terminal::new(TestBackend::new(140, 40)).unwrap();
    let start = Instant::now();
    t.draw(|f| draw(f, &app)).unwrap();
    let took = start.elapsed();
    let limit = Duration::from_millis(if cfg!(debug_assertions) { 200 } else { 20 });
    assert!(took < limit, "render took {took:?} (limit {limit:?})");
    let out = buffer_text(t.backend().buffer());
    assert!(out.contains("host-0001") && !out.contains("host-1000"));
    app.on_key(KeyEvent::new(KeyCode::End, KeyModifiers::NONE));
    let out = render(&app);
    assert!(out.contains("host-1000") && !out.contains("host-0001"));
}

#[tokio::test]
async fn every_opkind_has_tui_binding() {
    for k in OpKind::ALL {
        assert!(KEYMAP.iter().any(|(_, _, kind, _)| kind == k), "{k:?} has no TUI key");
    }
    // Every binding really produces its kind.
    let s = session(&engine(3), "parity").await;
    for (tab, c, kind, _) in KEYMAP {
        let mut app = App::new(State::Local);
        app.snap = s.app.snap.clone();
        app.tab = *tab;
        app.sel = [1; 5];
        let mut cmd = app.on_key(key(*c));
        if let Some(i) = &app.input {
            if i.buf.is_empty() {
                let sample = match kind {
                    OpKind::UpsertPool => "web2 rr 1 2",
                    OpKind::UpsertRule => "domain *.x.com -> pool web",
                    OpKind::SetProtocol => "socks5 all",
                    _ => "1.2.3.4:8080",
                };
                app.on_paste(sample);
            }
            cmd = app.on_key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
        }
        match cmd {
            Some(Cmd::Op(op)) => assert_eq!(op.kind(), *kind, "key {c} on {tab:?}"),
            other => panic!("key {c} on {tab:?} gave {other:?} ({:?})", app.status),
        }
    }
}

#[tokio::test]
async fn rotate_key_applies_op() {
    let e = engine(3);
    let mut s = session(&e, "rotate").await;
    let current = |s: &Session| s.app.snap.as_ref().unwrap().pools[0].current;
    let before = current(&s);
    s.app.on_key(key('2'));
    assert_eq!(s.app.tab, Tab::Pools);
    let cmd = s.app.on_key(key('r')).unwrap();
    assert_eq!(cmd, Cmd::Op(EngineOp::Rotate { pool: "web".into() }));
    assert!(!s.exec(cmd).await);
    assert_ne!(current(&s), before);
    assert!(!s.app.status.1, "{:?}", s.app.status);
}

#[tokio::test]
async fn logs_tab_shows_ring_lines() {
    logs::RING.push("tui-ring-line-7f3a".into());
    let mut app = session(&engine(1), "logs").await.app;
    app.tab = Tab::Logs;
    assert!(render(&app).contains("tui-ring-line-7f3a"));
}

#[tokio::test]
async fn stop_shows_stopped_banner() {
    let e = engine(1);
    let mut s = session(&e, "stop").await;
    assert!(!s.exec(Cmd::Stop).await);
    assert_eq!(s.app.state, State::Stopped);
    assert!(!e.running());
    assert!(render(&s.app).contains("Engine stopped"));
    // The 1 s re-probe (a background task) finds no engine and never starts one on its own.
    let settle = async |s: &mut Session| {
        s.reprobe(true).await;
        while s.probe.is_some() {
            tokio::time::sleep(Duration::from_millis(10)).await;
            s.reprobe(false).await;
        }
    };
    settle(&mut s).await;
    assert_eq!(s.app.state, State::Stopped);
    assert!(s.backend.is_none());
    // A stale control.json (dead pid) neither blocks the loop nor attaches.
    std::fs::create_dir_all(&s.dir).unwrap();
    std::fs::write(s.dir.join(control::FILE), r#"{"port":1,"token":"x","pid":4294967295}"#).unwrap();
    let t0 = Instant::now();
    s.reprobe(true).await;
    assert!(t0.elapsed() < Duration::from_millis(50), "reprobe blocked {:?}", t0.elapsed());
    settle(&mut s).await;
    assert_eq!(s.app.state, State::Stopped);
    // An engine that shows up is attached by the next probe.
    let _srv = control::serve(e.clone(), &s.dir).await.unwrap();
    settle(&mut s).await;
    assert_eq!(s.app.state, State::Remote);
    assert!(s.app.snap.is_some(), "attach refreshes at once");
}
