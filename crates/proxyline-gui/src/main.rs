#![windows_subsystem = "windows"]

mod models;

use std::cell::{Cell, RefCell};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use models::{BackendState, Models};
use proxyline::capture;
use proxyline_core::config::{self, Config, HealthMode};
use proxyline_core::control::{self, Backend, ControlClient, Resume};
use proxyline_core::engine::{Engine, EngineOp, OpKind, OpResult, Snapshot};
use proxyline_core::logs::{self, LevelFilter};
use slint::{ComponentHandle, Timer, TimerMode};
use tokio::time::MissedTickBehavior;

slint::include_modules!();

/// Port of the transparent listener OS capture redirects to (same default as `proxyline run`).
const REDIRECT_PORT: u16 = 18080;
const POLL: Duration = Duration::from_millis(500);
const SPLASH_MIN: Duration = Duration::from_millis(600);

fn main() {
    // femtovg first; if GL init fails, relaunch on the software renderer.
    let forced = std::env::var_os("SLINT_BACKEND").is_some();
    let res = if forced {
        run()
    } else {
        slint::BackendSelector::new()
            .backend_name("winit".into())
            .renderer_name("femtovg".into())
            .select()
            .map_err(Into::into)
            .and_then(|_| run())
    };
    if let Err(e) = res {
        if forced {
            eprintln!("proxyline-gui: {e}");
            std::process::exit(1);
        }
        let status = std::env::current_exe().and_then(|exe| {
            std::process::Command::new(exe)
                .args(std::env::args_os().skip(1))
                .env("SLINT_BACKEND", "winit-software")
                .status()
        });
        std::process::exit(status.map_or(1, |s| s.code().unwrap_or(1)));
    }
}

/// UI thread -> engine driver.
enum Cmd {
    Op(EngineOp),
    Start,
    Stop,
}

/// Engine driver -> UI thread.
enum Update {
    /// The backend changed (attached, started, stopped, lost): detail text for the sidebar.
    State(BackendState, String),
    Snap(Box<Snapshot>),
    Op(OpKind, Result<OpResult, String>),
    Error(String),
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let ui = AppWindow::new()?;
    let dir = config::config_dir()?;
    // Same redacted fields to stderr and the ring the Logs page reads (Local mode).
    let _ = tracing::subscriber::set_global_default(logs::subscriber(std::io::stderr, None, LevelFilter::INFO));

    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build()?;
    let (cmd_tx, cmd_rx) = tokio::sync::mpsc::unbounded_channel();
    let (up_tx, up_rx) = mpsc::channel();
    let driver = rt.spawn(drive(dir, cmd_rx, up_tx));

    let gui = Rc::new(Gui {
        ui: ui.as_weak(),
        models: Models::new(),
        snap: Rc::new(RefCell::new(None)),
        fresh: Cell::new(true),
        theme: RefCell::new(String::new()),
        started: Instant::now(),
        splash_done: Cell::new(false),
    });
    gui.models.bind(&ui);
    models::apply_accent(&ui, models::parse_hex(models::DEFAULT_ACCENT).unwrap_or_default());
    if let Some(page) = std::env::var("PROXYLINE_GUI_PAGE").ok().and_then(|p| p.parse().ok()) {
        ui.set_page(page);
    }

    let tx = cmd_tx.clone();
    models::wire_callbacks(&ui, gui.snap.clone(), Rc::new(move |op| drop(tx.send(Cmd::Op(op)))));
    models::wire_copy(&ui, gui.snap.clone());
    let tx = cmd_tx.clone();
    models::wire_apps(&ui, gui.snap.clone(), Rc::new(move |op| drop(tx.send(Cmd::Op(op)))));
    let g = gui.clone();
    ui.on_proxy_filter_changed(move || {
        if let (Some(ui), Some(s)) = (g.ui.upgrade(), g.snap.borrow().as_ref()) {
            g.models.apply_upstreams(&ui, s);
        }
    });
    let tx = cmd_tx.clone();
    ui.on_start_engine(move || drop(tx.send(Cmd::Start)));
    let tx = cmd_tx.clone();
    ui.on_stop_engine(move || drop(tx.send(Cmd::Stop)));
    ui.on_is_loopback(|s| models::is_loopback_bind(&s));

    // Splash: shown until the engine is up (or known down) and the first snapshot is in.
    ui.set_splash_progress(0.3);
    ui.set_splash_status("Loading configuration…".into());
    let w = ui.as_weak();
    Timer::single_shot(Duration::from_millis(250), move || {
        if let Some(ui) = w.upgrade().filter(|ui| !ui.get_ready()) {
            ui.set_splash_progress(0.65);
            ui.set_splash_status("Probing for a running engine…".into());
        }
    });

    let inbox = Timer::default();
    let g = gui.clone();
    inbox.start(TimerMode::Repeated, Duration::from_millis(50), move || {
        // Coalesce: only the newest queued snapshot is worth diffing.
        let mut snap = None;
        for u in up_rx.try_iter() {
            match u {
                Update::Snap(s) => snap = Some(s),
                u => {
                    if let Some(s) = snap.take() {
                        g.snapshot(*s);
                    }
                    g.update(u);
                }
            }
        }
        if let Some(s) = snap {
            g.snapshot(*s);
        }
    });

    ui.run()?;
    drop(cmd_tx);
    // Stops an embedded engine and deletes our control.json.
    let _ = rt.block_on(async { tokio::time::timeout(Duration::from_secs(3), driver).await });
    rt.shutdown_background(); // don't wait on in-flight health checks
    Ok(())
}

/// UI-thread state.
struct Gui {
    ui: slint::Weak<AppWindow>,
    models: Models,
    /// Latest snapshot; ops that edit a pool/capture/health start from it. `None` while down.
    snap: Rc<RefCell<Option<Snapshot>>>,
    /// The next snapshot seeds the Settings fields (after every attach/start).
    fresh: Cell<bool>,
    /// Last accent seen from the engine (a change there, e.g. by another frontend, recolors us).
    theme: RefCell<String>,
    started: Instant,
    splash_done: Cell<bool>,
}

impl Gui {
    fn update(&self, u: Update) {
        let Some(ui) = self.ui.upgrade() else { return };
        match u {
            Update::State(s, detail) => {
                ui.set_engine_state(models::engine_state(s));
                ui.set_engine_detail(detail.into());
                self.models.clear_logs();
                self.fresh.set(true);
                if matches!(s, BackendState::Stopped | BackendState::Disconnected) {
                    *self.snap.borrow_mut() = None;
                    ui.set_stats(models::idle_stats());
                    models::dashboard(&ui, None);
                    self.finish_splash(&ui);
                } else {
                    ui.set_op_error("".into()); // attached or started: older errors are moot
                }
            }
            Update::Snap(s) => self.snapshot(*s),
            Update::Op(kind, r) => {
                ui.set_op_error(r.as_ref().err().map_or("", String::as_str).into());
                match (kind, r) {
                    (OpKind::Import | OpKind::AddUpstream, Ok(OpResult::Added { ids, errors })) => {
                        let mut msg = format!("Imported {} upstream(s), {} line(s) skipped.", ids.len(), errors.len());
                        // Line errors are redacted by the parser.
                        errors.iter().take(3).for_each(|e| msg.push_str(&format!("\n{e}")));
                        ui.set_import_result(msg.into());
                    }
                    (OpKind::SetCapture, r) => {
                        // The elevation / driver error from the capture check, shown at the toggle.
                        ui.set_capture_error(r.err().unwrap_or_default().into());
                        ui.set_op_error("".into());
                    }
                    _ => {}
                }
            }
            Update::Error(e) => ui.set_op_error(e.into()),
        }
    }

    fn snapshot(&self, s: Snapshot) {
        let Some(ui) = self.ui.upgrade() else { return };
        self.models.apply(&ui, &s);
        self.models.push_logs(&clock(), &s.logs);
        models::dashboard(&ui, Some(&s));
        if *self.theme.borrow() != s.theme.accent {
            if let Some(rgb) = models::parse_hex(&s.theme.accent) {
                models::apply_accent(&ui, rgb);
            }
            *self.theme.borrow_mut() = s.theme.accent.clone();
        }
        if self.fresh.replace(false) {
            ui.set_bind_addr(s.bind_addr.to_string().into());
            ui.set_health_mode(i32::from(s.health.mode == HealthMode::Url));
            ui.set_health_interval(s.health.interval_secs.to_string().into());
            ui.set_health_threshold(s.health.fail_threshold.to_string().into());
            ui.set_health_url(s.health.url.as_str().into());
        }
        *self.snap.borrow_mut() = Some(s);
        self.finish_splash(&ui);
    }

    /// Fades the splash out once, no sooner than `SPLASH_MIN` after launch.
    fn finish_splash(&self, ui: &AppWindow) {
        if self.splash_done.replace(true) {
            return;
        }
        let wait = SPLASH_MIN.saturating_sub(self.started.elapsed());
        let steps: [(Duration, u8); 3] = [(wait, 0), (wait + Duration::from_millis(300), 1), (wait + Duration::from_millis(950), 2)];
        for (at, step) in steps {
            let w = ui.as_weak();
            Timer::single_shot(at, move || {
                let Some(ui) = w.upgrade() else { return };
                match step {
                    0 => {
                        ui.set_splash_progress(1.0);
                        ui.set_splash_status("Ready".into());
                    }
                    1 => ui.set_ready(true),
                    _ => ui.set_splash_done(true),
                }
            });
        }
    }
}

fn clock() -> String {
    let s = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs()) % 86_400;
    format!("{:02}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)
}

// ---------------------------------------------------------------- engine driver (tokio)

/// The frontend's engine: embedded (`Local`, also served on control.json, with OS capture) or
/// attached (`Remote`).
struct Live {
    backend: Backend,
    server: Option<control::Server>,
    capture: Option<tokio::task::JoinHandle<()>>,
}

impl Live {
    fn state(&self) -> (BackendState, String) {
        match &self.server {
            Some(s) => (BackendState::Local, format!("embedded · :{}", s.addr().port())),
            None => (BackendState::Remote, "via control.json".into()),
        }
    }

    /// Stops an embedded engine, its capture and its control.json; detaches from a remote one.
    async fn close(mut self) {
        if let Backend::Local(e) = &self.backend {
            e.stop();
        }
        if let Some(c) = self.capture.take() {
            c.abort();
            let _ = c.await; // drops the capture backend (handles closed, routes removed)
        }
        drop(self.server.take());
    }
}

async fn probe(dir: &Path) -> Option<ControlClient> {
    ControlClient::connect(dir).await.ok()
}

/// Attach if an engine answers (it always wins); otherwise start an embedded one.
async fn open(dir: &Path) -> Result<Live, String> {
    if let Resume::Attach(c) = control::resume(probe(dir), true).await {
        return Ok(Live { backend: Backend::Remote(c), server: None, capture: None });
    }
    std::fs::create_dir_all(dir).map_err(|e| format!("config dir {}: {e}", dir.display()))?;
    let path = dir.join("config.toml");
    let cfg = Config::load(&path).map_err(|e| e.to_string())?; // names the file
    let engine = Arc::new(Engine::new(cfg, Some(path), capture::outbound_opts()));
    let server = control::serve(engine.clone(), dir).await.map_err(|e| e.to_string())?;
    engine.start();
    // Installs the SetCapture check (NOT_ELEVATED) and follows capture.enabled.
    let cap = capture::attach(engine.clone(), REDIRECT_PORT, false).await?;
    Ok(Live { backend: Backend::Local(engine), server: Some(server), capture: Some(cap) })
}

/// Owns the backend: applies ops in order, polls the snapshot every 500 ms, and while stopped or
/// disconnected re-probes control.json every second (auto-attach only; a Local engine starts
/// only on `Cmd::Start`).
async fn drive(dir: PathBuf, mut cmds: tokio::sync::mpsc::UnboundedReceiver<Cmd>, out: mpsc::Sender<Update>) {
    let send = |u| drop(out.send(u));
    let mut live = None;
    let mut cursor = 0;
    let connect = async |live: &mut Option<Live>, cursor: &mut u64, down: BackendState| {
        *cursor = 0;
        match open(&dir).await {
            Ok(l) => {
                let (s, d) = l.state();
                send(Update::State(s, d));
                *live = Some(l);
            }
            Err(e) => {
                send(Update::Error(format!("could not start the engine: {e}")));
                send(Update::State(down, "re-probing every 1 s".into()));
            }
        }
    };
    connect(&mut live, &mut cursor, BackendState::Stopped).await;

    let mut poll = tokio::time::interval(POLL);
    let mut reprobe = tokio::time::interval(control::REPROBE);
    poll.set_missed_tick_behavior(MissedTickBehavior::Skip);
    reprobe.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            cmd = cmds.recv() => match cmd {
                None => break, // window closed
                Some(Cmd::Op(op)) => {
                    let kind = op.kind();
                    let r = match &live {
                        Some(l) => l.backend.apply(op).await,
                        None => Err("the engine is not running".into()),
                    };
                    send(Update::Op(kind, r));
                    poll.reset_immediately();
                }
                Some(Cmd::Stop) => if let Some(l) = live.take() {
                    let (s, _) = l.state();
                    if let Err(e) = l.backend.stop().await {
                        send(Update::Error(e));
                    }
                    l.close().await;
                    let down = if s == BackendState::Local { BackendState::Stopped } else { BackendState::Disconnected };
                    send(Update::State(down, "re-probing every 1 s".into()));
                },
                // `open` re-probes first, so Start can't race a newly started (elevated) engine.
                Some(Cmd::Start) => if live.is_none() {
                    connect(&mut live, &mut cursor, BackendState::Stopped).await;
                    poll.reset_immediately();
                },
            },
            _ = poll.tick(), if live.is_some() => {
                let Some(l) = &live else { continue };
                match l.backend.snapshot(cursor).await {
                    // Our embedded engine was stopped from outside (e.g. `proxyline stop`).
                    Ok(s) if !s.running && l.server.is_some() => {
                        if let Some(l) = live.take() {
                            l.close().await;
                        }
                        send(Update::State(BackendState::Stopped, "re-probing every 1 s".into()));
                    }
                    Ok(s) => {
                        if let Some((seq, _)) = s.logs.last() {
                            cursor = *seq;
                        }
                        send(Update::Snap(Box::new(s)));
                    }
                    Err(e) => {
                        if let Some(l) = live.take() {
                            l.close().await;
                        }
                        // A clean stop (e.g. `proxyline stop`) deletes control.json first; only a
                        // vanished engine that left it behind is an error.
                        if dir.join(control::FILE).exists() {
                            send(Update::Error(format!("lost the engine: {e}")));
                        }
                        send(Update::State(BackendState::Disconnected, "re-probing every 1 s".into()));
                    }
                }
            }
            _ = reprobe.tick(), if live.is_none() => {
                if let Resume::Attach(c) = control::resume(probe(&dir), false).await {
                    cursor = 0;
                    let l = Live { backend: Backend::Remote(c), server: None, capture: None };
                    let (s, d) = l.state();
                    send(Update::State(s, d));
                    live = Some(l);
                    poll.reset_immediately();
                }
            }
        }
    }
    if let Some(l) = live {
        l.close().await;
    }
}
