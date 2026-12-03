//! `proxyline` CLI. Every command uses the same config dir as the GUI/TUI; commands other than
//! `run` talk to a running engine through `control.json` when there is one.

use clap::{Parser, Subcommand};
use proxyline::capture;
use proxyline_core::config::{self, Config};
use proxyline_core::control::{self, Backend, ControlClient};
use proxyline_core::engine::{Engine, EngineOp, OpResult};
use proxyline_core::logs::{self, LevelFilter};
use proxyline_core::net::OutboundOpts;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

#[derive(Parser)]
#[command(name = "proxyline", version, about = "Multi-upstream local proxy with split-tunnel capture")]
struct Cli {
    /// Config directory (config.toml, control.json, proxyline.log). Default: the per-user dir
    /// shared with the GUI and TUI (or PROXYLINE_CONFIG_DIR).
    #[arg(long, global = true)]
    config_dir: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the engine headless until Ctrl-C or `proxyline stop`.
    Run {
        /// Also capture system traffic by the routing rules (needs Administrator/root).
        #[arg(long)]
        capture: bool,
        /// Port of the transparent listener capture redirects to (Windows/Linux).
        #[arg(long, default_value_t = 18080)]
        redirect_port: u16,
    },
    /// Import upstreams from a .txt file, or `-` for stdin (into the running engine, else the config).
    Import { file: PathBuf },
    /// Show upstreams and pools (of the running engine, else of the config).
    List {
        #[arg(long)]
        json: bool,
    },
    /// Move a pool to its next member (running engine only).
    Rotate { pool: String },
    /// Stop the running engine. A control.json left by a dead engine is removed (exit 0).
    Stop {
        /// Also remove leftover capture state (Linux nft table, macOS utun routes) and a stale
        /// control.json; works without a running engine.
        #[arg(long)]
        cleanup: bool,
    },
    /// Terminal UI: attaches to the running engine, else runs one embedded.
    Tui {
        /// Print one frame as text and exit (attaches only; never starts an engine).
        #[arg(long, hide = true)]
        once: bool,
    },
}

type Res = Result<(), Box<dyn std::error::Error>>;

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match go(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("proxyline: {e}");
            ExitCode::FAILURE
        }
    }
}

async fn go(cli: Cli) -> Res {
    let dir = match cli.config_dir {
        Some(d) => d,
        None => config::config_dir()?,
    };
    // `run` replaces a stale file itself; `stop` reports it in its own message.
    if !matches!(cli.cmd, Cmd::Run { .. } | Cmd::Stop { .. })
        && let Some(pid) = control::remove_stale(&dir)
    {
        eprintln!("proxyline: removed stale {} (pid {pid} is not running)", control::FILE);
    }
    match cli.cmd {
        Cmd::Run { capture, redirect_port } => run(&dir, capture, redirect_port).await,
        Cmd::Import { file } => import(&dir, &file).await,
        Cmd::List { json } => list(&dir, json).await,
        Cmd::Rotate { pool } => {
            let b = remote(&dir).await?;
            b.apply(EngineOp::Rotate { pool: pool.clone() }).await?;
            let s = b.snapshot(u64::MAX).await?;
            let cur = s.pools.iter().find(|p| p.pool.name == pool).and_then(|p| p.current);
            println!("rotated {pool}; current member: {}", cur.map_or("-".into(), |id| id.to_string()));
            Ok(())
        }
        Cmd::Stop { cleanup } => stop(&dir, cleanup).await,
        Cmd::Tui { once } => {
            // The terminal is the UI: logs go to the file and the ring (Logs tab) only.
            tracing::subscriber::set_global_default(logs::subscriber(std::io::sink, Some(open_log(&dir)?), LevelFilter::INFO))?;
            proxyline::tui::run(&dir, once).await
        }
    }
}

async fn run(dir: &Path, with_capture: bool, redirect_port: u16) -> Res {
    if with_capture {
        capture::check()?;
    }
    let path = dir.join("config.toml");
    let cfg = Config::load(&path)?;
    let log = open_log(dir)?;
    tracing::subscriber::set_global_default(logs::subscriber(std::io::stderr, Some(log), LevelFilter::INFO))?;
    let (ups, pools) = (cfg.upstreams.len(), cfg.pools.len());
    let engine = Arc::new(Engine::new(cfg, Some(path), capture::outbound_opts()));
    let server = control::serve(engine.clone(), dir).await?;
    engine.start();
    let sup = capture::attach(engine.clone(), redirect_port, with_capture).await?;
    tracing::info!(control = %server.addr(), "engine running: {ups} upstreams, {pools} pools");
    tokio::select! {
        () = server.stopped() => {}
        () = shutdown_signal() => engine.stop(),
    }
    sup.abort();
    let _ = sup.await; // drops the capture (handles closed / nft table / routes removed)
    tracing::info!("engine stopped");
    Ok(()) // dropping `server` deletes control.json
}

// ponytail: grows without bound; rotate it if long-running engines make it large.
fn open_log(dir: &Path) -> std::io::Result<std::fs::File> {
    let p = dir.join("proxyline.log");
    if !p.exists() {
        config::write_owner_only(&p, b"")?;
    }
    std::fs::OpenOptions::new().append(true).open(p)
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            },
            Err(_) => drop(tokio::signal::ctrl_c().await),
        }
    }
    #[cfg(not(unix))]
    let _ = tokio::signal::ctrl_c().await;
}

/// The running engine, else an unstarted one over the config file (edits are saved there).
async fn backend(dir: &Path) -> Result<Backend, Box<dyn std::error::Error>> {
    if let Ok(c) = ControlClient::connect(dir).await {
        return Ok(Backend::Remote(c));
    }
    let path = dir.join("config.toml");
    Ok(Backend::Local(Arc::new(Engine::new(Config::load(&path)?, Some(path), OutboundOpts::default()))))
}

async fn remote(dir: &Path) -> Result<Backend, String> {
    ControlClient::connect(dir)
        .await
        .map(Backend::Remote)
        .map_err(|_| "no running engine (start one with `proxyline run`)".into())
}

async fn import(dir: &Path, file: &Path) -> Res {
    let text = if file == Path::new("-") {
        let mut s = String::new();
        std::io::stdin().read_to_string(&mut s)?;
        s
    } else {
        std::fs::read_to_string(file)?
    };
    if let OpResult::Added { ids, errors } = backend(dir).await?.apply(EngineOp::Import { text }).await? {
        // Line errors are already redacted by the parser.
        errors.iter().for_each(|e| eprintln!("skipped {e}"));
        println!("imported {} upstream(s), {} line(s) skipped", ids.len(), errors.len());
    }
    Ok(())
}

async fn list(dir: &Path, json: bool) -> Res {
    let s = backend(dir).await?.snapshot(u64::MAX).await?;
    if json {
        println!("{}", serde_json::to_string_pretty(&s)?);
        return Ok(());
    }
    println!("engine: {}", if s.running { "running" } else { "not running (showing the config)" });
    println!("{:>5}  {:<8} {:<30} {:<16} {:>6}  {:<8} {:>8}", "ID", "PROTO", "UPSTREAM", "USER", "PORT", "HEALTH", "LATENCY");
    for u in &s.upstreams {
        let port = u.local_port.map_or("-".into(), |p| if u.error.is_some() { format!("{p}!") } else { p.to_string() });
        let latency = u.health.latency_ms.map_or("-".into(), |ms| format!("{ms} ms"));
        let proto = format!("{:?}", u.protocol).to_lowercase();
        let status = format!("{:?}", u.health.status).to_lowercase();
        let up = format!("{}:{}", u.host, u.port);
        println!("{:>5}  {proto:<8} {up:<30} {:<16} {port:>6}  {status:<8} {latency:>8}", u.id, u.user.as_deref().unwrap_or("-"));
    }
    for p in &s.pools {
        let port = p.pool.listen_port.map_or("-".into(), |n| n.to_string());
        let cur = p.current.map_or("-".into(), |id| id.to_string());
        println!("pool {}  port {port}  {:?}  members {:?}  current {cur}", p.pool.name, p.pool.strategy, p.pool.members);
    }
    s.warnings.iter().for_each(|w| println!("warning: {w}"));
    Ok(())
}

async fn stop(dir: &Path, cleanup: bool) -> Res {
    let stale = control::remove_stale(dir).is_some();
    let stopped = match ControlClient::connect(dir).await {
        Ok(c) => Some(Backend::Remote(c).stop().await),
        Err(_) => None,
    };
    if cleanup {
        proxyline_capture::cleanup()?;
        match std::fs::remove_file(dir.join(control::FILE)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
            _ => println!("cleanup done"),
        }
    }
    match stopped {
        Some(r) => {
            r?;
            println!("engine stopped");
        }
        None if stale => println!("no running engine (removed stale {})", control::FILE),
        None if !cleanup => return Err("no running engine".into()),
        None => {}
    }
    Ok(())
}
