//! AC 13: credentials never reach a log sink (stderr, the log file, the in-memory ring), and
//! `control.json` is owner-only.

mod common;

use common::*;
use proxyline_core::config::{self, Config};
use proxyline_core::control;
use proxyline_core::engine::{Engine, EngineOp, OpResult, Origin};
use proxyline_core::logs::{self, LevelFilter};
use proxyline_core::net::{self, OutboundOpts};
use proxyline_core::parse::Protocol;
use proxyline_core::proto::{TargetAddr, http};
use std::io::Write;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const PASS: &str = "Pw-7f3a9c-secret";

/// Stands in for stderr.
#[derive(Clone, Default)]
struct Buf(Arc<Mutex<Vec<u8>>>);

impl Write for Buf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn tmp_dir(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("proxyline-redaction-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[tokio::test]
async fn no_credential_in_logs() {
    let dir = tmp_dir("logs");
    let log = dir.join("proxyline.log");
    let stderr = Buf::default();
    let w = stderr.clone();
    // TRACE: everything any frontend could be configured to emit (they use INFO).
    let sub = logs::subscriber(move || w.clone(), Some(std::fs::File::create(&log).unwrap()), LevelFilter::TRACE);
    let _guard = tracing::subscriber::set_default(sub); // current-thread runtime: covers spawned tasks

    let good = mock_http_proxy(Some(("alice", PASS)), exit(1)).await;
    let dead = closer().await;
    let echo = ip_echo().await;
    let mut cfg = Config::default();
    cfg.health.target = echo.to_string();
    cfg.upstreams = vec![upstream(good, Protocol::Http, Some(("alice", PASS))), upstream(dead, Protocol::Http, Some(("bob", PASS)))];
    cfg.upstreams[0].id = 1;
    cfg.upstreams[1].id = 2;
    tracing::info!(?cfg, upstream = ?cfg.upstreams[0], "loaded");
    let e = Engine::new(cfg, None, OutboundOpts::default());
    e.start();
    let r = e.apply(EngineOp::Import { text: format!("carol:{PASS}@not a host:x\n127.0.0.1:{}:dave:{PASS}", dead.port()) }, Origin::Local);
    let Ok(OpResult::Added { ids, errors }) = r else { panic!("{r:?}") };
    assert_eq!((ids.len(), errors.len()), (1, 1));
    errors.iter().for_each(|e| tracing::warn!("import: {e}"));

    // Traffic through a working and a failing upstream (passive failure), then health rounds
    // until the dead one is marked Dead (warn).
    let snap = e.snapshot(0);
    for row in &snap.upstreams[..2] {
        let port = row.local_port.unwrap();
        let mut s = net::tcp_connect(([127, 0, 0, 1], port).into(), &OutboundOpts::default()).await.unwrap();
        let code = http::connect(&mut s, &TargetAddr::Ip(echo), None).await;
        tracing::info!(upstream = row.id, ?code, "client connect");
        if code.is_ok() {
            s.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").await.unwrap();
            let _ = s.read_to_end(&mut Vec::new()).await;
        }
    }
    for _ in 0..3 {
        e.check_health().await;
    }
    tracing::debug!(snapshot = ?e.snapshot(0), "final");
    e.stop();
    drop(_guard);

    let stderr = String::from_utf8(stderr.0.lock().unwrap().clone()).unwrap();
    let file = std::fs::read_to_string(&log).unwrap();
    let ring: String = logs::RING.since(0).into_iter().map(|(_, l)| l + "\n").collect();
    let encoded = http::basic_auth("alice", PASS);
    for (sink, text) in [("stderr", &stderr), ("log file", &file), ("ring", &ring)] {
        assert!(text.contains("marked dead"), "{sink} saw the run:\n{text}");
        assert!(!text.contains(PASS), "{sink} leaks the password:\n{text}");
        assert!(!text.contains(&encoded[6..]), "{sink} leaks the Basic credentials");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn control_file_owner_only() {
    let dir = tmp_dir("control");
    let e = Arc::new(Engine::new(Config::default(), None, OutboundOpts::default()));
    let srv = control::serve(e, &dir).await.unwrap();
    let path = dir.join(control::FILE);
    assert!(config::is_owner_only(&path).unwrap(), "control.json must be owner-only");
    drop(srv);
    assert!(!path.exists());
    let _ = std::fs::remove_dir_all(&dir);
}
