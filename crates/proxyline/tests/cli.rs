//! AC 18: headless subcommands against one config dir, with and without a running engine.
//! Upstreams point at closed local ports; after the start-up health round, checks are pushed out.

use serde_json::Value;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

const PASS: &str = "Cli-9d2e-secret";

fn tmp_dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("proxyline-cli-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn cmd(dir: &Path) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_proxyline"));
    c.arg("--config-dir").arg(dir);
    c
}

fn cli(dir: &Path, args: &[&str]) -> Output {
    cmd(dir).args(args).output().unwrap()
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// Three upstreams (one with credentials) and a manual pool, on a port range of its own.
fn write_config(dir: &Path, range: (u16, u16)) {
    let mut s = format!("port_range = [{}, {}]\n\n[health]\ninterval_secs = 3600\n", range.0, range.1);
    for id in 1..=3 {
        s += &format!("\n[[upstreams]]\nid = {id}\nprotocol = \"http\"\nhost = \"127.0.0.1\"\nport = {id}\n");
        if id == 1 {
            s += &format!("user = \"alice\"\npass = \"{PASS}\"\n");
        }
    }
    s += "\n[[pools]]\nname = \"p\"\nmembers = [1, 2, 3]\nstrategy = \"manual\"\n";
    std::fs::write(dir.join("config.toml"), s).unwrap();
}

fn list_json(dir: &Path) -> Value {
    let out = cli(dir, &["list", "--json"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    serde_json::from_slice(&out.stdout).unwrap()
}

/// A `proxyline run` child, killed on drop if a test fails before stopping it.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
    }
}

fn start(dir: &Path) -> Running {
    let child = cmd(dir).arg("run").stdout(Stdio::null()).stderr(Stdio::piped()).spawn().unwrap();
    let r = Running(child);
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if dir.join("control.json").exists() && list_json(dir)["running"] == true {
            return r;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("engine did not come up");
}

fn wait_exit(r: &mut Running) -> (bool, String) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if let Some(st) = r.0.try_wait().unwrap() {
            let mut err = String::new();
            std::io::Read::read_to_string(r.0.stderr.as_mut().unwrap(), &mut err).unwrap();
            return (st.success(), err);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("engine did not exit");
}

#[test]
fn import_then_list_json() {
    let dir = tmp_dir("import");
    let file = dir.join("list.txt");
    std::fs::write(&file, format!("1.2.3.4:8080\nbob:{PASS}@not a host:x\nsocks5://carol:{PASS}@5.6.7.8:1080\n9.9.9.9:3128:dave:{PASS}\n")).unwrap();
    let out = cli(&dir, &["import", file.to_str().unwrap()]);
    let (stdout, stderr) = (text(&out.stdout), text(&out.stderr));
    assert!(out.status.success(), "{stderr}");
    assert!(stdout.contains("imported 3 upstream(s), 1 line(s) skipped"), "{stdout}");
    assert!(stderr.contains("skipped line 2"), "{stderr}");
    assert!(!stdout.contains(PASS) && !stderr.contains(PASS), "import output leaks a password");

    let mut child = cmd(&dir).args(["import", "-"]).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    child.stdin.take().unwrap().write_all(b"10.0.0.1:1080\n").unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(text(&out.stdout).contains("imported 1 upstream(s)"));

    let out = cli(&dir, &["list", "--json"]);
    assert!(!text(&out.stdout).contains(PASS), "list leaks a password");
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["running"], false);
    let ups = v["upstreams"].as_array().unwrap();
    assert_eq!(ups.len(), 4);
    assert_eq!((ups[1]["host"].as_str(), ups[1]["user"].as_str()), (Some("5.6.7.8"), Some("carol")));
    assert!(std::fs::read_to_string(dir.join("config.toml")).unwrap().contains(PASS), "stored in the config");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn run_list_rotate_stop_against_running_instance() {
    let dir = tmp_dir("run");
    write_config(&dir, (41000, 41099));
    let mut r = start(&dir);
    let v = list_json(&dir);
    assert!(v["upstreams"].as_array().unwrap().iter().all(|u| u["listening"] == true), "{v}");
    assert_eq!((v["pools"][0]["listening"].clone(), v["pools"][0]["current"].clone()), (true.into(), 1.into()));
    let human = text(&cli(&dir, &["list"]).stdout);
    assert!(human.contains("engine: running") && human.contains("pool p"), "{human}");

    let out = cli(&dir, &["rotate", "p"]);
    assert!(text(&out.stdout).contains("current member: 2"), "{}", text(&out.stderr));
    assert_eq!(list_json(&dir)["pools"][0]["current"], 2);
    assert!(!cli(&dir, &["rotate", "nope"]).status.success());

    let out = cli(&dir, &["stop"]);
    assert!(text(&out.stdout).contains("engine stopped"), "{}", text(&out.stderr));
    let (ok, stderr) = wait_exit(&mut r);
    assert!(ok, "run exits cleanly after stop:\n{stderr}");
    assert!(!dir.join("control.json").exists());
    assert!(stderr.contains("engine running"), "{stderr}");
    let log = std::fs::read_to_string(dir.join("proxyline.log")).unwrap();
    assert!(log.contains("engine stopped"), "{log}");
    assert!(!stderr.contains(PASS) && !log.contains(PASS), "a log sink leaks the password");
    assert!(!cli(&dir, &["rotate", "p"]).status.success(), "rotate needs a running engine");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn second_engine_refuses() {
    let dir = tmp_dir("second");
    write_config(&dir, (41100, 41199));
    let mut r = start(&dir);
    let out = cli(&dir, &["run"]);
    assert!(!out.status.success());
    assert!(text(&out.stderr).contains("already running"), "{}", text(&out.stderr));
    assert_eq!(list_json(&dir)["running"], true, "the first engine is untouched");
    assert!(cli(&dir, &["stop"]).status.success());
    assert!(wait_exit(&mut r).0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn stop_cleanup_without_engine_is_ok() {
    let dir = tmp_dir("cleanup");
    let out = cli(&dir, &["stop"]);
    assert!(!out.status.success());
    assert!(text(&out.stderr).contains("no running engine"));
    // A stale control.json (crashed engine) is removed by --cleanup.
    std::fs::write(dir.join("control.json"), r#"{"port":1,"token":"x","pid":1}"#).unwrap();
    let out = cli(&dir, &["stop", "--cleanup"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(!dir.join("control.json").exists());
    assert!(cli(&dir, &["stop", "--cleanup"]).status.success(), "idempotent");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn stale_control_json_is_removed() {
    let dir = tmp_dir("stale");
    let mut child = if cfg!(windows) { Command::new("cmd").args(["/C", "exit"]).spawn() } else { Command::new("true").spawn() }.unwrap();
    let dead = child.id();
    child.wait().unwrap();
    let stale = format!(r#"{{"port":1,"token":"x","pid":{dead}}}"#);
    // `stop` on a dead engine's file: removes it and exits 0.
    std::fs::write(dir.join("control.json"), &stale).unwrap();
    let out = cli(&dir, &["stop"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(text(&out.stdout).contains("no running engine (removed stale control.json)"), "{}", text(&out.stdout));
    assert!(!dir.join("control.json").exists());
    // Other commands drop it with one notice and carry on over the config.
    std::fs::write(dir.join("control.json"), &stale).unwrap();
    let out = cli(&dir, &["list"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert_eq!(text(&out.stderr).matches("removed stale control.json").count(), 1, "{}", text(&out.stderr));
    assert!(!dir.join("control.json").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn run_capture_unelevated_is_clear_error() {
    if proxyline_capture::is_elevated() {
        return;
    }
    let dir = tmp_dir("capture");
    let out = cli(&dir, &["run", "--capture"]);
    assert!(!out.status.success());
    let err = text(&out.stderr);
    assert!(err.contains("Administrator") || err.contains("root"), "{err}");
    assert!(!dir.join("control.json").exists(), "nothing started");
    let _ = std::fs::remove_dir_all(&dir);
}
