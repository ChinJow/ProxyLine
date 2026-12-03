//! Elevated spike (scripts/spike-windivert.ps1): capture TCP from `curl.exe` through the real backend
//! and answer every captured connection with `OK`. Usage: windivert_spike [--redirect-port N]
use proxyline_capture::{CaptureConfig, Policy};
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use tokio::io::AsyncWriteExt;

struct CurlOnly;

impl Policy for CurlOnly {
    fn wants_capture(&self, _: u32, exe: Option<&Path>, _: IpAddr) -> bool {
        exe.and_then(|p| p.file_name()).is_some_and(|n| n.eq_ignore_ascii_case("curl.exe"))
    }
    fn is_own_port(&self, _: u16) -> bool {
        false
    }
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let port = args.iter().position(|a| a == "--redirect-port").and_then(|i| args.get(i + 1)?.parse().ok()).unwrap_or(18080);
    let cfg = CaptureConfig { redirect_port: port, policy: Arc::new(CurlOnly), bypass_cidrs: vec![], block_quic: false };
    let (_capture, mut conns) = proxyline_capture::start(cfg).await?;
    println!("capturing curl.exe via :{port}");
    while let Some(mut c) = conns.recv().await {
        println!("captured -> {} pid {:?} exe {:?}", c.orig_dst, c.pid, c.exe);
        c.stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK").await?;
        c.stream.shutdown().await?;
    }
    Ok(())
}
