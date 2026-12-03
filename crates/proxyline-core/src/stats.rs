//! Traffic counters plus 120-sample (1 s) rings of up/down bytes and open connections for the live graphs.

use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

pub const RATE_SAMPLES: usize = 120;

/// Bytes are added as they are relayed (or per UDP datagram).
#[derive(Debug, Default)]
pub struct Stats {
    pub bytes_up: AtomicU64,
    pub bytes_down: AtomicU64,
    pub conns: AtomicU64,
    pub active: AtomicU64,
    pub failed: AtomicU64,
    rings: Mutex<Rings>,
}

#[derive(Debug, Default)]
struct Rings {
    /// (up, down) totals at the last tick.
    last: (u64, u64),
    up: VecDeque<u64>,
    down: VecDeque<u64>,
    active: VecDeque<u64>,
    /// Ticks since the engine (re)started.
    ticks: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StatsSnapshot {
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub conns: u64,
    pub active: u64,
    pub failed: u64,
    /// Bytes per tick (1 s), oldest first, at most `RATE_SAMPLES` each.
    pub rate_up: Vec<u64>,
    pub rate_down: Vec<u64>,
    /// Open connections at each tick.
    pub active_hist: Vec<u64>,
    /// Seconds since the engine started.
    pub uptime: u64,
}

impl StatsSnapshot {
    /// Up + down bytes per tick.
    pub fn rate(&self) -> Vec<u64> {
        self.rate_up.iter().zip(&self.rate_down).map(|(u, d)| u + d).collect()
    }
}

fn push(r: &mut VecDeque<u64>, v: u64) {
    if r.len() == RATE_SAMPLES {
        r.pop_front();
    }
    r.push_back(v);
}

impl Stats {
    fn rings(&self) -> std::sync::MutexGuard<'_, Rings> {
        self.rings.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Called once per second by the engine.
    pub fn tick(&self) {
        let (up, down) = (self.bytes_up.load(Relaxed), self.bytes_down.load(Relaxed));
        let mut r = self.rings();
        let (lu, ld) = std::mem::replace(&mut r.last, (up, down));
        push(&mut r.up, up.saturating_sub(lu));
        push(&mut r.down, down.saturating_sub(ld));
        push(&mut r.active, self.active.load(Relaxed));
        r.ticks += 1;
    }

    /// Restarts the uptime clock (engine start).
    pub fn restart_clock(&self) {
        self.rings().ticks = 0;
    }

    pub fn snapshot(&self) -> StatsSnapshot {
        let r = self.rings();
        StatsSnapshot {
            bytes_up: self.bytes_up.load(Relaxed),
            bytes_down: self.bytes_down.load(Relaxed),
            conns: self.conns.load(Relaxed),
            active: self.active.load(Relaxed),
            failed: self.failed.load(Relaxed),
            rate_up: r.up.iter().copied().collect(),
            rate_down: r.down.iter().copied().collect(),
            active_hist: r.active.iter().copied().collect(),
            uptime: r.ticks,
        }
    }
}

#[test]
fn rings_are_bounded_and_split() {
    let s = Stats::default();
    for i in 0..200 {
        s.bytes_up.fetch_add(i, Relaxed);
        s.bytes_down.fetch_add(2 * i, Relaxed);
        s.tick();
    }
    let snap = s.snapshot();
    assert_eq!(snap.rate_up.len(), RATE_SAMPLES);
    assert_eq!((*snap.rate_up.last().unwrap(), *snap.rate_down.last().unwrap()), (199, 398));
    assert_eq!(*snap.rate().last().unwrap(), 597);
    assert_eq!((snap.active_hist.len(), snap.uptime), (RATE_SAMPLES, 200));
    s.restart_clock();
    assert_eq!(s.snapshot().uptime, 0);
}
