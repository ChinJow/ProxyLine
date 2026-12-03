//! In-memory log ring for the GUI/TUI Logs pages: a tracing `Layer` keeping the last `CAP` lines
//! with sequence numbers. Fields are formatted with `Debug`/`Display`, so `Secret` shows as `***`.

use std::collections::VecDeque;
use std::fmt::{self, Write};
use std::sync::Mutex;
use tracing::field::{Field, Visit};
use tracing::{Event, Subscriber};
pub use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::layer::{Context, SubscriberExt};

pub const CAP: usize = 2000;

/// The process-wide ring that `Snapshot` reads; install `RingLayer(&RING)` in the subscriber.
pub static RING: LogRing = LogRing::new();

#[derive(Debug, Default)]
pub struct LogRing(Mutex<Inner>);

#[derive(Debug, Default)]
struct Inner {
    last_seq: u64,
    lines: VecDeque<(u64, String)>,
}

impl LogRing {
    pub const fn new() -> Self {
        Self(Mutex::new(Inner { last_seq: 0, lines: VecDeque::new() }))
    }

    /// Sequence numbers start at 1.
    pub fn push(&self, line: String) {
        let mut g = self.0.lock().unwrap_or_else(|e| e.into_inner());
        g.last_seq += 1;
        let seq = g.last_seq;
        if g.lines.len() == CAP {
            g.lines.pop_front();
        }
        g.lines.push_back((seq, line));
    }

    /// Lines with a sequence number above `cursor` (0 = all retained lines).
    pub fn since(&self, cursor: u64) -> Vec<(u64, String)> {
        let g = self.0.lock().unwrap_or_else(|e| e.into_inner());
        g.lines.iter().filter(|(s, _)| *s > cursor).cloned().collect()
    }
}

pub struct RingLayer(pub &'static LogRing);

/// The subscriber frontends install: `stderr`, an optional log file and [`RING`], all formatting
/// the same fields (so `Secret`s are `***` everywhere). Install with
/// `tracing::subscriber::set_global_default`.
pub fn subscriber<W>(stderr: W, file: Option<std::fs::File>, level: LevelFilter) -> impl Subscriber + Send + Sync
where
    W: for<'w> MakeWriter<'w> + Send + Sync + 'static,
{
    use tracing_subscriber::fmt;
    tracing_subscriber::registry()
        .with(level)
        .with(fmt::layer().with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr())).with_writer(stderr))
        .with(file.map(|f| fmt::layer().with_ansi(false).with_writer(Mutex::new(f))))
        .with(RingLayer(&RING))
}

impl<S: Subscriber> tracing_subscriber::Layer<S> for RingLayer {
    fn on_event(&self, event: &Event<'_>, _: Context<'_, S>) {
        let m = event.metadata();
        let mut line = format!("{} {}:", m.level(), m.target());
        event.record(&mut Fields(&mut line));
        self.0.push(line);
    }
}

struct Fields<'a>(&'a mut String);

impl Visit for Fields<'_> {
    fn record_debug(&mut self, f: &Field, v: &dyn fmt::Debug) {
        let _ = match f.name() {
            "message" => write!(self.0, " {v:?}"),
            name => write!(self.0, " {name}={v:?}"),
        };
    }
}

#[test]
fn ring_is_redacted_and_bounded() {
    use crate::secret::Secret;
    let ring: &'static LogRing = Box::leak(Box::default());
    let sub = tracing_subscriber::registry().with(RingLayer(ring));
    tracing::subscriber::with_default(sub, || {
        let pass = Secret::new("hunter2");
        for i in 0..CAP + 500 {
            tracing::info!(pass = %pass, "line {i} {pass:?}");
        }
        tracing::warn!(?pass, "done");
    });
    let all = ring.since(0);
    assert_eq!(all.len(), CAP);
    assert_eq!(all.last().unwrap().0, CAP as u64 + 501);
    assert!(all.iter().all(|(_, l)| !l.contains("hunter2")));
    assert!(all.last().unwrap().1.ends_with("done pass=***"), "{}", all.last().unwrap().1);
    assert_eq!(ring.since(CAP as u64 + 499).len(), 2);
}
