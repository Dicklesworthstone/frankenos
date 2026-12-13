//! Terminal NMI paired-carrier abandonment for LAB.02 (`fos-525`, plan §29.2, §7.9).
//!
//! A component carrier and the protected core continuation share one baton.
//! The component takes `holds` arena entries and arms a destructor sentinel.
//! On an ordinary interrupt it resumes once, releases its own holds and drops
//! the sentinel. On a terminal NMI the core continuation runs instead: it
//! retires every arena hold itself, never wakes the component and retires this
//! disposable process with `process::exit`, so the frozen stack is never
//! re-entered and its sentinel never drops. The `UnwindMutant` mode wakes the
//! frozen carrier anyway; a supervisor must reject its receipt.
//!
//! Every receipt field is counted, never assumed. The supervisor judges it
//! from outside the process.
use std::io::{self, Write};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Arc, Mutex};
use std::thread;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AbandonMode {
    ControlNormal,
    TerminalNmi,
    UnwindMutant,
}

impl AbandonMode {
    fn label(self) -> &'static str {
        match self {
            Self::ControlNormal => "normal",
            Self::TerminalNmi => "terminal-nmi",
            Self::UnwindMutant => "unwind-mutant",
        }
    }
}

#[derive(Default)]
struct Census {
    drops: AtomicUsize,
    core_resumes: AtomicUsize,
    component_returns: AtomicUsize,
    retired_holds: AtomicUsize,
    runnable_carriers: AtomicUsize,
    arena: Mutex<Vec<usize>>,
}

struct DropSentinel(Arc<Census>);

impl Drop for DropSentinel {
    fn drop(&mut self) {
        self.0.drops.fetch_add(1, Ordering::AcqRel);
    }
}

#[derive(Clone, Copy, Debug)]
enum Baton {
    Armed,
    Returned,
}

/// The component body. It runs only while it holds the baton and marks itself
/// runnable for exactly that span.
fn component(census: Arc<Census>, holds: usize, wake: Receiver<()>, done: SyncSender<Baton>) {
    census.runnable_carriers.fetch_add(1, Ordering::AcqRel);
    let sentinel = DropSentinel(Arc::clone(&census));
    if let Ok(mut arena) = census.arena.lock() {
        arena.extend(0..holds);
    }
    census.runnable_carriers.fetch_sub(1, Ordering::AcqRel);
    if done.send(Baton::Armed).is_err() || wake.recv().is_err() {
        // The core dropped the baton without waking us: stay inert.
        std::mem::forget(sentinel);
        return;
    }
    census.runnable_carriers.fetch_add(1, Ordering::AcqRel);
    if let Ok(mut arena) = census.arena.lock() {
        let released = arena.len();
        arena.clear();
        census.retired_holds.fetch_add(released, Ordering::AcqRel);
    }
    drop(sentinel);
    census.component_returns.fetch_add(1, Ordering::AcqRel);
    census.runnable_carriers.fetch_sub(1, Ordering::AcqRel);
    let _ = done.send(Baton::Returned);
}

/// The protected core continuation after a terminal NMI. It owns the arena and
/// retires every hold the frozen component took, without running component code.
fn core_continuation(census: &Census) -> Result<(), String> {
    census.core_resumes.fetch_add(1, Ordering::AcqRel);
    let mut arena = census.arena.lock().map_err(|_| "arena poisoned")?;
    let retired = arena.len();
    arena.clear();
    census.retired_holds.fetch_add(retired, Ordering::AcqRel);
    Ok(())
}

fn receipt(mode: AbandonMode, holds: usize, census: &Census, abandoned: usize) -> String {
    let load = |n: &AtomicUsize| n.load(Ordering::Acquire);
    format!(
        "nmi-v1 mode={} holds={holds} drops={} core_resumes={} component_returns={} \
         retired_holds={} abandoned_carriers={abandoned} runnable_carriers={}",
        mode.label(),
        load(&census.drops),
        load(&census.core_resumes),
        load(&census.component_returns),
        load(&census.retired_holds),
        load(&census.runnable_carriers),
    )
}

fn emit(line: &str) -> Result<(), String> {
    let mut out = io::stdout().lock();
    writeln!(out, "{line}")
        .and_then(|()| out.flush())
        .map_err(|e| e.to_string())
}

/// Execute the disposable carrier process body. In `TerminalNmi` and
/// `UnwindMutant` modes this never returns: it retires the process after the
/// receipt so the frozen carrier is never re-entered or unwound in-process.
pub fn run_disposable_carrier(mode: AbandonMode, holds: usize) -> Result<(), String> {
    let census = Arc::new(Census::default());
    let (wake_tx, wake_rx) = sync_channel::<()>(0);
    let (done_tx, done_rx) = sync_channel::<Baton>(0);
    let carrier_census = Arc::clone(&census);
    let carrier = thread::Builder::new()
        .name("fos-component-carrier".into())
        .spawn(move || component(carrier_census, holds, wake_rx, done_tx))
        .map_err(|e| format!("spawn component carrier failed: {e}"))?;
    if !matches!(done_rx.recv(), Ok(Baton::Armed)) {
        return Err("component failed to arm its sentinel".into());
    }

    match mode {
        AbandonMode::ControlNormal => {
            // An ordinary interrupt returns to the component exactly once.
            wake_tx.send(()).map_err(|_| "resume send failed")?;
            if !matches!(done_rx.recv(), Ok(Baton::Returned)) {
                return Err("component failed to return".into());
            }
            carrier.join().map_err(|_| "component carrier panicked")?;
            emit(&receipt(mode, holds, &census, 0))
        }
        AbandonMode::TerminalNmi | AbandonMode::UnwindMutant => {
            core_continuation(&census)?;
            let abandoned = if mode == AbandonMode::UnwindMutant {
                // Seeded defect: resume the abandoned stack after the core took over.
                wake_tx.send(()).map_err(|_| "mutant resume failed")?;
                if !matches!(done_rx.recv(), Ok(Baton::Returned)) {
                    return Err("mutant component failed to return".into());
                }
                carrier.join().map_err(|_| "component carrier panicked")?;
                0
            } else {
                // The carrier is parked on a baton that is never signalled again.
                usize::from(!carrier.is_finished())
            };
            emit(&receipt(mode, holds, &census, abandoned))?;
            // Keep the baton closed across exit so the frozen carrier cannot wake.
            std::mem::forget(wake_tx);
            std::mem::forget(done_rx);
            std::process::exit(0);
        }
    }
}
