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
//! The supervisor judges the child after exit. The duplicate-hold control
//! keeps the count unchanged while retiring the wrong set.
use super::{Cpu, Interrupt, IrqFrameRecord, Stop};
use std::ffi::OsStr;
use std::io::{self, Write};
use std::process::Command;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{SyncSender, sync_channel};
use std::thread;

const MAX_HOLDS: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AbandonMode {
    ControlNormal,
    TerminalNmi,
    UnwindMutant,
    DuplicateHoldMutant,
}

impl AbandonMode {
    fn label(self) -> &'static str {
        match self {
            Self::ControlNormal => "normal",
            Self::TerminalNmi => "terminal-nmi",
            Self::UnwindMutant => "unwind-mutant",
            Self::DuplicateHoldMutant => "duplicate-hold-mutant",
        }
    }
}

#[derive(Default)]
struct Census {
    armed: AtomicUsize,
    drops: AtomicUsize,
    core_resumes: AtomicUsize,
    component_returns: AtomicUsize,
    retired_holds: AtomicUsize,
    core_retired: AtomicUsize,
    exact_holds: AtomicBool,
    runnable_carriers: AtomicUsize,
    arena: Mutex<Vec<usize>>,
}

struct DropSentinel<'a>(&'a Census);

impl Drop for DropSentinel<'_> {
    fn drop(&mut self) {
        self.0.drops.fetch_add(1, Ordering::AcqRel);
    }
}

struct Baton {
    cpu: usize,
    tick: u64,
    frame: IrqFrameRecord,
    nested_refused: bool,
    resume: SyncSender<()>,
}

impl Census {
    fn retire(&self, holds: usize, in_core: bool) -> Result<(), Stop> {
        let mut arena = self.arena.lock().map_err(|_| Stop::Disconnected)?;
        let retired = arena.len();
        // The preinstalled list is in acquisition order. A count alone
        // cannot distinguish a double release paired with a leak.
        let exact = arena.drain(..).eq(0..holds);
        self.exact_holds.store(exact, Ordering::Release);
        self.retired_holds.fetch_add(retired, Ordering::AcqRel);
        if in_core {
            self.core_retired.fetch_add(retired, Ordering::AcqRel);
        }
        Ok(())
    }
}

fn component(
    cpu: &mut Cpu,
    census: &Census,
    mode: AbandonMode,
    holds: usize,
    handoff: &SyncSender<Baton>,
) -> Result<(), Stop> {
    census.runnable_carriers.fetch_add(1, Ordering::AcqRel);
    let sentinel = DropSentinel(census);
    census.armed.fetch_add(1, Ordering::AcqRel);
    {
        let mut arena = census.arena.lock().map_err(|_| Stop::Disconnected)?;
        arena.extend(0..holds);
        if mode == AbandonMode::DuplicateHoldMutant {
            *arena.last_mut().ok_or(Stop::Disconnected)? = 0;
        }
    }
    let request = if mode == AbandonMode::ControlNormal {
        Interrupt::Irq(5)
    } else {
        cpu.mask(true);
        Interrupt::Nmi
    };
    cpu.yield_now()?;
    let delivered = cpu.inject(request, |cpu| {
        let [frame] = cpu.irq_trace() else {
            return Err(Stop::Disconnected);
        };
        let frame = *frame;
        if cpu.active_interrupt() != Some(frame.request) {
            return Err(Stop::Disconnected);
        }
        let nested_refused = frame.request == Interrupt::Nmi
            && !cpu.inject(Interrupt::Nmi, |_| Err(Stop::Disconnected))?;
        // Only the handler holds the receiving end. The protected core can
        // either return the baton or retire the process with this stack frozen.
        let (resume, wake) = sync_channel(0);
        census.runnable_carriers.fetch_sub(1, Ordering::AcqRel);
        handoff
            .send(Baton {
                cpu: cpu.id(),
                tick: cpu.tick(),
                frame,
                nested_refused,
                resume,
            })
            .map_err(|_| Stop::Disconnected)?;
        wake.recv().map_err(|_| Stop::Disconnected)?;
        census.runnable_carriers.fetch_add(1, Ordering::AcqRel);
        Ok(())
    })?;
    if !delivered
        || cpu.active_interrupt().is_some()
        || cpu.is_masked() != (request == Interrupt::Nmi)
    {
        return Err(Stop::Disconnected);
    }
    if request != Interrupt::Nmi {
        census.retire(holds, false)?;
    }
    drop(sentinel);
    census.component_returns.fetch_add(1, Ordering::AcqRel);
    census.runnable_carriers.fetch_sub(1, Ordering::AcqRel);
    Ok(())
}

fn receipt(
    mode: AbandonMode,
    holds: usize,
    census: &Census,
    baton: &Baton,
    abandoned: usize,
) -> String {
    let load = |n: &AtomicUsize| n.load(Ordering::Acquire);
    format!(
        "nmi-v1 mode={} holds={holds} drops={} core_resumes={} component_returns={} \
         retired_holds={} abandoned_carriers={abandoned} runnable_carriers={} \
         core_retired={} exact_holds={} armed={} cpu={} tick={} interrupt={:?} \
         depth={} saved_masked={} nested_refused={}",
        mode.label(),
        load(&census.drops),
        load(&census.core_resumes),
        load(&census.component_returns),
        load(&census.retired_holds),
        load(&census.runnable_carriers),
        load(&census.core_retired),
        census.exact_holds.load(Ordering::Acquire),
        load(&census.armed),
        baton.cpu,
        baton.tick,
        baton.frame.request,
        baton.frame.depth,
        baton.frame.saved_masked,
        baton.nested_refused,
    )
}

fn emit(line: &str) -> Result<(), String> {
    let mut out = io::stdout().lock();
    writeln!(out, "{line}")
        .and_then(|()| out.flush())
        .map_err(|e| e.to_string())
}

/// Enter the disposable process protocol shared by the driver and replayer.
pub fn child(flag: &OsStr, count: &OsStr) -> Result<(), String> {
    let mode = match flag.to_str() {
        Some("--control-normal") => AbandonMode::ControlNormal,
        Some("--terminal-nmi") => AbandonMode::TerminalNmi,
        Some("--unwind-mutant") => AbandonMode::UnwindMutant,
        Some("--duplicate-hold-mutant") => AbandonMode::DuplicateHoldMutant,
        _ => return Err("unknown nmi-abandon mode".into()),
    };
    let holds = count
        .to_str()
        .and_then(|s| s.parse().ok())
        .ok_or("expected a hold count")?;
    run_disposable_carrier(mode, holds)
}

/// The main thread owns the protected continuation. The CPU executor and
/// its component stack are scoped to this process, never detached.
pub fn run_disposable_carrier(mode: AbandonMode, holds: usize) -> Result<(), String> {
    if holds > MAX_HOLDS {
        return Err(format!("hold count exceeds {MAX_HOLDS}"));
    }
    if mode == AbandonMode::DuplicateHoldMutant && holds < 2 {
        return Err("duplicate hold requires at least two entries".into());
    }
    let mut arena = Vec::new();
    arena.try_reserve_exact(holds).map_err(|e| e.to_string())?;
    let census = &Census {
        arena: Mutex::new(arena),
        ..Census::default()
    };
    thread::scope(|scope| {
        let (handoff, interrupted) = sync_channel(0);
        let carrier = thread::Builder::new()
            .name("fos-component-driver".into())
            .spawn_scoped(scope, move || {
                super::run(1, &[0, 0], |cpu| {
                    component(cpu, census, mode, holds, &handoff)
                })
            })
            .map_err(|e| format!("spawn component driver failed: {e}"))?;
        let baton = interrupted.recv().map_err(|_| "no component interrupt")?;
        if baton.frame.request == Interrupt::Nmi {
            census.core_resumes.fetch_add(1, Ordering::AcqRel);
            let retired = census.retire(holds, true);
            if retired.is_err() {
                // Do not disconnect the parked handler on a failed retirement.
                std::process::exit(1);
            }
            if mode != AbandonMode::UnwindMutant {
                let parked = usize::from(!carrier.is_finished());
                let result = emit(&receipt(mode, holds, census, &baton, parked));
                // Keep the resume sender live even on an output failure.
                std::process::exit(i32::from(result.is_err()));
            }
        }

        // Ordinary IRQ return, or the seeded defect of returning after an NMI.
        baton.resume.send(()).map_err(|_| "resume failed")?;
        carrier
            .join()
            .map_err(|_| "component driver panicked")?
            .map_err(|e| format!("component stopped: {e:?}"))?;
        emit(&receipt(mode, holds, census, &baton, 0))
    })
}

pub fn campaign(tree: &str) -> Result<fos_seam::Evidence<crate::Simulated, String>, String> {
    supervise(tree, None).map(crate::simulated)
}

pub fn replay(record: &str, tree: &str) -> Result<(), String> {
    supervise(tree, Some(record)).map(drop)
}

/// The supervisor waits for exit before judging a child. Compare the entire
/// line so a repeated key, ignored suffix or second receipt cannot qualify.
/// The healthy NMI predicate applies unchanged to both seeded defects.
fn judge(mode: AbandonMode, holds: usize, line: &str) -> Result<&'static str, String> {
    let prefix = format!("nmi-v1 mode={} holds={holds}", mode.label());
    let irq = format!(
        "{prefix} drops=1 core_resumes=0 component_returns=1 retired_holds={holds} \
         abandoned_carriers=0 runnable_carriers=0 core_retired=0 exact_holds=true \
         armed=1 cpu=0 tick=1 interrupt=Irq(5) depth=1 saved_masked=false nested_refused=false"
    );
    let terminal = |drops, returns, parked, exact| {
        format!(
            "{prefix} drops={drops} core_resumes=1 component_returns={returns} \
             retired_holds={holds} abandoned_carriers={parked} runnable_carriers=0 \
             core_retired={holds} exact_holds={exact} armed=1 cpu=0 tick=1 \
             interrupt=Nmi depth=1 saved_masked=true nested_refused=true"
        )
    };
    let clean = terminal(0, 0, 1, true);
    match mode {
        AbandonMode::ControlNormal if line == irq => Ok("returned"),
        AbandonMode::TerminalNmi if line == clean => Ok("abandoned"),
        AbandonMode::UnwindMutant if line != clean && line == terminal(1, 1, 0, true) => {
            Ok("rejected-return")
        }
        AbandonMode::DuplicateHoldMutant if line != clean && line == terminal(0, 0, 1, false) => {
            Ok("rejected-holds")
        }
        _ => Err(format!("unexpected {prefix} observation: {line}")),
    }
}

fn child_program() -> Result<Command, String> {
    // This entry point is also visible to library clients. Only these two
    // binaries dispatch the private child protocol. Never search PATH.
    let image = std::env::current_exe()
        .and_then(|path| path.canonicalize())
        .map_err(|e| e.to_string())?;
    if !matches!(
        image.file_name().and_then(OsStr::to_str),
        Some("fos-lab" | "spark-replay")
    ) {
        return Err("expected the fos-lab or spark-replay executable".into());
    }
    // Bind to the running image even if the build directory is updated.
    #[cfg(target_os = "linux")]
    let command = Command::new("/proc/self/exe");
    #[cfg(not(target_os = "linux"))]
    let command = Command::new(image);
    Ok(command)
}

fn supervise(tree: &str, record: Option<&str>) -> Result<String, String> {
    use AbandonMode::{ControlNormal, DuplicateHoldMutant, TerminalNmi, UnwindMutant};
    crate::validate_tree(tree)?;
    let mut trace = super::CpuTrace {
        input: record.map(|r| r.split_inclusive('\n')),
        output: String::new(),
        line: 0,
        cases: 0,
        turns: 0,
    };
    trace.emit(format!("nmi-campaign-v1 Simulated tree={tree}"))?;
    // Never select an executable, argument or allocation size from the input.
    let mut rejected = 0;
    for holds in [3, 5] {
        for (mode, flag) in [
            (ControlNormal, "--control-normal"),
            (TerminalNmi, "--terminal-nmi"),
            (UnwindMutant, "--unwind-mutant"),
            (DuplicateHoldMutant, "--duplicate-hold-mutant"),
        ] {
            let output = child_program()?
                .args(["nmi-abandon", flag, &holds.to_string()])
                .output()
                .map_err(|e| format!("could not run {flag} {holds}: {e}"))?;
            if !output.status.success() || !output.stderr.is_empty() {
                return Err(format!("unclean child {flag} {holds}: {}", output.status));
            }
            let line = std::str::from_utf8(&output.stdout)
                .ok()
                .and_then(|s| s.strip_suffix('\n'))
                .ok_or_else(|| format!("missing receipt for {flag} {holds}"))?;
            let verdict = judge(mode, holds, line)?;
            trace.emit(format!("{line} verdict={verdict}"))?;
            trace.cases += 1;
            rejected += usize::from(verdict.starts_with("rejected-"));
        }
    }
    if (trace.cases, rejected) != (8, 4) {
        return Err("incomplete NMI campaign".into());
    }
    trace.emit(format!("end reaped={} rejected={rejected}", trace.cases))?;
    if trace.input.is_some_and(|mut lines| lines.next().is_some()) {
        return Err(format!("nmi replay diverged at line {}", trace.line + 1));
    }
    Ok(trace.output)
}
