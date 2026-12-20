//! Funded job regions, pipeline admission/rollback, and SIGINT quiescence
//! (`RUN.01 G3`, `fos-owp7`, `fos-46tm`, `FOS-INV-04`, `plan §26.4`).
#![forbid(unsafe_code)]

use std::fmt;

pub const SIGINT_NUMBER: i32 = 2;
pub const SIGINT_EXIT_CODE: i32 = 128 + SIGINT_NUMBER;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReversibilityClass {
    R0Read,
    R1Reversible,
    R2Compensable,
    R3Irreversible,
}

impl ReversibilityClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::R0Read => "R0",
            Self::R1Reversible => "R1",
            Self::R2Compensable => "R2",
            Self::R3Irreversible => "R3",
        }
    }

    pub fn requires_warden(self) -> bool {
        matches!(self, Self::R2Compensable | Self::R3Irreversible)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JobBudget {
    pub max_stages: usize,
    pub max_pipes: usize,
    pub max_memory_bytes: u64,
    pub cancel_cleanup_steps: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StageSpec {
    pub name: String,
    pub memory_bytes: u64,
    pub reversibility: ReversibilityClass,
    pub warden_approved: bool,
    pub blocked_reader: bool,
    pub dry_run: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegionState {
    Open,
    CancelRequested,
    Draining,
    Closed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JobError {
    StageBudgetExceeded {
        stage: usize,
        max: usize,
    },
    PipeBudgetExceeded {
        pipes: usize,
        max: usize,
    },
    MemoryBudgetExceeded {
        stage: usize,
        requested: u64,
        remaining: u64,
    },
    WardenApprovalRequired {
        stage: usize,
        command: String,
        class: ReversibilityClass,
    },
    DisownForbiddenUsePersistRegion,
    NotQuiescent {
        active_stages: usize,
        open_pipes: usize,
        reservations: usize,
    },
}

impl fmt::Display for JobError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StageBudgetExceeded { stage, max } => {
                write!(f, "stage {stage} exceeds job stage budget {max}")
            }
            Self::PipeBudgetExceeded { pipes, max } => {
                write!(f, "pipe count {pipes} exceeds job pipe budget {max}")
            }
            Self::MemoryBudgetExceeded {
                stage,
                requested,
                remaining,
            } => write!(
                f,
                "stage {stage} requested {requested} bytes with only {remaining} bytes remaining"
            ),
            Self::WardenApprovalRequired {
                stage,
                command,
                class,
            } => write!(
                f,
                "stage {stage} ({command}) has effect class {} and requires Warden approval",
                class.as_str()
            ),
            Self::DisownForbiddenUsePersistRegion => write!(
                f,
                "disown is forbidden on FrankenOS (§26.4); launch persistent jobs via `fos run --persist`"
            ),
            Self::NotQuiescent {
                active_stages,
                open_pipes,
                reservations,
            } => write!(
                f,
                "job region not quiescent: active_stages={active_stages} open_pipes={open_pipes} reservations={reservations}"
            ),
        }
    }
}

impl std::error::Error for JobError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StageHandle {
    pub index: usize,
    pub name: String,
    pub memory_bytes: u64,
    pub blocked_reader: bool,
    pub running: bool,
    pub cancelled: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PipeSlot {
    pub id: usize,
    pub from_stage: usize,
    pub to_stage: usize,
    pub read_open: bool,
    pub write_open: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PipelineOutcome {
    pub exit_code: i32,
    pub interrupted: bool,
    pub stages_started: usize,
    pub stages_retired: usize,
    pub pipes_allocated: usize,
    pub pipes_closed: usize,
    pub reservations_retired: usize,
    pub dry_run_only: bool,
    pub region_state: RegionState,
    pub quiescent: bool,
}

/// A funded job region owning all pipeline stages, inter-stage pipes, and resource
/// reservations. Cancelling or failing admission mid-pipeline retires every resource
/// back to zero (`FOS-INV-04`).
#[derive(Debug, Clone)]
pub struct JobRegion {
    pub region_id: u64,
    pub budget: JobBudget,
    pub state: RegionState,
    stages: Vec<StageHandle>,
    pipes: Vec<PipeSlot>,
    reserved_bytes: u64,
    active_reservations: usize,
    stages_retired: usize,
    pipes_closed: usize,
    reservations_retired: usize,
}

impl JobRegion {
    pub fn new(region_id: u64, budget: JobBudget) -> Self {
        Self {
            region_id,
            budget,
            state: RegionState::Open,
            stages: Vec::new(),
            pipes: Vec::new(),
            reserved_bytes: 0,
            active_reservations: 0,
            stages_retired: 0,
            pipes_closed: 0,
            reservations_retired: 0,
        }
    }

    pub fn active_stages(&self) -> usize {
        self.stages.iter().filter(|s| s.running).count()
    }

    pub fn open_pipes(&self) -> usize {
        self.pipes
            .iter()
            .filter(|p| p.read_open || p.write_open)
            .count()
    }

    pub fn reserved_bytes(&self) -> u64 {
        self.reserved_bytes
    }

    pub fn active_reservations(&self) -> usize {
        self.active_reservations
    }

    pub fn assert_quiescent(&self) -> Result<(), JobError> {
        let active_stages = self.active_stages();
        let open_pipes = self.open_pipes();
        if self.state != RegionState::Closed
            || active_stages != 0
            || open_pipes != 0
            || self.active_reservations != 0
            || self.reserved_bytes != 0
        {
            return Err(JobError::NotQuiescent {
                active_stages,
                open_pipes,
                reservations: self.active_reservations,
            });
        }
        Ok(())
    }

    /// Explicitly reject `disown` — running regions never change parents (`plan §7.3`, `§26.4`).
    pub fn reject_disown(&self) -> Result<(), JobError> {
        Err(JobError::DisownForbiddenUsePersistRegion)
    }

    /// Admit and launch pipeline stages sequentially inside this job region.
    /// If any stage fails admission midway through the pipeline (`fos-owp7`), every
    /// already-started stage, pipe, and reservation is immediately cancelled, drained,
    /// and retired before returning the admission error!
    pub fn start_pipeline(&mut self, plan: &[StageSpec]) -> Result<(), JobError> {
        if self.state != RegionState::Open || !self.stages.is_empty() || !self.pipes.is_empty() {
            return Err(JobError::NotQuiescent {
                active_stages: self.active_stages(),
                open_pipes: self.open_pipes(),
                reservations: self.active_reservations,
            });
        }
        let mut next_pipe_id = 0usize;
        for (idx, spec) in plan.iter().enumerate() {
            // Check stage budget
            if self.stages.len() + 1 > self.budget.max_stages {
                self.cancel_and_drain();
                return Err(JobError::StageBudgetExceeded {
                    stage: idx,
                    max: self.budget.max_stages,
                });
            }
            // Check Warden policy for R2/R3 commands (dry-run skips side effects)
            if spec.reversibility.requires_warden() && !spec.warden_approved && !spec.dry_run {
                self.cancel_and_drain();
                return Err(JobError::WardenApprovalRequired {
                    stage: idx,
                    command: spec.name.clone(),
                    class: spec.reversibility,
                });
            }
            // Check inter-stage pipe budget
            if idx > 0 {
                if self.pipes.len() + 1 > self.budget.max_pipes {
                    self.cancel_and_drain();
                    return Err(JobError::PipeBudgetExceeded {
                        pipes: self.pipes.len() + 1,
                        max: self.budget.max_pipes,
                    });
                }
                self.pipes.push(PipeSlot {
                    id: next_pipe_id,
                    from_stage: idx - 1,
                    to_stage: idx,
                    read_open: true,
                    write_open: true,
                });
                next_pipe_id += 1;
            }
            // Check memory budget
            let remaining = self
                .budget
                .max_memory_bytes
                .saturating_sub(self.reserved_bytes);
            if spec.memory_bytes > remaining {
                self.cancel_and_drain();
                return Err(JobError::MemoryBudgetExceeded {
                    stage: idx,
                    requested: spec.memory_bytes,
                    remaining,
                });
            }
            self.reserved_bytes += spec.memory_bytes;
            self.active_reservations += 1;
            self.stages.push(StageHandle {
                index: idx,
                name: spec.name.clone(),
                memory_bytes: spec.memory_bytes,
                blocked_reader: spec.blocked_reader,
                running: true,
                cancelled: false,
            });
        }
        Ok(())
    }

    /// Execute cancellation protocol: Request -> close pipes to wake blocked readers ->
    /// drain every stage -> retire every reservation -> `RegionState::Closed`.
    pub fn cancel_and_drain(&mut self) {
        if self.state == RegionState::Closed {
            return;
        }
        self.state = RegionState::CancelRequested;
        // Close write ends first so any blocked reader observes EOF / cancellation cleanly.
        for pipe in &mut self.pipes {
            if pipe.write_open || pipe.read_open {
                pipe.write_open = false;
                pipe.read_open = false;
                self.pipes_closed += 1;
            }
        }
        self.state = RegionState::Draining;
        for stage in &mut self.stages {
            if stage.running {
                stage.cancelled = true;
                stage.blocked_reader = false;
                stage.running = false;
                self.stages_retired += 1;
                self.reserved_bytes = self.reserved_bytes.saturating_sub(stage.memory_bytes);
                self.active_reservations = self.active_reservations.saturating_sub(1);
                self.reservations_retired += 1;
            }
        }
        self.state = RegionState::Closed;
    }

    /// Complete a running pipeline normally (or interrupt it with SIGINT when `interrupt=true`),
    /// returning a full quiescence report (`fos-46tm`).
    pub fn finish_pipeline(
        &mut self,
        interrupt: bool,
        stage_exit_codes: &[i32],
        pipefail: bool,
    ) -> PipelineOutcome {
        let stages_started = self.stages.len();
        let pipes_allocated = self.pipes.len();
        self.cancel_and_drain();
        let exit_code = if interrupt {
            SIGINT_EXIT_CODE
        } else if pipefail {
            stage_exit_codes
                .iter()
                .rev()
                .copied()
                .find(|&c| c != 0)
                .unwrap_or(0)
        } else {
            stage_exit_codes.last().copied().unwrap_or(0)
        };
        let quiescent = self.assert_quiescent().is_ok();
        PipelineOutcome {
            exit_code,
            interrupted: interrupt,
            stages_started,
            stages_retired: self.stages_retired,
            pipes_allocated,
            pipes_closed: self.pipes_closed,
            reservations_retired: self.reservations_retired,
            dry_run_only: false,
            region_state: self.state,
            quiescent,
        }
    }
}
