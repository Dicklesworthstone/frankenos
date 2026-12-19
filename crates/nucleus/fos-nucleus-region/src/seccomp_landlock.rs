//! `GFT.17 G2` (`fos-0j4t2`: `fos-6byw`, `fos-099m`, `fos-0yil`, `fos-jqt8`, `fos-w6yn`, `fos-7rum`):
//! Classic BPF (`cBPF`) `seccomp` filter verifier & VM, monotonic stacked action composition,
//! pre-decode evaluation, atomic `TSYNC` across thread groups, `SIGSYS` metadata delivery,
//! Landlock path/port intersection, `no_new_privs`, and native gateway isolation (`C12`).
//!
//! Strictly `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external crates.
#![forbid(unsafe_code)]

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::{String, ToString};
use alloc::vec::Vec;

pub const BPF_MAXINSNS: usize = 4096;
pub const SECCOMP_DATA_LEN: usize = 64;

// Classic BPF opcode constants (published POSIX/Linux ABI values)
pub const BPF_LD_W_ABS: u16 = 0x20;
pub const BPF_JMP_JEQ_K: u16 = 0x15;
pub const BPF_JMP_JGT_K: u16 = 0x25;
pub const BPF_JMP_JA: u16 = 0x05;
pub const BPF_ALU_AND_K: u16 = 0x54;
pub const BPF_RET_K: u16 = 0x06;
pub const BPF_RET_A: u16 = 0x16;

// seccomp return action masks & priorities (lower top-16-bit value = more restrictive!)
pub const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
pub const SECCOMP_RET_KILL_THREAD: u32 = 0x0000_0000;
pub const SECCOMP_RET_TRAP: u32 = 0x0003_0000;
pub const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
pub const SECCOMP_RET_USER_NOTIF: u32 = 0x7fc0_0000;
pub const SECCOMP_RET_TRACE: u32 = 0x7ff0_0000;
pub const SECCOMP_RET_LOG: u32 = 0x7ffc_0000;
pub const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
pub const SECCOMP_RET_ACTION_FULL: u32 = 0xffff_0000;
pub const SECCOMP_RET_DATA: u32 = 0x0000_ffff;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeccompData {
    pub nr: u32,
    pub arch: u32,
    pub instruction_pointer: u64,
    pub args: [u64; 6],
}

impl SeccompData {
    pub fn load_u32(&self, offset: u32) -> Option<u32> {
        if !offset.is_multiple_of(4) || (offset as usize) + 4 > SECCOMP_DATA_LEN {
            return None;
        }
        match offset {
            0 => Some(self.nr),
            4 => Some(self.arch),
            8 => Some(self.instruction_pointer as u32),
            12 => Some((self.instruction_pointer >> 32) as u32),
            16..=60 => {
                let idx = ((offset - 16) / 8) as usize;
                let hi = ((offset - 16) % 8) == 4;
                if hi {
                    Some((self.args[idx] >> 32) as u32)
                } else {
                    Some(self.args[idx] as u32)
                }
            }
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FilterError {
    EmptyProgram,
    ExceedsMaxInstructions { len: usize, max: usize },
    UnsupportedOpcode { pc: usize, code: u16 },
    OutOfBoundsDataOffset { pc: usize, offset: u32 },
    JumpOutOfBounds { pc: usize, target: usize },
    NonTerminatingProgram,
    NoNewPrivsRequired,
    TsyncIncompatibleSibling { tid: u64 },
}

/// Verified classic BPF seccomp program (`fos-6byw`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedBpfProgram {
    pub id: u64,
    insns: Vec<SockFilter>,
}

impl VerifiedBpfProgram {
    /// Verify a classic BPF seccomp program: bounded `<= 4096` instructions, acyclic
    /// forward-only jumps, aligned `SeccompData` offsets, and guaranteed `BPF_RET` termination.
    pub fn verify(id: u64, insns: Vec<SockFilter>) -> Result<Self, FilterError> {
        if insns.is_empty() {
            return Err(FilterError::EmptyProgram);
        }
        if insns.len() > BPF_MAXINSNS {
            return Err(FilterError::ExceedsMaxInstructions {
                len: insns.len(),
                max: BPF_MAXINSNS,
            });
        }
        for (pc, insn) in insns.iter().enumerate() {
            match insn.code {
                BPF_LD_W_ABS => {
                    if !insn.k.is_multiple_of(4)
                        || u64::from(insn.k)
                            .checked_add(4)
                            .is_none_or(|end| end > SECCOMP_DATA_LEN as u64)
                    {
                        return Err(FilterError::OutOfBoundsDataOffset { pc, offset: insn.k });
                    }
                }
                BPF_ALU_AND_K | BPF_RET_K | BPF_RET_A => {}
                BPF_JMP_JA => {
                    let target = pc.saturating_add(1).saturating_add(insn.k as usize);
                    if target >= insns.len() {
                        return Err(FilterError::JumpOutOfBounds { pc, target });
                    }
                }
                BPF_JMP_JEQ_K | BPF_JMP_JGT_K => {
                    let t_true = pc.saturating_add(1).saturating_add(usize::from(insn.jt));
                    let t_false = pc.saturating_add(1).saturating_add(usize::from(insn.jf));
                    if t_true >= insns.len() {
                        return Err(FilterError::JumpOutOfBounds { pc, target: t_true });
                    }
                    if t_false >= insns.len() {
                        return Err(FilterError::JumpOutOfBounds { pc, target: t_false });
                    }
                }
                code => return Err(FilterError::UnsupportedOpcode { pc, code }),
            }
        }
        // Last instruction MUST be a return so control can never fall off the end
        if !matches!(
            insns.last().map(|i| i.code),
            Some(BPF_RET_K | BPF_RET_A)
        ) {
            return Err(FilterError::NonTerminatingProgram);
        }
        Ok(Self { id, insns })
    }

    pub fn eval(&self, data: &SeccompData) -> u32 {
        let mut acc: u32 = 0;
        let mut pc: usize = 0;
        while pc < self.insns.len() {
            let insn = self.insns[pc];
            match insn.code {
                BPF_LD_W_ABS => {
                    acc = data.load_u32(insn.k).unwrap_or(0);
                    pc += 1;
                }
                BPF_ALU_AND_K => {
                    acc &= insn.k;
                    pc += 1;
                }
                BPF_JMP_JA => {
                    pc += 1 + (insn.k as usize);
                }
                BPF_JMP_JEQ_K => {
                    let delta = if acc == insn.k { insn.jt } else { insn.jf };
                    pc += 1 + usize::from(delta);
                }
                BPF_JMP_JGT_K => {
                    let delta = if acc > insn.k { insn.jt } else { insn.jf };
                    pc += 1 + usize::from(delta);
                }
                BPF_RET_K => return insn.k,
                BPF_RET_A => return acc,
                _ => return SECCOMP_RET_KILL_PROCESS,
            }
        }
        SECCOMP_RET_KILL_PROCESS
    }
}

/// Action precedence matching Linux seccomp: lower precedence rank wins!
fn action_rank(raw: u32) -> (u8, u16) {
    let action = raw & SECCOMP_RET_ACTION_FULL;
    let data = (raw & SECCOMP_RET_DATA) as u16;
    let rank = match action {
        SECCOMP_RET_KILL_PROCESS => 0,
        SECCOMP_RET_KILL_THREAD => 1,
        SECCOMP_RET_TRAP => 2,
        SECCOMP_RET_ERRNO => 3,
        SECCOMP_RET_USER_NOTIF => 4,
        SECCOMP_RET_TRACE => 5,
        SECCOMP_RET_LOG => 6,
        SECCOMP_RET_ALLOW => 7,
        _ => 0, // unknown action fails closed as KILL_PROCESS
    };
    (rank, data)
}

pub fn compose_seccomp_actions(a: u32, b: u32) -> u32 {
    if action_rank(a) <= action_rank(b) {
        a
    } else {
        b
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SigSysMetadata {
    pub call_addr: u64,
    pub syscall_nr: u32,
    pub arch: u32,
    pub trap_data: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SyscallDispatchOutcome {
    AllowedLinuxSyscall { nr: u32 },
    UnknownSyscallEnosys { nr: u32 },
    KilledProcess,
    KilledThread,
    TrapSigSys(SigSysMetadata),
    Errno(u16),
    LoggedAndAllowed { nr: u32 },
}

/// Landlock access layer (`fos-jqt8`): stacking intersects granted rights monotonically!
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LandlockLayer {
    pub allowed_path_prefixes: BTreeSet<String>,
    pub allowed_tcp_bind_ports: BTreeSet<u16>,
    pub allowed_tcp_connect_ports: BTreeSet<u16>,
}

#[derive(Clone, Debug)]
pub struct FilteredThread {
    pub tid: u64,
    pub no_new_privs: bool,
    pub filters: Vec<VerifiedBpfProgram>,
    pub landlock_layers: Vec<LandlockLayer>,
    /// Native gateway dispatch counter — MUST stay 0 on Linux-filtered threads (`fos-w6yn`)!
    pub native_gateway_dispatches: u64,
}

impl FilteredThread {
    pub fn new(tid: u64) -> Self {
        Self {
            tid,
            no_new_privs: false,
            filters: Vec::new(),
            landlock_layers: Vec::new(),
            native_gateway_dispatches: 0,
        }
    }

    pub fn set_no_new_privs(&mut self) {
        self.no_new_privs = true;
    }

    pub fn install_filter(&mut self, prog: VerifiedBpfProgram) -> Result<(), FilterError> {
        if !self.no_new_privs {
            return Err(FilterError::NoNewPrivsRequired);
        }
        self.filters.push(prog);
        Ok(())
    }

    pub fn add_landlock_layer(&mut self, layer: LandlockLayer) -> Result<(), FilterError> {
        if !self.no_new_privs {
            return Err(FilterError::NoNewPrivsRequired);
        }
        self.landlock_layers.push(layer);
        Ok(())
    }

    /// Check whether `path` is permitted by ALL stacked Landlock layers (`fos-jqt8`)
    /// AND bounded by the outer zone's allowed root prefix (`C12`, never widening zone authority!).
    pub fn landlock_allows_path(&self, zone_allowed_prefix: &str, path: &str) -> bool {
        if !path_under_prefix(path, zone_allowed_prefix) {
            return false;
        }
        self.landlock_layers.iter().all(|layer| {
            layer
                .allowed_path_prefixes
                .iter()
                .any(|p| path_under_prefix(path, p))
        })
    }

    pub fn landlock_allows_tcp_bind(&self, zone_ports: &BTreeSet<u16>, port: u16) -> bool {
        zone_ports.contains(&port)
            && self
                .landlock_layers
                .iter()
                .all(|l| l.allowed_tcp_bind_ports.contains(&port))
    }

    pub fn landlock_allows_tcp_connect(&self, zone_ports: &BTreeSet<u16>, port: u16) -> bool {
        zone_ports.contains(&port)
            && self
                .landlock_layers
                .iter()
                .all(|l| l.allowed_tcp_connect_ports.contains(&port))
    }

    /// Evaluate the full stacked `seccomp` filter BEFORE syscall decoding (`fos-099m`),
    /// returning exact `SIGSYS` metadata on `SECCOMP_RET_TRAP` (`fos-0yil`), and NEVER
    /// routing a copied native gateway instruction to the native Nucleus gateway (`fos-w6yn`)!
    pub fn dispatch_linux_trap(
        &mut self,
        data: &SeccompData,
        known_linux_syscalls: &BTreeSet<u32>,
    ) -> SyscallDispatchOutcome {
        let mut combined = SECCOMP_RET_ALLOW;
        for f in &self.filters {
            let res = f.eval(data);
            combined = compose_seccomp_actions(combined, res);
        }
        let action = combined & SECCOMP_RET_ACTION_FULL;
        let ret_data = (combined & SECCOMP_RET_DATA) as u16;
        match action {
            SECCOMP_RET_KILL_PROCESS => SyscallDispatchOutcome::KilledProcess,
            SECCOMP_RET_KILL_THREAD => SyscallDispatchOutcome::KilledThread,
            SECCOMP_RET_TRAP => SyscallDispatchOutcome::TrapSigSys(SigSysMetadata {
                call_addr: data.instruction_pointer,
                syscall_nr: data.nr,
                arch: data.arch,
                trap_data: ret_data,
            }),
            SECCOMP_RET_ERRNO => SyscallDispatchOutcome::Errno(ret_data),
            SECCOMP_RET_LOG => {
                if known_linux_syscalls.contains(&data.nr) {
                    SyscallDispatchOutcome::LoggedAndAllowed { nr: data.nr }
                } else {
                    SyscallDispatchOutcome::UnknownSyscallEnosys { nr: data.nr }
                }
            }
            SECCOMP_RET_ALLOW => {
                if known_linux_syscalls.contains(&data.nr) {
                    SyscallDispatchOutcome::AllowedLinuxSyscall { nr: data.nr }
                } else {
                    SyscallDispatchOutcome::UnknownSyscallEnosys { nr: data.nr }
                }
            }
            _ => SyscallDispatchOutcome::KilledProcess,
        }
    }
}

fn split_clean_abs_path(p: &str) -> Option<Vec<&str>> {
    if !p.starts_with('/') || p.contains('\0') {
        return None;
    }
    let mut segs = Vec::new();
    for seg in p.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return None;
        }
        segs.push(seg);
    }
    Some(segs)
}

fn path_under_prefix(path: &str, prefix: &str) -> bool {
    let (Some(p_segs), Some(pre_segs)) =
        (split_clean_abs_path(path), split_clean_abs_path(prefix))
    else {
        return false;
    };
    p_segs.len() >= pre_segs.len() && p_segs[..pre_segs.len()] == pre_segs[..]
}

/// Thread group enforcing atomic `SECCOMP_FILTER_FLAG_TSYNC` (`fos-0yil`).
#[derive(Clone, Debug, Default)]
pub struct ThreadGroupSeccomp {
    pub threads: BTreeMap<u64, FilteredThread>,
}

impl ThreadGroupSeccomp {
    pub fn add_thread(&mut self, t: FilteredThread) {
        self.threads.insert(t.tid, t);
    }

    /// Atomically install `prog` on `caller_tid` and synchronize all siblings (`fos-0yil`).
    /// A sibling is compatible ONLY if its current filter stack ID list is a prefix (ancestor)
    /// of `caller_tid`'s current filter stack ID list. If ANY sibling is incompatible, returns
    /// `Err(TsyncIncompatibleSibling { tid })` with ZERO mutations to any thread!
    pub fn install_with_tsync(
        &mut self,
        caller_tid: u64,
        prog: VerifiedBpfProgram,
    ) -> Result<(), FilterError> {
        let caller = self
            .threads
            .get(&caller_tid)
            .ok_or(FilterError::TsyncIncompatibleSibling { tid: caller_tid })?;
        if !caller.no_new_privs {
            return Err(FilterError::NoNewPrivsRequired);
        }
        // Phase 1: check ALL siblings before mutating ANY thread!
        // Require full VerifiedBpfProgram prefix equality (not just caller-supplied id)
        // so an ID collision can never overwrite and weaken a sibling's filter stack.
        for (&tid, sibling) in &self.threads {
            if tid == caller_tid {
                continue;
            }
            let is_ancestor = sibling.filters.len() <= caller.filters.len()
                && sibling
                    .filters
                    .iter()
                    .zip(caller.filters.iter())
                    .all(|(a, b)| a == b);
            if !is_ancestor {
                return Err(FilterError::TsyncIncompatibleSibling { tid });
            }
        }
        // Phase 2: commit atomically across caller + all siblings
        let mut new_stack = caller.filters.clone();
        new_stack.push(prog);
        for thread in self.threads.values_mut() {
            thread.no_new_privs = true;
            thread.filters = new_stack.clone();
        }
        Ok(())
    }
}

/// Helper building a LandlockLayer from string slices.
pub fn make_landlock_layer(
    paths: &[&str],
    bind_ports: &[u16],
    connect_ports: &[u16],
) -> LandlockLayer {
    LandlockLayer {
        allowed_path_prefixes: paths.iter().map(|s| (*s).to_string()).collect(),
        allowed_tcp_bind_ports: bind_ports.iter().copied().collect(),
        allowed_tcp_connect_ports: connect_ports.iter().copied().collect(),
    }
}
