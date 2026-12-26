//! `FRM.08` (`fos-7hnid`, `fos-zpsb`, `fos-10ij`, `fos-n1sn`, `fos-vggb`, `fos-yr6x`,
//! `docs/spec/trap-and-user.md`):
//! Safe `#![no_std]` `UserContext` validation, sealed native gateway routing (§10.1),
//! eager extended/debug/PAC migration engine, x86_64 SMAP/SWAPGS/nested-NMI and watchdog
//! retirement state machine, and independent `TrapOracle`.
#![forbid(unsafe_code)]

pub const RFLAGS_IF: u64 = 1 << 9;
pub const RFLAGS_IOPL_MASK: u64 = 3 << 12;
pub const RFLAGS_NT: u64 = 1 << 14;
pub const RFLAGS_RF: u64 = 1 << 16;
pub const RFLAGS_VM: u64 = 1 << 17;
pub const RFLAGS_AC: u64 = 1 << 18;
pub const RFLAGS_VIF: u64 = 1 << 19;
pub const RFLAGS_VIP: u64 = 1 << 20;
pub const RFLAGS_TF: u64 = 1 << 8;
pub const RFLAGS_DF: u64 = 1 << 10;
/// Architecturally reserved-0 low RFLAGS bits (Intel SDM Vol. 1 §3.4.3).
pub const RFLAGS_RESERVED_LOW: u64 = (1 << 3) | (1 << 5) | (1 << 15);

/// Mandatory IA32_FMASK bits cleared atomically on x86_64 SYSCALL (§6.5, `fos-n1sn`).
pub const REQUIRED_IA32_FMASK: u64 = RFLAGS_IF | RFLAGS_TF | RFLAGS_DF | RFLAGS_AC;

/// AArch64 SPSR_EL1 mode mask (`M[4:0]`: `0b00000` = `EL0t` AArch64 user mode).
pub const ARM64_SPSR_MODE_MASK: u64 = 0x1F;
pub const ARM64_SPSR_EL0T: u64 = 0x0;
pub const ARM64_SPSR_DAIF_MASK: u64 = 0xF << 6;
/// Forbidden AArch64 SPSR_EL1 execution-state bits on user return (`IL | SS | PAN`).
pub const ARM64_SPSR_FORBIDDEN: u64 = (1 << 20) | (1 << 21) | (1 << 22);
/// Strictly allowlisted AArch64 SPSR_EL1 user condition flags (`NZCV`, bits 28..=31).
/// Every other bit outside `M[4:0]=EL0t` (including `DAIF`, `BTYPE`, `ALLINT`, `IL`, `SS`, `PAN`,
/// `UAO`, `TCO`, and upper bits `[63:32]` such as `UINJ`/`PM`/`EXLOCK`) must be zero on EL0 return.
pub const ARM64_SPSR_ALLOWED_USER: u64 = 0xF << 28;
/// Reserved upper bits of x86_64 RFLAGS (bits 22..63 must be zero per Intel SDM).
pub const RFLAGS_RESERVED_UPPER: u64 = !0u64 << 22;

pub const MAX_GATEWAY_STUBS: usize = 16;
pub const MAX_ENGINE_CPUS: usize = 8;
pub const MAX_ENGINE_THREADS: usize = 32;
pub const MAX_ABANDONED_STACKS: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Isa {
    X86_64,
    Aarch64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddrWidth {
    Bits48,
    Bits57,
}

impl AddrWidth {
    /// Exclusive upper bound of canonical lower-half user virtual addresses.
    pub const fn user_limit(self) -> u64 {
        match self {
            Self::Bits48 => 1u64 << 47,
            Self::Bits57 => 1u64 << 56,
        }
    }

    /// Inclusive lower bound of canonical upper-half kernel virtual addresses.
    pub const fn kernel_base(self) -> u64 {
        match self {
            Self::Bits48 => 0xFFFF_8000_0000_0000,
            Self::Bits57 => 0xFF00_0000_0000_0000,
        }
    }
}

/// True iff `addr` is canonical for `width` (either lower user half or upper kernel half).
pub const fn is_canonical_addr(addr: u64, width: AddrWidth) -> bool {
    addr < width.user_limit() || addr >= width.kernel_base()
}

/// True iff `addr` is canonical AND strictly inside the unprivileged user half (non-zero optional).
pub const fn is_user_canonical(addr: u64, width: AddrWidth) -> bool {
    addr < width.user_limit()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrapError {
    NonCanonicalAddress(u64),
    MisalignedUserAddress(u64),
    KernelAddressInUserContext(u64),
    InvalidSelector,
    InvalidFlags(u64),
    InvalidExceptionLevel(u64),
    UnsealedOrWritableGateway,
    LinuxSpaceHasNativeGateway,
    InvalidCpu,
    InvalidThread,
    ThreadTableFull,
    DuplicateThread,
    InvalidWatchpointSlot,
    KernelWatchpointRefused(u64),
    DebugDisabledSticky,
    InvalidSwapgsWindow,
    NmiNotEntered,
    AbandonedStackResumed(u64),
    AbandonedLogFull,
    KeyRotationInProgress,
    NoKeyRotationPending,
}

/// Checked privilege-lowering instruction chosen on a trusted stack (`fos-10ij`, §6.5, §6.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserReturnPlan {
    Sysret,
    CheckedIretqWithFixup,
    Eret,
}

/// x86_64 unprivileged user execution context (`§6.5`, `fos-10ij`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct X86UserContext {
    pub rip: u64,
    pub rcx: u64,
    pub rsp: u64,
    pub rflags: u64,
    pub cs: u16,
    pub ss: u16,
    pub fs_base: u64,
    pub gs_base: u64,
    /// Set when the kernel altered saved registers (e.g. signal/debugger/first entry),
    /// requiring checked `IRETQ` with fault fixup instead of `SYSRET` (§6.5).
    pub modified_by_kernel: bool,
    pub gprs: [u64; 16],
}

impl X86UserContext {
    /// Validate every register while still on a trusted kernel stack before lowering privilege.
    pub fn validate(&self, width: AddrWidth) -> Result<UserReturnPlan, TrapError> {
        if !is_canonical_addr(self.rip, width) {
            return Err(TrapError::NonCanonicalAddress(self.rip));
        }
        if !is_user_canonical(self.rip, width) {
            return Err(TrapError::KernelAddressInUserContext(self.rip));
        }
        if !is_canonical_addr(self.rsp, width) {
            return Err(TrapError::NonCanonicalAddress(self.rsp));
        }
        if !is_user_canonical(self.rsp, width) {
            return Err(TrapError::KernelAddressInUserContext(self.rsp));
        }
        if !is_canonical_addr(self.fs_base, width) {
            return Err(TrapError::NonCanonicalAddress(self.fs_base));
        }
        if !is_user_canonical(self.fs_base, width) {
            return Err(TrapError::KernelAddressInUserContext(self.fs_base));
        }
        if !is_canonical_addr(self.gs_base, width) {
            return Err(TrapError::NonCanonicalAddress(self.gs_base));
        }
        // The native GDT has exactly one DPL3 code/data pair. RPL alone
        // would also accept a null index or an unrelated LDT selector.
        if self.cs != 0x23 || self.ss != 0x1b {
            return Err(TrapError::InvalidSelector);
        }
        // RFLAGS: IF and bit 1 must be 1; IOPL, NT, RF, VM, AC, VIF, VIP, TF and reserved bits must all be 0.
        let forbidden = RFLAGS_IOPL_MASK
            | RFLAGS_NT
            | RFLAGS_RF
            | RFLAGS_VM
            | RFLAGS_AC
            | RFLAGS_VIF
            | RFLAGS_VIP
            | RFLAGS_TF
            | RFLAGS_RESERVED_LOW
            | RFLAGS_RESERVED_UPPER;
        if self.rflags & (RFLAGS_IF | 2) != RFLAGS_IF | 2 || self.rflags & forbidden != 0 {
            return Err(TrapError::InvalidFlags(self.rflags));
        }
        if self.modified_by_kernel {
            return Ok(UserReturnPlan::CheckedIretqWithFixup);
        }
        // SYSRET loads RIP from RCX: RCX MUST match RIP and be user-canonical!
        if !is_canonical_addr(self.rcx, width) {
            return Err(TrapError::NonCanonicalAddress(self.rcx));
        }
        if !is_user_canonical(self.rcx, width) {
            return Err(TrapError::KernelAddressInUserContext(self.rcx));
        }
        if self.rcx != self.rip {
            return Ok(UserReturnPlan::CheckedIretqWithFixup);
        }
        Ok(UserReturnPlan::Sysret)
    }

    /// A good context with its `n`th single change that `validate` has to
    /// refuse, or none after the last (`fos-10ij`).
    pub fn spoiled(n: usize) -> Option<Self> {
        let mut bad = Self {
            rip: 0x40_0000,
            rcx: 0x40_0000,
            rsp: 0x40_0000,
            rflags: RFLAGS_IF | 2,
            cs: 0x23,
            ss: 0x1b,
            fs_base: 0,
            gs_base: 0,
            modified_by_kernel: false,
            gprs: [0; 16],
        };
        match n {
            0 | 1 => {
                bad.rip = PAST_USER_48[n];
                bad.rcx = bad.rip;
            }
            2 | 3 => bad.rsp = PAST_USER_48[n - 2],
            4 | 5 => bad.fs_base = PAST_USER_48[n - 4],
            // The kernel's half is allowed there: no handler reads GS.
            6 => bad.gs_base = PAST_USER_48[0],
            // The kernel's selectors, and the program's without privilege 3.
            7 => bad.cs = 0x08,
            8 => bad.cs = 0x20,
            9 => bad.ss = 0x10,
            10 => bad.ss = 0x18,
            // Every flag but CF, PF, AF, ZF, SF, DF, OF and ID has one value.
            _ => bad.rflags ^= nth_bit(!0x20_0CD5, n - 11)?,
        }
        Some(bad)
    }
}

/// aarch64 unprivileged user execution context (`§6.6`, `fos-10ij`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Arm64UserContext {
    pub elr_el1: u64,
    pub sp_el0: u64,
    pub spsr_el1: u64,
    pub tpidr_el0: u64,
    pub x: [u64; 31],
}

impl Arm64UserContext {
    /// Validate EL0t exception return state while still on a trusted EL1 stack.
    pub fn validate(&self, width: AddrWidth) -> Result<UserReturnPlan, TrapError> {
        if !is_canonical_addr(self.elr_el1, width) {
            return Err(TrapError::NonCanonicalAddress(self.elr_el1));
        }
        if !is_user_canonical(self.elr_el1, width) {
            return Err(TrapError::KernelAddressInUserContext(self.elr_el1));
        }
        if !self.elr_el1.is_multiple_of(4) {
            return Err(TrapError::MisalignedUserAddress(self.elr_el1));
        }
        if !is_canonical_addr(self.sp_el0, width) {
            return Err(TrapError::NonCanonicalAddress(self.sp_el0));
        }
        if !is_user_canonical(self.sp_el0, width) {
            return Err(TrapError::KernelAddressInUserContext(self.sp_el0));
        }
        if !self.sp_el0.is_multiple_of(16) {
            return Err(TrapError::MisalignedUserAddress(self.sp_el0));
        }
        if (self.spsr_el1 & ARM64_SPSR_MODE_MASK) != ARM64_SPSR_EL0T {
            return Err(TrapError::InvalidExceptionLevel(self.spsr_el1));
        }
        if (self.spsr_el1 & !ARM64_SPSR_ALLOWED_USER) != 0 {
            return Err(TrapError::InvalidFlags(self.spsr_el1));
        }
        Ok(UserReturnPlan::Eret)
    }

    /// A good context with its `n`th single change that `validate` has to
    /// refuse, or none after the last (`fos-10ij`).
    pub fn spoiled(n: usize) -> Option<Self> {
        let mut bad = Self {
            elr_el1: 0x40_0000,
            sp_el0: 0x40_0000,
            spsr_el1: ARM64_SPSR_EL0T,
            tpidr_el0: 0,
            x: [0; 31],
        };
        match n {
            0 | 1 => bad.elr_el1 = PAST_USER_48[n],
            2 => bad.elr_el1 += 2,
            3 | 4 => bad.sp_el0 = PAST_USER_48[n - 3],
            5 => bad.sp_el0 += 8,
            // Every bit but N, Z, C and V.
            _ => bad.spsr_el1 = nth_bit(!0xF000_0000, n - 6)?,
        }
        Some(bad)
    }
}

/// The first address after a program's half of 48 bits, and the first of the
/// kernel's.
const PAST_USER_48: [u64; 2] = [1 << 47, !0 << 47];

/// The `n`th bit of `mask` that is set.
fn nth_bit(mask: u64, n: usize) -> Option<u64> {
    (0..64)
        .map(|bit| 1 << bit)
        .filter(|bit| mask & bit != 0)
        .nth(n)
}

/// What a probe found that tries two kinds of things: how many of each went
/// as they have to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProbeTries<const CALLS: bool> {
    checked: u32,
    refused: u32,
    tried: u32,
    caught: u32,
    /// The first miss, of the first kind if true, and its number.
    first: Option<(bool, u32)>,
}

/// The way back to a program (`fos-10ij`): how many spoiled contexts the check
/// refused, and how many returns that the processor itself refused came back
/// to the kernel as a typed trap.
pub type ReturnReport = ProbeTries<false>;

/// A native call (`fos-91zi`): from how many places outside the call gateway's
/// stubs it was refused, and at how many stubs it was the call of that stub.
pub type CallReport = ProbeTries<true>;

impl<const CALLS: bool> ProbeTries<CALLS> {
    /// `contexts` says of each whether it was refused, `returns` whether it
    /// was caught. Of calls they are the strays and the stubs.
    pub fn new(contexts: impl Iterator<Item = bool>, returns: impl Iterator<Item = bool>) -> Self {
        let mut report = Self::default();
        for refused in contexts {
            if !refused {
                report.first = report.first.or(Some((true, report.checked)));
            }
            report.checked += 1;
            report.refused += u32::from(refused);
        }
        for caught in returns {
            if !caught {
                report.first = report.first.or(Some((false, report.tried)));
            }
            report.tried += 1;
            report.caught += u32::from(caught);
        }
        report
    }

    pub fn passed(&self) -> bool {
        self.checked > 0 && self.tried > 0 && self.first.is_none()
    }
}

impl<const CALLS: bool> core::fmt::Display for ProbeTries<CALLS> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let [checked, tried, caught, context, back] = if CALLS {
            ["strays", "stubs", "called", "stray", "stub"]
        } else {
            ["checked", "tried", "caught", "context", "return"]
        };
        write!(
            f,
            "{checked}={} refused={} {tried}={} {caught}={} first=",
            self.checked, self.refused, self.tried, self.caught
        )?;
        match self.first {
            None => f.write_str("none")?,
            Some((true, n)) => write!(f, "{context}:{n}")?,
            Some((false, n)) => write!(f, "{back}:{n}")?,
        }
        f.write_str(if self.passed() { " ok" } else { " fail" })
    }
}

/// Architecture-independent `UserContext` wrapper exported by Frame (§6.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserContext {
    X86(X86UserContext),
    Arm64(Arm64UserContext),
}

impl UserContext {
    pub fn validate(&self, width: AddrWidth) -> Result<UserReturnPlan, TrapError> {
        match self {
            Self::X86(ctx) => ctx.validate(width),
            Self::Arm64(ctx) => ctx.validate(width),
        }
    }

    pub const fn isa(&self) -> Isa {
        match self {
            Self::X86(_) => Isa::X86_64,
            Self::Arm64(_) => Isa::Aarch64,
        }
    }
}

/// Address-space personality governing syscall gateway routing (§10.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Personality {
    Native,
    Hybrid,
    Linux,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GatewayStub {
    pub stub_id: u16,
    pub trap_ip: u64,
}

/// Sealed, pinned, execute-only/RX native syscall gateway mapping (§10.1, `FOS-INV-02`, `FOS-INV-11`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GatewayDescriptor {
    pub base: u64,
    pub len: u64,
    pub generation: u64,
    pub sealed_rx_only: bool,
    pub writable: bool,
    pub stubs: [Option<GatewayStub>; MAX_GATEWAY_STUBS],
}

impl GatewayDescriptor {
    pub fn find_stub(&self, trap_ip: u64) -> Option<u16> {
        let end = self.base.checked_add(self.len)?;
        if trap_ip < self.base || trap_ip >= end {
            return None;
        }
        for stub in self.stubs.iter().flatten() {
            if stub.trap_ip == trap_ip {
                return Some(stub.stub_id);
            }
        }
        None
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyscallRoute {
    Native(u16),
    Graft,
    FaultOffGateway,
}

/// Native ABI v0 slots linked into the bootstrap gateway. The boot crate
/// checks their offsets and error code against the Nucleus dispatch table.
pub const ABI_QUERY_ID: u16 = 0;
pub const ABI_QUERY_OFFSET: u64 = 16 * ABI_QUERY_ID as u64;
pub const HANDLE_CLOSE_ID: u16 = 1;
pub const HANDLE_CLOSE_OFFSET: u64 = 16 * HANDLE_CLOSE_ID as u64;
pub const HANDLE_DUPLICATE_ID: u16 = 2;
pub const HANDLE_DUPLICATE_OFFSET: u64 = 16 * HANDLE_DUPLICATE_ID as u64;
pub const HANDLE_REPLACE_ID: u16 = 3;
pub const HANDLE_REPLACE_OFFSET: u64 = 16 * HANDLE_REPLACE_ID as u64;
pub const HANDLE_REVOKE_ID: u16 = 4;
pub const HANDLE_REVOKE_OFFSET: u64 = 16 * HANDLE_REVOKE_ID as u64;
pub const REGION_OPEN_ID: u16 = 5;
pub const REGION_OPEN_OFFSET: u64 = 16 * REGION_OPEN_ID as u64;
pub const REGION_CLOSE_ID: u16 = 6;
pub const REGION_CLOSE_OFFSET: u64 = 16 * REGION_CLOSE_ID as u64;
pub const MAILBOX_READ_MASK: u64 = 1;
pub const BAD_HANDLE_RESULT: u64 = (1 << 32) | 16;
pub const THREAD_EXIT_ID: u16 = 9;
pub const THREAD_YIELD_ID: u16 = 10;
pub const THREAD_EXIT_OFFSET: u64 = 16 * THREAD_EXIT_ID as u64;
pub const THREAD_YIELD_OFFSET: u64 = 16 * THREAD_YIELD_ID as u64;
pub const CHANNEL_CREATE_ID: u16 = 14;
pub const CHANNEL_CREATE_OFFSET: u64 = 16 * CHANNEL_CREATE_ID as u64;
pub const CHANNEL_SEND_ID: u16 = 15;
pub const CHANNEL_SEND_OFFSET: u64 = 16 * CHANNEL_SEND_ID as u64;
pub const CHANNEL_RECEIVE_ID: u16 = 16;
pub const CHANNEL_RECEIVE_OFFSET: u64 = 16 * CHANNEL_RECEIVE_ID as u64;
/// Maximum payload bytes copied in a single loaded-user IPC read/write.
pub const MAX_LOADED_IO: usize = 512;

/// Linked entry and fault sites for the read-only bootfs mapping.
pub const FILE_ENTRY: u64 = 256;
pub const FILE_STORE: u64 = 320;

/// The linked bootstrap image has one lifetime under a pinned root, with
/// no remaps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserStep {
    Isolation,
    BootFile,
    Start {
        handle: u64,
    },
    AfterYield {
        handle: u64,
    },
    /// Return the read-only copy. Replace it while the table is full.
    AfterDuplicate {
        handle: u64,
    },
    /// Return the successor. The program retries the retired generation first.
    AfterReplace {
        old: u64,
        handle: u64,
    },
    /// The old generation was refused. Now close the saved successor.
    AfterStaleCopy {
        handle: u64,
    },
    /// The program resumes with its original grant still on its stack.
    AfterDuplicateClose {
        handle: u64,
    },
    AfterClose {
        handle: u64,
    },
    AfterBadHandle,
}

/// Frame checks the register state and page permissions on each stop.
/// `instruction` names the actual trapping instruction, not the return PC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UserStop {
    pub root: u64,
    pub gateway: u64,
    pub instruction: u64,
    /// Actual handle operand at duplicate, replace and close.
    pub handle: u64,
    /// READ at duplicate, no rights at replace, reserved zero elsewhere.
    pub mask: u64,
}

pub type UserEntry<'a> = dyn FnMut(UserStep) -> Result<UserStop, &'static str> + 'a;

/// The 2 MiB blocks of a loaded program's window (`fos-1njuo`): one leaf
/// table maps each, over a run of its own that Frame takes only once the
/// program names a page in it.
pub const LOADED_BLOCKS: usize = 8;
/// The pages of one block.
pub const BLOCK_PAGES: usize = 512;
/// The loaded program's window (`fos-xm6wm`): every page its blocks' leaf
/// tables map but the last, where Frame maps its call gateway.
pub const LOADED_WINDOW: usize = LOADED_BLOCKS * BLOCK_PAGES - 1;
/// Most spans of image pages one loaded program has.
pub const LOADED_SPANS: usize = 16;
/// How many loaded programs may wait outside the window (`fos-tak1`).
pub const LOADED_SPARES: usize = 6;
const PAGE: u64 = 4096;

/// A loaded page's access. Nothing is both writable and executable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageAccess {
    Read,
    ReadExecute,
    ReadWrite,
}

/// Consecutive pages of a loaded program with one access.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoadedSpan {
    pub base: u64,
    pub pages: usize,
    pub access: PageAccess,
}

impl LoadedSpan {
    pub fn end(self) -> u64 {
        self.base
            .saturating_add((self.pages as u64).saturating_mul(PAGE))
    }

    pub fn contains(self, addr: u64) -> bool {
        (self.base..self.end()).contains(&addr)
    }
}

/// Where Frame will place one loaded program (`fos-jotdz`): a user range of
/// [`LOADED_WINDOW`] pages at `base` that maps nothing else, and its sealed
/// call gateway. Frame owns the zeroed frames behind it and reaches them
/// through its own mapping, never while the program can run. Nucleus never
/// holds a pointer to either: it hands the bytes over in pieces
/// ([`LoadedStep::Stage`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoadedWindow {
    pub base: u64,
    pub gateway: u64,
}

impl LoadedWindow {
    pub const BYTES: usize = LOADED_WINDOW * 4096;

    /// The bytes of one block.
    pub const BLOCK_BYTES: usize = BLOCK_PAGES * 4096;

    /// Where a static program linked at a fixed address runs (`fos-2kcsk`):
    /// the window at `0x40_0000`, where GNU ld links one on both ISAs. Only a
    /// file that fits in it can run.
    pub const FIXED: Self = {
        let base = 0x40_0000;
        Self {
            base,
            gateway: base + Self::BYTES as u64,
        }
    };

    /// `self` if it holds `va`, or [`Self::FIXED`] if it holds `va`, else `self`.
    /// An image lies in one window, so its entry says which.
    pub fn at(self, va: u64) -> Self {
        if self.range().contains(&va) {
            self
        } else if Self::FIXED.range().contains(&va) {
            Self::FIXED
        } else {
            self
        }
    }

    /// Whether a program can start as `image` in its window of the two.
    pub fn takes(self, image: &LoadedImage) -> bool {
        self.holds(image) && image.exec_contains(image.entry)
    }

    /// Whether a program can run on as `image` in its window of the two. It may have given up the
    /// page that it started in (`fos-2fzdm`).
    /// `LoadedWindow::FIXED` (`0x40_0000`) is exclusively for `Personality::Linux`.
    pub fn holds(self, image: &LoadedImage) -> bool {
        let window = self.at(image.entry);
        if window == Self::FIXED && !image.is_linux() {
            return false;
        }
        let layout = image.validate_layout(window.range(), window.gateway);
        layout.is_ok()
    }

    pub fn range(self) -> core::ops::Range<u64> {
        self.base..self.base.saturating_add(Self::BYTES as u64)
    }

    /// Where `len` bytes at `va` lie in the window, if all of them do.
    pub fn offset(self, va: u64, len: usize) -> Option<usize> {
        let offset = usize::try_from(va.checked_sub(self.base)?).ok()?;
        (offset.checked_add(len)? <= Self::BYTES).then_some(offset)
    }

    /// The pieces of `len` bytes at window offset `offset`, each in one
    /// block: its block, where it starts in that block and in the bytes, and
    /// its length. Nothing past the window.
    pub fn pieces(offset: usize, len: usize) -> impl Iterator<Item = BlockPiece> {
        let end = offset.saturating_add(len).min(Self::BYTES).max(offset);
        let mut at = offset;
        core::iter::from_fn(move || {
            let within = at % Self::BLOCK_BYTES;
            let next = end.min((at - within).saturating_add(Self::BLOCK_BYTES));
            let piece = BlockPiece {
                block: at / Self::BLOCK_BYTES,
                within,
                from: at - offset,
                len: next - at,
            };
            at = next;
            (piece.len != 0).then_some(piece)
        })
    }

    /// Check `image` and the `staged` bytes of its `block` before anything is
    /// mapped: every page there that the image does not name is still all
    /// zero. A block holds [`BLOCK_PAGES`] pages; the window's last page is
    /// the gateway's, which no image names.
    pub fn accepts_block(
        self,
        image: &LoadedImage,
        block: usize,
        staged: &[u8],
    ) -> Result<(), LoadedError> {
        let window = self.at(image.entry);
        if window == Self::FIXED && !image.is_linux() {
            return Err(LoadedError::Gateway(image.gateway));
        }
        image.validate(window.range(), window.gateway)?;
        if block >= LOADED_BLOCKS || staged.len() != Self::BLOCK_BYTES {
            return Err(LoadedError::Staged(staged.len() as u64));
        }
        let first = window.base + (block * Self::BLOCK_BYTES) as u64;
        for (i, page) in staged.as_chunks::<{ PAGE as usize }>().0.iter().enumerate() {
            let base = first + i as u64 * PAGE;
            if image.access(base).is_none() && !all_zero(page) {
                return Err(LoadedError::Staged(base));
            }
        }
        Ok(())
    }

    /// [`Self::accepts_block`] for each block of a whole staged window, as a
    /// model of Frame holds it: [`LOADED_BLOCKS`] blocks, the gateway's page
    /// included.
    pub fn accepts(self, image: &LoadedImage, staged: &[u8]) -> Result<(), LoadedError> {
        if staged.len() != LOADED_BLOCKS * Self::BLOCK_BYTES {
            return Err(LoadedError::Staged(staged.len() as u64));
        }
        let mut blocks = staged
            .as_chunks::<{ Self::BLOCK_BYTES }>()
            .0
            .iter()
            .enumerate();
        blocks.try_for_each(|(block, bytes)| self.accepts_block(image, block, bytes))
    }
}

/// Bytes of the window that lie in one block ([`LoadedWindow::pieces`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockPiece {
    pub block: usize,
    /// Where it starts in the block.
    pub within: usize,
    /// Where it starts in the bytes asked for.
    pub from: usize,
    pub len: usize,
}

/// The frames behind a loaded program, by physical address: an aligned run
/// for each block of its window that has one (`fos-1njuo`), and the kernel
/// text page that holds Frame's call gateway.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoadedFrames {
    pub runs: [Option<u64>; LOADED_BLOCKS],
    pub gateway: u64,
}

impl LoadedFrames {
    /// Frames with one run, behind the window's first block.
    pub fn one(run: u64, gateway: u64) -> Self {
        let mut runs = [None; LOADED_BLOCKS];
        runs[0] = Some(run);
        Self { runs, gateway }
    }

    /// Whether a run backs every block in `blocks` ([`LoadedImage::blocks`]).
    pub fn backs(&self, blocks: u16) -> bool {
        (0..LOADED_BLOCKS).all(|block| blocks & (1 << block) == 0 || self.runs[block].is_some())
    }

    /// The runs, each with its block.
    pub fn each(&self) -> impl Iterator<Item = (usize, u64)> + '_ {
        (0..LOADED_BLOCKS).filter_map(|block| Some((block, self.runs[block]?)))
    }
}

/// Whether every byte is zero, a word at a time: Frame asks it of the whole
/// window before and after each program.
pub fn all_zero(bytes: &[u8]) -> bool {
    let (words, rest) = bytes.as_chunks::<8>();
    words.iter().all(|&word| u64::from_ne_bytes(word) == 0) && rest.iter().all(|&b| b == 0)
}

/// A static program Nucleus staged in the loaded window: its image pages,
/// its stack and (for [`Personality::Native`] only) Frame's call gateway,
/// whose stubs are `SYSCALL; RET` or `SVC #0; RET` at the ABI v0 offsets.
/// Under [`Personality::Linux`], `gateway` MUST be `0` and the native
/// gateway page is never mapped (`FOS-INV-11`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoadedImage {
    pub spans: [Option<LoadedSpan>; LOADED_SPANS],
    /// The stack's lowest page.
    pub stack: u64,
    pub stack_pages: usize,
    pub gateway: u64,
    pub entry: u64,
    pub sp: u64,
    /// Address-space syscall personality (`Native` vs `Linux`, `FOS-INV-11`).
    pub personality: Personality,
    /// Initial capability handle delivered in `RSI` (x86_64) or `X1` (aarch64)
    /// at entry (`0` when no initial handle is granted or under `Linux`).
    pub initial_handle: u64,
    /// Optional bootstrap IPC service channel handle delivered in `R8` (x86_64)
    /// or `X2` (aarch64) at entry (`0` when no service channel is attached or under `Linux`).
    pub service_handle: u64,
}

/// Why a loaded image cannot be mapped. Each names the offending address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoadedError {
    /// No image span at all.
    Empty,
    Unaligned(u64),
    /// A span of no pages, or of more than the window has.
    Length(u64),
    /// Outside the loaded window.
    Outside(u64),
    /// A span that overlaps an earlier one: every page is named once.
    Repeated(u64),
    /// Not Frame's sealed call gateway.
    Gateway(u64),
    /// The entry lies in no executable image page.
    Entry(u64),
    /// The initial SP lies outside the stack or is not 16-byte aligned.
    Stack(u64),
    /// The staged bytes are not a whole block, or a page the image does not
    /// name is not zero.
    Staged(u64),
}

/// The calls a loaded program may make, in its call gateway.
pub const LOADED_CALLS: [u16; 12] = [
    ABI_QUERY_ID,
    HANDLE_CLOSE_ID,
    HANDLE_DUPLICATE_ID,
    HANDLE_REPLACE_ID,
    HANDLE_REVOKE_ID,
    REGION_OPEN_ID,
    REGION_CLOSE_ID,
    THREAD_EXIT_ID,
    THREAD_YIELD_ID,
    CHANNEL_CREATE_ID,
    CHANNEL_SEND_ID,
    CHANNEL_RECEIVE_ID,
];

/// Whether `id` is a loaded-program call that resumes at the `RET` after its stub.
pub const fn loaded_call_resumes(id: u16) -> bool {
    matches!(
        id,
        ABI_QUERY_ID
            | HANDLE_CLOSE_ID
            | HANDLE_DUPLICATE_ID
            | HANDLE_REPLACE_ID
            | HANDLE_REVOKE_ID
            | REGION_OPEN_ID
            | REGION_CLOSE_ID
            | THREAD_YIELD_ID
            | CHANNEL_CREATE_ID
            | CHANNEL_SEND_ID
            | CHANNEL_RECEIVE_ID
    )
}

/// Published Linux `_exit(2)` / `exit_group(2)` exit status decoder per ISA
/// (clean-room §32.7: man2/_exit.2, man2/exit_group.2, System V AMD64 & AAPCS64 Linux ABI).
pub const fn linux_exit_status(isa: Isa, nr: u64, arg0: u64) -> Option<u64> {
    match linux_exit(isa, nr, arg0) {
        Some((status, _)) => Some(status),
        None => None,
    }
}

/// Status and whether this ends the entire thread group.
const fn linux_exit(isa: Isa, nr: u64, arg0: u64) -> Option<(u64, bool)> {
    match (isa, nr) {
        // The parent is told only these bits of it.
        (Isa::X86_64, 60) | (Isa::Aarch64, 93) => Some((arg0 & 0xFF, false)),
        (Isa::X86_64, 231) | (Isa::Aarch64, 94) => Some((arg0 & 0xFF, true)),
        _ => None,
    }
}

/// Published Linux `sched_yield(2)` recognizer per ISA
/// (clean-room §32.7: man2/sched_yield.2, System V AMD64 & AAPCS64 Linux ABI).
pub const fn linux_is_yield(isa: Isa, nr: u64) -> bool {
    matches!((isa, nr), (Isa::X86_64, 24) | (Isa::Aarch64, 124))
}

impl LoadedImage {
    /// Whether this loaded image runs under the contained Linux personality (`FOS-INV-11`).
    pub const fn is_linux(&self) -> bool {
        matches!(self.personality, Personality::Linux)
    }

    /// Whether `addr` falls inside a mapped executable (`ReadExecute`) image page.
    pub fn exec_contains(&self, addr: u64) -> bool {
        self.image_spans()
            .any(|span| span.access == PageAccess::ReadExecute && span.contains(addr))
    }

    /// The image's spans in use, in the order given.
    pub fn image_spans(&self) -> impl Iterator<Item = LoadedSpan> + '_ {
        self.spans.iter().flatten().copied()
    }

    /// The image's spans, then the stack's.
    pub fn all_spans(&self) -> impl Iterator<Item = LoadedSpan> + '_ {
        self.image_spans().chain(core::iter::once(LoadedSpan {
            base: self.stack,
            pages: self.stack_pages,
            access: PageAccess::ReadWrite,
        }))
    }

    /// Whether a running Linux program may go on as `next` (`fos-m9w0`): the
    /// same one but for its spans, and no page executable that was not. The
    /// new layout has yet to pass [`Self::validate_layout`].
    pub fn becomes(&self, next: &Self) -> bool {
        let same = Self {
            spans: self.spans,
            ..*next
        };
        let code = |span: &LoadedSpan| span.access == PageAccess::ReadExecute;
        self.is_linux()
            && same == *self
            && next.image_spans().filter(code).all(|span| {
                span.pages <= LOADED_WINDOW
                    && (0..span.pages as u64).all(|page| {
                        let at = span.base.checked_add(page * PAGE);
                        at.is_some_and(|at| self.exec_contains(at))
                    })
            })
    }

    /// The pages the program maps, its stack included.
    pub fn page_count(&self) -> usize {
        self.all_spans()
            .fold(0usize, |acc, span| acc.saturating_add(span.pages))
    }

    /// The blocks of its window, of the two `window` stands for, in which
    /// the program names a page: a bit for each (`fos-1njuo`). Only these
    /// need a run.
    pub fn blocks(&self, window: LoadedWindow) -> u16 {
        const _: () = assert!(LOADED_BLOCKS <= 16);
        let base = window.at(self.entry).base;
        let block = |va: u64| va.saturating_sub(base) / LoadedWindow::BLOCK_BYTES as u64;
        self.all_spans()
            .filter(|span| span.pages != 0 && span.base >= base && span.end() > span.base)
            .flat_map(|span| block(span.base)..=block(span.end().saturating_sub(1)))
            .filter(|&block| block < LOADED_BLOCKS as u64)
            .fold(0, |blocks, block| blocks | 1 << block)
    }

    /// The blocks whose leaf tables have a leaf: those of [`Self::blocks`],
    /// and for a native program the last, where its gateway is.
    pub fn linked_blocks(&self, window: LoadedWindow) -> u16 {
        let gateway = if self.gateway != 0 {
            1 << (LOADED_BLOCKS - 1)
        } else {
            0
        };
        self.blocks(window) | gateway
    }

    /// The access of the page holding `addr`, if the program maps one.
    pub fn access(&self, addr: u64) -> Option<PageAccess> {
        self.all_spans()
            .find(|span| span.contains(addr))
            .map(|span| span.access)
    }

    /// Check a program before anything of it is mapped: its layout, and the
    /// entry in an executable page.
    pub fn validate(&self, window: core::ops::Range<u64>, gateway: u64) -> Result<(), LoadedError> {
        self.validate_layout(window, gateway)?;
        if !self.exec_contains(self.entry) {
            return Err(LoadedError::Entry(self.entry));
        }
        Ok(())
    }

    /// Check the layout: the image and stack spans page-aligned, disjoint and
    /// inside `window`, the gateway exactly `gateway` for `Native` or strictly
    /// `0` (unmapped, `FOS-INV-11`) for `Linux`, and the initial SP 16-byte
    /// aligned inside the stack, its top included.
    pub fn validate_layout(
        &self,
        window: core::ops::Range<u64>,
        gateway: u64,
    ) -> Result<(), LoadedError> {
        if self.image_spans().next().is_none() {
            return Err(LoadedError::Empty);
        }
        for (i, span) in self.all_spans().enumerate() {
            let base = span.base;
            if !base.is_multiple_of(PAGE) {
                return Err(LoadedError::Unaligned(base));
            }
            if !(1..=LOADED_WINDOW).contains(&span.pages) {
                return Err(LoadedError::Length(base));
            }
            // The length is bounded, so only a base near the top could wrap.
            let end = base.checked_add(span.pages as u64 * PAGE);
            if base < window.start || end.is_none_or(|end| end > window.end) {
                return Err(LoadedError::Outside(base));
            }
            if self
                .all_spans()
                .take(i)
                .any(|prior| prior.base < span.end() && base < prior.end())
            {
                return Err(LoadedError::Repeated(base));
            }
        }
        match self.personality {
            Personality::Native => {
                if self.gateway != gateway {
                    return Err(LoadedError::Gateway(self.gateway));
                }
            }
            Personality::Linux => {
                // FOS-INV-11: a Linux-personality space NEVER maps the native
                // syscall gateway and receives zero native capability handles.
                if self.gateway != 0 || self.initial_handle != 0 || self.service_handle != 0 {
                    return Err(LoadedError::Gateway(self.gateway));
                }
            }
            Personality::Hybrid => return Err(LoadedError::Gateway(self.gateway)),
        }
        let top = self.stack + self.stack_pages as u64 * PAGE;
        if !self.sp.is_multiple_of(16) || !(self.stack + 16..=top).contains(&self.sp) {
            return Err(LoadedError::Stack(self.sp));
        }
        Ok(())
    }

    /// The sealed call gateway: only the calls in [`LOADED_CALLS`].
    pub fn call_gateway(&self) -> GatewayDescriptor {
        let mut stubs = [None; MAX_GATEWAY_STUBS];
        for (slot, id) in stubs.iter_mut().zip(LOADED_CALLS) {
            *slot = Some(GatewayStub {
                stub_id: id,
                trap_ip: self.gateway.saturating_add(16 * u64::from(id)),
            });
        }
        GatewayDescriptor {
            base: self.gateway,
            len: PAGE,
            generation: 1,
            sealed_rx_only: true,
            writable: false,
            stubs,
        }
    }

    /// The call a trap at this instruction makes, if it is an exact stub of
    /// the call gateway. Any other site or any non-Native personality is not a call.
    pub fn call_at(&self, instruction: u64) -> Option<u16> {
        if self.personality != Personality::Native {
            return None;
        }
        match route_syscall(
            Personality::Native,
            Some(&self.call_gateway()),
            1,
            instruction,
        ) {
            Ok(SyscallRoute::Native(id)) => Some(id),
            _ => None,
        }
    }

    /// A native program that is one page at `page`, starts at `entry` and has
    /// no call gateway there (`fos-91zi`). It never uses its stack.
    pub fn stray(page: u64, entry: u64) -> Self {
        let mut spans = [None; LOADED_SPANS];
        spans[0] = Some(LoadedSpan {
            base: page,
            pages: 1,
            access: PageAccess::ReadExecute,
        });
        Self {
            spans,
            stack: page + PAGE,
            stack_pages: 1,
            gateway: page + 2 * PAGE,
            entry,
            sp: page + 2 * PAGE,
            personality: Personality::Native,
            initial_handle: 0,
            service_handle: 0,
        }
    }

    /// What `stop` makes of one trap of a call at `site`, wherever the call
    /// gateway lies: from just past the site to a page before it, so that the
    /// site is on every byte of the gateway and next to both its ends. It has
    /// to be the stub's call at the first byte of a stub, and `refused`
    /// everywhere else.
    pub fn judge_calls(
        &self,
        site: u64,
        refused: LoadedStop,
        stop: impl Fn(&Self) -> LoadedStop,
    ) -> CallReport {
        let stub = |id: &u16| 16 * u64::from(*id);
        let at = |offset: u64| {
            stop(&Self {
                gateway: site.wrapping_sub(offset),
                ..*self
            })
        };
        let strays = (0..=PAGE)
            .chain([u64::MAX])
            .filter(|offset| !LOADED_CALLS.iter().any(|id| stub(id) == *offset))
            .map(|offset| at(offset) == refused);
        let stubs = LOADED_CALLS.iter().map(|id| match at(stub(id)) {
            LoadedStop::Call {
                id: called,
                instruction,
                ..
            } => (called, instruction) == (*id, site),
            _ => false,
        });
        CallReport::new(strays, stubs)
    }

    /// Validate a loaded user buffer `[va, va + len)` against this image's
    /// mapped pages and return its byte offset inside `window`.
    ///
    /// Enforces W^X (`writable == true` admits only `PageAccess::ReadWrite`
    /// image pages or the stack, rejecting `Read`, `ReadExecute`, unmapped
    /// window gaps, gateway pages, and overflow).
    pub fn user_slice_offset(
        &self,
        window: LoadedWindow,
        va: u64,
        len: usize,
        writable: bool,
    ) -> Option<usize> {
        if len == 0 {
            return Some(0);
        }
        if len > MAX_LOADED_IO {
            return None;
        }
        let end = va.checked_add(len as u64)?;
        let first_page = va & !(PAGE - 1);
        let last_page = (end - 1) & !(PAGE - 1);
        let mut page = first_page;
        loop {
            let access = self.access(page)?;
            if writable && access != PageAccess::ReadWrite {
                return None;
            }
            if page == last_page {
                break;
            }
            page = page.checked_add(PAGE)?;
        }
        window.at(self.entry).offset(va, len)
    }
}

/// What programs may know of the machine they run on: how many processors it
/// has, what they are, and how much memory all programs share. No address and
/// no serial number is in it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Machine {
    /// The processors that the firmware lists as enabled, and those of them
    /// that run the kernel, the boot processor included in both.
    pub listed: u16,
    pub online: u16,
    /// The 2 MiB runs that all programs share, and those of them that Frame
    /// gives up when a program needs them.
    pub runs: u16,
    pub spare: u16,
    pub processor: Processor,
}

/// What the boot processor says it is. The others count as the same.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Processor {
    #[default]
    Unknown,
    X86(X86Processor),
    Arm(ArmProcessor),
}

/// What `CPUID` answers, each word as it came. A leaf that the processor does
/// not have is zero.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct X86Processor {
    /// The highest basic leaf.
    pub level: u32,
    pub vendor: [u8; 12],
    /// EAX and EBX of leaf 1: the family, model and stepping, and the size of a
    /// `CLFLUSH` line.
    pub version: u32,
    pub sizes: u32,
    /// EDX and ECX of leaf 1, EBX of leaf 7, and EDX and ECX of 0x8000_0001.
    pub leaf1: [u32; 2],
    pub leaf7: u32,
    pub extended: [u32; 2],
    /// Leaves 0x8000_0002 to 0x8000_0004: the name, up to a zero byte.
    pub name: [[u8; 16]; 3],
    /// EAX of leaf 0x8000_0008: how many bits addresses have.
    pub address_bits: u32,
}

/// The identification registers, each as it reads at EL1.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ArmProcessor {
    pub midr: u64,
    pub isar0: u64,
    pub pfr0: u64,
    /// How often a second the generic timer counts.
    pub timer_hz: u64,
}

/// Where a loaded program enters: at its entry, or back from `thread_yield`
/// with every register restored and a zero result.
#[derive(Debug, PartialEq, Eq)]
pub enum LoadedStep<'a> {
    /// Copy `src` to `va` in the window, before anything is mapped there.
    /// A block takes an all-zero run from the pool when its first piece lands
    /// (`fos-1njuo`).
    Stage {
        va: u64,
        src: &'a [u8],
    },
    /// Map the staged image and enter.
    Start(&'a LoadedImage),
    AfterYield,
    /// Resume from an accepted non-yield call returning `(value, status)` in
    /// `(RAX, RDX)` on x86_64 or `(X0, X1)` on aarch64.
    AfterCall(u64, u64),
    /// Resume a [`Personality::Linux`] loaded program from a non-exiting
    /// [`LoadedStop::LinuxSyscall`] returning `ret` in `RAX` (x86_64) or `X0` (aarch64).
    AfterLinuxSyscall(u64),
    /// Resume a [`Personality::Linux`] program after [`LoadedStop::Tick`] with
    /// every register and flag as the tick found it.
    AfterTick,
    /// Map the Linux program that stopped at a call as this image says from now
    /// on: what `mprotect` asks for (`fos-m9w0`). The bytes of every page stay,
    /// also of one that is in no span any more. A block in which it names a
    /// page for the first time takes an all-zero run from the pool, and keeps
    /// it until [`Self::Release`] returns an empty block or the program ends
    /// (`fos-1njuo`, `fos-yjloe`). The answer is
    /// [`LoadedStop::MemoryDenied`], and nothing has changed, if the program may
    /// not become this or the pool has too few runs.
    Remap(&'a LoadedImage),
    /// Scrub and return to the pool any 2 MiB run for blocks set in the bitmask
    /// that hold neither mapped pages in the live image nor live `PROT_NONE`
    /// allocations (`fos-yjloe`). Fails with `ORDER` if any requested block is
    /// still mapped in the current image or exceeds `LOADED_BLOCKS`.
    Release(u16),
    /// Copy out the registers of the Linux program that stopped at a call, as
    /// they were when it made it (`fos-m9w0`), or at a tick.
    Context(&'a mut LoadedContext),
    /// Resume that program with all of these registers instead: where a signal
    /// handler starts, or where the program was when one interrupted it. The
    /// answer is [`LoadedStop::MemoryDenied`], and nothing has run, if `pc` or
    /// `sp` is no address that a program can have.
    ResumeAt(&'a LoadedContext),
    /// Copy `dst.len()` bytes out of the live loaded program's mapped user
    /// memory at `va` (without altering `LoadedRecord`).
    ReadUser {
        va: u64,
        dst: &'a mut [u8],
    },
    /// Copy `src` bytes into the live loaded program's mapped WRITABLE user
    /// memory at `va` (enforcing W^X, without altering `LoadedRecord`).
    WriteUser {
        va: u64,
        src: &'a [u8],
    },
    /// Set the stopped Linux program's FS base on x86_64, where ring 3
    /// cannot (`arch_prctl(ARCH_SET_FS)`). Answers [`LoadedStop::MemoryOk`],
    /// or [`LoadedStop::MemoryDenied`] for an address outside the canonical
    /// lower half. EL0 writes TPIDR_EL0 itself, so aarch64 refuses the step.
    SetThreadPointer(u64),
    /// Set the stopped Linux program's GS base, as [`Self::SetThreadPointer`]
    /// sets FS base (`arch_prctl(ARCH_SET_GS)`).
    SetGsBase(u64),
    /// Say what programs may know of the machine, at any time (`fos-9xdjs.2`).
    Machine(&'a mut Machine),
    /// Copy the stopped Linux program, its memory and its registers, into the
    /// empty spare `slot`: a child that waits to return from the same call
    /// (`fos-tak1`). It wakes with its stack pointer at `stack`, unless that
    /// is zero. A stack outside its writable memory, or a copy for which the
    /// pool has too few runs, is [`LoadedStop::MemoryDenied`].
    Fork {
        slot: usize,
        stack: u64,
    },
    /// Save a second Linux return from this call. The slot holds only a
    /// register file, including vector state and the thread pointer. Its
    /// owner is the live address space even while that space is parked.
    Thread {
        slot: usize,
        stack: u64,
        tls: Option<u64>,
    },
    /// Change register files within the live address space. Only a raw
    /// thread exit consumes the old file instead of saving it in the slot.
    SwitchThread {
        slot: usize,
        ending: bool,
    },
    /// Drop every other task in the live group before leaving the instance.
    EndThreads,
    /// Write the live program's memory over that of the one in `slot`, which
    /// waited for a child to which it lent it. [`LoadedStop::MemoryDenied`],
    /// with nothing changed, if the pool has too few runs for the blocks the
    /// child has and the lender lacks.
    Share {
        slot: usize,
    },
    /// Exchange the live program with the one in `slot`, each with its own
    /// runs: no memory is copied (`fos-1njuo`). Either place may be empty, not
    /// both. A staged image that never started goes back to the pool,
    /// scrubbed.
    Swap {
        slot: usize,
    },
    /// The staged image takes the place of the program in `slot`, which is
    /// scrubbed (`execve`). [`Self::Start`] is the next step.
    Replace {
        slot: usize,
    },
    /// Keep a copy of the staged image, in place of one kept before, so that
    /// the same program can start again without its file (`fos-atbv8`).
    /// Nothing in it has run. [`Self::Retire`] and [`Self::Kill`] give it up,
    /// and so does a program that needs memory when the pool has no other
    /// run. The answer is [`LoadedStop::MemoryDenied`], and nothing is kept,
    /// if the pool has too few runs for the copy.
    Keep,
    /// Stage the kept image in the empty window, as if [`Self::Stage`] had
    /// brought every byte of it. It stays kept if the pool has the runs for a
    /// copy. [`LoadedStop::MemoryDenied`], with nothing staged, if none is
    /// kept.
    Kept,
    /// Scrub the child in `slot`, which never runs again.
    Discard {
        slot: usize,
    },
    /// Unmap and scrub the live program, a child that ended. The window is
    /// empty until a [`Self::Swap`].
    Reap,
    /// Read the machine's clock once it has reached `until`, which is at once
    /// if that has passed (`fos-mgrdz`). Until then nothing runs. Answers
    /// [`LoadedStop::Time`], whatever program is in the window.
    Clock {
        until: u64,
    },
    /// Sample the loaded window's monotonic and user counters together
    /// without waiting, swapping a task or changing a timer (fos-1sq19).
    CpuClock,
    /// Unmap every loaded page and scrub the window, after `thread_exit` or
    /// a refused stop. The spares must be empty.
    Retire,
    /// Unmap and scrub as [`Self::Retire`] does, for a live program its
    /// supervisor terminates at a yield (`fos-lbmwn`). Once per boot; a
    /// fresh start may follow.
    Kill,
}

/// How long Frame lets a [`Personality::Linux`] program run without a call.
pub const TICK_NS: u64 = 10_000_000;

/// How a loaded program stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoadedStop {
    /// An accepted call at an exact stub; `argument` is RAX/X0, `mask` is
    /// RDX/X1, and `args` holds `[RDI, RSI, R8, R9]` (x86_64) or
    /// `[X2, X3, X4, X5]` (aarch64).
    Call {
        root: u64,
        id: u16,
        instruction: u64,
        argument: u64,
        mask: u64,
        args: [u64; 4],
    },
    /// An accepted `SYSCALL` (x86_64) or `SVC #0` (aarch64) executed from an RX
    /// code page of a [`Personality::Linux`] image (no native gateway mapped).
    LinuxSyscall {
        root: u64,
        instruction: u64,
        nr: u64,
        args: [u64; 6],
        exit_status: Option<u64>,
        is_yield: bool,
    },
    /// Completed [`LoadedStep::Stage`], [`LoadedStep::ReadUser`] or
    /// [`LoadedStep::WriteUser`].
    MemoryOk(usize),
    /// Refused [`LoadedStep::ReadUser`] or [`LoadedStep::WriteUser`] due to
    /// bad/unmapped/non-writable user address (Nucleus translates to `BadAddr`).
    MemoryDenied,
    /// A [`Personality::Linux`] program ran for [`TICK_NS`] without a call
    /// (`fos-3k4gv`). It may be at any of its instructions:
    /// [`LoadedStep::AfterTick`] or [`LoadedStep::ResumeAt`] goes on.
    Tick,
    /// Anything else: a fault, an off-gateway trap or a refused call.
    Refused { pc: u64, syndrome: u64 },
    /// After [`LoadedStep::Retire`] or [`LoadedStep::Kill`]: every loaded
    /// page is unmapped and the window is zero.
    Retired,
    /// After [`LoadedStep::Clock`]: nanoseconds since the machine started, or
    /// since Frame first read its counter. It never goes back.
    Time(u64),
    /// After [`LoadedStep::CpuClock`]. Both readings count nanoseconds
    /// across all Linux images on this boot CPU, including across a swap.
    /// `user` advances only around a transfer to user mode and back.
    CpuClock { now: u64, user: u64 },
}

impl LoadedStop {
    /// Answer [`LoadedStep::Clock`] from the same counter as the user
    /// intervals. An immediate read samples once. A timer never wakes early.
    pub fn wait_until(
        until: u64,
        mut read: impl FnMut() -> Result<u64, &'static str>,
    ) -> Result<Self, &'static str> {
        loop {
            let now = read()?;
            if now >= until {
                return Ok(Self::Time(now));
            }
            core::hint::spin_loop();
        }
    }
}

/// The registers of a loaded Linux program, but for the thread pointer
/// (`fos-m9w0`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoadedContext {
    pub pc: u64,
    pub sp: u64,
    /// RFLAGS or PSTATE at the stop. A resume takes back the ones a program
    /// can set with no privilege, and no others.
    pub flags: u64,
    /// The integer registers by the number instructions give them: 16 on
    /// x86_64, where number 4 is the stack pointer and only `sp` counts, and
    /// X0..X30 on aarch64.
    pub regs: [u64; 31],
    /// The `FXSAVE64` image on x86_64, with eight bytes to spare. On aarch64
    /// V0..V31, then FPSR and FPCR.
    pub fp: [u8; LoadedContext::FP],
}

impl LoadedContext {
    /// The bytes of either ISA's floating-point state.
    pub const FP: usize = 520;
    pub const ZERO: Self = Self {
        pc: 0,
        sp: 0,
        flags: 0,
        regs: [0; 31],
        fp: [0; Self::FP],
    };
}

pub type LoadedEntry<'a> = dyn FnMut(LoadedStep<'_>) -> Result<LoadedStop, &'static str> + 'a;

/// Numbers seen at the hardware boundary of a Linux instance. Keep
/// this in Frame's window, outside every program and spare. A fork or
/// an exec neither copies the counts nor starts them over. A refused
/// call still entered the kernel. No user data or results go on the line.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LoadedCalls {
    words: [u64; 8],
    total: u64,
    outside: u64,
}

impl LoadedCalls {
    /// Count one accepted user stop, including the final exit. Neither a
    /// timer tick nor a kernel retry brings in a second system call.
    pub fn finish(
        &mut self,
        record: &mut LoadedRecord,
        step: LoadedStep<'_>,
        stop: LoadedStop,
    ) -> Result<(), &'static str> {
        let killed = matches!(step, LoadedStep::Kill);
        record.apply(step, stop)?;
        if killed {
            *self = Self::default();
        } else if let LoadedStop::LinuxSyscall { nr, .. } = stop {
            self.total = self
                .total
                .checked_add(1)
                .ok_or("reason=loaded_accounting")?;
            if nr < 512 {
                self.words[(nr / 64) as usize] |= 1 << (nr % 64);
            } else {
                self.outside += 1;
            }
        }
        Ok(())
    }

    /// Eight words of 64 numbers in ascending word order. A Linux
    /// program that exited always made at least the exit call.
    pub fn write_line(
        &self,
        out: &mut dyn core::fmt::Write,
        record: &LoadedRecord,
        arch: &str,
        attempt: &str,
    ) -> Result<(), &'static str> {
        if !record.complete() || !record.linux || self.total == 0 {
            return Err("reason=loaded_incomplete");
        }
        const LINE: &str = "reason=loaded_line";
        write!(
            out,
            "FOS_GRAFT:calls arch={arch} attempt={attempt} total={} outside={} words=",
            self.total, self.outside
        )
        .map_err(|_| LINE)?;
        for word in self.words {
            write!(out, "{word:016x}").map_err(|_| LINE)?;
        }
        writeln!(out, " ok").map_err(|_| LINE)
    }
}

/// Register slots owned by each address space. A slot in any such set is
/// never an independent program. Whole-program moves carry the set, while
/// fork starts a new, empty set and exec retires the old one. The masks
/// are small enough to check a proposed change on a copy before installing
/// any state, including on a refused stack or TLS address.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LoadedThreads {
    live: u8,
    parked: [u8; LOADED_SPARES],
}

impl LoadedThreads {
    /// Plan on copies of the ownership and program records. Frame commits
    /// both only after the operation succeeds. The returned mask names the
    /// register files to retire with their group, never memory runs.
    pub fn change(
        &mut self,
        isa: Isa,
        record: &mut LoadedRecord,
        last: Option<LoadedStop>,
        step: &LoadedStep<'_>,
    ) -> Result<u8, &'static str> {
        const ORDER: &str = "reason=loaded_order";
        const { assert!(LOADED_SPARES <= u8::BITS as usize) };
        let slot = match *step {
            LoadedStep::Thread { slot, .. }
            | LoadedStep::SwitchThread { slot, .. }
            | LoadedStep::Fork { slot, .. }
            | LoadedStep::Share { slot }
            | LoadedStep::Swap { slot }
            | LoadedStep::Replace { slot }
            | LoadedStep::Discard { slot } => slot,
            LoadedStep::Reap | LoadedStep::EndThreads => {
                return Ok(core::mem::take(&mut self.live));
            }
            _ => return Ok(0),
        };
        if slot >= LOADED_SPARES {
            return Err(ORDER);
        }
        let bit = 1u8 << slot;
        if let LoadedStep::SwitchThread { ending, .. } = *step {
            if self.live & bit == 0
                || !record.linux
                || record.pages == 0
                || record.retired
                || record.refused
            {
                return Err(ORDER);
            }
            match last {
                Some(
                    LoadedStop::Tick
                    | LoadedStop::LinuxSyscall {
                        exit_status: None, ..
                    },
                ) if record.open() && !ending => {}
                Some(LoadedStop::LinuxSyscall {
                    nr,
                    args,
                    exit_status: Some(status),
                    ..
                }) if ending
                    && record.status == Some(status)
                    && linux_exit(isa, nr, args[0]) == Some((status, false)) =>
                {
                    record.status = None;
                    self.live &= !bit;
                }
                _ => return Err(ORDER),
            }
            return Ok(0);
        }
        if self.live & bit != 0 || self.parked.iter().any(|group| group & bit != 0) {
            return Err(ORDER);
        }
        match step {
            LoadedStep::Thread { .. } => {
                if !record.linux
                    || !record.open()
                    || !matches!(
                        last,
                        Some(LoadedStop::LinuxSyscall {
                            exit_status: None,
                            ..
                        })
                    )
                {
                    return Err(ORDER);
                }
                self.live |= bit;
            }
            LoadedStep::Swap { .. } => core::mem::swap(&mut self.live, &mut self.parked[slot]),
            LoadedStep::Replace { .. } | LoadedStep::Discard { .. } => {
                return Ok(core::mem::take(&mut self.parked[slot]));
            }
            _ => {}
        }
        Ok(0)
    }
}

/// What Frame saw of one loaded program, step by step. Frame prints the
/// `FOS_PROC:exit` line from this record alone, only once it is complete.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LoadedRecord {
    pub pages: usize,
    pub yields: u64,
    pub status: Option<u64>,
    /// A refused stop: nothing but a retire may follow.
    pub refused: bool,
    pub retired: bool,
    /// The pages and yields of a run the supervisor killed before this one.
    pub killed: Option<(usize, u64)>,
    /// The program ran under [`Personality::Linux`], which both lines say.
    pub linux: bool,
    /// Another program was there before this one: it forked this one, or was
    /// parked when this one started ([`Self::beside`]). No line speaks of it.
    pub child: bool,
}

impl LoadedRecord {
    /// Whether a program may start: nothing has run, or the run before was
    /// killed.
    pub fn startable(&self) -> bool {
        self.pages == 0 && !self.retired
    }

    /// Started, not stopped for good, and not retired.
    fn open(&self) -> bool {
        self.pages != 0 && !self.refused && self.status.is_none() && !self.retired
    }

    /// The record of the next program to start in an empty window, while
    /// `others` are parked or not (`fos-nfxov`). Beside another it is a
    /// [`Self::child`], of either personality: it is reaped, and only the
    /// program that was there first can be retired.
    pub fn beside(others: bool) -> Self {
        Self {
            child: others,
            ..Self::default()
        }
    }

    /// The record of a child this program forks.
    pub fn forked(&self) -> Option<Self> {
        (self.linux && self.open()).then(|| Self {
            pages: self.pages,
            linux: true,
            child: true,
            ..Self::default()
        })
    }

    /// The record with which another image takes this program's place. It is
    /// [`Self::startable`], and the same program to everyone else.
    pub fn replaced(&self) -> Option<Self> {
        (self.linux && self.open()).then_some(Self { pages: 0, ..*self })
    }

    /// The timer interrupts a whole boot takes: the masked probe, four
    /// worker turns and, after a kill, the one that ends the supervisor's
    /// back-off (`fos-u1uu5`).
    pub fn timer_irqs(&self) -> usize {
        5 + usize::from(self.killed.is_some())
    }

    /// Apply one completed step and its stop. A start, a resume, a retire or
    /// a kill out of order, or anything after a refused stop, poisons the
    /// record. A kill needs a live program that has yielded, and only one
    /// kill is recorded: it clears the run for a fresh start.
    pub fn apply(&mut self, step: LoadedStep<'_>, stop: LoadedStop) -> Result<(), &'static str> {
        const ORDER: &str = "reason=loaded_order";
        let open = self.open();
        match (step, stop) {
            (LoadedStep::Start(image), stop)
                if self.startable()
                    && image.page_count() != 0
                    && (self.killed.is_none() || image.is_linux() == self.linux)
                    && match stop {
                        LoadedStop::Call { .. } => !image.is_linux(),
                        LoadedStop::LinuxSyscall { .. } | LoadedStop::Tick => image.is_linux(),
                        LoadedStop::Refused { .. } => true,
                        _ => false,
                    } =>
            {
                self.pages = image.page_count();
                self.linux = image.is_linux();
            }
            (
                LoadedStep::AfterYield | LoadedStep::AfterCall(_, _),
                LoadedStop::Call { .. } | LoadedStop::Refused { .. },
            ) if open && !self.linux => {}
            (
                LoadedStep::AfterLinuxSyscall(_) | LoadedStep::AfterTick | LoadedStep::ResumeAt(_),
                LoadedStop::LinuxSyscall { .. } | LoadedStop::Refused { .. } | LoadedStop::Tick,
            ) if open && self.linux => {}
            (LoadedStep::Retire | LoadedStep::Kill, _) if self.child => return Err(ORDER),
            (LoadedStep::Retire, LoadedStop::Retired) if self.pages != 0 && !self.retired => {
                self.retired = true;
                return Ok(());
            }
            (LoadedStep::Kill, LoadedStop::Retired)
                if open && self.yields != 0 && self.killed.is_none() =>
            {
                *self = Self {
                    killed: Some((self.pages, self.yields)),
                    linux: self.linux,
                    ..Self::default()
                };
                return Ok(());
            }
            _ => return Err(ORDER),
        }
        match stop {
            LoadedStop::Call { id, .. } if id == THREAD_YIELD_ID => self.yields += 1,
            LoadedStop::Call { id, .. } if loaded_call_resumes(id) => {}
            LoadedStop::Call { id, argument, .. } if id == THREAD_EXIT_ID => {
                self.status = Some(argument);
            }
            LoadedStop::LinuxSyscall {
                exit_status: Some(code),
                ..
            } => {
                self.status = Some(code);
            }
            LoadedStop::LinuxSyscall {
                exit_status: None,
                is_yield,
                ..
            } => {
                if is_yield {
                    self.yields += 1;
                }
            }
            // How often depends on the machine's speed, so no line says it.
            LoadedStop::Tick => {}
            _ => self.refused = true,
        }
        Ok(())
    }

    /// The program exited and every page was retired.
    pub fn complete(&self) -> bool {
        self.retired && self.status.is_some() && !self.refused && !self.child
    }

    fn personality(&self) -> &'static str {
        if self.linux { " personality=linux" } else { "" }
    }

    /// `FOS_PROC:exit arch=<isa> attempt=<id> pages=<n> yields=<n> status=<code> ok`,
    /// with `personality=linux` before `ok` for a Linux program.
    pub fn write_line(
        &self,
        out: &mut dyn core::fmt::Write,
        arch: &str,
        attempt: &str,
    ) -> Result<(), &'static str> {
        let Some(status) = self.status.filter(|_| self.complete()) else {
            return Err("reason=loaded_incomplete");
        };
        writeln!(
            out,
            "FOS_PROC:exit arch={arch} attempt={attempt} pages={} yields={} status={status}{} ok",
            self.pages,
            self.yields,
            self.personality()
        )
        .map_err(|_| "reason=loaded_line")
    }

    /// `FOS_PROC:kill arch=<isa> attempt=<id> pages=<n> yields=<n> ok`, for
    /// the run the supervisor killed before this one.
    pub fn write_kill_line(
        &self,
        out: &mut dyn core::fmt::Write,
        arch: &str,
        attempt: &str,
    ) -> Result<(), &'static str> {
        let (pages, yields) = self.killed.ok_or("reason=loaded_unkilled")?;
        writeln!(
            out,
            "FOS_PROC:kill arch={arch} attempt={attempt} pages={pages} yields={yields}{} ok",
            self.personality()
        )
        .map_err(|_| "reason=loaded_line")
    }
}

impl UserStep {
    /// Reject a missing bootstrap grant before entering user mode, including
    /// on resume. Only Nucleus interprets the slot and generation.
    pub fn has_valid_grant(self) -> bool {
        match self {
            Self::Start { handle }
            | Self::AfterYield { handle }
            | Self::AfterDuplicate { handle }
            | Self::AfterStaleCopy { handle }
            | Self::AfterDuplicateClose { handle }
            | Self::AfterClose { handle } => handle != 0,
            Self::AfterReplace { old, handle } => old != 0 && handle != 0 && old != handle,
            Self::Isolation | Self::BootFile | Self::AfterBadHandle => true,
        }
    }

    /// Both architectures use the same stack layout in the linked program.
    /// The four close traps each have a distinct stack depth.
    pub fn accepts_operands(self, top: u64, sp: u64, value: u64, mask: u64) -> bool {
        let Some(depth) = top.checked_sub(sp) else {
            return false;
        };
        let expected_mask = if matches!(self, Self::AfterYield { .. }) {
            MAILBOX_READ_MASK
        } else {
            0
        };
        if !self.has_valid_grant() || mask != expected_mask {
            return false;
        }
        match self {
            Self::Start { .. } => depth == 16 && value == 42,
            Self::AfterYield { handle } | Self::AfterDuplicateClose { handle } => {
                depth == 16 && value == handle
            }
            Self::AfterDuplicate { handle } => depth == 64 && value == handle,
            Self::AfterReplace { old, .. } => depth == 64 && value == old,
            Self::AfterStaleCopy { handle } => depth == 48 && value == handle,
            Self::AfterClose { handle } => depth == 32 && value == handle,
            Self::AfterBadHandle => depth == 0 && value == 0,
            Self::Isolation | Self::BootFile => false,
        }
    }

    pub fn handle_operand(self, value: u64) -> u64 {
        match self {
            Self::AfterYield { .. }
            | Self::AfterDuplicate { .. }
            | Self::AfterReplace { .. }
            | Self::AfterStaleCopy { .. }
            | Self::AfterDuplicateClose { .. }
            | Self::AfterClose { .. } => value,
            _ => 0,
        }
    }

    pub fn accepts_site(self, gateway: u64, trap_ip: u64) -> bool {
        if gateway == 0 || !gateway.is_multiple_of(4096) || gateway >= (1 << 39) {
            return false;
        }
        let mut stubs = [None; MAX_GATEWAY_STUBS];
        stubs[0] = Some(GatewayStub {
            stub_id: THREAD_YIELD_ID,
            trap_ip: gateway + THREAD_YIELD_OFFSET,
        });
        stubs[1] = Some(GatewayStub {
            stub_id: THREAD_EXIT_ID,
            trap_ip: gateway + THREAD_EXIT_OFFSET,
        });
        stubs[2] = Some(GatewayStub {
            stub_id: HANDLE_CLOSE_ID,
            trap_ip: gateway + HANDLE_CLOSE_OFFSET,
        });
        stubs[3] = Some(GatewayStub {
            stub_id: HANDLE_DUPLICATE_ID,
            trap_ip: gateway + HANDLE_DUPLICATE_OFFSET,
        });
        stubs[4] = Some(GatewayStub {
            stub_id: HANDLE_REPLACE_ID,
            trap_ip: gateway + HANDLE_REPLACE_OFFSET,
        });
        let pinned = GatewayDescriptor {
            base: gateway,
            len: 4096,
            generation: 1,
            sealed_rx_only: true,
            writable: false,
            stubs,
        };
        matches!(
            (
                self,
                route_syscall(Personality::Native, Some(&pinned), 1, trap_ip)
            ),
            (
                Self::Start { .. },
                Ok(SyscallRoute::Native(THREAD_YIELD_ID))
            ) | (
                Self::AfterYield { .. },
                Ok(SyscallRoute::Native(HANDLE_DUPLICATE_ID))
            ) | (
                Self::AfterDuplicate { .. },
                Ok(SyscallRoute::Native(HANDLE_REPLACE_ID))
            ) | (
                Self::AfterReplace { .. }
                    | Self::AfterStaleCopy { .. }
                    | Self::AfterDuplicateClose { .. }
                    | Self::AfterClose { .. },
                Ok(SyscallRoute::Native(HANDLE_CLOSE_ID))
            ) | (
                Self::AfterBadHandle,
                Ok(SyscallRoute::Native(THREAD_EXIT_ID))
            )
        )
    }
}

/// Decide native vs Graft vs off-gateway fault from exact trapped IP & sealed gateway (§10.1).
pub fn route_syscall(
    personality: Personality,
    gateway: Option<&GatewayDescriptor>,
    observed_generation: u64,
    trap_ip: u64,
) -> Result<SyscallRoute, TrapError> {
    if let Some(gw) = gateway
        && (gw.writable || !gw.sealed_rx_only)
    {
        return Err(TrapError::UnsealedOrWritableGateway);
    }
    match personality {
        Personality::Linux => {
            if gateway.is_some() {
                return Err(TrapError::LinuxSpaceHasNativeGateway);
            }
            Ok(SyscallRoute::Graft)
        }
        Personality::Native => match gateway {
            Some(gw) if gw.generation == observed_generation => match gw.find_stub(trap_ip) {
                Some(stub_id) => Ok(SyscallRoute::Native(stub_id)),
                None => Ok(SyscallRoute::FaultOffGateway),
            },
            _ => Ok(SyscallRoute::FaultOffGateway),
        },
        Personality::Hybrid => match gateway {
            Some(gw) if gw.generation == observed_generation => match gw.find_stub(trap_ip) {
                Some(stub_id) => Ok(SyscallRoute::Native(stub_id)),
                None => Ok(SyscallRoute::Graft),
            },
            _ => Ok(SyscallRoute::Graft),
        },
    }
}

/// Eagerly saved/restored floating-point and vector register state (§6.5, §6.6, `fos-zpsb`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExtendedState {
    pub vector_lanes: [u64; 8],
    pub fp_ctrl: u32,
}

/// Validated user-only hardware watchpoint / debug register state (§6.2, `fos-zpsb`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DebugRegs {
    pub watch_addrs: [u64; 4],
    pub active_mask: u8,
    pub no_debug_sticky: bool,
}

impl DebugRegs {
    pub const fn empty(no_debug_sticky: bool) -> Self {
        Self {
            watch_addrs: [0; 4],
            active_mask: 0,
            no_debug_sticky,
        }
    }

    /// Program a validated user watchpoint; refuses kernel addresses and `NO_DEBUG` targets.
    pub fn set_watchpoint(
        &mut self,
        slot: usize,
        addr: u64,
        width: AddrWidth,
    ) -> Result<(), TrapError> {
        if self.no_debug_sticky {
            return Err(TrapError::DebugDisabledSticky);
        }
        if slot >= 4 {
            return Err(TrapError::InvalidWatchpointSlot);
        }
        if !is_canonical_addr(addr, width) {
            return Err(TrapError::NonCanonicalAddress(addr));
        }
        if !is_user_canonical(addr, width) {
            return Err(TrapError::KernelWatchpointRefused(addr));
        }
        self.watch_addrs[slot] = addr;
        self.active_mask |= 1u8 << slot;
        Ok(())
    }

    pub fn clear_all(&mut self) {
        self.watch_addrs = [0; 4];
        self.active_mask = 0;
    }
}

/// Per-thread pointer-authentication / signing key bundle (§6.8, `fos-vggb`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PacKeys {
    pub ia: u64,
    pub ib: u64,
    pub da: u64,
    pub db: u64,
    pub generation: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SavedThreadState {
    pub thread_id: u64,
    pub gprs: [u64; 8],
    pub ext: ExtendedState,
    pub debug: DebugRegs,
    pub pac: PacKeys,
    pub pending_pac_rotation: Option<PacKeys>,
    pub resident_cpu: Option<usize>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CpuHardwareShadow {
    pub active_thread: Option<u64>,
    pub gprs: [u64; 8],
    pub ext: ExtendedState,
    pub debug: DebugRegs,
    pub pac: PacKeys,
    pub switches: u64,
}

/// Multi-CPU context-switch and migration engine proving eager register/vector/watchpoint
/// isolation (`fos-zpsb`) and atomic interrupted key transitions (`fos-vggb`).
pub struct CpuContextEngine {
    cpu_count: usize,
    addr_width: AddrWidth,
    cpus: [CpuHardwareShadow; MAX_ENGINE_CPUS],
    threads: [Option<SavedThreadState>; MAX_ENGINE_THREADS],
}

impl CpuContextEngine {
    pub fn try_new(cpu_count: usize) -> Result<Self, TrapError> {
        Self::try_new_with_width(cpu_count, AddrWidth::Bits48)
    }

    pub fn try_new_with_width(cpu_count: usize, addr_width: AddrWidth) -> Result<Self, TrapError> {
        if cpu_count == 0 || cpu_count > MAX_ENGINE_CPUS {
            return Err(TrapError::InvalidCpu);
        }
        Ok(Self {
            cpu_count,
            addr_width,
            cpus: [CpuHardwareShadow::default(); MAX_ENGINE_CPUS],
            threads: [None; MAX_ENGINE_THREADS],
        })
    }

    pub const fn cpu_count(&self) -> usize {
        self.cpu_count
    }

    pub fn cpu_shadow(&self, cpu: usize) -> Result<&CpuHardwareShadow, TrapError> {
        if cpu >= self.cpu_count {
            return Err(TrapError::InvalidCpu);
        }
        Ok(&self.cpus[cpu])
    }

    pub fn cpu_shadow_mut(&mut self, cpu: usize) -> Result<&mut CpuHardwareShadow, TrapError> {
        if cpu >= self.cpu_count {
            return Err(TrapError::InvalidCpu);
        }
        Ok(&mut self.cpus[cpu])
    }

    pub fn register_thread(&mut self, mut state: SavedThreadState) -> Result<(), TrapError> {
        if self.find_thread_idx(state.thread_id).is_some() {
            return Err(TrapError::DuplicateThread);
        }
        // Reject forged debug/watchpoint state that bypassed `DebugRegs::set_watchpoint`.
        if state.debug.no_debug_sticky && state.debug.active_mask != 0 {
            return Err(TrapError::DebugDisabledSticky);
        }
        if (state.debug.active_mask & !0x0F) != 0 {
            return Err(TrapError::InvalidWatchpointSlot);
        }
        for slot in 0..4 {
            if (state.debug.active_mask & (1u8 << slot)) != 0 {
                if !is_user_canonical(state.debug.watch_addrs[slot], self.addr_width) {
                    return Err(TrapError::KernelWatchpointRefused(
                        state.debug.watch_addrs[slot],
                    ));
                }
            } else {
                state.debug.watch_addrs[slot] = 0;
            }
        }
        let slot = self
            .threads
            .iter()
            .position(Option::is_none)
            .ok_or(TrapError::ThreadTableFull)?;
        state.resident_cpu = None;
        state.pending_pac_rotation = None;
        self.threads[slot] = Some(state);
        Ok(())
    }

    pub fn thread_state(&self, tid: u64) -> Result<&SavedThreadState, TrapError> {
        let idx = self.find_thread_idx(tid).ok_or(TrapError::InvalidThread)?;
        self.threads[idx].as_ref().ok_or(TrapError::InvalidThread)
    }

    /// Begin a staged PAC key rotation; keys are staged off-register until `commit_key_rotation`
    /// or discarded cleanly if interrupted (`fos-vggb`).
    pub fn begin_key_rotation(&mut self, tid: u64, next_keys: PacKeys) -> Result<(), TrapError> {
        let idx = self.find_thread_idx(tid).ok_or(TrapError::InvalidThread)?;
        let st = self.threads[idx].as_mut().ok_or(TrapError::InvalidThread)?;
        if st.pending_pac_rotation.is_some() {
            return Err(TrapError::KeyRotationInProgress);
        }
        st.pending_pac_rotation = Some(next_keys);
        Ok(())
    }

    /// Interrupt an in-progress key transition cleanly: drops un-committed staged keys so
    /// the resumed thread retains exclusively its own active keys (`fos-vggb`).
    pub fn interrupt_key_rotation(&mut self, tid: u64) -> Result<PacKeys, TrapError> {
        let idx = self.find_thread_idx(tid).ok_or(TrapError::InvalidThread)?;
        let st = self.threads[idx].as_mut().ok_or(TrapError::InvalidThread)?;
        st.pending_pac_rotation = None;
        let retained = st.pac;
        if let Some(cpu) = st.resident_cpu {
            self.cpus[cpu].pac = retained;
        }
        Ok(retained)
    }

    /// Commit a staged PAC key rotation atomically at a safe reset boundary.
    pub fn commit_key_rotation(&mut self, tid: u64) -> Result<PacKeys, TrapError> {
        let idx = self.find_thread_idx(tid).ok_or(TrapError::InvalidThread)?;
        let st = self.threads[idx].as_mut().ok_or(TrapError::InvalidThread)?;
        let next = st
            .pending_pac_rotation
            .take()
            .ok_or(TrapError::NoKeyRotationPending)?;
        st.pac = next;
        if let Some(cpu) = st.resident_cpu {
            self.cpus[cpu].pac = next;
        }
        Ok(next)
    }

    /// Context-switch `cpu` to `next_tid` (or idle if `None`), eagerly saving outgoing GPRs,
    /// vector state, debug registers, and PAC keys, scrubbing hardware debug/vector state,
    /// and loading `next_tid` cleanly even when migrating from another CPU (`fos-zpsb`).
    pub fn switch_to(&mut self, cpu: usize, next_tid: Option<u64>) -> Result<(), TrapError> {
        if cpu >= self.cpu_count {
            return Err(TrapError::InvalidCpu);
        }

        // Switching to the already-active thread on the same CPU is a no-op (never clobbers live registers).
        if self.cpus[cpu].active_thread == next_tid {
            if let Some(tid) = next_tid
                && let Some(idx) = self.find_thread_idx(tid)
                && let Some(st) = self.threads[idx].as_mut()
            {
                st.pending_pac_rotation = None;
            }
            return Ok(());
        }

        // Validate incoming thread and eject it cleanly if it was resident on another CPU (migration).
        if let Some(tid) = next_tid {
            let idx = self.find_thread_idx(tid).ok_or(TrapError::InvalidThread)?;
            if let Some(old_cpu) = self.threads[idx].as_ref().and_then(|t| t.resident_cpu)
                && old_cpu != cpu
            {
                self.save_and_scrub_cpu(old_cpu)?;
            }
        }

        // Save and scrub outgoing thread on target CPU.
        self.save_and_scrub_cpu(cpu)?;

        // Load incoming thread eagerly onto `cpu`.
        if let Some(tid) = next_tid {
            let idx = self.find_thread_idx(tid).ok_or(TrapError::InvalidThread)?;
            let st = self.threads[idx].as_mut().ok_or(TrapError::InvalidThread)?;
            // Never publish half-rotated keys across a context switch!
            st.pending_pac_rotation = None;
            st.resident_cpu = Some(cpu);
            let hw = &mut self.cpus[cpu];
            hw.active_thread = Some(tid);
            hw.gprs = st.gprs;
            hw.ext = st.ext;
            hw.debug = st.debug;
            hw.pac = st.pac;
            hw.switches = hw.switches.saturating_add(1);
        }
        Ok(())
    }

    fn save_and_scrub_cpu(&mut self, cpu: usize) -> Result<(), TrapError> {
        let outgoing = self.cpus[cpu].active_thread.take();
        if let Some(out_tid) = outgoing {
            let idx = self
                .find_thread_idx(out_tid)
                .ok_or(TrapError::InvalidThread)?;
            if let Some(st) = self.threads[idx].as_mut() {
                st.gprs = self.cpus[cpu].gprs;
                st.ext = self.cpus[cpu].ext;
                st.debug = self.cpus[cpu].debug;
                st.pac = self.cpus[cpu].pac;
                st.pending_pac_rotation = None;
                st.resident_cpu = None;
            }
        }
        // Explicitly scrub hardware shadow registers before reuse (§6.2, §6.5, fos-zpsb).
        self.cpus[cpu].gprs = [0; 8];
        self.cpus[cpu].ext = ExtendedState::default();
        self.cpus[cpu].debug.clear_all();
        self.cpus[cpu].debug.no_debug_sticky = false;
        self.cpus[cpu].pac = PacKeys::default();
        Ok(())
    }

    fn find_thread_idx(&self, tid: u64) -> Option<usize> {
        self.threads
            .iter()
            .position(|slot| slot.is_some_and(|t| t.thread_id == tid))
    }
}

/// Half-open linked instruction range `[start, end)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CodeRange {
    pub start: u64,
    pub end: u64,
}

impl CodeRange {
    pub const fn contains(self, rip: u64) -> bool {
        rip >= self.start && rip < self.end
    }

    pub const fn is_valid(self) -> bool {
        self.start < self.end
    }

    pub const fn overlaps(self, other: Self) -> bool {
        self.start < other.end && other.start < self.end
    }
}

/// Linked instruction boundaries classifying x86_64 pre-/post-`SWAPGS` and `UserCopy` windows (`§6.5`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SwapgsWindowTable {
    pub pre_swapgs_entry: CodeRange,
    pub pre_swapgs_exit: CodeRange,
    pub usercopy_window: CodeRange,
    pub retirement_trampoline: u64,
}

impl SwapgsWindowTable {
    pub const fn is_valid(&self) -> bool {
        self.pre_swapgs_entry.is_valid()
            && self.pre_swapgs_exit.is_valid()
            && self.usercopy_window.is_valid()
            && !self.pre_swapgs_entry.overlaps(self.pre_swapgs_exit)
            && !self.pre_swapgs_entry.overlaps(self.usercopy_window)
            && !self.pre_swapgs_exit.overlaps(self.usercopy_window)
            && self.retirement_trampoline != 0
            && !self.pre_swapgs_entry.contains(self.retirement_trampoline)
            && !self.pre_swapgs_exit.contains(self.retirement_trampoline)
            && !self.usercopy_window.contains(self.retirement_trampoline)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InterruptedFrame {
    pub rip: u64,
    pub cs: u16,
    pub rflags: u64,
    pub rsp: u64,
    pub active_gs_base: u64,
    pub kernel_gs_base_msr: u64,
    pub stack_id: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OriginClass {
    UserRpl3,
    SupervisorPreSwapgsEntry,
    SupervisorPreSwapgsExit,
    SupervisorPostSwapgsKernel,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SavedNmiFrame {
    pub interrupted: InterruptedFrame,
    pub origin: OriginClass,
    pub swapped_gs: bool,
    pub restore_ac_on_return: bool,
    pub handler_gs_base: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NmiEntryReport {
    Entered {
        origin: OriginClass,
        swapped_gs: bool,
        handler_ac_cleared: bool,
        restore_ac_on_return: bool,
    },
    CoalescedNested {
        coalesced_count: u32,
        handler_ac_cleared: bool,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WatchdogRetirement {
    pub abandoned_stack_id: u64,
    pub replacement_stack_id: u64,
    pub retired_via_iretq: bool,
    pub trampoline_rip: u64,
    pub total_watchdogs: u32,
}

/// Per-CPU x86_64 SMAP / `SWAPGS` / two-frame nested NMI / watchdog state machine
/// (`fos-n1sn`, `fos-yr6x`, §6.5, `FOS-INV-48`).
pub struct NmiCpuState {
    pub trusted_kernel_gs: u64,
    pub ia32_fmask: u64,
    pub handler_ac_flag: bool,
    pub reentry_latch: bool,
    pub landing_frame: Option<SavedNmiFrame>,
    pub saved_frame: Option<SavedNmiFrame>,
    pub coalesced_nmis: u32,
    pub active_stack_id: u64,
    pub abandoned_stacks: [Option<u64>; MAX_ABANDONED_STACKS],
    pub watchdog_fires: u32,
}

impl NmiCpuState {
    pub const fn new(trusted_kernel_gs: u64, initial_stack_id: u64) -> Self {
        Self {
            trusted_kernel_gs,
            ia32_fmask: REQUIRED_IA32_FMASK,
            handler_ac_flag: false,
            reentry_latch: false,
            landing_frame: None,
            saved_frame: None,
            coalesced_nmis: 0,
            active_stack_id: initial_stack_id,
            abandoned_stacks: [None; MAX_ABANDONED_STACKS],
            watchdog_fires: 0,
        }
    }

    pub fn is_stack_abandoned(&self, stack_id: u64) -> bool {
        self.abandoned_stacks.contains(&Some(stack_id))
    }

    /// Enter NMI on trusted IST stack (`fos-n1sn`):
    /// 1. Executes `CLAC` immediately before general code (`handler_ac_flag = false`).
    /// 2. Coalesces nested NMI if `reentry_latch` is set without clobbering `saved_frame`.
    /// 3. Classifies origin by `CS.RPL` + verified instruction ranges ONLY — NEVER by GS sign!
    /// 4. Moves live frame off `landing_frame` into `saved_frame` before any possible `IRETQ`.
    pub fn enter_nmi(
        &mut self,
        interrupted: InterruptedFrame,
        windows: &SwapgsWindowTable,
    ) -> Result<NmiEntryReport, TrapError> {
        if !windows.is_valid() {
            return Err(TrapError::InvalidSwapgsWindow);
        }
        // Issue CLAC on EVERY IDT/IST entry before general code (§6.5, fos-n1sn).
        self.handler_ac_flag = false;

        if self.reentry_latch {
            self.coalesced_nmis = self.coalesced_nmis.saturating_add(1);
            return Ok(NmiEntryReport::CoalescedNested {
                coalesced_count: self.coalesced_nmis,
                handler_ac_cleared: !self.handler_ac_flag,
            });
        }

        let (origin, need_swapgs) = if (interrupted.cs & 0b11) == 3 {
            (OriginClass::UserRpl3, true)
        } else if windows.pre_swapgs_entry.contains(interrupted.rip) {
            (OriginClass::SupervisorPreSwapgsEntry, true)
        } else if windows.pre_swapgs_exit.contains(interrupted.rip) {
            (OriginClass::SupervisorPreSwapgsExit, true)
        } else {
            (OriginClass::SupervisorPostSwapgsKernel, false)
        };

        // Acquire trusted per-CPU base independently of interrupted GS (§6.5).
        let handler_gs = self.trusted_kernel_gs;

        // Restore AC ONLY at validated return to a post-SWAPGS supervisor `UserCopy` window (§6.5)!
        let interrupted_ac = (interrupted.rflags & RFLAGS_AC) != 0;
        let restore_ac_on_return = matches!(origin, OriginClass::SupervisorPostSwapgsKernel)
            && interrupted_ac
            && windows.usercopy_window.contains(interrupted.rip);

        let frame = SavedNmiFrame {
            interrupted,
            origin,
            swapped_gs: need_swapgs,
            restore_ac_on_return,
            handler_gs_base: handler_gs,
        };
        // Land on reusable landing frame, then immediately move live state to disjoint saved frame!
        self.landing_frame = Some(frame);
        self.saved_frame = self.landing_frame.take();
        self.reentry_latch = true;

        Ok(NmiEntryReport::Entered {
            origin,
            swapped_gs: need_swapgs,
            handler_ac_cleared: !self.handler_ac_flag,
            restore_ac_on_return,
        })
    }

    /// Exit NMI restoring exact interrupted GS state and validated AC bit (`fos-n1sn`).
    pub fn exit_nmi(&mut self) -> Result<InterruptedFrame, TrapError> {
        let saved = self.saved_frame.take().ok_or(TrapError::NmiNotEntered)?;
        self.reentry_latch = false;
        self.handler_ac_flag = false;

        let mut restored = saved.interrupted;
        if saved.restore_ac_on_return {
            restored.rflags |= RFLAGS_AC;
        } else {
            restored.rflags &= !RFLAGS_AC;
        }
        // GS state returns exactly to interrupted active_gs_base / kernel_gs_base_msr!
        Ok(restored)
    }

    /// Watchdog abandonment via architectural `IRETQ` retirement trampoline (`fos-yr6x`, §6.5).
    /// Permanently retires the abandoned stack and arms a clean replacement stack so a second
    /// watchdog fires cleanly without ever resuming the abandoned stack!
    pub fn watchdog_abandon_via_iretq(
        &mut self,
        replacement_stack_id: u64,
        windows: &SwapgsWindowTable,
    ) -> Result<WatchdogRetirement, TrapError> {
        if !windows.is_valid() {
            return Err(TrapError::InvalidSwapgsWindow);
        }
        let Some(saved) = self.saved_frame else {
            return Err(TrapError::NmiNotEntered);
        };
        let abandoned = saved.interrupted.stack_id;
        if replacement_stack_id == abandoned || self.is_stack_abandoned(replacement_stack_id) {
            return Err(TrapError::AbandonedStackResumed(replacement_stack_id));
        }
        let slot = self
            .abandoned_stacks
            .iter()
            .position(Option::is_none)
            .ok_or(TrapError::AbandonedLogFull)?;
        let _ = self.saved_frame.take();
        self.abandoned_stacks[slot] = Some(abandoned);
        self.active_stack_id = replacement_stack_id;
        self.reentry_latch = false;
        self.handler_ac_flag = false;
        self.watchdog_fires = self.watchdog_fires.saturating_add(1);

        Ok(WatchdogRetirement {
            abandoned_stack_id: abandoned,
            replacement_stack_id,
            retired_via_iretq: true,
            trampoline_rip: windows.retirement_trampoline,
            total_watchdogs: self.watchdog_fires,
        })
    }

    /// Guarded stack resume check: refuses any attempt to resume an abandoned stack (`fos-yr6x`).
    pub fn resume_stack(&mut self, stack_id: u64) -> Result<(), TrapError> {
        if self.is_stack_abandoned(stack_id) {
            return Err(TrapError::AbandonedStackResumed(stack_id));
        }
        self.active_stack_id = stack_id;
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrapOracleFault {
    VectorResidueOnCpu(usize),
    WatchpointResidueOnCpu(usize),
    KernelWatchpointActive(usize),
    KeyResidueOnCpu(usize),
    PendingKeyRotationLeaked(u64),
    SmapAcLeakedInHandler,
    FmaskMissingRequiredBits,
    NmiLandingFrameNotDrained,
    AbandonedStackCurrentlyActive(u64),
}

/// Independent trap and migration oracle (`FRM.08`, `FOS-INV-12`, `FOS-INV-48`).
pub struct TrapOracle;

impl TrapOracle {
    pub fn verify_engine(
        engine: &CpuContextEngine,
        width: AddrWidth,
    ) -> Result<(), TrapOracleFault> {
        for cpu in 0..engine.cpu_count {
            let hw = &engine.cpus[cpu];
            match hw.active_thread {
                None => {
                    if hw.ext != ExtendedState::default() {
                        return Err(TrapOracleFault::VectorResidueOnCpu(cpu));
                    }
                    if hw.debug.active_mask != 0 || hw.debug.watch_addrs != [0; 4] {
                        return Err(TrapOracleFault::WatchpointResidueOnCpu(cpu));
                    }
                    if hw.pac != PacKeys::default() {
                        return Err(TrapOracleFault::KeyResidueOnCpu(cpu));
                    }
                }
                Some(tid) => {
                    let Ok(st) = engine.thread_state(tid) else {
                        return Err(TrapOracleFault::VectorResidueOnCpu(cpu));
                    };
                    if hw.ext != st.ext {
                        return Err(TrapOracleFault::VectorResidueOnCpu(cpu));
                    }
                    if hw.debug != st.debug {
                        return Err(TrapOracleFault::WatchpointResidueOnCpu(cpu));
                    }
                    if hw.pac != st.pac {
                        return Err(TrapOracleFault::KeyResidueOnCpu(cpu));
                    }
                    for slot in 0..4 {
                        if (hw.debug.active_mask & (1u8 << slot)) != 0
                            && !is_user_canonical(hw.debug.watch_addrs[slot], width)
                        {
                            return Err(TrapOracleFault::KernelWatchpointActive(cpu));
                        }
                    }
                }
            }
        }
        for st in engine.threads.iter().flatten() {
            if st.pending_pac_rotation.is_some() && st.resident_cpu.is_some() {
                return Err(TrapOracleFault::PendingKeyRotationLeaked(st.thread_id));
            }
        }
        Ok(())
    }

    pub fn verify_nmi_state(nmi: &NmiCpuState) -> Result<(), TrapOracleFault> {
        if (nmi.ia32_fmask & REQUIRED_IA32_FMASK) != REQUIRED_IA32_FMASK {
            return Err(TrapOracleFault::FmaskMissingRequiredBits);
        }
        if nmi.handler_ac_flag {
            return Err(TrapOracleFault::SmapAcLeakedInHandler);
        }
        if nmi.landing_frame.is_some() {
            return Err(TrapOracleFault::NmiLandingFrameNotDrained);
        }
        if nmi.is_stack_abandoned(nmi.active_stack_id) {
            return Err(TrapOracleFault::AbandonedStackCurrentlyActive(
                nmi.active_stack_id,
            ));
        }
        Ok(())
    }
}
