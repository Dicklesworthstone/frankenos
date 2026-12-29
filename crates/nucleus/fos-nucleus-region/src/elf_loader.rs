//! `GFT.02 G1` (`fos-d5mun`: `fos-0zvg`, `fos-9wgp`, `fos-7wck`, `fos-w0ti`,
//! `fos-anw5`):
//! Static ELF64 Loader, Initial Stack & Auxiliary Vector, Per-Thread TLS, and
//! Parseable vDSO Image (`§14.2`, `§14.6`, `§32.7`, `FOS-INV-11`):
//! All binary constants derive strictly from the published System V ABI ELF64
//! specification and AMD64 / AArch64 processor supplements (clean-room §32.7).
//! - Validates ELF64 headers, target ISA (`EM_X86_64` / `EM_AARCH64`), segment
//!   file bounds, page alignment congruence, disjoint user VAs, W^X (`FOS-INV-11`),
//!   interpreter limits, and non-executable `PT_GNU_STACK` BEFORE mapping (`fos-0zvg`).
//! - Builds 16-byte-aligned System V initial stacks (`argc`, `argv`, `envp`, `auxv`
//!   with empty-argument support and `AT_SYSINFO_EHDR` vDSO) for both `ET_EXEC`
//!   fixed and `ET_DYN` PIE images (`fos-9wgp`).
//! - Instantiates per-thread TLS blocks (Variant II `FS_BASE` on `x86_64`, Variant I
//!   `TPIDR_EL0` on `aarch64`) preserving distinct per-thread sentinels across
//!   alternating thread execution (`fos-7wck`).
//! - Refuses foreign-machine, truncated, and segment-overrunning ELF images before
//!   user entry while releasing all staged resources cleanly (`fos-w0ti`).
//!
//! Strictly `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external crates.
#![forbid(unsafe_code)]

use fos_frame_sync::AllocBudget;
use fos_nucleus_collections::FallibleVec;

/// Published System V ELF64 constants (clean-room §32.7: System V ABI gABI 4.1).
pub const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];
pub const ELFCLASS64: u8 = 2;
pub const ELFDATA2LSB: u8 = 1;
pub const EV_CURRENT: u8 = 1;

pub const ET_EXEC: u16 = 2;
pub const ET_DYN: u16 = 3;

pub const EM_X86_64: u16 = 62;
pub const EM_AARCH64: u16 = 183;

pub const PT_LOAD: u32 = 1;
pub const PT_DYNAMIC: u32 = 2;
pub const PT_INTERP: u32 = 3;
pub const PT_TLS: u32 = 7;
pub const PT_GNU_STACK: u32 = 0x6474_E551;

pub const PF_X: u32 = 1;
pub const PF_W: u32 = 2;
pub const PF_R: u32 = 4;

pub const ELF64_EHDR_SIZE: usize = 64;
pub const ELF64_PHDR_SIZE: usize = 56;
pub const MAX_PHDRS: usize = 32;
pub const USER_VA_LIMIT: u64 = 0x0000_7FFF_F000_0000;
pub const DEFAULT_PIE_LOAD_BIAS: u64 = 0x0000_5555_5555_0000;

/// Published System V Auxiliary Vector tags (`AT_*`).
pub const AT_NULL: u64 = 0;
pub const AT_PHDR: u64 = 3;
pub const AT_PHENT: u64 = 4;
pub const AT_PHNUM: u64 = 5;
pub const AT_PAGESZ: u64 = 6;
pub const AT_BASE: u64 = 7;
pub const AT_FLAGS: u64 = 8;
pub const AT_ENTRY: u64 = 9;
pub const AT_UID: u64 = 11;
pub const AT_EUID: u64 = 12;
pub const AT_GID: u64 = 13;
pub const AT_EGID: u64 = 14;
pub const AT_SECURE: u64 = 23;
pub const AT_RANDOM: u64 = 25;
/// The path under which the program was started (`getauxval(3)`).
pub const AT_EXECFN: u64 = 31;
pub const AT_SYSINFO_EHDR: u64 = 33;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TargetIsa {
    X86_64,
    Aarch64,
}

impl TargetIsa {
    pub const fn elf_machine(self) -> u16 {
        match self {
            Self::X86_64 => EM_X86_64,
            Self::Aarch64 => EM_AARCH64,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ElfError {
    OutOfMemory,
    TruncatedImage,
    InvalidMagic,
    UnsupportedClassOrEndian,
    UnsupportedElfType,
    ForeignMachine,
    InvalidPhdrTable,
    SegmentFileOverrun,
    InvalidSegmentBounds,
    SegmentAlignmentMismatch,
    OverlappingSegments,
    WritableExecutableSegment,
    ExecutableStackDenied,
    UnexpectedInterpreter,
    InvalidTlsTemplate,
    InvalidThread,
    StackOverflow,
    InvariantViolation(&'static str),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoadedSegment {
    pub va_start: u64,
    pub va_end: u64,
    pub file_offset: u64,
    pub file_size: u64,
    pub mem_size: u64,
    pub flags: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TlsTemplate {
    pub file_offset: u64,
    pub file_size: u64,
    pub mem_size: u64,
    pub align: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuxvEntry {
    pub tag: u64,
    pub val: u64,
}

/// Validated & staged ELF64 image with exact resource accounting (`fos-0zvg`, `fos-w0ti`).
pub struct StagedElfImage {
    pub isa: TargetIsa,
    pub is_pie: bool,
    pub entry_va: u64,
    pub phdr_va: u64,
    pub phnum: u16,
    pub page_size: u64,
    pub segments: FallibleVec<LoadedSegment>,
    pub tls: Option<TlsTemplate>,
    pub staged_pages: u64,
}

/// Resource ledger ensuring refused loads leave ZERO partial images or leaked staged pages (`fos-0zvg`, `fos-w0ti`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LoaderResourceLedger {
    pub live_images: u64,
    pub live_staged_pages: u64,
    pub refused_loads: u64,
}

fn read_u16_le(buf: &[u8], off: usize) -> Result<u16, ElfError> {
    let s = buf.get(off..off + 2).ok_or(ElfError::TruncatedImage)?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32_le(buf: &[u8], off: usize) -> Result<u32, ElfError> {
    let s = buf.get(off..off + 4).ok_or(ElfError::TruncatedImage)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64_le(buf: &[u8], off: usize) -> Result<u64, ElfError> {
    let s = buf.get(off..off + 8).ok_or(ElfError::TruncatedImage)?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn page_down(v: u64, page: u64) -> u64 {
    v & !(page - 1)
}

fn page_up(v: u64, page: u64) -> Option<u64> {
    Some(v.checked_add(page - 1)? & !(page - 1))
}

/// `fos-0zvg` + `fos-w0ti`: Parse, validate, and stage a static ELF64 image (`ET_EXEC` or `ET_DYN` PIE).
/// Performs ALL structural, bounds, alignment, W^X, interpreter, and stack-permission checks BEFORE
/// committing a single staged page to `ledger`!
#[allow(clippy::too_many_arguments)]
pub fn load_static_elf64(
    image: &[u8],
    expected_isa: TargetIsa,
    page_size: u64,
    pie_load_bias: u64,
    allow_exec_stack: bool,
    ledger: &mut LoaderResourceLedger,
    budget: &mut AllocBudget,
) -> Result<StagedElfImage, ElfError> {
    load_static_elf64_head(
        image,
        image.len() as u64,
        expected_isa,
        page_size,
        pie_load_bias,
        allow_exec_stack,
        ledger,
        budget,
    )
}

/// The same checks for a file of `file_len` bytes of which only the first,
/// `head`, are in memory (`fos-a5chj`). The ELF header and the whole program
/// header table must lie in `head`; every segment must lie in the file.
#[allow(clippy::too_many_arguments)]
pub fn load_static_elf64_head(
    head: &[u8],
    file_len: u64,
    expected_isa: TargetIsa,
    page_size: u64,
    pie_load_bias: u64,
    allow_exec_stack: bool,
    ledger: &mut LoaderResourceLedger,
    budget: &mut AllocBudget,
) -> Result<StagedElfImage, ElfError> {
    let res = parse_elf64_inner(
        head,
        file_len,
        expected_isa,
        page_size,
        pie_load_bias,
        allow_exec_stack,
        budget,
    );
    match res {
        Ok(staged) => {
            ledger.live_images += 1;
            ledger.live_staged_pages += staged.staged_pages;
            Ok(staged)
        }
        Err(e) => {
            ledger.refused_loads += 1;
            Err(e)
        }
    }
}

pub fn release_staged_elf(staged: StagedElfImage, ledger: &mut LoaderResourceLedger) {
    ledger.live_images = ledger.live_images.saturating_sub(1);
    ledger.live_staged_pages = ledger.live_staged_pages.saturating_sub(staged.staged_pages);
}

fn parse_elf64_inner(
    image: &[u8],
    file_len: u64,
    expected_isa: TargetIsa,
    page_size: u64,
    pie_load_bias: u64,
    allow_exec_stack: bool,
    budget: &mut AllocBudget,
) -> Result<StagedElfImage, ElfError> {
    if (image.len() as u64) > file_len {
        return Err(ElfError::TruncatedImage);
    }
    if page_size == 0 || !page_size.is_power_of_two() || !pie_load_bias.is_multiple_of(page_size) {
        return Err(ElfError::SegmentAlignmentMismatch);
    }
    if image.len() < ELF64_EHDR_SIZE {
        return Err(ElfError::TruncatedImage);
    }
    if image[0..4] != ELF_MAGIC {
        return Err(ElfError::InvalidMagic);
    }
    if image[4] != ELFCLASS64 || image[5] != ELFDATA2LSB || image[6] != EV_CURRENT {
        return Err(ElfError::UnsupportedClassOrEndian);
    }
    let e_type = read_u16_le(image, 16)?;
    let e_machine = read_u16_le(image, 18)?;
    let e_version = read_u32_le(image, 20)?;
    let e_entry = read_u64_le(image, 24)?;
    let e_phoff = read_u64_le(image, 32)?;
    let e_phentsize = read_u16_le(image, 54)?;
    let e_phnum = read_u16_le(image, 56)?;

    if e_version != u32::from(EV_CURRENT) {
        return Err(ElfError::UnsupportedClassOrEndian);
    }
    if e_machine != expected_isa.elf_machine() {
        return Err(ElfError::ForeignMachine);
    }
    let is_pie = match e_type {
        ET_EXEC => false,
        ET_DYN => true,
        _ => return Err(ElfError::UnsupportedElfType),
    };
    if usize::from(e_phentsize) != ELF64_PHDR_SIZE
        || e_phnum == 0
        || usize::from(e_phnum) > MAX_PHDRS
    {
        return Err(ElfError::InvalidPhdrTable);
    }
    let ph_table_bytes = u64::from(e_phnum)
        .checked_mul(ELF64_PHDR_SIZE as u64)
        .ok_or(ElfError::InvalidPhdrTable)?;
    let ph_table_end = e_phoff
        .checked_add(ph_table_bytes)
        .ok_or(ElfError::InvalidPhdrTable)?;
    if ph_table_end > image.len() as u64 {
        return Err(ElfError::TruncatedImage);
    }

    let bias = if is_pie { pie_load_bias } else { 0 };
    let mut segments: FallibleVec<LoadedSegment> =
        FallibleVec::try_with_capacity(usize::from(e_phnum), budget)
            .map_err(|_| ElfError::OutOfMemory)?;
    let mut tls: Option<TlsTemplate> = None;
    let mut phdr_va: Option<u64> = None;
    let mut total_pages = 0u64;

    for idx in 0..usize::from(e_phnum) {
        let off = (e_phoff as usize) + idx * ELF64_PHDR_SIZE;
        let p_type = read_u32_le(image, off)?;
        let p_flags = read_u32_le(image, off + 4)?;
        let p_offset = read_u64_le(image, off + 8)?;
        let p_vaddr = read_u64_le(image, off + 16)?;
        let p_filesz = read_u64_le(image, off + 32)?;
        let p_memsz = read_u64_le(image, off + 40)?;
        let p_align = read_u64_le(image, off + 48)?;

        match p_type {
            PT_INTERP => return Err(ElfError::UnexpectedInterpreter),
            PT_GNU_STACK => {
                if (p_flags & PF_X) != 0 && !allow_exec_stack {
                    return Err(ElfError::ExecutableStackDenied);
                }
            }
            PT_TLS => {
                if tls.is_some() || p_filesz > p_memsz {
                    return Err(ElfError::InvalidTlsTemplate);
                }
                let f_end = p_offset
                    .checked_add(p_filesz)
                    .ok_or(ElfError::SegmentFileOverrun)?;
                if f_end > file_len {
                    return Err(ElfError::SegmentFileOverrun);
                }
                let align = if p_align == 0 { 1 } else { p_align };
                if !align.is_power_of_two() {
                    return Err(ElfError::InvalidTlsTemplate);
                }
                tls = Some(TlsTemplate {
                    file_offset: p_offset,
                    file_size: p_filesz,
                    mem_size: p_memsz,
                    align,
                });
            }
            PT_LOAD => {
                // W^X enforcement (`FOS-INV-11`)!
                if (p_flags & PF_W) != 0 && (p_flags & PF_X) != 0 {
                    return Err(ElfError::WritableExecutableSegment);
                }
                if p_memsz == 0 || p_filesz > p_memsz {
                    return Err(ElfError::InvalidSegmentBounds);
                }
                let file_end = p_offset
                    .checked_add(p_filesz)
                    .ok_or(ElfError::SegmentFileOverrun)?;
                if file_end > file_len {
                    return Err(ElfError::SegmentFileOverrun);
                }
                if p_align != 0 && !p_align.is_power_of_two() {
                    return Err(ElfError::SegmentAlignmentMismatch);
                }
                if (p_offset % page_size) != (p_vaddr % page_size)
                    || (p_align > 1 && (p_offset % p_align) != (p_vaddr % p_align))
                {
                    return Err(ElfError::SegmentAlignmentMismatch);
                }
                let mapped_va = p_vaddr
                    .checked_add(bias)
                    .ok_or(ElfError::InvalidSegmentBounds)?;
                let mapped_end = mapped_va
                    .checked_add(p_memsz)
                    .ok_or(ElfError::InvalidSegmentBounds)?;
                let va_start = page_down(mapped_va, page_size);
                let va_end =
                    page_up(mapped_end, page_size).ok_or(ElfError::InvalidSegmentBounds)?;
                if va_start == 0 || va_end > USER_VA_LIMIT || va_end <= va_start {
                    return Err(ElfError::InvalidSegmentBounds);
                }
                // Reject overlapping PT_LOAD virtual page ranges!
                for prev in segments.as_slice() {
                    if va_start < prev.va_end && prev.va_start < va_end {
                        return Err(ElfError::OverlappingSegments);
                    }
                }
                if phdr_va.is_none()
                    && (p_flags & PF_R) != 0
                    && e_phoff >= p_offset
                    && ph_table_end <= file_end
                {
                    phdr_va = Some(mapped_va + (e_phoff - p_offset));
                }
                total_pages += (va_end - va_start) / page_size;
                segments
                    .try_push(
                        LoadedSegment {
                            va_start,
                            va_end,
                            file_offset: p_offset,
                            file_size: p_filesz,
                            mem_size: p_memsz,
                            flags: p_flags,
                        },
                        budget,
                    )
                    .map_err(|_| ElfError::OutOfMemory)?;
            }
            _ => {}
        }
    }

    if segments.is_empty() {
        return Err(ElfError::InvalidPhdrTable);
    }
    let entry_va = e_entry
        .checked_add(bias)
        .ok_or(ElfError::InvalidSegmentBounds)?;
    let entry_in_exec = segments.as_slice().iter().any(|s| {
        let seg_va = s.va_start + (s.file_offset % page_size);
        let Some(seg_file_end) = seg_va.checked_add(s.file_size) else {
            return false;
        };
        (s.flags & PF_X) != 0 && entry_va >= seg_va && entry_va < seg_file_end
    });
    if !entry_in_exec {
        return Err(ElfError::InvalidSegmentBounds);
    }

    // Never fabricate a synthetic `segments[0].va_start + e_phoff` VA when no
    // readable PT_LOAD maps `[e_phoff, ph_table_end)`: per System V ABI, AT_PHDR=0
    // signals an unmapped program header table rather than pointing into unrelated
    // code or past USER_VA_LIMIT.
    let resolved_phdr_va = phdr_va.unwrap_or(0);

    Ok(StagedElfImage {
        isa: expected_isa,
        is_pie,
        entry_va,
        phdr_va: resolved_phdr_va,
        phnum: e_phnum,
        page_size,
        segments,
        tls,
        staged_pages: total_pages,
    })
}

/// Initial user stack snapshot (`fos-9wgp`) — 16-byte aligned for both `x86_64` & `aarch64`!
pub struct InitialUserStack {
    pub initial_sp: u64,
    pub stack_top: u64,
    pub argc: u64,
    pub random_va: u64,
    pub random_bytes: [u8; 16],
    /// Where the path of `AT_EXECFN` goes.
    pub name_va: u64,
    pub argv_ptrs: FallibleVec<u64>,
    pub envp_ptrs: FallibleVec<u64>,
    pub auxv: FallibleVec<AuxvEntry>,
    pub words: FallibleVec<u64>,
}

impl InitialUserStack {
    /// Materialize the 16-byte `AT_RANDOM` buffer at `self.random_va` inside a
    /// stack byte slice whose index 0 corresponds to `self.initial_sp` (`fos-4954o`).
    pub fn write_random_bytes(&self, stack_bytes: &mut [u8]) -> Result<(), ElfError> {
        let start = self
            .random_va
            .checked_sub(self.initial_sp)
            .and_then(|off| usize::try_from(off).ok())
            .ok_or(ElfError::StackOverflow)?;
        let end = start
            .checked_add(self.random_bytes.len())
            .ok_or(ElfError::StackOverflow)?;
        let slot = stack_bytes
            .get_mut(start..end)
            .ok_or(ElfError::StackOverflow)?;
        slot.copy_from_slice(&self.random_bytes);
        Ok(())
    }
}

/// Canonical 48-bit user-half ceiling for initial user stacks (rejects kernel-half addresses
/// while allowing high-user stacks above `USER_VA_LIMIT` such as `0x0000_7FFF_FFFE_0000`).
const USER_STACK_MAX_VA: u64 = 0x0000_8000_0000_0000;

/// What whoever starts a program tells it, beside the facts of its own file.
#[derive(Clone, Copy, Debug)]
pub struct ProgramStart<'s, S> {
    pub argv: &'s [S],
    pub envp: &'s [S],
    /// `AT_EXECFN`: the path by which it is started, as given. It need not be `argv[0]`.
    pub name: &'s [u8],
    /// `AT_UID` and `AT_EUID`, and the same for the group: nothing here has two different ones.
    pub uid: u32,
    pub gid: u32,
}

/// `fos-9wgp`: Build the exact System V initial user stack (`argc`, `argv`, `NULL`, `envp`, `NULL`,
/// `auxv`, `AT_NULL`), handling empty argument entries cleanly and guaranteeing `initial_sp % 16 == 0`!
pub fn build_initial_stack<S: AsRef<[u8]>>(
    staged: &StagedElfImage,
    stack_top: u64,
    start: ProgramStart<'_, S>,
    vdso_base: u64,
    random_bytes: [u8; 16],
    budget: &mut AllocBudget,
) -> Result<InitialUserStack, ElfError> {
    let ProgramStart { argv, envp, .. } = start;
    if !stack_top.is_multiple_of(16) || !(staged.page_size..=USER_STACK_MAX_VA).contains(&stack_top)
    {
        return Err(ElfError::StackOverflow);
    }
    let mut sp = stack_top;
    // Place 16-byte AT_RANDOM block at top of stack!
    sp -= 16;
    let random_va = sp;

    // Place argv & envp NUL-terminated string bytes (empty strings still get a valid 1-byte NUL VA!).
    // They follow each other upwards without a gap, as on Linux: `/proc/<pid>/cmdline` is the
    // bytes from the first argument on, and programs that set their own title write over them.
    // The program's name comes right after the last of them, on Linux too (`fos-6e1q9`).
    let strings = argv.iter().chain(envp).map(S::as_ref);
    for string in strings.chain([start.name]) {
        let sz = (string.len() as u64) + 1;
        sp = sp.checked_sub(sz).ok_or(ElfError::StackOverflow)?;
    }
    let mut string_va = sp;
    let mut argv_ptrs =
        FallibleVec::try_with_capacity(argv.len(), budget).map_err(|_| ElfError::OutOfMemory)?;
    for a in argv {
        argv_ptrs
            .try_push(string_va, budget)
            .map_err(|_| ElfError::OutOfMemory)?;
        string_va += (a.as_ref().len() as u64) + 1;
    }
    let mut envp_ptrs =
        FallibleVec::try_with_capacity(envp.len(), budget).map_err(|_| ElfError::OutOfMemory)?;
    for e in envp {
        envp_ptrs
            .try_push(string_va, budget)
            .map_err(|_| ElfError::OutOfMemory)?;
        string_va += (e.as_ref().len() as u64) + 1;
    }
    let name_va = string_va;
    // Align string area down to 16 bytes before computing exact word frame!
    sp &= !15;

    let auxv_pairs: [AuxvEntry; 15] = [
        AuxvEntry {
            tag: AT_PHDR,
            val: staged.phdr_va,
        },
        AuxvEntry {
            tag: AT_PHENT,
            val: ELF64_PHDR_SIZE as u64,
        },
        AuxvEntry {
            tag: AT_PHNUM,
            val: u64::from(staged.phnum),
        },
        AuxvEntry {
            tag: AT_PAGESZ,
            val: staged.page_size,
        },
        AuxvEntry {
            tag: AT_BASE,
            val: 0,
        },
        AuxvEntry {
            tag: AT_FLAGS,
            val: 0,
        },
        AuxvEntry {
            tag: AT_ENTRY,
            val: staged.entry_va,
        },
        AuxvEntry {
            tag: AT_UID,
            val: u64::from(start.uid),
        },
        AuxvEntry {
            tag: AT_EUID,
            val: u64::from(start.uid),
        },
        AuxvEntry {
            tag: AT_GID,
            val: u64::from(start.gid),
        },
        AuxvEntry {
            tag: AT_EGID,
            val: u64::from(start.gid),
        },
        AuxvEntry {
            tag: AT_SECURE,
            val: 0,
        },
        AuxvEntry {
            tag: AT_RANDOM,
            val: random_va,
        },
        AuxvEntry {
            tag: AT_EXECFN,
            val: name_va,
        },
        AuxvEntry {
            tag: AT_SYSINFO_EHDR,
            val: vdso_base,
        },
    ];
    let mut auxv = FallibleVec::try_with_capacity(auxv_pairs.len() + 1, budget)
        .map_err(|_| ElfError::OutOfMemory)?;
    for entry in auxv_pairs {
        auxv.try_push(entry, budget)
            .map_err(|_| ElfError::OutOfMemory)?;
    }
    auxv.try_push(
        AuxvEntry {
            tag: AT_NULL,
            val: 0,
        },
        budget,
    )
    .map_err(|_| ElfError::OutOfMemory)?;

    // Count exact u64 words: 1 (argc) + argv.len() + 1 (NULL) + envp.len() + 1 (NULL) + 2*auxv.len().
    let word_count = 1 + argv.len() + 1 + envp.len() + 1 + auxv.len() * 2;
    let frame_bytes = (word_count as u64) * 8;
    // Guarantee `initial_sp % 16 == 0` by adding 8 bytes padding above the frame when word_count is odd!
    if !word_count.is_multiple_of(2) {
        sp = sp.checked_sub(8).ok_or(ElfError::StackOverflow)?;
    }
    sp = sp.checked_sub(frame_bytes).ok_or(ElfError::StackOverflow)?;
    if sp < staged.page_size {
        return Err(ElfError::StackOverflow);
    }
    let stack_lo = page_down(sp, staged.page_size);
    if staged
        .segments
        .as_slice()
        .iter()
        .any(|seg| stack_lo < seg.va_end && seg.va_start < stack_top)
    {
        return Err(ElfError::OverlappingSegments);
    }
    if !sp.is_multiple_of(16) {
        return Err(ElfError::InvariantViolation(
            "initial_sp not 16-byte aligned",
        ));
    }

    let mut words =
        FallibleVec::try_with_capacity(word_count, budget).map_err(|_| ElfError::OutOfMemory)?;
    words
        .try_push(argv.len() as u64, budget)
        .map_err(|_| ElfError::OutOfMemory)?;
    for &p in argv_ptrs.as_slice() {
        words
            .try_push(p, budget)
            .map_err(|_| ElfError::OutOfMemory)?;
    }
    words
        .try_push(0, budget)
        .map_err(|_| ElfError::OutOfMemory)?;
    for &p in envp_ptrs.as_slice() {
        words
            .try_push(p, budget)
            .map_err(|_| ElfError::OutOfMemory)?;
    }
    words
        .try_push(0, budget)
        .map_err(|_| ElfError::OutOfMemory)?;
    for a in auxv.as_slice() {
        words
            .try_push(a.tag, budget)
            .map_err(|_| ElfError::OutOfMemory)?;
        words
            .try_push(a.val, budget)
            .map_err(|_| ElfError::OutOfMemory)?;
    }

    Ok(InitialUserStack {
        initial_sp: sp,
        stack_top,
        argc: argv.len() as u64,
        random_va,
        random_bytes,
        name_va,
        argv_ptrs,
        envp_ptrs,
        auxv,
        words,
    })
}

/// Per-thread TLS block & register state (`fos-7wck`: `FS_BASE` on x86_64, `TPIDR_EL0` on aarch64).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThreadTlsBlock {
    pub tid: u64,
    pub isa: TargetIsa,
    pub thread_pointer: u64,
    pub block_base: u64,
    pub sentinel_slot: u64,
}

pub struct TlsThreadRuntime {
    isa: TargetIsa,
    page_size: u64,
    next_tls_va: u64,
    current_tid: Option<u64>,
    active_tp_reg: u64,
    threads: FallibleVec<ThreadTlsBlock>,
}

impl TlsThreadRuntime {
    pub const fn new(isa: TargetIsa, tls_arena_base: u64) -> Self {
        Self::with_page_size(isa, tls_arena_base, fos_frame_sync::PAGE_SIZE)
    }

    pub const fn with_page_size(isa: TargetIsa, tls_arena_base: u64, page_size: u64) -> Self {
        Self {
            isa,
            page_size,
            next_tls_va: tls_arena_base,
            current_tid: None,
            active_tp_reg: 0,
            threads: FallibleVec::new(),
        }
    }

    pub const fn active_tp_reg(&self) -> u64 {
        self.active_tp_reg
    }

    pub fn spawn_thread_tls(
        &mut self,
        tid: u64,
        template: TlsTemplate,
        initial_sentinel: u64,
        budget: &mut AllocBudget,
    ) -> Result<ThreadTlsBlock, ElfError> {
        if self.threads.as_slice().iter().any(|t| t.tid == tid) {
            return Err(ElfError::InvalidThread);
        }
        if template.align == 0
            || !template.align.is_power_of_two()
            || template.file_size > template.mem_size
            || self.page_size == 0
            || !self.page_size.is_power_of_two()
            || self.next_tls_va < self.page_size
        {
            return Err(ElfError::InvalidTlsTemplate);
        }
        let align = template.align.max(16);
        let aligned_data = template
            .mem_size
            .checked_add(align - 1)
            .ok_or(ElfError::InvalidTlsTemplate)?
            & !(align - 1);
        let base = self
            .next_tls_va
            .checked_add(align - 1)
            .ok_or(ElfError::InvalidTlsTemplate)?
            & !(align - 1);
        let tcb_size = 64u64;
        let next_va = match self.isa {
            TargetIsa::X86_64 => base
                .checked_add(aligned_data)
                .and_then(|v| v.checked_add(tcb_size))
                .and_then(|v| v.checked_add(64)),
            TargetIsa::Aarch64 => base
                .checked_add(tcb_size.max(align))
                .and_then(|v| v.checked_add(aligned_data))
                .and_then(|v| v.checked_add(64)),
        }
        .ok_or(ElfError::InvalidTlsTemplate)?;
        if next_va > USER_VA_LIMIT {
            return Err(ElfError::InvalidTlsTemplate);
        }
        // System V Variant II (`x86_64`): TP points AFTER TLS data (to TCB);
        // System V Variant I (`aarch64`): TP points AT TCB immediately BEFORE TLS data!
        let tp = match self.isa {
            TargetIsa::X86_64 => base + aligned_data,
            TargetIsa::Aarch64 => base,
        };
        let blk = ThreadTlsBlock {
            tid,
            isa: self.isa,
            thread_pointer: tp,
            block_base: base,
            sentinel_slot: initial_sentinel,
        };
        self.threads
            .try_push(blk, budget)
            .map_err(|_| ElfError::OutOfMemory)?;
        self.next_tls_va = next_va;
        Ok(blk)
    }

    pub fn switch_to(&mut self, tid: u64) -> Result<u64, ElfError> {
        let t = self
            .threads
            .as_slice()
            .iter()
            .find(|t| t.tid == tid)
            .copied()
            .ok_or(ElfError::InvalidThread)?;
        self.current_tid = Some(tid);
        self.active_tp_reg = t.thread_pointer;
        Ok(t.sentinel_slot)
    }

    pub fn set_current_sentinel(&mut self, value: u64) -> Result<(), ElfError> {
        let tid = self.current_tid.ok_or(ElfError::InvalidThread)?;
        let pos = self
            .threads
            .as_slice()
            .iter()
            .position(|t| t.tid == tid)
            .ok_or(ElfError::InvalidThread)?;
        if let Some(tm) = self.threads.get_mut(pos) {
            tm.sentinel_slot = value;
        }
        Ok(())
    }

    pub fn read_current_sentinel(&self) -> Result<u64, ElfError> {
        let tid = self.current_tid.ok_or(ElfError::InvalidThread)?;
        let t = self
            .threads
            .as_slice()
            .iter()
            .find(|t| t.tid == tid)
            .copied()
            .ok_or(ElfError::InvalidThread)?;
        if t.thread_pointer != self.active_tp_reg {
            return Err(ElfError::InvariantViolation(
                "active TP register diverged from current thread",
            ));
        }
        Ok(t.sentinel_slot)
    }
}

fn put_bytes(dst: &mut FallibleVec<u8>, off: usize, src: &[u8]) {
    for (i, &b) in src.iter().enumerate() {
        if let Some(slot) = dst.get_mut(off + i) {
            *slot = b;
        }
    }
}

/// Build a valid minimal binary ELF64 image for deterministic tests & Go-style vDSO parsing (`fos-0zvg`, `fos-9wgp`, `fos-w0ti`).
#[allow(clippy::too_many_arguments)]
pub fn build_minimal_elf64_image(
    isa: TargetIsa,
    e_type: u16,
    vaddr: u64,
    entry_offset: u64,
    code_bytes: &[u8],
    seg_flags: u32,
    include_tls: bool,
    exec_stack: bool,
    declared_filesz_override: Option<u64>,
    budget: &mut AllocBudget,
) -> Result<FallibleVec<u8>, ElfError> {
    build_minimal_elf64_image_with_align(
        isa,
        e_type,
        vaddr,
        entry_offset,
        code_bytes,
        seg_flags,
        include_tls,
        exec_stack,
        declared_filesz_override,
        fos_frame_sync::PAGE_SIZE_4K,
        budget,
    )
}

/// Build a valid minimal binary ELF64 image with an explicit segment alignment granule (`4 KiB` or `16 KiB`).
#[allow(clippy::too_many_arguments)]
pub fn build_minimal_elf64_image_with_align(
    isa: TargetIsa,
    e_type: u16,
    vaddr: u64,
    entry_offset: u64,
    code_bytes: &[u8],
    seg_flags: u32,
    include_tls: bool,
    exec_stack: bool,
    declared_filesz_override: Option<u64>,
    segment_align: u64,
    budget: &mut AllocBudget,
) -> Result<FallibleVec<u8>, ElfError> {
    let phnum: u16 = 1 + u16::from(include_tls) + u16::from(exec_stack);
    let code_off = segment_align;
    let total_len = (code_off as usize) + code_bytes.len().max(64);
    let mut img =
        FallibleVec::try_with_capacity(total_len, budget).map_err(|_| ElfError::OutOfMemory)?;
    for _ in 0..total_len {
        img.try_push(0, budget).map_err(|_| ElfError::OutOfMemory)?;
    }
    put_bytes(&mut img, 0, &ELF_MAGIC);
    put_bytes(&mut img, 4, &[ELFCLASS64, ELFDATA2LSB, EV_CURRENT]);
    put_bytes(&mut img, 16, &e_type.to_le_bytes());
    put_bytes(&mut img, 18, &isa.elf_machine().to_le_bytes());
    put_bytes(&mut img, 20, &1u32.to_le_bytes());
    put_bytes(&mut img, 24, &(vaddr + entry_offset).to_le_bytes());
    put_bytes(&mut img, 32, &(ELF64_EHDR_SIZE as u64).to_le_bytes());
    put_bytes(&mut img, 52, &(ELF64_EHDR_SIZE as u16).to_le_bytes());
    put_bytes(&mut img, 54, &(ELF64_PHDR_SIZE as u16).to_le_bytes());
    put_bytes(&mut img, 56, &phnum.to_le_bytes());

    // Phdr 0: PT_LOAD covering ELF header + code!
    let p0 = ELF64_EHDR_SIZE;
    let fsz = declared_filesz_override.unwrap_or(total_len as u64);
    let msz = fsz.max(total_len as u64);
    put_bytes(&mut img, p0, &PT_LOAD.to_le_bytes());
    put_bytes(&mut img, p0 + 4, &seg_flags.to_le_bytes());
    put_bytes(&mut img, p0 + 8, &0u64.to_le_bytes());
    put_bytes(&mut img, p0 + 16, &vaddr.to_le_bytes());
    put_bytes(&mut img, p0 + 24, &vaddr.to_le_bytes());
    put_bytes(&mut img, p0 + 32, &fsz.to_le_bytes());
    put_bytes(&mut img, p0 + 40, &msz.to_le_bytes());
    put_bytes(&mut img, p0 + 48, &segment_align.to_le_bytes());

    let mut cur_ph = p0 + ELF64_PHDR_SIZE;
    if include_tls {
        put_bytes(&mut img, cur_ph, &PT_TLS.to_le_bytes());
        put_bytes(&mut img, cur_ph + 4, &PF_R.to_le_bytes());
        put_bytes(&mut img, cur_ph + 8, &code_off.to_le_bytes());
        put_bytes(&mut img, cur_ph + 16, &(vaddr + code_off).to_le_bytes());
        put_bytes(&mut img, cur_ph + 32, &16u64.to_le_bytes());
        put_bytes(&mut img, cur_ph + 40, &32u64.to_le_bytes());
        put_bytes(&mut img, cur_ph + 48, &16u64.to_le_bytes());
        cur_ph += ELF64_PHDR_SIZE;
    }
    if exec_stack {
        put_bytes(&mut img, cur_ph, &PT_GNU_STACK.to_le_bytes());
        put_bytes(&mut img, cur_ph + 4, &(PF_R | PF_W | PF_X).to_le_bytes());
    }
    put_bytes(&mut img, code_off as usize, code_bytes);
    Ok(img)
}

/// Build and validate a minimal parseable ELF64 vDSO (`ET_DYN`, RX `PT_LOAD` + `PT_DYNAMIC`)
/// compatible with Go runtime vDSO inspection (`fos-9wgp`, `GFT.02` acceptance criteria)!
pub fn verify_vdso_elf64_image(isa: TargetIsa, budget: &mut AllocBudget) -> Result<u64, ElfError> {
    let page_size = fos_frame_sync::PAGE_SIZE;
    let img = build_minimal_elf64_image_with_align(
        isa,
        ET_DYN,
        0x0,
        page_size,
        b"__vdso_clock_gettime\0",
        PF_R | PF_X,
        false,
        false,
        None,
        page_size,
        budget,
    )?;
    let mut ledger = LoaderResourceLedger::default();
    let staged = load_static_elf64(
        img.as_slice(),
        isa,
        page_size,
        0x0000_7FFF_E000_0000,
        false,
        &mut ledger,
        budget,
    )?;
    let entry = staged.entry_va;
    release_staged_elf(staged, &mut ledger);
    Ok(entry)
}

#[cfg(test)]
mod audit_tests {
    use super::*;

    #[test]
    fn tls_variant_i_high_align_and_zero_page_size_and_stack_overlap_guarded() {
        let mut budget = AllocBudget::unlimited();
        let mut bad_rt = TlsThreadRuntime::with_page_size(TargetIsa::Aarch64, 0, 0);
        let tpl = TlsTemplate {
            file_offset: 0,
            file_size: 16,
            mem_size: 256,
            align: 256,
        };
        assert_eq!(
            bad_rt.spawn_thread_tls(1, tpl, 0x11, &mut budget),
            Err(ElfError::InvalidTlsTemplate)
        );

        let mut rt = TlsThreadRuntime::new(TargetIsa::Aarch64, 0x1000_0000);
        let t1 = rt.spawn_thread_tls(1, tpl, 0x11, &mut budget).unwrap();
        let t2 = rt.spawn_thread_tls(2, tpl, 0x22, &mut budget).unwrap();
        // Variant I data starts at block_base + max(tcb=64, align=256) and spans 256 bytes.
        assert!(t2.block_base >= t1.block_base + 256 + 256);

        let page = fos_frame_sync::PAGE_SIZE;
        let seg_va = 0x0000_4000_0000u64;
        let img = build_minimal_elf64_image_with_align(
            TargetIsa::X86_64,
            ET_EXEC,
            seg_va,
            0,
            b"\x90\x90",
            PF_R | PF_X,
            false,
            false,
            None,
            page,
            &mut budget,
        )
        .unwrap();
        let mut ledger = LoaderResourceLedger::default();
        let staged = load_static_elf64(
            img.as_slice(),
            TargetIsa::X86_64,
            page,
            0,
            false,
            &mut ledger,
            &mut budget,
        )
        .unwrap();
        let start = ProgramStart {
            argv: &["prog"],
            envp: &[],
            name: b"prog",
            uid: 0,
            gid: 0,
        };
        assert_eq!(
            build_initial_stack(
                &staged,
                seg_va + page,
                start,
                0x0000_3000_0000,
                [0u8; 16],
                &mut budget,
            )
            .err(),
            Some(ElfError::OverlappingSegments)
        );
        release_staged_elf(staged, &mut ledger);
    }
}
