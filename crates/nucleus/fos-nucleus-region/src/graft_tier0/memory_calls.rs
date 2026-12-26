//! The Linux calls about a program's memory, answered once for every embedding
//! (`fos-gmu0o.3.7`, plan §14.2). The lab and the booted guest each supply a
//! [`Memory`], and neither decides what is refused, in which order, or where a
//! mapping goes.
//!
//! What a call answers at its edges was asked of a running Linux. The questions
//! and the answers are in `linux_calls.rs`.

use core::ops::Range;

use super::calls::Program;
use super::file_calls::{Files, Kind, Way};
use super::linux_abi::{
    Syscall,
    common::{
        advice::{
            MADV_DONTNEED, MADV_FREE, MADV_NORMAL, MADV_RANDOM, MADV_SEQUENTIAL, MADV_WILLNEED,
        },
        errno::{EACCES, EBADF, EEXIST, EINVAL, ENODEV, ENOMEM, EOVERFLOW, EPERM},
        map::{MAP_ANONYMOUS, MAP_FIXED, MAP_FIXED_NOREPLACE, MAP_PRIVATE, MAP_SHARED},
        map_whole::MAP_SHARED_VALIDATE,
        prot::{PROT_EXEC, PROT_READ, PROT_WRITE},
        seal::{F_SEAL_FUTURE_WRITE, F_SEAL_WRITE},
    },
};
use crate::elf_loader::TargetIsa;

/// Below this no program without privilege may have memory. It is what
/// `/proc/sys/vm/mmap_min_addr` says on the Linux that was asked. Each Linux
/// can be set up with another one.
const LOWEST: u64 = 0x8000;

/// Past the last address that a program can have. Those of x86_64 have 47 bits,
/// and those of aarch64 have 48.
pub(super) fn limit(isa: TargetIsa) -> u64 {
    match isa {
        TargetIsa::X86_64 => 1 << 47,
        TargetIsa::Aarch64 => 1 << 48,
    }
}

/// What a program may do with a page that it has. Nothing is both writable and
/// executable (`FOS-INV-11`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Access {
    None,
    Read,
    ReadWrite,
    ReadExecute,
}

/// The memory that a program gets from `brk`: from `start` to `now`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Heap {
    pub start: u64,
    pub now: u64,
}

/// A program's own memory, in whole pages, and the files that it can map.
///
/// The inner errors are what the program is told, negative errnos. After one,
/// the pages are as they were, unless it says otherwise.
pub trait Memory: Files {
    fn page_size(&self) -> u64;

    /// Where the program may have memory of its choice.
    fn room(&self) -> Range<u64>;

    /// The first page that the program has at `from` or after it.
    fn page_from(&self, from: u64) -> Option<u64>;

    /// The last page that the program has before `before`.
    fn page_before(&self, before: u64) -> Option<u64>;

    /// What the program may do with the page `at`, which it has. One that it
    /// cannot execute never becomes executable again, unlike in Linux.
    fn access(&self, at: u64) -> Access;

    /// Whether the page `at` came from `map`, and not for a file.
    fn came_empty(&self, at: u64) -> bool;

    /// Give the program zero pages with `access` at `at`, in place of any that
    /// it has there. Those may be gone after an error. The bytes of a file go
    /// there next if it is `for_file`.
    fn map(
        &mut self,
        at: Range<u64>,
        access: Access,
        for_file: bool,
    ) -> Result<Result<(), i64>, Self::Stop>;

    /// Take away the pages that the program has at `at`.
    fn unmap(&mut self, at: Range<u64>) -> Result<Result<(), i64>, Self::Stop>;

    /// Let the program have `access` to the pages at `at`, which it has.
    fn protect(&mut self, at: Range<u64>, access: Access) -> Result<Result<(), i64>, Self::Stop>;

    fn heap(&mut self) -> &mut Heap;

    /// The program asked `call` for memory with `prot`, which would make it
    /// executable. Record that this was refused. The error is for when that
    /// cannot be done.
    fn refuse_code(&mut self, call: Syscall, prot: u64) -> Result<Result<(), i64>, Self::Stop>;

    /// The program asked `madvise` to discard pages that Linux would read from
    /// their file again. Record that this was refused. The error is for when
    /// that cannot be done.
    fn refuse_discard(&mut self) -> Result<Result<(), i64>, Self::Stop>;

    /// The program asked for memory that others see too. Record that this was
    /// refused. The error is for when that cannot be done.
    fn refuse_shared(&mut self) -> Result<Result<(), i64>, Self::Stop>;
}

/// What `call` returns to the program, or `None` if it is not of this group.
/// The descriptor of `mmap` is one of [`Files`], and may name no open file.
pub fn answer<M: Memory>(
    memory: &mut M,
    call: Syscall,
    args: [u64; 6],
) -> Result<Option<i64>, M::Stop> {
    let answer = match call {
        Syscall::Mmap => mmap(memory, args)?,
        Syscall::Munmap => munmap(memory, args[0], args[1])?,
        Syscall::Mprotect => mprotect(memory, args[0], args[1], args[2])?,
        Syscall::Madvise => madvise(memory, args[0], args[1], args[2])?,
        Syscall::Brk => return brk(memory, args[0]).map(|now| Some(now as i64)),
        _ => return Ok(None),
    };
    Ok(Some(answer.unwrap_or_else(|errno| errno)))
}

type Answer<M> = Result<Result<i64, i64>, <M as Program>::Stop>;

/// `mmap`. A private mapping of a file is a copy of the file as it is now: the
/// manual leaves open whether later changes of the file show in one. A page with
/// nothing of the file in it cannot be used, and the program gets `SIGSEGV` there
/// and not `SIGBUS`. No memory is shared, neither with another process nor with a
/// file, and none that `mmap` gives out can be executed.
#[inline(never)]
fn mmap<M: Memory>(memory: &mut M, args: [u64; 6]) -> Answer<M> {
    let [hint, length, prot, flags, fd, offset] = args;
    let page = memory.page_size();
    if !offset.is_multiple_of(page) {
        return Ok(Err(-EINVAL));
    }
    let fd = fd as u32;
    let file = if flags & MAP_ANONYMOUS != 0 {
        None
    } else {
        match memory.open(fd) {
            None => return Ok(Err(-EBADF)),
            file => file,
        }
    };
    if length == 0 {
        return Ok(Err(-EINVAL));
    }
    let limit = limit(memory.isa());
    let Some(length) = whole(length, page).filter(|&length| length <= limit) else {
        return Ok(Err(-ENOMEM));
    };
    let alone = flags & MAP_FIXED_NOREPLACE != 0;
    let fixed = alone || flags & MAP_FIXED != 0;
    if fixed {
        if hint > limit - length {
            return Ok(Err(-ENOMEM));
        }
        if !hint.is_multiple_of(page) {
            return Ok(Err(-EINVAL));
        }
        if hint < LOWEST {
            return Ok(Err(-EPERM));
        }
        let taken = memory.page_from(hint);
        if alone && taken.is_some_and(|taken| taken < hint + length) {
            return Ok(Err(-EEXIST));
        }
    }
    let past = offset.checked_add(length);
    if file.is_some() && past.is_none_or(|past| past > i64::MAX as u64) {
        return Ok(Err(-EOVERFLOW));
    }
    // The bits below `MAP_FIXED` say what kind of mapping it is. Private is the
    // only kind here. `MAP_SHARED_VALIDATE` is one of a file alone.
    let shared = match flags & (MAP_FIXED - 1) {
        MAP_PRIVATE => false,
        MAP_SHARED => true,
        MAP_SHARED_VALIDATE if file.is_some() => true,
        _ => return Ok(Err(-EINVAL)),
    };
    // What is written to shared memory goes to the file.
    let writes = shared && prot & PROT_WRITE != 0;
    let file = match file {
        Some(file) if writes && file.writes == Err(-EBADF) => return Ok(Err(-EACCES)),
        Some(file) if file.reads == Err(-EBADF) => return Ok(Err(-EACCES)),
        Some(file) if file.kind == Kind::Zeros => None,
        Some(file) if file.kind != Kind::File => return Ok(Err(-ENODEV)),
        file => file,
    };
    if shared {
        // Memory that writes to the file is refused by the seals that keep it from writes.
        const KEEPS: u64 = F_SEAL_WRITE | F_SEAL_FUTURE_WRITE;
        let sealed = memory.sealed(fd).filter(|_| writes && file.is_some());
        if sealed.is_some_and(|file| file.seals & KEEPS != 0) {
            return Ok(Err(-EPERM));
        }
        let refused = memory.refuse_shared()?;
        return Ok(Err(refused.err().unwrap_or(-EINVAL)));
    }
    let access = wanted(prot);
    if prot & PROT_EXEC != 0 {
        let refused = memory.refuse_code(Syscall::Mmap, prot)?;
        return Ok(Err(refused.err().unwrap_or(-EACCES)));
    }

    let place = if fixed {
        let room = memory.room();
        (hint >= room.start && hint + length <= room.end).then_some(hint)
    } else {
        find(memory, hint - hint % page, length)
    };
    let Some(place) = place else {
        return Ok(Err(-ENOMEM));
    };
    let at = place..place + length;
    if file.is_none() {
        return Ok(memory.map(at, access, false)?.map(|()| place as i64));
    }
    if let Err(errno) = memory.map(at.clone(), Access::ReadWrite, true)? {
        return Ok(Err(errno));
    }
    let end = match fill(memory, fd, offset, at.clone())? {
        Ok(filled) => place + whole(filled, page).unwrap_or(length).min(length),
        Err(errno) => return Ok(memory.unmap(at)?.and(Err(errno))),
    };
    for (part, access) in [(place..end, access), (end..at.end, Access::None)] {
        if !part.is_empty()
            && let Err(errno) = memory.protect(part, access)?
        {
            return Ok(memory.unmap(at)?.and(Err(errno)));
        }
    }
    Ok(Ok(place as i64))
}

/// Copy the bytes of the file `fd` from `offset` on to `at`, where the program has
/// pages that can be written, and say how many there were.
fn fill<M: Memory>(
    memory: &mut M,
    fd: u32,
    offset: u64,
    at: Range<u64>,
) -> Result<Result<u64, i64>, M::Stop> {
    let length = at.end - at.start;
    let mut done = 0;
    while done < length {
        let part = (at.start + done, length - done);
        match memory.transfer(fd, Way::Read, Some(offset + done), &[part])? {
            0 => break,
            moved @ 1.. => done += moved as u64,
            errno => return Ok(Err(errno)),
        }
    }
    Ok(Ok(done))
}

/// `length` in whole pages.
fn whole(length: u64, page: u64) -> Option<u64> {
    length.checked_next_multiple_of(page)
}

/// The access that `prot` asks for. Linux has bits here that this does not know,
/// and `mmap` ignores those.
fn wanted(prot: u64) -> Access {
    if prot & PROT_EXEC != 0 {
        Access::ReadExecute
    } else if prot & PROT_WRITE != 0 {
        Access::ReadWrite
    } else if prot & PROT_READ != 0 {
        Access::Read
    } else {
        Access::None
    }
}

/// Where `length` bytes fit: at `hint` if they do and it is not 0, and else as
/// high as possible, so that the heap can grow from below.
fn find<M: Memory>(memory: &M, hint: u64, length: u64) -> Option<u64> {
    let room = memory.room();
    let free = |at: u64| memory.page_from(at).is_none_or(|page| page >= at + length);
    let last = room.end.checked_sub(length)?;
    if hint != 0 && (room.start..=last).contains(&hint) && free(hint) {
        return Some(hint);
    }
    let mut end = room.end;
    loop {
        let at = end.checked_sub(length).filter(|&at| at >= room.start)?;
        match memory.page_before(end) {
            Some(page) if page + memory.page_size() > at => end = page,
            _ => return Some(at),
        }
    }
}

/// `munmap`. It is no error if there is nothing.
#[inline(never)]
fn munmap<M: Memory>(memory: &mut M, from: u64, length: u64) -> Answer<M> {
    let page = memory.page_size();
    let end = whole(length, page).and_then(|length| from.checked_add(length));
    let end = end.filter(|&end| end <= limit(memory.isa()));
    let (Some(end), true, false) = (end, from.is_multiple_of(page), length == 0) else {
        return Ok(Err(-EINVAL));
    };
    Ok(memory.unmap(from..end)?.map(|()| 0))
}

/// `mprotect`. It stops at the first page that is not there, and the pages
/// before that one are changed. A page that is not executable never becomes so.
#[inline(never)]
fn mprotect<M: Memory>(memory: &mut M, from: u64, length: u64, prot: u64) -> Answer<M> {
    let page = memory.page_size();
    if !from.is_multiple_of(page) {
        return Ok(Err(-EINVAL));
    }
    if length == 0 {
        return Ok(Ok(0));
    }
    let end = whole(length, page).and_then(|length| from.checked_add(length));
    let Some(end) = end else {
        return Ok(Err(-ENOMEM));
    };
    if prot & !(PROT_READ | PROT_WRITE | PROT_EXEC) != 0 {
        return Ok(Err(-EINVAL));
    }
    let access = wanted(prot);
    let mut there = from;
    let mut new_code = prot & PROT_WRITE != 0;
    while there < end && memory.page_from(there) == Some(there) {
        new_code |= memory.access(there) != Access::ReadExecute;
        there += page;
    }
    if there == from {
        return Ok(Err(-ENOMEM));
    }
    if prot & PROT_EXEC != 0 && new_code {
        let refused = memory.refuse_code(Syscall::Mprotect, prot)?;
        return Ok(Err(refused.err().unwrap_or(-EACCES)));
    }
    let done = memory.protect(from..there, access)?;
    Ok(done.and(if there == end { Ok(0) } else { Err(-ENOMEM) }))
}

/// `madvise`. Most advice is about speed, and changes nothing here. `MADV_FREE`
/// lets Linux take pages back when it needs them, which this never does.
/// `MADV_DONTNEED` makes pages zero, whatever the program may do with them. Holes
/// do not stop it. Linux also takes it for the program's image and for a mapping
/// of a file, and they get the file's bytes back. Nothing here can do that, and
/// zeros would be wrong, so this refuses it and changes no page.
#[inline(never)]
fn madvise<M: Memory>(memory: &mut M, from: u64, length: u64, advice: u64) -> Answer<M> {
    let page = memory.page_size();
    let end = whole(length, page).and_then(|length| from.checked_add(length));
    let gives_up = match u64::from(advice as u32) {
        MADV_NORMAL | MADV_RANDOM | MADV_SEQUENTIAL | MADV_WILLNEED => Some(false),
        MADV_DONTNEED | MADV_FREE => Some(true),
        _ => None,
    };
    let (Some(end), Some(gives_up), true) = (end, gives_up, from.is_multiple_of(page)) else {
        return Ok(Err(-EINVAL));
    };
    let next = |memory: &M, at: u64| memory.page_from(at).filter(|&page| page < end);
    let mut done = Ok(0);
    let mut at = from;
    while at < end {
        let there = next(memory, at);
        if there != Some(at) {
            done = Err(-ENOMEM);
        }
        let Some(there) = there else { break };
        if gives_up && !memory.came_empty(there) {
            // Linux does not free a page of a file either.
            let recorded = match u64::from(advice as u32) {
                MADV_DONTNEED => memory.refuse_discard()?,
                _ => Ok(()),
            };
            return Ok(Err(recorded.err().unwrap_or(-EINVAL)));
        }
        at = there + page;
    }
    if u64::from(advice as u32) != MADV_DONTNEED {
        return Ok(done);
    }
    let mut at = from;
    while let Some(start) = next(memory, at) {
        let access = memory.access(start);
        at = start + page;
        while next(memory, at) == Some(at) && memory.access(at) == access {
            at += page;
        }
        if let Err(errno) = memory.map(start..at, access, false)? {
            return Ok(Err(errno));
        }
    }
    Ok(done)
}

/// `brk`, which returns where the heap ends now, whether it moved or not. The
/// page before the next mapping stays free.
#[inline(never)]
fn brk<M: Memory>(memory: &mut M, want: u64) -> Result<u64, M::Stop> {
    let page = memory.page_size();
    let Heap { start, now } = *memory.heap();
    let (Some(end), Some(new)) = (whole(now, page), whole(want, page)) else {
        return Ok(now);
    };
    if want < start {
        return Ok(now);
    }
    let done = if new > end {
        let next = memory.page_from(end).unwrap_or(u64::MAX);
        if new >= next.min(memory.room().end) {
            return Ok(now);
        }
        memory.map(end..new, Access::ReadWrite, false)?
    } else if new < end {
        memory.unmap(new..end)?
    } else {
        Ok(())
    };
    if done.is_ok() {
        memory.heap().now = want;
    }
    Ok(memory.heap().now)
}

#[cfg(test)]
mod tests {
    //! One program makes the calls about memory at their edges. The lab runs it
    //! for both architectures, and a Linux host on its own kernel. The lab's
    //! files are shorter than a page.

    use super::*;
    use crate::graft_tier0::linux_calls::{CODE_VA, Calls};

    #[test]
    fn fos_gmu0o_3_7_the_lab_answers_on_memory_as_linux_does() {
        for isa in [TargetIsa::X86_64, TargetIsa::Aarch64] {
            let wrong = Calls::memory("/pages", "/files", false).wrong_in_the_lab(isa);
            assert!(wrong.is_empty(), "{isa:?}: {wrong:#?}");
        }
    }

    #[test]
    #[cfg_attr(not(target_os = "linux"), ignore = "asks a Linux kernel")]
    fn fos_gmu0o_3_7_this_linux_answers_on_memory_as_recorded() {
        #[cfg(target_os = "linux")]
        {
            extern crate std;
            use crate::graft_tier0::linux_calls::place_to_work;

            let place = place_to_work("memory", |_| true);
            let file = place.join("pages");
            let (at, dir) = (file.to_str().unwrap(), place.to_str().unwrap());
            for long in [true, false] {
                let wrong = Calls::memory(at, dir, long).wrong_on_this_linux("memory");
                assert!(wrong.is_empty(), "{long}: {wrong:#?}");
                std::fs::remove_file(&file).unwrap();
            }
            std::fs::remove_dir(&place).unwrap();
            let wrong = Calls::zeros().wrong_on_this_linux("zeros");
            assert!(wrong.is_empty(), "{wrong:#?}");
        }
    }

    #[test]
    fn fos_gmu0o_3_7_the_lab_refuses_new_code_and_too_much_memory() {
        for isa in [TargetIsa::X86_64, TargetIsa::Aarch64] {
            let wrong = Calls::refused_here(CODE_VA, "/pages").wrong_in_the_lab(isa);
            assert!(wrong.is_empty(), "{isa:?}: {wrong:#?}");
        }
    }

    #[test]
    fn fos_gmu0o_3_7_the_check_notices_each_wrong_answer_on_memory() {
        for long in [true, false] {
            Calls::memory("/pages", "/files", long).assert_each_mistake_shows(0);
        }
        Calls::zeros().assert_each_mistake_shows(0);
        Calls::refused_here(CODE_VA, "/pages").assert_each_mistake_shows(0);
    }
}
