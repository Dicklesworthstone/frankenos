//! The Linux calls that need only the caller's memory, its identity and the
//! clock, answered once for every embedding (`fos-gmu0o.3.7`, plan §14.2). The
//! lab and the booted guest each supply a [`Caller`], and neither answers a
//! call of this group itself.
//!
//! What a call answers at its edges was asked of a running Linux. The questions
//! and the answers are in `linux_calls.rs`.

use super::linux_abi::{
    Syscall, aarch64,
    common::{
        clock::{
            CLOCK_BOOTTIME, CLOCK_MONOTONIC, CLOCK_MONOTONIC_COARSE, CLOCK_MONOTONIC_RAW,
            CLOCK_REALTIME, CLOCK_REALTIME_COARSE,
        },
        errno::{EINVAL, EOPNOTSUPP, EPERM},
        timer_flag::TIMER_ABSTIME,
    },
    x86_64,
};
use crate::elf_loader::TargetIsa;

/// The release that `uname` reports (plan §14.11, OQ-26).
pub const RELEASE: &str = "6.12.0-frankenos";

/// What the date clocks show when the machine's clock is at zero. Nothing here
/// knows the date yet (`DRV.09`).
pub const WALL_CLOCK_START: u64 = 1_766_000_000 * 1_000_000_000;

/// Who a process is, inside its zone. Its real, effective and saved IDs are
/// the same.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ids {
    pub pid: u64,
    pub ppid: u64,
    pub uid: u32,
    pub gid: u32,
}

/// The program that made the call, and its memory.
pub trait Program {
    /// Why the machine cannot go on with the process. The program never sees it.
    type Stop;

    fn isa(&self) -> TargetIsa;

    /// Copy from the program's memory. The inner error is what the program is
    /// told, a negative errno.
    fn read(&mut self, va: u64, into: &mut [u8]) -> Result<Result<(), i64>, Self::Stop>;

    /// Copy to the program's memory, with the errors of [`Self::read`].
    fn write(&mut self, va: u64, from: &[u8]) -> Result<Result<(), i64>, Self::Stop>;
}

/// The process of the program, and the machine under it.
pub trait Caller: Program {
    fn ids(&self) -> Ids;

    /// The nanoseconds since the machine started.
    fn now(&mut self) -> Result<u64, Self::Stop>;

    /// When the wait ends that this call was in before it was made again, if it
    /// was in one.
    fn until(&self) -> Option<u64>;

    /// Let the process wait until the clock shows `until`, and say what the call
    /// returns for now. An embedding may make the call again after that.
    fn wait(&mut self, until: u64) -> i64;
}

/// What the parent is told if `call` ends the process, and `None` if it does
/// not. A process has one thread, so both calls end all of it.
pub fn exit_code(call: Syscall, args: [u64; 6]) -> Option<u8> {
    matches!(call, Syscall::Exit | Syscall::ExitGroup).then_some(args[0] as u8)
}

/// What `call` returns to the program, or `None` if it is not of this group.
pub fn answer<C: Caller>(
    caller: &mut C,
    call: Syscall,
    args: [u64; 6],
) -> Result<Option<i64>, C::Stop> {
    let ids = caller.ids();
    let value = match call {
        // A process has one thread, which has the ID of the process.
        Syscall::Getpid | Syscall::Gettid | Syscall::SetTidAddress => ids.pid as i64,
        Syscall::Getppid => ids.ppid as i64,
        Syscall::Getuid | Syscall::Geteuid => i64::from(ids.uid),
        Syscall::Getgid | Syscall::Getegid => i64::from(ids.gid),
        Syscall::Setuid => keep_id(args[0], ids.uid),
        Syscall::Setgid => keep_id(args[0], ids.gid),
        Syscall::Uname => uname(caller, args[0])?,
        Syscall::ClockGettime => clock_gettime(caller, args[0], args[1])?,
        Syscall::Nanosleep => sleep(caller, (0, false), args[0])?,
        Syscall::ClockNanosleep => match (waiting_clock(args[0]), clock_base(args[0])) {
            // Linux does not look at the other flags.
            (Some(base), _) => sleep(caller, (base, args[1] & TIMER_ABSTIME != 0), args[2])?,
            (None, Some(_)) => -EOPNOTSUPP,
            (None, None) => -EINVAL,
        },
        _ => return Ok(None),
    };
    Ok(Some(value))
}

/// Without privilege a process may only keep the ID it has. The kernel takes
/// the low 32 bits, and no user or group has the highest of them all.
fn keep_id(wanted: u64, own: u32) -> i64 {
    match wanted as u32 {
        u32::MAX => -EINVAL,
        id if id == own => 0,
        _ => -EPERM,
    }
}

#[inline(never)]
fn uname<C: Caller>(caller: &mut C, buf_va: u64) -> Result<i64, C::Stop> {
    const ROOM: usize = if x86_64::layout::utsname::STRIDE > aarch64::layout::utsname::STRIDE {
        x86_64::layout::utsname::STRIDE
    } else {
        aarch64::layout::utsname::STRIDE
    };
    let (size, fields, machine) = match caller.isa() {
        TargetIsa::X86_64 => {
            use x86_64::layout::utsname as at;
            let fields = [
                at::SYSNAME_OFFSET,
                at::NODENAME_OFFSET,
                at::RELEASE_OFFSET,
                at::VERSION_OFFSET,
                at::MACHINE_OFFSET,
                at::DOMAINNAME_OFFSET,
            ];
            (at::STRIDE, fields, "x86_64")
        }
        TargetIsa::Aarch64 => {
            use aarch64::layout::utsname as at;
            let fields = [
                at::SYSNAME_OFFSET,
                at::NODENAME_OFFSET,
                at::RELEASE_OFFSET,
                at::VERSION_OFFSET,
                at::MACHINE_OFFSET,
                at::DOMAINNAME_OFFSET,
            ];
            (at::STRIDE, fields, "aarch64")
        }
    };
    let texts = [
        "Linux",
        "frankenos-zone",
        RELEASE,
        "#1 FrankenOS Graft",
        machine,
        "(none)",
    ];
    let mut uts = [0u8; ROOM];
    for (start, text) in fields.into_iter().zip(texts) {
        uts[start..start + text.len()].copy_from_slice(text.as_bytes());
    }
    Ok(match caller.write(buf_va, &uts[..size])? {
        Ok(()) => 0,
        Err(errno) => errno,
    })
}

/// What the clock `id` shows when the machine's is at zero, if there is such a
/// clock. Nothing adjusts any of them, and the machine never sleeps. The kernel
/// takes the low 32 bits of an ID.
fn clock_base(id: u64) -> Option<u64> {
    match u64::from(id as u32) {
        CLOCK_REALTIME | CLOCK_REALTIME_COARSE => Some(WALL_CLOCK_START),
        CLOCK_MONOTONIC | CLOCK_MONOTONIC_RAW | CLOCK_MONOTONIC_COARSE | CLOCK_BOOTTIME => Some(0),
        _ => None,
    }
}

/// What the clock `id` shows when the machine's is at zero, if a program can
/// wait on it.
pub fn waiting_clock(id: u64) -> Option<u64> {
    match u64::from(id as u32) {
        CLOCK_REALTIME | CLOCK_MONOTONIC | CLOCK_BOOTTIME => clock_base(id),
        _ => None,
    }
}

/// The nanoseconds in a `timespec`, or the most that fit.
pub fn from_timespec(wire: &[u8]) -> Option<u64> {
    let (sec, nsec) = wire.split_first_chunk::<8>()?;
    let sec = u64::try_from(i64::from_le_bytes(*sec)).ok()?;
    let nsec = u64::from_le_bytes(nsec.try_into().ok()?);
    let ns = sec.saturating_mul(1_000_000_000).saturating_add(nsec);
    (nsec < 1_000_000_000).then_some(ns)
}

pub fn to_timespec(ns: u64) -> [u8; 16] {
    let mut wire = [0u8; 16];
    wire[..8].copy_from_slice(&(ns / 1_000_000_000).to_le_bytes());
    wire[8..].copy_from_slice(&(ns % 1_000_000_000).to_le_bytes());
    wire
}

#[inline(never)]
fn clock_gettime<C: Caller>(caller: &mut C, id: u64, time_va: u64) -> Result<i64, C::Stop> {
    let Some(base) = clock_base(id) else {
        return Ok(-EINVAL);
    };
    let wire = to_timespec(base.saturating_add(caller.now()?));
    Ok(match caller.write(time_va, &wire)? {
        Ok(()) => 0,
        Err(errno) => errno,
    })
}

/// `nanosleep`, and `clock_nanosleep` on the clock that starts at `base`.
#[inline(never)]
fn sleep<C: Caller>(
    caller: &mut C,
    (base, absolute): (u64, bool),
    time_va: u64,
) -> Result<i64, C::Stop> {
    let mut wire = [0u8; 16];
    if let Err(errno) = caller.read(time_va, &mut wire)? {
        return Ok(errno);
    }
    let Some(time) = from_timespec(&wire) else {
        return Ok(-EINVAL);
    };
    let now = caller.now()?;
    let until = caller.until().unwrap_or(if absolute {
        time.saturating_sub(base)
    } else {
        now.saturating_add(time)
    });
    if until <= now {
        return Ok(0);
    }
    Ok(caller.wait(until))
}

#[cfg(test)]
mod tests {
    //! One program makes the time and identity calls at their edges. The lab
    //! runs it for both architectures, and a Linux host on its own kernel.

    use super::*;
    use crate::graft_tier0::linux_abi::common::errno::EFAULT;
    use crate::graft_tier0::linux_calls::{Calls, DATA_VA, ENDINGS, MOST_CHILDREN, Who};
    use alloc::vec::Vec;
    use core::convert::Infallible;

    #[test]
    fn fos_gmu0o_3_7_the_lab_answers_as_linux_does() {
        for isa in [TargetIsa::X86_64, TargetIsa::Aarch64] {
            let wrong = Calls::time_and_identity().wrong_in_the_lab(isa);
            assert!(wrong.is_empty(), "{isa:?}: {wrong:#?}");
        }
    }

    /// The recorded answers are those of the kernel this runs on.
    #[test]
    #[cfg_attr(not(target_os = "linux"), ignore = "asks a Linux kernel")]
    fn fos_gmu0o_3_7_this_linux_answers_as_recorded() {
        #[cfg(target_os = "linux")]
        {
            let wrong = Calls::time_and_identity().wrong_on_this_linux("calls");
            assert!(wrong.is_empty(), "{wrong:#?}");
        }
    }

    #[test]
    fn fos_gmu0o_3_7_the_lab_ends_a_program_as_linux_does() {
        for isa in [TargetIsa::X86_64, TargetIsa::Aarch64] {
            for end in ENDINGS {
                let wrong = Calls::ending(end).wrong_in_the_lab(isa);
                assert!(wrong.is_empty(), "{isa:?}: {wrong:#?}");
            }
        }
    }

    /// The recorded codes are those that the kernel this runs on tells a parent.
    #[test]
    #[cfg_attr(not(target_os = "linux"), ignore = "asks a Linux kernel")]
    fn fos_gmu0o_3_7_this_linux_ends_a_program_as_recorded() {
        #[cfg(target_os = "linux")]
        for end in ENDINGS {
            let wrong = Calls::ending(end).wrong_on_this_linux("ending");
            assert!(wrong.is_empty(), "{wrong:#?}");
        }
    }

    /// A process with nothing but its data, on a machine that only waits.
    struct Bare {
        isa: TargetIsa,
        who: Who,
        data: Vec<u8>,
        now: u64,
        until: Option<u64>,
    }

    impl Bare {
        fn place(&mut self, va: u64, len: usize) -> Result<&mut [u8], i64> {
            let at = va.checked_sub(DATA_VA).ok_or(-EFAULT)? as usize;
            self.data.get_mut(at..at + len).ok_or(-EFAULT)
        }
    }

    impl Program for Bare {
        type Stop = Infallible;

        fn isa(&self) -> TargetIsa {
            self.isa
        }

        fn read(&mut self, va: u64, into: &mut [u8]) -> Result<Result<(), i64>, Infallible> {
            Ok(self
                .place(va, into.len())
                .map(|from| into.copy_from_slice(from)))
        }

        fn write(&mut self, va: u64, from: &[u8]) -> Result<Result<(), i64>, Infallible> {
            Ok(self
                .place(va, from.len())
                .map(|into| into.copy_from_slice(from)))
        }
    }

    impl Caller for Bare {
        fn ids(&self) -> Ids {
            let Who {
                pid,
                ppid,
                uid,
                gid,
                ..
            } = self.who;
            Ids {
                pid,
                ppid,
                uid,
                gid,
            }
        }

        fn now(&mut self) -> Result<u64, Infallible> {
            Ok(self.now)
        }

        fn until(&self) -> Option<u64> {
            self.until
        }

        fn wait(&mut self, until: u64) -> i64 {
            self.now = until;
            0
        }
    }

    /// In the lab and in the guest a process has one number as its user and as
    /// its group, so only here can an answer be the wrong one of the two.
    #[test]
    fn fos_gmu0o_3_7_each_id_is_its_own() {
        let who = Who {
            pid: 7,
            ppid: 3,
            uid: 1000,
            gid: 1001,
            children: [0; MOST_CHILDREN],
        };
        let calls = Calls::time_and_identity();
        for isa in [TargetIsa::X86_64, TargetIsa::Aarch64] {
            let mut bare = Bare {
                isa,
                who,
                data: calls.data(DATA_VA),
                now: 5,
                until: None,
            };
            let mut answers = Vec::new();
            for row in calls.rows() {
                let Ok(answer) = answer(&mut bare, row.call, row.args(DATA_VA, who));
                answers.push(answer.expect("a call of this group"));
            }
            let left = (DATA_VA, &bare.data[..]);
            let wrong = calls.wrong(&answers, left, who, isa, Some(RELEASE));
            assert!(wrong.is_empty(), "{isa:?}: {wrong:#?}");
            // The embedding answers every other call.
            let Ok(other) = answer(&mut bare, Syscall::Write, [1, DATA_VA, 1, 0, 0, 0]);
            assert_eq!(other, None);
        }
    }

    /// A wait that was interrupted ends when it would have ended, not later.
    #[test]
    fn fos_gmu0o_3_7_a_call_made_again_waits_no_longer() {
        let mut bare = Bare {
            isa: TargetIsa::X86_64,
            who: Who {
                pid: 7,
                ppid: 3,
                uid: 1000,
                gid: 1000,
                children: [0; MOST_CHILDREN],
            },
            data: to_timespec(1_000).to_vec(),
            now: 600,
            until: Some(1_000),
        };
        let Ok(slept) = answer(&mut bare, Syscall::Nanosleep, [DATA_VA, 0, 0, 0, 0, 0]);
        assert_eq!((slept, bare.now), (Some(0), 1_000));
        bare.until = None;
        let Ok(slept) = answer(&mut bare, Syscall::Nanosleep, [DATA_VA, 0, 0, 0, 0, 0]);
        assert_eq!((slept, bare.now), (Some(0), 2_000));
    }

    /// Every answer, and everything the calls leave in memory, can fail the check.
    #[test]
    fn fos_gmu0o_3_7_the_check_notices_each_wrong_answer() {
        // No call wrote anything: a name, all of its bytes, a release, a nap and a
        // date are missing.
        Calls::time_and_identity().assert_each_mistake_shows(5);
    }
}
