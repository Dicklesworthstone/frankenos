//! The Linux calls about a caller's children, answered once for every embedding
//! (`fos-gmu0o.3.7`, `fos-v32sw`, plan §14.2). The lab and the booted guest each
//! supply a [`Parent`], and neither picks a child itself.
//!
//! What `wait4` answers at its edges was asked of a running Linux. The questions
//! and the answers are in `linux_calls.rs`.

use super::calls::{Caller, Program};
use super::linux_abi::common::{
    errno::{ECHILD, EINVAL, EPERM, ESRCH},
    rusage::{RU_BYTES, RU_MAXRSS, RU_STIME, RU_UTIME},
    rusage_who::{RUSAGE_CHILDREN, RUSAGE_SELF, RUSAGE_THREAD},
    tms::{CLK_TCK, TMS_BYTES, TMS_CSTIME, TMS_CUTIME, TMS_STIME, TMS_UTIME},
    wait::{__WALL, __WCLONE, __WNOTHREAD, WCONTINUED, WNOHANG, WUNTRACED},
};
use crate::elf_loader::TargetIsa;

/// The options that `wait4` knows.
const OPTIONS: u64 = WNOHANG | WUNTRACED | WCONTINUED | __WNOTHREAD | __WALL | __WCLONE;

/// What the two callers of clone(2) need before either can return. The two
/// TID stores use the low four bytes, irrespective of the pointer width.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ThreadStart {
    pub stack: u64,
    pub tls: Option<u64>,
    pub parent_tid: Option<u64>,
    pub child_tid: Option<u64>,
    pub clear_tid: u64,
}

impl ThreadStart {
    /// None leaves a process request to the process creator. A refused
    /// thread request can never fall through to it.
    pub fn parse(isa: TargetIsa, args: [u64; 6]) -> Result<Option<Self>, i64> {
        use super::linux_abi::common::clone::{
            CLONE_CHILD_CLEARTID, CLONE_CHILD_SETTID, CLONE_FILES, CLONE_FS, CLONE_LIBC_EXTRA,
            CLONE_NEWCGROUP, CLONE_NEWIPC, CLONE_NEWNET, CLONE_NEWNS, CLONE_NEWPID, CLONE_NEWUSER,
            CLONE_NEWUTS, CLONE_PARENT_SETTID, CLONE_SETTLS, CLONE_SIGHAND, CLONE_SYSVSEM,
            CLONE_THREAD, CLONE_VM,
        };
        const NAMESPACES: u64 = CLONE_NEWNS
            | CLONE_NEWCGROUP
            | CLONE_NEWUTS
            | CLONE_NEWIPC
            | CLONE_NEWUSER
            | CLONE_NEWPID
            | CLONE_NEWNET;
        const SHARED: u64 = CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD;
        const LIBC: u64 =
            SHARED | CLONE_SYSVSEM | CLONE_SETTLS | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID;

        let [flags, stack, parent, fourth, fifth, _] = args;
        if flags & NAMESPACES != 0 {
            return Err(-EPERM);
        }
        if flags & CLONE_SIGHAND != 0 && flags & CLONE_VM == 0 {
            return Err(-EINVAL);
        }
        if flags & CLONE_THREAD == 0 {
            return Ok(None);
        }
        if flags & SHARED != SHARED
            || stack == 0
            || (flags & !(LIBC | CLONE_CHILD_SETTID) != 0 && flags != (LIBC | CLONE_LIBC_EXTRA))
        {
            return Err(-EINVAL);
        }
        let (child, tls) = match isa {
            TargetIsa::X86_64 => (fourth, fifth),
            TargetIsa::Aarch64 => (fifth, fourth),
        };
        Ok(Some(Self {
            stack,
            tls: (flags & CLONE_SETTLS != 0).then_some(tls),
            parent_tid: (flags & CLONE_PARENT_SETTID != 0).then_some(parent),
            child_tid: (flags & CLONE_CHILD_SETTID != 0).then_some(child),
            clear_tid: if flags & CLONE_CHILD_CLEARTID == 0 {
                0
            } else {
                child
            },
        }))
    }
}

/// The settings and time of just one thread. Time spent running siblings
/// contributes to the process account but never to this one.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Thread {
    sibling: Option<u64>,
    /// A store before the first instruction, made at most once.
    pub set_tid: Option<u64>,
    pub clear_tid: u64,
    pub locks_held: u64,
    ran: CpuTime,
    began: CpuTime,
}

impl Thread {
    const ZERO: CpuTime = CpuTime {
        user_ns: 0,
        system_ns: 0,
    };

    pub const LEADER: Self = Self {
        sibling: None,
        set_tid: None,
        clear_tid: 0,
        locks_held: 0,
        ran: Self::ZERO,
        began: Self::ZERO,
    };

    pub const fn new(tid: u64, start: ThreadStart) -> Self {
        Self {
            sibling: Some(tid),
            set_tid: start.child_tid,
            clear_tid: start.clear_tid,
            ..Self::LEADER
        }
    }

    pub fn tid(self, pid: u64) -> u64 {
        self.sibling.unwrap_or(pid)
    }

    pub const fn used(self, total: CpuTime) -> CpuTime {
        self.ran.plus(CpuTime {
            user_ns: total.user_ns.saturating_sub(self.began.user_ns),
            system_ns: total.system_ns.saturating_sub(self.began.system_ns),
        })
    }

    /// Both threads belong to the same process. That process's CPU
    /// account is sampled once, between their two turns.
    pub fn switch(&mut self, next: &mut Self, total: CpuTime) {
        self.ran = self.used(total);
        core::mem::swap(self, next);
        self.began = total;
    }
}

/// Time on the CPU. Keep fractions of a microsecond until the last addition,
/// including the time of children that a child itself waited for (fos-1sq19).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CpuTime {
    pub user_ns: u64,
    pub system_ns: u64,
}

impl CpuTime {
    pub const fn plus(self, other: Self) -> Self {
        Self {
            user_ns: self.user_ns.saturating_add(other.user_ns),
            system_ns: self.system_ns.saturating_add(other.system_ns),
        }
    }

    /// Linux getrusage(2). Each time is a timeval, in seconds and microseconds.
    /// Leave the rest, which neither embedding measures, zero.
    fn rusage(self) -> [u8; RU_BYTES] {
        let mut wire = [0; RU_BYTES];
        for (place, ns) in [
            (RU_UTIME..RU_STIME, self.user_ns),
            (RU_STIME..RU_MAXRSS, self.system_ns),
        ] {
            let (seconds, micros) = wire[place].split_at_mut(8);
            seconds.copy_from_slice(&(ns / 1_000_000_000).to_le_bytes());
            micros.copy_from_slice(&(ns % 1_000_000_000 / 1_000).to_le_bytes());
        }
        wire
    }
}

/// A fork starts both accounts at zero. An exec keeps both.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Usage {
    pub own: CpuTime,
    pub waited: CpuTime,
}

impl Usage {
    /// What the parent receives on reaping this process.
    pub const fn total(self) -> CpuTime {
        self.own.plus(self.waited)
    }

    /// The selector is an int. Select the
    /// account before touching memory, as getrusage(2) does on both ISAs.
    pub(super) fn getrusage<P: Caller>(
        self,
        caller: &mut P,
        who: u64,
        address: u64,
    ) -> Result<i64, P::Stop> {
        let used = match who as i32 {
            RUSAGE_SELF => self.own,
            RUSAGE_THREAD => match caller.thread() {
                Some(thread) => thread.used(self.own),
                None => return Ok(-ESRCH),
            },
            RUSAGE_CHILDREN => self.waited,
            _ => return Ok(-EINVAL),
        };
        Ok(caller.write(address, &used.rusage())?.err().unwrap_or(0))
    }

    /// times(2) has an arbitrary origin. Use the machine clock for elapsed
    /// ticks even if the program does not ask for a copy of the four totals.
    pub(super) fn times<C: Caller>(self, caller: &mut C, address: u64) -> Result<i64, C::Stop> {
        const _: () = assert!(1_000_000_000usize.is_multiple_of(CLK_TCK));
        let ticks = |ns: u64| ns / (1_000_000_000 / CLK_TCK as u64);
        if address != 0 {
            let mut wire = [0; TMS_BYTES];
            for (offset, ns) in [
                (TMS_UTIME, self.own.user_ns),
                (TMS_STIME, self.own.system_ns),
                (TMS_CUTIME, self.waited.user_ns),
                (TMS_CSTIME, self.waited.system_ns),
            ] {
                wire[offset..offset + 8].copy_from_slice(&ticks(ns).to_le_bytes());
            }
            if let Err(errno) = caller.write(address, &wire)? {
                return Ok(errno);
            }
        }
        Ok(ticks(caller.now()?) as i64)
    }
}

/// A process that its parent has not waited for yet.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Child {
    pub pid: u64,
    /// Its process group.
    pub group: u64,
    /// How it ended, as `wait4` reports it, if it has.
    pub ended: Option<u32>,
}

/// The program that asks about its children.
pub trait Parent: Program {
    /// Its process group.
    fn group(&self) -> u64;

    /// Its children, in any order.
    fn children(&self) -> impl Iterator<Item = Child>;

    /// Remove the ended child and add its total to the caller's waited time.
    /// Return just that child's total, once.
    fn reap(&mut self, pid: u64) -> Option<CpuTime>;
}

/// What a `wait4` finds among the children that it is about.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Found {
    Nobody,
    /// There are some, and none has ended.
    Running,
    Ended {
        pid: u64,
        status: u32,
    },
}

/// What comes of a call of this group.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    Return(i64),
    /// The process waits until [`find`] with this number finds something other
    /// than [`Found::Running`], and then makes the call again.
    Wait(i32),
}

/// The status of a child that ended by itself with `code`.
pub const fn ended_with(code: u8) -> u32 {
    (code as u32) << 8
}

/// Whether a caller in `group` means the process `pid`, which is in `its_group`,
/// by `number`, as `wait4` and `kill` take one.
pub fn names(number: i32, group: u64, (pid, its_group): (u64, u64)) -> bool {
    let id = u64::from(number.unsigned_abs());
    match number {
        -1 => true,
        0 => its_group == group,
        1.. => pid == id,
        _ => its_group == id,
    }
}

/// What `wait4(want)` finds among `children`, for a caller in `group`.
pub fn find(children: impl Iterator<Item = Child>, group: u64, want: i32) -> Found {
    let mut found = Found::Nobody;
    for child in children.filter(|child| names(want, group, (child.pid, child.group))) {
        found = match (child.ended, found) {
            // Of several, the one that was made first, whichever ended first.
            (_, Found::Ended { pid, .. }) if pid < child.pid => found,
            (None, Found::Ended { .. }) => found,
            (None, _) => Found::Running,
            (Some(status), _) => Found::Ended {
                pid: child.pid,
                status,
            },
        };
    }
    found
}

/// `wait4`. No child ever stops, so nothing comes of the options that ask for
/// those that did or that went on. A program has one thread, so `__WNOTHREAD`
/// leaves out nobody. The end of every child is told with `SIGCHLD`, so none is
/// what `__WCLONE` asks for, unless `__WALL` asks for all.
#[inline(never)]
pub fn wait4<P: Parent>(parent: &mut P, args: [u64; 6]) -> Result<Outcome, P::Stop> {
    // Both are an `int`.
    let (want, options) = (args[0] as i32, u64::from(args[2] as u32));
    if options & !OPTIONS != 0 {
        return Ok(Outcome::Return(-EINVAL));
    }
    if want == i32::MIN {
        return Ok(Outcome::Return(-ESRCH));
    }
    if options & (__WALL | __WCLONE) == __WCLONE {
        return Ok(Outcome::Return(-ECHILD));
    }
    let (pid, status) = match find(parent.children(), parent.group(), want) {
        Found::Nobody => return Ok(Outcome::Return(-ECHILD)),
        Found::Running if options & WNOHANG != 0 => return Ok(Outcome::Return(0)),
        Found::Running => return Ok(Outcome::Wait(want)),
        Found::Ended { pid, status } => (pid, status),
    };
    // Both bad addresses consume the child. Linux copies status first, so
    // a fault there leaves usage alone, and overlapping buffers end in usage.
    let Some(used) = parent.reap(pid) else {
        return Ok(Outcome::Return(-ECHILD));
    };
    if args[1] != 0
        && let Err(errno) = parent.write(args[1], &status.to_le_bytes())?
    {
        return Ok(Outcome::Return(errno));
    }
    if args[3] != 0
        && let Err(errno) = parent.write(args[3], &used.rusage())?
    {
        return Ok(Outcome::Return(errno));
    }
    Ok(Outcome::Return(pid as i64))
}

#[cfg(test)]
mod tests {
    //! One program for each family of children asks about them. The lab runs it
    //! for both architectures, and a Linux host on its own kernel.

    use super::*;
    use crate::elf_loader::TargetIsa;
    use crate::graft_tier0::linux_abi::common::errno::EFAULT;
    use crate::graft_tier0::linux_calls::{Calls, Who};
    use crate::graft_tier0::{
        GraftTier0Runtime, GraftZoneExec, PagePerm, ProcessPersona, UserAddressSpace,
    };
    use alloc::{vec, vec::Vec};
    use core::convert::Infallible;
    use fos_frame_sync::AllocBudget;
    use fos_nucleus_object::Rights;

    #[test]
    fn fos_v32sw_the_lab_waits_for_a_child_as_linux_does() {
        for isa in [TargetIsa::X86_64, TargetIsa::Aarch64] {
            for family in Calls::families() {
                let wrong = family.wrong_in_the_lab(isa);
                assert!(wrong.is_empty(), "{isa:?} {:?}: {wrong:#?}", family.kids());
            }
        }
    }

    /// The recorded answers are those of the kernel this runs on.
    #[test]
    #[cfg_attr(not(target_os = "linux"), ignore = "asks a Linux kernel")]
    fn fos_v32sw_this_linux_waits_for_a_child_as_recorded() {
        #[cfg(target_os = "linux")]
        for family in Calls::families() {
            let wrong = family.wrong_on_this_linux("families");
            assert!(wrong.is_empty(), "{:?}: {wrong:#?}", family.kids());
        }
    }

    /// Every answer, and everything the calls leave in memory, can fail the check.
    #[test]
    fn fos_v32sw_the_check_notices_each_wrong_answer() {
        for family in Calls::families() {
            family.assert_each_mistake_shows(0);
        }
    }

    /// A process with four bytes of memory at 0x1000, and children.
    struct Bare {
        status: [u8; 4],
        children: Vec<Child>,
    }

    impl Program for Bare {
        type Stop = Infallible;

        fn isa(&self) -> TargetIsa {
            TargetIsa::X86_64
        }

        fn read(&mut self, _: u64, _: &mut [u8]) -> Result<Result<(), i64>, Infallible> {
            Ok(Err(-EFAULT))
        }

        fn write(&mut self, va: u64, from: &[u8]) -> Result<Result<(), i64>, Infallible> {
            if va != 0x1000 || from.len() != self.status.len() {
                return Ok(Err(-EFAULT));
            }
            self.status.copy_from_slice(from);
            Ok(Ok(()))
        }
    }

    impl Parent for Bare {
        fn group(&self) -> u64 {
            4
        }

        fn children(&self) -> impl Iterator<Item = Child> {
            self.children.iter().copied()
        }

        fn reap(&mut self, pid: u64) -> Option<CpuTime> {
            let at = self
                .children
                .iter()
                .position(|c| c.pid == pid && c.ended.is_some())?;
            self.children.remove(at);
            Some(CpuTime::default())
        }
    }

    fn child(pid: u64, group: u64, ended: Option<u8>) -> Child {
        let ended = ended.map(ended_with);
        Child { pid, group, ended }
    }

    fn wait(bare: &mut Bare, want: i64, options: u64, usage: u64) -> Outcome {
        let Ok(outcome) = wait4(bare, [want as u64, 0x1000, options, usage, 0, 0]);
        outcome
    }

    /// No program in the lab or in the guest leaves its group, so only here can
    /// a number name one of two groups.
    #[test]
    fn fos_v32sw_a_group_is_waited_for_by_its_number() {
        let family = [
            child(5, 9, Some(1)),
            child(6, 4, Some(2)),
            child(7, 9, None),
        ];
        for (want, answer) in [
            (0, Outcome::Return(6)),
            (-4, Outcome::Return(6)),
            (-9, Outcome::Return(5)),
            (-1, Outcome::Return(5)),
            (7, Outcome::Return(0)),
            (-7, Outcome::Return(-ECHILD)),
            (9, Outcome::Return(-ECHILD)),
        ] {
            let mut bare = Bare {
                status: [0xA5; 4],
                children: family.to_vec(),
            };
            assert_eq!(wait(&mut bare, want, WNOHANG, 0), answer, "{want}");
        }
    }

    /// The lab runs one program at a time, so only here and in the guest does
    /// one wait. It waits for whom it asked, and for nobody else.
    #[test]
    fn fos_v32sw_a_caller_waits_until_the_child_it_asked_for_ends() {
        let mut bare = Bare {
            status: [0xA5; 4],
            // In no order.
            children: vec![child(6, 4, Some(3)), child(7, 4, None), child(5, 4, None)],
        };
        let ended = |pid, status| Found::Ended { pid, status };
        assert_eq!(find(bare.children(), 4, -1), ended(6, 0x300));
        assert_eq!(wait(&mut bare, 5, 0, 0), Outcome::Wait(5));
        assert_eq!(find(bare.children(), 4, 5), Found::Running);
        bare.children[2].ended = Some(ended_with(8));
        assert_eq!(find(bare.children(), 4, 5), ended(5, 0x800));
        assert_eq!(wait(&mut bare, 5, 0, 0), Outcome::Return(5));
        assert_eq!(bare.status, [0, 8, 0, 0]);
        assert_eq!(wait(&mut bare, -1, 0, 0), Outcome::Return(6));
        assert_eq!(wait(&mut bare, -1, 0, 0), Outcome::Wait(-1));
        assert_eq!(wait(&mut bare, -1, WNOHANG, 0), Outcome::Return(0));
        assert_eq!(bare.reap(7), None);
        bare.children[0].ended = Some(ended_with(9));
        assert_eq!(wait(&mut bare, 7, 0, 0), Outcome::Return(7));
        assert_eq!(find(bare.children(), 4, -1), Found::Nobody);
        assert_eq!(wait(&mut bare, -1, 0, 0), Outcome::Return(-ECHILD));
    }

    /// A bad second destination cannot undo a successful first copy.
    #[test]
    fn fos_1sq19_a_fault_writing_usage_leaves_status_and_consumes_the_child() {
        let mut bare = Bare {
            status: [0xA5; 4],
            children: vec![child(5, 4, Some(3))],
        };
        assert_eq!(wait(&mut bare, -1, 0, 0x2000), Outcome::Return(-EFAULT));
        assert_eq!(bare.status, [0, 3, 0, 0]);
        assert_eq!(wait(&mut bare, -1, 0, 0), Outcome::Return(-ECHILD));
    }

    /// Run both lab interpreters through sleeps and futex waits.
    #[test]
    fn fos_1sq19_the_lab_charges_instructions_and_calls_but_no_wait() {
        for isa in [TargetIsa::X86_64, TargetIsa::Aarch64] {
            let budget = &mut AllocBudget::unlimited();
            let rights = Rights::READ.union(Rights::WRITE);
            let mut zone =
                GraftZoneExec::try_new_confined_zone(rights, 100, 1_000_000, budget).unwrap();
            let who = Who {
                pid: 1,
                ppid: 0,
                uid: 1000,
                gid: 1000,
                children: [0; 3],
            };
            let elf = Calls::time_and_identity().program(isa, who, false);
            let before = zone.graft.now_ms();
            let report = zone
                .exec_static_elf64(&elf, isa, &["calls"], &[], b"", 100_000, budget)
                .unwrap();
            assert_eq!((report.fault, report.pid), (None, who.pid));
            assert_eq!(zone.graft.now_ms() - before, 28);
            let used = zone.graft.process(report.pid).unwrap().usage.own;
            assert!(used.user_ns > 0 && used.system_ns > 0);
            assert_eq!(used.system_ns, report.syscalls_executed);
            assert_eq!(used.user_ns + used.system_ns, report.steps_executed);
        }
    }

    /// Query two different accounts without rounding a tick or a microsecond
    /// into the next one. Each valid copy has a guard on both sides.
    #[test]
    fn fos_1sq19_getrusage_and_times_read_the_same_two_accounts() {
        let budget = &mut AllocBudget::unlimited();
        let mut memory = UserAddressSpace::new();
        let rw = PagePerm {
            read: true,
            write: true,
            exec: false,
        };
        memory.map_page(0x1000, rw, budget).unwrap();
        let at = 0x1001;
        for isa in [TargetIsa::X86_64, TargetIsa::Aarch64] {
            let mut lab = GraftTier0Runtime::new();
            let pid = lab
                .spawn_process(0, isa, ProcessPersona::PureLinux, 1, budget)
                .unwrap();
            let usage = Usage {
                own: CpuTime {
                    user_ns: 2_009_999_999,
                    system_ns: 19_999_999,
                },
                waited: CpuTime {
                    user_ns: 39_999_999,
                    system_ns: 1_070_000_010,
                },
            };
            lab.procs.get_mut(0).unwrap().usage = usage;
            let query = |memory: &mut UserAddressSpace, lab: &mut GraftTier0Runtime, call, args| {
                let mut caller = lab.caller(pid, Some(memory)).unwrap();
                let Ok(result) = super::super::calls::answer(&mut caller, call, args);
                result.unwrap()
            };
            use super::super::linux_abi::Syscall::{Getrusage, Times};
            let mut expected = [0; RU_BYTES + 2];
            expected[0] = 0xa5;
            expected[RU_BYTES + 1] = 0xa5;
            for (who, fields) in [
                (RUSAGE_SELF, [2u64, 9_999, 0, 19_999]),
                (RUSAGE_THREAD, [2, 9_999, 0, 19_999]),
                (RUSAGE_CHILDREN, [0, 39_999, 1, 70_000]),
            ] {
                memory.write_bytes(at - 1, &[0xa5; RU_BYTES + 2]).unwrap();
                let args = [who as u64, at, 0, 0, 0, 0];
                assert_eq!(query(&mut memory, &mut lab, Getrusage, args), 0);
                let (words, _) = expected[1..=RU_BYTES].as_chunks_mut::<8>();
                for (part, value) in words.iter_mut().zip(fields) {
                    part.copy_from_slice(&value.to_le_bytes());
                }
                let mut got = [0; RU_BYTES + 2];
                memory.read_bytes(at - 1, &mut got).unwrap();
                assert_eq!(got, expected);
            }
            let mut expected = [0xa5; TMS_BYTES + 2];
            memory.write_bytes(at - 1, &expected).unwrap();
            lab.advance_clock(3_019);
            let args = [at, 0, 0, 0, 0, 0];
            assert_eq!(query(&mut memory, &mut lab, Times, args), 401);
            let (words, _) = expected[1..=TMS_BYTES].as_chunks_mut::<8>();
            for (part, value) in words.iter_mut().zip([200u64, 1, 3, 107]) {
                part.copy_from_slice(&value.to_le_bytes());
            }
            lab.advance_clock(1);
            assert_eq!(query(&mut memory, &mut lab, Times, [0; 6]), 402);
            let mut got = [0; TMS_BYTES + 2];
            memory.read_bytes(at - 1, &mut got).unwrap();
            assert_eq!(got, expected);
            assert_eq!(lab.process(pid).unwrap().usage, usage);
        }
    }

    /// One grandchild is reaped, one is not. Fractions must cross the
    /// microsecond boundary before conversion, even on a failed copy.
    #[test]
    fn fos_1sq19_only_waited_time_follows_a_child_through_exec_and_exit() {
        for isa in [TargetIsa::X86_64, TargetIsa::Aarch64] {
            let mut lab = GraftTier0Runtime::new();
            let mut budget = AllocBudget::unlimited();
            let mut memory = UserAddressSpace::new();
            let rw = PagePerm {
                read: true,
                write: true,
                exec: false,
            };
            memory.map_page(0x1000, rw, &mut budget).unwrap();
            let parent = lab
                .spawn_process(0, isa, ProcessPersona::PureLinux, 1, &mut budget)
                .unwrap();
            let run = |lab: &mut GraftTier0Runtime, pid, user_ns, system_ns| {
                let at = lab
                    .procs
                    .as_slice()
                    .iter()
                    .position(|p| p.pid == pid)
                    .unwrap();
                lab.procs.get_mut(at).unwrap().usage.own = CpuTime { user_ns, system_ns };
            };
            run(&mut lab, parent, 9_000_000_000, 9_000_000_000);
            let child = lab.sys_fork(parent, &mut budget).unwrap();
            assert_eq!(lab.process(child).unwrap().usage, Usage::default());
            run(&mut lab, child, 999_999_900, 1_250_000_800);
            let first = lab.sys_fork(child, &mut budget).unwrap();
            let second = lab.sys_fork(child, &mut budget).unwrap();
            run(&mut lab, first, 1_125, 400);
            run(&mut lab, second, 7_000_000_000, 4_000_000_000);
            lab.sys_exit(first, 2).unwrap();
            lab.sys_exit(second, 3).unwrap();
            assert_eq!(lab.process(child).unwrap().usage.waited, CpuTime::default());
            let fault = [first, 0, 0, 8, 0, 0];
            assert_eq!(
                lab.sys_wait4(child, fault, &mut memory),
                Ok(Outcome::Return(-EFAULT))
            );
            assert_eq!(
                lab.sys_wait4(child, fault, &mut memory),
                Ok(Outcome::Return(-ECHILD))
            );
            lab.sys_exec(child, 2).unwrap();
            let later = lab.sys_fork(child, &mut budget).unwrap();
            assert_eq!(lab.process(later).unwrap().usage, Usage::default());
            run(&mut lab, later, 80, 15);
            lab.sys_exit(later, 0).unwrap();
            let neither = [later, 0, 0, 0, 0, 0];
            let mut caller = lab.caller(child, Some(&mut memory)).unwrap();
            assert_eq!(
                wait4(&mut caller, neither),
                Ok(Outcome::Return(later as i64))
            );
            assert_eq!(
                caller.usage().unwrap().waited,
                CpuTime {
                    user_ns: 1_205,
                    system_ns: 415
                }
            );
            lab.advance_clock(60_000);
            lab.sys_exit(child, 37).unwrap();
            let usage = 0x1011;
            memory
                .write_bytes(usage - 1, &[0xA5; RU_BYTES + 2])
                .unwrap();
            // Deliberately overlap the destinations, as in the Linux probe.
            let args = [child, usage, 0, usage, 0, 0];
            assert_eq!(
                lab.sys_wait4(parent, args, &mut memory),
                Ok(Outcome::Return(child as i64))
            );
            assert_eq!(
                lab.sys_wait4(parent, args, &mut memory),
                Ok(Outcome::Return(-ECHILD))
            );
            let mut got = [0; RU_BYTES + 2];
            memory.read_bytes(usage - 1, &mut got).unwrap();
            let mut expected = [0; RU_BYTES + 2];
            expected[0] = 0xA5;
            expected[RU_BYTES + 1] = 0xA5;
            for (offset, value) in [
                (RU_UTIME, 1u64),
                (RU_UTIME + 8, 1),
                (RU_STIME, 1),
                (RU_STIME + 8, 250_001),
            ] {
                expected[1 + offset..9 + offset].copy_from_slice(&value.to_le_bytes());
            }
            assert_eq!(got, expected);
            let totals = lab.process(parent).unwrap().usage;
            assert_eq!(
                totals.own,
                CpuTime {
                    user_ns: 9_000_000_000,
                    system_ns: 9_000_000_000
                }
            );
            assert_eq!(
                totals.waited,
                CpuTime {
                    user_ns: 1_000_001_105,
                    system_ns: 1_250_001_215
                }
            );
        }
    }
}
