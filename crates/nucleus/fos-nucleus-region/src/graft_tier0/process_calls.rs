//! The Linux calls about a caller's children, answered once for every embedding
//! (`fos-gmu0o.3.7`, `fos-v32sw`, plan §14.2). The lab and the booted guest each
//! supply a [`Parent`], and neither picks a child itself.
//!
//! What `wait4` answers at its edges was asked of a running Linux. The questions
//! and the answers are in `linux_calls.rs`.

use super::calls::Program;
use super::linux_abi::common::{
    errno::{ECHILD, EINVAL, ENOSYS, ESRCH},
    wait::{__WALL, __WCLONE, __WNOTHREAD, WCONTINUED, WNOHANG, WUNTRACED},
};

/// The options that `wait4` knows.
const OPTIONS: u64 = WNOHANG | WUNTRACED | WCONTINUED | __WNOTHREAD | __WALL | __WCLONE;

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

    /// Forget the child `pid`, which has ended.
    fn forget(&mut self, pid: u64);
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
    if args[3] != 0 {
        // Nothing measures what one child used.
        return Ok(Outcome::Return(-ENOSYS));
    }
    // The child is gone even if its parent cannot be told how it ended.
    parent.forget(pid);
    if args[1] != 0
        && let Err(errno) = parent.write(args[1], &status.to_le_bytes())?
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
    use crate::graft_tier0::linux_calls::Calls;
    use alloc::{vec, vec::Vec};
    use core::convert::Infallible;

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

        fn forget(&mut self, pid: u64) {
            self.children.retain(|child| child.pid != pid);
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
        bare.forget(7);
        assert_eq!(find(bare.children(), 4, -1), Found::Nobody);
        assert_eq!(wait(&mut bare, -1, 0, 0), Outcome::Return(-ECHILD));
    }

    /// Nothing measures what a child used. A program that asks is told so, and
    /// can still learn how the child ended.
    #[test]
    fn fos_v32sw_a_child_whose_use_is_asked_for_is_not_lost() {
        let mut bare = Bare {
            status: [0xA5; 4],
            children: vec![child(5, 4, Some(3))],
        };
        assert_eq!(wait(&mut bare, -1, 0, 0x2000), Outcome::Return(-ENOSYS));
        assert_eq!((bare.status, bare.children.len()), ([0xA5; 4], 1));
        assert_eq!(wait(&mut bare, -1, 0, 0), Outcome::Return(5));
        assert_eq!(bare.status, [0, 3, 0, 0]);
    }
}
