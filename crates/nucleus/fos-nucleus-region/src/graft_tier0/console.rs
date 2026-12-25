//! The two reads on the Tier 0 test console (fos-pi9y).
//!
//! The open file determines whether the caller has a terminal. The ISA
//! determines the initial bytes of its serial line. Only the line's local
//! flags and dimensions vary in the simulator.

use super::linux_abi::common::layout::{kernel_termios, winsize};
use super::{
    ConsoleIoctlReply, ConsoleTermios, ConsoleWinsize, EFAULT, IOCTL_TCGETS, IOCTL_TIOCGWINSZ,
    TargetIsa, linux_abi,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Console {
    pub rows: u16,
    pub cols: u16,
    pub c_lflag: u32,
}

fn profile(isa: TargetIsa) -> [u8; kernel_termios::STRIDE] {
    match isa {
        TargetIsa::X86_64 => linux_abi::x86_64::CONSOLE_TERMIOS,
        TargetIsa::Aarch64 => linux_abi::aarch64::CONSOLE_TERMIOS,
    }
}

impl Console {
    /// A serial line has no known screen dimensions.
    pub fn serial(isa: TargetIsa) -> Self {
        Self {
            rows: 0,
            cols: 0,
            c_lflag: u32::from_le_bytes(kernel_termios::C_LFLAG.read(&profile(isa))),
        }
    }

    /// Leave unknown requests to the caller's gap recorder.
    pub fn read(self, request: u64) -> Option<ConsoleIoctlReply> {
        match u64::from(request as u32) {
            IOCTL_TCGETS => Some(ConsoleIoctlReply::Termios(ConsoleTermios {
                c_lflag: self.c_lflag,
            })),
            IOCTL_TIOCGWINSZ => Some(ConsoleIoctlReply::Winsize(ConsoleWinsize {
                ws_row: self.rows,
                ws_col: self.cols,
                ws_xpixel: 0,
                ws_ypixel: 0,
            })),
            _ => None,
        }
    }
}

impl ConsoleIoctlReply {
    /// A failed checked store leaves the destination untouched. Linux
    /// reports EFAULT but can leave a prefix before the first inaccessible
    /// page. Replay that prefix through the same checked store, only on
    /// this error and only if the record crosses a page boundary.
    ///
    /// See scripts/test_graft_spec.py --probe-layouts for each cutoff.
    pub fn copy_to<E>(
        self,
        isa: TargetIsa,
        page_left: usize,
        mut store: impl FnMut(&[u8]) -> Result<Result<(), i64>, E>,
    ) -> Result<i64, E> {
        self.with_bytes(isa, |record| {
            let Err(errno) = store(record)? else {
                return Ok(0);
            };
            if errno == -EFAULT && (1..record.len()).contains(&page_left) {
                let count = match isa {
                    TargetIsa::X86_64 => page_left,
                    TargetIsa::Aarch64 => {
                        let word = size_of::<u64>();
                        (page_left - page_left % word).max(1)
                    }
                };
                if let Err(fault) = store(&record[..count])? {
                    return Ok(fault);
                }
            }
            Ok(errno)
        })
    }

    /// Offer the exact kernel record to the embedding's checked user copy.
    /// The C library's termios object can be larger.
    fn with_bytes<T>(self, isa: TargetIsa, write: impl FnOnce(&[u8]) -> T) -> T {
        match self {
            Self::Termios(t) => {
                let mut bytes = profile(isa);
                kernel_termios::C_LFLAG.write(&mut bytes, t.c_lflag.to_le_bytes());
                write(&bytes)
            }
            Self::Winsize(w) => {
                let mut bytes = [0; winsize::STRIDE];
                winsize::WS_ROW.write(&mut bytes, w.ws_row.to_le_bytes());
                winsize::WS_COL.write(&mut bytes, w.ws_col.to_le_bytes());
                winsize::WS_XPIXEL.write(&mut bytes, w.ws_xpixel.to_le_bytes());
                winsize::WS_YPIXEL.write(&mut bytes, w.ws_ypixel.to_le_bytes());
                write(&bytes)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graft_tier0::{
        EBADF, ENOTTY, EPERM, GraftError, GraftExecFault, GraftTier0Runtime, PagePerm,
        ProcessPersona, SEALED_GATEWAY_ADDR, USER_PAGE_SIZE, UserAddressSpace,
    };
    use fos_frame_sync::AllocBudget;

    #[test]
    fn fos_pi9y_the_line_follows_the_open_file_through_dup_fork_and_reuse() -> Result<(), GraftError>
    {
        for (isa, initial) in [
            (TargetIsa::X86_64, linux_abi::x86_64::CONSOLE_TERMIOS),
            (TargetIsa::Aarch64, linux_abi::aarch64::CONSOLE_TERMIOS),
        ] {
            let mut budget = AllocBudget::unlimited();
            let mut rt = GraftTier0Runtime::new();
            let parent = rt.spawn_process(0, isa, ProcessPersona::PureLinux, 1, &mut budget)?;
            let line = Console::serial(isa);
            let first = rt.open_console_tty(parent, 25, 132, line.c_lflag, &mut budget)?;
            let alias = rt.dup_fd(parent, first, &mut budget)?;
            let child = rt.sys_fork(parent, &mut budget)?;
            rt.sys_close(parent, first)?;
            assert_eq!(
                rt.sys_console_ioctl(parent, first, IOCTL_TCGETS),
                Err(GraftError::Errno(EBADF))
            );
            let (file, _) = rt.open_regular_file(parent, &mut budget)?;
            assert_eq!(file, first);
            for request in [IOCTL_TCGETS, IOCTL_TIOCGWINSZ] {
                assert_eq!(
                    rt.sys_console_ioctl(parent, file, request),
                    Err(GraftError::Errno(ENOTTY))
                );
            }
            for (pid, fd) in [(parent, alias), (child, first), (child, alias)] {
                let settings = rt.sys_console_ioctl(pid, fd, IOCTL_TCGETS | (1 << 40))?;
                settings.with_bytes(isa, |bytes| assert_eq!(bytes, initial));
                let size = rt.sys_console_ioctl(pid, fd, IOCTL_TIOCGWINSZ)?;
                size.with_bytes(isa, |bytes| {
                    assert_eq!(bytes, [25, 0, 132, 0, 0, 0, 0, 0]);
                });
                assert_eq!(
                    rt.sys_console_ioctl(pid, fd, u64::MAX),
                    Err(GraftError::Errno(ENOTTY))
                );
                rt.sys_close(pid, fd)?;
            }
            rt.verify_invariants()?;
        }
        Ok(())
    }

    #[test]
    fn fos_pi9y_changing_one_field_preserves_the_rest_of_the_record() {
        for isa in [TargetIsa::X86_64, TargetIsa::Aarch64] {
            let mut line = Console::serial(isa);
            line.c_lflag ^= 0x8051_2402;
            let mut expected = profile(isa);
            let start = kernel_termios::C_LFLAG_OFFSET;
            expected[start..start + size_of::<u32>()].copy_from_slice(&line.c_lflag.to_le_bytes());
            line.read(IOCTL_TCGETS)
                .expect("settings")
                .with_bytes(isa, |bytes| assert_eq!(bytes, expected));
            let pixels = ConsoleIoctlReply::Winsize(ConsoleWinsize {
                ws_row: 0x1213,
                ws_col: 0x2628,
                ws_xpixel: 0x3a3d,
                ws_ypixel: 0x4e52,
            });
            pixels.with_bytes(isa, |bytes| {
                assert_eq!(bytes, [0x13, 0x12, 0x28, 0x26, 0x3d, 0x3a, 0x52, 0x4e]);
            });
        }
    }

    #[test]
    fn fos_pi9y_writes_only_the_terminal_record_to_user_pages() -> Result<(), GraftExecFault> {
        let mut budget = AllocBudget::unlimited();
        let start = USER_PAGE_SIZE;
        let edge = start + USER_PAGE_SIZE;
        let mapping = |write| PagePerm {
            read: true,
            write,
            exec: false,
        };
        for (isa, initial) in [
            (TargetIsa::X86_64, linux_abi::x86_64::CONSOLE_TERMIOS),
            (TargetIsa::Aarch64, linux_abi::aarch64::CONSOLE_TERMIOS),
        ] {
            let console = Console::serial(isa);
            for (request, expected) in [
                (IOCTL_TCGETS, initial.as_slice()),
                (IOCTL_TIOCGWINSZ, &[0; winsize::STRIDE]),
            ] {
                let reply = console.read(request).expect("test console read");
                for second in [None, Some(false), Some(true)] {
                    let mut memory = UserAddressSpace::new();
                    memory.map_page(start, mapping(true), &mut budget)?;
                    if let Some(write) = second {
                        memory.map_page(edge, mapping(write), &mut budget)?;
                    }
                    for left in 0..=expected.len() + 1 {
                        let at = edge - left as u64;
                        let room = if left == 0 {
                            USER_PAGE_SIZE as usize
                        } else {
                            left
                        };
                        let before = [0x5a; 64];
                        memory.write_bytes(edge - 64, &before)?;
                        if second == Some(true) {
                            memory.write_bytes(edge, &before)?;
                        }
                        let result = reply.copy_to(isa, room, |bytes| {
                            match memory.check_writable(at, bytes.len()) {
                                Ok(()) => {
                                    memory.write_bytes(at, bytes)?;
                                    Ok(Ok(()))
                                }
                                Err(
                                    GraftExecFault::WriteProtected { .. }
                                    | GraftExecFault::Unmapped { .. },
                                ) => Ok(Err(-EFAULT)),
                                Err(other) => Err(other),
                            }
                        })?;
                        let fault = second != Some(true) && left < expected.len();
                        assert_eq!(result, if fault { -EFAULT } else { 0 });
                        let mut got = [0; 128];
                        memory.read_bytes(edge - 64, &mut got[..64])?;
                        if second.is_some() {
                            memory.read_bytes(edge, &mut got[64..])?;
                        }
                        let mut want = [0; 128];
                        want[..64].fill(0x5a);
                        if second == Some(true) {
                            want[64..].fill(0x5a);
                        }
                        let written = if !fault {
                            expected.len()
                        } else if isa == TargetIsa::Aarch64 {
                            (1..=left)
                                .rfind(|&n| n == 1 || n.is_multiple_of(size_of::<u64>()))
                                .unwrap_or(0)
                        } else {
                            left
                        };
                        want[64 - left..64 - left + written].copy_from_slice(&expected[..written]);
                        assert_eq!(got, want, "{isa:?} {request} {left} {second:?}");
                    }
                }
            }
        }
        Ok(())
    }

    #[test]
    fn fos_pi9y_reading_a_console_never_admits_a_linux_process_to_the_gateway()
    -> Result<(), GraftError> {
        for isa in [TargetIsa::X86_64, TargetIsa::Aarch64] {
            let mut budget = AllocBudget::unlimited();
            let mut rt = GraftTier0Runtime::new();
            for persona in [ProcessPersona::PureLinux, ProcessPersona::Hybrid] {
                let pid = rt.spawn_process(0, isa, persona, 7, &mut budget)?;
                let tty =
                    rt.open_console_tty(pid, 0, 0, Console::serial(isa).c_lflag, &mut budget)?;
                let before = rt.process(pid)?;
                rt.sys_console_ioctl(pid, tty, IOCTL_TCGETS)?;
                rt.sys_console_ioctl(pid, tty, IOCTL_TIOCGWINSZ)?;
                let expected = match persona {
                    ProcessPersona::PureLinux => Err(GraftError::Errno(EPERM)),
                    ProcessPersona::Hybrid => Ok(()),
                };
                assert_eq!(rt.enter_native_gateway(pid, SEALED_GATEWAY_ADDR), expected);
                assert_eq!(
                    rt.enter_native_gateway(pid, SEALED_GATEWAY_ADDR + 1),
                    Err(GraftError::GatewayDenied)
                );
                assert_eq!(rt.process(pid)?, before);
                rt.sys_exit(pid, 0)?;
                assert_eq!(
                    rt.enter_native_gateway(pid, SEALED_GATEWAY_ADDR),
                    Err(GraftError::GatewayDenied)
                );
            }
            rt.verify_invariants()?;
        }
        Ok(())
    }
}
