//! Pathname AF_UNIX streams (`fos-8sgz`). Names go through the same walk,
//! volume, Warden and Landlock as the zone's other names. Only a live
//! socket in this zone can answer the inode that a walk finds.

use super::*;
use local::{Caller, ConnectWait, Name, Pending, Socket, Wake};

impl LinuxProcState {
    /// A listener can wake a caller before it gets another turn. Remember
    /// that event on the wait, independent of later changes to the file.
    pub(super) fn wake_connects(&mut self, file: usize, wake: Wake) {
        let parked = self.parked.iter_mut().map(|p| &mut p.wake);
        let others = self.siblings.iter_mut().map(|s| &mut s.wake);
        let waiting = parked.chain(others).filter_map(|call| match call {
            LinuxWake::Files(_, wait) => wait.connects.as_mut(),
            _ => None,
        });
        wake.notify(file, waiting);
    }

    /// Each pipe keeps its reader's name until both ends close. A message
    /// pair has no names and may already have given up its writing end.
    pub(super) fn local_name(&self, file: usize, peer: bool) -> Result<Name, i64> {
        match self.fds.get(file).and_then(Option::as_ref) {
            Some(LinuxFd::Local(open)) if !peer => Ok(open.name()),
            Some(LinuxFd::Local(_)) => Err(-LINUX_ENOTCONN),
            Some(&LinuxFd::UnixSocket {
                rx_pipe,
                tx_pipe,
                loopback: None,
                ..
            }) => {
                let pipe = |index: usize| self.pipes.get(index).and_then(Option::as_ref);
                let own = pipe(rx_pipe).ok_or(-LINUX_EIO)?;
                if peer && !own.messages {
                    return Ok(pipe(tx_pipe).ok_or(-LINUX_EIO)?.name);
                }
                Ok(own.name)
            }
            _ => Err(-LINUX_ENOTSOCK),
        }
    }

    /// Only losing the last hard link ends a binding. Remember the inode
    /// while the name still resolves. The volume can reuse it immediately
    /// afterwards, including on an interrupted attempt to make another node.
    pub(super) fn losing_local<I: LoadedIo>(
        &self,
        svc: &mut I,
        change: &Change<'_, HeldDir, Sought>,
        rel: &str,
    ) -> Result<Option<u32>, i64> {
        let loses = matches!(
            change,
            Change::Remove { is_dir: false, .. }
                | Change::Rename {
                    over: Some(false),
                    ..
                }
        );
        let local = |fd: &Option<LinuxFd>| matches!(fd, Some(LinuxFd::Local(_)));
        if !loses || !self.fds.iter().any(local) {
            return Ok(None);
        }
        let stat = svc.ext4_stat(rel).map_err(linux_map_ext4_err)?;
        Ok((is_socket(&stat) && stat.nlink == 1).then_some(stat.ino))
    }

    /// This does not discard any clients that the listener can still accept.
    pub(super) fn detach_local(&mut self, inode: u32) {
        for open in self.fds.iter_mut().flatten() {
            if let LinuxFd::Local(open) = open {
                open.detach(inode);
            }
        }
    }

    /// A call on a full queue needs space on the listener. Readiness
    /// for accept says that a caller is waiting, even on a full queue.
    pub(super) fn join_local(
        &mut self,
        file: usize,
        inode: u32,
        budget: &mut AllocBudget,
    ) -> Result<(), i64> {
        let caller = match &self.fds[file] {
            Some(LinuxFd::Local(open)) if open.listens() => Caller::Listening,
            Some(LinuxFd::Local(_)) => Caller::Free,
            Some(LinuxFd::UnixSocket { .. }) => Caller::Connected,
            _ => return Err(-LINUX_ENOTSOCK),
        };
        let server = self.fds.iter().enumerate().find_map(|(at, open)| {
            let Some(LinuxFd::Local(open)) = open else {
                return None;
            };
            open.bound_to(inode).then_some((at, open))
        });
        let (at, server) = server.ok_or(-LINUX_ECONNREFUSED)?;
        if let Err(errno) = server.allows(caller) {
            if errno == -LINUX_EAGAIN && self.may_wait && self.nonblock >> file & 1 == 0 {
                return Err(self.must_wait(LinuxWait {
                    connects: Some(ConnectWait::On(at)),
                    ..LinuxWait::default()
                }));
            }
            return Err(errno);
        }

        let Some(LinuxFd::Local(open)) = &self.fds[file] else {
            return Err(-LINUX_EISCONN);
        };
        let (client, remote) = open.connection()?;
        let mut towards = LinuxPipe::stream(remote);
        let mut back = LinuxPipe::stream(client);
        towards.name = server.name();
        back.name = open.name();
        let mut free = (0..BOOT_MAX_PIPES).filter(|&pipe| self.pipes[pipe].is_none());
        let (Some(receive), Some(send)) = (free.next(), free.next()) else {
            return Err(-LINUX_ENFILE);
        };
        let Some(LinuxFd::Local(server)) = &mut self.fds[at] else {
            return Err(-LINUX_ECONNREFUSED);
        };
        // This is the last operation that can fail. An allocation failure
        // leaves the caller, both pipe slots and the queue as they were.
        server.enqueue(Pending { receive, send }, budget)?;
        self.pipes[receive] = Some(towards);
        self.pipes[send] = Some(back);
        self.fds[file] = Some(LinuxFd::UnixSocket {
            rx_pipe: send,
            tx_pipe: receive,
            shutdown_wr: false,
            loopback: None,
        });
        self.sets.news(at as u64, READS);
        self.sets
            .news(file as u64, by_all_names(LINUX_POLLOUT, true));
        Ok(())
    }

    fn take_local(&mut self, file: usize) -> Result<Pending, i64> {
        // EMFILE and ENFILE come before looking at the queue. No descriptor
        // can be allocated by another process in the middle of this call.
        self.free_number(0)?;
        if self.fds.iter().all(Option::is_some) {
            return Err(-LINUX_ENFILE);
        }
        let Some(LinuxFd::Local(open)) = self.fds[file].as_mut() else {
            return Err(-LINUX_EINVAL);
        };
        match open.accept() {
            Ok(end) => {
                self.wake_connects(file, Wake::One);
                Ok(end)
            }
            Err(errno)
                if errno == -LINUX_EAGAIN
                    && self.may_wait
                    && self.nonblock >> file & 1 == 0
                    && open.events() & LINUX_POLLIN == 0 =>
            {
                Err(self.must_wait(LinuxWait::on(file, LINUX_POLLIN)))
            }
            answer => answer,
        }
    }
}

impl<I: LoadedIo> GuestFiles<'_, '_, I> {
    fn local_bind(&mut self, file: usize, name: Name) -> Result<(), i64> {
        let here = LINUX_AT_FDCWD as u32;
        let (end, slash) = walk(self, here, name.path(), false)?;
        let End::Nothing { dir, name: leaf } = end else {
            return Err(-LINUX_EADDRINUSE);
        };
        if slash {
            return Err(-LINUX_ENOENT);
        }
        let at = At {
            dir: &dir,
            name: leaf.as_slice(),
        };
        name_calls::fits(self, at)?;
        self.may_change(&dir)?;
        let path = self.join(&dir, at.name)?;
        let rel = path.on_volume()?.ok_or(-LINUX_EROFS)?;
        if !self.proc.local_name(file, false)?.is_unnamed() {
            return Err(-LINUX_EINVAL);
        }
        let svc = self.services.as_deref_mut().ok_or(-LINUX_EIO)?;
        linux_data_path(self.proc, Some(svc), rel)?;
        linux_ext4_ready(self.proc, svc, true)?;
        linux_landlock_check_path(
            self.proc,
            Some(svc),
            path.text()?,
            LINUX_LANDLOCK_ACCESS_FS_MAKE_SOCK,
        )?;
        let mode = 0o777 & !self.proc.task.umask;
        let change = VolumeChange::MakeNode {
            name: rel,
            kind: NewNode::Socket,
            mode,
        };
        let change = change.at(FileTimes::new(loaded_date(self.enter)));
        let degraded = self.proc.audit_degraded;
        let result = change_volume(&mut self.proc.warden, svc, change, degraded, self.budget)?;
        let inode = match result {
            Ok(VolumeResult::Node(inode)) => inode,
            Ok(_) => return Err(-LINUX_EIO),
            Err("eexist") => return Err(-LINUX_EADDRINUSE),
            Err(error) => return Err(linux_path_error(self.proc, Some(svc), error, rel)),
        };
        // An unlinked listener can still have queued calls. Its old number
        // now belongs to this node even if recording the bind fails.
        self.proc.detach_local(inode);
        let allow = WITNESS_DECISION_ALLOW;
        linux_witness_record(Some(svc), WITNESS_KIND_EXT4_SOCKET, allow, 0, rel)?;
        match self.proc.fds[file].as_mut() {
            Some(LinuxFd::Local(open)) => open.bind(name, inode),
            Some(LinuxFd::UnixSocket { rx_pipe, .. }) => {
                let rx = self.proc.pipes[*rx_pipe].as_mut().ok_or(-LINUX_EIO)?;
                rx.name = name;
                Ok(())
            }
            _ => Err(-LINUX_EIO),
        }
    }

    fn local_connect(&mut self, file: usize, name: Name) -> Result<(), i64> {
        let here = LINUX_AT_FDCWD as u32;
        let (end, slash) = walk(self, here, name.path(), true)?;
        let there = match end {
            End::Dir(_) => return Err(-LINUX_ECONNREFUSED),
            End::Nothing { .. } => return Err(-LINUX_ENOENT),
            End::Other(_) if slash => return Err(-LINUX_ENOTDIR),
            End::Other(there) => there,
        };
        if there.may & LINUX_W_OK == 0 {
            return Err(-LINUX_EACCES);
        }
        // A socket descriptor under /proc is never a volume binding.
        let node = there.node;
        let volume = node.path.as_ref().map(GuestPath::on_volume).transpose()?;
        if volume.flatten().is_none() || !is_socket(&node.stat) {
            return Err(-LINUX_ECONNREFUSED);
        }
        self.proc.join_local(file, node.stat.ino, self.budget)
    }

    /// A copy fault here closes an accepted connection. In contrast, a
    /// client on a queue abandoned by the listener always sees a reset.
    fn local_accept(
        &mut self,
        file: usize,
        to: (u64, u64),
        flags: u64,
    ) -> Result<i64, &'static str> {
        if flags & !(LINUX_O_CLOEXEC | LINUX_O_NONBLOCK) != 0 {
            return Ok(-LINUX_EINVAL);
        }
        let Pending { receive, send } = match self.proc.take_local(file) {
            Ok(end) => end,
            Err(errno) => return Ok(errno),
        };
        if to.0 != 0 {
            let name = self.proc.pipes[send]
                .as_ref()
                .ok_or("reason=loaded_stream_peer")?
                .name;
            if let Err(errno) = linux_write_local(self.enter, to, name)? {
                self.proc.let_go((receive, send), true, true);
                return Ok(errno);
            }
        }
        let child = LinuxFd::UnixSocket {
            rx_pipe: receive,
            tx_pipe: send,
            shutdown_wr: false,
            loopback: None,
        };
        match self.proc.alloc_fd(child) {
            Ok(number) => {
                self.proc.flag_fd(number, flags);
                Ok(number as i64)
            }
            Err(errno) => {
                self.proc.let_go((receive, send), true, true);
                Ok(errno)
            }
        }
    }

    fn local_gap(&mut self, gap: LinuxGap, what: &str) -> i64 {
        let io = self.services.as_deref_mut();
        linux_gap(self.proc, io, gap, -LINUX_EOPNOTSUPP, what)
    }

    fn local_socket(&mut self, kind: u32, protocol: u32) -> i64 {
        match local::Request::parse(kind).and_then(|request| request.kind(protocol)) {
            Ok(LINUX_SOCK_STREAM) => match self.proc.alloc_fd(LinuxFd::Local(Socket::default())) {
                Ok(number) => {
                    self.proc.flag_fd(number, u64::from(kind));
                    number as i64
                }
                Err(errno) => errno,
            },
            Ok(_) => self.local_gap(LinuxGap::LocalMessage, "unix:message"),
            Err(errno) => errno,
        }
    }

    fn local_path(
        &mut self,
        file: usize,
        (va, len): (u64, u64),
        bind: bool,
    ) -> Result<i64, &'static str> {
        let mut bytes = [0; datagram_calls::LONGEST_ADDRESS];
        let Some(address) = bytes.get_mut(..len as u32 as usize) else {
            return Ok(-LINUX_EINVAL);
        };
        if !address.is_empty()
            && let Err(errno) = linux_read_user(self.enter, va, address)?
        {
            return Ok(errno);
        }
        let name = match Name::decode(address, bind) {
            Ok(Some(name)) => name,
            Ok(None) => return Ok(self.local_gap(LinuxGap::Abstract, "unix:abstract")),
            Err(errno) => return Ok(errno),
        };
        if core::str::from_utf8(name.path()).is_err() {
            return Ok(self.local_gap(LinuxGap::Path, "unix:non-utf8"));
        }
        // Unlike other pathname calls the ABI passes the path in a
        // sockaddr. Apply the same writeback rule before the walk.
        linux_flush_files(self.proc, self.services.as_deref_mut(), self.budget);
        let done = if bind {
            self.local_bind(file, name)
        } else {
            self.local_connect(file, name)
        };
        Ok(done.err().unwrap_or(0))
    }

    /// Only calls on local streams come here. Reads, writes and socket
    /// options share the ordinary socket paths, including signal delivery.
    #[inline(never)]
    pub(super) fn local_call(
        &mut self,
        call: LinuxSyscall,
        [fd, a, b, c, ..]: [u64; 6],
    ) -> Result<Option<i64>, &'static str> {
        use LinuxSyscall::{Accept, Accept4, Bind, Connect, Listen, Shutdown, Socket};
        if call == Socket && fd as u32 == u32::from(LINUX_AF_UNIX) {
            return Ok(Some(self.local_socket(a as u32, b as u32)));
        }
        if !matches!(call, Accept | Accept4 | Bind | Connect | Listen | Shutdown) {
            return Ok(None);
        }
        let Some(file) = self.file(fd as u32) else {
            return Ok(None);
        };
        let open = match &mut self.proc.fds[file] {
            Some(LinuxFd::Local(open)) => Some(open),
            Some(LinuxFd::UnixSocket {
                rx_pipe,
                loopback: None,
                ..
            }) if self.proc.pipes[*rx_pipe]
                .as_ref()
                .is_some_and(|p| !p.messages) =>
            {
                None
            }
            _ => return Ok(None),
        };
        let answer = match call {
            Bind | Connect => self.local_path(file, (a, b), call == Bind)?,
            Accept | Accept4 => {
                let flags = if call == Accept4 { c as u32 as u64 } else { 0 };
                self.local_accept(file, (a, b), flags)?
            }
            Listen => match open {
                Some(open) => match open.listen(a as u32) {
                    Ok(grew) => {
                        if grew {
                            self.proc.wake_connects(file, Wake::All);
                        }
                        0
                    }
                    Err(errno) => errno,
                },
                None => -LINUX_EINVAL,
            },
            Shutdown => {
                let Some(open) = open else {
                    return Ok(None);
                };
                match open.shutdown(a) {
                    Ok(()) => {
                        if open.events() & LINUX_POLLRDHUP != 0 {
                            self.proc.wake_connects(file, Wake::All);
                        }
                        self.proc.sets.news(file as u64, ANY_NEWS);
                        0
                    }
                    Err(errno) => errno,
                }
            }
            _ => return Ok(None),
        };
        Ok(Some(answer))
    }
}
