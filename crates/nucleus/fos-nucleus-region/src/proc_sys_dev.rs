//! `GFT.06 G2` (`fos-41s5b`: `fos-8on5`, `fos-0vjs`, `fos-3w5y`, `fos-u9oa`, `fos-3zpg`):
//! Zone-scoped synthetic `/proc`, `/sys`, and `/dev` views — binding synthetic nodes
//! to `(zone_id, pid, pid_generation, exec_incarnation)`, invalidating `/proc/<pid>/mem`
//! and descriptor views across `exec`, refusing cross-zone `/proc` generator transfers
//! and foreign enumeration, and resolving `/proc/self/fd/<n>` magic links strictly by
//! original kernel object identity while enforcing `RESOLVE_NO_MAGICLINKS` (`plan §15`).
//!
//! Strictly `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external crates.
#![forbid(unsafe_code)]

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcNodeKind {
    Status,
    Statm,
    Cmdline,
    Mem,
    Maps,
    FdMagicLink(u32),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcHandle {
    pub zone_id: u64,
    pub pid: u64,
    pub pid_generation: u64,
    pub exec_incarnation: u64,
    pub kind: ProcNodeKind,
    pub bound_object_id: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcGeneratorCap {
    pub owner_zone_id: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KernelFileObject {
    pub object_id: u64,
    pub original_path: String,
    pub unlinked: bool,
    pub contents: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct ZoneProcessRecord {
    pub zone_id: u64,
    pub pid: u64,
    pub pid_generation: u64,
    pub exec_incarnation: u64,
    pub exe_name: String,
    pub maps_summary: String,
    pub alive: bool,
    /// Open FD table mapping fd number -> immutable kernel `object_id` (`fos-u9oa`).
    pub fds: BTreeMap<u32, u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProcError {
    ProcessNotFound { zone_id: u64, pid: u64 },
    StalePidGeneration {
        pid: u64,
        handle_generation: u64,
        live_generation: u64,
    },
    StaleExecIncarnation {
        pid: u64,
        handle_incarnation: u64,
        live_incarnation: u64,
    },
    CrossZoneProcTransferForbidden {
        owner_zone: u64,
        target_zone: u64,
    },
    MagicLinkBlockedEloop,
    BadFd(u32),
    ObjectMissing(u64),
}

/// Zone-scoped synthetic `/proc`, `/sys`, `/dev` filesystem engine (`GFT.06 G2`).
#[derive(Clone, Debug, Default)]
pub struct SyntheticProcFs {
    /// Keyed by `(zone_id, pid)` -> current process slot (supports recycling same numeric PID!).
    procs: BTreeMap<(u64, u64), ZoneProcessRecord>,
    /// Last generation assigned per `(zone_id, pid)` so PID recycling ALWAYS increments generation!
    last_pid_generation: BTreeMap<(u64, u64), u64>,
    /// Authoritative path directory per zone mapping pathname -> `object_id`.
    path_table: BTreeMap<(u64, String), u64>,
    /// Authoritative kernel file objects keyed by `object_id` (survives unlink while FD open!).
    objects: BTreeMap<u64, KernelFileObject>,
    next_object_id: u64,
}

impl SyntheticProcFs {
    pub fn new() -> Self {
        Self::default()
    }

    /// Spawn a process at `(zone_id, pid)`, monotonically bumping `pid_generation` if `pid`
    /// was previously used and exited (`fos-8on5`).
    pub fn spawn_process(&mut self, zone_id: u64, pid: u64, exe_name: &str) -> u64 {
        let next_gen = self
            .last_pid_generation
            .get(&(zone_id, pid))
            .copied()
            .unwrap_or(0)
            .saturating_add(1);
        self.last_pid_generation.insert((zone_id, pid), next_gen);
        self.procs.insert(
            (zone_id, pid),
            ZoneProcessRecord {
                zone_id,
                pid,
                pid_generation: next_gen,
                exec_incarnation: 1,
                exe_name: exe_name.to_string(),
                maps_summary: alloc::format!("0x400000-0x401000 r-xp {exe_name}"),
                alive: true,
                fds: BTreeMap::new(),
            },
        );
        next_gen
    }

    pub fn exit_process(&mut self, zone_id: u64, pid: u64) -> bool {
        if let Some(p) = self.procs.get_mut(&(zone_id, pid)) {
            p.alive = false;
            true
        } else {
            false
        }
    }

    /// Replace process image (`exec`, `fos-0vjs`): bumps `exec_incarnation` so pre-exec
    /// `/proc/<pid>/mem` and `/proc/<pid>/maps` handles fail closed!
    pub fn exec_replace(
        &mut self,
        zone_id: u64,
        pid: u64,
        new_exe: &str,
    ) -> Result<u64, ProcError> {
        let p = self
            .procs
            .get_mut(&(zone_id, pid))
            .filter(|p| p.alive)
            .ok_or(ProcError::ProcessNotFound { zone_id, pid })?;
        p.exec_incarnation = p.exec_incarnation.saturating_add(1);
        p.exe_name = new_exe.to_string();
        p.maps_summary = alloc::format!("0x500000-0x502000 r-xp {new_exe}");
        Ok(p.exec_incarnation)
    }

    /// Enumerate live PIDs visible in `zone_id` — strictly excludes foreign zones (`fos-3w5y`).
    pub fn enumerate_pids(&self, zone_id: u64) -> Vec<u64> {
        self.procs
            .values()
            .filter(|p| p.zone_id == zone_id && p.alive)
            .map(|p| p.pid)
            .collect()
    }

    /// Attempt to transfer a live `/proc` generator capability into another zone (`fos-3w5y`).
    /// Cross-zone transfer MUST ALWAYS fail closed!
    pub fn transfer_proc_generator(
        &self,
        cap: &ProcGeneratorCap,
        target_zone_id: u64,
    ) -> Result<ProcGeneratorCap, ProcError> {
        if cap.owner_zone_id != target_zone_id {
            return Err(ProcError::CrossZoneProcTransferForbidden {
                owner_zone: cap.owner_zone_id,
                target_zone: target_zone_id,
            });
        }
        Ok(cap.clone())
    }

    /// Open a synthetic `/proc/<pid>/<kind>` node bound to exact `(pid_generation, exec_incarnation)`.
    pub fn open_proc_node(
        &self,
        zone_id: u64,
        pid: u64,
        kind: ProcNodeKind,
    ) -> Result<ProcHandle, ProcError> {
        let p = self
            .procs
            .get(&(zone_id, pid))
            .filter(|p| p.alive)
            .ok_or(ProcError::ProcessNotFound { zone_id, pid })?;
        let bound_object_id = match kind {
            ProcNodeKind::FdMagicLink(fd) => Some(*p.fds.get(&fd).ok_or(ProcError::BadFd(fd))?),
            _ => None,
        };
        Ok(ProcHandle {
            zone_id,
            pid,
            pid_generation: p.pid_generation,
            exec_incarnation: p.exec_incarnation,
            kind,
            bound_object_id,
        })
    }

    /// Read a synthetic `/proc` node handle, validating BOTH `pid_generation` (`fos-8on5`)
    /// AND `exec_incarnation` (`fos-0vjs`)!
    pub fn read_proc_node(&self, handle: &ProcHandle) -> Result<String, ProcError> {
        let p = self
            .procs
            .get(&(handle.zone_id, handle.pid))
            .ok_or(ProcError::ProcessNotFound {
                zone_id: handle.zone_id,
                pid: handle.pid,
            })?;
        if !p.alive || p.pid_generation != handle.pid_generation {
            return Err(ProcError::StalePidGeneration {
                pid: handle.pid,
                handle_generation: handle.pid_generation,
                live_generation: p.pid_generation,
            });
        }
        if matches!(handle.kind, ProcNodeKind::Mem | ProcNodeKind::Maps | ProcNodeKind::FdMagicLink(_))
            && p.exec_incarnation != handle.exec_incarnation
        {
            return Err(ProcError::StaleExecIncarnation {
                pid: handle.pid,
                handle_incarnation: handle.exec_incarnation,
                live_incarnation: p.exec_incarnation,
            });
        }
        match handle.kind {
            ProcNodeKind::Status => Ok(alloc::format!(
                "Name:\t{}\nPid:\t{}\nZone:\t{}\n",
                p.exe_name,
                p.pid,
                p.zone_id
            )),
            ProcNodeKind::Statm => Ok(String::from("128 64 16 4 0 32 0\n")),
            ProcNodeKind::Cmdline => Ok(p.exe_name.clone()),
            ProcNodeKind::Mem => Ok(alloc::format!("mem:{}:inc={}", p.exe_name, p.exec_incarnation)),
            ProcNodeKind::Maps => Ok(p.maps_summary.clone()),
            ProcNodeKind::FdMagicLink(fd) => {
                let live_oid = *p.fds.get(&fd).ok_or(ProcError::BadFd(fd))?;
                if handle.bound_object_id.is_some_and(|bound| bound != live_oid) {
                    return Err(ProcError::BadFd(fd));
                }
                let obj = self
                    .objects
                    .get(&live_oid)
                    .ok_or(ProcError::ObjectMissing(live_oid))?;
                Ok(if obj.unlinked {
                    alloc::format!("{} (deleted)", obj.original_path)
                } else {
                    obj.original_path.clone()
                })
            }
        }
    }

    pub fn create_file(&mut self, zone_id: u64, path: &str, contents: &[u8]) -> u64 {
        self.next_object_id = self.next_object_id.saturating_add(1);
        let oid = self.next_object_id;
        self.objects.insert(
            oid,
            KernelFileObject {
                object_id: oid,
                original_path: path.to_string(),
                unlinked: false,
                contents: contents.to_vec(),
            },
        );
        if let Some(prev_oid) = self.path_table.insert((zone_id, path.to_string()), oid)
            && let Some(prev_obj) = self.objects.get_mut(&prev_oid)
        {
            prev_obj.unlinked = true;
        }
        oid
    }

    pub fn open_fd_for_path(
        &mut self,
        zone_id: u64,
        pid: u64,
        fd: u32,
        path: &str,
    ) -> Result<u64, ProcError> {
        let oid = *self
            .path_table
            .get(&(zone_id, path.to_string()))
            .ok_or(ProcError::ObjectMissing(0))?;
        let p = self
            .procs
            .get_mut(&(zone_id, pid))
            .filter(|p| p.alive)
            .ok_or(ProcError::ProcessNotFound { zone_id, pid })?;
        p.fds.insert(fd, oid);
        Ok(oid)
    }

    pub fn unlink_path(&mut self, zone_id: u64, path: &str) -> bool {
        if let Some(oid) = self.path_table.remove(&(zone_id, path.to_string())) {
            if let Some(obj) = self.objects.get_mut(&oid) {
                obj.unlinked = true;
            }
            true
        } else {
            false
        }
    }

    /// Resolve `/proc/<pid>/fd/<fd>` magic link strictly by ORIGINAL kernel object identity
    /// (NEVER by re-looking up the pathname, even if unlinked and recreated!) AND enforce
    /// `resolve_no_magiclinks` (`RESOLVE_NO_MAGICLINKS` -> `ELOOP`) (`fos-u9oa`).
    pub fn resolve_fd_magic_link(
        &self,
        handle: &ProcHandle,
        resolve_no_magiclinks: bool,
    ) -> Result<&KernelFileObject, ProcError> {
        if resolve_no_magiclinks {
            return Err(ProcError::MagicLinkBlockedEloop);
        }
        let ProcNodeKind::FdMagicLink(fd) = handle.kind else {
            return Err(ProcError::BadFd(0));
        };
        let p = self
            .procs
            .get(&(handle.zone_id, handle.pid))
            .ok_or(ProcError::ProcessNotFound {
                zone_id: handle.zone_id,
                pid: handle.pid,
            })?;
        if !p.alive || p.pid_generation != handle.pid_generation {
            return Err(ProcError::StalePidGeneration {
                pid: handle.pid,
                handle_generation: handle.pid_generation,
                live_generation: p.pid_generation,
            });
        }
        if p.exec_incarnation != handle.exec_incarnation {
            return Err(ProcError::StaleExecIncarnation {
                pid: handle.pid,
                handle_incarnation: handle.exec_incarnation,
                live_incarnation: p.exec_incarnation,
            });
        }
        let oid = *p.fds.get(&fd).ok_or(ProcError::BadFd(fd))?;
        if handle.bound_object_id.is_some_and(|bound| bound != oid) {
            return Err(ProcError::BadFd(fd));
        }
        self.objects
            .get(&oid)
            .ok_or(ProcError::ObjectMissing(oid))
    }
}
