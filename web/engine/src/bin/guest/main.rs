//! The FrankenOS kernel, booted in a browser tab.
//!
//! `fos_boot` is the kernel that boots under QEMU, compiled here without a change, with its loader and
//! its address spaces. Below it this program puts what a tab does not have: an Arm64 processor
//! ([`cpu`], [`simd`]), memory with page tables ([`memory`]), the layer that runs a program on them
//! ([`frame`]) and virtio devices ([`devices`]). The kernel opens the disk, checks the program's
//! SHA-256 against its pin, loads it and answers its Linux system calls.
//!
//! Standard input is one header line, `FOS <pin> <release> <files> <disk>`, those four parts at those
//! lengths in bytes, and from then on whatever is typed at the console. Each of the files is a line
//! `<path> <length>` and then its contents; the kernel writes them to its volume before the program
//! starts. Standard output is the console. Standard error is the trace ([`trace`]).
mod cpu;
mod devices;
mod frame;
mod memory;
mod simd;
mod trace;

use devices::{Kind, Virtio};
use fos_boot::nucleus::{
    DatagramSockets, DatedChange, EXT4_MAX_FILE_BYTES, Ext4Change, LoadedIo, LoadedProgram,
    NET_POLLS, NativeLoadedIo, ProgramPin, ProgramSource, TargetIsa, UserProgram, VolumeChange,
    read_boot_disk_context, resolve_boot_gateway, run_programs,
};
use fos_frame_api::trap::{UserStep, UserStop};
use fos_nucleus_region::vfs::FileTimes;
use std::hash::{BuildHasher, RandomState};
use std::io::BufRead;

type Reason = &'static str;

/// Puts files on the volume through the kernel's own ext4 driver.
fn install(io: &mut NativeLoadedIo<'_, '_, '_, '_>, mut files: &[u8]) -> Result<(), Reason> {
    // The machine is not on yet, so its clock is at zero.
    let times = FileTimes::default();
    while !files.is_empty() {
        let mut line = String::new();
        files.read_line(&mut line).map_err(|_| "bad file name")?;
        let (path, len) = line.trim_end().split_once(' ').ok_or("bad file list")?;
        let len = len.parse().map_err(|_| "bad file length")?;
        let (data, rest) = files.split_at_checked(len).ok_or("bad file length")?;
        if let Some((dir, _)) = path.rsplit_once('/')
            && io.ext4_stat(dir).is_err()
        {
            let (name, mode) = (dir, 0o755);
            let change = VolumeChange::MakeDir { name, mode };
            io.change_without_leave(DatedChange { change, times })?;
        }
        // A file is written whole up to a limit, and grown in place from there.
        let (head, more) = data.split_at(data.len().min(EXT4_MAX_FILE_BYTES));
        let change = VolumeChange::Whole {
            name: path,
            mode: 0o644,
            data: head,
        };
        io.change_without_leave(DatedChange { change, times })?;
        let ino = io.ext4_open_file(path)?.ino;
        let mut offset = head.len();
        for data in more.chunks(EXT4_MAX_FILE_BYTES) {
            let change = Ext4Change::Write {
                offset: u32::try_from(offset).map_err(|_| "file too large")?,
                data,
            };
            let name = path;
            let change = VolumeChange::File { name, ino, change };
            io.change_without_leave(DatedChange { change, times })?;
            offset += data.len();
        }
        files = rest;
    }
    Ok(())
}

/// The kernel's own first program, a fixed self-check that stops at known addresses. It has no
/// instructions of its own to run, so its stops are given here as Frame reports them.
fn self_check(step: UserStep) -> Result<UserStop, Reason> {
    let gateway = 0x4100_1000;
    let instruction = match step {
        UserStep::Isolation => 0x4100_0000,
        UserStep::Start { .. } => gateway + 160,
        UserStep::AfterYield { .. } => gateway + 32,
        UserStep::AfterDuplicate { .. } => gateway + 48,
        UserStep::AfterReplace { .. }
        | UserStep::AfterStaleCopy { .. }
        | UserStep::AfterDuplicateClose { .. }
        | UserStep::AfterClose { .. } => gateway + 16,
        UserStep::AfterBadHandle => gateway + 144,
        UserStep::BootFile => return Err("no file"),
    };
    let handle = match step {
        UserStep::AfterDuplicate { .. } | UserStep::AfterReplace { .. } => 1 << 32 | 1,
        UserStep::AfterStaleCopy { .. } => 2 << 32 | 1,
        _ => 1 << 32,
    };
    Ok(UserStop {
        root: 0x4300_0000,
        gateway,
        instruction,
        handle: step.handle_operand(handle),
        mask: u64::from(matches!(step, UserStep::AfterYield { .. })),
    })
}

/// What to boot: the pinned program, the release file that carries the policy, and extra files.
struct Setup {
    pin: Vec<u8>,
    release: Vec<u8>,
    files: Vec<u8>,
}

/// One boot, from the disk's first sector to the program's exit.
fn boot(disk: &mut Virtio, console: &mut Virtio, setup: &Setup) -> Result<(), Reason> {
    let pin = ProgramPin::parse(setup.pin.clone()).ok_or("the pin is malformed")?;
    let context = read_boot_disk_context(disk, NET_POLLS, None)?;
    trace::text("disk", &format!("{} sectors", context.capacity));
    let mut network = Virtio::network();
    let arp = resolve_boot_gateway(&mut network, NET_POLLS)?;
    let mut io = NativeLoadedIo {
        os_release: Some(&setup.release),
        slot: None,
        console: Some(console),
        net: Some((&mut network, arp)),
        disk: Some(disk),
        data_partition: context.data_partition,
        trial_commit: None,
        next_ephemeral_port: 49_200,
        datagrams: DatagramSockets::default(),
    };
    install(&mut io, &setup.files)?;
    let mut frame = frame::Frame::new()?;
    let pages = frame.free();
    let (mut turns, mut marker) = ([0; 2], String::new());
    let seed = std::array::from_fn(|i| RandomState::new().hash_one(i) as u8);
    let result = run_programs(
        pages,
        &mut |id| {
            let turn: &mut u64 = turns.get_mut(id).ok_or("no such thread")?;
            *turn += 1;
            Ok(*turn)
        },
        &mut marker,
        None,
        Some(UserProgram {
            enter: &mut self_check,
            handoff: None,
        }),
        Some(LoadedProgram {
            enter: &mut |step| frame.step(step),
            window: frame::WINDOW,
            source: ProgramSource::Volume(&pin),
            isa: TargetIsa::Aarch64,
            restart: None,
            refused: None,
            linux_personality: true,
            services: Some(&mut io),
            boot_entropy: Some(&mut Some(seed)),
            pair: None,
        }),
    );
    for line in marker.lines() {
        trace::text("kernel", line);
    }
    trace::rest();
    result
}

/// The setup and the disk image, from the head of standard input.
fn read_setup(input: &mut impl BufRead) -> Result<(Setup, Vec<u8>), Reason> {
    let mut header = String::new();
    input.read_line(&mut header).map_err(|_| "no header")?;
    let header = header.trim_end().strip_prefix("FOS ").ok_or("bad header")?;
    let mut lengths = header.split(' ');
    let mut part = || {
        let len = lengths
            .next()
            .and_then(|n| n.parse().ok())
            .ok_or("bad header")?;
        let mut bytes = vec![0; len];
        input.read_exact(&mut bytes).map_err(|_| "short input")?;
        Ok(bytes)
    };
    let setup = Setup {
        pin: part()?,
        release: part()?,
        files: part()?,
    };
    let disk = part()?;
    if lengths.next().is_some() {
        return Err("bad header");
    }
    Ok((setup, disk))
}

fn main() {
    let (mut setup, image) = match read_setup(&mut std::io::stdin().lock()) {
        Ok(read) => read,
        Err(reason) => return trace::text("stop", reason),
    };
    let (mut disk, mut console) = (Virtio::disk(image), Virtio::console());
    loop {
        match boot(&mut disk, &mut console, &setup) {
            Ok(()) => trace::text("exit", ""),
            Err(reason) => return trace::text("stop", reason),
        }
        // The console program ends with this line when it wants the machine started again.
        if !matches!(&console.kind, Kind::Console(last) if last.contains("reboot jobs=")) {
            return;
        }
        // The next boot finds them on the disk.
        setup.files.clear();
    }
}
