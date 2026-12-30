//! Host unit tests for `fos-boot` (`BootCfg` parsing and cross-crate linkage).
#![forbid(unsafe_code)]

use fos_frame_aarch64::features::GRANULE_4K;
use fos_frame_x86_64::markers::is_valid_attempt;

#[test]
fn kernel_inspection_stages_bytes_and_rejects_probe() {
    use std::path::Path;
    use std::process::Command;

    // Use the signed G0 bundle's actual header-only kernel as the negative
    // control. Independently lay out an RX page and hash its zero-filled tail.
    let fixtures = r#"
import hashlib, pathlib, struct, sys, check_frm01
arch, directory = sys.argv[1], pathlib.Path(sys.argv[2])
probe = check_frm01.probe_files(arch)["KERNEL  ELF"]
with (directory / "probe").open("xb") as f:
    f.write(probe)
image = bytearray(probe[:64])
struct.pack_into("<Q", image, 24, 232)
struct.pack_into("<H", image, 56, 3)
image += struct.pack("<II6Q", 6, 4, 64, 64, 64, 168, 168, 8)
image += struct.pack("<II6Q", 1, 5, 0, 0, 0, 236, 4096, 4096)
image += struct.pack("<II6Q", 0x6474e551, 6, 0, 0, 0, 0, 0, 16)
image += bytes.fromhex("c3000000" if arch == "x86_64" else "c0035fd6")
with (directory / "kernel").open("xb") as f:
    f.write(image)
print(hashlib.sha256(image.ljust(4096, b"\0")).hexdigest())
"#;
    for arch in ["x86_64", "aarch64"] {
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "inspect-{arch}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&dir).unwrap();
        let result = Command::new("python3")
            .current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../scripts"))
            .args(["-B", "-c", fixtures, arch])
            .arg(&dir)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{:?}",
            String::from_utf8_lossy(&result.stderr)
        );
        let digest = String::from_utf8(result.stdout).unwrap();
        let inspect = |file: &str| {
            Command::new(env!("CARGO_BIN_EXE_fos-boot"))
                .arg("--inspect-kernel")
                .arg(dir.join(file))
                .output()
                .unwrap()
        };
        let refused = inspect("probe");
        assert_eq!(refused.status.code(), Some(1));
        assert!(refused.stdout.is_empty());
        let staged = inspect("kernel");
        assert!(
            staged.status.success(),
            "{:?}",
            String::from_utf8_lossy(&staged.stderr)
        );
        assert_eq!(
            String::from_utf8(staged.stdout).unwrap(),
            format!(
                "{{\"tool\":\"fos-boot\",\"arch\":\"{arch}\",\"entry_offset\":232,\"span\":4096,\"alignment\":4096,\"segments\":1,\"staged_sha256\":\"{}\",\"authenticated\":false,\"executed\":false}}\n",
                digest.trim()
            )
        );
    }
}

#[test]
fn fos_boot_links_both_frame_arch_crates_safely() {
    assert_eq!(GRANULE_4K, 4096);
    assert!(is_valid_attempt("frm02-clean-1"));
    assert!(is_valid_attempt("frm03-acpi-1"));
}

#[test]
fn only_successful_exit_can_supply_frames() {
    use fos_boot::memory_map::{BootRam, Exit, exit_with_map, free_frames_into};
    use fos_frame_mm::BootFrames;

    let free_frames = |map: &[u8], live: &[core::ops::Range<u64>]| {
        let pool = Box::new(BootFrames::empty());
        free_frames_into(&pool, map, 48, BootRam::X86, live).map(|()| pool)
    };

    let mut bytes = [0u8; 96];
    for (status, expected) in [(Exit::StaleKey, 8), (Exit::Failed, 1)] {
        let mut attempts = 0;
        assert!(
            exit_with_map(
                &mut bytes,
                |_| Some((96, 48, 4)),
                |_| {
                    attempts += 1;
                    match status {
                        Exit::StaleKey => Exit::StaleKey,
                        _ => Exit::Failed,
                    }
                }
            )
            .is_none()
        );
        assert_eq!(attempts, expected);
    }
    for (len, stride) in [(97, 48), (96, 0), (0, 40), (95, 48), (96, 32), (82, 41)] {
        assert!(exit_with_map(&mut bytes, |_| Some((len, stride, 4)), |_| panic!()).is_none());
    }
    let row = |start: u64, pages: u64, attr: u64| {
        let mut r = [0u8; 48];
        r[0] = 7;
        r[8..16].copy_from_slice(&start.to_le_bytes());
        r[24..32].copy_from_slice(&pages.to_le_bytes());
        r[32..40].copy_from_slice(&attr.to_le_bytes());
        r[40..].fill(0xff);
        r
    };
    for bad in [
        row(0, 0, 8),
        row(1, 500, 8),
        row(0, u64::MAX, 8),
        row(u64::MAX - 4095, 2, 8),
        row(0, 256, 8),
        row(0, 257, 8 | (1 << 63)),
    ] {
        assert!(free_frames(&bad, &[]).is_err());
    }
    let end = 257 * 4096;
    let map = row(0, 257, 8);
    for live in [end - 1..end + 1, end - 1..end, end..end] {
        assert!(free_frames(&map, &[live]).is_err());
    }
    let pool = free_frames(&map, &[end..end + 1, end + 2..end + 3]).unwrap();
    assert_eq!(pool.census_twice(), Ok(1));
    assert_eq!(pool.allocate().unwrap().address(), 1 << 20);

    // Memory 1..24 MiB, with 8..9 MiB as given: the pool takes every frame but
    // those, unless they are free too. A program linked at 4 MiB has a root of
    // its own, so nothing is set aside there (`fos-gmu0o.3.3`).
    let typed = |kind: u32, start: u64, pages: u64, attr: u64| {
        let mut r = row(start, pages, attr);
        r[0..4].copy_from_slice(&kind.to_le_bytes());
        r
    };
    let mib = 1u64 << 20;
    let runtime = 8 | 1 << 63;
    for (middle, live, census) in [
        (Some((7, 8)), None, 5888),
        (Some((10, 8)), None, 5632),
        (Some((4, 8)), None, 5632),
        (Some((0, 0)), None, 5632),
        (Some((8, 0)), None, 5632),
        (Some((4, 8)), Some(8 * mib..8 * mib + 4096), 5632),
        (Some((2, 8)), None, 5632),
        (Some((1, 8)), None, 5632),
        (Some((6, runtime)), None, 5632),
        (Some((4, runtime)), None, 5632),
        (Some((9, 8)), None, 5632),
        (Some((11, 1)), None, 5632),
        (None, None, 5632),
    ] {
        let mut map = Vec::new();
        map.extend_from_slice(&typed(7, 0, 8 * 256, 8));
        if let Some((kind, attr)) = middle {
            map.extend_from_slice(&typed(kind, 8 * mib, 256, attr));
        }
        map.extend_from_slice(&typed(7, 9 * mib, 15 * 256, 8));
        let live: Vec<_> = live.into_iter().collect();
        let pool = free_frames(&map, &live).unwrap();
        assert_eq!(pool.census_twice(), Ok(census), "{middle:?} {live:?}");
    }

    // OQ-60 memory map summary accurately counts usable vs attr-flagged conventional RAM and RSDP type.
    let mut mixed = Vec::new();
    mixed.extend_from_slice(&row(0, 257, 8));
    mixed.extend_from_slice(&row(2 << 20, 64, 0x400f)); // EfiConventionalMemory with EFI_MEMORY_XP
    let mut acpi_row = row(0x9_0000, 4, 8);
    acpi_row[0..4].copy_from_slice(&9u32.to_le_bytes()); // EfiACPIReclaimMemory
    mixed.extend_from_slice(&acpi_row);
    let summary = fos_boot::memory_map::summarize_map(&mixed, 48, 0x9_0020).unwrap();
    assert_eq!(summary.descs, 3);
    assert_eq!(summary.stride, 48);
    assert_eq!(summary.conv, 2);
    assert_eq!(summary.usable, 1);
    assert_eq!(summary.conv_attr_or, 0x400f);
    assert_eq!(summary.low_usable_pages, 1);
    assert_eq!(summary.max_conv_end, (2 << 20) + 64 * 4096);
    assert_eq!(summary.rsdp_type, Some(9));
    assert!(fos_boot::memory_map::summarize_map(&mixed[..47], 48, 0).is_none());
}

/// The size of an image decides whether the loader goes on with it, at every address alike.
#[test]
fn fos_a5lit_an_image_is_refused_for_its_size_and_not_for_its_place() {
    use fos_boot::memory_map::{BootRam, loaded_span};

    let invalid = Err("reason=invalid_image_span");
    for (ram, most, ram_start) in [
        (BootRam::X86, 8 << 20, 0x0600_0000),
        (BootRam::ArmVirt, 8 << 20, 0x4400_0000),
    ] {
        for base in (0..512).map(|page| ram_start + page * 4096) {
            for bytes in [4096, most - 1, most] {
                assert_eq!(loaded_span(ram, base, bytes), Ok(base..base + bytes));
            }
            for bytes in [most + 1, most + 4096, u64::MAX] {
                let refused = loaded_span(ram, base, bytes);
                assert_eq!(refused, Err("reason=image_too_large"), "{base:#x} {bytes}");
            }
            assert_eq!(loaded_span(ram, base, 4095), invalid);
            assert_eq!(loaded_span(ram, base + 1, 4096), invalid);
        }
        assert_eq!(loaded_span(ram, 0, 4096), invalid);
        assert_eq!(loaded_span(ram, 0u64.wrapping_sub(4096), 4096), invalid);
    }
}

/// What a loan recorded of the boot volume: first block, blocks, first block's bytes.
type VolumeRead = Result<(u64, u64, [u8; 512], Option<u64>), &'static str>;

/// A claimed virtio-blk as Frame would lend it: QEMU's modern layout in a
/// 16 KiB BAR4, MSI-X in BAR1. Registers read as `status` at the device
/// status register and zero elsewhere; one may be refused. Lent as a
/// network function ([`FakeDisk::nic`]) it offers features, and its common
/// configuration reads back what was written: the device status, feature
/// words and each queue's registers. Its rings never complete anything,
/// unless lent as a console that completes ([`FakeDisk::console`]): then
/// every notification completes the first descriptor with nothing written.
struct FakeDisk {
    claim: fos_frame_pci::Claim,
    status: u32,
    refuse: Option<u64>,
    master_refused: [bool; 2],
    master: Vec<bool>,
    registers: usize,
    pages: usize,
    poisoned: bool,
    recorded: Option<Result<(u64, [u8; 512]), &'static str>>,
    volume: Option<VolumeRead>,
    /// What a loan recorded of the data write: first block, blocks, the record.
    data: Option<Result<Option<fos_boot::nucleus::DataVolume>, &'static str>>,
    /// Every value written to the device status register.
    status_writes: Vec<u32>,
    /// After this many status writes the status reads 0x40: resets never
    /// complete.
    stuck_after: Option<usize>,
    /// Features offered; any makes the common configuration a register file.
    offered: u64,
    file: std::collections::BTreeMap<u64, u32>,
    /// What a network loan recorded.
    arp: Option<Result<fos_frame_pci::Arp, &'static str>>,
    /// Page accesses seen at each bus-mastering change.
    pages_at_master: Vec<usize>,
    /// What a console loan recorded.
    printed: Option<Result<Vec<u8>, &'static str>>,
    /// Whether a notification completes the request.
    completes: bool,
    notified: bool,
    /// The last bytes written at the start of the buffer page.
    buffer: Vec<u8>,
    /// The MSI-X entry Frame routed, what each wait for it returns, how
    /// often the driver waited and every queue vector it wrote.
    msix_entry: Option<u16>,
    irqs: Vec<Option<u64>>,
    waits: usize,
    vectors: Vec<u32>,
}

const NIC_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0xAA, 0xBB, 0xCC];
const VERSION_1: u64 = 1 << 32;
const NET_F_MAC: u64 = 1 << 5;

const BAR4: u64 = 0x80_0000_0000;

fn virtio_blk_config() -> [u8; 256] {
    let mut c = [0u8; 256];
    c[0..2].copy_from_slice(&0x1AF4u16.to_le_bytes());
    c[2..4].copy_from_slice(&0x1001u16.to_le_bytes());
    c[6] = 0x10;
    c[0x34] = 0x40;
    // MSI-X: three vectors, table at BAR1 + 0, PBA at BAR1 + 0x800.
    c[0x40..0x4C].copy_from_slice(&[0x11, 0x4C, 2, 0, 1, 0, 0, 0, 1, 8, 0, 0]);
    let vendor = |kind: u8, offset: u32, extra: Option<u32>| {
        let mut v = vec![
            0x09,
            0,
            if extra.is_some() { 20 } else { 16 },
            kind,
            4,
            0,
            0,
            0,
        ];
        v.extend(offset.to_le_bytes());
        v.extend(0x1000u32.to_le_bytes());
        if let Some(word) = extra {
            v.extend(word.to_le_bytes());
        }
        v
    };
    let caps = [
        vendor(1, 0, None),
        vendor(3, 0x1000, None),
        vendor(4, 0x2000, None),
        vendor(2, 0x3000, Some(4)),
    ];
    let mut at = 0x4C;
    for (i, cap) in caps.iter().enumerate() {
        c[at..at + cap.len()].copy_from_slice(cap);
        let next = at + cap.len();
        c[at + 1] = if i + 1 < caps.len() { next as u8 } else { 0 };
        at = next;
    }
    c
}

impl FakeDisk {
    fn new() -> Self {
        let bar = |base, len| {
            Some(fos_frame_pci::Bar {
                base,
                len,
                memory: true,
                prefetchable: false,
            })
        };
        let bars = [
            None,
            bar(0x1000_0000, 0x1000),
            None,
            None,
            bar(BAR4, 0x4000),
            None,
        ];
        let config = virtio_blk_config();
        let capabilities = fos_frame_pci::capabilities(&config).unwrap();
        let msix = fos_frame_pci::msix_placement(&config, &capabilities, &bars).unwrap();
        Self {
            claim: fos_frame_pci::Claim {
                ecam: fos_frame_pci::Ecam {
                    base: 0x4010_0000_0000,
                    segment: 0,
                    start_bus: 0,
                    end_bus: 0,
                },
                function: fos_frame_pci::Present {
                    at: fos_frame_pci::Function {
                        bus: 0,
                        device: 1,
                        function: 0,
                    },
                    vendor: 0x1AF4,
                    device: 0x1001,
                    class: 0x01_00_00,
                    header: 0,
                },
                bars,
                mapped: [None, None, None, None, Some(0x7F_C000_0000), None],
                command: 0x0003,
                config,
                capabilities,
                msix,
            },
            status: 0,
            refuse: None,
            master_refused: [false; 2],
            master: Vec::new(),
            registers: 0,
            pages: 0,
            poisoned: false,
            recorded: None,
            volume: None,
            data: None,
            status_writes: Vec::new(),
            stuck_after: None,
            offered: 0,
            file: std::collections::BTreeMap::new(),
            arp: None,
            pages_at_master: Vec::new(),
            printed: None,
            completes: false,
            notified: false,
            buffer: Vec::new(),
            msix_entry: None,
            irqs: Vec::new(),
            waits: 0,
            vectors: Vec::new(),
        }
    }

    /// A transitional virtio console offering version 1, completing every
    /// request when `completes`.
    fn console(completes: bool) -> Self {
        let mut console = Self::new();
        console.claim.function.device = 0x1003;
        console.claim.function.class = 0x07_80_00;
        console.claim.config[2..4].copy_from_slice(&0x1003u16.to_le_bytes());
        console.offered = VERSION_1;
        console.completes = completes;
        console
    }

    /// A virtio-net function offering version 1 and a MAC address.
    fn nic() -> Self {
        let mut nic = Self::new();
        nic.claim.function.device = 0x1000;
        nic.claim.function.class = 0x02_00_00;
        nic.claim.config[2..4].copy_from_slice(&0x1000u16.to_le_bytes());
        nic.offered = VERSION_1 | NET_F_MAC;
        nic
    }

    /// Where a common-configuration register lives in the file: a queue's
    /// registers are kept per selected queue.
    fn key(&self, pa: u64) -> u64 {
        let off = pa - BAR4;
        if off == 0x0C {
            let selected = self.file.get(&(BAR4 + 0x08)).copied().unwrap_or(0);
            return BAR4 + 0x2_0000 + u64::from(selected);
        }
        if (0x18..0x38).contains(&off) {
            let selected = self.file.get(&(BAR4 + 0x16)).copied().unwrap_or(0);
            return BAR4 + 0x1_0000 + u64::from(selected) * 0x100 + off;
        }
        pa
    }

    fn file_read(&self, pa: u64) -> u32 {
        let stored = self.file.get(&self.key(pa)).copied();
        match pa - BAR4 {
            0x04 => {
                let select = self.file.get(&BAR4).copied().unwrap_or(0);
                (self.offered >> (32 * select.min(1))) as u32
            }
            0x12 => 2,
            0x18 => stored.unwrap_or(256),
            off @ 0x2000..0x2006 => u32::from(NIC_MAC[(off - 0x2000) as usize]),
            _ => stored.unwrap_or(0),
        }
    }

    fn file_write(&mut self, pa: u64, value: u32) {
        if pa == BAR4 + 0x14 && value == 0 {
            // A reset forgets the negotiation and every queue.
            self.file.retain(|&k, _| k < BAR4 + 0x1_0000);
        }
        let key = self.key(pa);
        self.file.insert(key, value);
    }
}

impl fos_frame_pci::Device for FakeDisk {
    fn claim(&self) -> &fos_frame_pci::Claim {
        &self.claim
    }

    fn read(&mut self, pa: u64, len: u8) -> Option<u32> {
        assert!(!self.poisoned);
        self.registers += 1;
        self.claim.register(pa, len)?;
        if self.refuse == Some(pa) {
            return None;
        }
        let stuck = self
            .stuck_after
            .is_some_and(|n| self.status_writes.len() > n);
        Some(match pa {
            _ if pa == BAR4 + 0x14 && stuck => 0x40,
            _ if self.offered != 0 => self.file_read(pa),
            _ if pa != BAR4 + 0x14 => 0,
            _ => self.status,
        })
    }

    fn write(&mut self, pa: u64, len: u8, value: u32) -> Option<()> {
        assert!(!self.poisoned);
        self.registers += 1;
        self.claim.register(pa, len)?;
        if pa == BAR4 + 0x14 {
            self.status_writes.push(value);
        }
        if pa == BAR4 + 0x1A {
            self.vectors.push(value);
        }
        if self.refuse == Some(pa) {
            return None;
        }
        if self.offered != 0 {
            self.file_write(pa, value);
        }
        if (BAR4 + 0x3000..BAR4 + 0x4000).contains(&pa) {
            self.notified = true;
        }
        Some(())
    }

    fn page_read(&mut self, pa: u64, out: &mut [u8]) -> Option<()> {
        self.pages += 1;
        out.fill(0);
        // VirtIO 1.2 §5.2.6.1: a completed 1-sector virtio-blk read writes 512 data bytes + 1 status byte.
        if self.completes
            && self.notified
            && self.claim.function.device == 0x1001
            && pa == 0x4000_2004
            && out.len() == 8
        {
            out[4..8].copy_from_slice(&513u32.to_le_bytes());
        }
        Some(())
    }

    fn page_write(&mut self, pa: u64, bytes: &[u8]) -> Option<()> {
        self.pages += 1;
        if pa == 0x4000_3000 {
            self.buffer = bytes.to_vec();
        }
        Some(())
    }

    fn store_u16_release(&mut self, _pa: u64, _value: u16) -> Option<()> {
        self.pages += 1;
        Some(())
    }

    fn load_u16_acquire(&mut self, _pa: u64) -> Option<u16> {
        self.pages += 1;
        Some(u16::from(self.completes && self.notified))
    }

    fn bus_master(&mut self, on: bool) -> Result<(), fos_frame_pci::PciError> {
        self.master.push(on);
        self.pages_at_master.push(self.pages);
        if self.master_refused[usize::from(on)] {
            return Err(fos_frame_pci::PciError::CommandBits(4));
        }
        Ok(())
    }

    fn poison(&mut self) {
        self.poisoned = true;
    }

    fn msix_entry(&self) -> Option<u16> {
        self.msix_entry
    }

    fn wait_interrupt(&mut self) -> Option<u64> {
        self.waits += 1;
        self.irqs.get(self.waits - 1).copied().flatten()
    }
}

impl fos_frame_pci::Disk for FakeDisk {
    fn pages(&self) -> [u64; 5] {
        core::array::from_fn(|i| 0x4000_0000 + 0x1000 * i as u64)
    }

    fn record(&mut self, read: Result<(u64, &[u8; 512]), &'static str>) {
        self.recorded = Some(read.map(|(n, sector)| (n, *sector)));
    }

    fn record_data(&mut self, data: fos_frame_pci::DataWrite<'_>) {
        self.data = Some(data.map(|d| d.map(|(first, blocks, record)| (first, blocks, *record))));
    }

    fn record_volume(&mut self, volume: fos_frame_pci::VolumeRead<'_>) {
        self.volume =
            Some(volume.map(|(first, blocks, block, bootfs)| (first, blocks, *block, bootfs)));
    }
}

impl fos_frame_pci::Nic for FakeDisk {
    fn pages(&self) -> [u64; fos_frame_pci::NIC_PAGES] {
        core::array::from_fn(|i| 0x4000_0000 + 0x1000 * i as u64)
    }

    fn record_arp(&mut self, arp: Result<fos_frame_pci::Arp, &'static str>) {
        self.arp = Some(arp);
    }
}

impl fos_frame_pci::Console for FakeDisk {
    fn pages(&self) -> [u64; 4] {
        [0x4000_0000, 0x4000_1000, 0x4000_2000, 0x4000_3000]
    }

    fn record_printed(&mut self, printed: Result<&[u8], &'static str>) {
        self.printed = Some(printed.map(<[u8]>::to_vec));
    }
}

#[test]
fn boot_console_line_names_the_arch_and_attempt() {
    use fos_boot::nucleus::{CONSOLE_LINE, console_line};

    let line =
        |arch, attempt| console_line(arch, attempt).map(|(bytes, len)| bytes[..len].to_vec());
    assert_eq!(
        line("x86_64", "c-1._:/").unwrap(),
        b"FOS_CONSOLE:line arch=x86_64 attempt=c-1._:/ ok\n"
    );
    assert_eq!(
        line("aarch64", "Z9").unwrap(),
        b"FOS_CONSOLE:line arch=aarch64 attempt=Z9 ok\n"
    );
    let widest = "y".repeat(64);
    assert_eq!(line("aarch64", &widest).unwrap().len(), 106);
    assert_eq!(CONSOLE_LINE, 128);
    // Only an attempt Frame would print: 1 to 64 bytes of letters, digits
    // and `._:/-`.
    let long = "y".repeat(65);
    for bad in ["", "a b", "a\n", "a=b", "\u{e9}", long.as_str()] {
        assert_eq!(line("x86_64", bad), None, "{bad:?}");
    }
    // A line that would not fit is refused, not cut.
    assert_eq!(line(&"x".repeat(60), &widest), None);
}

#[test]
fn boot_console_prints_one_line_with_bus_mastering_on_only_for_it() {
    use fos_boot::nucleus::write_boot_console;

    let want = b"FOS_CONSOLE:line arch=x86_64 attempt=k-1 ok\n".to_vec();
    // The device took the line: the bytes in the buffer page are the line,
    // bus mastering was on only around the write, and the loan records them.
    let mut done = FakeDisk::console(true);
    assert_eq!(write_boot_console(&mut done, "x86_64", "k-1", 8), Ok(()));
    assert_eq!(done.buffer, want);
    assert_eq!(done.printed, Some(Ok(want.clone())));
    assert_eq!(done.master, [true, false]);
    assert_eq!(done.pages_at_master[0], 0);
    assert!(done.notified);
    assert!(!done.poisoned);

    // Refused before any register, page or bus-mastering change: an attempt
    // Frame would not print, a function that is not virtio, a window the
    // claim did not map.
    let mut not_virtio = FakeDisk::console(true);
    not_virtio.claim.config[0] = 0;
    let mut unmapped = FakeDisk::console(true);
    unmapped.claim.mapped[4] = None;
    for (mut console, attempt, reason) in [
        (FakeDisk::console(true), "a b", "console_line"),
        (not_virtio, "k-2", "console_layout"),
        (unmapped, "k-3", "console_unmapped"),
    ] {
        assert_eq!(
            write_boot_console(&mut console, "x86_64", attempt, 8),
            Err(reason)
        );
        assert_eq!((console.registers, console.pages), (0, 0), "{reason}");
        assert!(console.master.is_empty(), "{reason}");
        assert_eq!(console.printed, Some(Err(reason)));
        assert!(!console.poisoned);
    }
    // Another device's claim is not a console.
    let mut nic = FakeDisk::nic();
    assert_eq!(
        write_boot_console(&mut nic, "x86_64", "k-4", 8),
        Err("probe_refused")
    );
    assert_eq!(nic.printed, Some(Err("probe_refused")));

    // A device that never completes times out, the reset is confirmed and
    // bus mastering is off again.
    let mut quiet = FakeDisk::console(false);
    assert_eq!(
        write_boot_console(&mut quiet, "x86_64", "k-5", 8),
        Err("probe_timeout")
    );
    assert_eq!(quiet.master, [true, false]);
    assert_eq!(quiet.pages_at_master[0], 0);
    assert!(quiet.pages_at_master[1] > 0);
    assert_eq!(quiet.printed, Some(Err("probe_timeout")));
    assert!(!quiet.poisoned);

    // Bus mastering that will not switch on: nothing is touched.
    let mut no_master = FakeDisk::console(true);
    no_master.master_refused[1] = true;
    assert_eq!(
        write_boot_console(&mut no_master, "x86_64", "k-6", 8),
        Err("console_bus_master")
    );
    assert_eq!(
        (no_master.master.as_slice(), no_master.pages),
        (&[true][..], 0)
    );
    assert!(!no_master.poisoned);

    // A reset that never completes once the device may reach the pages
    // poisons the loan.
    let mut stuck = FakeDisk::console(false);
    stuck.stuck_after = Some(quiet.status_writes.len() - 1);
    assert_eq!(
        write_boot_console(&mut stuck, "x86_64", "k-7", 8),
        Err("probe_poisoned")
    );
    assert_eq!(stuck.master, [true, false]);
    assert!(stuck.poisoned);
    assert_eq!(stuck.printed, Some(Err("probe_poisoned")));

    // A register Frame refuses fails the write.
    let mut refused = FakeDisk::console(true);
    refused.refuse = Some(BAR4 + 0x3000);
    assert_eq!(
        write_boot_console(&mut refused, "x86_64", "k-8", 8),
        Err("console_refused")
    );
    assert_eq!(refused.master, [true, false]);
    assert_eq!(refused.printed, Some(Err("console_refused")));

    // Bus mastering that will not switch off poisons the loan, even after
    // the device took the line.
    let mut on = FakeDisk::console(true);
    on.master_refused[0] = true;
    assert_eq!(
        write_boot_console(&mut on, "x86_64", "k-9", 8),
        Err("console_bus_master")
    );
    assert_eq!(on.master, [true, false]);
    assert!(on.poisoned);
    assert_eq!(on.printed, Some(Err("console_bus_master")));
}

#[test]
fn boot_gateway_resolution_reads_the_mac_first_and_ends_with_bus_mastering_off() {
    use fos_boot::nucleus::resolve_boot_gateway;

    // Refused before any register, page or bus-mastering change: a function
    // that is not virtio, a window the claim did not map.
    let mut not_virtio = FakeDisk::nic();
    not_virtio.claim.config[0] = 0;
    let mut unmapped = FakeDisk::nic();
    unmapped.claim.mapped[4] = None;
    for (mut nic, reason) in [(not_virtio, "net_layout"), (unmapped, "net_unmapped")] {
        assert_eq!(resolve_boot_gateway(&mut nic, 4), Err(reason));
        assert_eq!((nic.registers, nic.pages), (0, 0), "{reason}");
        assert!(nic.master.is_empty(), "{reason}");
        assert_eq!(nic.arp, Some(Err(reason)));
        assert!(!nic.poisoned);
    }

    // The MAC address comes from configuration with bus mastering off and
    // no page touched; without one, or without version 1, nothing more.
    let mut no_mac = FakeDisk::nic();
    no_mac.offered = VERSION_1;
    let mut empty = FakeDisk::nic();
    empty.offered = 0;
    for (mut nic, reason) in [(no_mac, "net_no_mac"), (empty, "probe_transport")] {
        assert_eq!(resolve_boot_gateway(&mut nic, 4), Err(reason));
        assert!(nic.registers > 0, "{reason}");
        assert_eq!(nic.pages, 0, "{reason}");
        assert_eq!(nic.master, [false], "{reason}: only ever cleared");
        assert_eq!(nic.arp, Some(Err(reason)));
        assert!(!nic.poisoned);
    }

    // Bus mastering on only once the MAC is read and before any page is
    // touched; a peer that never answers times out, the reset is confirmed
    // and bus mastering is off again.
    let mut quiet = FakeDisk::nic();
    assert_eq!(resolve_boot_gateway(&mut quiet, 4), Err("probe_timeout"));
    assert_eq!(quiet.master, [true, false]);
    assert_eq!(quiet.pages_at_master[0], 0);
    assert!(quiet.pages_at_master[1] > 0);
    assert_eq!(quiet.arp, Some(Err("probe_timeout")));
    assert!(!quiet.poisoned);
    // One session to read the MAC, one for the exchange, each reset.
    let session = quiet.status_writes.iter().filter(|&&v| v == 0).count();
    assert_eq!(session, 4, "{:?}", quiet.status_writes);

    // Bus mastering that will not switch on: no page is touched.
    let mut no_master = FakeDisk::nic();
    no_master.master_refused[1] = true;
    assert_eq!(
        resolve_boot_gateway(&mut no_master, 4),
        Err("net_bus_master")
    );
    assert_eq!(
        (no_master.master.as_slice(), no_master.pages),
        (&[true, false][..], 0)
    );
    assert!(!no_master.poisoned);

    // A reset that never completes while reading the MAC exposed no page:
    // refused, not poisoned, bus mastering never on.
    let mut mac_stuck = FakeDisk::nic();
    mac_stuck.stuck_after = Some(quiet.status_writes.len() - 7);
    assert_eq!(
        resolve_boot_gateway(&mut mac_stuck, 4),
        Err("probe_transport")
    );
    assert_eq!(
        (mac_stuck.master.as_slice(), mac_stuck.pages),
        (&[false][..], 0)
    );
    assert!(!mac_stuck.poisoned);
    // Once the device may reach the pages, it poisons the loan.
    let mut stuck = FakeDisk::nic();
    stuck.stuck_after = Some(quiet.status_writes.len() - 1);
    assert_eq!(resolve_boot_gateway(&mut stuck, 4), Err("probe_poisoned"));
    assert_eq!(stuck.master, [true, false]);
    assert!(stuck.poisoned);
    assert_eq!(stuck.arp, Some(Err("probe_poisoned")));

    // A register Frame refuses during the exchange fails it.
    let mut refused = FakeDisk::nic();
    refused.refuse = Some(BAR4 + 0x3000);
    assert_eq!(resolve_boot_gateway(&mut refused, 4), Err("net_refused"));
    assert_eq!(refused.master, [true, false]);
    // And one refused while reading the MAC stops before bus mastering.
    let mut early = FakeDisk::nic();
    early.refuse = Some(BAR4 + 0x2000);
    assert_eq!(resolve_boot_gateway(&mut early, 4), Err("net_refused"));
    assert_eq!((early.master.as_slice(), early.pages), (&[false][..], 0));

    // Bus mastering that will not switch off poisons the loan.
    let mut on = FakeDisk::nic();
    on.master_refused[0] = true;
    assert_eq!(resolve_boot_gateway(&mut on, 4), Err("net_bus_master"));
    assert_eq!(on.master, [true, false]);
    assert!(on.poisoned);
    assert_eq!(on.arp, Some(Err("net_bus_master")));
}

/// The gateway's answer as QEMU's user network sends it: to `mac` at
/// 10.0.2.15, from 10.0.2.2 at 52:55:0a:00:02:02, padded to 64 bytes.
fn gateway_answer(mac: [u8; 6]) -> Vec<u8> {
    let gateway = [0x52, 0x55, 0x0A, 0x00, 0x02, 0x02];
    let mut f = Vec::new();
    f.extend(mac);
    f.extend(gateway);
    f.extend([0x08, 0x06, 0x00, 0x01, 0x08, 0x00, 6, 4, 0x00, 0x02]);
    f.extend(gateway);
    f.extend([10, 0, 2, 2]);
    f.extend(mac);
    f.extend([10, 0, 2, 15]);
    f.resize(64, 0);
    f
}

#[test]
fn boot_gateway_request_and_reply_are_net01_arp() {
    use fos_boot::nucleus::{ETH_MIN, LAB_GATEWAY, LAB_IP, arp_request, gateway_reply};

    assert_eq!(
        (LAB_IP, LAB_GATEWAY, ETH_MIN),
        ([10, 0, 2, 15], [10, 0, 2, 2], 60)
    );
    // Broadcast, from the function's MAC, asking for the gateway; padded.
    let mut want = vec![0xFF; 6];
    want.extend(NIC_MAC);
    want.extend([0x08, 0x06, 0x00, 0x01, 0x08, 0x00, 6, 4, 0x00, 0x01]);
    want.extend(NIC_MAC);
    want.extend([10, 0, 2, 15]);
    want.extend([0; 6]);
    want.extend([10, 0, 2, 2]);
    want.resize(60, 0);
    assert_eq!(arp_request(NIC_MAC).to_vec(), want);

    let good = gateway_answer(NIC_MAC);
    let gateway = [0x52, 0x55, 0x0A, 0x00, 0x02, 0x02];
    assert_eq!(gateway_reply(NIC_MAC, &good), Ok(gateway));
    assert_eq!(gateway_reply(NIC_MAC, &good[..42]), Ok(gateway), "unpadded");
    // Anything but the answer to this request is refused: another
    // destination, another protocol, a request, another target hardware or
    // protocol address, another sender, a sender NET.01 refuses, a short
    // frame.
    for (at, byte, what) in [
        (0, 0x53, "destination"),
        (13, 0x00, "ethertype"),
        (21, 0x01, "operation"),
        (32, 0x00, "target hardware address"),
        (41, 16, "target address"),
        (31, 3, "sender address"),
        (22, 0x00, "zero sender hardware address"),
        (22, 0x01, "multicast sender hardware address"),
    ] {
        let mut bad = good.clone();
        if what == "zero sender hardware address" {
            bad[22..28].fill(0);
        } else {
            bad[at] = byte;
        }
        assert_ne!(bad, good, "{what}");
        assert_eq!(gateway_reply(NIC_MAC, &bad), Err("net_reply"), "{what}");
    }
    assert_eq!(gateway_reply(NIC_MAC, &good[..41]), Err("net_reply"));
    assert_eq!(gateway_reply(NIC_MAC, &good[..13]), Err("net_reply"));

    // End-to-end split-virtqueue virtio-net loopback: real 8-page DMA rings +
    // independent RFC 9293 server proving ARP -> TCP echo -> HTTP/1.0 GET and
    // negative controls (RST, RTO retransmit recovery, MMIO refusal, stuck reset).
    verify_virtio_nic_tcp_and_http_loopback();
}

/// Real 8-page split-virtqueue virtio-net loopback device backed by an independent
/// RFC 9293 `TcpEndpoint` peer responding to ARP, TCP echo, and HTTP/1.0 GET.
enum LoopbackPeer {
    Echo {
        srv: fos_nucleus_region::net_proto::TcpEndpoint,
        echoed: usize,
        ident: u16,
        drop_first_data: bool,
        rst_on_syn: bool,
    },
    Http {
        srv: fos_nucleus_region::net_proto::TcpEndpoint,
        replied: bool,
        ident: u16,
        body: Vec<u8>,
    },
}

struct LoopbackVirtioNic {
    inner: FakeDisk,
    dma: [[u8; 4096]; fos_frame_pci::NIC_PAGES],
    rx_avail_seen: u16,
    rx_used_idx: u16,
    tx_avail_seen: u16,
    tx_used_idx: u16,
    rx_queue: std::collections::VecDeque<Vec<u8>>,
    peer: LoopbackPeer,
    rx_slots_seen: std::collections::BTreeSet<u64>,
    /// Every datagram that the function sent, and how many answers to ARP.
    sent: Vec<Vec<u8>>,
    arp_sent: usize,
}

impl LoopbackVirtioNic {
    const BASE: u64 = 0x4000_0000;
    const GW_MAC: [u8; 6] = [0x52, 0x55, 0x0A, 0x00, 0x02, 0x02];

    fn new(peer: LoopbackPeer) -> Self {
        Self {
            inner: FakeDisk::nic(),
            dma: [[0u8; 4096]; fos_frame_pci::NIC_PAGES],
            rx_avail_seen: 0,
            rx_used_idx: 0,
            tx_avail_seen: 0,
            tx_used_idx: 0,
            rx_queue: std::collections::VecDeque::new(),
            peer,
            rx_slots_seen: std::collections::BTreeSet::new(),
            sent: Vec::new(),
            arp_sent: 0,
        }
    }

    /// A frame comes from the network. While the function is off, it is lost.
    fn arrives(&mut self, frame: Vec<u8>) {
        if self.inner.master.last() == Some(&true) {
            self.rx_queue.push_back(frame);
            self.pump_queues();
        }
    }

    fn dma_slice(&self, pa: u64, len: usize) -> Option<&[u8]> {
        let rel = pa.checked_sub(Self::BASE)?;
        let page = (rel / 4096) as usize;
        let off = (rel % 4096) as usize;
        self.dma.get(page)?.get(off..off.checked_add(len)?)
    }

    fn dma_slice_mut(&mut self, pa: u64, len: usize) -> Option<&mut [u8]> {
        let rel = pa.checked_sub(Self::BASE)?;
        let page = (rel / 4096) as usize;
        let off = (rel % 4096) as usize;
        self.dma.get_mut(page)?.get_mut(off..off.checked_add(len)?)
    }

    fn read_u16(&self, page: usize, off: usize) -> u16 {
        u16::from_le_bytes([self.dma[page][off], self.dma[page][off + 1]])
    }

    fn write_u16(&mut self, page: usize, off: usize, v: u16) {
        self.dma[page][off..off + 2].copy_from_slice(&v.to_le_bytes());
    }

    fn read_desc(&self, desc_page: usize, head: u16) -> (u64, u32, u16) {
        let off = usize::from(head) * 16;
        let d = &self.dma[desc_page][off..off + 16];
        let addr = u64::from_le_bytes(d[0..8].try_into().unwrap());
        let len = u32::from_le_bytes(d[8..12].try_into().unwrap());
        let flags = u16::from_le_bytes(d[12..14].try_into().unwrap());
        (addr, len, flags)
    }

    fn handle_tx_frame(&mut self, frame: &[u8]) {
        use fos_boot::nucleus::{LAB_GATEWAY, LAB_IP};
        use fos_nucleus_region::net_proto::{
            ETHERTYPE_ARP, MAX_ETH_FRAME_BYTES, TCP_ACK, TCP_FIN, TCP_PSH, TCP_RST, TCP_SYN,
            TcpHeader, TcpSegment, TcpState, decode_eth, decode_tcp_eth_frame,
            encode_tcp_eth_frame,
        };
        let Ok((eth, _)) = decode_eth(frame) else {
            return;
        };
        if eth.ethertype == ETHERTYPE_ARP {
            // A question is answered. An answer is only counted.
            if frame[21] == 1 {
                self.rx_queue.push_back(gateway_answer(NIC_MAC));
            } else {
                self.arp_sent += 1;
            }
            return;
        }
        let Ok((_eth, ip, tcp, payload)) = decode_tcp_eth_frame(frame) else {
            self.sent.push(frame.to_vec());
            return;
        };
        assert_eq!(ip.src, LAB_IP);
        assert_eq!(ip.dst, LAB_GATEWAY);
        let mut alloc = fos_frame_sync::AllocBudget::unlimited();
        let push_tcp = |queue: &mut std::collections::VecDeque<Vec<u8>>,
                        ident: &mut u16,
                        hdr: TcpHeader,
                        body: &[u8]| {
            let mut buf = [0u8; MAX_ETH_FRAME_BYTES];
            let n = encode_tcp_eth_frame(
                Self::GW_MAC,
                NIC_MAC,
                LAB_GATEWAY,
                LAB_IP,
                *ident,
                hdr,
                body,
                &mut buf,
            )
            .unwrap();
            *ident = ident.wrapping_add(1);
            queue.push_back(buf[..n].to_vec());
        };
        let mut seg_buf = [0u8; 128];
        seg_buf[..payload.len()].copy_from_slice(payload);
        let seg = TcpSegment {
            hdr: tcp,
            len: payload.len(),
            payload: seg_buf,
        };
        match &mut self.peer {
            LoopbackPeer::Echo {
                srv,
                echoed,
                ident,
                drop_first_data,
                rst_on_syn,
            } => {
                if *rst_on_syn && (tcp.flags & TCP_SYN) != 0 {
                    let rst = TcpHeader {
                        src_port: tcp.dst_port,
                        dst_port: tcp.src_port,
                        seq: 0,
                        ack: tcp.seq.wrapping_add(1),
                        flags: TCP_RST | TCP_ACK,
                        window: 0,
                    };
                    push_tcp(&mut self.rx_queue, ident, rst, &[]);
                    return;
                }
                if *drop_first_data && !payload.is_empty() {
                    *drop_first_data = false;
                    return;
                }
                if let Some(reply) = srv.on_segment(&seg, 10, &mut alloc).unwrap() {
                    push_tcp(&mut self.rx_queue, ident, reply.hdr, reply.payload_slice());
                }
                while *echoed < srv.delivered_bytes().len()
                    && srv.state == TcpState::Established
                    && srv.cwnd_available() > 0
                {
                    let step = srv.cwnd_available().min(128);
                    let end = (*echoed + step).min(srv.delivered_bytes().len());
                    let chunk = srv.delivered_bytes()[*echoed..end].to_vec();
                    *echoed = end;
                    let dseg = srv.send_data(&chunk, 10, &mut alloc).unwrap();
                    push_tcp(&mut self.rx_queue, ident, dseg.hdr, dseg.payload_slice());
                }
                if srv.state == TcpState::CloseWait {
                    let fseg = srv.close(20, &mut alloc).unwrap();
                    push_tcp(&mut self.rx_queue, ident, fseg.hdr, &[]);
                }
            }
            LoopbackPeer::Http {
                srv,
                replied,
                ident,
                body,
            } => {
                if let Some(reply) = srv.on_segment(&seg, 10, &mut alloc).unwrap() {
                    push_tcp(&mut self.rx_queue, ident, reply.hdr, reply.payload_slice());
                }
                if !*replied && srv.delivered_bytes().ends_with(b"\r\n\r\n") {
                    assert!(
                        srv.delivered_bytes()
                            .starts_with(b"GET /os-release HTTP/1.0\r\nHost: 10.0.2.2\r\n")
                    );
                    *replied = true;
                    let mut wire = b"HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\n".to_vec();
                    wire.extend_from_slice(body);
                    let resp_hdr = TcpHeader {
                        src_port: tcp.dst_port,
                        dst_port: tcp.src_port,
                        seq: srv.snd_nxt,
                        ack: srv.rcv_nxt,
                        flags: TCP_ACK | TCP_PSH | TCP_FIN,
                        window: 4096,
                    };
                    srv.snd_nxt = srv.snd_nxt.wrapping_add(wire.len() as u32 + 1);
                    push_tcp(&mut self.rx_queue, ident, resp_hdr, &wire);
                }
            }
        }
    }

    fn pump_queues(&mut self) {
        let tx_avail_idx = self.read_u16(5, 2);
        while self.tx_avail_seen != tx_avail_idx {
            let ring_slot = usize::from(self.tx_avail_seen % 8);
            let head = self.read_u16(5, 4 + 2 * ring_slot);
            self.tx_avail_seen = self.tx_avail_seen.wrapping_add(1);
            let (addr, len, _flags) = self.read_desc(4, head);
            let bytes = self
                .dma_slice(addr, len as usize)
                .expect("TX desc in DMA")
                .to_vec();
            assert!(bytes.len() >= 12 + 14);
            let frame = bytes[12..].to_vec();
            self.handle_tx_frame(&frame);
            let u_slot = usize::from(self.tx_used_idx % 8);
            let u_off = 4 + 8 * u_slot;
            self.dma[6][u_off..u_off + 4].copy_from_slice(&u32::from(head).to_le_bytes());
            self.dma[6][u_off + 4..u_off + 8].copy_from_slice(&0u32.to_le_bytes());
            self.tx_used_idx = self.tx_used_idx.wrapping_add(1);
            self.write_u16(6, 2, self.tx_used_idx);
        }
        let rx_avail_idx = self.read_u16(1, 2);
        while self.rx_avail_seen != rx_avail_idx {
            let Some(frame) = self.rx_queue.pop_front() else {
                break;
            };
            let ring_slot = usize::from(self.rx_avail_seen % 8);
            let head = self.read_u16(1, 4 + 2 * ring_slot);
            self.rx_avail_seen = self.rx_avail_seen.wrapping_add(1);
            let (addr, cap, _flags) = self.read_desc(0, head);
            let total = 12 + frame.len();
            assert!(total <= cap as usize);
            self.rx_slots_seen.insert(addr - (Self::BASE + 0x3000));
            let dst = self.dma_slice_mut(addr, total).expect("RX desc in DMA");
            dst[..12].fill(0);
            dst[12..total].copy_from_slice(&frame);
            let u_slot = usize::from(self.rx_used_idx % 8);
            let u_off = 4 + 8 * u_slot;
            self.dma[2][u_off..u_off + 4].copy_from_slice(&u32::from(head).to_le_bytes());
            self.dma[2][u_off + 4..u_off + 8].copy_from_slice(&(total as u32).to_le_bytes());
            self.rx_used_idx = self.rx_used_idx.wrapping_add(1);
            self.write_u16(2, 2, self.rx_used_idx);
        }
    }
}

impl fos_frame_pci::Device for LoopbackVirtioNic {
    fn claim(&self) -> &fos_frame_pci::Claim {
        self.inner.claim()
    }

    fn read(&mut self, pa: u64, len: u8) -> Option<u32> {
        self.inner.read(pa, len)
    }

    fn write(&mut self, pa: u64, len: u8, value: u32) -> Option<()> {
        self.inner.write(pa, len, value)?;
        if pa == BAR4 + 0x14 && value == 0 {
            self.rx_avail_seen = 0;
            self.rx_used_idx = 0;
            self.tx_avail_seen = 0;
            self.tx_used_idx = 0;
        }
        if (BAR4 + 0x3000..BAR4 + 0x4000).contains(&pa) {
            self.pump_queues();
        }
        Some(())
    }

    fn page_read(&mut self, pa: u64, out: &mut [u8]) -> Option<()> {
        self.inner.pages += 1;
        out.copy_from_slice(self.dma_slice(pa, out.len())?);
        Some(())
    }

    fn page_write(&mut self, pa: u64, bytes: &[u8]) -> Option<()> {
        self.inner.pages += 1;
        self.dma_slice_mut(pa, bytes.len())?.copy_from_slice(bytes);
        Some(())
    }

    fn store_u16_release(&mut self, pa: u64, value: u16) -> Option<()> {
        self.page_write(pa, &value.to_le_bytes())
    }

    fn load_u16_acquire(&mut self, pa: u64) -> Option<u16> {
        let mut bytes = [0u8; 2];
        self.page_read(pa, &mut bytes)?;
        Some(u16::from_le_bytes(bytes))
    }

    fn bus_master(&mut self, on: bool) -> Result<(), fos_frame_pci::PciError> {
        self.inner.bus_master(on)
    }

    fn poison(&mut self) {
        self.inner.poison();
    }

    fn msix_entry(&self) -> Option<u16> {
        self.inner.msix_entry()
    }

    fn wait_interrupt(&mut self) -> Option<u64> {
        self.inner.wait_interrupt()
    }
}

impl fos_frame_pci::Nic for LoopbackVirtioNic {
    fn pages(&self) -> [u64; fos_frame_pci::NIC_PAGES] {
        self.inner.pages()
    }

    fn record_arp(&mut self, arp: Result<fos_frame_pci::Arp, &'static str>) {
        self.inner.record_arp(arp);
    }
}

fn verify_virtio_nic_tcp_and_http_loopback() {
    use fos_boot::nucleus::{
        LAB_GATEWAY, LAB_IP, NET_HTTP_GET_PATH, NET_TCP_ECHO_PAYLOAD, http_get_on_nic,
        resolve_boot_gateway, tcp_echo_on_nic,
    };
    use fos_nucleus_region::net_proto::TcpEndpoint;

    // 1. ARP -> TCP echo over real 8-page split virtqueues (proves double-buffered RX slots!).
    let mut echo_nic = LoopbackVirtioNic::new(LoopbackPeer::Echo {
        srv: TcpEndpoint::new(101, LAB_GATEWAY, 18081, LAB_IP, 49152, true),
        echoed: 0,
        ident: 10,
        drop_first_data: false,
        rst_on_syn: false,
    });
    let arp = resolve_boot_gateway(&mut echo_nic, 16).unwrap();
    assert_eq!(arp.mac, NIC_MAC);
    assert_eq!(arp.gateway_mac, LoopbackVirtioNic::GW_MAC);
    echo_nic.inner.master.clear();
    let echo = tcp_echo_on_nic(
        &mut echo_nic,
        arp,
        LAB_GATEWAY,
        18081,
        49152,
        NET_TCP_ECHO_PAYLOAD,
        48,
        16,
        4,
    )
    .unwrap();
    assert_eq!(echo.port, 18081);
    assert_eq!(echo.echo_len, NET_TCP_ECHO_PAYLOAD.len());
    assert!(echo.frames_sent >= 4);
    assert!(echo.frames_received >= 3);
    assert_eq!(echo.retransmits, 0);
    assert!(echo.peer_closed);
    assert_eq!(echo_nic.inner.master, [true, false]);
    assert!(!echo_nic.inner.poisoned);
    assert!(echo_nic.rx_slots_seen.contains(&0));
    assert!(echo_nic.rx_slots_seen.contains(&2048));

    // 2. Single dropped data segment -> RTO retransmit fires and completes TCP echo cleanly!
    let mut retx_nic = LoopbackVirtioNic::new(LoopbackPeer::Echo {
        srv: TcpEndpoint::new(102, LAB_GATEWAY, 18081, LAB_IP, 49152, true),
        echoed: 0,
        ident: 20,
        drop_first_data: true,
        rst_on_syn: false,
    });
    let retx = tcp_echo_on_nic(
        &mut retx_nic,
        arp,
        LAB_GATEWAY,
        18081,
        49152,
        NET_TCP_ECHO_PAYLOAD,
        48,
        16,
        4,
    )
    .unwrap();
    assert_eq!(retx.echo_len, NET_TCP_ECHO_PAYLOAD.len());
    assert!(retx.retransmits >= 1);
    assert!(retx.peer_closed);
    assert_eq!(retx_nic.inner.master, [true, false]);

    // 3. HTTP/1.0 GET /os-release with >128-byte payload + BLAKE3 body digest prefix verification!
    let http_body = b"NAME=\"FrankenOS\"\nID=frankenos\nVERSION=\"0.1-nic\"\n\
                      PROOF=virtio-net-http-loopback-0123456789abcdefghijklmnopqrstuvwxyz\n\
                      SECOND_LINE=multi-chunk-ingest-over-split-virtqueue-verified\n";
    let expected_hash = fos_nucleus_region::bootfs::blake3_hash(http_body);
    let mut http_nic = LoopbackVirtioNic::new(LoopbackPeer::Http {
        srv: TcpEndpoint::new(202, LAB_GATEWAY, 18082, LAB_IP, 49153, true),
        replied: false,
        ident: 30,
        body: http_body.to_vec(),
    });
    let http = http_get_on_nic(
        &mut http_nic,
        arp,
        LAB_GATEWAY,
        18082,
        49153,
        "10.0.2.2",
        NET_HTTP_GET_PATH,
        48,
        16,
        4,
    )
    .unwrap();
    assert_eq!(http.port, 18082);
    assert_eq!(http.status_code, 200);
    assert_eq!(http.body_len, http_body.len());
    assert_eq!(http.body_hash8, expected_hash[..8]);
    assert!(http.frames_sent >= 4);
    assert!(http.frames_received >= 2);
    assert_eq!(http_nic.inner.master, [true, false]);
    assert!(!http_nic.inner.poisoned);

    // 4. Negative controls: RST -> net_tcp; refused MMIO -> net_refused; stuck reset -> poisoned!
    let mut rst_nic = LoopbackVirtioNic::new(LoopbackPeer::Echo {
        srv: TcpEndpoint::new(103, LAB_GATEWAY, 18081, LAB_IP, 49152, true),
        echoed: 0,
        ident: 40,
        drop_first_data: false,
        rst_on_syn: true,
    });
    assert_eq!(
        tcp_echo_on_nic(
            &mut rst_nic,
            arp,
            LAB_GATEWAY,
            18081,
            49152,
            NET_TCP_ECHO_PAYLOAD,
            16,
            16,
            4,
        ),
        Err("net_tcp")
    );
    assert_eq!(rst_nic.inner.master, [true, false]);
    assert!(!rst_nic.inner.poisoned);

    let mut refused_nic = LoopbackVirtioNic::new(LoopbackPeer::Echo {
        srv: TcpEndpoint::new(104, LAB_GATEWAY, 18081, LAB_IP, 49152, true),
        echoed: 0,
        ident: 50,
        drop_first_data: false,
        rst_on_syn: false,
    });
    refused_nic.inner.refuse = Some(BAR4 + 0x3000);
    assert_eq!(
        tcp_echo_on_nic(
            &mut refused_nic,
            arp,
            LAB_GATEWAY,
            18081,
            49152,
            NET_TCP_ECHO_PAYLOAD,
            16,
            16,
            4,
        ),
        Err("net_refused")
    );
    assert_eq!(refused_nic.inner.master, [true, false]);

    let mut stuck_nic = LoopbackVirtioNic::new(LoopbackPeer::Echo {
        srv: TcpEndpoint::new(105, LAB_GATEWAY, 18081, LAB_IP, 49152, true),
        echoed: 0,
        ident: 60,
        drop_first_data: false,
        rst_on_syn: false,
    });
    stuck_nic.inner.stuck_after = Some(2);
    assert_eq!(
        tcp_echo_on_nic(
            &mut stuck_nic,
            arp,
            LAB_GATEWAY,
            18081,
            49152,
            NET_TCP_ECHO_PAYLOAD,
            16,
            16,
            4,
        ),
        Err("probe_poisoned")
    );
    assert_eq!(stuck_nic.inner.master, [true, false]);
    assert!(stuck_nic.inner.poisoned);
}

/// One card serves the datagram sockets from one call to the next, and everything else meanwhile
/// (`fos-no9pa`).
#[test]
fn fos_no9pa_the_card_listens_from_one_call_to_the_next() {
    use fos_boot::nucleus::{
        DatagramSockets, LAB_GATEWAY, LAB_IP, NetPort, datagram_hear_on_nic, datagram_send_on_nic,
        http_fetch_on_nic,
    };
    use fos_nucleus_region::net_proto::{
        ETHERTYPE_ARP, StreamPoll, TcpEndpoint, decode_eth, encode_udp_eth_frame,
    };

    const GATEWAY: [u8; 6] = LoopbackVirtioNic::GW_MAC;
    let budget = &mut fos_frame_sync::AllocBudget::unlimited();
    let datagram = |to: u16, said: &[u8]| {
        let mut frame = vec![0; 1514];
        let budget = &mut fos_frame_sync::AllocBudget::unlimited();
        let macs = (GATEWAY, NIC_MAC);
        let len = encode_udp_eth_frame(
            macs.0,
            macs.1,
            LAB_GATEWAY,
            LAB_IP,
            1,
            7,
            to,
            said,
            &mut frame,
            budget,
        );
        frame.truncate(len.unwrap());
        frame
    };
    let arp = fos_frame_pci::Arp {
        mac: NIC_MAC,
        ip: LAB_IP,
        gateway: LAB_GATEWAY,
        gateway_mac: GATEWAY,
    };
    // It answers one request and closes the connection.
    let server = || LoopbackPeer::Http {
        srv: TcpEndpoint::new(202, LAB_GATEWAY, 18082, LAB_IP, 49153, true),
        replied: false,
        ident: 30,
        body: b"ID=frankenos".to_vec(),
    };
    fn port<'a>(
        nic: &'a mut LoopbackVirtioNic,
        arp: fos_frame_pci::Arp,
        sockets: &'a mut DatagramSockets,
    ) -> NetPort<'a, 'static> {
        NetPort {
            nic,
            arp,
            sockets: Some(sockets),
        }
    }
    let said = |sockets: &mut DatagramSockets, number: u64| {
        let taken = sockets.table.take(number).unwrap();
        taken.map(|datagram| datagram.payload.to_vec())
    };

    let mut nic = LoopbackVirtioNic::new(server());
    let mut sockets = DatagramSockets::default();
    let number = sockets.table.open().unwrap();
    // The first look starts the card, and it stays on.
    sockets.table.bind(number, ([0; 4], 5000), || 0).unwrap();
    let quiet = (StreamPoll::Ready, true);
    datagram_hear_on_nic(port(&mut nic, arp, &mut sockets), quiet, budget).unwrap();
    assert_eq!(nic.inner.master, [true]);

    // What comes between two calls waits for the second. A question for the machine's hardware
    // address is answered, unless the machine may not be heard.
    let mut asks = vec![0xFF; 6];
    asks.extend(GATEWAY);
    asks.extend([0x08, 0x06, 0, 1, 8, 0, 6, 4, 0, 1]);
    asks.extend(GATEWAY);
    asks.extend(LAB_GATEWAY);
    asks.extend([0; 6]);
    asks.extend(LAB_IP);
    asks.resize(60, 0);
    nic.arrives(asks.clone());
    nic.arrives(datagram(5000, b"first"));
    nic.arrives(datagram(5001, b"nobody's"));
    nic.arrives(datagram(5000, b"second"));
    datagram_hear_on_nic(port(&mut nic, arp, &mut sockets), quiet, budget).unwrap();
    assert_eq!(said(&mut sockets, number).unwrap(), b"first");
    assert_eq!(said(&mut sockets, number).unwrap(), b"second");
    assert_eq!(said(&mut sockets, number), None);
    assert_eq!(nic.arp_sent, 1);
    nic.arrives(asks);
    let silent = (StreamPoll::Ready, false);
    datagram_hear_on_nic(port(&mut nic, arp, &mut sockets), silent, budget).unwrap();
    assert_eq!(nic.arp_sent, 1);

    // With another process ready, exactly one descriptor leaves this
    // virtqueue. A later call in the same turn may only use its inbox.
    let once = (StreamPoll::Once, true);
    let spent = (StreamPoll::None, true);
    nic.arrives(datagram(5000, b"now"));
    nic.arrives(datagram(5000, b"later"));
    datagram_hear_on_nic(port(&mut nic, arp, &mut sockets), once, budget).unwrap();
    assert_eq!(said(&mut sockets, number).unwrap(), b"now");
    assert_eq!(said(&mut sockets, number), None);
    datagram_hear_on_nic(port(&mut nic, arp, &mut sockets), spent, budget).unwrap();
    assert_eq!(said(&mut sockets, number), None);
    datagram_hear_on_nic(port(&mut nic, arp, &mut sockets), once, budget).unwrap();
    assert_eq!(said(&mut sockets, number).unwrap(), b"later");

    // A datagram leaves on the same link, and nothing is read for it.
    nic.arrives(datagram(5000, b"third"));
    let to = (LAB_GATEWAY, 7);
    let lent = port(&mut nic, arp, &mut sockets);
    datagram_send_on_nic(lent, 3, 5000, to, b"question", budget).unwrap();
    let [frame] = &nic.sent[..] else {
        panic!("{:?}", nic.sent);
    };
    let (eth, packet) = decode_eth(frame).unwrap();
    assert_eq!((eth.src, eth.dst), (NIC_MAC, GATEWAY));
    assert_ne!(eth.ethertype, ETHERTYPE_ARP);
    assert_eq!(
        (&packet[12..16], &packet[16..20]),
        (&LAB_IP[..], &LAB_GATEWAY[..])
    );
    assert_eq!(
        (&packet[4..6], &packet[20..24]),
        (&[0, 3][..], &[0x13, 0x88, 0, 7][..])
    );
    assert_eq!(&packet[28..36], b"question");
    assert_eq!(said(&mut sockets, number), None);

    // An exchange of another kind gets its own frames and the socket its datagrams, and the card
    // stays on after it.
    nic.arrives(datagram(5000, b"fourth"));
    let (host, path, mut out) = ("10.0.2.2", "/os-release", [0; 32]);
    let lent = port(&mut nic, arp, &mut sockets);
    let fetched = http_fetch_on_nic(
        lent,
        LAB_GATEWAY,
        18082,
        49153,
        host,
        path,
        &mut out,
        48,
        16,
        4,
    );
    assert_eq!((fetched, &out[..12]), (Ok((200, 12)), &b"ID=frankenos"[..]));
    assert_eq!(said(&mut sockets, number).unwrap(), b"third");
    assert_eq!(said(&mut sockets, number).unwrap(), b"fourth");
    assert_eq!(nic.inner.master, [true]);

    // Whoever sends without end does not keep the call for ever, nor fill the memory.
    for _ in 0..100 {
        nic.arrives(datagram(5000, b"flood"));
    }
    datagram_hear_on_nic(port(&mut nic, arp, &mut sockets), quiet, budget).unwrap();
    assert!(nic.rx_queue.len() > 50, "{}", nic.rx_queue.len());
    let mut waited = 0;
    while said(&mut sockets, number).is_some() {
        waited += 1;
    }
    assert_eq!(waited, 8);
    nic.rx_queue.clear();
    datagram_hear_on_nic(port(&mut nic, arp, &mut sockets), quiet, budget).unwrap();
    while said(&mut sockets, number).is_some() {}

    // A card that fails is off afterwards. The next look starts it anew.
    nic.inner.refuse = Some(BAR4 + 0x3000);
    let lent = port(&mut nic, arp, &mut sockets);
    let failed = datagram_send_on_nic(lent, 4, 5000, to, b"lost", budget);
    assert!(failed.is_err());
    assert_eq!(nic.inner.master, [true, false]);
    nic.inner.refuse = None;
    nic.arrives(datagram(5000, b"while it was off"));
    datagram_hear_on_nic(port(&mut nic, arp, &mut sockets), quiet, budget).unwrap();
    assert_eq!(said(&mut sockets, number), None);
    nic.arrives(datagram(5000, b"fifth"));
    datagram_hear_on_nic(port(&mut nic, arp, &mut sockets), quiet, budget).unwrap();
    assert_eq!(said(&mut sockets, number).unwrap(), b"fifth");
    assert_eq!(nic.inner.master, [true, false, true]);

    // So is one with a register that Frame does not let the driver reach, whatever has come.
    nic.arrives(datagram(5000, b"sixth"));
    nic.inner.refuse = Some(BAR4 + 0x3000);
    let heard = datagram_hear_on_nic(port(&mut nic, arp, &mut sockets), quiet, budget);
    assert_eq!(heard, Err("net_refused"));
    assert_eq!(said(&mut sockets, number).unwrap(), b"sixth");
    assert_eq!(nic.inner.master, [true, false, true, false]);
    nic.inner.refuse = None;
    datagram_hear_on_nic(port(&mut nic, arp, &mut sockets), quiet, budget).unwrap();

    // With the last socket the card goes off, and nobody can write to its pages any more.
    sockets.table.close(number).unwrap();
    datagram_hear_on_nic(port(&mut nic, arp, &mut sockets), quiet, budget).unwrap();
    assert_eq!(nic.inner.master, [true, false, true, false, true, false]);
    assert!(!nic.inner.poisoned);

    // One whose reset nobody confirms may still write: its pages are never used again.
    let number = sockets.table.open().unwrap();
    sockets.table.bind(number, ([0; 4], 5000), || 0).unwrap();
    datagram_hear_on_nic(port(&mut nic, arp, &mut sockets), quiet, budget).unwrap();
    nic.inner.stuck_after = Some(nic.inner.status_writes.len());
    sockets.table.close(number).unwrap();
    let stuck = datagram_hear_on_nic(port(&mut nic, arp, &mut sockets), quiet, budget);
    assert_eq!(stuck, Err("probe_poisoned"));
    assert!(nic.inner.poisoned);

    // What comes for a socket costs an exchange none of its steps.
    let fetches = |datagrams: usize, steps: usize| {
        let mut nic = LoopbackVirtioNic::new(server());
        let mut sockets = DatagramSockets::default();
        let budget = &mut fos_frame_sync::AllocBudget::unlimited();
        let number = sockets.table.open().unwrap();
        sockets.table.bind(number, ([0; 4], 5000), || 0).unwrap();
        datagram_hear_on_nic(port(&mut nic, arp, &mut sockets), quiet, budget).unwrap();
        for _ in 0..datagrams {
            nic.arrives(datagram(5000, b"x"));
        }
        let lent = port(&mut nic, arp, &mut sockets);
        let mut out = [0; 32];
        http_fetch_on_nic(
            lent,
            LAB_GATEWAY,
            18082,
            49153,
            host,
            path,
            &mut out,
            steps,
            16,
            4,
        )
        .is_ok()
    };
    let steps = (1..48).find(|steps| fetches(0, *steps)).unwrap();
    assert!(fetches(7, steps), "{steps}");
}

#[test]
fn boot_disk_first_read_completes_by_the_routed_interrupt() {
    use fos_boot::nucleus::read_boot_disk;

    // Frame routed entry 3: the first read names it as the queue's vector,
    // read back, and is reaped only after one more delivery. Every later
    // read polls.
    let mut disk = FakeDisk::new();
    disk.offered = VERSION_1;
    disk.completes = true;
    disk.msix_entry = Some(3);
    disk.irqs = vec![Some(1)];
    let (capacity, _, init) = read_boot_disk(&mut disk, 4, None).unwrap();
    assert!(init.is_none());
    assert!(matches!(disk.recorded, Some(Ok((n, _))) if n == capacity));
    assert_eq!((disk.vectors.clone(), disk.waits), (vec![3], 1));
    assert_eq!(disk.master, [true, false]);
    // Polling names no vector and never waits.
    let mut polled = FakeDisk::new();
    polled.offered = VERSION_1;
    polled.completes = true;
    read_boot_disk(&mut polled, 4, None).unwrap();
    assert_eq!((polled.vectors.len(), polled.waits), (0, 0));
    // No interrupt, or no new one, refuses the read; bus mastering ends off.
    for irqs in [vec![None], vec![Some(0)]] {
        let mut quiet = FakeDisk::new();
        quiet.offered = VERSION_1;
        quiet.completes = true;
        quiet.msix_entry = Some(0);
        quiet.irqs = irqs;
        assert_eq!(
            read_boot_disk(&mut quiet, 4, None).err(),
            Some("probe_no_interrupt")
        );
        assert_eq!((quiet.vectors.clone(), quiet.waits), (vec![0], 1));
        assert!(matches!(quiet.recorded, Some(Err("probe_no_interrupt"))));
        assert_eq!(quiet.master, [true, false]);
    }
}

#[test]
fn boot_disk_read_refuses_before_touching_and_ends_with_bus_mastering_off() {
    use fos_boot::nucleus::read_boot_disk;
    use fos_nucleus_region::virtio_pci;

    // The fake's layout is one Nucleus accepts.
    let parse = |disk: &FakeDisk| {
        let bars = disk.claim.bars.map(|bar| {
            bar.map(|b| virtio_pci::Bar {
                base: b.base,
                len: b.len,
                memory: b.memory,
            })
        });
        virtio_pci::parse(&disk.claim.config, &bars).map(|_| ())
    };
    assert_eq!(parse(&FakeDisk::new()), Ok(()));

    // Refused before any register, page or bus-master change: a function
    // that is not virtio, a window the claim did not map, bus mastering
    // that will not switch on.
    let mut not_virtio = FakeDisk::new();
    not_virtio.claim.config[0] = 0;
    let mut unmapped = FakeDisk::new();
    unmapped.claim.mapped[4] = None;
    // Each window in turn (common, ISR, device, notify) moved to BAR1, clear
    // of MSI-X, which x86 leaves unmapped.
    let in_bar1 = [0x4C, 0x5C, 0x6C, 0x7C].map(|cap| {
        let mut disk = FakeDisk::new();
        disk.claim.config[cap + 4] = 1;
        disk.claim.config[cap + 8..cap + 16].copy_from_slice(&[0, 0xC, 0, 0, 0, 1, 0, 0]);
        assert_eq!(parse(&disk), Ok(()), "{cap:#x}");
        (disk, "disk_unmapped", vec![])
    });
    let mut no_master = FakeDisk::new();
    no_master.master_refused[1] = true;
    for (mut disk, reason, master) in [
        (not_virtio, "disk_layout", vec![]),
        (unmapped, "disk_unmapped", vec![]),
        (no_master, "disk_bus_master", vec![true]),
    ]
    .into_iter()
    .chain(in_bar1)
    {
        assert_eq!(read_boot_disk(&mut disk, 4, None).err(), Some(reason));
        assert_eq!(
            (disk.registers, disk.pages, disk.master),
            (0, 0, master),
            "{reason}"
        );
        assert_eq!(disk.recorded, Some(Err(reason)));
        assert_eq!(disk.volume, Some(Err(reason)));
        assert_eq!(disk.data, Some(Err(reason)));
        assert!(!disk.poisoned);
    }

    // A device that offers nothing: refused by the transport, reset
    // confirmed, bus mastering on only around the attempt.
    let mut empty = FakeDisk::new();
    assert_eq!(
        read_boot_disk(&mut empty, 4, None).err(),
        Some("probe_transport")
    );
    assert!(empty.registers > 0);
    assert_eq!(empty.master, [true, false]);
    assert!(!empty.poisoned);
    assert_eq!(empty.recorded, Some(Err("probe_transport")));
    assert_eq!(empty.volume, Some(Err("probe_transport")));
    assert_eq!(empty.data, Some(Err("probe_transport")));
    // Two sessions, the probe's and blockd's backend opening, each reset.
    let session = empty.status_writes.len() / 2;
    assert_eq!(
        empty.status_writes[..session],
        empty.status_writes[session..]
    );

    // A reset that never completes in the backend's session poisons the
    // loan too.
    let mut late = FakeDisk::new();
    late.stuck_after = Some(session);
    assert_eq!(
        read_boot_disk(&mut late, 4, None).err(),
        Some("probe_transport")
    );
    assert_eq!(late.volume, Some(Err("probe_poisoned")));
    assert_eq!(late.data, Some(Err("probe_poisoned")));
    assert_eq!(late.master, [true, false]);
    assert!(late.poisoned);

    // A reset that never completes poisons the loan.
    let mut stuck = FakeDisk::new();
    stuck.status = 0x40;
    assert_eq!(
        read_boot_disk(&mut stuck, 4, None).err(),
        Some("probe_poisoned")
    );
    assert_eq!(stuck.master, [true, false]);
    assert!(stuck.poisoned);
    // Nothing more reaches the device: only the one session's two resets.
    assert_eq!(stuck.status_writes, [0, 0]);
    assert_eq!(stuck.volume, Some(Err("probe_poisoned")));
    assert_eq!(stuck.data, Some(Err("probe_poisoned")));

    // A register Frame refuses fails the read even though the probe ran.
    let mut refused = FakeDisk::new();
    refused.refuse = Some(BAR4 + 0x14);
    assert_eq!(
        read_boot_disk(&mut refused, 4, None).err(),
        Some("disk_refused")
    );
    assert_eq!(refused.master, [true, false]);
    assert_eq!(refused.volume, Some(Err("disk_refused")));
    assert_eq!(refused.data, Some(Err("disk_refused")));

    // Bus mastering that will not switch off poisons the loan.
    let mut on = FakeDisk::new();
    on.master_refused[0] = true;
    assert_eq!(
        read_boot_disk(&mut on, 4, None).err(),
        Some("disk_bus_master")
    );
    assert_eq!(on.master, [true, false]);
    assert!(on.poisoned);
    assert_eq!(on.volume, Some(Err("disk_bus_master")));
    assert_eq!(on.data, Some(Err("disk_bus_master")));
}

/// A backend that counts what reaches it.
struct Counted {
    disk: fos_nucleus_region::block_ring::SimDisk<512>,
    reads: Vec<u64>,
    writes: usize,
    fail_from: Option<u64>,
    /// Every request in order: `b'r'` or `b'w'` and its block.
    log: Vec<(u8, u64)>,
    /// Writes are refused with a status (`Some(Err(_))`) or reported done but
    /// dropped (`Some(Ok(()))`).
    write_fault: Option<Result<(), fos_nucleus_region::block_ring::BlockStatus>>,
}

impl fos_nucleus_region::block_ring::BlockBackend<512> for Counted {
    fn blocks(&self) -> u64 {
        self.disk.blocks()
    }

    fn read_blocks(
        &mut self,
        lba: u64,
        dst: &mut [[u8; 512]],
    ) -> Result<(), fos_nucleus_region::block_ring::BlockStatus> {
        self.reads.push(lba);
        self.log.push((b'r', lba));
        if self.fail_from.is_some_and(|n| lba >= n) {
            return Err(fos_nucleus_region::block_ring::BlockStatus::MediaError);
        }
        self.disk.read_blocks(lba, dst)
    }

    fn write_blocks(
        &mut self,
        lba: u64,
        src: &[[u8; 512]],
    ) -> Result<(), fos_nucleus_region::block_ring::BlockStatus> {
        self.writes += 1;
        self.log.push((b'w', lba));
        match self.write_fault {
            Some(fault) => fault,
            None => self.disk.write_blocks(lba, src),
        }
    }
}

/// A 128-block disk with a GPT as UEFI writes one (entries at LBA 2 to 33)
/// naming `parts` as (type, first, last); block `b` holds `b` in each byte.
fn gpt_disk(parts: &[([u8; 16], u64, u64)]) -> Counted {
    sized_gpt_disk(128, parts)
}

/// A GPT disk of `total` blocks naming `parts`; block `b` past the table is
/// filled with `b as u8`.
fn sized_gpt_disk(total: u64, parts: &[([u8; 16], u64, u64)]) -> Counted {
    use fos_nucleus_region::block_ring::{BlockBackend, SimDisk, crc32_ieee};
    let mut alloc = fos_frame_sync::AllocBudget::unlimited();
    let mut disk = SimDisk::<512>::try_new(total, &mut alloc).unwrap();
    let mut entries = vec![0u8; 128 * 128];
    for (i, &(kind, first, last)) in parts.iter().enumerate() {
        let e = &mut entries[i * 128..(i + 1) * 128];
        e[..16].copy_from_slice(&kind);
        e[16..32].copy_from_slice(&[i as u8 + 1; 16]);
        e[32..40].copy_from_slice(&first.to_le_bytes());
        e[40..48].copy_from_slice(&last.to_le_bytes());
    }
    let mut h = [0u8; 512];
    h[..8].copy_from_slice(b"EFI PART");
    h[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
    h[12..16].copy_from_slice(&92u32.to_le_bytes());
    for (at, value) in [
        (24, 1u64),
        (32, total - 1),
        (40, 34),
        (48, total - 34),
        (72, 2),
    ] {
        h[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }
    h[80..84].copy_from_slice(&128u32.to_le_bytes());
    h[84..88].copy_from_slice(&128u32.to_le_bytes());
    h[88..92].copy_from_slice(&crc32_ieee(&entries).to_le_bytes());
    let crc = crc32_ieee(&h[..92]);
    h[16..20].copy_from_slice(&crc.to_le_bytes());
    for b in 34..total {
        disk.write_blocks(b, &[[b as u8; 512]]).unwrap();
    }
    disk.write_blocks(1, &[h]).unwrap();
    for (i, chunk) in entries.chunks(512).enumerate() {
        disk.write_blocks(2 + i as u64, &[chunk.try_into().unwrap()])
            .unwrap();
    }
    Counted {
        disk,
        reads: Vec::new(),
        writes: 0,
        fail_from: None,
        log: Vec::new(),
        write_fault: None,
    }
}

#[test]
fn boot_volume_finds_the_esp_through_blockd_and_reads_only_inside_it() {
    use fos_boot::nucleus::{ESP_TYPE, read_boot_volume};
    let mut alloc = fos_frame_sync::AllocBudget::unlimited();
    let parts = [([7; 16], 40, 47), (ESP_TYPE, 48, 79), (ESP_TYPE, 80, 93)];
    let header_and_entries: Vec<u64> = (1..=33).collect();

    // The first ESP in table order, read at its first block; the read past
    // its end and the write never reach the disk.
    let mut disk = gpt_disk(&parts);
    assert_eq!(
        read_boot_volume(&mut disk, None, &mut alloc),
        Ok((48, 32, [48; 512], None))
    );
    let mut want = header_and_entries.clone();
    want.push(48);
    assert_eq!((disk.reads, disk.writes), (want, 0));

    // No ESP, a damaged table, a disk that fails.
    let mut none = gpt_disk(&parts[..1]);
    assert_eq!(
        read_boot_volume(&mut none, None, &mut alloc),
        Err("volume_no_esp")
    );
    assert_eq!(none.reads, header_and_entries);
    let mut torn = gpt_disk(&parts);
    let mut block = [[0u8; 512]];
    fos_nucleus_region::block_ring::BlockBackend::read_blocks(&mut torn.disk, 2, &mut block)
        .unwrap();
    block[0][130] ^= 1;
    fos_nucleus_region::block_ring::BlockBackend::write_blocks(&mut torn.disk, 2, &block).unwrap();
    assert_eq!(
        read_boot_volume(&mut torn, None, &mut alloc),
        Err("volume_gpt")
    );
    let mut failing = gpt_disk(&parts);
    failing.fail_from = Some(5);
    assert_eq!(
        read_boot_volume(&mut failing, None, &mut alloc),
        Err("volume_device")
    );
    assert_eq!(failing.reads, [1, 2, 3, 4, 5]);
    // The ESP's own block failing is a refused read.
    let mut esp_fails = gpt_disk(&parts);
    esp_fails.fail_from = Some(48);
    assert_eq!(
        read_boot_volume(&mut esp_fails, None, &mut alloc),
        Err("volume_read")
    );
    assert_eq!(esp_fails.writes, 0);
}

/// The FAT16 ESP `esp_disk` writes: one reserved sector, two 17-sector FATs,
/// 32 root sectors, then one sector per cluster from volume block 67.
const ESP_AT: u64 = 64;
const ESP_LEN: u64 = 4200;
const ESP_ROOT: u64 = 35;
const ESP_DATA: u64 = 67;

fn put(disk: &mut Counted, block: u64, bytes: &[u8]) {
    use fos_nucleus_region::block_ring::BlockBackend;
    let mut sector = [0u8; 512];
    sector[..bytes.len()].copy_from_slice(bytes);
    disk.disk.write_blocks(ESP_AT + block, &[sector]).unwrap();
}

fn set_fat(disk: &mut Counted, cluster: u16, next: u16) {
    use fos_nucleus_region::block_ring::BlockBackend;
    for copy in 0..2 {
        let block = ESP_AT + 1 + copy * 17 + u64::from(cluster) / 256;
        let mut sector = [[0u8; 512]];
        disk.disk.read_blocks(block, &mut sector).unwrap();
        let at = usize::from(cluster) % 256 * 2;
        sector[0][at..at + 2].copy_from_slice(&next.to_le_bytes());
        disk.disk.write_blocks(block, &sector).unwrap();
    }
}

fn dir_entry(name: &[u8; 11], attr: u8, cluster: u16, size: u32) -> [u8; 32] {
    let mut e = [0u8; 32];
    e[..11].copy_from_slice(name);
    e[11] = attr;
    e[26..28].copy_from_slice(&cluster.to_le_bytes());
    e[28..32].copy_from_slice(&size.to_le_bytes());
    e
}

/// A GPT disk whose one ESP holds FAT16 with `/EFI/FOS/<name>` of `size`
/// bytes, `archive` laid out in the clusters `chain` names, in order. A
/// volume label, a deleted entry and a long-name part come before the
/// entries looked for.
fn esp_disk(archive: &[u8], name: &[u8; 11], size: u32, chain: &[u16]) -> Counted {
    let parts = [(fos_boot::nucleus::ESP_TYPE, ESP_AT, ESP_AT + ESP_LEN - 1)];
    let mut disk = sized_gpt_disk(ESP_AT + ESP_LEN + 34, &parts);
    let mut boot = [0u8; 512];
    boot[11..13].copy_from_slice(&512u16.to_le_bytes());
    boot[13] = 1;
    boot[14..16].copy_from_slice(&1u16.to_le_bytes());
    boot[16] = 2;
    boot[17..19].copy_from_slice(&512u16.to_le_bytes());
    boot[19..21].copy_from_slice(&(ESP_LEN as u16).to_le_bytes());
    boot[22..24].copy_from_slice(&17u16.to_le_bytes());
    boot[510..].copy_from_slice(&[0x55, 0xAA]);
    put(&mut disk, 0, &boot);
    for block in 1..ESP_DATA {
        put(&mut disk, block, &[]);
    }
    for (cluster, next) in [(0, 0xFFF8), (1, 0xFFFF), (2, 0xFFFF), (3, 0xFFFF)] {
        set_fat(&mut disk, cluster, next);
    }
    for (i, &c) in chain.iter().enumerate() {
        set_fat(&mut disk, c, chain.get(i + 1).copied().unwrap_or(0xFFFF));
    }
    let mut deleted = dir_entry(b"EFI        ", 0x10, 9, 0);
    deleted[0] = 0xE5;
    let root = [
        dir_entry(b"FRANKENOS  ", 0x08, 0, 0),
        deleted,
        dir_entry(b"EFI        ", 0x10, 2, 0),
    ];
    put(&mut disk, ESP_ROOT, &root.concat());
    let efi = [
        dir_entry(b".          ", 0x10, 2, 0),
        dir_entry(b"..         ", 0x10, 0, 0),
        dir_entry(b"FOS        ", 0x10, 3, 0),
    ];
    put(&mut disk, ESP_DATA, &efi.concat());
    let fos = [
        dir_entry(b".          ", 0x10, 3, 0),
        dir_entry(b"..         ", 0x10, 2, 0),
        dir_entry(b"BOOTFS  BIN", 0x0F, 0, 0),
        dir_entry(b"BOOT    CFG", 0x20, 4000, 5),
        dir_entry(name, 0x20, chain[0], size),
    ];
    put(&mut disk, ESP_DATA + 1, &fos.concat());
    for (i, &c) in chain.iter().enumerate() {
        let bytes = archive.get(i * 512..(i + 1) * 512).unwrap_or(&[]);
        put(&mut disk, ESP_DATA + u64::from(c) - 2, bytes);
    }
    disk
}

#[test]
fn boot_volume_rereads_the_sealed_bootfs_page_from_its_esp() {
    use fos_boot::nucleus::read_boot_volume;
    use fos_nucleus_region::bootfs::{
        BootfsArchive, BootfsError, BootfsInput, MODE_READ, build_bootfs,
    };
    let mut alloc = fos_frame_sync::AllocBudget::unlimited();
    let release = b"NAME=FrankenOS\nID=frankenos\n";
    let input = BootfsInput {
        path: "/etc/os-release",
        mode: MODE_READ,
        body: release,
    };
    let built = build_bootfs(&[input], &mut alloc).unwrap();
    let image = built.image.as_slice().to_vec();
    assert_eq!(image.len(), 8192);
    let mount = |alloc: &mut fos_frame_sync::AllocBudget| {
        let mut archive = BootfsArchive::mount(&image, Some(built.root_digest), alloc).unwrap();
        let file = archive.open_sealed("/etc/os-release", alloc).unwrap();
        assert_eq!((file.body_offset, file.page_count), (4096, 1));
        (archive, file)
    };
    // The archive's 16 sectors in clusters out of order: the page, file
    // sectors 8 to 15, lies in clusters 14, 26, 15, 25, 16, 24, 17 and 23.
    let chain: Vec<u16> = (0..8).flat_map(|i| [10 + i, 30 - i]).collect();
    let page: Vec<u64> = chain[8..]
        .iter()
        .map(|&c| ESP_AT + ESP_DATA + u64::from(c) - 2)
        .collect();
    let name = b"BOOTFS  BIN";
    let mut boot = [[0u8; 512]];
    let fresh = || esp_disk(&image, name, 8192, &chain);
    fos_nucleus_region::block_ring::BlockBackend::read_blocks(&mut fresh().disk, ESP_AT, &mut boot)
        .unwrap();

    // Without a seal nothing past the volume's first block is read.
    let mut disk = fresh();
    assert_eq!(
        read_boot_volume(&mut disk, None, &mut alloc),
        Ok((ESP_AT, ESP_LEN, boot[0], None))
    );
    assert_eq!(disk.reads.last(), Some(&ESP_AT));

    // The page is reread through the volume, block by block along the chain,
    // and verified; nothing is written and nothing outside the ESP is read.
    let mut disk = fresh();
    let (mut archive, file) = mount(&mut alloc);
    assert_eq!(
        read_boot_volume(&mut disk, Some((&mut archive, file)), &mut alloc),
        Ok((ESP_AT, ESP_LEN, boot[0], Some(ESP_DATA + 12)))
    );
    assert_eq!(disk.reads[disk.reads.len() - 8..], page);
    assert!(
        disk.reads
            .iter()
            .all(|&b| (1..=33).contains(&b) || (ESP_AT..ESP_AT + ESP_LEN).contains(&b))
    );
    assert_eq!(disk.writes, 0);
    assert!(archive.evidence().is_empty());

    // One flipped bit in the page on disk is refused, with evidence.
    let mut disk = fresh();
    let (mut archive, file) = mount(&mut alloc);
    let mut block = [[0u8; 512]];
    fos_nucleus_region::block_ring::BlockBackend::read_blocks(&mut disk.disk, page[0], &mut block)
        .unwrap();
    block[0][3] ^= 0x10;
    fos_nucleus_region::block_ring::BlockBackend::write_blocks(&mut disk.disk, page[0], &block)
        .unwrap();
    assert_eq!(
        read_boot_volume(&mut disk, Some((&mut archive, file)), &mut alloc),
        Err("reread_hash")
    );
    let evidence = archive.evidence();
    assert_eq!(evidence.len(), 1);
    assert_eq!(
        (evidence[0].error, evidence[0].page_index),
        (BootfsError::PageHashMismatch, 0)
    );

    // A file of another size, another name, a chain that ends, frees or
    // turns bad before the page, and a disk that fails on the page.
    let reread = |mut disk: Counted| {
        let (mut archive, file) = mount(&mut fos_frame_sync::AllocBudget::unlimited());
        let got = read_boot_volume(
            &mut disk,
            Some((&mut archive, file)),
            &mut fos_frame_sync::AllocBudget::unlimited(),
        );
        assert_eq!(disk.writes, 0);
        got.map(|v| v.3)
    };
    assert_eq!(
        reread(esp_disk(&image, name, 8704, &chain)),
        Err("reread_size")
    );
    assert_eq!(
        reread(esp_disk(&image, name, 4096, &chain[..8])),
        Err("reread_size")
    );
    assert_eq!(
        reread(esp_disk(&image, b"BOOTFS  BAK", 8192, &chain)),
        Err("reread_missing")
    );
    // The link into the page's first cluster: an end (either marker), a free
    // or reserved cluster, a bad one, one past the data area.
    for next in [0xFFFF, 0xFFF8, 0, 1, 0xFFF7, 4135] {
        let mut disk = fresh();
        set_fat(&mut disk, chain[7], next);
        assert_eq!(reread(disk), Err("reread_chain"), "{next:#x}");
    }
    // On the link into the page's last cluster too, where no later link is read.
    for next in [0xFFF7, 4135] {
        let mut disk = fresh();
        set_fat(&mut disk, chain[14], next);
        assert_eq!(reread(disk), Err("reread_chain"), "{next:#x}");
    }
    // A directory where the file should be, and a file where a directory should.
    let mut disk = fresh();
    let mut fos = [[0u8; 512]];
    fos_nucleus_region::block_ring::BlockBackend::read_blocks(
        &mut disk.disk,
        ESP_AT + ESP_DATA + 1,
        &mut fos,
    )
    .unwrap();
    fos[0][4 * 32 + 11] = 0x10;
    put(&mut disk, ESP_DATA + 1, &fos[0]);
    assert_eq!(reread(disk), Err("reread_missing"));
    let mut disk = fresh();
    let root = [dir_entry(b"EFI        ", 0x20, 2, 0)];
    put(&mut disk, ESP_ROOT, &root.concat());
    assert_eq!(reread(disk), Err("reread_missing"));
    // The size in the 32-bit field when the 16-bit one is zero.
    let mut disk = fresh();
    let mut wide = boot[0];
    wide[19..21].copy_from_slice(&[0, 0]);
    wide[32..36].copy_from_slice(&(ESP_LEN as u32).to_le_bytes());
    put(&mut disk, 0, &wide);
    assert_eq!(reread(disk), Ok(Some(ESP_DATA + 12)));
    let mut disk = fresh();
    disk.fail_from = Some(page[0]);
    assert_eq!(reread(disk), Err("reread_read"));

    // A directory that never ends loops no further than the volume has clusters.
    let mut disk = fresh();
    put(
        &mut disk,
        ESP_DATA + 1,
        &[dir_entry(b"OTHER   BIN", 0x20, 40, 1); 16].concat(),
    );
    set_fat(&mut disk, 3, 3);
    assert_eq!(reread(disk), Err("reread_chain"));
    // One that ends at either end marker holds no more entries.
    for end in [0xFFF8, 0xFFFF] {
        let mut disk = fresh();
        put(
            &mut disk,
            ESP_DATA + 1,
            &[dir_entry(b"OTHER   BIN", 0x20, 40, 1); 16].concat(),
        );
        set_fat(&mut disk, 3, end);
        assert_eq!(reread(disk), Err("reread_missing"), "{end:#x}");
    }

    // Only FAT16 with 512-byte sectors that fits the volume is read.
    let past = (ESP_LEN as u16 + 1).to_le_bytes();
    let layouts: [(usize, &[u8]); 10] = [
        (11, &[0, 16]),       // 4096-byte sectors
        (13, &[0]),           // no sectors a cluster
        (13, &[3]),           // three sectors a cluster
        (17, &[8, 0]),        // root directory not whole sectors
        (19, &[0, 0]),        // no size at all
        (19, &past),          // larger than the volume
        (19, &[0xA0, 0x0F]),  // 4000 blocks: too few clusters for FAT16
        (22, &[0, 0]),        // no 16-bit FAT, as FAT32
        (22, &[1, 0]),        // a FAT too small for every cluster
        (510, &[0x55, 0xAB]), // no boot signature
    ];
    for (at, bytes) in layouts {
        let mut disk = fresh();
        let mut bad = boot[0];
        bad[at..at + bytes.len()].copy_from_slice(bytes);
        put(&mut disk, 0, &bad);
        assert_eq!(reread(disk), Err("reread_layout"), "{at} {bytes:?}");
    }
}

#[test]
fn esp_lookup_maps_bytes_along_clusters_of_several_sectors() {
    use fos_boot::esp::{EspError, EspFile, Fat16, SECTOR};
    // FAT16 with four sectors a cluster: one reserved sector, one 32-sector
    // FAT, 32 root sectors, data from block 65, 4983 clusters.
    let mut boot = [0u8; SECTOR];
    boot[11..13].copy_from_slice(&512u16.to_le_bytes());
    boot[13] = 4;
    boot[14..16].copy_from_slice(&1u16.to_le_bytes());
    boot[16] = 1;
    boot[17..19].copy_from_slice(&512u16.to_le_bytes());
    boot[22..24].copy_from_slice(&32u16.to_le_bytes());
    boot[32..36].copy_from_slice(&20000u32.to_le_bytes());
    boot[510..].copy_from_slice(&[0x55, 0xAA]);
    assert_eq!(Fat16::parse(&boot, 19999).err(), Some(EspError::Layout));
    let fat16 = Fat16::parse(&boot, 20000).unwrap();
    // A 12-sector file in clusters 7, 300 and 8.
    let mut fat = vec![0u16; 32 * 256];
    fat[7] = 300;
    fat[300] = 8;
    fat[8] = 0xFFFF;
    let mut reads = Vec::new();
    let mut read = |block: u64, out: &mut [u8; SECTOR]| {
        reads.push(block);
        let at = usize::try_from(block - 1).map_err(|_| EspError::Read)? * 256;
        for (bytes, entry) in out
            .as_chunks_mut::<2>()
            .0
            .iter_mut()
            .zip(&fat[at..at + 256])
        {
            *bytes = entry.to_le_bytes();
        }
        Ok(())
    };
    let file = EspFile {
        first_cluster: 7,
        size: 6144,
    };
    // Sectors 4 to 9: all of cluster 300, then the first two of cluster 8.
    let mut out = [0; 6];
    fat16.blocks(file, 2048, &mut out, &mut read).unwrap();
    assert_eq!(out, [1257, 1258, 1259, 1260, 89, 90]);
    let mut last = [0; 2];
    fat16.blocks(file, 5120, &mut last, &mut read).unwrap();
    assert_eq!(last, [91, 92]);
    // Past the file's end, or not on a sector, nothing is mapped.
    for (offset, len) in [(5632, 2), (6144, 1), (1, 1), (511, 1)] {
        let mut out = vec![0; len];
        assert_eq!(
            fat16.blocks(file, offset, &mut out, &mut read),
            Err(EspError::Missing),
            "{offset}"
        );
    }
    // A chain shorter than its size is refused when the walk reaches its end.
    let short = EspFile { size: 8192, ..file };
    assert_eq!(
        fat16.blocks(short, 6144, &mut [0], &mut read),
        Err(EspError::Chain)
    );
    assert!(reads.iter().all(|&b| b == 1 || b == 2));
}

/// Every block of a counted disk, read without counting.
fn snapshot(disk: &mut Counted) -> Vec<[u8; 512]> {
    use fos_nucleus_region::block_ring::BlockBackend;
    (0..disk.disk.blocks())
        .map(|b| {
            let mut block = [[0u8; 512]];
            disk.disk.read_blocks(b, &mut block).unwrap();
            block[0]
        })
        .collect()
}

#[test]
fn boot_data_write_holds_its_flush_until_the_block_is_on_disk() {
    use fos_boot::nucleus::{DATA_MAGIC, DATA_TYPE, ESP_TYPE, data_record, write_boot_data};
    let mut alloc = fos_frame_sync::AllocBudget::unlimited();
    let parts = [
        (ESP_TYPE, 40, 71),
        ([7; 16], 72, 79),
        (DATA_TYPE, 80, 89),
        (DATA_TYPE, 90, 94),
    ];
    let esp = [0x5A; 512];
    let record = data_record(&esp);
    assert_eq!(record[..16], DATA_MAGIC);
    assert_eq!(record[16..24], fos_frame_pci::fnv1a64(&esp).to_le_bytes());
    assert!(record[24..].iter().all(|&b| b == 0));
    assert_ne!(record, data_record(&[0x5B; 512]));

    // The first data partition, written once at its first block between the
    // table reads and the read back; every other block is as it was.
    let mut disk = gpt_disk(&parts);
    let before = snapshot(&mut disk);
    assert_eq!(
        write_boot_data(&mut disk, &record, &mut alloc),
        Ok(Some((80, 10)))
    );
    let mut want: Vec<(u8, u64)> = (1..=33).map(|b| (b'r', b)).collect();
    want.extend([(b'w', 80), (b'r', 80)]);
    assert_eq!(disk.log, want);
    let after = snapshot(&mut disk);
    for (b, (old, new)) in before.iter().zip(&after).enumerate() {
        assert_eq!(new, if b == 80 { &record } else { old }, "block {b}");
    }

    // Without a data partition nothing is written.
    let mut none = gpt_disk(&parts[..2]);
    assert_eq!(write_boot_data(&mut none, &record, &mut alloc), Ok(None));
    assert_eq!(none.writes, 0);

    // A device that refuses the write, or offers only reading, leaves the
    // block as it was; one that loses it fails the read back.
    use fos_nucleus_region::block_ring::BlockStatus;
    for (status, reason) in [
        (BlockStatus::MediaError, "data_device"),
        (BlockStatus::DeviceGone, "data_device"),
        (BlockStatus::Denied, "data_read_only"),
    ] {
        let mut refusing = gpt_disk(&parts);
        refusing.write_fault = Some(Err(status));
        assert_eq!(
            write_boot_data(&mut refusing, &record, &mut alloc),
            Err(reason)
        );
        assert_eq!(refusing.writes, 1);
        assert_eq!(snapshot(&mut refusing)[80], before[80]);
    }
    let mut losing = gpt_disk(&parts);
    losing.write_fault = Some(Ok(()));
    assert_eq!(
        write_boot_data(&mut losing, &record, &mut alloc),
        Err("data_readback")
    );

    // A table that cannot be read, or is damaged, writes nothing.
    let mut failing = gpt_disk(&parts);
    failing.fail_from = Some(5);
    assert_eq!(
        write_boot_data(&mut failing, &record, &mut alloc),
        Err("data_device")
    );
    let mut torn = gpt_disk(&parts);
    let mut block = [[0u8; 512]];
    fos_nucleus_region::block_ring::BlockBackend::read_blocks(&mut torn.disk, 2, &mut block)
        .unwrap();
    block[0][130] ^= 1;
    fos_nucleus_region::block_ring::BlockBackend::write_blocks(&mut torn.disk, 2, &block).unwrap();
    assert_eq!(
        write_boot_data(&mut torn, &record, &mut alloc),
        Err("data_gpt")
    );
    assert_eq!((failing.writes, torn.writes), (0, 0));
}

#[test]
fn fos_bufr8_frm17_three_backend_conformance_and_seeded_divergences() {
    use fos_frame_aarch64::seam::ArmFrameBackend;
    use fos_frame_api::Provenance;
    use fos_frame_api::seam::{
        BackendKind, DivergenceReason, SEAM_VECTORS, SeamVector, SeededDefect,
        SimulatedFrameBackend, compare_backends,
    };
    use fos_frame_x86_64::seam::X86FrameBackend;

    // 1. Clean three-backend run: Simulated + x86_64 + aarch64 MUST agree on every
    // supported & refused vector and classify 16K-on-x86_64 and MTE separately.
    let mut sim = SimulatedFrameBackend::new();
    let mut x86 = X86FrameBackend::new(Provenance::Simulated);
    let mut arm = ArmFrameBackend::new(Provenance::Simulated);
    let clean = compare_backends(&mut sim, &mut x86, &mut arm);
    assert!(clean.is_conformant(), "clean report: {clean:?}");
    assert_eq!(clean.total_vectors, SEAM_VECTORS.len());
    assert_eq!(clean.identical_supported, 3);
    assert_eq!(clean.identical_refused, 7);
    assert_eq!(clean.classified_unsupported, 2);
    assert_eq!(clean.first_divergence, None);

    // 2. Seeded single-backend defects on EACH of the three backends MUST be caught
    // at the exact first differing vector and backend.
    let x86_wx = compare_backends(
        &mut SimulatedFrameBackend::new(),
        &mut X86FrameBackend::with_seeded_defect(Provenance::Simulated, SeededDefect::AllowWx4K),
        &mut ArmFrameBackend::new(Provenance::Simulated),
    );
    assert!(!x86_wx.is_conformant());
    let div = x86_wx.first_divergence.expect("x86 wx divergence");
    assert_eq!(div.vector, SeamVector::RefuseWx4K);
    assert_eq!(div.right, BackendKind::X86_64);
    assert_eq!(div.reason, DivergenceReason::BackendOutcomeMismatch);

    let arm_mte = compare_backends(
        &mut SimulatedFrameBackend::new(),
        &mut X86FrameBackend::new(Provenance::Simulated),
        &mut ArmFrameBackend::with_seeded_defect(
            Provenance::Simulated,
            SeededDefect::ClaimMteSupported,
        ),
    );
    assert!(!arm_mte.is_conformant());
    let div = arm_mte.first_divergence.expect("arm mte divergence");
    assert_eq!(div.vector, SeamVector::HardwareMteTagCheck);
    assert_eq!(div.left, BackendKind::Aarch64);
    assert_eq!(
        div.reason,
        DivergenceReason::UnimplementedVectorNotClassifiedUnsupported
    );

    let x86_16k = compare_backends(
        &mut SimulatedFrameBackend::new(),
        &mut X86FrameBackend::with_seeded_defect(
            Provenance::Simulated,
            SeededDefect::Misclassify16K,
        ),
        &mut ArmFrameBackend::new(Provenance::Simulated),
    );
    assert!(!x86_16k.is_conformant());
    let div = x86_16k.first_divergence.expect("x86 16k divergence");
    assert_eq!(div.vector, SeamVector::Granule16KLeafRoExec);
    assert_eq!(
        div.reason,
        DivergenceReason::UnimplementedVectorNotClassifiedUnsupported
    );

    let sim_own = compare_backends(
        &mut SimulatedFrameBackend::with_seeded_defect(SeededDefect::MutateOwnershipOnRefusal),
        &mut X86FrameBackend::new(Provenance::Simulated),
        &mut ArmFrameBackend::new(Provenance::Simulated),
    );
    assert!(!sim_own.is_conformant());
    let div = sim_own.first_divergence.expect("sim ownership divergence");
    assert_eq!(div.vector, SeamVector::RefuseForbiddenFrameKind);
    assert_eq!(div.reason, DivergenceReason::BackendOutcomeMismatch);

    let arm_gw = compare_backends(
        &mut SimulatedFrameBackend::new(),
        &mut X86FrameBackend::new(Provenance::Simulated),
        &mut ArmFrameBackend::with_seeded_defect(
            Provenance::Simulated,
            SeededDefect::AllowOffGatewaySyscall,
        ),
    );
    assert!(!arm_gw.is_conformant());
    let div = arm_gw.first_divergence.expect("arm off-gateway divergence");
    assert_eq!(div.vector, SeamVector::RefuseOffGatewaySyscall);
    assert_eq!(div.right, BackendKind::Aarch64);
}
