//! Dedicated `LAB.05` G1 controlled boot-order fault-injection hook (`fos-bh532`, `fos-qqqcg`).
//!
//! Strictly `#![forbid(unsafe_code)]` and inert (`#[inline(always)]` no-ops) unless the
//! dedicated `lab-boot-order` Cargo feature is explicitly compiled in. No configuration file
//! or ESP artifact can ever activate this path in an ordinary `fos-boot.efi` image.
#![forbid(unsafe_code)]

/// Maximum permitted byte length of `\EFI\FOS\LAB05.IN` in the dedicated lab image.
#[cfg(feature = "lab-boot-order")]
pub const MAX_LAB_ORDER_BYTES: usize = 512;

/// UTF-16LE NUL-terminated 8.3 path `\EFI\FOS\LAB05.IN`.
#[cfg(all(target_os = "uefi", feature = "lab-boot-order"))]
pub const LAB_ORDER_PATH_UTF16: &[u16] = &[
    b'\\' as u16,
    b'E' as u16,
    b'F' as u16,
    b'I' as u16,
    b'\\' as u16,
    b'F' as u16,
    b'O' as u16,
    b'S' as u16,
    b'\\' as u16,
    b'L' as u16,
    b'A' as u16,
    b'B' as u16,
    b'0' as u16,
    b'5' as u16,
    b'.' as u16,
    b'I' as u16,
    b'N' as u16,
    0,
];

/// Controlled action selected from `\EFI\FOS\LAB05.IN` in the dedicated `lab-boot-order` image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LabOrderAction {
    Normal,
    #[cfg(feature = "lab-boot-order")]
    EmitOrderFault,
    #[cfg(feature = "lab-boot-order")]
    EmitDecoyRefusal,
}

#[cfg(feature = "lab-boot-order")]
impl LabOrderAction {
    /// Parse `\EFI\FOS\LAB05.IN` lines deterministically (matching `fos-lab`
    /// `run_simulated_boot_order_model` 1-for-1).
    ///
    /// First matching fault directive in stream order selects the action:
    /// - `order_fault=ready_before_handoff` -> `EmitOrderFault` (`StageOutOfOrder`)
    /// - `decoy_refusal=decoy_same_exit` -> `EmitDecoyRefusal` (`BootStageFailed`, same exit 0)
    /// - `nop=*` and `checkpoint=*` are non-fault workload steps stripped by `ddmin`
    ///   (reducing the 6-input initial workload down to the exact 2-input minimal reproducer).
    pub fn parse(raw: &[u8]) -> Self {
        let Ok(text) = core::str::from_utf8(raw) else {
            return Self::Normal;
        };
        for line in text.split('\n') {
            let trimmed = line.trim_matches(|c: char| matches!(c, ' ' | '\t' | '\r'));
            if trimmed == "order_fault=ready_before_handoff" {
                return Self::EmitOrderFault;
            }
            if trimmed == "decoy_refusal=decoy_same_exit" {
                return Self::EmitDecoyRefusal;
            }
        }
        Self::Normal
    }
}

/// Read `\EFI\FOS\LAB05.IN` before `ExitBootServices` when compiled with `lab-boot-order`.
#[cfg(all(target_os = "uefi", feature = "lab-boot-order"))]
pub fn load<F>(mut read_file: F) -> LabOrderAction
where
    F: FnMut(&[u16], &mut [u8]) -> Result<Option<usize>, ()>,
{
    let mut buf = [0u8; MAX_LAB_ORDER_BYTES + 1];
    let action = match read_file(LAB_ORDER_PATH_UTF16, &mut buf) {
        Ok(Some(len)) if len <= MAX_LAB_ORDER_BYTES => LabOrderAction::parse(&buf[..len]),
        _ => LabOrderAction::Normal,
    };
    buf.fill(0);
    action
}

/// No-op in normal `fos-boot.efi` builds (compiled away completely).
#[cfg(all(target_os = "uefi", not(feature = "lab-boot-order")))]
#[inline(always)]
pub fn load<F>(_read_file: F) -> LabOrderAction
where
    F: FnMut(&[u16], &mut [u8]) -> Result<Option<usize>, ()>,
{
    LabOrderAction::Normal
}

/// Deterministic pure-arithmetic delay under QEMU TCG `-icount` so QMP `savevm ckpt_after_loader`
/// reliably pauses strictly after `FOS_BOOT:loader` and strictly before the injected divergence.
#[cfg(all(target_os = "uefi", feature = "lab-boot-order"))]
fn deterministic_checkpoint_window() {
    let mut acc: u64 = 0x9e37_79b9_7f4a_7c15;
    for step in 0..12_000_000u64 {
        acc = acc
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(step | 1);
        acc = core::hint::black_box(acc);
    }
    let _ = core::hint::black_box(acc);
}

#[cfg(all(target_os = "uefi", feature = "lab-boot-order"))]
fn emit_and_poweroff(stage: &str, attempt: &str, detail: &str, ok: bool) -> ! {
    #[cfg(target_arch = "x86_64")]
    {
        if let Ok(buf) = fos_frame_x86_64::markers::format_marker(stage, attempt, detail, ok) {
            fos_frame_x86_64::hw::com1_write_str(buf.as_str());
        }
        fos_frame_x86_64::hw::poweroff_qemu();
    }
    #[cfg(target_arch = "aarch64")]
    {
        if let Ok(buf) = fos_frame_aarch64::markers::format_marker(stage, attempt, detail, ok) {
            fos_frame_aarch64::hw::pl011_write_str(buf.as_str());
        }
        fos_frame_aarch64::hw::psci_system_off();
    }
}

/// Inject the controlled post-loader boot-order fault or same-exit decoy refusal when enabled.
#[cfg(all(target_os = "uefi", feature = "lab-boot-order"))]
pub fn maybe_inject(action: LabOrderAction, attempt: &str) {
    match action {
        LabOrderAction::Normal => {}
        LabOrderAction::EmitOrderFault => {
            deterministic_checkpoint_window();
            emit_and_poweroff("ready", attempt, "fault=ready_before_handoff", true);
        }
        LabOrderAction::EmitDecoyRefusal => {
            deterministic_checkpoint_window();
            emit_and_poweroff("handoff", attempt, "reason=decoy_same_exit", false);
        }
    }
}

/// No-op in normal `fos-boot.efi` builds (compiled away completely).
#[cfg(all(target_os = "uefi", not(feature = "lab-boot-order")))]
#[inline(always)]
pub fn maybe_inject(_action: LabOrderAction, _attempt: &str) {}
