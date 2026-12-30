//! `fos-boot` (`FRM.01`/`FRM.02`/`FRM.03`, plan §6.4) — freestanding UEFI Stage-1 handoff binary.
//!
//! Built with zero external crates for both `x86_64-unknown-uefi` (`BOOTX64.EFI`) and
//! `aarch64-unknown-uefi` (`BOOTAA64.EFI`), handing off cleanly past `ExitBootServices`
//! into `fos-frame-x86_64` or `fos-frame-aarch64`.
//!
//! Admitted in `registries/unsafe-crates.toml` as `fos-boot/bin/fos-boot`.
#![cfg_attr(target_os = "uefi", no_std)]
#![cfg_attr(target_os = "uefi", no_main)]
#![deny(unsafe_code)]
#![deny(clippy::let_underscore_must_use)]

mod cfg;

#[cfg(target_os = "uefi")]
mod uefi_entry {
    use core::ffi::c_void;
    use core::panic::PanicInfo;
    use core::sync::atomic::{Ordering, compiler_fence};

    use crate::cfg::{BootCfg, MAX_CFG_BYTES, parse_pe_exec_range, read_bounded};
    use fos_boot::boot_info::{
        ARCHIVE_BYTES, COLD_SEGMENT_BYTES, MAX_PROBE_BYTES, STAGE_SIGNATURE_BYTES, Staging,
    };
    use fos_frame_mm::LoaderScratch;

    type EfiHandle = *mut c_void;
    type EfiStatus = usize;
    const EFI_SUCCESS: EfiStatus = 0;
    const EFI_NOT_FOUND: EfiStatus = (1usize << (usize::BITS - 1)) | 14;
    const EFI_FILE_MODE_READ: u64 = 1;
    const EFI_RESET_SHUTDOWN: u32 = 2;

    #[repr(C)]
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub(super) struct EfiGuid {
        pub(super) data1: u32,
        pub(super) data2: u16,
        pub(super) data3: u16,
        pub(super) data4: [u8; 8],
    }

    const EFI_ACPI_20_TABLE_GUID: EfiGuid = EfiGuid {
        data1: 0x8868_e871,
        data2: 0xe4f1,
        data3: 0x11d3,
        data4: [0xbc, 0x22, 0x00, 0x80, 0xc7, 0x3c, 0x88, 0x81],
    };
    const EFI_ACPI_TABLE_GUID: EfiGuid = EfiGuid {
        data1: 0xeb9d_2d30,
        data2: 0x2d88,
        data3: 0x11d3,
        data4: [0x9a, 0x16, 0x00, 0x90, 0x27, 0x3f, 0xc1, 0x4d],
    };
    const EFI_DTB_TABLE_GUID: EfiGuid = EfiGuid {
        data1: 0xb1b6_21d5,
        data2: 0xf19c,
        data3: 0x41a5,
        data4: [0x83, 0x0b, 0xd9, 0x15, 0x2c, 0x69, 0xaa, 0xe0],
    };
    const EFI_RNG_PROTOCOL_GUID: EfiGuid = EfiGuid {
        data1: 0x3152_bca5,
        data2: 0xeade,
        data3: 0x433d,
        data4: [0x86, 0x2e, 0xc0, 0x1c, 0xdc, 0x29, 0x1f, 0x44],
    };
    const EFI_LOADED_IMAGE_PROTOCOL_GUID: EfiGuid = EfiGuid {
        data1: 0x5b1b_31a1,
        data2: 0x9562,
        data3: 0x11d2,
        data4: [0x8e, 0x3f, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b],
    };
    const EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID: EfiGuid = EfiGuid {
        data1: 0x964e_5b22,
        data2: 0x6459,
        data3: 0x11d2,
        data4: [0x8e, 0x39, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b],
    };

    #[repr(C)]
    #[allow(dead_code)]
    struct EfiTableHeader {
        signature: u64,
        revision: u32,
        header_size: u32,
        crc32: u32,
        reserved: u32,
    }

    #[repr(C)]
    struct EfiConfigurationTable {
        vendor_guid: EfiGuid,
        vendor_table: *const c_void,
    }

    #[repr(C)]
    #[allow(dead_code)]
    struct EfiSimpleTextOutputProtocol {
        reset: *const c_void,
        output_string: extern "efiapi" fn(
            this: *mut EfiSimpleTextOutputProtocol,
            string: *const u16,
        ) -> EfiStatus,
    }

    #[repr(C)]
    #[allow(dead_code)]
    struct EfiSystemTable {
        hdr: EfiTableHeader,
        firmware_vendor: *const u16,
        firmware_revision: u32,
        _pad: u32,
        console_in_handle: EfiHandle,
        con_in: *mut c_void,
        console_out_handle: EfiHandle,
        con_out: *mut EfiSimpleTextOutputProtocol,
        std_err_handle: EfiHandle,
        std_err: *mut c_void,
        runtime_services: *mut EfiRuntimeServices,
        boot_services: *mut EfiBootServices,
        number_of_table_entries: usize,
        configuration_table: *const EfiConfigurationTable,
    }

    #[repr(C)]
    #[allow(dead_code)]
    struct EfiBootServices {
        hdr: EfiTableHeader,
        raise_tpl: *const c_void,
        restore_tpl: *const c_void,
        allocate_pages: extern "efiapi" fn(
            allocate_type: u32,
            memory_type: u32,
            pages: usize,
            memory: *mut u64,
        ) -> EfiStatus,
        free_pages: *const c_void,
        get_memory_map: extern "efiapi" fn(
            memory_map_size: *mut usize,
            memory_map: *mut u8,
            map_key: *mut usize,
            descriptor_size: *mut usize,
            descriptor_version: *mut u32,
        ) -> EfiStatus,
        allocate_pool: *const c_void,
        free_pool: *const c_void,
        create_event: *const c_void,
        set_timer: *const c_void,
        wait_for_event: *const c_void,
        signal_event: *const c_void,
        close_event: *const c_void,
        check_event: *const c_void,
        install_protocol_interface: *const c_void,
        reinstall_protocol_interface: *const c_void,
        uninstall_protocol_interface: *const c_void,
        handle_protocol: extern "efiapi" fn(
            handle: EfiHandle,
            protocol: *const EfiGuid,
            interface: *mut *mut c_void,
        ) -> EfiStatus,
        reserved: *const c_void,
        register_protocol_notify: *const c_void,
        locate_handle: *const c_void,
        locate_device_path: *const c_void,
        install_configuration_table: *const c_void,
        load_image: *const c_void,
        start_image: *const c_void,
        exit: *const c_void,
        unload_image: *const c_void,
        exit_boot_services:
            extern "efiapi" fn(image_handle: EfiHandle, map_key: usize) -> EfiStatus,
        get_next_monotonic_count: *const c_void,
        stall: *const c_void,
        set_watchdog_timer: *const c_void,
        connect_controller: *const c_void,
        disconnect_controller: *const c_void,
        open_protocol: *const c_void,
        close_protocol: *const c_void,
        open_protocol_information: *const c_void,
        protocols_per_handle: *const c_void,
        locate_handle_buffer: *const c_void,
        locate_protocol: extern "efiapi" fn(
            protocol: *const EfiGuid,
            registration: *mut c_void,
            interface: *mut *mut c_void,
        ) -> EfiStatus,
    }

    #[repr(C)]
    #[allow(dead_code)]
    pub(super) struct EfiRuntimeServices {
        hdr: EfiTableHeader,
        get_time: *const c_void,
        set_time: *const c_void,
        get_wakeup_time: *const c_void,
        set_wakeup_time: *const c_void,
        set_virtual_address_map: *const c_void,
        convert_pointer: *const c_void,
        get_variable: GetVariable,
        get_next_variable_name: *const c_void,
        set_variable: extern "efiapi" fn(
            variable_name: *const u16,
            vendor_guid: *const EfiGuid,
            attributes: u32,
            data_size: usize,
            data: *const c_void,
        ) -> EfiStatus,
        get_next_high_monotonic_count: *const c_void,
        reset_system: extern "efiapi" fn(
            reset_type: u32,
            reset_status: EfiStatus,
            data_size: usize,
            reset_data: *const c_void,
        ) -> !,
    }

    #[repr(C)]
    #[allow(dead_code)]
    struct EfiRngProtocol {
        get_info: *const c_void,
        get_rng: extern "efiapi" fn(
            this: *mut EfiRngProtocol,
            rng_algorithm: *const EfiGuid,
            rng_value_length: usize,
            rng_value: *mut u8,
        ) -> EfiStatus,
    }

    #[repr(C)]
    #[allow(dead_code)]
    struct EfiLoadedImageProtocol {
        revision: u32,
        _pad: u32,
        parent_handle: EfiHandle,
        system_table: *mut EfiSystemTable,
        device_handle: EfiHandle,
        file_path: *const c_void,
        reserved: *const c_void,
        load_options_size: u32,
        _pad2: u32,
        load_options: *const c_void,
        image_base: *const c_void,
        image_size: u64,
    }

    #[repr(C)]
    #[allow(dead_code)]
    struct EfiSimpleFileSystemProtocol {
        revision: u64,
        open_volume: extern "efiapi" fn(
            this: *mut EfiSimpleFileSystemProtocol,
            root: *mut *mut EfiFileProtocol,
        ) -> EfiStatus,
    }

    #[repr(C)]
    #[allow(dead_code)]
    struct EfiFileProtocol {
        revision: u64,
        open: extern "efiapi" fn(
            this: *mut EfiFileProtocol,
            new_handle: *mut *mut EfiFileProtocol,
            file_name: *const u16,
            open_mode: u64,
            attributes: u64,
        ) -> EfiStatus,
        close: extern "efiapi" fn(this: *mut EfiFileProtocol) -> EfiStatus,
        delete: *const c_void,
        read: extern "efiapi" fn(
            this: *mut EfiFileProtocol,
            buffer_size: *mut usize,
            buffer: *mut u8,
        ) -> EfiStatus,
    }

    // UTF-16LE NUL-terminated 8.3 path `\EFI\FOS\BOOT.CFG`.
    const BOOT_CFG_PATH_UTF16: &[u16] = &[
        b'\\' as u16,
        b'E' as u16,
        b'F' as u16,
        b'I' as u16,
        b'\\' as u16,
        b'F' as u16,
        b'O' as u16,
        b'S' as u16,
        b'\\' as u16,
        b'B' as u16,
        b'O' as u16,
        b'O' as u16,
        b'T' as u16,
        b'.' as u16,
        b'C' as u16,
        b'F' as u16,
        b'G' as u16,
        0,
    ];

    #[allow(unsafe_code)]
    fn try_read_loaded_image(
        image_handle: EfiHandle,
        bs: &EfiBootServices,
    ) -> Result<(EfiHandle, u64, u64, core::ops::Range<u64>), &'static str> {
        use fos_boot::memory_map::{BootRam, loaded_span};
        let mut li_ptr: *mut c_void = core::ptr::null_mut();
        // SAFETY: `HandleProtocol` is a standard UEFI Boot Service called before `ExitBootServices`.
        let st = (bs.handle_protocol)(image_handle, &EFI_LOADED_IMAGE_PROTOCOL_GUID, &mut li_ptr);
        if st != EFI_SUCCESS || li_ptr.is_null() {
            return Err("reason=no_loaded_image");
        }
        // SAFETY: SITE-BOOT-001: `HandleProtocol` succeeded for `EFI_LOADED_IMAGE_PROTOCOL_GUID`.
        let li = unsafe { &*(li_ptr as *const EfiLoadedImageProtocol) };
        let ram = if cfg!(target_arch = "aarch64") {
            BootRam::ArmVirt
        } else {
            BootRam::X86
        };
        let image = loaded_span(ram, li.image_base as u64, li.image_size)?;
        let hdr_len = crate::cfg::PE_HEADER_BYTES;
        const { assert!(crate::cfg::PE_HEADER_BYTES <= fos_frame_mm::PAGE as usize) };
        // SAFETY: SITE-BOOT-002: UEFI guarantees `[image_base, image_base + image_size)` is mapped
        // and readable, and `loaded_span` that it has a whole page, which the header fits into.
        let hdr_slice = unsafe { core::slice::from_raw_parts(li.image_base as *const u8, hdr_len) };
        let text = parse_pe_exec_range(hdr_slice)
            .filter(|text| text.end_rva <= li.image_size)
            .ok_or("reason=invalid_pe_text_range")?;
        let at = |rva: u64| image.start + rva;
        Ok((
            li.device_handle,
            at(text.start_rva),
            at(text.end_rva),
            image,
        ))
    }

    #[allow(unsafe_code)]
    fn try_read_esp_file(
        device_handle: EfiHandle,
        bs: &EfiBootServices,
        path: &[u16],
        out_buf: &mut [u8],
    ) -> Result<Option<usize>, ()> {
        if device_handle.is_null() || path.last() != Some(&0) {
            return Err(());
        }

        let mut fs_ptr: *mut c_void = core::ptr::null_mut();
        let st = (bs.handle_protocol)(
            device_handle,
            &EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID,
            &mut fs_ptr,
        );
        if st != EFI_SUCCESS || fs_ptr.is_null() {
            return Err(());
        }
        // SAFETY: SITE-BOOT-003: `HandleProtocol` succeeded for
        // `EFI_SIMPLE_FILE_SYSTEM_PROTOCOL_GUID`.
        let fs = unsafe { &mut *(fs_ptr as *mut EfiSimpleFileSystemProtocol) };
        let mut root_ptr: *mut EfiFileProtocol = core::ptr::null_mut();
        if (fs.open_volume)(fs, &mut root_ptr) != EFI_SUCCESS || root_ptr.is_null() {
            return Err(());
        }
        // SAFETY: SITE-BOOT-004: `open_volume` returned a valid `EFI_FILE_PROTOCOL` root directory
        // handle.
        let root = unsafe { &mut *root_ptr };
        let mut file_ptr: *mut EfiFileProtocol = core::ptr::null_mut();
        let open_st = (root.open)(root, &mut file_ptr, path.as_ptr(), EFI_FILE_MODE_READ, 0);
        let result = if open_st == EFI_SUCCESS && !file_ptr.is_null() {
            // SAFETY: SITE-BOOT-005: `open` returned a valid readable file handle.
            let file = unsafe { &mut *file_ptr };
            let size = read_bounded(out_buf, |dst| {
                let mut count = dst.len();
                let status = (file.read)(file, &mut count, dst.as_mut_ptr());
                (status == EFI_SUCCESS).then_some(count)
            });
            if (file.close)(file) == EFI_SUCCESS {
                size.map(Some).ok_or(())
            } else {
                Err(())
            }
        } else if open_st == EFI_NOT_FOUND {
            Ok(None)
        } else {
            Err(())
        };
        if (root.close)(root) != EFI_SUCCESS {
            return Err(());
        }
        result
    }

    /// The result cannot borrow the scratch page. Erase every byte even on a
    /// partial firmware read or a malformed input, before returning the result.
    #[allow(unsafe_code)]
    fn with_scratch<T>(
        scratch: &mut LoaderScratch,
        read: impl FnOnce(&mut [u8; fos_frame_mm::PAGE as usize]) -> Result<T, &'static str>,
    ) -> Result<T, &'static str> {
        let result = read(&mut scratch.0);
        // SAFETY: SITE-BOOT-014: Firmware has completed synchronous reads. The page belongs
        // exclusively to the BSP and the callback retained no references.
        unsafe {
            for byte in &mut scratch.0 {
                core::ptr::write_volatile(byte, 0);
            }
            compiler_fence(Ordering::SeqCst);
            if scratch
                .0
                .iter()
                .any(|byte| core::ptr::read_volatile(byte) != 0)
            {
                return Err("reason=loader_scratch");
            }
        }
        result
    }

    /// Only the verified data buffers need to survive firmware exit.
    fn read_probe<'a>(
        device: EfiHandle,
        bs: &EfiBootServices,
        scratch: &mut LoaderScratch,
        wire: &'a mut [u8],
        kernel: &'a mut [u8],
        bootfs: &'a mut [u8],
    ) -> Result<Staging<'a>, &'static str> {
        let read = |path: &[u16], buf: &mut [u8]| {
            try_read_esp_file(device, bs, path, buf)
                .map_err(|()| "reason=probe_read_failed")?
                .ok_or("reason=missing_probe_file")
        };
        let n = read(&b"\\EFI\\FOS\\BOOTINFO.BIN\0".map(u16::from), wire)?;
        let k = read(&b"\\EFI\\FOS\\KERNEL.ELF\0".map(u16::from), kernel)?;
        let b = read(&b"\\EFI\\FOS\\BOOTFS.BIN\0".map(u16::from), bootfs)?;
        with_scratch(scratch, move |page| {
            let (signed, rest) = page.split_at_mut(STAGE_SIGNATURE_BYTES + 1);
            let s = read(&b"\\EFI\\FOS\\BOOT.SIG\0".map(u16::from), signed)?;
            let cold = &mut rest[..=COLD_SEGMENT_BYTES];
            let c = read(&b"\\EFI\\FOS\\COLD.BIN\0".map(u16::from), cold)?;
            Staging::verify(
                &wire[..n],
                cfg!(target_arch = "aarch64"),
                &kernel[..k],
                &bootfs[..b],
                &signed[..s],
                &cold[..c],
            )
        })
    }

    #[allow(unsafe_code)]
    fn try_read_efi_rng(bs: &EfiBootServices) -> Option<[u8; 32]> {
        let mut rng_ptr: *mut c_void = core::ptr::null_mut();
        let st = (bs.locate_protocol)(&EFI_RNG_PROTOCOL_GUID, core::ptr::null_mut(), &mut rng_ptr);
        if st != EFI_SUCCESS || rng_ptr.is_null() {
            return None;
        }
        // SAFETY: SITE-BOOT-006: `LocateProtocol` returned a valid `EFI_RNG_PROTOCOL` interface.
        let rng = unsafe { &mut *(rng_ptr as *mut EfiRngProtocol) };
        let mut seed = [0u8; 32];
        let gs = (rng.get_rng)(rng, core::ptr::null(), seed.len(), seed.as_mut_ptr());
        if gs == EFI_SUCCESS { Some(seed) } else { None }
    }

    #[allow(unsafe_code)]
    fn find_firmware_tables(st: &EfiSystemTable) -> (u64, u64) {
        let mut acpi2 = 0u64;
        let mut acpi1 = 0u64;
        let mut dtb = 0u64;
        if st.configuration_table.is_null() || st.number_of_table_entries == 0 {
            return (0, 0);
        }
        // SAFETY: SITE-BOOT-007: UEFI guarantees `configuration_table` points to
        // `number_of_table_entries` records.
        let entries = unsafe {
            core::slice::from_raw_parts(st.configuration_table, st.number_of_table_entries)
        };
        for entry in entries {
            if entry.vendor_guid == EFI_ACPI_20_TABLE_GUID {
                acpi2 = entry.vendor_table as u64;
            } else if entry.vendor_guid == EFI_ACPI_TABLE_GUID {
                acpi1 = entry.vendor_table as u64;
            } else if entry.vendor_guid == EFI_DTB_TABLE_GUID {
                dtb = entry.vendor_table as u64;
            }
        }
        (if acpi2 != 0 { acpi2 } else { acpi1 }, dtb)
    }

    const FOS_OQ60_VENDOR_GUID: EfiGuid = EfiGuid {
        data1: 0x464f_5330,
        data2: 0x0060,
        data3: 0x4f51,
        data4: [0x66, 0x72, 0x61, 0x6e, 0x6b, 0x65, 0x6e, 0x30],
    };
    const FOS_OQ60_VAR_NAME: &[u16] = &[
        b'F' as u16,
        b'o' as u16,
        b's' as u16,
        b'O' as u16,
        b'q' as u16,
        b'6' as u16,
        b'0' as u16,
        0,
    ];
    const EFI_VAR_NV_BS_RT: u32 = 0x0000_0007;

    /// Whether the firmware stored `payload` in the variable. If not, the
    /// variable holds what it held before.
    pub(super) fn write_oq60_nvram(rs: &EfiRuntimeServices, payload: &[u8]) -> bool {
        let status = (rs.set_variable)(
            FOS_OQ60_VAR_NAME.as_ptr(),
            &FOS_OQ60_VENDOR_GUID,
            EFI_VAR_NV_BS_RT,
            payload.len(),
            payload.as_ptr().cast::<c_void>(),
        );
        status == EFI_SUCCESS
    }

    /// In place of the lines that found no room, for the script that reads
    /// the variable: it takes a failed `FOS_BOOT` line for a blocker.
    const OQ60_LEFT_OUT: &str = "FOS_BOOT:probe reason=lines_left_out fail\n";

    /// Writes the probe's lines, each through the recorder it is given.
    type ProbeLines<'a> = dyn FnMut(&mut dyn FnMut(&str)) + 'a;

    /// The OQ-60 firmware probe (`probe_firmware=1`): each line `lines`
    /// records goes to ConOut and to the NVRAM variable, then the machine
    /// powers off. In a frame of its own, so its buffers never sit on
    /// `efi_main`'s, which the exit path's map scratch shares the firmware
    /// stack with.
    #[inline(never)]
    fn firmware_probe(st: &EfiSystemTable, rs: &EfiRuntimeServices, lines: &mut ProbeLines) -> ! {
        let mut nvram_buf = [0u8; 2048];
        let mut nvram_len = 0usize;
        let mut left_out = false;
        lines(&mut |s: &str| {
            con_out_write_ascii(st, s);
            // A line goes in whole or not at all: half a number reads as
            // another one. The room for the note stays free.
            let end = nvram_len + s.len();
            if left_out || end + OQ60_LEFT_OUT.len() > nvram_buf.len() {
                left_out = true;
                return;
            }
            nvram_buf[nvram_len..end].copy_from_slice(s.as_bytes());
            nvram_len = end;
        });
        if left_out {
            let end = nvram_len + OQ60_LEFT_OUT.len();
            nvram_buf[nvram_len..end].copy_from_slice(OQ60_LEFT_OUT.as_bytes());
            nvram_len = end;
        }
        if !write_oq60_nvram(rs, &nvram_buf[..nvram_len]) {
            con_out_write_ascii(st, "FOS_OQ60:nvram reason=not_stored fail\n");
        }
        (rs.reset_system)(EFI_RESET_SHUTDOWN, 0, 0, core::ptr::null());
    }

    #[allow(unsafe_code)]
    fn con_out_write_ascii(st: &EfiSystemTable, s: &str) {
        if st.con_out.is_null() {
            return;
        }
        // SAFETY: SITE-BOOT-008: Valid UEFI `EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL` before
        // `ExitBootServices`.
        let out = unsafe { &mut *st.con_out };
        let mut buf = [0u16; 128];
        let mut n = 0usize;
        for &b in s.as_bytes() {
            if b == b'\n' {
                if n + 2 >= buf.len() {
                    buf[n] = 0;
                    let _ = (out.output_string)(out, buf.as_ptr());
                    n = 0;
                }
                buf[n] = b'\r' as u16;
                buf[n + 1] = b'\n' as u16;
                n += 2;
            } else {
                if n + 1 >= buf.len() {
                    buf[n] = 0;
                    let _ = (out.output_string)(out, buf.as_ptr());
                    n = 0;
                }
                buf[n] = u16::from(b);
                n += 1;
            }
        }
        if n > 0 {
            buf[n] = 0;
            let _ = (out.output_string)(out, buf.as_ptr());
        }
    }

    const MAP_BYTES: usize = 32 * 1024;

    /// The firmware memory map's buffer, in the image rather than on the
    /// firmware's stack: 128 KiB under EDK2, with a guard page below
    /// (`fos-tk1b9`). Discovery and the final exit borrow it in turn. The
    /// loaded image stays live, so the buffer never reaches the frame pool.
    #[repr(C, align(8))]
    struct MapScratch {
        bytes: core::cell::UnsafeCell<[u8; MAP_BYTES]>,
        busy: core::sync::atomic::AtomicBool,
    }

    static MAP_SCRATCH: MapScratch = MapScratch {
        bytes: core::cell::UnsafeCell::new([0; MAP_BYTES]),
        busy: core::sync::atomic::AtomicBool::new(false),
    };

    // SAFETY: SITE-BOOT-026: The bytes are reached only through the claim in
    // `with_map_buffer`, which lends them to one borrower at a time.
    #[allow(unsafe_code)]
    unsafe impl Sync for MapScratch {}

    /// Lend the map buffer, zeroed, to `op`. A nested claim is refused.
    fn with_map_buffer<T>(op: impl FnOnce(&mut [u8; MAP_BYTES]) -> T) -> Option<T> {
        MAP_SCRATCH
            .busy
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .ok()?;
        // SAFETY: SITE-BOOT-027: Only the successful claimant borrows the bytes. `op` cannot
        // keep the borrow, which ends before the release below.
        #[allow(unsafe_code)]
        let bytes = unsafe { &mut *MAP_SCRATCH.bytes.get() };
        bytes.fill(0);
        let result = op(bytes);
        MAP_SCRATCH.busy.store(false, Ordering::Release);
        Some(result)
    }

    // EFI 2.x §7.2.3. Both discovery and the final exit use the returned
    // byte count and stride. Padding and any stale tail of an older snapshot
    // are outside the descriptor fields consumed by the loader.
    fn memory_map<'a>(bs: &EfiBootServices, buf: &'a mut [u8]) -> Option<(&'a [u8], usize, usize)> {
        let mut size = buf.len();
        let (mut key, mut stride, mut version) = (0, 0, 0);
        if (bs.get_memory_map)(
            &mut size,
            buf.as_mut_ptr(),
            &mut key,
            &mut stride,
            &mut version,
        ) != EFI_SUCCESS
            || version != 1
            || stride < 40
            || size == 0
            || !size.is_multiple_of(stride)
        {
            return None;
        }
        Some((buf.get(..size)?, stride, key))
    }

    /// One ACPI or device-tree table, read in place before `ExitBootServices`.
    /// The span must be nonzero and lie inside one readable UEFI descriptor of
    /// a type `source` allows. Anything else reads as absent.
    fn firmware_table<'a>(
        map: &[u8],
        stride: usize,
        addr: u64,
        len: usize,
        source: fos_frame_aarch64::discovery::DiscoverySource,
    ) -> Option<&'a [u8]> {
        if !fos_frame_aarch64::discovery::table_range_allowed(map, stride, addr, len, source) {
            return None;
        }
        // SAFETY: SITE-BOOT-009: The live UEFI mapping must expose initialized, immutable
        // configuration tables. Require one readable table descriptor for
        // the entire nonzero span, including headers. No firmware call or
        // allocation intervenes and only decoded scalars escape this scope.
        #[allow(unsafe_code)]
        let bytes = unsafe { core::slice::from_raw_parts(addr as *const u8, len) };
        Some(bytes)
    }

    // FRM.10 on x86_64: ACPI is the only platform description, and its one
    // MCFG names the ECAM windows. No RSDP or no MCFG gives no windows. A
    // malformed or ambiguous table refuses the boot, as Arm's discovery does.
    // The MADT, FADT and HPET are read through the same checked ranges. Each
    // is reported on its own `FOS_ACPI:` line, and none refuses the boot:
    // nothing depends on them yet (§6.14).
    #[cfg(target_arch = "x86_64")]
    type X86Tables = (
        [Option<fos_frame_pci::Ecam>; fos_frame_pci::MAX_ECAM],
        usize,
        Option<[fos_frame_x86_64::markers::MarkerBuf; 3]>,
        fos_frame_x86_64::acpi::Grants,
        Option<[fos_frame_x86_64::markers::MarkerBuf; 2]>,
        Result<fos_frame_x86_64::smp::ApPlan, fos_frame_x86_64::smp::SmpRefusal>,
    );

    #[cfg(target_arch = "x86_64")]
    #[inline(never)]
    fn x86_ecam(bs: &EfiBootServices, rsdp: u64, attempt: &str, probe: bool) -> Option<X86Tables> {
        use fos_frame_aarch64::discovery::DiscoverySource;
        use fos_frame_x86_64::acpi;
        if rsdp == 0 {
            use fos_frame_x86_64::smp::SmpRefusal;
            use fos_frame_x86_64::topology::{TopologyError, topology_lines};
            let lines = acpi::platform_lines(attempt, None).ok();
            let topology = topology_lines(attempt, &Err(TopologyError::NoMadt), &Ok(None)).ok();
            let smp = Err(SmpRefusal::NoTopology);
            let ecam = [None; fos_frame_pci::MAX_ECAM];
            return Some((ecam, 0, lines, acpi::Grants::default(), topology, smp));
        }
        with_map_buffer(|buf| {
            let (map, stride, _) = memory_map(bs, buf)?;
            let read = |addr, len| firmware_table(map, stride, addr, len, DiscoverySource::Acpi);
            let (ecam, windows) = super::gop_uefi::mcfg_or_probe(rsdp, read, probe)?;
            let (lines, grants) = x86_platform(rsdp, read, attempt);
            let (topology, smp) = x86_topology(rsdp, read, attempt);
            Some((ecam, windows, lines, grants, topology, smp))
        })
        .flatten()
    }

    // The platform and the topology are parsed in frames of their own, one
    // after the other, so neither sits on the other's stack (see
    // `exit_to_frames`).
    #[cfg(target_arch = "x86_64")]
    #[inline(never)]
    fn x86_platform<'a>(
        rsdp: u64,
        read: impl Fn(u64, usize) -> Option<&'a [u8]>,
        attempt: &str,
    ) -> (
        Option<[fos_frame_x86_64::markers::MarkerBuf; 3]>,
        fos_frame_x86_64::acpi::Grants,
    ) {
        use fos_frame_x86_64::acpi;
        let platform = acpi::discover(rsdp, read);
        let lines = acpi::platform_lines(attempt, Some(platform.as_ref().map_err(|e| *e))).ok();
        (lines, acpi::Grants::of(&platform))
    }

    /// `FRM.07`: where the processors sit, from CPUID and the MADT, and the
    /// NUMA nodes, from the SRAT and SLIT; and which other processors to
    /// start, with the FADT's PM timer to time them.
    #[cfg(target_arch = "x86_64")]
    #[inline(never)]
    fn x86_topology<'a>(
        rsdp: u64,
        read: impl Fn(u64, usize) -> Option<&'a [u8]> + Copy,
        attempt: &str,
    ) -> (
        Option<[fos_frame_x86_64::markers::MarkerBuf; 2]>,
        Result<fos_frame_x86_64::smp::ApPlan, fos_frame_x86_64::smp::SmpRefusal>,
    ) {
        use fos_frame_x86_64::acpi;
        use fos_frame_x86_64::smp::{ApPlan, SmpRefusal};
        use fos_frame_x86_64::topology::{
            ApicLayout, Numa, Topology, TopologyError, topology_lines,
        };
        // Borrowed in place: each moved copy would cost the stack a table.
        let platform = acpi::discover(rsdp, read);
        let Ok(acpi::Platform {
            madt: Some(Ok(madt)),
            fadt,
            ..
        }) = &platform
        else {
            let lines = topology_lines(attempt, &Err(TopologyError::NoMadt), &Ok(None)).ok();
            return (lines, Err(SmpRefusal::NoTopology));
        };
        let numa_tables = acpi::discover_topology(rsdp, read);
        let cpus = ApicLayout::read_this_cpu()
            .map_err(TopologyError::Layout)
            .and_then(|layout| Topology::new(madt, layout));
        let numa = match &numa_tables {
            Ok(t) => Numa::new(madt, t),
            // The root was read once already: a refusal now is as before.
            Err(_) => Ok(None),
        };
        let timer = match fadt {
            Some(Ok(fadt)) => fadt.pm_timer,
            _ => None,
        };
        let plan = match &cpus {
            Ok(topology) => ApPlan::new(topology, timer),
            Err(_) => Err(SmpRefusal::NoTopology),
        };
        if let (Ok(topology), Ok(plan)) = (&cpus, &plan) {
            let nodes = numa.as_ref().ok().and_then(Option::as_ref);
            fos_boot::threads::guest::lies(|number| plan.place(number, topology, nodes));
        }
        (topology_lines(attempt, &cpus, &numa).ok(), plan)
    }

    /// `pages` pages of loader data ending at or below `below`, for FRM.07's
    /// startup page and stacks. The frame pool never takes loader data.
    fn allocate_below(bs: &EfiBootServices, pages: usize, below: u64) -> Option<u64> {
        const ALLOCATE_MAX_ADDRESS: u32 = 1;
        const LOADER_DATA: u32 = 2;
        // The firmware takes the last byte the pages may cover.
        let mut address = below.checked_sub(1)?;
        let status = (bs.allocate_pages)(ALLOCATE_MAX_ADDRESS, LOADER_DATA, pages, &mut address);
        (status == EFI_SUCCESS).then_some(address)
    }

    /// What `FRM.07` places the processors from: the ACPI topology tables
    /// when the firmware gives ACPI, else the whole device tree. Each range
    /// was checked against the memory map while it was live.
    #[cfg(target_arch = "aarch64")]
    #[derive(Clone, Copy)]
    enum ArmTopology {
        Acpi(fos_frame_aarch64::topology::AcpiTables<'static>),
        Tree(&'static [u8]),
    }

    #[cfg(target_arch = "aarch64")]
    type ArmTables = (
        [Option<fos_frame_aarch64::discovery::PlatformResources>; 2],
        Option<[fos_frame_aarch64::markers::MarkerBuf; 2]>,
    );

    /// The ACPI and device-tree resources, and `FRM.07`'s topology lines.
    /// Discovery reads the tables in a frame of its own while the memory
    /// map is live; the lines are built in another, after the first and its
    /// map buffer are gone. No firmware call comes between, and only decoded
    /// values leave this function. Inlined into `efi_main`: a frame of its
    /// own would hold a second copy of both descriptions on the firmware's
    /// stack (128 KiB under EDK2, with a guard page below).
    #[cfg(target_arch = "aarch64")]
    #[inline(always)]
    fn arm_resources(
        st: &EfiSystemTable,
        bs: &EfiBootServices,
        rsdp: u64,
        dtb: u64,
        probe: bool,
        attempt: &str,
    ) -> Option<ArmTables> {
        // Borrowed in place, so no moved copy sits beside discovery's.
        let found = arm_discover(st, bs, rsdp, dtb, probe);
        let (tables, topology) = found.as_ref()?;
        let [acpi, tree] = tables;
        let lines = arm_topology([acpi.as_ref(), tree.as_ref()], *topology, attempt);
        Some((*tables, lines))
    }

    #[cfg(target_arch = "aarch64")]
    type ArmFound = (
        [Option<fos_frame_aarch64::discovery::PlatformResources>; 2],
        Option<ArmTopology>,
    );

    /// Discovery from each description the firmware gives, and the tables
    /// `FRM.07` reads, each range checked against the live memory map.
    #[cfg(target_arch = "aarch64")]
    #[inline(never)]
    fn arm_discover(
        st: &EfiSystemTable,
        bs: &EfiBootServices,
        rsdp: u64,
        dtb: u64,
        probe: bool,
    ) -> Option<ArmFound> {
        use fos_frame_aarch64::discovery::{
            DiscoverySource, discover_acpi, discover_dtb, read_dtb, table_memory_type,
        };
        use fos_frame_aarch64::topology::AcpiTables;
        with_map_buffer(|buf| {
            let (map, stride, _) = memory_map(bs, buf)?;
            if probe {
                let mut line = fos_frame_aarch64::markers::MarkerBuf::new();
                line.add(format_args!(
                    "FOS_OQ60:table_memory rsdp={:?} dtb={:?}\n",
                    table_memory_type(map, stride, rsdp, 36),
                    table_memory_type(map, stride, dtb, 40)
                ));
                con_out_write_ascii(st, line.as_str());
                // Printed via UEFI ConOut (not hardcoded QEMU PL011) before ExitBootServices.
                //
                //
            }
            let read = |source, addr: u64, len: usize| {
                if source == DiscoverySource::DeviceTree && addr != dtb {
                    return None;
                }
                firmware_table(map, stride, addr, len, source)
            };
            let acpi = (rsdp != 0)
                .then(|| discover_acpi(rsdp, |addr, len| read(DiscoverySource::Acpi, addr, len)))
                .transpose()
                .ok()?;
            let tree = (dtb != 0)
                .then(|| {
                    discover_dtb(dtb, |addr, len| {
                        read(DiscoverySource::DeviceTree, addr, len)
                    })
                })
                .transpose()
                .ok()?;
            let topology = match (&acpi, &tree) {
                (Some(res), _) => Some(ArmTopology::Acpi(AcpiTables::read(res, |addr, len| {
                    read(DiscoverySource::Acpi, addr, len)
                }))),
                (None, Some(_)) => read_dtb(dtb, |addr, len| {
                    read(DiscoverySource::DeviceTree, addr, len)
                })
                .ok()
                .map(ArmTopology::Tree),
                (None, None) => None,
            };
            Some(([acpi, tree], topology))
        })
        .flatten()
    }

    /// `FRM.07`: where the processors sit and the NUMA nodes, from the
    /// description the boot takes: the ACPI tables when the firmware gives
    /// them, else the device tree. In a frame of its own after discovery's,
    /// so the parsers never sit on the memory map's buffer: the firmware's
    /// stack holds one or the other, not both.
    #[cfg(target_arch = "aarch64")]
    #[inline(never)]
    fn arm_topology(
        tables: [Option<&fos_frame_aarch64::discovery::PlatformResources>; 2],
        topology: Option<ArmTopology>,
        attempt: &str,
    ) -> Option<[fos_frame_aarch64::markers::MarkerBuf; 2]> {
        use fos_frame_aarch64::topology::{self, Source};
        use fos_frame_aarch64::{hw, smp};
        let boot = smp::own_affinity(hw::mpidr_el1());
        let (res, source, cpus, numa) = match (topology?, tables) {
            (ArmTopology::Acpi(t), [Some(res), _]) => (
                res,
                Source::Pptt,
                topology::acpi_places(res, boot, t.pptt),
                topology::acpi_numa(res, &t),
            ),
            (ArmTopology::Tree(tree), [None, Some(res)]) => (
                res,
                Source::CpuMap,
                topology::tree_places(res, boot, tree),
                topology::tree_numa(res, tree),
            ),
            _ => return None,
        };
        if let Ok(placed) = &cpus {
            let nodes = numa.as_ref().ok().and_then(Option::as_ref);
            fos_boot::threads::guest::lies(|number| placed.numbered(number, &res.cpus, nodes));
        }
        topology::topology_lines(attempt, source, &cpus, &numa).ok()
    }

    // EFI_INVALID_PARAMETER means the map key went stale. After the first
    // attempt only GetMemoryMap and ExitBootServices are used for retries.
    // No descriptor from a refused key survives into the bootstrap allocator.
    fn try_exit(image: EfiHandle, bs: &EfiBootServices, key: usize) -> fos_boot::memory_map::Exit {
        use fos_boot::memory_map::Exit;
        const EFI_INVALID_PARAMETER: EfiStatus = (1usize << (usize::BITS - 1)) | 2;

        match (bs.exit_boot_services)(image, key) {
            EFI_SUCCESS => Exit::Done,
            EFI_INVALID_PARAMETER => Exit::StaleKey,
            _ => Exit::Failed,
        }
    }

    fn emit_early_loader_marker(attempt: &str, ok: bool, detail: &str) {
        #[cfg(target_arch = "x86_64")]
        {
            fos_frame_x86_64::hw::com1_init();
            if let Ok(line) =
                fos_frame_x86_64::markers::format_marker("loader", attempt, detail, ok)
            {
                fos_frame_x86_64::hw::com1_write_str(line.as_str());
            }
        }
        #[cfg(target_arch = "aarch64")]
        {
            if let Ok(line) =
                fos_frame_aarch64::markers::format_marker("loader", attempt, detail, ok)
            {
                fos_frame_aarch64::hw::pl011_write_str(line.as_str());
            }
        }
    }

    // SAFETY: SITE-BOOT-010: The image has one symbol of this name, its UEFI entry point.
    #[allow(unsafe_code)]
    #[unsafe(no_mangle)]
    extern "efiapi" fn efi_main(
        image_handle: EfiHandle,
        system_table: *mut EfiSystemTable,
    ) -> EfiStatus {
        let is_aarch64 = cfg!(target_arch = "aarch64");
        if system_table.is_null() {
            return 1;
        }
        // SAFETY: SITE-BOOT-011: UEFI firmware passes valid `system_table` and `boot_services`
        // pointers at entry.
        let st = unsafe { &*system_table };
        if st.boot_services.is_null() || st.runtime_services.is_null() {
            return 1;
        }
        // SAFETY: SITE-BOOT-012: Non-null boot/runtime service tables owned by firmware until
        // `ExitBootServices`.
        let bs = unsafe { &*st.boot_services };
        // SAFETY: SITE-BOOT-013: Non-null runtime services table for early refusal shutdown before
        // `ExitBootServices`.
        let rs = unsafe { &*st.runtime_services };

        let (device_handle, text_start, text_end, loaded_image) =
            match try_read_loaded_image(image_handle, bs) {
                Ok(image) => image,
                Err(reason) => {
                    let attempt = BootCfg::default_for_arch(is_aarch64);
                    emit_early_loader_marker(attempt.attempt(), false, reason);
                    (rs.reset_system)(EFI_RESET_SHUTDOWN, 1, 0, core::ptr::null());
                }
            };

        // 2. Parse optional `\EFI\FOS\BOOT.CFG` (fail closed; +1 byte detects truncation).
        let mut scratch = LoaderScratch([0; fos_frame_mm::PAGE as usize]);
        let config = with_scratch(&mut scratch, |page| {
            let raw = &mut page[..=MAX_CFG_BYTES];
            match try_read_esp_file(device_handle, bs, BOOT_CFG_PATH_UTF16, raw) {
                Err(()) => Err("reason=boot_cfg_read_failed"),
                Ok(Some(len)) if len > MAX_CFG_BYTES => Err("reason=oversize_boot_cfg"),
                Ok(Some(len)) => {
                    BootCfg::parse(&raw[..len], is_aarch64).map_err(|_| "reason=invalid_boot_cfg")
                }
                Ok(None) => Ok(BootCfg::default_for_arch(is_aarch64)),
            }
        });
        let boot_cfg = match config {
            Ok(config) => config,
            Err(reason) => {
                emit_early_loader_marker(
                    BootCfg::default_for_arch(is_aarch64).attempt(),
                    false,
                    reason,
                );
                (rs.reset_system)(EFI_RESET_SHUTDOWN, 1, 0, core::ptr::null());
            }
        };

        if boot_cfg.check_granule(is_aarch64).is_err() {
            emit_early_loader_marker(boot_cfg.attempt(), false, "reason=unsupported_granule");
            (rs.reset_system)(EFI_RESET_SHUTDOWN, 1, 0, core::ptr::null());
        }
        let lab_act = crate::lab_order::load(|p, b| try_read_esp_file(device_handle, bs, p, b));
        // Each read has one spare byte to detect an oversized input.
        let [mut wire, mut kernel] = [[0; MAX_PROBE_BYTES + 1]; 2];
        let mut bootfs = [0; ARCHIVE_BYTES + 1];
        let mut staged = [0; fos_frame_mm::PAGE as usize];
        let (boot, seal) = if boot_cfg.probe_boot_info {
            match read_probe(
                device_handle,
                bs,
                &mut scratch,
                &mut wire,
                &mut kernel,
                &mut bootfs,
            )
            .and_then(|input| input.prepare(&mut staged))
            {
                Ok((input, seal)) => (Some(input), Some(seal)),
                Err(reason) => {
                    emit_early_loader_marker(boot_cfg.attempt(), false, reason);
                    (rs.reset_system)(EFI_RESET_SHUTDOWN, 1, 0, core::ptr::null());
                }
            }
        } else {
            (None, None)
        };

        let selection = match raw_selection(rs, seal.is_some()) {
            Ok(value) => value,
            Err(reason) => {
                emit_early_loader_marker(boot_cfg.attempt(), false, reason);
                (rs.reset_system)(EFI_RESET_SHUTDOWN, 1, 0, core::ptr::null());
            }
        };
        // 3. Collect firmware RNG seed and ACPI/DTB pointers BEFORE `ExitBootServices`.
        let firmware_seed = if boot_cfg.disable_fw_rng {
            None
        } else {
            try_read_efi_rng(bs)
        };
        let firmware_tables = find_firmware_tables(st);
        let acpi_rsdp = firmware_tables.0;
        #[cfg(target_arch = "x86_64")]
        let Some((ecam, ecam_windows, acpi_lines, grants, topology_lines, smp)) =
            x86_ecam(bs, acpi_rsdp, boot_cfg.attempt(), boot_cfg.probe_firmware)
        else {
            emit_early_loader_marker(boot_cfg.attempt(), false, "reason=invalid_firmware_tables");
            (rs.reset_system)(EFI_RESET_SHUTDOWN, 1, 0, core::ptr::null());
        };
        // FRM.07: the startup page and stacks, while the firmware allocates.
        #[cfg(target_arch = "x86_64")]
        let smp =
            smp.and_then(|plan| plan.reserve(|pages, below| allocate_below(bs, pages, below)));
        #[cfg(target_arch = "aarch64")]
        let dtb_ptr = firmware_tables.1;
        #[cfg(target_arch = "aarch64")]
        let Some(([acpi, dtb], topology_lines)) = arm_resources(
            st,
            bs,
            acpi_rsdp,
            dtb_ptr,
            boot_cfg.probe_firmware,
            boot_cfg.attempt(),
        ) else {
            emit_early_loader_marker(boot_cfg.attempt(), false, "reason=invalid_firmware_tables");
            (rs.reset_system)(EFI_RESET_SHUTDOWN, 1, 0, core::ptr::null());
        };
        // FRM.07: the processors to start, and their stacks while the
        // firmware allocates.
        #[cfg(target_arch = "aarch64")]
        let smp = fos_frame_aarch64::smp::ApPlan::new(
            acpi.as_ref().map(|a| &a.cpus),
            dtb.as_ref().map(|d| &d.cpus),
        )
        .and_then(|plan| plan.reserve(|pages, below| allocate_below(bs, pages, below)));

        #[cfg(target_arch = "x86_64")]
        let gop_fb = super::gop_uefi::try_read_x86_gop(bs.locate_protocol);
        // Optional OQ-60 firmware presentation probe (`probe_firmware=1`).
        if boot_cfg.probe_firmware {
            firmware_probe(st, rs, &mut |record_line: &mut dyn FnMut(&str)| {
                #[cfg(target_arch = "aarch64")]
                {
                    let ids = fos_frame_aarch64::hw::probe_arm_ids();
                    let feats = fos_frame_aarch64::features::ArmFeatures::from_raw(ids);
                    let mut line = fos_frame_aarch64::markers::MarkerBuf::new();
                    line.add(format_args!(
                        "FOS_OQ60:probe arch=aarch64 attempt={} text=0x{:x}..0x{:x} acpi_rsdp=0x{:x} dtb=0x{:x} efi_rng={} el={} g4k={} g16k={} pa={} pan={} lse={} rndr={} gic_sysregs={}\n",
                        boot_cfg.attempt(),
                        text_start,
                        text_end,
                        acpi_rsdp,
                        dtb_ptr,
                        u8::from(firmware_seed.is_some()),
                        feats.current_el,
                        u8::from(feats.granule_4k),
                        u8::from(feats.granule_16k),
                        feats.pa_bits,
                        u8::from(feats.pan),
                        u8::from(feats.lse),
                        u8::from(feats.rndr),
                        u8::from(feats.gic_sysregs),
                    ));
                    record_line(line.as_str());
                    if let Some(a) = acpi {
                        let mut al = fos_frame_aarch64::markers::MarkerBuf::new();
                        al.add(format_args!(
                            "FOS_OQ60:acpi pl011=0x{:x} spcr_type={} gic_ver={} gicd=0x{:x} gicr=0x{:x} gicc=0x{:x} its=0x{:x} msi=0x{:x} ppi={} psci_hvc={} mcfg={}\n",
                            a.pl011_base,
                            a.spcr_interface_type,
                            a.gic_version,
                            a.gicd_base,
                            a.gicr_base,
                            a.gicc_base,
                            a.gic_its_base,
                            a.gic_msi_frame_base,
                            a.timer_ppi,
                            u8::from(a.psci_hvc),
                            u8::from(a.ecam[0].is_some()),
                        ));
                        record_line(al.as_str());
                    }
                    if let Some(d) = dtb {
                        let mut dl = fos_frame_aarch64::markers::MarkerBuf::new();
                        dl.add(format_args!(
                            "FOS_OQ60:dtb pl011=0x{:x} gic_ver={} gicd=0x{:x} gicr=0x{:x} gicc=0x{:x} its=0x{:x} msi=0x{:x} ppi={} psci_hvc={}\n",
                            d.pl011_base,
                            d.gic_version,
                            d.gicd_base,
                            d.gicr_base,
                            d.gicc_base,
                            d.gic_its_base,
                            d.gic_msi_frame_base,
                            d.timer_ppi,
                            u8::from(d.psci_hvc),
                        ));
                        record_line(dl.as_str());
                    }
                }
                #[cfg(target_arch = "x86_64")]
                super::gop_uefi::record_x86_oq60(
                    boot_cfg.attempt(),
                    (text_start, text_end, acpi_rsdp, firmware_seed.is_some()),
                    (ecam_windows, ecam[0].map_or(0, |e| e.base), gop_fb),
                    with_map_buffer(|b| {
                        let (m, s, _) = memory_map(bs, b)?;
                        fos_boot::memory_map::summarize_map(m, s, acpi_rsdp)
                    }),
                    (acpi_lines.as_ref(), topology_lines.as_ref()),
                    record_line,
                );
            });
        }

        // 4. The final EFI snapshot owns the allocator input.
        let frames = match exit_to_frames(image_handle, bs, rs, loaded_image) {
            Ok(frames) => frames,
            Err(reason) => {
                #[cfg(target_arch = "x86_64")]
                super::gop_uefi::on_loader_fail(boot_cfg.attempt(), reason, gop_fb, rs);
                emit_early_loader_marker(boot_cfg.attempt(), false, reason);
                (rs.reset_system)(EFI_RESET_SHUTDOWN, 1, 0, core::ptr::null());
            }
        };
        #[cfg(target_arch = "x86_64")]
        super::gop_uefi::attach_gop(gop_fb);

        // 5. Emit `FOS_BOOT:loader ... ok` on raw early console and hand off to Frame!
        // Injected faults are compile-time feature-gated; no config file can enable them.
        if cfg!(feature = "lab-stall") {
            emit_early_loader_marker(
                boot_cfg.attempt(),
                true,
                "slot=0 trial=0 exit_boot_services=1 fault=stall_after_loader",
            );
            loop {
                core::hint::spin_loop();
            }
        }
        emit_early_loader_marker(
            boot_cfg.attempt(),
            true,
            if boot.is_some() {
                "slot=0 trial=0 exit_boot_services=1 bootinfo_validated=1 probe_signature=1 probe_chain=1 probe_journal=1"
            } else {
                "slot=0 trial=0 exit_boot_services=1"
            },
        );
        crate::lab_order::maybe_inject(lab_act, boot_cfg.attempt());
        // FRM.10: what the MADT, FADT and HPET say, once the loader is done.
        #[cfg(target_arch = "x86_64")]
        for line in acpi_lines.iter().flatten() {
            fos_frame_x86_64::hw::com1_write_str(line.as_str());
        }
        // FRM.07: then where the processors sit and the NUMA nodes.
        for line in topology_lines.iter().flatten() {
            #[cfg(target_arch = "x86_64")]
            fos_frame_x86_64::hw::com1_write_str(line.as_str());
            #[cfg(target_arch = "aarch64")]
            fos_frame_aarch64::hw::pl011_write_str(line.as_str());
        }

        let pin = selection.as_ref();
        #[cfg(target_arch = "x86_64")]
        {
            fos_frame_x86_64::hw::early_bringup(
                fos_frame_x86_64::HandoffConfig {
                    frames,
                    attempt: boot_cfg.attempt(),
                    boot,
                    firmware_seed,
                    acpi_rsdp: core::num::NonZeroU64::new(acpi_rsdp),
                    ecam,
                    msi: grants.msi,
                    reset: grants.reset,
                    after: boot_cfg.after,
                    smp,
                    text_start,
                    text_end,
                    loader_scratch: &scratch,
                    disable_hw_rng: boot_cfg.disable_hw_rng,
                    framebuffer: gop_fb,
                    ap_entry: Some(super::x86_boot_ap_main),
                    smp_sched_bsp: Some(super::x86_bsp_smp_sched),
                    probe_nmi: boot_cfg.probe_nmi,
                },
                super::heap_range(),
                &mut |p, r, m, u, l, images, disk, nic, console, boot_seed| {
                    let (seal, cfg) = (seal.as_ref(), &boot_cfg);
                    let loaded = (l, cfg.probe_loaded);
                    super::enter_nucleus(
                        p, r, m, u, loaded, images, seal, disk, nic, console, cfg, pin, boot_seed,
                    )
                },
            )
        }

        #[cfg(target_arch = "aarch64")]
        {
            fos_frame_aarch64::hw::early_bringup(
                fos_frame_aarch64::HandoffConfig {
                    frames,
                    attempt: boot_cfg.attempt(),
                    boot,
                    requested_granule: boot_cfg.requested_granule,
                    probe_unmapped_vectors: boot_cfg.probe_unmapped_vectors,
                    firmware_seed,
                    acpi,
                    dtb,
                    smp,
                    text_start,
                    text_end,
                    loader_scratch: &scratch,
                    disable_hw_rng: boot_cfg.disable_hw_rng,
                    after: boot_cfg.after,
                    ap_entry: Some(super::arm_boot_ap_main),
                    smp_sched_bsp: Some(super::arm_bsp_smp_sched),
                },
                super::heap_range(),
                &mut |p, r, m, u, l, images, disk, nic, console, boot_seed| {
                    let (seal, cfg) = (seal.as_ref(), &boot_cfg);
                    let loaded = (l, cfg.probe_loaded);
                    super::enter_nucleus(
                        p, r, m, u, loaded, images, seal, disk, nic, console, cfg, pin, boot_seed,
                    )
                },
            )
        }
    }

    /// The boot frame pool, in the image rather than on the firmware's stack
    /// (`fos-tk1b9`): filled once at firmware exit, then Frame's for good.
    struct FramesSlot {
        frames: core::cell::UnsafeCell<Option<&'static fos_frame_mm::BootFrames>>,
        taken: core::sync::atomic::AtomicBool,
    }

    static FRAMES: FramesSlot = FramesSlot {
        frames: core::cell::UnsafeCell::new(None),
        taken: core::sync::atomic::AtomicBool::new(false),
    };

    // SAFETY: SITE-BOOT-028: The pool is reached only through the one claim in `frames_slot`.
    #[allow(unsafe_code)]
    unsafe impl Sync for FramesSlot {}

    /// The pool's slot, to the first caller only.
    fn frames_slot() -> Option<&'static mut Option<&'static fos_frame_mm::BootFrames>> {
        FRAMES
            .taken
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .ok()?;
        // SAFETY: SITE-BOOT-029: The claim is never released, so this is the only reference
        // to the slot for the rest of the boot.
        #[allow(unsafe_code)]
        Some(unsafe { &mut *FRAMES.frames.get() })
    }

    // A frame of its own, so the pool it builds never sits on the earlier
    // discovery or the later paging, exception and frame allocation paths.
    #[inline(never)]
    fn exit_to_frames(
        image: EfiHandle,
        bs: &EfiBootServices,
        rs: &EfiRuntimeServices,
        loaded_image: core::ops::Range<u64>,
    ) -> Result<&'static fos_frame_mm::BootFrames, &'static str> {
        use fos_boot::memory_map::{BootRam, exit_with_map, free_frames_into};

        let runtime = core::ptr::from_ref(rs) as u64;
        let ram = if cfg!(target_arch = "aarch64") {
            BootRam::ArmVirt
        } else {
            BootRam::X86
        };
        let slot = frames_slot().ok_or("reason=frame_pool_taken")?;
        let pool = &fos_frame_mm::SMP_BOOT_FRAMES;
        with_map_buffer(|scratch| {
            let buffer = scratch.as_ptr_range();
            let live = [
                loaded_image,
                buffer.start as u64..buffer.end as u64,
                runtime..runtime + core::mem::size_of_val(rs) as u64,
            ];
            let (map, stride) = exit_with_map(
                scratch,
                |buf| memory_map(bs, buf).map(|(map, stride, key)| (map.len(), stride, key)),
                |key| try_exit(image, bs, key),
            )
            .ok_or("reason=exit_boot_services_failed")?;
            free_frames_into(pool, map, stride, ram, &live)
                .map_err(|_| "reason=invalid_boot_memory_map")
        })
        .ok_or("reason=map_buffer_busy")??;
        let frames = *slot.insert(pool);
        // Pages of address spaces have a record each (`fos-gmu0o.3.3`).
        frames
            .carve_records()
            .map_err(|_| "reason=page_records_missing")?;
        Ok(frames)
    }

    #[panic_handler]
    fn panic(_info: &PanicInfo) -> ! {
        #[cfg(target_arch = "x86_64")]
        {
            fos_frame_x86_64::hw::com1_write_str(
                "FOS_BOOT:loader arch=x86_64 attempt=panic reason=kernel_panic fail\n",
            );
            fos_frame_x86_64::hw::poweroff_qemu();
        }
        #[cfg(target_arch = "aarch64")]
        {
            fos_frame_aarch64::hw::pl011_write_str(
                "FOS_BOOT:loader arch=aarch64 attempt=panic reason=kernel_panic fail\n",
            );
            fos_frame_aarch64::hw::psci_system_off();
        }
    }

    type GetVariable = extern "efiapi" fn(
        *const u16,
        *const EfiGuid,
        *mut u32,
        *mut usize,
        *mut c_void,
    ) -> EfiStatus;

    /// Copy the validation selector before firmware exit. No guest write or
    /// pointer into the variable store survives this call.
    fn raw_selection(
        rs: &EfiRuntimeServices,
        signed: bool,
    ) -> Result<Option<fos_boot::cold::QemuSelection>, &'static str> {
        use fos_boot::cold::{QEMU_MAX_SELECTOR_BYTES, QemuSelection};
        use fos_boot::kernel::Architecture;

        let mut raw = [0u8; QEMU_MAX_SELECTOR_BYTES];
        let mut size = raw.len();
        let mut attributes = 0;
        let status = (rs.get_variable)(
            b"FosRel01\0".map(u16::from).as_ptr(),
            &FOS_OQ60_VENDOR_GUID,
            &mut attributes,
            &mut size,
            raw.as_mut_ptr().cast(),
        );
        if status == EFI_NOT_FOUND {
            return Ok(None);
        }
        if status != EFI_SUCCESS || size > raw.len() || attributes != EFI_VAR_NV_BS_RT || !signed {
            return Err("reason=raw_selector");
        }
        let arch = if cfg!(target_arch = "aarch64") {
            Architecture::Aarch64
        } else {
            Architecture::X86_64
        };
        QemuSelection::parse(&raw[..size], arch).map(Some)
    }
}

#[cfg(all(target_arch = "aarch64", target_os = "uefi"))]
use fos_frame_aarch64::hw::threads;
#[cfg(all(target_arch = "x86_64", target_os = "uefi"))]
use fos_frame_x86_64::hw::threads;

/// Beneath this lock only that of one heap cache is taken (`docs/spec/locking.md`).
#[cfg(target_os = "uefi")]
const BOOT_HEAP_LOCK_ID: u64 = 0x4652_4D30_3400_0002;
/// The locks of all heap caches. No CPU ever holds two of them, nor another lock beneath one.
#[cfg(target_os = "uefi")]
const HEAP_CACHE_LOCK_ID: u64 = 0x4652_4D30_3400_0004;

// Only the allocation metadata lives in the image. Frame lends the first
// block of conventional RAM after the live census. The others come from the
// frame pool (`fos-7pojb`). In front of them each processor has a cache of
// small objects (`fos-gmu0o.20`).
#[cfg(target_os = "uefi")]
#[repr(C, align(4096))]
struct BspHeap {
    heap: fos_frame_sync::IrqSpinMutex<fos_frame_api::mm::KernelHeap>,
    marks: fos_frame_api::mm::HeapMarks,
    caches: [fos_frame_sync::IrqSpinMutex<fos_frame_api::mm::HeapCache>; fos_frame_mm::PAGE_CACHES],
}

#[cfg(target_os = "uefi")]
#[global_allocator]
static BSP_HEAP: BspHeap = BspHeap {
    heap: fos_frame_sync::IrqSpinMutex::new(
        BOOT_HEAP_LOCK_ID,
        fos_frame_api::mm::KernelHeap::disabled(),
    ),
    marks: fos_frame_api::mm::HeapMarks::new(),
    caches: [const {
        fos_frame_sync::IrqSpinMutex::new(
            HEAP_CACHE_LOCK_ID,
            fos_frame_api::mm::HeapCache::closed(),
        )
    }; fos_frame_mm::PAGE_CACHES],
};

#[cfg(target_os = "uefi")]
impl fos_frame_api::mm::HeapHome for BspHeap {
    /// One CPU at a time, and no interrupt on it meanwhile.
    fn with<T>(&self, op: impl FnOnce(&mut fos_frame_api::mm::KernelHeap) -> T) -> T {
        let hook = &fos_frame_sync::NoopYield;
        op(&mut (self.heap).lock(threads::cpu(), &threads::Interrupts, hook))
    }

    fn marks(&self) -> &fos_frame_api::mm::HeapMarks {
        &self.marks
    }

    fn with_own<T>(
        &self,
        op: impl FnOnce(usize, &mut fos_frame_api::mm::HeapCache) -> T,
    ) -> Option<T> {
        use fos_frame_sync::IrqMask as _;
        // With interrupts on, this thread could go to another processor after the question.
        let was_masked = threads::Interrupts.save_and_mask();
        let cpu = threads::cpu();
        let done = self.with_cache(cpu, |cache| op(cpu, cache));
        threads::Interrupts.restore(was_masked);
        done
    }

    fn with_cache<T>(
        &self,
        at: usize,
        op: impl FnOnce(&mut fos_frame_api::mm::HeapCache) -> T,
    ) -> Option<T> {
        let (cache, hook) = (self.caches.get(at)?, &fos_frame_sync::NoopYield);
        Some(op(&mut cache.lock(
            threads::cpu(),
            &threads::Interrupts,
            hook,
        )))
    }

    fn take_block(&self, run: usize) -> Option<fos_frame_api::mm::HeapBlock> {
        let (pool, hook) = (&fos_frame_mm::SMP_BOOT_FRAMES, &fos_frame_sync::NoopYield);
        let (base, pages) = pool.take_block(run, threads::cpu(), &threads::Interrupts, hook)?;
        let base = usize::try_from(base).ok()?;
        Some(fos_frame_api::mm::HeapBlock { base, pages })
    }

    fn give_block(&self, block: fos_frame_api::mm::HeapBlock) {
        let (cpu, hook) = (threads::cpu(), &fos_frame_sync::NoopYield);
        // Pages that the pool refuses stay out of it. The count at the end misses them.
        fos_frame_mm::SMP_BOOT_FRAMES
            .give_block(
                block.base as u64,
                block.pages,
                cpu,
                &threads::Interrupts,
                hook,
            )
            .ok();
    }

    fn zero(&self, block: fos_frame_api::mm::HeapBlock) -> bool {
        const WORDS: usize = fos_frame_mm::PAGE as usize / 8;
        let words = |page| core::ptr::with_exposed_provenance_mut::<u64>(page);
        // SAFETY: SITE-BOOT-020: Both BSP entries use the final firmware map and Frame's root,
        // which maps every page of the pool supervisor RW+NX at its own address:
        // `prepare_heap` has checked all of them. The first block is Frame's
        // loan, and `start` has checked its arithmetic. The pool has given any
        // other to this heap alone. No allocation lives in a block that the
        // heap neither holds in its table nor keeps for the volume, nor in the
        // first before its publication and after a successful drain.
        #[allow(unsafe_code)]
        unsafe {
            for page in block.addresses() {
                for word in 0..WORDS {
                    words(page).add(word).write_volatile(0);
                }
            }
            (block.addresses())
                .all(|page| (0..WORDS).all(|word| words(page).add(word).read_volatile() == 0))
        }
    }

    /// The processor. Only the boot processor changes the volume, after the last run of the
    /// scheduler's threads, and no handler of an interrupt asks for memory. So nobody else has this
    /// number during a step. Step 8 of `fos-gmu0o.3.12` runs Linux programs on every processor. From
    /// then on the number has to be the thread's.
    fn who(&self) -> usize {
        threads::cpu()
    }
}

#[cfg(target_os = "uefi")]
// SAFETY: SITE-BOOT-016: The only activation is within Frame's exclusive RAM loan. Slab
// slots and whole runs are disjoint and all must drain before its return. A slot in a
// processor's cache stays claimed in its slab, and it leaves the cache for one caller.
#[allow(unsafe_code)]
unsafe impl core::alloc::GlobalAlloc for BspHeap {
    // SAFETY: SITE-BOOT-017: The claimed address is aligned for the layout in identity-mapped
    // physical RAM, outside Rust objects, and remains live until deallocation.
    unsafe fn alloc(&self, layout: core::alloc::Layout) -> *mut u8 {
        fos_frame_api::mm::HeapHome::allocate(self, layout).map_or(
            core::ptr::null_mut(),
            core::ptr::with_exposed_provenance_mut,
        )
    }

    // SAFETY: SITE-BOOT-018: GlobalAlloc supplies the original layout and live pointer.
    // A refused release retains the allocation and prevents successful drain.
    unsafe fn dealloc(&self, ptr: *mut u8, layout: core::alloc::Layout) {
        fos_frame_api::mm::HeapHome::release(self, ptr.addr(), layout);
    }
}

#[cfg(target_os = "uefi")]
fn heap_range() -> (u64, u64) {
    (
        core::ptr::addr_of!(BSP_HEAP) as u64,
        core::mem::size_of::<BspHeap>() as u64,
    )
}

/// `fos-jotdz`: a static PIE that is part of the loader image, run through
/// Nucleus's general loader path, never a boot-archive file. The whole file,
/// headers included, is assembled here into read-only data: page 0 holds the
/// headers and its name (R), page 1 its code (RX), page 2 its data (RW) with
/// 300 zero pages past it, and its stack is not executable. All references
/// are RIP-relative, so it needs no relocation. It checks its System V stack
/// and auxiliary vector and its data, then writes every zero page and the
/// stack's lowest one and reads each back (`fos-xm6wm`). It makes, uses and
/// closes 32 channels, more than its region can pay for at a time
/// (`fos-1zh46`, `fos-7jp8h`), and yields twice
/// with every free register patterned, checking each one after the return. It
/// exits with status 0, or the number of the first check that failed.
///
/// Its vector registers and their control words must be clear when it starts
/// and, patterned too, survive each yield (`fos-lsuqz`); on aarch64 so must
/// the thread pointer. A Linux program gets no gateway, so there it makes the
/// same calls as `sched_yield` and `exit`, and on x86_64 it also has the
/// kernel set FS base, which must survive as well.
#[cfg(all(target_os = "uefi", target_arch = "x86_64"))]
#[allow(unsafe_code)]
mod init_program {
    // SAFETY: SITE-BOOT-021: Only data and user-mode code, in read-only data the loader never
    // executes. Nucleus copies it into the loaded window and Frame maps it for
    // ring 3 alone; no symbol here is called from the kernel.
    core::arch::global_asm!(
        ".section .rdata,\"dr\"",
        ".balign 4096",
        ".global fos_x86_init_elf",
        "fos_x86_init_elf:",
        ".byte 0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0", // ELF64, little-endian, version 1
        ".quad 0",
        ".short 3",  // ET_DYN
        ".short 62", // EM_X86_64
        ".long 1",
        ".quad fos_x86_init_entry - fos_x86_init_elf",
        ".quad 64", // program headers follow the file header
        ".quad 0",
        ".long 0",
        ".short 64, 56, 4, 0, 0, 0",
        // PT_LOAD R: the headers and the name.
        ".long 1, 4",
        ".quad 0, 0, 0",
        ".quad fos_x86_init_rodata_end - fos_x86_init_elf",
        ".quad fos_x86_init_rodata_end - fos_x86_init_elf",
        ".quad 4096",
        // PT_LOAD RX: the code.
        ".long 1, 5",
        ".quad fos_x86_init_entry - fos_x86_init_elf",
        ".quad fos_x86_init_entry - fos_x86_init_elf",
        ".quad fos_x86_init_entry - fos_x86_init_elf",
        ".quad fos_x86_init_text_end - fos_x86_init_entry",
        ".quad fos_x86_init_text_end - fos_x86_init_entry",
        ".quad 4096",
        // PT_LOAD RW: the data, then 300 zero pages.
        ".long 1, 6",
        ".quad fos_x86_init_data - fos_x86_init_elf",
        ".quad fos_x86_init_data - fos_x86_init_elf",
        ".quad fos_x86_init_data - fos_x86_init_elf",
        ".quad fos_x86_init_end - fos_x86_init_data",
        ".quad 301 * 4096",
        ".quad 4096",
        // PT_GNU_STACK RW.
        ".long 0x6474e551, 6",
        ".quad 0, 0, 0, 0, 0, 16",
        "fos_x86_init_name:",
        ".ascii \"init\"",
        "fos_x86_init_rodata_end:",
        ".balign 4096, 0",
        "fos_x86_init_entry:",
        "mov [rip + fos_x86_init_gateway], rdi",
        "mov [rip + fos_x86_init_sp], rsp",
        // The x87 and SSE state starts as the ABI says, every register zero.
        "mov eax, 11",
        "stmxcsr dword ptr [rsp - 8]",
        "cmp dword ptr [rsp - 8], 0x1f80",
        "jne fos_x86_init_exit",
        "fnstcw word ptr [rsp - 8]",
        "cmp word ptr [rsp - 8], 0x37f",
        "jne fos_x86_init_exit",
        "fnstsw word ptr [rsp - 8]",
        "cmp word ptr [rsp - 8], 0",
        "jne fos_x86_init_exit",
        ".irp i,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15",
        "por xmm0, xmm\\i",
        ".endr",
        "movq rdx, xmm0",
        "punpckhqdq xmm0, xmm0",
        "movq rcx, xmm0",
        "or rdx, rcx",
        "jnz fos_x86_init_exit",
        // Round toward zero from here on, with 1.0 on the x87 stack.
        "mov dword ptr [rsp - 8], 0x7f80",
        "ldmxcsr dword ptr [rsp - 8]",
        "mov word ptr [rsp - 8], 0xf7f",
        "fldcw word ptr [rsp - 8]",
        "fld1",
        "mov eax, 1",
        "cmp qword ptr [rsp], 1", // argc
        "jne fos_x86_init_exit",
        "mov eax, 2",
        "mov rsi, [rsp + 8]", // argv[0] is "init"
        "mov edx, [rsi]",
        "cmp edx, [rip + fos_x86_init_name]",
        "jne fos_x86_init_exit",
        "cmp byte ptr [rsi + 4], 0",
        "jne fos_x86_init_exit",
        "mov eax, 3",
        "cmp qword ptr [rsp + 16], 0", // argv ends, no environment
        "jne fos_x86_init_exit",
        "cmp qword ptr [rsp + 24], 0",
        "jne fos_x86_init_exit",
        // AT_PAGESZ is 4096, AT_ENTRY names this code, and AT_RANDOM holds 16 non-zero bytes.
        "lea rsi, [rsp + 32]",
        "xor r8d, r8d",
        "2:",
        "mov r9, [rsi]",
        "test r9, r9",
        "jz 5f",
        "cmp r9, 6",
        "jne 3f",
        "mov eax, 4",
        "cmp qword ptr [rsi + 8], 4096",
        "jne fos_x86_init_exit",
        "or r8d, 1",
        "3:",
        "cmp r9, 9",
        "jne 4f",
        "mov eax, 5",
        "lea rdx, [rip + fos_x86_init_entry]",
        "cmp [rsi + 8], rdx",
        "jne fos_x86_init_exit",
        "or r8d, 2",
        "4:",
        "cmp r9, 25",
        "jne 14f",
        "mov eax, 14",
        "mov rdx, [rsi + 8]",
        "test rdx, rdx",
        "jz fos_x86_init_exit",
        "mov [rip + fos_x86_init_at_random], rdx",
        "mov rcx, [rdx]",
        "or rcx, [rdx + 8]",
        "jz fos_x86_init_exit",
        "or r8d, 4",
        "14:",
        "add rsi, 16",
        "jmp 2b",
        "5:",
        "mov eax, 5",
        "cmp r8d, 7",
        "jne fos_x86_init_exit",
        // The data page holds its file bytes.
        "mov eax, 6",
        "movabs rdx, 0x0123456789abcdef",
        "cmp [rip + fos_x86_init_data], rdx",
        "jne fos_x86_init_exit",
        // Each page past it is zero at both ends and takes its own address.
        "mov eax, 7",
        "lea rdx, [rip + fos_x86_init_data]",
        "lea rsi, [rdx + 301 * 4096]",
        "6:",
        "add rdx, 4096",
        "cmp rdx, rsi",
        "je 7f",
        "cmp qword ptr [rdx], 0",
        "jne fos_x86_init_exit",
        "cmp qword ptr [rdx + 4088], 0",
        "jne fos_x86_init_exit",
        "mov [rdx], rdx",
        "jmp 6b",
        // Each still holds it: no two pages share a frame.
        "7:",
        "lea rdx, [rip + fos_x86_init_data]",
        "8:",
        "add rdx, 4096",
        "cmp rdx, rsi",
        "je 9f",
        "cmp [rdx], rdx",
        "jne fos_x86_init_exit",
        "jmp 8b",
        // So does the lowest page of the stack, 31 below this one.
        "9:",
        "lea rdx, [rsp - 31 * 4096]",
        "cmp qword ptr [rdx], 0",
        "jne fos_x86_init_exit",
        "mov [rdx], rdx",
        "cmp [rdx], rdx",
        "jne fos_x86_init_exit",
        // A Linux program's thread pointer: the kernel points FS at the data
        // page and refuses an upper-half address with EPERM.
        "mov rdi, [rip + fos_x86_init_gateway]",
        "test rdi, rdi",
        "jnz 2f",
        "mov eax, 158",    // arch_prctl
        "mov edi, 0x1002", // ARCH_SET_FS
        "lea rsi, [rip + fos_x86_init_data]",
        "syscall",
        "mov rcx, rax",
        "mov eax, 13",
        "test rcx, rcx",
        "jnz fos_x86_init_exit",
        "mov eax, 158",
        "movabs rsi, 0xffff800000000000",
        "syscall",
        "mov rcx, rax",
        "mov eax, 13",
        "cmp rcx, -1",
        "jne fos_x86_init_exit",
        // fos-4954o: draw 32 bytes from getrandom(2), verify invalid flags return
        // -EINVAL, and print a 128-bit digest of the 32 bytes plus AT_RANDOM.
        "mov eax, 318", // getrandom
        "lea rdi, [rip + fos_x86_init_rand]",
        "mov esi, 32",
        "xor edx, edx",
        "syscall",
        "cmp rax, 32",
        "mov eax, 15",
        "jne fos_x86_init_exit",
        "lea rdi, [rip + fos_x86_init_rand]",
        "mov rdx, [rdi]",
        "or rdx, [rdi + 8]",
        "or rdx, [rdi + 16]",
        "or rdx, [rdi + 24]",
        "jz fos_x86_init_exit",
        "mov eax, 318",
        "lea rdi, [rip + fos_x86_init_rand]",
        "mov esi, 32",
        "mov edx, 0x80",
        "syscall",
        "cmp rax, -22", // -EINVAL
        "mov eax, 15",
        "jne fos_x86_init_exit",
        "lea rsi, [rip + fos_x86_init_rand]",
        "mov ecx, 32",
        "mov edx, 1",
        "movabs r10, 0xcbf29ce484222325",
        "call fos_x86_init_fnv",
        "lea rdi, [rip + fos_x86_init_line + 5]",
        "call fos_x86_init_hex",
        "lea rsi, [rip + fos_x86_init_rand + 31]",
        "mov ecx, 32",
        "mov rdx, -1",
        "movabs r10, 0x84222325cbf29ce4",
        "call fos_x86_init_fnv",
        "lea rdi, [rip + fos_x86_init_line + 21]",
        "call fos_x86_init_hex",
        "mov rsi, [rip + fos_x86_init_at_random]",
        "mov ecx, 16",
        "mov edx, 1",
        "movabs r10, 0xcbf29ce484222325",
        "call fos_x86_init_fnv",
        "lea rdi, [rip + fos_x86_init_line + 41]",
        "call fos_x86_init_hex",
        "mov eax, 1", // write(1, line, 58)
        "mov edi, 1",
        "lea rsi, [rip + fos_x86_init_line]",
        "mov edx, 58",
        "syscall",
        "cmp rax, 58",
        "je 2f",
        "cmp rax, -5", // -EIO if no virtio-console attached
        "mov eax, 15",
        "jne fos_x86_init_exit",
        "2:",
        // 32 channels, one after the other. The first data word goes from one
        // end to the other, and the sending end goes with it. It is sent on in
        // the same way, so that only this message names it when the other end
        // closes. The last round has two calls that are refused, take nothing
        // and print how many rounds there were: a send with the end where its
        // message would wait, and a receive with too little room (fos-skwl8).
        "mov r12, [rip + fos_x86_init_gateway]",
        "test r12, r12",
        "jz 5f",
        "mov r13d, 32",
        "4:",
        "mov eax, 1",           // room for one message
        "lea rcx, [r12 + 224]", // channel_create
        "call rcx",
        "mov rbx, rax",
        "mov rbp, rdx",
        "mov eax, 16",
        "test rbx, rbx",
        "jz fos_x86_init_exit",
        "cmp r13d, 1",
        "jne 6f",
        "mov rdx, rbp",
        "call fos_x86_init_send",
        "cmp edx, 1", // INVALID_ARGUMENT
        "mov eax, 17",
        "jne fos_x86_init_exit",
        "6:",
        "mov rdx, rbx",
        "call fos_x86_init_send",
        "test rdx, rdx",
        "mov eax, 17",
        "jnz fos_x86_init_exit",
        "cmp r13d, 1",
        "jne 6f",
        "mov edi, 7",
        "call fos_x86_init_receive",
        "cmp eax, 3", // BUFFER_TOO_SMALL
        "mov eax, 18",
        "jne fos_x86_init_exit",
        "6:",
        "mov edi, 32",
        "call fos_x86_init_receive",
        "cmp rax, 8",
        "mov eax, 18",
        "jne fos_x86_init_exit",
        "mov rcx, [rip + fos_x86_init_rand]",
        "cmp rcx, [rip + fos_x86_init_data]",
        "jne fos_x86_init_exit",
        "mov rbx, rdx",
        "call fos_x86_init_send",
        "test rdx, rdx",
        "mov eax, 17",
        "jnz fos_x86_init_exit",
        "mov rax, rbp",
        "xor edx, edx",
        "lea rcx, [r12 + 16]", // handle_close
        "call rcx",
        "test rax, rax",
        "mov eax, 19",
        "jnz fos_x86_init_exit",
        "dec r13d",
        "jnz 4b",
        "5:",
        // Two yields, each with its own pattern in every register the call
        // must preserve: all but RAX (the result), RCX and R11 (SYSCALL's).
        ".irp seed,0x1122334455667788,0x99aabbccddeeff00",
        "movabs rcx, \\seed",
        "movabs r11, 0x0101010101010101",
        ".irp i,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15",
        "movq xmm\\i, rcx",
        "punpcklqdq xmm\\i, xmm\\i",
        "add rcx, r11",
        ".endr",
        "mov rdi, [rip + fos_x86_init_gateway]",
        "movabs rcx, \\seed",
        "movabs r11, 0x0101010101010101",
        ".irp r,rbx,rdx,rsi,rbp,r8,r9,r10,r12,r13,r14,r15",
        "mov \\r, rcx",
        "add rcx, r11",
        ".endr",
        "lea rax, [rdi + 160]", // thread_yield
        "test rdi, rdi",
        "jnz 2f",
        "mov eax, 24", // sched_yield
        "syscall",
        "jmp 3f",
        "2:",
        "call rax",
        "3:",
        "mov rcx, rax",
        "mov eax, 8",
        "test rcx, rcx",
        "jnz fos_x86_init_exit",
        "mov eax, 9",
        "movabs rcx, \\seed",
        "movabs r11, 0x0101010101010101",
        ".irp r,rbx,rdx,rsi,rbp,r8,r9,r10,r12,r13,r14,r15",
        "cmp \\r, rcx",
        "jne fos_x86_init_exit",
        "add rcx, r11",
        ".endr",
        "cmp rdi, [rip + fos_x86_init_gateway]",
        "jne fos_x86_init_exit",
        "mov eax, 10",
        "cmp rsp, [rip + fos_x86_init_sp]",
        "jne fos_x86_init_exit",
        "mov eax, 12",
        "movabs rcx, \\seed",
        "movabs r11, 0x0101010101010101",
        ".irp i,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15",
        "movq rdx, xmm\\i",
        "cmp rdx, rcx",
        "jne fos_x86_init_exit",
        "punpckhqdq xmm\\i, xmm\\i",
        "movq rdx, xmm\\i",
        "cmp rdx, rcx",
        "jne fos_x86_init_exit",
        "add rcx, r11",
        ".endr",
        "stmxcsr dword ptr [rsp - 8]",
        "cmp dword ptr [rsp - 8], 0x7f80",
        "jne fos_x86_init_exit",
        "fnstcw word ptr [rsp - 8]",
        "cmp word ptr [rsp - 8], 0xf7f",
        "jne fos_x86_init_exit",
        "fnstsw word ptr [rsp - 8]",
        "cmp word ptr [rsp - 8], 0x3800", // one value on the x87 stack
        "jne fos_x86_init_exit",
        "fst qword ptr [rsp - 8]",
        "movabs rcx, 0x3ff0000000000000",
        "cmp [rsp - 8], rcx",
        "jne fos_x86_init_exit",
        "test rdi, rdi",
        "jnz 2f",
        "mov eax, 13",
        "mov rdx, fs:[0]",
        "cmp rdx, [rip + fos_x86_init_data]",
        "jne fos_x86_init_exit",
        "2:",
        ".endr",
        "xor eax, eax",
        "fos_x86_init_exit:",
        "mov rcx, [rip + fos_x86_init_gateway]",
        "test rcx, rcx",
        "jz 2f",
        "add rcx, 144", // thread_exit, status in RAX
        "call rcx",
        "ud2",
        "2:",
        "mov edi, eax",
        "mov eax, 60", // exit
        "syscall",
        "ud2",
        "fos_x86_init_fnv:",
        "movabs r11, 0x100000001b3",
        "20:",
        "movzx eax, byte ptr [rsi]",
        "xor r10, rax",
        "imul r10, r11",
        "add rsi, rdx",
        "dec ecx",
        "jnz 20b",
        "ret",
        "fos_x86_init_hex:",
        "mov ecx, 16",
        "21:",
        "rol r10, 4",
        "mov eax, r10d",
        "and eax, 0xf",
        "cmp eax, 10",
        "jb 22f",
        "add eax, 39",
        "22:",
        "add eax, 48",
        "mov [rdi], al",
        "inc rdi",
        "dec ecx",
        "jnz 21b",
        "ret",
        // Send the first data word through RBX, with the handle in RDX, which
        // stays readable, writable and transferable.
        "fos_x86_init_send:",
        "mov rax, rbx",
        "lea rdi, [rip + fos_x86_init_data]",
        "mov esi, 8",
        "mov r8d, 19",
        "lea rcx, [r12 + 240]", // channel_send
        "jmp rcx",
        // Receive at RBP, at most EDI bytes.
        "fos_x86_init_receive:",
        "mov rax, rbp",
        "lea rdx, [rip + fos_x86_init_rand]",
        "lea rcx, [r12 + 256]", // channel_receive
        "jmp rcx",
        "fos_x86_init_text_end:",
        ".balign 4096, 0",
        "fos_x86_init_data:",
        ".quad 0x0123456789abcdef",
        "fos_x86_init_gateway:",
        ".quad 0",
        "fos_x86_init_sp:",
        ".quad 0",
        "fos_x86_init_at_random:",
        ".quad 0",
        "fos_x86_init_rand:",
        ".space 32",
        "fos_x86_init_line:",
        ".ascii \"rand=00000000000000000000000000000000 at=0000000000000000\\n\"",
        ".global fos_x86_init_end",
        "fos_x86_init_end:",
        // fos-nfxov: the client of `service=`. It gives way once, so the
        // service can get ready, then asks it three times to print
        // "pair <n>\n" and exits with 0. An OK answer, or ERR:UNCERTAIN,
        // ends a round: a request that may have been done is never sent
        // again. ERR:NOT_READY and ERR:NOT_PERFORMED say nothing was done,
        // and the client asks again after giving way. Its endpoint is in RSI.
        ".balign 4096",
        ".global fos_x86_client_elf",
        "fos_x86_client_elf:",
        ".byte 0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0",
        ".quad 0",
        ".short 3, 62",
        ".long 1",
        ".quad fos_x86_client_entry - fos_x86_client_elf",
        ".quad 64, 0",
        ".long 0",
        ".short 64, 56, 4, 0, 0, 0",
        ".long 1, 4",
        ".quad 0, 0, 0",
        ".quad fos_x86_client_rodata_end - fos_x86_client_elf",
        ".quad fos_x86_client_rodata_end - fos_x86_client_elf",
        ".quad 4096",
        ".long 1, 5",
        ".quad fos_x86_client_entry - fos_x86_client_elf",
        ".quad fos_x86_client_entry - fos_x86_client_elf",
        ".quad fos_x86_client_entry - fos_x86_client_elf",
        ".quad fos_x86_client_text_end - fos_x86_client_entry",
        ".quad fos_x86_client_text_end - fos_x86_client_entry",
        ".quad 4096",
        ".long 1, 6",
        ".quad fos_x86_client_data - fos_x86_client_elf",
        ".quad fos_x86_client_data - fos_x86_client_elf",
        ".quad fos_x86_client_data - fos_x86_client_elf",
        ".quad fos_x86_client_end - fos_x86_client_data",
        ".quad 4096, 4096",
        ".long 0x6474e551, 6",
        ".quad 0, 0, 0, 0, 0, 16",
        "fos_x86_client_rodata_end:",
        ".balign 4096, 0",
        "fos_x86_client_entry:",
        "mov r12, rdi",         // the gateway
        "mov r13, rsi",         // the endpoint
        "xor r14d, r14d",       // the round
        "lea rcx, [r12 + 160]", // thread_yield
        "call rcx",
        "2:",
        "lea rdi, [rip + fos_x86_client_data]",
        "lea eax, [r14 + 0x31]",
        "mov [rdi + 5], al",
        "mov rax, r13",
        "xor edx, edx",
        "mov esi, 7",
        "xor r8d, r8d",
        "lea rcx, [r12 + 240]", // channel_send
        "call rcx",
        "mov eax, 4",
        "test rdx, rdx",
        "jnz fos_x86_client_exit",
        // Wait for the answer, giving way while there is none.
        "3:",
        "mov rax, r13",
        "lea rdx, [rip + fos_x86_client_answer]",
        "mov edi, 64",
        "lea rcx, [r12 + 256]", // channel_receive
        "call rcx",
        "mov rcx, rax",
        "shr rcx, 32",
        "jz 4f",
        "movabs rcx, 0x100000034", // WouldBlock
        "cmp rax, rcx",
        "mov eax, 5",
        "jne fos_x86_client_exit",
        "lea rcx, [r12 + 160]",
        "call rcx",
        "jmp 3b",
        "4:",
        "lea rsi, [rip + fos_x86_client_answer]",
        "cmp rax, 3",
        "jb 6f",
        "cmp word ptr [rsi], 0x4b4f", // "OK"
        "jne 5f",
        "cmp byte ptr [rsi + 2], 0x3a", // ":"
        "je 7f",
        "5:",
        "cmp rax, 8",
        "jb 6f",
        "mov rdx, [rsi]",
        "movabs rcx, 0x5f544f4e3a525245", // "ERR:NOT_"
        "cmp rdx, rcx",
        "je 8f",
        "movabs rcx, 0x45434e553a525245", // "ERR:UNCE"
        "cmp rdx, rcx",
        "jne 6f",
        "cmp rax, 13", // "ERR:UNCERTAIN"
        "je 7f",
        "6:",
        "mov eax, 6",
        "jmp fos_x86_client_exit",
        "7:",
        "inc r14d",
        "cmp r14d, 3",
        "jb 2b",
        "xor eax, eax",
        "jmp fos_x86_client_exit",
        "8:",
        "lea rcx, [r12 + 160]",
        "call rcx",
        "jmp 2b",
        "fos_x86_client_exit:",
        "lea rcx, [r12 + 144]", // thread_exit, status in RAX
        "call rcx",
        "ud2",
        "fos_x86_client_text_end:",
        ".balign 4096, 0",
        "fos_x86_client_data:",
        ".ascii \"pair 1\\n\"",
        ".balign 8, 0",
        "fos_x86_client_answer:",
        ".space 64",
        ".global fos_x86_client_end",
        "fos_x86_client_end:",
        // The service of `service=`: it says READY on its request endpoint
        // (RSI), then writes each request it takes to its console endpoint
        // (R8) and passes the console's answer back. It never exits unless
        // a call fails.
        ".balign 4096",
        ".global fos_x86_service_elf",
        "fos_x86_service_elf:",
        ".byte 0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0",
        ".quad 0",
        ".short 3, 62",
        ".long 1",
        ".quad fos_x86_service_entry - fos_x86_service_elf",
        ".quad 64, 0",
        ".long 0",
        ".short 64, 56, 4, 0, 0, 0",
        ".long 1, 4",
        ".quad 0, 0, 0",
        ".quad fos_x86_service_rodata_end - fos_x86_service_elf",
        ".quad fos_x86_service_rodata_end - fos_x86_service_elf",
        ".quad 4096",
        ".long 1, 5",
        ".quad fos_x86_service_entry - fos_x86_service_elf",
        ".quad fos_x86_service_entry - fos_x86_service_elf",
        ".quad fos_x86_service_entry - fos_x86_service_elf",
        ".quad fos_x86_service_text_end - fos_x86_service_entry",
        ".quad fos_x86_service_text_end - fos_x86_service_entry",
        ".quad 4096",
        ".long 1, 6",
        ".quad fos_x86_service_data - fos_x86_service_elf",
        ".quad fos_x86_service_data - fos_x86_service_elf",
        ".quad fos_x86_service_data - fos_x86_service_elf",
        ".quad fos_x86_service_end - fos_x86_service_data",
        ".quad 4096, 4096",
        ".long 0x6474e551, 6",
        ".quad 0, 0, 0, 0, 0, 16",
        "fos_x86_service_ready:",
        ".ascii \"READY\"",
        "fos_x86_service_rodata_end:",
        ".balign 4096, 0",
        "fos_x86_service_entry:",
        "mov r12, rdi", // the gateway
        "mov r13, rsi", // the request endpoint
        "mov r14, r8",  // the console endpoint
        "mov rax, r13",
        "xor edx, edx",
        "lea rdi, [rip + fos_x86_service_ready]",
        "mov esi, 5",
        "xor r8d, r8d",
        "lea rcx, [r12 + 240]", // channel_send
        "call rcx",
        "test rdx, rdx",
        "jnz fos_x86_service_exit",
        // Take a request, after "CON:WRITE:", giving way while there is none.
        "2:",
        "mov rax, r13",
        "lea rdx, [rip + fos_x86_service_data + 10]",
        "mov edi, 200",
        "lea rcx, [r12 + 256]", // channel_receive
        "call rcx",
        "mov rcx, rax",
        "shr rcx, 32",
        "jz 3f",
        "movabs rcx, 0x100000034", // WouldBlock
        "cmp rax, rcx",
        "jne fos_x86_service_exit",
        "lea rcx, [r12 + 160]", // thread_yield
        "call rcx",
        "jmp 2b",
        "3:",
        "lea rsi, [rax + 10]",
        "mov rax, r14",
        "xor edx, edx",
        "lea rdi, [rip + fos_x86_service_data]",
        "xor r8d, r8d",
        "lea rcx, [r12 + 240]",
        "call rcx",
        "test rdx, rdx",
        "jnz fos_x86_service_exit",
        "mov rax, r14",
        "lea rdx, [rip + fos_x86_service_heard]",
        "mov edi, 64",
        "lea rcx, [r12 + 256]",
        "call rcx",
        "mov rcx, rax",
        "shr rcx, 32",
        "jnz fos_x86_service_exit",
        "mov rsi, rax",
        "mov rax, r13",
        "xor edx, edx",
        "lea rdi, [rip + fos_x86_service_heard]",
        "xor r8d, r8d",
        "lea rcx, [r12 + 240]",
        "call rcx",
        "test rdx, rdx",
        "jz 2b",
        "fos_x86_service_exit:",
        "mov eax, 1",
        "lea rcx, [r12 + 144]", // thread_exit
        "call rcx",
        "ud2",
        "fos_x86_service_text_end:",
        ".balign 4096, 0",
        "fos_x86_service_data:",
        ".ascii \"CON:WRITE:\"",
        ".space 200",
        "fos_x86_service_heard:",
        ".space 64",
        ".global fos_x86_service_end",
        "fos_x86_service_end:",
        ".text",
    );
}

#[cfg(all(target_os = "uefi", target_arch = "aarch64"))]
#[allow(unsafe_code)]
mod init_program {
    // SAFETY: SITE-BOOT-022: Only data and user-mode code, in read-only data the loader never
    // executes. Nucleus copies it into the loaded window and Frame maps it for
    // EL0 alone; no symbol here is called from the kernel.
    core::arch::global_asm!(
        ".section .rdata,\"dr\"",
        ".balign 4096",
        ".global fos_arm_init_elf",
        "fos_arm_init_elf:",
        ".byte 0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0", // ELF64, little-endian, version 1
        ".quad 0",
        ".short 3",   // ET_DYN
        ".short 183", // EM_AARCH64
        ".long 1",
        ".quad fos_arm_init_entry - fos_arm_init_elf",
        ".quad 64", // program headers follow the file header
        ".quad 0",
        ".long 0",
        ".short 64, 56, 4, 0, 0, 0",
        // PT_LOAD R: the headers and the name.
        ".long 1, 4",
        ".quad 0, 0, 0",
        ".quad fos_arm_init_rodata_end - fos_arm_init_elf",
        ".quad fos_arm_init_rodata_end - fos_arm_init_elf",
        ".quad 4096",
        // PT_LOAD RX: the code.
        ".long 1, 5",
        ".quad fos_arm_init_entry - fos_arm_init_elf",
        ".quad fos_arm_init_entry - fos_arm_init_elf",
        ".quad fos_arm_init_entry - fos_arm_init_elf",
        ".quad fos_arm_init_text_end - fos_arm_init_entry",
        ".quad fos_arm_init_text_end - fos_arm_init_entry",
        ".quad 4096",
        // PT_LOAD RW: the data, then 300 zero pages.
        ".long 1, 6",
        ".quad fos_arm_init_data - fos_arm_init_elf",
        ".quad fos_arm_init_data - fos_arm_init_elf",
        ".quad fos_arm_init_data - fos_arm_init_elf",
        ".quad fos_arm_init_end - fos_arm_init_data",
        ".quad 301 * 4096",
        ".quad 4096",
        // PT_GNU_STACK RW.
        ".long 0x6474e551, 6",
        ".quad 0, 0, 0, 0, 0, 16",
        "fos_arm_init_name:",
        ".asciz \"init\"",
        "fos_arm_init_rodata_end:",
        ".balign 4096, 0",
        "fos_arm_init_entry:",
        "adr x9, fos_arm_init_gateway",
        "str x0, [x9]",
        "mov x10, sp",
        "str x10, [x9, #8]",
        // The thread pointer, FPCR, FPSR and every vector register start zero.
        "mov x0, #11",
        "mrs x10, tpidr_el0",
        "cbnz x10, fos_arm_init_exit",
        "mrs x10, fpcr",
        "cbnz x10, fos_arm_init_exit",
        "mrs x10, fpsr",
        "cbnz x10, fos_arm_init_exit",
        ".irp i,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31",
        "orr v0.16b, v0.16b, v\\i\\().16b",
        ".endr",
        "fmov x10, d0",
        "fmov x11, v0.d[1]",
        "orr x10, x10, x11",
        "cbnz x10, fos_arm_init_exit",
        // Round toward zero from here on, with one exception flag set.
        "movz x10, #0xc0, lsl #16",
        "msr fpcr, x10",
        "mov x10, #1",
        "msr fpsr, x10",
        "mov x0, #1",
        "ldr x10, [sp]", // argc
        "cmp x10, #1",
        "b.ne fos_arm_init_exit",
        "mov x0, #2",
        "ldr x11, [sp, #8]", // argv[0] is "init", byte by byte
        "adr x13, fos_arm_init_name",
        "mov x14, #0",
        "1:",
        "ldrb w12, [x11, x14]",
        "ldrb w10, [x13, x14]",
        "cmp w12, w10",
        "b.ne fos_arm_init_exit",
        "add x14, x14, #1",
        "cmp x14, #5",
        "b.ne 1b",
        "mov x0, #3",
        "ldr x12, [sp, #16]", // argv ends, no environment
        "cbnz x12, fos_arm_init_exit",
        "ldr x12, [sp, #24]",
        "cbnz x12, fos_arm_init_exit",
        // AT_PAGESZ is 4096, AT_ENTRY names this code, and AT_RANDOM holds 16 non-zero bytes.
        "add x11, sp, #32",
        "mov x15, #0",
        "2:",
        "ldp x12, x13, [x11], #16",
        "cbz x12, 5f",
        "cmp x12, #6",
        "b.ne 3f",
        "mov x0, #4",
        "cmp x13, #4096",
        "b.ne fos_arm_init_exit",
        "orr x15, x15, #1",
        "3:",
        "cmp x12, #9",
        "b.ne 14f",
        "mov x0, #5",
        "adr x14, fos_arm_init_entry",
        "cmp x13, x14",
        "b.ne fos_arm_init_exit",
        "orr x15, x15, #2",
        "b 2b",
        "14:",
        "cmp x12, #25",
        "b.ne 2b",
        "mov x0, #14",
        "cbz x13, fos_arm_init_exit",
        "ldp x10, x14, [x13]",
        "orr x10, x10, x14",
        "cbz x10, fos_arm_init_exit",
        "adr x9, fos_arm_init_at_random",
        "str x13, [x9]",
        "orr x15, x15, #4",
        "b 2b",
        "5:",
        "mov x0, #5",
        "cmp x15, #7",
        "b.ne fos_arm_init_exit",
        // The data page holds its file bytes.
        "mov x0, #6",
        "adr x9, fos_arm_init_data",
        "ldr x10, [x9]",
        "movz x11, #0xcdef",
        "movk x11, #0x89ab, lsl #16",
        "movk x11, #0x4567, lsl #32",
        "movk x11, #0x0123, lsl #48",
        "cmp x10, x11",
        "b.ne fos_arm_init_exit",
        // Each page past it is zero at both ends and takes its own address.
        "mov x0, #7",
        "add x12, x9, #301, lsl #12",
        "mov x10, x9",
        "2:",
        "add x10, x10, #4096",
        "cmp x10, x12",
        "b.eq 3f",
        "ldr x11, [x10]",
        "cbnz x11, fos_arm_init_exit",
        "ldr x11, [x10, #4088]",
        "cbnz x11, fos_arm_init_exit",
        "str x10, [x10]",
        "b 2b",
        // Each still holds it: no two pages share a frame.
        "3:",
        "mov x10, x9",
        "4:",
        "add x10, x10, #4096",
        "cmp x10, x12",
        "b.eq 5f",
        "ldr x11, [x10]",
        "cmp x11, x10",
        "b.ne fos_arm_init_exit",
        "b 4b",
        // So does the lowest page of the stack, 31 below this one.
        "5:",
        "sub x10, sp, #31, lsl #12",
        "ldr x11, [x10]",
        "cbnz x11, fos_arm_init_exit",
        "str x10, [x10]",
        "ldr x11, [x10]",
        "cmp x11, x10",
        "b.ne fos_arm_init_exit",
        // fos-4954o: under Linux personality, draw 32 bytes from getrandom(2), verify
        // invalid flags return -EINVAL, and print a 128-bit digest plus AT_RANDOM.
        "ldr x9, fos_arm_init_gateway",
        "cbnz x9, 10f",
        "adr x0, fos_arm_init_rand",
        "mov x1, #32",
        "mov x2, #0",
        "mov x8, #278", // getrandom
        "svc #0",
        "cmp x0, #32",
        "mov x0, #15",
        "b.ne fos_arm_init_exit",
        "adr x9, fos_arm_init_rand",
        "ldp x10, x11, [x9]",
        "ldp x12, x13, [x9, #16]",
        "orr x10, x10, x11",
        "orr x12, x12, x13",
        "orr x10, x10, x12",
        "cbz x10, fos_arm_init_exit",
        "adr x0, fos_arm_init_rand",
        "mov x1, #32",
        "mov x2, #0x80",
        "mov x8, #278",
        "svc #0",
        "cmn x0, #22", // -EINVAL
        "mov x0, #15",
        "b.ne fos_arm_init_exit",
        "adr x0, fos_arm_init_rand",
        "mov x1, #32",
        "mov x2, #1",
        "ldr x3, fos_arm_init_fnv_iv0",
        "bl fos_arm_init_fnv",
        "adr x0, fos_arm_init_line",
        "add x0, x0, #5",
        "bl fos_arm_init_hex",
        "adr x0, fos_arm_init_rand",
        "add x0, x0, #31",
        "mov x1, #32",
        "mov x2, #-1",
        "ldr x3, fos_arm_init_fnv_iv1",
        "bl fos_arm_init_fnv",
        "adr x0, fos_arm_init_line",
        "add x0, x0, #21",
        "bl fos_arm_init_hex",
        "ldr x0, fos_arm_init_at_random",
        "mov x1, #16",
        "mov x2, #1",
        "ldr x3, fos_arm_init_fnv_iv0",
        "bl fos_arm_init_fnv",
        "adr x0, fos_arm_init_line",
        "add x0, x0, #41",
        "bl fos_arm_init_hex",
        "mov x0, #1", // write(1, line, 58)
        "adr x1, fos_arm_init_line",
        "mov x2, #58",
        "mov x8, #64",
        "svc #0",
        "cmp x0, #58",
        "b.eq 10f",
        "cmn x0, #5", // -EIO if no virtio-console attached
        "mov x0, #15",
        "b.ne fos_arm_init_exit",
        "10:",
        // 32 channels, one after the other, as on x86_64.
        "ldr x19, fos_arm_init_gateway",
        "cbz x19, 13f",
        "mov x20, #32",
        "12:",
        "mov x0, #1",        // room for one message
        "add x9, x19, #224", // channel_create
        "blr x9",
        "mov x21, x0",
        "mov x22, x1",
        "mov x0, #16",
        "cbz x21, fos_arm_init_exit",
        "cmp x20, #1",
        "b.ne 14f",
        "mov x1, x22",
        "bl fos_arm_init_send",
        "cmp w1, #1", // INVALID_ARGUMENT
        "mov x0, #17",
        "b.ne fos_arm_init_exit",
        "14:",
        "mov x1, x21",
        "bl fos_arm_init_send",
        "mov x0, #17",
        "cbnz x1, fos_arm_init_exit",
        "cmp x20, #1",
        "b.ne 14f",
        "mov x2, #7",
        "bl fos_arm_init_receive",
        "cmp w0, #3", // BUFFER_TOO_SMALL
        "mov x0, #18",
        "b.ne fos_arm_init_exit",
        "14:",
        "mov x2, #32",
        "bl fos_arm_init_receive",
        "cmp x0, #8",
        "mov x0, #18",
        "b.ne fos_arm_init_exit",
        "ldr x10, fos_arm_init_rand",
        "ldr x11, fos_arm_init_data",
        "cmp x10, x11",
        "b.ne fos_arm_init_exit",
        "mov x21, x1",
        "bl fos_arm_init_send",
        "mov x0, #17",
        "cbnz x1, fos_arm_init_exit",
        "mov x0, x22",
        "mov x1, #0",
        "add x9, x19, #16", // handle_close
        "blr x9",
        "cmp x0, #0",
        "mov x0, #19",
        "b.ne fos_arm_init_exit",
        "subs x20, x20, #1",
        "b.ne 12b",
        "13:",
        // Two yields, each with its own pattern in every register the call
        // must preserve: X1..X29. X0 carries the result, X30 the return.
        ".irp seed,fos_arm_init_seed0,fos_arm_init_seed1",
        "ldr x1, \\seed",
        "msr tpidr_el0, x1",
        "bl fos_arm_init_fill",
        "ldr x0, fos_arm_init_gateway",
        "add x0, x0, #160", // thread_yield
        "ldr x30, fos_arm_init_step",
        "ldr x1, \\seed",
        "add x2, x1, x30",
        "add x3, x2, x30",
        "add x4, x3, x30",
        "add x5, x4, x30",
        "add x6, x5, x30",
        "add x7, x6, x30",
        "add x8, x7, x30",
        "add x9, x8, x30",
        "add x10, x9, x30",
        "add x11, x10, x30",
        "add x12, x11, x30",
        "add x13, x12, x30",
        "add x14, x13, x30",
        "add x15, x14, x30",
        "add x16, x15, x30",
        "add x17, x16, x30",
        "add x18, x17, x30",
        "add x19, x18, x30",
        "add x20, x19, x30",
        "add x21, x20, x30",
        "add x22, x21, x30",
        "add x23, x22, x30",
        "add x24, x23, x30",
        "add x25, x24, x30",
        "add x26, x25, x30",
        "add x27, x26, x30",
        "add x28, x27, x30",
        "add x29, x28, x30",
        // Without a gateway this is a Linux program: X8 carries the call's
        // number, and its pattern comes back from the two beside it.
        "cmp x0, #160",
        "b.ne 2f",
        "mov x8, #124", // sched_yield
        "svc #0",
        "add x8, x7, x30",
        "b 3f",
        "2:",
        "blr x0",
        "3:",
        "cbnz x0, 7f",
        "ldr x0, fos_arm_init_step",
        "ldr x30, \\seed",
        ".irp r,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29",
        "cmp x\\r, x30",
        "b.ne 6f",
        "add x30, x30, x0",
        ".endr",
        "ldr x10, fos_arm_init_sp",
        "mov x11, sp",
        "cmp x10, x11",
        "b.ne 4f",
        "ldr x11, \\seed",
        "mrs x10, tpidr_el0",
        "cmp x10, x11",
        "b.ne 9f",
        "bl fos_arm_init_check",
        ".endr",
        "mov x0, #0",
        "b fos_arm_init_exit",
        // Fill both halves of every vector register from the seed in X1.
        "fos_arm_init_fill:",
        "ldr x2, fos_arm_init_step",
        ".irp i,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31",
        "dup v\\i\\().2d, x1",
        "add x1, x1, x2",
        ".endr",
        "ret",
        // Return only if each still holds that, for the seed in X11 and the
        // step in X0, and the control words are as set.
        "fos_arm_init_check:",
        ".irp i,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31",
        "fmov x10, d\\i",
        "cmp x10, x11",
        "b.ne 8f",
        "fmov x10, v\\i\\().d[1]",
        "cmp x10, x11",
        "b.ne 8f",
        "add x11, x11, x0",
        ".endr",
        "mrs x10, fpcr",
        "movz x11, #0xc0, lsl #16",
        "cmp x10, x11",
        "b.ne 8f",
        "mrs x10, fpsr",
        "cmp x10, #1",
        "b.ne 8f",
        "ret",
        "4:",
        "mov x0, #10",
        "b fos_arm_init_exit",
        "6:",
        "mov x0, #9",
        "b fos_arm_init_exit",
        "8:",
        "mov x0, #12",
        "b fos_arm_init_exit",
        "9:",
        "mov x0, #13",
        "b fos_arm_init_exit",
        "7:",
        "mov x0, #8",
        "fos_arm_init_exit:",
        "ldr x9, fos_arm_init_gateway",
        "cbz x9, 2f",
        "add x9, x9, #144", // thread_exit, status in X0
        "blr x9",
        "brk #1",
        "2:",
        "mov x8, #93", // exit
        "svc #0",
        "brk #1",
        "fos_arm_init_fnv:",
        "ldr x4, fos_arm_init_fnv_prime",
        "20:",
        "ldrb w5, [x0]",
        "eor x3, x3, x5",
        "mul x3, x3, x4",
        "add x0, x0, x2",
        "subs x1, x1, #1",
        "b.ne 20b",
        "ret",
        "fos_arm_init_hex:",
        "mov x1, #16",
        "21:",
        "ror x3, x3, #60",
        "and x4, x3, #0xf",
        "cmp x4, #10",
        "b.lo 22f",
        "add x4, x4, #39",
        "22:",
        "add x4, x4, #48",
        "strb w4, [x0], #1",
        "subs x1, x1, #1",
        "b.ne 21b",
        "ret",
        // Send the first data word through X21, with the handle in X1, as on
        // x86_64.
        "fos_arm_init_send:",
        "mov x0, x21",
        "adr x2, fos_arm_init_data",
        "mov x3, #8",
        "mov x4, #19",
        "add x16, x19, #240", // channel_send
        "br x16",
        // Receive at X22, at most X2 bytes.
        "fos_arm_init_receive:",
        "mov x0, x22",
        "adr x1, fos_arm_init_rand",
        "add x16, x19, #256", // channel_receive
        "br x16",
        "fos_arm_init_text_end:",
        ".balign 4096, 0",
        "fos_arm_init_data:",
        ".quad 0x0123456789abcdef",
        "fos_arm_init_step:",
        ".quad 0x0101010101010101",
        "fos_arm_init_seed0:",
        ".quad 0x1122334455667788",
        "fos_arm_init_seed1:",
        ".quad 0x99aabbccddeeff00",
        "fos_arm_init_gateway:",
        ".quad 0",
        "fos_arm_init_sp:",
        ".quad 0",
        "fos_arm_init_at_random:",
        ".quad 0",
        "fos_arm_init_fnv_prime:",
        ".quad 0x100000001b3",
        "fos_arm_init_fnv_iv0:",
        ".quad 0xcbf29ce484222325",
        "fos_arm_init_fnv_iv1:",
        ".quad 0x84222325cbf29ce4",
        "fos_arm_init_rand:",
        ".space 32",
        "fos_arm_init_line:",
        ".ascii \"rand=00000000000000000000000000000000 at=0000000000000000\\n\"",
        ".global fos_arm_init_end",
        "fos_arm_init_end:",
        // fos-nfxov: the client of `service=`, as on x86_64. Its endpoint is
        // in X1.
        ".balign 4096",
        ".global fos_arm_client_elf",
        "fos_arm_client_elf:",
        ".byte 0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0",
        ".quad 0",
        ".short 3, 183",
        ".long 1",
        ".quad fos_arm_client_entry - fos_arm_client_elf",
        ".quad 64, 0",
        ".long 0",
        ".short 64, 56, 4, 0, 0, 0",
        ".long 1, 4",
        ".quad 0, 0, 0",
        ".quad fos_arm_client_rodata_end - fos_arm_client_elf",
        ".quad fos_arm_client_rodata_end - fos_arm_client_elf",
        ".quad 4096",
        ".long 1, 5",
        ".quad fos_arm_client_entry - fos_arm_client_elf",
        ".quad fos_arm_client_entry - fos_arm_client_elf",
        ".quad fos_arm_client_entry - fos_arm_client_elf",
        ".quad fos_arm_client_text_end - fos_arm_client_entry",
        ".quad fos_arm_client_text_end - fos_arm_client_entry",
        ".quad 4096",
        ".long 1, 6",
        ".quad fos_arm_client_data - fos_arm_client_elf",
        ".quad fos_arm_client_data - fos_arm_client_elf",
        ".quad fos_arm_client_data - fos_arm_client_elf",
        ".quad fos_arm_client_end - fos_arm_client_data",
        ".quad 4096, 4096",
        ".long 0x6474e551, 6",
        ".quad 0, 0, 0, 0, 0, 16",
        ".balign 8, 0",
        "fos_arm_client_not:",
        ".ascii \"ERR:NOT_\"",
        "fos_arm_client_unce:",
        ".ascii \"ERR:UNCE\"",
        "fos_arm_client_rodata_end:",
        ".balign 4096, 0",
        "fos_arm_client_entry:",
        "mov x19, x0",       // the gateway
        "mov x20, x1",       // the endpoint
        "mov x21, #0",       // the round
        "add x9, x19, #160", // thread_yield
        "blr x9",
        "2:",
        "adr x2, fos_arm_client_data",
        "add w10, w21, #0x31",
        "strb w10, [x2, #5]",
        "mov x0, x20",
        "mov x1, #0",
        "mov x3, #7",
        "mov x4, #0",
        "add x9, x19, #240", // channel_send
        "blr x9",
        "mov x10, #4",
        "cbnz x1, fos_arm_client_exit",
        // Wait for the answer, giving way while there is none.
        "3:",
        "mov x0, x20",
        "adr x1, fos_arm_client_answer",
        "mov x2, #64",
        "add x9, x19, #256", // channel_receive
        "blr x9",
        "lsr x10, x0, #32",
        "cbz x10, 4f",
        "mov x11, #52", // WouldBlock
        "movk x11, #1, lsl #32",
        "mov x10, #5",
        "cmp x0, x11",
        "b.ne fos_arm_client_exit",
        "add x9, x19, #160",
        "blr x9",
        "b 3b",
        "4:",
        "adr x12, fos_arm_client_answer",
        "cmp x0, #3",
        "b.lo 6f",
        "ldrh w13, [x12]",
        "mov w14, #0x4b4f", // "OK"
        "cmp w13, w14",
        "b.ne 5f",
        "ldrb w13, [x12, #2]",
        "cmp w13, #0x3a", // ":"
        "b.eq 7f",
        "5:",
        "cmp x0, #8",
        "b.lo 6f",
        "ldr x13, [x12]",
        "ldr x14, fos_arm_client_not",
        "cmp x13, x14",
        "b.eq 8f",
        "ldr x14, fos_arm_client_unce",
        "cmp x13, x14",
        "b.ne 6f",
        "cmp x0, #13", // "ERR:UNCERTAIN"
        "b.eq 7f",
        "6:",
        "mov x10, #6",
        "b fos_arm_client_exit",
        "7:",
        "add w21, w21, #1",
        "cmp w21, #3",
        "b.lo 2b",
        "mov x10, #0",
        "b fos_arm_client_exit",
        "8:",
        "add x9, x19, #160",
        "blr x9",
        "b 2b",
        "fos_arm_client_exit:",
        "mov x0, x10", // thread_exit, status in X0
        "add x9, x19, #144",
        "blr x9",
        "udf #0",
        "fos_arm_client_text_end:",
        ".balign 4096, 0",
        "fos_arm_client_data:",
        ".ascii \"pair 1\\n\"",
        ".balign 8, 0",
        "fos_arm_client_answer:",
        ".space 64",
        ".global fos_arm_client_end",
        "fos_arm_client_end:",
        // The service of `service=`, as on x86_64: its request endpoint is in
        // X1 and its console endpoint in X2.
        ".balign 4096",
        ".global fos_arm_service_elf",
        "fos_arm_service_elf:",
        ".byte 0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0",
        ".quad 0",
        ".short 3, 183",
        ".long 1",
        ".quad fos_arm_service_entry - fos_arm_service_elf",
        ".quad 64, 0",
        ".long 0",
        ".short 64, 56, 4, 0, 0, 0",
        ".long 1, 4",
        ".quad 0, 0, 0",
        ".quad fos_arm_service_rodata_end - fos_arm_service_elf",
        ".quad fos_arm_service_rodata_end - fos_arm_service_elf",
        ".quad 4096",
        ".long 1, 5",
        ".quad fos_arm_service_entry - fos_arm_service_elf",
        ".quad fos_arm_service_entry - fos_arm_service_elf",
        ".quad fos_arm_service_entry - fos_arm_service_elf",
        ".quad fos_arm_service_text_end - fos_arm_service_entry",
        ".quad fos_arm_service_text_end - fos_arm_service_entry",
        ".quad 4096",
        ".long 1, 6",
        ".quad fos_arm_service_data - fos_arm_service_elf",
        ".quad fos_arm_service_data - fos_arm_service_elf",
        ".quad fos_arm_service_data - fos_arm_service_elf",
        ".quad fos_arm_service_end - fos_arm_service_data",
        ".quad 4096, 4096",
        ".long 0x6474e551, 6",
        ".quad 0, 0, 0, 0, 0, 16",
        "fos_arm_service_ready:",
        ".ascii \"READY\"",
        "fos_arm_service_rodata_end:",
        ".balign 4096, 0",
        "fos_arm_service_entry:",
        "mov x19, x0", // the gateway
        "mov x20, x1", // the request endpoint
        "mov x21, x2", // the console endpoint
        "mov x0, x20",
        "mov x1, #0",
        "adr x2, fos_arm_service_ready",
        "mov x3, #5",
        "mov x4, #0",
        "add x9, x19, #240", // channel_send
        "blr x9",
        "cbnz x1, fos_arm_service_exit",
        // Take a request, after "CON:WRITE:", giving way while there is none.
        "2:",
        "mov x0, x20",
        "adr x1, fos_arm_service_data",
        "add x1, x1, #10",
        "mov x2, #200",
        "add x9, x19, #256", // channel_receive
        "blr x9",
        "lsr x10, x0, #32",
        "cbz x10, 3f",
        "mov x11, #52", // WouldBlock
        "movk x11, #1, lsl #32",
        "cmp x0, x11",
        "b.ne fos_arm_service_exit",
        "add x9, x19, #160", // thread_yield
        "blr x9",
        "b 2b",
        "3:",
        "add x3, x0, #10",
        "mov x0, x21",
        "mov x1, #0",
        "adr x2, fos_arm_service_data",
        "mov x4, #0",
        "add x9, x19, #240",
        "blr x9",
        "cbnz x1, fos_arm_service_exit",
        "mov x0, x21",
        "adr x1, fos_arm_service_heard",
        "mov x2, #64",
        "add x9, x19, #256",
        "blr x9",
        "lsr x10, x0, #32",
        "cbnz x10, fos_arm_service_exit",
        "mov x3, x0",
        "mov x0, x20",
        "mov x1, #0",
        "adr x2, fos_arm_service_heard",
        "mov x4, #0",
        "add x9, x19, #240",
        "blr x9",
        "cbz x1, 2b",
        "fos_arm_service_exit:",
        "mov x0, #1",
        "add x9, x19, #144", // thread_exit
        "blr x9",
        "udf #0",
        "fos_arm_service_text_end:",
        ".balign 4096, 0",
        "fos_arm_service_data:",
        ".ascii \"CON:WRITE:\"",
        ".space 200",
        "fos_arm_service_heard:",
        ".space 64",
        ".global fos_arm_service_end",
        "fos_arm_service_end:",
        ".text",
    );
}

/// The assembled programs' bytes: the loaded program, then the client and
/// the service of `service=` (`fos-nfxov`).
#[cfg(target_os = "uefi")]
#[allow(unsafe_code)]
fn programs() -> [&'static [u8]; 3] {
    // SAFETY: SITE-BOOT-023: This file's `global_asm` blocks define these labels, two for each
    // program, and only their addresses are used.
    #[cfg(target_arch = "x86_64")]
    unsafe extern "C" {
        static fos_x86_init_elf: u8;
        static fos_x86_init_end: u8;
        static fos_x86_client_elf: u8;
        static fos_x86_client_end: u8;
        static fos_x86_service_elf: u8;
        static fos_x86_service_end: u8;
    }
    #[cfg(target_arch = "x86_64")]
    let bounds = [
        (&raw const fos_x86_init_elf, &raw const fos_x86_init_end),
        (&raw const fos_x86_client_elf, &raw const fos_x86_client_end),
        (
            &raw const fos_x86_service_elf,
            &raw const fos_x86_service_end,
        ),
    ];
    // SAFETY: SITE-BOOT-024: This file's `global_asm` blocks define these labels, two for each
    // program, and only their addresses are used.
    #[cfg(target_arch = "aarch64")]
    unsafe extern "C" {
        static fos_arm_init_elf: u8;
        static fos_arm_init_end: u8;
        static fos_arm_client_elf: u8;
        static fos_arm_client_end: u8;
        static fos_arm_service_elf: u8;
        static fos_arm_service_end: u8;
    }
    #[cfg(target_arch = "aarch64")]
    let bounds = [
        (&raw const fos_arm_init_elf, &raw const fos_arm_init_end),
        (&raw const fos_arm_client_elf, &raw const fos_arm_client_end),
        (
            &raw const fos_arm_service_elf,
            &raw const fos_arm_service_end,
        ),
    ];
    bounds.map(|(start, end)| {
        // SAFETY: SITE-BOOT-025: Each pair of labels bounds one assembled blob in the
        // loader's read-only data, start before end; nothing writes them.
        unsafe { core::slice::from_raw_parts(start, end.addr() - start.addr()) }
    })
}

#[cfg(target_os = "uefi")]
#[allow(clippy::too_many_arguments)]
fn enter_nucleus(
    frames: &fos_frame_mm::BootFrames,
    resume: &mut dyn FnMut(usize) -> Result<u64, &'static str>,
    marker: &mut dyn core::fmt::Write,
    user: &mut fos_boot::nucleus::UserEntry<'_>,
    (cpu, defect): (
        &mut fos_boot::processes::guest::LoadedCpu,
        Option<fos_boot::nucleus::LoadedDefect>,
    ),
    images: &fos_frame_mm::BootPages,
    seal: Option<&fos_boot::boot_info::BootSeal>,
    disk: Option<&mut dyn fos_frame_pci::Disk>,
    nic: Option<&mut dyn fos_frame_pci::Nic>,
    console: Option<&mut dyn fos_frame_pci::Console>,
    cfg: &crate::cfg::BootCfg,
    selection: Option<&fos_boot::cold::QemuSelection>,
    boot_seed: &mut Option<[u8; 32]>,
) -> Result<(), &'static str> {
    use fos_boot::nucleus::{CONSOLE_POLLS, DISK_POLLS, HEAP_PAGES, NET_POLLS};
    use fos_frame_api::mm::{HeapBlock, HeapBudget, HeapHome};
    let (slab, remaining) = frames.with_heap(|base, pages| {
        let base = usize::try_from(base).map_err(|_| "reason=heap_range")?;
        let scrub = || {
            let first = HeapBlock {
                base,
                pages: u64::MAX,
            };
            BSP_HEAP
                .zero(first)
                .then_some(())
                .ok_or("reason=heap_scrub")
        };
        // The heap ends whatever came of the boot, but the reason is what went wrong first. After
        // any failure these pages stay on loan: something in them can be alive, and after a failed
        // run its programs can still have others.
        let end = |result: Result<(), &'static str>| {
            let slab = BSP_HEAP.finish().and_then(|slab| scrub().map(|()| slab));
            result?;
            Ok((slab?, pages))
        };
        BSP_HEAP.with(|heap| {
            let marks = BSP_HEAP.marks();
            heap.start(marks, base, HeapBudget::unlimited())?;
            if let Err(reason) = scrub() {
                heap.finish(marks)?;
                return Err(reason);
            }
            Ok(())
        })?;
        // `fos-gmu0o.3.2`: threads on every processor that has started, before
        // anything else uses the heap. It is all free again after that. Then others
        // run programs in address spaces of their own (`fos-gmu0o.3.3`).
        let spare = || BSP_HEAP.with(|heap| heap.least_room());
        let ran = fos_boot::threads::guest::run(cfg.attempt(), cfg.threads, spare);
        let ran = ran.and_then(|()| {
            let heap = fos_boot::programs::guest::Heap {
                spare,
                trim: || BSP_HEAP.trim(),
            };
            fos_boot::programs::guest::run(cfg.attempt(), cfg.programs, frames, heap)
        });
        let spaces = match ran {
            Ok(spaces) => spaces,
            Err(reason) => return end(Err(reason)),
        };
        // The first native read of the claimed disk needs the heap; Frame
        // prints what it read once this call returns. It rereads the sealed
        // bootfs from the disk's ESP and checks it against the loader's seal.
        let (mut disk, mut nic, mut console) = (disk, nic, console);
        let check = match disk.as_deref_mut() {
            Some(disk) => {
                let handoff = seal.map(|seal| fos_boot::nucleus::DiskHandoff {
                    seal,
                    pages: images,
                    selection,
                });
                match (
                    fos_boot::nucleus::read_boot_disk_context(disk, DISK_POLLS, handoff),
                    selection,
                ) {
                    (Ok(ctx), Some(selection)) => match ctx.slot {
                        Some(summary) => report_raw_slot(
                            cfg.attempt(),
                            selection.authority(),
                            summary,
                            ctx.init.as_ref(),
                        )
                        .map(|()| {
                            (
                                ctx.init,
                                ctx.os_release,
                                Some(summary),
                                ctx.data_partition,
                                ctx.trial_commit,
                            )
                        }),
                        None => Err("reason=raw_selection"),
                    },
                    (Err(reason), _) if seal.is_some() => Err(match reason {
                        "raw_missing" => "reason=raw_missing",
                        "raw_selector" => "reason=raw_selector",
                        "raw_digest" => "reason=raw_digest",
                        "raw_mac" => "reason=raw_mac",
                        "raw_signature" => "reason=raw_signature",
                        "raw_map" => "reason=raw_map",
                        "raw_selection" => "reason=raw_selection",
                        "raw_init" => "reason=raw_init",
                        "raw_program" => "reason=raw_program",
                        "raw_journal_write" => "reason=raw_journal_write",
                        _ => "reason=boot_volume",
                    }),
                    _ => Ok((None, None, None, None, None)),
                }
            }
            None if selection.is_some() => Err("reason=raw_disk"),
            None => Ok((None, None, None, None, None)),
        };
        // The volume gets pages that no program can take (`fos-hs0yo.2`). Without them its files
        // could lose bytes, so the boot ends then.
        let check = check.and_then(|mut parts| {
            if let Some(data) = &mut parts.3 {
                if !BSP_HEAP.keep_block() {
                    return Err("reason=heap_kept_block");
                }
                data.use_pages(fos_boot::nucleus::KeptPages {
                    begin: || BSP_HEAP.begin_kept(),
                    end: || BSP_HEAP.end_kept(),
                });
            }
            Ok(parts)
        });
        // `fos-n2tl3`: `/sbin/init` from the verified slot, or its pin of a
        // Linux program on the data volume (`fos-a5chj`), present only under
        // the dev root's grant. It lives on the heap until the programs are
        // done.
        let (sealed, slot_os_release, slot_summary, data_partition, trial_commit) = match check {
            Ok(parts) => parts,
            Err(reason) => return end(Err(reason)),
        };
        // Then the gateway, by one ARP exchange on the claimed network
        // function; Frame prints the answer once this call returns.
        let mut arp_resolved = None;
        if let Some(nic) = nic.as_deref_mut() {
            let arp = fos_boot::nucleus::resolve_boot_gateway(nic, NET_POLLS);
            if let Ok(resolved) = arp {
                arp_resolved = Some(resolved);
            }
            if cfg.net_tcp_port.is_some() || cfg.net_http_port.is_some() {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "every reader of the line looks for the fields it needs"
                )]
                let mut add = |field: core::fmt::Arguments<'_>| {
                    let _ = marker.write_fmt(field);
                };
                match arp {
                    Ok(arp) => {
                        if let Some(port) = cfg.net_tcp_port {
                            match fos_boot::nucleus::tcp_echo_on_nic(
                                nic,
                                arp,
                                fos_boot::nucleus::LAB_GATEWAY,
                                port,
                                49_152,
                                fos_boot::nucleus::NET_TCP_ECHO_PAYLOAD,
                                64,
                                NET_POLLS,
                                fos_boot::nucleus::NET_TCP_RX_POLLS,
                            ) {
                                Ok(rep) => {
                                    add(format_args!(
                                        " tcp=ok:{}:{}/{}",
                                        rep.echo_len, rep.frames_sent, rep.frames_received
                                    ));
                                }
                                Err(reason) => {
                                    add(format_args!(" tcp=err:{reason}"));
                                }
                            }
                        }
                        if let Some(port) = cfg.net_http_port {
                            match fos_boot::nucleus::http_get_on_nic(
                                nic,
                                arp,
                                fos_boot::nucleus::LAB_GATEWAY,
                                port,
                                49_153,
                                "10.0.2.2",
                                fos_boot::nucleus::NET_HTTP_GET_PATH,
                                64,
                                NET_POLLS,
                                fos_boot::nucleus::NET_TCP_RX_POLLS,
                            ) {
                                Ok(rep) => {
                                    add(format_args!(
                                        " http=ok:{}:{}:",
                                        rep.status_code, rep.body_len
                                    ));
                                    for b in rep.body_hash8 {
                                        add(format_args!("{b:02x}"));
                                    }
                                }
                                Err(reason) => {
                                    add(format_args!(" http=err:{reason}"));
                                }
                            }
                        }
                    }
                    Err(reason) => {
                        add(format_args!(" net=err:{reason}"));
                    }
                }
            }
        }
        // Then one line on the claimed console; Frame prints what the device
        // took once this call returns.
        if let Some(console) = console.as_deref_mut() {
            let arch = if cfg!(target_arch = "aarch64") {
                "aarch64"
            } else {
                "x86_64"
            };
            #[expect(
                clippy::let_underscore_must_use,
                reason = "the claim keeps the outcome, and Frame prints it"
            )]
            let _ =
                fos_boot::nucleus::write_boot_console(console, arch, cfg.attempt(), CONSOLE_POLLS);
        }
        let program = fos_boot::nucleus::UserProgram {
            enter: user,
            handoff: seal.map(|seal| (seal, images)),
        };
        // `fos-jotdz`, `fos-axctx`: run the sealed init, the program it pins, or
        // the linked control. `BOOT.CFG` `probe_loaded` (`fos-bx7y4`) applies
        // only to the linked control; granted personality is fixed by the slot.
        // `service=` (`fos-nfxov`) runs the linked client of a linked
        // service, and like a probe never stands in for a sealed program.
        let [init, client, service] = programs();
        let linked = if cfg.service.is_some() { client } else { init };
        let pair = fos_boot::nucleus::select_pair(
            sealed.as_ref(),
            service,
            cfg.service,
            cfg.supervise_restart,
        );
        let selected = pair.and_then(|_| {
            fos_boot::nucleus::select_loaded_source(
                sealed.as_ref(),
                linked,
                defect,
                cfg.linux_personality,
            )
        });
        let pair = pair.ok().flatten();
        let (defective, linux_personality) = match selected {
            Ok((copy, linux)) => (Ok(copy), linux),
            Err(reason) => (Err(reason), false),
        };
        let source = match &defective {
            Ok(Some(copy)) => Ok(fos_boot::nucleus::ProgramSource::Memory(copy)),
            Ok(None) => Ok(fos_boot::nucleus::source_from_sealed(
                sealed.as_ref(),
                linked,
            )),
            Err(reason) => Err(*reason),
        };
        let result = {
            let mut native_io = if slot_os_release.is_some() || linux_personality || pair.is_some()
            {
                Some(fos_boot::nucleus::NativeLoadedIo {
                    os_release: slot_os_release.as_deref(),
                    slot: slot_summary,
                    console,
                    net: nic.zip(arp_resolved),
                    disk,
                    data_partition,
                    trial_commit: trial_commit.zip(selection),
                    next_ephemeral_port: 49_200,
                    datagrams: fos_boot::nucleus::DatagramSockets::default(),
                })
            } else {
                // Its cache is on the heap, which ends below.
                drop(data_partition);
                let _ = trial_commit;
                None
            };
            let mut audit = |line: &_, region| report_supervision(cfg.attempt(), line, region);
            let mut pair_audit = |line: &_, region| report_supervision(cfg.attempt(), line, region);
            let mut route = |event: &_| report_route(cfg.attempt(), event);
            let mut refused = |refused: &_| report_refused(cfg.attempt(), refused);
            source.and_then(|source| {
                // They run in the address spaces that the programs above have left.
                fos_boot::processes::guest::run(cpu, spaces, frames, |enter| {
                    let sinks: (
                        &mut fos_boot::nucleus::SupervisionSink<'_>,
                        &mut fos_boot::nucleus::RouteSink<'_>,
                    ) = (&mut pair_audit, &mut route);
                    let pair = pair.map(move |(elf, fault)| fos_boot::nucleus::PairService {
                        elf,
                        fault,
                        supervision: sinks.0,
                        route: sinks.1,
                    });
                    let loaded = fos_boot::nucleus::LoadedProgram {
                        enter,
                        window: fos_boot::processes::guest::LOADED,
                        source,
                        isa: if cfg!(target_arch = "aarch64") {
                            fos_boot::nucleus::TargetIsa::Aarch64
                        } else {
                            fos_boot::nucleus::TargetIsa::X86_64
                        },
                        restart: cfg
                            .supervise_restart
                            .then_some(&mut audit as &mut fos_boot::nucleus::SupervisionSink<'_>),
                        refused: Some(&mut refused),
                        linux_personality,
                        services: native_io.as_mut(),
                        boot_entropy: Some(boot_seed),
                        pair,
                    };
                    fos_boot::nucleus::run_programs_with_audit_probe(
                        pages,
                        resume,
                        marker,
                        None,
                        Some(program),
                        Some(loaded),
                        cfg.probe_audit_degraded,
                    )
                })
            })
        };
        drop(defective);
        drop(slot_os_release);
        drop(sealed);
        let kept = BSP_HEAP.with(|heap| heap.kept().map(|block| (block, heap.kept_use())));
        if let Some((block, done)) = kept {
            report_kept(cfg.attempt(), block, done)?;
        }
        end(result)
    })?;
    let reclaimed = frames
        .available()
        .checked_sub(remaining)
        .ok_or("reason=heap_restore")?;
    if reclaimed != HEAP_PAGES || !slab {
        return Err("reason=heap_accounting");
    }
    write!(marker, " heap={HEAP_PAGES} slab=1 reclaimed={reclaimed}")
        .map_err(|_| "reason=heap_marker")
}

/// Print one of the pair's route events (`fos-nfxov`).
#[cfg(target_os = "uefi")]
#[inline(never)]
fn report_route(
    attempt: &str,
    event: &fos_nucleus_region::service_route::RouteEvent,
) -> Result<(), &'static str> {
    #[cfg(target_arch = "aarch64")]
    use fos_frame_aarch64::{hw::pl011_write_str as print, markers::MarkerBuf};
    #[cfg(target_arch = "x86_64")]
    use fos_frame_x86_64::{hw::com1_write_str as print, markers::MarkerBuf};

    let arch = if cfg!(target_arch = "aarch64") {
        "aarch64"
    } else {
        "x86_64"
    };
    let mut line = MarkerBuf::new();
    fos_boot::nucleus::write_route_line(&mut line, arch, attempt, event)?;
    print(line.as_str());
    Ok(())
}

/// Print what the pages that are kept for the volume have been good for (`fos-hs0yo.2`). If they
/// were too few or some did not come back, the heap's end fails right after it.
#[cfg(target_os = "uefi")]
#[inline(never)]
fn report_kept(
    attempt: &str,
    block: fos_frame_api::mm::HeapBlock,
    done: fos_frame_api::mm::KeptUse,
) -> Result<(), &'static str> {
    use core::fmt::Write;
    #[cfg(target_arch = "aarch64")]
    use fos_frame_aarch64::{hw::pl011_write_str as print, markers::MarkerBuf};
    #[cfg(target_arch = "x86_64")]
    use fos_frame_x86_64::{hw::com1_write_str as print, markers::MarkerBuf};

    let arch = if cfg!(target_arch = "aarch64") {
        "aarch64"
    } else {
        "x86_64"
    };
    let mut line = MarkerBuf::new();
    writeln!(
        line,
        "FOS_HEAP:kept arch={arch} attempt={attempt} pages={} most={} missed={} stayed={}",
        block.pages.count_ones(),
        done.most,
        done.missed,
        done.stayed,
    )
    .map_err(|_| "reason=heap_marker")?;
    print(line.as_str());
    Ok(())
}

/// Print a refused channel call that a handle went with (`fos-skwl8`).
#[cfg(target_os = "uefi")]
#[inline(never)]
fn report_refused(
    attempt: &str,
    refused: &fos_boot::nucleus::RefusedCarry,
) -> Result<(), &'static str> {
    #[cfg(target_arch = "aarch64")]
    use fos_frame_aarch64::{hw::pl011_write_str as print, markers::MarkerBuf};
    #[cfg(target_arch = "x86_64")]
    use fos_frame_x86_64::{hw::com1_write_str as print, markers::MarkerBuf};

    let arch = if cfg!(target_arch = "aarch64") {
        "aarch64"
    } else {
        "x86_64"
    };
    let mut line = MarkerBuf::new();
    fos_boot::nucleus::write_refused_line(&mut line, arch, attempt, refused)?;
    print(line.as_str());
    Ok(())
}

/// Print one of the supervisor's audit records (`fos-u1uu5`).
#[cfg(target_os = "uefi")]
#[inline(never)]
fn report_supervision(
    attempt: &str,
    record: &fos_nucleus_region::init_supervisor::SerialAuditLine,
    region: Option<fos_nucleus_object::RegionId>,
) -> Result<(), &'static str> {
    #[cfg(target_arch = "aarch64")]
    use fos_frame_aarch64::{hw::pl011_write_str as print, markers::MarkerBuf};
    #[cfg(target_arch = "x86_64")]
    use fos_frame_x86_64::{hw::com1_write_str as print, markers::MarkerBuf};

    let arch = if cfg!(target_arch = "aarch64") {
        "aarch64"
    } else {
        "x86_64"
    };
    let mut line = MarkerBuf::new();
    fos_boot::nucleus::write_supervision_line(&mut line, arch, attempt, record, region)?;
    print(line.as_str());
    Ok(())
}

#[cfg(target_os = "uefi")]
fn report_raw_slot(
    attempt: &str,
    authority: fos_boot::cold::Authority,
    summary: fos_boot::cold::VerifiedSlotSummary,
    sealed: Option<&fos_boot::nucleus::SealedProgram>,
) -> Result<(), &'static str> {
    use core::fmt::Write;
    use fos_boot::{cold::BootMode, nucleus::SealedProgram};
    #[cfg(target_arch = "aarch64")]
    use fos_frame_aarch64::{hw::pl011_write_str as print, markers::MarkerBuf};
    #[cfg(target_arch = "x86_64")]
    use fos_frame_x86_64::{hw::com1_write_str as print, markers::MarkerBuf};

    let arch = if cfg!(target_arch = "aarch64") {
        "aarch64"
    } else {
        "x86_64"
    };
    // The fixtures check the disk; only the dev root's grant runs its init.
    let grant = match (authority, sealed) {
        (fos_boot::cold::Authority::Validate, None) => "authority=validate init=withheld",
        (fos_boot::cold::Authority::Execute, Some(SealedProgram::Init(_))) => {
            "authority=execute init=sealed"
        }
        (fos_boot::cold::Authority::Execute, Some(SealedProgram::Served { .. })) => {
            "authority=execute init=sealed service=sealed"
        }
        (fos_boot::cold::Authority::Execute, Some(SealedProgram::Pinned(_))) => {
            "authority=execute init=pinned"
        }
        _ => return Err("reason=raw_init"),
    };
    let mut line = MarkerBuf::new();
    if !summary.ab_mode {
        writeln!(
            line,
            "FOS_SLOT:verified arch={arch} attempt={attempt} slot={} generation={} bootfs=1 file=1 {grant} ok",
            summary.slot, summary.generation,
        )
        .map_err(|_| "reason=raw_marker")?;
    } else {
        match summary.mode {
            BootMode::Committed => writeln!(
                line,
                "FOS_SLOT:verified arch={arch} attempt={attempt} slot={} generation={} mode=committed bootfs=1 file=1 {grant} ok",
                summary.slot, summary.generation,
            ),
            BootMode::Trial {
                trial_id,
                remaining_attempts,
            } => writeln!(
                line,
                "FOS_SLOT:verified arch={arch} attempt={attempt} slot={} generation={} mode=trial trial={trial_id} rem={remaining_attempts} bootfs=1 file=1 {grant} ok",
                summary.slot, summary.generation,
            ),
            BootMode::RolledBack {
                excluded_trial_id,
                reason,
            } => writeln!(
                line,
                "FOS_SLOT:verified arch={arch} attempt={attempt} slot={} generation={} mode=rollback excluded={excluded_trial_id} cause={reason} bootfs=1 file=1 {grant} ok",
                summary.slot, summary.generation,
            ),
        }
        .map_err(|_| "reason=raw_marker")?;
    }
    print(line.as_str());
    // `fos-a5chj`: the file and the digest it must have to run.
    if let Some(SealedProgram::Pinned(pin)) = sealed {
        let mut line = MarkerBuf::new();
        write!(
            line,
            "FOS_SLOT:program arch={arch} attempt={attempt} path={} sha256=",
            pin.path()
        )
        .map_err(|_| "reason=raw_marker")?;
        for byte in pin.sha256 {
            write!(line, "{byte:02x}").map_err(|_| "reason=raw_marker")?;
        }
        writeln!(line, " ok").map_err(|_| "reason=raw_marker")?;
        print(line.as_str());
    }
    Ok(())
}

#[cfg(not(target_os = "uefi"))]
fn json_path(path: &str) -> String {
    let mut escaped = String::new();
    for c in path.chars() {
        match c {
            '"' | '\\' => {
                escaped.push('\\');
                escaped.push(c);
            }
            '\0'..='\x1f' => {
                escaped.push_str(&format!("\\u{:04x}", u32::from(c)));
            }
            _ => escaped.push(c),
        }
    }
    escaped
}

#[cfg(not(target_os = "uefi"))]
fn inspect_kernel(path: &str) -> Result<(), &'static str> {
    use fos_boot::kernel::{Architecture, KernelImage, MAX_IMAGE_BYTES};
    use std::fmt::Write;
    use std::io::Read;

    let metadata = std::fs::metadata(path).map_err(|_| "elf_metadata")?;
    if !metadata.is_file() || metadata.len() > MAX_IMAGE_BYTES as u64 {
        return Err("elf_file");
    }
    let mut file = std::fs::File::open(path).map_err(|_| "elf_open")?;
    let mut bytes = Vec::new();
    let len = metadata.len() as usize;
    bytes.try_reserve_exact(len).map_err(|_| "elf_capacity")?;
    bytes.resize(len, 0);
    file.read_exact(&mut bytes).map_err(|_| "elf_read")?;
    if file.read(&mut [0]).map_err(|_| "elf_read")? != 0 {
        return Err("elf_file_changed");
    }
    let arch = Architecture::detect(&bytes)?;
    let image = KernelImage::parse(&bytes, arch)?;
    let mut staged = Vec::new();
    staged
        .try_reserve_exact(image.span())
        .map_err(|_| "elf_capacity")?;
    staged.resize(image.span(), 0);
    image.stage(&mut staged)?;
    let digest = fos_kernel_crypto::sha256::sha256(&staged);
    let arch = match arch {
        Architecture::X86_64 => "x86_64",
        Architecture::Aarch64 => "aarch64",
    };
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        write!(hex, "{byte:02x}").map_err(|_| "elf_digest")?;
    }
    println!(
        "{{\"tool\":\"fos-boot\",\"arch\":\"{arch}\",\"entry_offset\":{},\"span\":{},\"alignment\":{},\"segments\":{},\"staged_sha256\":\"{hex}\",\"authenticated\":false,\"executed\":false}}",
        image.entry_offset(),
        image.span(),
        image.required_alignment(),
        image.segments().len()
    );
    Ok(())
}

#[cfg(all(target_os = "uefi", target_arch = "x86_64"))]
mod gop_uefi {
    use super::uefi_entry::EfiGuid;
    use core::ffi::c_void;
    use fos_frame_x86_64::fb::{FramebufferInfo, PixelFormat, format_gop_oq60};

    const EFI_SUCCESS: usize = 0;
    // UEFI Spec §12.9 `EFI_GRAPHICS_OUTPUT_PROTOCOL_GUID`: 9042a9de-23dc-4a38-96fb-7aded080516a.
    const EFI_GOP_GUID: EfiGuid = EfiGuid {
        data1: 0x9042_a9de,
        data2: 0x23dc,
        data3: 0x4a38,
        data4: [0x96, 0xfb, 0x7a, 0xde, 0xd0, 0x80, 0x51, 0x6a],
    };

    #[repr(C)]
    struct EfiPixelBitmask {
        red_mask: u32,
        green_mask: u32,
        blue_mask: u32,
        reserved_mask: u32,
    }

    #[repr(C)]
    struct EfiGopModeInfo {
        version: u32,
        horizontal_resolution: u32,
        vertical_resolution: u32,
        pixel_format: u32,
        pixel_information: EfiPixelBitmask,
        pixels_per_scan_line: u32,
    }

    #[repr(C)]
    struct EfiGopMode {
        max_mode: u32,
        mode: u32,
        info: *const EfiGopModeInfo,
        size_of_info: usize,
        frame_buffer_base: u64,
        frame_buffer_size: usize,
    }

    #[repr(C)]
    struct EfiGop {
        query_mode: *const c_void,
        set_mode: *const c_void,
        blt: *const c_void,
        mode: *const EfiGopMode,
    }

    /// Query the active UEFI GOP linear framebuffer before `ExitBootServices`.
    /// Returns `None` on headless guests, `PixelBltOnly`, or invalid descriptors.
    #[inline(never)]
    #[allow(unsafe_code)]
    pub(super) fn try_read_x86_gop(
        locate_protocol: extern "efiapi" fn(
            protocol: *const EfiGuid,
            registration: *mut c_void,
            interface: *mut *mut c_void,
        ) -> usize,
    ) -> Option<FramebufferInfo> {
        let mut gop_ptr: *mut c_void = core::ptr::null_mut();
        if locate_protocol(&EFI_GOP_GUID, core::ptr::null_mut(), &mut gop_ptr) != EFI_SUCCESS
            || gop_ptr.is_null()
        {
            return None;
        }
        // SAFETY: SITE-BOOT-030: `LocateProtocol` returned `EFI_SUCCESS` with a non-null
        // `EFI_GRAPHICS_OUTPUT_PROTOCOL` pointer before `ExitBootServices`. `mode` and `mode.info`
        // are checked non-null and `size_of_info >= size_of::<EfiGopModeInfo>()` before
        // dereferencing, and no firmware pointer escapes this function.
        let (base, size, width, height, stride, raw_fmt, r_mask, g_mask, b_mask) = unsafe {
            let gop = &*(gop_ptr as *const EfiGop);
            if gop.mode.is_null() {
                return None;
            }
            let mode = &*gop.mode;
            if mode.info.is_null() || mode.size_of_info < core::mem::size_of::<EfiGopModeInfo>() {
                return None;
            }
            let info = &*mode.info;
            (
                mode.frame_buffer_base,
                mode.frame_buffer_size as u64,
                info.horizontal_resolution,
                info.vertical_resolution,
                info.pixels_per_scan_line,
                info.pixel_format,
                info.pixel_information.red_mask,
                info.pixel_information.green_mask,
                info.pixel_information.blue_mask,
            )
        };
        let format = PixelFormat::from_uefi(raw_fmt, r_mask, g_mask, b_mask).ok()?;
        let fb = FramebufferInfo {
            base,
            size,
            width,
            height,
            stride,
            format,
        };
        fb.validate().ok()?;
        Some(fb)
    }

    #[inline(never)]
    pub(super) fn mcfg_or_probe<'a>(
        rsdp: u64,
        read: impl Fn(u64, usize) -> Option<&'a [u8]>,
        probe: bool,
    ) -> Option<(
        [Option<fos_frame_pci::Ecam>; fos_frame_pci::MAX_ECAM],
        usize,
    )> {
        match fos_frame_pci::discover_mcfg(rsdp, read) {
            Ok(found) => Some(found),
            Err(_) if probe => Some(([None; fos_frame_pci::MAX_ECAM], 0)),
            Err(_) => None,
        }
    }

    #[inline(never)]
    pub(super) fn record_x86_oq60(
        attempt: &str,
        core_info: (u64, u64, u64, bool),
        hw_info: (usize, u64, Option<FramebufferInfo>),
        mem_summary: Option<Option<fos_boot::memory_map::MemMapSummary>>,
        tables: (
            Option<&[fos_frame_x86_64::markers::MarkerBuf; 3]>,
            Option<&[fos_frame_x86_64::markers::MarkerBuf; 2]>,
        ),
        record_line: &mut dyn FnMut(&str),
    ) {
        let (text_start, text_end, acpi_rsdp, efi_rng) = core_info;
        let (ecam_windows, ecam_base, gop_fb) = hw_info;
        let (acpi_lines, topology_lines) = tables;
        let mut line = fos_frame_x86_64::markers::MarkerBuf::new();
        line.add(format_args!(
            "FOS_OQ60:probe arch=x86_64 attempt={} text=0x{:x}..0x{:x} acpi_rsdp=0x{:x} efi_rng={} ecam={} ecam_base=0x{:x}\n",
            attempt,
            text_start,
            text_end,
            acpi_rsdp,
            u8::from(efi_rng),
            ecam_windows,
            ecam_base,
        ));
        record_line(line.as_str());

        let mut line = fos_frame_x86_64::markers::MarkerBuf::new();
        if format_gop_oq60(gop_fb, &mut line).is_ok() {
            record_line(line.as_str());
        }

        let (features, phys_bits) = fos_frame_x86_64::hw::probe_cpuid_and_phys_bits();
        let mut line = fos_frame_x86_64::markers::MarkerBuf::new();
        if fos_frame_x86_64::fb::format_cpu_oq60(features, phys_bits, &mut line).is_ok() {
            record_line(line.as_str());
        }

        let text_below_3g = u8::from(text_end <= (3u64 << 30));
        let mut line = fos_frame_x86_64::markers::MarkerBuf::new();
        match mem_summary.flatten() {
            Some(m) => {
                let rsdp_t = m.rsdp_type.map_or(-1i64, i64::from);
                line.add(format_args!(
                    "FOS_OQ60:mem present=1 descs={} stride={} conv={} usable={} conv_attr=0x{:x} low_pages={} max_conv_end=0x{:x} text_below_3g={} rsdp_type={}\n",
                    m.descs,
                    m.stride,
                    m.conv,
                    m.usable,
                    m.conv_attr_or,
                    m.low_usable_pages,
                    m.max_conv_end,
                    text_below_3g,
                    rsdp_t,
                ));
            }
            None => {
                line.add(format_args!(
                    "FOS_OQ60:mem present=0 text_below_3g={text_below_3g}\n"
                ));
            }
        }
        record_line(line.as_str());

        if let Some(lines) = acpi_lines {
            for entry in lines {
                record_line(entry.as_str());
            }
        }
        if let Some(lines) = topology_lines {
            for entry in lines {
                record_line(entry.as_str());
            }
        }
    }

    #[inline(never)]
    pub(super) fn attach_gop(gop_fb: Option<FramebufferInfo>) {
        if let Some(fb) = gop_fb {
            fos_frame_x86_64::hw::fb_attach_pre_cr3(fb);
        }
    }

    /// Attach GOP (if available) and persist a loader failure line into `FosOq60` NVRAM via UEFI
    /// Runtime Services before shutdown so serial-less laptops never lose an `exit_to_frames` reason.
    #[inline(never)]
    pub(super) fn on_loader_fail(
        attempt: &str,
        reason: &str,
        gop_fb: Option<FramebufferInfo>,
        rs: &super::uefi_entry::EfiRuntimeServices,
    ) {
        attach_gop(gop_fb);
        if let Ok(line) = fos_frame_x86_64::markers::format_marker("loader", attempt, reason, false)
        {
            // Without it the line is still on the screen and the serial line.
            super::uefi_entry::write_oq60_nvram(rs, line.as_bytes());
        }
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "uefi"))]
extern "sysv64" fn x86_boot_ap_main(slot: u32, generation: u32) {
    if let Some(cpu_id) = fos_frame_x86_64::hw::ap_join_and_frame_work(slot, generation) {
        fos_boot::nucleus::ap_smp_sched_worker(
            cpu_id,
            fos_frame_x86_64::hw::read_x86_clock_serialized,
        );
        threads::serve();
    }
}

#[cfg(all(target_arch = "x86_64", target_os = "uefi"))]
fn x86_bsp_smp_sched(
    listed: usize,
    online_aps: usize,
    expected_aps: usize,
    attempt: &str,
    patience: fos_frame_mm::Patience,
    write_line: fn(&str),
) {
    fos_boot::threads::guest::found(listed, online_aps);
    fos_boot::nucleus::run_bsp_smp_sched(
        "x86_64",
        online_aps,
        expected_aps,
        attempt,
        patience,
        write_line,
    );
}

#[cfg(all(target_arch = "aarch64", target_os = "uefi"))]
extern "C" fn arm_boot_ap_main(slot: u64, generation: u64) {
    if let Some(cpu_id) = fos_frame_aarch64::hw::ap_join_and_frame_work(slot, generation) {
        fos_boot::nucleus::ap_smp_sched_worker(
            cpu_id,
            fos_frame_aarch64::hw::read_arm_clock_serialized,
        );
        threads::serve();
    }
}

#[cfg(all(target_arch = "aarch64", target_os = "uefi"))]
fn arm_bsp_smp_sched(
    listed: usize,
    online_aps: usize,
    expected_aps: usize,
    attempt: &str,
    patience: fos_frame_mm::Patience,
    write_line: fn(&str),
) {
    fos_boot::threads::guest::found(listed, online_aps);
    fos_boot::nucleus::run_bsp_smp_sched(
        "aarch64",
        online_aps,
        expected_aps,
        attempt,
        patience,
        write_line,
    );
}

#[cfg(target_os = "uefi")]
mod lab_order;

#[cfg(not(target_os = "uefi"))]
fn main() {
    let mut args = std::env::args().skip(1);
    if args.len() > 2 {
        eprintln!("expected a single option and path");
        std::process::exit(2);
    }
    if let Some(flag) = args.next() {
        match flag.as_str() {
            "--inspect-kernel" => {
                let Some(path) = args.next() else {
                    eprintln!("usage: fos-boot --inspect-kernel <path.elf>");
                    std::process::exit(2);
                };
                if let Err(reason) = inspect_kernel(&path) {
                    eprintln!("cannot stage kernel ({reason})");
                    std::process::exit(1);
                }
                return;
            }
            "--inspect-pe" => {
                let Some(path) = args.next() else {
                    eprintln!("usage: fos-boot --inspect-pe <path.efi>");
                    std::process::exit(2);
                };
                let Ok(mut file) = std::fs::File::open(&path) else {
                    eprintln!("failed to read `{path}`");
                    std::process::exit(2);
                };
                let mut bytes = [0; cfg::PE_HEADER_BYTES];
                let Some(len) =
                    cfg::read_bounded(&mut bytes, |dst| std::io::Read::read(&mut file, dst).ok())
                else {
                    eprintln!("PE header read failed");
                    std::process::exit(2);
                };
                match cfg::parse_pe_exec_range(&bytes[..len]) {
                    Some(range) => {
                        let path = json_path(&path);
                        println!(
                            "{{\"tool\":\"fos-boot\",\"pe\":\"{path}\",\"text_start_rva\":{},\"text_end_rva\":{}}}",
                            range.start_rva, range.end_rva
                        );
                        return;
                    }
                    None => {
                        eprintln!("invalid or W+X PE image: `{path}`");
                        std::process::exit(1);
                    }
                }
            }
            "--check-cfg" => {
                let Some(path) = args.next() else {
                    eprintln!("usage: fos-boot --check-cfg <BOOT.CFG>");
                    std::process::exit(2);
                };
                let Ok(mut file) = std::fs::File::open(&path) else {
                    eprintln!("failed to read `{path}`");
                    std::process::exit(2);
                };
                let mut bytes = [0; cfg::MAX_CFG_BYTES + 1];
                let Some(len) =
                    cfg::read_bounded(&mut bytes, |dst| std::io::Read::read(&mut file, dst).ok())
                else {
                    eprintln!("BOOT.CFG read failed");
                    std::process::exit(2);
                };
                match cfg::BootCfg::parse(&bytes[..len], false).and_then(|cfg| {
                    cfg.check_granule(false)?;
                    Ok(cfg)
                }) {
                    Ok(parsed) => {
                        println!(
                            "{{\"tool\":\"fos-boot\",\"attempt\":\"{}\",\"granule\":{}}}",
                            parsed.attempt(),
                            parsed.requested_granule
                        );
                        return;
                    }
                    Err(err) => {
                        eprintln!("invalid BOOT.CFG `{path}`: {err:?}");
                        std::process::exit(1);
                    }
                }
            }
            other => {
                eprintln!(
                    "unknown option `{other}` (supported: --inspect-kernel, --inspect-pe, --check-cfg)"
                );
                std::process::exit(2);
            }
        }
    }

    let x86_def = cfg::BootCfg::default_for_arch(false);
    let arm_def = cfg::BootCfg::default_for_arch(true);
    println!(
        "{{\"tool\":\"fos-boot\",\"status\":\"host-config-ready\",\"x86_64_default_attempt\":\"{}\",\"aarch64_default_attempt\":\"{}\"}}",
        x86_def.attempt(),
        arm_def.attempt()
    );
}
