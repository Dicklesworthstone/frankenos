//! `REL.01` G1 + G2 integrated unit and E2E test suite (`fos-h47gg`, `fos-d7m2e`):
//! - RFC 8032 Ed25519 vectors cross-verified against `fos_kernel_crypto::ed25519::verify`
//! - `fos-p3h`: x86_64 & aarch64 assembly + swapped architecture payload refusal (outer & ELF64)
//! - `fos-4877`: GPT + Backup GPT + §21.3 raw areas + CRC-valid overlapping extent refusal
//! - `fos-01nn`: deterministic byte-identical rebuild, detached sidecar signing, offset tamper,
//!   self-digest attack, and G0 fixture test key rejection
//! - `fos-m521`: layout identity mismatch refusal + Cold Update Journal trial arming/debit/credit,
//!   single-segment recovery without restoring spent attempts, dual-segment loss refusal,
//!   and anti-rollback floor enforcement
//! - `fos-y6wn` + `fos-lax0`: runnable two-attempt Python E2E harness over disposable loop images

#![forbid(unsafe_code)]

use std::env;
use std::path::PathBuf;
use std::process::Command;

use fos_boot::cold::CommittedSelection;
use fos_boot::kernel::{Architecture, KernelImage};
use fos_frame_sync::AllocBudget;
use fos_image::bootfs::{
    BootfsEntry, BootfsError, MAX_NET_SINKS, ProgramPin, SlotLimits, decode_bootfs, encode_bootfs,
};
use fos_image::candidate::{
    Arch, DEFAULT_PAYLOAD_OFFSET, DEFAULT_SIDECAR_OFFSET, ENVELOPE_BODY_BYTES,
    ENVELOPE_TOTAL_BYTES, ImageBuildSpec, Installation, VerifiedCandidate, VerifyError,
    build_guest_image, build_qemu_image, build_unexecuted_slot_placeholder_elf64, build_update,
    validate_elf64_for_arch, verify_candidate_image, verify_candidate_slot,
};
use fos_image::ed25519_sign::{G0_FIXTURE_TEST_PUBLIC_KEY, public_key_from_seed, sign};
use fos_image::gpt::{
    LayoutError, crc32, default_partition_specs, validate_gpt_image, write_gpt_tables,
};
use fos_image::journal::{ColdUpdateJournal, DebitOutcome, JournalError, JournalState, SlotId};
use fos_image::update::{
    BootResult, ExecutionPhase, FallbackPolicy, FloorTransitionAuth, FormatTable,
    HealthCreditOutcome, HealthCut, RecoveryReader, SignedChannelIndex, SignedSlotManifest,
    UpdateEngine, UpdateError, WarmHealthDeclaration,
};
use fos_kernel_crypto::ed25519;
use fos_kernel_crypto::sha256::sha256;
use fos_lab::devices::{BlockFaultPlan, SimulatedBlockDevice};
use fos_nucleus_region::bootfs::{
    BOOTFS_PAGE_SIZE, BootfsArchive, BootfsError as MountError, BootfsInput, MODE_EXEC, MODE_READ,
    build_bootfs,
};

const TEST_SEED: [u8; 32] = [
    0x46, 0x4f, 0x53, 0x2d, 0x52, 0x45, 0x4c, 0x30, 0x31, 0x2d, 0x43, 0x48, 0x41, 0x4e, 0x4e, 0x45,
    0x4c, 0x2d, 0x53, 0x45, 0x45, 0x44, 0x2d, 0x56, 0x31, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
];
const TEST_JOURNAL_KEY: [u8; 32] = [
    0x71, 0x82, 0x93, 0xa4, 0xb5, 0xc6, 0xd7, 0xe8, 0x19, 0x2a, 0x3b, 0x4c, 0x5d, 0x6e, 0x7f, 0x80,
    0x01, 0x12, 0x23, 0x34, 0x45, 0x56, 0x67, 0x78, 0x89, 0x9a, 0xab, 0xbc, 0xcd, 0xde, 0xef, 0xf0,
];

fn unhex(s: &str) -> Vec<u8> {
    let bytes = s.as_bytes();
    assert!(bytes.len().is_multiple_of(2));
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for i in (0..bytes.len()).step_by(2) {
        let hi = (bytes[i] as char).to_digit(16).unwrap();
        let lo = (bytes[i + 1] as char).to_digit(16).unwrap();
        out.push(((hi << 4) | lo) as u8);
    }
    out
}

fn sample_spec(arch: Arch, disk_tag: u8) -> ImageBuildSpec {
    let mut disk_guid = [
        0x46, 0x4f, 0x53, 0x21, 0x01, 0x02, 0x40, 0x03, 0x80, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09,
        disk_tag,
    ];
    disk_guid[14] = arch as u8;
    ImageBuildSpec {
        arch,
        init_elf: None,
        service_elf: None,
        program: None,
        limits: SlotLimits::default(),
        version: "0.1.0-g1".to_string(),
        build_id: format!("rel01-{}-g1", arch.as_str()),
        slot_generation: 1,
        rollback_counter: 2,
        security_release: false,
        constellation_lock_sha256: sha256(b"constellation.lock:rel01-test"),
        format_table_sha256: sha256(b"FOS-FORMAT-TABLE-V1"),
        signing_seed: TEST_SEED,
        journal_key: TEST_JOURNAL_KEY,
        disk_guid,
    }
}

#[test]
fn fos_ed25519_rfc8032_vectors_and_kernel_crypto_cross_verify() {
    // IEEE 802.3 CRC32 standard check vector ("123456789" -> 0xCBF43926).
    assert_eq!(crc32(b"123456789"), 0xcbf4_3926);

    // Official RFC 8032 §7.1 Test Vector 1 (empty message).
    let sk1: [u8; 32] = unhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        .try_into()
        .unwrap();
    let pk1_exp: [u8; 32] =
        unhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
            .try_into()
            .unwrap();
    let sig1_exp: [u8; 64] = unhex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
         5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    )
    .try_into()
    .unwrap();
    assert_eq!(public_key_from_seed(&sk1), pk1_exp);
    let sig1 = sign(&sk1, b"");
    assert_eq!(sig1, sig1_exp);
    ed25519::verify(&pk1_exp, b"", &sig1).unwrap();

    // Official RFC 8032 §7.1 Test Vector 2 (1-byte message 0x72).
    let sk2: [u8; 32] = unhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
        .try_into()
        .unwrap();
    let pk2_exp: [u8; 32] =
        unhex("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
            .try_into()
            .unwrap();
    let sig2_exp: [u8; 64] = unhex(
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
         085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    )
    .try_into()
    .unwrap();
    assert_eq!(public_key_from_seed(&sk2), pk2_exp);
    let sig2 = sign(&sk2, &[0x72]);
    assert_eq!(sig2, sig2_exp);
    ed25519::verify(&pk2_exp, &[0x72], &sig2).unwrap();

    // Official RFC 8032 §7.1 Test Vector 3 (2-byte message 0xaf82).
    let sk3: [u8; 32] = unhex("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7")
        .try_into()
        .unwrap();
    let pk3_exp: [u8; 32] =
        unhex("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025")
            .try_into()
            .unwrap();
    let sig3_exp: [u8; 64] = unhex(
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac\
         18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    )
    .try_into()
    .unwrap();
    assert_eq!(public_key_from_seed(&sk3), pk3_exp);
    let sig3 = sign(&sk3, &[0xaf, 0x82]);
    assert_eq!(sig3, sig3_exp);
    ed25519::verify(&pk3_exp, &[0xaf, 0x82], &sig3).unwrap();

    // Bootfs determinism & path hygiene checks.
    let e_a = BootfsEntry {
        path: "etc/os-release".into(),
        mode: 0o444,
        bytes: b"NAME=FrankenOS\n".to_vec(),
    };
    let e_b = BootfsEntry {
        path: "boot/trust-roots.bin".into(),
        mode: 0o444,
        bytes: b"root\n".to_vec(),
    };
    let enc1 = encode_bootfs(&[e_a.clone(), e_b.clone()]).unwrap();
    let enc2 = encode_bootfs(&[e_b, e_a]).unwrap();
    assert_eq!(
        enc1, enc2,
        "bootfs encoding must be order-independent and timestamp-free"
    );
    assert_eq!(decode_bootfs(&enc1).unwrap().len(), 2);
    check_archive_interop();
    assert!(matches!(
        encode_bootfs(&[BootfsEntry {
            path: "../escape".into(),
            mode: 0o444,
            bytes: vec![],
        }]),
        Err(BootfsError::InvalidPath(_))
    ));
}

fn check_archive_interop() {
    let bytes = (0..BOOTFS_PAGE_SIZE * 2 + 17)
        .map(|i| (i % 251) as u8)
        .collect::<Vec<_>>();
    let entries = [
        BootfsEntry {
            path: "etc/empty".into(),
            mode: 0o444,
            bytes: vec![],
        },
        BootfsEntry {
            path: "bin/tool".into(),
            mode: 0o555,
            bytes: bytes.clone(),
        },
    ];
    let raw = encode_bootfs(&entries).unwrap();
    assert_eq!(
        decode_bootfs(&raw).unwrap(),
        [entries[1].clone(), entries[0].clone()]
    );
    assert!(
        decode_bootfs(&encode_bootfs(&[]).unwrap())
            .unwrap()
            .is_empty()
    );
    let mut invalid = entries[0].clone();
    invalid.mode = 0o644;
    assert_eq!(encode_bootfs(&[invalid]), Err(BootfsError::InvalidMode));
    let mut long = entries[0].clone();
    long.path = "a".repeat(255);
    assert!(matches!(
        encode_bootfs(&[long]),
        Err(BootfsError::InvalidPath(_))
    ));
    let mut budget = AllocBudget::unlimited();
    let reference = build_bootfs(
        &[
            BootfsInput {
                path: "/bin/tool",
                mode: MODE_READ | MODE_EXEC,
                body: &bytes,
            },
            BootfsInput {
                path: "/etc/empty",
                mode: MODE_READ,
                body: &[],
            },
        ],
        &mut budget,
    )
    .unwrap();
    let mut mounted = BootfsArchive::mount(&raw, Some(reference.root_digest), &mut budget).unwrap();
    assert_eq!(raw, reference.image.as_slice());
    let tool = mounted.open_sealed("/bin/tool", &mut budget).unwrap();
    assert_eq!(tool.mode, MODE_READ | MODE_EXEC);
    assert_eq!(tool.page_count, 3);
    assert!(tool.try_write().is_err());
    for (i, chunk) in bytes.chunks(BOOTFS_PAGE_SIZE).enumerate() {
        let page = mounted
            .fault_page_from_image(&tool, i as u32, &raw, &mut budget)
            .unwrap();
        assert_eq!(&page[..chunk.len()], chunk);
        assert!(page[chunk.len()..].iter().all(|b| *b == 0));
    }
    let mut altered = raw.clone();
    altered[tool.body_offset as usize + BOOTFS_PAGE_SIZE] ^= 1;
    assert_eq!(
        mounted.fault_page_from_image(&tool, 1, &altered, &mut budget),
        Err(MountError::PageHashMismatch)
    );
    assert_eq!(mounted.evidence().last().unwrap().page_index, 1);
    assert_eq!(decode_bootfs(&altered), Err(BootfsError::DigestMismatch));

    // Distinguish malformed offsets, nonzero padding and bad file digests.
    let mut malformed = raw.clone();
    malformed[76..84].copy_from_slice(&(raw.len() as u64).to_le_bytes());
    assert_eq!(decode_bootfs(&malformed), Err(BootfsError::InvalidLayout));
    assert!(matches!(
        BootfsArchive::mount(&malformed, Some(reference.root_digest), &mut budget),
        Err((MountError::MalformedOffset, ev)) if ev.entry_index == 0
    ));
    for offset in [48, 68, tool.body_offset as usize - 1, raw.len() - 1] {
        let mut damaged = raw.clone();
        damaged[offset] ^= 1;
        assert_eq!(decode_bootfs(&damaged), Err(BootfsError::InvalidLayout));
    }
    let mut bad_hash = raw.clone();
    bad_hash[64 + 28] ^= 1;
    assert_eq!(decode_bootfs(&bad_hash), Err(BootfsError::DigestMismatch));
    assert_eq!(
        decode_bootfs(&raw[..raw.len() - 1]),
        Err(BootfsError::Truncated)
    );
}

fn sign_test_sidecar(slot: &mut [u8], verified: &VerifiedCandidate) {
    let start = verified.sidecar_offset as usize;
    let end = start + verified.sidecar_len as usize;
    let digest = sha256(&slot[start..end]);
    slot[136..168].copy_from_slice(&digest);
    let signature = sign(&TEST_SEED, &slot[..ENVELOPE_BODY_BYTES]);
    slot[ENVELOPE_BODY_BYTES..ENVELOPE_TOTAL_BYTES].copy_from_slice(&signature);
}

// Recompute every outer commitment checked before the init descriptor.
// A rejection for a bad signature or stale archive digest would miss the case.
fn sign_changed_archive(image: &mut [u8], verified: &VerifiedCandidate, files: &[BootfsEntry]) {
    use fos_kernel_crypto::blake3;
    use fos_kernel_crypto::sha256::Sha256;

    let gpt = validate_gpt_image(image).unwrap();
    let slot = &mut image[gpt.partition("SLOT-A").unwrap().byte_offset()..];
    let archive = encode_bootfs(files).unwrap();
    let meta = u64::from_le_bytes(archive[32..40].try_into().unwrap()) as usize;
    let mut side = verified.sidecar.clone();
    side.bootfs_root_blake3 = blake3::hash(&archive[..meta]);
    side.bootfs_sha256 = sha256(&archive);
    let mut dag = Sha256::new();
    dag.update(b"FOS-BUILD-WITNESS-DAG-V1\0");
    dag.update(&side.kernel_sha256);
    dag.update(&side.bootfs_sha256);
    dag.update(&side.constellation_lock_sha256);
    dag.update(&side.format_table_sha256);
    side.build_witness_dag_root = dag.finalize();
    let start = verified.payload_offset as usize;
    let end = start + verified.payload_len as usize;
    let kernel_len = u32::from_le_bytes(slot[start..start + 4].try_into().unwrap()) as usize;
    slot[start + kernel_len + 8..end].copy_from_slice(&archive);
    let payload_sha256 = sha256(&slot[start..end]);
    slot[104..136].copy_from_slice(&payload_sha256);
    slot[168..200].copy_from_slice(&side.bootfs_sha256);
    let off = verified.sidecar_offset as usize;
    slot[off..off + verified.sidecar_len as usize].copy_from_slice(&side.encode().unwrap());
    sign_test_sidecar(slot, verified);
}

// Exercise the Nucleus loader with the actual signed archive from SLOT-A.
// No host or guest transfers control to these inert fixture bytes.
fn check_sealed_init(arch: Arch) {
    use fos_image::bootfs::MAX_INIT_BYTES;
    use fos_image::installer::compare_independent_builds;
    use fos_nucleus_region::elf_loader::{
        DEFAULT_PIE_LOAD_BIAS, ET_DYN, PF_R, PF_X, TargetIsa, build_minimal_elf64_image,
    };
    use fos_nucleus_region::init_supervisor::{
        KernelServiceError, KernelServiceLaunchSpec, KernelServiceSupervisor, RestartPolicy,
        ServiceManifest,
    };
    use fos_nucleus_region::process::ProcessManager;
    use fos_nucleus_region::{Budget, ROOT_REGION, RegionRuntime};

    let (isa, other) = match arch {
        Arch::X86_64 => (TargetIsa::X86_64, Arch::Aarch64),
        Arch::Aarch64 => (TargetIsa::Aarch64, Arch::X86_64),
    };
    let mut alloc = AllocBudget::unlimited();
    let elf = build_minimal_elf64_image(
        isa,
        ET_DYN,
        0,
        0x1000,
        &[0x5a; 64],
        PF_R | PF_X,
        false,
        false,
        None,
        &mut alloc,
    )
    .unwrap();
    let bytes = elf.as_slice();
    let mut spec = sample_spec(arch, 0x11);
    spec.init_elf = Some(bytes.to_vec());
    let mut invalid = spec.clone();
    invalid.arch = other;
    assert!(matches!(
        build_guest_image(&invalid),
        Err(VerifyError::ElfArchMismatch { .. })
    ));
    invalid.arch = arch;
    // ET_EXEC, writable code, and a program table beyond Nucleus's limit.
    for (off, byte) in [(16, 2), (68, 7), (56, 33)] {
        let mut malformed = bytes.to_vec();
        malformed[off] = byte;
        invalid.init_elf = Some(malformed);
        assert!(matches!(
            build_guest_image(&invalid),
            Err(VerifyError::ElfInvalid(_))
        ));
    }
    let mut full = bytes.to_vec();
    full.resize(MAX_INIT_BYTES, 0);
    invalid.init_elf = Some(full.clone());
    let largest = build_guest_image(&invalid).unwrap();
    full.push(0);
    invalid.init_elf = Some(full);
    assert!(matches!(
        build_guest_image(&invalid),
        Err(VerifyError::ElfInvalid(_))
    ));

    let built = build_guest_image(&spec).unwrap();
    assert_eq!(
        build_guest_image(&spec).unwrap().image_bytes,
        built.image_bytes
    );
    let verify = |image: &[u8]| {
        verify_candidate_image(
            image,
            arch,
            Some(built.layout_identity),
            &[public_key_from_seed(&TEST_SEED)],
            1,
            &TEST_JOURNAL_KEY,
        )
    };
    assert_eq!(
        verify(&largest.image_bytes).unwrap().init.unwrap().byte_len,
        MAX_INIT_BYTES
    );
    let verified = verify(&built.image_bytes).unwrap();
    assert_eq!(verified.bootfs_entry_count, 10);
    let init = verified.init.unwrap();
    assert_eq!(init.byte_len, bytes.len());
    assert_eq!(init.sha256, sha256(bytes));

    // One extra zero preserves the padded page hashes but changes the
    // unpadded digest. An exact-byte pin must distinguish these builds.
    let mut padded = spec.clone();
    padded.init_elf.as_mut().unwrap().push(0);
    let second = build_guest_image(&padded).unwrap();
    let extended = verify(&second.image_bytes).unwrap().init.unwrap();
    assert_eq!(extended.artifact_digest, init.artifact_digest);
    assert_ne!(extended.sha256, init.sha256);
    let diff = compare_independent_builds(&built.image_bytes, &spec, &second.image_bytes, &padded);
    assert_eq!(diff.attributed_input.as_deref(), Some("init_elf"));

    let gpt = validate_gpt_image(&built.image_bytes).unwrap();
    let start = gpt.partition("SLOT-A").unwrap().byte_offset() + verified.payload_offset as usize;
    let payload = &built.image_bytes[start..start + verified.payload_len as usize];
    let kernel_len = u32::from_le_bytes(payload[..4].try_into().unwrap()) as usize;
    let archive = &payload[kernel_len + 8..];
    let files = decode_bootfs(archive).unwrap();
    for case in ["length", "mode", "path", "machine"] {
        let mut changed = files.clone();
        let file = changed.iter_mut().find(|f| f.path == "sbin/init").unwrap();
        let expected = match case {
            "length" => {
                file.bytes.push(0);
                VerifyError::InitMismatch
            }
            "mode" => {
                file.mode = 0o444;
                VerifyError::InitMismatch
            }
            "path" => {
                file.path = "sbin/else".into();
                VerifyError::InitMismatch
            }
            "machine" => {
                file.bytes[18..20].copy_from_slice(&other.elf_machine().to_le_bytes());
                VerifyError::ElfArchMismatch {
                    expected: arch,
                    observed_machine: other.elf_machine(),
                }
            }
            _ => unreachable!(),
        };
        let mut image = built.image_bytes.clone();
        sign_changed_archive(&mut image, &verified, &changed);
        assert_eq!(verify(&image), Err(expected), "{arch:?} {case}");
    }
    let mut mounted = BootfsArchive::mount(
        archive,
        Some(verified.sidecar.bootfs_root_blake3),
        &mut alloc,
    )
    .unwrap();
    mounted.verify_wx_audit().unwrap();
    let sealed = mounted.open_sealed("/sbin/init", &mut alloc).unwrap();
    assert_eq!(sealed.mode, MODE_READ | MODE_EXEC);
    assert_eq!(sealed.file_hash, init.artifact_digest);
    assert_eq!(sealed.body_len, bytes.len() as u64);
    assert_eq!(
        &archive[sealed.body_offset as usize..][..bytes.len()],
        bytes
    );

    let mut supervisor = KernelServiceSupervisor::new(0, 1337, None, 32, 16);
    let manifest = ServiceManifest::new(
        1,
        b"init",
        0,
        &[],
        &[],
        RestartPolicy::Permanent,
        3,
        10_000,
        25,
        200,
        true,
        true,
    )
    .unwrap()
    .with_artifact_digest(init.artifact_digest);
    supervisor.register_manifest(manifest, &mut alloc).unwrap();
    assert_eq!(
        supervisor.validate_and_plan_boot_order(&mut alloc).unwrap(),
        1
    );
    let root = Budget {
        cpu: 128,
        memory_guarantee: 64,
        memory_limit: 64,
        priority_ceiling: 7,
        ..Budget::cost(100)
    };
    let mut regions = RegionRuntime::with_budget(root, true, 4096, &mut alloc).unwrap();
    let mut processes = ProcessManager::try_new(ROOT_REGION, &mut alloc).unwrap();
    let launch = KernelServiceLaunchSpec {
        service_id: 1,
        bootfs_path: "/sbin/init",
        isa,
        pie_load_bias: DEFAULT_PIE_LOAD_BIAS,
        region_grant: Budget {
            cpu: 16,
            memory_guarantee: 4,
            memory_limit: 4,
            priority_ceiling: 4,
            ..Budget::cost(10)
        },
        max_handle_slots: 4,
        argv: &["/sbin/init"],
        envp: &[],
        stack_top: 0x0000_7FFF_F000_0000,
        vdso_base: 0x0000_7FFF_E000_0000,
        random_bytes: [0xa5; 16],
        service_mailbox_initial: 0,
    };
    let mut damaged = archive.to_vec();
    damaged[sealed.body_offset as usize + BOOTFS_PAGE_SIZE] ^= 1;
    assert_eq!(
        supervisor.launch_service(
            &launch,
            &mut mounted,
            &damaged,
            &mut regions,
            &mut processes,
            1,
            &mut alloc,
        ),
        Err(KernelServiceError::Bootfs(MountError::PageHashMismatch))
    );
    assert_eq!(processes.process_count(), 0);
    assert_eq!(supervisor.loader_ledger().live_staged_pages, 0);
    supervisor
        .verify_all_invariants(&regions, &processes)
        .unwrap();
    let instance = supervisor
        .launch_service(
            &launch,
            &mut mounted,
            archive,
            &mut regions,
            &mut processes,
            2,
            &mut alloc,
        )
        .unwrap();
    assert_eq!(instance.elf_file_hash, init.artifact_digest);
    assert_eq!(instance.entry_va, DEFAULT_PIE_LOAD_BIAS + 0x1000);
    assert_ne!(instance.initial_sp, 0);
    assert_eq!(instance.initial_sp % 16, 0);
    assert_eq!(instance.staged_pages, 2);
    assert_eq!(instance.granted_rights.bits(), 0);
    assert_ne!(instance.kernel_region, ROOT_REGION);
    assert_ne!(instance.handle_table, regions.table_id);
    let retired = supervisor
        .stop_service_clean(1, &mut regions, &mut processes, 3, &mut alloc)
        .unwrap();
    assert_eq!(retired.freed_staged_pages, 2);
    assert_eq!(supervisor.loader_ledger().live_images, 0);
    assert_eq!(supervisor.loader_ledger().live_staged_pages, 0);
    supervisor
        .verify_all_invariants(&regions, &processes)
        .unwrap();
}

#[test]
fn fos_p3h_generate_both_arches_and_reject_swapped_architecture_payloads() {
    check_sealed_init(Arch::X86_64);
    check_sealed_init(Arch::Aarch64);
    let pk = public_key_from_seed(&TEST_SEED);
    let x86 = build_guest_image(&sample_spec(Arch::X86_64, 0x10)).unwrap();
    let arm = build_guest_image(&sample_spec(Arch::Aarch64, 0x10)).unwrap();

    let v_x86 = verify_candidate_image(
        &x86.image_bytes,
        Arch::X86_64,
        Some(x86.layout_identity),
        &[pk],
        1,
        &TEST_JOURNAL_KEY,
    )
    .unwrap();
    let v_arm = verify_candidate_image(
        &arm.image_bytes,
        Arch::Aarch64,
        Some(arm.layout_identity),
        &[pk],
        1,
        &TEST_JOURNAL_KEY,
    )
    .unwrap();
    assert_eq!(v_x86.arch, Arch::X86_64);
    assert_eq!(v_arm.arch, Arch::Aarch64);
    assert_eq!(v_x86.bootfs_entry_count, 9);
    assert_eq!(v_arm.bootfs_entry_count, 9);
    for (image, verified, arch) in [
        (&x86.image_bytes, &v_x86, Architecture::X86_64),
        (&arm.image_bytes, &v_arm, Architecture::Aarch64),
    ] {
        let gpt = validate_gpt_image(image).unwrap();
        let start =
            gpt.partition("SLOT-A").unwrap().byte_offset() + verified.payload_offset as usize;
        let payload = &image[start..start + verified.payload_len as usize];
        let len = u32::from_le_bytes(payload[..4].try_into().unwrap()) as usize;
        let elf = &payload[4..4 + len];
        let kernel = KernelImage::parse(elf, arch).unwrap();
        let mut staged = vec![0xa5; kernel.span()];
        kernel.stage(&mut staged).unwrap();
        assert_eq!(&staged[..len], elf);
        assert!(staged[len..].iter().all(|b| *b == 0));
        assert_eq!(kernel.entry_offset(), 128);

        let archive = &payload[len + 8..];
        assert_eq!(
            payload[len + 4..len + 8],
            (archive.len() as u32).to_le_bytes()
        );
        let mut budget = AllocBudget::unlimited();
        let mut mounted = BootfsArchive::mount(
            archive,
            Some(verified.sidecar.bootfs_root_blake3),
            &mut budget,
        )
        .unwrap();
        mounted.verify_wx_audit().unwrap();
        assert_eq!(mounted.entry_count(), 9);
        let files = decode_bootfs(archive).unwrap();
        for entry in &files {
            let obj = mounted
                .open_sealed(&format!("/{}", entry.path), &mut budget)
                .unwrap();
            assert_eq!(obj.mode, MODE_READ);
            assert_eq!(obj.body_len, entry.bytes.len() as u64);
            assert_eq!(obj.page_count, 1);
            let page = mounted
                .fault_page_from_image(&obj, 0, archive, &mut budget)
                .unwrap();
            assert_eq!(&page[..entry.bytes.len()], entry.bytes);
        }
        let isa = verified.arch.as_str();
        let file = |path: &str| &files.iter().find(|e| e.path == path).unwrap().bytes;
        assert_eq!(
            file("boot/manifests/init.toml"),
            format!("service = \"init\"\narch = \"{isa}\"\nsealed = true\n").as_bytes()
        );
        assert!(file("etc/os-release").starts_with(
            format!("NAME=FrankenOS\nID=frankenos\nVERSION=0.1.0-g1\nARCH={isa}\n").as_bytes()
        ));

        // Relabel both signed architecture tags while preserving the complete
        // foreign payload, its hashes and the build witness. Only the inner
        // ELF machine check can catch the mismatch at this stage.
        let target = match verified.arch {
            Arch::X86_64 => Arch::Aarch64,
            Arch::Aarch64 => Arch::X86_64,
        };
        let mut mislabeled = image.to_vec();
        let slot = &mut mislabeled[gpt.partition("SLOT-A").unwrap().byte_offset()..];
        let tag = (target as u16).to_le_bytes();
        slot[16..18].copy_from_slice(&tag);
        let side = verified.sidecar_offset as usize;
        slot[side + 12..side + 14].copy_from_slice(&tag);
        sign_test_sidecar(slot, verified);
        assert_eq!(
            verify_candidate_image(
                &mislabeled,
                target,
                Some(verified.layout_identity),
                &[pk],
                1,
                &TEST_JOURNAL_KEY,
            ),
            Err(VerifyError::ElfArchMismatch {
                expected: target,
                observed_machine: verified.arch.elf_machine(),
            })
        );
    }

    // Negative control 1 (fos-p3h): exchange assembled images across architectures -> BOTH rejected!
    assert!(matches!(
        verify_candidate_image(
            &x86.image_bytes,
            Arch::Aarch64,
            None,
            &[pk],
            1,
            &TEST_JOURNAL_KEY
        ),
        Err(VerifyError::ArchMismatch {
            expected: Arch::Aarch64,
            observed: Arch::X86_64
        })
    ));
    assert!(matches!(
        verify_candidate_image(
            &arm.image_bytes,
            Arch::X86_64,
            None,
            &[pk],
            1,
            &TEST_JOURNAL_KEY
        ),
        Err(VerifyError::ArchMismatch {
            expected: Arch::X86_64,
            observed: Arch::Aarch64
        })
    ));

    // Negative control 2: direct ELF64 machine validation catches swapped kernel binary even with valid ELF structure!
    let x86_elf = build_unexecuted_slot_placeholder_elf64(Arch::X86_64, "0.1.0");
    let arm_elf = build_unexecuted_slot_placeholder_elf64(Arch::Aarch64, "0.1.0");
    validate_elf64_for_arch(&x86_elf, Arch::X86_64).unwrap();
    validate_elf64_for_arch(&arm_elf, Arch::Aarch64).unwrap();
    for (offset, byte) in [
        (7, 1),
        (16, 2),
        (24, 64),
        (24, 129),
        (32, 65),
        (54, 57),
        (64, 3),
        (68, 7),
        (107, 0x21),
        (113, 0),
    ] {
        let mut invalid = arm_elf.clone();
        invalid[offset] = byte;
        assert!(validate_elf64_for_arch(&invalid, Arch::Aarch64).is_err());
        assert!(KernelImage::parse(&invalid, Architecture::Aarch64).is_err());
    }
    assert_eq!(
        validate_elf64_for_arch(&x86_elf, Arch::Aarch64),
        Err(VerifyError::ElfArchMismatch {
            expected: Arch::Aarch64,
            observed_machine: 62
        })
    );
    assert_eq!(
        validate_elf64_for_arch(&arm_elf, Arch::X86_64),
        Err(VerifyError::ElfArchMismatch {
            expected: Arch::X86_64,
            observed_machine: 183
        })
    );

    // Negative control 3: W+X PT_LOAD segment MUST be rejected (FOS-INV-01 / W^X).
    let mut wx_elf = x86_elf.clone();
    wx_elf[68..72].copy_from_slice(&7u32.to_le_bytes()); // PF_R | PF_W | PF_X
    assert!(matches!(
        validate_elf64_for_arch(&wx_elf, Arch::X86_64),
        Err(VerifyError::ElfInvalid(_))
    ));

    // Negative control 4: PT_LOAD virtual address + memsz wrapping u64 MUST be rejected.
    let mut wrap_elf = x86_elf;
    wrap_elf[80..88].copy_from_slice(&(u64::MAX - 8).to_le_bytes()); // p_vaddr
    wrap_elf[104..112].copy_from_slice(&32u64.to_le_bytes()); // p_memsz
    assert!(matches!(
        validate_elf64_for_arch(&wrap_elf, Arch::X86_64),
        Err(VerifyError::ElfInvalid(_))
    ));
}

fn check_installed_recovery(arch: Arch, esp: Option<&[u8]>) {
    let pinned = esp.map(|volume| (volume, sha256(volume)));
    let mut spec = sample_spec(arch, 0x42);
    spec.format_table_sha256 = sha256(&FormatTable::v1().encode());
    let (initial, manifest, payload) = build_update(&spec, FormatTable::v1(), pinned).unwrap();
    let mut disk = initial.image_bytes;
    let mut owner = UpdateEngine::bootstrap(
        "lab",
        initial.public_key,
        public_key_from_seed(&[6; 32]),
        TEST_JOURNAL_KEY,
        [8; 32],
        manifest,
        payload,
    )
    .unwrap();
    let mut installed = Installation::from_fresh(
        &disk,
        arch,
        initial.layout_identity,
        initial.envelope_sha256,
        &owner,
    )
    .unwrap();
    let gpt = validate_gpt_image(&disk).unwrap();
    let range = |name| {
        let p = gpt.partition(name).unwrap();
        p.byte_offset()..p.byte_offset() + p.byte_len()
    };
    let slots = [range("SLOT-A"), range("SLOT-B")];
    let cold = range("COLD-JOURNAL");
    let witness = range("WITNESS");
    let genesis = disk[witness.clone()].to_vec();
    let selection = |owner: &UpdateEngine, envelope_digest| CommittedSelection {
        generation: owner.cold_selector().0,
        sector_digest: owner.cold_selector().1,
        min_floor: owner.nv_floor.read(),
        floor_pending: owner.floor_pending().is_some(),
        arch: match arch {
            Arch::X86_64 => Architecture::X86_64,
            Arch::Aarch64 => Architecture::Aarch64,
        },
        layout: initial.layout_identity,
        envelope_digest,
        release_key: initial.public_key,
    };
    for (counter, target) in [(3, SlotId::SlotB), (4, SlotId::SlotA)] {
        let formats = FormatTable::dual_reader_v1_v2(if counter == 3 { 1 } else { 2 });
        spec.version = format!("release-{counter}");
        spec.build_id = format!("build-{counter}");
        spec.rollback_counter = counter;
        spec.slot_generation = 40 + counter;
        spec.constellation_lock_sha256 = sha256(&counter.to_le_bytes());
        spec.format_table_sha256 = sha256(&formats.encode());
        if let Some(esp) = esp.filter(|_| counter == 3) {
            // An independently admitted release built for another frozen ESP
            // must fail before a single byte of the inactive slot is written.
            let mut other = esp.to_vec();
            other[39] ^= 1; // FAT serial
            let (foreign, release, bytes) =
                build_update(&spec, formats.clone(), Some((&other, sha256(&other)))).unwrap();
            let index = SignedChannelIndex::create_signed("stable", &release, 10, 20, &TEST_SEED);
            let mut branch = owner.clone();
            assert_eq!(
                branch.stage_inactive_slot(&index, release, &bytes, 12, 3, None),
                Ok(target)
            );
            let before = disk.clone();
            assert_eq!(
                installed.write_staged_slot(
                    &mut disk,
                    &branch,
                    &foreign.image_bytes,
                    foreign.envelope_sha256,
                ),
                Err(VerifyError::EspMismatch)
            );
            assert!(disk == before);
        }
        let (mut next, manifest, payload) = build_update(&spec, formats.clone(), pinned).unwrap();
        let index = SignedChannelIndex::create_signed("stable", &manifest, 10, 20, &TEST_SEED);
        assert_eq!(
            owner.stage_inactive_slot(&index, manifest.clone(), &payload, 12, 3, None),
            Ok(target)
        );
        let before = disk.clone();
        let dest = slots[target as usize - 1].clone();
        let source = slots[0].clone();
        let pin = next.envelope_sha256;
        assert_eq!(
            installed.write_staged_slot(&mut disk, &owner, &next.image_bytes, [0; 32]),
            Err(VerifyError::InstalledSelectionMismatch)
        );
        assert!(disk == before);
        next.image_bytes[source.end - 1] = 0x77;
        assert_eq!(
            installed.write_staged_slot(&mut disk, &owner, &next.image_bytes, pin),
            Ok(target)
        );
        assert_eq!(disk[dest.end - 1], 0);
        assert_eq!(disk[..dest.start], before[..dest.start]);
        assert_eq!(disk[dest.end..], before[dest.end..]);
        assert_eq!(
            installed.verify_committed(&disk, &owner).unwrap().0,
            target.other()
        );
        owner
            .arm_trial(counter, 1, Default::default(), None, 12)
            .unwrap();
        let BootResult::LaunchedTrial { boot_id, slot, .. } =
            owner.loader_select_and_boot(100, false).unwrap()
        else {
            panic!("expected trial debit");
        };
        assert_eq!(slot, target);
        disk[cold.clone()].copy_from_slice(&owner.cold_partition);
        let read = |bytes: &[u8], selected: CommittedSelection| {
            selected
                .verify(
                    &bytes[cold.clone()],
                    &TEST_JOURNAL_KEY,
                    [&bytes[slots[0].clone()], &bytes[slots[1].clone()]],
                )
                .map(|s| {
                    (
                        s.slot,
                        sha256(s.kernel),
                        sha256(s.bootfs),
                        sha256(s.sidecar),
                    )
                })
        };
        assert_eq!(
            installed.verify_committed(&disk, &owner),
            Err(VerifyError::NonIdleJournal)
        );
        assert_eq!(read(&disk, selection(&owner, pin)), Err("journal_not_idle"));
        let health = WarmHealthDeclaration::create(
            &owner.warm_key,
            counter,
            boot_id,
            target,
            next.payload_sha256,
            50,
        );
        owner.submit_health_declaration(health, None).unwrap();
        let selected = selection(&owner, pin);
        assert!(matches!(
            installed.verify_committed(&disk, &owner),
            Err(VerifyError::InstalledJournal(_))
        ));
        assert!(read(&disk, selected).is_err());
        disk[cold.clone()].copy_from_slice(&owner.cold_partition);
        let (slot, verified) = installed.verify_committed(&disk, &owner).unwrap();
        assert_eq!(slot, target);
        assert_eq!(verified.payload_sha256, next.payload_sha256);
        assert_eq!(disk[witness.clone()], genesis);
        assert_eq!(
            read(&disk, selected),
            Ok((
                target as u8,
                verified.sidecar.kernel_sha256,
                verified.sidecar.bootfs_sha256,
                next.sidecar_sha256,
            ))
        );
        // The standalone verifier must still bind a distribution's own genesis.
        assert!(matches!(
            verify_candidate_slot(&disk, target, arch, None, &[initial.public_key], 1),
            Err(VerifyError::WitnessGenesisInvalid(_))
        ));
        let mut changed = disk.clone();
        changed[witness.start + 16] ^= 1;
        assert!(matches!(
            installed.verify_committed(&changed, &owner),
            Err(VerifyError::WitnessGenesisInvalid(_))
        ));
        // A different signed envelope can have the same kernel and bootfs.
        spec.slot_generation += 1;
        let (substitute, _, _) = build_update(&spec, formats, pinned).unwrap();
        assert_eq!(substitute.payload_sha256, next.payload_sha256);
        let mut changed = disk.clone();
        changed[dest.clone()].copy_from_slice(&substitute.image_bytes[source]);
        assert_eq!(
            installed.verify_committed(&changed, &owner),
            Err(VerifyError::InstalledSelectionMismatch)
        );
        assert_eq!(read(&changed, selected), Err("slot_selection"));
        for (offset, reason) in [
            (304, "slot_signature"),
            (DEFAULT_PAYLOAD_OFFSET as usize, "slot_digest"),
            (DEFAULT_SIDECAR_OFFSET as usize, "slot_digest"),
        ] {
            let mut damaged = disk.clone();
            damaged[dest.start + offset] ^= 1;
            assert!(installed.verify_committed(&damaged, &owner).is_err());
            assert_eq!(read(&damaged, selected), Err(reason));
        }
        if counter == 3 {
            let auth = FloorTransitionAuth::create_signed(
                47,
                "lab",
                2,
                3,
                &manifest,
                None,
                FallbackPolicy::AllowLoss,
                20,
                &[6; 32],
            );
            owner.initiate_floor_raise(auth, 15).unwrap();
            assert_eq!(
                installed.verify_committed(&disk, &owner),
                Err(VerifyError::InstalledUpdate(
                    UpdateError::FloorPendingBlocksOperation
                ))
            );
            assert_eq!(read(&disk, selection(&owner, pin)), Err("floor_pending"));
            assert_eq!(
                owner.step_floor_pending(ExecutionPhase::PreSeparatorLoader, false),
                Ok(true)
            );
            disk[cold.clone()].copy_from_slice(&owner.cold_partition);
            owner
                .register_recovery_reader(RecoveryReader {
                    reader_id: "rescue".into(),
                    formats: FormatTable::dual_reader_v1_v2(2),
                    pinned_on_recovery_medium: true,
                })
                .unwrap();
            let intent = owner.prepare_irreversible_migration(2).unwrap();
            assert_eq!(owner.publish_irreversible_migration(intent), Ok(2));
            assert_eq!(installed.verify_committed(&disk, &owner).unwrap().0, target);
            assert_eq!(read(&disk, selection(&owner, pin)).unwrap().0, 2);
        }
    }
}

fn check_initial_journal(arch: Arch) {
    let mut spec = sample_spec(arch, 0x11);
    // A rebuilt slot can start a fresh journal at generation one.
    spec.slot_generation = 17;
    let built = build_guest_image(&spec).unwrap();
    let gpt = validate_gpt_image(&built.image_bytes).unwrap();
    let cold = gpt.partition("COLD-JOURNAL").unwrap();
    let start = cold.byte_offset();
    let end = start + cold.byte_len();
    let keys = [public_key_from_seed(&spec.signing_seed)];
    let verify = |image: &[u8], key| {
        verify_candidate_image(image, arch, Some(gpt.layout_identity), &keys, 1, key)
    };
    let verified = verify(&built.image_bytes, &spec.journal_key).unwrap();
    assert_eq!(verified.slot_generation, 17);
    assert_eq!(verified.rollback_counter, 2);
    assert!(matches!(
        verify(&built.image_bytes, &[0; 32]),
        Err(VerifyError::InitialJournal(
            JournalError::RecoveryEnvironmentRequired
        ))
    ));

    let expected = ColdUpdateJournal::new_idle(SlotId::SlotA, verified.payload_sha256, 2);
    let digest = expected.sector_digest(&spec.journal_key);
    let loader = |bytes: &[u8]| {
        fos_boot::cold::recover(&bytes[start..end], &spec.journal_key, 1, digest, 1).copied()
    };
    assert_eq!(
        loader(&built.image_bytes),
        Ok(expected.encode_segment(&spec.journal_key))
    );
    // Even a valid MAC and an acceptable minimum floor cannot bind a
    // different slot, payload, previous digest or rollback counter.
    let mut bad_previous = expected.clone();
    bad_previous.previous_digest[31] ^= 1;
    for wrong in [
        ColdUpdateJournal::new_idle(SlotId::SlotB, verified.payload_sha256, 2),
        ColdUpdateJournal::new_idle(SlotId::SlotA, sha256(b"foreign payload"), 2),
        ColdUpdateJournal::new_idle(SlotId::SlotA, verified.payload_sha256, 1),
        bad_previous,
    ] {
        let mut image = built.image_bytes.clone();
        wrong
            .write_to_partition(&mut image[start..end], &spec.journal_key)
            .unwrap();
        // Distinguish a good staged slot from an inconsistent whole image.
        assert_eq!(
            verify_candidate_slot(
                &image,
                SlotId::SlotA,
                arch,
                Some(gpt.layout_identity),
                &keys,
                1
            ),
            Ok(verified.clone())
        );
        assert_eq!(loader(&image), Err("reason=journal_selector"));
        assert_eq!(
            verify(&image, &spec.journal_key),
            Err(VerifyError::InitialJournal(
                JournalError::RecoveryEnvironmentRequired
            ))
        );
    }
}

/// `fos-n2tl3`: only the dev root's certificate for this architecture turns a
/// run's release key into authority to run the sealed `/sbin/init`. The root
/// here is a scratch key that exists only in this test; nothing executes.
fn check_qemu_authority(arch: Arch, esp: &[u8], pin: [u8; 32]) {
    use fos_boot::cold::{Authority, QemuSelection, dev_certificate_message};
    use fos_boot::nucleus::{SealedProgram, boot_volumes};
    use fos_nucleus_region::block_ring::{BlockBackend, SimDisk};

    let (isa, other) = match arch {
        Arch::X86_64 => (Architecture::X86_64, Architecture::Aarch64),
        Arch::Aarch64 => (Architecture::Aarch64, Architecture::X86_64),
    };
    let root_seed = [0x52; 32];
    let root = public_key_from_seed(&root_seed);
    let release_seed = [0x37; 32];
    let release = public_key_from_seed(&release_seed);
    let fixture = public_key_from_seed(&TEST_SEED);
    let init = build_unexecuted_slot_placeholder_elf64(arch, "init");
    // The owner signs exactly these bytes with openssl, from the REL.01 harness's own copy.
    let statement = |isa: u8| [&b"FOS-QEMU-DEV-RELEASE-V1\0"[..], &[isa, 0], &release].concat();
    assert_eq!(
        dev_certificate_message(Architecture::X86_64, &release)[..],
        statement(1)
    );
    assert_eq!(
        dev_certificate_message(Architecture::Aarch64, &release)[..],
        statement(2)
    );
    // Selector bytes for one built disk: the fixture form, then the grant.
    let selector = |built: &fos_image::candidate::BuiltImage| {
        let gpt = validate_gpt_image(&built.image_bytes).unwrap();
        let initial = ColdUpdateJournal::new_idle(SlotId::SlotA, built.payload_sha256, 2);
        let mut map = gpt.total_sectors.to_le_bytes().to_vec();
        for entry in built.image_bytes[1024..]
            .as_chunks::<128>()
            .0
            .iter()
            .take(10)
        {
            map.extend_from_slice(&entry[..48]);
        }
        let mut fixed = b"FOSRAW01".to_vec();
        fixed.extend_from_slice(&sha256(&initial.encode_segment(&TEST_JOURNAL_KEY)));
        fixed.extend_from_slice(&built.envelope_sha256);
        fixed.extend_from_slice(&built.layout_identity);
        fixed.extend_from_slice(&sha256(&map));
        fixed
    };
    let grant = |fixed: &[u8], signer: &[u8; 32], isa: Architecture, key: [u8; 32]| {
        let mut wire = b"FOSRAW02".to_vec();
        wire.extend_from_slice(&fixed[8..]);
        wire.extend_from_slice(&key);
        wire.extend_from_slice(&sign(signer, &dev_certificate_message(isa, &key)));
        wire
    };
    let boot = |built: &fos_image::candidate::BuiltImage, selection: &QemuSelection| {
        let mut budget = AllocBudget::unlimited();
        let sectors = built.image_bytes.len() as u64 / 512;
        let mut disk = SimDisk::<512>::try_new(sectors, &mut budget).unwrap();
        disk.write_blocks(0, built.image_bytes.as_chunks::<512>().0)
            .unwrap();
        boot_volumes(&mut disk, None, Some(selection), &mut budget, |_| {
            Err("stop_before_write")
        })
        .map(|(_, written, init)| {
            assert_eq!(written, Err("stop_before_write"));
            init
        })
    };
    let mut spec = sample_spec(arch, 0x19);
    spec.signing_seed = release_seed;
    spec.init_elf = Some(init.clone());
    let built = build_qemu_image(&spec, esp, pin).unwrap();
    assert_eq!(built.public_key, release);
    let fixed = selector(&built);
    let wire = grant(&fixed, &root_seed, isa, release);
    assert_eq!(wire.len(), fos_boot::cold::QEMU_DEV_SELECTOR_BYTES);
    let granted = QemuSelection::parse_with_root(&wire, isa, Some(root)).unwrap();
    assert_eq!(granted.authority(), Authority::Execute);
    // Under the grant Nucleus reads exactly the sealed file.
    assert_eq!(
        boot(&built, &granted),
        Ok(Some(SealedProgram::Init(init.clone())))
    );
    // The loader's embedded root is the owner's, never this scratch root nor a
    // fixture: the same grant confers nothing on it.
    let embedded = fos_boot::cold::QEMU_DEV_ROOT;
    assert!(![Some(root), Some(fixture), Some([0; 32])].contains(&embedded));
    assert_eq!(
        QemuSelection::parse(&wire, isa).err(),
        Some("reason=raw_authority")
    );
    let refused =
        |wire: &[u8], root: Option<[u8; 32]>| QemuSelection::parse_with_root(wire, isa, root).err();
    for (wire, root, reason) in [
        // The fixture key is never a root, nor a certified release key.
        (
            grant(&fixed, &TEST_SEED, isa, release),
            Some(fixture),
            "reason=raw_authority",
        ),
        (
            grant(&fixed, &root_seed, isa, fixture),
            Some(root),
            "reason=raw_authority",
        ),
        // Another signer, the other architecture, no root.
        (
            grant(&fixed, &[0x99; 32], isa, release),
            Some(root),
            "reason=raw_authority",
        ),
        (
            grant(&fixed, &root_seed, other, release),
            Some(root),
            "reason=raw_authority",
        ),
        (wire.clone(), None, "reason=raw_authority"),
        (
            wire[..wire.len() - 1].to_vec(),
            Some(root),
            "reason=raw_selector",
        ),
        (
            [wire.as_slice(), &[0]].concat(),
            Some(root),
            "reason=raw_selector",
        ),
    ] {
        assert_eq!(refused(&wire, root), Some(reason));
    }
    let mut forged = wire.clone();
    *forged.last_mut().unwrap() ^= 1;
    assert_eq!(refused(&forged, Some(root)), Some("reason=raw_authority"));
    // The certificate names the key that must sign the slot.
    let elsewhere = grant(&fixed, &root_seed, isa, public_key_from_seed(&[0x38; 32]));
    let wrong = QemuSelection::parse_with_root(&elsewhere, isa, Some(root)).unwrap();
    assert_eq!(boot(&built, &wrong), Err("raw_selection"));
    // A granted slot whose bootfs has no init is refused, never skipped.
    spec.init_elf = None;
    let bare = build_qemu_image(&spec, esp, pin).unwrap();
    let bare_grant = grant(&selector(&bare), &root_seed, isa, release);
    let selection = QemuSelection::parse_with_root(&bare_grant, isa, Some(root)).unwrap();
    assert_eq!(boot(&bare, &selection), Err("raw_init"));
    // `fos-a5chj`: a pinned program is what the same guest code reads back,
    // and only under the grant. A slot never seals both.
    let args = ["sh", "-c", "echo \"a  b\" \\; exit 0", ""].map(str::to_owned);
    let program = ProgramPin::new("bin/hello", [0xA7; 32], &args).unwrap();
    spec.program = Some(program.clone());
    let pinned = build_qemu_image(&spec, esp, pin).unwrap();
    let verify = |built: &fos_image::candidate::BuiltImage| {
        verify_candidate_image(
            &built.image_bytes,
            arch,
            None,
            &[built.public_key],
            1,
            &spec.journal_key,
        )
    };
    assert_eq!(verify(&pinned).unwrap().program, Some(program.clone()));
    let wire = grant(&selector(&pinned), &root_seed, isa, release);
    let selection = QemuSelection::parse_with_root(&wire, isa, Some(root)).unwrap();
    let Ok(Some(SealedProgram::Pinned(read))) = boot(&pinned, &selection) else {
        panic!("the guest read no pin");
    };
    assert_eq!((read.path(), read.sha256), (program.path(), program.sha256));
    assert_eq!(read.args().collect::<Vec<_>>(), program.args());
    let mut both = spec.clone();
    both.init_elf = Some(init.clone());
    assert_eq!(
        build_qemu_image(&both, esp, pin).err(),
        Some(VerifyError::ProgramMismatch)
    );
    for path in ["", "/bin/hello", "../hello", "a//b", "a/b/c/d/e", "a b"] {
        assert!(ProgramPin::new(path, [0; 32], &[]).is_err(), "{path:?}");
    }
    // 256 bytes of sealed lines and eight of them are the guest's limits too.
    let most = "x".repeat(256 - "arg=\n".len());
    for (args, sealed) in [
        (vec![most.clone()], true),
        (vec![most + "x"], false),
        (vec!["x".into(); 8], true),
        (vec!["x".into(); 9], false),
        (vec!["a\nb".into()], false),
        (vec!["\u{e9}".into()], false),
    ] {
        let pin = ProgramPin::new("bin/hello", [0; 32], &args);
        assert_eq!(pin.is_ok(), sealed, "{args:?}");
    }
    // The fixtures validate a disk that carries init and read none of it.
    let mut validated = sample_spec(arch, 0x19);
    validated.init_elf = Some(init);
    let validated = build_qemu_image(&validated, esp, pin).unwrap();
    let selection = QemuSelection::parse(&selector(&validated), isa).unwrap();
    assert_eq!(selection.authority(), Authority::Validate);
    assert_eq!(boot(&validated, &selection), Ok(None));
}

fn check_qemu_disk(arch: Arch) {
    use fos_boot::cold::QemuSelection;
    use fos_boot::esp::Fat16;
    use fos_boot::nucleus::{boot_volumes, data_record, read_boot_volume};
    use fos_nucleus_region::block_ring::{BlockBackend, SimDisk};

    // Exercise the actual FRM formatter, with a PE header only. No code runs.
    let repo_root = env::var("FOS_REPO_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../.."));
    let fixture = Command::new("python3")
        .current_dir(&repo_root)
        .args([
            "-IB",
            "-c",
            r#"import sys, struct, tempfile
from pathlib import Path
sys.path.insert(0, "scripts")
import test_rel01_e2e as rel
arch = sys.argv[1]
pe = bytearray(1024)
pe[:2] = b"MZ"
struct.pack_into("<I", pe, 60, 120)
struct.pack_into("<4sHH", pe, 120, b"PE\0\0", 0x8664 if arch == "x86_64" else 0xaa64, 1)
struct.pack_into("<H", pe, 140, 240)
struct.pack_into("<H", pe, 144, 0x20b)
struct.pack_into("<H", pe, 212, 10)
root = Path(tempfile.mkdtemp(prefix="rel01-esp-"))
sys.stdout.buffer.write(rel.prepare_esp(root, arch, pe, "simulated"))"#,
            arch.as_str(),
        ])
        .output()
        .unwrap();
    assert!(
        fixture.status.success(),
        "{}",
        String::from_utf8_lossy(&fixture.stderr)
    );
    let mut esp = fixture.stdout;
    let pin = sha256(&esp);
    let spec = sample_spec(arch, 0x18);
    let build = |bytes: &[u8]| build_qemu_image(&spec, bytes, sha256(bytes));
    assert!(build_qemu_image(&spec, &esp, [0; 32]).is_err());
    assert!(build(&esp[..esp.len() - 1]).is_err());
    let other = match arch {
        Arch::X86_64 => Arch::Aarch64,
        Arch::Aarch64 => Arch::X86_64,
    };
    assert!(build_qemu_image(&sample_spec(other, 0x18), &esp, pin).is_err());
    let pe = esp.windows(4).position(|w| w == b"PE\0\0").unwrap();
    esp[pe + 4] ^= 1;
    assert!(build(&esp).is_err());
    esp[pe + 4] ^= 1;
    esp[pe + 7] = 1; // section table extends beyond the loader
    assert!(build(&esp).is_err());
    esp[pe + 7] = 0;
    esp[32] = 1; // conflicting 32-bit sector count
    assert!(build(&esp).is_err());
    esp[32] = 0;
    // Sectors for each FAT: 64 for this volume, 24 for the 3 MiB that it had before.
    assert_eq!(esp[22..24], [64, 0]);
    for wrong in [24, 63, 65] {
        esp[22] = wrong;
        assert!(build(&esp).is_err(), "{wrong} sectors for each FAT");
    }
    esp[22] = 64;
    check_qemu_authority(arch, &esp, pin);
    check_installed_recovery(arch, Some(&esp));
    let built = build(&esp).unwrap();
    let mut image = built.image_bytes;
    let verify = |bytes: &[u8]| {
        verify_candidate_image(
            bytes,
            arch,
            Some(built.layout_identity),
            &[built.public_key],
            1,
            &spec.journal_key,
        )
    };
    assert_eq!(verify(&image).unwrap().qemu_esp_sha256, Some(pin));
    let gpt = validate_gpt_image(&image).unwrap();
    assert_eq!(gpt.partitions.len(), 10);
    // DATA did not get smaller when the two ESPs grew (fos-ourhk).
    assert_eq!(gpt.partition("DATA").unwrap().byte_len(), 17695 * 512);
    for (name, lba) in [("ESP-A", 2048), ("ESP-B", 18432)] {
        let p = gpt.partition(name).unwrap();
        assert_eq!((p.first_lba, p.byte_len()), (lba, 16384 * 512));
        let start = p.byte_offset();
        let volume = &image[start..start + p.byte_len()];
        assert_eq!(&volume[..28], &esp[..28]);
        assert_eq!(&volume[28..32], &(lba as u32).to_le_bytes());
        assert_eq!(&volume[32..], &esp[32..]);
        let sectors = volume.as_chunks::<512>().0;
        let fat = Fat16::parse(&sectors[0], sectors.len() as u64).unwrap();
        let mut read = |block, out: &mut [u8; 512]| {
            *out = sectors[block as usize];
            Ok(())
        };
        let path = [*b"EFI        ", *b"FOS        ", *b"BOOTFS  BIN"];
        let file = fat.find(&path, &mut read).unwrap();
        let mut blocks = [0; 8];
        fat.blocks(file, 4096, &mut blocks, &mut read).unwrap();
        assert!(sectors[blocks[0] as usize].starts_with(b"NAME=FrankenOS\nID=frankenos\n"));
        image[start + 5119] ^= 1;
        assert_eq!(verify(&image), Err(VerifyError::EspMismatch));
        image[start + 5119] ^= 1;
    }
    esp[512] ^= 1;
    assert!(build(&esp).is_err());
    esp[512] ^= 1;
    // Keep both FATs identical while making the first directory cyclic.
    for table in [512, 65 * 512] {
        esp[table + 4..table + 6].copy_from_slice(&2u16.to_le_bytes());
    }
    assert!(build(&esp).is_err());
    let mut budget = AllocBudget::unlimited();
    let mut disk = SimDisk::<512>::try_new(gpt.total_sectors, &mut budget).unwrap();
    disk.write_blocks(0, image.as_chunks::<512>().0).unwrap();
    read_boot_volume(&mut disk, None, &mut budget).unwrap();
    let data = gpt.partition("DATA").unwrap();
    let record = data_record(esp[..512].try_into().unwrap());
    let isa = match arch {
        Arch::Aarch64 => Architecture::Aarch64,
        Arch::X86_64 => Architecture::X86_64,
    };
    let initial = ColdUpdateJournal::new_idle(SlotId::SlotA, built.payload_sha256, 2);
    let mut map = gpt.total_sectors.to_le_bytes().to_vec();
    for entry in image[1024..].as_chunks::<128>().0.iter().take(10) {
        map.extend_from_slice(&entry[..48]);
    }
    let mut wire = b"FOSRAW01".to_vec();
    wire.extend_from_slice(&sha256(&initial.encode_segment(&TEST_JOURNAL_KEY)));
    wire.extend_from_slice(&built.envelope_sha256);
    wire.extend_from_slice(&built.layout_identity);
    wire.extend_from_slice(&sha256(&map));
    let selection = QemuSelection::parse(&wire, isa).unwrap();
    assert!(QemuSelection::parse(&wire[1..], isa).is_err());
    let mut observed = vec![0; image.len()];
    let mut refuse = |disk: &mut SimDisk<512>, selection: Option<&QemuSelection>, reason: &str| {
        let result = boot_volumes(disk, None, selection, &mut budget, |_| {
            panic!("invalid disk reached write admission")
        });
        assert_eq!(result.unwrap_err(), reason);
    };
    refuse(&mut disk, None, "raw_missing");
    // A CRC-valid partial layout must not turn a slot disk into an ESP probe.
    let mut partial = gpt.partitions.clone();
    partial.retain(|p| p.name != "RECOVERY-LOG");
    assert_eq!(partial.len(), 9);
    write_gpt_tables(&mut image, gpt.disk_guid, &partial).unwrap();
    disk.write_blocks(0, image.as_chunks::<512>().0).unwrap();
    refuse(&mut disk, None, "raw_missing");
    refuse(&mut disk, Some(&selection), "raw_map");
    write_gpt_tables(&mut image, gpt.disk_guid, &gpt.partitions).unwrap();
    disk.write_blocks(0, image.as_chunks::<512>().0).unwrap();
    for (offset, reason) in [
        (8, "raw_selector"),
        (40, "raw_selection"),
        (72, "raw_selection"),
        (104, "raw_map"),
    ] {
        wire[offset] ^= 1;
        let wrong = QemuSelection::parse(&wire, isa).unwrap();
        refuse(&mut disk, Some(&wrong), reason);
        wire[offset] ^= 1;
    }
    let cold = gpt.partition("COLD-JOURNAL").unwrap().byte_offset();
    let slot = gpt.partition("SLOT-A").unwrap().byte_offset();
    for (offset, reason) in [
        (cold + 8192 + 480, "raw_mac"),
        (cold, "raw_selection"),
        (slot + 304, "raw_signature"),
        (slot + DEFAULT_PAYLOAD_OFFSET as usize, "raw_digest"),
        (slot + DEFAULT_SIDECAR_OFFSET as usize, "raw_digest"),
    ] {
        image[offset] ^= 1;
        disk.write_blocks(0, image.as_chunks::<512>().0).unwrap();
        refuse(&mut disk, Some(&selection), reason);
        disk.read_blocks(0, observed.as_chunks_mut::<512>().0)
            .unwrap();
        assert!(observed == image);
        image[offset] ^= 1;
    }
    disk.write_blocks(0, image.as_chunks::<512>().0).unwrap();
    // Discover every charged allocation before write admission, including
    // both raw buffers and the selected archive. Fail each in isolation.
    let mut preflight = AllocBudget::unlimited();
    let (_, stopped, _) = boot_volumes(&mut disk, None, Some(&selection), &mut preflight, |_| {
        Err("stop_before_write")
    })
    .unwrap();
    assert_eq!(stopped, Err("stop_before_write"));
    let mut raw_failures = 0;
    for nth in 1..=preflight.allocations {
        let reason = boot_volumes(
            &mut disk,
            None,
            Some(&selection),
            &mut AllocBudget::fail_on(nth),
            |_| panic!("allocation failure {nth} reached write admission"),
        )
        .unwrap_err();
        raw_failures += usize::from(reason == "raw_budget");
    }
    assert_eq!(raw_failures, 2);
    disk.read_blocks(0, observed.as_chunks_mut::<512>().0)
        .unwrap();
    assert!(observed == image);
    let (_, written, init) =
        boot_volumes(&mut disk, None, Some(&selection), &mut budget, |_| Ok(())).unwrap();
    assert_eq!(init, None);
    assert_eq!(
        written,
        Ok(Some((data.first_lba, data.byte_len() as u64 / 512, record)))
    );
    disk.read_blocks(0, observed.as_chunks_mut::<512>().0)
        .unwrap();
    image[data.byte_offset()..data.byte_offset() + 512].copy_from_slice(&record);
    assert_eq!(sha256(&observed), sha256(&image));
    verify(&observed).unwrap();
}

#[test]
fn fos_4877_gpt_layout_validation_and_overlapping_slot_extents_refusal() {
    for arch in [Arch::X86_64, Arch::Aarch64] {
        check_initial_journal(arch);
        check_qemu_disk(arch);
    }
    let spec = sample_spec(Arch::X86_64, 0x11);
    let built = build_guest_image(&spec).unwrap();
    let gpt = validate_gpt_image(&built.image_bytes).unwrap();
    assert_eq!(gpt.partitions.len(), 10);

    // Negative control 1 (fos-4877): CRC-valid GPT with overlapping SLOT-A and SLOT-B extents -> REFUSED!
    let mut overlap_img = built.image_bytes.clone();
    let mut specs = default_partition_specs(spec.disk_guid);
    specs[2].last_lba = 425; // SLOT-A overlaps SLOT-B (418..=673)
    write_gpt_tables(&mut overlap_img, spec.disk_guid, &specs).unwrap();
    assert!(matches!(
        validate_gpt_image(&overlap_img),
        Err(LayoutError::OverlappingExtents {
            ref first_name,
            ref second_name,
            overlap_start_lba: 418,
            overlap_end_lba: 425,
        }) if first_name == "SLOT-A" && second_name == "SLOT-B"
    ));

    // Negative control 2: Backup GPT mismatch (tampering backup entry array without updating primary) -> REFUSED!
    let mut bad_backup = built.image_bytes.clone();
    let last_lba = (bad_backup.len() / 512) - 1;
    let backup_hdr_off = last_lba * 512;
    bad_backup[backup_hdr_off + 24] ^= 0x01;
    assert!(matches!(
        validate_gpt_image(&bad_backup),
        Err(LayoutError::BadHeaderCrc { backup: true })
    ));

    // Negative control 3: Missing required §21.3 raw area (drop RECOVERY-LOG) -> REFUSED!
    let mut missing_part = built.image_bytes.clone();
    let mut fewer = default_partition_specs(spec.disk_guid);
    fewer.retain(|p| p.name != "RECOVERY-LOG");
    write_gpt_tables(&mut missing_part, spec.disk_guid, &fewer).unwrap();
    assert_eq!(
        validate_gpt_image(&missing_part),
        Err(LayoutError::MissingRequiredPartition("RECOVERY-LOG"))
    );

    // Negative control 4: reversed or overflowing PartitionSpec bounds never panic/wrap.
    let mut reversed = default_partition_specs(spec.disk_guid).remove(0);
    reversed.first_lba = 200;
    reversed.last_lba = 100;
    assert_eq!(reversed.byte_len(), 0);
    reversed.first_lba = u64::MAX;
    reversed.last_lba = u64::MAX;
    assert_eq!(reversed.byte_offset(), usize::MAX);
}

#[test]
fn fos_01nn_deterministic_signed_sidecar_and_offset_tamper_refusal() {
    let pk = public_key_from_seed(&TEST_SEED);
    let spec = sample_spec(Arch::X86_64, 0x12);
    let b1 = build_guest_image(&spec).unwrap();
    let b2 = build_guest_image(&spec).unwrap();

    // Byte-for-byte identical deterministic rebuild.
    assert_eq!(b1.image_bytes, b2.image_bytes);
    assert_eq!(b1.image_sha256, b2.image_sha256);
    assert_eq!(b1.sidecar_sha256, b2.sidecar_sha256);
    let verify = |image: &[u8], keys: &[[u8; 32]], floor| {
        verify_candidate_image(
            image,
            Arch::X86_64,
            Some(b2.layout_identity),
            keys,
            floor,
            &spec.journal_key,
        )
    };
    let verified = verify(&b2.image_bytes, &[pk], 2).unwrap();
    assert_eq!(verified.sidecar.bootfs_root_blake3, b2.bootfs_root_blake3);

    let gpt = validate_gpt_image(&b1.image_bytes).unwrap();
    let slot_off = gpt.partition("SLOT-A").unwrap().byte_offset();

    // Negative control 1 (fos-01nn): change sidecar_offset in outer envelope without resigning -> REFUSED!
    let mut shifted_env = b1.image_bytes.clone();
    let new_off = DEFAULT_SIDECAR_OFFSET + 512;
    shifted_env[slot_off + 56..slot_off + 64].copy_from_slice(&new_off.to_le_bytes());
    assert!(matches!(
        verify(&shifted_env, &[pk], 2),
        Err(VerifyError::SignatureInvalid(_))
    ));

    // Negative control 2: shift sidecar bytes on disk without changing envelope -> SidecarDigestMismatch!
    let mut shifted_disk = b1.image_bytes.clone();
    shifted_disk[slot_off + DEFAULT_SIDECAR_OFFSET as usize] ^= 0xff;
    assert_eq!(
        verify(&shifted_disk, &[pk], 2),
        Err(VerifyError::SidecarDigestMismatch)
    );

    // Negative control 3: tamper 1 byte of payload -> PayloadDigestMismatch!
    let mut bad_payload = b1.image_bytes.clone();
    bad_payload[slot_off + DEFAULT_PAYLOAD_OFFSET as usize + 10] ^= 0x01;
    assert_eq!(
        verify(&bad_payload, &[pk], 2),
        Err(VerifyError::PayloadDigestMismatch)
    );

    // Negative control 4: G0 fixture test key in envelope MUST be explicitly rejected!
    let mut g0_key_img = b1.image_bytes.clone();
    g0_key_img[slot_off + 264..slot_off + 296].copy_from_slice(&G0_FIXTURE_TEST_PUBLIC_KEY);
    assert_eq!(
        verify(&g0_key_img, &[pk, G0_FIXTURE_TEST_PUBLIC_KEY], 2),
        Err(VerifyError::FixtureTestKeyRejected)
    );

    // Negative control 5: untrusted signer key rejected even if signature is valid!
    let other_pk = public_key_from_seed(&[0x99; 32]);
    assert_eq!(
        verify(&b1.image_bytes, &[other_pk], 2),
        Err(VerifyError::UntrustedSignerKey)
    );

    // Negative control 6: rollback floor enforcement (min_floor=3 rejects rollback_counter=2)!
    assert_eq!(
        verify(&b1.image_bytes, &[pk], 3),
        Err(VerifyError::RollbackBelowFloor {
            candidate: 2,
            min_floor: 3
        })
    );

    // Negative control 7: corrupt the Witness genesis independently of the slot.
    let mut bad_witness = b1.image_bytes.clone();
    let w_off = gpt.partition("WITNESS").unwrap().byte_offset();
    bad_witness[w_off + 20] ^= 0xff;
    assert!(matches!(
        verify(&bad_witness, &[pk], 2),
        Err(VerifyError::WitnessGenesisInvalid(_))
    ));

    // Even a valid signature over the wrong mount root must fail verification.
    let mut inconsistent = b2.image_bytes;
    let slot = &mut inconsistent[slot_off..];
    let start = verified.sidecar_offset as usize;
    slot[start + 184] ^= 1;
    sign_test_sidecar(slot, &verified);
    assert_eq!(
        verify(&inconsistent, &[pk], 2),
        Err(VerifyError::SidecarFieldMismatch("bootfs_root_blake3"))
    );
    let mut oversized = verified.sidecar;
    oversized.build_id = "a".repeat(65536);
    assert!(matches!(
        oversized.encode(),
        Err(VerifyError::BuildError(_))
    ));
}

fn check_ab_boot_trial_and_rollback(arch: Arch) {
    use fos_boot::cold::{
        Authority, BootMode, QEMU_AB_DEV_SELECTOR_BYTES, QEMU_AB_SELECTOR_BYTES, QemuSelection,
        VerifiedSlotSummary, dev_certificate_message,
    };
    use fos_boot::nucleus::{SealedProgram, boot_volumes_with_slot};
    use fos_nucleus_region::block_ring::{BlockBackend, SimDisk};

    let isa = match arch {
        Arch::X86_64 => Architecture::X86_64,
        Arch::Aarch64 => Architecture::Aarch64,
    };
    let other_isa = match arch {
        Arch::X86_64 => Architecture::Aarch64,
        Arch::Aarch64 => Architecture::X86_64,
    };
    let encode_raw03 = |disk: &[u8],
                        journal: &ColdUpdateJournal,
                        committed_env: [u8; 32],
                        candidate_env: [u8; 32],
                        layout: [u8; 32]| {
        let total_sectors = (disk.len() / 512) as u64;
        let mut map = total_sectors.to_le_bytes().to_vec();
        for entry in disk[1024..].as_chunks::<128>().0.iter().take(10) {
            map.extend_from_slice(&entry[..48]);
        }
        let mut wire = Vec::with_capacity(QEMU_AB_SELECTOR_BYTES);
        wire.extend_from_slice(b"FOSRAW03");
        wire.extend_from_slice(&journal.generation.to_le_bytes());
        wire.extend_from_slice(&journal.anti_rollback_floor.to_le_bytes());
        wire.extend_from_slice(&journal.sector_digest(&TEST_JOURNAL_KEY));
        wire.extend_from_slice(&committed_env);
        wire.extend_from_slice(&candidate_env);
        wire.extend_from_slice(&layout);
        wire.extend_from_slice(&sha256(&map));
        assert_eq!(wire.len(), QEMU_AB_SELECTOR_BYTES);
        wire
    };
    let grant_raw03 = |base: &[u8], signer: &[u8; 32], target: Architecture, key: [u8; 32]| {
        let mut wire = Vec::with_capacity(QEMU_AB_DEV_SELECTOR_BYTES);
        wire.extend_from_slice(base);
        wire.extend_from_slice(&key);
        wire.extend_from_slice(&sign(signer, &dev_certificate_message(target, &key)));
        assert_eq!(wire.len(), QEMU_AB_DEV_SELECTOR_BYTES);
        wire
    };

    // 1. Build SLOT-A (v0.1.0) and stage distinct SLOT-B (v0.2.0) with UpdateEngine + Installation.
    let mut spec_a = sample_spec(arch, 0x7a);
    spec_a.format_table_sha256 = sha256(&FormatTable::v1().encode());
    let (img_a, manifest_a, payload_a) = build_update(&spec_a, FormatTable::v1(), None).unwrap();
    let mut owner = UpdateEngine::bootstrap(
        "ab-sim",
        img_a.public_key,
        public_key_from_seed(&[0x44; 32]),
        TEST_JOURNAL_KEY,
        [0x55; 32],
        manifest_a,
        payload_a,
    )
    .unwrap();
    let mut disk_bytes = img_a.image_bytes.clone();
    let mut installed = Installation::from_fresh(
        &disk_bytes,
        arch,
        img_a.layout_identity,
        img_a.envelope_sha256,
        &owner,
    )
    .unwrap();

    let mut spec_b = spec_a.clone();
    spec_b.version = "0.2.0-ab-trial".to_string();
    spec_b.build_id = format!("rel01-{}-ab-v2", arch.as_str());
    spec_b.slot_generation = 2;
    spec_b.rollback_counter = 3;
    spec_b.constellation_lock_sha256 = sha256(b"constellation.lock:ab-v2");
    let (img_b, manifest_b, payload_b) = build_update(&spec_b, FormatTable::v1(), None).unwrap();
    let index = SignedChannelIndex::create_signed("stable", &manifest_b, 10, 20, &TEST_SEED);
    owner
        .stage_inactive_slot(&index, manifest_b, &payload_b, 15, 3, None)
        .unwrap();
    assert_eq!(
        installed
            .write_staged_slot(
                &mut disk_bytes,
                &owner,
                &img_b.image_bytes,
                img_b.envelope_sha256
            )
            .unwrap(),
        SlotId::SlotB
    );
    owner
        .arm_trial(77, 2, Default::default(), None, 15)
        .unwrap();
    let gpt = validate_gpt_image(&disk_bytes).unwrap();
    let cold_part = gpt.partition("COLD-JOURNAL").unwrap();
    let cold_range = cold_part.byte_offset()..cold_part.byte_offset() + cold_part.byte_len();
    disk_bytes[cold_range.clone()].copy_from_slice(&owner.cold_partition);

    let decode_active_journal = |raw_disk: &[u8], expected_gen: u64| {
        let part = &raw_disk[cold_range.clone()];
        let off = if expected_gen.is_multiple_of(2) {
            0
        } else {
            8192
        };
        let j =
            ColdUpdateJournal::decode_segment(&part[off..off + 512], &TEST_JOURNAL_KEY).unwrap();
        assert_eq!(j.generation, expected_gen);
        j
    };

    // 2. Multi-boot trial debit cycle (boots 1..=3 debit 3->2->1->0, boot 4 auto-rolls back to SLOT-A).
    let mut budget = AllocBudget::unlimited();
    let mut sim = SimDisk::<512>::try_new(gpt.total_sectors, &mut budget).unwrap();
    sim.write_blocks(0, disk_bytes.as_chunks::<512>().0)
        .unwrap();
    let mut observed = vec![0u8; disk_bytes.len()];
    let mut cur_journal = decode_active_journal(&disk_bytes, 2);
    assert_eq!(cur_journal.state, JournalState::Trial);
    assert_eq!(cur_journal.remaining_attempts, 3);

    for (boot_num, expected_rem) in [(1u64, 2u8), (2, 1), (3, 0)] {
        let expected_gen = 2 + boot_num;
        let wire = encode_raw03(
            &disk_bytes,
            &cur_journal,
            img_a.envelope_sha256,
            img_b.envelope_sha256,
            img_a.layout_identity,
        );
        let sel = QemuSelection::parse(&wire, isa).unwrap();
        assert!(sel.is_ab());
        assert_eq!(sel.authority(), Authority::Validate);
        let (_, _, init, summary) =
            boot_volumes_with_slot(&mut sim, None, Some(&sel), &mut budget, |_| Ok(())).unwrap();
        assert_eq!(init, None);
        assert_eq!(
            summary,
            Some(VerifiedSlotSummary {
                slot: 2,
                generation: expected_gen,
                mode: BootMode::Trial {
                    trial_id: 77,
                    remaining_attempts: expected_rem,
                },
                ab_mode: true,
            })
        );
        sim.read_blocks(0, observed.as_chunks_mut::<512>().0)
            .unwrap();
        let persisted = decode_active_journal(&observed, expected_gen);
        // Verify bit-for-bit interop with fos-image's own ColdUpdateJournal::debit_attempt_before_launch!
        let mut reference = cur_journal.clone();
        assert_eq!(
            reference.debit_attempt_before_launch().unwrap(),
            DebitOutcome::LaunchTrial {
                slot: SlotId::SlotB,
                trial_id: 77,
                remaining_attempts: expected_rem,
            }
        );
        assert_eq!(persisted, reference);
        cur_journal = persisted;
    }

    // Boot 4 (remaining_attempts == 0): must automatically roll back to SLOT-A and exclude trial 77!
    let wire_exhausted = encode_raw03(
        &disk_bytes,
        &cur_journal,
        img_a.envelope_sha256,
        img_b.envelope_sha256,
        img_a.layout_identity,
    );
    let sel_exhausted = QemuSelection::parse(&wire_exhausted, isa).unwrap();
    let (_, _, _, summary) = boot_volumes_with_slot(
        &mut sim,
        None,
        Some(&sel_exhausted),
        &mut budget,
        |_| Ok(()),
    )
    .unwrap();
    assert_eq!(
        summary,
        Some(VerifiedSlotSummary {
            slot: 1,
            generation: 6,
            mode: BootMode::RolledBack {
                excluded_trial_id: 77,
                reason: "trial_exhausted",
            },
            ab_mode: true,
        })
    );
    sim.read_blocks(0, observed.as_chunks_mut::<512>().0)
        .unwrap();
    let rolled = decode_active_journal(&observed, 6);
    assert_eq!(rolled.state, JournalState::Idle);
    assert_eq!(rolled.committed_slot, SlotId::SlotA);
    assert_eq!(rolled.excluded_trial_id, 77);
    assert_eq!(rolled.excluded_digest, img_b.payload_sha256);
    assert_eq!(rolled.remaining_attempts, 0);
    assert!(!rolled.outstanding_boot);

    // Boot 5 (Idle on SLOT-A after rollback): boots SLOT-A committed without writing COLD-JOURNAL.
    let before_idle = observed[cold_range.clone()].to_vec();
    let wire_idle = encode_raw03(
        &disk_bytes,
        &rolled,
        img_a.envelope_sha256,
        [0u8; 32],
        img_a.layout_identity,
    );
    let sel_idle = QemuSelection::parse(&wire_idle, isa).unwrap();
    let (_, data_res, _, summary) =
        boot_volumes_with_slot(&mut sim, None, Some(&sel_idle), &mut budget, |_| {
            Err("stop_before_data_write")
        })
        .unwrap();
    assert_eq!(data_res, Err("stop_before_data_write"));
    assert_eq!(
        summary,
        Some(VerifiedSlotSummary {
            slot: 1,
            generation: 6,
            mode: BootMode::Committed,
            ab_mode: true,
        })
    );
    sim.read_blocks(0, observed.as_chunks_mut::<512>().0)
        .unwrap();
    assert_eq!(observed[cold_range.clone()], before_idle);

    // 3. Corrupt SLOT-B during an active Trial (rem=3): immediate rollback to SLOT-A!
    let mut corrupt_disk = disk_bytes.clone();
    let slot_b_off = gpt.partition("SLOT-B").unwrap().byte_offset();
    corrupt_disk[slot_b_off + DEFAULT_PAYLOAD_OFFSET as usize] ^= 0x01;
    sim.write_blocks(0, corrupt_disk.as_chunks::<512>().0)
        .unwrap();
    let armed_journal = decode_active_journal(&disk_bytes, 2);
    let wire_armed = encode_raw03(
        &disk_bytes,
        &armed_journal,
        img_a.envelope_sha256,
        img_b.envelope_sha256,
        img_a.layout_identity,
    );
    let sel_armed = QemuSelection::parse(&wire_armed, isa).unwrap();
    let (_, _, _, summary) =
        boot_volumes_with_slot(&mut sim, None, Some(&sel_armed), &mut budget, |_| Ok(())).unwrap();
    assert_eq!(
        summary,
        Some(VerifiedSlotSummary {
            slot: 1,
            generation: 3,
            mode: BootMode::RolledBack {
                excluded_trial_id: 77,
                reason: "candidate_invalid",
            },
            ab_mode: true,
        })
    );
    sim.read_blocks(0, observed.as_chunks_mut::<512>().0)
        .unwrap();
    let rolled_corrupt = decode_active_journal(&observed, 3);
    assert_eq!(rolled_corrupt.state, JournalState::Idle);
    assert_eq!(rolled_corrupt.committed_slot, SlotId::SlotA);
    assert_eq!(rolled_corrupt.excluded_trial_id, 77);

    // 4. Fail-closed negative controls (NEVER write COLD-JOURNAL on error!).
    // 4a. Both SLOT-B AND SLOT-A corrupt -> fail closed, no write admission.
    let slot_a_off = gpt.partition("SLOT-A").unwrap().byte_offset();
    let mut both_corrupt = corrupt_disk.clone();
    both_corrupt[slot_a_off + DEFAULT_PAYLOAD_OFFSET as usize] ^= 0x01;
    sim.write_blocks(0, both_corrupt.as_chunks::<512>().0)
        .unwrap();
    assert_eq!(
        boot_volumes_with_slot(&mut sim, None, Some(&sel_armed), &mut budget, |_| {
            panic!("corrupt fallback reached write admission")
        })
        .unwrap_err(),
        "raw_digest"
    );
    // 4b. Missing candidate_envelope on Trial -> raw_selection before any write.
    sim.write_blocks(0, disk_bytes.as_chunks::<512>().0)
        .unwrap();
    let wire_no_cand = encode_raw03(
        &disk_bytes,
        &armed_journal,
        img_a.envelope_sha256,
        [0u8; 32],
        img_a.layout_identity,
    );
    let sel_no_cand = QemuSelection::parse(&wire_no_cand, isa).unwrap();
    assert_eq!(
        boot_volumes_with_slot(&mut sim, None, Some(&sel_no_cand), &mut budget, |_| {
            panic!("missing candidate envelope reached write admission")
        })
        .unwrap_err(),
        "raw_selection"
    );
    // 4c. Write refused on Trial -> fails closed with raw_journal_write, journal untouched!
    assert_eq!(
        boot_volumes_with_slot(&mut sim, None, Some(&sel_armed), &mut budget, |_| {
            Err("ro_disk")
        })
        .unwrap_err(),
        "raw_journal_write"
    );
    sim.read_blocks(0, observed.as_chunks_mut::<512>().0)
        .unwrap();
    assert_eq!(observed[cold_range.clone()], disk_bytes[cold_range.clone()]);
    // 4d. Floor above journal floor -> raw_selection.
    let mut high_floor = wire_armed.clone();
    high_floor[16..24].copy_from_slice(&99u64.to_le_bytes());
    let sel_high_floor = QemuSelection::parse(&high_floor, isa).unwrap();
    assert_eq!(
        boot_volumes_with_slot(&mut sim, None, Some(&sel_high_floor), &mut budget, |_| {
            panic!("stale floor reached write admission")
        })
        .unwrap_err(),
        "raw_selection"
    );
    // 4e. Tampered journal MAC -> raw_mac.
    let mut bad_mac_disk = disk_bytes.clone();
    bad_mac_disk[cold_part.byte_offset() + 480] ^= 0x01;
    sim.write_blocks(0, bad_mac_disk.as_chunks::<512>().0)
        .unwrap();
    assert_eq!(
        boot_volumes_with_slot(&mut sim, None, Some(&sel_armed), &mut budget, |_| {
            panic!("tampered MAC reached write admission")
        })
        .unwrap_err(),
        "raw_mac"
    );

    // 5. Committed SLOT-B boot (Idle on SlotB after healthy credits) -> boots slot=2, zero writes!
    let mut committed_b_journal = armed_journal.clone();
    let mut committed_b_disk = disk_bytes.clone();
    for _ in 0..2 {
        committed_b_journal.debit_attempt_before_launch().unwrap();
        committed_b_journal
            .write_to_partition(&mut committed_b_disk[cold_range.clone()], &TEST_JOURNAL_KEY)
            .unwrap();
        committed_b_journal
            .credit_healthy_boot(77, img_b.payload_sha256)
            .unwrap();
        committed_b_journal
            .write_to_partition(&mut committed_b_disk[cold_range.clone()], &TEST_JOURNAL_KEY)
            .unwrap();
    }
    assert_eq!(committed_b_journal.state, JournalState::Idle);
    assert_eq!(committed_b_journal.committed_slot, SlotId::SlotB);
    assert_eq!(committed_b_journal.anti_rollback_floor, 2);
    sim.write_blocks(0, committed_b_disk.as_chunks::<512>().0)
        .unwrap();
    let wire_b_committed = encode_raw03(
        &committed_b_disk,
        &committed_b_journal,
        img_b.envelope_sha256,
        [0u8; 32],
        img_a.layout_identity,
    );
    let sel_b_committed = QemuSelection::parse(&wire_b_committed, isa).unwrap();
    let (_, data_res, _, summary) =
        boot_volumes_with_slot(&mut sim, None, Some(&sel_b_committed), &mut budget, |_| {
            Err("no_write_needed")
        })
        .unwrap();
    assert_eq!(data_res, Err("no_write_needed"));
    assert_eq!(
        summary,
        Some(VerifiedSlotSummary {
            slot: 2,
            generation: committed_b_journal.generation,
            mode: BootMode::Committed,
            ab_mode: true,
        })
    );

    // 6. FOSRAW03 Execute authority: distinct /sbin/init on SLOT-A vs SLOT-B!
    let root_seed = [0x61; 32];
    let root_pub = public_key_from_seed(&root_seed);
    let release_seed = [0x62; 32];
    let release_pub = public_key_from_seed(&release_seed);
    let init_a = build_unexecuted_slot_placeholder_elf64(arch, "init-slot-a");
    let init_b = build_unexecuted_slot_placeholder_elf64(arch, "init-slot-b");
    assert_ne!(init_a, init_b);

    let mut ex_spec_a = sample_spec(arch, 0x7b);
    ex_spec_a.signing_seed = release_seed;
    ex_spec_a.init_elf = Some(init_a.clone());
    let ex_a = build_guest_image(&ex_spec_a).unwrap();
    let mut ex_spec_b = ex_spec_a.clone();
    ex_spec_b.version = "0.2.0-exec".to_string();
    ex_spec_b.slot_generation = 2;
    ex_spec_b.rollback_counter = 3;
    ex_spec_b.constellation_lock_sha256 = sha256(b"constellation.lock:exec-v2");
    ex_spec_b.init_elf = Some(init_b.clone());
    let ex_b = build_guest_image(&ex_spec_b).unwrap();

    let mut ex_disk = ex_a.image_bytes.clone();
    let ex_gpt = validate_gpt_image(&ex_disk).unwrap();
    let src_sa = validate_gpt_image(&ex_b.image_bytes)
        .unwrap()
        .partition("SLOT-A")
        .unwrap()
        .clone();
    let dst_sb = ex_gpt.partition("SLOT-B").unwrap().clone();
    ex_disk[dst_sb.byte_offset()..dst_sb.byte_offset() + dst_sb.byte_len()].copy_from_slice(
        &ex_b.image_bytes[src_sa.byte_offset()..src_sa.byte_offset() + src_sa.byte_len()],
    );
    let ex_cold = ex_gpt.partition("COLD-JOURNAL").unwrap();
    let ex_cold_range = ex_cold.byte_offset()..ex_cold.byte_offset() + ex_cold.byte_len();
    let mut ex_journal = ColdUpdateJournal::new_idle(SlotId::SlotA, ex_a.payload_sha256, 2);
    ex_journal
        .arm_trial(88, SlotId::SlotB, ex_b.payload_sha256, 3, 1)
        .unwrap();
    ex_journal
        .write_to_partition(&mut ex_disk[ex_cold_range.clone()], &TEST_JOURNAL_KEY)
        .unwrap();

    let base_ex_wire = encode_raw03(
        &ex_disk,
        &ex_journal,
        ex_a.envelope_sha256,
        ex_b.envelope_sha256,
        ex_a.layout_identity,
    );
    // Negative authority controls on FOSRAW03 Execute grant.
    assert_eq!(
        QemuSelection::parse_with_root(
            &grant_raw03(&base_ex_wire, &root_seed, other_isa, release_pub),
            isa,
            Some(root_pub),
        )
        .err(),
        Some("reason=raw_authority")
    );
    assert_eq!(
        QemuSelection::parse_with_root(
            &grant_raw03(
                &base_ex_wire,
                &root_seed,
                isa,
                public_key_from_seed(&TEST_SEED)
            ),
            isa,
            Some(root_pub),
        )
        .err(),
        Some("reason=raw_authority")
    );
    assert_eq!(
        QemuSelection::parse_with_root(
            &grant_raw03(&base_ex_wire, &root_seed, isa, release_pub),
            isa,
            None,
        )
        .err(),
        Some("reason=raw_authority")
    );
    let granted_ex_sel = QemuSelection::parse_with_root(
        &grant_raw03(&base_ex_wire, &root_seed, isa, release_pub),
        isa,
        Some(root_pub),
    )
    .unwrap();
    assert_eq!(granted_ex_sel.authority(), Authority::Execute);

    // Valid Trial -> extracts SLOT-B's /sbin/init!
    sim.write_blocks(0, ex_disk.as_chunks::<512>().0).unwrap();
    let (_, _, init, summary) =
        boot_volumes_with_slot(&mut sim, None, Some(&granted_ex_sel), &mut budget, |_| {
            Ok(())
        })
        .unwrap();
    assert_eq!(init, Some(SealedProgram::Init(init_b)));
    assert_eq!(summary.unwrap().slot, 2);

    // Execute may commit the ordinary release. Only a separate R3 decision can
    // retire the fallback. Compare the entire authenticated record to STA.08.
    sim.read_blocks(0, observed.as_chunks_mut::<512>().0)
        .unwrap();
    let journal = &observed[ex_cold_range.clone()];
    let mut expected = ex_journal.clone();
    expected.debit_attempt_before_launch().unwrap();
    let debit = expected.sector_digest(&TEST_JOURNAL_KEY);
    assert_eq!(sha256(&journal[8192..8704]), debit);
    let credit = granted_ex_sel.credit_trial_boot(journal, debit).unwrap();
    assert!(credit.committed);
    assert_eq!(credit.slot, 2);
    assert_eq!(credit.generation, 4);
    assert_eq!(
        u64::from_le_bytes(credit.update.sector[16..24].try_into().unwrap()),
        2
    );
    let mut foreign = expected.clone();
    foreign.trial_id += 1;
    let mut changed = journal.to_vec();
    foreign
        .write_to_partition(&mut changed, &TEST_JOURNAL_KEY)
        .unwrap();
    // An authentic debit for the wrong trial cannot be substituted, even if
    // both the presented digest and the generation match the foreign debit.
    for digest in [debit, foreign.sector_digest(&TEST_JOURNAL_KEY)] {
        assert_eq!(
            granted_ex_sel.credit_trial_boot(&changed, digest),
            Err("trial_debit")
        );
    }
    assert_eq!(
        granted_ex_sel.credit_trial_boot(journal, [0; 32]),
        Err("trial_debit")
    );
    assert_eq!(
        QemuSelection::parse(&base_ex_wire, isa)
            .unwrap()
            .credit_trial_boot(journal, debit),
        Err("not_trial")
    );
    changed[8192 + 511] ^= 1;
    assert!(granted_ex_sel.credit_trial_boot(&changed, debit).is_err());
    assert!(
        expected
            .credit_healthy_boot(88, ex_b.payload_sha256)
            .unwrap()
    );
    assert_eq!(
        credit.update.sector,
        expected.encode_segment(&TEST_JOURNAL_KEY)
    );
    let mut spent = journal.to_vec();
    expected
        .write_to_partition(&mut spent, &TEST_JOURNAL_KEY)
        .unwrap();
    assert!(granted_ex_sel.credit_trial_boot(&spent, debit).is_err());

    // Reselect after every credit, including the final allowed boot. Intermediate
    // credits retain A, and the final one changes only the committed slot.
    for k in [2, 3] {
        let mut state = ex_journal.clone();
        state.required_healthy_boots = k;
        let mut records = ex_disk[ex_cold_range.clone()].to_vec();
        for n in 1..=k {
            state
                .write_to_partition(&mut records, &TEST_JOURNAL_KEY)
                .unwrap();
            let wire = encode_raw03(
                &ex_disk,
                &state,
                ex_a.envelope_sha256,
                ex_b.envelope_sha256,
                ex_a.layout_identity,
            );
            let selection = QemuSelection::parse_with_root(
                &grant_raw03(&wire, &root_seed, isa, release_pub),
                isa,
                Some(root_pub),
            )
            .unwrap();
            state.debit_attempt_before_launch().unwrap();
            state
                .write_to_partition(&mut records, &TEST_JOURNAL_KEY)
                .unwrap();
            let actual = selection
                .credit_trial_boot(&records, state.sector_digest(&TEST_JOURNAL_KEY))
                .unwrap();
            assert_eq!(actual.committed, n == k);
            assert_eq!((actual.healthy_credits, actual.required_boots), (n, k));
            assert_eq!(
                state.credit_healthy_boot(88, ex_b.payload_sha256),
                Ok(n == k)
            );
            assert_eq!(state.anti_rollback_floor, 2);
            assert_eq!(
                state.committed_slot,
                if n == k { SlotId::SlotB } else { SlotId::SlotA }
            );
            assert_eq!(
                actual.update.sector,
                state.encode_segment(&TEST_JOURNAL_KEY)
            );
        }
    }

    // A signed security trial has no R3 transition on FOSRAW03. Also reject an
    // authentic ordinary release whose counter is above the exact armed value.
    ex_spec_b.security_release = true;
    let security = build_guest_image(&ex_spec_b).unwrap();
    for (candidate, counter) in [(&security, 3), (&ex_b, 2)] {
        let mut disk = ex_disk.clone();
        disk[dst_sb.byte_offset()..dst_sb.byte_offset() + dst_sb.byte_len()].copy_from_slice(
            &candidate.image_bytes[src_sa.byte_offset()..src_sa.byte_offset() + src_sa.byte_len()],
        );
        let mut armed = ex_journal.clone();
        armed.candidate_rollback = counter;
        armed.candidate_digest = candidate.payload_sha256;
        armed
            .write_to_partition(&mut disk[ex_cold_range.clone()], &TEST_JOURNAL_KEY)
            .unwrap();
        let wire = encode_raw03(
            &disk,
            &armed,
            ex_a.envelope_sha256,
            candidate.envelope_sha256,
            ex_a.layout_identity,
        );
        let selection = QemuSelection::parse_with_root(
            &grant_raw03(&wire, &root_seed, isa, release_pub),
            isa,
            Some(root_pub),
        )
        .unwrap();
        sim.write_blocks(0, disk.as_chunks::<512>().0).unwrap();
        let (_, _, init, summary) =
            boot_volumes_with_slot(&mut sim, None, Some(&selection), &mut budget, |_| Ok(()))
                .unwrap();
        assert_eq!(init, Some(SealedProgram::Init(init_a.clone())));
        assert_eq!(
            summary.unwrap().mode,
            BootMode::RolledBack {
                excluded_trial_id: 88,
                reason: "candidate_invalid",
            }
        );
        sim.read_blocks(0, observed.as_chunks_mut::<512>().0)
            .unwrap();
        let fallback = decode_active_journal(&observed, 3);
        assert_eq!(fallback.committed_slot, SlotId::SlotA);
        assert_eq!(fallback.anti_rollback_floor, 2);
        assert!(!fallback.outstanding_boot);
    }

    // Corrupt SLOT-B -> rolls back and extracts SLOT-A's distinct /sbin/init!
    ex_disk[dst_sb.byte_offset() + DEFAULT_PAYLOAD_OFFSET as usize] ^= 0x01;
    sim.write_blocks(0, ex_disk.as_chunks::<512>().0).unwrap();
    let (_, _, init, summary) =
        boot_volumes_with_slot(&mut sim, None, Some(&granted_ex_sel), &mut budget, |_| {
            Ok(())
        })
        .unwrap();
    assert_eq!(init, Some(SealedProgram::Init(init_a)));
    assert_eq!(
        summary,
        Some(VerifiedSlotSummary {
            slot: 1,
            generation: 3,
            mode: BootMode::RolledBack {
                excluded_trial_id: 88,
                reason: "candidate_invalid",
            },
            ab_mode: true,
        })
    );
}

#[test]
fn fos_m521_candidate_verification_layout_mismatch_and_boot_journal_trials() {
    for arch in [Arch::X86_64, Arch::Aarch64] {
        check_installed_recovery(arch, None);
        check_ab_boot_trial_and_rollback(arch);
    }
    check_trial_history();
    check_debit_recovery();
    check_recovered_health();
    check_selected_slot_binding();
    check_generation_limit();
    check_cold_cuts();
    let pk = public_key_from_seed(&TEST_SEED);
    let img_a = build_guest_image(&sample_spec(Arch::X86_64, 0x10)).unwrap();
    let img_b = build_guest_image(&sample_spec(Arch::X86_64, 0x20)).unwrap();
    assert_ne!(img_a.layout_identity, img_b.layout_identity);

    // Negative control 1 (fos-m521): signed candidate A verified against layout identity B -> LayoutIdentityMismatch!
    assert_eq!(
        verify_candidate_image(
            &img_a.image_bytes,
            Arch::X86_64,
            Some(img_b.layout_identity),
            &[pk],
            1,
            &TEST_JOURNAL_KEY,
        ),
        Err(VerifyError::LayoutIdentityMismatch {
            expected: img_b.layout_identity,
            observed: img_a.layout_identity,
        })
    );

    // Negative control 2: transplant SLOT-A from image A into image B (different GPT layout) -> EnvelopeLayoutMismatch!
    let gpt_a = validate_gpt_image(&img_a.image_bytes).unwrap();
    let gpt_b = validate_gpt_image(&img_b.image_bytes).unwrap();
    let sa = gpt_a.partition("SLOT-A").unwrap();
    let sb = gpt_b.partition("SLOT-A").unwrap();
    let mut transplanted = img_b.image_bytes.clone();
    transplanted[sb.byte_offset()..sb.byte_offset() + sb.byte_len()]
        .copy_from_slice(&img_a.image_bytes[sa.byte_offset()..sa.byte_offset() + sa.byte_len()]);
    assert_eq!(
        verify_candidate_image(
            &transplanted,
            Arch::X86_64,
            Some(img_b.layout_identity),
            &[pk],
            1,
            &TEST_JOURNAL_KEY,
        ),
        Err(VerifyError::EnvelopeLayoutMismatch {
            envelope: img_a.layout_identity,
            gpt: img_b.layout_identity,
        })
    );

    // Cold Update Journal (§21.3 / OQ-38 / FOS-INV-26):
    let mut jpart = vec![0u8; 16384];
    let mut j = ColdUpdateJournal::new_idle(SlotId::SlotA, img_a.payload_sha256, 2);
    j.write_to_partition(&mut jpart, &TEST_JOURNAL_KEY).unwrap();

    // Reject k outside 1..=3, overwriting committed slot, and rollback below floor BEFORE arming!
    assert_eq!(
        j.arm_trial(1, SlotId::SlotB, img_b.payload_sha256, 3, 0),
        Err(JournalError::InvalidRequiredBoots(0))
    );
    assert_eq!(
        j.arm_trial(1, SlotId::SlotB, img_b.payload_sha256, 3, 4),
        Err(JournalError::InvalidRequiredBoots(4))
    );
    assert_eq!(
        j.arm_trial(1, SlotId::SlotA, img_b.payload_sha256, 3, 1),
        Err(JournalError::CannotOverwriteCommittedSlot(SlotId::SlotA))
    );
    assert_eq!(
        j.arm_trial(1, SlotId::SlotB, img_b.payload_sha256, 1, 1),
        Err(JournalError::RollbackBelowFloor {
            candidate: 1,
            floor: 2
        })
    );

    // Arm valid trial requiring k=2 healthy boots across 3 total attempts.
    j.arm_trial(7, SlotId::SlotB, img_b.payload_sha256, 3, 2)
        .unwrap();
    j.write_to_partition(&mut jpart, &TEST_JOURNAL_KEY).unwrap();

    // Attempt 1 debited BEFORE launch -> remaining=2, healthy_credits=0; credit boot 1 -> NOT committed yet!
    assert_eq!(
        j.debit_attempt_before_launch().unwrap(),
        DebitOutcome::LaunchTrial {
            slot: SlotId::SlotB,
            trial_id: 7,
            remaining_attempts: 2
        }
    );
    let seg_after_d1 = j.write_to_partition(&mut jpart, &TEST_JOURNAL_KEY).unwrap();
    // Corrupt older segment: recovery MUST preserve remaining_attempts == 2 (never restore spent attempt!).
    let older_off = if seg_after_d1 == 0 { 8192 } else { 0 };
    jpart[older_off + 10] ^= 0xff;
    let rec = ColdUpdateJournal::recover_selected_from_partition(
        &jpart,
        &TEST_JOURNAL_KEY,
        j.generation,
        j.sector_digest(&TEST_JOURNAL_KEY),
        2,
    )
    .unwrap();
    assert!(rec.degraded_single_segment);
    assert_eq!(rec.journal.remaining_attempts, 2);
    assert!(rec.journal.outstanding_boot);

    // Credit 1st healthy boot -> not committed yet (needs k=2)!
    assert!(!j.credit_healthy_boot(7, img_b.payload_sha256).unwrap());
    assert_eq!(j.state, JournalState::Trial);
    assert_eq!(j.committed_slot, SlotId::SlotA);
    j.write_to_partition(&mut jpart, &TEST_JOURNAL_KEY).unwrap();

    // Attempt 2 crashes (no credit), Attempt 3 crashes (no credit) -> Attempt 4 falls back & excludes failed trial!
    assert_eq!(
        j.debit_attempt_before_launch().unwrap(),
        DebitOutcome::LaunchTrial {
            slot: SlotId::SlotB,
            trial_id: 7,
            remaining_attempts: 1
        }
    );
    assert_eq!(
        j.debit_attempt_before_launch().unwrap(),
        DebitOutcome::LaunchTrial {
            slot: SlotId::SlotB,
            trial_id: 7,
            remaining_attempts: 0
        }
    );
    assert_eq!(
        j.debit_attempt_before_launch().unwrap(),
        DebitOutcome::FellBackToCommitted {
            slot: SlotId::SlotA,
            excluded_trial_id: 7
        }
    );
    assert_eq!(j.state, JournalState::Idle);
    assert_eq!(j.committed_slot, SlotId::SlotA);
    // Re-arming the failed excluded digest MUST be refused!
    assert_eq!(
        j.arm_trial(8, SlotId::SlotB, img_b.payload_sha256, 3, 1),
        Err(JournalError::ExcludedFailedTrial(7))
    );
    let rolled_back = j.clone();
    assert_eq!(
        j.arm_trial(7, SlotId::SlotB, sha256(b"fresh bytes"), 4, 1),
        Err(JournalError::ExcludedFailedTrial(7))
    );
    assert_eq!(j, rolled_back);

    // A healthy release with counter 4 can commit without retiring the fallback.
    let c_digest = sha256(b"candidate-c-healthy");
    j.arm_trial(9, SlotId::SlotB, c_digest, 4, 1).unwrap();
    j.write_to_partition(&mut jpart, &TEST_JOURNAL_KEY).unwrap();
    assert!(matches!(
        j.debit_attempt_before_launch().unwrap(),
        DebitOutcome::LaunchTrial {
            slot: SlotId::SlotB,
            trial_id: 9,
            remaining_attempts: 2
        }
    ));
    assert!(j.credit_healthy_boot(9, c_digest).unwrap());
    assert_eq!(j.committed_slot, SlotId::SlotB);
    assert_eq!(j.anti_rollback_floor, 2);
    j.write_to_partition(&mut jpart, &TEST_JOURNAL_KEY).unwrap();
    assert_eq!(
        ColdUpdateJournal::recover_selected_from_partition(
            &jpart,
            &TEST_JOURNAL_KEY,
            j.generation,
            j.sector_digest(&TEST_JOURNAL_KEY),
            4,
        ),
        Err(JournalError::StaleFloorRejected {
            observed: 2,
            known_min: 4
        })
    );

    // Dual-segment corruption -> MUST refuse operational entry with RecoveryEnvironmentRequired!
    jpart[20] ^= 0xff;
    jpart[8192 + 20] ^= 0xff;
    assert_eq!(
        ColdUpdateJournal::recover_selected_from_partition(
            &jpart,
            &TEST_JOURNAL_KEY,
            j.generation,
            j.sector_digest(&TEST_JOURNAL_KEY),
            4,
        ),
        Err(JournalError::RecoveryEnvironmentRequired)
    );

    // decode_segment must accept exact 512-byte segments and reject trailing bytes.
    let exact_seg = j.encode_segment(&TEST_JOURNAL_KEY);
    assert_eq!(
        ColdUpdateJournal::decode_segment(&exact_seg, &TEST_JOURNAL_KEY),
        Ok(j)
    );
    let mut oversized_seg = exact_seg.to_vec();
    oversized_seg.push(0);
    assert!(matches!(
        ColdUpdateJournal::decode_segment(&oversized_seg, &TEST_JOURNAL_KEY),
        Err(JournalError::CorruptSegment(_))
    ));
}

fn armed_engine() -> UpdateEngine {
    let manifest = |payload: &[u8]| {
        SignedSlotManifest::create_signed(
            "v1",
            "trial",
            payload,
            7,
            false,
            FormatTable::v1(),
            &TEST_SEED,
        )
    };
    let mut engine = UpdateEngine::bootstrap(
        "lab",
        public_key_from_seed(&TEST_SEED),
        public_key_from_seed(&[7; 32]),
        TEST_JOURNAL_KEY,
        [8; 32],
        manifest(b"A"),
        b"A".to_vec(),
    )
    .unwrap();
    let candidate = manifest(b"B");
    let index = SignedChannelIndex::create_signed("lab", &candidate, 10, 20, &TEST_SEED);
    engine
        .stage_inactive_slot(&index, candidate, b"B", 15, 1, None)
        .unwrap();
    engine
        .arm_trial(42, 2, Default::default(), None, 15)
        .unwrap();
    engine
}

fn check_trial_history() {
    let mut trial = armed_engine().recover_cold().unwrap();
    // Generate the reachable counter tuples by playing every possible
    // three-boot outcome, independent of either reader's bounds checks.
    for threshold in 1..=3 {
        let mut reachable = std::collections::BTreeSet::from([(3, 0, false)]);
        for outcomes in 0..8 {
            let mut credited = 0;
            for attempt in 0..3 {
                let left = 2 - attempt;
                reachable.insert((left, credited, true));
                if outcomes & (1 << attempt) != 0 {
                    credited += 1;
                    if credited == threshold {
                        break;
                    }
                    reachable.insert((left, credited, false));
                }
            }
        }
        trial.required_healthy_boots = threshold;
        for generation in [10, 11] {
            trial.generation = generation;
            for left in [0, 1, 2, 3, 4, u8::MAX] {
                for credits in [0, 1, 2, 3, u8::MAX] {
                    for outstanding in [false, true] {
                        trial.remaining_attempts = left;
                        trial.healthy_credits = credits;
                        trial.outstanding_boot = outstanding;
                        check_selected_history(
                            &trial,
                            reachable.contains(&(left, credits, outstanding)),
                        );
                    }
                }
            }
        }
    }

    let trial = armed_engine().recover_cold().unwrap();
    let mut changed = trial.clone();
    changed.previous_digest[0] ^= 1;
    check_selected_history(&changed, false);
    changed = trial.clone();
    changed.trial_id = 0;
    check_selected_history(&changed, false);
    changed = trial.clone();
    changed.excluded_trial_id = trial.trial_id;
    changed.excluded_digest = sha256(b"earlier failed trial");
    check_selected_history(&changed, false);
    changed.excluded_trial_id = 41;
    check_selected_history(&changed, true);
    changed.excluded_digest = trial.candidate_digest;
    check_selected_history(&changed, false);
    changed.excluded_trial_id = 0;
    check_selected_history(&changed, false);

    let idle = ColdUpdateJournal::new_idle(SlotId::SlotA, trial.committed_digest, 7);
    let mut changed = idle.clone();
    assert_eq!(
        changed.arm_trial(0, SlotId::SlotB, trial.candidate_digest, 7, 1),
        Err(JournalError::ZeroTrialId)
    );
    assert_eq!(changed, idle);
    for state in [JournalState::Idle, JournalState::Staged] {
        changed = idle.clone();
        changed.state = state;
        check_selected_history(&changed, true);
        changed.trial_id = trial.trial_id;
        check_selected_history(&changed, false);
        changed.trial_id = 0;
        changed.required_healthy_boots = 1;
        check_selected_history(&changed, false);
    }
}

fn check_selected_history(journal: &ColdUpdateJournal, valid: bool) {
    // Encode directly to model a faulty writer even if publication refuses.
    let raw = journal.encode_segment(&TEST_JOURNAL_KEY);
    let mut partition = [0u8; fos_boot::cold::PARTITION_MIN_BYTES];
    let offset = if journal.generation.is_multiple_of(2) {
        0
    } else {
        8192
    };
    partition[offset..offset + raw.len()].copy_from_slice(&raw);
    let host = ColdUpdateJournal::recover_selected_from_partition(
        &partition,
        &TEST_JOURNAL_KEY,
        journal.generation,
        sha256(&raw),
        7,
    );
    let loader = fos_boot::cold::recover(
        &partition,
        &TEST_JOURNAL_KEY,
        journal.generation,
        sha256(&raw),
        7,
    );
    assert_eq!(
        (host.is_ok(), loader.is_ok()),
        (valid, valid),
        "threshold={} remaining={} credits={} outstanding={}",
        journal.required_healthy_boots,
        journal.remaining_attempts,
        journal.healthy_credits,
        journal.outstanding_boot
    );
    if valid {
        assert_eq!(host.unwrap().journal, *journal);
        assert_eq!(loader.unwrap(), &raw);
    } else {
        assert_eq!(host, Err(JournalError::RecoveryEnvironmentRequired));
        assert_eq!(loader, Err("reason=journal_state"));
        let mut invalid = journal.clone();
        assert!(invalid.debit_attempt_before_launch().is_err());
        assert_eq!(invalid, *journal);
        assert!(
            invalid
                .credit_healthy_boot(journal.trial_id, journal.candidate_digest)
                .is_err()
        );
        assert_eq!(invalid, *journal);
        partition.fill(0x55);
        assert!(
            invalid
                .write_to_partition(&mut partition, &TEST_JOURNAL_KEY)
                .is_err()
        );
        assert!(partition.iter().all(|&b| b == 0x55));
    }
}

fn check_debit_recovery() {
    let mut engine = armed_engine();
    let interrupted = engine.next_boot_id;
    let result = engine.loader_select_and_boot(100, true).unwrap();
    let debit = engine.cold_selector();
    let phantom =
        WarmHealthDeclaration::create(&[8; 32], 42, interrupted, SlotId::SlotB, sha256(b"B"), 90);
    assert_eq!(
        engine.submit_health_declaration(phantom, None),
        Err(UpdateError::StaleOrForeignHealthDeclaration),
        "a cut before handoff must not earn health credit"
    );
    assert_eq!(engine.cold_selector(), debit);
    assert_eq!(engine.active_boot_id, None);
    assert_eq!(engine.next_boot_id, interrupted + 1);
    assert_eq!(engine.recover_cold().unwrap().healthy_credits, 0);
    assert_eq!(
        result,
        BootResult::InterruptedBeforeLaunch {
            slot: SlotId::SlotB,
            trial_id: 42,
            boot_id: interrupted,
            remaining_attempts: 2,
        }
    );
    // The older arm still authenticates. Damage the published debit, not the spare.
    engine.cold_partition[8192 + 511] ^= 1;
    let boots = engine.next_boot_id;
    let result = engine.loader_select_and_boot(200, false);
    assert!(
        matches!(result, Err(UpdateError::Journal(_))),
        "a torn debit restored a spent attempt: {result:?}"
    );
    assert_eq!(engine.next_boot_id, boots);
    assert_eq!(engine.cold_publications, 2);
}

fn check_recovered_health() {
    let mut engine = armed_engine();
    let BootResult::LaunchedTrial { boot_id, .. } =
        engine.loader_select_and_boot(100, false).unwrap()
    else {
        panic!("expected first trial launch");
    };
    let health = |boot, slot, tick| {
        WarmHealthDeclaration::create(&[8; 32], 42, boot, slot, sha256(b"B"), tick)
    };
    let valid = health(boot_id, SlotId::SlotB, 100);
    let foreign = health(boot_id, SlotId::SlotA, 100);
    assert_eq!(
        engine.submit_health_declaration(valid.clone(), None),
        Ok(HealthCreditOutcome::CreditedPendingMore {
            credits: 1,
            required: 2
        })
    );
    assert_eq!(
        engine.submit_health_declaration(foreign.clone(), None),
        Err(UpdateError::StaleOrForeignHealthDeclaration)
    );
    let mut bad_mac = valid.clone();
    bad_mac.mac[0] ^= 1;
    for (bad, error) in [
        (bad_mac, UpdateError::InvalidWarmMac),
        (
            foreign.clone(),
            UpdateError::StaleOrForeignHealthDeclaration,
        ),
        (
            health(boot_id, SlotId::SlotB, 101),
            UpdateError::HealthDeadlineMissed {
                declared_at: 101,
                deadline: 100,
            },
        ),
    ] {
        let mut recovery = engine.clone();
        recovery.pending_warm_health = Some(bad.clone());
        assert_eq!(recovery.watchdog_deadline_expired(), Err(error));
        assert_eq!(recovery.pending_warm_health, Some(bad));
        assert_eq!(recovery.cold_selector(), engine.cold_selector());
        assert_eq!(recovery.cold_partition, engine.cold_partition);
        assert_eq!(recovery.next_boot_id, engine.next_boot_id);
    }
    // Exhaustion must not burn the last evidence or publish another debit.
    let mut exhausted = engine.clone();
    exhausted.next_boot_id = u64::MAX;
    assert_eq!(
        exhausted.watchdog_deadline_expired(),
        Err(UpdateError::BootIdExhausted)
    );
    assert_eq!(exhausted.cold_selector(), engine.cold_selector());
    assert_eq!(exhausted.cold_partition, engine.cold_partition);
    assert_eq!(exhausted.pending_warm_health, Some(valid.clone()));

    let before = engine.cold_publications;
    let BootResult::LaunchedTrial {
        boot_id: second,
        remaining_attempts: 1,
        ..
    } = engine.watchdog_deadline_expired().unwrap()
    else {
        panic!("expected second trial launch");
    };
    assert!(second > boot_id);
    assert_eq!(engine.cold_publications, before + 1);
    assert_eq!(engine.recover_cold().unwrap().healthy_credits, 1);
    assert_eq!(
        engine.submit_health_declaration(valid, None),
        Ok(HealthCreditOutcome::DuplicateIgnored { boot_id })
    );
    assert_eq!(
        engine.submit_health_declaration(foreign, None),
        Err(UpdateError::StaleOrForeignHealthDeclaration)
    );
    assert_eq!(
        engine.submit_health_declaration(
            health(second, SlotId::SlotB, 180),
            Some(HealthCut::BeforeWitness)
        ),
        Ok(HealthCreditOutcome::Committed {
            slot: SlotId::SlotB,
            floor_pending: false
        })
    );
    let selected = engine.cold_selector();
    let mut conflict = engine.clone();
    conflict
        .append_witness_record(1, 1, "StateChange.TrialCommit", 43, second, sha256(b"B"))
        .unwrap();
    assert_eq!(
        conflict.loader_select_and_boot(300, false),
        Err(UpdateError::CommitWitnessMismatch)
    );
    assert_eq!(conflict.cold_selector(), selected);
    assert_eq!(conflict.next_boot_id, engine.next_boot_id);
    // Lost append acknowledgement. Finding the same record is sufficient.
    engine
        .append_witness_record(1, 1, "StateChange.TrialCommit", 42, second, sha256(b"B"))
        .unwrap();
    let count = engine.witness_records.len();
    let mut damaged = engine.clone();
    damaged.witness_records.last_mut().unwrap().record_hash[0] ^= 1;
    assert_eq!(
        damaged.loader_select_and_boot(300, false),
        Err(UpdateError::CommitWitnessMismatch)
    );
    assert_eq!(damaged.witness_records.len(), count);
    engine.loader_select_and_boot(300, false).unwrap();
    assert_eq!(engine.witness_records.len(), count);
    assert_eq!(engine.cold_selector(), selected);
}

fn check_selected_slot_binding() {
    let replace = |engine: &mut UpdateEngine, payload: &[u8], rollback| {
        let slot = engine.slot_b.as_mut().unwrap();
        slot.payload = payload.to_vec();
        slot.manifest = SignedSlotManifest::create_signed(
            "v2",
            "replacement",
            payload,
            rollback,
            false,
            FormatTable::v1(),
            &TEST_SEED,
        );
        assert!(slot.manifest.verify_signature(&engine.root_pubkey));
    };
    let unchanged = |engine: &UpdateEngine, before: &UpdateEngine| {
        assert_eq!(engine.cold_selector(), before.cold_selector());
        assert_eq!(engine.cold_partition, before.cold_partition);
        assert_eq!(engine.cold_publications, before.cold_publications);
        assert_eq!(engine.next_boot_id, before.next_boot_id);
        assert_eq!(engine.active_boot_id, before.active_boot_id);
        assert_eq!(engine.credited_boots, before.credited_boots);
        assert_eq!(engine.pending_warm_health, before.pending_warm_health);
    };
    let armed = armed_engine();
    for (payload, rollback) in [(b"C", 7), (b"B", 8)] {
        let mut engine = armed.clone();
        replace(&mut engine, payload, rollback);
        assert_eq!(
            engine.loader_select_and_boot(100, false),
            Err(UpdateError::SlotSelectionMismatch)
        );
        unchanged(&engine, &armed);
    }

    let mut first = armed;
    let BootResult::LaunchedTrial { boot_id, .. } =
        first.loader_select_and_boot(100, false).unwrap()
    else {
        panic!("expected trial boot");
    };
    let health =
        WarmHealthDeclaration::create(&[8; 32], 42, boot_id, SlotId::SlotB, sha256(b"B"), 90);
    let mut changed = first.clone();
    replace(&mut changed, b"C", 7);
    assert_eq!(
        changed.submit_health_declaration(health.clone(), None),
        Err(UpdateError::SlotSelectionMismatch)
    );
    unchanged(&changed, &first);
    first.submit_health_declaration(health, None).unwrap();
    let mut changed = first.clone();
    replace(&mut changed, b"C", 7);
    assert_eq!(
        changed.loader_select_and_boot(200, false),
        Err(UpdateError::SlotSelectionMismatch)
    );
    unchanged(&changed, &first);

    // A failed trial may only fall back to the committed bytes named by
    // the selected journal, even when other bytes have a valid signature.
    let mut exhausted = armed_engine();
    for _ in 0..3 {
        exhausted.loader_select_and_boot(100, true).unwrap();
    }
    let mut changed = exhausted.clone();
    let prior = changed.slot_a.as_mut().unwrap();
    prior.payload = b"C".to_vec();
    prior.manifest = SignedSlotManifest::create_signed(
        "v1",
        "replacement",
        b"C",
        7,
        false,
        FormatTable::v1(),
        &TEST_SEED,
    );
    assert_eq!(
        changed.loader_select_and_boot(200, false),
        Err(UpdateError::SlotSelectionMismatch)
    );
    unchanged(&changed, &exhausted);
}

fn check_generation_limit() {
    let mut engine = armed_engine();
    let mut trial = engine.recover_cold().unwrap();
    trial.generation = u64::MAX - 2;
    trial
        .write_to_partition(&mut engine.cold_partition, &TEST_JOURNAL_KEY)
        .unwrap();
    engine.cold_selector_generation = trial.generation;
    engine.cold_selector_digest = trial.sector_digest(&TEST_JOURNAL_KEY);
    let BootResult::LaunchedTrial { boot_id, .. } =
        engine.loader_select_and_boot(100, false).unwrap()
    else {
        panic!("expected trial boot");
    };
    let health =
        WarmHealthDeclaration::create(&[8; 32], 42, boot_id, SlotId::SlotB, sha256(b"B"), 90);
    engine.submit_health_declaration(health, None).unwrap();
    let BootResult::LaunchedTrial { boot_id: boot2, .. } =
        engine.loader_select_and_boot(200, false).unwrap()
    else {
        panic!("expected second trial boot");
    };
    let last = engine.recover_cold().unwrap();
    assert_eq!(
        (
            last.generation,
            last.healthy_credits,
            last.remaining_attempts
        ),
        (u64::MAX, 1, 1)
    );
    // Regression: submitting health when generation is exhausted MUST fail closed on
    // every retry without poisoning `pending_warm_health` into `DuplicateIgnored`!
    let health2 =
        WarmHealthDeclaration::create(&[8; 32], 42, boot2, SlotId::SlotB, sha256(b"B"), 190);
    assert_eq!(
        engine.submit_health_declaration(health2.clone(), None),
        Err(UpdateError::Journal(JournalError::GenerationExhausted))
    );
    assert_eq!(engine.pending_warm_health, None);
    assert_eq!(
        engine.submit_health_declaration(health2, None),
        Err(UpdateError::Journal(JournalError::GenerationExhausted))
    );
    assert_eq!(engine.pending_warm_health, None);
    let before = engine.clone();
    assert_eq!(
        engine.loader_select_and_boot(300, false),
        Err(UpdateError::Journal(JournalError::GenerationExhausted))
    );
    assert_eq!(engine.cold_selector(), before.cold_selector());
    assert_eq!(engine.cold_partition, before.cold_partition);
    assert_eq!(engine.next_boot_id, before.next_boot_id);
}

fn check_cold_cuts() {
    let mut engine = armed_engine();
    let armed = engine.clone();
    let first = engine.loader_select_and_boot(100, false).unwrap();
    let BootResult::LaunchedTrial { boot_id, .. } = first else {
        panic!("expected a first trial launch");
    };
    let health =
        |id| WarmHealthDeclaration::create(&[8; 32], 42, id, SlotId::SlotB, sha256(b"B"), 90);
    engine
        .submit_health_declaration(health(boot_id), None)
        .unwrap();
    let debited = engine.clone();
    let second = engine.loader_select_and_boot(200, false).unwrap();
    let BootResult::LaunchedTrial { boot_id, .. } = second else {
        panic!("expected a second trial launch");
    };
    let credited = engine.clone();
    engine
        .submit_health_declaration(health(boot_id), None)
        .unwrap();
    let states = [armed, debited, credited, engine];
    for (state, (generation, slot, remaining, credits)) in states.iter().zip([
        (2, SlotId::SlotA, 3, 0),
        (3, SlotId::SlotA, 2, 0),
        (4, SlotId::SlotA, 1, 1),
        (5, SlotId::SlotB, 0, 0),
    ]) {
        let j = state.recover_cold().unwrap();
        assert_eq!(
            (
                j.generation,
                j.committed_slot,
                j.remaining_attempts,
                j.healthy_credits
            ),
            (generation, slot, remaining, credits)
        );
    }

    // Each lab frame holds a single sector. Read the torn payload directly
    // so the simulator's outer checksum cannot mask a journal recovery bug.
    for (step, pair) in states.windows(2).enumerate() {
        let (before, after) = (&pair[0], &pair[1]);
        let off = [8192, 0, 8192][step];
        let spare = 8192 - off;
        let sector = |start| start..start + 512;
        assert_eq!(
            before.cold_partition[sector(spare)],
            after.cold_partition[sector(spare)],
            "active sector overwritten at step {step}"
        );
        let new = &after.cold_partition[sector(off)];
        let mut disk = SimulatedBlockDevice::new(1, 512 + 28, BlockFaultPlan::default());
        let header = disk.raw_sector(0).unwrap().len() - disk.payload_capacity();
        disk.write_block(0, &before.cold_partition[sector(off)])
            .unwrap();
        disk.flush().unwrap();
        disk.write_block(0, new).unwrap();
        for cut in 0..=512 {
            let mut crash = disk.clone();
            crash.fault_plan.tear_last_unflushed_at = Some(header + cut);
            let torn_lbas = crash.inject_power_loss();
            let torn = &crash.raw_sector(0).unwrap()[header..];
            if torn == new {
                assert!(torn_lbas.is_empty(), "step={step} cut={cut}");
                assert!(crash.raw_read_verified(0).is_ok());
            } else {
                assert_eq!(torn_lbas, [0], "step={step} cut={cut}");
                assert!(crash.raw_read_verified(0).is_err());
            }
            let mut media = before.cold_partition.clone();
            media[sector(off)].copy_from_slice(torn);
            for (owner, available) in [(before, true), (after, torn == new)] {
                let mut reboot = owner.clone();
                reboot.cold_partition.clone_from(&media);
                let (generation, digest) = owner.cold_selector();
                let loader =
                    fos_boot::cold::recover(&media, &TEST_JOURNAL_KEY, generation, digest, 7);
                let host = reboot.recover_cold();
                let context = || format!("step={step} cut={cut} generation={generation}");
                if available {
                    let expected = owner.recover_cold().unwrap();
                    assert_eq!(host, Ok(expected.clone()), "host {}", context());
                    assert_eq!(
                        loader,
                        Ok(&expected.encode_segment(&TEST_JOURNAL_KEY)),
                        "loader {}",
                        context()
                    );
                } else {
                    assert!(
                        host.is_err() && loader.is_err(),
                        "resurrected debit {}",
                        context()
                    );
                }
            }
        }
    }
    println!("fos-8anmv Simulated transitions=3 byte_cuts=513 selectors=2 comparisons=3078");

    // Additional fos-8anmv negative controls: zero generation, digest mismatch,
    // floor violation, and conflicting authenticated body at the same generation in spare.
    let armed_check = armed_engine();
    let (sel_gen, sel_digest) = armed_check.cold_selector();
    assert_eq!(
        fos_boot::cold::recover(
            &armed_check.cold_partition,
            &TEST_JOURNAL_KEY,
            0,
            sel_digest,
            7
        ),
        Err("reason=journal_generation")
    );
    let mut wrong_digest = sel_digest;
    wrong_digest[0] ^= 0xff;
    assert_eq!(
        fos_boot::cold::recover(
            &armed_check.cold_partition,
            &TEST_JOURNAL_KEY,
            sel_gen,
            wrong_digest,
            7
        ),
        Err("reason=journal_selector")
    );
    assert_eq!(
        fos_boot::cold::recover(
            &armed_check.cold_partition,
            &TEST_JOURNAL_KEY,
            sel_gen,
            sel_digest,
            8
        ),
        Err("reason=journal_floor")
    );
    let mut conflict_media = armed_check.cold_partition.clone();
    let mut alt = armed_check.recover_cold().unwrap();
    alt.trial_id += 1; // different legal trial, SAME generation
    let alt_raw = alt.encode_segment(&TEST_JOURNAL_KEY);
    let spare_off = if sel_gen.is_multiple_of(2) { 8192 } else { 0 };
    conflict_media[spare_off..spare_off + 512].copy_from_slice(&alt_raw);
    assert_eq!(
        fos_boot::cold::recover(&conflict_media, &TEST_JOURNAL_KEY, sel_gen, sel_digest, 7),
        Err("reason=journal_conflict")
    );
    assert_eq!(
        ColdUpdateJournal::recover_selected_from_partition(
            &conflict_media,
            &TEST_JOURNAL_KEY,
            sel_gen,
            sel_digest,
            7,
        ),
        Err(JournalError::ConflictingGeneration(sel_gen))
    );
}

#[test]
fn fos_y6wn_fos_lax0_python_e2e_harness_passes() {
    let bin =
        env::var("FOS_TEST_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_fos-image").to_string());
    let repo_root = env::var("FOS_REPO_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .and_then(|p| p.parent())
                .and_then(|p| p.parent())
                .expect("repo root")
                .to_path_buf()
        });
    let script = repo_root.join("scripts/test_rel01_e2e.py");
    // FRM.01 consumes the initial active sector, including the slot encoding
    // and MAC. Compare the actual writer with the independently built ESP.
    for arch in ["x86_64", "aarch64"] {
        let fixture = Command::new("python3")
            .current_dir(&repo_root)
            .args([
                "-IB",
                "-c",
                r#"import sys
sys.path.insert(0, 'scripts')
from check_frm01 import staging_files
files = staging_files(sys.argv[1])
for name in ('KERNEL  ELF', 'BOOTFS  BIN'):
    data = files[name]
    sys.stdout.buffer.write(len(data).to_bytes(4, 'little') + data)
sys.stdout.buffer.write(files['COLD    BIN'])"#,
                arch,
            ])
            .output()
            .expect("read the FRM.01 guest inputs");
        assert!(
            fixture.status.success(),
            "failed to build {arch} guest inputs"
        );
        let (payload, sector) = fixture
            .stdout
            .split_last_chunk::<512>()
            .expect("missing cold journal sector");
        // Check the reverse direction too. The independently encoded QEMU
        // fixture includes PT_PHDR and GNU_STACK and a two-page archive.
        let len = u32::from_le_bytes(payload[..4].try_into().unwrap()) as usize;
        validate_elf64_for_arch(&payload[4..len + 4], Arch::from_name(arch).unwrap()).unwrap();
        let archive = &payload[len + 8..];
        assert_eq!(
            payload[len + 4..len + 8],
            (archive.len() as u32).to_le_bytes()
        );
        let files = decode_bootfs(archive).unwrap();
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].path, "etc/os-release");
        assert_eq!(files[0].mode, 0o444);
        assert_eq!(files[0].bytes, b"NAME=FrankenOS\nID=frankenos\n");
        assert_eq!(encode_bootfs(&files).unwrap(), archive);
        let key = sha256(b"frankenos public qemu journal test seed v1");
        let journal = ColdUpdateJournal::new_idle(SlotId::SlotA, sha256(payload), 7);
        let mut partition = [0; 8192 + 512];
        assert_eq!(journal.write_to_partition(&mut partition, &key), Ok(1));
        assert!(partition[8192..] == *sector, "{arch} cold journal mismatch");
    }
    let out = Command::new("python3")
        .arg("-IB")
        .arg(&script)
        .arg("--bin")
        .arg(&bin)
        .current_dir(&repo_root)
        .output()
        .expect("invoke python3 test_rel01_e2e.py");
    assert!(
        out.status.success(),
        "test_rel01_e2e.py failed (rc={:?}):\nstdout:\n{}\nstderr:\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// fos-sqciw: what a slot lets its programs do is in the file that its release key signs, word
/// for word as the guest reads it. A limit that the guest would pass over builds nothing.
#[test]
fn fos_sqciw_signed_slot_says_where_its_programs_may_send_and_how_often_they_change_files() {
    assert_eq!(
        MAX_NET_SINKS,
        fos_nucleus_region::warden::MAX_DECLARED_SINKS
    );
    let os_release = |limits: SlotLimits| -> Result<String, VerifyError> {
        let mut spec = sample_spec(Arch::X86_64, 0x10);
        spec.limits = limits;
        let image = build_guest_image(&spec)?.image_bytes;
        let keys = [public_key_from_seed(&TEST_SEED)];
        let slot = verify_candidate_image(&image, spec.arch, None, &keys, 1, &TEST_JOURNAL_KEY)?;
        let gpt = validate_gpt_image(&image).unwrap();
        let start = gpt.partition("SLOT-A").unwrap().byte_offset() + slot.payload_offset as usize;
        let payload = &image[start..start + slot.payload_len as usize];
        let len = u32::from_le_bytes(payload[..4].try_into().unwrap()) as usize;
        let mut files = decode_bootfs(&payload[len + 8..]).unwrap().into_iter();
        let file = files.find(|file| file.path == "etc/os-release").unwrap();
        Ok(String::from_utf8(file.bytes).unwrap())
    };
    let places = |names: &[&str]| SlotLimits {
        net_sinks: names.iter().map(ToString::to_string).collect(),
        ..SlotLimits::default()
    };
    let plain = os_release(SlotLimits::default()).unwrap();
    assert!(!plain.contains("WARDEN"), "{plain}");
    let all = SlotLimits {
        net_uses: Some(1),
        fs_uses: Some(64),
        ..places(&["10.0.2.2:7", ":8080"])
    };
    let lines = "FOS_WARDEN_NET_SINKS=10.0.2.2:7,:8080\nFOS_WARDEN_NET_USES=1\n\
                 FOS_WARDEN_FS_USES=64\n";
    assert_eq!(os_release(all).unwrap(), format!("{plain}{lines}"));
    let no_change = SlotLimits {
        fs_uses: Some(0),
        ..SlotLimits::default()
    };
    let line = "FOS_WARDEN_FS_USES=0\n";
    assert_eq!(os_release(no_change).unwrap(), format!("{plain}{line}"));

    for bad in [
        "",
        "10.0.2.2",
        "10.0.2.2:",
        "10.0.2.2:0",
        "10.0.2.2:+7",
        "10.0.2.2:07",
        "10.0.2.2:70000",
        "10.0.2:7",
        "10.0.2.2.2:7",
        " 10.0.2.2:7",
        "localhost:7",
        "[::1]:7",
        "10.0.2.2:7,10.0.2.2:9",
        "10.0.2.2:7\nFOS_WARDEN_NET_USES=9",
    ] {
        assert!(os_release(places(&[bad])).is_err(), "{bad:?}");
    }
    assert!(os_release(places(&[":7", ":7"])).is_err());
    let many: Vec<String> = (1..=MAX_NET_SINKS + 1)
        .map(|port| format!(":{port}"))
        .collect();
    for count in [MAX_NET_SINKS, MAX_NET_SINKS + 1] {
        let limits = SlotLimits {
            net_sinks: many[..count].to_vec(),
            ..SlotLimits::default()
        };
        assert_eq!(os_release(limits).is_ok(), count == MAX_NET_SINKS);
    }
}

#[test]
fn fos_axctx_guest_enforces_sealed_entry_manifest_and_rejects_inconsistent_archives_both_isas() {
    use fos_boot::cold::{Authority, QemuSelection, dev_certificate_message};
    use fos_boot::nucleus::{
        LoadedDefect, PairFault, SealedProgram, boot_volumes, select_loaded_source, select_pair,
    };
    use fos_kernel_crypto::blake3;
    use fos_nucleus_region::block_ring::{BlockBackend, SimDisk};

    for arch in [Arch::X86_64, Arch::Aarch64] {
        let (isa, other_arch, arch_str, other_arch_str) = match arch {
            Arch::X86_64 => (Architecture::X86_64, Arch::Aarch64, "x86_64", "aarch64"),
            Arch::Aarch64 => (Architecture::Aarch64, Arch::X86_64, "aarch64", "x86_64"),
        };
        let root_seed = [0x67; 32];
        let root_pub = public_key_from_seed(&root_seed);
        let release_seed = [0x41; 32];
        let release_pub = public_key_from_seed(&release_seed);
        let init_elf = build_unexecuted_slot_placeholder_elf64(arch, "axctx-init");
        let other_elf = build_unexecuted_slot_placeholder_elf64(other_arch, "axctx-other");

        // Build a valid baseline disk with `/sbin/init` signed by `release_seed`.
        let mut base_spec = sample_spec(arch, 0x2d);
        base_spec.signing_seed = release_seed;
        base_spec.init_elf = Some(init_elf.clone());
        let base_built = build_guest_image(&base_spec).unwrap();

        // Reseal SLOT-A of a built disk with an arbitrary `bootfs` entry list,
        // recomputing EVERY outer commitment (bootfs_root_blake3, bootfs_sha256,
        // payload_sha256, sidecar_sha256, Ed25519 envelope signature, COLD-JOURNAL
        // HMAC-SHA256, and FOSRAW02 dev-root-certified Execute selector).
        let reseal_and_boot = |disk_template: &[u8],
                               entries: &[BootfsEntry],
                               authority: Authority| {
            let mut img = disk_template.to_vec();
            let gpt = validate_gpt_image(&img).unwrap();
            let slot_a = gpt.partition("SLOT-A").unwrap();
            let slot_off = slot_a.byte_offset();
            let slot_len = slot_a.byte_len();

            let payload_off =
                u64::from_le_bytes(img[slot_off + 40..slot_off + 48].try_into().unwrap()) as usize;
            let old_payload_len =
                u64::from_le_bytes(img[slot_off + 48..slot_off + 56].try_into().unwrap()) as usize;
            let sidecar_off =
                u64::from_le_bytes(img[slot_off + 56..slot_off + 64].try_into().unwrap()) as usize;
            let sidecar_len =
                u64::from_le_bytes(img[slot_off + 64..slot_off + 72].try_into().unwrap()) as usize;

            // Extract existing `[kernel_len | kernel]` prefix from SLOT-A payload.
            let old_payload =
                &img[slot_off + payload_off..slot_off + payload_off + old_payload_len];
            let kernel_len = u32::from_le_bytes(old_payload[0..4].try_into().unwrap()) as usize;
            let kernel_bytes = old_payload[4..4 + kernel_len].to_vec();

            // Encode modified bootfs archive.
            let bootfs_bytes = encode_bootfs(entries).unwrap();
            let body_offset = u64::from_le_bytes(bootfs_bytes[32..40].try_into().unwrap()) as usize;
            let bootfs_root = blake3::hash(&bootfs_bytes[..body_offset]);
            let bootfs_sha = sha256(&bootfs_bytes);

            let mut new_payload = Vec::new();
            new_payload.extend_from_slice(&(kernel_bytes.len() as u32).to_le_bytes());
            new_payload.extend_from_slice(&kernel_bytes);
            new_payload.extend_from_slice(&(bootfs_bytes.len() as u32).to_le_bytes());
            new_payload.extend_from_slice(&bootfs_bytes);
            assert!(
                payload_off + new_payload.len() <= sidecar_off,
                "resealed payload ({}) overlaps sidecar ({sidecar_off})",
                payload_off + new_payload.len()
            );
            let payload_sha = sha256(&new_payload);

            // Write updated payload (zero-filling slack up to sidecar_off).
            img[slot_off + payload_off..slot_off + sidecar_off].fill(0);
            img[slot_off + payload_off..slot_off + payload_off + new_payload.len()]
                .copy_from_slice(&new_payload);

            // Update DetachedSidecar commitments (`bootfs_sha256` at 88..120,
            // `bootfs_root_blake3` at 184..216, and `build_witness_dag_root` at 24..56).
            let sc_start = slot_off + sidecar_off;
            img[sc_start + 88..sc_start + 120].copy_from_slice(&bootfs_sha);
            img[sc_start + 184..sc_start + 216].copy_from_slice(&bootfs_root);
            let mut dag = fos_kernel_crypto::sha256::Sha256::new();
            dag.update(b"FOS-BUILD-WITNESS-DAG-V1\0");
            dag.update(&img[sc_start + 56..sc_start + 88]);
            dag.update(&bootfs_sha);
            dag.update(&img[sc_start + 120..sc_start + 152]);
            dag.update(&img[sc_start + 152..sc_start + 184]);
            img[sc_start + 24..sc_start + 56].copy_from_slice(&dag.finalize());
            let sidecar_sha = sha256(&img[sc_start..sc_start + sidecar_len]);

            // Update SignedSlotEnvelope, which names its signer, and re-sign with the
            // key the selector trusts: `FOSRAW01` knows only the public fixture key.
            let signer = match authority {
                Authority::Validate => TEST_SEED,
                Authority::Execute => release_seed,
            };
            img[slot_off + 264..slot_off + 296].copy_from_slice(&public_key_from_seed(&signer));
            img[slot_off + 48..slot_off + 56]
                .copy_from_slice(&(new_payload.len() as u64).to_le_bytes());
            img[slot_off + 104..slot_off + 136].copy_from_slice(&payload_sha);
            img[slot_off + 136..slot_off + 168].copy_from_slice(&sidecar_sha);
            img[slot_off + 168..slot_off + 200].copy_from_slice(&bootfs_sha);
            let sig = sign(&signer, &img[slot_off..slot_off + ENVELOPE_BODY_BYTES]);
            img[slot_off + ENVELOPE_BODY_BYTES..slot_off + ENVELOPE_TOTAL_BYTES]
                .copy_from_slice(&sig);
            let env_sha = sha256(&img[slot_off..slot_off + ENVELOPE_TOTAL_BYTES]);
            assert!(slot_len >= ENVELOPE_TOTAL_BYTES);

            // Recompute COLD-JOURNAL Idle record with updated payload digest.
            let cold = gpt.partition("COLD-JOURNAL").unwrap();
            let journal = ColdUpdateJournal::new_idle(SlotId::SlotA, payload_sha, 2);
            journal
                .write_to_partition(
                    &mut img[cold.byte_offset()..cold.byte_offset() + cold.byte_len()],
                    &TEST_JOURNAL_KEY,
                )
                .unwrap();
            let sector_digest = sha256(&journal.encode_segment(&TEST_JOURNAL_KEY));

            // Build partition map digest and selector.
            let mut map = gpt.total_sectors.to_le_bytes().to_vec();
            for entry in img[1024..].as_chunks::<128>().0.iter().take(10) {
                map.extend_from_slice(&entry[..48]);
            }
            let mut wire = match authority {
                Authority::Validate => b"FOSRAW01".to_vec(),
                Authority::Execute => b"FOSRAW02".to_vec(),
            };
            wire.extend_from_slice(&sector_digest);
            wire.extend_from_slice(&env_sha);
            wire.extend_from_slice(&gpt.layout_identity);
            wire.extend_from_slice(&sha256(&map));
            if authority == Authority::Execute {
                wire.extend_from_slice(&release_pub);
                wire.extend_from_slice(&sign(
                    &root_seed,
                    &dev_certificate_message(isa, &release_pub),
                ));
            }
            let selection = QemuSelection::parse_with_root(&wire, isa, Some(root_pub)).unwrap();
            assert_eq!(selection.authority(), authority);

            let mut budget = AllocBudget::unlimited();
            let sectors = img.len() as u64 / 512;
            let mut sim = SimDisk::<512>::try_new(sectors, &mut budget).unwrap();
            sim.write_blocks(0, img.as_chunks::<512>().0).unwrap();
            boot_volumes(&mut sim, None, Some(&selection), &mut budget, |_| {
                Err("stop_before_write")
            })
            .map(|(_, written, sealed)| {
                assert_eq!(written, Err("stop_before_write"));
                sealed
            })
        };

        // Decode baseline bootfs entries from SLOT-A.
        let extract_entries = |built_bytes: &[u8]| -> Vec<BootfsEntry> {
            let gpt = validate_gpt_image(built_bytes).unwrap();
            let slot_a = gpt.partition("SLOT-A").unwrap();
            let slot = &built_bytes[slot_a.byte_offset()..slot_a.byte_offset() + slot_a.byte_len()];
            let p_off = u64::from_le_bytes(slot[40..48].try_into().unwrap()) as usize;
            let p_len = u64::from_le_bytes(slot[48..56].try_into().unwrap()) as usize;
            let payload = &slot[p_off..p_off + p_len];
            let k_len = u32::from_le_bytes(payload[0..4].try_into().unwrap()) as usize;
            let b_len =
                u32::from_le_bytes(payload[4 + k_len..8 + k_len].try_into().unwrap()) as usize;
            decode_bootfs(&payload[8 + k_len..8 + k_len + b_len]).unwrap()
        };

        let good_init_entries = extract_entries(&base_built.image_bytes);
        // 1. Control: resealed valid `/sbin/init` succeeds under Execute!
        assert_eq!(
            reseal_and_boot(
                &base_built.image_bytes,
                &good_init_entries,
                Authority::Execute
            ),
            Ok(Some(SealedProgram::Init(init_elf.clone()))),
            "{arch_str}: valid resealed /sbin/init must pass"
        );

        // Build a valid pinned-program baseline disk.
        let pin = ProgramPin::new("bin/hello", [0x5a; 32], &["arg1".to_string()]).unwrap();
        let mut pin_spec = sample_spec(arch, 0x2e);
        pin_spec.signing_seed = release_seed;
        pin_spec.program = Some(pin.clone());
        let pin_built = build_guest_image(&pin_spec).unwrap();
        let good_pin_entries = extract_entries(&pin_built.image_bytes);
        let pin_entry = good_pin_entries
            .iter()
            .find(|e| e.path == "etc/program")
            .unwrap()
            .clone();
        // 2. Control: resealed valid `/etc/program` succeeds under Execute!
        match reseal_and_boot(
            &pin_built.image_bytes,
            &good_pin_entries,
            Authority::Execute,
        ) {
            Ok(Some(SealedProgram::Pinned(read))) => {
                assert_eq!((read.path(), read.sha256), (pin.path(), pin.sha256));
            }
            other => panic!("{arch_str}: valid resealed /etc/program failed: {other:?}"),
        }

        // Helper to flip one hex digit inside a named key of `boot/manifests/init.toml`.
        let mutate_manifest = |entries: &[BootfsEntry], f: &dyn Fn(&mut BootfsEntry)| {
            let mut v = entries.to_vec();
            let m = v
                .iter_mut()
                .find(|e| e.path == "boot/manifests/init.toml")
                .unwrap();
            f(m);
            v
        };

        // 3. Incorrect file length in `init.toml` (`size = N+1` and `size = N-1`).
        let bad_len_plus = mutate_manifest(&good_init_entries, &|m| {
            let s = String::from_utf8(m.bytes.clone()).unwrap();
            let old = format!("size = {}\n", init_elf.len());
            let new = format!("size = {}\n", init_elf.len() + 1);
            assert!(s.contains(&old));
            m.bytes = s.replace(&old, &new).into_bytes();
        });
        assert_eq!(
            reseal_and_boot(&base_built.image_bytes, &bad_len_plus, Authority::Execute),
            Err("raw_init"),
            "{arch_str}: mismatched init length (+1) must be rejected"
        );

        let bad_len_minus = mutate_manifest(&good_init_entries, &|m| {
            let s = String::from_utf8(m.bytes.clone()).unwrap();
            let old = format!("size = {}\n", init_elf.len());
            let new = format!("size = {}\n", init_elf.len() - 1);
            m.bytes = s.replace(&old, &new).into_bytes();
        });
        assert_eq!(
            reseal_and_boot(&base_built.image_bytes, &bad_len_minus, Authority::Execute),
            Err("raw_init"),
            "{arch_str}: mismatched init length (-1) must be rejected"
        );

        // 4. Trailing zero byte appended to `/sbin/init` (same padded page hash, different length/sha256).
        let mut trailing_zero = good_init_entries.clone();
        trailing_zero
            .iter_mut()
            .find(|e| e.path == "sbin/init")
            .unwrap()
            .bytes
            .push(0);
        assert_eq!(
            reseal_and_boot(&base_built.image_bytes, &trailing_zero, Authority::Execute),
            Err("raw_init"),
            "{arch_str}: trailing zero byte in /sbin/init must be rejected"
        );

        // 5. Incorrect `sha256` digest in `init.toml`.
        let bad_sha = mutate_manifest(&good_init_entries, &|m| {
            let s = String::from_utf8(m.bytes.clone()).unwrap();
            let idx = s.find("sha256 = \"").unwrap() + "sha256 = \"".len();
            let mut b = s.into_bytes();
            b[idx] = if b[idx] == b'0' { b'1' } else { b'0' };
            m.bytes = b;
        });
        assert_eq!(
            reseal_and_boot(&base_built.image_bytes, &bad_sha, Authority::Execute),
            Err("raw_init"),
            "{arch_str}: mismatched init sha256 must be rejected"
        );

        // 6. Incorrect `artifact_digest` in `init.toml`.
        let bad_art = mutate_manifest(&good_init_entries, &|m| {
            let s = String::from_utf8(m.bytes.clone()).unwrap();
            let idx = s.find("artifact_digest = \"").unwrap() + "artifact_digest = \"".len();
            let mut b = s.into_bytes();
            b[idx] = if b[idx] == b'0' { b'1' } else { b'0' };
            m.bytes = b;
        });
        assert_eq!(
            reseal_and_boot(&base_built.image_bytes, &bad_art, Authority::Execute),
            Err("raw_init"),
            "{arch_str}: mismatched artifact_digest must be rejected"
        );

        // 7. Incorrect ISA in `init.toml` (both `/sbin/init` slot and `/etc/program` slot).
        let bad_isa_init = mutate_manifest(&good_init_entries, &|m| {
            let s = String::from_utf8(m.bytes.clone()).unwrap();
            m.bytes = s
                .replace(
                    &format!("arch = \"{arch_str}\""),
                    &format!("arch = \"{other_arch_str}\""),
                )
                .into_bytes();
        });
        assert_eq!(
            reseal_and_boot(&base_built.image_bytes, &bad_isa_init, Authority::Execute),
            Err("raw_init"),
            "{arch_str}: mismatched ISA in init.toml must be rejected"
        );
        let bad_isa_pin = mutate_manifest(&good_pin_entries, &|m| {
            let s = String::from_utf8(m.bytes.clone()).unwrap();
            m.bytes = s
                .replace(
                    &format!("arch = \"{arch_str}\""),
                    &format!("arch = \"{other_arch_str}\""),
                )
                .into_bytes();
        });
        assert_eq!(
            reseal_and_boot(&pin_built.image_bytes, &bad_isa_pin, Authority::Execute),
            Err("raw_init"),
            "{arch_str}: mismatched ISA in pinned init.toml must be rejected"
        );

        // 8. Cross-ISA `/sbin/init` ELF bytes with matching `arch = "<slot>"` and updated digests in `init.toml`.
        let mut cross_isa_entries = good_init_entries.clone();
        {
            let other_sha = sha256(&other_elf);
            let mut padded =
                vec![0u8; other_elf.len().div_ceil(BOOTFS_PAGE_SIZE) * BOOTFS_PAGE_SIZE];
            padded[..other_elf.len()].copy_from_slice(&other_elf);
            let mut ph = Vec::new();
            for page in padded.as_chunks::<BOOTFS_PAGE_SIZE>().0 {
                ph.extend_from_slice(&blake3::hash(page));
            }
            let other_art = if ph.len() == 32 {
                <[u8; 32]>::try_from(ph.as_slice()).unwrap()
            } else {
                blake3::hash(&ph)
            };
            let hex = |d: &[u8; 32]| d.iter().map(|b| format!("{b:02x}")).collect::<String>();
            cross_isa_entries
                .iter_mut()
                .find(|e| e.path == "sbin/init")
                .unwrap()
                .bytes = other_elf.clone();
            cross_isa_entries
                .iter_mut()
                .find(|e| e.path == "boot/manifests/init.toml")
                .unwrap()
                .bytes = format!(
                "service = \"init\"\narch = \"{arch_str}\"\nsealed = true\npath = \"/sbin/init\"\nsize = {}\nsha256 = \"{}\"\nartifact_digest = \"{}\"\n",
                other_elf.len(),
                hex(&other_sha),
                hex(&other_art)
            )
            .into_bytes();
        }
        assert_eq!(
            reseal_and_boot(
                &base_built.image_bytes,
                &cross_isa_entries,
                Authority::Execute
            ),
            Err("raw_init"),
            "{arch_str}: cross-ISA ELF bytes in /sbin/init must be rejected"
        );

        // 9. Incorrect descriptor modes: `init.toml` mode 0o555, `/sbin/init` mode 0o444 & 0o111, `/etc/program` mode 0o555.
        let bad_manifest_mode = mutate_manifest(&good_init_entries, &|m| {
            m.mode = 0o555;
        });
        assert_eq!(
            reseal_and_boot(
                &base_built.image_bytes,
                &bad_manifest_mode,
                Authority::Execute
            ),
            Err("raw_init"),
            "{arch_str}: executable mode on init.toml must be rejected"
        );
        for wrong_mode in [0o444u32, 0o111u32] {
            let mut bad_init_mode = good_init_entries.clone();
            bad_init_mode
                .iter_mut()
                .find(|e| e.path == "sbin/init")
                .unwrap()
                .mode = wrong_mode;
            assert_eq!(
                reseal_and_boot(&base_built.image_bytes, &bad_init_mode, Authority::Execute),
                Err("raw_init"),
                "{arch_str}: wrong mode {wrong_mode:#o} on /sbin/init must be rejected"
            );
        }
        let mut bad_pin_mode = good_pin_entries.clone();
        bad_pin_mode
            .iter_mut()
            .find(|e| e.path == "etc/program")
            .unwrap()
            .mode = 0o555;
        assert_eq!(
            reseal_and_boot(&pin_built.image_bytes, &bad_pin_mode, Authority::Execute),
            Err("raw_program"),
            "{arch_str}: executable mode on /etc/program must be rejected"
        );

        // 10. Missing `boot/manifests/init.toml` on both init and pinned slots.
        let no_manifest_init: Vec<_> = good_init_entries
            .iter()
            .filter(|e| e.path != "boot/manifests/init.toml")
            .cloned()
            .collect();
        assert_eq!(
            reseal_and_boot(
                &base_built.image_bytes,
                &no_manifest_init,
                Authority::Execute
            ),
            Err("raw_init"),
            "{arch_str}: missing init.toml with /sbin/init must be rejected"
        );
        let no_manifest_pin: Vec<_> = good_pin_entries
            .iter()
            .filter(|e| e.path != "boot/manifests/init.toml")
            .cloned()
            .collect();
        assert_eq!(
            reseal_and_boot(&pin_built.image_bytes, &no_manifest_pin, Authority::Execute),
            Err("raw_init"),
            "{arch_str}: missing init.toml with /etc/program must be rejected"
        );

        // 11. Simultaneous competing entry points: `/sbin/init` AND `/etc/program` together
        //     (both when `init.toml` names `/sbin/init` and when `init.toml` is declarative).
        let mut both_with_init_manifest = good_init_entries.clone();
        both_with_init_manifest.push(pin_entry.clone());
        assert_eq!(
            reseal_and_boot(
                &base_built.image_bytes,
                &both_with_init_manifest,
                Authority::Execute
            ),
            Err("raw_program"),
            "{arch_str}: simultaneous /sbin/init and /etc/program must be rejected"
        );
        let mut both_with_decl_manifest = both_with_init_manifest.clone();
        both_with_decl_manifest
            .iter_mut()
            .find(|e| e.path == "boot/manifests/init.toml")
            .unwrap()
            .bytes =
            format!("service = \"init\"\narch = \"{arch_str}\"\nsealed = true\n").into_bytes();
        assert_eq!(
            reseal_and_boot(
                &base_built.image_bytes,
                &both_with_decl_manifest,
                Authority::Execute
            ),
            Err("raw_program"),
            "{arch_str}: simultaneous /sbin/init and /etc/program with declarative manifest must be rejected"
        );

        // 12. `/etc/program` without `/sbin/init`, but `init.toml` still declares an executable `/sbin/init`.
        let mut pin_with_exec_manifest = good_pin_entries.clone();
        let exec_manifest_bytes = good_init_entries
            .iter()
            .find(|e| e.path == "boot/manifests/init.toml")
            .unwrap()
            .bytes
            .clone();
        pin_with_exec_manifest
            .iter_mut()
            .find(|e| e.path == "boot/manifests/init.toml")
            .unwrap()
            .bytes = exec_manifest_bytes;
        assert_eq!(
            reseal_and_boot(
                &pin_built.image_bytes,
                &pin_with_exec_manifest,
                Authority::Execute
            ),
            Err("raw_init"),
            "{arch_str}: /etc/program paired with executable init.toml must be rejected"
        );

        // 13. `BOOT.CFG` `probe_loaded` cannot alter a granted executable while linked controls remain active.
        let granted_init = SealedProgram::Init(init_elf.clone());
        let granted_pin = SealedProgram::Pinned(
            fos_boot::nucleus::ProgramPin::parse(pin_entry.bytes.clone()).unwrap(),
        );
        for defect in [
            LoadedDefect::WriteExecute,
            LoadedDefect::Entry,
            LoadedDefect::Trap,
            LoadedDefect::Status,
        ] {
            assert_eq!(
                select_loaded_source(Some(&granted_init), &init_elf, Some(defect), false),
                Err("reason=loaded_probe")
            );
            assert_eq!(
                select_loaded_source(Some(&granted_pin), &init_elf, Some(defect), false),
                Err("reason=loaded_probe")
            );
        }
        assert_eq!(
            select_loaded_source(Some(&granted_init), &init_elf, None, true),
            Ok((None, false))
        );
        assert_eq!(
            select_loaded_source(Some(&granted_pin), &init_elf, None, false),
            Ok((None, true))
        );

        // 14. `fos-nfxov`: a console service sealed beside its init runs only as its own
        // descriptor describes it. Two programs of four pages also move the sidecar along.
        let service_elf = build_unexecuted_slot_placeholder_elf64(arch, "nfxov-service");
        let mut large = service_elf.clone();
        large.resize(4 * 4096, 0);
        let mut long_init = init_elf.clone();
        long_init.resize(4 * 4096, 0);
        for (init, service, moved) in [(&init_elf, &service_elf, false), (&long_init, &large, true)]
        {
            let mut spec = base_spec.clone();
            spec.init_elf = Some(init.clone());
            spec.service_elf = Some(service.clone());
            let built = build_guest_image(&spec).unwrap();
            let verified = verify_candidate_image(
                &built.image_bytes,
                arch,
                Some(built.layout_identity),
                &[release_pub],
                1,
                &spec.journal_key,
            )
            .unwrap();
            assert_eq!(verified.sidecar_offset > 65536, moved);
            assert_eq!(verified.service.unwrap().sha256, sha256(service));
            let entries = extract_entries(&built.image_bytes);
            assert_eq!(
                reseal_and_boot(&built.image_bytes, &entries, Authority::Execute),
                Ok(Some(SealedProgram::Served {
                    init: init.clone(),
                    service: service.clone()
                })),
                "{arch_str}: a sealed service must be read beside its init"
            );
            assert_eq!(
                reseal_and_boot(&built.image_bytes, &entries, Authority::Validate),
                Ok(None),
                "{arch_str}: a validation-only slot must withhold both programs"
            );
        }
        let mut spec = base_spec.clone();
        spec.service_elf = Some(service_elf.clone());
        let served = build_guest_image(&spec).unwrap().image_bytes;
        let good = extract_entries(&served);
        let (service_path, descriptor) = ("sbin/consoled", "boot/manifests/consoled.toml");
        let without = |entries: &[BootfsEntry], path: &str| -> Vec<BootfsEntry> {
            let kept: Vec<_> = entries.iter().filter(|e| e.path != path).cloned().collect();
            assert_eq!(kept.len() + 1, entries.len());
            kept
        };
        let altered = |path: &str, f: &dyn Fn(&mut BootfsEntry)| -> Vec<BootfsEntry> {
            let mut entries = good.clone();
            let entry = entries.iter_mut().find(|e| e.path == path).unwrap();
            let before = entry.clone();
            f(entry);
            assert_ne!(*entry, before);
            entries
        };
        let text = |from: &str, to: &str| {
            altered(descriptor, &|e| {
                let old = String::from_utf8(e.bytes.clone()).unwrap();
                e.bytes = old.replace(from, to).into_bytes();
            })
        };
        // The init's descriptor as the service's, which names another path.
        let init_text = |e: &BootfsEntry| e.path == "boot/manifests/init.toml";
        let init_descriptor = good.iter().find(|e| init_text(e)).unwrap().bytes.clone();
        let no_init = {
            let mut entries = without(&good, "sbin/init");
            let init = entries.iter_mut().find(|e| init_text(e)).unwrap();
            init.bytes = good_pin_entries
                .iter()
                .find(|e| init_text(e))
                .unwrap()
                .bytes
                .clone();
            entries
        };
        let size = service_elf.len();
        for (why, entries, reason) in [
            ("no descriptor", without(&good, descriptor), "raw_init"),
            ("no executable", without(&good, service_path), "raw_init"),
            ("no init", no_init.clone(), "raw_init"),
            (
                "beside a pinned program",
                {
                    let mut entries = no_init;
                    entries.push(pin_entry.clone());
                    entries
                },
                "raw_program",
            ),
            (
                "another size",
                text(
                    &format!("size = {size}\n"),
                    &format!("size = {}\n", size + 1),
                ),
                "raw_init",
            ),
            ("another ISA", text(arch_str, other_arch_str), "raw_init"),
            ("another name", text("\"consoled\"", "\"init\""), "raw_init"),
            (
                "the init's descriptor",
                altered(descriptor, &|e| e.bytes = init_descriptor.clone()),
                "raw_init",
            ),
            (
                "an executable descriptor",
                altered(descriptor, &|e| e.mode = 0o555),
                "raw_init",
            ),
            (
                "a service that cannot be read",
                altered(service_path, &|e| e.mode = 0o111),
                "raw_init",
            ),
            (
                "another program of the same size",
                altered(service_path, &|e| *e.bytes.last_mut().unwrap() ^= 1),
                "raw_init",
            ),
        ] {
            assert_eq!(
                reseal_and_boot(&served, &entries, Authority::Execute),
                Err(reason),
                "{arch_str}: {why}"
            );
        }
        // The image tool refuses a service without its init.
        spec.init_elf = None;
        assert_eq!(build_guest_image(&spec), Err(VerifyError::InitMismatch));

        // Beside a sealed program nothing on the ESP adds a service or the restart
        // fixture. Without one, BOOT.CFG picks the linked service.
        let linked = b"linked".as_slice();
        let both = SealedProgram::Served {
            init: init_elf.clone(),
            service: service_elf.clone(),
        };
        let refused = Err("reason=loaded_pair");
        for (sealed, service, restart, expected) in [
            (None, None, false, Ok(None)),
            (None, None, true, Ok(None)),
            (
                None,
                Some(PairFault::Suspended),
                false,
                Ok(Some((linked, PairFault::Suspended))),
            ),
            (None, Some(PairFault::None), true, refused),
            (
                Some(&both),
                None,
                false,
                Ok(Some((&service_elf[..], PairFault::None))),
            ),
            (Some(&both), None, true, refused),
            (Some(&both), Some(PairFault::None), false, refused),
            (Some(&granted_init), None, false, Ok(None)),
            (Some(&granted_init), None, true, Ok(None)),
            (Some(&granted_init), Some(PairFault::None), false, refused),
            (
                Some(&granted_pin),
                Some(PairFault::Received),
                false,
                refused,
            ),
        ] {
            assert_eq!(select_pair(sealed, linked, service, restart), expected);
        }
        assert_eq!(
            select_loaded_source(Some(&both), &init_elf, None, true),
            Ok((None, false))
        );
        assert_eq!(
            select_loaded_source(Some(&both), &init_elf, Some(LoadedDefect::Trap), false),
            Err("reason=loaded_probe")
        );
    }
}

#[test]
fn gpt_signature_covers_entry_order_unique_guid_attributes_and_rejects_unsigned_slack() {
    use fos_image::gpt::{GPT_ARRAY_SECTORS, GPT_ENTRY_SIZE, GPT_NUM_ENTRIES, SECTOR_SIZE};

    let spec = ImageBuildSpec {
        arch: Arch::X86_64,
        init_elf: None,
        service_elf: None,
        program: None,
        limits: SlotLimits::default(),
        version: "1.0.0".into(),
        build_id: "gpt-cov".into(),
        slot_generation: 1,
        rollback_counter: 1,
        security_release: false,
        constellation_lock_sha256: sha256(b"gpt-cov-lock"),
        format_table_sha256: sha256(b"gpt-cov-fmt"),
        signing_seed: [0x71; 32],
        journal_key: [0x72; 32],
        disk_guid: [0x73; 16],
    };
    let built = build_guest_image(&spec).expect("build image");
    let pub_key = public_key_from_seed(&spec.signing_seed);
    let gpt = validate_gpt_image(&built.image_bytes).expect("valid gpt");

    // Positive control: untouched image verifies cleanly.
    verify_candidate_image(
        &built.image_bytes,
        Arch::X86_64,
        None,
        &[pub_key],
        1,
        &spec.journal_key,
    )
    .expect("untouched image verifies");

    // Helper: recompute primary + backup GPT entry array and header CRCs after raw array edits.
    let rehash_gpt = |img: &mut [u8]| {
        let total_sectors = (img.len() / SECTOR_SIZE) as u64;
        let last_lba = total_sectors - 1;
        let p_arr_off = 2 * SECTOR_SIZE;
        let b_arr_off = ((last_lba - GPT_ARRAY_SECTORS) as usize) * SECTOR_SIZE;
        let arr_len = GPT_NUM_ENTRIES * GPT_ENTRY_SIZE;
        let array_copy = img[p_arr_off..p_arr_off + arr_len].to_vec();
        img[b_arr_off..b_arr_off + arr_len].copy_from_slice(&array_copy);
        let arr_crc = crc32(&array_copy);
        for hdr_off in [SECTOR_SIZE, (last_lba as usize) * SECTOR_SIZE] {
            img[hdr_off + 88..hdr_off + 92].copy_from_slice(&arr_crc.to_le_bytes());
            img[hdr_off + 16..hdr_off + 20].fill(0);
            let hdr_crc = crc32(&img[hdr_off..hdr_off + 92]);
            img[hdr_off + 16..hdr_off + 20].copy_from_slice(&hdr_crc.to_le_bytes());
        }
    };

    // 1. Swapping GPT partition entry order (SLOT-A <-> SLOT-B) MUST break signed layout_identity.
    let mut reordered = built.image_bytes.clone();
    let mut parts_swapped = gpt.partitions.clone();
    parts_swapped.swap(2, 3);
    write_gpt_tables(&mut reordered, gpt.disk_guid, &parts_swapped).expect("write swapped gpt");
    assert!(matches!(
        verify_candidate_image(
            &reordered,
            Arch::X86_64,
            None,
            &[pub_key],
            1,
            &spec.journal_key
        ),
        Err(VerifyError::EnvelopeLayoutMismatch { .. })
    ));

    // 2. Mutating a partition's unique_guid MUST break signed layout_identity.
    let mut guid_mut = built.image_bytes.clone();
    let mut parts_guid = gpt.partitions.clone();
    parts_guid[9].unique_guid[0] ^= 0x01;
    write_gpt_tables(&mut guid_mut, gpt.disk_guid, &parts_guid).expect("write guid gpt");
    assert!(matches!(
        verify_candidate_image(
            &guid_mut,
            Arch::X86_64,
            None,
            &[pub_key],
            1,
            &spec.journal_key
        ),
        Err(VerifyError::EnvelopeLayoutMismatch { .. })
    ));

    // 3. Setting UEFI attributes bits MUST break signed layout_identity.
    let mut attr_mut = built.image_bytes.clone();
    let mut parts_attr = gpt.partitions.clone();
    parts_attr[2].attributes = 1u64 << 2;
    write_gpt_tables(&mut attr_mut, gpt.disk_guid, &parts_attr).expect("write attr gpt");
    assert!(matches!(
        verify_candidate_image(
            &attr_mut,
            Arch::X86_64,
            None,
            &[pub_key],
            1,
            &spec.journal_key
        ),
        Err(VerifyError::EnvelopeLayoutMismatch { .. })
    ));

    // 4. Unsigned Protective MBR bytes (boot code at 0..446 and CHS bytes at 447..450, 451..454).
    for (label, off, val) in [
        ("mbr_boot_code", 0usize, 0x90u8),
        ("mbr_chs_start", 447usize, 0x01u8),
        ("mbr_chs_end", 451usize, 0xffu8),
    ] {
        let mut mbr_bad = built.image_bytes.clone();
        mbr_bad[off] = val;
        assert_eq!(
            validate_gpt_image(&mbr_bad),
            Err(LayoutError::InvalidProtectiveMbr),
            "{label} was accepted"
        );
    }

    // 5. Non-zero bytes inside an unused GPT entry (slot 10) must fail closed.
    let mut unused_dirty = built.image_bytes.clone();
    let slot10 = 2 * SECTOR_SIZE + 10 * GPT_ENTRY_SIZE;
    unused_dirty[slot10 + 16] = 0x42;
    rehash_gpt(&mut unused_dirty);
    assert_eq!(
        validate_gpt_image(&unused_dirty),
        Err(LayoutError::BadHeaderGeometry { backup: false })
    );

    // 6. Sparse GPT entry array (gap at slot 9, DATA moved to slot 10) must fail closed.
    let mut sparse = built.image_bytes.clone();
    let slot9 = 2 * SECTOR_SIZE + 9 * GPT_ENTRY_SIZE;
    let data_entry = sparse[slot9..slot9 + GPT_ENTRY_SIZE].to_vec();
    sparse[slot9..slot9 + GPT_ENTRY_SIZE].fill(0);
    sparse[slot10..slot10 + GPT_ENTRY_SIZE].copy_from_slice(&data_entry);
    rehash_gpt(&mut sparse);
    assert_eq!(
        validate_gpt_image(&sparse),
        Err(LayoutError::BadHeaderGeometry { backup: false })
    );

    // 7. Trailing non-zero UTF-16 bytes after NUL in partition name must fail closed.
    let mut trailing_name = built.image_bytes.clone();
    let slot0_name_end = 2 * SECTOR_SIZE + 126;
    trailing_name[slot0_name_end] = b'X';
    rehash_gpt(&mut trailing_name);
    assert_eq!(
        validate_gpt_image(&trailing_name),
        Err(LayoutError::BadHeaderGeometry { backup: false })
    );
}

#[test]
fn bootfs_rejects_control_char_injection_in_version_and_arch() {
    use fos_image::bootfs::default_bootfs_entries;

    let lock = sha256(b"lock");
    let pk = [0x11; 32];
    let limits = SlotLimits::default();

    // Positive control: normal printable version & arch succeed.
    assert!(default_bootfs_entries("x86_64", "1.2.3-rc1", &lock, &pk, None, &limits).is_ok());

    // Refusals: newline/CR/NUL injection in version (e.g. injecting Warden policy lines into
    // /etc/os-release) or quotes/newlines in arch_name MUST fail closed.
    for bad_ver in [
        "",
        "1.0.0\nFOS_WARDEN_NET_SINKS=0.0.0.0:80",
        "1.0.0\rEXTRA=1",
        "1.0.0\0tail",
    ] {
        assert_eq!(
            default_bootfs_entries("x86_64", bad_ver, &lock, &pk, None, &limits),
            Err(BootfsError::InvalidArguments),
            "bad version {bad_ver:?} was accepted"
        );
    }
    for bad_arch in ["", "x86_64\"\nsealed = false", "x86_64\n", "x86 64"] {
        assert_eq!(
            default_bootfs_entries(bad_arch, "1.0.0", &lock, &pk, None, &limits),
            Err(BootfsError::InvalidArguments),
            "bad arch {bad_arch:?} was accepted"
        );
    }

    // End-to-end through build_guest_image: newline in spec.version fails closed.
    let spec = ImageBuildSpec {
        arch: Arch::X86_64,
        init_elf: None,
        service_elf: None,
        program: None,
        limits,
        version: "1.0.0\nFOS_WARDEN_NET_SINKS=127.0.0.1:8080".into(),
        build_id: "inject-test".into(),
        slot_generation: 1,
        rollback_counter: 1,
        security_release: false,
        constellation_lock_sha256: lock,
        format_table_sha256: sha256(b"fmt"),
        signing_seed: [0x75; 32],
        journal_key: [0x76; 32],
        disk_guid: [0x77; 16],
    };
    assert!(matches!(
        build_guest_image(&spec),
        Err(VerifyError::BuildError(_))
    ));
}

#[test]
fn fos_boot_cold_rejects_tampered_sidecar_dag_kernel_and_utf8() {
    use fos_boot::cold::CommittedSelection;
    use fos_boot::kernel::Architecture;

    let spec = sample_spec(Arch::X86_64, 0x89);
    let built = build_guest_image(&spec).unwrap();
    let gpt = validate_gpt_image(&built.image_bytes).unwrap();
    let slot_a = gpt.partition("SLOT-A").unwrap();
    let raw_base =
        built.image_bytes[slot_a.byte_offset()..slot_a.byte_offset() + slot_a.byte_len()].to_vec();
    let sidecar_off = u64::from_le_bytes(raw_base[56..64].try_into().unwrap()) as usize;
    let sidecar_len = u64::from_le_bytes(raw_base[64..72].try_into().unwrap()) as usize;
    let pub_key = public_key_from_seed(&spec.signing_seed);

    let re_sign = |raw: &mut [u8]| -> [u8; 32] {
        let sc_sha = sha256(&raw[sidecar_off..sidecar_off + sidecar_len]);
        raw[136..168].copy_from_slice(&sc_sha);
        let sig = sign(&spec.signing_seed, &raw[..ENVELOPE_BODY_BYTES]);
        raw[ENVELOPE_BODY_BYTES..ENVELOPE_TOTAL_BYTES].copy_from_slice(&sig);
        sha256(&raw[..ENVELOPE_TOTAL_BYTES])
    };
    let make_sel = |env_sha: [u8; 32]| CommittedSelection {
        generation: 1,
        sector_digest: [0u8; 32],
        min_floor: 1,
        floor_pending: false,
        arch: Architecture::X86_64,
        layout: built.layout_identity,
        envelope_digest: env_sha,
        release_key: pub_key,
    };

    // Baseline succeeds.
    assert!(
        make_sel(built.envelope_sha256)
            .verify_slot_bytes(
                &raw_base,
                1,
                &built.envelope_sha256,
                &built.payload_sha256,
                1
            )
            .is_ok()
    );

    // 1. Tampered build_witness_dag_root (re-signed envelope) -> rejected with slot_sidecar.
    let mut bad_dag = raw_base.clone();
    bad_dag[sidecar_off + 24] ^= 0x01;
    let dag_env = re_sign(&mut bad_dag);
    assert_eq!(
        make_sel(dag_env)
            .verify_slot_bytes(&bad_dag, 1, &dag_env, &built.payload_sha256, 1)
            .unwrap_err(),
        "slot_sidecar"
    );

    // 2. Tampered kernel_sha256 in sidecar (re-signed envelope) -> rejected with slot_sidecar.
    let mut bad_ksha = raw_base.clone();
    bad_ksha[sidecar_off + 56] ^= 0x01;
    let ksha_env = re_sign(&mut bad_ksha);
    assert_eq!(
        make_sel(ksha_env)
            .verify_slot_bytes(&bad_ksha, 1, &ksha_env, &built.payload_sha256, 1)
            .unwrap_err(),
        "slot_sidecar"
    );

    // 3. Invalid UTF-8 in sidecar version string -> rejected with slot_sidecar.
    let mut bad_utf8 = raw_base;
    bad_utf8[sidecar_off + 218] = 0xFF;
    let utf8_env = re_sign(&mut bad_utf8);
    assert_eq!(
        make_sel(utf8_env)
            .verify_slot_bytes(&bad_utf8, 1, &utf8_env, &built.payload_sha256, 1)
            .unwrap_err(),
        "slot_sidecar"
    );
}
