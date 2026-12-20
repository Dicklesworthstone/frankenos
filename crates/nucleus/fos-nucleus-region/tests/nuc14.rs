//! `NUC.14 G2` integration tests (`fos-6mu60`: `fos-r79h`, `fos-o8z8`, `fos-dct8`).
#![forbid(unsafe_code)]

use fos_nucleus_region::label_flow::{ConfidentialityLevel, FlowError, LabelFlowKernel};

#[test]
fn fos_r79h_private_read_in_shared_child_retains_raised_floor_after_child_exit() {
    let mut k = LabelFlowKernel::new();
    k.create_address_space(1, ConfidentialityLevel::Public);
    k.attach_thread(10, 1).expect("attach parent");
    k.attach_thread(11, 1).expect("attach child sharing AS 1");

    // Before private delivery, public egress succeeds
    assert_eq!(k.direct_egress(10, ConfidentialityLevel::Public, 64), Ok(64));

    // Deliver private bytes to child thread 11 -> floor raises BEFORE delivery!
    k.deliver_read(11, ConfidentialityLevel::Private, 128)
        .expect("deliver private to child");
    assert_eq!(k.retained_floor(1), Some(ConfidentialityLevel::Private));

    // Child exits -> retained address-space floor MUST stay Private!
    let floor_after_exit = k.exit_thread(11).expect("child exits");
    assert_eq!(floor_after_exit, ConfidentialityLevel::Private);
    assert_eq!(k.retained_floor(1), Some(ConfidentialityLevel::Private));

    // Parent sharing AS 1 is now DENIED low (Public) egress!
    assert_eq!(
        k.direct_egress(10, ConfidentialityLevel::Public, 32),
        Err(FlowError::FloorExceedsSinkCeiling {
            effective_floor: ConfidentialityLevel::Private,
            sink_ceiling: ConfidentialityLevel::Public,
        })
    );

    // Regression: re-invoking create_address_space on an existing Private AS with a lower floor
    // MUST NOT downgrade retained_floor or orphan attached threads!
    k.create_address_space(1, ConfidentialityLevel::Public);
    assert_eq!(k.retained_floor(1), Some(ConfidentialityLevel::Private));
    assert_eq!(
        k.direct_egress(10, ConfidentialityLevel::Public, 32),
        Err(FlowError::FloorExceedsSinkCeiling {
            effective_floor: ConfidentialityLevel::Private,
            sink_ceiling: ConfidentialityLevel::Public,
        })
    );

    // Regression: an address space created directly at Private records its initial floor in history
    // so subsequent reads at Private pass independent history verification!
    k.create_address_space(99, ConfidentialityLevel::Private);
    k.attach_thread(990, 99).expect("attach thread to pre-elevated AS");
    k.deliver_read(990, ConfidentialityLevel::Private, 16)
        .expect("deliver private read on pre-elevated AS");

    // Regression: re-attaching a thread from a Private AS to a Public AS MUST propagate
    // the higher retained floor (preventing confidentiality-floor laundering via reattach),
    // and moving a Public thread into a Private AS must never downgrade the target floor!
    k.create_address_space(100, ConfidentialityLevel::Public);
    k.attach_thread(990, 100)
        .expect("reattach private thread to public AS");
    assert_eq!(k.retained_floor(100), Some(ConfidentialityLevel::Private));
    assert_eq!(
        k.direct_egress(990, ConfidentialityLevel::Public, 16),
        Err(FlowError::FloorExceedsSinkCeiling {
            effective_floor: ConfidentialityLevel::Private,
            sink_ceiling: ConfidentialityLevel::Public,
        })
    );
    k.create_address_space(101, ConfidentialityLevel::Public);
    k.attach_thread(1010, 101).expect("attach public thread");
    k.attach_thread(1010, 100)
        .expect("reattach public thread into private AS");
    assert_eq!(k.retained_floor(100), Some(ConfidentialityLevel::Private));
    assert!(k.verify_serialized_history().is_ok());
}

#[test]
fn fos_o8z8_private_read_raced_against_queued_public_output_forbids_private_egress() {
    let mut k = LabelFlowKernel::new();
    k.create_address_space(2, ConfidentialityLevel::Public);
    k.attach_thread(20, 2).expect("attach writer");
    k.attach_thread(21, 2).expect("attach reader");

    // Queue public output BEFORE private read:
    // Case A: zero-copy (shared memory) queued output raced with private read -> blocked at dispatch!
    k.queue_output(100, 20, ConfidentialityLevel::Public, ConfidentialityLevel::Public, false, 48)
        .expect("queue zero-copy public output");
    // Case B: isolated immutable kernel copy captured strictly BEFORE private read -> safe!
    k.queue_output(101, 20, ConfidentialityLevel::Public, ConfidentialityLevel::Public, false, 48)
        .expect("queue isolated copy public output");

    // Private read races in before either output dispatches!
    k.deliver_read(21, ConfidentialityLevel::Private, 256)
        .expect("private read arrives");

    // Zero-copy output sees raised live floor -> MUST fail closed!
    assert!(matches!(
        k.dispatch_output(100, false),
        Err(FlowError::PrivateDataBlockedAtPublicSink {
            as_floor: ConfidentialityLevel::Private,
            ..
        })
    ));
    // Immutable kernel-copied output captured strictly before the read succeeds safely
    assert_eq!(k.dispatch_output(101, true), Ok(48));

    // Any output queued AFTER the private read (even if isolated-copied!) carries Private label -> blocked!
    k.queue_output(102, 20, ConfidentialityLevel::Public, ConfidentialityLevel::Public, true, 96)
        .expect("queue post-read output");
    assert!(matches!(
        k.dispatch_output(102, true),
        Err(FlowError::PrivateDataBlockedAtPublicSink { .. })
    ));
    assert_eq!(k.public_sink_private_bytes, 0);
    assert!(k.verify_serialized_history().is_ok());
}
