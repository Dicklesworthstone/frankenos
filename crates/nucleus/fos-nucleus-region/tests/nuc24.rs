//! `NUC.24 G2` integration tests (`fos-f8r2n`: `fos-oc23`, `fos-khqf`, `fos-po8f`, `fos-nykv`, `fos-swtr`, `fos-go8d`).
#![forbid(unsafe_code)]

use fos_nucleus_region::pty_custody::{InputDisposition, PtyCustody, PtyError, TermiosState};

#[test]
fn fos_oc23_foreground_change_between_auth_and_enqueue_admits_zero_stale_bytes() {
    let mut pty = PtyCustody::new(100, 64);
    let stale_token = pty.current_token();

    // Foreground job changes from PGID 100 -> 200 between authorization and enqueue!
    let fresh_token = pty
        .set_foreground_pgid(1, 200)
        .expect("current keeper changes foreground job");
    assert_ne!(stale_token.pty_generation, fresh_token.pty_generation);

    // Enqueue with stale_token MUST fail closed and admit ZERO bytes to PGID 200!
    assert_eq!(
        pty.enqueue_input("op-stale", stale_token, b"rm -rf /\n", false, None)
            .unwrap_err(),
        PtyError::StaleControllerGeneration {
            expected_pty_gen: fresh_token.pty_generation,
            expected_pgid: 200,
            observed_pty_gen: stale_token.pty_generation,
            observed_pgid: 100,
        }
    );
    assert!(pty.delivered_bytes_for(200).is_empty());
    assert!(pty.delivered_bytes_for(100).is_empty());

    // Fresh token succeeds cleanly
    let ok = pty
        .enqueue_input("op-fresh", fresh_token, b"ls\n", false, None)
        .expect("fresh token delivers");
    assert_eq!(ok.disposition, InputDisposition::DurableFull { accepted_bytes: 3 });
    assert_eq!(pty.delivered_bytes_for(200), b"ls\n");
}

#[test]
fn fos_khqf_buffered_mode_change_before_guardian_replacement_withholds_until_watermark() {
    let mut pty = PtyCustody::new(10, 64);
    let old_tok = pty.current_token();

    // Buffer a mode change (e.g., password prompt disables echo) right before guardian replacement!
    let req_wm = pty.buffer_mode_change_and_begin_takeover(TermiosState {
        canonical: true,
        echo: false,
        vintr_byte: 0x03,
    });

    // Conditional input under pre-replay watermark MUST be withheld!
    assert_eq!(
        pty.enqueue_input("op-cond", old_tok, b"secret\n", false, None)
            .unwrap_err(),
        PtyError::WithheldPendingWatermark {
            required_watermark: req_wm,
            observed_watermark: old_tok.observed_watermark,
        }
    );
    assert!(pty.delivered_bytes_for(10).is_empty());

    // Regression: a second buffered mode change before guardian replay completes MUST
    // advance the required watermark monotonically so a token from the first change stays withheld!
    let req_wm2 = pty.buffer_mode_change_and_begin_takeover(TermiosState {
        canonical: false,
        echo: false,
        vintr_byte: 0x03,
    });
    assert!(req_wm2 > req_wm);
    let mut mid_tok = old_tok;
    mid_tok.observed_watermark = req_wm;
    assert_eq!(
        pty.enqueue_input("op-cond", mid_tok, b"secret\n", false, None)
            .unwrap_err(),
        PtyError::WithheldPendingWatermark {
            required_watermark: req_wm2,
            observed_watermark: req_wm,
        }
    );

    // Once guardian replay catches up, revalidated token with new watermark succeeds
    let new_wm = pty.complete_guardian_replay();
    assert_eq!(new_wm, req_wm2);
    let revalidated = pty.current_token();
    assert_eq!(revalidated.observed_watermark, req_wm2);
    let rec = pty
        .enqueue_input("op-cond", revalidated, b"ok\n", false, None)
        .expect("revalidated input proceeds");
    assert_eq!(rec.disposition, InputDisposition::DurableFull { accepted_bytes: 3 });
}

#[test]
fn fos_po8f_fos_nykv_interrupted_paste_prefix_retirement_and_keeper_rebind_race() {
    let mut pty = PtyCustody::new(50, 128);
    let tok1 = pty.current_token();

    // Interrupt a 10-byte paste after 4 durable bytes -> DurablePrefix(4, exit 10)
    let partial = pty
        .enqueue_input("op-paste-1", tok1, b"0123456789", false, Some(4))
        .expect("partial durable prefix recorded");
    assert_eq!(
        partial.disposition,
        InputDisposition::DurablePrefix {
            accepted_bytes: 4,
            exit_code: 10
        }
    );
    assert_eq!(pty.delivered_bytes_for(50), b"0123");

    // fos-nykv: Race two keeper rebinds after supervisor loss (both expect prior incarnation 1)!
    let winner = pty.rebind_keeper(1).expect("first rebind wins incarnation 2");
    assert_eq!(winner, 2);
    assert_eq!(
        pty.rebind_keeper(1).unwrap_err(),
        PtyError::DisplacedKeeperIncarnation {
            active_incarnation: 2,
            observed_incarnation: 1,
        }
    );
    // Displaced keeper (incarnation 1) CANNOT mutate foreground PGID or termios!
    assert!(matches!(
        pty.set_foreground_pgid(1, 999),
        Err(PtyError::DisplacedKeeperIncarnation { .. })
    ));

    // Original paste status stays queryable across keeper rebind (`pty_input_status`)!
    let queried = pty
        .pty_input_status("op-paste-1")
        .expect("original sequence survives rebind");
    assert_eq!(queried.seq, partial.seq);
    assert_eq!(queried.disposition, partial.disposition);

    // Retire slot via winner incarnation 2 -> redelivery MUST be rejected!
    // Regression: also enqueue two ops and retire ONLY the second — the first MUST stay unretired!
    let tok2 = pty.current_token();
    let op_first = pty
        .enqueue_input("op-first", tok2, b"a", false, None)
        .expect("enqueue first");
    let _op_second = pty
        .enqueue_input("op-second", tok2, b"b", false, None)
        .expect("enqueue second");
    pty.retire_input_slot(winner, "op-second")
        .expect("retire second only");
    assert_eq!(
        pty.enqueue_input("op-first", tok2, b"a", false, None),
        Ok(op_first),
        "retiring a later seq must not falsely retire an earlier unretired slot"
    );
    // Regression: conflicting payload on an active op_key or empty op_key MUST fail closed!
    assert_eq!(
        pty.enqueue_input("op-first", tok2, b"DIFFERENT", false, None)
            .unwrap_err(),
        PtyError::InputSlotBusy
    );
    assert_eq!(
        pty.enqueue_input("", tok2, b"x", false, None).unwrap_err(),
        PtyError::InputSlotBusy
    );
    // Regression: displaced keeper incarnation MUST be rejected even on an existing op_key!
    assert_eq!(
        pty.enqueue_input("op-first", tok1, b"a", false, None)
            .unwrap_err(),
        PtyError::DisplacedKeeperIncarnation {
            active_incarnation: winner,
            observed_incarnation: 1,
        }
    );

    pty.retire_input_slot(winner, "op-paste-1")
        .expect("retire input slot");
    assert_eq!(
        pty.enqueue_input("op-paste-1", tok2, b"0123456789", false, None)
            .unwrap_err(),
        PtyError::OperationRetiredNoRedelivery {
            op_key: "op-paste-1".into(),
            seq: partial.seq,
        }
    );
    assert_eq!(pty.delivered_bytes_for(50), b"0123ab");
}

#[test]
fn fos_swtr_custom_vintr_requires_signal_authority_and_echo_headroom_prevents_partial_admission() {
    let mut pty = PtyCustody::new(77, 8); // tiny 8-byte echo headroom!
    // Set custom VINTR byte to 0x1c (Ctrl-\)
    pty.set_termios(
        1,
        TermiosState {
            canonical: true,
            echo: true,
            vintr_byte: 0x1c,
        },
    )
    .expect("set custom VINTR");
    let tok = pty.current_token();

    // Paste containing custom VINTR without signal authority MUST fail closed!
    assert_eq!(
        pty.enqueue_input("op-vintr-noauth", tok, b"ab\x1ccd", false, None)
            .unwrap_err(),
        PtyError::SignalAuthorityRequired { vintr_byte: 0x1c }
    );
    assert!(pty.delivered_bytes_for(77).is_empty());
    assert!(pty.signals_delivered.is_empty());

    // With signal authority, 5-byte paste succeeds and delivers signal (uses 5 of 8 echo bytes)
    let ok = pty
        .enqueue_input("op-vintr-auth", tok, b"ab\x1ccd", true, None)
        .expect("authorized VINTR succeeds");
    assert_eq!(ok.disposition, InputDisposition::DurableFull { accepted_bytes: 5 });
    assert_eq!(pty.signals_delivered, vec![(77, 0x1c)]);

    // Next 6-byte write exceeds remaining 3 bytes of echo headroom -> ZERO partial bytes admitted!
    assert_eq!(
        pty.enqueue_input("op-echo-overflow", tok, b"123456", false, None)
            .unwrap_err(),
        PtyError::EchoHeadroomExhausted {
            needed: 6,
            available: 3
        }
    );
    assert_eq!(
        pty.delivered_bytes_for(77),
        b"ab\x1ccd",
        "echo headroom exhaustion must admit zero partial bytes"
    );
}

/// `fos-gmu0o.7`: five changes no test above notices. A new terminal echoes, so
/// its echo room limits input; each input gets the next sequence number; the
/// highest retired number is kept; a takeover withholds input even from a
/// token that claims the new watermark; the termios of the takeover is the one
/// that holds after the replay.
#[test]
fn fos_gmu0o_7_pty_echo_default_takeover_replay_sequence_and_retirement_hold() {
    let mut pty = PtyCustody::new(5, 4);
    let tok = pty.current_token();
    assert_eq!(
        pty.enqueue_input("too-long", tok, b"hello", false, None)
            .unwrap_err(),
        PtyError::EchoHeadroomExhausted {
            needed: 5,
            available: 4
        }
    );
    let first = pty
        .enqueue_input("fits", tok, b"abc", false, None)
        .expect("three bytes fit in four of echo room");
    assert_eq!(pty.echo_used, 3);
    let second = pty
        .enqueue_input("last-byte", tok, b"d", false, None)
        .expect("the last byte of echo room");
    assert_eq!(second.seq, first.seq + 1);

    assert_eq!(pty.retire_input_slot(1, "last-byte"), Ok(second.seq));
    assert_eq!(pty.retire_input_slot(1, "fits"), Ok(first.seq));
    assert_eq!(
        pty.retired_seq, second.seq,
        "an older retirement keeps the highest"
    );
    assert_eq!(pty.retire_input_slot(1, "never-sent"), Ok(second.seq));

    let mut pty = PtyCustody::new(9, 64);
    let next = TermiosState {
        canonical: false,
        echo: false,
        vintr_byte: 0x1c,
    };
    let required = pty.buffer_mode_change_and_begin_takeover(next);
    let mut ahead = pty.current_token();
    ahead.observed_watermark = required;
    assert_eq!(
        pty.enqueue_input("during-replay", ahead, b"x", false, None)
            .unwrap_err(),
        PtyError::WithheldPendingWatermark {
            required_watermark: required,
            observed_watermark: required,
        }
    );
    assert!(pty.delivered_bytes_for(9).is_empty());

    assert_eq!(pty.complete_guardian_replay(), required);
    assert_eq!(pty.termios, next);
    let tok = pty.current_token();
    pty.enqueue_input("old-ctrl-c", tok, b"\x03", false, None)
        .expect("0x03 is plain input once VINTR is 0x1c");
    assert_eq!(
        pty.enqueue_input("new-intr", tok, b"\x1c", false, None)
            .unwrap_err(),
        PtyError::SignalAuthorityRequired { vintr_byte: 0x1c }
    );
    assert_eq!(pty.echo_used, 0, "no echo room is taken with echo off");
    assert_eq!(pty.delivered_bytes_for(9), b"\x03");
}
