//! `GFT.04 G2` integration tests (`fos-3iai1`: `fos-tzap`, `fos-jsup`, `fos-h73n`, `fos-1onx`, `fos-93a3`).
#![forbid(unsafe_code)]

use fos_nucleus_region::graft_signals::{
    ControllingSession, IoInterruptOutcome, ProcRunState, SA_RESTART, SIGCONT, SIGHUP, SIGINT,
    SIGKILL, SIGSTOP, SIGTSTP, SIGUSR1, SIGUSR2, SigAction, SignalProcess, sig_bit,
};

#[test]
fn fos_tzap_signal_mask_order_and_writable_ucontext_sigreturn() {
    fos_nucleus_region::graft_tier0::verify_generated_abi_dispatch_both_isas()
        .expect("missing generated syscall number for architecture and call");
    let mut p = SignalProcess::new(10, 10, 10, 0x4000);
    // Block SIGUSR2, leave SIGUSR1 unblocked; handler for SIGUSR1 masks SIGINT while running
    p.set_blocked_mask(sig_bit(SIGUSR2));
    assert!(p.install_action(
        SIGUSR1,
        SigAction {
            handler_addr: 0x9000,
            sa_mask: sig_bit(SIGINT),
            sa_flags: 0,
        }
    ));
    p.queue_signal(SIGUSR2);
    p.queue_signal(SIGUSR1);

    // Only unblocked SIGUSR1 delivers; SIGUSR2 stays pending!
    let frame = p.deliver_next().expect("SIGUSR1 must deliver");
    assert_eq!(frame.sig, SIGUSR1);
    assert_eq!(frame.handler_addr, 0x9000);
    assert_eq!(
        frame.active_mask_in_handler,
        sig_bit(SIGUSR2) | sig_bit(SIGINT) | sig_bit(SIGUSR1)
    );
    assert!(
        p.deliver_next().is_none(),
        "blocked SIGUSR2 must remain pending"
    );

    // Handler edits writable ucontext (changes PC & unblocks SIGUSR2, tries to block SIGKILL/SIGSTOP)
    let mut edited = frame.ucontext;
    edited.pc = 0x4080;
    edited.saved_sigmask = sig_bit(SIGKILL) | sig_bit(SIGSTOP); // must be stripped!
    p.sigreturn(edited);
    assert_eq!(p.pc, 0x4080);
    assert_eq!(
        p.blocked_mask, 0,
        "SIGKILL/SIGSTOP cannot be blocked via sigreturn"
    );

    // Now previously-blocked SIGUSR2 becomes immediately deliverable!
    assert!(p.deliver_next().is_none()); // default handler logs SIGUSR2
    assert_eq!(p.delivered_log, vec![SIGUSR1, SIGUSR2]);

    // Regression: stopped process must NOT deliver SIGUSR1 until SIGCONT resumes it,
    // custom SIGCONT handler must log SIGCONT exactly once, and SIGKILL still kills while stopped!
    assert!(p.install_action(
        SIGCONT,
        SigAction {
            handler_addr: 0x9100,
            sa_mask: 0,
            sa_flags: 0,
        }
    ));
    p.queue_signal(SIGSTOP);
    assert!(p.deliver_next().is_none());
    assert_eq!(p.state, ProcRunState::Stopped(SIGSTOP));
    p.queue_signal(SIGUSR1);
    assert!(
        p.deliver_next().is_none(),
        "stopped process must hold non-SIGKILL signals pending until SIGCONT"
    );
    assert_eq!(p.state, ProcRunState::Stopped(SIGSTOP));
    p.queue_signal(SIGCONT);
    assert_eq!(p.state, ProcRunState::Running);
    // SIGUSR1 (10) < SIGCONT (18): both deliver in ascending order, with SIGCONT logged once!
    let f1 = p.deliver_next().expect("resumed SIGUSR1");
    assert_eq!(f1.sig, SIGUSR1);
    p.sigreturn(f1.ucontext);
    let f2 = p.deliver_next().expect("custom SIGCONT handler");
    assert_eq!(f2.sig, SIGCONT);
    assert_eq!(
        p.delivered_log.iter().filter(|&&s| s == SIGCONT).count(),
        1,
        "custom SIGCONT handler must not double-log SIGCONT"
    );
    p.sigreturn(f2.ucontext);
    // SIGKILL still terminates a stopped process immediately!
    p.queue_signal(SIGSTOP);
    assert!(p.deliver_next().is_none());
    assert_eq!(p.state, ProcRunState::Stopped(SIGSTOP));
    p.queue_signal(SIGKILL);
    assert!(p.deliver_next().is_none());
    assert_eq!(p.state, ProcRunState::Terminated(SIGKILL));

    // Regression: queuing SIGSTOP discards any pending SIGCONT (symmetric to SIGCONT clearing
    // SIGSTOP), unhandled SIGCONT leaves no phantom pending bit, and SIGKILL preempts lower-numbered
    // catchable signals such as SIGINT!
    let mut p2 = SignalProcess::new(20, 20, 20, 0x5000);
    p2.set_blocked_mask(sig_bit(SIGCONT));
    assert!(p2.install_action(
        SIGCONT,
        SigAction {
            handler_addr: 0x9200,
            sa_mask: 0,
            sa_flags: 0,
        }
    ));
    p2.queue_signal(SIGCONT);
    assert_ne!(p2.pending_mask & sig_bit(SIGCONT), 0);
    p2.queue_signal(SIGSTOP);
    assert_eq!(
        p2.pending_mask & sig_bit(SIGCONT),
        0,
        "queuing SIGSTOP must discard pending SIGCONT"
    );
    assert!(p2.deliver_next().is_none());
    assert_eq!(p2.state, ProcRunState::Stopped(SIGSTOP));
    p2.set_blocked_mask(0);
    p2.queue_signal(SIGCONT);
    assert_eq!(p2.state, ProcRunState::Running);
    let f_cont = p2.deliver_next().expect("fresh SIGCONT delivers once");
    assert_eq!(f_cont.sig, SIGCONT);
    p2.sigreturn(f_cont.ucontext);

    // Unhandled SIGCONT while blocked does not leave a phantom pending bit!
    let mut p3 = SignalProcess::new(30, 30, 30, 0x6000);
    p3.set_blocked_mask(sig_bit(SIGCONT));
    p3.queue_signal(SIGCONT);
    assert_eq!(p3.pending_mask & sig_bit(SIGCONT), 0);

    // SIGKILL (9) must terminate immediately ahead of pending lower-numbered SIGINT (2)!
    assert!(p3.install_action(
        SIGINT,
        SigAction {
            handler_addr: 0x9300,
            sa_mask: 0,
            sa_flags: 0,
        }
    ));
    p3.queue_signal(SIGINT);
    p3.queue_signal(SIGKILL);
    assert!(
        p3.deliver_next().is_none(),
        "SIGKILL must preempt pending SIGINT handler"
    );
    assert_eq!(p3.state, ProcRunState::Terminated(SIGKILL));
}

#[test]
fn fos_jsup_fos_1onx_job_control_foreground_switch_and_pty_hangup() {
    let mut sess = ControllingSession::new(1, 100);
    sess.add_process(SignalProcess::new(100, 100, 1, 0x1000)); // job A
    sess.add_process(SignalProcess::new(200, 200, 1, 0x2000)); // job B

    // Stop foreground job A with SIGTSTP -> only job A stops, job B unaffected!
    assert_eq!(sess.send_terminal_signal(SIGTSTP), vec![100]);
    assert_eq!(
        sess.process(100).unwrap().state,
        ProcRunState::Stopped(SIGTSTP)
    );
    assert_eq!(sess.process(200).unwrap().state, ProcRunState::Running);

    // Move job B into foreground (`fos-1onx`) -> terminal SIGINT hits ONLY job B!
    assert!(sess.tcsetpgrp(200));
    assert_eq!(sess.send_terminal_signal(SIGINT), vec![200]);
    assert_eq!(
        sess.process(200).unwrap().state,
        ProcRunState::Terminated(SIGINT)
    );
    assert_eq!(
        sess.process(100).unwrap().state,
        ProcRunState::Stopped(SIGTSTP),
        "displaced group 100 must not receive SIGINT"
    );

    // Foreground & resume job A (`fos-jsup`), then trigger PTY hangup!
    assert!(sess.tcsetpgrp(100));
    // Regression: foreign-session process with same pgid=100 MUST NOT be resumed by session 1!
    let mut foreign = SignalProcess::new(300, 100, 99, 0x3000);
    foreign.state = ProcRunState::Stopped(SIGSTOP);
    sess.add_process(foreign);
    assert_eq!(sess.resume_pgrp(100), vec![100]);
    assert_eq!(sess.process(100).unwrap().state, ProcRunState::Running);
    assert_eq!(
        sess.process(300).unwrap().state,
        ProcRunState::Stopped(SIGSTOP)
    );
    // Regression: SIGCONT logged once (never double-logged on queue + deliver)!
    assert_eq!(
        sess.process(100)
            .unwrap()
            .delivered_log
            .iter()
            .filter(|&&s| s == SIGCONT)
            .count(),
        1
    );

    let hup_recipients = sess.pty_hangup();
    assert!(hup_recipients.contains(&100));
    assert_eq!(
        sess.process(100).unwrap().state,
        ProcRunState::Terminated(SIGHUP)
    );
    // Regression: terminated process refuses further signal delivery and SIGCONT log pollution!
    let log_len_before = sess.process(100).unwrap().delivered_log.len();
    sess.process_mut(100).unwrap().queue_signal(SIGCONT);
    sess.process_mut(100).unwrap().queue_signal(SIGUSR1);
    assert!(sess.process_mut(100).unwrap().deliver_next().is_none());
    assert_eq!(
        sess.process(100).unwrap().delivered_log.len(),
        log_len_before
    );
    // Regression: hung-up terminal must not deliver further terminal signals or notify terminated procs!
    assert!(sess.send_terminal_signal(SIGINT).is_empty());
    assert!(sess.pty_hangup().is_empty());
    assert!(sess.process(100).unwrap().delivered_log.contains(&SIGCONT));
    assert!(sess.process(100).unwrap().delivered_log.contains(&SIGHUP));
}

#[test]
fn fos_h73n_sa_restart_vs_eintr_never_duplicates_partial_io_progress() {
    let mut p = SignalProcess::new(50, 50, 50, 0x3000);
    p.install_action(
        SIGUSR1,
        SigAction {
            handler_addr: 0x7000,
            sa_mask: 0,
            sa_flags: SA_RESTART,
        },
    );
    p.install_action(
        SIGUSR2,
        SigAction {
            handler_addr: 0x7100,
            sa_mask: 0,
            sa_flags: 0,
        },
    );

    // 0 bytes transferred: SA_RESTART restarts; non-SA_RESTART returns EINTR
    assert_eq!(
        p.interrupt_blocking_io(SIGUSR1, 0),
        IoInterruptOutcome::RestartSyscall
    );
    assert_eq!(
        p.interrupt_blocking_io(SIGUSR2, 0),
        IoInterruptOutcome::Eintr
    );

    // Partial progress (> 0 bytes): BOTH return ShortReturn(17) without restarting or duplicating!
    assert_eq!(
        p.interrupt_blocking_io(SIGUSR1, 17),
        IoInterruptOutcome::ShortReturn(17)
    );
    assert_eq!(
        p.interrupt_blocking_io(SIGUSR2, 17),
        IoInterruptOutcome::ShortReturn(17)
    );
}

/// A caught signal moves the process to its handler, and `sigreturn` brings it back;
/// SIGKILL ends it and is recorded as delivered (`fos-gmu0o.7`).
#[test]
fn fos_gmu0o_7_a_caught_signal_runs_the_handler_next_and_sigkill_is_recorded() {
    let mut p = SignalProcess::new(40, 40, 40, 0x4000);
    assert!(p.install_action(
        SIGUSR1,
        SigAction {
            handler_addr: 0x9000,
            sa_mask: 0,
            sa_flags: 0,
        }
    ));
    p.queue_signal(SIGUSR1);
    let frame = p.deliver_next().expect("SIGUSR1 must deliver");
    assert_eq!(frame.ucontext.pc, 0x4000);
    assert_eq!(p.pc, 0x9000, "the handler runs next");
    p.sigreturn(frame.ucontext);
    assert_eq!(p.pc, 0x4000);
    p.queue_signal(SIGKILL);
    assert!(p.deliver_next().is_none());
    assert_eq!(p.state, ProcRunState::Terminated(SIGKILL));
    assert_eq!(p.delivered_log, vec![SIGUSR1, SIGKILL]);
}
