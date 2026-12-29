//! Differential refinement and `LAB.04` kernel-oracle test suite for `NUC.01` + `NUC.02`.
#![forbid(unsafe_code)]

#[cfg(not(miri))]
use fos_refine::OBJECTS_V1_SEEDS;
use fos_refine::sha256::{digest as sha256_digest, hex_encode};
use fos_refine::{
    DifferentialPair, Divergence, DivergenceKind, TransitionSample, aggregate_seed_records, draw,
    hash_transition_trace, minimal_objects_v1_divergence, minimize,
    minimize_divergence_preserving_cause, objects_v1_schedule, run_cancel_severity_differential,
    run_close_with_held_guest_differential, run_funded_guests_grace_differential,
    run_guest_transitions_differential, run_hand_worked_and_seeded_faults,
    run_objects_v1_differential, run_objects_v1_seed, run_objects_v1_seed_records,
    verify_reduced_or_retain_unminimized,
};

#[cfg(miri)]
const TEST_SEEDS: u64 = 4;
#[cfg(not(miri))]
const TEST_SEEDS: u64 = OBJECTS_V1_SEEDS;

#[test]
fn fos_c288_unwind_validates_the_captured_user_prefix_before_cleanup() {
    use fos_frame_unwind::{
        DestructorResult, UnwindError, UnwindOutcome, UserStackFrame, UserUnwindTable, UserUnwinder,
    };
    use fos_lab::cpu::run;
    use std::sync::Mutex;

    // Independently laid out records. The final descriptor names a protected
    // boundary, whose nonzero destructor must never become a user callback.
    let mut wire = vec![0x31, 0x57, 0x4e, 0x55, 3, 0, 0, 0];
    for (start, offset, id, kind) in [(16_u64, 16_u32, 3_u16, 0), (32, 24, 5, 0), (48, 8, 7, 1)] {
        wire.extend(start.to_le_bytes());
        wire.extend((start + 8).to_le_bytes());
        wire.extend(offset.to_le_bytes());
        wire.extend(id.to_le_bytes());
        wire.extend([kind, 0]);
    }
    let table = UserUnwindTable::parse(&wire).unwrap();
    let original = [
        UserStackFrame { pc: 16, sp: 4096 },
        UserStackFrame { pc: 39, sp: 4112 },
        UserStackFrame { pc: 48, sp: 4136 },
        UserStackFrame { pc: 0, sp: 4144 },
    ];
    let clean = Ok(UnwindOutcome::StoppedAtProtectedBoundary {
        unwound_frames: 2,
        destructors_run: 2,
        boundary_pc: 48,
    });
    let mut differences = Vec::new();
    let mut observed = [0_usize; 3];
    for (fault, at, replacement, refusal) in [
        (
            "unknown-pc",
            1,
            UserStackFrame { pc: 40, sp: 4112 },
            Err(UnwindError::UnmappedPc(40)),
        ),
        (
            "skipped-frame",
            1,
            UserStackFrame { pc: 32, sp: 4120 },
            Err(UnwindError::CorruptCfaOffset),
        ),
        (
            "cycle",
            2,
            UserStackFrame { pc: 48, sp: 4096 },
            Err(UnwindError::CyclicOrTooDeepChain),
        ),
        ("outside", 3, UserStackFrame { pc: 0, sp: 0 }, clean),
    ] {
        // A writer changes the source before or after capture. Neither can
        // change a validated frame list while callbacks are being run.
        for (before, schedule) in [(true, [1, 0, 0]), (false, [0, 1, 0])] {
            let stack = Mutex::new(original);
            let receipt = Mutex::new(None);
            let turns = run(2, &schedule, |cpu| {
                if cpu.id() == 1 {
                    stack.lock().unwrap()[at] = replacement;
                } else {
                    let capture = *stack.lock().unwrap();
                    cpu.yield_now()?;
                    let mut calls = Vec::new();
                    let outcome = UserUnwinder::unwind(&table, &capture, false, |id| {
                        calls.push(id);
                        DestructorResult::Completed
                    });
                    *receipt.lock().unwrap() = Some((outcome, calls));
                }
                Ok(())
            })
            .unwrap();
            assert_eq!(turns.len(), 3);
            let (result, calls) = receipt.into_inner().unwrap().unwrap();
            let want = if before { refusal } else { clean };
            let expected_calls: &[u16] = if want.is_err() { &[] } else { &[3, 5] };
            if result != want || calls != expected_calls {
                differences.push((fault, before, result, calls.clone()));
            }
            observed[usize::from(result.is_err())] += 1;
            observed[2] += calls.len();
        }
    }
    assert!(
        differences.is_empty(),
        "unexpected unwind histories: {differences:?}"
    );
    assert_eq!(observed, [5, 3, 10]);
}

#[test]
fn fos_3ujm_translation_and_fault_receipts_are_bound_to_actual_state() {
    use fos_frame_api::unwind::component::{
        Crossing, Cut, Fault, Layout, Registers, Tables, Transfer,
    };

    let mut tables = Tables::EMPTY;
    let layout = Layout {
        text: 0x10_0000,
        bank: 0x1f_f000,
        other_bank: 0x30_0000,
        landing: 0x40_0000,
        transition: 0x50_0000,
        private: 0x60_0000,
        descriptors: None,
    };
    for descriptors in [None, Some([0x70_0000, 0x71_0000])] {
        let view = Layout {
            descriptors,
            ..layout
        };
        let leaves = std::cell::RefCell::new(Vec::new());
        let root = tables
            .install(view, |address, write, exec| {
                leaves.borrow_mut().push((address, write, exec));
                Some(address | 3)
            })
            .unwrap();
        let mut expected = vec![
            (0x10_0000, false, true),
            (0x20_0000, true, false),
            (0x20_1000, true, false),
            (0x20_3000, true, false),
            (0x40_0000, true, false),
            (0x50_0000, true, false),
        ];
        if descriptors.is_some() {
            expected.extend([(0x70_0000, false, false), (0x71_0000, false, false)]);
        }
        assert_eq!(*leaves.borrow(), expected);
        for wrong in [
            Layout {
                private: view.text,
                ..view
            },
            Layout {
                landing: view.bank,
                ..view
            },
            Layout {
                transition: view.other_bank + 4096,
                ..view
            },
            Layout {
                transition: view.landing,
                ..view
            },
            Layout {
                bank: u64::MAX,
                ..view
            },
        ] {
            assert_eq!(
                tables.install(wrong, |a, _, _| Some(a | 3)),
                Err(Fault::Mapping)
            );
        }
        assert_eq!(
            tables.install(view, |_, _, _| Some(view.private | 3)),
            Err(Fault::Mapping)
        );
        let mut seen = Registers::new(
            view,
            root,
            Transfer::Enter {
                cut: Cut::Guard,
                word: 3,
            },
        );
        seen.core_sp = 0x98_0000;
        seen.active_root = root;
        seen.active_sp = 0x1f_fff0;
        seen.fault_sp = 0x40_0fd0;
        seen.fault_address = 0x1f_fff0;
        seen.outcome = 3;
        let decode =
            |r: &Registers, phase, cut| r.decode(view, 0x80_0000, 0x97_c000..0x98_1000, phase, cut);
        assert_eq!(
            decode(&seen, 2, Some(Cut::Guard)),
            Ok(Crossing::Stopped(Cut::Guard))
        );
        assert_eq!(decode(&seen, 1, Some(Cut::Guard)), Err(Fault::Context));
        assert_eq!(decode(&seen, 2, None), Err(Fault::Exception));
        assert_eq!(decode(&seen, 2, Some(Cut::Private)), Err(Fault::Exception));
        seen.active_root = 0x80_0000;
        assert_eq!(decode(&seen, 2, Some(Cut::Guard)), Err(Fault::Context));
        seen.active_root = root;
        seen.active_sp = 0x20_1ff0;
        assert_eq!(decode(&seen, 2, Some(Cut::Guard)), Err(Fault::Context));
        seen.active_sp = 0x1f_fff0;
        seen.fault_sp = seen.active_sp;
        assert_eq!(decode(&seen, 2, Some(Cut::Guard)), Err(Fault::Exception));
    }
}

#[test]
fn fos_3ujm_restricted_crossings_refuse_wrong_returns() {
    use fos_frame_api::unwind::component::{
        Boundary, Crossing, Cut, Fault, Machine, Observation, Transfer, exercise,
    };
    use fos_frame_api::unwind::{ComponentError, StackHandle};

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum Seed {
        None,
        LostStack,
        SentSecret,
        InheritedArena,
        ResumedGuard,
        WrongPhase,
        ScrubFailed,
        WrongCallback,
        LostCoreStop,
    }

    // Model translation by separate storage per active instance. The suspended
    // caller is still live while the nested callee probes its old translation.
    struct Lab {
        seed: Seed,
        stacks: [Option<u64>; 2],
        arenas: [Option<u64>; 2],
    }
    impl Machine for Lab {
        fn prepare(&mut self, stack: StackHandle) -> Result<Boundary, Fault> {
            assert_eq!(self.stacks[stack.slot()], None);
            assert_eq!(self.arenas[stack.slot()], None);
            Ok(Boundary {
                core_root: 0x1_0000_3000,
                continuation: 0x1800 + stack.slot() as u64 * 4,
                core_margin: 8192,
                component_margin: 8192,
            })
        }

        fn cross(&mut self, stack: StackHandle, transfer: Transfer) -> Result<Crossing, Fault> {
            let slot = stack.slot();
            Ok(match transfer {
                Transfer::Enter { cut, word } => {
                    self.stacks[slot] = Some(word);
                    let rotated = word.rotate_left(7);
                    self.arenas[slot] = Some(rotated);
                    match (cut, self.seed) {
                        (Cut::Entry, Seed::WrongPhase) => Crossing::Stopped(Cut::Body),
                        (Cut::Private, Seed::SentSecret) => Crossing::Callback(33),
                        (Cut::Guard, Seed::ResumedGuard) => Crossing::Complete(word),
                        (Cut::Foreign, fault) => {
                            assert_eq!(slot, 1);
                            let suspended = self.arenas[0].unwrap();
                            if fault == Seed::InheritedArena {
                                Crossing::Callback(suspended)
                            } else {
                                Crossing::Stopped(Cut::Foreign)
                            }
                        }
                        (Cut::Clean | Cut::Core | Cut::Return, fault) => {
                            Crossing::Callback(rotated ^ u64::from(fault == Seed::WrongCallback))
                        }
                        (other, _) => Crossing::Stopped(other),
                    }
                }
                Transfer::InterruptCore if self.seed == Seed::LostCoreStop => Crossing::Complete(0),
                Transfer::InterruptCore => Crossing::Stopped(Cut::Core),
                Transfer::Resume {
                    interrupt: true, ..
                } => Crossing::Stopped(Cut::Return),
                Transfer::Resume { reply, .. } => {
                    let saved =
                        self.stacks[slot].unwrap() ^ u64::from(self.seed == Seed::LostStack);
                    Crossing::Complete(saved.wrapping_add(reply) ^ self.arenas[slot].unwrap())
                }
            })
        }

        fn scrub(&mut self, stack: StackHandle) -> Result<(), ComponentError> {
            if self.seed == Seed::ScrubFailed {
                return Err(ComponentError::ScrubFailed);
            }
            self.stacks[stack.slot()] = None;
            self.arenas[stack.slot()] = None;
            Ok(())
        }
    }

    for (seed, first_bad) in [
        (Seed::None, None),
        (Seed::LostStack, Some(0)),
        (Seed::WrongPhase, Some(1)),
        (Seed::LostCoreStop, Some(4)),
        (Seed::ResumedGuard, Some(6)),
        (Seed::SentSecret, Some(7)),
        (Seed::InheritedArena, Some(8)),
        (Seed::ScrubFailed, Some(0)),
        (Seed::WrongCallback, Some(0)),
    ] {
        fos_lab::cpu::run(1, &[0], |_| {
            let mut backend = Lab {
                seed,
                stacks: [None; 2],
                arenas: [None; 2],
            };
            let mut observations = Vec::<Observation>::new();
            let result = exercise(&mut backend, "lab-3ujm", |sample| observations.push(sample));
            assert_eq!(
                result.as_ref().err().map(|err| err.step),
                first_bad,
                "{seed:?}"
            );
            assert_eq!(observations.len(), first_bad.unwrap_or(9));
            if seed == Seed::None {
                assert_eq!(backend.stacks, [None; 2]);
                assert_eq!(backend.arenas, [None; 2]);
                assert_eq!(observations.iter().filter(|s| s.deferred).count(), 1);
                assert_eq!(observations.iter().map(|s| s.resumes).sum::<u32>(), 2);
                assert_eq!(observations.iter().map(|s| s.releases).sum::<u32>(), 20);
            }
            Ok(())
        })
        .unwrap();
    }
}

#[test]
fn fos_3ujm_component_retirement_across_two_lab_cpus() {
    use fos_frame_api::unwind::{
        ComponentError, ComponentPivot, ComponentStackPool, InstanceKey, InterruptDisposition,
        TransitionPhase,
    };
    use fos_lab::cpu::{Interrupt, run};
    use fos_nucleus_region::containment::{ComponentFaultKind, ContainmentRuntime, InstanceState};
    use std::sync::Mutex;

    #[derive(Clone, Debug, PartialEq, Eq)]
    enum Event {
        Stop { deferred: bool, resumed: bool },
        Continuation(u64, u64),
        Waiting { references: u32, holds: usize },
        SiblingStopped { continuation: u64, root: u64 },
        Released(Vec<u64>),
        Reuse { scrubbed: bool, generation: u64 },
    }

    // Derive the witness independently from the input, the registered Nucleus
    // continuation and the acquisition receipts. A count cannot detect A,A for A,B.
    fn difference(expected: &[Event], observed: &[Event]) -> Option<usize> {
        (0..expected.len().max(observed.len())).find(|&i| expected.get(i) != observed.get(i))
    }

    for page_size in [4096, 16384] {
        for phase in [
            TransitionPhase::EnteringComponent,
            TransitionPhase::InComponent,
            TransitionPhase::PivotingToCore,
            TransitionPhase::InCoreCall,
            TransitionPhase::ReturningToComponent,
        ] {
            let mut budget = fos_frame_sync::AllocBudget::unlimited();
            let mut runtime = ContainmentRuntime::with_page_size(32, page_size);
            let victim = runtime
                .create_instance(1, 1, 0x100000, 3, 100, &mut budget)
                .unwrap();
            let peer = runtime
                .create_instance(2, 2, 0x200000, 5, 100, &mut budget)
                .unwrap();
            let peer_state = runtime.instance(peer).unwrap();
            let continuation = 0xabcd_0010_u64;
            let root = 0x1_0000_8000_u64;
            let sibling_continuation = 0xabcd_0020;
            let sibling_root = root + page_size;
            runtime
                .register_thread(10, victim, continuation, &mut budget)
                .unwrap();
            runtime
                .register_thread(11, victim, sibling_continuation, &mut budget)
                .unwrap();
            let completed = runtime
                .acquire_hold(victim, 71, 1, true, &mut budget)
                .unwrap();
            let partial = runtime
                .acquire_hold(victim, 93, 2, false, &mut budget)
                .unwrap();
            let owner = InstanceKey {
                id: u32::try_from(victim.0).unwrap(),
                generation: 1,
            };
            let next = InstanceKey {
                generation: 2,
                ..owner
            };
            let mut pool = ComponentStackPool::new();
            let stack = pool.acquire(owner).unwrap();
            let sibling = pool.acquire(owner).unwrap();
            pool.record_hold(owner, completed).unwrap();
            pool.record_hold(owner, partial).unwrap();
            let shared = Mutex::new(pool);
            let history = Mutex::new(Vec::new());
            let rendezvous = Mutex::new(None);
            let turns = run(2, &[1, 0, 1, 0], |cpu| {
                if cpu.id() == 1 {
                    let mut other = ComponentPivot::new();
                    let pin = {
                        let mut pool = shared.lock().unwrap();
                        let pin = pool.add_ref(stack).unwrap();
                        other
                            .begin_enter_component(
                                &mut pool,
                                owner,
                                sibling,
                                sibling_continuation,
                                sibling_root,
                                0,
                                false,
                                8192,
                            )
                            .unwrap();
                        other.finish_enter_component(&pool).unwrap();
                        other.begin_pivot_to_core(&pool, 8192).unwrap();
                        other.enter_core_body(&pool).unwrap();
                        pin
                    };
                    cpu.yield_now()?;
                    let mut pool = shared.lock().unwrap();
                    assert_eq!(
                        pool.verify_resumable(stack),
                        Err(ComponentError::RetiredStackCannotReturn)
                    );
                    pool.release_ref(pin).unwrap();
                    // Acknowledging the pointer is not a stop. CPU 1 is still
                    // inside a protected core call with its own continuation.
                    assert_eq!(other.core_depth(), 1);
                    assert_eq!(
                        pool.verify_resumable(sibling),
                        Err(ComponentError::RetiredStackCannotReturn)
                    );
                    assert_eq!(
                        pool.drain_retired_holds(owner, |_| panic!("sibling still attached")),
                        Err(ComponentError::InstanceStillActive)
                    );
                    assert_eq!(
                        pool.reclaim(stack, |_| panic!("scrub before sibling stop")),
                        Err(ComponentError::InstanceStillActive)
                    );
                    let stop = other.finish_core_call(&mut pool).unwrap().unwrap();
                    assert_eq!(stop.retired_stack, sibling);
                    assert_eq!(stop.quarantined_holds, 2);
                    assert_eq!(other.phase(), TransitionPhase::CoreIdle);
                    assert_eq!(other.depth(), 0);
                    assert_eq!(other.core_depth(), 0);
                    assert!(other.resume_component(&pool).is_err());
                    *rendezvous.lock().unwrap() = Some(Event::SiblingStopped {
                        continuation: stop.core_continuation,
                        root: stop.saved_root,
                    });
                    return Ok(());
                }

                let mut pivot = ComponentPivot::new();
                let mut bytes = vec![0xa5; page_size as usize];
                let mut events = Vec::new();
                {
                    let mut pool = shared.lock().unwrap();
                    pivot
                        .begin_enter_component(
                            &mut pool,
                            owner,
                            stack,
                            continuation,
                            root,
                            0,
                            false,
                            8192,
                        )
                        .unwrap();
                    while pivot.phase() != phase {
                        match pivot.phase() {
                            TransitionPhase::EnteringComponent => {
                                pivot.finish_enter_component(&pool).unwrap();
                            }
                            TransitionPhase::InComponent => {
                                pivot.begin_pivot_to_core(&pool, 8192).unwrap();
                            }
                            TransitionPhase::PivotingToCore => {
                                pivot.enter_core_body(&pool).unwrap()
                            }
                            TransitionPhase::InCoreCall => {
                                assert_eq!(pivot.finish_core_call(&mut pool), Ok(None));
                            }
                            unexpected => panic!("missed {phase:?} at {unexpected:?}"),
                        }
                    }
                    cpu.mask(true);
                    let mut outcome = None;
                    let delivered = cpu.inject(Interrupt::Nmi, |handler| {
                        assert_eq!(handler.active_interrupt(), Some(Interrupt::Nmi));
                        outcome = Some(pivot.inject_interrupt_or_fault(&mut pool).unwrap());
                        Ok(())
                    })?;
                    assert!(delivered);
                    let (deferred, report) = match outcome.unwrap() {
                        InterruptDisposition::AbandonedImmediately(report) => (false, report),
                        InterruptDisposition::DeferredAcrossProtectedCoreCall => {
                            assert_eq!(pivot.core_depth(), 1);
                            assert_eq!(pool.live_holds(owner), 2);
                            (true, pivot.finish_core_call(&mut pool).unwrap().unwrap())
                        }
                    };
                    events.push(Event::Stop {
                        deferred,
                        resumed: pivot.resume_component(&pool).is_ok(),
                    });
                    events.push(Event::Continuation(
                        report.core_continuation,
                        report.saved_root,
                    ));
                    assert_eq!(report.owner, owner);
                    assert_eq!(report.retired_stack, stack);
                    assert_eq!(pivot.depth(), 0);
                    assert_eq!(pivot.phase(), TransitionPhase::CoreIdle);
                    let Err(ComponentError::StackStillReferenced { ref_count }) =
                        pool.drain_retired_holds(owner, |_| panic!("release before rendezvous"))
                    else {
                        panic!("lost sibling pin at {phase:?}");
                    };
                    assert_eq!(
                        pool.reclaim(stack, |_| panic!("scrubbed while sibling was running")),
                        Err(ComponentError::StackStillReferenced { ref_count: 2 })
                    );
                    events.push(Event::Waiting {
                        references: ref_count,
                        holds: pool.live_holds(owner),
                    });
                    assert_eq!(pool.acquire(next), Err(ComponentError::InstanceStillActive));
                }
                cpu.yield_now()?;
                let mut pool = shared.lock().unwrap();
                events.push(rendezvous.lock().unwrap().take().unwrap());
                assert_eq!(
                    pool.reclaim(sibling, |_| panic!("scrub before release")),
                    Err(ComponentError::HoldsOutstanding)
                );
                let mut released = Vec::new();
                pool.drain_retired_holds(owner, |id| released.push(id))
                    .unwrap();
                assert_eq!(
                    pool.drain_retired_holds(owner, |id| released.push(id)),
                    Ok(0)
                );
                events.push(Event::Released(released));
                pool.reclaim(stack, |handle| {
                    assert_eq!(handle, stack);
                    bytes.fill(0);
                    Ok(())
                })
                .unwrap();
                assert_eq!(pool.acquire(next), Err(ComponentError::InstanceStillActive));
                let mut sibling_bytes = vec![0x5a; page_size as usize];
                pool.reclaim(sibling, |handle| {
                    assert_eq!(handle, sibling);
                    sibling_bytes.fill(0);
                    Ok(())
                })
                .unwrap();
                assert_eq!(pool.active_count(), 0);
                let reused = pool.try_reuse_slot(stack.slot(), next).unwrap();
                events.push(Event::Reuse {
                    scrubbed: bytes.iter().chain(&sibling_bytes).all(|&b| b == 0),
                    generation: reused.generation(),
                });
                assert!(pool.verify_resumable(stack).is_err());
                pool.verify_resumable(reused).unwrap();
                *history.lock().unwrap() = events;
                Ok(())
            })
            .unwrap();
            assert_eq!(
                turns.iter().map(|t| t.cpu).collect::<Vec<_>>(),
                [1, 0, 1, 0]
            );

            runtime
                .inject_component_fault(victim, 10, ComponentFaultKind::WatchdogExpiry, &mut budget)
                .unwrap();
            runtime.verify_invariants().unwrap();
            assert_eq!(
                runtime.instance(victim).unwrap().state,
                InstanceState::Retired
            );
            assert!(runtime.thread(11).unwrap().stopped_at_rendezvous);
            assert_eq!(runtime.current_free_frames(), 32 - 5);
            assert_eq!(runtime.instance(peer).unwrap(), peer_state);
            let expected = [
                Event::Stop {
                    deferred: phase == TransitionPhase::InCoreCall,
                    resumed: false,
                },
                Event::Continuation(runtime.thread(10).unwrap().protected_continuation_pc, root),
                Event::Waiting {
                    references: 2,
                    holds: 2,
                },
                Event::SiblingStopped {
                    continuation: runtime.thread(11).unwrap().protected_continuation_pc,
                    root: sibling_root,
                },
                Event::Released(vec![completed, partial]),
                Event::Reuse {
                    scrubbed: true,
                    generation: 2,
                },
            ];
            let observed = history.into_inner().unwrap();
            let report = |name: &str, history: &[Event]| {
                let first = difference(&expected, history);
                if let Ok(run) = std::env::var("FOS_G1_RUN") {
                    let step = first.map_or(0, |i| i + 1);
                    let result = if first.is_none() { "clean" } else { "mismatch" };
                    println!(
                        "row=g1-observation {run} retire-{page_size}-{phase:?}-{name} {} {step} {result}",
                        history.len(),
                    );
                }
                first
            };
            assert_eq!(
                report("intact", &observed),
                None,
                "page={page_size} phase={phase:?} expected={expected:?} observed={observed:?}"
            );
            for (step, wrong) in [
                (
                    0,
                    Event::Stop {
                        deferred: false,
                        resumed: true,
                    },
                ),
                (1, Event::Continuation(continuation + 4, root)),
                (
                    2,
                    Event::Reuse {
                        scrubbed: true,
                        generation: 2,
                    },
                ),
                (3, Event::SiblingStopped { continuation, root }),
                (4, Event::Released(vec![completed, completed])),
                (
                    5,
                    Event::Reuse {
                        scrubbed: false,
                        generation: 2,
                    },
                ),
            ] {
                let mut mutant = observed.clone();
                mutant[step] = wrong;
                assert_eq!(report(&format!("corrupt-{step}"), &mutant), Some(step));
            }
        }
    }
}

#[test]
fn nuc01_nuc02_hand_worked_two_granule_and_seeded_faults_agree_with_reference_and_lab04() {
    run_hand_worked_and_seeded_faults().unwrap();

    // RFN-1: fatal Nucleus errors must never alias to Refusal::Exhausted.
    assert_eq!(
        fos_refine::to_ref_result(Err(fos_nucleus_region::RegionError::OutOfMemory)),
        Err(fos_nucleus_region::RegionError::OutOfMemory)
    );
    assert_eq!(
        fos_refine::to_ref_result(Err(fos_nucleus_region::RegionError::InvalidPageSize)),
        Err(fos_nucleus_region::RegionError::InvalidPageSize)
    );
    assert_eq!(
        fos_refine::to_ref_result(Err(fos_nucleus_region::RegionError::LockOrderViolation)),
        Err(fos_nucleus_region::RegionError::LockOrderViolation)
    );

    // RFN-2: unmodeled NucRights bits must fail closed in try_project_state.
    let mut pair = fos_refine::DifferentialPair::new_cost(12, 4096).expect("pair");
    let mut unlim = fos_frame_sync::AllocBudget::unlimited();
    let mut ledger =
        fos_nucleus_object::SimpleRegionLedger::new_root(100, 0, 100, false, &mut unlim)
            .expect("ledger");
    let opts = fos_nucleus_object::CreateOptions {
        initial_rights: fos_nucleus_object::Rights::READ.union(fos_nucleus_object::Rights::MANAGE),
        ..fos_nucleus_object::CreateOptions::value_cell(1)
    };
    let _ = pair
        .nucleus
        .objects
        .create_object(
            &mut ledger,
            pair.nucleus.table_id,
            0,
            opts,
            None,
            &mut unlim,
        )
        .expect("create with extra right");
    assert!(
        fos_refine::try_project_state(&pair.nucleus).is_err(),
        "unmodeled NucRights bit must be rejected by try_project_state"
    );
}

#[test]
fn nuc01_nuc02_funded_guests_grace_and_leak_oracle_agree_with_reference_and_lab04() {
    run_funded_guests_grace_differential().unwrap();
}

/// `fos-1zh46`: with the last handle a home has back what the object cost, in regions that pay for
/// their end in advance too. Nucleus agrees with the reference after every step, whichever region
/// had the last handle and however far the home was with its own end. The reference counts the
/// handles anew each time. It knows neither pages nor consumers.
#[test]
fn fos_1zh46_a_home_has_back_what_an_object_cost_as_in_the_reference() {
    use fos_reference::{Budget, Op, Phase, ROOT, Reply, Rights, Traffic};
    let seeds = if cfg!(miri) { 1 } else { 128 };
    let grant = |cpu, memory| Budget {
        cost: 8,
        cpu,
        traffic: Traffic::ZERO,
        memory_guarantee: memory,
        memory_limit: memory,
        priority_ceiling: 4,
        deadline: u64::MAX,
    };
    // The home was so far when its object went, with a handle of its own or of another region.
    let ways = [
        (Phase::Open, false),
        (Phase::Open, true),
        (Phase::Draining, true),
        (Phase::Finalizing, true),
        (Phase::Closed, true),
    ];
    for (funded, page) in [(true, 4096), (true, 16384), (false, 4096), (false, 16384)] {
        let mut seen = [0_u32; 5];
        let mut most_made = 0;
        for seed in 0..seeds {
            let root = grant(512, 64);
            let mut pair = DifferentialPair::with_budget(root, funded, page).unwrap();
            let mut random = seed;
            let mut below = |limit: usize| (draw(&mut random) % limit as u64) as usize;
            let mut step = 0;
            let mut run = |pair: &mut DifferentialPair, op| {
                step += 1;
                pair.step_checked(seed, step, op, false)
                    .unwrap_or_else(|d| panic!("funded {funded}: {d:?}"))
            };
            // One region can pay for five objects with a handle each, and for its own end.
            let child = Op::CarveBudget(
                ROOT,
                Budget {
                    cost: 1,
                    ..grant(11, 10)
                },
            );
            let mut regions = [1, 2, 3];
            for region in regions {
                assert_eq!(run(&mut pair, child), Ok(Reply::Child(region)));
            }
            let mut handles = Vec::new();
            let mut made = std::collections::BTreeMap::new();
            // By chance alone a home hardly ever ends while only another region has a handle. So at
            // times the walk leads there: the only handle moves, its home goes ahead until it is
            // as far as in the case that came least often, and then the handle goes. Kept here are
            // the home, how far it shall go, the steps it has for that and the handle.
            let mut lent: Option<(usize, Phase, usize, fos_reference::Handle)> = None;
            for _ in 0..400 {
                let turn = below(3);
                let region = regions[turn];
                let handle = handles.get(below(handles.len().max(1))).copied();
                let state = pair.reference.state();
                let ahead = |region: usize| match state.accounts[region].phase {
                    Phase::Open => Op::Cancel(region),
                    Phase::Closing => Op::Drain(region),
                    Phase::Draining => Op::Finalize(region),
                    Phase::Finalizing => Op::Close(region),
                    Phase::Closed => child,
                };
                let only = handle.filter(|handle: &fos_reference::Handle| {
                    let object = state.entries[&handle.slot].object;
                    let same = state
                        .entries
                        .values()
                        .filter(|entry| entry.object == object);
                    state.objects[object].home != region && same.count() == 1
                });
                let lends = lent.is_none() && below(24) == 0;
                let op = match (below(20), handle) {
                    _ if let Some((home, until, steps, handle)) = lent => {
                        let phase = state.accounts[home].phase;
                        let more = steps > 0 && phase != until && phase != Phase::Closed;
                        lent = more.then(|| (home, until, steps - 1, handle));
                        if more {
                            ahead(home)
                        } else {
                            Op::Release(handle)
                        }
                    }
                    _ if lends && let Some(handle) = only => Op::Transfer(handle, region),
                    (0..=1, _) => ahead(region),
                    (2..=6, _) | (_, None) => Op::Create(region, seed),
                    (7, Some(handle)) => Op::Duplicate(handle, Rights::ALL),
                    (8..=10, Some(handle)) => Op::Transfer(handle, region),
                    (11, Some(handle)) => Op::Revoke(handle),
                    (12, Some(handle)) => Op::Rehome(handle),
                    (_, Some(handle)) => Op::Release(handle),
                };
                let before = pair.reference.state().clone();
                let reply = run(&mut pair, op);
                if let (true, Some(old), Ok(Reply::Handle(new))) = (lends, only, reply) {
                    let object = before.entries[&old.slot].object;
                    let rarest = (1..ways.len()).min_by_key(|&way| seen[way]).unwrap();
                    lent = Some((before.objects[object].home, ways[rarest].0, 8, new));
                }
                match reply {
                    Ok(Reply::Child(id)) => regions[turn] = id,
                    Ok(Reply::Handle(handle)) => handles.push(handle),
                    _ => {}
                }
                if let (Op::Create(home, _), Ok(_)) = (op, reply) {
                    *made.entry(home).or_insert(0) += 1;
                }
                let after = pair.reference.state();
                handles.retain(|h| {
                    let entry = after.entries.get(&h.slot);
                    entry.is_some_and(|entry| entry.generation == h.generation)
                });
                for (id, object) in before.objects.iter().enumerate() {
                    let last = before.entries.values().find(|entry| entry.object == id);
                    if let Some(last) = last
                        && !after.entries.values().any(|entry| entry.object == id)
                    {
                        let phase = before.accounts[object.home].phase;
                        let way = (phase, last.owner != object.home);
                        if let Some(at) = ways.iter().position(|known| *known == way) {
                            seen[at] += 1;
                        }
                    }
                }
            }
            most_made = most_made.max(made.into_values().max().unwrap_or(0));
        }
        if !cfg!(miri) {
            assert!(seen.iter().all(|times| *times > 9), "{ways:?}: {seen:?}");
            // It could pay for ten if each one cost it a unit for good.
            assert!(most_made > 10, "{most_made}");
        }
    }
}

#[test]
fn fos_gmu0o_9_cancel_severity_eleven_kinds_and_shutdown_during_user_cancel() {
    let stats = run_cancel_severity_differential(256).unwrap();
    assert_eq!(stats.table_kinds_verified, 11);
    assert!(stats.shutdown_during_user_cancel_verified);
    assert!(stats.first_wins_control_rejected);
    assert_eq!(stats.permutation_checks, 256 * 3);
}

#[test]
fn nuc01_nuc02_objects_v1_differential_campaign_matches_reference_and_passes_lab04() {
    // FIPS 180-4 SHA-256 vectors for coverage proof integrity.
    assert_eq!(
        hex_encode(&sha256_digest(b"")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        hex_encode(&sha256_digest(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );

    let stats = run_objects_v1_differential(TEST_SEEDS, 4096).unwrap_or_else(|d| {
        panic!(
            "{d:?}\nminimal replay: {:?}",
            minimal_objects_v1_divergence(d.seed, 4096)
        )
    });
    assert_eq!(stats.page_size, 4096);
    assert_eq!(stats.seeds, TEST_SEEDS);
    assert_eq!(stats.total_steps, TEST_SEEDS * 64);
    assert!(stats.commits > 0 && stats.aborts > 0);
    assert!(stats.home_first_revoked > 0 && stats.receiver_first_stale > 0);
    assert_ne!(stats.coverage_sha256, [0u8; 32]);

    // fos-yoqv9 / fos-ldap6: distinct page sizes produce distinct coverage commitments even when
    // summary counters agree; reordered independent seed records aggregate identically; duplicate
    // seed + omitted seed, truncated terminal step, zero digest, and swapped per-seed histories
    // are rejected; and moving a divergent op to a later step while preserving final state changes
    // the chain digest at the earlier step.
    let (mut recs_4k, stats_4k_small) = run_objects_v1_seed_records(8, 4096).unwrap();
    let (recs_16k, stats_16k_small) = run_objects_v1_seed_records(8, 16384).unwrap();
    assert_eq!(
        (
            stats_4k_small.commits,
            stats_4k_small.aborts,
            stats_4k_small.home_first_revoked,
            stats_4k_small.receiver_first_stale
        ),
        (
            stats_16k_small.commits,
            stats_16k_small.aborts,
            stats_16k_small.home_first_revoked,
            stats_16k_small.receiver_first_stale
        )
    );
    assert_ne!(
        stats_4k_small.coverage_sha256, stats_16k_small.coverage_sha256,
        "4 KiB and 16 KiB coverage digests must stay distinct even when summary counts match"
    );

    // Legitimate reordering of independent seed reports MUST verify identically.
    recs_4k.reverse();
    let reordered = aggregate_seed_records(4096, 8, &recs_4k).unwrap();
    assert_eq!(reordered.coverage_sha256, stats_4k_small.coverage_sha256);
    assert_eq!(reordered, stats_4k_small);
    recs_4k.reverse();

    // Equal count with duplicated seed 0 and omitted seed 7 MUST fail closed.
    let mut dup_omit = recs_4k.clone();
    dup_omit[7] = dup_omit[0];
    assert!(aggregate_seed_records(4096, 8, &dup_omit).is_err());

    // Truncated terminal step on last seed MUST fail closed.
    let mut trunc = recs_4k.clone();
    trunc[7].steps = 63;
    assert!(aggregate_seed_records(4096, 8, &trunc).is_err());

    // All-zero receipt digest MUST fail closed.
    let mut zero_dig = recs_4k.clone();
    zero_dig[0].chain_sha256 = [0u8; 32];
    assert!(aggregate_seed_records(4096, 8, &zero_dig).is_err());

    // Swapping two same-length per-seed histories (preserving counts) changes coverage_sha256.
    let mut swapped_hist = recs_4k.clone();
    let c0 = swapped_hist[0].chain_sha256;
    let c1 = swapped_hist[1].chain_sha256;
    assert_ne!(c0, c1);
    swapped_hist[0].chain_sha256 = c1;
    swapped_hist[1].chain_sha256 = c0;
    let swapped_stats = aggregate_seed_records(4096, 8, &swapped_hist).unwrap();
    assert_ne!(
        swapped_stats.coverage_sha256,
        stats_4k_small.coverage_sha256
    );
    assert_ne!(
        swapped_hist[0].chain_sha256,
        run_objects_v1_seed(0, 4096).unwrap().chain_sha256
    );

    // Moving a divergent step earlier vs later while keeping identical final state MUST produce
    // distinct transition chain digests (a final matching state can never erase an earlier mismatch).
    let mut pair = fos_refine::DifferentialPair::new_cost(12, 4096).unwrap();
    let op_a = fos_reference::Op::Carve(0, 5);
    let op_b = fos_reference::Op::Spend(1, 2);
    let rep_a = pair.step_checked(99, 1, op_a, false).unwrap();
    let st_a = pair.reference.state().clone();
    let rep_b = pair.step_checked(99, 2, op_b, false).unwrap();
    let st_b = pair.reference.state().clone();
    let good_chain = hash_transition_trace(
        4096,
        99,
        &[
            TransitionSample {
                page_size: 4096,
                seed: 99,
                step: 1,
                op: op_a,
                ref_reply: rep_a,
                nuc_reply: rep_a,
                after_state: &st_a,
                permitted_divergence: None,
            },
            TransitionSample {
                page_size: 4096,
                seed: 99,
                step: 2,
                op: op_b,
                ref_reply: rep_b,
                nuc_reply: rep_b,
                after_state: &st_b,
                permitted_divergence: None,
            },
        ],
    );
    let early_div = hash_transition_trace(
        4096,
        99,
        &[
            TransitionSample {
                page_size: 4096,
                seed: 99,
                step: 1,
                op: op_a,
                ref_reply: rep_a,
                nuc_reply: Err(fos_reference::Refusal::Exhausted),
                after_state: &st_a,
                permitted_divergence: None,
            },
            TransitionSample {
                page_size: 4096,
                seed: 99,
                step: 2,
                op: op_b,
                ref_reply: rep_b,
                nuc_reply: rep_b,
                after_state: &st_b,
                permitted_divergence: None,
            },
        ],
    );
    let late_div = hash_transition_trace(
        4096,
        99,
        &[
            TransitionSample {
                page_size: 4096,
                seed: 99,
                step: 1,
                op: op_a,
                ref_reply: rep_a,
                nuc_reply: rep_a,
                after_state: &st_a,
                permitted_divergence: None,
            },
            TransitionSample {
                page_size: 4096,
                seed: 99,
                step: 2,
                op: op_b,
                ref_reply: rep_b,
                nuc_reply: Err(fos_reference::Refusal::Exhausted),
                after_state: &st_b,
                permitted_divergence: None,
            },
        ],
    );
    assert_ne!(good_chain, early_div);
    assert_ne!(good_chain, late_div);
    assert_ne!(early_div, late_div);
    assert_eq!(recs_16k.len(), 8);

    // State hash commitment must include `initial_cpu_grace`, and campaign entrypoints must
    // reject unsupported page sizes or unallocatable seed counts cleanly without panicking.
    let mut st_b_grace = st_b.clone();
    st_b_grace.accounts[0].initial_cpu_grace = Some(7);
    let grace_chain = hash_transition_trace(
        4096,
        99,
        &[
            TransitionSample {
                page_size: 4096,
                seed: 99,
                step: 1,
                op: op_a,
                ref_reply: rep_a,
                nuc_reply: rep_a,
                after_state: &st_a,
                permitted_divergence: None,
            },
            TransitionSample {
                page_size: 4096,
                seed: 99,
                step: 2,
                op: op_b,
                ref_reply: rep_b,
                nuc_reply: rep_b,
                after_state: &st_b_grace,
                permitted_divergence: None,
            },
        ],
    );
    assert_ne!(
        good_chain, grace_chain,
        "initial_cpu_grace change must alter transition hash"
    );
    let bad_page = run_objects_v1_differential(u64::MAX / 64, 8192)
        .expect_err("unsupported page_size must fail before capacity allocation");
    assert_eq!(bad_page.kind, DivergenceKind::InvalidCampaign);
    let oom_seeds = run_objects_v1_differential(u64::MAX / 64, 4096)
        .expect_err("unallocatable seed_count must fail closed with InvalidCampaign");
    assert_eq!(oom_seeds.kind, DivergenceKind::InvalidCampaign);
    let bad_rec_page = run_objects_v1_seed_records(1, 8192)
        .expect_err("unsupported page_size on seed-records must fail closed");
    assert_eq!(bad_rec_page.kind, DivergenceKind::InvalidCampaign);

    // Reassigning per-seed boolean outcomes between two seeds while holding totals and
    // transition chain hashes fixed MUST change coverage_sha256 (fos-yoqv9 / fos-ldap6).
    let mut swapped_outcome = recs_4k.clone();
    if let (Some(i_true), Some(i_false)) = (
        swapped_outcome.iter().position(|r| r.committed),
        swapped_outcome.iter().position(|r| !r.committed),
    ) {
        swapped_outcome[i_true].committed = false;
        swapped_outcome[i_false].committed = true;
        let orig_agg = aggregate_seed_records(4096, 8, &recs_4k).expect("orig agg");
        let swap_agg = aggregate_seed_records(4096, 8, &swapped_outcome).expect("swap agg");
        assert_eq!(orig_agg.commits, swap_agg.commits);
        assert_eq!(orig_agg.aborts, swap_agg.aborts);
        assert_ne!(orig_agg.coverage_sha256, swap_agg.coverage_sha256);
    }
}

/// `fos-93u` / `fos-yoqv9` / `fos-ldap6`: the shrinker keeps only what the failure needs,
/// preserves the failure cause `(kind, page_size, op)`, and retains the unminimized failure
/// if a candidate reduction changes the cause.
#[test]
fn fos_93u_minimizer_returns_a_one_minimal_failing_input() {
    // Fails when a 3 is followed later by a 7: the 1-minimal input is [3, 7].
    let fails = |ops: &[u8]| {
        ops.iter()
            .position(|&x| x == 3)
            .is_some_and(|i| ops[i + 1..].contains(&7))
    };
    assert_eq!(minimize(&[1, 3, 5, 3, 9, 7, 2, 7], fails), Some(vec![3, 7]));
    assert_eq!(minimize(&[7, 3, 1], fails), None);
    for seed in 0..4 {
        assert!(minimal_objects_v1_divergence(seed, 4096).is_none());
    }

    // Synthetic cause-preserving minimization: dropping unrelated ops shrinks to [Carve, Spend]
    // while keeping ReplyMismatch; a reduced candidate that switches cause to OracleFault retains
    // the original unminimized trace honestly.
    let sched = objects_v1_schedule(0);
    let orig = vec![sched[0], sched[1], sched[2], fos_reference::Op::Spend(1, 1)];
    let eval = |ops: &[fos_reference::Op]| -> Result<(), Box<Divergence>> {
        let has_carve = ops.contains(&sched[0]);
        let has_spend = ops.contains(&fos_reference::Op::Spend(1, 1));
        if has_carve && has_spend {
            return Err(Box::new(Divergence {
                kind: DivergenceKind::ReplyMismatch,
                page_size: 4096,
                seed: 0,
                step: ops.len(),
                op: fos_reference::Op::Spend(1, 1),
                expected_transition: "Ok(Done)".into(),
                observed_transition: "Err(Exhausted)".into(),
                detail: "synthetic reply mismatch".into(),
            }));
        }
        if !has_carve && has_spend {
            return Err(Box::new(Divergence {
                kind: DivergenceKind::OracleFault,
                page_size: 4096,
                seed: 0,
                step: ops.len(),
                op: fos_reference::Op::Spend(1, 1),
                expected_transition: "oracle::Ok(())".into(),
                observed_transition: "oracle::Err(Budget)".into(),
                detail: "reduced example changed cause".into(),
            }));
        }
        Ok(())
    };
    let rep = minimize_divergence_preserving_cause(&orig, eval).expect("minimized");
    assert!(rep.minimized);
    assert!(rep.cause_preserved);
    assert!(!rep.unminimized_retained);
    assert_eq!(rep.ops, vec![sched[0], fos_reference::Op::Spend(1, 1)]);
    assert_eq!(rep.divergence.kind, DivergenceKind::ReplyMismatch);

    // If a reduced candidate drops Carve and changes the cause to OracleFault, retain unminimized!
    let bad_reduced = vec![fos_reference::Op::Spend(1, 1)];
    let retained =
        verify_reduced_or_retain_unminimized(&orig, &bad_reduced, eval).expect("retained");
    assert!(retained.unminimized_retained);
    assert!(!retained.cause_preserved);
    assert_eq!(retained.reduced_cause, Some(DivergenceKind::OracleFault));
    assert_eq!(retained.ops, orig);
    assert_eq!(retained.divergence.kind, DivergenceKind::ReplyMismatch);

    // Fixed-point 1-minimality regression: `[1, 2, 3]` where `fails` holds on `[1, 2, 3]`,
    // `[1, 2]`, and `[2]` (NOT `[2, 3]` or `[1, 3]`) requires a second pass after dropping `3`.
    let two_pass = |ops: &[u8]| matches!(ops, [1, 2, 3] | [1, 2] | [2]);
    assert_eq!(minimize(&[1u8, 2, 3], two_pass), Some(vec![2]));

    // Fixed-point 1-minimality + OracleFault discriminant preservation in cause-preserving
    // minimizer: swapping `oracle::Err(Budget)` for `oracle::Err(Quiescence)` on the exact same
    // `(kind, page_size, op)` MUST be rejected, while shrinking an `ObligationLeaked` ticket index
    // MUST still minimize cleanly.
    let op_x = fos_reference::Op::AdvanceTo(1);
    let op_y = fos_reference::Op::Spend(1, 1);
    let op_z = fos_reference::Op::AdvanceTo(2);
    let two_pass_ops = vec![op_x, op_y, op_z];
    let eval_two_pass = |ops: &[fos_reference::Op]| -> Result<(), Box<Divergence>> {
        if ops == [op_x, op_y, op_z] || ops == [op_x, op_y] || ops == [op_y] {
            let ticket = ops.len().saturating_sub(1);
            Err(Box::new(Divergence {
                kind: DivergenceKind::OracleFault,
                page_size: 4096,
                seed: 0,
                step: ops.len(),
                op: op_y,
                expected_transition: "oracle::Ok(())".into(),
                observed_transition: format!(
                    "oracle::Err(ObligationLeaked {{ ticket: {ticket} }})"
                ),
                detail: "same oracle fault across index shift".into(),
            }))
        } else {
            Ok(())
        }
    };
    let two_pass_rep =
        minimize_divergence_preserving_cause(&two_pass_ops, eval_two_pass).expect("two-pass min");
    assert!(two_pass_rep.minimized && two_pass_rep.cause_preserved);
    assert_eq!(two_pass_rep.ops, vec![op_y]);

    let fault_swap_orig = vec![op_x, op_y];
    let eval_fault_swap = |ops: &[fos_reference::Op]| -> Result<(), Box<Divergence>> {
        if ops.contains(&op_x) && ops.contains(&op_y) {
            Err(Box::new(Divergence {
                kind: DivergenceKind::OracleFault,
                page_size: 4096,
                seed: 0,
                step: ops.len(),
                op: op_y,
                expected_transition: "oracle::Ok(())".into(),
                observed_transition: "oracle::Err(Budget)".into(),
                detail: "original budget oracle fault".into(),
            }))
        } else if ops == [op_y] {
            Err(Box::new(Divergence {
                kind: DivergenceKind::OracleFault,
                page_size: 4096,
                seed: 0,
                step: ops.len(),
                op: op_y,
                expected_transition: "oracle::Ok(())".into(),
                observed_transition: "oracle::Err(Quiescence)".into(),
                detail: "substituted quiescence oracle fault".into(),
            }))
        } else {
            Ok(())
        }
    };
    let kept =
        minimize_divergence_preserving_cause(&fault_swap_orig, eval_fault_swap).expect("kept");
    assert!(!kept.minimized && kept.unminimized_retained && kept.cause_preserved);
    assert_eq!(kept.ops, fault_swap_orig);
    assert_eq!(kept.divergence.observed_transition, "oracle::Err(Budget)");

    let verified_swap =
        verify_reduced_or_retain_unminimized(&fault_swap_orig, &[op_y], eval_fault_swap)
            .expect("swap retained");
    assert!(verified_swap.unminimized_retained && !verified_swap.cause_preserved);
    assert_eq!(verified_swap.ops, fault_swap_orig);
    assert_eq!(
        verified_swap.divergence.observed_transition,
        "oracle::Err(Budget)"
    );
}

/// `fos-8s40`: the close path agrees with `fos-reference` at both granules, and the
/// replies are the ones the spec requires: cleanup read, write and revoke succeed in
/// Draining, admission stays fenced, the live ticket holds cleanup until the abort
/// during drain settles it once, and the guest alone then holds finalization.
#[test]
fn fos_8s40_close_with_held_guest_agrees_with_reference_at_both_granules() {
    let small = run_close_with_held_guest_differential(4096).unwrap();
    assert_eq!(
        small,
        run_close_with_held_guest_differential(16384).unwrap()
    );
    let reply = |prefix: &str| -> Vec<&str> {
        small
            .iter()
            .filter(|line| line.starts_with(prefix))
            .map(|line| line.split(" -> ").nth(1).unwrap())
            .collect()
    };
    assert_eq!(
        reply("Read("),
        [
            "Ok(Value(41))",
            "Ok(Value(42))",
            "Err(Revoked)",
            "Err(Stale)"
        ]
    );
    assert_eq!(reply("Write("), ["Ok(Done)"]);
    assert_eq!(reply("Revoke("), ["Ok(Done)"]);
    assert_eq!(reply("Carve("), ["Err(Closing)", "Err(Closing)"]);
    assert_eq!(reply("Commit("), ["Err(Closing)"]);
    assert_eq!(reply("Finalize("), ["Err(Busy)", "Err(Busy)", "Ok(Done)"]);
    assert_eq!(reply("FinishCleanup("), ["Err(Busy)", "Ok(Done)"]);
    assert_eq!(reply("LeaveGuest("), ["Ok(Done)"]);
    assert_eq!(reply("Abort("), ["Ok(Done)", "Err(Settled)"]);
    assert_eq!(reply("Close("), ["Ok(Done)"]);
}

/// `fos-we21`: guest transitions agree with `fos-reference` at both granules, the
/// oracle names each forged guest state, and the replies are the ones the spec
/// requires: no entry outside the current region's subtree, no home spend while away,
/// no new guest into a closing region, and every guest leaves innermost first, once.
#[test]
fn fos_we21_guest_transitions_agree_with_reference_and_forged_zeros_are_caught() {
    let small = run_guest_transitions_differential(4096).unwrap();
    assert_eq!(small, run_guest_transitions_differential(16384).unwrap());
    let replies: Vec<&str> = small
        .iter()
        .map(|line| line.split(" -> ").nth(1).unwrap())
        .collect();
    assert_eq!(
        replies[4..],
        [
            "Ok(Entered(GuestId(0)))",
            "Err(Denied)",
            "Ok(Entered(GuestId(1)))",
            "Ok(Entered(GuestId(2)))",
            "Err(Busy)",
            "Ok(Done)",
            "Err(Closing)",
            "Err(Closing)",
            "Ok(Done)",
            "Ok(Exited { leaked: 0 })",
            "Err(Busy)",
            "Err(Busy)",
            "Ok(Done)",
            "Err(Stale)",
            "Ok(Done)",
            "Err(Stale)",
            "Ok(Done)",
            "Ok(Done)",
            "Ok(Done)",
            "Ok(Done)",
            "Ok(Done)",
            "Ok(Done)",
            "Ok(Done)",
            "Ok(Done)",
        ]
    );
}
