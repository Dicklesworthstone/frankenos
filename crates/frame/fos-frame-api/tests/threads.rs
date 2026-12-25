//! `fos-gmu0o.3.2`: processors that change between the stacks of kernel threads.
//!
//! Host threads act as the processors. Under Miri they see the reorderings that
//! Rust allows. The evidence is Simulated: no register and no stack changes here.

use fos_frame_api::threads::{Next, Processor, Rate, Saved, Seat, Switch, SwitchError, guard_of};
use std::sync::Barrier;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

/// Where the registers of a stack would lie. Any even number but zero does.
fn sp_of(thread: usize) -> u64 {
    0x1000 * (thread as u64 + 1)
}

#[test]
fn fos_gmu0o_3_2_a_stack_word_refuses_what_is_not_its_turn() {
    let empty = Saved::empty();
    assert_eq!(empty.take(), Err(SwitchError::Empty));
    assert_eq!(empty.word().load(Ordering::Relaxed), Saved::EMPTY);
    assert!(empty.is_empty());
    assert_eq!(empty.claim(), Ok(()));
    assert!(!empty.is_empty());
    // Taken: neither another thread nor another processor gets the stack.
    assert_eq!(empty.claim(), Err(SwitchError::Busy));
    assert_eq!(empty.take(), Err(SwitchError::Busy));
    assert_eq!(empty.word().load(Ordering::Relaxed), Saved::TAKEN);
    empty.publish(0x2000);
    assert!(!empty.is_empty());
    // Saved: one processor gets it, and no second thread is made on it.
    assert_eq!(empty.claim(), Err(SwitchError::Busy));
    assert_eq!(empty.take(), Ok(0x2000));
    assert_eq!(empty.take(), Err(SwitchError::Busy));
    empty.give_back();
    assert!(empty.is_empty());
    assert_eq!(empty.take(), Err(SwitchError::Empty));
    assert_eq!(empty.claim(), Ok(()));
    assert_eq!(Saved::taken().take(), Err(SwitchError::Busy));
}

/// A processor that a run has called.
fn called() -> Processor {
    let processor = Processor::new();
    processor.seat.wait();
    assert!(processor.seat.call());
    processor
}

/// What the architecture does between two stacks, as far as the words go.
fn carry_out(switch: &Switch<'_>, sp: u64) {
    let word = switch.leaves.word();
    word.store(switch.left_at(sp), Ordering::Release);
}

#[test]
fn fos_gmu0o_3_2_a_processor_leaves_only_for_a_stack_it_gets() {
    let stacks = [const { Saved::empty() }; 3];
    let words = || {
        stacks
            .each_ref()
            .map(|stack| stack.word().load(Ordering::Relaxed))
    };
    let processors = [called(), called()];
    for thread in [0, 1] {
        stacks[thread].claim().unwrap();
        stacks[thread].publish(sp_of(thread));
    }
    let refuses = |cpu: usize, next, ends, want| {
        let before = (words(), processors[cpu].thread());
        assert_eq!(
            processors[cpu].leave(&stacks, next, ends, true).err(),
            Some(want),
            "processor {cpu} to {next:?}"
        );
        assert_eq!((words(), processors[cpu].thread()), before);
    };
    refuses(0, Next::Thread(3), false, SwitchError::NoThread);
    refuses(0, Next::Thread(2), false, SwitchError::Empty);
    // It is on its boot stack already, and that never ends.
    refuses(0, Next::Home, false, SwitchError::Busy);
    refuses(0, Next::Thread(0), true, SwitchError::NoThread);
    // With interrupts on it does not even take the stack that it could have.
    let early = processors[0].leave(&stacks, Next::Thread(0), false, false);
    assert_eq!(early.err(), Some(SwitchError::Unmasked));
    assert_eq!(words(), [sp_of(0), sp_of(1), Saved::EMPTY]);
    assert_eq!(processors[0].thread(), None);
    // No run waits for a processor that it has not called, or that has left.
    let outside = Processor::new();
    for change in [|_: &Seat| {}, Seat::wait, Seat::leave] {
        change(&outside.seat);
        let got = outside.leave(&stacks, Next::Thread(0), false, true);
        assert_eq!(got.err(), Some(SwitchError::Outside), "{:?}", outside.seat);
        assert_eq!(words(), [sp_of(0), sp_of(1), Saved::EMPTY]);
        assert_eq!(outside.thread(), None);
    }

    let boot = [0x9000, 0xA000];
    for cpu in [0, 1] {
        let switch = processors[cpu]
            .leave(&stacks, Next::Thread(cpu), false, true)
            .unwrap();
        assert_eq!((switch.sp, switch.ends), (sp_of(cpu), false));
        carry_out(&switch, boot[cpu]);
        assert_eq!(processors[cpu].thread(), Some(cpu));
    }
    // To itself, and to the thread of the other processor.
    refuses(0, Next::Thread(0), false, SwitchError::Busy);
    refuses(0, Next::Thread(1), false, SwitchError::Busy);
    refuses(1, Next::Thread(0), true, SwitchError::Busy);

    // Thread 0 goes to sleep and processor 1 takes it over. Its own has ended.
    let switch = processors[0]
        .leave(&stacks, Next::Home, false, true)
        .unwrap();
    assert_eq!(switch.sp, boot[0]);
    // Until the stack is left nobody else gets it.
    refuses(1, Next::Thread(0), true, SwitchError::Busy);
    carry_out(&switch, 0x1230);
    assert_eq!(processors[0].thread(), None);
    let switch = processors[1]
        .leave(&stacks, Next::Thread(0), true, true)
        .unwrap();
    assert_eq!((switch.sp, switch.ends), (0x1230, true));
    carry_out(&switch, 0x2340);
    assert_eq!(processors[1].thread(), Some(0));
    assert_eq!(words(), [Saved::TAKEN, Saved::EMPTY, Saved::EMPTY]);
    // The stack of the one that ended is free for the next one.
    assert_eq!(stacks[1].claim(), Ok(()));
}

/// Three stacks of five pages, each with its guard at the bottom.
#[test]
fn fos_gmu0o_3_2_a_guard_page_names_its_stack() {
    const FIRST: u64 = 0x4_5000;
    let of = |page: u64, byte| guard_of(FIRST + page * 0x1000 + byte, FIRST, 5, 3);
    for (page, stack) in [(0, 0), (5, 1), (10, 2)] {
        assert_eq!((of(page, 0), of(page, 0xFFF)), (Some(stack), Some(stack)));
        for page in page + 1..page + 5 {
            assert_eq!((of(page, 0), of(page, 0xFFF)), (None, None), "page {page}");
        }
    }
    assert_eq!(of(15, 0), None, "behind the last stack");
    assert_eq!(guard_of(FIRST - 1, FIRST, 5, 3), None);
    assert_eq!(guard_of(0, FIRST, 5, 3), None);
    assert_eq!(guard_of(u64::MAX, FIRST, 5, 3), None);
    assert_eq!(guard_of(FIRST, FIRST, 0, 3), None);
}

/// A mistake of the switch, for a run that has to notice it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Slip {
    None,
    /// The word says that the stack is left before the registers are saved.
    SaysTooEarly,
    /// The processor looks at the word and goes, without taking it.
    TakesNothing,
}

/// Processors that go from thread to thread. Nothing in here has an order of its
/// own, so what one of them saves reaches the next only through the stack's word.
struct Run {
    stacks: Vec<Saved>,
    registers: Vec<AtomicU64>,
    /// How many processors are on a stack right now.
    on: Vec<AtomicUsize>,
    turns: Vec<AtomicU64>,
    wrong: AtomicUsize,
    slip: Slip,
    /// Lets a second processor in where the slip has made room for it.
    gate: Barrier,
    gated: AtomicBool,
}

impl Run {
    fn new(threads: usize, slip: Slip) -> Self {
        let stacks: Vec<_> = (0..threads).map(|_| Saved::empty()).collect();
        for (thread, stack) in stacks.iter().enumerate() {
            stack.claim().unwrap();
            stack.publish(sp_of(thread));
        }
        Self {
            stacks,
            registers: (0..threads).map(|_| AtomicU64::new(0)).collect(),
            on: (0..threads).map(|_| AtomicUsize::new(0)).collect(),
            turns: (0..threads).map(|_| AtomicU64::new(0)).collect(),
            wrong: AtomicUsize::new(0),
            slip,
            gate: Barrier::new(2),
            gated: AtomicBool::new(slip != Slip::None),
        }
    }

    fn blame(&self) {
        self.wrong.fetch_add(1, Ordering::Relaxed);
    }

    /// Whether this processor meets the other one here, once in the whole run.
    fn meets(&self, thread: usize) -> bool {
        thread == 0 && self.gated.load(Ordering::SeqCst)
    }

    /// The registers of `thread` come off its stack.
    fn arrives(&self, thread: usize) -> u64 {
        if self.on[thread].fetch_add(1, Ordering::Relaxed) != 0 {
            self.blame();
        }
        self.registers[thread].load(Ordering::Relaxed)
    }

    fn saves(&self, thread: usize, registers: u64) {
        self.registers[thread].store(registers, Ordering::Relaxed);
        self.on[thread].fetch_sub(1, Ordering::Relaxed);
    }

    /// One processor: `rounds` turns, each on a thread that it can get.
    fn processor(&self, me: usize, rounds: u64) {
        let processor = called();
        let mut registers = 0;
        let threads = self.stacks.len();
        let mut from = me;
        for _ in 0..rounds {
            let mut tries = (from..).map(|thread| thread % threads);
            let switch = loop {
                let next = Next::Thread(tries.next().unwrap());
                let left = processor.leave(&self.stacks, next, false, true);
                if !matches!(left, Err(SwitchError::Busy)) {
                    break left.unwrap();
                }
                std::thread::yield_now();
            };
            let next = processor.thread().unwrap();
            if let Some(old) = from.checked_sub(threads) {
                self.saves(old, registers);
            }
            carry_out(&switch, 0x100_0000);
            registers = self.arrives(next);
            let done = self.turns[next].load(Ordering::Relaxed);
            if registers != done {
                self.blame();
            }
            registers += 1;
            self.turns[next].store(registers, Ordering::Relaxed);
            // Above the number of threads, so that the next turn saves this one.
            from = threads + next;
        }
        let switch = processor
            .leave(&self.stacks, Next::Home, false, true)
            .unwrap();
        if let Some(old) = from.checked_sub(threads) {
            self.saves(old, registers);
        }
        carry_out(&switch, 0x100_0000);
        assert_eq!(processor.thread(), None);
    }

    /// Two processors and one thread, with a slip that lets the second one in
    /// while the first is still busy with the stack.
    fn two_on_one(&self) {
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let mut registers = self.arrives(0);
                self.stacks[0].take().unwrap();
                registers += 1;
                let stack = &self.stacks[0];
                if self.slip == Slip::SaysTooEarly {
                    stack.publish(sp_of(0));
                }
                if self.meets(0) {
                    self.gate.wait();
                    self.gate.wait();
                }
                self.saves(0, registers);
                stack.publish(sp_of(0));
            });
            scope.spawn(|| {
                if self.meets(0) {
                    self.gate.wait();
                }
                let taken = match self.slip {
                    Slip::TakesNothing => true,
                    _ => self.stacks[0].take().is_ok(),
                };
                if taken && self.arrives(0) != 1 {
                    self.blame();
                }
                if self.meets(0) {
                    self.gate.wait();
                }
            });
        });
    }
}

/// Three processors and five threads. Each thread goes on with the registers
/// that it had, wherever it was before, and no turn gets lost.
#[test]
fn fos_gmu0o_3_2_a_thread_finds_its_registers_on_every_processor() {
    const ROUNDS: u64 = 12;
    let run = Run::new(5, Slip::None);
    std::thread::scope(|scope| {
        for me in 0..3 {
            let run = &run;
            scope.spawn(move || run.processor(me, ROUNDS));
        }
    });
    assert_eq!(run.wrong.load(Ordering::Relaxed), 0);
    let last: Vec<u64> = (0..5)
        .map(|thread| {
            assert_eq!(run.stacks[thread].take(), Ok(0x100_0000));
            run.registers[thread].load(Ordering::Relaxed)
        })
        .collect();
    assert_eq!(last.iter().sum::<u64>(), 3 * ROUNDS, "{last:?}");
}

/// One processor makes thread after thread on the same stack, while the other
/// takes each of them, finds its first frame and ends it.
#[test]
fn fos_gmu0o_3_2_a_new_thread_finds_its_first_frame() {
    const MADE: u64 = 20;
    let stack = Saved::empty();
    let frame = AtomicU64::new(0);
    // Neither side stops at a mistake, or the other would wait for it forever.
    let wrong = AtomicUsize::new(0);
    let sees = |want| {
        if frame.load(Ordering::Relaxed) != want {
            wrong.fetch_add(1, Ordering::Relaxed);
        }
    };
    std::thread::scope(|scope| {
        scope.spawn(|| {
            for thread in 1..=MADE {
                while stack.claim().is_err() {
                    std::thread::yield_now();
                }
                // Whoever ran here before has cleared its own frame by now.
                sees(0);
                frame.store(thread, Ordering::Relaxed);
                stack.publish(sp_of(0));
            }
        });
        for thread in 1..=MADE {
            while stack.take().is_err() {
                std::thread::yield_now();
            }
            sees(thread);
            frame.store(0, Ordering::Relaxed);
            stack.give_back();
        }
    });
    assert_eq!(wrong.load(Ordering::Relaxed), 0);
    assert_eq!(stack.take(), Err(SwitchError::Empty));
}

/// A switch that speaks too early or takes nothing lets two processors on one
/// stack, and the checks of the run above see it. The right one refuses.
#[test]
fn fos_gmu0o_3_2_two_processors_on_one_stack_do_not_go_unseen() {
    for (slip, seen) in [(Slip::SaysTooEarly, true), (Slip::TakesNothing, true)] {
        let run = Run::new(1, slip);
        run.two_on_one();
        assert_eq!(run.wrong.load(Ordering::Relaxed) != 0, seen, "{slip:?}");
    }
    let run = Run::new(1, Slip::None);
    run.gated.store(true, Ordering::SeqCst);
    run.two_on_one();
    assert_eq!(run.wrong.load(Ordering::Relaxed), 0);
}

#[test]
fn fos_gmu0o_3_2_a_seat_lends_from_the_call_until_the_leave() {
    let seat = Seat::new();
    assert!(!seat.call(), "nobody is there");
    assert!(!seat.is_waiting() && !seat.is_called());
    seat.wait();
    assert!(seat.is_waiting() && !seat.is_called());
    assert!(seat.call());
    assert!(!seat.call(), "a second call lends nothing more");
    assert!(seat.is_called() && !seat.is_waiting() && !seat.has_left());
    seat.leave();
    assert!(seat.has_left() && !seat.is_called());
    assert!(!seat.call(), "it has left");
    seat.wait();
    assert!(seat.has_left() && seat.is_waiting(), "for the next run");
    assert!(seat.call() && !seat.has_left());

    // What is lent and what comes back have no order of their own. Between the call
    // and the leave the others see the loan, and after the leave they do not see
    // what the lender does with it. The lender sees all that they did, also of one
    // that waits for the next run already.
    const RUNS: u64 = 4;
    let seats = [const { Seat::new() }; 2];
    let lent = AtomicU64::new(0);
    let back = [const { AtomicU64::new(0) }; 2];
    // Whoever fails lets the others stop, too.
    let failed = AtomicBool::new(false);
    struct Alarm<'a>(&'a AtomicBool);
    impl Drop for Alarm<'_> {
        fn drop(&mut self) {
            if std::thread::panicking() {
                self.0.store(true, Ordering::Relaxed);
            }
        }
    }
    let until = |done: &dyn Fn() -> bool| {
        while !done() {
            assert!(!failed.load(Ordering::Relaxed), "another one has failed");
            std::thread::yield_now();
        }
    };
    std::thread::scope(|scope| {
        let _alarm = Alarm(&failed);
        for (cpu, back) in back.iter().enumerate() {
            let (seats, lent, failed, until) = (&seats, &lent, &failed, &until);
            scope.spawn(move || {
                let _alarm = Alarm(failed);
                for run in 1..=RUNS {
                    seats[cpu].wait();
                    until(&|| seats[cpu].is_called());
                    for _ in 0..3 {
                        let got = lent.load(Ordering::Relaxed);
                        assert_eq!(got, run, "processor {cpu} reads what is not lent");
                    }
                    back.store(run * 10, Ordering::Relaxed);
                    seats[cpu].leave();
                }
            });
        }
        for run in 1..=RUNS {
            until(&|| seats.iter().all(Seat::is_waiting));
            lent.store(run, Ordering::Relaxed);
            assert!(seats.iter().all(Seat::call));
            until(&|| seats.iter().all(Seat::has_left));
            for back in &back {
                assert_eq!(back.load(Ordering::Relaxed), run * 10, "what came back");
            }
            lent.store(u64::MAX, Ordering::Relaxed);
        }
    });
}

#[test]
fn fos_gmu0o_3_2_a_rate_never_wakes_anybody_too_early() {
    let rate = Rate::new();
    assert!(!rate.is_known());
    assert_eq!((rate.ns(1_000), rate.ticks(1_000)), (0, 1));
    for (hz, ticks, ns) in [
        (2_400_000_000, 3, 1),
        (2_400_000_000, 2_400_000_000, 1_000_000_000),
        (62_500_000, 1, 16),
        (62_500_000, 62_500, 1_000_000),
        (1, u64::MAX, u64::MAX),
        (u64::MAX, u64::MAX, 1_000_000_000),
    ] {
        rate.set(hz);
        assert!(rate.is_known());
        assert_eq!(rate.ns(ticks), ns, "{ticks} ticks at {hz} Hz");
    }
    // As many ticks as it says last as long as was asked, and one less does not.
    for hz in [1_000, 24_000_000, 62_500_000, 1_000_000_000, 3_700_000_001] {
        rate.set(hz);
        for ns in [1, 15, 16, 17, 999_999, 4_000_000, 1_000_000_007] {
            let ticks = rate.ticks(ns);
            let lasts = |ticks: u64| u128::from(ticks) * 1_000_000_000 >= u128::from(ns * hz);
            assert!(lasts(ticks), "{ns} ns at {hz} Hz are {ticks} ticks");
            assert!(ticks == 1 || !lasts(ticks - 1), "{ns} ns at {hz} Hz");
        }
    }
    assert_eq!(rate.ticks(0), 1, "a timer with no ticks never goes off");
    rate.set(u64::MAX);
    assert_eq!(rate.ticks(u64::MAX), u64::MAX);
}
