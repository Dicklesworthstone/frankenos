//! Deterministic `LAB.09` G0 loader & handle fuzzer, minimizer, and corpus replay crate.
#![forbid(unsafe_code)]
#![deny(clippy::let_underscore_must_use)]

use std::sync::{Mutex, PoisonError};

pub mod boot_info;
pub mod frm04;
pub mod frm05;
pub mod g1_abi;
pub mod handle_ops;
pub mod minimize;
pub mod nuc02_smp;
pub mod nuc03;
pub mod nuc03_smp;
pub mod nuc05;
pub mod nuc10;
pub mod processes;
pub mod programs;
pub mod sec03;
pub mod sha256;
pub mod threads;

/// So many runs of a campaign go on at a time. A run hands its turn from one host thread to the next and works in
/// one of them, so on a crowded machine it waits most of the time.
const AT_A_TIME: usize = 8;

/// Do `work` for each number, several at a time. The results come in the order of the numbers, whichever ended
/// first, so a campaign that goes through them names the same seed every time.
pub fn each<N: Send, T: Send>(
    numbers: impl Iterator<Item = N> + Send,
    work: impl Fn(N) -> T + Sync,
) -> Vec<T> {
    let (numbers, done) = (Mutex::new(numbers.enumerate()), Mutex::new(Vec::new()));
    let go = || {
        loop {
            // The lock is free again before the work begins.
            let next = numbers
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .next();
            let Some((place, number)) = next else { break };
            let result = work(number);
            let mut done = done.lock().unwrap_or_else(PoisonError::into_inner);
            done.push((place, result));
        }
    };
    std::thread::scope(|scope| {
        for _ in 0..AT_A_TIME {
            scope.spawn(go);
        }
    });
    let mut done = done.into_inner().unwrap_or_else(PoisonError::into_inner);
    done.sort_unstable_by_key(|(place, _)| *place);
    done.into_iter().map(|(_, result)| result).collect()
}
