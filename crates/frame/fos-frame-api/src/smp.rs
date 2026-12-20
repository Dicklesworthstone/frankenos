//! `FRM.07` secondary membership, shared by both architectures
//! (`docs/spec/smp.md`): the report word through which a started processor
//! joins, and the count of how the start went.

use core::fmt;

/// A secondary's report word: the start's generation in bits 63:48, the
/// state in bits 33:32 and, once reported, the processor's 32-bit ID in bits
/// 31:0. Zero is idle. The boot processor opens the word before waking the
/// processor; the secondary swaps open for reported, and on timeout the boot
/// processor swaps open for closed. Whichever swap lands first decides, once:
/// a secondary that finds the word closed, idle or of another generation
/// parks without joining.
pub mod slot {
    const OPEN: u64 = 1 << 32;
    const REPORTED: u64 = 2 << 32;
    const CLOSED: u64 = 3 << 32;

    const fn of(generation: u16, state: u64) -> u64 {
        ((generation as u64) << 48) | state
    }

    pub const fn open(generation: u16) -> u64 {
        of(generation, OPEN)
    }

    pub const fn reported(generation: u16, id: u32) -> u64 {
        of(generation, REPORTED) | id as u64
    }

    pub const fn closed(generation: u16) -> u64 {
        of(generation, CLOSED)
    }

    /// The ID `word` reports for `generation`, if it reports for it.
    pub const fn id(word: u64, generation: u16) -> Option<u32> {
        if word & !0xFFFF_FFFF == of(generation, REPORTED) {
            Some(word as u32)
        } else {
            None
        }
    }

    /// A slot's outcome once its wait has ended: the report seen in the
    /// wait or, without one, the report that beat the closing swap.
    pub fn settle(
        answer: Option<u32>,
        close: impl FnOnce() -> Result<u64, u64>,
        generation: u16,
    ) -> Option<u32> {
        answer.or_else(|| match close() {
            Ok(_) => None,
            Err(word) => id(word, generation),
        })
    }
}

/// How the start went.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SmpReport {
    /// Processors listed as enabled, the boot processor included.
    pub listed: usize,
    pub started: usize,
    pub missing: usize,
    pub first_missing: Option<u32>,
    pub mismatched: usize,
    pub first_mismatched: Option<u32>,
}

impl SmpReport {
    pub const fn new(listed: usize) -> Self {
        Self {
            listed,
            started: 0,
            missing: 0,
            first_missing: None,
            mismatched: 0,
            first_mismatched: None,
        }
    }

    /// Count the processor with ID `id` by the ID its slot settled on.
    pub fn count(&mut self, id: u32, answer: Option<u32>) {
        match answer {
            Some(found) if found == id => self.started += 1,
            Some(_) => {
                self.mismatched += 1;
                self.first_mismatched.get_or_insert(id);
            }
            None => {
                self.missing += 1;
                self.first_missing.get_or_insert(id);
            }
        }
    }

    /// Whether every listed processor joined as itself.
    pub const fn complete(&self) -> bool {
        self.listed > 0
            && matches!(self.started.checked_add(1), Some(online) if online == self.listed)
            && self.missing == 0
            && self.mismatched == 0
    }

    /// `listed=N started=K online=K+1`, then the missing and mismatched
    /// counts and first IDs when there are any.
    pub fn write_counts(&self, out: &mut impl fmt::Write) -> fmt::Result {
        write!(
            out,
            "listed={} started={} online={}",
            self.listed,
            self.started,
            self.started + 1
        )?;
        if let Some(id) = self.first_missing {
            write!(out, " missing={} first_missing={id}", self.missing)?;
        }
        if let Some(id) = self.first_mismatched {
            write!(out, " mismatched={} first_mismatched={id}", self.mismatched)?;
        }
        Ok(())
    }
}
