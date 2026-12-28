//! Slots that never move, and lists in them (`fos-twuo4`, `fos-nljx8`).
//!
//! Both lie in a record behind a lock with interrupts off. So every call takes a
//! fixed number of steps, whatever the size, and none allocates or frees memory:
//! the caller brings a [`Room`] and takes away what is left of it.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::mem;
use core::ops::{Deref, DerefMut};

use fos_frame_sync::AllocBudget;

use crate::{CollectionError, FallibleVec};

/// A value in memory of its own. It goes into a record and out of it as one word.
pub struct Own<T>(Box<[T; 1]>);

impl<T> Own<T> {
    pub fn try_new(value: T, budget: &mut AllocBudget) -> Result<Self, CollectionError> {
        budget.charge()?;
        let mut one = Vec::new();
        one.try_reserve_exact(1)
            .map_err(|_| CollectionError::AllocFailed)?;
        one.push(value);
        let one = one.into_boxed_slice().try_into();
        Ok(Self(one.map_err(|_| CollectionError::AllocFailed)?))
    }
}

impl<T> Deref for Own<T> {
    type Target = T;

    fn deref(&self) -> &T {
        let [value] = &*self.0;
        value
    }
}

impl<T> DerefMut for Own<T> {
    fn deref_mut(&mut self) -> &mut T {
        let [value] = &mut *self.0;
        value
    }
}

/// Slots of the first chunk. Each chunk has four times as many as the one before.
const FIRST: usize = 4;
/// Together over a billion slots.
pub const MAX_CHUNKS: usize = 15;
/// Words of 64 bits over one another, enough for the largest chunk.
const MAX_LEVELS: usize = 6;

/// How many slots a chunk has, or `0` when the chunk does not fit in `usize`.
pub const fn chunk_len(chunk: usize) -> usize {
    if chunk >= (usize::BITS / 2) as usize {
        0
    } else {
        FIRST << (2 * chunk)
    }
}

/// The chunk of a slot, and the place in it.
pub const fn chunk_of(slot: usize) -> (usize, usize) {
    // Before a chunk come 4 + 16 + 64 + … slots, a third of 4 less than its own. With words of
    // 32 bits the largest number is in a chunk of 2^32 slots, whose length is 0 there.
    let chunk = (slot / FIRST * 3 + slot % FIRST * 3 / FIRST + 1).ilog(4) as usize;
    (chunk, slot - chunk_len(chunk).wrapping_sub(FIRST) / 3)
}

struct Chunk<T> {
    slots: FallibleVec<T>,
    /// A bit for each slot that is free, then a bit for each of these words that
    /// has one, and so on up to a single word.
    free: FallibleVec<u64>,
}

impl<T: Default> Chunk<T> {
    fn try_new(number: usize, budget: &mut AllocBudget) -> Result<Self, CollectionError> {
        let len = chunk_len(number);
        let mut slots = FallibleVec::try_with_capacity(len, budget)?;
        for _ in 0..len {
            slots.try_push(T::default(), budget)?;
        }
        let mut words = 0;
        let mut bits = len;
        while bits > 1 {
            bits = bits.div_ceil(64);
            words += bits;
        }
        let mut free = FallibleVec::try_with_capacity(words, budget)?;
        let mut bits = len;
        while bits > 1 {
            for word in 0..bits.div_ceil(64) {
                let used = (bits - word * 64).min(64);
                free.try_push(u64::MAX >> (64 - used), budget)?;
            }
            bits = bits.div_ceil(64);
        }
        Ok(Self { slots, free })
    }
}

impl<T> Chunk<T> {
    fn lowest(&self) -> Option<usize> {
        let mut starts = [0; MAX_LEVELS];
        let mut words = self.slots.len().div_ceil(64);
        let mut top = 0;
        while words > 1 {
            starts[top + 1] = starts[top] + words;
            words = words.div_ceil(64);
            top += 1;
        }
        let mut at = 0;
        for start in starts[..=top].iter().rev() {
            let word = self.free.as_slice()[start + at];
            if word == 0 {
                return None;
            }
            at = at * 64 + word.trailing_zeros() as usize;
        }
        Some(at)
    }

    fn mark(&mut self, slot: usize, free: bool) {
        let (mut at, mut start) = (slot, 0);
        let mut words = self.slots.len().div_ceil(64);
        loop {
            let word = self
                .free
                .get_mut(start + at / 64)
                .expect("a word per 64 bits");
            let had = *word != 0;
            let bit = 1 << (at % 64);
            if free {
                *word |= bit;
            } else {
                *word &= !bit;
            }
            if (*word != 0) == had || words == 1 {
                return;
            }
            at /= 64;
            start += words;
            words = words.div_ceil(64);
        }
    }
}

/// Memory for one more chunk, made before the lock is taken.
pub struct Room<T> {
    number: usize,
    chunk: Option<Chunk<T>>,
    /// The list of chunks, one longer.
    list: FallibleVec<Chunk<T>>,
}

impl<T: Default> Room<T> {
    /// For what [`Slots::wants`] said.
    pub fn try_new(number: usize, budget: &mut AllocBudget) -> Result<Self, CollectionError> {
        if number >= MAX_CHUNKS {
            return Err(CollectionError::SlotsExhausted);
        }
        Ok(Self {
            number,
            chunk: Some(Chunk::try_new(number, budget)?),
            list: FallibleVec::try_with_capacity(number + 1, budget)?,
        })
    }
}

/// Slots by number. A slot keeps its place and what lies in it, taken or free,
/// so the generation of a handle can lie there.
pub struct Slots<T> {
    chunks: FallibleVec<Chunk<T>>,
    taken: usize,
}

impl<T> Default for Slots<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> Slots<T> {
    pub const fn new() -> Self {
        Self {
            chunks: FallibleVec::new(),
            taken: 0,
        }
    }

    /// How many are taken.
    pub const fn len(&self) -> usize {
        self.taken
    }

    pub const fn is_empty(&self) -> bool {
        self.taken == 0
    }

    /// `None` if so many are free. Otherwise the number of the chunk that is missing.
    pub fn wants(&self, free: usize) -> Option<usize> {
        let all = chunk_len(self.chunks.len()).wrapping_sub(FIRST) / 3;
        (all.saturating_sub(self.taken) < free).then_some(self.chunks.len())
    }

    /// Put the chunk in, unless another CPU was faster. What is left in `room` must
    /// be dropped after the lock.
    pub fn grow(&mut self, room: &mut Room<T>) {
        if room.number != self.chunks.len() {
            return;
        }
        let Some(chunk) = room.chunk.take() else {
            return;
        };
        // The new list has the length for all of them, so nothing is allocated here.
        if room.list.take_all(&mut self.chunks) {
            mem::swap(&mut self.chunks, &mut room.list);
            self.chunks
                .try_push(chunk, &mut AllocBudget::fail_on(1))
                .unwrap_or_else(|_| unreachable!("the list is one longer"));
        }
    }

    fn lowest(&self) -> Option<(usize, usize)> {
        let mut chunks = self.chunks.as_slice().iter().enumerate();
        chunks.find_map(|(number, chunk)| Some((number, chunk.lowest()?)))
    }

    /// Take the lowest free slot.
    pub fn take(&mut self) -> Option<usize> {
        let (number, at) = self.lowest()?;
        self.chunks.get_mut(number)?.mark(at, false);
        self.taken += 1;
        Some((chunk_len(number) - FIRST) / 3 + at)
    }

    /// Give a taken slot back. A slot that is free already stays free.
    pub fn give(&mut self, slot: usize) {
        if self.is_taken(slot) {
            let (number, at) = chunk_of(slot);
            if let Some(chunk) = self.chunks.get_mut(number) {
                chunk.mark(at, true);
                self.taken -= 1;
            }
        }
    }

    pub fn is_taken(&self, slot: usize) -> bool {
        let (number, at) = chunk_of(slot);
        self.chunks
            .get(number)
            .is_some_and(|chunk| chunk.free.as_slice()[at / 64] >> (at % 64) & 1 == 0)
    }

    /// What lies in a slot, taken or free.
    pub fn get(&self, slot: usize) -> Option<&T> {
        let (number, at) = chunk_of(slot);
        self.chunks.get(number)?.slots.get(at)
    }

    pub fn get_mut(&mut self, slot: usize) -> Option<&mut T> {
        let (number, at) = chunk_of(slot);
        self.chunks.get_mut(number)?.slots.get_mut(at)
    }

    /// All slots that are taken. Not for a lock with interrupts off.
    pub fn iter(&self) -> impl Iterator<Item = (usize, &T)> {
        let all = self.chunks.as_slice().iter().enumerate();
        all.flat_map(|(number, chunk)| {
            let base = (chunk_len(number) - FIRST) / 3;
            let slots = chunk.slots.as_slice().iter().enumerate();
            slots.map(move |(at, one)| (base + at, one))
        })
        .filter(|&(slot, _)| self.is_taken(slot))
    }
}

const NONE: u32 = u32::MAX;

struct Link<T> {
    value: Option<T>,
    before: u32,
    after: u32,
}

impl<T> Default for Link<T> {
    fn default() -> Self {
        Self {
            value: None,
            before: NONE,
            after: NONE,
        }
    }
}

/// A list whose members keep their number until they leave it.
pub struct Chain<T> {
    links: Slots<Link<T>>,
    first: u32,
    last: u32,
}

/// Memory for more members of a [`Chain`].
pub struct ChainRoom<T>(Room<Link<T>>);

impl<T> ChainRoom<T> {
    pub fn try_new(number: usize, budget: &mut AllocBudget) -> Result<Self, CollectionError> {
        Ok(Self(Room::try_new(number, budget)?))
    }
}

impl<T> Default for Chain<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> Chain<T> {
    pub const fn new() -> Self {
        Self {
            links: Slots::new(),
            first: NONE,
            last: NONE,
        }
    }

    pub const fn len(&self) -> usize {
        self.links.len()
    }

    pub const fn is_empty(&self) -> bool {
        self.links.is_empty()
    }

    pub fn wants(&self, free: usize) -> Option<usize> {
        self.links.wants(free)
    }

    pub fn grow(&mut self, room: &mut ChainRoom<T>) {
        self.links.grow(&mut room.0);
    }

    fn link(&mut self, number: u32) -> Option<&mut Link<T>> {
        self.links.get_mut(number as usize)
    }

    /// Without a free slot the value comes back.
    pub fn push_front(&mut self, value: T) -> Result<usize, T> {
        let Some(slot) = self.links.take() else {
            return Err(value);
        };
        self.link_front(slot, value);
        Ok(slot)
    }

    fn link_front(&mut self, slot: usize, value: T) {
        let first = mem::replace(&mut self.first, slot as u32);
        if let Some(link) = self.link(slot as u32) {
            *link = Link {
                value: Some(value),
                before: NONE,
                after: first,
            };
        }
        match self.link(first) {
            Some(next) => next.before = slot as u32,
            None => self.last = slot as u32,
        }
    }

    pub fn front(&self) -> Option<(usize, &T)> {
        let slot = self.first as usize;
        Some((slot, self.get(slot)?))
    }

    pub fn get(&self, slot: usize) -> Option<&T> {
        self.links.get(slot)?.value.as_ref()
    }

    pub fn get_mut(&mut self, slot: usize) -> Option<&mut T> {
        self.links.get_mut(slot)?.value.as_mut()
    }

    fn unlink(&mut self, slot: usize) -> Option<T> {
        let link = mem::take(self.links.get_mut(slot)?);
        let value = link.value?;
        match self.link(link.before) {
            Some(before) => before.after = link.after,
            None => self.first = link.after,
        }
        match self.link(link.after) {
            Some(after) => after.before = link.before,
            None => self.last = link.before,
        }
        Some(value)
    }

    pub fn remove(&mut self, slot: usize) -> Option<T> {
        let value = self.unlink(slot)?;
        self.links.give(slot);
        Some(value)
    }

    /// It keeps its number.
    pub fn move_to_front(&mut self, slot: usize) {
        if let Some(value) = self.unlink(slot) {
            self.link_front(slot, value);
        }
    }

    /// It keeps its number.
    pub fn move_to_back(&mut self, slot: usize) {
        let Some(value) = self.unlink(slot) else {
            return;
        };
        let last = mem::replace(&mut self.last, slot as u32);
        if let Some(link) = self.links.get_mut(slot) {
            *link = Link {
                value: Some(value),
                before: last,
                after: NONE,
            };
        }
        match self.link(last) {
            Some(before) => before.after = slot as u32,
            None => self.first = slot as u32,
        }
    }

    /// From the front to the back. Not for a lock with interrupts off.
    pub fn iter(&self) -> impl Iterator<Item = (usize, &T)> {
        let mut at = self.first;
        core::iter::from_fn(move || {
            let link = self.links.get(at as usize)?;
            let slot = mem::replace(&mut at, link.after);
            Some((slot as usize, link.value.as_ref()?))
        })
    }
}
