//! Single-CPU, order-zero frame ownership during bootstrap (§6.2).
//! A frame identifies memory. It does not grant a pointer or a mapping.
#![no_std]
#![forbid(unsafe_code)]

use core::cell::Cell;

pub const PAGE: u64 = 4096;
pub const WINDOW: u64 = 512 << 20;
const WORDS: usize = (WINDOW / PAGE / 64) as usize;

/// Reserved backing for the first two downward-growing kernel stacks.
/// Address calculations must not borrow the backing after its guards vanish.
#[repr(C, align(4096))]
pub struct BootStacks([[u8; Self::STRIDE]; 2]);

impl BootStacks {
    const STRIDE: usize = 5 * PAGE as usize;
    pub const EMPTY: Self = Self([[0; Self::STRIDE]; 2]);

    pub fn guards(base: *mut Self) -> [u64; 2] {
        [
            base as u64,
            base.cast::<u8>().wrapping_add(Self::STRIDE) as u64,
        ]
    }

    pub fn top(base: *mut Self, worker: usize) -> Option<*mut u8> {
        (worker < 2).then(|| base.cast::<u8>().wrapping_add((worker + 1) * Self::STRIDE))
    }

    /// Validate the whole backing against the frame allocator, but require
    /// writable, non-executable mappings only for the four usable pages.
    pub fn check_backing(
        base: *mut Self,
        heap: (u64, u64),
        pool: &BootFrames,
        mapped: impl Fn(u64, u64) -> bool,
    ) -> bool {
        pool.excludes_boot_span(base as u64, core::mem::size_of::<Self>() as u64)
            && pool.excludes_boot_span(heap.0, heap.1)
            && mapped(heap.0, heap.1)
            && Self::guards(base).into_iter().all(|guard| {
                guard
                    .checked_add(PAGE)
                    .is_some_and(|start| mapped(start, Self::STRIDE as u64 - PAGE))
            })
    }
}

/// A conventional RAM range must have been checked against the complete
/// firmware map before admission. Pages outside the bootstrap window wait.
pub struct BootFrames {
    base: u64,
    free: [Cell<u64>; WORDS],
    first: Cell<usize>,
    available: Cell<usize>,
    total: usize,
}

/// An untyped page. Only its issuing pool can receive it back.
#[must_use]
pub struct Frame<'a> {
    owner: &'a BootFrames,
    index: usize,
}

impl Frame<'_> {
    pub fn address(&self) -> u64 {
        self.owner.base + self.index as u64 * PAGE
    }
}

impl Drop for Frame<'_> {
    fn drop(&mut self) {
        self.owner.release(self.index);
    }
}

impl BootFrames {
    pub fn from_ranges(
        base: u64,
        ranges: impl IntoIterator<Item = core::ops::Range<u64>>,
    ) -> Result<Self, &'static str> {
        let end = base.checked_add(WINDOW).ok_or("frame_window_overflow")?;
        if !base.is_multiple_of(PAGE) {
            return Err("unaligned_frame_window");
        }
        let mut pool = Self {
            base,
            free: [const { Cell::new(0) }; WORDS],
            first: Cell::new(0),
            available: Cell::new(0),
            total: 0,
        };
        for range in ranges {
            if range.is_empty()
                || !range.start.is_multiple_of(PAGE)
                || !range.end.is_multiple_of(PAGE)
            {
                return Err("invalid_frame_range");
            }
            for address in (range.start.max(base)..range.end.min(end)).step_by(PAGE as usize) {
                let index = ((address - base) / PAGE) as usize;
                let word = &pool.free[index / 64];
                let bit = 1 << (index % 64);
                if word.get() & bit != 0 {
                    return Err("duplicate_frame");
                }
                word.set(word.get() | bit);
                pool.total += 1;
            }
        }
        if pool.total == 0 {
            return Err("no_boot_frames");
        }
        pool.available.set(pool.total);
        Ok(pool)
    }

    pub fn available(&self) -> usize {
        self.available.get()
    }

    /// Only an entirely idle pool can establish reservation from its bitmap.
    /// A checked-out frame also has a clear bit and is not a reservation.
    pub fn excludes_boot_page(&self, addr: u64) -> bool {
        self.excludes_boot_span(addr, PAGE)
    }

    pub fn excludes_boot_span(&self, addr: u64, bytes: u64) -> bool {
        let Some(end) = addr.checked_add(bytes) else {
            return false;
        };
        if self.available() != self.total
            || addr == 0
            || bytes == 0
            || !addr.is_multiple_of(PAGE)
            || !bytes.is_multiple_of(PAGE)
        {
            return false;
        }
        (addr.max(self.base)..end.min(self.base + WINDOW))
            .step_by(PAGE as usize)
            .all(|page| {
                let index = ((page - self.base) / PAGE) as usize;
                self.free[index / 64].get() & (1 << (index % 64)) == 0
            })
    }

    /// Verify the entire metadata span before the architecture changes roots.
    pub fn storage_mapped(&self, mapped: impl FnOnce(u64, u64) -> bool) -> bool {
        mapped(
            core::ptr::from_ref(self) as u64,
            core::mem::size_of_val(self) as u64,
        )
    }

    /// Exercise the live allocator after the root switch. No addresses leave
    /// Frame on the public console.
    pub fn check_bootstrap(&mut self, out: &mut impl core::fmt::Write) -> Result<(), &'static str> {
        let count = self
            .census_twice()
            .map_err(|_| "reason=boot_frame_census")?;
        write!(
            out,
            "granule=4096 status=brought_up frames={count} restored={} passes=2",
            self.available()
        )
        .map_err(|_| "reason=boot_frame_marker")
    }

    fn take(&self) -> Option<usize> {
        let mut i = self.first.get();
        while let Some(word) = self.free.get(i) {
            let bits = word.get();
            if bits != 0 {
                self.first.set(i);
                word.set(bits & (bits - 1));
                self.available.set(self.available.get() - 1);
                return Some(i * 64 + bits.trailing_zeros() as usize);
            }
            i += 1;
        }
        self.first.set(WORDS);
        None
    }

    pub fn allocate(&self) -> Option<Frame<'_>> {
        self.take().map(|index| Frame { owner: self, index })
    }

    fn release(&self, index: usize) {
        let i = index / 64;
        let word = &self.free[i];
        word.set(word.get() | (1 << (index % 64)));
        self.first.set(i.min(self.first.get()));
        self.available.set(self.available.get() + 1);
    }

    /// Before publishing the pool, use a compact set of outstanding indices
    /// instead of requiring one heap-allocated token per page. Taking &mut
    /// prevents any caller from retaining live frames across this census.
    pub fn census_twice(&mut self) -> Result<usize, &'static str> {
        if self.available() != self.total {
            return Err("outstanding_boot_frame");
        }
        let original: [u64; WORDS] = core::array::from_fn(|i| self.free[i].get());
        if original
            .iter()
            .map(|bits| bits.count_ones() as usize)
            .sum::<usize>()
            != self.total
        {
            return Err("boot_frame_census");
        }
        for _ in 0..2 {
            for (i, &bits) in original.iter().enumerate() {
                let mut mask = bits;
                while mask != 0 {
                    if self.take() != Some(i * 64 + mask.trailing_zeros() as usize) {
                        return Err("boot_frame_order");
                    }
                    mask &= mask - 1;
                }
            }
            if self.available() != 0 || self.take().is_some() {
                return Err("boot_frame_exhaustion");
            }
            for (i, &bits) in original.iter().enumerate().rev() {
                let mut mask = bits;
                while mask != 0 {
                    self.release(i * 64 + mask.trailing_zeros() as usize);
                    mask &= mask - 1;
                }
                if self.free[i].get() != bits {
                    return Err("boot_frame_restore");
                }
            }
            if self.available() != self.total {
                return Err("boot_frame_leak");
            }
        }
        Ok(self.total)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn holes_exhaustion_and_reuse() {
        let mut pool =
            BootFrames::from_ranges(PAGE, [PAGE..3 * PAGE, WINDOW..WINDOW + PAGE]).unwrap();
        assert_eq!(pool.census_twice(), Ok(3));
        assert!(pool.excludes_boot_page(3 * PAGE));
        assert!(!pool.excludes_boot_page(3 * PAGE + 1));
        assert!(!pool.excludes_boot_page(WINDOW));
        assert!(pool.excludes_boot_span(3 * PAGE, WINDOW - 3 * PAGE));
        assert!(!pool.excludes_boot_span(3 * PAGE, WINDOW - 2 * PAGE));
        assert!(!pool.excludes_boot_span(PAGE, 0));
        assert!(!pool.excludes_boot_span(u64::MAX - PAGE + 1, PAGE));
        let base = core::ptr::without_provenance_mut::<BootStacks>((4 * PAGE) as usize);
        let heap = (16 * PAGE, 65 * PAGE);
        assert_eq!(BootStacks::guards(base), [4 * PAGE, 9 * PAGE]);
        assert_eq!(BootStacks::top(base, 0).unwrap() as u64, 9 * PAGE);
        assert_eq!(BootStacks::top(base, 1).unwrap() as u64, 14 * PAGE);
        assert!(BootStacks::top(base, usize::MAX).is_none());
        assert!(BootStacks::check_backing(base, heap, &pool, |addr, len| (
            addr, len
        )
            == heap
            || ([5 * PAGE, 10 * PAGE].contains(&addr) && len == 4 * PAGE)));
        for alias in [4, 8, 9, 13, 16, 42, 80] {
            let overlap = BootFrames::from_ranges(
                0,
                [alias * PAGE..(alias + 1) * PAGE, WINDOW..WINDOW + PAGE],
            )
            .unwrap();
            assert!(!BootStacks::check_backing(base, heap, &overlap, |_, _| {
                true
            }));
        }
        let first = pool.allocate().unwrap();
        let second = pool.allocate().unwrap();
        let last = pool.allocate().unwrap();
        assert_eq!(
            (first.address(), second.address(), last.address()),
            (PAGE, 2 * PAGE, WINDOW)
        );
        assert!(pool.allocate().is_none());
        drop(second);
        assert_eq!(pool.allocate().unwrap().address(), 2 * PAGE);
        assert_eq!(pool.available(), 1);
    }

    #[test]
    fn refuses_bad_ranges_and_detects_lost_page() {
        assert!(BootFrames::from_ranges(0, [0..PAGE, 0..PAGE]).is_err());
        assert!(BootFrames::from_ranges(0, [1..PAGE, PAGE..2 * PAGE]).is_err());
        assert!(BootFrames::from_ranges(u64::MAX, []).is_err());
        let mut pool = BootFrames::from_ranges(0, [0..PAGE, 2 * PAGE..3 * PAGE]).unwrap();
        pool.free[0].set(1);
        assert_eq!(pool.census_twice(), Err("boot_frame_census"));
        let pool = BootFrames::from_ranges(0, [PAGE..2 * PAGE, 3 * PAGE..4 * PAGE]).unwrap();
        core::mem::forget(pool.allocate().unwrap());
        assert!(!pool.excludes_boot_page(PAGE));
        assert!(!pool.excludes_boot_page(2 * PAGE));
    }
}
