//! Single-CPU, order-zero frame ownership during bootstrap (§6.2).
//! A frame identifies memory. It does not grant a pointer or a mapping.
#![no_std]
#![forbid(unsafe_code)]

use core::cell::Cell;

pub const PAGE: u64 = 4096;
pub const HEAP_PAGES: usize = 64;
pub const HEAP_BYTES: usize = HEAP_PAGES * PAGE as usize;
/// The frames behind one block of a loaded program's window: one aligned
/// 2 MiB run, so Frame's own mapping of it is exactly one block it can take
/// away (`fos-xm6wm`).
pub const USER_PAGES: usize = 512;
/// How many further runs the loaded programs share, running or waiting
/// (`fos-tak1`, `fos-1njuo`).
pub const USER_SPARES: usize = 31;
pub const USER_BYTES: u64 = USER_PAGES as u64 * PAGE;
pub const WINDOW: u64 = 512 << 20;
const WORDS: usize = (WINDOW / PAGE / 64) as usize;

/// Short-lived EFI input storage. It carries no journal authority.
#[repr(C, align(4096))]
pub struct LoaderScratch(pub [u8; PAGE as usize]);

impl LoaderScratch {
    pub fn retired(&self, frames: &BootFrames) -> bool {
        frames.excludes_boot_page(self.0.as_ptr() as u64) && self.0.iter().all(|&byte| byte == 0)
    }
}

/// Loader-owned input. Frame never maps any address supplied in the wire data.
#[derive(Clone, Copy)]
pub struct BootInput<'a> {
    pub wire: &'a [u8],
    pub kernel: &'a [u8; PAGE as usize],
    pub archive: &'a [u8; 2 * PAGE as usize],
}

impl BootInput<'_> {
    fn valid_length(self) -> bool {
        (1..=512).contains(&self.wire.len())
    }

    /// Validate every buffer that will be compared across the root switch.
    pub fn mapped(self, mapped: impl Fn(u64, u64) -> bool) -> bool {
        [self.wire, &self.kernel[..], &self.archive[..]]
            .iter()
            .all(|bytes| mapped(bytes.as_ptr() as u64, bytes.len() as u64))
    }
}

/// One contiguous, page-aligned reservation in the EFI image. Even the
/// staged ELF is data here. Only the linked program can execute.
#[repr(C, align(4096))]
pub struct BootPages {
    info: [u8; PAGE as usize],
    pub kernel: [u8; PAGE as usize],
    pub archive: [u8; 2 * PAGE as usize],
}

impl BootPages {
    pub const EMPTY: Self = Self {
        info: [0; PAGE as usize],
        kernel: [0; PAGE as usize],
        archive: [0; 2 * PAGE as usize],
    };
    pub const COUNT: usize = 4;
    pub const BYTES: u64 = Self::COUNT as u64 * PAGE;
    /// Only the second archive page may back the read-only user file.
    pub const FILE_OFFSET: u64 = core::mem::offset_of!(Self, archive) as u64 + PAGE;

    /// Check the entire supervisor reservation before planning a user entry,
    /// including the stack, adjacent control page and reserved file window.
    pub fn valid_user_layout(
        ram: core::ops::Range<u64>,
        info: u64,
        program: u64,
        gateway: u64,
        stack: u64,
    ) -> bool {
        let (Some(end), Some(file)) = (info.checked_add(Self::BYTES), stack.checked_add(2 * PAGE))
        else {
            return false;
        };
        let user = [program, gateway, stack, stack + PAGE, file];
        ram.end.is_multiple_of(PAGE)
            && info.is_multiple_of(PAGE)
            && info >= ram.start
            && end <= ram.end
            && user.iter().enumerate().all(|(i, addr)| {
                addr.is_multiple_of(PAGE)
                    && ram.contains(addr)
                    && !(info..end).contains(addr)
                    && !user[..i].contains(addr)
            })
    }

    /// No reference into the reservation may be live during the fault probes.
    pub fn probe_target(base: *mut Self, index: usize) -> Option<*mut u8> {
        (index < Self::COUNT).then(|| base.cast::<u8>().wrapping_add(index * PAGE as usize))
    }

    pub fn install(&mut self, input: Option<BootInput<'_>>) -> Result<(), &'static str> {
        if let Some(source) = input {
            if !source.valid_length() {
                return Err("invalid_boot_info_length");
            }
            self.info.fill(0);
            self.info[..source.wire.len()].copy_from_slice(source.wire);
            self.kernel.copy_from_slice(source.kernel);
            self.archive.copy_from_slice(source.archive);
        } else {
            self.info.fill(0);
            self.kernel.fill(0);
            self.archive.fill(0);
        }
        Ok(())
    }

    /// The verified length comes from the loader, never from the resident page.
    pub fn info_wire(&self, len: usize) -> Option<&[u8]> {
        let (wire, padding) = self.info.split_at_checked(len)?;
        padding.iter().all(|&byte| byte == 0).then_some(wire)
    }

    pub fn matches(&self, input: Option<BootInput<'_>>) -> bool {
        let wire = input.map_or(&[][..], |b| b.wire);
        input.is_none_or(BootInput::valid_length)
            && self.info_wire(wire.len()) == Some(wire)
            && match input {
                Some(b) => self.kernel == *b.kernel && self.archive == *b.archive,
                None => self.kernel.iter().chain(&self.archive).all(|&b| b == 0),
            }
    }
}

const _: () = assert!(core::mem::size_of::<BootPages>() as u64 == BootPages::BYTES);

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
    heap_start: Cell<Option<usize>>,
    // A `Cell`, so its tag is no niche: an `Option` or `Result` of the pool
    // that kept its own tag there would cost two more copies of it on the
    // loader's stack.
    user_run: Cell<Option<u64>>,
    /// The base of each spare run, or zero.
    spares: [Cell<u64>; USER_SPARES],
    /// Whether [`Self::carve_spares`] has already carved its spare-run quota.
    spares_carved: Cell<bool>,
    /// The run no program and no kernel allocation may use (`fos-1njuo`).
    hole: Cell<Option<u64>>,
    audited: bool,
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
        Self::with_hole(base, ranges, None)
    }

    /// [`Self::from_ranges`], with the `hole` of so many runs at an address
    /// set aside as [`Self::carve_hole`] does (`fos-1njuo`). The pool is made
    /// where it is returned to: Frame's boot stack holds no second copy.
    pub fn with_hole(
        base: u64,
        ranges: impl IntoIterator<Item = core::ops::Range<u64>>,
        hole: Option<(u64, usize)>,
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
            heap_start: Cell::new(None),
            user_run: Cell::new(None),
            spares: [const { Cell::new(0) }; USER_SPARES],
            spares_carved: Cell::new(false),
            hole: Cell::new(None),
            audited: false,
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
        if let Some((fixed, runs)) = hole {
            pool.carve_hole(fixed, runs)?;
            if pool.available() == 0 {
                return Err("no_boot_frames");
            }
        }
        Ok(pool)
    }

    pub fn available(&self) -> usize {
        self.available.get()
    }

    /// Set one aligned run of [`USER_PAGES`] frames aside for user memory,
    /// for the rest of the boot: the highest whose frames are all free, so
    /// the low run the kernel heap takes does not move. The pool never lends
    /// these frames.
    pub fn carve_user(&mut self) -> Result<(), &'static str> {
        if self.user_run().is_some() || self.available() != self.total {
            return Err("user_run_order");
        }
        if !self.base.is_multiple_of(USER_BYTES) {
            return Err("unaligned_frame_window");
        }
        let first = usize::from(self.base == 0);
        let run = (first..self.runs()).rev().find(|&run| self.run_free(run));
        let base = self.take_run(run.ok_or("no_user_run")?);
        self.user_run.set(Some(base));
        Ok(())
    }

    /// Set the `runs` aligned runs from `fixed` aside for good, and lend
    /// them to nobody (`fos-1njuo`): every free frame in them leaves the pool.
    /// On x86_64 a program linked there runs from frames of its own, and its
    /// window takes the place of Frame's own map of these addresses while it
    /// runs, so nothing may live in them. The pool holds only free frames:
    /// the caller has checked that no other memory there is one Frame uses.
    /// Only an idle pool, before [`Self::carve_user`].
    pub fn carve_hole(&mut self, fixed: u64, runs: usize) -> Result<(), &'static str> {
        if self.hole().is_some() || self.user_run().is_some() || self.available() != self.total {
            return Err("fixed_hole_order");
        }
        let first = fixed
            .checked_sub(self.base)
            .filter(|offset| offset.is_multiple_of(USER_BYTES))
            .and_then(|offset| usize::try_from(offset / USER_BYTES).ok())
            .filter(|&first| {
                runs != 0
                    && first
                        .checked_add(runs)
                        .is_some_and(|end| end <= self.runs())
            })
            .ok_or("no_fixed_hole")?;
        const RUN: usize = USER_PAGES / 64;
        for word in &self.free[first * RUN..][..runs * RUN] {
            self.total -= word.get().count_ones() as usize;
            word.set(0);
        }
        self.available.set(self.total);
        self.audited = false;
        self.hole.set(Some(fixed));
        Ok(())
    }

    /// The base of the runs [`Self::carve_hole`] set aside.
    pub fn hole(&self) -> Option<u64> {
        self.hole.get()
    }

    /// How many aligned runs the window holds, whole or not.
    fn runs(&self) -> usize {
        if self.base.is_multiple_of(USER_BYTES) {
            self.free.as_chunks::<{ USER_PAGES / 64 }>().0.len()
        } else {
            0
        }
    }

    /// Whether every frame of run `run` is free.
    fn run_free(&self, run: usize) -> bool {
        const RUN: usize = USER_PAGES / 64;
        let runs = self.free.as_chunks::<RUN>().0;
        runs.get(run)
            .is_some_and(|words| words.iter().all(|word| word.get() == u64::MAX))
    }

    /// Take run `run` out of the pool for good, and name its base.
    fn take_run(&mut self, run: usize) -> u64 {
        const RUN: usize = USER_PAGES / 64;
        for word in &self.free[run * RUN..][..RUN] {
            word.set(0);
        }
        self.total -= USER_PAGES;
        self.available.set(self.total);
        self.audited = false;
        self.base + run as u64 * USER_BYTES
    }

    /// The run [`Self::carve_user`] set aside.
    pub fn user_run(&self) -> Option<u64> {
        self.user_run.get()
    }

    /// After [`Self::carve_user`], set further aligned runs aside, highest
    /// first, for the blocks of programs that run or wait (`fos-tak1`,
    /// `fos-d7lsh`). At least a quarter of the remaining pool (and at least
    /// two 2 MiB runs, i.e. 4 MiB) stays in it, so small machines keep safe
    /// boot-pool headroom while a 128 MiB x86_64 guest with a 16 MiB fixed
    /// window hole keeps enough runs for concurrent `fork`+`execve` workloads.
    pub fn carve_spares(&mut self) {
        if self.spares_carved.get() || self.user_run().is_none() || self.available() != self.total {
            return;
        }
        self.spares_carved.set(true);
        let first = usize::from(self.base == 0);
        let keep = (self.total / 4).max(2 * USER_PAGES);
        for slot in 0..USER_SPARES {
            if self.spares[slot].get() != 0 {
                continue;
            }
            let Some(run) = (first..self.runs()).rev().find(|&run| self.run_free(run)) else {
                return;
            };
            if self.total < keep + USER_PAGES {
                return;
            }
            let base = self.take_run(run);
            self.spares[slot].set(base);
        }
    }

    /// The runs [`Self::carve_spares`] set aside.
    pub fn spare_runs(&self) -> [Option<u64>; USER_SPARES] {
        core::array::from_fn(|i| Some(self.spares[i].get()).filter(|&run| run != 0))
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

    /// Walk the proposed identity map before the CPU sets accessed/dirty bits.
    /// Only remember the location. The full free set still participates in
    /// both exhaustive passes under the new root.
    pub fn prepare_heap(&self, mapped: impl Fn(u64, u64) -> bool) -> bool {
        self.heap_start.set(None);
        if self.available() != self.total || self.audited || !self.storage_mapped(&mapped) {
            return false;
        }
        let mut run = 0;
        for i in 0..WORDS * 64 {
            if self.free[i / 64].get() & (1 << (i % 64)) == 0 || (i == 0 && self.base == 0) {
                run = 0;
                continue;
            }
            run += 1;
            if run == HEAP_PAGES {
                let start = i + 1 - HEAP_PAGES;
                if !mapped(self.base + start as u64 * PAGE, HEAP_BYTES as u64) {
                    return false;
                }
                self.heap_start.set(Some(start));
                return true;
            }
        }
        false
    }

    /// Loan the checked window once, after the live census. A failed drain
    /// leaves its bits clear until shutdown. Never recycle a possibly live run.
    pub fn with_heap<T>(
        &self,
        use_heap: impl FnOnce(u64, usize) -> Result<T, &'static str>,
    ) -> Result<T, &'static str> {
        if !self.audited || self.available() != self.total {
            return Err("reason=heap_busy");
        }
        let start = self.heap_start.take().ok_or("reason=heap_unplanned")?;
        let end = start + HEAP_PAGES;
        let first = start / 64;
        let last = (end - 1) / 64;
        let before = [self.free[first].get(), self.free[last].get()];
        if (start..end).any(|i| self.free[i / 64].get() & (1 << (i % 64)) == 0) {
            return Err("reason=heap_not_free");
        }
        for i in start..end {
            let word = &self.free[i / 64];
            word.set(word.get() & !(1 << (i % 64)));
        }
        self.available.set(self.total - HEAP_PAGES);
        let result = use_heap(self.base + start as u64 * PAGE, self.available())?;
        if self.available() != self.total - HEAP_PAGES {
            return Err("reason=heap_frame_leak");
        }
        for i in start..end {
            self.release(i);
        }
        if self.available() != self.total
            || [self.free[first].get(), self.free[last].get()] != before
        {
            return Err("reason=heap_frame_restore");
        }
        Ok(result)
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
        self.audited = false;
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
        self.audited = true;
        Ok(self.total)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn holes_exhaustion_and_reuse() {
        let mut scratch = LoaderScratch([0; PAGE as usize]);
        let addr = scratch.0.as_ptr() as u64;
        let reserved =
            BootFrames::from_ranges(addr, core::iter::once(addr + PAGE..addr + 2 * PAGE)).unwrap();
        let free = BootFrames::from_ranges(addr, core::iter::once(addr..addr + PAGE)).unwrap();
        assert!(scratch.retired(&reserved));
        assert!(!scratch.retired(&free));
        for at in [0, 31, 32, 512, PAGE as usize - 1] {
            scratch.0[at] = 1;
            assert!(!scratch.retired(&reserved));
            scratch.0[at] = 0;
        }
        let mut pool =
            BootFrames::from_ranges(PAGE, [PAGE..3 * PAGE, WINDOW..WINDOW + PAGE]).unwrap();
        assert!(pool.excludes_boot_span(3 * PAGE, BootPages::BYTES));
        for offset in 0..4 {
            let free = (8 + offset) * PAGE;
            let overlap =
                BootFrames::from_ranges(PAGE, [PAGE..2 * PAGE, free..free + PAGE]).unwrap();
            assert!(!overlap.excludes_boot_span(8 * PAGE, BootPages::BYTES));
        }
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

    /// `fos-xm6wm`: the user run is the highest whole aligned one, leaves the
    /// pool for good, and moves neither the heap nor any other frame.
    #[test]
    fn carves_one_aligned_user_run_for_good() {
        // Free from 1 MiB to 9 MiB but for one frame in the last whole run:
        // the runs at 2, 4 and 6 MiB are aligned, and 6 MiB has the hole.
        let hole = (6 << 20) + 5 * PAGE;
        let ranges = [1 << 20..hole, hole + PAGE..9 << 20];
        let mut pool = BootFrames::from_ranges(0, ranges.clone()).unwrap();
        let total = pool.available();
        assert_eq!(pool.user_run(), None);
        assert_eq!(pool.carve_user(), Ok(()));
        let run = 4 << 20;
        assert_eq!(pool.user_run(), Some(run));
        assert_eq!(pool.available(), total - USER_PAGES);
        // Reserved as a whole and exactly: its neighbours are still free.
        assert!(pool.excludes_boot_span(run, USER_BYTES));
        assert!(!pool.excludes_boot_page(run - PAGE));
        assert!(!pool.excludes_boot_page(run + USER_BYTES));
        assert_eq!(pool.census_twice(), Ok(total - USER_PAGES));
        // The heap is the same low run as without the carve.
        let mut whole = BootFrames::from_ranges(0, ranges).unwrap();
        whole.census_twice().unwrap();
        whole.audited = false;
        pool.audited = false;
        assert!(whole.prepare_heap(|_, _| true) && pool.prepare_heap(|_, _| true));
        assert_eq!(pool.heap_start.get(), whole.heap_start.get());
        // No frame of the run is ever lent.
        while let Some(frame) = pool.allocate() {
            assert!(!(run..run + USER_BYTES).contains(&frame.address()));
            core::mem::forget(frame);
        }
        // One carve per pool, and only from an idle one.
        assert_eq!(pool.carve_user(), Err("user_run_order"));
        let mut busy = BootFrames::from_ranges(0, core::iter::once(run..3 * run)).unwrap();
        let lent = busy.take().unwrap();
        assert_eq!(busy.carve_user(), Err("user_run_order"));
        busy.release(lent);
        assert_eq!(busy.carve_user(), Ok(()));
        assert_eq!(busy.user_run(), Some(3 * run - USER_BYTES));
        // Enough frames in no aligned run, and a window that cannot align.
        let off = run + PAGE;
        let mut split =
            BootFrames::from_ranges(0, core::iter::once(off..off + USER_BYTES)).unwrap();
        assert_eq!(split.carve_user(), Err("no_user_run"));
        assert_eq!((split.available(), split.user_run()), (USER_PAGES, None));
        let mut odd = BootFrames::from_ranges(PAGE, core::iter::once(run..3 * run)).unwrap();
        assert_eq!(odd.carve_user(), Err("unaligned_frame_window"));
    }

    /// `fos-1njuo`: the fixed hole is exactly the runs asked for. Every free
    /// frame in them leaves the pool for good, whole runs or not, and the
    /// user run is another.
    #[test]
    fn carves_the_fixed_hole_from_every_free_frame_of_its_runs() {
        const MIB: u64 = 1 << 20;
        // As above: aligned runs at 2, 4 and 6 MiB, and a taken frame in 6.
        let taken = 6 * MIB + 5 * PAGE;
        let ranges = [MIB..taken, taken + PAGE..9 * MIB];
        let pages = |mib: u64| (mib * MIB / PAGE) as usize;
        // The free frames each hole holds: the run at 6 MiB lacks one, the one
        // at 8 MiB ends past the free range and the one at 0 starts before it.
        for (fixed, runs, hole, user) in [
            (2 * MIB, 1, Ok(pages(2)), Ok(4 * MIB)),
            (4 * MIB, 1, Ok(pages(2)), Ok(2 * MIB)),
            (6 * MIB, 1, Ok(pages(2) - 1), Ok(4 * MIB)),
            (8 * MIB, 1, Ok(pages(1)), Ok(4 * MIB)),
            (0, 1, Ok(pages(1)), Ok(4 * MIB)),
            (4 * MIB, 3, Ok(pages(5) - 1), Ok(2 * MIB)),
            (2 * MIB, 3, Ok(pages(6) - 1), Err("no_user_run")),
            (2 * MIB + PAGE, 1, Err("no_fixed_hole"), Ok(4 * MIB)),
            (2 * MIB, 0, Err("no_fixed_hole"), Ok(4 * MIB)),
            (WINDOW - USER_BYTES, 2, Err("no_fixed_hole"), Ok(4 * MIB)),
            (WINDOW, 1, Err("no_fixed_hole"), Ok(4 * MIB)),
            (
                u64::MAX - USER_BYTES + 1,
                1,
                Err("no_fixed_hole"),
                Ok(4 * MIB),
            ),
        ] {
            let mut pool = BootFrames::from_ranges(0, ranges.clone()).unwrap();
            let total = pool.available();
            let carved = pool.carve_hole(fixed, runs);
            assert_eq!(
                carved.map(|()| total - pool.available()),
                hole,
                "{fixed:#x}"
            );
            assert_eq!(pool.hole(), carved.ok().map(|()| fixed), "{fixed:#x}");
            let left = pool.available();
            assert_eq!(pool.carve_user().map(|()| pool.user_run().unwrap()), user);
            // Neither is ever lent, and the user run lies outside the hole.
            let end = fixed.saturating_add(runs as u64 * USER_BYTES);
            let hole = pool.hole().map_or(0..0, |base| base..end);
            let user = pool.user_run().map_or(0..0, |run| run..run + USER_BYTES);
            assert!(hole.start >= user.end || user.start >= hole.end);
            assert!(user.is_empty() || pool.excludes_boot_span(user.start, USER_BYTES));
            let held = left - usize::from(!user.is_empty()) * USER_PAGES;
            assert_eq!(pool.census_twice(), Ok(held));
            while let Some(frame) = pool.allocate() {
                assert!(!hole.contains(&frame.address()) && !user.contains(&frame.address()));
                core::mem::forget(frame);
            }
            // One hole per pool, and only before the user run.
            assert_eq!(pool.carve_hole(4 * MIB, 1), Err("fixed_hole_order"));
        }
        // The same hole, set aside as the pool is made.
        let mut carved = BootFrames::from_ranges(0, ranges.clone()).unwrap();
        carved.carve_hole(4 * MIB, 3).unwrap();
        let made = BootFrames::with_hole(0, ranges.clone(), Some((4 * MIB, 3))).unwrap();
        assert_eq!(
            (made.hole(), made.available()),
            (carved.hole(), carved.available())
        );
        let odd = BootFrames::with_hole(0, ranges.clone(), Some((2 * MIB + PAGE, 1)));
        assert_eq!(odd.err(), Some("no_fixed_hole"));
        assert!(
            BootFrames::with_hole(0, ranges.clone(), None).is_ok_and(|pool| pool.hole().is_none())
        );
        let mut late = BootFrames::from_ranges(0, ranges.clone()).unwrap();
        late.carve_user().unwrap();
        assert_eq!(late.carve_hole(2 * MIB, 1), Err("fixed_hole_order"));
        let mut busy = BootFrames::from_ranges(0, ranges).unwrap();
        let lent = busy.take().unwrap();
        assert_eq!(busy.carve_hole(2 * MIB, 1), Err("fixed_hole_order"));
        busy.release(lent);
        assert_eq!(busy.carve_hole(2 * MIB, 1), Ok(()));
    }

    /// `fos-tak1`, `fos-d7lsh`: the spare runs are whole, aligned, apart from
    /// each other and from the user run, and at least a quarter of the
    /// remaining pool (and at least 4 MiB) stays.
    #[test]
    fn carves_spare_runs_and_keeps_half_of_the_pool() {
        const MIB: u64 = 1 << 20;
        let spares = |end: u64| {
            let mut pool = BootFrames::from_ranges(0, core::iter::once(MIB..end * MIB)).unwrap();
            // Nothing before the user run is set aside.
            pool.carve_spares();
            assert_eq!(pool.spare_runs(), [None; USER_SPARES]);
            pool.carve_user().unwrap();
            let after_user = pool.available();
            pool.carve_spares();
            let runs = pool.spare_runs();
            let taken = runs.iter().flatten().count();
            let min_keep = (after_user / 4).max(2 * USER_PAGES).min(after_user);
            assert_eq!(pool.available(), after_user - taken * USER_PAGES);
            assert!(pool.available() >= min_keep);
            for run in runs.into_iter().flatten().chain(pool.user_run()) {
                assert!(pool.excludes_boot_span(run, USER_BYTES));
            }
            assert_eq!(pool.census_twice(), Ok(pool.available()));
            while let Some(frame) = pool.allocate() {
                let inside = |run: u64| (run..run + USER_BYTES).contains(&frame.address());
                assert!(!runs.into_iter().flatten().any(inside));
                core::mem::forget(frame);
            }
            runs.map(|run| run.map(|run| run / MIB))
        };
        // The highest whole runs below the user run's: 30 MiB, which ends at
        // 32 where the range ends, is the user run. Of the 30 MiB left, 11
        // runs leave 8 MiB >= 7.5 MiB (one quarter).
        let first =
            |runs: &[u64]| core::array::from_fn::<_, USER_SPARES, _>(|i| runs.get(i).copied());
        assert_eq!(
            spares(33),
            first(&[28, 26, 24, 22, 20, 18, 16, 14, 12, 10, 8])
        );
        // Seven MiB are left after the user run at 8: one run leaves 5 MiB >= 4 MiB floor.
        assert_eq!(spares(10), first(&[6]));
        assert_eq!(spares(6), [None; USER_SPARES]);
        // Only as many runs as there are spares.
        assert_eq!(spares(200).iter().flatten().count(), USER_SPARES);
        // `fos-d7lsh`: QEMU x86_64 128 MiB profile (~83 MiB usable minus 16 MiB fixed-window
        // hole at 4..20 MiB) must carve >= 24 total runs while keeping >= 16 MiB free frames
        // so concurrent fork+execve never exhausts the run pool at low host load.
        let mut x86_128 =
            BootFrames::with_hole(0, core::iter::once(MIB..84 * MIB), Some((4 * MIB, 8))).unwrap();
        x86_128.carve_user().unwrap();
        x86_128.carve_spares();
        let total_runs = 1 + x86_128.spare_runs().iter().flatten().count();
        assert_eq!(total_runs, 25);
        assert!(x86_128.available() >= 4096);
    }

    #[test]
    fn refuses_bad_ranges_and_detects_lost_page() {
        let layout = |info, stack| BootPages::valid_user_layout(0..9 * PAGE, info, 0, PAGE, stack);
        assert!(layout(5 * PAGE, 2 * PAGE));
        assert!(!layout(4 * PAGE, 2 * PAGE));
        assert!(!layout(6 * PAGE, 2 * PAGE));
        assert!(!layout(2 * PAGE, 7 * PAGE));
        assert!(!layout(4 * PAGE, 3 * PAGE));
        assert!(!layout(u64::MAX - PAGE + 1, 2 * PAGE));
        assert!(!layout(4 * PAGE, u64::MAX - PAGE + 1));
        let mut pages = BootPages::EMPTY;
        for len in [0, 513, 4097] {
            let input = Some(BootInput {
                wire: &[0; 4097][..len],
                kernel: &[0; PAGE as usize],
                archive: &[0; 2 * PAGE as usize],
            });
            assert!(pages.install(input).is_err());
            assert!(!pages.matches(input));
        }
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
