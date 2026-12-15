//! The sequential base-page fault path (§9.4, `docs/spec/vm.md` second
//! increment). A fault names an address space, an address and an access. The
//! covering mapping decides: no mapping or a permission violation is a fault
//! event for the thread; otherwise the object page is committed on first touch
//! and a translation with the mapping's permission is installed. A pinned
//! object's page is its physical frame from creation and is never committed.
//!
//! Anonymous pages are charged `PAGE` bytes to the object's home region when
//! committed, not when mapped (§9.4, §9.10), so sparse reservations cost only
//! their records. Sealed and physical pages have backing pinned elsewhere and
//! are not charged here. A committed page stays with its object: unmapping
//! removes translations, never the page.

use crate::{
    Access, CensusFault, FaultEvent, FrameId, Mapping, ObjectKind, PAGE, Perm, Resolved, Seed,
    SpaceId, Translation, USER_END, Vm, VmError,
};
use fos_frame_sync::AllocBudget;

impl Vm {
    /// Resolve one fault. A refusal (`NoMemory`, `Stale`) changes nothing.
    pub fn fault(
        &mut self,
        space: SpaceId,
        addr: u64,
        access: Access,
        alloc: &mut AllocBudget,
    ) -> Result<Resolved, VmError> {
        let root = self.space(space)?.table;
        let page = addr & !(PAGE - 1);
        if page >= USER_END {
            return Ok(Resolved::Event(FaultEvent::NoMapping));
        }
        // The page table is the index: the lookup names the owning mapping.
        let Some(owner) = self.owner_at(root, page)? else {
            return Ok(Resolved::Event(FaultEvent::NoMapping));
        };
        let m = *self.mapping(owner).ok_or(VmError::Stale)?;
        let allowed = match access {
            Access::Read => m.perm != Perm::None,
            Access::Write => m.perm.writable(),
            Access::Execute => m.perm.executable(),
        };
        if !allowed {
            return Ok(Resolved::Event(FaultEvent::Permission));
        }
        // Only an installed translation needs the leaf table. A refusal after
        // the split releases it, so the fault leaves no table or charge.
        let split = self.split_to_leaf(root, page, alloc)?;
        let resolved = self.install(space, page, &m, alloc);
        if resolved.is_err() {
            self.unsplit(split);
        }
        resolved
    }

    /// Install the translation for `page` of `m`, committing an anonymous
    /// page on first touch. A refusal installs, commits and charges nothing.
    fn install(
        &mut self,
        space: SpaceId,
        page: u64,
        m: &Mapping,
        alloc: &mut AllocBudget,
    ) -> Result<Resolved, VmError> {
        let object = *self.object(m.object).ok_or(VmError::Stale)?;
        let key = (m.object.0, (m.offset + (page - m.start)) / PAGE);
        if let Some(base) = object.base {
            // Pinned backing is present from creation: nothing to commit.
            let frame = FrameId::Physical(base + key.1 * PAGE);
            let translation = Translation {
                frame,
                perm: m.perm,
            };
            self.translations
                .try_insert((space.0, page), translation, alloc)?;
            return Ok(Resolved::Mapped {
                frame,
                committed: false,
            });
        }
        let existing = self.committed.get(&key).copied();
        let charged = existing.is_none() && object.kind == ObjectKind::Anonymous;
        if charged {
            self.afford(object.home, PAGE)?;
        }
        let frame = existing.unwrap_or(FrameId::Model(self.next_frame));
        let translation = Translation {
            frame,
            perm: m.perm,
        };
        self.translations
            .try_insert((space.0, page), translation, alloc)?;
        if existing.is_none() {
            if let Err(e) = self.committed.try_insert(key, frame, alloc) {
                self.translations.remove(&(space.0, page));
                return Err(e.into());
            }
            self.next_frame += 1;
        }
        if charged {
            self.charge(object.home, PAGE);
        }
        Ok(Resolved::Mapped {
            frame,
            committed: existing.is_none(),
        })
    }

    pub fn translation(&self, space: SpaceId, addr: u64) -> Option<Translation> {
        self.translations
            .get(&(space.0, addr & !(PAGE - 1)))
            .copied()
    }

    /// Remove every translation of `space` inside `[start, end)`, without
    /// allocating. This model has one CPU, so removal is the invalidation.
    pub(crate) fn invalidate(&mut self, space: SpaceId, start: u64, end: u64) {
        if self.seeded(Seed::KeepTranslations) {
            return;
        }
        while let Some(&(key, _)) = self
            .translations
            .as_slice()
            .iter()
            .find(|((s, page), _)| *s == space.0 && start <= *page && *page < end)
        {
            self.translations.remove(&key);
        }
    }

    /// Committed anonymous bytes homed in `region`.
    pub(crate) fn committed_bytes(&self, region: usize) -> u64 {
        let pages = self
            .committed
            .as_slice()
            .iter()
            .filter(|((object, _), _)| {
                self.objects
                    .as_slice()
                    .get(*object)
                    .and_then(Option::as_ref)
                    .is_some_and(|o| o.kind == ObjectKind::Anonymous && o.home == region)
            })
            .count();
        pages as u64 * PAGE
    }

    /// Every translation lies in a live mapping of its space, carries that
    /// mapping's permission and names the frame committed for that object page.
    pub(crate) fn census_translations(&self) -> Result<(), CensusFault> {
        for &((space, page), t) in self.translations.as_slice() {
            let fault = CensusFault::StaleTranslation {
                space: SpaceId(space),
                page,
            };
            let Some((_, m)) = self
                .mappings()
                .find(|(_, m)| m.space.0 == space && m.start <= page && page < m.end)
            else {
                return Err(fault);
            };
            let key = (m.object.0, (m.offset + (page - m.start)) / PAGE);
            let frame = match self.object(m.object).and_then(|o| o.base) {
                Some(base) => Some(FrameId::Physical(base + key.1 * PAGE)),
                None => self.committed.get(&key).copied(),
            };
            if m.perm != t.perm || frame != Some(t.frame) {
                return Err(fault);
            }
        }
        Ok(())
    }
}
