//! Handles that can be revoked without the others, and uses of an object that go on after the
//! call (`docs/spec/nucleus-objects.md`, "Several processors").
//!
//! Each question is answered by looking at everything there is. The limit for the consumers of
//! one object is missing here, because no campaign comes near it.

use super::Member;
use super::objects::{By, Condition, Kind, Marks, Name, Thing};
use crate::{Handle, Model, Phase, Refusal, Region, Rights};

/// So many cells can lie above a handle.
const CELLS_ABOVE: usize = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Cell {
    object: usize,
    above: Option<usize>,
    unmaps: bool,
    pub(super) revoked: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    Installing,
    Installed,
    Claimed,
    Ended,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Consumer {
    pub object: usize,
    pub region: Region,
    pub stage: Stage,
    /// A device works with it.
    pub device: bool,
    /// What the handle had to allow.
    needs: Rights,
    cell: Option<usize>,
}

impl Consumer {
    pub fn can_be_claimed(&self) -> bool {
        self.stage == Stage::Installed && !self.device
    }
}

/// An object, or what was derived through one of its cells.
pub type Part = (usize, Option<usize>);

/// What a revoked part still has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Left {
    Nothing,
    InUse,
    /// At least one consumer can be claimed.
    Claimable,
}

impl Model {
    /// This cell and those above it.
    fn up(&self, cell: Option<usize>) -> impl Iterator<Item = (usize, &Cell)> {
        let cells = &self.0.several.cells;
        let all = std::iter::successors(cell, |&cell| cells[cell].above);
        all.map(|cell| (cell, &cells[cell]))
    }

    pub(super) fn is_void(&self, (object, cell): Part) -> bool {
        let live = self.0.several.things[object].condition == Condition::Live;
        !live || self.up(cell).any(|(_, cell)| cell.revoked)
    }

    pub fn consumers(&self) -> &[Consumer] {
        &self.0.several.consumers
    }

    /// The consumers of this part that have not ended.
    pub fn users(&self, (object, cell): Part) -> Vec<usize> {
        let below = |one: &Consumer| {
            cell.is_none_or(|cell| self.up(one.cell).any(|(above, _)| above == cell))
        };
        let all = self.consumers().iter().enumerate();
        let users = all.filter(|(_, one)| one.object == object && one.stage != Stage::Ended);
        let users = users.filter(|(_, one)| below(one));
        users.map(|(id, _)| id).collect()
    }

    /// Make a cell, a handle behind it with fewer rights, and the revoker for it with its
    /// handle. The answer begins with the number of the revoker.
    pub fn derive(
        &mut self,
        by: By,
        mask: Rights,
        unmaps: bool,
    ) -> Result<(usize, Handle, Handle), Refusal> {
        let (name, thing) = self.allowed(by, None, Rights::DUPLICATE.with(Rights::DERIVE))?;
        if name.marks.once || name.marks.nondelegable || !thing.kind.duplicates() {
            return Err(Refusal::Denied);
        }
        if self.up(name.cell).count() == CELLS_ABOVE {
            return Err(Refusal::TooDeep);
        }
        if self.free_slots(by.1)? < 2 {
            return Err(Refusal::NoSlot);
        }
        self.check_memory(&[(name.owner, 3)])?;
        self.pay(name.owner, 3, 3)?;
        let several = &mut self.0.several;
        let cell = Some(several.cells.len());
        several.cells.push(Cell {
            object: name.object,
            above: name.cell,
            unmaps,
            revoked: false,
        });
        let revoker = several.things.len();
        several.things.push(Thing {
            kind: Kind::Revoker,
            home: name.owner,
            label: 0,
            value: 0,
            pages: 0,
            pinned: false,
            custody: false,
            condition: Condition::Live,
            behind: cell,
            region: None,
        });
        let derived = Name {
            rights: name.rights.both(mask).both(Rights::NOT_REHOME),
            cell,
            ..name
        };
        let power = Name {
            owner: name.owner,
            object: revoker,
            rights: Rights::REVOKE.with(Rights::WAIT).with(Rights::INSPECT),
            marks: Marks::default(),
            cell: None,
        };
        let derived = self.put(by.1, derived)?;
        Ok((revoker, derived, self.put(by.1, power)?))
    }

    /// Whether the part behind a revoker is revoked and nobody uses it any more.
    pub fn is_retired(&self, by: By) -> Result<bool, Refusal> {
        let (_, thing) = self.allowed(by, Some(Kind::Revoker), Rights::WAIT)?;
        let part = self.behind(thing).ok_or(Refusal::WrongKind)?;
        Ok(self.is_void(part) && self.users(part).is_empty())
    }

    pub(super) fn behind(&self, revoker: Thing) -> Option<Part> {
        let cell = revoker.behind?;
        Some((self.0.several.cells[cell].object, Some(cell)))
    }

    /// `region` uses an object from now on and has paid for the end of that.
    pub fn register(
        &mut self,
        by: By,
        needs: Rights,
        region: Region,
        device: bool,
    ) -> Result<usize, Refusal> {
        let (name, thing) = self.allowed(by, None, needs)?;
        if thing.kind == Kind::Region {
            return Err(Refusal::WrongKind);
        }
        let marks = name.marks;
        let bound = thing.custody
            || marks.borrowed
            || marks.per_activation
            || marks.custody
            || marks.nondelegable;
        if marks.once || (bound && region != name.owner) {
            return Err(Refusal::Denied);
        }
        for region in [name.owner, thing.home, region] {
            self.open(region)?;
        }
        if self.up(name.cell).any(|(_, cell)| !cell.unmaps) {
            return Err(Refusal::Denied);
        }
        self.check_memory(&[(region, 1)])?;
        self.pay(region, 1, 1)?;
        let consumers = &mut self.0.several.consumers;
        consumers.push(Consumer {
            object: name.object,
            region,
            stage: Stage::Installing,
            device,
            needs,
            cell: name.cell,
        });
        Ok(consumers.len() - 1)
    }

    fn consumer(&mut self, id: usize) -> Result<&mut Consumer, Refusal> {
        let one = self.0.several.consumers.get_mut(id);
        one.filter(|one| one.stage != Stage::Ended)
            .ok_or(Refusal::Stale)
    }

    /// The work for it is done. The answer is whether it has to be taken back at once.
    pub fn installed(&mut self, id: usize) -> Result<bool, Refusal> {
        let one = *self.consumer(id)?;
        if one.stage != Stage::Installing {
            return Err(Refusal::WrongPhase);
        }
        let void = self.is_void((one.object, one.cell));
        self.consumer(id)?.stage = if void {
            Stage::Claimed
        } else {
            Stage::Installed
        };
        Ok(void)
    }

    pub fn device_done(&mut self, id: usize) -> Result<(), Refusal> {
        self.consumer(id)?.device = false;
        Ok(())
    }

    pub fn device_resumes(&mut self, by: By, id: usize) -> Result<(), Refusal> {
        let (name, _) = self.allowed(by, None, Rights::DMA)?;
        let Some(entry) = self.consumers().get(id).copied() else {
            return Err(Refusal::Stale);
        };
        if entry.object != name.object || by.0.region != entry.region {
            return Err(Refusal::Denied);
        }
        let one = *self.consumer(id)?;
        if one.needs != Rights::DMA {
            return Err(Refusal::WrongKind);
        }
        if name.cell != one.cell {
            return Err(Refusal::Denied);
        }
        if self.is_void((one.object, one.cell)) {
            return Err(Refusal::Revoked);
        }
        self.open(one.region)?;
        if !one.can_be_claimed() {
            return Err(Refusal::Busy);
        }
        self.consumer(id)?.device = true;
        Ok(())
    }

    /// Whoever hears `Ok` takes it down.
    pub fn claim(&mut self, id: usize) -> Result<(), Refusal> {
        let one = self.consumer(id)?;
        if !one.can_be_claimed() {
            return Err(Refusal::Busy);
        }
        one.stage = Stage::Claimed;
        Ok(())
    }

    /// A member of the region that uses the object ends that.
    pub fn claim_own(&mut self, who: Member, id: usize) -> Result<(), Refusal> {
        let region = self.consumer(id)?.region;
        let account = self.account(region)?;
        if account.user_fenced() || matches!(account.phase, Phase::Finalizing | Phase::Closed) {
            return Err(Refusal::Closing);
        }
        if who.region != region {
            return Err(Refusal::Denied);
        }
        self.here(who)?;
        self.claim(id)
    }

    /// What whoever has revoked this part still finds there.
    pub fn left_in(&self, part: Part) -> Left {
        let users = self.users(part);
        if users.is_empty() || !self.is_void(part) {
            Left::Nothing
        } else if users
            .iter()
            .any(|&id| self.consumers()[id].can_be_claimed())
        {
            Left::Claimable
        } else {
            Left::InUse
        }
    }

    /// Whoever has revoked this part claims one of its consumers.
    pub fn claim_part(&mut self, part: Part, id: usize) -> Result<(), Refusal> {
        if !self.is_void(part) || !self.users(part).contains(&id) {
            return Err(Refusal::Denied);
        }
        self.claim(id)
    }

    /// The cleanup of a region claims a use that the region has, or one of an object that has
    /// this region as its home.
    pub fn claim_in_cleanup(&mut self, region: Region, id: usize) -> Result<(), Refusal> {
        if self.account(region)?.phase != Phase::Finalizing {
            return Err(Refusal::WrongPhase);
        }
        let one = *self.consumer(id)?;
        let thing = self.0.several.things[one.object];
        let below = thing.home == region && thing.condition == Condition::Void;
        if one.region != region && !below {
            return Err(Refusal::Denied);
        }
        self.claim(id)
    }

    /// It is taken down. Its region has paid for that when it was registered.
    pub fn end_use(&mut self, id: usize) -> Result<(), Refusal> {
        let one = self.consumer(id)?;
        if one.stage != Stage::Claimed {
            return Err(Refusal::Busy);
        }
        one.stage = Stage::Ended;
        let one = *one;
        let account = &mut self.0.accounts[one.region];
        account.memory_local -= 1;
        account.charge_teardown(1);
        self.drop_thing(one.object);
        Ok(())
    }
}
