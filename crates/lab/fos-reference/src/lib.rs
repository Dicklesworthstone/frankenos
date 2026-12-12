//! Executable specification for the first cost, capability and cancellation scenario.
//! A region index or ticket is a model coordinate, never an OS capability.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;

pub type Region = usize;
pub type Ticket = usize;
pub const ROOT: Region = 0;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Open,
    Closing,
    Draining,
    Finalizing,
    Closed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    pub parent: Option<Region>,
    pub phase: Phase,
    pub grant: u64,
    pub free: u64,
    pub spent: u64,
    pub escrow: u64,
}

impl Account {
    fn new(parent: Option<Region>, grant: u64) -> Self {
        Self {
            parent,
            phase: Phase::Open,
            grant,
            free: grant,
            spent: 0,
            escrow: 0,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Reserved,
    Committed,
    Aborted,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reservation {
    pub owner: Region,
    pub amount: u64,
    pub decision: Decision,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Handle {
    pub slot: usize,
    pub generation: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rights(u8);

impl Rights {
    pub const READ: Self = Self(1);
    pub const WRITE: Self = Self(2);
    pub const DUPLICATE: Self = Self(4);
    pub const REVOKE: Self = Self(8);
    pub const TRANSFER: Self = Self(16);
    pub const ALL: Self = Self(31);

    pub const fn bits(self) -> u8 {
        self.0
    }

    pub const fn with(self, extra: Self) -> Self {
        Self(self.0 | extra.0)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    pub owner: Region,
    pub object: usize,
    pub generation: u64,
    pub rights: Rights,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Object {
    pub home: Region,
    pub value: u64,
    pub revoked: bool,
}

/// Closed accounts and terminal tickets are retained for inspection, never reused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct State {
    pub accounts: Vec<Account>,
    pub tickets: Vec<Reservation>,
    pub entries: BTreeMap<usize, Entry>,
    pub generations: Vec<u64>,
    pub objects: Vec<Object>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Carve(Region, u64),
    Spend(Region, u64),
    Reserve(Region, u64),
    Commit(Ticket),
    Abort(Ticket),
    Create(Region, u64),
    Duplicate(Handle, Rights),
    Transfer(Handle, Region),
    Read(Handle),
    Write(Handle, u64),
    Revoke(Handle),
    Release(Handle),
    Cancel(Region),
    Drain(Region),
    Finalize(Region),
    Close(Region),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reply {
    Done,
    Child(Region),
    Permit(Ticket),
    Handle(Handle),
    Value(u64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    Exhausted,
    Closing,
    Busy,
    WrongPhase,
    NoRegion,
    NoTicket,
    Settled,
    Stale,
    Revoked,
    Denied,
}

pub struct Model(State);

impl Model {
    pub fn new(grant: u64) -> Self {
        Self(State {
            accounts: vec![Account::new(None, grant)],
            tickets: Vec::new(),
            entries: BTreeMap::new(),
            generations: Vec::new(),
            objects: Vec::new(),
        })
    }

    pub fn state(&self) -> &State {
        &self.0
    }

    fn account(&self, id: Region) -> Result<&Account, Refusal> {
        self.0.accounts.get(id).ok_or(Refusal::NoRegion)
    }

    fn open(&self, id: Region) -> Result<(), Refusal> {
        if self.account(id)?.phase != Phase::Open {
            return Err(Refusal::Closing);
        }
        Ok(())
    }

    fn debit(&mut self, id: Region, amount: u64) -> Result<(), Refusal> {
        self.open(id)?;
        let free = &mut self.0.accounts[id].free;
        *free = free.checked_sub(amount).ok_or(Refusal::Exhausted)?;
        Ok(())
    }

    fn allocate(&mut self, owner: Region, object: usize, rights: Rights) -> Reply {
        let state = &mut self.0;
        let slot = state
            .generations
            .iter()
            .enumerate()
            .position(|(i, g)| *g < u64::MAX && !state.entries.contains_key(&i))
            .unwrap_or(state.generations.len());
        if slot == state.generations.len() {
            state.generations.push(0);
        }
        state.generations[slot] += 1;
        let generation = state.generations[slot];
        state.entries.insert(
            slot,
            Entry {
                owner,
                object,
                rights,
                generation,
            },
        );
        Reply::Handle(Handle { slot, generation })
    }

    fn lookup(&self, h: Handle) -> Result<Entry, Refusal> {
        self.0
            .entries
            .get(&h.slot)
            .filter(|e| e.generation == h.generation)
            .copied()
            .ok_or(Refusal::Stale)
    }

    fn authorize(&self, h: Handle, right: Rights) -> Result<Entry, Refusal> {
        let entry = self.lookup(h)?;
        let object = self.0.objects.get(entry.object).ok_or(Refusal::Stale)?;
        if object.revoked {
            return Err(Refusal::Revoked);
        }
        // Local cell IO and revocation are the cleanup subset in this model.
        // Neither endpoint may create new authority while retiring.
        for id in [entry.owner, object.home] {
            match self.account(id)?.phase {
                Phase::Open => {}
                Phase::Draining
                    if matches!(right, Rights::READ | Rights::WRITE | Rights::REVOKE) => {}
                _ => return Err(Refusal::Closing),
            }
        }
        if entry.rights.0 & right.0 != right.0 {
            return Err(Refusal::Denied);
        }
        Ok(entry)
    }

    fn settle(&mut self, id: Ticket, commit: bool) -> Result<(), Refusal> {
        let ticket = self.0.tickets.get_mut(id).ok_or(Refusal::NoTicket)?;
        if ticket.decision != Decision::Reserved {
            return Err(Refusal::Settled);
        }
        let account = &mut self.0.accounts[ticket.owner];
        if commit && account.phase != Phase::Open {
            return Err(Refusal::Closing);
        }
        account.escrow -= ticket.amount;
        if commit {
            account.spent += ticket.amount;
            ticket.decision = Decision::Committed;
        } else {
            account.free += ticket.amount;
            ticket.decision = Decision::Aborted;
        }
        Ok(())
    }

    fn cancel(&mut self, id: Region) -> Result<(), Refusal> {
        self.open(id)?;
        // Allocation order is topological. A child opened under a closing parent
        // is impossible, so one forward pass propagates the entire request.
        self.0.accounts[id].phase = Phase::Closing;
        for child in id + 1..self.0.accounts.len() {
            if let Some(p) = self.0.accounts[child].parent
                && self.0.accounts[p].phase != Phase::Open
                && self.0.accounts[child].phase == Phase::Open
            {
                self.0.accounts[child].phase = Phase::Closing;
            }
        }
        Ok(())
    }

    fn advance(&mut self, id: Region, expected: Phase) -> Result<(), Refusal> {
        let a = self.account(id)?;
        if a.phase != expected {
            return Err(Refusal::WrongPhase);
        }
        let next = match expected {
            Phase::Closing => Phase::Draining,
            Phase::Draining => {
                let children = self
                    .0
                    .accounts
                    .iter()
                    .any(|c| c.parent == Some(id) && c.phase != Phase::Closed);
                let reserved = self
                    .0
                    .tickets
                    .iter()
                    .any(|t| t.owner == id && t.decision == Decision::Reserved);
                if children || reserved {
                    return Err(Refusal::Busy);
                }
                Phase::Finalizing
            }
            Phase::Finalizing => {
                let parent = a.parent.ok_or(Refusal::Denied)?;
                let (free, spent) = (a.free, a.spent);
                self.0.entries.retain(|_, e| e.owner != id);
                for object in &mut self.0.objects {
                    if object.home == id {
                        object.revoked = true;
                    }
                }
                self.0.accounts[parent].free += free;
                self.0.accounts[parent].spent += spent;
                self.0.accounts[id].free = 0;
                Phase::Closed
            }
            _ => return Err(Refusal::WrongPhase),
        };
        self.0.accounts[id].phase = next;
        Ok(())
    }

    pub fn step(&mut self, op: Op) -> Result<Reply, Refusal> {
        match op {
            Op::Carve(parent, grant) => {
                self.debit(parent, grant)?;
                let id = self.0.accounts.len();
                self.0.accounts.push(Account::new(Some(parent), grant));
                return Ok(Reply::Child(id));
            }
            Op::Spend(id, amount) => {
                self.debit(id, amount)?;
                self.0.accounts[id].spent += amount;
            }
            Op::Reserve(owner, amount) => {
                self.debit(owner, amount)?;
                self.0.accounts[owner].escrow += amount;
                let id = self.0.tickets.len();
                self.0.tickets.push(Reservation {
                    owner,
                    amount,
                    decision: Decision::Reserved,
                });
                return Ok(Reply::Permit(id));
            }
            Op::Commit(id) => self.settle(id, true)?,
            Op::Abort(id) => self.settle(id, false)?,
            Op::Create(home, value) => {
                self.open(home)?;
                let object = self.0.objects.len();
                self.0.objects.push(Object {
                    home,
                    value,
                    revoked: false,
                });
                return Ok(self.allocate(home, object, Rights::ALL));
            }
            Op::Duplicate(h, mask) => {
                let e = self.authorize(h, Rights::DUPLICATE)?;
                return Ok(self.allocate(e.owner, e.object, Rights(e.rights.0 & mask.0)));
            }
            Op::Transfer(h, target) => {
                let entry = self.authorize(h, Rights::TRANSFER)?;
                self.open(target)?;
                // Install in a distinct slot before removing the old reference.
                let moved = self.allocate(target, entry.object, entry.rights);
                self.0.entries.remove(&h.slot);
                return Ok(moved);
            }
            Op::Read(h) => {
                let e = self.authorize(h, Rights::READ)?;
                return Ok(Reply::Value(self.0.objects[e.object].value));
            }
            Op::Write(h, value) => {
                let e = self.authorize(h, Rights::WRITE)?;
                self.0.objects[e.object].value = value;
            }
            Op::Revoke(h) => {
                let e = self.authorize(h, Rights::REVOKE)?;
                self.0.objects[e.object].revoked = true;
            }
            Op::Release(h) => {
                self.lookup(h)?;
                self.0.entries.remove(&h.slot);
            }
            Op::Cancel(id) => {
                if id == ROOT {
                    return Err(Refusal::Denied);
                }
                self.cancel(id)?;
            }
            Op::Drain(id) => self.advance(id, Phase::Closing)?,
            Op::Finalize(id) => self.advance(id, Phase::Draining)?,
            Op::Close(id) => self.advance(id, Phase::Finalizing)?,
        }
        Ok(Reply::Done)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retire_the_last_generation_instead_of_wrapping_the_slot() {
        let mut m = Model::new(0);
        m.0.generations.push(u64::MAX - 1);
        let last = Handle {
            slot: 0,
            generation: u64::MAX,
        };
        assert_eq!(m.step(Op::Create(ROOT, 3)), Ok(Reply::Handle(last)));
        assert_eq!(m.step(Op::Release(last)), Ok(Reply::Done));
        let other = Handle {
            slot: 1,
            generation: 1,
        };
        assert_eq!(m.step(Op::Create(ROOT, 7)), Ok(Reply::Handle(other)));
        assert_eq!(m.step(Op::Read(last)), Err(Refusal::Stale));
        assert_eq!(m.step(Op::Read(other)), Ok(Reply::Value(7)));
    }
}
