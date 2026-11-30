//! Bounded deterministic mechanisms. Host tests are policy checks, not CPU proof.
pub const SLAB_BYTES: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Exhausted,
    Owner,
    Stale,
    Permission,
    Expired,
    Revoked,
    State,
}

#[derive(Clone, Copy, Debug)]
pub struct Lease {
    slot: usize,
    owner: u64,
    generation: u64,
    pub length: usize,
}
impl Lease {
    pub fn offset(self) -> usize {
        self.slot * SLAB_BYTES
    }
}

pub struct Slab<const N: usize> {
    owners: [u64; N],
    generations: [u64; N],
    lengths: [usize; N],
}
impl<const N: usize> Slab<N> {
    pub const fn new() -> Self {
        Self {
            owners: [0; N],
            generations: [0; N],
            lengths: [0; N],
        }
    }
    pub fn allocate(&mut self, owner: u64, length: usize, align: usize) -> Result<Lease, Error> {
        if owner == 0
            || length == 0
            || length > SLAB_BYTES
            || !align.is_power_of_two()
            || align > SLAB_BYTES
        {
            return Err(Error::Invalid);
        }
        let i = (0..N)
            .find(|&i| self.owners[i] == 0 && self.generations[i] != u64::MAX)
            .ok_or(Error::Exhausted)?;
        self.generations[i] += 1;
        self.owners[i] = owner;
        self.lengths[i] = length;
        Ok(Lease {
            slot: i,
            owner,
            generation: self.generations[i],
            length,
        })
    }
    pub fn validate(&self, lease: Lease, caller: u64) -> Result<(), Error> {
        if lease.slot >= N {
            return Err(Error::Invalid);
        }
        if caller == 0 || lease.owner != caller {
            return Err(Error::Owner);
        }
        if self.owners[lease.slot] != caller
            || self.generations[lease.slot] != lease.generation
            || self.lengths[lease.slot] != lease.length
        {
            return Err(Error::Stale);
        }
        Ok(())
    }
    /// The hardware wrapper must wipe this entire slab before releasing it.
    pub fn release(&mut self, lease: Lease, caller: u64) -> Result<(), Error> {
        self.validate(lease, caller)?;
        self.owners[lease.slot] = 0;
        self.lengths[lease.slot] = 0;
        Ok(())
    }
    pub fn used(&self) -> usize {
        self.owners.iter().filter(|&&o| o != 0).count()
    }
}

pub const SEND: u8 = 1;
pub const RECEIVE: u8 = 2;
pub const MAP_READ: u8 = 4;
pub const MAP_WRITE: u8 = 8;
#[derive(Clone, Copy)]
struct Capability {
    owner: u64,
    generation: u32,
    resource: u16,
    rights: u8,
    expiry: u64,
    live: bool,
}
impl Capability {
    const EMPTY: Self = Self {
        owner: 0,
        generation: 0,
        resource: 0,
        rights: 0,
        expiry: 0,
        live: false,
    };
}
pub struct CapTable<const N: usize> {
    slots: [Capability; N],
}
impl<const N: usize> CapTable<N> {
    pub const fn new() -> Self {
        Self {
            slots: [Capability::EMPTY; N],
        }
    }
    pub fn issue(
        &mut self,
        owner: u64,
        resource: u16,
        rights: u8,
        expiry: u64,
    ) -> Result<u64, Error> {
        if N > 256
            || owner == 0
            || rights == 0
            || rights & !(SEND | RECEIVE | MAP_READ | MAP_WRITE) != 0
            || (rights & MAP_WRITE != 0 && rights & MAP_READ == 0)
        {
            return Err(Error::Invalid);
        }
        let i = (0..N)
            .find(|&i| self.slots[i].owner == 0 && self.slots[i].generation != u32::MAX)
            .ok_or(Error::Exhausted)?;
        let generation = self.slots[i].generation + 1;
        self.slots[i] = Capability {
            owner,
            generation,
            resource,
            rights,
            expiry,
            live: true,
        };
        Ok((generation as u64) << 8 | i as u64)
    }
    fn index(&self, owner: u64, token: u64) -> Result<usize, Error> {
        let i = (token & 255) as usize;
        if i >= N || token >> 40 != 0 || self.slots[i].owner == 0 {
            return Err(Error::Invalid);
        }
        let c = self.slots[i];
        if c.generation as u64 != token >> 8 {
            return Err(Error::Stale);
        }
        if c.owner != owner {
            return Err(Error::Owner);
        }
        Ok(i)
    }
    pub fn check(&self, owner: u64, token: u64, rights: u8, now: u64) -> Result<u16, Error> {
        let c = self.slots[self.index(owner, token)?];
        if !c.live {
            return Err(Error::Revoked);
        }
        if now >= c.expiry {
            return Err(Error::Expired);
        }
        if rights == 0 || c.rights & rights != rights {
            return Err(Error::Permission);
        }
        Ok(c.resource)
    }
    pub fn revoke(&mut self, owner: u64, token: u64) -> Result<(), Error> {
        let i = self.index(owner, token)?;
        self.slots[i].live = false;
        Ok(())
    }
    /// Discovery only returns a live, previously issued owner-bound handle.
    pub fn find(&self, owner: u64, resource: u16, rights: u8, now: u64) -> Result<u64, Error> {
        for (i, c) in self.slots.iter().enumerate() {
            if c.owner == owner
                && c.resource == resource
                && c.live
                && now < c.expiry
                && rights != 0
                && c.rights & rights == rights
            {
                return Ok((c.generation as u64) << 8 | i as u64);
            }
        }
        Err(Error::Permission)
    }
    pub fn cleanup(&mut self, owner: u64) -> usize {
        let mut n = 0;
        for c in &mut self.slots {
            if c.owner == owner {
                c.owner = 0;
                c.live = false;
                n += 1;
            }
        }
        n
    }
    pub fn live(&self) -> usize {
        self.slots.iter().filter(|c| c.live && c.owner != 0).count()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Empty,
    Runnable,
    Running,
    Blocked,
    Terminated,
    Faulted,
}
impl State {
    pub fn name(self) -> &'static str {
        match self {
            Self::Empty => "EMPTY",
            Self::Runnable => "RUNNABLE",
            Self::Running => "RUNNING",
            Self::Blocked => "BLOCKED",
            Self::Terminated => "TERMINATED",
            Self::Faulted => "FAULTED",
        }
    }
}
pub struct Scheduler<const N: usize> {
    pub states: [State; N],
    pub cpu: [u64; N],
    pub blocked: [u64; N],
    ready_since: [u64; N],
    cursor: usize,
    pub ticks: u64,
    pub idle_ticks: u64,
    pub max_ready_wait: u64,
}
impl<const N: usize> Scheduler<N> {
    pub const fn new() -> Self {
        Self {
            states: [State::Empty; N],
            cpu: [0; N],
            blocked: [0; N],
            ready_since: [0; N],
            cursor: N.saturating_sub(1),
            ticks: 0,
            idle_ticks: 0,
            max_ready_wait: 0,
        }
    }
    pub fn admit(&mut self, i: usize) -> Result<(), Error> {
        if i >= N || self.states[i] != State::Empty {
            return Err(Error::State);
        }
        self.states[i] = State::Runnable;
        self.ready_since[i] = self.ticks;
        Ok(())
    }
    pub fn ready(&mut self, i: usize) -> Result<(), Error> {
        if i >= N || !matches!(self.states[i], State::Running | State::Blocked) {
            return Err(Error::State);
        }
        self.states[i] = State::Runnable;
        self.ready_since[i] = self.ticks;
        Ok(())
    }
    pub fn block(&mut self, i: usize) -> Result<(), Error> {
        if i >= N || self.states[i] != State::Running {
            return Err(Error::State);
        }
        self.states[i] = State::Blocked;
        Ok(())
    }
    pub fn finish(&mut self, i: usize, fault: bool) -> Result<(), Error> {
        if i >= N || !matches!(self.states[i], State::Running | State::Blocked) {
            return Err(Error::State);
        }
        self.states[i] = if fault {
            State::Faulted
        } else {
            State::Terminated
        };
        Ok(())
    }
    /// An asynchronous device failure may revoke a runnable or blocked driver.
    pub fn cancel(&mut self, i: usize, fault: bool) -> Result<(), Error> {
        if i>=N || !matches!(self.states[i],State::Running|State::Runnable|State::Blocked) { return Err(Error::State); }
        self.states[i]=if fault {State::Faulted}else{State::Terminated};Ok(())
    }
    /// Recycle only a faulted slot after the kernel has retired its authority.
    /// Return its CPU charge so the caller can preserve lifetime accounting.
    /// No other task, cursor, clock, or aggregate fairness state is changed.
    pub fn recycle_faulted(&mut self, i: usize) -> Result<u64, Error> {
        if i >= N || self.states[i] != State::Faulted {
            return Err(Error::State);
        }
        let retired = self.cpu[i];
        self.cpu[i] = 0;
        self.blocked[i] = 0;
        self.ready_since[i] = 0;
        self.states[i] = State::Empty;
        Ok(retired)
    }
    pub fn tick(&mut self, current: Option<usize>) -> Result<(), Error> {
        self.ticks = self.ticks.checked_add(1).ok_or(Error::Exhausted)?;
        if let Some(i) = current {
            if i >= N || self.states[i] != State::Running {
                return Err(Error::State);
            }
            self.cpu[i] += 1;
        } else {
            self.idle_ticks += 1;
        }
        for i in 0..N {
            if self.states[i] == State::Blocked {
                self.blocked[i] += 1;
            }
            if self.states[i] == State::Runnable && self.ticks - self.ready_since[i] > N as u64 {
                return Err(Error::State);
            }
        }
        Ok(())
    }
    pub fn mask(&self) -> u64 {
        let mut mask = 0;
        for i in 0..N.min(64) {
            if self.states[i] == State::Runnable {
                mask |= 1 << i;
            }
        }
        mask
    }
    pub fn choose(&mut self) -> Option<usize> {
        for distance in 1..=N {
            let i = (self.cursor + distance) % N;
            if self.states[i] == State::Runnable {
                self.max_ready_wait = self.max_ready_wait.max(self.ticks - self.ready_since[i]);
                self.states[i] = State::Running;
                self.cursor = i;
                return Some(i);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn slab_bounds_exhaustion_stale_and_owner() {
        let mut s = Slab::<2>::new();
        assert!(matches!(s.allocate(1, 257, 16), Err(Error::Invalid)));
        assert!(matches!(s.allocate(1, 1, 3), Err(Error::Invalid)));
        let a = s.allocate(1, 17, 16).unwrap();
        let b = s.allocate(2, 256, 256).unwrap();
        assert!(matches!(s.allocate(3, 1, 1), Err(Error::Exhausted)));
        assert_eq!(s.release(a, 2), Err(Error::Owner));
        s.release(a, 1).unwrap();
        assert_eq!(s.release(a, 1), Err(Error::Stale));
        let c = s.allocate(1, 17, 16).unwrap();
        assert_eq!(a.offset(), c.offset());
        assert_eq!(s.validate(a, 1), Err(Error::Stale));
        s.release(b, 2).unwrap();
        s.release(c, 1).unwrap();
        assert_eq!(s.used(), 0);
    }
    #[test]
    fn capability_lifetime_and_cleanup_cannot_expand_rights() {
        let mut c = CapTable::<2>::new();
        let a = c.issue(1, 7, SEND, 5).unwrap();
        let read = c.issue(2, 256, MAP_READ, 9).unwrap();
        assert_eq!(c.find(1, 7, SEND, 4), Ok(a));
        assert_eq!(c.find(2, 7, SEND, 4), Err(Error::Permission));
        assert_eq!(c.find(1, 7, SEND, 5), Err(Error::Permission));
        assert_eq!(c.check(2, read, MAP_WRITE, 0), Err(Error::Permission));
        assert!(matches!(c.issue(3, 1, SEND, 9), Err(Error::Exhausted)));
        assert!(matches!(c.issue(3, 256, MAP_WRITE, 9), Err(Error::Invalid)));
        assert_eq!(c.check(1, a, SEND, 4), Ok(7));
        assert_eq!(c.check(2, a, SEND, 4), Err(Error::Owner));
        assert_eq!(c.check(1, a, RECEIVE, 4), Err(Error::Permission));
        assert_eq!(c.check(1, a, SEND, 5), Err(Error::Expired));
        assert_eq!(c.check(1, u64::MAX, SEND, 0), Err(Error::Invalid));
        c.revoke(1, a).unwrap();
        assert_eq!(c.check(1, a, SEND, 0), Err(Error::Revoked));
        assert_eq!(c.cleanup(1), 1);
        let b = c.issue(1, 7, SEND, 9).unwrap();
        assert_ne!(a, b);
        assert_eq!(c.check(1, a, SEND, 0), Err(Error::Stale));
        assert_eq!(c.cleanup(1), 1);
        assert_eq!(c.cleanup(2), 1);
        assert_eq!(c.live(), 0);
    }
    #[test]
    fn asynchronous_driver_cancellation_preserves_unrelated_running_task() {
        let mut s=Scheduler::<3>::new();s.admit(0).unwrap();s.admit(1).unwrap();s.admit(2).unwrap();
        assert_eq!(s.choose(),Some(0));s.block(0).unwrap();assert_eq!(s.choose(),Some(1));
        s.cancel(0,true).unwrap();s.cancel(2,true).unwrap();assert_eq!(s.states[1],State::Running);s.tick(Some(1)).unwrap();s.ready(1).unwrap();assert_eq!(s.choose(),Some(1));
        assert_eq!(s.ready(0),Err(Error::State));assert_eq!(s.cancel(2,true),Err(Error::State));assert_eq!(s.cancel(9,true),Err(Error::State));
    }
    #[test]
    fn independent_driver_slot_recycling_preserves_peer_execution_and_accounting() {
        let mut s = Scheduler::<9>::new();
        for i in [0, 1, 8] { s.admit(i).unwrap(); }
        assert_eq!(s.choose(), Some(0));
        s.tick(Some(0)).unwrap();
        s.block(0).unwrap();
        assert_eq!(s.choose(), Some(1));
        s.tick(Some(1)).unwrap();
        s.ready(1).unwrap();
        assert_eq!(s.choose(), Some(8));
        s.tick(Some(8)).unwrap();
        s.cancel(0, true).unwrap();
        let peer = (s.cpu[8], s.blocked[8], s.states[8]);
        assert_eq!(s.recycle_faulted(8), Err(Error::State));
        assert_eq!(s.recycle_faulted(9), Err(Error::State));
        let retired = s.recycle_faulted(0).unwrap();
        assert_eq!(retired, 1);
        assert_eq!(s.recycle_faulted(0), Err(Error::State));
        assert_eq!((s.cpu[8], s.blocked[8], s.states[8]), peer);
        assert_eq!(s.states[1], State::Runnable);
        assert_eq!(s.cpu[1], 1);
        s.admit(0).unwrap();
        s.ready(8).unwrap();
        assert_eq!(s.choose(), Some(0));
        s.tick(Some(0)).unwrap();
        s.ready(0).unwrap();
        assert_eq!(s.choose(), Some(1));
        s.tick(Some(1)).unwrap();
        s.ready(1).unwrap();
        assert_eq!(s.choose(), Some(8));
        s.tick(Some(8)).unwrap();
        assert_eq!(retired + s.cpu.iter().sum::<u64>() + s.idle_ticks, s.ticks);
        assert_eq!(s.cpu[8], 2);
        assert!(s.max_ready_wait <= 9);
    }

    #[test]
    fn round_robin_accounts_preemption_block_wake_and_fault() {
        let mut s = Scheduler::<3>::new();
        for i in 0..3 {
            s.admit(i).unwrap();
        }
        for tick in 0..12 {
            let i = s.choose().unwrap();
            assert_eq!(i, tick % 3);
            s.tick(Some(i)).unwrap();
            s.ready(i).unwrap();
        }
        assert_eq!(s.cpu, [4, 4, 4]);
        assert!(s.max_ready_wait <= 3);
        assert_eq!(s.choose(), Some(0));
        s.block(0).unwrap();
        assert_eq!(s.choose(), Some(1));
        s.tick(Some(1)).unwrap();
        s.finish(1, true).unwrap();
        s.ready(0).unwrap();
        assert_eq!(s.choose(), Some(2));
        s.finish(2, false).unwrap();
        assert_eq!(s.choose(), Some(0));
        s.finish(0, false).unwrap();
        assert_eq!(s.choose(), None);
        s.tick(None).unwrap();
        assert_eq!(s.idle_ticks, 1);
        assert_eq!(s.blocked[0], 1);
        assert_eq!(s.ready(1), Err(Error::State));
    }
}
