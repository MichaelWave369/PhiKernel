//! Requester-scoped driver lifecycle policy. Only the kernel calls these
//! transitions after the corresponding hardware and scheduler operations.
use crate::{dma_domains::{DOMAINS, REQUESTERS}, image_manifest::DriverProfile};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error { Denied, State, Identity, Budget, Overflow }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State { Empty, Starting, Ready, Faulted, RestartAuthorized, Closed }

#[derive(Clone, Copy, Debug)]
pub struct Lifecycle {
    profile: Option<DriverProfile>,
    state: State,
    pid: u64,
    generation: u64,
    budget: u64,
    restarts: u64,
    faults: u64,
    interrupts: u64,
}
impl Lifecycle {
    const EMPTY: Self = Self {
        profile: None, state: State::Empty, pid: 0, generation: 0,
        budget: 0, restarts: 0, faults: 0, interrupts: 0,
    };
    pub fn ready(&self) -> bool { self.state == State::Ready }
    pub fn restarts(&self) -> u64 { self.restarts }
    pub fn faults(&self) -> u64 { self.faults }
    pub fn can_restart(&self) -> bool {
        self.state == State::Faulted && self.restarts < self.budget
    }
    fn identity(&self, pid: u64, generation: u64) -> Result<(), Error> {
        if self.pid != pid || self.generation != generation || pid == 0 {
            return Err(Error::Identity);
        }
        Ok(())
    }
    pub fn active(&self, pid: u64, generation: u64) -> bool {
        matches!(self.state, State::Starting | State::Ready)
            && self.identity(pid, generation).is_ok()
    }
    pub fn admit(&mut self, profile: DriverProfile, pid: u64, generation: u64) -> Result<(), Error> {
        if self.profile != Some(profile) { return Err(Error::Denied); }
        if !matches!(self.state, State::Empty | State::RestartAuthorized) {
            return Err(Error::State);
        }
        if pid == 0 || pid == self.pid || self.generation.checked_add(1) != Some(generation)
            || generation > u16::MAX as u64
        { return Err(Error::Identity); }
        self.pid = pid;
        self.generation = generation;
        self.interrupts = 0;
        self.state = State::Starting;
        Ok(())
    }
    pub fn interrupt(&mut self, pid: u64, generation: u64) -> Result<(), Error> {
        if !self.active(pid, generation) { return Err(Error::Identity); }
        self.interrupts = self.interrupts.checked_add(1).ok_or(Error::Overflow)?;
        Ok(())
    }
    pub fn mark_ready(&mut self, pid: u64, generation: u64) -> Result<(), Error> {
        self.identity(pid, generation)?;
        if self.state != State::Starting { return Err(Error::State); }
        if self.profile == Some(DriverProfile::PrimaryBlock) && self.interrupts == 0 {
            return Err(Error::State);
        }
        self.state = State::Ready;
        Ok(())
    }
    /// Caller has already revoked the hardware grant and IRQ route.
    pub fn retire(&mut self, pid: u64, generation: u64, fault: bool) -> Result<(), Error> {
        if !self.active(pid, generation) { return Err(Error::Identity); }
        if fault {
            self.faults = self.faults.checked_add(1).ok_or(Error::Overflow)?;
            self.state = State::Faulted;
        } else {
            self.state = State::Closed;
        }
        Ok(())
    }
    /// Permanently retire a faulted identity only when no restart budget remains.
    /// The caller has already revoked hardware, routes and process resources.
    pub fn close_faulted(&mut self, pid: u64, generation: u64) -> Result<(), Error> {
        self.identity(pid, generation)?;
        if self.state != State::Faulted { return Err(Error::State); }
        if self.can_restart() { return Err(Error::Budget); }
        self.state = State::Closed;
        Ok(())
    }
    /// Caller must complete DMA fault retirement and APIC/PBA quarantine first.
    pub fn authorize_restart(&mut self) -> Result<(), Error> {
        if self.state != State::Faulted { return Err(Error::State); }
        if self.restarts >= self.budget { return Err(Error::Budget); }
        self.restarts += 1;
        self.state = State::RestartAuthorized;
        Ok(())
    }
}
pub struct Ledger { slots: [Lifecycle; DOMAINS] }
impl Ledger {
    pub const fn new() -> Self { Self { slots: [Lifecycle::EMPTY; DOMAINS] } }
    fn index(requester: u16) -> Result<usize, Error> {
        REQUESTERS.iter().position(|&bdf| bdf == requester).ok_or(Error::Denied)
    }
    pub fn configure(&mut self, profile: DriverProfile, budget: u64) -> Result<(), Error> {
        let slot = &mut self.slots[Self::index(profile.resources().requester)?];
        if slot.profile.is_some() { return Err(Error::State); }
        if budget > 1 { return Err(Error::Budget); }
        slot.profile = Some(profile);
        slot.budget = budget;
        Ok(())
    }
    pub fn get(&self, requester: u16) -> Result<&Lifecycle, Error> {
        let slot = &self.slots[Self::index(requester)?];
        if slot.profile.is_none() { return Err(Error::Denied); }
        Ok(slot)
    }
    pub fn get_mut(&mut self, requester: u16) -> Result<&mut Lifecycle, Error> {
        let slot = &mut self.slots[Self::index(requester)?];
        if slot.profile.is_none() { return Err(Error::Denied); }
        Ok(slot)
    }
    /// Slot zero is the historical reference driver. Slot eight is reserved
    /// for the future secondary network driver; current runtime capacity is
    /// still eight and must explicitly reject that slot.
    pub fn scheduler_slot(&self, requester: u16, capacity: usize) -> Result<usize, Error> {
        self.get(requester)?;
        let slot = match Self::index(requester)? {
            0 => 0,
            1 => 8,
            _ => return Err(Error::Denied),
        };
        if slot >= capacity { return Err(Error::Denied); }
        Ok(slot)
    }
    pub fn active_slot(&self, requester: u16, pid: u64, generation: u64, capacity: usize)
        -> Result<usize, Error>
    {
        let slot = self.scheduler_slot(requester, capacity)?;
        if !self.get(requester)?.active(pid, generation) { return Err(Error::Identity); }
        Ok(slot)
    }
    pub fn closed(&self) -> bool {
        self.slots.iter().all(|s| s.profile.is_none() || s.state == State::Closed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use DriverProfile::*;
    #[test]
    fn terminal_fault_closure_does_not_restore_authority() {
        let mut l = Ledger::new();
        l.configure(SecondaryNetwork, 0).unwrap();
        let nic = l.get_mut(48).unwrap();
        nic.admit(SecondaryNetwork,108,1).unwrap();
        assert_eq!(nic.close_faulted(108,1),Err(Error::State));
        nic.retire(108,1,true).unwrap();
        assert_eq!(nic.close_faulted(109,1),Err(Error::Identity));
        nic.close_faulted(108,1).unwrap();
        assert_eq!(nic.faults(),1);
        assert_eq!(nic.authorize_restart(),Err(Error::State));
        assert_eq!(nic.admit(SecondaryNetwork,1108,2),Err(Error::State));
        assert!(l.closed());
    }
    #[test]
    fn scheduler_slots_are_requester_and_generation_bound() {
        let mut l = Ledger::new();
        l.configure(PrimaryBlock, 1).unwrap();
        assert_eq!(l.scheduler_slot(48, 9), Err(Error::Denied));
        l.configure(SecondaryNetwork, 1).unwrap();
        assert_eq!(l.scheduler_slot(48, 8), Err(Error::Denied));
        assert_eq!(l.scheduler_slot(40, 0), Err(Error::Denied));
        l.get_mut(40).unwrap().admit(PrimaryBlock, 100, 1).unwrap();
        l.get_mut(48).unwrap().admit(SecondaryNetwork, 108, 1).unwrap();
        assert_eq!(l.active_slot(40, 100, 1, 9), Ok(0));
        assert_eq!(l.active_slot(48, 108, 1, 9), Ok(8));
        assert_eq!(l.active_slot(40, 108, 1, 9), Err(Error::Identity));
        assert_eq!(l.active_slot(48, 108, 2, 9), Err(Error::Identity));
        l.get_mut(40).unwrap().retire(100, 1, true).unwrap();
        assert_eq!(l.active_slot(40, 100, 1, 9), Err(Error::Identity));
        assert_eq!(l.active_slot(48, 108, 1, 9), Ok(8));
        l.get_mut(40).unwrap().authorize_restart().unwrap();
        l.get_mut(40).unwrap().admit(PrimaryBlock, 1100, 2).unwrap();
        assert_eq!(l.active_slot(40, 100, 1, 9), Err(Error::Identity));
        assert_eq!(l.active_slot(40, 1100, 2, 9), Ok(0));
    }

    #[test]
    fn independent_lifecycles_do_not_share_readiness_or_restart_budget() {
        let mut l = Ledger::new();
        l.configure(PrimaryBlock, 1).unwrap();
        l.configure(SecondaryNetwork, 1).unwrap();
        let a = l.get_mut(40).unwrap();
        a.admit(PrimaryBlock, 100, 1).unwrap();
        assert_eq!(a.mark_ready(100, 1), Err(Error::State));
        a.interrupt(100, 1).unwrap();
        a.mark_ready(100, 1).unwrap();
        let b = l.get_mut(48).unwrap();
        b.admit(SecondaryNetwork, 108, 1).unwrap();
        b.mark_ready(108, 1).unwrap();
        let a = l.get_mut(40).unwrap();
        a.retire(100, 1, true).unwrap();
        assert!(!a.ready());
        assert!(a.can_restart());
        a.authorize_restart().unwrap();
        assert_eq!(a.admit(PrimaryBlock, 100, 2), Err(Error::Identity));
        a.admit(PrimaryBlock, 1100, 2).unwrap();
        assert_eq!(a.interrupt(100, 1), Err(Error::Identity));
        assert_eq!(a.mark_ready(1100, 2), Err(Error::State));
        a.interrupt(1100, 2).unwrap();
        a.mark_ready(1100, 2).unwrap();
        a.retire(1100, 2, false).unwrap();
        assert!(l.get(48).unwrap().ready());
        assert_eq!(l.get(48).unwrap().restarts(), 0);
        assert_eq!(l.get(48).unwrap().faults(), 0);
        assert!(!l.closed());
        l.get_mut(48).unwrap().retire(108, 1, true).unwrap();
        l.get_mut(48).unwrap().authorize_restart().unwrap();
        l.get_mut(48).unwrap().admit(SecondaryNetwork, 1108, 2).unwrap();
        l.get_mut(48).unwrap().retire(1108, 2, false).unwrap();
        assert!(l.closed());
    }

    #[test]
    fn disabled_profile_stale_identity_and_budget_exhaustion_fail_closed() {
        let mut l = Ledger::new();
        l.configure(PrimaryNetwork, 1).unwrap();
        assert!(matches!(l.get_mut(48), Err(Error::Denied)));
        assert_eq!(l.configure(PrimaryBlock, 1), Err(Error::State));
        let a = l.get_mut(40).unwrap();
        assert_eq!(a.admit(PrimaryBlock, 100, 1), Err(Error::Denied));
        assert_eq!(a.authorize_restart(), Err(Error::State));
        a.admit(PrimaryNetwork, 100, 1).unwrap();
        assert_eq!(a.mark_ready(101, 1), Err(Error::Identity));
        assert_eq!(a.retire(100, 2, true), Err(Error::Identity));
        a.retire(100, 1, true).unwrap();
        assert_eq!(a.admit(PrimaryNetwork, 1100, 2), Err(Error::State));
        a.authorize_restart().unwrap();
        a.admit(PrimaryNetwork, 1100, 2).unwrap();
        a.retire(1100, 2, true).unwrap();
        assert!(!a.can_restart());
        assert_eq!(a.authorize_restart(), Err(Error::Budget));
        assert!(!l.closed());
        let mut zero = Ledger::new();
        zero.configure(PrimaryBlock, 0).unwrap();
        let a = zero.get_mut(40).unwrap();
        a.admit(PrimaryBlock, 100, 1).unwrap();
        a.retire(100, 1, true).unwrap();
        assert_eq!(a.authorize_restart(), Err(Error::Budget));
    }
}
