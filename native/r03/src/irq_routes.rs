//! Kernel-side interrupt ownership and pending-completion accounting.
//! An IDT entry alone is not authority. Hardware source validation remains
//! the responsibility of the interrupt-remapping table.
use crate::{dma_domains::DOMAINS, image_manifest::DriverProfile};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Route,
    Busy,
    Generation,
    Owner,
    Inactive,
    Overflow,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Route {
    pub requester: u16,
    pub vector: u16,
    pub owner: u64,
    pub generation: u64,
}
#[derive(Clone, Copy)]
struct Slot {
    route: Option<Route>,
    last_generation: u64,
    pending: u64,
}
impl Slot {
    const EMPTY: Self = Self { route: None, last_generation: 0, pending: 0 };
}
pub struct Ledger {
    slots: [Slot; DOMAINS],
}
impl Ledger {
    pub const fn new() -> Self {
        Self { slots: [Slot::EMPTY; DOMAINS] }
    }
    fn index(requester: u16) -> Result<usize, Error> {
        crate::dma_domains::REQUESTERS.iter().position(|&r| r == requester)
            .ok_or(Error::Route)
    }
    /// Only called by trusted kernel admission after device grant. Does not
    /// program hardware or grant a user task authority.
    pub fn activate(&mut self, profile: DriverProfile, owner: u64, generation: u64)
        -> Result<Route, Error>
    {
        let res = profile.resources();
        let i = Self::index(res.requester)?;
        if self.slots[i].route.is_some() { return Err(Error::Busy); }
        if owner == 0 || self.slots.iter().any(|s| s.route.is_some_and(|r| r.owner == owner)) {
            return Err(Error::Owner);
        }
        if self.slots[i].last_generation.checked_add(1) != Some(generation)
            || generation > u16::MAX as u64
        {
            return Err(Error::Generation);
        }
        let route = Route { requester: res.requester, vector: res.vector, owner, generation };
        if self.slots.iter().any(|s| s.route.is_some_and(|r| r.vector == route.vector)) {
            return Err(Error::Route);
        }
        self.slots[i] = Slot { route: Some(route), last_generation: generation, pending: 0 };
        Ok(route)
    }
    fn checked(&mut self, route: Route) -> Result<&mut Slot, Error> {
        let slot = &mut self.slots[Self::index(route.requester)?];
        if slot.route != Some(route) { return Err(Error::Inactive); }
        Ok(slot)
    }
    /// Resolve the delivered CPU vector to its current kernel-owned route.
    pub fn deliver(&mut self, vector: u16) -> Result<Route, Error> {
        let slot = self.slots.iter_mut().find(|s| s.route.is_some_and(|r| r.vector == vector))
            .ok_or(Error::Inactive)?;
        slot.pending = slot.pending.checked_add(1).ok_or(Error::Overflow)?;
        slot.route.ok_or(Error::Inactive)
    }
    pub fn take(&mut self, route: Route) -> Result<bool, Error> {
        let slot = self.checked(route)?;
        if slot.pending == 0 { return Ok(false); }
        slot.pending -= 1;
        Ok(true)
    }
    /// Discard only completions owned by the retired generation, after the
    /// device is reset and DMA/interrupt delivery has been disabled.
    pub fn retire(&mut self, route: Route) -> Result<u64, Error> {
        let slot = self.checked(route)?;
        let dropped = slot.pending;
        *slot = Slot { last_generation: route.generation, ..Slot::EMPTY };
        Ok(dropped)
    }
    pub fn empty(&self) -> bool {
        self.slots.iter().all(|s| s.route.is_none() && s.pending == 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use DriverProfile::*;

    #[test]
    fn two_routes_do_not_consume_or_retire_each_others_completions() {
        let mut irq = Ledger::new();
        assert_eq!(irq.deliver(66), Err(Error::Inactive));
        let a = irq.activate(PrimaryBlock, 100, 1).unwrap();
        let b = irq.activate(SecondaryNetwork, 105, 1).unwrap();
        assert_eq!(irq.deliver(66), Ok(b));
        assert_eq!(irq.deliver(66), Ok(b));
        assert_eq!(irq.deliver(65), Ok(a));
        assert_eq!(irq.take(a), Ok(true));
        assert_eq!(irq.take(a), Ok(false));
        assert_eq!(irq.retire(a), Ok(0));
        assert_eq!(irq.deliver(65), Err(Error::Inactive));
        assert_eq!(irq.take(b), Ok(true));
        assert_eq!(irq.take(b), Ok(true));
        assert_eq!(irq.take(b), Ok(false));
        let next = irq.activate(PrimaryBlock, 1100, 2).unwrap();
        assert_eq!(irq.take(a), Err(Error::Inactive));
        assert_eq!(irq.retire(a), Err(Error::Inactive));
        assert_eq!(irq.take(next), Ok(false));
        irq.deliver(65).unwrap();
        assert_eq!(irq.retire(next), Ok(1));
        assert!(!irq.empty());
        irq.retire(b).unwrap();
        assert!(irq.empty());
    }

    #[test]
    fn inactive_duplicate_and_mismatched_irq_ownership_fails_closed() {
        let mut irq = Ledger::new();
        assert_eq!(irq.activate(PrimaryBlock, 0, 1), Err(Error::Owner));
        assert_eq!(irq.activate(PrimaryBlock, 100, 2), Err(Error::Generation));
        let a = irq.activate(PrimaryNetwork, 100, 1).unwrap();
        assert_eq!(irq.activate(PrimaryBlock, 101, 1), Err(Error::Busy));
        assert_eq!(irq.activate(SecondaryNetwork, 100, 1), Err(Error::Owner));
        assert_eq!(irq.deliver(67), Err(Error::Inactive));
        assert_eq!(irq.take(Route { owner: 101, ..a }), Err(Error::Inactive));
        assert_eq!(irq.take(Route { vector: 66, ..a }), Err(Error::Inactive));
        assert_eq!(irq.take(Route { requester: 0, ..a }), Err(Error::Route));
        irq.retire(a).unwrap();
        assert_eq!(irq.activate(PrimaryNetwork, 101, 1), Err(Error::Generation));
        assert_eq!(irq.activate(PrimaryNetwork, 101, 3), Err(Error::Generation));
        assert!(irq.empty());
    }
}

/// A bounded quiet period before reusing an interrupt vector. This is not a
/// proof that arbitrary posted MSI or a masked device PBA has been drained.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FenceError { Clock, Timeout, Overflow }
#[derive(Clone, Copy, Debug)]
pub struct RestartFence {
    pub start: u64,
    last_activity: u64,
    pub drained: u64,
}
impl RestartFence {
    pub const fn new(tick: u64) -> Self {
        Self { start: tick, last_activity: tick, drained: 0 }
    }
    fn elapsed(&self, now: u64) -> Result<u64, FenceError> {
        let elapsed = now.checked_sub(self.start).ok_or(FenceError::Clock)?;
        if now < self.last_activity { return Err(FenceError::Clock); }
        if elapsed > 16 { return Err(FenceError::Timeout); }
        Ok(elapsed)
    }
    pub fn retired_irq(&mut self, now: u64) -> Result<(), FenceError> {
        self.elapsed(now)?;
        self.drained = self.drained.checked_add(1).ok_or(FenceError::Overflow)?;
        if self.drained > 64 { return Err(FenceError::Overflow); }
        self.last_activity = now;
        Ok(())
    }
    pub fn ready(&mut self, now: u64, pending: bool, in_service: bool) -> Result<bool, FenceError> {
        let elapsed = self.elapsed(now)?;
        if pending || in_service {
            self.last_activity = now;
        }
        if !pending && !in_service && now - self.last_activity >= 1 {
            return Ok(true);
        }
        if elapsed >= 16 { return Err(FenceError::Timeout); }
        Ok(false)
    }
    pub fn quiet_ticks(&self, now: u64) -> u64 { now - self.last_activity }
}
#[cfg(test)]
mod fence_tests {
    use super::*;
    #[test]
    fn restart_requires_quiet_tick_and_no_apic_bits() {
        let mut q = RestartFence::new(10);
        assert_eq!(q.ready(10, false, false), Ok(false));
        assert_eq!(q.ready(11, true, false), Ok(false));
        q.retired_irq(11).unwrap();
        assert_eq!(q.ready(11, false, false), Ok(false));
        assert_eq!(q.ready(12, false, true), Ok(false));
        assert_eq!(q.ready(13, false, false), Ok(true));
        assert_eq!(q.drained, 1);
        assert_eq!(q.quiet_ticks(13), 1);
    }
    #[test]
    fn retirement_fence_rejects_unbounded_or_backwards_progress() {
        let mut q = RestartFence::new(10);
        assert_eq!(q.ready(9, false, false), Err(FenceError::Clock));
        assert_eq!(q.ready(26, true, false), Err(FenceError::Timeout));
        let mut q = RestartFence::new(10);
        for _ in 0..64 { q.retired_irq(10).unwrap(); }
        assert_eq!(q.retired_irq(10), Err(FenceError::Overflow));
    }
}

/// The bounded reference maps a complete MSI-X table and pending-bit array
/// using at most one kernel-only page for each. They may share a page but
/// must never overlap each other or the user-visible MMIO pages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MsixLayout {
    pub entries: usize,
    pub pba_words: usize,
}
pub fn msix_layout(
    table: u64, pba: u64, entries: usize, user_pages: &[u64; 4],
) -> Option<MsixLayout> {
    if entries == 0 || entries > 256 || table == 0 || pba == 0
        || table & 7 != 0 || pba & 7 != 0
    {
        return None;
    }
    let table_bytes = entries as u64 * 16;
    let pba_words = (entries + 63) / 64;
    let pba_bytes = pba_words as u64 * 8;
    let table_end = table.checked_add(table_bytes)?;
    let pba_end = pba.checked_add(pba_bytes)?;
    if (table & 4095) + table_bytes > 4096
        || (pba & 4095) + pba_bytes > 4096
        || (table < pba_end && pba < table_end)
        || user_pages.iter().any(|&page| {
            page == (table & !4095) || page == (pba & !4095)
        })
    {
        return None;
    }
    Some(MsixLayout { entries, pba_words })
}

#[cfg(test)]
mod msix_tests {
    use super::*;
    #[test]
    fn msix_layout_keeps_complete_table_and_pba_kernel_private() {
        let user = [0x4000, 0x5000, 0x6000, 0x7000];
        assert_eq!(msix_layout(0x1000, 0x1800, 65, &user),
            Some(MsixLayout { entries: 65, pba_words: 2 }));
        assert_eq!(msix_layout(0x1000, 0x2000, 256, &user),
            Some(MsixLayout { entries: 256, pba_words: 4 }));
        for (table, pba, entries) in [
            (0x1000, 0x1800, 0), (0x1000, 0x2000, 257),
            (0x1001, 0x1800, 3), (0x1000, 0x1801, 3),
            (0x1ff0, 0x2800, 2), (0x1000, 0x2ff8, 65),
            (0x1000, 0x1010, 3), (0x4000, 0x1800, 3),
            (0x1000, 0x5008, 3), (u64::MAX - 7, 0x1800, 1),
        ] {
            assert_eq!(msix_layout(table, pba, entries, &user), None);
        }
    }

    #[test]
    fn pending_device_bits_delay_restart_even_with_quiet_apic() {
        let mut q = RestartFence::new(10);
        // The caller combines PBA pending with APIC pending.
        assert_eq!(q.ready(11, true, false), Ok(false));
        assert_eq!(q.ready(12, true, false), Ok(false));
        assert_eq!(q.ready(13, false, false), Ok(true));
        let mut q = RestartFence::new(10);
        assert_eq!(q.ready(26, true, false), Err(FenceError::Timeout));
    }
}
