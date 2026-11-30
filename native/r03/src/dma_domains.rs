//! Bounded requester-specific DMA ownership. This is kernel-side policy, not
//! an IOMMU emulator or proof that multiple physical devices are supported.
use crate::protocol::DMA_PAGES;

pub const REQUESTERS: [u16; 2] = [5 << 3, 6 << 3];
pub const DOMAINS: usize = REQUESTERS.len();

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Requester,
    Busy,
    Generation,
    Frame,
    Alias,
    Stale,
}

/// Table-only staging publishes generation one before the NIC ever runs.
/// Active retirement instead requires the exact executed generation.
pub fn secondary_retirement_generation(device_generation: u64, staged_only: bool,
                                       restart_allowed: bool) -> Result<u16, Error> {
    match (device_generation, staged_only, restart_allowed) {
        (0, true, false) | (1, false, _) => Ok(1),
        (2, false, true) => Ok(2),
        _ => Err(Error::Generation),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Binding {
    pub slot: usize,
    pub domain_id: u16,
}

#[derive(Clone, Copy)]
struct Slot {
    generation: u16,
    live: bool,
    frames: [u64; DMA_PAGES],
}
impl Slot {
    const EMPTY: Self = Self {
        generation: 0,
        live: false,
        frames: [0; DMA_PAGES],
    };
}

pub struct Ledger {
    slots: [Slot; DOMAINS],
}
impl Ledger {
    pub const fn new() -> Self {
        Self { slots: [Slot::EMPTY; DOMAINS] }
    }

    fn binding(requester: u16) -> Result<Binding, Error> {
        let slot = REQUESTERS.iter().position(|&bdf| bdf == requester)
            .ok_or(Error::Requester)?;
        // Stable distinct hardware domain IDs. A generation is software
        // lifecycle identity, not a hardware domain number. The kernel must
        // invalidate context and IOTLB entries before releasing/reusing a slot.
        Ok(Binding { slot, domain_id: slot as u16 + 1 })
    }

    pub fn bind(
        &mut self,
        requester: u16,
        generation: u16,
        frames: &[u64; DMA_PAGES],
    ) -> Result<Binding, Error> {
        let b = Self::binding(requester)?;
        let slot = &self.slots[b.slot];
        if slot.live {
            return Err(Error::Busy);
        }
        if slot.generation.checked_add(1) != Some(generation) {
            return Err(Error::Generation);
        }
        for (i, &frame) in frames.iter().enumerate() {
            if frame == 0 || frame & 4095 != 0 || frame >= (1u64 << 52) {
                return Err(Error::Frame);
            }
            if frames[..i].contains(&frame) || self.slots.iter()
                .any(|s| s.live && s.frames.contains(&frame))
            {
                return Err(Error::Alias);
            }
        }
        self.slots[b.slot] = Slot { generation, live: true, frames: *frames };
        Ok(b)
    }

    pub fn check_revoke(&self, requester: u16, generation: u16) -> Result<Binding, Error> {
        let b = Self::binding(requester)?;
        let s = &self.slots[b.slot];
        if !s.live || s.generation != generation {
            return Err(Error::Stale);
        }
        Ok(b)
    }

    /// Called only after the kernel has stopped bus mastering, cleared the
    /// requester context and completed translation invalidation.
    pub fn release(&mut self, requester: u16, generation: u16) -> Result<(), Error> {
        let b = self.check_revoke(requester, generation)?;
        self.slots[b.slot] = Slot { generation, ..Slot::EMPTY };
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frames(base: u64) -> [u64; DMA_PAGES] {
        core::array::from_fn(|i| base + i as u64 * 4096)
    }

    #[test]
    fn staged_table_generation_is_distinct_from_device_generation() {
        assert_eq!(secondary_retirement_generation(0, true, false), Ok(1));
        assert_eq!(secondary_retirement_generation(1, false, false), Ok(1));
        assert_eq!(secondary_retirement_generation(1, false, true), Ok(1));
        assert_eq!(secondary_retirement_generation(2, false, true), Ok(2));
        for (generation, staged, restart) in [
            (0, false, false), (0, false, true), (0, true, true),
            (1, true, false), (2, false, false), (2, true, true), (3, false, true),
        ] {
            assert_eq!(secondary_retirement_generation(generation, staged, restart), Err(Error::Generation));
        }
        let mut ledger = Ledger::new();
        let staged = frames(0x200000);
        ledger.bind(REQUESTERS[1], 1, &staged).unwrap();
        assert_eq!(ledger.release(REQUESTERS[1], 0), Err(Error::Stale));
        ledger.release(REQUESTERS[1], secondary_retirement_generation(0, true, false).unwrap()).unwrap();
        assert_eq!(ledger.check_revoke(REQUESTERS[1], 1), Err(Error::Stale));
        ledger.bind(REQUESTERS[1], 2, &staged).unwrap();
        ledger.release(REQUESTERS[1], secondary_retirement_generation(2, false, true).unwrap()).unwrap();
    }

    #[test]
    fn two_requesters_have_distinct_domains_and_independent_lifetimes() {
        let mut ledger = Ledger::new();
        let a = frames(0x100000);
        let b = frames(0x200000);
        let first = ledger.bind(REQUESTERS[0], 1, &a).unwrap();
        let second = ledger.bind(REQUESTERS[1], 1, &b).unwrap();
        assert_ne!(first.slot, second.slot);
        assert_ne!(first.domain_id, second.domain_id);
        assert_eq!(ledger.bind(REQUESTERS[0], 2, &a), Err(Error::Busy));
        assert_eq!(ledger.release(REQUESTERS[0], 2), Err(Error::Stale));
        ledger.release(REQUESTERS[0], 1).unwrap();
        assert_eq!(ledger.check_revoke(REQUESTERS[1], 1), Ok(second));
        assert_eq!(ledger.bind(REQUESTERS[0], 1, &a), Err(Error::Generation));
        assert_eq!(ledger.bind(REQUESTERS[0], 3, &a), Err(Error::Generation));
        assert_eq!(ledger.bind(REQUESTERS[0], 2, &b), Err(Error::Alias));
        assert_eq!(ledger.bind(REQUESTERS[0], 2, &a), Ok(first));
        assert_eq!(ledger.release(REQUESTERS[0], 1), Err(Error::Stale));
        ledger.release(REQUESTERS[1], 1).unwrap();
        assert_eq!(ledger.check_revoke(REQUESTERS[0], 2), Ok(first));
        ledger.release(REQUESTERS[0], 2).unwrap();
        assert_eq!(ledger.release(REQUESTERS[0], 2), Err(Error::Stale));
    }

    #[test]
    fn rejects_bad_requesters_frames_and_partial_aliases_without_spending_generation() {
        let mut ledger = Ledger::new();
        let a = frames(0x100000);
        assert_eq!(ledger.bind(0, 1, &a), Err(Error::Requester));
        assert_eq!(ledger.bind(REQUESTERS[0] + 1, 1, &a), Err(Error::Requester));
        assert_eq!(ledger.bind(REQUESTERS[0], 0, &a), Err(Error::Generation));
        for bad in [0, 1, 1u64 << 52] {
            let mut invalid = a;
            invalid[DMA_PAGES - 1] = bad;
            assert_eq!(ledger.bind(REQUESTERS[0], 1, &invalid), Err(Error::Frame));
        }
        let mut duplicate = a;
        duplicate[DMA_PAGES - 1] = a[0];
        assert_eq!(ledger.bind(REQUESTERS[0], 1, &duplicate), Err(Error::Alias));
        ledger.bind(REQUESTERS[0], 1, &a).unwrap();
        let mut b = frames(0x200000);
        b[DMA_PAGES - 1] = a[DMA_PAGES - 1];
        assert_eq!(ledger.bind(REQUESTERS[1], 1, &b), Err(Error::Alias));
        ledger.bind(REQUESTERS[1], 1, &frames(0x200000)).unwrap();
    }
}

/// Primary VT-d fault status bits. A record can arrive between a scan of
/// fault-record registers and a status read; these are not an atomic snapshot.
pub const PRIMARY_OVERFLOW: u32 = 1;
pub const PRIMARY_PENDING: u32 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultPollError {
    Overflow,
    Unaccounted,
}

/// Observe without acknowledging any record. The caller supplies volatile
/// hardware reads; a scan covers all CAP.NFR slots. Once pending has been
/// observed, a missing record must not be interpreted as a clean device.
/// A bounded retry accommodates a record published during an earlier scan.
pub fn poll_fault<T>(
    mut status: impl FnMut() -> u32,
    mut scan: impl FnMut() -> Option<T>,
) -> Result<Option<T>, FaultPollError> {
    let mut pending_seen = false;
    for _ in 0..1024 {
        let before = status();
        if before & PRIMARY_OVERFLOW != 0 {
            return Err(FaultPollError::Overflow);
        }
        let record = scan();
        let after = status();
        if after & PRIMARY_OVERFLOW != 0 {
            return Err(FaultPollError::Overflow);
        }
        if record.is_some() {
            return Ok(record);
        }
        pending_seen |= (before | after) & PRIMARY_PENDING != 0;
        if !pending_seen {
            return Ok(None);
        }
        core::hint::spin_loop();
    }
    Err(FaultPollError::Unaccounted)
}

#[cfg(test)]
mod fault_poll_tests {
    use super::*;
    use core::cell::Cell;

    #[test]
    fn fault_arriving_after_scan_is_observed_without_acknowledgement() {
        let scans = Cell::new(0);
        let result = poll_fault(
            || if scans.get() == 0 { 0 } else { PRIMARY_PENDING },
            || {
                let n = scans.get();
                scans.set(n + 1);
                if n == 0 { None } else { Some((40u16, 0x1000u64, 5u8)) }
            },
        );
        assert_eq!(result, Ok(Some((40, 0x1000, 5))));
        assert_eq!(scans.get(), 2);
    }

    #[test]
    fn clean_fault_poll_is_bounded_and_pending_without_record_is_fatal() {
        assert_eq!(poll_fault(|| 0, || None::<u8>), Ok(None));
        let scans = Cell::new(0);
        assert_eq!(
            poll_fault(|| PRIMARY_PENDING, || { scans.set(scans.get() + 1); None::<u8> }),
            Err(FaultPollError::Unaccounted)
        );
        assert_eq!(scans.get(), 1024);
        let reads = Cell::new(0);
        assert_eq!(
            poll_fault(|| { let n = reads.get(); reads.set(n + 1);
                if n == 0 { PRIMARY_PENDING } else { 0 } }, || None::<u8>),
            Err(FaultPollError::Unaccounted)
        );
    }

    #[test]
    fn overflow_is_fatal_even_when_a_valid_record_is_visible() {
        assert_eq!(poll_fault(|| PRIMARY_OVERFLOW, || Some(5u8)), Err(FaultPollError::Overflow));
        let reads = Cell::new(0);
        assert_eq!(
            poll_fault(|| { let n = reads.get(); reads.set(n + 1);
                if n == 0 { PRIMARY_PENDING } else { PRIMARY_PENDING | PRIMARY_OVERFLOW } },
                || Some(5u8)),
            Err(FaultPollError::Overflow)
        );
    }
}
