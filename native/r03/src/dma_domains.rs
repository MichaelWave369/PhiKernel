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
