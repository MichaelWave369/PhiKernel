//! Deterministic bounded frame ownership. This bookkeeping is not process isolation.
pub const PAGE_SIZE: u64 = 4096;
pub const OWNER_QUOTA: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemoryError {
    InvalidMap,
    InvalidPool,
    InvalidOwner,
    Quota,
    Exhausted,
    Ownership,
    Stale,
}

#[derive(Clone, Copy, Debug)]
pub struct Region {
    pub base: u64,
    pub pages: u64,
}

#[derive(Clone, Copy)]
pub struct MemoryMap<'a> {
    bytes: &'a [u8],
    stride: usize,
}

impl<'a> MemoryMap<'a> {
    pub fn new(bytes: &'a [u8], stride: usize, version: u32) -> Result<Self, MemoryError> {
        if version != 1 || stride < 40 || bytes.is_empty() || bytes.len() % stride != 0 {
            return Err(MemoryError::InvalidMap);
        }
        let map = Self { bytes, stride };
        // Validate ranges before any allocator may use the firmware map.
        for i in 0..map.count() {
            let (base, pages) = (map.u64(i, 8), map.u64(i, 24));
            if base % PAGE_SIZE != 0
                || pages == 0
                || pages
                    .checked_mul(PAGE_SIZE)
                    .and_then(|n| base.checked_add(n))
                    .is_none()
            {
                return Err(MemoryError::InvalidMap);
            }
            let end = base + pages * PAGE_SIZE;
            for j in 0..i {
                let other = map.u64(j, 8);
                let other_end = other + map.u64(j, 24) * PAGE_SIZE;
                if base < other_end && other < end {
                    return Err(MemoryError::InvalidMap);
                }
            }
        }
        Ok(map)
    }

    fn u64(&self, i: usize, offset: usize) -> u64 {
        let start = i * self.stride + offset;
        u64::from_le_bytes(self.bytes[start..start + 8].try_into().unwrap())
    }

    pub fn count(&self) -> usize {
        self.bytes.len() / self.stride
    }

    pub fn conventional_pages(&self) -> u64 {
        (0..self.count())
            .filter(|&i| self.eligible(i))
            .map(|i| self.u64(i, 24))
            .sum()
    }

    fn eligible(&self, i: usize) -> bool {
        let start = i * self.stride;
        u32::from_le_bytes(self.bytes[start..start + 4].try_into().unwrap()) == 7
            && self.u64(i, 32) & (1 << 63) == 0
    }

    /// Initial QEMU profile uses only conventional RAM inside the low identity map.
    pub fn pool_region(&self, needed: usize) -> Result<Region, MemoryError> {
        for i in 0..self.count() {
            let base = self.u64(i, 8).max(0x10_0000);
            let end = (self.u64(i, 8) + self.u64(i, 24) * PAGE_SIZE).min(0x4000_0000);
            if self.eligible(i) && end >= base && (end - base) / PAGE_SIZE >= needed as u64 {
                return Ok(Region {
                    base,
                    pages: (end - base) / PAGE_SIZE,
                });
            }
        }
        Err(MemoryError::Exhausted)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Frame {
    address: u64,
    owner: u64,
    generation: u64,
}
impl Frame {
    pub fn address(self) -> u64 {
        self.address
    }
}

pub struct FramePool<const N: usize, const QUOTA: usize = OWNER_QUOTA> {
    base: u64,
    owners: [u64; N],
    generations: [u64; N],
}

impl<const N: usize, const QUOTA: usize> FramePool<N, QUOTA> {
    pub fn new(region: Region) -> Result<Self, MemoryError> {
        if N == 0 || QUOTA == 0
            || region.base < 0x10_0000
            || region.base % PAGE_SIZE != 0
            || region.pages < N as u64
            || (N as u64).checked_mul(PAGE_SIZE).and_then(|n| region.base.checked_add(n)).is_none()
        {
            return Err(MemoryError::InvalidPool);
        }
        Ok(Self {
            base: region.base,
            owners: [0; N],
            generations: [0; N],
        })
    }

    pub fn allocate(&mut self, owner: u64) -> Result<Frame, MemoryError> {
        if owner == 0 {
            return Err(MemoryError::InvalidOwner);
        }
        if self.owners.iter().filter(|&&o| o == owner).count() >= QUOTA {
            return Err(MemoryError::Quota);
        }
        let i = self
            .owners
            .iter()
            .zip(self.generations.iter())
            .position(|(&o, &g)| o == 0 && g != u64::MAX)
            .ok_or(MemoryError::Exhausted)?;
        self.generations[i] += 1;
        self.owners[i] = owner;
        Ok(Frame {
            address: self.base + i as u64 * PAGE_SIZE,
            owner,
            generation: self.generations[i],
        })
    }

    pub fn validate(&self, frame: Frame, caller: u64) -> Result<(), MemoryError> {
        let offset = frame
            .address
            .checked_sub(self.base)
            .ok_or(MemoryError::Stale)?;
        let i = (offset / PAGE_SIZE) as usize;
        if offset % PAGE_SIZE != 0 || i >= N {
            return Err(MemoryError::Stale);
        }
        if caller == 0 || frame.owner != caller {
            return Err(MemoryError::Ownership);
        }
        if self.owners[i] != caller || self.generations[i] != frame.generation {
            return Err(MemoryError::Stale);
        }
        Ok(())
    }

    // Caller must wipe contents before releasing physical memory to a new owner.
    pub fn release(&mut self, frame: Frame, caller: u64) -> Result<(), MemoryError> {
        self.validate(frame, caller)?;
        self.owners[((frame.address - self.base) / PAGE_SIZE) as usize] = 0;
        Ok(())
    }

    pub fn allocated(&self) -> usize { self.owners.iter().filter(|&&o| o != 0).count() }
    pub fn owned_by(&self, owner: u64) -> usize { self.owners.iter().filter(|&&o| o == owner).count() }
    /// Reclaim a terminated ownership domain, clearing before making frames free.
    pub fn release_all(&mut self, owner: u64, mut clear: impl FnMut(Frame)) -> Result<usize, MemoryError> {
        if owner == 0 { return Err(MemoryError::InvalidOwner); }
        let mut count = 0;
        for i in 0..N {
            if self.owners[i] == owner {
                clear(Frame { address: self.base+i as u64*PAGE_SIZE,owner,generation:self.generations[i] });
                self.owners[i]=0;count+=1;
            }
        }
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn pool<const N: usize>() -> FramePool<N> {
        FramePool::new(Region {
            base: 0x10_0000,
            pages: N as u64,
        })
        .unwrap()
    }
    #[test]
    fn ownership_reuse_and_stale_handles() {
        let mut p = pool::<4>();
        let a = p.allocate(1).unwrap();
        assert_eq!(p.release(a, 2), Err(MemoryError::Ownership));
        p.release(a, 1).unwrap();
        assert_eq!(p.release(a, 1), Err(MemoryError::Stale));
        let b = p.allocate(1).unwrap();
        assert_eq!(a.address(), b.address());
        assert_eq!(p.validate(a, 1), Err(MemoryError::Stale));
        assert_eq!(p.validate(b, 1), Ok(()));
    }
    #[test]
    fn termination_sweep_clears_only_its_domain_and_invalidates_frames() {
        let mut p=pool::<8>();let a=p.allocate(7).unwrap();let b=p.allocate(8).unwrap();let c=p.allocate(7).unwrap();
        let mut cleared=[0u64;2];let mut n=0;
        assert_eq!(p.release_all(0,|_|panic!("invalid owner")),Err(MemoryError::InvalidOwner));
        assert_eq!(p.release_all(7,|frame|{cleared[n]=frame.address();n+=1;}),Ok(2));
        assert_eq!(cleared,[a.address(),c.address()]);assert_eq!(p.validate(b,8),Ok(()));assert_eq!(p.validate(a,7),Err(MemoryError::Stale));
        let reused=p.allocate(7).unwrap();assert_eq!(reused.address(),a.address());assert_eq!(p.validate(a,7),Err(MemoryError::Stale));assert_eq!(p.validate(reused,7),Ok(()));assert_eq!(p.allocated(),2);
    }
    #[test]
    fn quota_and_exhaustion_are_distinct() {
        let mut p = pool::<16>();
        for _ in 0..8 {
            p.allocate(1).unwrap();
        }
        assert!(matches!(p.allocate(1), Err(MemoryError::Quota)));
        for _ in 0..8 {
            p.allocate(2).unwrap();
        }
        assert!(matches!(p.allocate(3), Err(MemoryError::Exhausted)));
        assert!(matches!(p.allocate(0), Err(MemoryError::InvalidOwner)));
    }
    #[test]
    fn rejects_malformed_maps_and_reserved_memory() {
        let mut bytes = [0u8; 80];
        bytes[0..4].copy_from_slice(&7u32.to_le_bytes());
        bytes[8..16].copy_from_slice(&0x10_0000u64.to_le_bytes());
        bytes[24..32].copy_from_slice(&64u64.to_le_bytes());
        let map = MemoryMap::new(&bytes[..40], 40, 1).unwrap();
        assert_eq!(map.pool_region(16).unwrap().base, 0x10_0000);
        assert!(MemoryMap::new(&bytes[..39], 40, 1).is_err());
        assert!(MemoryMap::new(&bytes[..40], 39, 1).is_err());
        assert!(MemoryMap::new(&bytes[..40], 40, 2).is_err());
        bytes[32..40].copy_from_slice(&(1u64 << 63).to_le_bytes());
        assert!(MemoryMap::new(&bytes[..40], 40, 1)
            .unwrap()
            .pool_region(1)
            .is_err());
        bytes[32..40].fill(0);
        for i in 0..40 {
            bytes[40 + i] = bytes[i];
        }
        assert!(MemoryMap::new(&bytes, 40, 1).is_err());
        bytes[8..16].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(MemoryMap::new(&bytes[..40], 40, 1).is_err());
    }
}
