//! Owned ELF address spaces and checked copying for R0.3 user services.
use crate::fail;
use phikernel_native::memory::{Frame, FramePool, MemoryMap};
use phikernel_native_r03::{elf, protocol as p};
pub const PRESENT: u64 = 1;
pub const WRITE: u64 = 2;
pub const USER: u64 = 4;
pub const UC: u64 = 24;
pub const NX: u64 = 1 << 63;
const HUGE: u64 = 128;
const ADDRESS: u64 = 0x000f_ffff_ffff_f000;
const KERNEL: u64 = 1;
const MMIO_BASE: u64 = 0xffff_8000_0000_0000;
#[derive(Clone, Copy)]
pub struct Space {
    pub root: u64,
    pub pd: u64,
    pub tables: [u64; 8],
    pub owner: u64,
    pub entry: u64,
}
impl Space {
    pub const EMPTY: Self = Self {
        root: 0,
        pd: 0,
        tables: [0; 8],
        owner: 0,
        entry: 0,
    };
}
pub struct Memory {
    pool: FramePool<4096, 2048>,
    pub root: u64,
    pdpt: u64,
    high_pt: u64,
    high_count: usize,
}
unsafe fn get(base: u64, index: usize) -> u64 {
    unsafe { (base as *const u64).add(index).read_volatile() }
}
unsafe fn set(base: u64, index: usize, value: u64) {
    unsafe {
        (base as *mut u64).add(index).write_volatile(value);
    }
}
impl Memory {
    pub fn new(map: MemoryMap<'_>) -> Self {
        Self {
            pool: FramePool::new(
                map.pool_region(4096)
                    .unwrap_or_else(|_| fail("R03_RAM_POOL")),
            )
            .unwrap(),
            root: 0,
            pdpt: 0,
            high_pt: 0,
            high_count: 0,
        }
    }
    pub fn allocate(&mut self, owner: u64) -> Result<Frame, ()> {
        let frame = self.pool.allocate(owner).map_err(|_| ())?;
        unsafe {
            core::ptr::write_bytes(frame.address() as *mut u8, 0, 4096);
        }
        Ok(frame)
    }
    pub fn page(&mut self, owner: u64) -> u64 {
        self.allocate(owner)
            .unwrap_or_else(|_| fail("R03_FRAME_EXHAUSTED"))
            .address()
    }
    pub fn allocated(&self) -> usize {
        self.pool.allocated()
    }
    pub fn owned(&self, owner: u64) -> usize {
        self.pool.owned_by(owner)
    }
    pub fn release_owner(&mut self, owner: u64) -> usize {
        self.pool
            .release_all(owner, |f| unsafe {
                core::ptr::write_bytes(f.address() as *mut u8, 0, 4096)
            })
            .unwrap()
    }
    pub fn initialize(&mut self, guards: &[u64]) {
        unsafe {
            self.root = self.page(KERNEL);
            self.pdpt = self.page(KERNEL);
            set(self.root, 0, self.pdpt | 3);
            for gigabyte in 0..4 {
                let pd = self.page(KERNEL);
                set(self.pdpt, gigabyte, pd | 3);
                for i in 0..512 {
                    set(
                        pd,
                        i,
                        gigabyte as u64 * (1 << 30) + i as u64 * (1 << 21) | 3 | HUGE | NX,
                    );
                }
            }
            crate::paging::image_pages(|address, flags| {
                if (p::USER_BASE..p::USER_END).contains(&address) {
                    fail("R03_IMAGE_USER_RANGE_OVERLAP");
                }
                self.map_low(address, address, flags)
            });
            self.map_low(0, 0, 0);
            for &address in guards {
                self.map_low(address, 0, 0);
            }
            let hp = self.page(KERNEL);
            let hd = self.page(KERNEL);
            self.high_pt = self.page(KERNEL);
            set(self.root, 256, hp | 3);
            set(hp, 0, hd | 3);
            set(hd, 0, self.high_pt | 3);
        }
    }
    fn map_low(&mut self, address: u64, physical: u64, flags: u64) {
        if address >= 1 << 32 || address & 4095 != 0 {
            fail("R03_KERNEL_MAP");
        }
        unsafe {
            let pd = get(self.pdpt, (address >> 30) as usize) & ADDRESS;
            let index = ((address >> 21) & 511) as usize;
            let mut e = get(pd, index);
            if e & HUGE != 0 {
                let pt = self.page(KERNEL);
                let base = e & ADDRESS & !((1 << 21) - 1);
                for i in 0..512 {
                    set(pt, i, base + i as u64 * 4096 | (e & (3 | NX)));
                }
                e = pt | 3;
                set(pd, index, e);
            }
            set(
                e & ADDRESS,
                ((address >> 12) & 511) as usize,
                physical | flags,
            );
        }
    }
    pub fn mmio(&mut self, physical: u64) -> u64 {
        let base = physical & !4095;
        unsafe {
            for i in 0..self.high_count {
                if get(self.high_pt, i) & ADDRESS == base {
                    return MMIO_BASE + i as u64 * 4096 + (physical & 4095);
                }
            }
            if self.high_count >= 128 {
                fail("R03_MMIO_LIMIT");
            }
            let slot = self.high_count;
            self.high_count += 1;
            set(self.high_pt, slot, base | 3 | NX | UC);
            let address = MMIO_BASE + slot as u64 * 4096;
            core::arch::asm!("invlpg [{}]",in(reg)address,options(nostack));
            address + (physical & 4095)
        }
    }
    pub fn map_user(
        &mut self,
        space: &mut Space,
        address: u64,
        physical: u64,
        flags: u64,
    ) -> Result<(), ()> {
        if address < p::USER_BASE
            || address >= p::USER_END
            || address & 4095 != 0
            || physical & 4095 != 0
        {
            return Err(());
        }
        let offset = address - p::USER_BASE;
        let table = (offset >> 21) as usize;
        unsafe {
            if space.tables[table] == 0 {
                let pt = self.page(space.owner);
                space.tables[table] = pt;
                set(space.pd, table + (p::USER_BASE >> 21) as usize, pt | 7);
            }
            let index = ((offset >> 12) & 511) as usize;
            if get(space.tables[table], index) != 0 {
                return Err(());
            }
            set(
                space.tables[table],
                index,
                physical | PRESENT | USER | flags,
            );
        }
        Ok(())
    }
    pub fn create(&mut self, owner: u64, image: &[u8]) -> Result<Space, ()> {
        let executable = elf::inspect(image).map_err(|_| ())?;
        // Single-core admission holds the allocator: reserve before modifying
        // ownership so untrusted large/BSS images return exhaustion, not panic.
        let needed = 3
            + 8
            + ((p::STACK_TOP - p::STACK_LOW) / 4096) as usize
            + executable.segments[..executable.count]
                .iter()
                .map(|s| (s.memory_size + 4095) / 4096)
                .sum::<usize>();
        if owner == 0 || self.owned(owner) != 0 || needed > 2048 || self.allocated() + needed > 4096
        {
            return Err(());
        }
        let root = self.page(owner);
        let pdpt = self.page(owner);
        let pd = self.page(owner);
        let mut space = Space {
            root,
            pd,
            owner,
            entry: executable.entry,
            ..Space::EMPTY
        };
        let result: Result<(), ()> = (|| {
            unsafe {
                set(root, 0, pdpt | 7);
                set(root, 256, get(self.root, 256));
                for i in 1..4 {
                    set(pdpt, i, get(self.pdpt, i));
                }
                let kernel_pd = get(self.pdpt, 0) & ADDRESS;
                for i in 0..512 {
                    set(pd, i, get(kernel_pd, i));
                }
                for i in 0..8 {
                    set(pd, i + (p::USER_BASE >> 21) as usize, 0);
                }
                set(pdpt, 0, pd | 7);
            }
            for segment in &executable.segments[..executable.count] {
                let flags = if segment.flags & 1 != 0 { 0 } else { NX }
                    | if segment.flags & 2 != 0 { WRITE } else { 0 };
                let pages = (segment.memory_size + 4095) / 4096;
                for i in 0..pages {
                    let frame = self.page(owner);
                    let begin = i * 4096;
                    let length = segment.file_size.saturating_sub(begin).min(4096);
                    if length != 0 {
                        unsafe {
                            core::ptr::copy_nonoverlapping(
                                image.as_ptr().add(segment.offset + begin),
                                frame as *mut u8,
                                length,
                            );
                        }
                    }
                    self.map_user(&mut space, segment.address + i as u64 * 4096, frame, flags)?;
                }
            }
            for address in (p::STACK_LOW..p::STACK_TOP).step_by(4096) {
                let page = self.page(owner);
                self.map_user(&mut space, address, page, WRITE | NX)?;
            }
            Ok(())
        })();
        if result.is_err() {
            self.release_owner(owner);
            return Err(());
        }
        Ok(space)
    }
    fn translation(&self, space: &Space, address: u64, write: bool) -> Result<u64, ()> {
        if address < p::USER_BASE || address >= p::USER_END {
            return Err(());
        }
        let offset = address - p::USER_BASE;
        let table = space.tables[(offset >> 21) as usize];
        if table == 0 {
            return Err(());
        }
        let e = unsafe { get(table, ((offset >> 12) & 511) as usize) };
        if e & 5 != 5 || (write && e & WRITE == 0) {
            return Err(());
        }
        Ok((e & ADDRESS) + (address & 4095))
    }
    pub fn copy_from(&self, space: &Space, address: u64, out: &mut [u8]) -> Result<(), ()> {
        self.validate(space, address, out.len(), false)?;
        let mut done = 0;
        while done < out.len() {
            let at = address + done as u64;
            let length = (4096 - (at & 4095) as usize).min(out.len() - done);
            let physical = self.translation(space, at, false)?;
            unsafe {
                core::ptr::copy_nonoverlapping(
                    physical as *const u8,
                    out.as_mut_ptr().add(done),
                    length,
                );
            }
            done += length;
        }
        Ok(())
    }
    pub fn copy_to(&self, space: &Space, address: u64, bytes: &[u8]) -> Result<(), ()> {
        self.validate(space, address, bytes.len(), true)?;
        let mut done = 0;
        while done < bytes.len() {
            let at = address + done as u64;
            let length = (4096 - (at & 4095) as usize).min(bytes.len() - done);
            let physical = self.translation(space, at, true)?;
            unsafe {
                core::ptr::copy_nonoverlapping(
                    bytes.as_ptr().add(done),
                    physical as *mut u8,
                    length,
                );
            }
            done += length;
        }
        Ok(())
    }
    pub fn validate(
        &self,
        space: &Space,
        address: u64,
        length: usize,
        write: bool,
    ) -> Result<(), ()> {
        let end = address.checked_add(length as u64).ok_or(())?;
        if length == 0 || length > 2 * 1024 * 1024 || address < p::USER_BASE || end > p::USER_END {
            return Err(());
        }
        let mut at = address;
        while at < end {
            self.translation(space, at, write)?;
            at = ((at & !4095) + 4096).min(end);
        }
        Ok(())
    }
}
