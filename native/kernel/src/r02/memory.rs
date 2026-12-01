//! Owned bounded physical memory and kernel heap. No untrusted raw pointer is dereferenced.
use crate::fail;
use phikernel_native::{
    mechanisms::{Error, Lease, Slab, SLAB_BYTES},
    memory::{Frame, FramePool, MemoryMap},
};

pub const P: u64 = 1;
pub const W: u64 = 2;
pub const U: u64 = 4;
pub const NX: u64 = 1 << 63;
const HUGE: u64 = 128;
const ADDR: u64 = 0x000f_ffff_ffff_f000;
pub const USER: u64 = 0x1_0000_0000;
pub const CODE: u64 = USER + 0x1000;
pub const DATA: u64 = USER + 0x3000;
pub const FOREIGN: u64 = USER + 0x5000;
pub const SHARED: u64 = USER + 0x6000;
pub const STACK_LOW: u64 = USER + 0x8000;
pub const STACK_TOP: u64 = USER + 0xa000;
pub const HEAP: u64 = USER + 0x10000;
pub const HEAP_PAGES: usize = 4;
const KERNEL_OWNER: u64 = 1;

pub struct Memory {
    pool: FramePool<512, 96>,
    pub root: u64,
    pdpt: u64,
    arena: u64,
    slab: Slab<128>,
}
#[derive(Clone, Copy)]
pub struct Space {
    pub root: u64,
    pub pt: u64,
    pub owner: u64,
    pub frames: [Option<Frame>; 24],
    pub count: usize,
    pub heap_frames: [Option<Frame>; HEAP_PAGES],
}
impl Space {
    pub const EMPTY: Self = Self {
        root: 0,
        pt: 0,
        owner: 0,
        frames: [None; 24],
        count: 0,
        heap_frames: [None; HEAP_PAGES],
    };
    fn track(&mut self, frame: Frame) -> u64 {
        if self.count >= self.frames.len() {
            fail("R02_FRAME_RECORD_LIMIT");
        }
        self.frames[self.count] = Some(frame);
        self.count += 1;
        frame.address()
    }
}

unsafe fn get(table: u64, index: usize) -> u64 {
    // SAFETY: all callers supply an owned page table and a bounded index.
    unsafe { (table as *const u64).add(index).read_volatile() }
}
unsafe fn put(table: u64, index: usize, value: u64) {
    // SAFETY: only the non-preemptible kernel mutates these tables.
    unsafe {
        (table as *mut u64).add(index).write_volatile(value);
    }
}

impl Memory {
    pub fn new(map: MemoryMap<'_>) -> Self {
        Self {
            pool: FramePool::new(
                map.pool_region(512)
                    .unwrap_or_else(|_| fail("R02_RAM_REGION")),
            )
            .unwrap(),
            root: 0,
            pdpt: 0,
            arena: 0,
            slab: Slab::new(),
        }
    }
    pub fn allocate(&mut self, owner: u64) -> Result<Frame, Error> {
        let frame = self.pool.allocate(owner).map_err(|_| Error::Exhausted)?;
        // SAFETY: exclusive conventional frame below one GiB in the initial identity map.
        unsafe {
            core::ptr::write_bytes(frame.address() as *mut u8, 0, 4096);
        }
        Ok(frame)
    }
    pub fn release(&mut self, frame: Frame, owner: u64) -> Result<(), Error> {
        self.pool.validate(frame, owner).map_err(|_| Error::Owner)?;
        // SAFETY: validated exclusive ownership; wipe before any reuse.
        unsafe {
            core::ptr::write_bytes(frame.address() as *mut u8, 0, 4096);
        }
        self.pool.release(frame, owner).map_err(|_| Error::Stale)
    }
    fn table(&mut self) -> u64 {
        self.allocate(KERNEL_OWNER)
            .unwrap_or_else(|_| fail("R02_TABLE_OOM"))
            .address()
    }
    pub fn allocated(&self) -> usize {
        self.pool.allocated()
    }
    pub fn owner_pages(&self, owner: u64) -> usize {
        self.pool.owned_by(owner)
    }
    pub fn heap_used(&self) -> usize {
        self.slab.used()
    }

    pub fn initialize(&mut self, guards: &[u64]) {
        // SAFETY: fresh frames, one CPU, interrupts disabled, kernel owns all mappings.
        unsafe {
            self.root = self.table();
            self.pdpt = self.table();
            put(self.root, 0, self.pdpt | P | W);
            for gigabyte in 0..4 {
                let pd = self.table();
                put(self.pdpt, gigabyte, pd | P | W);
                for i in 0..512 {
                    put(
                        pd,
                        i,
                        gigabyte as u64 * (1 << 30) + i as u64 * (1 << 21) | P | W | HUGE | NX,
                    );
                }
            }
            crate::paging::image_pages(|address, flags| self.map_kernel(address, address, flags));
            self.map_kernel(0, 0, 0);
            for &address in guards {
                self.map_kernel(address, 0, 0);
            }
            self.arena = self.table();
            for i in 1..8 {
                let frame = self.table();
                if frame != self.arena + i * 4096 {
                    fail("R02_HEAP_CONTIGUITY");
                }
            }
        }
    }
    pub fn display_aperture(&mut self, layout: phikernel_native::framebuffer::Layout) {
        if !layout.valid() || !matches!(crate::MODE,"r04-display-service" | "r04-input-client") { fail("R04_DISPLAY_APERTURE"); }
        for address in (layout.base..layout.base+phikernel_native::framebuffer::APERTURE).step_by(1<<21).chain([0xfec00000u64,0xfee00000].into_iter().filter(|_|crate::MODE=="r04-input-client")) {
            unsafe {
                let pd=get(self.pdpt,(address>>30) as usize)&ADDR;
                let index=((address>>21)&511) as usize;
                if get(pd,index) != (address|P|W|HUGE|NX) { fail("R04_DISPLAY_MAPPING"); }
                put(pd,index,address|P|W|HUGE|NX|(1<<3)|(1<<4));
            }
        }
    }
    pub fn map_kernel(&mut self, address: u64, physical: u64, flags: u64) {
        if address >= 1 << 32 || address & 4095 != 0 || physical & 4095 != 0 {
            fail("R02_MAP_RANGE");
        }
        // SAFETY: fixed owned four-GiB kernel hierarchy, split huge leaves as needed.
        unsafe {
            let pd = get(self.pdpt, (address >> 30) as usize) & ADDR;
            let index = ((address >> 21) & 511) as usize;
            let mut entry = get(pd, index);
            if entry & HUGE != 0 {
                let pt = self.table();
                let base = entry & ADDR & !((1 << 21) - 1);
                for i in 0..512 {
                    put(pt, i, base + i as u64 * 4096 | (entry & (P | W | NX)));
                }
                entry = pt | P | W;
                put(pd, index, entry);
            }
            put(
                entry & ADDR,
                ((address >> 12) & 511) as usize,
                physical | flags,
            );
        }
    }
    pub fn heap_allocate(&mut self, owner: u64, length: usize) -> Result<Lease, Error> {
        let lease = self.slab.allocate(owner, length, 16)?;
        // SAFETY: owned fixed-size arena, metadata constrains offset and length.
        unsafe {
            core::ptr::write_bytes(
                (self.arena + lease.offset() as u64) as *mut u8,
                0,
                SLAB_BYTES,
            );
        }
        Ok(lease)
    }
    pub fn heap_pointer(&self, lease: Lease, owner: u64) -> Result<*mut u8, Error> {
        self.slab.validate(lease, owner)?;
        Ok((self.arena + lease.offset() as u64) as *mut u8)
    }
    pub fn heap_release(&mut self, lease: Lease, owner: u64) -> Result<(), Error> {
        let ptr = self.heap_pointer(lease, owner)?;
        // SAFETY: live owner-validated slab; clear the full reuse unit.
        unsafe {
            core::ptr::write_bytes(ptr, 0, SLAB_BYTES);
        }
        self.slab.release(lease, owner)
    }
    pub fn create_space(
        &mut self,
        owner: u64,
        program: &[u8],
        foreign: bool,
    ) -> Result<Space, Error> {
        if program.is_empty() || program.len() > 4096 {
            return Err(Error::Invalid);
        }
        let mut space = Space {
            owner,
            ..Space::EMPTY
        };
        let result = (|| {
            let root = space.track(self.allocate(owner)?);
            let pdpt = space.track(self.allocate(owner)?);
            let pd = space.track(self.allocate(owner)?);
            let pt = space.track(self.allocate(owner)?);
            space.root = root;
            space.pt = pt;
            // SAFETY: all frames are exclusive. Only this process gets the user branch.
            unsafe {
                put(root, 0, pdpt | P | W | U);
                for i in 0..4 {
                    put(pdpt, i, get(self.pdpt, i));
                } // supervisor-only shared kernel
                put(pdpt, 4, pd | P | W | U);
                put(pd, 0, pt | P | W | U);
                let code = space.track(self.allocate(owner)?);
                core::ptr::copy_nonoverlapping(program.as_ptr(), code as *mut u8, program.len());
                put(pt, 1, code | P | U);
                for index in [3, 8, 9] {
                    let address = space.track(self.allocate(owner)?);
                    put(pt, index, address | P | W | U | NX);
                }
                if foreign {
                    let address = space.track(self.allocate(owner)?);
                    put(pt, 5, address | P | W | U | NX);
                    (address as *mut u64).write_volatile(0x369f_0e19);
                }
            }
            Ok(())
        })();
        if let Err(e) = result {
            self.destroy_space(&mut space);
            return Err(e);
        }
        Ok(space)
    }
    pub fn user_pointer(
        &self,
        space: &Space,
        address: u64,
        length: usize,
        write: bool,
    ) -> Result<u64, Error> {
        let end = address.checked_add(length as u64).ok_or(Error::Invalid)?;
        if length == 0 || address < USER || end > USER + 0x20000 || end < address {
            return Err(Error::Invalid);
        }
        // Bounded copying never spans a page in this reference ABI.
        if address >> 12 != (end - 1) >> 12 {
            return Err(Error::Invalid);
        }
        // SAFETY: space owns its user PT, checked before every untrusted-pointer copy.
        let entry = unsafe { get(space.pt, ((address - USER) >> 12) as usize) };
        if entry & (P | U) != P | U || (write && entry & W == 0) {
            return Err(Error::Permission);
        }
        Ok((entry & ADDR) + (address & 4095))
    }
    pub fn copy_from(&self, space: &Space, address: u64, out: &mut [u8]) -> Result<(), Error> {
        let physical = self.user_pointer(space, address, out.len(), false)?;
        // SAFETY: validated user-readable mapping; output is an owned kernel buffer.
        unsafe {
            core::ptr::copy_nonoverlapping(physical as *const u8, out.as_mut_ptr(), out.len());
        }
        Ok(())
    }
    pub fn copy_to(&self, space: &Space, address: u64, data: &[u8]) -> Result<(), Error> {
        let physical = self.user_pointer(space, address, data.len(), true)?;
        // SAFETY: validated writable mapping, bounded copied kernel data.
        unsafe {
            core::ptr::copy_nonoverlapping(data.as_ptr(), physical as *mut u8, data.len());
        }
        Ok(())
    }
    pub fn user_allocate(&mut self, space: &mut Space) -> Result<u64, Error> {
        let slot = space
            .heap_frames
            .iter()
            .position(Option::is_none)
            .ok_or(Error::Exhausted)?;
        let frame = self.allocate(space.owner)?;
        // SAFETY: process-owned page installed only in its user branch.
        unsafe {
            put(space.pt, 16 + slot, frame.address() | P | W | U | NX);
        }
        space.heap_frames[slot] = Some(frame);
        Ok(HEAP + slot as u64 * 4096)
    }
    pub fn map_shared(
        &mut self,
        space: &Space,
        physical: u64,
        writable: bool,
    ) -> Result<u64, Error> {
        // The caller must validate a previously issued mapping capability. No
        // user-controlled physical address reaches this function.
        unsafe {
            if get(space.pt, 6) != 0 {
                return Err(Error::State);
            }
            put(
                space.pt,
                6,
                physical | P | U | NX | if writable { W } else { 0 },
            );
        }
        Ok(SHARED)
    }
    pub fn user_release(&mut self, space: &mut Space, address: u64) -> Result<(), Error> {
        if address < HEAP || address >= HEAP + HEAP_PAGES as u64 * 4096 || address & 4095 != 0 {
            return Err(Error::Invalid);
        }
        let slot = ((address - HEAP) / 4096) as usize;
        let frame = space.heap_frames[slot].take().ok_or(Error::Stale)?;
        // SAFETY: user CR3 is inactive during every kernel handler.
        unsafe {
            put(space.pt, 16 + slot, 0);
        }
        self.release(frame, space.owner)
    }
    pub fn destroy_space(&mut self, space: &mut Space) {
        for frame in &mut space.heap_frames {
            if let Some(f) = frame.take() {
                self.release(f, space.owner).unwrap();
            }
        }
        for frame in space.frames.iter_mut().take(space.count) {
            if let Some(f) = frame.take() {
                self.release(f, space.owner).unwrap();
            }
        }
        space.root = 0;
        space.pt = 0;
        space.count = 0;
    }
}
