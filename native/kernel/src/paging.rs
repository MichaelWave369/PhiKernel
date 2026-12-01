//! Original supervisor-only page tables, W^X image mappings and exact fault probes.
//! This is not a user/process boundary; all probe instructions still execute at CPL0.
use crate::{arch, emit, fail};
use core::arch::asm;
use phikernel_native::memory::{FramePool, MemoryMap};

const PRESENT: u64 = 1;
const WRITE: u64 = 2;
const HUGE: u64 = 1 << 7;
const NX: u64 = 1 << 63;
const ADDRESS: u64 = 0x000f_ffff_ffff_f000;
const PROBE: u64 = 0x4000_0000;
extern "C" {
    static __ImageBase: u8;
}

unsafe fn allocate(pool: &mut FramePool<64>, owner: u64) -> u64 {
    let address = pool
        .allocate(owner)
        .unwrap_or_else(|_| fail("PAGE_TABLE_ALLOCATION"))
        .address();
    // SAFETY: fresh exclusively owned conventional frame within the low identity map.
    unsafe {
        core::ptr::write_bytes(address as *mut u8, 0, 4096);
    }
    address
}
unsafe fn get(table: u64, index: usize) -> u64 {
    // SAFETY: caller supplies an owned aligned page-table frame and a 9-bit index.
    unsafe { core::ptr::read_volatile((table as *const u64).add(index)) }
}
unsafe fn put(table: u64, index: usize, value: u64) {
    // SAFETY: caller exclusively owns this page-table frame; no other CPU exists.
    unsafe {
        core::ptr::write_volatile((table as *mut u64).add(index), value);
    }
}
unsafe fn copy_page(pool: &mut FramePool<64>, table: u64, owner: u64) -> u64 {
    // SAFETY: separate live table and fresh owned destination frame; no overlap.
    unsafe {
        let destination = allocate(pool, owner);
        core::ptr::copy_nonoverlapping(table as *const u8, destination as *mut u8, 4096);
        destination
    }
}
unsafe fn map_page(
    root: u64,
    virtual_address: u64,
    physical_address: u64,
    flags: u64,
    pool: &mut FramePool<64>,
) {
    // SAFETY: fixed four-GiB bootstrap hierarchy; addresses and indices are bounded by the caller.
    unsafe {
        let pdpt = get(root, 0) & ADDRESS;
        let pd = get(pdpt, (virtual_address >> 30) as usize) & ADDRESS;
        let index = ((virtual_address >> 21) & 511) as usize;
        let mut entry = get(pd, index);
        if entry & HUGE != 0 {
            let pt = allocate(pool, 4);
            let base = entry & ADDRESS & !((1 << 21) - 1);
            let old_flags = entry & (PRESENT | WRITE | NX);
            for i in 0..512 {
                put(pt, i, base + i as u64 * 4096 | old_flags);
            }
            entry = pt | PRESENT | WRITE;
            put(pd, index, entry);
        }
        put(
            entry & ADDRESS,
            ((virtual_address >> 12) & 511) as usize,
            physical_address | flags,
        );
    }
}

fn u16_at(data: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(data[at..at + 2].try_into().unwrap())
}
fn u32_at(data: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(data[at..at + 4].try_into().unwrap())
}

pub(crate) fn image_pages(mut map: impl FnMut(u64, u64)) {
    // SAFETY: __ImageBase is supplied by the PE linker and points to this firmware-loaded image.
    let image_base = core::ptr::addr_of!(__ImageBase) as u64;
    if image_base & 4095 != 0 || image_base + 4096 > (1 << 32) {
        fail("IMAGE_MAPPING_RANGE");
    }
    let headers = unsafe { core::slice::from_raw_parts(image_base as *const u8, 4096) };
    if &headers[..2] != b"MZ" {
        fail("IMAGE_HEADER");
    }
    let pe = u32_at(headers, 60) as usize;
    if pe > 3000 || &headers[pe..pe + 4] != b"PE\0\0" {
        fail("IMAGE_PE_HEADER");
    }
    let count = u16_at(headers, pe + 6) as usize;
    let optional_size = u16_at(headers, pe + 20) as usize;
    let section_table = pe + 24 + optional_size;
    let size = u32_at(headers, pe + 24 + 56) as u64;
    if count == 0
        || count > 16
        || section_table + count * 40 > 4096
        || size > 0x20_0000
        || size == 0
        || size & 4095 != 0
        || image_base + size > (1 << 32)
    {
        fail("IMAGE_SECTION_BOUNDS");
    }
        // All data is NX; only executable, non-writable PE sections become executable.
        for page in (0..size).step_by(4096) {
            let mut permissions = PRESENT | NX;
            for index in 0..count {
                let at = section_table + index * 40;
                let start = u32_at(headers, at + 12) as u64;
                let length = u32_at(headers, at + 8) as u64;
                let characteristics = u32_at(headers, at + 36);
                if start & 4095 != 0 || start + length > size {
                    fail("IMAGE_SECTION_RANGE");
                }
                if page >= start && page < start + length {
                    let writable = characteristics & 0x8000_0000 != 0;
                    let executable = characteristics & 0x2000_0000 != 0;
                    if writable && executable {
                        fail("WRITABLE_EXECUTABLE_SECTION");
                    }
                    permissions = PRESENT
                        | if writable { WRITE } else { 0 }
                        | if executable { 0 } else { NX };
                }
            }
            map(image_base + page, permissions);
        }
}

pub fn probe(map: MemoryMap<'_>, framebuffer_base: Option<u64>) {
    arch::install_idt();
    let mut pool = FramePool::<64>::new(
        map.pool_region(64)
            .unwrap_or_else(|_| fail("PAGING_REGION")),
    )
    .unwrap();
    // SAFETY: all page-table frames are fresh owned RAM; interrupts are disabled and no users exist.
    unsafe {
        let root = allocate(&mut pool, 3);
        let pdpt = allocate(&mut pool, 3);
        put(root, 0, pdpt | PRESENT | WRITE);
        for gigabyte in 0..4 {
            let pd = allocate(&mut pool, 3);
            put(pdpt, gigabyte, pd | PRESENT | WRITE);
            for i in 0..512 {
                put(
                    pd,
                    i,
                    (gigabyte as u64 * (1 << 30) + i as u64 * (1 << 21))
                        | if framebuffer_base.is_some_and(|base| { let addr = gigabyte as u64 * (1 << 30) + i as u64 * (1 << 21); addr >= base && addr < base + 16 * 1024 * 1024 }) || (crate::MODE == "r04-keyboard-irq" && matches!(gigabyte as u64 * (1 << 30) + i as u64 * (1 << 21), 0xfec00000 | 0xfee00000)) { (1 << 3) | (1 << 4) } else { 0 }
                        | PRESENT
                        | WRITE
                        | HUGE
                        | NX,
                );
            }
        }
        image_pages(|address, permissions| map_page(root, address, address, permissions, &mut pool));
        map_page(root, 0, 0, 0, &mut pool); // null guard
        let a = allocate(&mut pool, 6);
        let b = allocate(&mut pool, 6);
        core::ptr::write_volatile(a as *mut u64, 0x369a);
        core::ptr::write_volatile(b as *mut u64, 0x369b);
        core::ptr::write_volatile((a as *mut u8).add(16), 0xc3); // ret, forbidden to execute
        map_page(root, PROBE, a, PRESENT | WRITE | NX, &mut pool);
        map_page(root, PROBE + 4096, 0, 0, &mut pool);
        map_page(root, PROBE + 8192, a, PRESENT | NX, &mut pool);
        map_page(root, PROBE + 12288, a, PRESENT | NX, &mut pool);
        // A second root shares kernel-only mappings but owns a distinct test translation.
        let second_root = copy_page(&mut pool, root, 5);
        let second_pdpt = copy_page(&mut pool, pdpt, 5);
        put(second_root, 0, second_pdpt | PRESENT | WRITE);
        let second_pd = copy_page(&mut pool, get(pdpt, 1) & ADDRESS, 5);
        put(second_pdpt, 1, second_pd | PRESENT | WRITE);
        let second_pt = copy_page(&mut pool, get(second_pd, 0) & ADDRESS, 5);
        put(second_pd, 0, second_pt | PRESENT | WRITE);
        put(second_pt, 0, b | PRESENT | WRITE | NX);
        let cr4: u64;
        asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
        if cr4 & ((1 << 12) | (1 << 17)) != 0 {
            fail("UNSUPPORTED_PAGING_MODE");
        }
        let efer = arch::read_msr(0xc000_0080);
        arch::write_msr(0xc000_0080, efer | (1 << 11)); // NXE
        let mut cr0: u64;
        asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack, preserves_flags));
        cr0 |= 1 << 16; // supervisor writes must honor read-only PTEs
        asm!("mov cr0, {}", in(reg) cr0, options(nostack, preserves_flags));
        asm!("mov cr3, {}", in(reg) root, options(nostack, preserves_flags));
        if crate::MODE == "unexpected-fault" {
            // A supervisor fault outside an armed exact recovery site must fail closed.
            core::ptr::read_volatile((PROBE + 4096) as *const u64);
            fail("UNEXPECTED_FAULT_NOT_ENFORCED");
        }
        if core::ptr::read_volatile(PROBE as *const u64) != 0x369a {
            fail("ADDRESS_SPACE_A");
        }
        asm!("mov cr3, {}", in(reg) second_root, options(nostack, preserves_flags));
        if core::ptr::read_volatile(PROBE as *const u64) != 0x369b {
            fail("ADDRESS_SPACE_B");
        }
        asm!("mov cr3, {}", in(reg) root, options(nostack, preserves_flags));
        if core::ptr::read_volatile(PROBE as *const u64) != 0x369a {
            fail("ADDRESS_SPACE_RESTORE");
        }
        arch::fault_probe(1, PROBE + 4096);
        arch::fault_probe(2, PROBE + 8192);
        if core::ptr::read_volatile(a as *const u64) != 0x369a {
            fail("READONLY_CONTENT_CHANGED");
        }
        arch::fault_probe(3, PROBE + 12288 + 16);
        arch::fault_probe(1, 0);
    }
    emit("paging_probe", format_args!(",\"own_cr3\":true,\"distinct_translations\":true,\"image_w_xor_x\":true,\"guard_denied\":true,\"write_denied\":true,\"execute_denied\":true,\"null_denied\":true,\"cpl\":0,\"user_isolation\":false"));
}
