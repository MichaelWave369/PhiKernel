//! Kernel device grant and VT-d enforcement. Untrusted user driver receives
//! selected MMIO pages and its own DMA arena, never PCI config or translation tables.
use super::memory::{Memory, Space, NX, UC, WRITE};
use crate::{emit, fail, io};
use core::sync::atomic::{fence, Ordering};
use phikernel_native_r03::{dma_domains, image_manifest::{DriverProfile, DriverWarrant}, irq_routes, protocol as p, vtd_queue};
pub const BDF: u16 = dma_domains::REQUESTERS[0];
pub fn selected_profile() -> DriverProfile {
    if crate::MODE == "r03-network" { DriverProfile::PrimaryNetwork }
    else { DriverProfile::PrimaryBlock }
}
const IOMMU_OWNER: u64 = 2;
#[repr(C, align(4096))]
struct Canary([u8; 4096]);
static mut CANARY: Canary = Canary([0xa5; 4096]);
pub fn forbidden_address() -> u64 {
    core::ptr::addr_of!(CANARY) as u64
}
pub unsafe fn read32(address: u64) -> u32 {
    unsafe { (address as *const u32).read_volatile() }
}
pub unsafe fn write32(address: u64, value: u32) {
    unsafe {
        (address as *mut u32).write_volatile(value);
    }
}
pub unsafe fn read64(address: u64) -> u64 {
    unsafe { (address as *const u64).read_volatile() }
}
pub unsafe fn write64(address: u64, value: u64) {
    unsafe {
        (address as *mut u64).write_volatile(value);
    }
}
unsafe fn read8(address: u64) -> u8 {
    unsafe { (address as *const u8).read_volatile() }
}
unsafe fn write8(address: u64, value: u8) {
    unsafe {
        (address as *mut u8).write_volatile(value);
    }
}
pub fn pci(bdf: u16, offset: u8) -> u32 {
    unsafe {
        io::out32(
            0xcf8,
            0x80000000 | (bdf as u32) << 8 | (offset as u32 & 252),
        );
        io::in32(0xcfc)
    }
}
fn pci16(bdf: u16, offset: u8, value: u16) {
    unsafe {
        io::out32(
            0xcf8,
            0x80000000 | (bdf as u32) << 8 | (offset as u32 & 252),
        );
        io::out16(0xcfc + (offset & 2) as u16, value);
    }
}
fn byte(bdf: u16, offset: u8) -> u8 {
    (pci(bdf, offset) >> ((offset & 3) * 8)) as u8
}
fn bar(bdf: u16, index: u8) -> u64 {
    if index >= 6 {
        fail("R03_PCI_BAR_INDEX");
    }
    let low = pci(bdf, 16 + index * 4);
    if low & 1 != 0 || low & !15 == 0 {
        fail("R03_MMIO_BAR_REQUIRED");
    }
    if (low >> 1) & 3 == 2 {
        if index == 5 {
            fail("R03_PCI_BAR64");
        }
        (low as u64 & !15) | ((pci(bdf, 20 + index * 4) as u64) << 32)
    } else {
        low as u64 & !15
    }
}
#[derive(Clone, Copy)]
pub struct Device {
    profile: DriverProfile,
    pub physical: [u64; 4],
    pub kernel: [u64; 4],
    pub multiplier: u32,
    msix: u64,
    msix_pba: u64,
    private_pages: [u64; 6],
    msix_layout: irq_routes::MsixLayout,
    msix_cap: u8,
    pub generation: u64,
    pub dma: [u64; p::DMA_PAGES],
    pub live: bool,
}
impl Device {
    pub fn discover(memory: &mut Memory) -> (Self, Option<Self>) {
        let mut functions = 0;
        for slot in 0..32 {
            for function in 0..8 {
                let bdf = (slot * 8 + function) as u16;
                let id = pci(bdf, 0);
                if id & 65535 != 65535 {
                    functions += 1;
                    // No firmware-programmed VirtIO device keeps DMA authority.
                    if id & 65535 == 0x1af4 {
                        let cmd = pci(bdf, 4) as u16;
                        pci16(bdf, 4, cmd & !4);
                    }
                }
            }
        }
        let primary = Self::discover_profile(memory, selected_profile(), functions);
        let secondary = if matches!(crate::MODE, "r03-dual-discovery" | "r03-dual-grant" | "r03-dual-execute" | "r03-dual-exchange" | "r03-dual-service" | "r03-dual-nic-retire" | "r03-dual-nic-dma-retire" | "r03-dual-nic-restart" | "r03-dual-nic-dma-restart") {
            let nic = Self::discover_profile(memory, DriverProfile::SecondaryNetwork, functions);
            if primary.private_pages.iter().any(|page| nic.private_pages.contains(page))
                || nic.physical.iter().enumerate().any(|(i, page)| nic.physical[..i].contains(page))
            {
                fail("R04_CROSS_DEVICE_MMIO_ALIAS");
            }
            // No secondary hardware authority is granted by discovery.
            let bdf = DriverProfile::SecondaryNetwork.resources().requester;
            pci16(bdf, nic.msix_cap + 2, ((pci(bdf, nic.msix_cap) >> 16) as u16 | 0x4000) & !0x8000);
            Some(nic)
        } else { None };
        (primary, secondary)
    }
    fn discover_profile(memory: &mut Memory, profile: DriverProfile, functions: usize) -> Self {
        let resources = profile.resources();
        let bdf = resources.requester;
        if profile != selected_profile()
            && !(matches!(crate::MODE, "r03-dual-discovery" | "r03-dual-grant" | "r03-dual-execute" | "r03-dual-exchange" | "r03-dual-service" | "r03-dual-nic-retire" | "r03-dual-nic-dma-retire" | "r03-dual-nic-restart" | "r03-dual-nic-dma-restart") && profile == DriverProfile::SecondaryNetwork)
        {
            fail("R03_DEVICE_PROFILE_DENIED");
        }
        let id = resources.device_id as u32;
        if pci(bdf, 0) != ((id << 16) | 0x1af4) {
            fail("R03_MODERN_BLOCK_ID");
        }
        let mut cap = byte(bdf, 0x34) & !3;
        let mut seen = [false; 64];
        let mut physical = [0u64; 4];
        let mut multiplier = 0;
        let mut msix = 0;
        let mut msix_pba = 0;
        let mut msix_entries = 0;
        let mut msix_cap = 0;
        for _ in 0..48 {
            if cap == 0 {
                break;
            }
            if cap < 64 || cap & 3 != 0 || seen[(cap / 4) as usize] {
                fail("R03_PCI_CAP_CHAIN");
            }
            seen[(cap / 4) as usize] = true;
            let kind = byte(bdf, cap);
            if kind == 9 {
                if cap > 240 {
                    fail("R03_PCI_CAP_BOUNDS");
                }
                let length = byte(bdf, cap + 2);
                let cfg = byte(bdf, cap + 3);
                let index = byte(bdf, cap + 4);
                if (1..=4).contains(&cfg) {
                    if length < 16
                        || cap as usize + length as usize > 256
                        || physical[cfg as usize - 1] != 0
                    {
                        fail("R03_VIRTIO_CAP");
                    }
                    let offset = pci(bdf, cap + 8) as u64;
                    let bytes = pci(bdf, cap + 12) as u64;
                    if offset & 4095 != 0 || bytes < 4 {
                        fail("R03_MMIO_PAGE_SCOPE");
                    }
                    physical[cfg as usize - 1] = bar(bdf, index)
                        .checked_add(offset)
                        .unwrap_or_else(|| fail("R03_BAR_OVERFLOW"));
                    if cfg == 2 {
                        if length < 20 {
                            fail("R03_NOTIFY_CAP");
                        }
                        multiplier = pci(bdf, cap + 16);
                    }
                }
            } else if kind == 0x11 {
                if cap > 244 || msix_cap != 0 {
                    fail("R03_MSIX_CAP_BOUNDS");
                }
                msix_cap = cap;
                let control = (pci(bdf, cap) >> 16) as u16;
                msix_entries = (control as usize & 0x7ff) + 1;
                let table = pci(bdf, cap + 4);
                let pba = pci(bdf, cap + 8);
                msix = bar(bdf, (table & 7) as u8)
                    .checked_add(table as u64 & !7)
                    .unwrap_or_else(|| fail("R03_MSIX_TABLE_OVERFLOW"));
                msix_pba = bar(bdf, (pba & 7) as u8)
                    .checked_add(pba as u64 & !7)
                    .unwrap_or_else(|| fail("R03_MSIX_PBA_OVERFLOW"));
                pci16(bdf, cap + 2, control | 0x4000);
            }
            cap = byte(bdf, cap + 1) & !3;
        }
        if physical.iter().any(|&v| v == 0) || msix == 0 || multiplier == 0 {
            fail("R03_DEVICE_CAPABILITIES");
        }
        let mut kernel = [0u64; 4];
        for i in 0..4 {
            kernel[i] = memory.mmio(physical[i]);
        }
        let msix_layout = irq_routes::msix_layout(msix, msix_pba, msix_entries, &physical)
            .unwrap_or_else(|| fail("R03_MSIX_PRIVATE_LAYOUT"));
        let private_pages = [physical[0], physical[1], physical[2], physical[3], msix & !4095, msix_pba & !4095];
        let msix = memory.mmio(msix);
        let msix_pba = memory.mmio(msix_pba);
        let command = pci(bdf, 4) as u16;
        pci16(bdf, 4, (command | 2 | (1 << 10)) & !4);
        unsafe {
            write8(kernel[0] + 20, 0);
        }
        if unsafe { read8(kernel[0] + 20) } != 0 {
            fail("R03_DEVICE_RESET");
        }
        if profile != DriverProfile::SecondaryNetwork {
            emit("r03_pci_device",format_args!(",\"bdf\":{},\"vendor\":6900,\"device_id\":{},\"root_functions\":{},\"mmio_pages\":4,\"msix_table_private\":true",bdf,id,functions));
        }
        Self {
            profile,
            physical,
            kernel,
            multiplier,
            msix,
            msix_pba,
            private_pages,
            msix_layout,
            msix_cap,
            generation: 0,
            dma: [0; p::DMA_PAGES],
            live: false,
        }
    }
    pub fn assign(
        &mut self,
        memory: &mut Memory,
        space: &mut Space,
        iommu: &mut Iommu,
        warrant: DriverWarrant,
    ) -> p::DeviceInfo {
        if warrant.profile() != self.profile || self.profile != selected_profile() {
            fail("R03_DEVICE_WARRANT_MISMATCH");
        }
        let resources = self.profile.resources();
        if memory.owned(resources.dma_owner) != 0 {
            fail("R03_DEVICE_DMA_OWNER_BUSY");
        }
        if self.live {
            fail("R03_DEVICE_DOUBLE_OWNER");
        }
        if self.generation != 0 && self.retired_irq_pending() {
            fail("R03_MSIX_PENDING_BEFORE_READMISSION");
        }
        self.generation = self.generation.checked_add(1)
            .filter(|&g| g <= u16::MAX as u64)
            .unwrap_or_else(|| fail("R03_DEVICE_GENERATION_EXHAUSTED"));
        for (i, &physical) in self.physical.iter().enumerate() {
            memory
                .map_user(space, p::MMIO + i as u64 * 4096, physical, WRITE | NX | UC)
                .unwrap();
        }
        for i in 0..p::DMA_PAGES {
            self.dma[i] = memory.page(resources.dma_owner);
            memory
                .map_user(space, p::DMA + i as u64 * 4096, self.dma[i], WRITE | NX)
                .unwrap();
        }
        if memory.owned(resources.dma_owner) != p::DMA_PAGES {
            fail("R03_DEVICE_DMA_OWNER_COUNT");
        }
        iommu.bind(resources.requester, self.generation as u16, &self.dma);
        iommu.install_interrupt(self.profile, self.generation);
        unsafe {
            // All entries remain masked except the sole authorized entry.
            for i in 0..self.msix_layout.entries {
                let control = self.msix + i as u64 * 16 + 12;
                write32(control, 1);
                if read32(control) & 1 == 0 {
                    fail("R03_MSIX_VECTOR_MASK_READBACK");
                }
            }
            write32(self.msix, 0xfee00010);
            write32(self.msix + 4, 0);
            write32(self.msix + 8, 0);
            write32(self.msix + 12, 0);
        }
        pci16(
            BDF,
            self.msix_cap + 2,
            ((pci(BDF, self.msix_cap) >> 16) as u16 | 0x8000) & !0x4000,
        );
        pci16(BDF, 4, pci(BDF, 4) as u16 | 6 | (1 << 10));
        self.live = true;
        emit("r03_device_grant",format_args!(",\"bdf\":{},\"owner\":{},\"generation\":{},\"dma_pages\":{},\"iova\":{},\"irq\":65,\"iommu\":true,\"interrupt_remapping\":true",BDF,space.owner,self.generation,p::DMA_PAGES,p::IOVA));
        p::DeviceInfo {
            version: 3,
            generation: self.generation,
            device: BDF as u64,
            common: p::MMIO,
            notify: p::MMIO + 4096,
            isr: p::MMIO + 8192,
            configuration: p::MMIO + 12288,
            notify_multiplier: self.multiplier as u64,
            dma: p::DMA,
            iova: p::IOVA,
            dma_bytes: p::DMA_PAGES as u64 * 4096,
            capability: 0,
            forbidden_iova: core::ptr::addr_of!(CANARY) as u64,
            inject: 0,
        }
    }
    pub fn revoke(&mut self, memory: &mut Memory, iommu: &mut Iommu) {
        if !self.live {
            return;
        }
        pci16(
            BDF,
            self.msix_cap + 2,
            ((pci(BDF, self.msix_cap) >> 16) as u16) | 0x4000,
        );
        pci16(BDF, 4, (pci(BDF, 4) as u16) & !4);
        unsafe {
            write8(self.kernel[0] + 20, 0);
        }
        for _ in 0..1000000 {
            if unsafe { read8(self.kernel[0] + 20) } == 0 {
                break;
            }
        }
        if unsafe { read8(self.kernel[0] + 20) } != 0
            || pci(BDF, 4) & 4 != 0
            || (pci(BDF, self.msix_cap) >> 16) & 0x4000 == 0
        {
            fail("R03_DEVICE_REVOKE_READBACK");
        }
        iommu.retire_interrupt(self.profile, self.generation);
        iommu.unbind(BDF, self.generation as u16);
        let pages = memory.release_owner(self.profile.resources().dma_owner);
        if pages != p::DMA_PAGES {
            fail("R03_DEVICE_DMA_RECLAIM_COUNT");
        }
        self.dma = [0; p::DMA_PAGES];
        self.live = false;
        emit("r03_device_revoke",format_args!(",\"bdf\":{},\"generation\":{},\"dma_pages_reclaimed\":{},\"bus_master_disabled\":true,\"translations_invalidated\":true",BDF,self.generation,pages));
    }
    /// Read the entire bounded PBA without attempting to write/clear it.
    /// Only the reset, bus-master-disabled, function-masked device may be
    /// inspected as a retired source. Pending bits keep quarantine closed.
    pub fn retired_irq_pending(&self) -> bool {
        let bdf = self.profile.resources().requester;
        if self.live || pci(bdf, 4) & 4 != 0
            || (pci(bdf, self.msix_cap) >> 16) & 0x4000 == 0
            || unsafe { read8(self.kernel[0] + 20) } != 0
        {
            fail("R03_MSIX_RETIREMENT_STATE");
        }
        (0..self.msix_layout.pba_words)
            .any(|i| unsafe { read64(self.msix_pba + i as u64 * 8) } != 0)
    }
    pub fn enable_secondary(&mut self, memory: &mut Memory, space: &mut Space,
        iommu: &Iommu, frames: &[u64; p::DMA_PAGES], warrant: DriverWarrant)
    {
        let profile = DriverProfile::SecondaryNetwork;
        let r = profile.resources();
        if !matches!(crate::MODE, "r03-dual-execute" | "r03-dual-exchange" | "r03-dual-service" | "r03-dual-nic-retire" | "r03-dual-nic-dma-retire" | "r03-dual-nic-restart" | "r03-dual-nic-dma-restart") || warrant.profile() != profile
            || !self.dormant_secondary()
            || !((self.generation == 0 && space.owner == 108)
                || (matches!(crate::MODE, "r03-dual-nic-restart" | "r03-dual-nic-dma-restart") && self.generation == 1 && space.owner == 1108))
            || memory.owned(r.dma_owner) != p::DMA_PAGES
            || !iommu.binding_matches(profile, self.generation + 1, frames)
        { fail("R04_SECONDARY_ENABLE_STATE"); }
        for (i, &physical) in self.physical.iter().enumerate() {
            memory.map_user(space, p::MMIO + i as u64 * 4096, physical, WRITE | NX | UC).unwrap();
        }
        for (i, &physical) in frames.iter().enumerate() {
            memory.map_user(space, p::DMA + i as u64 * 4096, physical, WRITE | NX).unwrap();
        }
        unsafe {
            for i in 0..self.msix_layout.entries {
                let control = self.msix + i as u64 * 16 + 12;
                write32(control, 1);
                if read32(control) & 1 == 0 { fail("R04_SECONDARY_VECTOR_MASK"); }
            }
            // Remappable MSI address: handle 1 in bits 19:5, format bit 4.
            write32(self.msix, 0xfee00010 | ((r.irte as u32) << 5));
            write32(self.msix + 4, 0);
            write32(self.msix + 8, 0);
            write32(self.msix + 12, 0);
        }
        let bdf = r.requester;
        pci16(bdf, self.msix_cap + 2,
            ((pci(bdf, self.msix_cap) >> 16) as u16 | 0x8000) & !0x4000);
        pci16(bdf, 4, pci(bdf, 4) as u16 | 6 | (1 << 10));
        if pci(bdf, 4) & 4 == 0 || (pci(bdf, self.msix_cap) >> 16) & 0xc000 != 0x8000 {
            fail("R04_SECONDARY_ENABLE_READBACK");
        }
        self.generation += 1;
        self.dma = *frames;
        self.live = true;
    }
    pub fn stop_secondary(&mut self) {
        if !matches!(crate::MODE, "r03-dual-execute" | "r03-dual-exchange" | "r03-dual-service" | "r03-dual-nic-retire" | "r03-dual-nic-dma-retire" | "r03-dual-nic-restart" | "r03-dual-nic-dma-restart") || self.profile != DriverProfile::SecondaryNetwork
            || !self.live || !(self.generation == 1 || (matches!(crate::MODE, "r03-dual-nic-restart" | "r03-dual-nic-dma-restart") && self.generation == 2))
        { fail("R04_SECONDARY_STOP_STATE"); }
        let bdf = self.profile.resources().requester;
        pci16(bdf, self.msix_cap + 2, ((pci(bdf, self.msix_cap) >> 16) as u16 | 0x4000) & !0x8000);
        pci16(bdf, 4, pci(bdf, 4) as u16 & !4);
        unsafe { write8(self.kernel[0] + 20, 0); }
        for _ in 0..1000000 {
            if unsafe { read8(self.kernel[0] + 20) } == 0 { break; }
        }
        self.live = false;
        self.dma = [0; p::DMA_PAGES];
        if !self.dormant_secondary() { fail("R04_SECONDARY_STOP_READBACK"); }
    }
    pub fn dormant_secondary(&self) -> bool {
        let r = self.profile.resources();
        self.profile == DriverProfile::SecondaryNetwork
            && pci(r.requester, 0) == ((r.device_id as u32) << 16 | 0x1af4)
            && !self.live && (self.generation == 0 || (matches!(crate::MODE, "r03-dual-execute" | "r03-dual-exchange" | "r03-dual-service" | "r03-dual-nic-retire" | "r03-dual-nic-dma-retire" | "r03-dual-nic-restart" | "r03-dual-nic-dma-restart") && (self.generation == 1 || (matches!(crate::MODE, "r03-dual-nic-restart" | "r03-dual-nic-dma-restart") && self.generation == 2)))) && self.dma.iter().all(|&v| v == 0)
            && pci(r.requester, 4) & 4 == 0
            && (pci(r.requester, self.msix_cap) >> 16) & 0xc000 == 0x4000
            && unsafe { read8(self.kernel[0] + 20) } == 0
    }
    pub fn canary_ok(&self) -> bool {
        let p = core::ptr::addr_of!(CANARY).cast::<u8>();
        (0..4096).all(|i| unsafe { p.add(i).read_volatile() == 0xa5 })
    }
}
pub struct Iommu {
    base: u64,
    context: u64,
    pdpt: [u64; dma_domains::DOMAINS],
    pt: [u64; dma_domains::DOMAINS],
    domains: dma_domains::Ledger,
    cap: u64,
    irt: u64,
    queue: u64,
    completion: u64,
    tail: u64,
    token: u32,
    irq_generation: [u64; dma_domains::DOMAINS],
    commands: u32,
}
impl Iommu {
    pub fn new(memory: &mut Memory, physical: u64) -> Self {
        let base = memory.mmio(physical);
        let cap = unsafe { read64(base + 8) };
        let ecap = unsafe { read64(base + 16) };
        if cap & 0x200 == 0 || ecap & 0xa != 0xa || unsafe { read32(base) } == u32::MAX {
            fail("R03_IOMMU_CAPABILITY");
        }
        if unsafe { read32(base + 28) } & ((1 << 31) | (1 << 26) | (1 << 25)) != 0 {
            fail("R03_IOMMU_ALREADY_OWNED");
        }
        let root = memory.page(IOMMU_OWNER);
        let context = memory.page(IOMMU_OWNER);
        let mut pdpt = [0; dma_domains::DOMAINS];
        let mut pt = [0; dma_domains::DOMAINS];
        for i in 0..dma_domains::DOMAINS {
            pdpt[i] = memory.page(IOMMU_OWNER);
            let pd = memory.page(IOMMU_OWNER);
            pt[i] = memory.page(IOMMU_OWNER);
            unsafe {
                write64(pdpt[i], pd | 3);
                write64(pd + ((p::IOVA >> 21) & 511) * 8, pt[i] | 3);
            }
        }
        let irt = memory.page(IOMMU_OWNER);
        let queue = memory.page(IOMMU_OWNER);
        let completion = memory.page(IOMMU_OWNER);
        unsafe {
            write64(root, context | 1);
            // All interrupt entries start absent, including the primary. Only
            // authenticated device assignment can publish an active entry.
            write64(base + 0x88, 0);
            write64(base + 0x90, queue);
            write32(base + 0x38, 1 << 31);
            write64(base + 0x20, root);
        }
        let mut value = Self {
            base,
            context,
            pdpt,
            pt,
            domains: dma_domains::Ledger::new(),
            cap,
            irt,
            queue,
            completion,
            tail: 0,
            token: 0,
            irq_generation: [0; dma_domains::DOMAINS],
            commands: 0,
        };
        value.command(30);
        value.commands |= 1 << 26;
        value.command(26);
        unsafe {
            write64(base + 0xb8, irt | 7);
        }
        value.command(24);
        value.commands |= 1 << 25;
        value.command(25);
        value.commands |= 1 << 31;
        value.command(31);
        value.invalidate();
        emit("r03_iommu",format_args!(",\"register_base\":{},\"cap\":{},\"ecap\":{},\"translation_enabled\":true,\"interrupt_remapping\":true,\"compatibility_interrupts\":false,\"address_bits\":39,\"default_deny\":true",physical,cap,ecap));
        value
    }
    fn command(&mut self, bit: u32) {
        unsafe {
            write32(self.base + 0x18, self.commands | (1 << bit));
        }
        for _ in 0..1000000 {
            if unsafe { read32(self.base + 0x1c) } & (1 << bit) != 0 {
                return;
            }
        }
        fail("R03_IOMMU_COMMAND_TIMEOUT")
    }
    /// QI stays enabled for this reference boot. Register-based context and
    /// IOTLB invalidation is not mixed with queued invalidation.
    fn invalidate(&mut self) -> u32 {
        if unsafe { read32(self.base + 0x1c) } & (1 << 26) == 0
            || unsafe { read64(self.base + 0x80) } != self.tail
            || unsafe { read64(self.base + 0x88) } != self.tail
            || unsafe { read32(self.base + 0x34) } & vtd_queue::QI_ERROR_MASK != 0
        {
            fail("R03_QI_NOT_IDLE");
        }
        let next = vtd_queue::next_tail(self.tail)
            .unwrap_or_else(|| fail("R03_QI_TAIL_BOUND"));
        self.token = self.token.checked_add(1).unwrap_or_else(|| fail("R03_QI_TOKEN_EXHAUSTED"));
        let batch = vtd_queue::batch(self.cap, self.completion, self.token)
            .unwrap_or_else(|| fail("R03_QI_DESCRIPTOR"));
        unsafe {
            write32(self.completion, 0);
            for (i, words) in batch.iter().enumerate() {
                let at = self.queue + self.tail + i as u64 * 16;
                write64(at, words[0]);
                write64(at + 8, words[1]);
            }
            fence(Ordering::SeqCst);
            write64(self.base + 0x88, next);
        }
        for _ in 0..1000000 {
            let faults = unsafe { read32(self.base + 0x34) };
            if faults & vtd_queue::QI_ERROR_MASK != 0 {
                fail("R03_QI_HARDWARE_ERROR");
            }
            let head = unsafe { read64(self.base + 0x80) };
            let observed = unsafe { read32(self.completion) };
            if vtd_queue::completed(head, next, observed, self.token, faults) {
                fence(Ordering::SeqCst);
                self.tail = next;
                return self.token;
            }
            core::hint::spin_loop();
        }
        fail("R03_QI_COMPLETION_TIMEOUT")
    }
    fn interrupt_entry(&self, profile: DriverProfile) -> u64 {
        let r = profile.resources();
        if !(profile == selected_profile() && r.requester == BDF && r.irte == 0)
            && !(matches!(crate::MODE, "r03-dual-grant" | "r03-dual-execute" | "r03-dual-exchange" | "r03-dual-service" | "r03-dual-nic-retire" | "r03-dual-nic-dma-retire" | "r03-dual-nic-restart" | "r03-dual-nic-dma-restart") && profile == DriverProfile::SecondaryNetwork
                && r.requester == 48 && r.irte == 1)
        {
            fail("R03_IRTE_PROFILE_DENIED");
        }
        self.irt + r.irte as u64 * 16
    }
    fn install_interrupt(&mut self, profile: DriverProfile, generation: u64) {
        let at = self.interrupt_entry(profile);
        let res = profile.resources();
        let index = res.irte as usize;
        if self.irq_generation[index] != 0 || generation == 0
            || unsafe { read64(at) } != 0 || unsafe { read64(at + 8) } != 0
        {
            fail("R03_IRTE_ALREADY_OWNED");
        }
        unsafe {
            write64(at + 8, res.requester as u64 | (1 << 18));
            fence(Ordering::SeqCst);
            write64(at, 1 | ((res.vector as u64) << 16));
        }
        let token = self.invalidate();
        self.irq_generation[index] = generation;
        emit(if index == 0 { "r03_irte_publish" } else { "r04_irte_publish" }, format_args!(
            ",\"bdf\":{},\"generation\":{},\"vector\":{},\"index\":{},\"token\":{},\"queue_drained\":true",
            res.requester, generation, res.vector, res.irte, token));
    }
    fn retire_interrupt(&mut self, profile: DriverProfile, generation: u64) {
        let at = self.interrupt_entry(profile);
        let res = profile.resources();
        let index = res.irte as usize;
        if generation == 0 || self.irq_generation[index] != generation
            || unsafe { read64(at) } & 1 == 0
        {
            fail("R03_IRTE_RETIRE_IDENTITY");
        }
        unsafe {
            write64(at, 0);
            fence(Ordering::SeqCst);
            write64(at + 8, 0);
        }
        let token = self.invalidate();
        if unsafe { read64(at) } != 0 || unsafe { read64(at + 8) } != 0 {
            fail("R03_IRTE_RETIRE_READBACK");
        }
        self.irq_generation[index] = 0;
        emit(if index == 0 { "r03_irte_retire" } else { "r04_irte_retire" }, format_args!(
            ",\"bdf\":{},\"generation\":{},\"vector\":{},\"index\":{},\"token\":{},\"queue_drained\":true",
            res.requester, generation, res.vector, res.irte, token));
    }
    pub fn bind(&mut self, bdf: u16, generation: u16, frames: &[u64; p::DMA_PAGES]) {
        // The secondary binding is private to the explicit grant experiment.
        if bdf != BDF && !(matches!(crate::MODE, "r03-dual-grant" | "r03-dual-execute" | "r03-dual-exchange" | "r03-dual-service" | "r03-dual-nic-retire" | "r03-dual-nic-dma-retire" | "r03-dual-nic-restart" | "r03-dual-nic-dma-restart") && bdf == 48) {
            fail("R03_DEVICE_PROFILE_DENIED");
        }
        let b = self.domains.bind(bdf, generation, frames)
            .unwrap_or_else(|_| fail("R03_DMA_DOMAIN_BIND"));
        unsafe {
            for (i, &frame) in frames.iter().enumerate() {
                write64(self.pt[b.slot] + i as u64 * 8, frame | 3);
            }
            write64(
                self.context + bdf as u64 * 16 + 8,
                1 | ((b.domain_id as u64) << 8),
            );
            fence(Ordering::SeqCst);
            write64(self.context + bdf as u64 * 16, self.pdpt[b.slot] | 1);
        }
        self.invalidate();
    }
    pub fn unbind(&mut self, bdf: u16, generation: u16) {
        let b = self.domains.check_revoke(bdf, generation)
            .unwrap_or_else(|_| fail("R03_DMA_DOMAIN_REVOKE"));
        unsafe {
            write64(self.context + bdf as u64 * 16, 0);
        }
        self.invalidate();
        unsafe {
            write64(self.context + bdf as u64 * 16 + 8, 0);
            for i in 0..p::DMA_PAGES {
                write64(self.pt[b.slot] + i as u64 * 8, 0);
            }
        }
        self.invalidate();
        self.domains.release(bdf, generation)
            .unwrap_or_else(|_| fail("R03_DMA_DOMAIN_RELEASE"));
    }
    /// The staged secondary executable is authenticated but not scheduled.
    /// Reserve its DMA frames and publish real hardware context/IRTE entries
    /// while the NIC itself remains reset, masked and bus-master disabled.
    pub fn prepare_secondary(&mut self, memory: &mut Memory, nic: &Device,
        warrant: DriverWarrant) -> [u64; p::DMA_PAGES]
    {
        let profile = DriverProfile::SecondaryNetwork;
        let r = profile.resources();
        if !matches!(crate::MODE, "r03-dual-grant" | "r03-dual-execute" | "r03-dual-exchange" | "r03-dual-service" | "r03-dual-nic-retire" | "r03-dual-nic-dma-retire" | "r03-dual-nic-restart" | "r03-dual-nic-dma-restart") || warrant.profile() != profile
            || !nic.dormant_secondary() || !self.secondary_absent()
            || memory.owned(r.dma_owner) != 0
        {
            fail("R04_SECONDARY_TABLE_ADMISSION");
        }
        let frames = core::array::from_fn(|_| memory.page(r.dma_owner));
        let generation = u16::try_from(nic.generation + 1).unwrap_or_else(|_| fail("R04_SECONDARY_GENERATION"));
        self.bind(r.requester, generation, &frames);
        self.install_interrupt(profile, nic.generation + 1);
        frames
    }
    pub fn binding_matches(&self, profile: DriverProfile, generation: u64,
        frames: &[u64; p::DMA_PAGES]) -> bool
    {
        let r = profile.resources();
        let Ok(binding) = self.domains.check_revoke(r.requester, generation as u16) else {
            return false;
        };
        let ctx = self.context + r.requester as u64 * 16;
        let irte = self.irt + r.irte as u64 * 16;
        let slot = binding.slot;
        generation != 0 && generation <= u16::MAX as u64
            && self.irq_generation[r.irte as usize] == generation
            && unsafe {
                read64(ctx) == self.pdpt[slot] | 1
                && read64(ctx + 8) == 1 | ((binding.domain_id as u64) << 8)
                && read64(irte) == 1 | ((r.vector as u64) << 16)
                && read64(irte + 8) == r.requester as u64 | (1 << 18)
                && frames.iter().enumerate().all(|(i, &frame)|
                    read64(self.pt[slot] + i as u64 * 8) == frame | 3)
            }
    }
    pub fn release_secondary(&mut self, memory: &mut Memory, nic: &Device,
        frames: &[u64; p::DMA_PAGES]) {
        let profile = DriverProfile::SecondaryNetwork;
        let r = profile.resources();
        let generation = dma_domains::secondary_retirement_generation(
            nic.generation, crate::MODE == "r03-dual-grant", matches!(crate::MODE, "r03-dual-nic-restart" | "r03-dual-nic-dma-restart"))
            .unwrap_or_else(|_| fail("R04_SECONDARY_TABLE_GENERATION"));
        if !nic.dormant_secondary() || !self.binding_matches(profile, u64::from(generation), frames)
            || memory.owned(r.dma_owner) != p::DMA_PAGES
        {
            fail("R04_SECONDARY_TABLE_RETIRE");
        }
        self.retire_interrupt(profile, u64::from(generation));
        self.unbind(r.requester, generation);
        if memory.release_owner(r.dma_owner) != p::DMA_PAGES
            || !self.secondary_absent() || memory.owned(r.dma_owner) != 0
        {
            fail("R04_SECONDARY_TABLE_RECLAIM");
        }
    }
    /// Actual table readback for the explicitly denied secondary requester.
    pub fn secondary_absent(&self) -> bool {
        let r = DriverProfile::SecondaryNetwork.resources();
        let ctx = self.context + r.requester as u64 * 16;
        let irte = self.irt + r.irte as u64 * 16;
        self.irq_generation[1] == 0 && unsafe {
            read64(ctx) == 0 && read64(ctx + 8) == 0
                && read64(irte) == 0 && read64(irte + 8) == 0
                && (0..p::DMA_PAGES).all(|i| read64(self.pt[1] + i as u64 * 8) == 0)
        }
    }
    fn fault_slots(&self) -> (u64, u64) {
        let offset = ((self.cap >> 24) & 1023) * 16;
        let count = ((self.cap >> 40) & 255) + 1;
        if offset < 0x40 || offset + count * 16 > 4096 {
            fail("R03_IOMMU_FAULT_REGISTER_BOUNDS");
        }
        (offset, count)
    }
    fn fault_at(&self, offset: u64) -> Option<(u16, u64, u8)> {
        let high = unsafe { read64(self.base + offset + 8) };
        if high & (1 << 63) == 0 {
            return None;
        }
        Some((
            high as u16,
            unsafe { read64(self.base + offset) },
            (high >> 32) as u8,
        ))
    }
    pub fn fault(&self) -> Option<(u16, u64, u8)> {
        // Peek without acknowledging. Clearing the valid bit while the old
        // requester is still live permits another fault from the same DMA
        // operation to be recorded and misattributed to its replacement.
        let (offset, count) = self.fault_slots();
        // Status can become pending after the record scan. Rescan without
        // acknowledgement rather than mistaking that transition for a lost
        // record. Overflow and unresolved pending state still fail closed.
        match dma_domains::poll_fault(
            || unsafe { read32(self.base + 0x34) },
            || (0..count).find_map(|i| self.fault_at(offset + i * 16)),
        ) {
            Ok(record) => record,
            Err(dma_domains::FaultPollError::Overflow) => fail("R03_IOMMU_FAULT_OVERFLOW"),
            Err(dma_domains::FaultPollError::Unaccounted) => fail("R03_IOMMU_UNACCOUNTED_FAULT"),
        }
    }
    pub fn drain_retired_fault(&self, expected: (u16, u64, u8)) -> u64 {
        // Caller has already reset the retired device, disabled bus master
        // and invalidated its context/IOTLB. Never clear an unrelated fault.
        let (offset, count) = self.fault_slots();
        let mut drained = 0;
        for i in 0..count {
            let at = offset + i * 16;
            if let Some(fault) = self.fault_at(at) {
                if fault != expected {
                    fail("R03_IOMMU_UNEXPECTED_RETIRED_FAULT");
                }
                unsafe { write64(self.base + at + 8, 1 << 63) };
                drained += 1;
            }
        }
        fence(Ordering::SeqCst);
        // Overflow means evidence was lost; do not silently clear it. All
        // valid records and primary-pending status must be gone before bind.
        if drained == 0 || self.fault().is_some() {
            fail("R03_IOMMU_FAULT_DRAIN_INCOMPLETE");
        }
        drained
    }
}
